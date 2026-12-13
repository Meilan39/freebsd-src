/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Contiguous 2 MiB block pool and per-CPU magazine allocator for PKS-protected
 * page-cache pages.
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/counter.h>
#include <sys/domainset.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/sbuf.h>
#include <sys/smp.h>

#include <machine/md_var.h>
#include <machine/pks.h>

#include <vm/vm.h>
#include <vm/vm_domainset.h>
#include <vm/vm_page.h>
#include <vm/vm_pagequeue.h>
#include <vm/vm_phys.h>
#include <vm/pmap.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

#define	PKS_MAG_CAP		32
#define	PKS_MAG_BATCH		16

struct pks_domain_pool {
	struct mtx			lock;
	TAILQ_HEAD(, pcache_pks_block)	full_blks;
	TAILQ_HEAD(, pcache_pks_block)	partial_blks;
	TAILQ_HEAD(, pcache_pks_block)	empty_blks;
	int				nfull;
	int				npartial;
	int				nempty;
};

struct pks_cpu_mag {
	struct mtx	lock;
	int		domain;
	int		cnt;
	vm_page_t	pages[PKS_MAG_CAP];
};

static struct pks_domain_pool pks_dom_pools[MAXMEMDOM];
static struct mtx pks_grow_mtx;
static eventhandler_tag pks_lowmem_tag;
static volatile u_long pks_total_blocks;
static u_long pks_max_blocks;
static bool pks_pool_initialized;

DPCPU_DEFINE_STATIC(struct pks_cpu_mag, pks_cpu_mags);

static __inline struct pcache_pks_block *
pks_page_to_block(vm_page_t m)
{
	u_long bidx;

	if (m == NULL || pcache_pks_block_map == NULL)
		return (NULL);
	bidx = atop(VM_PAGE_TO_PHYS(m)) >> PKS_BLOCK_ORDER;
	if (bidx >= pcache_pks_block_map_len)
		return (NULL);
	return (pcache_pks_block_map[bidx]);
}

static vm_page_t
pks_block_pop_page_locked(struct pks_domain_pool *dp,
    struct pcache_pks_block *blk)
{
	vm_page_t m;
	int w, bit, idx;
	bool was_empty;

	MPASS(blk->free_cnt > 0);
	was_empty = (blk->free_cnt == PKS_BLOCK_PAGES);

	idx = -1;
	for (w = 0; w < PKS_BLOCK_PAGES / 64; w++) {
		if (blk->bitmap[w] != 0) {
			bit = ffsll(blk->bitmap[w]) - 1;
			blk->bitmap[w] &= ~(1ULL << bit);
			idx = w * 64 + bit;
			break;
		}
	}
	KASSERT(idx >= 0 && idx < PKS_BLOCK_PAGES,
	    ("pks_block_pop: empty bitmap on block %p", blk));

	blk->free_cnt--;
	if (was_empty) {
		TAILQ_REMOVE(&dp->empty_blks, blk, link);
		dp->nempty--;
		if (blk->free_cnt == 0) {
			TAILQ_INSERT_TAIL(&dp->full_blks, blk, link);
			dp->nfull++;
		} else {
			TAILQ_INSERT_TAIL(&dp->partial_blks, blk, link);
			dp->npartial++;
		}
	} else if (blk->free_cnt == 0) {
		TAILQ_REMOVE(&dp->partial_blks, blk, link);
		dp->npartial--;
		TAILQ_INSERT_TAIL(&dp->full_blks, blk, link);
		dp->nfull++;
	}

	m = &blk->head[idx];
	return (m);
}

static void
pks_block_push_page_locked(struct pks_domain_pool *dp, vm_page_t m)
{
	struct pcache_pks_block *blk;
	int idx;
	bool was_full;

	blk = pks_page_to_block(m);
	KASSERT(blk != NULL, ("pks_block_push: page %p not in pool", m));
	KASSERT(blk->domain == vm_pagequeue_domain(m)->vmd_domain,
	    ("pks_block_push: domain mismatch on %p", m));

	/* Contents may have been dirtied; never report PG_ZERO on reuse. */
	m->flags &= ~PG_ZERO;

	idx = atop(VM_PAGE_TO_PHYS(m) - blk->pa);
	KASSERT(idx >= 0 && idx < PKS_BLOCK_PAGES,
	    ("pks_block_push: bad offset %d", idx));
	KASSERT((blk->bitmap[idx / 64] & (1ULL << (idx % 64))) == 0,
	    ("pks_block_push: double free on page %p", m));

	was_full = (blk->free_cnt == 0);
	blk->bitmap[idx / 64] |= (1ULL << (idx % 64));
	blk->free_cnt++;

	if (was_full) {
		TAILQ_REMOVE(&dp->full_blks, blk, link);
		dp->nfull--;
		TAILQ_INSERT_TAIL(&dp->partial_blks, blk, link);
		dp->npartial++;
	} else if (blk->free_cnt == PKS_BLOCK_PAGES) {
		TAILQ_REMOVE(&dp->partial_blks, blk, link);
		dp->npartial--;
		TAILQ_INSERT_TAIL(&dp->empty_blks, blk, link);
		dp->nempty++;
	}
}

static void
pks_release_block(struct pcache_pks_block *blk)
{
	struct vm_domain *vmd;
	vm_offset_t va;
	u_long bidx;
	int i;

	bidx = atop(blk->pa) >> PKS_BLOCK_ORDER;
	atomic_store_rel_ptr((volatile uintptr_t *)&pcache_pks_block_map[bidx],
	    0);
	atomic_thread_fence_seq_cst();

	pcache_pks_alias_unmap_block(blk->pa);
	(void)pmap_dmap_set_pkey_noflush(blk->pa, PKS_KEY_DEFAULT);
	va = PHYS_TO_DMAP(blk->pa);
	pmap_pks_flush_leaves(&va, 1);

	for (i = 0; i < PKS_BLOCK_PAGES; i++) {
		vm_page_t m = &blk->head[i];

		vm_page_dequeue(m);
		m->object = NULL;
		m->a.flags = 0;
		m->a.queue = PQ_NONE;
		m->flags &= ~(PG_ZERO | PG_NODUMP | PG_PCPU_CACHE);
		m->oflags = 0;
		m->busy_lock = VPB_FREED;
		m->ref_count = 0;
		m->dirty = 0;
		m->valid = 0;
	}

	vmd = VM_DOMAIN(blk->domain);
	vm_domain_free_lock(vmd);
	vm_phys_free_contig(blk->head, VM_FREEPOOL_DIRECT, PKS_BLOCK_PAGES);
	vm_domain_free_unlock(vmd);
	vm_domain_freecnt_inc(vmd, PKS_BLOCK_PAGES);

	atomic_add_long(&pks_total_blocks, -1);
	counter_u64_add(pcache_pks_cnt_pool_blocks_free, 1);
	free(blk, M_TEMP);
}

static struct pcache_pks_block *
pks_alloc_block(int domain, bool allow_reclaim)
{
	struct pcache_pks_block *blk;
	struct pks_domain_pool *dp;
	struct vm_domain *vmd;
	vm_offset_t va;
	vm_page_t head;
	vm_paddr_t pa;
	u_long bidx, cur_blocks, max_blocks;
	int alloc_req, error, i;

	if (!pks_pool_initialized)
		return (NULL);

	max_blocks = (pcache_pks_max_mb > 0) ?
	    ((vm_size_t)pcache_pks_max_mb << 20) / PKS_BLOCK_SIZE :
	    pks_max_blocks;
	if (max_blocks == 0)
		max_blocks = 1;

	cur_blocks = atomic_load_long(&pks_total_blocks);
	if (cur_blocks >= max_blocks)
		return (NULL);

	blk = malloc(sizeof(*blk), M_TEMP, M_NOWAIT | M_ZERO);
	if (blk == NULL)
		return (NULL);

	alloc_req = VM_ALLOC_NORMAL | VM_ALLOC_NOWAIT;
	if (!allow_reclaim)
		alloc_req |= VM_ALLOC_NORECLAIM;

	head = vm_page_alloc_noobj_contig_domain(domain, alloc_req,
	    PKS_BLOCK_PAGES, 0, dmaplimit, PKS_BLOCK_SIZE, 0,
	    VM_MEMATTR_DEFAULT);
	if (head == NULL) {
		free(blk, M_TEMP);
		return (NULL);
	}

	pa = VM_PAGE_TO_PHYS(head);
	bidx = atop(pa) >> PKS_BLOCK_ORDER;
	if ((pa & (PKS_BLOCK_SIZE - 1)) != 0 || bidx >= pcache_pks_block_map_len) {
		vmd = VM_DOMAIN(domain);
		for (i = 0; i < PKS_BLOCK_PAGES; i++) {
			head[i].busy_lock = VPB_FREED;
			head[i].oflags = 0;
			head[i].flags &= ~PG_NODUMP;
		}
		vm_domain_free_lock(vmd);
		vm_phys_free_contig(head, VM_FREEPOOL_DIRECT, PKS_BLOCK_PAGES);
		vm_domain_free_unlock(vmd);
		vm_domain_freecnt_inc(vmd, PKS_BLOCK_PAGES);
		free(blk, M_TEMP);
		return (NULL);
	}

	for (i = 0; i < PKS_BLOCK_PAGES; i++) {
		head[i].object = NULL;
		head[i].oflags = 0;
		head[i].busy_lock = VPB_FREED;
		head[i].ref_count = 0;
		head[i].dirty = 0;
		head[i].valid = 0;
		head[i].flags &= ~(PG_NODUMP | PG_PCPU_CACHE);
	}

	blk->head = head;
	blk->pa = pa;
	blk->domain = domain;
	blk->free_cnt = PKS_BLOCK_PAGES;
	for (i = 0; i < PKS_BLOCK_PAGES / 64; i++)
		blk->bitmap[i] = ~0ULL;

	error = pmap_dmap_set_pkey_noflush(pa, PKS_KEY_PAGE_CACHE);
	if (error == 0)
		error = pcache_pks_alias_map_block(pa);
	va = PHYS_TO_DMAP(pa);
	pmap_pks_flush_leaves(&va, 1);

	if (error != 0) {
		(void)pmap_dmap_set_pkey_noflush(pa, PKS_KEY_DEFAULT);
		pmap_pks_flush_leaves(&va, 1);
		vmd = VM_DOMAIN(domain);
		vm_domain_free_lock(vmd);
		vm_phys_free_contig(head, VM_FREEPOOL_DIRECT, PKS_BLOCK_PAGES);
		vm_domain_free_unlock(vmd);
		vm_domain_freecnt_inc(vmd, PKS_BLOCK_PAGES);
		free(blk, M_TEMP);
		return (NULL);
	}

	dp = &pks_dom_pools[domain];
	mtx_lock(&dp->lock);
	atomic_store_rel_ptr((volatile uintptr_t *)&pcache_pks_block_map[bidx],
	    (uintptr_t)blk);
	TAILQ_INSERT_TAIL(&dp->empty_blks, blk, link);
	dp->nempty++;
	mtx_unlock(&dp->lock);

	atomic_add_long(&pks_total_blocks, 1);
	counter_u64_add(pcache_pks_cnt_pool_blocks_alloc, 1);
	return (blk);
}

static vm_page_t
pks_alloc_from_domain_pool(int domain, bool allow_grow)
{
	struct pks_domain_pool *dp;
	struct pcache_pks_block *blk;
	vm_page_t m;

	dp = &pks_dom_pools[domain];
	mtx_lock(&dp->lock);
	blk = TAILQ_FIRST(&dp->partial_blks);
	if (blk == NULL)
		blk = TAILQ_FIRST(&dp->empty_blks);
	if (blk != NULL) {
		m = pks_block_pop_page_locked(dp, blk);
		mtx_unlock(&dp->lock);
		return (m);
	}
	mtx_unlock(&dp->lock);

	if (!allow_grow)
		return (NULL);

	mtx_lock(&pks_grow_mtx);
	mtx_lock(&dp->lock);
	blk = TAILQ_FIRST(&dp->partial_blks);
	if (blk == NULL)
		blk = TAILQ_FIRST(&dp->empty_blks);
	if (blk != NULL) {
		m = pks_block_pop_page_locked(dp, blk);
		mtx_unlock(&dp->lock);
		mtx_unlock(&pks_grow_mtx);
		return (m);
	}
	mtx_unlock(&dp->lock);

	blk = pks_alloc_block(domain, false);
	if (blk == NULL) {
		mtx_unlock(&pks_grow_mtx);
		return (NULL);
	}

	mtx_lock(&dp->lock);
	if (blk->free_cnt > 0)
		m = pks_block_pop_page_locked(dp, blk);
	else
		m = NULL;
	mtx_unlock(&dp->lock);
	mtx_unlock(&pks_grow_mtx);
	return (m);
}

static void
pks_drain_mag(struct pks_cpu_mag *mag)
{
	struct pks_domain_pool *dp;
	vm_page_t batch[PKS_MAG_CAP];
	int cnt, dom, i;

	mtx_lock(&mag->lock);
	cnt = mag->cnt;
	if (cnt == 0) {
		mtx_unlock(&mag->lock);
		return;
	}
	for (i = 0; i < cnt; i++) {
		batch[i] = mag->pages[i];
		mag->pages[i] = NULL;
	}
	mag->cnt = 0;
	mtx_unlock(&mag->lock);

	for (i = 0; i < cnt; i++) {
		dom = vm_pagequeue_domain(batch[i])->vmd_domain;
		dp = &pks_dom_pools[dom];
		mtx_lock(&dp->lock);
		pks_block_push_page_locked(dp, batch[i]);
		mtx_unlock(&dp->lock);
	}
}

static void
pks_shrink_empty_blocks(int target_empty)
{
	struct pks_domain_pool *dp;
	struct pcache_pks_block *blk;
	int cpu, dom;

	CPU_FOREACH(cpu)
		pks_drain_mag(DPCPU_ID_PTR(cpu, pks_cpu_mags));

	for (dom = 0; dom < vm_ndomains; dom++) {
		dp = &pks_dom_pools[dom];
		for (;;) {
			mtx_lock(&dp->lock);
			if (dp->nempty <= target_empty) {
				mtx_unlock(&dp->lock);
				break;
			}
			blk = TAILQ_FIRST(&dp->empty_blks);
			if (blk == NULL) {
				mtx_unlock(&dp->lock);
				break;
			}
			TAILQ_REMOVE(&dp->empty_blks, blk, link);
			dp->nempty--;
			mtx_unlock(&dp->lock);
			pks_release_block(blk);
		}
	}
}

static void
pks_lowmem_handler(void *arg __unused, int flags __unused)
{
	if (!pks_pool_initialized)
		return;
	counter_u64_add(pcache_pks_cnt_pool_shrinks, 1);
	pks_shrink_empty_blocks(0);
}

vm_page_t
pcache_pks_alloc_page(vm_object_t obj __unused, vm_pindex_t pindex __unused,
    int domain, int req __unused)
{
	struct pks_cpu_mag *mag;
	struct pks_domain_pool *dp;
	struct pcache_pks_block *blk;
	vm_page_t m;
	int cpu, i;

	if (!pks_pool_initialized || !pcache_pks_is_enabled())
		return (NULL);

	cpu = curcpu;
	mag = DPCPU_ID_PTR(cpu, pks_cpu_mags);
	mtx_lock(&mag->lock);
	if (mag->cnt > 0 && mag->domain == domain) {
		m = mag->pages[--mag->cnt];
		mag->pages[mag->cnt] = NULL;
		mtx_unlock(&mag->lock);
		counter_u64_add(pcache_pks_cnt_pool_allocs, 1);
		return (m);
	}
	mtx_unlock(&mag->lock);

	/* Refill magazine batch from domain pool if possible. */
	dp = &pks_dom_pools[domain];
	mtx_lock(&dp->lock);
	blk = TAILQ_FIRST(&dp->partial_blks);
	if (blk == NULL)
		blk = TAILQ_FIRST(&dp->empty_blks);
	if (blk != NULL) {
		vm_page_t refill[PKS_MAG_BATCH];
		int got = 0;

		while (got < PKS_MAG_BATCH) {
			blk = TAILQ_FIRST(&dp->partial_blks);
			if (blk == NULL)
				blk = TAILQ_FIRST(&dp->empty_blks);
			if (blk == NULL)
				break;
			refill[got++] = pks_block_pop_page_locked(dp, blk);
		}
		mtx_unlock(&dp->lock);

		if (got > 1) {
			mtx_lock(&mag->lock);
			if (mag->cnt == 0) {
				mag->domain = domain;
				for (i = 1; i < got; i++)
					mag->pages[mag->cnt++] = refill[i];
				got = 1;
			}
			mtx_unlock(&mag->lock);
			for (i = 1; i < got; i++) {
				mtx_lock(&dp->lock);
				pks_block_push_page_locked(dp, refill[i]);
				mtx_unlock(&dp->lock);
			}
		}
		counter_u64_add(pcache_pks_cnt_pool_allocs, 1);
		return (refill[0]);
	}
	mtx_unlock(&dp->lock);

	m = pks_alloc_from_domain_pool(domain, true);
	if (m != NULL)
		counter_u64_add(pcache_pks_cnt_pool_allocs, 1);
	return (m);
}

void
pcache_pks_free_page(vm_page_t m)
{
	struct pks_cpu_mag *mag;
	struct pks_domain_pool *dp;
	struct pcache_pks_block *blk;
	vm_page_t spill[PKS_MAG_BATCH];
	int cpu, dom, i, nspill;
	int wm;

	if (m == NULL)
		return;

	m->flags &= ~PG_ZERO;
	dom = vm_pagequeue_domain(m)->vmd_domain;
	cpu = curcpu;
	mag = DPCPU_ID_PTR(cpu, pks_cpu_mags);
	nspill = 0;

	mtx_lock(&mag->lock);
	if (mag->cnt == 0)
		mag->domain = dom;
	if (mag->domain == dom && mag->cnt < PKS_MAG_CAP) {
		mag->pages[mag->cnt++] = m;
		mtx_unlock(&mag->lock);
		counter_u64_add(pcache_pks_cnt_pool_frees, 1);
		return;
	}
	if (mag->domain == dom && mag->cnt == PKS_MAG_CAP) {
		for (i = 0; i < PKS_MAG_BATCH; i++) {
			spill[i] = mag->pages[--mag->cnt];
			mag->pages[mag->cnt] = NULL;
		}
		nspill = PKS_MAG_BATCH;
		mag->pages[mag->cnt++] = m;
		m = NULL;
	}
	mtx_unlock(&mag->lock);

	dp = &pks_dom_pools[dom];
	mtx_lock(&dp->lock);
	for (i = 0; i < nspill; i++)
		pks_block_push_page_locked(dp, spill[i]);
	if (m != NULL)
		pks_block_push_page_locked(dp, m);
	wm = pcache_pks_reclaim_watermark;
	blk = NULL;
	if (wm >= 0 && dp->nempty > wm) {
		blk = TAILQ_FIRST(&dp->empty_blks);
		if (blk != NULL) {
			TAILQ_REMOVE(&dp->empty_blks, blk, link);
			dp->nempty--;
		}
	}
	mtx_unlock(&dp->lock);

	if (blk != NULL)
		pks_release_block(blk);

	counter_u64_add(pcache_pks_cnt_pool_frees, 1);
}

bool
pcache_pks_grow_for_fault(vm_object_t obj)
{
	struct pcache_pks_block *blk;
	int dom;

	if (!pks_pool_initialized || !pcache_pks_object(obj))
		return (false);

	dom = PCPU_GET(domain);
	if (dom < 0 || dom >= vm_ndomains)
		dom = 0;

	mtx_lock(&pks_grow_mtx);
	blk = pks_alloc_block(dom, true);
	if (blk == NULL) {
		for (dom = 0; dom < vm_ndomains; dom++) {
			blk = pks_alloc_block(dom, true);
			if (blk != NULL)
				break;
		}
	}
	mtx_unlock(&pks_grow_mtx);
	return (blk != NULL);
}

int
pcache_pks_pool_init(void)
{
	struct pks_cpu_mag *mag;
	vm_paddr_t max_pa;
	int cpu, dom;

	max_pa = ptoa(Maxmem);
	if (dmaplimit != 0 && max_pa > dmaplimit)
		max_pa = dmaplimit;
	pcache_pks_block_map_len = howmany(max_pa, PKS_BLOCK_SIZE) + 1;
	pcache_pks_block_map = malloc(sizeof(struct pcache_pks_block *) *
	    pcache_pks_block_map_len, M_TEMP, M_WAITOK | M_ZERO);

	pks_max_blocks = ulmax((physmem / 4) >> PKS_BLOCK_ORDER, 4UL);
	mtx_init(&pks_grow_mtx, "pks_grow", NULL, MTX_DEF);

	for (dom = 0; dom < vm_ndomains; dom++) {
		mtx_init(&pks_dom_pools[dom].lock, "pks_dom", NULL, MTX_DEF);
		TAILQ_INIT(&pks_dom_pools[dom].full_blks);
		TAILQ_INIT(&pks_dom_pools[dom].partial_blks);
		TAILQ_INIT(&pks_dom_pools[dom].empty_blks);
		pks_dom_pools[dom].nfull = 0;
		pks_dom_pools[dom].npartial = 0;
		pks_dom_pools[dom].nempty = 0;
	}

	CPU_FOREACH(cpu) {
		mag = DPCPU_ID_PTR(cpu, pks_cpu_mags);
		mtx_init(&mag->lock, "pks_mag", NULL, MTX_DEF);
		mag->domain = 0;
		mag->cnt = 0;
	}

	pks_lowmem_tag = EVENTHANDLER_REGISTER(vm_lowmem, pks_lowmem_handler,
	    NULL, EVENTHANDLER_PRI_ANY);
	pks_pool_initialized = true;
	return (0);
}

void
pcache_pks_pool_exit(void)
{
	int dom;

	if (!pks_pool_initialized)
		return;

	pks_pool_initialized = false;
	if (pks_lowmem_tag != NULL) {
		EVENTHANDLER_DEREGISTER(vm_lowmem, pks_lowmem_tag);
		pks_lowmem_tag = NULL;
	}
	pks_shrink_empty_blocks(0);

	for (dom = 0; dom < vm_ndomains; dom++)
		mtx_destroy(&pks_dom_pools[dom].lock);
	mtx_destroy(&pks_grow_mtx);

	free(pcache_pks_block_map, M_TEMP);
	pcache_pks_block_map = NULL;
	pcache_pks_block_map_len = 0;
}

void
pcache_pks_pool_debug_dump(struct sbuf *sb)
{
	struct pks_domain_pool *dp;
	int dom;

	sbuf_printf(sb, "pool_blocks=%lu max_blocks=%lu\n",
	    atomic_load_long(&pks_total_blocks),
	    pcache_pks_max_mb > 0 ?
	    ((vm_size_t)pcache_pks_max_mb << 20) / PKS_BLOCK_SIZE :
	    pks_max_blocks);

	for (dom = 0; dom < vm_ndomains; dom++) {
		dp = &pks_dom_pools[dom];
		mtx_lock(&dp->lock);
		sbuf_printf(sb, "dom%d: full=%d partial=%d empty=%d\n",
		    dom, dp->nfull, dp->npartial, dp->nempty);
		mtx_unlock(&dp->lock);
	}
}

void
pcache_pks_pool_blocks_dump(struct sbuf *sb)
{
	struct pks_domain_pool *dp;
	struct pcache_pks_block *blk;
	int dom;

	for (dom = 0; dom < vm_ndomains; dom++) {
		dp = &pks_dom_pools[dom];
		mtx_lock(&dp->lock);
		TAILQ_FOREACH(blk, &dp->full_blks, link)
			sbuf_printf(sb, "dom%d full pa=%#lx free=%d/%d\n",
			    dom, (u_long)blk->pa, blk->free_cnt,
			    PKS_BLOCK_PAGES);
		TAILQ_FOREACH(blk, &dp->partial_blks, link)
			sbuf_printf(sb, "dom%d part pa=%#lx free=%d/%d\n",
			    dom, (u_long)blk->pa, blk->free_cnt,
			    PKS_BLOCK_PAGES);
		TAILQ_FOREACH(blk, &dp->empty_blks, link)
			sbuf_printf(sb, "dom%d empty pa=%#lx free=%d/%d\n",
			    dom, (u_long)blk->pa, blk->free_cnt,
			    PKS_BLOCK_PAGES);
		mtx_unlock(&dp->lock);
	}
}
