/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Internal declarations for sys/vm/pcache_pks.
 */

#ifndef _VM_PCACHE_PKS_INTERNAL_H_
#define	_VM_PCACHE_PKS_INTERNAL_H_

#include <sys/param.h>
#include <sys/counter.h>
#include <sys/queue.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/pcache_pks.h>

enum pcache_pks_fault_action {
	PKS_ACTION_WARN = 0,
	PKS_ACTION_KILL = 1,
	PKS_ACTION_PANIC = 2,
};

struct pcache_pks_block {
	TAILQ_ENTRY(pcache_pks_block) link;
	vm_page_t		head;
	vm_paddr_t		pa;
	int			domain;
	int			free_cnt;
	uint64_t		bitmap[PKS_BLOCK_PAGES / 64];
};

SYSCTL_DECL(_vm_pcache_pks);

extern int pcache_pks_enabled_cfg;
extern int pcache_pks_max_mb;
extern int pcache_pks_reclaim_watermark;
extern int pcache_pks_fault_action;
extern bool __read_frequently pcache_pks_ready;

extern counter_u64_t pcache_pks_cnt_faults;
extern counter_u64_t pcache_pks_cnt_fault_reads;
extern counter_u64_t pcache_pks_cnt_fault_writes;
extern counter_u64_t pcache_pks_cnt_fault_fill_aborts;
extern counter_u64_t pcache_pks_cnt_fault_kills;
extern counter_u64_t pcache_pks_cnt_pool_allocs;
extern counter_u64_t pcache_pks_cnt_pool_frees;
extern counter_u64_t pcache_pks_cnt_pool_blocks_alloc;
extern counter_u64_t pcache_pks_cnt_pool_blocks_free;
extern counter_u64_t pcache_pks_cnt_pool_shrinks;
extern counter_u64_t pcache_pks_cnt_sites[PKS_SITE_MAX];

int	pcache_pks_alias_init(void);
void	pcache_pks_alias_exit(void);
int	pcache_pks_alias_map_block(vm_paddr_t pa);
void	pcache_pks_alias_unmap_block(vm_paddr_t pa);

int	pcache_pks_pool_init(void);
void	pcache_pks_pool_exit(void);
void	pcache_pks_pool_debug_dump(struct sbuf *sb);
void	pcache_pks_pool_blocks_dump(struct sbuf *sb);

#ifdef PCACHE_PKS_DEBUG
void	pcache_pks_debug_init(void);
void	pcache_pks_debug_scope_push(enum pcache_pks_site site, vm_offset_t ip);
void	pcache_pks_debug_scope_pop(void);
#else
static __inline void pcache_pks_debug_init(void) {}
static __inline void pcache_pks_debug_scope_push(
    enum pcache_pks_site site __unused, vm_offset_t ip __unused) {}
static __inline void pcache_pks_debug_scope_pop(void) {}
#endif

const char *pcache_pks_site_name(enum pcache_pks_site site);

#endif /* !_VM_PCACHE_PKS_INTERNAL_H_ */
