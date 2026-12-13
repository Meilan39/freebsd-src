/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Scoped PKRS write-alias grant and clamp tracking for PKS page-cache pages.
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/counter.h>
#include <sys/pcpu.h>

#include <machine/pks.h>

#include <vm/vm.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

static __inline void
pcache_pks_scope_enter(struct pcache_pks_scope *s, enum pcache_pks_site site,
    vm_offset_t ip)
{
	if (!pcache_pks_is_enabled()) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_READ_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}

	s->site = site;
	s->clamped = false;
	s->active = true;
	s->prev_prot = pks_update_protection(PKS_KEY_PAGE_CACHE_W,
	    PKEY_READ_WRITE);
	if ((u_int)site < PKS_SITE_MAX)
		counter_u64_add(pcache_pks_cnt_sites[site], 1);
	pcache_pks_debug_scope_push(site, ip);
}

void
pcache_pks_scope_begin_vnode(struct pcache_pks_scope *s, struct vnode *vp,
    enum pcache_pks_site site)
{
	if (!pcache_pks_vnode(vp)) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_READ_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}
	pcache_pks_scope_enter(s, site,
	    (vm_offset_t)__builtin_return_address(0));
}

void
pcache_pks_scope_begin_object(struct pcache_pks_scope *s, vm_object_t obj,
    enum pcache_pks_site site)
{
	if (!pcache_pks_object(obj)) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_READ_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}
	pcache_pks_scope_enter(s, site,
	    (vm_offset_t)__builtin_return_address(0));
}

void
pcache_pks_scope_begin_page(struct pcache_pks_scope *s, vm_page_t m,
    enum pcache_pks_site site)
{
	if (!pcache_pks_page(m)) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_READ_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}
	pcache_pks_scope_enter(s, site,
	    (vm_offset_t)__builtin_return_address(0));
}

void
pcache_pks_scope_begin_fill(struct pcache_pks_scope *s, vm_object_t obj,
    enum pcache_pks_site site)
{
	if (!pcache_pks_object(obj)) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_READ_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}
	pcache_pks_scope_enter(s, site,
	    (vm_offset_t)__builtin_return_address(0));
}

void
pcache_pks_scope_begin_pages(struct pcache_pks_scope *s, vm_page_t *ma,
    int npages, enum pcache_pks_site site)
{
	int i;

	if (ma != NULL && npages > 0) {
		for (i = 0; i < npages; i++) {
			if (pcache_pks_page(ma[i])) {
				pcache_pks_scope_enter(s, site,
				    (vm_offset_t)__builtin_return_address(0));
				return;
			}
		}
	}
	s->site = PKS_SITE_NONE;
	s->prev_prot = PKEY_READ_WRITE;
	s->active = false;
	s->clamped = false;
}

void
pcache_pks_scope_begin_any(struct pcache_pks_scope *s, enum pcache_pks_site site)
{
	pcache_pks_scope_enter(s, site,
	    (vm_offset_t)__builtin_return_address(0));
}

void
pcache_pks_scope_clamp(struct pcache_pks_scope *s)
{
	if (!pcache_pks_is_enabled()) {
		s->site = PKS_SITE_NONE;
		s->prev_prot = PKEY_DISABLE_WRITE;
		s->active = false;
		s->clamped = false;
		return;
	}

	s->site = PKS_SITE_CLAMP;
	s->clamped = true;
	s->active = true;
	s->prev_prot = pks_update_protection(PKS_KEY_PAGE_CACHE_W,
	    PKEY_DISABLE_WRITE);
}

void
pcache_pks_scope_end(struct pcache_pks_scope *s)
{
	if (!s->active)
		return;

	if (!s->clamped)
		pcache_pks_debug_scope_pop();
	(void)pks_update_protection(PKS_KEY_PAGE_CACHE_W, s->prev_prot);
	s->active = false;
	s->clamped = false;
}
