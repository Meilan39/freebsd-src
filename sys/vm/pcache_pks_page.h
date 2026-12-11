/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Page-level helpers for PKS page-cache protection.
 */

#ifndef _VM_PCACHE_PKS_PAGE_H_
#define	_VM_PCACHE_PKS_PAGE_H_

#ifdef _KERNEL
#include "opt_pcache_pks.h"
#endif

#include <sys/types.h>
#include <vm/vm.h>
#include <vm/vm_page.h>

#define	PKS_BLOCK_ORDER		9
#define	PKS_BLOCK_PAGES		(1 << PKS_BLOCK_ORDER)
#define	PKS_BLOCK_SIZE		((vm_size_t)PKS_BLOCK_PAGES << PAGE_SHIFT)

#ifdef PCACHE_PKS

struct pcache_pks_block;

extern struct pcache_pks_block ** __read_frequently pcache_pks_block_map;
extern u_long __read_frequently pcache_pks_block_map_len;
extern vm_offset_t __read_frequently pcache_pks_alias_delta;
extern vm_offset_t __read_frequently pcache_pks_dmap_low;
extern vm_offset_t __read_frequently pcache_pks_dmap_high;

static __inline bool
pcache_pks_page(vm_page_t m)
{
	struct pcache_pks_block * const *map;
	u_long bidx;

	if (m == NULL)
		return (false);
	map = pcache_pks_block_map;
	if (__predict_false(map == NULL))
		return (false);
	bidx = atop(VM_PAGE_TO_PHYS(m)) >> PKS_BLOCK_ORDER;
	return (bidx < pcache_pks_block_map_len && map[bidx] != NULL);
}

static __inline void *
pcache_pks_waddr(vm_page_t m, void *addr)
{
	vm_offset_t va;

	if (!pcache_pks_page(m))
		return (addr);
	va = (vm_offset_t)addr;
	if (va >= pcache_pks_dmap_low && va < pcache_pks_dmap_high)
		return ((void *)(va + pcache_pks_alias_delta));
	return (addr);
}

#else /* !PCACHE_PKS */

static __inline bool
pcache_pks_page(vm_page_t m __unused)
{
	return (false);
}

static __inline void *
pcache_pks_waddr(vm_page_t m __unused, void *addr)
{
	return (addr);
}

#endif /* PCACHE_PKS */

#endif /* !_VM_PCACHE_PKS_PAGE_H_ */
