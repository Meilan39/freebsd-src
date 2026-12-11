/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Write-alias (WAL) DMAP offset state and page-zeroing helpers for PKS.
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>

#include <machine/pmap.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

struct pcache_pks_block ** __read_frequently pcache_pks_block_map = NULL;
u_long __read_frequently pcache_pks_block_map_len = 0;
vm_offset_t __read_frequently pcache_pks_alias_delta = 0;
vm_offset_t __read_frequently pcache_pks_dmap_low = 0;
vm_offset_t __read_frequently pcache_pks_dmap_high = 0;

int
pcache_pks_alias_init(void)
{
	if (kva_layout.wal_high <= kva_layout.wal_low ||
	    kva_layout.dmap_high <= kva_layout.dmap_low)
		return (EINVAL);

	if ((kva_layout.wal_high - kva_layout.wal_low) !=
	    (kva_layout.dmap_high - kva_layout.dmap_low))
		return (EINVAL);

	pcache_pks_dmap_low = kva_layout.dmap_low;
	pcache_pks_dmap_high = kva_layout.dmap_high;
	pcache_pks_alias_delta = kva_layout.wal_low - kva_layout.dmap_low;
	return (0);
}

void
pcache_pks_alias_exit(void)
{
	pcache_pks_alias_delta = 0;
	pcache_pks_dmap_low = 0;
	pcache_pks_dmap_high = 0;
}

int
pcache_pks_alias_map_block(vm_paddr_t pa)
{
	return (pmap_pks_alias_map(pa));
}

void
pcache_pks_alias_unmap_block(vm_paddr_t pa)
{
	pmap_pks_alias_unmap(pa);
}

void
pcache_pks_zero_page_area(vm_page_t m, int off, int size)
{
	struct pcache_pks_scope s;

	pcache_pks_scope_begin_page(&s, m, PKS_SITE_ZERO);
	pmap_zero_page_area(m, off, size);
	pcache_pks_scope_end(&s);
}
