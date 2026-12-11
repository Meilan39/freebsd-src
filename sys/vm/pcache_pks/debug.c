/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Debug tracking, audit helpers, and sbuf sysctls for PKS page-cache
 * protection (compiled when options PCACHE_PKS_DEBUG is enabled).
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>

#include <machine/pcb.h>
#include <machine/pks.h>
#include <machine/pmap.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

static SYSCTL_NODE(_vm_pcache_pks, OID_AUTO, debug,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "PKS page-cache protection debug");

void
pcache_pks_debug_scope_push(enum pcache_pks_site site, vm_offset_t ip)
{
	struct pcb *pcb;

	pcb = curpcb;
	if (pcb == NULL)
		return;
	if (pcb->pcb_pks_scope_depth == 0) {
		pcb->pcb_pks_last_site = (uint8_t)site;
		pcb->pcb_pks_last_ip = ip;
	}
	pcb->pcb_pks_scope_depth++;
}

void
pcache_pks_debug_scope_pop(void)
{
	struct pcb *pcb;

	pcb = curpcb;
	if (pcb == NULL)
		return;
	KASSERT(pcb->pcb_pks_scope_depth > 0,
	    ("pcache_pks: scope pop underflow (last_site=%s ip=%#lx)",
	    pcache_pks_site_name(pcb->pcb_pks_last_site),
	    (u_long)pcb->pcb_pks_last_ip));
	pcb->pcb_pks_scope_depth--;
}

void
pcache_pks_check_user_return(void)
{
	struct pcb *pcb;
	uint8_t prev;

	if (!pcache_pks_is_enabled())
		return;

	pcb = curpcb;
	if (pcb == NULL)
		return;

	if (__predict_false(pcb->pcb_pks_scope_depth != 0 ||
	    pcb->pcb_pkrs != PKS_INIT_VALUE)) {
		printf("pcache_pks: BUG thread %d (%s) returning to user with "
		    "scope_depth=%u pkrs=%#x (last_site=%s last_ip=%#lx)\n",
		    curthread->td_tid,
		    curproc != NULL ? curproc->p_comm : "<none>",
		    pcb->pcb_pks_scope_depth, pcb->pcb_pkrs,
		    pcache_pks_site_name(pcb->pcb_pks_last_site),
		    (u_long)pcb->pcb_pks_last_ip);
		pcb->pcb_pks_scope_depth = 0;
		prev = pks_update_protection(PKS_KEY_PAGE_CACHE_W,
		    PKEY_DISABLE_WRITE);
		(void)prev;
	}
}

void
pcache_pks_audit_range(vm_offset_t start, size_t len, const char *tag)
{
	vm_offset_t va, end;
	vm_paddr_t pa;
	int pkey;
	bool writable;

	if (!pcache_pks_is_enabled())
		return;

	end = start + len;
	for (va = trunc_page(start); va < end; va += PAGE_SIZE) {
		if (!pmap_pks_lookup_leaf(va, &pa, &pkey, &writable)) {
			printf("pcache_pks_audit(%s): unmapped va=%#lx\n",
			    tag, (u_long)va);
			continue;
		}
		if (pkey != PKS_KEY_PAGE_CACHE && pkey != PKS_KEY_PAGE_CACHE_W) {
			printf("pcache_pks_audit(%s): unexpected pkey=%d at "
			    "va=%#lx pa=%#lx rw=%d\n",
			    tag, pkey, (u_long)va, (u_long)pa, writable);
		}
	}
}

static int
pcache_pks_sysctl_debug_status(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sb;
	int error;

	sbuf_new_for_sysctl(&sb, NULL, 512, req);
	sbuf_printf(&sb, "ready=%d hw_pks=%d enabled_cfg=%d fault_action=%d\n",
	    pcache_pks_ready, pks_available(), pcache_pks_enabled_cfg,
	    pcache_pks_fault_action);
	sbuf_printf(&sb, "dmap=[%#lx, %#lx) delta=%#lx block_map_len=%lu\n",
	    (u_long)pcache_pks_dmap_low, (u_long)pcache_pks_dmap_high,
	    (u_long)pcache_pks_alias_delta, pcache_pks_block_map_len);
	pcache_pks_pool_debug_dump(&sb);
	error = sbuf_finish(&sb);
	sbuf_delete(&sb);
	return (error);
}
SYSCTL_PROC(_vm_pcache_pks_debug, OID_AUTO, status,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    pcache_pks_sysctl_debug_status, "A",
    "Dump PKS page-cache runtime and pool status");

static int
pcache_pks_sysctl_debug_blocks(SYSCTL_HANDLER_ARGS)
{
	struct sbuf sb;
	int error;

	sbuf_new_for_sysctl(&sb, NULL, 2048, req);
	pcache_pks_pool_blocks_dump(&sb);
	error = sbuf_finish(&sb);
	sbuf_delete(&sb);
	return (error);
}
SYSCTL_PROC(_vm_pcache_pks_debug, OID_AUTO, blocks,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    pcache_pks_sysctl_debug_blocks, "A",
    "Dump PKS page-cache 2 MiB pool block allocation list");

void
pcache_pks_debug_init(void)
{
}
