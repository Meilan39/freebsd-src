/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Core initialization, tunables, sysctls, and counters for PKS page-cache
 * protection.
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/counter.h>
#include <sys/kernel.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>

#include <machine/pks.h>
#include <machine/pmap.h>

#include <vm/vm.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

SYSCTL_NODE(_vm, OID_AUTO, pcache_pks, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "PKS page-cache protection");
static SYSCTL_NODE(_vm_pcache_pks, OID_AUTO, stats,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "PKS page-cache protection statistics");

int pcache_pks_enabled_cfg = 1;
SYSCTL_INT(_vm_pcache_pks, OID_AUTO, enabled, CTLFLAG_RDTUN,
    &pcache_pks_enabled_cfg, 0, "Enable PKS page-cache protection at boot");

int pcache_pks_fault_action = PKS_ACTION_KILL;
SYSCTL_INT(_vm_pcache_pks, OID_AUTO, fault_action, CTLFLAG_RWTUN,
    &pcache_pks_fault_action, 0,
    "Stray write fault action: 0=warn, 1=kill user process, 2=panic");

bool __read_frequently pcache_pks_ready = false;

counter_u64_t pcache_pks_cnt_faults;
counter_u64_t pcache_pks_cnt_fault_reads;
counter_u64_t pcache_pks_cnt_fault_writes;
counter_u64_t pcache_pks_cnt_fault_fill_aborts;
counter_u64_t pcache_pks_cnt_fault_kills;
counter_u64_t pcache_pks_cnt_sites[PKS_SITE_MAX];

SYSCTL_COUNTER_U64(_vm_pcache_pks_stats, OID_AUTO, faults, CTLFLAG_RD,
    &pcache_pks_cnt_faults, "Total PKS key faults handled");
SYSCTL_COUNTER_U64(_vm_pcache_pks_stats, OID_AUTO, fault_reads, CTLFLAG_RD,
    &pcache_pks_cnt_fault_reads, "Unexpected PKS read faults");
SYSCTL_COUNTER_U64(_vm_pcache_pks_stats, OID_AUTO, fault_writes, CTLFLAG_RD,
    &pcache_pks_cnt_fault_writes, "PKS write faults fixed up");
SYSCTL_COUNTER_U64(_vm_pcache_pks_stats, OID_AUTO, fault_fill_aborts, CTLFLAG_RD,
    &pcache_pks_cnt_fault_fill_aborts, "Write faults aborted during bio fill");
SYSCTL_COUNTER_U64(_vm_pcache_pks_stats, OID_AUTO, fault_kills, CTLFLAG_RD,
    &pcache_pks_cnt_fault_kills, "Processes signaled due to stray PKS writes");

static const char *const site_names[PKS_SITE_MAX] = {
	[PKS_SITE_NONE]			= "none",
	[PKS_SITE_BUFFERED_WRITE]	= "buffered_write",
	[PKS_SITE_FILL]			= "fill",
	[PKS_SITE_ZERO]			= "zero",
	[PKS_SITE_TRUNCATE]		= "truncate",
	[PKS_SITE_ORPHAN]		= "orphan",
	[PKS_SITE_SENDFILE]		= "sendfile",
	[PKS_SITE_PAGER]		= "pager",
	[PKS_SITE_MD]			= "md",
	[PKS_SITE_DIRECT_IO]		= "direct_io",
	[PKS_SITE_CLAMP]		= "clamp",
};

const char *
pcache_pks_site_name(enum pcache_pks_site site)
{
	if ((u_int)site >= PKS_SITE_MAX || site_names[site] == NULL)
		return ("unknown");
	return (site_names[site]);
}

bool
pcache_pks_is_enabled(void)
{
	return (__predict_true(pcache_pks_ready) && pks_available() &&
	    pcache_pks_enabled_cfg != 0);
}

bool
pcache_pks_vnode(struct vnode *vp)
{
	return (vp != NULL && vp->v_mount != NULL &&
	    (vp->v_mount->mnt_kern_flag & MNTK_PKS_PAGECACHE) != 0);
}

vm_page_t
pcache_pks_alloc_page(vm_object_t obj __unused, vm_pindex_t pindex __unused,
    int domain __unused, int req __unused)
{
	return (NULL);
}

void
pcache_pks_free_page(vm_page_t m __unused)
{
}

bool
pcache_pks_grow_for_fault(vm_object_t obj __unused)
{
	return (false);
}

static void
pcache_pks_init(void *dummy __unused)
{
	int error, i;

	pcache_pks_cnt_faults = counter_u64_alloc(M_WAITOK);
	pcache_pks_cnt_fault_reads = counter_u64_alloc(M_WAITOK);
	pcache_pks_cnt_fault_writes = counter_u64_alloc(M_WAITOK);
	pcache_pks_cnt_fault_fill_aborts = counter_u64_alloc(M_WAITOK);
	pcache_pks_cnt_fault_kills = counter_u64_alloc(M_WAITOK);
	for (i = 0; i < PKS_SITE_MAX; i++)
		pcache_pks_cnt_sites[i] = counter_u64_alloc(M_WAITOK);

	if (!pks_available() || pcache_pks_enabled_cfg == 0) {
		if (bootverbose)
			printf("pcache_pks: disabled (hw=%d, tunable=%d)\n",
			    pks_available(), pcache_pks_enabled_cfg);
		return;
	}

	pmap_pks_alias_init();
	error = pcache_pks_alias_init();
	if (error != 0) {
		printf("pcache_pks: alias init failed (%d)\n", error);
		pmap_pks_alias_exit();
		return;
	}

	atomic_store_rel_8((volatile uint8_t *)&pcache_pks_ready, 1);
	pcache_pks_debug_init();
	printf("pcache_pks: enabled (WAL delta=%#lx)\n",
	    (u_long)pcache_pks_alias_delta);
}
SYSINIT(pcache_pks, SI_SUB_SMP + 1, SI_ORDER_ANY, pcache_pks_init, NULL);
