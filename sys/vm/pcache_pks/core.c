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

bool __read_frequently pcache_pks_ready = false;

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

static void
pcache_pks_init(void *dummy __unused)
{
	int error;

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
	printf("pcache_pks: enabled (WAL delta=%#lx)\n",
	    (u_long)pcache_pks_alias_delta);
}
SYSINIT(pcache_pks, SI_SUB_SMP + 1, SI_ORDER_ANY, pcache_pks_init, NULL);
