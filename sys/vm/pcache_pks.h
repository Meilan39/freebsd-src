/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Public kernel interface for PKS page-cache protection.
 */

#ifndef _VM_PCACHE_PKS_H_
#define	_VM_PCACHE_PKS_H_

#ifdef _KERNEL
#include "opt_pcache_pks.h"
#endif

#include <sys/types.h>
#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/pcache_pks_page.h>

struct vnode;

#ifdef PCACHE_PKS

bool	pcache_pks_is_enabled(void);
bool	pcache_pks_vnode(struct vnode *vp);

static __inline bool
pcache_pks_object(vm_object_t obj)
{
	return (obj != NULL && (obj->flags & OBJ_PKS_PROTECTED) != 0);
}

static __inline bool
pcache_pks_object_pindex(vm_object_t obj, vm_pindex_t pindex)
{
	return (pcache_pks_object(obj) && (off_t)IDX_TO_OFF(pindex) >= 0);
}

#else /* !PCACHE_PKS */

static __inline bool
pcache_pks_is_enabled(void)
{
	return (false);
}

static __inline bool
pcache_pks_vnode(struct vnode *vp __unused)
{
	return (false);
}

static __inline bool
pcache_pks_object(vm_object_t obj __unused)
{
	return (false);
}

static __inline bool
pcache_pks_object_pindex(vm_object_t obj __unused, vm_pindex_t pindex __unused)
{
	return (false);
}

#endif /* PCACHE_PKS */

#endif /* !_VM_PCACHE_PKS_H_ */
