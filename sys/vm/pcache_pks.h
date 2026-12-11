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

struct trapframe;
struct vnode;

enum pcache_pks_site {
	PKS_SITE_NONE = 0,
	PKS_SITE_BUFFERED_WRITE,
	PKS_SITE_FILL,
	PKS_SITE_ZERO,
	PKS_SITE_TRUNCATE,
	PKS_SITE_ORPHAN,
	PKS_SITE_SENDFILE,
	PKS_SITE_PAGER,
	PKS_SITE_MD,
	PKS_SITE_DIRECT_IO,
	PKS_SITE_CLAMP,
	PKS_SITE_MAX
};

struct pcache_pks_scope {
	enum pcache_pks_site	site;
	uint8_t			prev_prot;
	bool			active;
	bool			clamped;
};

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

static __inline bool
pcache_pks_fill_failed(vm_page_t m)
{
	return (m != NULL && (m->a.flags & PGA_PKS_FILL_ERR) != 0);
}

static __inline void
pcache_pks_clear_fill_failed(vm_page_t m)
{
	if (m != NULL && (m->a.flags & PGA_PKS_FILL_ERR) != 0)
		vm_page_aflag_clear(m, PGA_PKS_FILL_ERR);
}

bool	pcache_pks_fault_callback(struct trapframe *frame, vm_offset_t address,
	    bool write);

void	pcache_pks_scope_begin_vnode(struct pcache_pks_scope *s, struct vnode *vp,
	    enum pcache_pks_site site);
void	pcache_pks_scope_begin_object(struct pcache_pks_scope *s,
	    vm_object_t obj, enum pcache_pks_site site);
void	pcache_pks_scope_begin_page(struct pcache_pks_scope *s, vm_page_t m,
	    enum pcache_pks_site site);
void	pcache_pks_scope_begin_fill(struct pcache_pks_scope *s, vm_object_t obj,
	    enum pcache_pks_site site);
void	pcache_pks_scope_begin_pages(struct pcache_pks_scope *s, vm_page_t *ma,
	    int npages, enum pcache_pks_site site);
void	pcache_pks_scope_begin_any(struct pcache_pks_scope *s,
	    enum pcache_pks_site site);
void	pcache_pks_scope_clamp(struct pcache_pks_scope *s);
void	pcache_pks_scope_end(struct pcache_pks_scope *s);

void	pcache_pks_zero_page_area(vm_page_t m, int off, int size);

vm_page_t pcache_pks_alloc_page(vm_object_t obj, vm_pindex_t pindex, int domain,
	    int req);
void	pcache_pks_free_page(vm_page_t m);
bool	pcache_pks_grow_for_fault(vm_object_t obj);

#if defined(PCACHE_PKS) && defined(PCACHE_PKS_DEBUG)
void	pcache_pks_check_user_return(void);
void	pcache_pks_audit_range(vm_offset_t start, size_t len, const char *tag);
#else
static __inline void
pcache_pks_check_user_return(void)
{
}

static __inline void
pcache_pks_audit_range(vm_offset_t start __unused, size_t len __unused,
    const char *tag __unused)
{
}
#endif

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

static __inline bool
pcache_pks_fill_failed(vm_page_t m __unused)
{
	return (false);
}

static __inline void
pcache_pks_clear_fill_failed(vm_page_t m __unused)
{
}

static __inline bool
pcache_pks_fault_callback(struct trapframe *frame __unused,
    vm_offset_t address __unused, bool write __unused)
{
	return (false);
}

static __inline void
pcache_pks_scope_begin_vnode(struct pcache_pks_scope *s, struct vnode *vp __unused,
    enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_begin_object(struct pcache_pks_scope *s, vm_object_t obj __unused,
    enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_begin_page(struct pcache_pks_scope *s, vm_page_t m __unused,
    enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_begin_fill(struct pcache_pks_scope *s, vm_object_t obj __unused,
    enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_begin_pages(struct pcache_pks_scope *s, vm_page_t *ma __unused,
    int npages __unused, enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_begin_any(struct pcache_pks_scope *s,
    enum pcache_pks_site site __unused)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_clamp(struct pcache_pks_scope *s)
{
	s->active = false;
	s->clamped = false;
}

static __inline void
pcache_pks_scope_end(struct pcache_pks_scope *s __unused)
{
}

static __inline void
pcache_pks_zero_page_area(vm_page_t m, int off, int size)
{
	pmap_zero_page_area(m, off, size);
}

static __inline vm_page_t
pcache_pks_alloc_page(vm_object_t obj __unused, vm_pindex_t pindex __unused,
    int domain __unused, int req __unused)
{
	return (NULL);
}

static __inline void
pcache_pks_free_page(vm_page_t m __unused)
{
}

static __inline bool
pcache_pks_grow_for_fault(vm_object_t obj __unused)
{
	return (false);
}

static __inline void
pcache_pks_check_user_return(void)
{
}

static __inline void
pcache_pks_audit_range(vm_offset_t start __unused, size_t len __unused,
    const char *tag __unused)
{
}

#endif /* PCACHE_PKS */

#endif /* !_VM_PCACHE_PKS_H_ */
