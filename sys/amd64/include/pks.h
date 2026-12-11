/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Supervisor Protection Keys (PKS) kernel interface for amd64.
 */

#ifndef _MACHINE_PKS_H_
#define	_MACHINE_PKS_H_

#ifdef _KERNEL
#include "opt_pcache_pks.h"
#endif

#include <sys/types.h>
#include <machine/pks_keys.h>

struct trapframe;

typedef bool (*pks_key_callback)(struct trapframe *frame, vm_offset_t address,
    bool write);

#ifdef PCACHE_PKS

extern bool pks_enabled;

static __inline bool
pks_available(void)
{
	return (__predict_true(pks_enabled));
}

void	pks_setup(void);
uint32_t pkey_update_pkval(uint32_t pkval, uint8_t pkey, uint32_t accessbits);
uint8_t	pks_update_protection(uint8_t pkey, uint8_t protection);
void	pks_update_exception(struct trapframe *frame, uint8_t pkey,
	    uint8_t protection);
bool	pks_handle_key_fault(struct trapframe *frame, vm_offset_t address);
void	pks_show_regs(struct trapframe *frame);

static __inline void
pks_set_readwrite(uint8_t pkey)
{
	(void)pks_update_protection(pkey, PKEY_READ_WRITE);
}

static __inline void
pks_set_noaccess(uint8_t pkey)
{
	(void)pks_update_protection(pkey, PKEY_DISABLE_ACCESS);
}

int	pcache_pks_probe_read(const void *src, void *dst, size_t len);
extern const char pcache_pks_probe_read_load[];
extern const char pcache_pks_probe_read_fault[];

#else /* !PCACHE_PKS */

static __inline bool
pks_available(void)
{
	return (false);
}

static __inline void
pks_setup(void)
{
}

static __inline uint8_t
pks_update_protection(uint8_t pkey __unused, uint8_t protection __unused)
{
	return (PKEY_READ_WRITE);
}

static __inline void
pks_update_exception(struct trapframe *frame __unused, uint8_t pkey __unused,
    uint8_t protection __unused)
{
}

static __inline void
pks_set_readwrite(uint8_t pkey __unused)
{
}

static __inline void
pks_set_noaccess(uint8_t pkey __unused)
{
}

static __inline bool
pks_handle_key_fault(struct trapframe *frame __unused,
    vm_offset_t address __unused)
{
	return (false);
}

static __inline void
pks_show_regs(struct trapframe *frame __unused)
{
}

#endif /* PCACHE_PKS */

#endif /* !_MACHINE_PKS_H_ */
