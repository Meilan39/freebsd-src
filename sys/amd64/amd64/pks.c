/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Supervisor Protection Keys (PKS) MSR, context, and fault-callback support.
 */

#include <sys/cdefs.h>
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/pcpu.h>
#include <sys/proc.h>

#include <machine/cpufunc.h>
#include <machine/frame.h>
#include <machine/md_var.h>
#include <machine/pcb.h>
#include <machine/pks.h>
#include <machine/pmap.h>
#include <machine/specialreg.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/pcache_pks.h>

bool __read_frequently pks_enabled = false;

static const pks_key_callback pks_key_callbacks[PKS_KEY_MAX] = {
	[PKS_KEY_DEFAULT]	= NULL,
	[PKS_KEY_PAGE_CACHE]	= pcache_pks_fault_callback,
	[PKS_KEY_PAGE_CACHE_W]	= pcache_pks_fault_callback,
};

uint32_t
pkey_update_pkval(uint32_t pkval, uint8_t pkey, uint32_t accessbits)
{
	int shift;

	shift = PKR_PKEY_SHIFT(pkey);
	if (__predict_false((accessbits & ~PKEY_ACCESS_MASK) != 0))
		accessbits &= PKEY_ACCESS_MASK;

	pkval &= ~(PKEY_ACCESS_MASK << shift);
	return (pkval | (accessbits << shift));
}

/*
 * Write MSR_IA32_PKRS on the current CPU using a per-CPU cache.
 *
 * Must be called with preemption disabled (critical section or interrupts
 * disabled).  PCPU(pkrs) is set to PKS_CACHE_INVALID across the WRMSR so an
 * NMI or interrupt arriving mid-update always observes a mismatch and programs
 * PKS_INIT_VALUE into hardware.
 */
static __inline void
pks_write_pkrs(uint32_t new_pkrs)
{
	uint32_t cur;

	cur = PCPU_GET(pkrs);
	if (cur != new_pkrs) {
		PCPU_SET(pkrs, PKS_CACHE_INVALID);
		__compiler_membar();
		wrmsr(MSR_IA32_PKRS, new_pkrs);
		__compiler_membar();
		PCPU_SET(pkrs, new_pkrs);
	}
}

/*
 * Initialize PKS on the current CPU during BSP boot, AP bringup, or S3 resume.
 * Called from initializecpu() before load_cr4() enables CR4_PKS.
 */
void
pks_setup(void)
{
	if (IS_BSP() && cold) {
		if ((cpu_stdext_feature2 & CPUID_STDEXT2_PKS) != 0)
			pks_enabled = true;
	}

	if (!pks_enabled)
		return;

	if (cold) {
		PCPU_SET(pkrs, PKS_CACHE_INVALID);
		__compiler_membar();
		wrmsr(MSR_IA32_PKRS, PKS_INIT_VALUE);
		__compiler_membar();
		PCPU_SET(pkrs, PKS_INIT_VALUE);
	} else {
		uint32_t pkrs;

		/*
		 * On S3 resume, hardware resets IA32_PKRS to 0 while PCPU(pkrs)
		 * may retain its pre-suspend value; invalidate before writing.
		 */
		pkrs = (curpcb != NULL) ? curpcb->pcb_pkrs : PKS_INIT_VALUE;
		PCPU_SET(pkrs, PKS_CACHE_INVALID);
		pks_write_pkrs(pkrs);
	}
}

static uint8_t
__pks_update_protection(uint8_t pkey, uint8_t protection)
{
	struct pcb *pcb;
	uint32_t old;

	pcb = curpcb;
	old = pcb->pcb_pkrs;
	pcb->pcb_pkrs = pkey_update_pkval(old, pkey, protection);

	critical_enter();
	pks_write_pkrs(pcb->pcb_pkrs);
	critical_exit();

	return ((old >> PKR_PKEY_SHIFT(pkey)) & PKEY_ACCESS_MASK);
}

/*
 * Update @pkey's two permission bits for the current thread and return the
 * previous permission bits so callers can nest updates.
 */
uint8_t
pks_update_protection(uint8_t pkey, uint8_t protection)
{
	if (!pks_enabled)
		return (PKEY_READ_WRITE);

	if (__predict_false(pkey >= PKS_KEY_MAX)) {
		printf("pks_update_protection: invalid pkey %u\n", pkey);
		return (PKEY_READ_WRITE);
	}

	return (__pks_update_protection(pkey, protection));
}

void
pks_update_exception(struct trapframe *frame, uint8_t pkey, uint8_t protection)
{
	if (!pks_enabled || pkey >= PKS_KEY_MAX)
		return;

	(void)__pks_update_protection(pkey, protection);
	frame->tf_pkrs = pkey_update_pkval(frame->tf_pkrs, pkey, protection);
}

bool
pks_handle_key_fault(struct trapframe *frame, vm_offset_t address)
{
	int pkey;
	bool write;

	if (!pks_enabled)
		return (false);

	if (!pmap_pks_lookup_leaf(address, NULL, &pkey, NULL))
		return (false);

	if (pkey < 0 || pkey >= PKS_KEY_MAX || pks_key_callbacks[pkey] == NULL)
		return (false);

	write = (frame->tf_err & PGEX_W) != 0;
	return (pks_key_callbacks[pkey](frame, address, write));
}

void
pks_show_regs(struct trapframe *frame)
{
	if (!pks_enabled)
		return;

	printf("PKRS			= 0x%08x (curpcb 0x%08x)\n",
	    frame->tf_pkrs, curpcb != NULL ? curpcb->pcb_pkrs : 0);
}
