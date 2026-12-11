/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Supervisor Protection Keys (PKS) key allocation and initial IA32_PKRS value.
 */

#ifndef _MACHINE_PKS_KEYS_H_
#define	_MACHINE_PKS_KEYS_H_

#define	PKS_NUM_PKEYS		16
#define	PKS_ALL_AD		0x55555555U

#define	PKEY_READ_WRITE		0x0U
#define	PKEY_DISABLE_ACCESS	0x1U
#define	PKEY_DISABLE_WRITE	0x2U
#define	PKEY_ACCESS_MASK	(PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE)

#define	PKR_AD_BIT		0x1U
#define	PKR_WD_BIT		0x2U
#define	PKR_BITS_PER_PKEY	2

#define	PKR_PKEY_SHIFT(pkey)	((pkey) * PKR_BITS_PER_PKEY)
#define	PKR_RW_MASK(pkey)	(0U << PKR_PKEY_SHIFT(pkey))
#define	PKR_AD_MASK(pkey)	(PKR_AD_BIT << PKR_PKEY_SHIFT(pkey))
#define	PKR_WD_MASK(pkey)	(PKR_WD_BIT << PKR_PKEY_SHIFT(pkey))

/*
 * Static key assignments.
 *
 * Key 0 (PKS_KEY_DEFAULT) is RW in every context so untagged kernel pages
 * remain accessible.  Both page-cache keys start WD; PKS_KEY_PAGE_CACHE
 * stays WD in all contexts at all times, while PKS_KEY_PAGE_CACHE_W is
 * opened only inside conditioned write scopes.
 */
#define	PKS_KEY_DEFAULT		0
#define	PKS_KEY_PAGE_CACHE	1
#define	PKS_KEY_PAGE_CACHE_W	2
#define	PKS_KEY_MAX		3

#define	PKS_ALL_AD_MASK		(~((1U << (PKS_KEY_MAX * PKR_BITS_PER_PKEY)) - 1U))

#define	PKS_INIT_VALUE							\
	((PKS_ALL_AD & PKS_ALL_AD_MASK) |				\
	 PKR_RW_MASK(PKS_KEY_DEFAULT) |					\
	 PKR_WD_MASK(PKS_KEY_PAGE_CACHE) |				\
	 PKR_WD_MASK(PKS_KEY_PAGE_CACHE_W))

/*
 * Sentinel written to PCPU(pkrs) while MSR_IA32_PKRS is in flight.
 * Key 0 is always 00 in hardware, so ~0U never matches a real PKRS value.
 */
#define	PKS_CACHE_INVALID	(~0U)

#endif /* !_MACHINE_PKS_KEYS_H_ */
