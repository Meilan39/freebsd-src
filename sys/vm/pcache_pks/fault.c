/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * PKS key fault callback, self-contained x86-64 decoder, and violation policy
 * for protected page-cache pages.
 */

#include <sys/cdefs.h>
#include "opt_kdb.h"
#include "opt_pcache_pks.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/counter.h>
#ifdef KDB
#include <sys/kdb.h>
#endif
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/signalvar.h>
#include <sys/syslog.h>

#include <machine/frame.h>
#include <machine/pcb.h>
#include <machine/pks.h>
#include <machine/pmap.h>
#include <machine/psl.h>

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/pmap.h>
#include <vm/pcache_pks.h>
#include <vm/pcache_pks/internal.h>

#define	PKS_MAX_INSN_LEN	15

struct pks_insn_info {
	uint8_t	len;
	bool	rep;
	bool	is_stos;
	bool	is_movs;
	int	op_bytes;
};

static int
pks_fetch_insn_bytes(vm_offset_t rip, uint8_t *buf, size_t max_len)
{
	size_t off, chunk;

	off = 0;
	while (off < max_len) {
		chunk = PAGE_SIZE - ((rip + off) & PAGE_MASK);
		if (chunk > max_len - off)
			chunk = max_len - off;
		if (pcache_pks_probe_read((const void *)(rip + off),
		    buf + off, chunk) != 0)
			break;
		off += chunk;
	}
	return ((int)off);
}

static bool
pks_is_legacy_prefix(uint8_t b)
{
	switch (b) {
	case 0x26:
	case 0x2e:
	case 0x36:
	case 0x3e:
	case 0x64:
	case 0x65:
	case 0x66:
	case 0x67:
	case 0xf0:
	case 0xf2:
	case 0xf3:
		return (true);
	default:
		return (false);
	}
}

static bool
pks_decode_modrm_len(const uint8_t *buf, int avail, int *pos, uint8_t addr_size)
{
	uint8_t modrm, mod, rm, sib, base;
	int p;

	p = *pos;
	if (p >= avail)
		return (false);
	modrm = buf[p++];
	mod = (modrm >> 6) & 3;
	rm = modrm & 7;

	if (mod == 3) {
		*pos = p;
		return (true);
	}

	if (addr_size == 4 && mod != 3) {
		/* Ignore 16-bit addressing; kernel always uses 32/64-bit */
	}
	if (rm == 4) {
		if (p >= avail)
			return (false);
		sib = buf[p++];
		base = sib & 7;
		if (mod == 0 && base == 5)
			p += 4;
	} else if (mod == 0 && rm == 5) {
		p += 4;
	}

	if (mod == 1)
		p += 1;
	else if (mod == 2)
		p += 4;

	if (p > avail)
		return (false);
	*pos = p;
	return (true);
}

/*
 * Lightweight x86-64 length decoder for kernel store/string instructions so
 * stray PKS write faults can safely skip the illegal memory write without
 * hanging on a zero-advance instruction retry.
 */
static bool
pks_decode_insn(vm_offset_t rip, struct pks_insn_info *info)
{
	uint8_t buf[PKS_MAX_INSN_LEN];
	int avail, p, imm_bytes, op_bytes;
	uint8_t rex, op, op2, reg;
	bool has_66, has_f3, is_0f, is_0f38, is_0f3a, need_modrm;

	memset(info, 0, sizeof(*info));
	avail = pks_fetch_insn_bytes(rip, buf, sizeof(buf));
	if (avail <= 0)
		return (false);

	p = 0;
	rex = 0;
	has_66 = false;
	has_f3 = false;
	while (p < avail && pks_is_legacy_prefix(buf[p])) {
		if (buf[p] == 0x66)
			has_66 = true;
		else if (buf[p] == 0xf3 || buf[p] == 0xf2)
			has_f3 = true;
		p++;
	}
	if (p < avail && (buf[p] & 0xf0) == 0x40)
		rex = buf[p++];

	if (p >= avail)
		return (false);

	op_bytes = (rex & 0x08) != 0 ? 8 : (has_66 ? 2 : 4);
	info->rep = has_f3;

	/* VEX / EVEX prefixes */
	if (buf[p] == 0xc5 && p + 2 < avail) {
		p += 2;
		op = buf[p++];
		if (!pks_decode_modrm_len(buf, avail, &p, 8))
			return (false);
		info->len = p;
		return (true);
	}
	if (buf[p] == 0xc4 && p + 3 < avail) {
		uint8_t map = buf[p + 1] & 0x1f;
		p += 3;
		if (p >= avail)
			return (false);
		op = buf[p++];
		if (!pks_decode_modrm_len(buf, avail, &p, 8))
			return (false);
		if (map == 3)
			p += 1;
		if (p > avail || p > PKS_MAX_INSN_LEN)
			return (false);
		info->len = p;
		return (true);
	}
	if (buf[p] == 0x62 && p + 4 < avail) {
		uint8_t map = buf[p + 1] & 0x07;
		p += 4;
		if (p >= avail)
			return (false);
		op = buf[p++];
		if (!pks_decode_modrm_len(buf, avail, &p, 8))
			return (false);
		if (map == 3)
			p += 1;
		if (p > avail || p > PKS_MAX_INSN_LEN)
			return (false);
		info->len = p;
		return (true);
	}

	is_0f = false;
	is_0f38 = false;
	is_0f3a = false;
	op = buf[p++];
	if (op == 0x0f) {
		is_0f = true;
		if (p >= avail)
			return (false);
		op2 = buf[p++];
		if (op2 == 0x38) {
			is_0f38 = true;
			if (p >= avail)
				return (false);
			op = buf[p++];
		} else if (op2 == 0x3a) {
			is_0f3a = true;
			if (p >= avail)
				return (false);
			op = buf[p++];
		} else {
			op = op2;
		}
	}

	imm_bytes = 0;
	need_modrm = false;

	if (is_0f38) {
		need_modrm = true;
	} else if (is_0f3a) {
		need_modrm = true;
		imm_bytes = 1;
	} else if (is_0f) {
		need_modrm = true;
		if (op == 0xba || op == 0xc4 || op == 0xc5 || op == 0xc6)
			imm_bytes = 1;
	} else {
		switch (op) {
		case 0xa4: /* movsb */
			info->is_movs = true;
			info->op_bytes = 1;
			break;
		case 0xa5: /* movsw/d/q */
			info->is_movs = true;
			info->op_bytes = op_bytes;
			break;
		case 0xaa: /* stosb */
			info->is_stos = true;
			info->op_bytes = 1;
			break;
		case 0xab: /* stosw/d/q */
			info->is_stos = true;
			info->op_bytes = op_bytes;
			break;
		case 0xa2: /* mov moffs8, al */
		case 0xa3: /* mov moffs, rax */
			imm_bytes = 8;
			break;
		case 0xc6: /* mov r/m8, imm8 */
			need_modrm = true;
			imm_bytes = 1;
			break;
		case 0xc7: /* mov r/m, imm32 */
			need_modrm = true;
			imm_bytes = (op_bytes == 2) ? 2 : 4;
			break;
		case 0x80:
		case 0x82:
		case 0x83:
		case 0xc0:
		case 0xc1:
			need_modrm = true;
			imm_bytes = 1;
			break;
		case 0x81:
			need_modrm = true;
			imm_bytes = (op_bytes == 2) ? 2 : 4;
			break;
		case 0xf6: /* group 3 byte (test imm8 at /0,/1) */
			if (p >= avail)
				return (false);
			reg = (buf[p] >> 3) & 7;
			need_modrm = true;
			if (reg <= 1)
				imm_bytes = 1;
			break;
		case 0xf7: /* group 3 word/dword/qword */
			if (p >= avail)
				return (false);
			reg = (buf[p] >> 3) & 7;
			need_modrm = true;
			if (reg <= 1)
				imm_bytes = (op_bytes == 2) ? 2 : 4;
			break;
		default:
			need_modrm = true;
			break;
		}
	}

	if (need_modrm && !pks_decode_modrm_len(buf, avail, &p, 8))
		return (false);

	p += imm_bytes;
	if (p <= 0 || p > avail || p > PKS_MAX_INSN_LEN)
		return (false);

	info->len = p;
	return (true);
}

static void
pks_advance_faulting_store(struct trapframe *frame, const struct pks_insn_info *info)
{
	register_t df_step;

	df_step = ((frame->tf_rflags & PSL_D) != 0) ?
	    -(register_t)info->op_bytes : (register_t)info->op_bytes;

	if (info->is_stos) {
		if (info->rep) {
			if (frame->tf_rcx != 0) {
				frame->tf_rdi +=
				    df_step * (register_t)frame->tf_rcx;
				frame->tf_rcx = 0;
			}
		} else {
			frame->tf_rdi += df_step;
		}
	} else if (info->is_movs) {
		if (info->rep) {
			if (frame->tf_rcx != 0) {
				frame->tf_rsi +=
				    df_step * (register_t)frame->tf_rcx;
				frame->tf_rdi +=
				    df_step * (register_t)frame->tf_rcx;
				frame->tf_rcx = 0;
			}
		} else {
			frame->tf_rsi += df_step;
			frame->tf_rdi += df_step;
		}
	}
	frame->tf_rip += info->len;
}

bool
pcache_pks_fault_callback(struct trapframe *frame, vm_offset_t address,
    bool write)
{
	struct pks_insn_info info;
	struct thread *td;
	struct proc *p;
	vm_paddr_t pa;
	vm_page_t m;
	int pkey;
	bool writable;

	counter_u64_add(pcache_pks_cnt_faults, 1);
	if (write)
		counter_u64_add(pcache_pks_cnt_fault_writes, 1);
	else
		counter_u64_add(pcache_pks_cnt_fault_reads, 1);

	td = curthread;
	p = td->td_proc;

	pa = 0;
	pkey = -1;
	writable = false;
	if (pmap_pks_lookup_leaf(address, &pa, &pkey, &writable)) {
		m = PHYS_TO_VM_PAGE(pa);
		if (pcache_pks_page(m) && vm_page_xbusied(m)) {
			vm_page_aflag_set(m, PGA_PKS_FILL_ERR);
			counter_u64_add(pcache_pks_cnt_fault_fill_aborts, 1);
		}
	}

	printf("pcache_pks: unauthorized %s fault at %#lx (pa=%#lx pkey=%d "
	    "rip=%#lx err=%#lx pkrs=%#x pid=%d comm=%s)\n",
	    write ? "write" : "read", (u_long)address, (u_long)pa, pkey,
	    (u_long)frame->tf_rip, (u_long)frame->tf_err, frame->tf_pkrs,
	    p != NULL ? p->p_pid : -1, p != NULL ? p->p_comm : "<none>");
#ifdef PCACHE_PKS_DEBUG
	if (curpcb != NULL)
		printf("pcache_pks: scope_depth=%u last_site=%s last_ip=%#lx\n",
		    curpcb->pcb_pks_scope_depth,
		    pcache_pks_site_name(curpcb->pcb_pks_last_site),
		    (u_long)curpcb->pcb_pks_last_ip);
#endif
#ifdef KDB
	kdb_backtrace();
#endif

	if (pcache_pks_fault_action == PKS_ACTION_PANIC) {
		panic("pcache_pks: unauthorized %s at va=%#lx rip=%#lx",
		    write ? "write" : "read", (u_long)address,
		    (u_long)frame->tf_rip);
	}

	if (!write)
		return (false);

	if (pcache_pks_fault_action == PKS_ACTION_KILL &&
	    p != NULL && p != &proc0 && (p->p_flag & P_KPROC) == 0 &&
	    td->td_critnest == 0 && (frame->tf_rflags & PSL_I) != 0 &&
	    !PROC_LOCKED(p)) {
		PROC_LOCK(p);
		kern_psignal(p, SIGKILL);
		PROC_UNLOCK(p);
		counter_u64_add(pcache_pks_cnt_fault_kills, 1);
	}

	if (!pks_decode_insn(frame->tf_rip, &info))
		return (false);

	pks_advance_faulting_store(frame, &info);
	return (true);
}
