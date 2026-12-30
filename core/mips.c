// SPDX-License-Identifier: GPL-2.0
/*
 * mips: keep the temporaries of a system call.
 *
 * Linux's syscall entry (handle_sys) saves only some registers in the
 * frame: not $1 (at), $10-$15 (a6/a7, t0-t3 in n32/n64) and $24 (t8),
 * which a Linux program does not expect to survive a system call.  The exit
 * path taken when the call was traced reloads all of them from the
 * frame, so they come back with whatever was there before.  The BSD
 * kernels keep every register but v0, v1 and a3, and their libraries
 * count on it: NetBSD's n32 stubs keep the caller's gp in t3 across the
 * syscall instruction, OpenBSD's __tfork_thread its argument in t1;
 * Plan 9's calls take their number in R1 and return their result there.
 *
 * So the core puts a few instructions in front of handle_sys, in the
 * kernel's exception handler table, that store those registers in the
 * frame handle_sys is about to fill: then they are in pt_regs for the
 * tracepoints like the others, and the exit path restores them.  The
 * table and kernelsp[] (the kernel stack tops, which give the frame)
 * are not exported, so their addresses are read back from the
 * kernel's own code: the general exception vector at ebase + 0x180
 * loads the handler from the table, and handle_sys starts by loading
 * kernelsp[cpu].  The instructions run with EXL set, so they and the
 * data they touch must be in unmapped memory: kmalloc()ed, not the
 * module's (a TLB miss there could not be handled).
 *
 * Without it (an unexpected kernel), programs that count on their
 * temporaries crash; the rest works.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sizes.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/rcupdate.h>
#include <asm/cacheflush.h>
#include <asm/setup.h>
#include <asm/mipsregs.h>
#include <asm/ptrace.h>

#include <abiemu/abiemu.h>
#include "core.h"

#define R_K0	26
#define R_K1	27
#define R_SP	29

#define OP(i)	((i) >> 26)
#define RS(i)	(((i) >> 21) & 31)
#define RT(i)	(((i) >> 16) & 31)
#define RD(i)	(((i) >> 11) & 31)
#define SA(i)	(((i) >> 6) & 31)
#define FN(i)	((i) & 63)
#define IMM(i)	((s16)((i) & 0xffff))

/* k0/k1 as the decoder sees them: unknown, c, or c + an index */
struct mreg {
	enum { M_UNK, M_CONST, M_IDX } k;
	unsigned long c;
};

/*
 * Run the instructions that compute an address in k0/k1; stop at the
 * first load ("ld rt, off(base)") from base = c + index, which gives
 * c + off.  Returns its position, or -1.  *first is the position of
 * the first instruction of that computation (an mfc0 or dmfc0 of the
 * index into k0 or k1, coprocessor register @not_rd excluded).
 */
static int abi_mips_decode(const u32 *code, int n, int not_rd,
			   unsigned long *addr, int *first)
{
	struct mreg r[32] = { };
	int i;

	*first = -1;
	for (i = 0; i < n; i++) {
		u32 in = code[i];
		struct mreg *t = &r[RT(in)], *s = &r[RS(in)], *d = &r[RD(in)];

		switch (OP(in)) {
		case 0x10:		/* cop0: mfc0/dmfc0 rt, rd */
			if ((RS(in) == 0 || RS(in) == 1) &&
			    (RT(in) == R_K0 || RT(in) == R_K1)) {
				t->k = RD(in) == not_rd ? M_UNK : M_IDX;
				if (t->k == M_IDX)
					*first = i;
			}
			continue;
		case 0x0f:		/* lui */
			t->k = M_CONST;
			t->c = (long)(s32)((u32)(in & 0xffff) << 16);
			continue;
		case 0x0d:		/* ori */
			if (s->k == M_CONST) {
				*t = *s;
				t->c |= in & 0xffff;
			} else {
				t->k = M_UNK;
			}
			continue;
		case 0x0c:		/* andi: of the index, still an index */
			t->k = s->k == M_IDX ? M_IDX : M_UNK;
			continue;
		case 0x09:		/* addiu */
		case 0x19:		/* daddiu */
			if (s->k == M_UNK) {
				t->k = M_UNK;
			} else {
				*t = *s;
				t->c += IMM(in);
			}
			continue;
		case 0x37:		/* ld */
		case 0x23:		/* lw */
			if (s->k == M_IDX && (RT(in) == R_K0 ||
					      RT(in) == R_K1 ||
					      RT(in) == R_SP)) {
				*addr = s->c + IMM(in);
				return i;
			}
			t->k = M_UNK;
			continue;
		case 0x00:		/* special */
			break;
		default:
			if (OP(in) >= 0x01 && OP(in) <= 0x07)
				continue;	/* branches: both ways the same */
			t->k = M_UNK;
			continue;
		}
		switch (FN(in)) {
		case 0x00: case 0x38: case 0x3c:	/* sll, dsll, dsll32 */
			if (r[RT(in)].k == M_CONST) {
				d->k = M_CONST;
				d->c = r[RT(in)].c <<
				       (SA(in) + (FN(in) == 0x3c ? 32 : 0));
			} else {
				d->k = r[RT(in)].k == M_IDX ? M_IDX : M_UNK;
			}
			break;
		case 0x02: case 0x3a: case 0x3e:	/* srl, dsrl, dsrl32 */
		case 0x03: case 0x3b: case 0x3f:	/* sra, dsra, dsra32 */
			d->k = r[RT(in)].k == M_IDX ? M_IDX : M_UNK;
			break;
		case 0x21: case 0x2d: {			/* addu, daddu */
			struct mreg a = *s, b = r[RT(in)];

			if (a.k == M_CONST && b.k == M_IDX)
				swap(a, b);
			if (a.k == M_IDX && b.k == M_CONST) {
				d->k = M_IDX;
				d->c = b.c;
			} else if (a.k == M_CONST && b.k == M_CONST) {
				d->k = M_CONST;
				d->c = a.c + b.c;
			} else {
				d->k = M_UNK;
			}
			break;
		}
		case 0x08: case 0x09:			/* jr, jalr */
			return -1;
		default:
			d->k = M_UNK;
		}
	}
	return -1;
}

static unsigned long *abi_mips_handlers;
static unsigned long abi_mips_old;
static u32 *abi_mips_code;

static u32 *emit_const(u32 *p, int reg, unsigned long v)
{
	*p++ = 0x0f << 26 | reg << 16 | ((v >> 48) & 0xffff);	/* lui */
	*p++ = 0x0d << 26 | reg << 21 | reg << 16 | ((v >> 32) & 0xffff);
	*p++ = reg << 16 | reg << 11 | 16 << 6 | 0x38;		/* dsll 16 */
	*p++ = 0x0d << 26 | reg << 21 | reg << 16 | ((v >> 16) & 0xffff);
	*p++ = reg << 16 | reg << 11 | 16 << 6 | 0x38;
	*p++ = 0x0d << 26 | reg << 21 | reg << 16 | (v & 0xffff);
	return p;
}

int __init abi_mips_entry_init(void)
{
	static const int keep[] = { 1, 10, 11, 12, 13, 14, 15, 24 };
	unsigned long kernelsp, handlers;
	const u32 *vec, *sys;
	u32 *code, *p;
	int first, last, i;
	int why = 0;
	bool ok;

	/* the general exception vector: ld k0, exception_handlers(k1) */
	vec = (const u32 *)(ebase + 0x180);
	if (abi_mips_decode(vec, 32, -1, &handlers, &first) < 0)
		{ why = 1; goto unexpected; }
	abi_mips_old = READ_ONCE(((unsigned long *)handlers)[EXCCODE_SYS]);
	/* in the kernel image (unmapped memory), near its other code */
	if ((abi_mips_old & 3) ||
	    abi_mips_old - (unsigned long)_printk + SZ_256M > 2UL * SZ_256M)
		{ why = 2; goto unexpected; }

	/* handle_sys: get_saved_sp, ld sp, kernelsp(k1); not Status */
	sys = (const u32 *)abi_mips_old;
	last = abi_mips_decode(sys, 32, 12, &kernelsp, &first);
	if (last < 0 || first < 0 || last - first > 16)
		{ why = 3; goto unexpected; }
	for (i = first; i <= last; i++)
		if (OP(sys[i]) >= 0x01 && OP(sys[i]) <= 0x07)
			{ why = 6; goto unexpected; }	/* no branches */
	preempt_disable();
	ok = ((unsigned long *)kernelsp)[raw_smp_processor_id()] -
	     sizeof(struct pt_regs) == (unsigned long)task_pt_regs(current);
	preempt_enable();
	if (!ok)
		{ why = 4; goto unexpected; }

	code = kmalloc(64 * sizeof(u32), GFP_KERNEL);
	if (!code)
		return -ENOMEM;
	p = code;
	/* k1 = kernelsp[cpu], as handle_sys computes it */
	for (i = first; i <= last; i++)
		*p++ = sys[i];
	p[-1] = (p[-1] & ~(31 << 16)) | R_K1 << 16;
	/* k1 = the frame: daddiu k1, k1, -sizeof(pt_regs) */
	*p++ = 0x19 << 26 | R_K1 << 21 | R_K1 << 16 |
	       (u16)-(s16)sizeof(struct pt_regs);
	for (i = 0; i < ARRAY_SIZE(keep); i++)		/* sd $n, regs[n] */
		*p++ = 0x3f << 26 | R_K1 << 21 | keep[i] << 16 |
		       (u16)offsetof(struct pt_regs, regs[keep[i]]);
	p = emit_const(p, R_K0, abi_mips_old);
	*p++ = R_K0 << 21 | 0x08;			/* jr k0 */
	*p++ = 0;					/* nop */
	flush_icache_range((unsigned long)code, (unsigned long)p);

	abi_mips_handlers = (unsigned long *)handlers;
	abi_mips_code = code;
	smp_wmb();
	if (cmpxchg(&abi_mips_handlers[EXCCODE_SYS], abi_mips_old,
		    (unsigned long)code) != abi_mips_old) {
		abi_mips_handlers = NULL;
		abi_mips_code = NULL;
		kfree(code);
		{ why = 5; goto unexpected; }
	}
	return 0;

unexpected:
	pr_warn("syscall entry not as expected (%d): temporaries not kept\n", why);
	return 0;
}

void abi_mips_entry_exit(void)
{
	if (!abi_mips_code)
		return;
	cmpxchg(&abi_mips_handlers[EXCCODE_SYS], (unsigned long)abi_mips_code,
		abi_mips_old);
	/* a CPU in those instructions has EXL set: no quiescent state */
	synchronize_rcu();
	kfree(abi_mips_code);
	abi_mips_code = NULL;
}
