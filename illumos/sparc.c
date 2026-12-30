// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - illumos SPARC programs on a sparc64 kernel
 *
 * A 64-bit (sparcv9) program enters the kernel with "ta 0x40", a 32-bit
 * one with "ta 8": the number in %g1, the arguments in %o0-%o5 (and the
 * caller's argument area), the results in %o0 and %o1, an error flagged
 * with the carry and a positive errno in %o0.  The core relays both
 * traps into Linux's system call path (core/sparc.c).  The fast traps
 * for the clocks ("ta 0x24"...) are emulated where they arrive.
 *
 * The thread pointer is %g7 itself (libc's curthread); see
 * illumos_exec_setup() for where it starts.
 */
#include <linux/kernel.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/timekeeping.h>

#include <abiemu/bsd.h>
#include "illumos.h"

int illumos_decode(struct abi_ctx *ctx)
{
	int stop = ilctl_syscall_entry(ctx);

	if (stop == 2)
		return -EINTR;		/* PCRUN's PRSABORT */
	if (stop) {
		/* stopped at the entry: a debugger may have changed them */
		struct pt_regs *r = ctx->regs;
		int i;

		for (i = 1; i < 16; i++)
			ctx->sv_x[i] = r->u_regs[i];
		ctx->sv_nr = r->u_regs[UREG_G1];
		ctx->sv_tstate = r->tstate;
		if (r->tnpc != ctx->sv_tnpc) {	/* where it returns to */
			ctx->sv_tnpc = r->tnpc;
			ctx->sv_tpc = r->tnpc - 4;
		}
	}
	abi_decode_sparc(ctx);
	if (abi_user32(ctx->regs)) {
		int i;

		for (i = 0; i < ABI_MAXARGS; i++)
			ctx->args[i] = (u32)ctx->args[i];
		ctx->nr = (u32)ctx->nr;
	}
	if (ctx->nr == 0) {		/* indirect: syscall(nr, ...) */
		ctx->nr = ctx->args[0];
		memmove(&ctx->args[0], &ctx->args[1],
			(ABI_MAXARGS - 1) * sizeof(long));
		ctx->args[ABI_MAXARGS - 1] = 0;
	}
	return 0;
}

void illumos_set_result(struct abi_ctx *ctx, long ret)
{
	struct pt_regs *regs = ctx->regs;

	if (abi_is_error(ret)) {
		int err = abi_errno(ctx->pers, ret);

		if (err == -ret && err > 34)	/* no SVR4 equivalent */
			err = EIO;
		regs->u_regs[UREG_I0] = err;
		regs->tstate |= ABI_TSTATE_CARRY;
	} else {
		regs->u_regs[UREG_I0] = ret;
		regs->tstate &= ~ABI_TSTATE_CARRY;
	}
	if (abi_user32(regs)) {
		regs->u_regs[UREG_I0] = (u32)regs->u_regs[UREG_I0];
		regs->u_regs[UREG_I1] = (u32)regs->u_regs[UREG_I1];
	}
	ilctl_syscall_exit(ctx);
	ilctl_vfwait(ctx, (regs->tstate & ABI_TSTATE_CARRY) ? -1 :
		     (long)regs->u_regs[UREG_I0]);
}

/* forksys(): the child sees rval1 = parent pid, rval2 = 1 */
void illumos_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
	if (ilctl_agent_fork_child(parent, child))
		return;
	if (parent->flags & BSD_F_THREAD) {	/* a new LWP */
		abi_bsd_fork_child(parent, child);
		illumos_lwp_fork_child(parent, child);
		return;
	}
	child->u_regs[UREG_I0] = task_tgid_vnr(current);
	child->u_regs[UREG_I1] = 1;
	child->tstate &= ~ABI_TSTATE_CARRY;
}

int illumos_probe_elf(struct linux_binprm *bprm, const struct elfhdr *eh)
{
	char interp[64];

	if (eh->e_ident[EI_OSABI] == ELFOSABI_SOLARIS)
		return 1;
	if (eh->e_ident[EI_OSABI] != ELFOSABI_NONE)
		return 0;
	if (!abi_elf_interp(bprm, eh, interp, sizeof(interp)))
		return 0;
	if (eh->e_ident[EI_CLASS] == ELFCLASS32)
		return !strcmp(interp, "/usr/lib/ld.so.1") ||
		       !strcmp(interp, "/lib/ld.so.1");
	return !strcmp(interp, "/usr/lib/sparcv9/ld.so.1") ||
	       !strcmp(interp, "/lib/sparcv9/ld.so.1");
}

/*
 * illumos' auxv_t is { int a_type; union { long a_val; ... } }: the type
 * is the first 4 bytes of the slot, which ld.so.1 reads with a 32-bit
 * load.  Big endian, that is the high half of Linux's 64-bit type.
 */
void illumos_sparc_auxv_fix(struct abi_auxv *av, bool is32)
{
	/*
	 * ld.so.1 runs a V8+ object only if AT_FLAGS says the processor
	 * can (EF_SPARC_32PLUS | EF_SPARC_SUN_US1 | EF_SPARC_SUN_US3, as
	 * illumos gives a 32-bit process); AT_SUN_HWCAP names the
	 * instructions libc may use: mul32, div32, fsmuld, v8plus, popc,
	 * vis (an UltraSPARC I).
	 */
	if (av->type == AT_FLAGS && is32)
		av->val = 0x100 | 0x200 | 0x800;
	if (av->type == 2009)			/* AT_SUN_HWCAP */
		av->val = 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20;
}

static void il_sparc_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	bool is32 = test_thread_flag(TIF_32BIT);

	illumos_auxv(av, uaddr, arg);
	illumos_sparc_auxv_fix(av, is32);
	if (!is32)
		av->type <<= 32;
}

void illumos_exec_setup(struct pt_regs *regs)
{
	unsigned long page, plat = 0, off = PAGE_SIZE - 64;

	/*
	 * libc reads through curthread (%g7) before it sets it, and an
	 * illumos kernel starts a process with one that reads as zeroes
	 * there: point %g7 at a zeroed page, which also holds the platform
	 * name (AT_SUN_PLATFORM) at its end.
	 */
	page = abi_map_anon(0, PAGE_SIZE, PROT_READ | PROT_WRITE, 0);
	if (!IS_ERR_VALUE(page) &&
	    !copy_to_user((void __user *)page + off, illumos_machine(),
			  min_t(size_t, strlen(illumos_machine()), 63)))
		plat = page + off;
	abi_auxv_rewrite(abi_exec_sp(regs), il_sparc_auxv, &plat);
	regs->u_regs[UREG_G1] = 0;	/* no atexit() handler from a loader */
	regs->u_regs[UREG_G7] = IS_ERR_VALUE(page) ? 0 : page;
	ilctl_exec_exit();
}

/*
 * Fast traps: hrtime_t in %o0 (64-bit) or %o0:%o1 (32-bit, high word
 * first); gethrestime() seconds in %o0, nanoseconds in %o1.
 */
enum { ST_GETHRTIME = 0x24, ST_GETHRVTIME, ST_SELFXCALL, ST_GETHRESTIME,
       ST_SETV9STACK, ST_GETLGRP };

static void il_put64(struct pt_regs *regs, u64 v)
{
	if (test_thread_flag(TIF_32BIT)) {
		regs->u_regs[UREG_I0] = (u32)(v >> 32);
		regs->u_regs[UREG_I1] = (u32)v;
	} else {
		regs->u_regs[UREG_I0] = v;
	}
}

int illumos_sparc_trap(struct pt_regs *regs, unsigned int lvl)
{
	struct timespec64 ts;

	switch (lvl) {
	case ST_GETHRTIME:
		il_put64(regs, ktime_get_ns());
		return 1;
	case ST_GETHRVTIME:
		il_put64(regs, current->se.sum_exec_runtime);
		return 1;
	case ST_GETHRESTIME:
		ktime_get_real_ts64(&ts);
		regs->u_regs[UREG_I0] = test_thread_flag(TIF_32BIT) ?
					(u32)ts.tv_sec : ts.tv_sec;
		regs->u_regs[UREG_I1] = ts.tv_nsec;
		return 1;
	case ST_GETLGRP:
		regs->u_regs[UREG_I0] = raw_smp_processor_id();
		regs->u_regs[UREG_I1] = 0;
		return 1;
	case ST_SETV9STACK:		/* a 32-bit program's 64-bit stack */
		return 1;
	}
	return 0;
}
