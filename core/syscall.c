// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - foreign system call entry and exit
 *
 * abi_sys_enter() runs from the sys_enter tracepoint, i.e. after the
 * kernel has saved the user registers but before it looks at the system
 * call number.  For a foreign task we decode the call using the foreign
 * convention and then either
 *
 *   - emulate it right here, and tell the kernel to skip the system
 *     call by setting the number to -1, or
 *   - rewrite number and arguments so that the kernel runs a native
 *     Linux system call; abi_sys_exit() then converts the result.
 *
 * Since v6.13 the system call tracepoints are "faultable": probes run
 * preemptible and may touch user memory.  Handlers must however not
 * block for an unbounded time - anything that can (read, wait, sleep,
 * exit...) has to go through the native path.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>
#include <linux/signal.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#ifdef CONFIG_X86_64
#include <asm/unistd_32_ia32.h>
#endif

#include <abiemu/abiemu.h>
#include "core.h"

static void abi_trace_call(struct abi_ctx *ctx, long ret, const char *how)
{
	const struct abi_sysent *ent = ctx->ent;
	char buf[160];
	int i, n = 0, nargs = ent ? ent->nargs : 6;

	for (i = 0; i < nargs && i < ABI_MAXARGS; i++)
		n += scnprintf(buf + n, sizeof(buf) - n, "%s0x%lx",
			       i ? ", " : "", ctx->args[i]);
	buf[n] = 0;
	pr_info("%s[%d:%s] %s#%u(%s) = %ld%s\n", ctx->pers->name,
		task_pid_nr(current), current->comm,
		ent ? ent->name : "?", ctx->nr, buf, ret, how);
}

#ifdef ABI_ARCH_ARM64
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	ctx->sv_nr = regs->syscallno;
	memcpy(ctx->sv_x, regs->regs, sizeof(ctx->sv_x));
	ctx->sv_x[0] = regs->orig_x0;	/* x0 may already be -ENOSYS */
}

static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	/*
	 * An AArch32 task's x13/x14 are its sp and lr: real state, which
	 * a new thread's sp (from clone) or sigreturn has just set.
	 */
	memcpy(regs->regs, ctx->sv_x,
	       abi_user32(regs) ? 13 * sizeof(u64) : sizeof(ctx->sv_x));
}

#ifdef CONFIG_COMPAT
#include <asm/unistd_compat_32.h>

/* arm64 Linux call numbers -> arm EABI ones + 1 (0: none), see nrarm.h */
static const short abi_nr32_tab[] = {
#define NR32(n)		[__NR_##n] = __NR_compat32_##n + 1,
#define NR32_AS(n, m)	[__NR_##n] = __NR_compat32_##m + 1,
#include "nrarm.h"
#undef NR32
#undef NR32_AS
};

/* the calls arm64 has only in their newer form, which arm EABI has */
static const short abi_nr32_legacy[] = {
	[__NR_chmod - ABI_NR_LEGACY]	= __NR_compat32_chmod,
	[__NR_chown - ABI_NR_LEGACY]	= __NR_compat32_chown32,
	[__NR_lchown - ABI_NR_LEGACY]	= __NR_compat32_lchown32,
	[__NR_dup2 - ABI_NR_LEGACY]	= __NR_compat32_dup2,
	[__NR_fork - ABI_NR_LEGACY]	= __NR_compat32_fork,
	[__NR_vfork - ABI_NR_LEGACY]	= __NR_compat32_vfork,
	[__NR_getpgrp - ABI_NR_LEGACY]	= __NR_compat32_getpgrp,
	[__NR_link - ABI_NR_LEGACY]	= __NR_compat32_link,
	[__NR_mkdir - ABI_NR_LEGACY]	= __NR_compat32_mkdir,
	[__NR_poll - ABI_NR_LEGACY]	= __NR_compat32_poll,
	[__NR_readlink - ABI_NR_LEGACY]	= __NR_compat32_readlink,
	[__NR_rename - ABI_NR_LEGACY]	= __NR_compat32_rename,
	[__NR_rmdir - ABI_NR_LEGACY]	= __NR_compat32_rmdir,
	[__NR_select - ABI_NR_LEGACY]	= __NR_compat32__newselect,
	[__NR_symlink - ABI_NR_LEGACY]	= __NR_compat32_symlink,
	[__NR_unlink - ABI_NR_LEGACY]	= __NR_compat32_unlink,
	[__NR_utimes - ABI_NR_LEGACY]	= __NR_compat32_utimes,
};

/* the arm EABI number of arm64 call @nr, or -1 */
int abi_nr32(int nr)
{
	if (nr >= ABI_NR_LEGACY)
		return nr - ABI_NR_LEGACY < ARRAY_SIZE(abi_nr32_legacy) ?
		       abi_nr32_legacy[nr - ABI_NR_LEGACY] : -1;
	return nr >= 0 && nr < ARRAY_SIZE(abi_nr32_tab) ?
	       abi_nr32_tab[nr] - 1 : -1;
}
EXPORT_SYMBOL_GPL(abi_nr32);

/*
 * The calls with a 64-bit argument, which arm EABI takes in an even
 * register pair (low word first): rewrite them for a 32-bit task.
 * Returns the arm number, or -1 if @nr is not one of them.
 */
static int abi_native32_wide(int nr, unsigned long *a)
{
	switch (nr) {
	case __NR_pread64:		/* (fd, buf, count, pad, pos) */
	case __NR_pwrite64:
		a[5] = a[3] >> 32;
		a[4] = (u32)a[3];
		return nr == __NR_pread64 ? __NR_compat32_pread64 :
					    __NR_compat32_pwrite64;
	case __NR_truncate:		/* (path/fd, pad, length) */
	case __NR_ftruncate:
		a[3] = a[1] >> 32;
		a[2] = (u32)a[1];
		return nr == __NR_truncate ? __NR_compat32_truncate64 :
					     __NR_compat32_ftruncate64;
	case __NR_fallocate:		/* (fd, mode, offset, len) */
		a[5] = a[3] >> 32;
		a[4] = (u32)a[3];
		a[3] = a[2] >> 32;
		a[2] = (u32)a[2];
		return __NR_compat32_fallocate;
	case __NR_fadvise64:		/* arm_fadvise64_64(fd, advice, off, len) */
		swap(a[1], a[3]);	/* (fd, advice, len, off) */
		a[5] = a[2] >> 32;
		a[4] = (u32)a[2];
		a[2] = (u32)a[3];
		a[3] = a[3] >> 32;
		return __NR_compat32_arm_fadvise64_64;
	}
	return -1;
}

/* a call of an AArch32 task: the arm EABI call of that name */
static long abi_native32(struct abi_ctx *ctx, int nr, unsigned long *a)
{
	struct pt_regs *regs = ctx->regs;
	int n32 = nr >= ABI_NR_COMPAT && nr < ABI_NR_LEGACY ?
		  nr - ABI_NR_COMPAT : abi_native32_wide(nr, a);
	int i;

	if (n32 < 0)
		n32 = abi_nr32(nr);
	if (n32 < 0)
		return -ENOSYS;
	/* (flags, sp, ptid, ctid, tls) as on x86-64; arm's has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	regs->syscallno = n32;
	regs->regs[7] = n32;
	regs->orig_x0 = (u32)a[0];
	for (i = 0; i < 6; i++)
		regs->regs[i] = (u32)a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
#endif

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;
	unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
	int i;

#ifdef CONFIG_COMPAT
	if (abi_user32(regs))
		return abi_native32(ctx, nr, a);
#endif

	/* the calls arm64 has only in their newer form */
	if (nr >= ABI_NR_LEGACY) {
		long ret = abi_native_legacy(ctx, &nr, a);

		if (ret)
			return ret;
	}
	/* (flags, sp, ptid, ctid, tls) as on x86-64; arm64's has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	regs->syscallno = nr;
	regs->orig_x0 = a[0];
	for (i = 0; i < 6; i++)
		regs->regs[i] = a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#elif defined(ABI_ARCH_MIPS)
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	ctx->sv_nr = regs->regs[2];
	memcpy(ctx->sv_x, regs->regs, sizeof(ctx->sv_x));
}

/*
 * Everything but sp, which clone() has set in a new thread, and k0/k1
 * (the kernel's; $26 holds a3 for the kernel's restart logic).
 */
static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	int i;

	for (i = 1; i < 32; i++)
		if (i != 29 && i != 26 && i != 27)
			regs->regs[i] = ctx->sv_x[i];
}

/* n64 call index -> n32 and o32 index + 1 (0: none), see nrmips.h */
static const struct { short n32, o32; } abi_nrmips_tab[] = {
#define NRM(a, b, c)	[a] = { (b) + 1, (c) + 1 },
#include "nrmips.h"
#undef NRM
};

/* the n32 or o32 number (for this task) of n64 call @nr, or -1 */
int abi_nr32(int nr)
{
	bool o32 = abi_mips_o32();
	unsigned int i = nr - __NR_64_Linux;
	int n;

	if (nr >= ABI_NR_COMPAT && nr < ABI_NR_LEGACY) {
		/* the calls added since 5.1 have one number everywhere */
		n = nr - ABI_NR_COMPAT;
		if (n < 403)
			return -1;
		return (o32 ? __NR_O32_Linux : __NR_N32_Linux) + n;
	}
	if (i >= ARRAY_SIZE(abi_nrmips_tab))
		return -1;
	n = o32 ? abi_nrmips_tab[i].o32 : abi_nrmips_tab[i].n32;
	return n ? (o32 ? __NR_O32_Linux : __NR_N32_Linux) + n - 1 : -1;
}
EXPORT_SYMBOL_GPL(abi_nr32);

/* i386 _llseek on n32 (which has none): lseek, the result to memory */
static long abi_llseek32_post(struct abi_ctx *ctx, long ret)
{
	if (ret < 0)
		return ret;
	if (put_user((s64)ret, (s64 __user *)ctx->lpriv))
		return -EFAULT;
	return 0;
}

/*
 * The calls with a 64-bit argument, which o32 takes in an even register
 * pair (low word first), the fifth and sixth words on the stack: rewrite
 * them.  Returns the o32 number, or -1 if @nr is not one of them.
 */
/* a 64-bit o32 argument in a[i], a[i + 1]: in memory order (merge_64) */
static void abi_o32_pair(unsigned long *a, int i, u64 v)
{
	a[i + !IS_ENABLED(CONFIG_CPU_BIG_ENDIAN)] = v >> 32;
	a[i + IS_ENABLED(CONFIG_CPU_BIG_ENDIAN)] = (u32)v;
}

static int abi_o32_wide(int nr, unsigned long *a)
{
	u64 v;

	switch (nr) {
	case __NR_pread64:		/* (fd, buf, count, pad, pos) */
	case __NR_pwrite64:
		abi_o32_pair(a, 4, a[3]);
		a[3] = 0;
		return __NR_O32_Linux + (nr == __NR_pread64 ? 200 : 201);
	case __NR_truncate:		/* (path/fd, pad, length) */
	case __NR_ftruncate:
		abi_o32_pair(a, 2, a[1]);
		a[1] = 0;
		return __NR_O32_Linux + (nr == __NR_truncate ? 211 : 212);
	case __NR_fallocate:		/* (fd, mode, offset, len) */
		v = a[2];
		abi_o32_pair(a, 4, a[3]);
		abi_o32_pair(a, 2, v);
		return __NR_O32_Linux + 320;
	}
	return -1;
}

/*
 * A native call of a 32-bit task.  The n64 path the foreign call came
 * by cannot run an n32 or o32 call: it is skipped, and at its sys_exit
 * the registers are set for the native call and the pc backed up onto
 * the syscall instruction, which issues it when the task returns to
 * user space (signals blocked meanwhile, so that no handler runs in
 * between).  Its sys_enter lets it through; its sys_exit finishes the
 * foreign call as for any native one.  An o32 call's fifth and sixth
 * arguments are words on the user stack, which the o32 entry reads
 * before the tracepoint, into the frame's a4/a5 ($8/$9), and reloads
 * from there after it: sys_enter puts them there.
 */
static long abi_native32(struct abi_ctx *ctx, int nr, unsigned long *a)
{
	bool o32 = abi_mips_o32();
	int n32 = -1, i;

	if (nr >= ABI_NR_COMPAT && nr < ABI_NR_LEGACY) {
		/* i386 calls of the 32-bit handlers */
		switch (nr - ABI_NR_COMPAT) {
		case 140:	/* _llseek(fd, hi, lo, &result, whence) */
			if (o32) {
				n32 = __NR_O32_Linux + 140;
				break;
			}
			ctx->lpriv = a[3];
			ctx->lpost = abi_llseek32_post;
			a[1] = a[1] << 32 | (u32)a[2];
			a[2] = a[4];
			nr = __NR_lseek;
			break;
		case 142:	/* _newselect */
			n32 = o32 ? __NR_O32_Linux + 142 : __NR_N32_Linux + 22;
			break;
		case 180:	/* pread64(fd, buf, count, lo, hi) */
		case 181:
			if (o32) {	/* (fd, buf, count, pad, pos) */
				abi_o32_pair(a, 4, (u32)a[3] | a[4] << 32);
				a[3] = 0;
				n32 = __NR_O32_Linux + 200 + (nr - ABI_NR_COMPAT - 180);
				break;
			}
			a[3] = (u32)a[3] | a[4] << 32;
			nr = nr == ABI_NR_COMPAT + 180 ? __NR_pread64 :
							 __NR_pwrite64;
			break;
		}
	}
	if (n32 < 0 && o32)
		n32 = abi_o32_wide(nr, a);
	if (n32 < 0)
		n32 = abi_nr32(nr);
	if (n32 < 0)
		return -ENOSYS;
	/* (flags, sp, ptid, ctid, tls) as on x86-64; mips has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	ctx->sv_rnr = n32;
	for (i = 0; i < 6; i++)
		ctx->sv_ra[i] = a[i];
	ctx->sv_reissue = ABI_RE_PENDING;
	abi_regs_skip(ctx->regs);
	ctx->state = ABI_ST_NATIVE;
	return 0;
}

/* the foreign call is skipped: set up the native one, see above */
static void abi_reissue(struct abi_ctx *ctx, struct pt_regs *regs)
{
	sigset_t all;
	int i;

	regs->regs[2] = ctx->sv_rnr;
	for (i = 0; i < 6; i++)
		regs->regs[4 + i] = ctx->sv_ra[i];
	regs->regs[0] = 0;
	ctx->sv_rpc = regs->cp0_epc - ABI_SC_INSN_LEN;
	regs->cp0_epc = ctx->sv_rpc;
	sigfillset(&all);
	sigprocmask(SIG_SETMASK, &all, &ctx->sv_rmask);
	ctx->sv_reissue = ABI_RE_ISSUED;
}

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;
	unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
	int i;

	if (nr >= ABI_NR_LEGACY) {
		long ret = abi_native_legacy(ctx, &nr, a);

		if (ret)
			return ret;
	}
	if (abi_user32(regs))
		return abi_native32(ctx, nr, a);
	/* (flags, sp, ptid, ctid, tls) as on x86-64; mips has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	/* the n64 entry reloads the number and a0-a5 from the frame */
	regs->regs[2] = nr;
	current_thread_info()->syscall = nr;
	for (i = 0; i < 6; i++)
		regs->regs[4 + i] = a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#elif defined(ABI_ARCH_SPARC)
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	ctx->sv_nr = regs->u_regs[UREG_G1];
	memcpy(ctx->sv_x, regs->u_regs, sizeof(ctx->sv_x));
	ctx->sv_tstate = regs->tstate;
	ctx->sv_gret = 0;
	/* (the notifier saw the trap, unless the task was new then) */
	if (abi_regs_pc(regs) != ctx->sv_tnpc) {
		ctx->sv_tnpc = abi_regs_pc(regs);
		ctx->sv_tpc = ctx->sv_tnpc - 4;
	}
}

/*
 * Everything but %g0, the stack pointer, which clone() has set in a
 * new thread, and %g7, the thread pointer, which it may have set
 */
static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	int i;

	for (i = 1; i < 16; i++)
		if (i != UREG_G7 && i != UREG_FP)
			regs->u_regs[i] = ctx->sv_x[i];
}

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;
	unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
	int i;

	/* (flags, sp, ptid, ctid, tls) as on x86-64; sparc has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	/* the entry reloads the number and %o0-%o5 from the frame */
	regs->u_regs[UREG_G1] = nr;
	for (i = 0; i < 6; i++)
		regs->u_regs[UREG_I0 + i] = a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#elif defined(ABI_ARCH_PPC)
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	memcpy(ctx->sv_x, regs->gpr, sizeof(ctx->sv_x));
	ctx->sv_hi_ok = ctx->sv_hi_pc == regs->nip;	/* see core/ppc.c */
	if (ctx->sv_hi_ok)
		memcpy(&ctx->sv_x[9], ctx->sv_hi, sizeof(ctx->sv_hi));
	ctx->sv_x[0] = abi_regs_nr(regs);	/* (maybe stashed, see arch.h) */
	regs->gpr[0] = ctx->sv_x[0];
	ctx->sv_x[3] = regs->orig_gpr3;
	ctx->sv_nr = ctx->sv_x[0];
	ctx->sv_ccr = regs->ccr;
	ctx->sv_ctr = regs->ctr;
	ctx->sv_xer = regs->xer;
	regs->dsisr = 0;
}

/*
 * Everything a native call may change, but r1, the stack pointer, and
 * the thread pointer (r13, or r2 in a 32-bit program), which clone()
 * may have set in a new thread
 */
static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	int i, tp = abi_user32(regs) ? 2 : 13;

	for (i = 0; i < 32; i++)
		if (i != 1 && i != tp)
			regs->gpr[i] = ctx->sv_x[i];
	regs->ccr = ctx->sv_ccr;
	regs->ctr = ctx->sv_ctr;
	regs->xer = ctx->sv_xer;
}

#ifdef CONFIG_COMPAT
/* a 64-bit argument as a ppc32 register pair: high word first */
static void abi_ppc32_pair(unsigned long *a, int i, u64 v)
{
	a[i] = v >> 32;
	a[i + 1] = (u32)v;
}

/*
 * A 32-bit task's calls have the same numbers as a 64-bit one's, but
 * those with a 64-bit argument take it in an odd-even register pair
 * (high word first) after a padding one, or are other calls: rewrite
 * them.  Returns the ppc32 number, or -1 if @nr is not one of them.
 */
static int abi_ppc32_wide(int nr, unsigned long *a)
{
	u64 v;

	switch (nr) {
	case __NR_pread64:		/* (fd, buf, count, pad, pos) */
	case __NR_pwrite64:
		abi_ppc32_pair(a, 4, a[3]);
		a[3] = 0;
		return nr;
	case __NR_truncate:		/* truncate64(path/fd, pad, length) */
	case __NR_ftruncate:
		abi_ppc32_pair(a, 2, a[1]);
		a[1] = 0;
		return nr == __NR_truncate ? 193 : 194;
	case __NR_fallocate:		/* (fd, mode, offset, len) */
		v = a[3];
		abi_ppc32_pair(a, 2, a[2]);
		abi_ppc32_pair(a, 4, v);
		return nr;
	case __NR_fadvise64:		/* (fd, pad, offset, len, advice) */
		a[5] = a[3];
		a[4] = a[2];
		abi_ppc32_pair(a, 2, a[1]);
		a[1] = 0;
		return nr;
	}
	return -1;
}
#endif

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;
	unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
	bool __maybe_unused is32 = abi_user32(regs);
	int i;

#ifdef CONFIG_COMPAT
	/*
	 * a 32-bit task: a ppc32 number given as ABI_NR_COMPAT + n (the
	 * same as i386's and arm's for _llseek and the time64 calls), or
	 * the 64-bit one's with its 64-bit arguments split
	 */
	if (is32) {
		if (nr >= ABI_NR_COMPAT && nr < ABI_NR_COMPAT + 0x1000) {
			nr -= ABI_NR_COMPAT;
		} else {
			int n32 = abi_ppc32_wide(nr, a);

			if (n32 >= 0)
				nr = n32;
		}
		for (i = 0; i < 6; i++)
			a[i] = (u32)a[i];
	}
#endif
	/* (flags, sp, ptid, ctid, tls) as on x86-64; ppc has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	regs->gpr[0] = nr;
	regs->orig_gpr3 = a[0];
	for (i = 0; i < 6; i++)
		regs->gpr[3 + i] = a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#elif defined(ABI_ARCH_RISCV)
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	memcpy(ctx->sv_x, ABI_RV_X(regs), sizeof(ctx->sv_x));
	ctx->sv_x[ABI_RV_A0] = regs->orig_a0;	/* a0 is -ENOSYS by now */
	ctx->sv_nr = regs->t0;
}

/*
 * x1-x31 but sp and tp, which clone() may have set in a new thread
 * (and epc, which says where the call returns)
 */
static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	int i;

	for (i = 1; i < 32; i++)
		if (i != ABI_RV_SP && i != ABI_RV_TP)
			ABI_RV_X(regs)[i] = ctx->sv_x[i];
}

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;
	unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
	int i;

	/* the calls riscv64 has only in their newer form */
	if (nr >= ABI_NR_LEGACY) {
		long ret = abi_native_legacy(ctx, &nr, a);

		if (ret)
			return ret;
	}
	/* (flags, sp, ptid, ctid, tls) as on x86-64; riscv has tls first */
	if (nr == __NR_clone)
		swap(a[3], a[4]);
	regs->a7 = nr;
	regs->orig_a0 = a[0];
	for (i = 0; i < 6; i++)
		ABI_RV_X(regs)[ABI_RV_A0 + i] = a[i];
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#elif defined(ABI_ARCH_M68K)
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	memcpy(ctx->sv_r, ABI_M68K_R(regs), sizeof(ctx->sv_r));
	ctx->sv_nr = regs->orig_d0;
}

/* d1-d5 and a0-a2 (the rest are not in the pt_regs; d0 the result) */
static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	memcpy(ABI_M68K_R(regs), ctx->sv_r, 8 * sizeof(long));
}

/*
 * A 32-bit kernel: a name is its own call, and ABI_NR_COMPAT + n (the
 * i386 numbering) is call n, which m68k numbers the same for what the
 * personalities use it for (_llseek, the time64 calls).  A vfork runs
 * as a fork: see abi_m68k_leave().
 */
long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;

	if (nr >= ABI_NR_COMPAT && nr < ABI_NR_COMPAT + 0x10000)
		nr -= ABI_NR_COMPAT;
	if (nr == __NR_vfork)
		nr = __NR_fork;
	else if (nr == __NR_clone && (a0 & CLONE_VFORK))
		a0 &= ~(CLONE_VFORK | CLONE_VM);
	regs->orig_d0 = nr;
	regs->d1 = a0;
	regs->d2 = a1;
	regs->d3 = a2;
	regs->d4 = a3;
	regs->d5 = a4;
	regs->a0 = a5;
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);

int abi_nr32(int nr)
{
	return nr;
}
EXPORT_SYMBOL_GPL(abi_nr32);
#else
static void abi_save_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	ctx->sv_nr = regs->orig_ax;
	ctx->sv_di = regs->di;
	ctx->sv_si = regs->si;
	ctx->sv_dx = regs->dx;
	ctx->sv_r10 = regs->r10;
	ctx->sv_r8 = regs->r8;
	ctx->sv_r9 = regs->r9;
	ctx->sv_bx = regs->bx;
	ctx->sv_cx = regs->cx;
	ctx->sv_bp = regs->bp;
}

static void abi_restore_regs(struct abi_ctx *ctx, struct pt_regs *regs)
{
	regs->di = ctx->sv_di;
	regs->si = ctx->sv_si;
	regs->dx = ctx->sv_dx;
	regs->r10 = ctx->sv_r10;
	regs->r8 = ctx->sv_r8;
	regs->r9 = ctx->sv_r9;
	regs->bx = ctx->sv_bx;
	regs->cx = ctx->sv_cx;
	regs->bp = ctx->sv_bp;
}

/* x86-64 Linux call numbers -> i386 ones + 1 (0: none), see nr32.h */
static const short abi_nr32_tab[] = {
#define NR32(n)		[__NR_##n] = __NR_ia32_##n + 1,
#define NR32_AS(n, m)	[__NR_##n] = __NR_ia32_##m + 1,
#include "nr32.h"
#undef NR32
#undef NR32_AS
};

/* the i386 number of x86-64 call @nr, or -1 */
int abi_nr32(int nr)
{
	return nr >= 0 && nr < ARRAY_SIZE(abi_nr32_tab) ?
	       abi_nr32_tab[nr] - 1 : -1;
}
EXPORT_SYMBOL_GPL(abi_nr32);

/*
 * The x86-64 calls with a 64-bit argument whose i386 form takes it in
 * two registers (low word first): rewrite them for a 32-bit task.
 * Returns the i386 number, or -1 if @nr is not one of them.
 */
static int abi_native32_wide(int nr, unsigned long *a)
{
	switch (nr) {
	case __NR_pread64:		/* (fd, buf, count, pos) */
	case __NR_pwrite64:
		a[4] = a[3] >> 32;
		a[3] = (u32)a[3];
		return nr == __NR_pread64 ? 180 : 181;
	case __NR_truncate:		/* (path/fd, length) */
	case __NR_ftruncate:
		a[2] = a[1] >> 32;
		a[1] = (u32)a[1];
		return nr == __NR_truncate ? 193 : 194;
	case __NR_fallocate:		/* (fd, mode, offset, len) */
		a[5] = a[3] >> 32;
		a[4] = (u32)a[3];
		a[3] = a[2] >> 32;
		a[2] = (u32)a[2];
		return 324;
	case __NR_fadvise64:		/* fadvise64_64(fd, off, len, advice) */
		a[5] = a[3];
		a[4] = a[2] >> 32;
		a[3] = (u32)a[2];
		a[2] = a[1] >> 32;
		a[1] = (u32)a[1];
		return 272;
	}
	return -1;
}

long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5)
{
	struct pt_regs *regs = ctx->regs;

	if (abi_user32(regs)) {
		/* the i386 call of that name, arguments in the i386 registers */
		unsigned long a[6] = { a0, a1, a2, a3, a4, a5 };
		int n32 = nr >= ABI_NR_I386 ? nr - ABI_NR_I386 :
			  abi_native32_wide(nr, a);

		if (n32 < 0)
			n32 = abi_nr32(nr);
		else {
			a0 = a[0]; a1 = a[1]; a2 = a[2];
			a3 = a[3]; a4 = a[4]; a5 = a[5];
		}

		if (n32 < 0)
			return -ENOSYS;
		regs->orig_ax = n32;
		regs->bx = a0;
		regs->cx = a1;
		regs->dx = a2;
		regs->si = a3;
		regs->di = a4;
		regs->bp = a5;
		ctx->state = ABI_ST_NATIVE;
		return 0;
	}
	regs->orig_ax = nr;
	regs->di = a0;
	regs->si = a1;
	regs->dx = a2;
	regs->r10 = a3;
	regs->r8 = a4;
	regs->r9 = a5;
	ctx->state = ABI_ST_NATIVE;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_native);
#endif /* ABI_ARCH_ARM64 */

void __user *abi_gap(struct abi_ctx *ctx, size_t size)
{
	unsigned long base = ctx->gap ? ctx->gap :
			     abi_regs_sp(ctx->regs) - ABI_REDZONE;

	base = (base - size) & ~15UL;
	ctx->gap = base;
	return (void __user *)base;
}
EXPORT_SYMBOL_GPL(abi_gap);

u64 __user *abi_gap_sigset(struct abi_ctx *ctx)
{
	u64 __user *g = abi_gap(ctx, sizeof(sigset_t));

	/* (a fault shows up when the caller stores the set) */
	if (clear_user(g, sizeof(sigset_t)))
		return g;
	return g;
}
EXPORT_SYMBOL_GPL(abi_gap_sigset);

char __user *abi_gap_str(struct abi_ctx *ctx, const char *s)
{
	size_t len = strlen(s) + 1;
	char __user *p = abi_gap(ctx, len);

	if (copy_to_user(p, s, len))
		return NULL;
	return p;
}
EXPORT_SYMBOL_GPL(abi_gap_str);

/* Translate a negative Linux errno into the foreign (positive) one. */
int abi_errno(const struct abi_personality *p, long err)
{
	unsigned int e = -err;

	if (e < p->nerrno && p->errno_map[e])
		return p->errno_map[e];
	return e;
}
EXPORT_SYMBOL_GPL(abi_errno);

/*
 * The same for a result register: errors below 35 are numbered as in
 * Linux on every system here; one above with no mapping becomes EIO.
 * (A mapping to the same number, such as illumos' ETIME, is kept.)
 */
int abi_errno_result(const struct abi_personality *p, long err)
{
	unsigned int e = -err;

	if (e < p->nerrno && p->errno_map[e])
		return p->errno_map[e];
	return e < 35 ? e : EIO;
}
EXPORT_SYMBOL_GPL(abi_errno_result);

/* The system call is over; hand the result to the foreign program. */
static void abi_finish(struct abi_ctx *ctx, long ret, const char *how)
{
	struct pt_regs *regs = ctx->regs;

	ctx->state = ABI_ST_IDLE;
	/* Keep the kernel's own restart logic out of this. */
	abi_regs_skip(regs);
	if (!(ctx->flags & ABI_F_NORESULT))
		ctx->pers->set_result(ctx, ret);
	else if (ctx->pers->no_result)
		ctx->pers->no_result();
#ifdef ABI_ARCH_SPARC
	/* the BSDs' SYSCALL_G2RFLAG: on success, return to that address */
	if (ctx->sv_gret && !(regs->tstate & ABI_TSTATE_CARRY) &&
	    !(ctx->flags & ABI_F_NORESULT))
		abi_regs_set_pc(regs, ctx->sv_gret);
#endif
	if (abi_trace >= ABI_TRACE_CALLS)
		abi_trace_call(ctx, ret, how);
}

/*
 * Back up onto the system call instruction, which runs again with the
 * registers it had (abi_restore_regs() has put back the arguments).
 */
static void abi_back_up(struct abi_ctx *ctx, struct pt_regs *regs)
{
#if defined(ABI_ARCH_X86_64)
	regs->ax = ctx->sv_nr;		/* the number register held the result */
#elif defined(ABI_ARCH_M68K)
	regs->d0 = ctx->sv_nr;		/* the same (a skipped call keeps d0) */
#elif defined(ABI_ARCH_MIPS)
	regs->regs[2] = ctx->sv_nr;	/* v0 held the result, a3 the flag */
	regs->regs[7] = ctx->sv_x[7];
#elif defined(ABI_ARCH_PPC)
	regs->gpr[3] = ctx->sv_x[3];	/* r3 and CR0 held the result */
	regs->ccr = ctx->sv_ccr;
	abi_regs_skip(regs);
	regs->dar = ctx->sv_nr;		/* (r0 at sys_exit, see there) */
	abi_regs_set_pc(regs, abi_regs_pc(regs) - abi_sc_insn_len(regs));
	if (ctx->sv_hi_ok) {
		/* r9-r12 as they were, and onto the li (see core/ppc.c) */
		memcpy(&regs->gpr[9], ctx->sv_hi, sizeof(ctx->sv_hi));
		if (ctx->sv_hi_li)
			abi_regs_set_pc(regs, abi_regs_pc(regs) - 4);
		ctx->sv_hi_ok = false;
	}
	return;
#elif defined(ABI_ARCH_SPARC)
	/* onto the foreign trap, which comes back through the notifier */
	regs->u_regs[UREG_I0] = ctx->sv_x[UREG_I0];
	regs->tstate = (regs->tstate & ~ABI_TSTATE_CARRY) |
		       (ctx->sv_tstate & ABI_TSTATE_CARRY);
	abi_regs_skip(regs);
	regs->u_regs[UREG_G1] = ctx->sv_nr;
	abi_sparc_resume_at(ctx, ctx->sv_tpc, ctx->sv_tnpc);
	return;
#endif
	abi_regs_skip(regs);
	abi_regs_set_pc(regs, abi_regs_pc(regs) - abi_sc_insn_len(regs));
}

void abi_sys_enter(void *data, struct pt_regs *regs, long id)
{
	unsigned long tramp;
	unsigned int per = current->personality & PER_MASK;
	const struct abi_personality *p;
	const struct abi_sysent *ent;
	struct abi_task *t;
	struct abi_ctx *ctx;
	long ret;

	if (likely(!abi_per_foreign(per)))
		return;

	t = abi_task_current(true);
	if (!t) {
		abi_regs_skip(regs);
		abi_regs_set_ret(regs, -ENOMEM);
		return;
	}
	p = abi_task_bind(t, per);
	if (!p)
		return;

	ctx = &t->ctx;
#ifdef ABI_ARCH_MIPS
	if (unlikely(ctx->sv_reissue == ABI_RE_ISSUED)) {
		/* a 32-bit task's native call, see abi_native32() */
		ctx->sv_reissue = 0;
		sigprocmask(SIG_SETMASK, &ctx->sv_rmask, NULL);
		if (id == ctx->sv_rnr &&
		    regs->cp0_epc - ABI_SC_INSN_LEN == ctx->sv_rpc) {
			if (abi_mips_o32()) {	/* see abi_native32() */
				regs->regs[8] = (s32)ctx->sv_ra[4];
				regs->regs[9] = (s32)ctx->sv_ra[5];
			}
			ctx->sv_reissue = ABI_RE_RUNNING;
			ctx->regs = regs;
			return;
		}
		ctx->state = ABI_ST_IDLE;
	}
	ctx->sv_reissue = 0;
#endif
	ctx->regs = regs;
	ctx->pers = p;
	ctx->ent = NULL;
	ctx->post = NULL;
	ctx->lpost = NULL;
	ctx->flags = 0;
	ctx->gap = 0;
	ctx->state = ABI_ST_EMUL;
#if defined(ABI_ARCH_MIPS) || defined(ABI_ARCH_SPARC) || defined(ABI_ARCH_PPC)
	ctx->sv_fix = false;
#endif
	abi_save_regs(ctx, regs);

	/* calls made by our signal trampoline, see signal.c */
	tramp = abi_regs_pc(regs) - abi_sc_insn_len(regs) - abi_tramp_of(p, regs);
	if (unlikely(tramp < ABI_TRAMP_END)) {
		ctx->nr = tramp;
#ifdef ABI_ARCH_X86_64
		ctx->nr &= 15;		/* 32-bit: +16 */
#else
		ctx->nr &= 31;		/* 32-bit: +32 */
#endif
		memset(ctx->args, 0, sizeof(ctx->args));
		ret = abi_sig_trap(ctx);
		if (ctx->state == ABI_ST_NATIVE)
			return;
		goto done;
	}

	ret = p->decode(ctx);
	if (ctx->state == ABI_ST_NATIVE)
		return;		/* decode runs a native call first, see @decode */
	if (ret)
		goto done;

	if (abi_user32(regs))
		ent = ctx->nr < p->nsysent32 ? &p->sysent32[ctx->nr] : NULL;
	else
		ent = ctx->nr < p->nsysent ? &p->sysent[ctx->nr] : NULL;
	if (!ent || !ent->name) {
		if (abi_trace >= ABI_TRACE_UNIMPL)
			pr_info("%s[%d:%s] unimplemented system call %u\n",
				p->name, task_pid_nr(current), current->comm,
				ctx->nr);
		ret = -ENOSYS;
		goto done;
	}
	ctx->ent = ent;
	if (ent->handler)
		ret = ent->handler(ctx);
	else
		ret = abi_native(ctx, ent->native, ctx->args[0], ctx->args[1],
				 ctx->args[2], ctx->args[3], ctx->args[4],
				 ctx->args[5]);
	if (ctx->state == ABI_ST_NATIVE)
		return;
	if (ret == -ENOSYS && abi_trace == ABI_TRACE_UNIMPL)
		abi_trace_call(ctx, ret, " (unimplemented)");
done:
	abi_finish(ctx, ret, "");
#ifdef ABI_ARCH_MIPS
	/* syscall_trace_enter() overwrites v0 and a3 of a skipped call */
	ctx->sv_res[0] = regs->regs[2];
	ctx->sv_res[1] = regs->regs[3];
	ctx->sv_res[2] = regs->regs[7];
	ctx->sv_fix = true;
#elif defined(ABI_ARCH_SPARC)
	/* the entry fails the skipped call with -ENOSYS in %o0 and carry */
	ctx->sv_res[0] = regs->u_regs[UREG_I0];
	ctx->sv_res[2] = regs->tstate & ABI_TSTATE_CARRY;
	ctx->sv_fix = true;
#elif defined(ABI_ARCH_PPC)
	/* the exit path makes a Linux error of r3 if it looks like one */
	ctx->sv_res[0] = regs->gpr[3];
	ctx->sv_res[1] = regs->ccr & ABI_PPC_SO;
	ctx->sv_fix = true;
	/*
	 * an r0 set_result() gave (OpenBSD's error register) waits in dar,
	 * as the number does otherwise: the entry still reads r0
	 */
	if (regs->gpr[0] != ~0UL) {
		regs->dar = regs->gpr[0];
		regs->gpr[0] = ~0UL;
	}
#endif
}

/*
 * A native call was interrupted by a signal.  Decide whether the
 * foreign call is restarted or fails with EINTR, the way get_signal()
 * and handle_signal() would: the first pending signal that has a
 * handler decides.  We cannot leave this to the kernel since it would
 * restart with the native number and report EINTR in the Linux
 * convention.
 */
static bool abi_should_restart(long err)
{
	struct task_struct *tsk = current;
	bool restart = true;
	sigset_t pending;
	int sig;

	if (err == -ERESTARTNOINTR)
		return true;

	spin_lock_irq(&tsk->sighand->siglock);
	sigorsets(&pending, &tsk->pending.signal,
		  &tsk->signal->shared_pending.signal);
	sigandnsets(&pending, &pending, &tsk->blocked);
	for (sig = 1; sig <= _NSIG; sig++) {
		struct k_sigaction *ka;

		if (!sigismember(&pending, sig))
			continue;
		ka = &tsk->sighand->action[sig - 1];
		if (ka->sa.sa_handler == SIG_IGN ||
		    ka->sa.sa_handler == SIG_DFL)
			continue;
		restart = err == -ERESTARTSYS &&
			  (ka->sa.sa_flags & SA_RESTART);
		break;
	}
	spin_unlock_irq(&tsk->sighand->siglock);
	return restart;
}

#ifdef ABI_ARCH_SPARC
static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret);
#define ABI_SPARC_I0_ZERO	0x6162697a65726fUL	/* "abizero" */

/*
 * The entry has read tnpc for the return already: a pc set from here
 * on is applied later (sparc.c), as is the number register put back,
 * which abi_regs_skip() overwrote.  The tracepoint's ret is %o0, which
 * holds a positive errno with the carry set by now.
 */
void abi_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	unsigned long npc = regs->tnpc;
	struct abi_task *t;

	if (likely(!abi_per_foreign(current->personality & PER_MASK)))
		return;
	if (regs->u_regs[UREG_G1] == ABI_SPARC_I0_ZERO) {
		/* a new child, see abi_tp_fork() */
		regs->u_regs[UREG_I0] = 0;
		regs->u_regs[UREG_G1] = 0;
	}
	__abi_sys_exit(data, regs, abi_regs_ret(regs));
	t = abi_task_current(false);
	if (!t)
		return;
	if (regs->u_regs[UREG_G1] == ~0UL)
		regs->u_regs[UREG_G1] = t->ctx.sv_nr;
	if (regs->tnpc != npc)
		abi_sparc_resume_at(&t->ctx, regs->tnpc, regs->tnpc + 4);
}

static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret)
#elif defined(ABI_ARCH_PPC)
static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret);

/*
 * r0 is a user register again: put back what abi_regs_skip() moved
 * out of it (in regs->dar) once the core is done with the call.  The
 * tracepoint's ret is r3, which holds a positive errno by now.
 */
void abi_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	struct abi_task *t;

	if (likely(!abi_per_foreign(current->personality & PER_MASK)))
		return;
	if (regs->dsisr == ABI_PPC_CHILD)	/* see abi_tp_fork() */
		regs->gpr[3] = regs->orig_gpr3;
	__abi_sys_exit(data, regs, abi_regs_ret(regs));
	if (regs->gpr[0] == ~0UL)
		regs->gpr[0] = regs->dar;
	regs->dsisr = 0;
	/* r9-r12, which the entry lost (see core/ppc.c) */
	t = abi_task_current(false);
	if (t && t->ctx.sv_hi_ok && regs->nip == t->ctx.sv_hi_pc) {
		memcpy(&regs->gpr[9], t->ctx.sv_hi, sizeof(t->ctx.sv_hi));
		t->ctx.sv_hi_ok = false;
	}
}

static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret)
#elif defined(ABI_ARCH_RISCV)
static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret);

/* a7 is a user register again: put back what abi_regs_skip() kept */
void abi_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	if (likely(!abi_per_foreign(current->personality & PER_MASK)))
		return;
	__abi_sys_exit(data, regs, ret);
	if (regs->a7 == -1UL)
		regs->a7 = regs->badaddr;
	regs->badaddr = 0;
}

static void __abi_sys_exit(void *data, struct pt_regs *regs, long ret)
#else
void abi_sys_exit(void *data, struct pt_regs *regs, long ret)
#endif
{
	unsigned int per = current->personality & PER_MASK;
	const struct abi_personality *p;
	struct abi_task *t;
	struct abi_ctx *ctx;

	if (likely(!abi_per_foreign(per)))
		return;
	t = abi_task_current(false);
	if (!t) {
		/* a new task returning from fork()/clone() for the first time */
		rcu_read_lock();
		p = rcu_dereference(abi_pers[per]);
		if (p && p->fork_return && try_module_get(p->owner)) {
			rcu_read_unlock();
			p->fork_return(regs);
			module_put(p->owner);
		} else {
			rcu_read_unlock();
		}
		return;
	}
	ctx = &t->ctx;
#ifdef ABI_ARCH_SPARC
	if (ctx->sv_fix) {
		/* the result of a call emulated at sys_enter, see there */
		ctx->sv_fix = false;
		regs->u_regs[UREG_I0] = ctx->sv_res[0];
		regs->tstate = (regs->tstate & ~ABI_TSTATE_CARRY) | ctx->sv_res[2];
		regs->u_regs[UREG_G1] = ctx->sv_nr;
		return;
	}
#endif
#ifdef ABI_ARCH_PPC
	if (ctx->sv_fix) {
		/* the result of a call emulated at sys_enter, see there */
		ctx->sv_fix = false;
		regs->gpr[3] = ctx->sv_res[0];
		regs->ccr = (regs->ccr & ~ABI_PPC_SO) | ctx->sv_res[1];
		return;
	}
#endif
#ifdef ABI_ARCH_MIPS
	if (ctx->sv_fix) {
		/* the result of a call emulated at sys_enter, see there */
		ctx->sv_fix = false;
		regs->regs[2] = ctx->sv_res[0];
		regs->regs[3] = ctx->sv_res[1];
		regs->regs[7] = ctx->sv_res[2];
		regs->regs[0] = 0;
		return;
	}
	if (ctx->sv_reissue == ABI_RE_PENDING) {
		abi_reissue(ctx, regs);
		return;
	}
	if (ctx->sv_reissue == ABI_RE_RUNNING)
		ctx->sv_reissue = 0;
#endif

	if (t->exec_mm) {
		struct mm_struct *mm = t->exec_mm;
		bool setup = t->exec_setup;

		t->exec_mm = NULL;
		t->exec_setup = false;
		if (mm == current->mm) {
			/* This is the return into a freshly loaded image. */
			ctx->state = ABI_ST_IDLE;
			kfree(t->priv);
			t->priv = NULL;
			p = abi_task_bind(t, per);
#ifdef ABI_ARCH_SPARC
			/* its system calls go through the page, see sparc.c */
			if (p && abi_tramp_map(abi_tramp_of(p, regs)))
				pr_warn_ratelimited("no trampoline page\n");
#endif
#ifdef ABI_ARCH_PPC
			/*
			 * the kernel enters signal handlers by function
			 * descriptor unless the task is an ELFv2 one: the
			 * trampoline's entry is a plain address
			 */
			if (!abi_user32(regs))
				set_thread_flag(TIF_ELF2ABI);
			if (p && (abi_user32(regs) || p->ppc_hi64))
				abi_ppc_watch_mm();	/* r9-r12 */
#endif
			if (p && setup && p->exec_setup)
				p->exec_setup(regs);
			/* (32-bit programs need no traps: compat32.c) */
			if (p && (p->trap || p->catch_sigs) &&
			    !abi_user32(regs))
				abi_trap_setup(p);
			return;
		}
	}

	if (ctx->state != ABI_ST_NATIVE)
		return;
	ctx->regs = regs;
	if (ctx->flags & ABI_F_NORESULT) {
		/* sigreturn: the registers are those of the old context */
#ifdef ABI_ARCH_SPARC
		unsigned long g1 = regs->u_regs[UREG_G1];

		abi_finish(ctx, 0, " (native)");
		regs->u_regs[UREG_G1] = g1;	/* (not the call's) */
#else
		abi_finish(ctx, 0, " (native)");
#endif
		return;
	}
	abi_restore_regs(ctx, regs);

	switch (ret) {
	case -ERESTARTSYS:
	case -ERESTARTNOINTR:
	case -ERESTARTNOHAND:
	case -ERESTART_RESTARTBLOCK:
		if (!(ctx->flags & ABI_F_NORESTART) &&
		    abi_should_restart(ret)) {
			/* Back up onto the syscall instruction. */
			ctx->state = ABI_ST_IDLE;
			abi_back_up(ctx, regs);
			if (abi_trace >= ABI_TRACE_CALLS)
				abi_trace_call(ctx, ret, " (restart)");
			if (ctx->pers->no_result)
				ctx->pers->no_result();
			return;
		}
		ret = -EINTR;
		break;
	}

	if (ctx->lpost)
		ret = ctx->lpost(ctx, ret);
	if (ctx->post)
		ret = ctx->post(ctx, ret);
	if (ctx->flags & ABI_F_REDO) {
		/* the handler has more native work to do: enter it again */
		ctx->state = ABI_ST_IDLE;
		abi_back_up(ctx, regs);
		return;
	}
	abi_finish(ctx, ret, " (native)");
}

#ifdef ABI_ARCH_ARM64
/*
 * On arm64 a new task goes back to user space without passing the
 * sys_exit tracepoint, so its fork_return runs as task work instead:
 * queued here before the child first runs, run on its way out.
 */
struct abi_fork_work {
	struct callback_head cb;
	const struct abi_personality *pers;
};

static void abi_fork_work_fn(struct callback_head *cb)
{
	struct abi_fork_work *w = container_of(cb, struct abi_fork_work, cb);

	w->pers->fork_return(current_pt_regs());
	module_put(w->pers->owner);
	kfree(w);
}

static void abi_fork_queue(const struct abi_personality *p,
			   struct task_struct *child)
{
	struct abi_fork_work *w;

	if (!p->fork_return || !try_module_get(p->owner))
		return;
	w = kmalloc(sizeof(*w), GFP_ATOMIC);
	if (w) {
		init_task_work(&w->cb, abi_fork_work_fn);
		w->pers = p;
		if (!task_work_add(child, &w->cb, TWA_RESUME))
			return;
		kfree(w);
	}
	module_put(p->owner);
}
#endif

/*
 * The child's registers are a copy of the parent's, which currently
 * hold a rewritten native clone()/fork() call.  Called in the parent,
 * before the child runs.
 */
void abi_tp_fork(void *data, struct task_struct *parent,
		 struct task_struct *child)
{
	unsigned int per = current->personality & PER_MASK;
	struct pt_regs *regs;
	struct abi_task *t;

	if (likely(!abi_per_foreign(per)))
		return;
	rcu_read_lock();
	t = abi_task_current(false);
	rcu_read_unlock();
	if (!t || t->ctx.state != ABI_ST_NATIVE || !t->pers)
		return;

	regs = task_pt_regs(child);
	{
		/* the child's result, which copy_thread() has set */
		unsigned long ret = abi_regs_ret(regs);

		abi_restore_regs(&t->ctx, regs);
		abi_regs_set_ret(regs, ret);
	}
	abi_regs_skip(regs);
#ifdef ABI_ARCH_SPARC
	regs->u_regs[UREG_G1] = t->ctx.sv_nr;
	/* (the child leaves through ret_sys_call: tnpc is its pc) */
	if (t->ctx.sv_gret)
		abi_regs_set_pc(regs, t->ctx.sv_gret);
#endif
	if (t->pers->fork_child)
		t->pers->fork_child(&t->ctx, regs);
#ifdef ABI_ARCH_SPARC
	/*
	 * ret_from_fork takes a child with %o0 0 for a kernel thread: it
	 * gets its 0 at its first sys_exit instead, marked in %g1 (which
	 * the system call stubs load each time)
	 */
	if (!regs->u_regs[UREG_I0]) {
		regs->u_regs[UREG_I0] = 1;
		regs->u_regs[UREG_G1] = ABI_SPARC_I0_ZERO;
	}
#endif
#ifdef ABI_ARCH_PPC
	/*
	 * ret_from_fork returns 0 in r3 through the system call exit: the
	 * child's own r3 is put back at its sys_exit (see there)
	 */
	regs->orig_gpr3 = regs->gpr[3];
	regs->dsisr = ABI_PPC_CHILD;
#endif
	if (t->pers->fork_task)
		t->pers->fork_task(&t->ctx, child);
#ifdef ABI_ARCH_ARM64
	abi_fork_queue(t->pers, child);
#endif
}
