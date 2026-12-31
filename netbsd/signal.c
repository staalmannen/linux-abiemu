// SPDX-License-Identifier: GPL-2.0
/*
 * abi_netbsd - signals
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <asm/unistd.h>
#include <asm/sigcontext.h>

#include "netbsd.h"

struct netbsd_sigaction {
	u64	handler;
	u32	sa_mask[4];
	int	sa_flags;
};

/* same bits as FreeBSD */
static const struct abi_flagmap netbsd_saflags[] = {
	{ 0x0001, SA_ONSTACK }, { 0x0002, SA_RESTART },
	{ 0x0004, SA_RESETHAND }, { 0x0008, SA_NOCLDSTOP },
	{ 0x0010, SA_NODEFER }, { 0x0020, SA_NOCLDWAIT },
	{ 0x0040, SA_SIGINFO }, { 0 }
};

static long netbsd_sigaction_post(struct abi_ctx *ctx, long ret)
{
	struct netbsd_sigaction nsa = { 0 };
	struct abi_sigact old;

	if (ret || !ctx->args[2])
		return ret;
	if (abi_sigaction_old(ctx, &old))
		return -EFAULT;
	nsa.handler = old.handler;
	nsa.sa_flags = abi_flags_from_linux(netbsd_saflags, old.flags);
	abi_bsd_sigset_from_linux(old.mask, nsa.sa_mask);
	if (abi_user32(ctx->regs)) {	/* a 32-bit handler pointer */
		void __user *u = (void __user *)ctx->args[2];

		return put_user((u32)nsa.handler, (u32 __user *)u) ||
		       copy_to_user(u + 4, (u8 *)&nsa + 8, sizeof(u32[4]) + sizeof(int)) ? -EFAULT : 0;
	}
	return copy_to_user((void __user *)ctx->args[2], &nsa, sizeof(nsa)) ?
		-EFAULT : 0;
}

/*
 * __sigaction_sigtramp(int sig, const struct sigaction *nsa,
 *			struct sigaction *osa, const void *tramp, int vers)
 *
 * The trampoline libc passes is not used: handlers return into ours.
 */
long netbsd_sys_sigaction(struct abi_ctx *ctx)
{
	int lsig = abi_bsd_sig_to_linux(ctx->args[0]);
	struct netbsd_sigaction nsa;
	struct abi_sigact act;

	if (lsig <= 0)
		return -EINVAL;
	if (ctx->args[1] && abi_user32(ctx->regs)) {
		void __user *u = (void __user *)ctx->args[1];
		u32 h;

		if (get_user(h, (u32 __user *)u) ||
		    copy_from_user((u8 *)&nsa + 8, u + 4, sizeof(u32[4]) + sizeof(int)))
			return -EFAULT;
		nsa.handler = h;
	} else if (ctx->args[1] &&
		   copy_from_user(&nsa, (void __user *)ctx->args[1], sizeof(nsa))) {
		return -EFAULT;
	}
	if (ctx->args[1]) {
		act.handler = nsa.handler;
		act.flags = abi_flags_to_linux(netbsd_saflags, nsa.sa_flags);
		act.mask = abi_bsd_sigset_to_linux(nsa.sa_mask);
	}
	ctx->post = netbsd_sigaction_post;
	return abi_sigaction(ctx, lsig, ctx->args[1] ? &act : NULL,
			     ctx->args[2] != 0);
}

long netbsd_sys_sigsuspend(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return -EFAULT;
	if (abi_put_lsigset(ctx, abi_bsd_sigset_to_linux(set), gset))
		return -EFAULT;
	return abi_native2(ctx, __NR_rt_sigsuspend, (unsigned long)gset,
			   ABI_SIGSET_SIZE);
}

static long netbsd_sigpending_post(struct abi_ctx *ctx, long ret)
{
	u32 set[4] = { 0 };
	u64 lset;

	if (ret)
		return ret;
	if (abi_get_lsigset(ctx, &lset, (u64 __user *)ctx->priv[0]))
		return -EFAULT;
	abi_bsd_sigset_from_linux(lset, set);
	return copy_to_user((void __user *)ctx->args[0], set, sizeof(set)) ?
		-EFAULT : 0;
}

long netbsd_sys_sigpending(struct abi_ctx *ctx)
{
	void __user *gset = abi_gap_sigset(ctx);

	ctx->priv[0] = (unsigned long)gset;
	ctx->post = netbsd_sigpending_post;
	return abi_native2(ctx, __NR_rt_sigpending, (unsigned long)gset,
			   ABI_SIGSET_SIZE);
}

/*
 * Signal frames
 */
struct netbsd_siginfo {
	int	nsi_signo, nsi_code, nsi_errno, nsi_pad;
	union {
		struct { s32 pid; u32 uid; u64 value; } rt;
		struct { s32 pid; u32 uid; int status; u64 utime, stime; } child;
		struct { u64 addr; int trap; } fault;
		u8 pad[112];
	};
};

#define NETBSD_UC_SIGMASK	0x01
#define NETBSD_UC_STACK		0x02
#define NETBSD_UC_CPU		0x04
#define NETBSD_SI_USER		0
#define NETBSD_SI_QUEUE		(-1)
#define NETBSD_SS_ONSTACK	1

static void __maybe_unused netbsd_fill_siginfo(struct netbsd_siginfo *si, int lsig,
				const kernel_siginfo_t *info, int trapno)
{
	si->nsi_signo = abi_bsd_sig_from_linux(lsig);
	si->nsi_errno = info->si_errno;
	si->nsi_code = info->si_code == SI_QUEUE ? NETBSD_SI_QUEUE :
		       info->si_code <= 0 ? NETBSD_SI_USER : info->si_code;
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		si->fault.addr = (unsigned long)info->si_addr;
		si->fault.trap = trapno;
		break;
	case SIGCHLD:
		si->child.pid = info->si_pid;
		si->child.uid = info->si_uid;
		si->child.status = info->si_code == CLD_EXITED ?
			info->si_status : abi_bsd_sig_from_linux(info->si_status);
		break;
	default:
		si->rt.pid = info->si_pid;
		si->rt.uid = info->si_uid;
		si->rt.value = (unsigned long)info->si_ptr;
	}
}

#ifdef ABI_ARCH_ARM64
/*
 * arm64 frames: NetBSD pushes the siginfo, then the ucontext above it,
 * and enters the handler with x0 the signal, x1 the siginfo, x2 (and
 * x28) the ucontext and lr at the trampoline (ours, not libc's: theirs
 * calls setcontext on x28, which would work too).  The FP/SIMD
 * registers stay in the Linux frame (no _UC_FPU).
 */
#define NETBSD_NGREG	35	/* x0-x30, sp, pc, spsr, tpidr */
#define NB_SP		31
#define NB_PC		32
#define NB_SPSR		33
#define NB_TPIDR	34

struct netbsd_ucontext {
	u32	uc_flags;
	u32	pad0;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp;
	u64	ss_size;
	s32	ss_flags;
	u32	pad1;
	struct {
		u64	gregs[NETBSD_NGREG];
		u8	qregs[32][16] __aligned(16);
		u32	fpcr, fpsr;
		u64	spare[8];
	} __aligned(16);
};

struct netbsd_sigframe {
	struct netbsd_siginfo	si;
	struct netbsd_ucontext	uc;
	u64			magic;
	u64			lframe;
};

#define NETBSD_FRAME_MAGIC	0x6162696e65746273ULL

#ifdef CONFIG_COMPAT
/*
 * 32-bit arm frames (AArch32 tasks): NetBSD's struct sigframe_siginfo
 * { siginfo; ucontext }; the handler gets r0 the signal, r1 the
 * siginfo, r2 (and r5, for libc's trampoline) the ucontext, sp the
 * frame and lr our trampoline.  The siginfo union starts at 16 there
 * (it holds a uint64_t), the mcontext at 40; the VFP registers stay in
 * the Linux frame.
 */
struct netbsd_siginfo_arm {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 uid; u32 value; } rt;
		struct { s32 pid; u32 uid; s32 status; } child;
		struct { u32 addr; s32 trap; } fault;
		u8 _pad[112];
	};
};

struct netbsd_ucontext_arm {
	u32	uc_flags, uc_link;
	u32	uc_sigmask[4];
	u32	ss_sp, ss_size;
	s32	ss_flags;
	u32	pad0;
	u32	gregs[ABI_ARM_NREG];	/* r0-r15, cpsr */
	u32	pad1;
	u32	vfp[68];		/* fpscr, fstmx[32] (8-aligned), fpsid */
	u32	tlsbase, user_tpid;
	u32	uc_pad[2];		/* _UC_MACHINE_PAD, alignment */
};

struct netbsd_sigframe_arm {
	struct netbsd_siginfo_arm	si;
	struct netbsd_ucontext_arm	uc;
	u32				magic, lframe;
};

#define NETBSD_FRAME_MAGIC_ARM	0x6162696e	/* "abin" */
#define NETBSD_UC_SETSTACK	0x20000
#define NETBSD_UC_CLRSTACK	0x40000
#define NETBSD_UC_TLSBASE	0x80000

static int netbsd_sig_deliver_arm(struct abi_ctx *ctx, int lsig,
				  unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct netbsd_sigframe_arm *f;
	struct abi_bsd_sigarm s;
	unsigned long sp;
	s32 *l = s.info;
	int err;

	BUILD_BUG_ON(sizeof(struct netbsd_ucontext_arm) != 400 ||
		     offsetof(struct netbsd_ucontext_arm, gregs) != 40 ||
		     sizeof(struct netbsd_siginfo_arm) != 128);
	err = abi_bsd_sigarm_get(lframe, &s);
	if (err)
		return err;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	sp = (lframe - sizeof(*f)) & ~7UL;
	f->magic = NETBSD_FRAME_MAGIC_ARM;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_CPU |
			 NETBSD_UC_TLSBASE |
			 (s.onstack ? NETBSD_UC_SETSTACK : NETBSD_UC_CLRSTACK);
	abi_bsd_sigset_from_linux(s.lmask, f->uc.uc_sigmask);
	f->uc.ss_sp = s.ss_sp;
	f->uc.ss_size = s.ss_size;
	f->uc.ss_flags = s.onstack ? NETBSD_SS_ONSTACK : 0;
	memcpy(f->uc.gregs, s.r, sizeof(s.r));
	f->uc.tlsbase = current->thread.uw.tp_value;

	f->si.signo = abi_bsd_sig_from_linux(lsig);
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_QUEUE ? NETBSD_SI_QUEUE :
		     l[2] <= 0 ? NETBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trap = s.trapno;
		break;
	case SIGCHLD:
		f->si.child.pid = l[3];
		f->si.child.uid = l[4];
		f->si.child.status = l[2] == CLD_EXITED ? l[5] :
				     abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.rt.pid = l[3];
		f->si.rt.uid = l[4];
		f->si.rt.value = l[5];
	}

	err = -EFAULT;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->regs[0] = f->si.signo;
	regs->regs[1] = sp + offsetof(struct netbsd_sigframe_arm, si);
	regs->regs[2] = sp + offsetof(struct netbsd_sigframe_arm, uc);
	regs->regs[5] = regs->regs[2];
	abi_bsd_sigarm_enter(regs, handler, sp);
	err = 0;
out:
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame_arm(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe_arm, uc);
	struct netbsd_sigframe_arm *f;
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC_ARM)
		goto out;
	ret = abi_bsd_sigarm_put(ctx, f->lframe, f->uc.gregs,
				 abi_bsd_sigset_to_linux(f->uc.uc_sigmask));
out:
	kfree(f);
	return ret;
}
#endif

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct netbsd_sigframe *f;
	struct sigcontext *sc;
	unsigned long sp;
	int err = -EFAULT;

#ifdef CONFIG_COMPAT
	if (abi_user32(regs))
		return netbsd_sig_deliver_arm(ctx, lsig, handler, lframe);
#endif
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, ABI_SIGFRAME_COPY))
		goto out;
	sc = &lf->uc.uc_mcontext;
	f->magic = NETBSD_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_STACK | NETBSD_UC_CPU;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.ss_size = lf->uc.uc_stack.ss_size;
	f->uc.ss_flags = (lf->uc.uc_stack.ss_flags & SS_ONSTACK) ?
			 NETBSD_SS_ONSTACK : 0;
	memcpy(f->uc.gregs, sc->regs, 31 * 8);
	f->uc.gregs[NB_SP] = sc->sp;
	f->uc.gregs[NB_PC] = sc->pc;
	f->uc.gregs[NB_SPSR] = sc->pstate;
	f->uc.gregs[NB_TPIDR] = current->thread.uw.tp_value;
	netbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->pc = handler;
	regs->regs[0] = f->si.nsi_signo;
	regs->regs[1] = sp + offsetof(struct netbsd_sigframe, si);
	regs->regs[2] = sp + offsetof(struct netbsd_sigframe, uc);
	regs->regs[28] = regs->regs[2];
	regs->regs[30] = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe, uc);
	struct netbsd_sigframe *f;
	struct ucontext __user *luc;
	struct sigcontext *sc;
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	sc = kmalloc(sizeof(*sc), GFP_KERNEL);
	if (!f || !sc)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(sc, &luc->uc_mcontext,
			   offsetof(struct sigcontext, __reserved)))
		goto out;
	memcpy(sc->regs, f->uc.gregs, 31 * 8);
	sc->sp = f->uc.gregs[NB_SP];
	sc->pc = f->uc.gregs[NB_PC];
	sc->pstate = f->uc.gregs[NB_SPSR];	/* checked by rt_sigreturn */
	if (copy_to_user(&luc->uc_mcontext, sc,
			 offsetof(struct sigcontext, __reserved)) ||
	    put_user(abi_bsd_sigset_to_linux(f->uc.uc_sigmask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	kfree(sc);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long netbsd_sig_return(struct abi_ctx *ctx)
{
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		return netbsd_sigreturn_frame_arm(ctx, (u32)ctx->regs->regs[13] +
				offsetof(struct netbsd_sigframe_arm, uc));
#endif
	return netbsd_sigreturn_frame(ctx, ctx->regs->sp +
				      offsetof(struct netbsd_sigframe, uc));
}

long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	long ret;

#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		ret = netbsd_sigreturn_frame_arm(ctx, ctx->args[0]);
	else
#endif
		ret = netbsd_sigreturn_frame(ctx, ctx->args[0]);

	return ret == -EINVAL ? -ENOSYS : ret;
}
#elif defined(ABI_ARCH_MIPS)
/*
 * mips: N32 programs (NetBSD's mips64el userland; no n64 frames yet).
 * NetBSD's struct sigframe_siginfo { siginfo; ucontext }: the siginfo
 * as on 32-bit arm (its union at 16), the ucontext's mcontext at 40:
 * r0-r31, mdlo, mdhi, cause, epc and sr as 64-bit words, then the FP
 * registers (which stay in the Linux frame: no _UC_FPU) and the TLS
 * base, which is UserLocal.  The handler gets a0 the signal, a1 the
 * siginfo, a2 the ucontext, t9 its own address, sp the frame and ra
 * our trampoline.
 */
#define NB_NGREG	37
#define NB_MDLO		32
#define NB_MDHI		33
#define NB_EPC		35
#define NETBSD_UC_SETSTACK	0x10000
#define NETBSD_UC_CLRSTACK	0x20000
#define NETBSD_UC_TLSBASE	0x40000

struct netbsd_siginfo_n32 {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 uid; u32 value; } rt;
		struct { s32 pid; u32 uid; s32 status; } child;
		struct { u32 addr; s32 trap; } fault;
		u8 _pad[112];
	};
};

struct netbsd_ucontext_n32 {
	u32	uc_flags, uc_link;
	u32	uc_sigmask[4];
	u32	ss_sp, ss_size;
	s32	ss_flags;
	u32	pad0;
	u64	gregs[NB_NGREG];
	u64	fpregs[33];		/* f0-f31, fcsr */
	u64	tlsbase;
	u32	uc_pad[14];		/* _UC_MACHINE_PAD */
};

struct netbsd_sigframe_n32 {
	struct netbsd_siginfo_n32	si;
	struct netbsd_ucontext_n32	uc;
	u32				magic, lframe;
};

#define NETBSD_FRAME_MAGIC_N32	0x6162696e	/* "abin" */

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe_n32 *lf;
	struct netbsd_sigframe_n32 *f;
	struct sigcontext *sc;
	unsigned long sp;
	bool onstack;
	s32 *l;
	int i, err = -EFAULT;

	BUILD_BUG_ON(sizeof(struct netbsd_ucontext_n32) != 664 ||
		     offsetof(struct netbsd_ucontext_n32, gregs) != 40 ||
		     sizeof(struct netbsd_siginfo_n32) != 128 ||
		     offsetof(struct abi_linux_ucontext_n32, uc_mcontext) != 24);
	if (!abi_user32(regs))
		return -ENOSYS;
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	sc = &lf->uc.uc_mcontext;
	l = lf->info;		/* signo, code, errno (mips order), ... */
	onstack = lf->uc.ss_flags & SS_ONSTACK;
	f->magic = NETBSD_FRAME_MAGIC_N32;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_CPU |
			 NETBSD_UC_TLSBASE |
			 (onstack ? NETBSD_UC_SETSTACK : NETBSD_UC_CLRSTACK);
	abi_bsd_sigset_from_linux((u64)lf->uc.uc_sigmask[1] << 32 |
				  lf->uc.uc_sigmask[0], f->uc.uc_sigmask);
	f->uc.ss_sp = lf->uc.ss_sp;
	f->uc.ss_size = lf->uc.ss_size;
	f->uc.ss_flags = onstack ? NETBSD_SS_ONSTACK : 0;
	for (i = 0; i < 32; i++)
		f->uc.gregs[i] = sc->sc_regs[i];
	f->uc.gregs[NB_MDLO] = sc->sc_mdlo;
	f->uc.gregs[NB_MDHI] = sc->sc_mdhi;
	f->uc.gregs[NB_EPC] = sc->sc_pc;
	f->uc.tlsbase = current_thread_info()->tp_value;

	f->si.signo = abi_bsd_sig_from_linux(lsig);
	f->si.errno_ = l[2];
	f->si.code = l[1] == SI_QUEUE ? NETBSD_SI_QUEUE :
		     l[1] <= 0 ? NETBSD_SI_USER : l[1];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		break;
	case SIGCHLD:
		f->si.child.pid = l[3];
		f->si.child.uid = l[4];
		f->si.child.status = l[1] == CLD_EXITED ? l[5] :
				     abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.rt.pid = l[3];
		f->si.rt.uid = l[4];
		f->si.rt.value = l[5];
	}

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->regs[4] = f->si.signo;
	regs->regs[5] = sp + offsetof(struct netbsd_sigframe_n32, si);
	regs->regs[6] = sp + offsetof(struct netbsd_sigframe_n32, uc);
	regs->regs[25] = handler;
	regs->regs[29] = sp;
	regs->regs[31] = ABI_TRAMP_RETURN32;
	regs->cp0_epc = handler;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe_n32, uc);
	struct abi_linux_ucontext_n32 __user *luc;
	struct netbsd_sigframe_n32 *f;
	struct sigcontext *sc;
	u64 lmask;
	long ret = -ENOMEM;
	int i;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	sc = kmalloc(sizeof(*sc), GFP_KERNEL);
	if (!f || !sc)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC_N32)
		goto out;
	luc = (void __user *)((unsigned long)f->lframe +
			      offsetof(struct abi_linux_sigframe_n32, uc));
	ret = -EFAULT;
	if (copy_from_user(sc, &luc->uc_mcontext, sizeof(*sc)))
		goto out;
	for (i = 1; i < 32; i++)
		sc->sc_regs[i] = f->uc.gregs[i];
	sc->sc_mdlo = f->uc.gregs[NB_MDLO];
	sc->sc_mdhi = f->uc.gregs[NB_MDHI];
	sc->sc_pc = f->uc.gregs[NB_EPC];
	lmask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
	if (copy_to_user(&luc->uc_mcontext, sc, sizeof(*sc)) ||
	    put_user((u32)lmask, &luc->uc_sigmask[0]) ||
	    put_user((u32)(lmask >> 32), &luc->uc_sigmask[1]))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	kfree(sc);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long netbsd_sig_return(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return -ENOSYS;
	return netbsd_sigreturn_frame(ctx, (u32)ctx->regs->regs[29] +
				offsetof(struct netbsd_sigframe_n32, uc));
}

long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	long ret = -ENOSYS;

	if (abi_user32(ctx->regs))
		ret = netbsd_sigreturn_frame(ctx, ctx->args[0]);
	return ret == -EINVAL ? -ENOSYS : ret;
}
#elif defined(ABI_ARCH_SPARC)
/*
 * sparc64.  NetBSD's struct sigframe_siginfo { siginfo; ucontext } sits
 * CC64FSZ (176) bytes above the handler's %sp+BIAS, where its libc's
 * __sigtramp_siginfo_2 finds the ucontext.  The mcontext (at 64: it is
 * 16 byte aligned) holds %ccr, pc, npc, %y, %g1-%g7, %o0-%o7, %asi and
 * %fprs; the FP registers stay in the Linux frame (no _UC_FPU).  The
 * handler gets %o0 the signal, %o1 the siginfo, %o2 the ucontext and
 * %o7 our trampoline - 8.
 *
 * setcontext() goes back through the kernel's own rt_sigreturn: into
 * the Linux frame of a signal, or else a frame made for it below the
 * stack, so that Linux flushes the register windows (longjmp() is a
 * setcontext() on NetBSD/sparc64).
 */
#define NB_CC64FSZ	176
#define NB_REG_CCR	0
#define NB_REG_PC	1
#define NB_REG_NPC	2
#define NB_REG_Y	3
#define NB_REG_G1	4
#define NB_REG_G7	10
#define NB_REG_O0	11
#define NB_REG_ASI	19
#define NB_NGREG	21
#define NETBSD_UC_SETSTACK	0x10000		/* _UC_MD_BIT16 */
#define NETBSD_UC_CLRSTACK	0x20000
#define NETBSD_UC_TLSBASE	0x80000		/* _UC_MD_BIT19 */

struct netbsd_siginfo64 {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 uid; u64 value; } rt;
		struct { s32 pid; u32 uid; s32 status; } child;
		struct { u64 addr; s32 trap; } fault;
		u8 _pad[112];
	};
};

struct netbsd_ucontext64 {
	u32	uc_flags, pad0;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp, ss_size;
	s32	ss_flags, pad1;
	u64	pad2;			/* (the mcontext is 16 byte aligned) */
	u64	gregs[NB_NGREG];
	u64	gwins;
	u64	fpregs[36];		/* (__fpregset_t: 288 bytes) */
	u64	xrs[2];
	u64	asrs[16];
	u64	uc_pad[8];		/* _UC_MACHINE_PAD */
};

struct netbsd_sigframe64 {
	struct netbsd_siginfo64		si;
	struct netbsd_ucontext64	uc;
	u64				magic, lframe;
};

#define NETBSD_FRAME_MAGIC64	0x6162696e65746273ULL	/* "abinetbs" */

/* the registers as they were at the system call */
static void netbsd_call_regs(struct abi_ctx *ctx, struct pt_regs *pr)
{
	int i;

	for (i = 1; i < 16; i++)
		pr->u_regs[i] = ctx->sv_x[i];
	pr->u_regs[UREG_G1] = ctx->sv_nr;
}

/* the registers of a ucontext over those of a pt_regs */
static void netbsd_uc_regs(const struct netbsd_ucontext64 *uc,
			   struct pt_regs *pr)
{
	int i;

	if (uc->uc_flags & NETBSD_UC_CPU) {
		for (i = 1; i < 16; i++)
			if (i != UREG_G7)
				pr->u_regs[i] = uc->gregs[NB_REG_G1 + i - 1];
		pr->tpc = uc->gregs[NB_REG_PC];
		pr->tnpc = uc->gregs[NB_REG_NPC];
		pr->y = uc->gregs[NB_REG_Y];
		pr->tstate = (pr->tstate & ~(TSTATE_ICC | TSTATE_XCC | TSTATE_ASI)) |
			     ((uc->gregs[NB_REG_CCR] & 0xff) << 32) |
			     ((uc->gregs[NB_REG_ASI] & 0xff) << 24);
	}
	if (uc->uc_flags & NETBSD_UC_TLSBASE)
		pr->u_regs[UREG_G7] = uc->gregs[NB_REG_G7];
}

static void netbsd_regs_uc(const struct pt_regs *pr,
			   struct netbsd_ucontext64 *uc)
{
	int i;

	for (i = 1; i < 16; i++)
		uc->gregs[NB_REG_G1 + i - 1] = pr->u_regs[i];
	uc->gregs[NB_REG_CCR] = (pr->tstate >> 32) & 0xff;
	uc->gregs[NB_REG_PC] = pr->tpc;
	uc->gregs[NB_REG_NPC] = pr->tnpc;
	uc->gregs[NB_REG_Y] = pr->y;
	uc->gregs[NB_REG_ASI] = (pr->tstate >> 24) & 0xff;
}

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct netbsd_sigframe64 *f;
	unsigned long sp;
	bool onstack;
	s32 *l;
	int err = -EFAULT;

	BUILD_BUG_ON(offsetof(struct netbsd_ucontext64, gregs) != 64 ||
		     sizeof(struct netbsd_ucontext64) != 736 ||
		     sizeof(struct netbsd_siginfo64) != 128);
	if (abi_user32(regs))
		return -ENOSYS;
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, ABI_SIGFRAME_COPY))
		goto out;
	l = (s32 *)&lf->info;	/* signo, errno, code, pad, ... */
	onstack = lf->stack.ss_flags & SS_ONSTACK;
	f->magic = NETBSD_FRAME_MAGIC64;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_CPU |
			 NETBSD_UC_TLSBASE |
			 (onstack ? NETBSD_UC_SETSTACK : NETBSD_UC_CLRSTACK);
	abi_bsd_sigset_from_linux(lf->mask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->stack.ss_sp;
	f->uc.ss_size = lf->stack.ss_size;
	f->uc.ss_flags = onstack ? NETBSD_SS_ONSTACK : 0;
	netbsd_regs_uc(&lf->regs, &f->uc);

	f->si.signo = abi_bsd_sig_from_linux(lsig);
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_QUEUE ? NETBSD_SI_QUEUE :
		     l[2] <= 0 ? NETBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = *(u64 *)&l[4];
		break;
	case SIGCHLD:
		f->si.child.pid = l[4];
		f->si.child.uid = l[5];
		f->si.child.status = l[2] == CLD_EXITED ? l[6] :
				     abi_bsd_sig_from_linux(l[6]);
		break;
	default:
		f->si.rt.pid = l[4];
		f->si.rt.uid = l[5];
		f->si.rt.value = *(u64 *)&l[6];
	}

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->u_regs[UREG_I0] = f->si.signo;
	regs->u_regs[UREG_I1] = sp + offsetof(struct netbsd_sigframe64, si);
	regs->u_regs[UREG_I2] = sp + offsetof(struct netbsd_sigframe64, uc);
	regs->u_regs[UREG_I7] = ABI_TRAMP_RETURN - 8;
	abi_regs_set_sp(regs, sp - NB_CC64FSZ);
	abi_regs_set_pc(regs, handler);
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

/*
 * setcontext(uc): into the Linux frame of the signal whose ucontext it
 * is, or else into one made for it below the stack.
 */
static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe64, uc);
	struct netbsd_sigframe64 *f;
	struct abi_linux_sigframe *lf;
	unsigned long lframe;
	long ret = -ENOMEM;
	u64 mask;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	lf = kzalloc(sizeof(*lf), GFP_KERNEL);
	if (!f || !lf)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(&f->uc, (void __user *)uc, sizeof(f->uc)))
		goto out;
	if (!get_user(f->magic, (u64 __user *)(base +
				offsetof(struct netbsd_sigframe64, magic))) &&
	    f->magic == NETBSD_FRAME_MAGIC64 &&
	    !get_user(f->lframe, (u64 __user *)(base +
				offsetof(struct netbsd_sigframe64, lframe))) &&
	    !copy_from_user(lf, (void __user *)f->lframe, sizeof(*lf))) {
		lframe = f->lframe;
	} else {
		/* a context of the program's own: the registers of now */
		struct pt_regs *regs = ctx->regs;

		lframe = (abi_regs_sp(regs) - sizeof(*lf) - 256) & ~15UL;
		lf->regs = *regs;
		netbsd_call_regs(ctx, &lf->regs);
		lf->regs.tpc = regs->tnpc;
		lf->regs.tnpc = regs->tnpc + 4;
		lf->regs.tstate &= ~ABI_TSTATE_CARRY;
		lf->regs.u_regs[UREG_I0] = 0;
		lf->mask = current->blocked;
		lf->stack.ss_sp = (void __user *)current->sas_ss_sp;
		lf->stack.ss_size = current->sas_ss_size;
		lf->stack.ss_flags = current->sas_ss_flags;
	}
	netbsd_uc_regs(&f->uc, &lf->regs);
	if (f->uc.uc_flags & NETBSD_UC_SIGMASK) {
		mask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
		lf->mask.sig[0] = mask;
	}
	ret = -EINVAL;
	if ((lf->regs.tpc | lf->regs.tnpc) & 3)
		goto out;
	ret = -EFAULT;
	if (copy_to_user((void __user *)lframe, lf, sizeof(*lf)))
		goto out;
	ret = abi_sigreturn(ctx, lframe);
out:
	kfree(f);
	kfree(lf);
	return ret;
}

/* The handler returned into the trampoline: %sp is the handler's again. */
long netbsd_sig_return(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))
		return -ENOSYS;
	return netbsd_sigreturn_frame(ctx, abi_regs_sp(ctx->regs) +
				NB_CC64FSZ + offsetof(struct netbsd_sigframe64, uc));
}

long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))
		return -ENOSYS;
	return netbsd_sigreturn_frame(ctx, ctx->args[0]);
}

/* getcontext(ucontext_t *ucp): it returns 0 into the context */
long netbsd_sparc_getcontext(struct abi_ctx *ctx)
{
	struct netbsd_ucontext64 *uc;
	struct pt_regs pr = *ctx->regs;
	long ret = 0;

	if (abi_user32(ctx->regs))
		return -ENOSYS;
	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	netbsd_call_regs(ctx, &pr);
	pr.u_regs[UREG_I0] = 0;
	pr.tstate &= ~ABI_TSTATE_CARRY;
	/* it resumes where the call returns (the stubs' %g2/%g5 return) */
	pr.tpc = ctx->sv_gret ? ctx->sv_gret : ctx->regs->tnpc;
	pr.tnpc = pr.tpc + 4;
	uc->uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_CPU | NETBSD_UC_TLSBASE;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	netbsd_regs_uc(&pr, uc);
	if (copy_to_user((void __user *)ctx->args[0], uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}
#elif defined(ABI_ARCH_PPC)
/*
 * powerpc: 32-bit programs (NetBSD has no 64-bit powerpc release).
 * NetBSD pushes { siginfo; ucontext } below a 16-byte call frame and
 * enters the handler with r3 the signal, r4 the siginfo, r5 (and r30)
 * the ucontext and lr the trampoline (ours).  The siginfo's union is
 * at 16 (it holds a uint64_t), the mcontext at 48 (16-aligned): r0-r31,
 * cr, lr, pc, msr, ctr, xer, mq; the TLS base is r2.  The FP and vector
 * registers stay in the Linux frame (no _UC_FPU).
 */
enum { NB_CR = 32, NB_LR, NB_PC, NB_MSR, NB_CTR, NB_XER, NB_MQ, NB_NGREG };
#define NETBSD_UC_TLSBASE	0x00080000
#define NETBSD_UC_SETSTACK	0x00100000
#define NETBSD_UC_CLRSTACK	0x00200000

struct netbsd_siginfo_ppc {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 uid; u32 value; } rt;
		struct { s32 pid; u32 uid; s32 status; } child;
		struct { u32 addr; s32 trap; } fault;
		u8 _pad[112];
	};
};

struct netbsd_ucontext_ppc {
	u32	uc_flags, uc_link;
	u32	uc_sigmask[4];
	u32	ss_sp, ss_size;
	s32	ss_flags;
	u32	pad0[3];
	u32	gregs[NB_NGREG];
	u32	pad1;
	u64	fpregs[32];
	u32	fpscr, fpvalid;
	u8	vrf[528] __aligned(16);
} __aligned(16);

struct netbsd_sigframe_ppc {
	u32				callframe[4];
	struct netbsd_siginfo_ppc	si;
	struct netbsd_ucontext_ppc	uc;
	u32				magic, lframe;
};

#define NETBSD_FRAME_MAGIC_PPC	0x6162696e	/* "abin" */

/* the Linux mc_gregs to NetBSD's and back */
static const u8 nb_ppc_map[][2] = {
	{ NB_CR, PT_CCR }, { NB_LR, PT_LNK }, { NB_PC, PT_NIP },
	{ NB_MSR, PT_MSR }, { NB_CTR, PT_CTR }, { NB_XER, PT_XER },
};

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct netbsd_sigframe_ppc *f;
	struct abi_bsd_sigppc *s;
	unsigned long sp;
	s32 *l;
	int i, err = -ENOMEM;

	BUILD_BUG_ON(sizeof(struct netbsd_ucontext_ppc) != 1008 ||
		     offsetof(struct netbsd_ucontext_ppc, gregs) != 48 ||
		     offsetof(struct netbsd_ucontext_ppc, fpregs) != 208 ||
		     offsetof(struct netbsd_ucontext_ppc, vrf) != 480 ||
		     sizeof(struct netbsd_siginfo_ppc) != 128);
	if (!abi_user32(regs))
		return -ENOSYS;
	s = kmalloc(sizeof(*s), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!s || !f)
		goto out;
	err = abi_bsd_sigppc_get(lframe, s);
	if (err)
		goto out;
	l = s->info;
	f->magic = NETBSD_FRAME_MAGIC_PPC;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_CPU |
			 NETBSD_UC_TLSBASE |
			 (s->onstack ? NETBSD_UC_SETSTACK : NETBSD_UC_CLRSTACK);
	abi_bsd_sigset_from_linux(s->lmask, f->uc.uc_sigmask);
	f->uc.ss_sp = s->ss_sp;
	f->uc.ss_size = s->ss_size;
	f->uc.ss_flags = s->onstack ? NETBSD_SS_ONSTACK : 0;
	memcpy(f->uc.gregs, s->g, 32 * sizeof(u32));
	for (i = 0; i < ARRAY_SIZE(nb_ppc_map); i++)
		f->uc.gregs[nb_ppc_map[i][0]] = s->g[nb_ppc_map[i][1]];

	f->si.signo = abi_bsd_sig_from_linux(lsig);
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_QUEUE ? NETBSD_SI_QUEUE :
		     l[2] <= 0 ? NETBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trap = s->g[PT_TRAP];
		break;
	case SIGCHLD:
		f->si.child.pid = l[3];
		f->si.child.uid = l[4];
		f->si.child.status = l[2] == CLD_EXITED ? l[5] :
				     abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.rt.pid = l[3];
		f->si.rt.uid = l[4];
		f->si.rt.value = l[5];
	}

	err = -EFAULT;
	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->gpr[1] = sp;
	regs->gpr[3] = f->si.signo;
	regs->gpr[4] = sp + offsetof(struct netbsd_sigframe_ppc, si);
	regs->gpr[5] = sp + offsetof(struct netbsd_sigframe_ppc, uc);
	regs->gpr[30] = regs->gpr[5];
	regs->link = ABI_TRAMP_RETURN32;
	regs->nip = handler;
	err = 0;
out:
	kfree(s);
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe_ppc, uc);
	struct netbsd_sigframe_ppc *f;
	u32 g[ABI_PPC_NGREG] = { };
	long ret = -EFAULT;
	int i;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC_PPC)
		goto out;
	memcpy(g, f->uc.gregs, 32 * sizeof(u32));
	for (i = 0; i < ARRAY_SIZE(nb_ppc_map); i++)
		g[nb_ppc_map[i][1]] = f->uc.gregs[nb_ppc_map[i][0]];
	ret = abi_bsd_sigppc_put(ctx, f->lframe, g,
				 abi_bsd_sigset_to_linux(f->uc.uc_sigmask));
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: r1 is at the frame again. */
long netbsd_sig_return(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return -ENOSYS;
	return netbsd_sigreturn_frame(ctx, (u32)ctx->regs->gpr[1] +
				offsetof(struct netbsd_sigframe_ppc, uc));
}

long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	long ret = -ENOSYS;

	if (abi_user32(ctx->regs))
		ret = netbsd_sigreturn_frame(ctx, ctx->args[0]);
	return ret == -EINVAL ? -ENOSYS : ret;
}
#elif defined(ABI_ARCH_RISCV)
/*
 * riscv64 frames: NetBSD pushes the siginfo, then the ucontext above it,
 * and enters the handler with a0 the signal, a1 the siginfo, a2 the
 * ucontext and ra at the trampoline (ours, not libc's).  The mcontext's
 * registers are x1-x31 and then the pc; the FP registers stay in the
 * Linux frame (no _UC_FPU).
 */
#define NB_RV_PC	31

struct netbsd_ucontext {
	u32	uc_flags;
	u32	pad0;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp;
	u64	ss_size;
	s32	ss_flags;
	u32	pad1;
	u64	gregs[32];
	u64	fregs[33];
	u64	spare[7];
};

struct netbsd_sigframe {
	struct netbsd_siginfo	si;
	struct netbsd_ucontext	uc;
	u64			magic;
	u64			lframe;
};

#define NETBSD_FRAME_MAGIC	0x6162696e65746273ULL

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct netbsd_sigframe *f;
	unsigned long *x, sp;
	int err = -EFAULT;

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	x = (unsigned long *)&lf->uc.uc_mcontext.sc_regs;
	f->magic = NETBSD_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_STACK | NETBSD_UC_CPU;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.ss_size = lf->uc.uc_stack.ss_size;
	f->uc.ss_flags = (lf->uc.uc_stack.ss_flags & SS_ONSTACK) ?
			 NETBSD_SS_ONSTACK : 0;
	memcpy(f->uc.gregs, x + 1, 31 * 8);
	f->uc.gregs[NB_RV_PC] = x[0];
	netbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->epc = handler;
	regs->a0 = f->si.nsi_signo;
	regs->a1 = sp + offsetof(struct netbsd_sigframe, si);
	regs->a2 = sp + offsetof(struct netbsd_sigframe, uc);
	regs->ra = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe, uc);
	struct netbsd_sigframe *f;
	unsigned long luc, x[32];
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC)
		goto out;
	luc = f->lframe + offsetof(struct abi_linux_sigframe, uc);
	x[0] = f->uc.gregs[NB_RV_PC];
	memcpy(x + 1, f->uc.gregs, 31 * 8);
	ret = -EFAULT;
	if (copy_to_user((void __user *)(luc +
			 offsetof(struct ucontext, uc_mcontext.sc_regs)),
			 x, sizeof(x)) ||
	    put_user(abi_bsd_sigset_to_linux(f->uc.uc_sigmask),
		     (u64 __user *)(luc + offsetof(struct ucontext, uc_sigmask))))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long netbsd_sig_return(struct abi_ctx *ctx)
{
	return netbsd_sigreturn_frame(ctx, ctx->regs->sp +
				      offsetof(struct netbsd_sigframe, uc));
}

long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	long ret = netbsd_sigreturn_frame(ctx, ctx->args[0]);

	return ret == -EINVAL ? -ENOSYS : ret;
}
#else

enum {
	NR_RDI, NR_RSI, NR_RDX, NR_RCX, NR_R8, NR_R9, NR_R10, NR_R11, NR_R12,
	NR_R13, NR_R14, NR_R15, NR_RBP, NR_RBX, NR_RAX, NR_GS, NR_FS, NR_ES,
	NR_DS, NR_TRAPNO, NR_ERR, NR_RIP, NR_CS, NR_RFLAGS, NR_RSP, NR_SS,
	NR_NGREG
};

struct netbsd_ucontext {
	u32	uc_flags;
	u32	pad0;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp;
	u64	ss_size;
	s32	ss_flags;
	u32	pad1;
	u64	gregs[NR_NGREG];
	u64	mc_tlsbase;
	u8	fpregs[512];
};



struct netbsd_sigframe {
	u64			retaddr;
	u64			pad;
	struct netbsd_ucontext	uc;
	struct netbsd_siginfo	si;
	u64			magic;
	u64			lframe;
} __packed;

#define NETBSD_FRAME_MAGIC	0x6162696e65746273ULL

/*
 * i386 frames: NetBSD's i386 ucontext (19 gregs, 512 bytes of FPU
 * state, the TLS base) and siginfo.  The handler gets (signo,
 * siginfo *, ucontext *) on the stack above a return into the
 * trampoline.
 */
enum { N32_GS, N32_FS, N32_ES, N32_DS, N32_EDI, N32_ESI, N32_EBP, N32_ESP,
       N32_EBX, N32_EDX, N32_ECX, N32_EAX, N32_TRAPNO, N32_ERR, N32_EIP,
       N32_CS, N32_EFL, N32_UESP, N32_SS, N32_NGREG };

struct netbsd_ucontext32 {
	u32	uc_flags, uc_link;
	u32	uc_sigmask[4];
	u32	ss_sp, ss_size;
	s32	ss_flags;
	u32	gregs[N32_NGREG];
	u8	fpregs[512];
	u32	mc_tlsbase;
};

struct netbsd_siginfo32 {
	s32	signo, code, errno_;
	union {
		struct { s32 pid; u32 uid; u32 value; } rt;
		struct { s32 pid; u32 uid; s32 status; u32 utime, stime; } child;
		struct { u32 addr; s32 trap; } fault;
		u8 pad[116];
	};
};

struct netbsd_sigframe32 {
	u32			retaddr;
	u32			signo, sip, ucp, pad;
	struct netbsd_ucontext32 uc;
	struct netbsd_siginfo32	si;
	u32			magic, lframe;
} __packed;

#define NETBSD_FRAME_MAGIC32	0x6162696e	/* "abin" */

static int netbsd_sig_deliver32(struct abi_ctx *ctx, int lsig,
				unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct netbsd_sigframe32 *f;
	struct abi_bsd_sig32 s;
	struct abi_sigcontext32 *sc = &s.sc;
	unsigned long sp;
	s32 *l = s.info;
	u32 *g;
	int err;

	err = abi_bsd_sig32_get(lframe, &s);
	if (err)
		return err;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	sp = ((lframe - sizeof(*f)) & ~15UL) - 4;
	f->retaddr = ABI_TRAMP_RETURN32;
	f->magic = NETBSD_FRAME_MAGIC32;
	f->lframe = lframe;
	f->signo = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct netbsd_sigframe32, si);
	f->ucp = sp + offsetof(struct netbsd_sigframe32, uc);

	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_STACK | NETBSD_UC_CPU;
	abi_bsd_sigset_from_linux(s.lmask, f->uc.uc_sigmask);
	f->uc.ss_sp = s.ss_sp;
	f->uc.ss_size = s.ss_size;
	f->uc.ss_flags = s.onstack ? NETBSD_SS_ONSTACK : 0;
	g = f->uc.gregs;
	g[N32_GS] = sc->gs; g[N32_FS] = sc->fs; g[N32_ES] = sc->es;
	g[N32_DS] = sc->ds; g[N32_EDI] = sc->di; g[N32_ESI] = sc->si;
	g[N32_EBP] = sc->bp; g[N32_ESP] = sc->sp; g[N32_EBX] = sc->bx;
	g[N32_EDX] = sc->dx; g[N32_ECX] = sc->cx; g[N32_EAX] = sc->ax;
	g[N32_TRAPNO] = sc->trapno; g[N32_ERR] = sc->err;
	g[N32_EIP] = sc->ip; g[N32_CS] = sc->cs; g[N32_EFL] = sc->flags;
	g[N32_UESP] = sc->sp; g[N32_SS] = sc->ss;

	f->si.signo = f->signo;
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_QUEUE ? NETBSD_SI_QUEUE :
		     l[2] <= 0 ? NETBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trap = sc->trapno;
		break;
	case SIGCHLD:
		f->si.child.pid = l[3];
		f->si.child.uid = l[4];
		f->si.child.status = l[2] == CLD_EXITED ? l[5] :
				     abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.rt.pid = l[3];
		f->si.rt.uid = l[4];
		f->si.rt.value = l[5];
	}

	err = -EFAULT;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->ip = handler;
	regs->ax = 0;
	err = 0;
out:
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame32(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe32, uc);
	struct netbsd_sigframe32 *f;
	struct abi_bsd_regs32 r;
	long ret = -EFAULT;
	u32 *g;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC32)
		goto out;
	g = f->uc.gregs;
	r = (struct abi_bsd_regs32){ g[N32_EDI], g[N32_ESI], g[N32_EBP],
		g[N32_EBX], g[N32_EDX], g[N32_ECX], g[N32_EAX], g[N32_EIP],
		g[N32_EFL], g[N32_UESP] };
	ret = abi_bsd_sig32_put(ctx, f->lframe, &r,
				abi_bsd_sigset_to_linux(f->uc.uc_sigmask));
out:
	kfree(f);
	return ret;
}

int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct netbsd_sigframe *f;
	kernel_siginfo_t *info;
	struct sigcontext *sc;
	unsigned long sp;
	u64 *g;
	int err = -EFAULT;

	if (abi_user32(regs))
		return netbsd_sig_deliver32(ctx, lsig, handler, lframe);
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, ABI_SIGFRAME_COPY))
		goto out;
	sc = (struct sigcontext *)&lf->uc.uc_mcontext;
	info = (kernel_siginfo_t *)&lf->info;

	f->retaddr = ABI_TRAMP_RETURN;
	f->magic = NETBSD_FRAME_MAGIC;
	f->lframe = lframe;

	f->uc.uc_flags = NETBSD_UC_SIGMASK | NETBSD_UC_STACK | NETBSD_UC_CPU;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.ss_size = lf->uc.uc_stack.ss_size;
	f->uc.ss_flags = (lf->uc.uc_stack.ss_flags & SS_ONSTACK) ?
			 NETBSD_SS_ONSTACK : 0;
	g = f->uc.gregs;
	g[NR_RDI] = sc->di; g[NR_RSI] = sc->si; g[NR_RDX] = sc->dx;
	g[NR_RCX] = sc->cx; g[NR_R8] = sc->r8; g[NR_R9] = sc->r9;
	g[NR_R10] = sc->r10; g[NR_R11] = sc->r11; g[NR_R12] = sc->r12;
	g[NR_R13] = sc->r13; g[NR_R14] = sc->r14; g[NR_R15] = sc->r15;
	g[NR_RBP] = sc->bp; g[NR_RBX] = sc->bx; g[NR_RAX] = sc->ax;
	g[NR_TRAPNO] = sc->trapno; g[NR_ERR] = sc->err; g[NR_RIP] = sc->ip;
	g[NR_CS] = sc->cs; g[NR_RFLAGS] = sc->flags; g[NR_RSP] = sc->sp;
	g[NR_SS] = sc->ss;

	netbsd_fill_siginfo(&f->si, lsig, info, sc->trapno);

	sp = ((lframe - sizeof(*f)) & ~15UL) - 8;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;

	regs->sp = sp;
	regs->ip = handler;
	regs->di = f->si.nsi_signo;
	regs->si = sp + offsetof(struct netbsd_sigframe, si);
	regs->dx = sp + offsetof(struct netbsd_sigframe, uc);
	regs->r15 = regs->dx;
	regs->ax = 0;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long netbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct netbsd_sigframe, uc);
	struct netbsd_sigframe *f;
	struct ucontext __user *luc;
	struct sigcontext sc;
	long ret = -EFAULT;
	u64 *g;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != NETBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		goto out;
	g = f->uc.gregs;
	sc.di = g[NR_RDI]; sc.si = g[NR_RSI]; sc.dx = g[NR_RDX];
	sc.cx = g[NR_RCX]; sc.r8 = g[NR_R8]; sc.r9 = g[NR_R9];
	sc.r10 = g[NR_R10]; sc.r11 = g[NR_R11]; sc.r12 = g[NR_R12];
	sc.r13 = g[NR_R13]; sc.r14 = g[NR_R14]; sc.r15 = g[NR_R15];
	sc.bp = g[NR_RBP]; sc.bx = g[NR_RBX]; sc.ax = g[NR_RAX];
	sc.ip = g[NR_RIP]; sc.sp = g[NR_RSP]; sc.flags = g[NR_RFLAGS];
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    put_user(abi_bsd_sigset_to_linux(f->uc.uc_sigmask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

long netbsd_sig_return(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))	/* %esp is just past retaddr */
		return netbsd_sigreturn_frame32(ctx, (u32)ctx->regs->sp - 4 +
				offsetof(struct netbsd_sigframe32, uc));
	/* %rsp points at the pad word that follows the return address */
	return netbsd_sigreturn_frame(ctx, ctx->regs->sp + 8);
}

/* setcontext(const ucontext_t *uc): only for contexts of signal frames */
long netbsd_sys_setcontext(struct abi_ctx *ctx)
{
	long ret = abi_user32(ctx->regs) ?
		   netbsd_sigreturn_frame32(ctx, ctx->args[0]) :
		   netbsd_sigreturn_frame(ctx, ctx->args[0]);

	if (ret == -EINVAL)
		return -ENOSYS;
	return ret;
}
#endif /* ABI_ARCH_ARM64 */
