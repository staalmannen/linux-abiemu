// SPDX-License-Identifier: GPL-2.0
/*
 * abi_freebsd - signals
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <asm/unistd.h>
#include <asm/sigcontext.h>

#include "freebsd.h"

struct freebsd_sigaction {
	u64	handler;
	int	sa_flags;
	u32	sa_mask[4];
};

/* i386: a 32-bit handler pointer */
struct freebsd_sigaction32 {
	u32	handler;
	int	sa_flags;
	u32	sa_mask[4];
};

static const struct abi_flagmap freebsd_saflags[] = {
	{ 0x0001, SA_ONSTACK }, { 0x0002, SA_RESTART },
	{ 0x0004, SA_RESETHAND }, { 0x0008, SA_NOCLDSTOP },
	{ 0x0010, SA_NODEFER }, { 0x0020, SA_NOCLDWAIT },
	{ 0x0040, SA_SIGINFO }, { 0 }
};

static long freebsd_sigaction_post(struct abi_ctx *ctx, long ret)
{
	struct freebsd_sigaction fsa = { 0 };
	struct abi_sigact old;

	if (ret || !ctx->args[2])
		return ret;
	if (abi_sigaction_old(ctx, &old))
		return -EFAULT;
	fsa.handler = old.handler;
	fsa.sa_flags = abi_flags_from_linux(freebsd_saflags, old.flags);
	abi_bsd_sigset_from_linux(old.mask, fsa.sa_mask);
	if (abi_user32(ctx->regs)) {
		struct freebsd_sigaction32 s32 = { fsa.handler, fsa.sa_flags };

		memcpy(s32.sa_mask, fsa.sa_mask, sizeof(s32.sa_mask));
		return copy_to_user((void __user *)ctx->args[2], &s32,
				    sizeof(s32)) ? -EFAULT : 0;
	}
	if (copy_to_user((void __user *)ctx->args[2], &fsa, sizeof(fsa)))
		return -EFAULT;
	return 0;
}

/* sigaction(int sig, const struct sigaction *act, struct sigaction *oact) */
long freebsd_sys_sigaction(struct abi_ctx *ctx)
{
	int lsig = abi_bsd_sig_to_linux(ctx->args[0]);
	struct freebsd_sigaction fsa;
	struct abi_sigact act;

	if (lsig <= 0)
		return -EINVAL;
	if (ctx->args[1] && abi_user32(ctx->regs)) {
		struct freebsd_sigaction32 s32;

		if (copy_from_user(&s32, (void __user *)ctx->args[1],
				   sizeof(s32)))
			return -EFAULT;
		fsa.handler = s32.handler;
		fsa.sa_flags = s32.sa_flags;
		memcpy(fsa.sa_mask, s32.sa_mask, sizeof(fsa.sa_mask));
	} else if (ctx->args[1]) {
		if (copy_from_user(&fsa, (void __user *)ctx->args[1], sizeof(fsa)))
			return -EFAULT;
	}
	if (ctx->args[1]) {
		act.handler = fsa.handler;
		act.flags = abi_flags_to_linux(freebsd_saflags, fsa.sa_flags);
		act.mask = abi_bsd_sigset_to_linux(fsa.sa_mask);
	}
	ctx->post = freebsd_sigaction_post;
	return abi_sigaction(ctx, lsig, ctx->args[1] ? &act : NULL,
			     ctx->args[2] != 0);
}

/* sigsuspend(const sigset_t *mask) */
long freebsd_sys_sigsuspend(struct abi_ctx *ctx)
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

static long freebsd_sigpending_post(struct abi_ctx *ctx, long ret)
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

long freebsd_sys_sigpending(struct abi_ctx *ctx)
{
	void __user *gset = abi_gap_sigset(ctx);

	ctx->priv[0] = (unsigned long)gset;
	ctx->post = freebsd_sigpending_post;
	return abi_native2(ctx, __NR_rt_sigpending, (unsigned long)gset,
			   ABI_SIGSET_SIZE);
}

/* thr_kill(long id, int sig); our thread ids are Linux tids */
long freebsd_sys_thr_kill(struct abi_ctx *ctx)
{
	int sig = abi_bsd_sig_to_linux(ctx->args[1]);

	if (sig < 0)
		return -EINVAL;
	return abi_native2(ctx, __NR_tkill, ctx->args[0], sig);
}

/*
 * Signal frames
 */
struct freebsd_siginfo {
	int	fsi_signo, fsi_errno, fsi_code, fsi_pid, fsi_uid, fsi_status;
	u64	fsi_addr;
	u64	fsi_value;
	u64	reason[5];
};

#define FREEBSD_SI_USER		0x10001
#define FREEBSD_SI_QUEUE	0x10002
#define FREEBSD_SI_KERNEL	0x10006

/* a FreeBSD siginfo (64-bit) from the Linux one */
static void freebsd_fill_siginfo(struct freebsd_siginfo *si, int lsig,
				 const kernel_siginfo_t *info)
{
	si->fsi_signo = abi_bsd_sig_from_linux(lsig);
	si->fsi_errno = info->si_errno;
	if (info->si_code == SI_KERNEL)
		si->fsi_code = FREEBSD_SI_KERNEL;
	else if (info->si_code == SI_QUEUE)
		si->fsi_code = FREEBSD_SI_QUEUE;
	else if (info->si_code <= 0)
		si->fsi_code = FREEBSD_SI_USER;
	else
		si->fsi_code = info->si_code;
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		if (info->si_code > 0)
			si->fsi_addr = (unsigned long)info->si_addr;
		break;
	case SIGCHLD:
		si->fsi_pid = info->si_pid;
		si->fsi_uid = info->si_uid;
		si->fsi_status = info->si_code == CLD_EXITED ?
			info->si_status :
			abi_bsd_sig_from_linux(info->si_status);
		break;
	default:
		if (info->si_code <= 0) {
			si->fsi_pid = info->si_pid;
			si->fsi_uid = info->si_uid;
			si->fsi_value = (unsigned long)info->si_ptr;
		}
	}
}

#ifdef ABI_ARCH_ARM64
/*
 * arm64 frames: FreeBSD's struct sigframe is { siginfo, ucontext }; its
 * handler is entered with x0 the signal, x1 the siginfo, x2 the
 * ucontext, sp at the frame and lr at the code that calls sigreturn,
 * here the trampoline.  The FP/SIMD registers stay in the Linux frame
 * (mc_flags without _MC_FP_VALID).
 */
struct freebsd_mcontext {
	u64	gp_x[30];
	u64	gp_lr, gp_sp, gp_elr, gp_spsr;
	u64	fp_q[64];		/* 32 x 128 bits */
	u32	fp_sr, fp_cr;
	int	fp_flags, fp_pad;
	int	mc_flags, mc_pad;
	u64	mc_ptr;
	u64	mc_spare[7];
};

struct freebsd_ucontext {
	u32			uc_sigmask[4];
	struct freebsd_mcontext	uc_mcontext;
	u64			uc_link;
	u64			uc_stack_sp;
	u64			uc_stack_size;
	int			uc_stack_flags;
	int			uc_flags;
	int			spare[4];
};

struct freebsd_sigframe {
	struct freebsd_siginfo	si;
	struct freebsd_ucontext	uc;
	u64			magic;
	u64			lframe;
};

#define FREEBSD_FRAME_MAGIC	0x6162696672616d65ULL	/* "abiframe" */

#ifdef CONFIG_COMPAT
/*
 * 32-bit arm frames (AArch32 tasks): FreeBSD's struct sigframe
 * { siginfo; ucontext; VFP context }; the handler gets r0 the signal,
 * r1 the siginfo, r2 (and r5) the ucontext, sp the frame and lr our
 * trampoline.  No 64-bit members: the siginfo is i386's, the ucontext
 * { sigmask; mcontext (r0-r15, cpsr, then the VFP pointer); link;
 * stack; flags }.  The VFP registers stay in the Linux frame.
 */
struct freebsd_siginfo_arm {
	s32	signo, errno_, code, pid, uid, status;
	u32	addr, value;
	u32	reason[8];
};

struct freebsd_ucontext_arm {
	u32	uc_sigmask[4];
	u32	gregs[ABI_ARM_NREG];	/* r0-r15, cpsr */
	u32	mc_vfp_size, mc_vfp_ptr;
	u32	mc_spare[33];
	u32	uc_link;
	u32	ss_sp, ss_size;
	s32	ss_flags;
	s32	uc_flags;
	s32	spare[4];
};

struct freebsd_sigframe_arm {
	struct freebsd_siginfo_arm	si;
	struct freebsd_ucontext_arm	uc;
	u32				vfp_pad;
	u64				vfp[33];	/* mcontext_vfp_t */
	u32				magic, lframe;
};

#define FREEBSD_FRAME_MAGIC_ARM	0x61626966	/* "abif" */

static int freebsd_sig_deliver_arm(struct abi_ctx *ctx, int lsig,
				   unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_sigframe_arm *f;
	struct abi_bsd_sigarm s;
	unsigned long sp;
	s32 *l = s.info;
	int err;

	BUILD_BUG_ON(sizeof(struct freebsd_siginfo_arm) != 64 ||
		     sizeof(struct freebsd_ucontext_arm) != 260 ||
		     offsetof(struct freebsd_sigframe_arm, vfp) != 328);
	err = abi_bsd_sigarm_get(lframe, &s);
	if (err)
		return err;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	sp = (lframe - sizeof(*f)) & ~7UL;
	f->magic = FREEBSD_FRAME_MAGIC_ARM;
	f->lframe = lframe;
	abi_bsd_sigset_from_linux(s.lmask, f->uc.uc_sigmask);
	memcpy(f->uc.gregs, s.r, sizeof(s.r));
	f->uc.ss_sp = s.ss_sp;
	f->uc.ss_size = s.ss_size;
	f->uc.ss_flags = s.onstack ? 1 : 0;

	f->si.signo = abi_bsd_sig_from_linux(lsig);
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_KERNEL ? FREEBSD_SI_KERNEL :
		     l[2] == SI_QUEUE ? FREEBSD_SI_QUEUE :
		     l[2] <= 0 ? FREEBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		if (l[2] > 0)
			f->si.addr = l[3];
		f->si.reason[0] = s.trapno;
		break;
	case SIGCHLD:
		f->si.pid = l[3];
		f->si.uid = l[4];
		f->si.status = l[2] == CLD_EXITED ? l[5] :
			       abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		if (l[2] <= 0) {
			f->si.pid = l[3];
			f->si.uid = l[4];
			f->si.value = l[5];
		}
	}

	err = -EFAULT;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->regs[0] = f->si.signo;
	regs->regs[1] = sp + offsetof(struct freebsd_sigframe_arm, si);
	regs->regs[2] = sp + offsetof(struct freebsd_sigframe_arm, uc);
	regs->regs[5] = regs->regs[2];
	abi_bsd_sigarm_enter(regs, handler, sp);
	err = 0;
out:
	kfree(f);
	return err;
}

static long freebsd_sigreturn_frame_arm(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe_arm, uc);
	struct freebsd_sigframe_arm *f;
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC_ARM)
		goto out;
	ret = abi_bsd_sigarm_put(ctx, f->lframe, f->uc.gregs,
				 abi_bsd_sigset_to_linux(f->uc.uc_sigmask));
out:
	kfree(f);
	return ret;
}

/* getcontext for a 32-bit arm program: its own (smaller) ucontext */
static long freebsd_getcontext_arm(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_ucontext_arm uc = { };
	int i;

	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc.uc_sigmask);
	for (i = 1; i <= 12; i++)
		uc.gregs[i] = ctx->sv_x[i];
	uc.gregs[13] = regs->regs[13];
	uc.gregs[14] = regs->regs[14];
	uc.gregs[15] = regs->pc;
	uc.gregs[16] = regs->pstate & ~ABI_PSR_C;
	return copy_to_user((void __user *)ctx->args[0], &uc, sizeof(uc)) ?
		-EFAULT : 0;
}
#endif

int freebsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct freebsd_sigframe *f;
	struct freebsd_mcontext *mc;
	struct sigcontext *sc;
	unsigned long sp;
	int err = -EFAULT;

#ifdef CONFIG_COMPAT
	if (abi_user32(regs))
		return freebsd_sig_deliver_arm(ctx, lsig, handler, lframe);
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
	f->magic = FREEBSD_FRAME_MAGIC;
	f->lframe = lframe;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	mc = &f->uc.uc_mcontext;
	memcpy(mc->gp_x, sc->regs, sizeof(mc->gp_x));
	mc->gp_lr = sc->regs[30];
	mc->gp_sp = sc->sp;
	mc->gp_elr = sc->pc;
	mc->gp_spsr = sc->pstate;
	f->uc.uc_stack_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.uc_stack_size = lf->uc.uc_stack.ss_size;
	f->uc.uc_stack_flags = lf->uc.uc_stack.ss_flags & SS_ONSTACK ? 1 : 0;
	freebsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->pc = handler;
	regs->regs[0] = f->si.fsi_signo;
	regs->regs[1] = sp + offsetof(struct freebsd_sigframe, si);
	regs->regs[2] = sp + offsetof(struct freebsd_sigframe, uc);
	regs->regs[8] = handler;
	regs->regs[30] = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long freebsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe, uc);
	struct freebsd_sigframe *f;
	struct freebsd_mcontext *mc;
	struct ucontext __user *luc;
	struct sigcontext *sc;
	long ret = -ENOMEM;
	u64 lmask;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	sc = kmalloc(sizeof(*sc), GFP_KERNEL);
	if (!f || !sc)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	/* the registers; the records after them (FP/SIMD) stay as they are */
	if (copy_from_user(sc, &luc->uc_mcontext,
			   offsetof(struct sigcontext, __reserved)))
		goto out;
	mc = &f->uc.uc_mcontext;
	memcpy(sc->regs, mc->gp_x, sizeof(mc->gp_x));
	sc->regs[30] = mc->gp_lr;
	sc->sp = mc->gp_sp;
	sc->pc = mc->gp_elr;
	sc->pstate = mc->gp_spsr;	/* checked by rt_sigreturn */
	lmask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
	if (copy_to_user(&luc->uc_mcontext, sc,
			 offsetof(struct sigcontext, __reserved)) ||
	    put_user(lmask, (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	kfree(sc);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long freebsd_sig_return(struct abi_ctx *ctx)
{
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		return freebsd_sigreturn_frame_arm(ctx, (u32)ctx->regs->regs[13] +
				offsetof(struct freebsd_sigframe_arm, uc));
#endif
	return freebsd_sigreturn_frame(ctx, ctx->regs->sp +
				       offsetof(struct freebsd_sigframe, uc));
}

long freebsd_sys_sigreturn(struct abi_ctx *ctx)
{
	long ret;

#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		ret = freebsd_sigreturn_frame_arm(ctx, ctx->args[0]);
	else
#endif
		ret = freebsd_sigreturn_frame(ctx, ctx->args[0]);

	if (ret == -EINVAL && abi_trace)
		pr_info("abiemu: freebsd[%d]: sigreturn/setcontext on a context we did not create\n",
			task_pid_nr(current));
	return ret;
}

/* getcontext(ucontext_t *ucp): the registers as getcontext() returns 0 */
long freebsd_sys_getcontext(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_ucontext *uc;
	struct freebsd_mcontext *mc;
	long ret = 0;
	int i;

#ifdef CONFIG_COMPAT
	if (abi_user32(regs))
		return freebsd_getcontext_arm(ctx);
#endif
	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	mc = &uc->uc_mcontext;
	for (i = 0; i < 30; i++)
		mc->gp_x[i] = i < 18 ? ctx->sv_x[i] : regs->regs[i];
	mc->gp_x[0] = 0;
	mc->gp_lr = regs->regs[30];
	mc->gp_sp = regs->sp;
	mc->gp_elr = regs->pc;
	mc->gp_spsr = regs->pstate & ~ABI_PSR_C;
	if (copy_to_user((void __user *)ctx->args[0], uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}
#elif defined(ABI_ARCH_PPC)
/*
 * powerpc64 frames: FreeBSD's struct sigframe is { ucontext, siginfo },
 * 512 bytes (the red zone) below the interrupted stack; its sigcode
 * calls the handler with r1 112 bytes lower, r3 the signal, r4 the
 * siginfo, r5 the ucontext and r12 the handler (ELFv2), and then
 * sigreturn(&frame->sf_uc).  Here the handler is entered directly,
 * with lr at the trampoline.  The FP and vector registers stay in the
 * Linux frame (mc_flags 0).
 */
#define FREEBSD_MC_VERSION	1

struct freebsd_mcontext {
	int	mc_vers, mc_flags, mc_onstack, mc_len;
	u64	mc_avec[64];
	u32	mc_av[2];
	/* a struct trapframe: r0-r31, lr, cr, xer, ctr, srr0, srr1, exc, dar, dsisr */
	u64	mc_frame[42];
	u64	mc_fpreg[33];
	u64	mc_vsxfpreg[32];
} __aligned(16);

enum { FB_LR = 32, FB_CR, FB_XER, FB_CTR, FB_SRR0, FB_SRR1, FB_EXC, FB_DAR,
       FB_DSISR };

struct freebsd_ucontext {
	u32			uc_sigmask[4];
	struct freebsd_mcontext	uc_mcontext;
	u64			uc_link;
	u64			uc_stack_sp;
	u64			uc_stack_size;
	int			uc_stack_flags;
	int			uc_flags;
	int			spare[4];
} __aligned(16);

struct freebsd_sigframe {
	struct freebsd_ucontext	uc;
	struct freebsd_siginfo	si;
	u64			magic;
	u64			lframe;
};

#define FREEBSD_FRAME_MAGIC	0x6162696672616d65ULL	/* "abiframe" */
#define FREEBSD_PPC_CALLEE	112	/* the sigcode's frame for the handler */

static void freebsd_mc_from_gregs(struct freebsd_mcontext *mc,
				  const unsigned long *g)
{
	memcpy(mc->mc_frame, g, 32 * sizeof(u64));
	mc->mc_frame[FB_LR] = g[PT_LNK];
	mc->mc_frame[FB_CR] = g[PT_CCR];
	mc->mc_frame[FB_XER] = g[PT_XER];
	mc->mc_frame[FB_CTR] = g[PT_CTR];
	mc->mc_frame[FB_SRR0] = g[PT_NIP];
	mc->mc_frame[FB_SRR1] = g[PT_MSR];
	mc->mc_frame[FB_EXC] = g[PT_TRAP];
	mc->mc_frame[FB_DAR] = g[PT_DAR];
	mc->mc_frame[FB_DSISR] = g[PT_DSISR];
	mc->mc_vers = FREEBSD_MC_VERSION;
	mc->mc_len = sizeof(*mc);
}

int freebsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct freebsd_sigframe *f;
	unsigned long sp;
	int err = -EFAULT;

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	f->magic = FREEBSD_FRAME_MAGIC;
	f->lframe = lframe;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	freebsd_mc_from_gregs(&f->uc.uc_mcontext,
			      lf->uc.uc_mcontext.gp_regs);
	f->uc.uc_stack_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.uc_stack_size = lf->uc.uc_stack.ss_size;
	f->uc.uc_stack_flags = lf->uc.uc_stack.ss_flags & SS_ONSTACK ? 1 : 0;
	f->uc.uc_mcontext.mc_onstack = f->uc.uc_stack_flags;
	freebsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info);

	sp = (lframe - 512 - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->gpr[1] = sp - FREEBSD_PPC_CALLEE;
	if (put_user(lframe, (unsigned long __user *)regs->gpr[1]))
		goto out;		/* (a back chain) */
	regs->nip = handler;
	regs->gpr[12] = handler;
	regs->gpr[3] = f->si.fsi_signo;
	regs->gpr[4] = sp + offsetof(struct freebsd_sigframe, si);
	regs->gpr[5] = sp + offsetof(struct freebsd_sigframe, uc);
	regs->link = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long freebsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe, uc);
	struct freebsd_sigframe *f;
	struct freebsd_mcontext *mc;
	struct ucontext __user *luc;
	unsigned long g[PT_DSISR + 1];
	long ret = -ENOMEM;
	u64 lmask;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(g, luc->uc_mcontext.gp_regs, sizeof(g)))
		goto out;
	mc = &f->uc.uc_mcontext;
	memcpy(g, mc->mc_frame, 32 * sizeof(u64));
	g[PT_LNK] = mc->mc_frame[FB_LR];
	g[PT_CCR] = mc->mc_frame[FB_CR];
	g[PT_XER] = mc->mc_frame[FB_XER];
	g[PT_CTR] = mc->mc_frame[FB_CTR];
	g[PT_NIP] = mc->mc_frame[FB_SRR0];
	/* (rt_sigreturn takes only the byte order from the MSR) */
	lmask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
	if (copy_to_user(luc->uc_mcontext.gp_regs, g, sizeof(g)) ||
	    put_user(lmask, (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: r1 is where it was. */
long freebsd_sig_return(struct abi_ctx *ctx)
{
	return freebsd_sigreturn_frame(ctx, ctx->regs->gpr[1] +
				       FREEBSD_PPC_CALLEE +
				       offsetof(struct freebsd_sigframe, uc));
}

long freebsd_sys_sigreturn(struct abi_ctx *ctx)
{
	long ret = freebsd_sigreturn_frame(ctx, ctx->args[0]);

	if (ret == -EINVAL && abi_trace)
		pr_info("abiemu: freebsd[%d]: sigreturn/setcontext on a context we did not create\n",
			task_pid_nr(current));
	return ret;
}

/* getcontext(ucontext_t *ucp): the registers as getcontext() returns 0 */
long freebsd_sys_getcontext(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_ucontext *uc;
	unsigned long g[PT_DSISR + 1] = { 0 };
	long ret = 0;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	memcpy(g, ctx->sv_x, 32 * sizeof(u64));
	g[1] = regs->gpr[1];
	g[13] = regs->gpr[13];
	g[3] = 0;
	g[PT_NIP] = regs->nip;
	g[PT_MSR] = regs->msr;
	g[PT_LNK] = regs->link;
	g[PT_CTR] = ctx->sv_ctr;
	g[PT_XER] = ctx->sv_xer;
	g[PT_CCR] = ctx->sv_ccr & ~ABI_PPC_SO;
	freebsd_mc_from_gregs(&uc->uc_mcontext, g);
	if (copy_to_user((void __user *)ctx->args[0], uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}
#elif defined(ABI_ARCH_RISCV)
/*
 * riscv64 frames: FreeBSD's struct sigframe is { siginfo, ucontext }; its
 * handler is entered with a0 the signal, a1 the siginfo, a2 the ucontext,
 * sp at the frame and ra at the code that calls sigreturn, here the
 * trampoline.  The FP registers stay in the Linux frame (mc_flags 0).
 */
struct freebsd_mcontext {
	/* ra, sp, gp, tp, t0-t6, s0-s11, a0-a7, sepc, sstatus */
	u64	gp_ra, gp_sp, gp_gp, gp_tp;
	u64	gp_t[7], gp_s[12], gp_a[8];
	u64	gp_sepc, gp_sstatus;
	u64	fp_x[32][2];
	u64	fp_fcsr;
	int	fp_flags, fp_pad;
	int	mc_flags, mc_pad;
	u64	mc_spare[8];
};

struct freebsd_ucontext {
	u32			uc_sigmask[4];
	struct freebsd_mcontext	uc_mcontext;
	u64			uc_link;
	u64			uc_stack_sp;
	u64			uc_stack_size;
	int			uc_stack_flags;
	int			uc_flags;
	int			spare[4];
};

struct freebsd_sigframe {
	struct freebsd_siginfo	si;
	struct freebsd_ucontext	uc;
	u64			magic;
	u64			lframe;
};

#define FREEBSD_FRAME_MAGIC	0x6162696672616d65ULL	/* "abiframe" */

/* x1-x31 (Linux's order, pc in slot 0) and FreeBSD's gpregs */
static const u8 rv_t[7] = { 5, 6, 7, 28, 29, 30, 31 };
static const u8 rv_s[12] = { 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27 };

static void freebsd_mc_from_x(struct freebsd_mcontext *mc,
			      const unsigned long *x)
{
	int i;

	mc->gp_sepc = x[0];
	mc->gp_ra = x[1];
	mc->gp_sp = x[2];
	mc->gp_gp = x[3];
	mc->gp_tp = x[4];
	for (i = 0; i < 7; i++)
		mc->gp_t[i] = x[rv_t[i]];
	for (i = 0; i < 12; i++)
		mc->gp_s[i] = x[rv_s[i]];
	for (i = 0; i < 8; i++)
		mc->gp_a[i] = x[10 + i];
}

static void freebsd_mc_to_x(const struct freebsd_mcontext *mc,
			    unsigned long *x)
{
	int i;

	x[0] = mc->gp_sepc;
	x[1] = mc->gp_ra;
	x[2] = mc->gp_sp;
	x[3] = mc->gp_gp;
	x[4] = mc->gp_tp;
	for (i = 0; i < 7; i++)
		x[rv_t[i]] = mc->gp_t[i];
	for (i = 0; i < 12; i++)
		x[rv_s[i]] = mc->gp_s[i];
	for (i = 0; i < 8; i++)
		x[10 + i] = mc->gp_a[i];
}

int freebsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct freebsd_sigframe *f;
	unsigned long sp;
	int err = -EFAULT;

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	f->magic = FREEBSD_FRAME_MAGIC;
	f->lframe = lframe;
	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	freebsd_mc_from_x(&f->uc.uc_mcontext,
			  (unsigned long *)&lf->uc.uc_mcontext.sc_regs);
	f->uc.uc_stack_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.uc_stack_size = lf->uc.uc_stack.ss_size;
	f->uc.uc_stack_flags = lf->uc.uc_stack.ss_flags & SS_ONSTACK ? 1 : 0;
	freebsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->epc = handler;
	regs->a0 = f->si.fsi_signo;
	regs->a1 = sp + offsetof(struct freebsd_sigframe, si);
	regs->a2 = sp + offsetof(struct freebsd_sigframe, uc);
	regs->ra = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long freebsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe, uc);
	struct user_regs_struct __user *lr;
	struct freebsd_sigframe *f;
	unsigned long x[32];
	long ret = -ENOMEM;
	u64 lmask;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC)
		goto out;
	lr = (void __user *)(f->lframe +
			     offsetof(struct abi_linux_sigframe, uc) +
			     offsetof(struct ucontext, uc_mcontext.sc_regs));
	BUILD_BUG_ON(sizeof(struct user_regs_struct) != sizeof(x));
	freebsd_mc_to_x(&f->uc.uc_mcontext, x);
	lmask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
	ret = -EFAULT;
	if (copy_to_user(lr, x, sizeof(x)) ||
	    put_user(lmask, (u64 __user *)(f->lframe +
				offsetof(struct abi_linux_sigframe, uc) +
				offsetof(struct ucontext, uc_sigmask))))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long freebsd_sig_return(struct abi_ctx *ctx)
{
	return freebsd_sigreturn_frame(ctx, ctx->regs->sp +
				       offsetof(struct freebsd_sigframe, uc));
}

long freebsd_sys_sigreturn(struct abi_ctx *ctx)
{
	long ret = freebsd_sigreturn_frame(ctx, ctx->args[0]);

	if (ret == -EINVAL && abi_trace)
		pr_info("abiemu: freebsd[%d]: sigreturn/setcontext on a context we did not create\n",
			task_pid_nr(current));
	return ret;
}

/* getcontext(ucontext_t *ucp): the registers as getcontext() returns 0 */
long freebsd_sys_getcontext(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_ucontext *uc;
	unsigned long x[32];
	long ret = 0;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	memcpy(x, ctx->sv_x, sizeof(x));
	x[0] = regs->epc;
	x[ABI_RV_SP] = regs->sp;
	x[ABI_RV_TP] = regs->tp;
	x[ABI_RV_A0] = 0;
	x[ABI_RV_T0] = 0;
	freebsd_mc_from_x(&uc->uc_mcontext, x);
	if (copy_to_user((void __user *)ctx->args[0], uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}
#else
struct freebsd_mcontext {
	u64	mc_onstack;
	u64	mc_rdi, mc_rsi, mc_rdx, mc_rcx, mc_r8, mc_r9, mc_rax, mc_rbx,
		mc_rbp, mc_r10, mc_r11, mc_r12, mc_r13, mc_r14, mc_r15;
	u32	mc_trapno;
	u16	mc_fs, mc_gs;
	u64	mc_addr;
	u32	mc_flags;
	u16	mc_es, mc_ds;
	u64	mc_err, mc_rip, mc_cs, mc_rflags, mc_rsp, mc_ss;
	u64	mc_len;
	u64	mc_fpformat;
	u64	mc_ownedfp;
	u64	mc_fpstate[64];
	u64	mc_fsbase, mc_gsbase;
	u64	mc_xfpustate, mc_xfpustate_len;
	u64	mc_spare[4];
};

struct freebsd_ucontext {
	u32			uc_sigmask[4];
	struct freebsd_mcontext	uc_mcontext;
	u64			uc_link;
	u64			uc_stack_sp;
	u64			uc_stack_size;
	int			uc_stack_flags;
	int			uc_flags;
	int			spare[4];
};

#define FREEBSD_MC_FPFMT_NODEV	0x10000
#define FREEBSD_MC_FPOWNED_NONE	0x20000

/*
 * What we push below the Linux frame.  The handler is entered with
 * %rsp pointing at @retaddr, so that it returns into the trampoline.
 * The ucontext then sits on a 16 byte boundary.
 */
struct freebsd_sigframe {
	u64			retaddr;
	struct freebsd_ucontext	uc;
	struct freebsd_siginfo	si;
	u64			magic;
	u64			lframe;
} __packed;

#define FREEBSD_FRAME_MAGIC	0x6162696672616d65ULL	/* "abiframe" */

/*
 * i386 frames: FreeBSD's i386 mcontext (20 registers, then the FPU
 * state) in a ucontext, and a 64-byte siginfo.  The handler is entered
 * with (signo, siginfo *, ucontext *, addr) on the stack above a return
 * into the trampoline.
 */
struct freebsd_mcontext32 {
	u32	mc_onstack, mc_gs, mc_fs, mc_es, mc_ds, mc_edi, mc_esi, mc_ebp,
		mc_isp, mc_ebx, mc_edx, mc_ecx, mc_eax, mc_trapno, mc_err,
		mc_eip, mc_cs, mc_eflags, mc_esp, mc_ss;
	s32	mc_len, mc_fpformat, mc_ownedfp;
	u32	mc_flags;
	s32	mc_fpstate[128];
	u32	mc_fsbase, mc_gsbase, mc_xfpustate, mc_xfpustate_len;
	s32	mc_spare2[4];
};

struct freebsd_ucontext32 {
	u32			uc_sigmask[4];
	struct freebsd_mcontext32 uc_mcontext;
	u32			uc_link, ss_sp, ss_size;
	s32			ss_flags, uc_flags, spare[4];
	u32			pad[3];		/* to 16 bytes */
};

struct freebsd_siginfo32 {
	s32	signo, errno_, code, pid;
	u32	uid;
	s32	status;
	u32	addr, value;
	s32	reason[8];
};

struct freebsd_sigframe32 {
	u32			retaddr;
	u32			signo, sip, ucp, addr;
	struct freebsd_ucontext32 uc;
	struct freebsd_siginfo32 si;
	u32			magic, lframe;
} __packed;

#define FREEBSD_FRAME_MAGIC32	0x61626966	/* "abif" */

static int freebsd_sig_deliver32(struct abi_ctx *ctx, int lsig,
				 unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_sigframe32 *f;
	struct freebsd_mcontext32 *mc;
	struct abi_bsd_sig32 s;
	struct abi_sigcontext32 *sc = &s.sc;
	unsigned long sp;
	s32 *l = s.info;
	int err;

	err = abi_bsd_sig32_get(lframe, &s);
	if (err)
		return err;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	/* as after a call: (sp + 4) 16-byte aligned, the ucontext too */
	sp = ((lframe - sizeof(*f)) & ~15UL) - 4;
	f->retaddr = ABI_TRAMP_RETURN32;
	f->magic = FREEBSD_FRAME_MAGIC32;
	f->lframe = lframe;
	f->signo = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct freebsd_sigframe32, si);
	f->ucp = sp + offsetof(struct freebsd_sigframe32, uc);

	abi_bsd_sigset_from_linux(s.lmask, f->uc.uc_sigmask);
	mc = &f->uc.uc_mcontext;
	mc->mc_onstack = s.onstack;
	mc->mc_gs = sc->gs; mc->mc_fs = sc->fs; mc->mc_es = sc->es;
	mc->mc_ds = sc->ds; mc->mc_edi = sc->di; mc->mc_esi = sc->si;
	mc->mc_ebp = sc->bp; mc->mc_isp = sc->sp; mc->mc_ebx = sc->bx;
	mc->mc_edx = sc->dx; mc->mc_ecx = sc->cx; mc->mc_eax = sc->ax;
	mc->mc_trapno = sc->trapno; mc->mc_err = sc->err;
	mc->mc_eip = sc->ip; mc->mc_cs = sc->cs; mc->mc_eflags = sc->flags;
	mc->mc_esp = sc->sp; mc->mc_ss = sc->ss;
	mc->mc_len = sizeof(*mc);
	mc->mc_fpformat = FREEBSD_MC_FPFMT_NODEV;
	mc->mc_ownedfp = FREEBSD_MC_FPOWNED_NONE;
	f->uc.ss_sp = s.ss_sp;
	f->uc.ss_size = s.ss_size;

	f->si.signo = f->signo;
	f->si.errno_ = l[1];
	f->si.code = l[2] == SI_KERNEL ? FREEBSD_SI_KERNEL :
		     l[2] == SI_QUEUE ? FREEBSD_SI_QUEUE :
		     l[2] <= 0 ? FREEBSD_SI_USER : l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		if (l[2] > 0)
			f->si.addr = l[3];
		break;
	case SIGCHLD:
		f->si.pid = l[3];
		f->si.uid = l[4];
		f->si.status = l[2] == CLD_EXITED ? l[5] :
			       abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		if (l[2] <= 0) {
			f->si.pid = l[3];
			f->si.uid = l[4];
			f->si.value = l[5];
		}
	}
	f->addr = f->si.addr;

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

static long freebsd_sigreturn_frame32(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe32, uc);
	struct freebsd_sigframe32 *f;
	struct freebsd_mcontext32 *mc;
	struct abi_bsd_regs32 r;
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC32)
		goto out;
	mc = &f->uc.uc_mcontext;
	r = (struct abi_bsd_regs32){ mc->mc_edi, mc->mc_esi, mc->mc_ebp,
		mc->mc_ebx, mc->mc_edx, mc->mc_ecx, mc->mc_eax, mc->mc_eip,
		mc->mc_eflags, mc->mc_esp };
	ret = abi_bsd_sig32_put(ctx, f->lframe, &r,
				abi_bsd_sigset_to_linux(f->uc.uc_sigmask));
out:
	kfree(f);
	return ret;
}

int freebsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct freebsd_sigframe *f;
	struct freebsd_mcontext *mc;
	struct sigcontext *sc;
	kernel_siginfo_t *info;
	unsigned long sp;
	int err = -EFAULT;

	if (abi_user32(regs))
		return freebsd_sig_deliver32(ctx, lsig, handler, lframe);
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
	f->magic = FREEBSD_FRAME_MAGIC;
	f->lframe = lframe;

	abi_bsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	mc = &f->uc.uc_mcontext;
	mc->mc_onstack = !!(lf->uc.uc_stack.ss_flags & SS_ONSTACK);
	mc->mc_rdi = sc->di; mc->mc_rsi = sc->si; mc->mc_rdx = sc->dx;
	mc->mc_rcx = sc->cx; mc->mc_r8 = sc->r8; mc->mc_r9 = sc->r9;
	mc->mc_rax = sc->ax; mc->mc_rbx = sc->bx; mc->mc_rbp = sc->bp;
	mc->mc_r10 = sc->r10; mc->mc_r11 = sc->r11; mc->mc_r12 = sc->r12;
	mc->mc_r13 = sc->r13; mc->mc_r14 = sc->r14; mc->mc_r15 = sc->r15;
	mc->mc_trapno = sc->trapno;
	mc->mc_addr = sc->cr2;
	mc->mc_err = sc->err;
	mc->mc_rip = sc->ip;
	mc->mc_cs = sc->cs;
	mc->mc_rflags = sc->flags;
	mc->mc_rsp = sc->sp;
	mc->mc_ss = sc->ss;
	mc->mc_len = sizeof(*mc);
	/* the FPU state stays in the Linux frame */
	mc->mc_fpformat = FREEBSD_MC_FPFMT_NODEV;
	mc->mc_ownedfp = FREEBSD_MC_FPOWNED_NONE;
	f->uc.uc_stack_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.uc_stack_size = lf->uc.uc_stack.ss_size;

	freebsd_fill_siginfo(&f->si, lsig, info);

	/* (sp + 8) must be 16 byte aligned on entry to the handler */
	sp = ((lframe - sizeof(*f)) & ~15UL) - 8;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;

	regs->sp = sp;
	regs->ip = handler;
	regs->di = f->si.fsi_signo;
	regs->si = sp + offsetof(struct freebsd_sigframe, si);
	regs->dx = sp + offsetof(struct freebsd_sigframe, uc);
	regs->cx = f->si.fsi_addr;
	regs->ax = 0;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

/* Leave the handler through the frame whose ucontext is at @uc. */
static long freebsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct freebsd_sigframe, uc);
	struct freebsd_sigframe *f;
	struct freebsd_mcontext *mc;
	struct ucontext __user *luc;
	struct sigcontext sc;
	long ret = -EFAULT;
	u64 lmask;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != FREEBSD_FRAME_MAGIC)
		goto out;

	/* propagate what the handler changed in its ucontext */
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		goto out;
	mc = &f->uc.uc_mcontext;
	sc.di = mc->mc_rdi; sc.si = mc->mc_rsi; sc.dx = mc->mc_rdx;
	sc.cx = mc->mc_rcx; sc.r8 = mc->mc_r8; sc.r9 = mc->mc_r9;
	sc.ax = mc->mc_rax; sc.bx = mc->mc_rbx; sc.bp = mc->mc_rbp;
	sc.r10 = mc->mc_r10; sc.r11 = mc->mc_r11; sc.r12 = mc->mc_r12;
	sc.r13 = mc->mc_r13; sc.r14 = mc->mc_r14; sc.r15 = mc->mc_r15;
	sc.ip = mc->mc_rip;
	sc.sp = mc->mc_rsp;
	sc.flags = mc->mc_rflags;	/* sanitised by rt_sigreturn */
	lmask = abi_bsd_sigset_to_linux(f->uc.uc_sigmask);
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    put_user(lmask, (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: %rsp is just past retaddr. */
long freebsd_sig_return(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))	/* %esp is just past retaddr */
		return freebsd_sigreturn_frame32(ctx, (u32)ctx->regs->sp - 4 +
				offsetof(struct freebsd_sigframe32, uc));
	return freebsd_sigreturn_frame(ctx, ctx->regs->sp);
}

/* sigreturn(const ucontext_t *uc), as called by libthr */
long freebsd_sys_sigreturn(struct abi_ctx *ctx)
{
	long ret = abi_user32(ctx->regs) ?
		   freebsd_sigreturn_frame32(ctx, ctx->args[0]) :
		   freebsd_sigreturn_frame(ctx, ctx->args[0]);

	if (ret == -EINVAL && abi_trace)
		pr_info("abiemu: freebsd[%d]: sigreturn/setcontext on a context we did not create\n",
			task_pid_nr(current));
	return ret;
}

/*
 * getcontext(ucontext_t *ucp): the registers as they will be when the
 * call returns 0.  setcontext() and swapcontext() are only supported
 * on contexts of our own signal frames.
 */
long freebsd_sys_getcontext(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	struct freebsd_ucontext *uc;
	struct freebsd_mcontext *mc;
	long ret = 0;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	mc = &uc->uc_mcontext;
	mc->mc_rdi = ctx->sv_di; mc->mc_rsi = ctx->sv_si; mc->mc_rdx = ctx->sv_dx;
	mc->mc_rcx = regs->cx; mc->mc_r8 = ctx->sv_r8; mc->mc_r9 = ctx->sv_r9;
	mc->mc_rax = 0; mc->mc_rbx = regs->bx; mc->mc_rbp = regs->bp;
	mc->mc_r10 = ctx->sv_r10; mc->mc_r11 = regs->r11; mc->mc_r12 = regs->r12;
	mc->mc_r13 = regs->r13; mc->mc_r14 = regs->r14; mc->mc_r15 = regs->r15;
	mc->mc_rip = regs->ip; mc->mc_cs = regs->cs; mc->mc_rflags = regs->flags;
	mc->mc_rsp = regs->sp; mc->mc_ss = regs->ss;
	mc->mc_len = sizeof(*mc);
	mc->mc_fpformat = FREEBSD_MC_FPFMT_NODEV;
	mc->mc_ownedfp = FREEBSD_MC_FPOWNED_NONE;
	mc->mc_fsbase = current->thread.fsbase;
	if (copy_to_user((void __user *)ctx->args[0], uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}
#endif /* ABI_ARCH_ARM64 */
