// SPDX-License-Identifier: GPL-2.0
/*
 * abi_openbsd - signals
 *
 * Signal masks are passed by value and returned in %rax.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <asm/unistd.h>
#include <asm/sigcontext.h>

#include "openbsd.h"

struct openbsd_sigaction {
	u64	handler;
	u32	sa_mask;
	int	sa_flags;
};

static const struct abi_flagmap openbsd_saflags[] = {
	{ 0x0001, SA_ONSTACK }, { 0x0002, SA_RESTART },
	{ 0x0004, SA_RESETHAND }, { 0x0008, SA_NOCLDSTOP },
	{ 0x0010, SA_NODEFER }, { 0x0020, SA_NOCLDWAIT },
	{ 0x0040, SA_SIGINFO }, { 0 }
};

static long openbsd_sigaction_post(struct abi_ctx *ctx, long ret)
{
	struct openbsd_sigaction osa = { 0 };
	struct abi_sigact old;

	if (ret || !ctx->args[2])
		return ret;
	if (abi_sigaction_old(ctx, &old))
		return -EFAULT;
	osa.handler = old.handler;
	osa.sa_flags = abi_flags_from_linux(openbsd_saflags, old.flags);
	osa.sa_mask = openbsd_sigset_from_linux(old.mask);
	if (abi_user32(ctx->regs)) {	/* a 32-bit handler pointer */
		void __user *u = (void __user *)ctx->args[2];

		return put_user((u32)osa.handler, (u32 __user *)u) ||
		       copy_to_user(u + 4, (u8 *)&osa + 8, sizeof(u32) + sizeof(int)) ? -EFAULT : 0;
	}
	return copy_to_user((void __user *)ctx->args[2], &osa, sizeof(osa)) ?
		-EFAULT : 0;
}

/* sigaction(int sig, const struct sigaction *nsa, struct sigaction *osa) */
long openbsd_sys_sigaction(struct abi_ctx *ctx)
{
	int lsig = abi_bsd_sig_to_linux(ctx->args[0]);
	struct openbsd_sigaction osa;
	struct abi_sigact act;

	if (lsig <= 0)
		return -EINVAL;
	if (ctx->args[1] && abi_user32(ctx->regs)) {
		void __user *u = (void __user *)ctx->args[1];
		u32 h;

		if (get_user(h, (u32 __user *)u) ||
		    copy_from_user((u8 *)&osa + 8, u + 4, sizeof(u32) + sizeof(int)))
			return -EFAULT;
		osa.handler = h;
	} else if (ctx->args[1] &&
		   copy_from_user(&osa, (void __user *)ctx->args[1], sizeof(osa))) {
		return -EFAULT;
	}
	if (ctx->args[1]) {
		act.handler = osa.handler;
		act.flags = abi_flags_to_linux(openbsd_saflags, osa.sa_flags);
		act.mask = openbsd_sigset_to_linux(osa.sa_mask);
	}
	ctx->post = openbsd_sigaction_post;
	return abi_sigaction(ctx, lsig, ctx->args[1] ? &act : NULL,
			     ctx->args[2] != 0);
}

static long openbsd_oldmask_post(struct abi_ctx *ctx, long ret)
{
	u64 lset;

	if (ret)
		return ret;
	if (abi_get_lsigset(ctx, &lset, (u64 __user *)ctx->priv[0]))
		return -EFAULT;
	return openbsd_sigset_from_linux(lset);
}

/* sigprocmask(int how, sigset_t mask): returns the old mask */
long openbsd_sys_sigprocmask(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);
	u64 __user *gold = abi_gap_sigset(ctx);
	int how = ctx->args[0];

	if (how < 1 || how > 3)
		return -EINVAL;
	if (abi_put_lsigset(ctx, openbsd_sigset_to_linux(ctx->args[1]), gset))
		return -EFAULT;
	ctx->priv[0] = (unsigned long)gold;
	ctx->post = openbsd_oldmask_post;
	return abi_native4(ctx, __NR_rt_sigprocmask, ABI_SIG_HOW(how),
			   (unsigned long)gset, (unsigned long)gold,
			   ABI_SIGSET_SIZE);
}

/* sigsuspend(sigset_t mask) */
long openbsd_sys_sigsuspend(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);

	if (abi_put_lsigset(ctx, openbsd_sigset_to_linux(ctx->args[0]), gset))
		return -EFAULT;
	return abi_native2(ctx, __NR_rt_sigsuspend, (unsigned long)gset,
			   ABI_SIGSET_SIZE);
}

/* sigpending(void): returns the mask */
long openbsd_sys_sigpending(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);

	ctx->priv[0] = (unsigned long)gset;
	ctx->post = openbsd_oldmask_post;
	return abi_native2(ctx, __NR_rt_sigpending, (unsigned long)gset,
			   ABI_SIGSET_SIZE);
}

/* thrkill(pid_t tid, int sig, void *tcb); tid 0 is the calling thread */
long openbsd_sys_thrkill(struct abi_ctx *ctx)
{
	int sig = abi_bsd_sig_to_linux(ctx->args[1]);
	pid_t tid = ctx->args[0] ?: task_pid_vnr(current);

	if (sig < 0)
		return -EINVAL;
	return abi_native2(ctx, __NR_tkill, tid, sig);
}

/*
 * Signal frames: handler(sig, siginfo_t *, struct sigcontext *)
 */
struct openbsd_siginfo {
	int	osi_signo, osi_code, osi_errno, pad;
	union {
		struct { s32 pid; u32 uid; u64 value; } kill;
		struct { s32 pid; u32 uid; u64 utime, stime; int status; } cld;
		struct { u64 addr; int trapno; } fault;
		u8 _pad[112];
	};
};

static void __maybe_unused openbsd_fill_siginfo(struct openbsd_siginfo *si, int lsig,
				 const kernel_siginfo_t *info, int trapno)
{
	si->osi_signo = abi_bsd_sig_from_linux(lsig);
	si->osi_errno = info->si_errno;
	si->osi_code = info->si_code;
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		si->fault.addr = (unsigned long)info->si_addr;
		si->fault.trapno = trapno;
		break;
	case SIGCHLD:
		si->cld.pid = info->si_pid;
		si->cld.uid = info->si_uid;
		si->cld.status = info->si_code == CLD_EXITED ?
			info->si_status : abi_bsd_sig_from_linux(info->si_status);
		break;
	default:
		si->kill.pid = info->si_pid;
		si->kill.uid = info->si_uid;
		si->kill.value = (unsigned long)info->si_ptr;
	}
}

#ifdef ABI_ARCH_ARM64
/*
 * arm64 frames: OpenBSD's struct sigframe { signum; sigcontext;
 * siginfo }; the handler gets x0 the signal, x1 the siginfo, x2 the
 * sigcontext, sp the frame and returns (lr) into our trampoline.  No
 * FP state in OpenBSD's arm64 sigcontext: it stays in the Linux frame.
 */
struct openbsd_sigcontext {
	int	__sc_unused;
	int	sc_mask;
	u64	sc_sp, sc_lr, sc_elr, sc_spsr;
	u64	sc_x[30];
	s64	sc_cookie;
};

struct openbsd_sigframe {
	u64				signum;
	struct openbsd_sigcontext	sc;
	struct openbsd_siginfo		si;
	u64				magic;
	u64				lframe;
};

#define OPENBSD_FRAME_MAGIC	0x6162696f70656e62ULL

#ifdef CONFIG_COMPAT
/*
 * 32-bit arm frames (AArch32 tasks): OpenBSD's struct sigframe
 * { signum, sip, scp, handler; sigcontext; siginfo }; the handler gets
 * r0 the signal, r1 the siginfo, r2 the sigcontext, sp the frame and lr
 * our trampoline.  The siginfo union starts at 16 there (it holds a
 * 64-bit clock_t), the uid and value at 24.  No FP state: it stays in
 * the Linux frame (sc_fpused 0).
 */
struct openbsd_siginfo_arm {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 pad; u32 uid; u32 value; } kill;
		struct { s32 pid; u32 pad; s64 utime, stime; s32 status; } cld;
		struct { u32 addr; s32 trapno; } fault;
		u8 _pad[112];
	};
};

struct openbsd_sigcontext_arm {
	s32	sc_cookie, sc_mask;
	u32	sc_spsr;
	u32	sc_r[13];
	u32	sc_usr_sp, sc_usr_lr, sc_svc_lr, sc_pc;
	u32	sc_fpused, sc_fpscr;
	u64	sc_fpreg[32];
};

struct openbsd_sigframe_arm {
	s32				signum;
	u32				sip, scp, handler;
	struct openbsd_sigcontext_arm	sc;
	struct openbsd_siginfo_arm	si;
	u32				magic, lframe;
};

#define OPENBSD_FRAME_MAGIC_ARM	0x6162696f	/* "abio" */

static int openbsd_sig_deliver_arm(struct abi_ctx *ctx, int lsig,
				   unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct openbsd_sigframe_arm *f;
	struct openbsd_sigcontext_arm *o;
	struct abi_bsd_sigarm s;
	unsigned long sp;
	s32 *l = s.info;
	int err;

	BUILD_BUG_ON(sizeof(struct openbsd_sigcontext_arm) != 344 ||
		     offsetof(struct openbsd_sigframe_arm, si) != 360 ||
		     offsetof(struct openbsd_siginfo_arm, cld.status) != 40);
	err = abi_bsd_sigarm_get(lframe, &s);
	if (err)
		return err;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	sp = (lframe - sizeof(*f)) & ~7UL;
	f->magic = OPENBSD_FRAME_MAGIC_ARM;
	f->lframe = lframe;
	f->signum = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct openbsd_sigframe_arm, si);
	f->scp = sp + offsetof(struct openbsd_sigframe_arm, sc);
	f->handler = handler;
	o = &f->sc;
	memcpy(o->sc_r, s.r, sizeof(o->sc_r));
	o->sc_usr_sp = s.r[13];
	o->sc_usr_lr = s.r[14];
	o->sc_pc = s.r[15];
	o->sc_spsr = s.r[16];
	o->sc_mask = openbsd_sigset_from_linux(s.lmask);
	o->sc_cookie = f->magic ^ f->scp;

	f->si.signo = f->signum;
	f->si.errno_ = l[1];
	f->si.code = l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trapno = s.trapno;
		break;
	case SIGCHLD:
		f->si.cld.pid = l[3];
		f->si.cld.status = l[2] == CLD_EXITED ? l[5] :
				   abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.kill.pid = l[3];
		f->si.kill.uid = l[4];
		f->si.kill.value = l[5];
	}

	err = -EFAULT;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->regs[0] = f->signum;
	regs->regs[1] = f->sip;
	regs->regs[2] = f->scp;
	abi_bsd_sigarm_enter(regs, handler, sp);
	err = 0;
out:
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame_arm(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe_arm, sc);
	struct openbsd_sigframe_arm *f;
	struct openbsd_sigcontext_arm *o;
	u32 r[ABI_ARM_NREG];
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC_ARM)
		goto out;
	o = &f->sc;
	memcpy(r, o->sc_r, sizeof(o->sc_r));
	r[13] = o->sc_usr_sp;
	r[14] = o->sc_usr_lr;
	r[15] = o->sc_pc;
	r[16] = o->sc_spsr;
	ret = abi_bsd_sigarm_put(ctx, f->lframe, r,
				 openbsd_sigset_to_linux(o->sc_mask));
out:
	kfree(f);
	return ret;
}
#endif

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	struct sigcontext *sc;
	unsigned long sp;
	int err = -EFAULT;

#ifdef CONFIG_COMPAT
	if (abi_user32(regs))
		return openbsd_sig_deliver_arm(ctx, lsig, handler, lframe);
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
	f->magic = OPENBSD_FRAME_MAGIC;
	f->lframe = lframe;
	o = &f->sc;
	memcpy(o->sc_x, sc->regs, sizeof(o->sc_x));
	o->sc_lr = sc->regs[30];
	o->sc_sp = sc->sp;
	o->sc_elr = sc->pc;
	o->sc_spsr = sc->pstate;
	o->sc_mask = openbsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0]);
	o->sc_cookie = (s64)(f->magic ^ lframe);
	openbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);
	f->signum = f->si.osi_signo;

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->pc = handler;
	regs->regs[0] = f->si.osi_signo;
	regs->regs[1] = sp + offsetof(struct openbsd_sigframe, si);
	regs->regs[2] = sp + offsetof(struct openbsd_sigframe, sc);
	regs->regs[30] = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe, sc);
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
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
	if (f->magic != OPENBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(sc, &luc->uc_mcontext,
			   offsetof(struct sigcontext, __reserved)))
		goto out;
	o = &f->sc;
	memcpy(sc->regs, o->sc_x, sizeof(o->sc_x));
	sc->regs[30] = o->sc_lr;
	sc->sp = o->sc_sp;
	sc->pc = o->sc_elr;
	sc->pstate = o->sc_spsr;	/* checked by rt_sigreturn */
	if (copy_to_user(&luc->uc_mcontext, sc,
			 offsetof(struct sigcontext, __reserved)) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	kfree(sc);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long openbsd_sig_return(struct abi_ctx *ctx)
{
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		return openbsd_sigreturn_frame_arm(ctx, (u32)ctx->regs->regs[13] +
				offsetof(struct openbsd_sigframe_arm, sc));
#endif
	return openbsd_sigreturn_frame(ctx, ctx->regs->sp +
				       offsetof(struct openbsd_sigframe, sc));
}

long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs))
		return openbsd_sigreturn_frame_arm(ctx, ctx->args[0]);
#endif
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#elif defined(ABI_ARCH_MIPS)
/*
 * mips64 frames: OpenBSD's struct sigframe { signum; sip; scp; handler;
 * sigcontext; siginfo }; the handler gets a0 the signal, a1 the siginfo,
 * a2 the sigcontext, a3 and t9 itself, sp the frame and returns (ra)
 * into our trampoline.  The FP state stays in the Linux frame
 * (sc_fpused 0).
 */
struct openbsd_sigcontext {
	s64	sc_cookie;
	s64	sc_mask;
	u64	sc_pc;
	u64	sc_regs[32];
	u64	mullo, mulhi;
	u64	sc_fpregs[33];
	s64	sc_fpused, sc_fpc_eir;
	s64	xxx[8];
};

struct openbsd_sigframe {
	s32				signum;
	u32				pad;
	u64				sip, scp, handler;
	struct openbsd_sigcontext	sc;
	struct openbsd_siginfo		si;
	u64				magic;
	u64				lframe;
};

#define OPENBSD_FRAME_MAGIC	0x6162696f70656e62ULL

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	struct sigcontext *sc;
	unsigned long sp;
	int err = -EFAULT;

	BUILD_BUG_ON(offsetof(struct openbsd_sigframe, sc) != 32 ||
		     sizeof(struct openbsd_sigcontext) != 640);
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, ABI_SIGFRAME_COPY))
		goto out;
	sc = &lf->uc.uc_mcontext;
	sp = (lframe - sizeof(*f)) & ~15UL;
	f->magic = OPENBSD_FRAME_MAGIC;
	f->lframe = lframe;
	o = &f->sc;
	memcpy(o->sc_regs, sc->sc_regs, sizeof(o->sc_regs));
	o->sc_regs[0] = 0;
	o->sc_pc = sc->sc_pc;
	o->mullo = sc->sc_mdlo;
	o->mulhi = sc->sc_mdhi;
	o->sc_mask = openbsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0]);
	f->scp = sp + offsetof(struct openbsd_sigframe, sc);
	f->sip = sp + offsetof(struct openbsd_sigframe, si);
	f->handler = handler;
	o->sc_cookie = (s64)(f->magic ^ f->scp);
	openbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);
	f->signum = f->si.osi_signo;

	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->regs[29] = sp;
	regs->cp0_epc = handler;
	regs->regs[25] = handler;
	regs->regs[4] = f->signum;
	regs->regs[5] = f->sip;
	regs->regs[6] = f->scp;
	regs->regs[7] = handler;
	regs->regs[31] = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe, sc);
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	struct ucontext __user *luc;
	struct sigcontext __user *lsc;
	long ret = -ENOMEM;
	int i;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	lsc = &luc->uc_mcontext;
	o = &f->sc;
	ret = -EFAULT;
	for (i = 1; i < 32; i++)
		if (put_user(o->sc_regs[i], &lsc->sc_regs[i]))
			goto out;
	if (put_user(o->sc_pc, &lsc->sc_pc) ||
	    put_user(o->mullo, &lsc->sc_mdlo) ||
	    put_user(o->mulhi, &lsc->sc_mdhi) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long openbsd_sig_return(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, ctx->regs->regs[29] +
				       offsetof(struct openbsd_sigframe, sc));
}

long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#elif defined(ABI_ARCH_SPARC)
/*
 * sparc64 frames: OpenBSD's struct sigframe { signo; code; sip;
 * sigcontext; siginfo }, whose sigcontext has only %sp, pc, npc,
 * %tstate, %g1 and %o0 (its kernel's sigcode keeps the rest): the rest
 * stays in the Linux frame.  OpenBSD's sigcode calls the handler; here
 * the handler is entered directly with %o0 the signal, %o1 the siginfo,
 * %o2 the sigcontext, %o7 our trampoline - 8 and a caller's frame
 * (window and argument words, 176 bytes) at %sp.
 */
#define OB_CC64FSZ	176

struct openbsd_sigcontext {
	s64	sc_cookie;
	s64	sc_sp, sc_pc, sc_npc, sc_tstate, sc_g1, sc_o0;
	s32	sc_mask, pad;
};

struct openbsd_sigframe {
	s32				signo, code;
	u64				sip;
	struct openbsd_sigcontext	sc;
	struct openbsd_siginfo		si;
	u64				magic;
	u64				lframe;
};

#define OPENBSD_FRAME_MAGIC	0x6162696f70656e62ULL

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe *f;
	unsigned long sp, scp;
	int err = -EFAULT;

	BUILD_BUG_ON(offsetof(struct openbsd_sigframe, sc) != 16 ||
		     sizeof(struct openbsd_sigcontext) != 64);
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
	sp = (lframe - sizeof(*f)) & ~15UL;
	scp = sp + offsetof(struct openbsd_sigframe, sc);
	f->magic = OPENBSD_FRAME_MAGIC;
	f->lframe = lframe;
	f->sc.sc_sp = lf->regs.u_regs[UREG_FP];
	f->sc.sc_pc = lf->regs.tpc;
	f->sc.sc_npc = lf->regs.tnpc;
	f->sc.sc_tstate = lf->regs.tstate;
	f->sc.sc_g1 = lf->regs.u_regs[UREG_G1];
	f->sc.sc_o0 = lf->regs.u_regs[UREG_I0];
	f->sc.sc_mask = openbsd_sigset_from_linux(lf->mask.sig[0]);
	f->sc.sc_cookie = (s64)(f->magic ^ scp);
	f->sip = sp + offsetof(struct openbsd_sigframe, si);
	openbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);
	f->signo = f->si.osi_signo;

	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->u_regs[UREG_I0] = f->signo;
	regs->u_regs[UREG_I1] = f->sip;
	regs->u_regs[UREG_I2] = scp;
	regs->u_regs[UREG_I7] = ABI_TRAMP_RETURN - 8;
	abi_regs_set_sp(regs, sp - OB_CC64FSZ);
	abi_regs_set_pc(regs, handler);
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe, sc);
	struct abi_linux_sigframe __user *lf;
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	u64 tstate;
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	o = &f->sc;
	if (f->magic != OPENBSD_FRAME_MAGIC || ((o->sc_pc | o->sc_npc) & 3))
		goto out;
	lf = (void __user *)f->lframe;
	ret = -EFAULT;
	if (get_user(tstate, &lf->regs.tstate))
		goto out;
	tstate = (tstate & ~(TSTATE_ICC | TSTATE_XCC | TSTATE_ASI)) |
		 (o->sc_tstate & (TSTATE_ICC | TSTATE_XCC | TSTATE_ASI));
	if (put_user(o->sc_sp, &lf->regs.u_regs[UREG_FP]) ||
	    put_user(o->sc_pc, &lf->regs.tpc) ||
	    put_user(o->sc_npc, &lf->regs.tnpc) ||
	    put_user(tstate, &lf->regs.tstate) ||
	    put_user(o->sc_g1, &lf->regs.u_regs[UREG_G1]) ||
	    put_user(o->sc_o0, &lf->regs.u_regs[UREG_I0]) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     &lf->mask.sig[0]))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: %sp is the handler's again. */
long openbsd_sig_return(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, abi_regs_sp(ctx->regs) + OB_CC64FSZ +
				       offsetof(struct openbsd_sigframe, sc));
}

long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#elif defined(ABI_ARCH_PPC)
/*
 * powerpc64 (big-endian, ELFv2): OpenBSD's struct sigframe { signum,
 * sip; sigcontext; siginfo }, 288 bytes below the interrupted stack
 * and 16-byte aligned; its sigcode calls the handler with r1 32 bytes
 * lower, r3 the signal, r4 the siginfo, r5 the sigcontext and r12 the
 * handler, then sigreturn(&frame->sf_sc).  Here the handler is entered
 * directly, with lr at the trampoline.  The FP and vector registers
 * stay in the Linux frame.
 */
struct openbsd_sigcontext64 {
	s64	sc_cookie;
	s32	sc_mask;
	u64	sc_reg[32];
	u64	sc_lr, sc_cr, sc_xer, sc_ctr, sc_pc, sc_ps, sc_vrsave;
	u64	sc_vsx[128] __aligned(16);
	u64	sc_fpscr, sc_vscr;
};

struct openbsd_sigframe64 {
	s32				signum;
	u64				sip;
	struct openbsd_sigcontext64	sc;
	struct openbsd_siginfo		si;
	u64				magic, lframe;
};

#define OPENBSD_FRAME_MAGIC64	0x6162696f6672616dULL	/* "abiofram" */
#define OB_PPC64_CALLEE		32	/* the sigcode's frame for the handler */
#define OB_PSL_USER		0x900000000000d032ULL	/* (sc_ps, as setregs()) */

static int openbsd_sig_deliver64(struct abi_ctx *ctx, int lsig,
				 unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe64 *f;
	struct openbsd_sigcontext64 *o;
	const unsigned long *g;
	unsigned long sp;
	int err = -ENOMEM;

	BUILD_BUG_ON(offsetof(struct openbsd_sigcontext64, sc_vsx) != 336 ||
		     sizeof(struct openbsd_sigcontext64) != 1376 ||
		     offsetof(struct openbsd_sigframe64, sc) != 16);
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f)
		goto out;
	err = -EFAULT;
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	g = lf->uc.uc_mcontext.gp_regs;
	sp = (lframe - sizeof(*f) - 288) & ~15UL;
	f->magic = OPENBSD_FRAME_MAGIC64;
	f->lframe = lframe;
	f->signum = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct openbsd_sigframe64, si);
	o = &f->sc;
	memcpy(o->sc_reg, g, 32 * sizeof(u64));
	o->sc_lr = g[PT_LNK];
	o->sc_cr = g[PT_CCR];
	o->sc_xer = g[PT_XER];
	o->sc_ctr = g[PT_CTR];
	o->sc_pc = g[PT_NIP];
	o->sc_ps = OB_PSL_USER;
	o->sc_mask = openbsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0]);
	o->sc_cookie = f->magic ^ (sp + offsetof(struct openbsd_sigframe64, sc));
	openbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info,
			     g[PT_TRAP]);
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->gpr[1] = sp - OB_PPC64_CALLEE;
	if (put_user(lframe, (unsigned long __user *)regs->gpr[1]))
		goto out;		/* (a back chain) */
	regs->gpr[3] = f->signum;
	regs->gpr[4] = f->sip;
	regs->gpr[5] = sp + offsetof(struct openbsd_sigframe64, sc);
	regs->gpr[12] = handler;
	regs->nip = handler;
	regs->link = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame64(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe64, sc);
	struct openbsd_sigframe64 *f;
	struct openbsd_sigcontext64 *o;
	struct ucontext __user *luc;
	unsigned long g[PT_DSISR + 1];
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return ret;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC64)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(g, luc->uc_mcontext.gp_regs, sizeof(g)))
		goto out;
	o = &f->sc;
	memcpy(g, o->sc_reg, 32 * sizeof(u64));
	g[PT_LNK] = o->sc_lr;
	g[PT_CCR] = o->sc_cr;
	g[PT_XER] = o->sc_xer;
	g[PT_CTR] = o->sc_ctr;
	g[PT_NIP] = o->sc_pc;
	if (copy_to_user(luc->uc_mcontext.gp_regs, g, sizeof(g)) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	abi_ppc_sigreturn_hi(ctx, g[PT_NIP], &g[9]);	/* (core/ppc.c) */
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/*
 * 32-bit programs (macppc).  OpenBSD's struct sigframe { signum, sip; sigcontext;
 * siginfo }, here below a 16-byte call frame (the kernel's sigcode
 * makes one); the handler gets r3 the signal, r4 the siginfo, r5 the
 * sigcontext and lr our trampoline.  The sigcontext holds the trap
 * frame: r0-r31, lr, cr, xer, ctr, srr0 (the pc), srr1 (the msr), dar,
 * dsisr and the trap number.  The siginfo is as on 32-bit arm.
 */
struct openbsd_siginfo_ppc {
	s32	signo, code, errno_, pad;
	union {
		struct { s32 pid; u32 pad; u32 uid; u32 value; } kill;
		struct { s32 pid; u32 pad; s64 utime, stime; s32 status; } cld;
		struct { u32 addr; s32 trapno; } fault;
		u8 _pad[112];
	};
};

enum { OB_LR = 32, OB_CR, OB_XER, OB_CTR, OB_SRR0, OB_SRR1, OB_DAR,
       OB_DSISR, OB_EXC, OB_NREG };

struct openbsd_sigcontext_ppc {
	s32	sc_cookie, sc_mask;
	u32	r[OB_NREG];
};

struct openbsd_sigframe_ppc {
	u32				callframe[4];
	s32				signum;
	u32				sip;
	struct openbsd_sigcontext_ppc	sc;
	struct openbsd_siginfo_ppc	si;
	u32				magic, lframe;
};

#define OPENBSD_FRAME_MAGIC_PPC	0x6162696f	/* "abio" */

/* OpenBSD's trap frame registers from Linux's mc_gregs and back */
static const u8 ob_ppc_map[][2] = {
	{ OB_LR, PT_LNK }, { OB_CR, PT_CCR }, { OB_XER, PT_XER },
	{ OB_CTR, PT_CTR }, { OB_SRR0, PT_NIP }, { OB_SRR1, PT_MSR },
};

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct openbsd_sigframe_ppc *f;
	struct openbsd_sigcontext_ppc *o;
	struct abi_bsd_sigppc *s;
	unsigned long sp;
	s32 *l;
	int i, err = -ENOMEM;

	BUILD_BUG_ON(sizeof(struct openbsd_sigcontext_ppc) != 172 ||
		     offsetof(struct openbsd_siginfo_ppc, cld.status) != 40);
	if (!abi_user32(regs))
		return openbsd_sig_deliver64(ctx, lsig, handler, lframe);
	s = kmalloc(sizeof(*s), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!s || !f)
		goto out;
	err = abi_bsd_sigppc_get(lframe, s);
	if (err)
		goto out;
	l = s->info;
	sp = (lframe - sizeof(*f)) & ~15UL;
	f->magic = OPENBSD_FRAME_MAGIC_PPC;
	f->lframe = lframe;
	f->signum = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct openbsd_sigframe_ppc, si);
	o = &f->sc;
	memcpy(o->r, s->g, 32 * sizeof(u32));
	for (i = 0; i < ARRAY_SIZE(ob_ppc_map); i++)
		o->r[ob_ppc_map[i][0]] = s->g[ob_ppc_map[i][1]];
	o->r[OB_DAR] = s->g[PT_DAR];
	o->r[OB_DSISR] = s->g[PT_DSISR];
	o->r[OB_EXC] = s->g[PT_TRAP];
	o->sc_mask = openbsd_sigset_from_linux(s->lmask);
	o->sc_cookie = f->magic ^
		       (u32)(sp + offsetof(struct openbsd_sigframe_ppc, sc));

	f->si.signo = f->signum;
	f->si.errno_ = l[1];
	f->si.code = l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trapno = s->g[PT_TRAP];
		break;
	case SIGCHLD:
		f->si.cld.pid = l[3];
		f->si.cld.status = l[2] == CLD_EXITED ? l[5] :
				   abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.kill.pid = l[3];
		f->si.kill.uid = l[4];
		f->si.kill.value = l[5];
	}

	err = -EFAULT;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->gpr[1] = sp;
	regs->gpr[3] = f->signum;
	regs->gpr[4] = f->sip;
	regs->gpr[5] = sp + offsetof(struct openbsd_sigframe_ppc, sc);
	regs->link = ABI_TRAMP_RETURN32;
	regs->nip = handler;
	err = 0;
out:
	kfree(s);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe_ppc, sc);
	struct openbsd_sigframe_ppc *f;
	u32 g[ABI_PPC_NGREG] = { };
	long ret = -EFAULT;
	int i;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC_PPC)
		goto out;
	memcpy(g, f->sc.r, 32 * sizeof(u32));
	for (i = 0; i < ARRAY_SIZE(ob_ppc_map); i++)
		g[ob_ppc_map[i][1]] = f->sc.r[ob_ppc_map[i][0]];
	ret = abi_bsd_sigppc_put(ctx, f->lframe, g,
				 openbsd_sigset_to_linux(f->sc.sc_mask));
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: r1 is at the frame again. */
long openbsd_sig_return(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return openbsd_sigreturn_frame64(ctx, ctx->regs->gpr[1] +
				OB_PPC64_CALLEE +
				offsetof(struct openbsd_sigframe64, sc));
	return openbsd_sigreturn_frame(ctx, (u32)ctx->regs->gpr[1] +
				offsetof(struct openbsd_sigframe_ppc, sc));
}

long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return openbsd_sigreturn_frame64(ctx, ctx->args[0]);
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#elif defined(ABI_ARCH_RISCV)
/*
 * riscv64 frames: OpenBSD's struct sigframe { signum; sigcontext;
 * siginfo }; the handler gets a0 the signal, a1 the siginfo, a2 the
 * sigcontext, sp the frame and returns (ra) into our trampoline.  The
 * FP registers stay in the Linux frame.
 */
struct openbsd_sigcontext {
	int	__sc_unused;
	int	sc_mask;
	u64	sc_ra, sc_sp, sc_gp, sc_tp;
	u64	sc_t[7], sc_s[12], sc_a[8];
	u64	sc_sepc;
	u64	sc_f[32];
	u64	sc_fcsr;
	s64	sc_cookie;
};

struct openbsd_sigframe {
	u64				signum;
	struct openbsd_sigcontext	sc;
	struct openbsd_siginfo		si;
	u64				magic;
	u64				lframe;
};

#define OPENBSD_FRAME_MAGIC	0x6162696f70656e62ULL

/* t0-t6 and s0-s11 among x1-x31 (Linux's order, pc in slot 0) */
static const u8 ob_rv_t[7] = { 5, 6, 7, 28, 29, 30, 31 };
static const u8 ob_rv_s[12] = { 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27 };

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	unsigned long *x, sp;
	int i, err = -EFAULT;

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	x = (unsigned long *)&lf->uc.uc_mcontext.sc_regs;
	f->magic = OPENBSD_FRAME_MAGIC;
	f->lframe = lframe;
	o = &f->sc;
	o->sc_sepc = x[0];
	o->sc_ra = x[1];
	o->sc_sp = x[2];
	o->sc_gp = x[3];
	o->sc_tp = x[4];
	for (i = 0; i < 7; i++)
		o->sc_t[i] = x[ob_rv_t[i]];
	for (i = 0; i < 12; i++)
		o->sc_s[i] = x[ob_rv_s[i]];
	for (i = 0; i < 8; i++)
		o->sc_a[i] = x[10 + i];
	o->sc_mask = openbsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0]);
	o->sc_cookie = (s64)(f->magic ^ lframe);
	openbsd_fill_siginfo(&f->si, lsig, (kernel_siginfo_t *)&lf->info, 0);
	f->signum = f->si.osi_signo;

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->epc = handler;
	regs->a0 = f->si.osi_signo;
	regs->a1 = sp + offsetof(struct openbsd_sigframe, si);
	regs->a2 = sp + offsetof(struct openbsd_sigframe, sc);
	regs->ra = ABI_TRAMP_RETURN;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe, sc);
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	unsigned long luc, x[32];
	long ret = -ENOMEM;
	int i;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC)
		goto out;
	luc = f->lframe + offsetof(struct abi_linux_sigframe, uc);
	ret = -EFAULT;
	if (copy_from_user(x, (void __user *)(luc +
			   offsetof(struct ucontext, uc_mcontext.sc_regs)),
			   sizeof(x)))
		goto out;
	o = &f->sc;
	x[0] = o->sc_sepc;
	x[1] = o->sc_ra;
	x[2] = o->sc_sp;
	x[3] = o->sc_gp;
	x[4] = o->sc_tp;
	for (i = 0; i < 7; i++)
		x[ob_rv_t[i]] = o->sc_t[i];
	for (i = 0; i < 12; i++)
		x[ob_rv_s[i]] = o->sc_s[i];
	for (i = 0; i < 8; i++)
		x[10 + i] = o->sc_a[i];
	if (copy_to_user((void __user *)(luc +
			 offsetof(struct ucontext, uc_mcontext.sc_regs)),
			 x, sizeof(x)) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     (u64 __user *)(luc + offsetof(struct ucontext, uc_sigmask))))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

/* The handler returned into the trampoline: sp is at the frame again. */
long openbsd_sig_return(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, ctx->regs->sp +
				       offsetof(struct openbsd_sigframe, sc));
}

long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#else
struct openbsd_sigcontext {
	u64	sc_rdi, sc_rsi, sc_rdx, sc_rcx, sc_r8, sc_r9, sc_r10, sc_r11,
		sc_r12, sc_r13, sc_r14, sc_r15, sc_rbp, sc_rbx, sc_rax,
		sc_gs, sc_fs, sc_es, sc_ds, sc_trapno, sc_err, sc_rip, sc_cs,
		sc_rflags, sc_rsp, sc_ss;
	u64	sc_fpstate;
	int	__sc_unused;
	int	sc_mask;
	s64	sc_cookie;
};


struct openbsd_sigframe {
	u64				retaddr;
	struct openbsd_sigcontext	sc;
	struct openbsd_siginfo		si;
	u64				magic;
	u64				lframe;
} __packed;

#define OPENBSD_FRAME_MAGIC	0x6162696f70656e62ULL

/*
 * i386 frames: OpenBSD's i386 sigcontext and siginfo.  The handler gets
 * (signo, siginfo *, sigcontext *) on the stack above a return into the
 * trampoline.
 */
struct openbsd_sigcontext32 {
	s32	sc_gs, sc_fs, sc_es, sc_ds, sc_edi, sc_esi, sc_ebp, sc_ebx,
		sc_edx, sc_ecx, sc_eax, sc_eip, sc_cs, sc_eflags, sc_esp, sc_ss;
	s32	sc_cookie, sc_mask, sc_trapno, sc_err;
	u32	sc_fpstate;
};

struct openbsd_siginfo32 {
	s32	signo, code, errno_;
	union {
		struct { s32 pid; u32 uid; u32 value; } kill;
		struct { s32 pid; u32 utime; s32 status; u32 stime; } cld;
		struct { u32 addr; s32 trapno; } fault;
		u8 _pad[116];
	};
};

struct openbsd_sigframe32 {
	u32				retaddr;
	u32				signo, sip, scp;
	struct openbsd_sigcontext32	sc;
	struct openbsd_siginfo32	si;
	u32				magic, lframe;
} __packed;

#define OPENBSD_FRAME_MAGIC32	0x6162696f	/* "abio" */

static int openbsd_sig_deliver32(struct abi_ctx *ctx, int lsig,
				 unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct openbsd_sigframe32 *f;
	struct openbsd_sigcontext32 *o;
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
	sp = ((lframe - sizeof(*f)) & ~15UL) - 4;
	f->retaddr = ABI_TRAMP_RETURN32;
	f->magic = OPENBSD_FRAME_MAGIC32;
	f->lframe = lframe;
	f->signo = abi_bsd_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct openbsd_sigframe32, si);
	f->scp = sp + offsetof(struct openbsd_sigframe32, sc);
	o = &f->sc;
	o->sc_gs = sc->gs; o->sc_fs = sc->fs; o->sc_es = sc->es;
	o->sc_ds = sc->ds; o->sc_edi = sc->di; o->sc_esi = sc->si;
	o->sc_ebp = sc->bp; o->sc_ebx = sc->bx; o->sc_edx = sc->dx;
	o->sc_ecx = sc->cx; o->sc_eax = sc->ax; o->sc_eip = sc->ip;
	o->sc_cs = sc->cs; o->sc_eflags = sc->flags; o->sc_esp = sc->sp;
	o->sc_ss = sc->ss;
	o->sc_trapno = sc->trapno;
	o->sc_err = sc->err;
	o->sc_mask = openbsd_sigset_from_linux(s.lmask);
	o->sc_cookie = f->magic ^ (u32)lframe;

	f->si.signo = f->signo;
	f->si.errno_ = l[1];
	f->si.code = l[2];
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		f->si.fault.addr = l[3];
		f->si.fault.trapno = sc->trapno;
		break;
	case SIGCHLD:
		f->si.cld.pid = l[3];
		f->si.cld.status = l[2] == CLD_EXITED ? l[5] :
				   abi_bsd_sig_from_linux(l[5]);
		break;
	default:
		f->si.kill.pid = l[3];
		f->si.kill.uid = l[4];
		f->si.kill.value = l[5];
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

static long openbsd_sigreturn_frame32(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe32, sc);
	struct openbsd_sigframe32 *f;
	struct openbsd_sigcontext32 *o;
	struct abi_bsd_regs32 r;
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC32)
		goto out;
	o = &f->sc;
	r = (struct abi_bsd_regs32){ o->sc_edi, o->sc_esi, o->sc_ebp,
		o->sc_ebx, o->sc_edx, o->sc_ecx, o->sc_eax, o->sc_eip,
		o->sc_eflags, o->sc_esp };
	ret = abi_bsd_sig32_put(ctx, f->lframe, &r,
				openbsd_sigset_to_linux(o->sc_mask));
out:
	kfree(f);
	return ret;
}

int openbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	kernel_siginfo_t *info;
	struct sigcontext *sc;
	unsigned long sp;
	int err = -EFAULT;

	if (abi_user32(regs))
		return openbsd_sig_deliver32(ctx, lsig, handler, lframe);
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
	f->magic = OPENBSD_FRAME_MAGIC;
	f->lframe = lframe;
	o = &f->sc;
	o->sc_rdi = sc->di; o->sc_rsi = sc->si; o->sc_rdx = sc->dx;
	o->sc_rcx = sc->cx; o->sc_r8 = sc->r8; o->sc_r9 = sc->r9;
	o->sc_r10 = sc->r10; o->sc_r11 = sc->r11; o->sc_r12 = sc->r12;
	o->sc_r13 = sc->r13; o->sc_r14 = sc->r14; o->sc_r15 = sc->r15;
	o->sc_rbp = sc->bp; o->sc_rbx = sc->bx; o->sc_rax = sc->ax;
	o->sc_trapno = sc->trapno; o->sc_err = sc->err; o->sc_rip = sc->ip;
	o->sc_cs = sc->cs; o->sc_rflags = sc->flags; o->sc_rsp = sc->sp;
	o->sc_ss = sc->ss;
	o->sc_mask = openbsd_sigset_from_linux(lf->uc.uc_sigmask.sig[0]);
	o->sc_cookie = (s64)(f->magic ^ lframe);

	openbsd_fill_siginfo(&f->si, lsig, info, sc->trapno);

	sp = ((lframe - sizeof(*f)) & ~15UL) - 8;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->ip = handler;
	regs->di = f->si.osi_signo;
	regs->si = sp + offsetof(struct openbsd_sigframe, si);
	regs->dx = sp + offsetof(struct openbsd_sigframe, sc);
	regs->ax = 0;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long openbsd_sigreturn_frame(struct abi_ctx *ctx, unsigned long usc)
{
	unsigned long base = usc - offsetof(struct openbsd_sigframe, sc);
	struct openbsd_sigframe *f;
	struct openbsd_sigcontext *o;
	struct ucontext __user *luc;
	struct sigcontext sc;
	long ret = -EFAULT;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != OPENBSD_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		goto out;
	o = &f->sc;
	sc.di = o->sc_rdi; sc.si = o->sc_rsi; sc.dx = o->sc_rdx;
	sc.cx = o->sc_rcx; sc.r8 = o->sc_r8; sc.r9 = o->sc_r9;
	sc.r10 = o->sc_r10; sc.r11 = o->sc_r11; sc.r12 = o->sc_r12;
	sc.r13 = o->sc_r13; sc.r14 = o->sc_r14; sc.r15 = o->sc_r15;
	sc.bp = o->sc_rbp; sc.bx = o->sc_rbx; sc.ax = o->sc_rax;
	sc.ip = o->sc_rip; sc.sp = o->sc_rsp; sc.flags = o->sc_rflags;
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    put_user(openbsd_sigset_to_linux(o->sc_mask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

long openbsd_sig_return(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))	/* %esp is just past retaddr */
		return openbsd_sigreturn_frame32(ctx, (u32)ctx->regs->sp - 4 +
				offsetof(struct openbsd_sigframe32, sc));
	return openbsd_sigreturn_frame(ctx, ctx->regs->sp);
}

/* sigreturn(struct sigcontext *scp) */
long openbsd_sys_sigreturn(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))
		return openbsd_sigreturn_frame32(ctx, ctx->args[0]);
	return openbsd_sigreturn_frame(ctx, ctx->args[0]);
}
#endif /* ABI_ARCH_ARM64 */
