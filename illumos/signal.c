// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - signals and waiting for children
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/wait.h>
#include <uapi/linux/wait.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/unistd_32_ia32.h>
#include <asm/segment.h>
#include <asm/sigcontext.h>
#else
#include <asm/psrcompat.h>
#endif

#include "illumos.h"

/*
 * si_code: how a signal was sent has other numbers (SI_LWP -1, SI_QUEUE
 * -2, SI_TIMER -3, SI_ASYNCIO -4, SI_MESGQ -5); the kernel's own reasons
 * are the same.
 */
static int il_sicode(int code)
{
	if (code > 0)
		return code;
	switch (code) {
	case SI_TKILL:		return -1;
	case SI_QUEUE:		return -2;
	case SI_TIMER:		return -3;
	case SI_ASYNCIO:	return -4;
	case SI_MESGQ:		return -5;
	}
	return 0;
}

static int il_sicode_to_linux(int code)
{
	switch (code) {
	case -1:	return SI_TKILL;
	case -2:	return SI_QUEUE;
	case -3:	return SI_TIMER;
	case -4:	return SI_ASYNCIO;
	case -5:	return SI_MESGQ;
	}
	return code < 0 ? SI_USER : code;
}

#define IL_NSIG		74	/* incl. real time signals 42..73 */
#define IL_SIGRTMIN	42

static const unsigned char il_to_linux[42] = {
	[1] = SIGHUP, [2] = SIGINT, [3] = SIGQUIT, [4] = SIGILL,
	[5] = SIGTRAP, [6] = SIGABRT, [7] = ABI_SIGEMT,
	[8] = SIGFPE, [9] = SIGKILL, [10] = SIGBUS, [11] = SIGSEGV,
	[12] = SIGSYS, [13] = SIGPIPE, [14] = SIGALRM, [15] = SIGTERM,
	[16] = SIGUSR1, [17] = SIGUSR2, [18] = SIGCHLD, [19] = SIGPWR,
	[20] = SIGWINCH, [21] = SIGURG, [22] = SIGIO, [23] = SIGSTOP,
	[24] = SIGTSTP, [25] = SIGCONT, [26] = SIGTTIN, [27] = SIGTTOU,
	[28] = SIGVTALRM, [29] = SIGPROF, [30] = SIGXCPU, [31] = SIGXFSZ,
	/* no Linux SIGINFO: the first real time signal is free (see below) */
	[41] = 32,
};

/*
 * illumos signals that are never sent here (SIGWAITING, SIGLWP,
 * SIGFREEZE, SIGTHAW, SIGCANCEL, SIGLOST, SIGXRES, SIGJVM1, SIGJVM2):
 * sigaction() on them succeeds and does nothing, as libc and csh expect.
 */
bool illumos_sig_inert(int sig)
{
	return sig >= 32 && sig <= 40;
}

int illumos_sig_to_linux(int sig)
{
	if (sig >= 0 && sig < IL_SIGRTMIN)	/* (and SIGINFO, 41) */
		return sig ? (il_to_linux[sig] ?: -1) : 0;
	if (sig < IL_NSIG && SIGRTMIN + 2 + sig - IL_SIGRTMIN <= _NSIG)
		return SIGRTMIN + 2 + sig - IL_SIGRTMIN;
	return -1;
}

int illumos_sig_from_linux(int lsig)
{
	int sig;

	if (lsig >= SIGRTMIN + 2)
		return IL_SIGRTMIN + lsig - SIGRTMIN - 2;
	for (sig = 1; sig < IL_SIGRTMIN; sig++)
		if (il_to_linux[sig] == lsig)
			return sig;
	return 0;
}

/*
 * An illumos signal set as the Linux mask to apply.  SIGSEGV is never
 * blocked: the fast trap (illumos_trap()) arrives as a SIGSEGV, and
 * Linux makes a fault's signal fatal if it is blocked.  libc blocks
 * nearly everything in its critical sections and many programs give
 * handlers a full sa_mask, so a gethrtime() there would kill them.
 */
u64 illumos_sigset_to_linux(const u32 *set)
{
	u64 lset = 0;
	int sig;

	for (sig = 1; sig < IL_NSIG; sig++) {
		int lsig = illumos_sig_to_linux(sig);

		if ((set[(sig - 1) / 32] & (1U << ((sig - 1) % 32))) && lsig > 0)
			lset |= 1ULL << (lsig - 1);
	}
	return lset & ~(1ULL << (SIGSEGV - 1));
}

void illumos_sigset_from_linux(u64 lset, u32 *set)
{
	int lsig;

	memset(set, 0, 4 * sizeof(u32));
	for (lsig = 1; lsig <= 64; lsig++) {
		int sig = illumos_sig_from_linux(lsig);

		if ((lset & (1ULL << (lsig - 1))) && sig > 0 && sig < IL_NSIG)
			set[(sig - 1) / 32] |= 1U << ((sig - 1) % 32);
	}
}

long illumos_sys_kill(struct abi_ctx *ctx)
{
	int sig = illumos_sig_to_linux(ctx->args[1]);

	if (sig < 0)
		return -EINVAL;
	return abi_native2(ctx, __NR_kill, ctx->args[0], sig);
}

/* lwp_kill(lwpid, sig): lwp 1 is the main thread */
long illumos_sys_lwp_kill(struct abi_ctx *ctx)
{
	int sig = illumos_sig_to_linux(ctx->args[1]);
	pid_t tid = ctx->args[0] == 1 ? task_tgid_vnr(current) : ctx->args[0];

	if (sig < 0)
		return -EINVAL;
	return abi_native2(ctx, __NR_tkill, tid, sig);
}

/* LP64: no sa_resv[2] (only 32-bit programs have it), so 32 bytes */
struct illumos_sigaction {
	int	sa_flags;
	u64	handler;
	u32	sa_mask[4];
};
static_assert(sizeof(struct illumos_sigaction) * 73 == ILLUMOS_SIGACT_SIZE);

static const struct {
	unsigned int il, lx;
} il_saflags[] = {
	{ 0x00001, SA_ONSTACK }, { 0x00002, SA_RESETHAND },
	{ 0x00004, SA_RESTART }, { 0x00008, SA_SIGINFO },
	{ 0x00010, SA_NODEFER }, { 0x10000, SA_NOCLDWAIT },
	{ 0x20000, SA_NOCLDSTOP },
};

static unsigned int il_saflags_conv(unsigned int f, bool to_linux)
{
	unsigned int out = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(il_saflags); i++)
		if (f & (to_linux ? il_saflags[i].il : il_saflags[i].lx))
			out |= to_linux ? il_saflags[i].lx : il_saflags[i].il;
	return out;
}

static long illumos_sigaction_post(struct abi_ctx *ctx, long ret)
{
	struct illumos_sigaction isa = { 0 };
	struct abi_sigact old;

	if (ret || !ctx->args[2])
		return ret;
	if (abi_sigaction_old(ctx, &old))
		return -EFAULT;
	isa.handler = old.handler;
	isa.sa_flags = il_saflags_conv(old.flags, false);
	illumos_sigset_from_linux(old.mask, isa.sa_mask);
	return copy_to_user((void __user *)ctx->args[2], &isa, sizeof(isa)) ?
		-EFAULT : 0;
}

/* /proc/N/sigact: an illumos struct sigaction for each signal 1..NSIG-1 */
size_t illumos_fill_sigact(struct task_struct *t, void *buf)
{
	struct illumos_sigaction *isa = buf;
	struct abi_sigact a;
	int sig, lsig;

	for (sig = 1; sig < IL_NSIG; sig++, isa++) {
		memset(isa, 0, sizeof(*isa));
		lsig = illumos_sig_to_linux(sig);
		if (lsig <= 0 || abi_sigaction_task(t, lsig, &a))
			continue;
		isa->handler = a.handler;
		isa->sa_flags = il_saflags_conv(a.flags, false);
		illumos_sigset_from_linux(a.mask, isa->sa_mask);
	}
	return (IL_NSIG - 1) * sizeof(*isa);
}

long illumos_sys_sigaction(struct abi_ctx *ctx)
{
	int lsig = illumos_sig_to_linux(ctx->args[0]);
	struct illumos_sigaction isa;
	struct abi_sigact act;

	if (lsig <= 0 && illumos_sig_inert(ctx->args[0])) {
		memset(&isa, 0, sizeof(isa));		/* SIG_DFL */
		if (ctx->args[2] &&
		    copy_to_user((void __user *)ctx->args[2], &isa, sizeof(isa)))
			return -EFAULT;
		return 0;
	}
	if (lsig <= 0)
		return -EINVAL;
	if (ctx->args[1]) {
		if (copy_from_user(&isa, (void __user *)ctx->args[1], sizeof(isa)))
			return -EFAULT;
		act.handler = isa.handler;
		act.flags = il_saflags_conv(isa.sa_flags, true);
		act.mask = illumos_sigset_to_linux(isa.sa_mask);
	}
	ctx->post = illumos_sigaction_post;
	return abi_sigaction(ctx, lsig, ctx->args[1] ? &act : NULL,
			     ctx->args[2] != 0);
}

static long illumos_sigprocmask_post(struct abi_ctx *ctx, long ret)
{
	u32 set[4];
	u64 lset;

	if (ret || !ctx->priv[1])
		return ret;
	if (abi_get_lsigset(ctx, &lset, (u64 __user *)ctx->priv[0]))
		return -EFAULT;
	illumos_sigset_from_linux(lset, set);
	if (ctx->priv[1] == 1)		/* sigprocmask: to user memory */
		return copy_to_user((void __user *)ctx->args[2], set,
				    sizeof(set)) ? -EFAULT : 0;
	illumos_retval2(ctx, set[1]);	/* lwp_sigmask: in registers */
	return set[0];
}

static long illumos_do_sigmask(struct abi_ctx *ctx, int how, const u32 *set,
			       int ret_how)
{
	u64 __user *gset = NULL, *gold = abi_gap(ctx, sizeof(u64));

	if (set) {
		if (how < 1 || how > 3)
			return -EINVAL;
		gset = abi_gap(ctx, sizeof(u64));
		if (abi_put_lsigset(ctx, illumos_sigset_to_linux(set), gset))
			return -EFAULT;
	}
	ctx->priv[0] = (unsigned long)gold;
	ctx->priv[1] = ret_how;
	ctx->post = illumos_sigprocmask_post;
	return abi_native4(ctx, __NR_rt_sigprocmask,
			   set ? ABI_SIG_HOW(how) : SIG_BLOCK,
			   (unsigned long)gset, (unsigned long)gold, 8);
}

/* sigprocmask(how, const sigset_t *set, sigset_t *oset) */
long illumos_sys_sigprocmask(struct abi_ctx *ctx)
{
	u32 set[4];

	if (ctx->args[1] &&
	    copy_from_user(set, (void __user *)ctx->args[1], sizeof(set)))
		return -EFAULT;
	return illumos_do_sigmask(ctx, ctx->args[0],
				  ctx->args[1] ? set : NULL,
				  ctx->args[2] ? 1 : 0);
}

/* lwp_sigmask(how, bits0, bits1, bits2): old bits0/bits1 in rax/rdx */
long illumos_sys_lwp_sigmask(struct abi_ctx *ctx)
{
	u32 set[4] = { ctx->args[1], ctx->args[2], ctx->args[3], 0 };

	return illumos_do_sigmask(ctx, ctx->args[0], set, 2);
}

long illumos_sys_sigsuspend(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap(ctx, sizeof(u64));
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return -EFAULT;
	if (abi_put_lsigset(ctx, illumos_sigset_to_linux(set), gset))
		return -EFAULT;
	return abi_native2(ctx, __NR_rt_sigsuspend, (unsigned long)gset, 8);
}

static long illumos_sigpending_post(struct abi_ctx *ctx, long ret)
{
	u32 set[4];
	u64 lset;

	if (ret)
		return ret;
	if (abi_get_lsigset(ctx, &lset, (u64 __user *)ctx->priv[0]))
		return -EFAULT;
	illumos_sigset_from_linux(lset, set);
	return copy_to_user((void __user *)ctx->args[1], set, sizeof(set)) ?
		-EFAULT : 0;
}

/*
 * sigresend(int sig, siginfo_t *info, sigset_t *mask): libc holds a
 * signal back while it is in a critical section, with every signal
 * blocked, and then calls this to restore the mask and take the signal
 * again with its siginfo; the handler runs as the call returns.
 */
long illumos_sys_sigresend(struct abi_ctx *ctx)
{
	int sig = ctx->args[0], lsig = illumos_sig_to_linux(sig);
	struct { s32 signo, code, err, pad, pid, pad2, uid; u64 value; } si;
	kernel_siginfo_t ki;
	u32 mask[4];
	sigset_t set;

	if (sig <= 0 || lsig <= 0 || lsig == SIGKILL || lsig == SIGSTOP)
		return -EINVAL;
	clear_siginfo(&ki);
	ki.si_signo = lsig;
	ki.si_code = SI_USER;
	if (ctx->args[1]) {
		if (abi_user32(ctx->regs)) {
			s32 v[6];	/* signo, code, errno, pid, uid, value */

			if (copy_from_user(v, (void __user *)ctx->args[1],
					   sizeof(v)))
				return -EFAULT;
			si.signo = v[0];
			si.code = v[1];
			si.pid = v[3];
			si.uid = v[4];
			ki.si_int = v[5];	/* (not si_ptr's high half) */
		} else if (copy_from_user(&si, (void __user *)ctx->args[1],
					  sizeof(si))) {
			return -EFAULT;
		}
		if (si.signo != sig)
			return -EINVAL;
		ki.si_code = il_sicode_to_linux(si.code);
		ki.si_pid = si.pid;
		ki.si_uid = si.uid;
		if (!abi_user32(ctx->regs))
			ki.si_ptr = (void __user *)si.value;
	}
	if (copy_from_user(mask, (void __user *)ctx->args[2], sizeof(mask)))
		return -EFAULT;
	set.sig[0] = illumos_sigset_to_linux(mask);
	sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
	sigprocmask(SIG_SETMASK, &set, NULL);
	return send_sig_info(lsig, &ki, current);
}

/*
 * upanic(const char *msg, size_t len): libc gives up; the process dies of
 * SIGABRT whatever it does with that signal (force_sig() sees to it when
 * the signal is blocked).
 */
long illumos_sys_upanic(struct abi_ctx *ctx)
{
	sigset_t set;

	sigfillset(&set);
	sigprocmask(SIG_BLOCK, &set, NULL);
	force_sig(SIGABRT);
	return 0;
}

/* sigpending(int flag, sigset_t *set): flag 1 = pending, 2 = fillset */
long illumos_sys_sigpending(struct abi_ctx *ctx)
{
	void __user *g = abi_gap(ctx, sizeof(u64));

	if (ctx->args[0] == 2) {
		u32 all[4] = { ~0U, ~0U, (1U << (IL_NSIG - 65)) - 1, 0 };

		return copy_to_user((void __user *)ctx->args[1], all,
				    sizeof(all)) ? -EFAULT : 0;
	}
	ctx->priv[0] = (unsigned long)g;
	ctx->post = illumos_sigpending_post;
	return abi_native2(ctx, __NR_rt_sigpending, (unsigned long)g, 8);
}

/* stack_t is { sp, size, flags } with SS_ONSTACK 1, SS_DISABLE 2 */
struct illumos_stack {
	u64	ss_sp;
	u64	ss_size;
	int	ss_flags;
};

static long illumos_sigaltstack_post(struct abi_ctx *ctx, long ret)
{
	struct illumos_stack iss = { 0 };
	stack_t lss;

	if (ret || !ctx->args[1])
		return ret;
	if (copy_from_user(&lss, (void __user *)ctx->priv[0], sizeof(lss)))
		return -EFAULT;
	iss.ss_sp = (unsigned long)lss.ss_sp;
	iss.ss_size = lss.ss_size;
	iss.ss_flags = ((lss.ss_flags & SS_ONSTACK) ? 1 : 0) |
		       ((lss.ss_flags & SS_DISABLE) ? 2 : 0);
	return copy_to_user((void __user *)ctx->args[1], &iss, sizeof(iss)) ?
		-EFAULT : 0;
}

long illumos_sys_sigaltstack(struct abi_ctx *ctx)
{
	stack_t __user *gss = NULL, *goss = NULL;
	struct illumos_stack iss;
	stack_t lss;

	if (ctx->args[0]) {
		if (copy_from_user(&iss, (void __user *)ctx->args[0], sizeof(iss)))
			return -EFAULT;
		lss.ss_sp = (void __user *)iss.ss_sp;
		lss.ss_size = iss.ss_size;
		lss.ss_flags = (iss.ss_flags & 2) ? SS_DISABLE : 0;
		gss = abi_gap(ctx, sizeof(lss));
		if (copy_to_user(gss, &lss, sizeof(lss)))
			return -EFAULT;
	}
	if (ctx->args[1])
		goss = abi_gap(ctx, sizeof(lss));
	ctx->priv[0] = (unsigned long)goss;
	ctx->post = illumos_sigaltstack_post;
	return abi_native2(ctx, __NR_sigaltstack, (unsigned long)gss,
			   (unsigned long)goss);
}

/*
 * siginfo_t and waitsys()
 */
struct illumos_siginfo {
	int	il_signo, il_code, il_errno, il_pad;
	union {
		/* (aligned like cld, with which illumos has it in a union) */
		struct { s32 pid; s32 pad; u32 uid; u64 value; } kill;
		struct { s32 pid; s32 ctid; s64 utime; int status; s64 stime; } cld;
		struct { u64 addr; int trapno; u64 pc; } fault;
		u8 _pad[240];
	};
};

static void illumos_siginfo_from_linux(const kernel_siginfo_t *info,
				       struct illumos_siginfo *si, int lsig,
				       int trapno)
{
	memset(si, 0, sizeof(*si));
	si->il_signo = illumos_sig_from_linux(lsig);
	si->il_errno = info->si_errno;
	si->il_code = il_sicode(info->si_code);
	if (info->si_code == SI_TIMER) {	/* the timer's id, overruns */
		si->kill.pid = task_tgid_vnr(current);
		si->kill.uid = from_kuid_munged(current_user_ns(), current_uid());
		si->kill.value = (unsigned long)info->si_ptr;
		if (si->kill.value == IL_TIMER_SELF)	/* (an int) */
			*(s32 *)&si->kill.value = IL_TIMER_MAX + info->si_tid;
		return;
	}
	if (info->si_code <= 0)
		lsig = 0;		/* sent: who and the value */
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		si->fault.addr = (unsigned long)info->si_addr;
		si->fault.trapno = trapno;
		break;
	case SIGCHLD:
		si->cld.pid = info->si_pid;
		si->cld.status = info->si_code == CLD_EXITED ? info->si_status :
				 illumos_sig_from_linux(info->si_status);
		si->cld.utime = info->si_utime;
		si->cld.stime = info->si_stime;
		break;
	default:
		si->kill.pid = info->si_pid;
		si->kill.uid = info->si_uid;
		si->kill.value = (unsigned long)info->si_ptr;
	}
}

/* an illumos siginfo_t (256 bytes) at @out, for /proc's pr_info */
void illumos_siginfo_fill(const kernel_siginfo_t *info, int lsig, void *out)
{
	static_assert(sizeof(struct illumos_siginfo) == 256);
	static_assert(offsetof(struct illumos_siginfo, kill.uid) == 24);
	static_assert(offsetof(struct illumos_siginfo, kill.value) == 32);
	illumos_siginfo_from_linux(info, out, lsig, 0);
}

/* ... of a fault: also si_trapno (si_trapafter) and si_pc */
void illumos_siginfo_fill_fault(const kernel_siginfo_t *info, int lsig,
				void *out, int trapno, u64 pc)
{
	struct illumos_siginfo *si = out;

	illumos_siginfo_from_linux(info, si, lsig, trapno);
	si->fault.pc = pc;
}

static long illumos_waitsys_post(struct abi_ctx *ctx, long ret)
{
	struct illumos_siginfo *si;
	kernel_siginfo_t info;
	struct siginfo lsi;

	if (ret || !ctx->args[2])
		return ret;
	if (copy_from_user(&lsi, (void __user *)ctx->priv[0], sizeof(lsi)))
		return -EFAULT;
	si = kmalloc(sizeof(*si), GFP_KERNEL);
	if (!si)
		return -ENOMEM;
	memcpy(&info, &lsi, sizeof(info));
	if (info.si_pid == 0)		/* WNOHANG and nobody ready */
		memset(si, 0, sizeof(*si));
	else
		illumos_siginfo_from_linux(&info, si, SIGCHLD, 0);
	ret = copy_to_user((void __user *)ctx->args[2], si, sizeof(*si)) ?
		-EFAULT : 0;
	kfree(si);
	return ret;
}

/* waitsys(idtype_t type, id_t id, siginfo_t *info, int options) */
long illumos_sys_waitsys(struct abi_ctx *ctx)
{
	unsigned int opt = ctx->args[3], lopt = 0;
	void __user *g = abi_gap(ctx, sizeof(struct siginfo));
	int type;

	switch ((int)ctx->args[0]) {
	case 0:		type = P_PID; break;
	case 2:		type = P_PGID; break;
	case 7:		type = P_ALL; break;
	default:	return -EINVAL;
	}
	if (opt & 0x01)	lopt |= WEXITED;
	if (opt & 0x02)	lopt |= WSTOPPED;	/* WTRAPPED */
	if (opt & 0x04)	lopt |= WSTOPPED;
	if (opt & 0x08)	lopt |= WCONTINUED;
	if (opt & 0x40)	lopt |= WNOHANG;
	if (opt & 0x80)	lopt |= WNOWAIT;
	if (clear_user(g, sizeof(struct siginfo)))
		return -EFAULT;
	ctx->priv[0] = (unsigned long)g;
	ctx->post = illumos_waitsys_post;
	return abi_native5(ctx, __NR_waitid, type, ctx->args[1],
			   (unsigned long)g, lopt, 0);
}

#ifdef CONFIG_X86_64
/*
 * Signal frames: handler(sig, siginfo_t *, ucontext_t *)
 */
enum {
	IR_R15, IR_R14, IR_R13, IR_R12, IR_R11, IR_R10, IR_R9, IR_R8,
	IR_RDI, IR_RSI, IR_RBP, IR_RBX, IR_RDX, IR_RCX, IR_RAX, IR_TRAPNO,
	IR_ERR, IR_RIP, IR_CS, IR_RFL, IR_RSP, IR_SS, IR_FS, IR_GS, IR_ES,
	IR_DS, IR_FSBASE, IR_GSBASE, IR_NGREG
};

struct illumos_ucontext {
	u64	uc_flags;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp;
	u64	ss_size;
	s32	ss_flags;
	u32	pad;
	u64	gregs[IR_NGREG] __aligned(16);	/* mcontext: offset 64 */
	u8	fpregs[512];		/* fxsave image */
	u32	fp_status, fp_xstatus;
	u64	fp_pad;
	u64	uc_xrs[2];
	u64	uc_filler[3];
} __aligned(16);

static_assert(offsetof(struct illumos_ucontext, gregs) == 64);
static_assert(sizeof(struct illumos_ucontext) == 864);

#define UC_SIGMASK	0x01
#define UC_STACK	0x02
#define UC_CPU		0x04

struct illumos_sigframe {
	u64			retaddr;
	u64			pad;
	struct illumos_ucontext	uc;
	struct illumos_siginfo	si;
	u64			magic;
	u64			lframe;
};

#define ILLUMOS_FRAME_MAGIC	0x616269696c6c756dULL

static int il32_sig_deliver(struct abi_ctx *ctx, int lsig,
			    unsigned long handler, unsigned long lframe);
static long il32_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc);

int illumos_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct illumos_sigframe *f;
	struct sigcontext *sc;
	unsigned long sp;
	u64 *g;
	int err = -EFAULT;

	/*
	 * A debugger cleared this signal after it was taken (prctl.c): no
	 * handler, and a one-shot handler (SA_RESETHAND, System V signal())
	 * that taking it reset is put back, as if it had never come.
	 */
	if (ilctl_drop_delivery(lsig)) {
		struct k_sigaction *ka;

		spin_lock_irq(&current->sighand->siglock);
		ka = &current->sighand->action[lsig - 1];
		if (ka->sa.sa_handler == SIG_DFL &&
		    (ka->sa.sa_flags & SA_RESETHAND))
			ka->sa.sa_handler = (__sighandler_t)ABI_TRAMP_ENTRY;
		spin_unlock_irq(&current->sighand->siglock);
		return abi_sigreturn(ctx, lframe);
	}
	if (abi_user32(regs))
		return il32_sig_deliver(ctx, lsig, handler, lframe);

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	sc = (struct sigcontext *)&lf->uc.uc_mcontext;

	f->retaddr = ABI_TRAMP_RETURN;
	f->magic = ILLUMOS_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = UC_SIGMASK | UC_STACK | UC_CPU;
	illumos_sigset_from_linux(lf->uc.uc_sigmask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->uc.uc_stack.ss_sp;
	f->uc.ss_size = lf->uc.uc_stack.ss_size;
	f->uc.ss_flags = (lf->uc.uc_stack.ss_flags & SS_ONSTACK) ? 1 : 0;
	g = f->uc.gregs;
	g[IR_R15] = sc->r15; g[IR_R14] = sc->r14; g[IR_R13] = sc->r13;
	g[IR_R12] = sc->r12; g[IR_R11] = sc->r11; g[IR_R10] = sc->r10;
	g[IR_R9] = sc->r9; g[IR_R8] = sc->r8; g[IR_RDI] = sc->di;
	g[IR_RSI] = sc->si; g[IR_RBP] = sc->bp; g[IR_RBX] = sc->bx;
	g[IR_RDX] = sc->dx; g[IR_RCX] = sc->cx; g[IR_RAX] = sc->ax;
	g[IR_TRAPNO] = sc->trapno; g[IR_ERR] = sc->err; g[IR_RIP] = sc->ip;
	g[IR_CS] = sc->cs; g[IR_RFL] = sc->flags; g[IR_RSP] = sc->sp;
	g[IR_SS] = sc->ss;
	illumos_siginfo_from_linux((kernel_siginfo_t *)&lf->info, &f->si,
				   lsig, sc->trapno);

	sp = ((lframe - sizeof(*f)) & ~15UL) - 8;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->sp = sp;
	regs->ip = handler;
	regs->di = f->si.il_signo;
	regs->si = sp + offsetof(struct illumos_sigframe, si);
	regs->dx = sp + offsetof(struct illumos_sigframe, uc);
	regs->ax = 0;
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long illumos_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct illumos_sigframe, uc);
	struct illumos_sigframe *f;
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
	if (f->magic != ILLUMOS_FRAME_MAGIC)
		goto out;
	luc = (void __user *)(f->lframe +
			      offsetof(struct abi_linux_sigframe, uc));
	ret = -EFAULT;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		goto out;
	g = f->uc.gregs;
	sc.r15 = g[IR_R15]; sc.r14 = g[IR_R14]; sc.r13 = g[IR_R13];
	sc.r12 = g[IR_R12]; sc.r11 = g[IR_R11]; sc.r10 = g[IR_R10];
	sc.r9 = g[IR_R9]; sc.r8 = g[IR_R8]; sc.di = g[IR_RDI];
	sc.si = g[IR_RSI]; sc.bp = g[IR_RBP]; sc.bx = g[IR_RBX];
	sc.dx = g[IR_RDX]; sc.cx = g[IR_RCX]; sc.ax = g[IR_RAX];
	sc.ip = g[IR_RIP]; sc.sp = g[IR_RSP]; sc.flags = g[IR_RFL];
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    put_user(illumos_sigset_to_linux(f->uc.uc_sigmask),
		     (u64 __user *)&luc->uc_sigmask))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}

long illumos_sig_return(struct abi_ctx *ctx)
{
	/* %rsp points at the pad word that follows the return address */
	if (abi_user32(ctx->regs))	/* at signo: the ucontext is 12 on */
		return il32_sigreturn_frame(ctx, ctx->regs->sp + 12);
	return illumos_sigreturn_frame(ctx, ctx->regs->sp + 8);
}

/*
 * context(int flag, ...): GETCONTEXT 0, SETCONTEXT 1, GETUSTACK 2,
 * SETUSTACK 3.  libc's signal wrapper leaves a handler through
 * setcontext() on the ucontext it was given: on one of our frames that
 * is a sigreturn; any other is loaded directly (illumos_setcontext).
 */
#define UC_FPU		0x08

/* getcontext(): the caller's registers as they will be after the call */
static long illumos_getcontext(struct abi_ctx *ctx, unsigned long uaddr)
{
	struct pt_regs *r = ctx->regs;
	struct illumos_ucontext *uc;
	u64 *g;
	long ret = 0;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	uc->uc_flags = UC_SIGMASK | UC_STACK | UC_CPU | UC_FPU;
	illumos_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	if (current->sas_ss_size) {
		uc->ss_sp = current->sas_ss_sp;
		uc->ss_size = current->sas_ss_size;
		uc->ss_flags = on_sig_stack(r->sp) ? 1 : 0;
	} else {
		uc->ss_flags = 2;			/* SS_DISABLE */
	}
	g = uc->gregs;
	g[IR_R15] = r->r15; g[IR_R14] = r->r14; g[IR_R13] = r->r13;
	g[IR_R12] = r->r12; g[IR_R11] = r->r11; g[IR_R10] = r->r10;
	g[IR_R9] = r->r9; g[IR_R8] = r->r8; g[IR_RDI] = r->di;
	g[IR_RSI] = r->si; g[IR_RBP] = r->bp; g[IR_RBX] = r->bx;
	g[IR_RDX] = r->dx; g[IR_RCX] = r->cx; g[IR_RAX] = 0;
	g[IR_RIP] = r->ip; g[IR_CS] = r->cs; g[IR_RFL] = r->flags;
	g[IR_RSP] = r->sp; g[IR_SS] = r->ss;
	g[IR_FSBASE] = current->thread.fsbase;
	g[IR_GSBASE] = current->thread.gsbase;
	/* a clean fxsave image: default control word and MXCSR */
	*(u16 *)&uc->fpregs[0] = 0x37f;
	*(u32 *)&uc->fpregs[24] = 0x1f80;
	*(u32 *)&uc->fpregs[28] = 0xffbf;
	if (copy_to_user((void __user *)uaddr, uc, sizeof(*uc)))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}

/*
 * setcontext() on any other ucontext (libc's copy, when it held a
 * signal back in a critical section and runs the handler later; or a
 * context of the program's own): the registers and the signal mask are
 * taken from it as they are.  The floating point state is left alone.
 */
static long illumos_setcontext(struct abi_ctx *ctx, unsigned long uaddr)
{
	struct pt_regs *r = ctx->regs;
	struct illumos_ucontext *uc;
	long ret = 0;
	u64 *g;

	uc = kmalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	if (copy_from_user(uc, (void __user *)uaddr, sizeof(*uc))) {
		ret = -EFAULT;
		goto out;
	}
	if (uc->uc_flags & UC_SIGMASK) {
		sigset_t set = { .sig[0] = illumos_sigset_to_linux(uc->uc_sigmask) };

		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		sigprocmask(SIG_SETMASK, &set, NULL);
	}
	if (uc->uc_flags & UC_CPU) {
		g = uc->gregs;
		r->r15 = g[IR_R15]; r->r14 = g[IR_R14]; r->r13 = g[IR_R13];
		r->r12 = g[IR_R12]; r->r11 = g[IR_R11]; r->r10 = g[IR_R10];
		r->r9 = g[IR_R9]; r->r8 = g[IR_R8]; r->di = g[IR_RDI];
		r->si = g[IR_RSI]; r->bp = g[IR_RBP]; r->bx = g[IR_RBX];
		r->dx = g[IR_RDX]; r->cx = g[IR_RCX]; r->ax = g[IR_RAX];
		r->ip = g[IR_RIP]; r->sp = g[IR_RSP];
		/* only the flags a program may set (as sigreturn does) */
		r->flags = (r->flags & ~0xdd5UL) | (g[IR_RFL] & 0xdd5UL);
		ctx->flags |= ABI_F_NORESULT;
	}
out:
	kfree(uc);
	return ret;
}

long illumos_sys_context(struct abi_ctx *ctx)
{
	long ret;

	switch ((int)ctx->args[0]) {
	case 0:
		return illumos_getcontext(ctx, ctx->args[1]);
	case 1:
		ret = illumos_sigreturn_frame(ctx, ctx->args[1]);
		if (ret == -EINVAL)	/* not a frame of ours */
			ret = illumos_setcontext(ctx, ctx->args[1]);
		return ret;
	case 2:		/* no user level thread stack recorded */
		return put_user(0UL, (unsigned long __user *)ctx->args[1]) ?
			-EFAULT : 0;
	case 3:
		return 0;
	}
	return -ENOSYS;
}

/*
 * context() of a 32-bit program: ucontext32_t, 512 bytes.  uc_flags,
 * uc_link, uc_sigmask (16 bytes), uc_stack (12), then mcontext32_t:
 * 19 registers in the i386 order and the 380 byte FPU area (fnsave
 * image, status, mxcsr, ...), and filler.  No 32-bit signal frames yet,
 * so setcontext() is always a plain load.
 */
enum { G32_GS, G32_FS, G32_ES, G32_DS, G32_EDI, G32_ESI, G32_EBP, G32_ESP,
       G32_EBX, G32_EDX, G32_ECX, G32_EAX, G32_TRAPNO, G32_ERR, G32_EIP,
       G32_CS, G32_EFL, G32_UESP, G32_SS, G32_NREG };

struct il_ucontext32 {
	u32	uc_flags, uc_link, uc_sigmask[4];
	u32	ss_sp, ss_size, ss_flags;
	u32	gregs[G32_NREG];
	u32	fpregs[95];
	u32	filler[5];
};

static long il32_getcontext(struct abi_ctx *ctx, unsigned long uaddr)
{
	struct pt_regs *r = ctx->regs;
	struct il_ucontext32 uc;
	u32 *g = uc.gregs;

	memset(&uc, 0, sizeof(uc));
	uc.uc_flags = UC_SIGMASK | UC_STACK | UC_CPU | UC_FPU;
	illumos_sigset_from_linux(current->blocked.sig[0], uc.uc_sigmask);
	if (current->sas_ss_size) {
		uc.ss_sp = current->sas_ss_sp;
		uc.ss_size = current->sas_ss_size;
		uc.ss_flags = on_sig_stack(r->sp) ? 1 : 0;
	} else {
		uc.ss_flags = 2;			/* SS_DISABLE */
	}
	g[G32_GS] = current->thread.gsindex;
	g[G32_ES] = g[G32_DS] = __USER_DS;
	g[G32_EDI] = r->di; g[G32_ESI] = r->si; g[G32_EBP] = r->bp;
	g[G32_EBX] = r->bx; g[G32_EDX] = r->dx; g[G32_ECX] = r->cx;
	g[G32_EAX] = 0;
	g[G32_EIP] = r->ip; g[G32_CS] = r->cs; g[G32_EFL] = r->flags;
	g[G32_ESP] = g[G32_UESP] = r->sp; g[G32_SS] = r->ss;
	uc.fpregs[0] = 0x37f;			/* fnsave control word */
	uc.fpregs[28] = 0x1f80;			/* mxcsr */
	return copy_to_user((void __user *)uaddr, &uc, sizeof(uc)) ?
	       -EFAULT : 0;
}

static long il32_setcontext(struct abi_ctx *ctx, unsigned long uaddr)
{
	struct pt_regs *r = ctx->regs;
	struct il_ucontext32 uc;
	u32 *g = uc.gregs;

	if (copy_from_user(&uc, (void __user *)uaddr, sizeof(uc)))
		return -EFAULT;
	if (uc.uc_flags & UC_SIGMASK) {
		sigset_t set = { .sig[0] = illumos_sigset_to_linux(uc.uc_sigmask) };

		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		sigprocmask(SIG_SETMASK, &set, NULL);
	}
	if (uc.uc_flags & UC_CPU) {
		r->di = g[G32_EDI]; r->si = g[G32_ESI]; r->bp = g[G32_EBP];
		r->bx = g[G32_EBX]; r->dx = g[G32_EDX]; r->cx = g[G32_ECX];
		r->ax = g[G32_EAX]; r->ip = g[G32_EIP]; r->sp = g[G32_UESP];
		r->flags = (r->flags & ~0xdd5UL) | (g[G32_EFL] & 0xdd5UL);
		ctx->flags |= ABI_F_NORESULT;
	}
	return 0;
}

long il32_sys_context(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	case 0:
		return il32_getcontext(ctx, ctx->args[1]);
	case 1: {
		long ret = il32_sigreturn_frame(ctx, ctx->args[1]);

		if (ret == -EINVAL)
			ret = il32_setcontext(ctx, ctx->args[1]);
		return ret;
	}
	case 2:		/* no user level thread stack recorded */
		return put_user(0U, (u32 __user *)ctx->args[1]) ? -EFAULT : 0;
	case 3:
		return 0;
	}
	return -ENOSYS;
}

#endif /* CONFIG_X86_64: the amd64 frames and the i386 context() */

/* Linux's compat siginfo (at @l) as illumos' siginfo32_t */
static void il32_siginfo_from_linux(const s32 *l, s32 *si, int lsig,
				    int trapno)
{
	memset(si, 0, 128);
	si[0] = illumos_sig_from_linux(lsig);
	si[1] = il_sicode(l[2]);	/* si_code */
	si[2] = l[1];			/* si_errno */
	if (l[2] == SI_TIMER) {		/* the timer's id, overruns */
		si[3] = task_tgid_vnr(current);
		si[4] = from_kuid_munged(current_user_ns(), current_uid());
		si[5] = l[5] == IL_TIMER_SELF32 ? IL_TIMER_MAX + l[3] : l[5];
		return;
	}
	if (l[2] <= 0)
		lsig = 0;		/* sent: who and the value */
	switch (lsig) {
	case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGTRAP:
		si[3] = l[3];		/* si_addr */
		si[4] = trapno;
		break;
	case SIGCHLD:
		si[3] = l[3];		/* pid */
		si[4] = l[6];		/* utime */
		si[5] = l[2] == CLD_EXITED ? l[5] : illumos_sig_from_linux(l[5]);
		si[6] = l[7];		/* stime */
		break;
	default:
		si[3] = l[3];		/* pid */
		si[4] = l[4];		/* uid */
		si[5] = l[5];		/* sigval */
	}
}

/*
 * Queued signals with a value: sigqueue(), mq_notify()'s and libc's
 * asynchronous I/O; and sigtimedwait(), which libc's sigwait(),
 * sigwaitinfo() and sigtimedwait() use.
 */
#ifdef CONFIG_X86_64
#define NR(ctx, n)	(abi_user32((ctx)->regs) ? \
			 ABI_NR_I386 + __NR_ia32_##n : __NR_##n)
#else
#define NR(ctx, n)	(__NR_##n)
#endif

/* the signal, si_code and value of the siginfo_t at @u */
int illumos_get_sigval(unsigned long u, int *signo, int *code, u64 *value)
{
	s32 w[10];		/* 32-bit: the value is at 20, else at 32 */

	if (copy_from_user(w, (void __user *)u, sizeof(w)))
		return -EFAULT;
	*signo = w[0];
	*code = w[1];
	if (abi_user32(current_pt_regs()))
		*value = (u32)w[5];
	else
		memcpy(value, &w[8], sizeof(*value));
	return 0;
}

long illumos_queue_signal(struct abi_ctx *ctx, int pid, int signo, int code,
			  int spid, u32 suid, u64 value)
{
	int lsig = signo ? illumos_sig_to_linux(signo) : 0;
	void __user *g = abi_gap(ctx, sizeof(struct siginfo));
	s32 l[8] = {};

	if (signo < 0 || lsig < 0 || (signo && !lsig))
		return -EINVAL;
	l[0] = lsig;
	l[2] = il_sicode_to_linux(code);
	if (abi_user32(ctx->regs)) {
		l[3] = spid;
		l[4] = suid;
		l[5] = value;
	} else {
		l[4] = spid;
		l[5] = suid;
		memcpy(&l[6], &value, sizeof(value));
	}
	if (!g || clear_user(g, sizeof(struct siginfo)) ||
	    copy_to_user(g, l, sizeof(l)))
		return -EFAULT;
	return abi_native3(ctx, NR(ctx, rt_sigqueueinfo), pid, lsig,
			   (unsigned long)g);
}

/* sigqueue(pid, signo, union sigval, si_code, block) */
long illumos_sys_sigqueue(struct abi_ctx *ctx)
{
	int code = ctx->args[3];

	/* (SI_LWP and the kernel's own codes cannot be queued) */
	if ((int)ctx->args[0] <= 0 || code > -2 || code < -5)
		return -EINVAL;
	return illumos_queue_signal(ctx, ctx->args[0], ctx->args[1], code,
			task_tgid_vnr(current),
			from_kuid_munged(current_user_ns(), current_uid()),
			ctx->args[2]);
}

static long il_sigtimedwait_post(struct abi_ctx *ctx, long ret)
{
	void __user *u = (void __user *)ctx->args[1];
	struct illumos_siginfo *si;
	kernel_siginfo_t info;
	s32 l[32], si32[32];
	long err = 0;

	if (ret <= 0)
		return ret;
	if (!u)
		return illumos_sig_from_linux(ret);
	if (abi_user32(ctx->regs)) {
		if (copy_from_user(l, (void __user *)ctx->priv[0], sizeof(l)))
			return -EFAULT;
		il32_siginfo_from_linux(l, si32, ret, 0);
		if (copy_to_user(u, si32, sizeof(si32)))
			return -EFAULT;
	} else {
		if (copy_from_user(&info, (void __user *)ctx->priv[0],
				   sizeof(info)))
			return -EFAULT;
		si = kmalloc(sizeof(*si), GFP_KERNEL);
		if (!si)
			return -ENOMEM;
		illumos_siginfo_from_linux(&info, si, ret, 0);
		err = copy_to_user(u, si, sizeof(*si)) ? -EFAULT : 0;
		kfree(si);
	}
	return err ?: illumos_sig_from_linux(ret);
}

/* sigtimedwait(const sigset_t *, siginfo_t *, const timespec_t *) */
long illumos_sys_sigtimedwait(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);
	void __user *g = abi_gap(ctx, sizeof(struct siginfo));
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return -EFAULT;
	if (!gset || !g ||
	    abi_put_lsigset(ctx, illumos_sigset_to_linux(set), gset))
		return -EFAULT;
	ctx->priv[0] = (unsigned long)g;
	ctx->post = il_sigtimedwait_post;
	return abi_native4(ctx, NR(ctx, rt_sigtimedwait), (unsigned long)gset,
			   (unsigned long)g, ctx->args[2], 8);
}

/*
 * waitsys() of a 32-bit program: Linux's 32-bit waitid() fills in its
 * 32-bit siginfo (pid 12, uid 16, status 20, utime 24, stime 28), and
 * illumos' siginfo32_t has the pid at 12 and utime, status, stime at
 * 16, 20, 24 (128 bytes).
 */
static long il32_waitsys_post(struct abi_ctx *ctx, long ret)
{
	s32 l[8], si[32];
	int status;

	if (ret || !ctx->args[2])
		return ret;
	if (copy_from_user(l, (void __user *)ctx->priv[0], sizeof(l)))
		return -EFAULT;
	memset(si, 0, sizeof(si));
	if (l[3]) {			/* else WNOHANG and nobody ready */
		status = l[2] == CLD_EXITED ? l[5] : illumos_sig_from_linux(l[5]);
		si[0] = illumos_sig_from_linux(l[0]);
		si[1] = l[2];		/* si_code */
		si[2] = l[1];		/* si_errno */
		si[3] = l[3];		/* pid */
		si[4] = l[6];		/* utime */
		si[5] = status;
		si[6] = l[7];		/* stime */
	}
	return copy_to_user((void __user *)ctx->args[2], si, sizeof(si)) ?
	       -EFAULT : 0;
}

long il32_sys_waitsys(struct abi_ctx *ctx)
{
	long ret = illumos_sys_waitsys(ctx);	/* the same call */

	if (ctx->post)
		ctx->post = il32_waitsys_post;
	return ret;
}

/*
 * sigaction() of a 32-bit program: struct sigaction32 is { int
 * sa_flags; u32 handler; u32 sa_mask[4]; int resv[2]; }.  The rest is
 * as for 64-bit programs: handlers go through the trampoline.
 */
static long il32_sigaction_post(struct abi_ctx *ctx, long ret)
{
	u32 isa[8] = { 0 };
	struct abi_sigact old;

	if (ret || !ctx->args[2])
		return ret;
	if (abi_sigaction_old(ctx, &old))
		return -EFAULT;
	isa[0] = il_saflags_conv(old.flags, false);
	isa[1] = old.handler;
	illumos_sigset_from_linux(old.mask, &isa[2]);
	return copy_to_user((void __user *)ctx->args[2], isa, sizeof(isa)) ?
	       -EFAULT : 0;
}

long il32_sys_sigaction(struct abi_ctx *ctx)
{
	int lsig = illumos_sig_to_linux(ctx->args[0]);
	struct abi_sigact act;
	u32 isa[8];

	if (lsig <= 0 && illumos_sig_inert(ctx->args[0])) {
		memset(isa, 0, sizeof(isa));		/* SIG_DFL */
		if (ctx->args[2] &&
		    copy_to_user((void __user *)ctx->args[2], isa, sizeof(isa)))
			return -EFAULT;
		return 0;
	}
	if (lsig <= 0)
		return -EINVAL;
	if (ctx->args[1]) {
		if (copy_from_user(isa, (void __user *)ctx->args[1], sizeof(isa)))
			return -EFAULT;
		act.handler = isa[1];
		act.flags = il_saflags_conv(isa[0], true);
		act.mask = illumos_sigset_to_linux(&isa[2]);
	}
	ctx->post = il32_sigaction_post;
	return abi_sigaction(ctx, lsig, ctx->args[1] ? &act : NULL,
			     ctx->args[2] != 0);
}

/*
 * sigaltstack() of a 32-bit program: illumos' stack32_t is { sp, size,
 * flags }, the i386 stack_t { sp, flags, size }.
 */
static long il32_sigaltstack_post(struct abi_ctx *ctx, long ret)
{
	u32 l[3], s[3];

	if (ret || !ctx->args[1])
		return ret;
	if (copy_from_user(l, (void __user *)ctx->priv[0], sizeof(l)))
		return -EFAULT;
	s[0] = l[0];
	s[1] = l[2];
	s[2] = ((l[1] & SS_ONSTACK) ? 1 : 0) | ((l[1] & SS_DISABLE) ? 2 : 0);
	return copy_to_user((void __user *)ctx->args[1], s, sizeof(s)) ?
	       -EFAULT : 0;
}

long il32_sys_sigaltstack(struct abi_ctx *ctx)
{
	u32 __user *gss = NULL, *goss = NULL;
	u32 s[3], l[3];

	if (ctx->args[0]) {
		if (copy_from_user(s, (void __user *)ctx->args[0], sizeof(s)))
			return -EFAULT;
		l[0] = s[0];
		l[1] = (s[2] & 2) ? SS_DISABLE : 0;
		l[2] = s[1];
		gss = abi_gap(ctx, sizeof(l));
		if (copy_to_user(gss, l, sizeof(l)))
			return -EFAULT;
	}
	if (ctx->args[1])
		goss = abi_gap(ctx, sizeof(l));
	ctx->priv[0] = (unsigned long)goss;
	ctx->post = il32_sigaltstack_post;
	return abi_native2(ctx, __NR_sigaltstack, (unsigned long)gss,
			   (unsigned long)goss);
}

#ifdef CONFIG_X86_64
/*
 * Signal frames for 32-bit programs, as illumos' sendsig32() builds
 * them: the handler is entered with sp at { retaddr, signo, sip, ucp },
 * the ucontext32_t and the siginfo32_t above.  Like the 64-bit one the
 * frame is built from the Linux (rt_sigframe_ia32) frame below it, and
 * libc's sigacthandler leaves through setcontext() on our ucontext,
 * which is then a sigreturn; so is a plain return to retaddr.
 */
struct il32_sigframe {
	u32			retaddr, signo, sip, ucp;
	struct il_ucontext32	uc;
	s32			si[32];
	u64			magic;
	u32			lframe, pad;
};

static int il32_sig_deliver(struct abi_ctx *ctx, int lsig,
			    unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe32 lh;
	struct abi_ucontext32 luc;
	struct abi_sigcontext32 *sc = &luc.uc_mcontext;
	struct il32_sigframe *f;
	s32 linfo[32];
	unsigned long sp;
	u32 *g;
	int err = -EFAULT;

	if (copy_from_user(&lh, (void __user *)lframe, sizeof(lh)) ||
	    copy_from_user(&luc, (void __user *)(unsigned long)lh.puc, sizeof(luc)) ||
	    copy_from_user(linfo, (void __user *)(unsigned long)lh.pinfo, sizeof(linfo)))
		return -EFAULT;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	sp = ((lframe - sizeof(*f)) & ~15UL) - 4;	/* as after a call */
	f->retaddr = ABI_TRAMP_RETURN32;
	f->signo = illumos_sig_from_linux(lsig);
	f->sip = sp + offsetof(struct il32_sigframe, si);
	f->ucp = sp + offsetof(struct il32_sigframe, uc);
	f->magic = ILLUMOS_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = UC_SIGMASK | UC_STACK | UC_CPU;
	illumos_sigset_from_linux((u64)luc.uc_sigmask[1] << 32 | luc.uc_sigmask[0],
				  f->uc.uc_sigmask);
	f->uc.ss_sp = luc.ss_sp;
	f->uc.ss_size = luc.ss_size;
	f->uc.ss_flags = (luc.ss_flags & SS_ONSTACK) ? 1 : 0;
	g = f->uc.gregs;
	g[G32_GS] = sc->gs; g[G32_FS] = sc->fs; g[G32_ES] = sc->es;
	g[G32_DS] = sc->ds; g[G32_EDI] = sc->di; g[G32_ESI] = sc->si;
	g[G32_EBP] = sc->bp; g[G32_ESP] = sc->sp; g[G32_EBX] = sc->bx;
	g[G32_EDX] = sc->dx; g[G32_ECX] = sc->cx; g[G32_EAX] = sc->ax;
	g[G32_TRAPNO] = sc->trapno; g[G32_ERR] = sc->err;
	g[G32_EIP] = sc->ip; g[G32_CS] = sc->cs; g[G32_EFL] = sc->flags;
	g[G32_UESP] = sc->sp; g[G32_SS] = sc->ss;
	f->uc.fpregs[0] = 0x37f;
	f->uc.fpregs[28] = 0x1f80;
	il32_siginfo_from_linux(linfo, f->si, lsig, sc->trapno);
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

/* setcontext() on one of our frames' ucontexts, or a return to retaddr */
static long il32_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct il32_sigframe, uc);
	struct abi_linux_sigframe32 lh;
	struct abi_ucontext32 __user *luc;
	struct abi_sigcontext32 sc;
	struct il32_sigframe *f;
	long ret = -EFAULT;
	u64 mask;
	u32 *g;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	if (copy_from_user(f, (void __user *)base, sizeof(*f)))
		goto out;
	ret = -EINVAL;
	if (f->magic != ILLUMOS_FRAME_MAGIC)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(&lh, (void __user *)(unsigned long)f->lframe, sizeof(lh)))
		goto out;
	luc = (void __user *)(unsigned long)lh.puc;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		goto out;
	g = f->uc.gregs;
	sc.di = g[G32_EDI]; sc.si = g[G32_ESI]; sc.bp = g[G32_EBP];
	sc.sp = g[G32_UESP]; sc.bx = g[G32_EBX]; sc.dx = g[G32_EDX];
	sc.cx = g[G32_ECX]; sc.ax = g[G32_EAX]; sc.ip = g[G32_EIP];
	sc.flags = g[G32_EFL];
	mask = illumos_sigset_to_linux(f->uc.uc_sigmask);
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    put_user((u32)mask, &luc->uc_sigmask[0]) ||
	    put_user((u32)(mask >> 32), &luc->uc_sigmask[1]))
		goto out;
	ret = abi_sigreturn(ctx, f->lframe);
out:
	kfree(f);
	return ret;
}
#else /* !CONFIG_X86_64: sparc64, both models */
/*
 * Signal frames on sparc64: handler(sig, siginfo_t *, ucontext_t *) in
 * %o0-%o2.  ucontext_t (736 bytes) has the mcontext at 64: %ccr, pc,
 * npc, %y, %g1-%g7, %o0-%o7, %asi, %fprs, then the window pointer, the
 * FP registers (left in the Linux frame), xrs and the ASRs.  libc's
 * sigacthandler leaves through setcontext() on that ucontext, which on
 * one of our frames becomes Linux's rt_sigreturn into the frame of the
 * signal: Linux then also flushes the register windows.  A ucontext of
 * the program's own is loaded through a Linux frame made for it below
 * the stack, for the same reason.  %g7, libc's curthread, stays what it
 * is (illumos treats it as the thread's own, too).
 */
#define IL_CC64FSZ	176
enum { IG_CCR, IG_PC, IG_NPC, IG_Y, IG_G1, IG_O0 = 11, IG_ASI = 19,
       IG_FPRS, IG_NGREG };

struct illumos_ucontext {
	u32	uc_flags, pad0;
	u64	uc_link;
	u32	uc_sigmask[4];
	u64	ss_sp, ss_size;
	s32	ss_flags, pad1;
	u64	pad2;			/* (the mcontext is 16 byte aligned) */
	u64	gregs[IG_NGREG];
	u64	gwins;
	u64	fpregs[36];		/* (struct _fpu: 288 bytes) */
	u64	xrs[2];
	u64	asrs[16];
	u64	mc_filler[4];
	u64	uc_filler[4];
};

#define UC_SIGMASK	0x01
#define UC_STACK	0x02
#define UC_CPU		0x04
#define UC_FPU		0x08

struct illumos_sigframe {
	struct illumos_siginfo	si;
	struct illumos_ucontext	uc;
	u64			magic, lframe;
};

#define ILLUMOS_FRAME_MAGIC	0x616269696c6c756dULL

/* the registers as they were at the system call */
static void il_call_regs(struct abi_ctx *ctx, struct pt_regs *pr)
{
	int i;

	for (i = 1; i < 16; i++)
		pr->u_regs[i] = ctx->sv_x[i];
	pr->u_regs[UREG_G1] = ctx->sv_nr;
}

static void il_uc_regs(const struct illumos_ucontext *uc, struct pt_regs *pr)
{
	int i;

	if (!(uc->uc_flags & UC_CPU))
		return;
	for (i = 1; i < 16; i++)
		if (i != UREG_G7)
			pr->u_regs[i] = uc->gregs[IG_G1 + i - 1];
	pr->tpc = uc->gregs[IG_PC];
	pr->tnpc = uc->gregs[IG_NPC];
	pr->y = uc->gregs[IG_Y];
	pr->tstate = (pr->tstate & ~(TSTATE_ICC | TSTATE_XCC | TSTATE_ASI)) |
		     ((uc->gregs[IG_CCR] & 0xff) << 32) |
		     ((uc->gregs[IG_ASI] & 0xff) << 24);
}

static void il_regs_uc(const struct pt_regs *pr, struct illumos_ucontext *uc)
{
	int i;

	for (i = 1; i < 16; i++)
		uc->gregs[IG_G1 + i - 1] = pr->u_regs[i];
	uc->gregs[IG_CCR] = (pr->tstate >> 32) & 0xff;
	uc->gregs[IG_PC] = pr->tpc;
	uc->gregs[IG_NPC] = pr->tnpc;
	uc->gregs[IG_Y] = pr->y;
	uc->gregs[IG_ASI] = (pr->tstate >> 24) & 0xff;
}

/*
 * 32-bit programs: ucontext32_t (448 bytes) has the 19 registers %psr,
 * pc, npc, %y, %g1-%g7, %o0-%o7 at 40.  They are converted to and from
 * the 64-bit form, the integer condition codes going in %psr.
 */
struct il_ucontext32 {
	u32	uc_flags, uc_link;
	u32	uc_sigmask[4];
	u32	ss_sp, ss_size;
	s32	ss_flags, pad0;
	u32	gregs[19];
	u32	gwins;
	u32	fpregs[36];		/* (struct fpu32: 144 bytes) */
	u32	xrs[2];
	s32	mc_filler[19], pad1;
	s32	uc_filler[23], pad2;
};

static void il_uc_from32(const struct il_ucontext32 *u,
			 struct illumos_ucontext *uc, struct pt_regs *pr)
{
	int i;

	memset(uc, 0, sizeof(*uc));
	uc->uc_flags = u->uc_flags & (UC_SIGMASK | UC_STACK | UC_CPU);
	memcpy(uc->uc_sigmask, u->uc_sigmask, sizeof(uc->uc_sigmask));
	uc->ss_sp = u->ss_sp;
	uc->ss_size = u->ss_size;
	uc->ss_flags = u->ss_flags;
	uc->gregs[IG_CCR] = (u->gregs[0] >> 20) & 0xf;	/* icc */
	for (i = 1; i < 19; i++)
		uc->gregs[i] = u->gregs[i];
	uc->gregs[IG_ASI] = (pr->tstate >> 24) & 0xff;
}

static void il_uc_to32(const struct illumos_ucontext *uc,
		       struct il_ucontext32 *u)
{
	int i;

	memset(u, 0, sizeof(*u));
	u->uc_flags = uc->uc_flags;
	memcpy(u->uc_sigmask, uc->uc_sigmask, sizeof(u->uc_sigmask));
	u->ss_sp = uc->ss_sp;
	u->ss_size = uc->ss_size;
	u->ss_flags = uc->ss_flags;
	u->gregs[0] = (uc->gregs[IG_CCR] & 0xf) << 20;
	for (i = 1; i < 19; i++)
		u->gregs[i] = uc->gregs[i];
}

/* a ucontext of either model, in the 64-bit form */
static int __maybe_unused il_get_uc(unsigned long uaddr, struct illumos_ucontext *uc,
		     struct pt_regs *pr)
{
	struct il_ucontext32 u;

	if (!abi_user32(pr))
		return copy_from_user(uc, (void __user *)uaddr, sizeof(*uc)) ?
		       -EFAULT : 0;
	if (copy_from_user(&u, (void __user *)uaddr, sizeof(u)))
		return -EFAULT;
	il_uc_from32(&u, uc, pr);
	return 0;
}

static int il_put_uc(unsigned long uaddr, const struct illumos_ucontext *uc,
		     struct pt_regs *pr)
{
	struct il_ucontext32 u;

	if (!abi_user32(pr))
		return copy_to_user((void __user *)uaddr, uc, sizeof(*uc)) ?
		       -EFAULT : 0;
	il_uc_to32(uc, &u);
	return copy_to_user((void __user *)uaddr, &u, sizeof(u)) ? -EFAULT : 0;
}

/*
 * A 32-bit program's frame: siginfo32_t and ucontext32_t, built from
 * the Linux rt_signal_frame32 above them; the handler gets a 96-byte
 * register save area below them (MINFRAME of the 32-bit ABI).
 */
#define IL_SA32		96

struct il32_sigframe {
	s32			si[32];
	struct il_ucontext32	uc;
	u64			magic;
	u32			lframe, pad;
};

static void il32_lf_regs_uc(const struct abi_linux_sigframe_sp32 *lf,
			    struct il_ucontext32 *uc)
{
	int i;

	uc->gregs[0] = lf->psr;
	uc->gregs[1] = lf->pc;
	uc->gregs[2] = lf->npc;
	uc->gregs[3] = lf->y;
	for (i = 1; i < 16; i++)
		uc->gregs[3 + i] = lf->u_regs[i];
}

/* a ucontext32_t's registers into the Linux frame (never %g7) */
static void il32_uc_lf_regs(const struct il_ucontext32 *uc,
			    struct abi_linux_sigframe_sp32 *lf)
{
	int i;

	if (!(uc->uc_flags & UC_CPU))
		return;
	lf->psr = (lf->psr & ~0x00f00000) | (uc->gregs[0] & 0x00f00000);
	lf->pc = uc->gregs[1];
	lf->npc = uc->gregs[2];
	lf->y = uc->gregs[3];
	for (i = 1; i < 16; i++)
		if (i != UREG_G7)
			lf->u_regs[i] = uc->gregs[3 + i];
	lf->g_upper[0] = 0;		/* (the upper halves: not kept) */
}

static int il32_sig_deliver(struct abi_ctx *ctx, int lsig,
			    unsigned long handler, unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe_sp32 *lf;
	struct il32_sigframe *f;
	unsigned long sp;
	int err = -ENOMEM;

	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f)
		goto out;
	err = -EFAULT;
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	f->magic = ILLUMOS_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = UC_SIGMASK | UC_STACK | UC_CPU;
	illumos_sigset_from_linux((u64)lf->mask[1] << 32 | lf->mask[0],
				  f->uc.uc_sigmask);
	f->uc.ss_sp = lf->ss_sp;
	f->uc.ss_size = lf->ss_size;
	f->uc.ss_flags = (lf->ss_flags & SS_ONSTACK) ? 1 : 0;
	il32_lf_regs_uc(lf, &f->uc);
	il32_siginfo_from_linux(lf->info, f->si, lsig, 0);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->u_regs[UREG_I0] = f->si[0];
	regs->u_regs[UREG_I1] = sp + offsetof(struct il32_sigframe, si);
	regs->u_regs[UREG_I2] = sp + offsetof(struct il32_sigframe, uc);
	regs->u_regs[UREG_I7] = ABI_TRAMP_RETURN32 - 8;
	abi_regs_set_sp(regs, sp - IL_SA32);
	abi_regs_set_pc(regs, handler);
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

/*
 * setcontext() of a 32-bit program, or a handler's return: into the
 * Linux frame of the signal for one of our ucontexts, else through one
 * made below the stack, as for 64-bit programs.
 */
static long il32_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct il32_sigframe, uc);
	struct abi_linux_sigframe_sp32 *lf;
	struct il32_sigframe *f;
	unsigned long lframe;
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	lf = kzalloc(sizeof(*lf), GFP_KERNEL);
	if (!f || !lf)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(&f->uc, (void __user *)uc, sizeof(f->uc)))
		goto out;
	if (!get_user(f->magic, (u64 __user *)(base +
				offsetof(struct il32_sigframe, magic))) &&
	    f->magic == ILLUMOS_FRAME_MAGIC &&
	    !get_user(f->lframe, (u32 __user *)(base +
				offsetof(struct il32_sigframe, lframe))) &&
	    !copy_from_user(lf, (void __user *)(unsigned long)f->lframe,
			    sizeof(*lf))) {
		lframe = f->lframe;
	} else {
		struct pt_regs *regs = ctx->regs, pr = *regs;
		int i;

		lframe = (abi_regs_sp(regs) - sizeof(*lf) - 256) & ~15UL;
		il_call_regs(ctx, &pr);
		lf->psr = tstate_to_psr(pr.tstate & ~ABI_TSTATE_CARRY);
		lf->pc = pr.tnpc;
		lf->npc = pr.tnpc + 4;
		lf->y = pr.y;
		for (i = 1; i < 16; i++)
			lf->u_regs[i] = pr.u_regs[i];
		lf->u_regs[UREG_I0] = 0;
		lf->mask[0] = current->blocked.sig[0];
		lf->mask[1] = current->blocked.sig[0] >> 32;
		lf->ss_sp = current->sas_ss_sp;
		lf->ss_size = current->sas_ss_size;
		lf->ss_flags = sas_ss_flags(abi_regs_sp(regs));
	}
	il32_uc_lf_regs(&f->uc, lf);
	if (f->uc.uc_flags & UC_SIGMASK) {
		u64 m = illumos_sigset_to_linux(f->uc.uc_sigmask);

		lf->mask[0] = m;
		lf->mask[1] = m >> 32;
	}
	ret = -EINVAL;
	if ((lf->pc | lf->npc) & 3 || lf->u_regs[UREG_FP] & 7)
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

int illumos_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe)
{
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct illumos_sigframe *f;
	unsigned long sp;
	bool onstack;
	int err = -EFAULT;

	BUILD_BUG_ON(offsetof(struct illumos_ucontext, gregs) != 64 ||
		     sizeof(struct illumos_ucontext) != 736);
	BUILD_BUG_ON(offsetof(struct il_ucontext32, gregs) != 40 ||
		     sizeof(struct il_ucontext32) != 448);
	if (ilctl_drop_delivery(lsig)) {	/* see the amd64 version */
		struct k_sigaction *ka;

		spin_lock_irq(&current->sighand->siglock);
		ka = &current->sighand->action[lsig - 1];
		if (ka->sa.sa_handler == SIG_DFL &&
		    (ka->sa.sa_flags & SA_RESETHAND))
			ka->sa.sa_handler = (__sighandler_t)ABI_TRAMP_ENTRY;
		spin_unlock_irq(&current->sighand->siglock);
		return abi_sigreturn(ctx, lframe);
	}
	if (abi_user32(regs))
		return il32_sig_deliver(ctx, lsig, handler, lframe);
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!lf || !f) {
		err = -ENOMEM;
		goto out;
	}
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	onstack = lf->stack.ss_flags & SS_ONSTACK;
	f->magic = ILLUMOS_FRAME_MAGIC;
	f->lframe = lframe;
	f->uc.uc_flags = UC_SIGMASK | UC_STACK | UC_CPU;
	illumos_sigset_from_linux(lf->mask.sig[0], f->uc.uc_sigmask);
	f->uc.ss_sp = (unsigned long)lf->stack.ss_sp;
	f->uc.ss_size = lf->stack.ss_size;
	f->uc.ss_flags = onstack ? 1 : 0;
	il_regs_uc(&lf->regs, &f->uc);
	illumos_siginfo_from_linux((kernel_siginfo_t *)&lf->info, &f->si,
				   lsig, 0);

	sp = (lframe - sizeof(*f)) & ~15UL;
	if (copy_to_user((void __user *)sp, f, sizeof(*f)))
		goto out;
	regs->u_regs[UREG_I0] = f->si.il_signo;
	regs->u_regs[UREG_I1] = sp + offsetof(struct illumos_sigframe, si);
	regs->u_regs[UREG_I2] = sp + offsetof(struct illumos_sigframe, uc);
	regs->u_regs[UREG_I7] = ABI_TRAMP_RETURN - 8;
	abi_regs_set_sp(regs, sp - IL_CC64FSZ);
	abi_regs_set_pc(regs, handler);
	err = 0;
out:
	kfree(lf);
	kfree(f);
	return err;
}

static long illumos_sigreturn_frame(struct abi_ctx *ctx, unsigned long uc)
{
	unsigned long base = uc - offsetof(struct illumos_sigframe, uc);
	struct illumos_sigframe *f;
	struct abi_linux_sigframe *lf;
	unsigned long lframe;
	long ret = -ENOMEM;

	f = kmalloc(sizeof(*f), GFP_KERNEL);
	lf = kzalloc(sizeof(*lf), GFP_KERNEL);
	if (!f || !lf)
		goto out;
	ret = -EFAULT;
	if (copy_from_user(&f->uc, (void __user *)uc, sizeof(f->uc)))
		goto out;
	if (!get_user(f->magic, (u64 __user *)(base +
				offsetof(struct illumos_sigframe, magic))) &&
	    f->magic == ILLUMOS_FRAME_MAGIC &&
	    !get_user(f->lframe, (u64 __user *)(base +
				offsetof(struct illumos_sigframe, lframe))) &&
	    !copy_from_user(lf, (void __user *)f->lframe, sizeof(*lf))) {
		lframe = f->lframe;
	} else {
		/* a context of the program's own: the registers of now */
		struct pt_regs *regs = ctx->regs;

		lframe = (abi_regs_sp(regs) - sizeof(*lf) - 256) & ~15UL;
		lf->regs = *regs;
		il_call_regs(ctx, &lf->regs);
		lf->regs.tpc = regs->tnpc;
		lf->regs.tnpc = regs->tnpc + 4;
		lf->regs.tstate &= ~ABI_TSTATE_CARRY;
		lf->regs.u_regs[UREG_I0] = 0;
		lf->mask = current->blocked;
		lf->stack.ss_sp = (void __user *)current->sas_ss_sp;
		lf->stack.ss_size = current->sas_ss_size;
		lf->stack.ss_flags = current->sas_ss_flags;
	}
	il_uc_regs(&f->uc, &lf->regs);
	if (f->uc.uc_flags & UC_SIGMASK)
		lf->mask.sig[0] = illumos_sigset_to_linux(f->uc.uc_sigmask);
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

/* a handler returned into the trampoline: %sp is the handler's again */
long illumos_sig_return(struct abi_ctx *ctx)
{
	if (abi_user32(ctx->regs))
		return il32_sigreturn_frame(ctx, abi_regs_sp(ctx->regs) +
				IL_SA32 + offsetof(struct il32_sigframe, uc));
	return illumos_sigreturn_frame(ctx, abi_regs_sp(ctx->regs) +
			IL_CC64FSZ + offsetof(struct illumos_sigframe, uc));
}

/* getcontext(): the caller's registers as they will be after the call */
static long illumos_getcontext(struct abi_ctx *ctx, unsigned long uaddr)
{
	struct illumos_ucontext *uc;
	struct pt_regs pr = *ctx->regs;
	long ret = 0;

	uc = kzalloc(sizeof(*uc), GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	il_call_regs(ctx, &pr);
	pr.tpc = ctx->regs->tnpc;
	pr.tnpc = ctx->regs->tnpc + 4;
	pr.tstate &= ~ABI_TSTATE_CARRY;
	pr.u_regs[UREG_I0] = 0;
	uc->uc_flags = UC_SIGMASK | UC_STACK | UC_CPU;
	illumos_sigset_from_linux(current->blocked.sig[0], uc->uc_sigmask);
	if (current->sas_ss_size) {
		uc->ss_sp = current->sas_ss_sp;
		uc->ss_size = current->sas_ss_size;
		uc->ss_flags = on_sig_stack(abi_regs_sp(&pr)) ? 1 : 0;
	} else {
		uc->ss_flags = 2;			/* SS_DISABLE */
	}
	il_regs_uc(&pr, uc);
	ret = il_put_uc(uaddr, uc, &pr);
	kfree(uc);
	return ret;
}

long illumos_sys_context(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	case 0:
		return illumos_getcontext(ctx, ctx->args[1]);
	case 1:
		return illumos_sigreturn_frame(ctx, ctx->args[1]);
	case 2:		/* no user level thread stack recorded */
		return put_user(0UL, (unsigned long __user *)ctx->args[1]) ?
			-EFAULT : 0;
	case 3:
		return 0;
	}
	return -ENOSYS;
}

long il32_sys_context(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	case 0:
		return illumos_getcontext(ctx, ctx->args[1]);
	case 1:
		return il32_sigreturn_frame(ctx, ctx->args[1]);
	case 2:
		return put_user(0U, (u32 __user *)ctx->args[1]) ? -EFAULT : 0;
	case 3:
		return 0;
	}
	return -ENOSYS;
}
#endif /* CONFIG_X86_64 */
