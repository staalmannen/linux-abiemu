// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - notes
 *
 * notify(fn) registers one handler for all notes; we install it for the
 * signals that correspond to Plan 9 notes.  The handler is entered the
 * way the Plan 9 kernel does it: RARG and 8(SP) hold a Ureg *, 16(SP)
 * the note string.  It leaves with noted(NCONT) or noted(NDFLT).
 */
#ifdef CONFIG_X86_64
#include <asm/trapnr.h>
#include <asm/trap_pf.h>
#elif defined(CONFIG_ARM64)
#include <asm/esr.h>
#elif defined(CONFIG_PPC64)
#include <asm/reg.h>
#elif defined(CONFIG_RISCV)
#include <asm/csr.h>
#elif defined(CONFIG_M68K)
#include <linux/signal.h>	/* (for asm/ucontext.h) */
#include <asm/ucontext.h>
#include <asm/traps.h>
#endif
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/xarray.h>
#include <linux/spinlock.h>
#include <asm/unistd.h>
#include <asm/sigcontext.h>

#include "plan9.h"

/* what noted() copies of a Linux sigcontext: all of it on x86, which
 * keeps the FPU state elsewhere; the registers before arm64's records */
#ifdef ABI_ARCH_ARM64
#define P9_SC_REGS	offsetof(struct sigcontext, __reserved)
#elif defined(ABI_ARCH_PPC)
#define P9_SC_REGS	offsetof(struct sigcontext, fp_regs)
#elif defined(ABI_ARCH_RISCV)
#define P9_SC_REGS	sizeof(struct user_regs_struct)
#else
#define P9_SC_REGS	sizeof(struct sigcontext)
#endif
#define P9_SC_COPY	min_t(size_t, sizeof(sc), P9_SC_REGS)

/* noted(v) */
#define P9_NCONT	0
#define P9_NDFLT	1
#define P9_NSAVE	2
#define P9_NRSTR	3

/* the signals a note handler receives */
static const int p9_note_sigs[] = {
	SIGHUP, SIGINT, SIGQUIT, SIGALRM, SIGTERM, SIGPIPE, SIGUSR1, SIGUSR2,
	SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGSYS, P9_SIGNOTE,
};

/*
 * Notes with no signal of their own ("flush" from exportfs, say) are
 * queued here, by tgid, and sent as P9_SIGNOTE; the handler is given
 * the next queued text.  As in Plan 9, a process holds at most NNOTE
 * of them.  An entry left by a dead process whose pid was reused is
 * recognised by its start time and emptied.
 */
#define P9_NNOTE	5

struct p9noteq {
	u64	start;
	int	n;
	char	msg[P9_NNOTE][P9_ERRMAX];
};
static DEFINE_XARRAY(p9_noteqs);
static DEFINE_SPINLOCK(p9_noteq_lock);

static u64 proc_start(struct task_struct *t)
{
	return t->group_leader->start_boottime;
}

int p9_note_post(struct task_struct *t, const char *msg)
{
	struct p9noteq *q, *nq = kzalloc(sizeof(*nq), GFP_KERNEL);
	int err = 0;

	spin_lock(&p9_noteq_lock);
	q = xa_load(&p9_noteqs, task_tgid_nr(t));
	if (!q) {
		if (!nq) {
			spin_unlock(&p9_noteq_lock);
			return -ENOMEM;
		}
		q = nq;
		nq = NULL;
		err = xa_err(xa_store(&p9_noteqs, task_tgid_nr(t), q, GFP_ATOMIC));
		if (err) {
			spin_unlock(&p9_noteq_lock);
			kfree(q);
			return err;
		}
		q->start = proc_start(t);
	}
	if (q->start != proc_start(t)) {
		q->start = proc_start(t);
		q->n = 0;
	}
	if (q->n < P9_NNOTE)
		strscpy(q->msg[q->n++], msg, P9_ERRMAX);
	else
		err = -ENOSPC;
	spin_unlock(&p9_noteq_lock);
	kfree(nq);
	return err;
}

/* the next queued note of the current process, or "note" */
static const char *p9_note_pop(char *buf)
{
	struct p9noteq *q;

	strscpy(buf, "note", P9_ERRMAX);
	spin_lock(&p9_noteq_lock);
	q = xa_load(&p9_noteqs, task_tgid_nr(current));
	if (q && q->start == proc_start(current) && q->n > 0) {
		strscpy(buf, q->msg[0], P9_ERRMAX);
		memmove(q->msg[0], q->msg[1], --q->n * P9_ERRMAX);
	}
	spin_unlock(&p9_noteq_lock);
	return buf;
}

/* the note that a process without a handler died of */
void p9_note_last(pid_t pid, char *buf)
{
	struct p9noteq *q;

	spin_lock(&p9_noteq_lock);
	q = xa_load(&p9_noteqs, pid);
	if (q && q->n > 0) {
		strscpy(buf, q->msg[0], P9_ERRMAX);
		q->n = 0;
	}
	spin_unlock(&p9_noteq_lock);
}

void p9_note_exit(void)
{
	struct p9noteq *q;
	unsigned long i;

	xa_for_each(&p9_noteqs, i, q)
		kfree(q);
	xa_destroy(&p9_noteqs);
}

/* a fault of the current process, in the words of 9front's trap.c */
static const char *p9_trap_name(int lsig, char *buf, unsigned long addr,
				unsigned long pc)
{
	const char *what = "page fault";

#ifdef ABI_ARCH_ARM64
	/* 9front's arm64 trap.c: faults by address, the rest by kind */
	switch (lsig) {
	case SIGSEGV:
	case SIGBUS:
		snprintf(buf, P9_ERRMAX, "sys: trap: fault %s addr=%#lx pc=%#lx",
			 current->thread.fault_code & ESR_ELx_WNR ?
			 "write" : "read", addr, pc);
		return buf;
	case SIGFPE:
		snprintf(buf, P9_ERRMAX, "sys: fp: trap pc=%#lx", pc);
		return buf;
	case SIGILL:
		what = "unknown";	/* an undefined instruction */
		break;
	}
#elif defined(ABI_ARCH_MIPS)
	/* 9front's mips trap.c: faults by address; do_page_fault() keeps
	 * whether it was a write in error_code */
	switch (lsig) {
	case SIGSEGV:
	case SIGBUS:
		snprintf(buf, P9_ERRMAX, "sys: trap: fault %s addr=%#lx pc=%#lx",
			 current->thread.error_code ? "write" : "read",
			 addr, pc);
		return buf;
	case SIGFPE:
		snprintf(buf, P9_ERRMAX, "sys: fp: trap pc=%#lx", pc);
		return buf;
	case SIGILL:
		what = "reserved instruction";
		break;
	}
#elif defined(ABI_ARCH_RISCV)
	switch (lsig) {
	case SIGSEGV:
	case SIGBUS:
		snprintf(buf, P9_ERRMAX, "sys: trap: fault %s addr=%#lx pc=%#lx",
			 current->thread.bad_cause == EXC_STORE_PAGE_FAULT ||
			 current->thread.bad_cause == EXC_STORE_ACCESS ?
			 "write" : "read", addr, pc);
		return buf;
	case SIGFPE:
		snprintf(buf, P9_ERRMAX, "sys: fp: trap pc=%#lx", pc);
		return buf;
	case SIGILL:
		what = "illegal instruction";
		break;
	}
#elif defined(ABI_ARCH_PPC) || defined(ABI_ARCH_M68K)
	/*
	 * (a store: p9_sig_deliver64() makes it "write" from the DSISR on
	 * ppc, p9_sig_deliver_m68k() from the fault frame on m68k)
	 */
	switch (lsig) {
	case SIGSEGV:
	case SIGBUS:
		snprintf(buf, P9_ERRMAX, "sys: trap: fault read addr=%#lx pc=%#lx",
			 addr, pc);
		return buf;
	case SIGFPE:
		snprintf(buf, P9_ERRMAX, "sys: fp: trap pc=%#lx", pc);
		return buf;
	case SIGILL:
		what = IS_ENABLED(ABI_ARCH_M68K) ? "illegal instruction" :
						    "program interrupt";
		break;
	}
#else
	switch (current->thread.trap_nr) {
	case X86_TRAP_PF:
		snprintf(buf, P9_ERRMAX, "sys: trap: fault %s addr=%#lx pc=%#lx",
			 current->thread.error_code & X86_PF_WRITE ?
			 "write" : "read", addr, pc);
		return buf;
	case X86_TRAP_MF:
	case X86_TRAP_XF:
		snprintf(buf, P9_ERRMAX, "sys: fp: trap pc=%#lx", pc);
		return buf;
	case X86_TRAP_DE:	what = "divide error"; break;
	case X86_TRAP_OF:	what = "overflow"; break;
	case X86_TRAP_BR:	what = "bounds check"; break;
	case X86_TRAP_UD:	what = "invalid opcode"; break;
	case X86_TRAP_NP:	what = "segment not present"; break;
	case X86_TRAP_SS:	what = "stack exception"; break;
	case X86_TRAP_GP:	what = "general protection violation"; break;
	case X86_TRAP_AC:	what = "alignment check"; break;
	default:
		if (lsig == SIGFPE)
			what = "divide error";
		else if (lsig == SIGILL)
			what = "invalid opcode";
	}
#endif
	snprintf(buf, P9_ERRMAX, "sys: trap: %s pc=%#lx", what, pc);
	return buf;
}

const char *p9_note_name(int lsig, char *buf, unsigned long addr,
			 unsigned long pc)
{
	switch (lsig) {
	case P9_SIGNOTE:
		return p9_note_pop(buf);
	case SIGHUP:	return "hangup";
	case SIGINT:	return "interrupt";
	case SIGQUIT:	return "quit";
	case SIGALRM:	return "alarm";
	case SIGTERM:	return "kill";
	case SIGKILL:	return "kill";
	case SIGPIPE:	return "sys: write on closed pipe";
	case SIGUSR1:	return "usr1";
	case SIGUSR2:	return "usr2";
	case SIGTRAP:	return "sys: breakpoint";
	case SIGSEGV:
	case SIGBUS:
	case SIGFPE:
	case SIGILL:
		if (pc)
			return p9_trap_name(lsig, buf, addr, pc);
		/* it had no handler, and only the number is left of it */
		return lsig == SIGFPE ? "sys: trap: divide error" :
		       lsig == SIGILL ? "sys: trap: invalid opcode" :
					"sys: trap: fault";
	}
	snprintf(buf, P9_ERRMAX, "sys: signal %d", lsig);
	return buf;
}

static long p9_notify_post(struct abi_ctx *ctx, long ret)
{
	struct p9_task *t = p9_task();

	if (ret || !t)
		return ret;
	if (++t->notify_idx < ARRAY_SIZE(p9_note_sigs))
		ctx->flags |= ABI_F_REDO;	/* next signal */
	return 0;
}

/*
 * notify(void (*fn)(void *, char *)).  One rt_sigaction per signal: the
 * call is re-entered (ABI_F_REDO) until all of them are installed.
 */
long p9_sys_notify(struct abi_ctx *ctx)
{
	struct p9_task *t = p9_task();
	struct abi_sigact act = {
		.handler = ctx->args[0] ?: (unsigned long)SIG_DFL,
		/* a note interrupts a system call, which is not restarted */
		.flags = 0,
		.mask = ~0ULL,		/* notes are not nested */
	};

	if (!t)
		return -ENOMEM;
	if (t->notify_idx >= ARRAY_SIZE(p9_note_sigs) ||
	    t->notify_fn != ctx->args[0]) {
		t->notify_idx = 0;
		t->notify_fn = ctx->args[0];
	}
	ctx->post = p9_notify_post;
	return abi_sigaction(ctx, p9_note_sigs[t->notify_idx], &act, false);
}

/*
 * A 386 program's notes: the same, with its 19 word Ureg (ureg.h) and
 * 4 byte words, from the Linux ia32 frame (pretcode, sig, pinfo, puc;
 * the ucontext's sigcontext is at puc + 20).  The handler gets
 * (0, Ureg *, note) on the stack, as 9front's pc/trap.c notify() does.
 */
#ifdef ABI_ARCH_X86_64
enum { U386_DI, U386_SI, U386_BP, U386_NSP, U386_BX, U386_DX, U386_CX,
       U386_AX, U386_GS, U386_FS, U386_ES, U386_DS, U386_TRAP, U386_ECODE,
       U386_PC, U386_CS, U386_FLAGS, U386_SP, U386_SS, U386_N };
#define U386_SIZE	(U386_N * 4)
#define UC32_MCONTEXT	20

static int p9_sig_deliver386(struct abi_ctx *ctx, int lsig,
			     unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe32 f;
	struct abi_sigcontext32 sc;
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	u32 u[U386_N], args[3], addr = 0;
	unsigned long sp, nureg, msg;

	if (!t)
		return -ENOMEM;
	if (copy_from_user(&f, (void __user *)lframe, sizeof(f)) ||
	    copy_from_user(&sc, (void __user *)(unsigned long)f.puc +
			   UC32_MCONTEXT, sizeof(sc)))
		return -EFAULT;
	get_user(addr, (u32 __user *)((unsigned long)f.pinfo + 12));
	u[U386_DI] = sc.di; u[U386_SI] = sc.si; u[U386_BP] = sc.bp;
	u[U386_NSP] = sc.sp; u[U386_BX] = sc.bx; u[U386_DX] = sc.dx;
	u[U386_CX] = sc.cx; u[U386_AX] = sc.ax; u[U386_GS] = sc.gs;
	u[U386_FS] = sc.fs; u[U386_ES] = sc.es; u[U386_DS] = sc.ds;
	u[U386_TRAP] = sc.trapno; u[U386_ECODE] = sc.err; u[U386_PC] = sc.ip;
	u[U386_CS] = sc.cs; u[U386_FLAGS] = sc.flags; u[U386_SP] = sc.sp;
	u[U386_SS] = sc.ss;
	strscpy(note, p9_note_name(lsig, buf, addr, sc.ip), sizeof(note));

	sp = (lframe - 256 - U386_SIZE) & ~15UL;
	nureg = sp;
	sp -= 4 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 4;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user((u32)lframe, (u32 __user *)(nureg + U386_SIZE)) ||
	    put_user((u32)t->note_ureg, (u32 __user *)(nureg - 4)))
		return -EFAULT;
	t->note_ureg = nureg;
	t->notified = true;
	regs->sp = sp;
	regs->ip = handler;
	return 0;
}
#endif

#if defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
/*
 * A 32-bit arm program's notes (an AArch32 task): its 17 word Ureg
 * (/arm/include/ureg.h) from the Linux compat frame, the siginfo (128
 * bytes) and then the ucontext, whose sigcontext is at +20.  The
 * handler gets R0 = the Ureg, and (0, Ureg *, note) on the stack, as
 * 9front's arm notify() does.
 */
enum { UARM_R0, UARM_SP = 13, UARM_LINK, UARM_TYPE, UARM_PSR, UARM_PC,
       UARM_N };
#define UARM_SIZE	(UARM_N * 4)
#define ARM_SC		(128 + 20)	/* the sigcontext in the rt frame */
#define ARM_PSR_USER	0xf8000000U	/* NZCVQ: what a Ureg may change */

struct p9_arm_sc {			/* the compat sigcontext */
	u32	trap_no, error_code, oldmask;
	u32	r[13], sp, lr, pc, cpsr, fault_address;
};

static int p9_sig_deliver_arm(struct abi_ctx *ctx, int lsig,
			      unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	struct p9_arm_sc sc;
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	u32 u[UARM_N], args[3], addr = 0;
	unsigned long sp, nureg, msg;

	if (!t)
		return -ENOMEM;
	if (copy_from_user(&sc, (void __user *)(lframe + ARM_SC), sizeof(sc)))
		return -EFAULT;
	get_user(addr, (u32 __user *)(lframe + 12));	/* si_addr */
	memcpy(u, sc.r, sizeof(sc.r));
	u[UARM_SP] = sc.sp;
	u[UARM_LINK] = sc.lr;
	u[UARM_TYPE] = sc.trap_no;
	u[UARM_PSR] = sc.cpsr;
	u[UARM_PC] = sc.pc;
	strscpy(note, p9_note_name(lsig, buf, addr, sc.pc), sizeof(note));

	sp = (lframe - 256 - UARM_SIZE) & ~7UL;
	nureg = sp;
	sp -= 4 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 4;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user((u32)lframe, (u32 __user *)(nureg + UARM_SIZE)) ||
	    put_user((u32)t->note_ureg, (u32 __user *)(nureg - 4)))
		return -EFAULT;
	t->note_ureg = nureg;
	t->notified = true;
	regs->regs[0] = nureg;
	regs->regs[13] = sp;
	regs->regs[14] = 0;
	regs->pc = handler;
	regs->pstate &= ~PSR_AA32_T_BIT;	/* 5c makes ARM code */
	return 0;
}

static long p9_noted_arm(struct abi_ctx *ctx, struct p9_task *t,
			 unsigned long arg)
{
	struct p9_arm_sc sc;
	char note[P9_ERRMAX];
	u32 u[UARM_N], lframe, prev, args[2];
	unsigned long nureg = t->note_ureg;

	if (!nureg || copy_from_user(u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (u32 __user *)(nureg + UARM_SIZE)) ||
	    get_user(prev, (u32 __user *)(nureg - 4)) ||
	    copy_from_user(&sc, (void __user *)(unsigned long)lframe + ARM_SC,
			   sizeof(sc))) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		if (strncpy_from_user(note, (char __user *)(nureg - 4 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	memcpy(sc.r, u, sizeof(sc.r));
	sc.sp = u[UARM_SP];
	sc.lr = u[UARM_LINK];
	sc.pc = u[UARM_PC];
	sc.cpsr = (sc.cpsr & ~ARM_PSR_USER) | (u[UARM_PSR] & ARM_PSR_USER);
	if (arg == P9_NSAVE) {
		sc.sp = nureg - 4 * 4 - P9_ERRMAX;
		sc.r[0] = nureg;
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)(unsigned long)sc.sp, args,
				 sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user((void __user *)(unsigned long)lframe + ARM_SC, &sc,
			 sizeof(sc)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif

#ifdef ABI_ARCH_MIPS
/*
 * A spim program's notes (an o32 task): its Ureg (/spim/include/ureg.h)
 * from the Linux o32 frame { u32 ass[4], pad[2]; compat siginfo (128);
 * ucontext32 }, whose sigcontext32 is at +24 in the ucontext.  The
 * handler gets R1 = the Ureg, and (0, Ureg *, note) on the stack, as
 * 9front's mips notify() does.
 */
#define MIPS_SI		24		/* the siginfo in the rt frame */
#define MIPS_SC		(MIPS_SI + 128 + 24)	/* the sigcontext32 */

static int p9_sig_deliver_mips(struct abi_ctx *ctx, int lsig,
			       unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	struct sigcontext32 sc;
	struct p9_ureg u = { 0 };
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	u32 args[3], addr = 0;
	unsigned long sp, nureg, msg;
	int i;

	if (!t)
		return -ENOMEM;
	if (copy_from_user(&sc, (void __user *)(lframe + MIPS_SC), sizeof(sc)))
		return -EFAULT;
	get_user(addr, (u32 __user *)(lframe + MIPS_SI + 12));	/* si_addr */
	u.status = regs->cp0_status;
	u.pc = sc.sc_pc;
	u.sp = sc.sc_regs[29];
	u.badvaddr = addr;
	u.hi = sc.sc_mdhi;
	u.lo = sc.sc_mdlo;
	u.r31 = sc.sc_regs[31];
	u.r30 = sc.sc_regs[30];
	for (i = 1; i <= 28; i++)
		P9_UREG_R(&u, i) = sc.sc_regs[i];
	strscpy(note, p9_note_name(lsig, buf, addr, u.pc), sizeof(note));

	sp = (lframe - 256 - sizeof(u)) & ~7UL;
	nureg = sp;
	sp -= 4 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 4;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, &u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user((u32)lframe, (u32 __user *)(nureg + sizeof(u))) ||
	    put_user((u32)t->note_ureg, (u32 __user *)(nureg - 4)))
		return -EFAULT;
	t->note_ureg = nureg;
	t->notified = true;
	regs->regs[1] = nureg;
	regs->regs[29] = sp;
	regs->regs[31] = 0;
	regs->cp0_epc = handler;
	return 0;
}

static long p9_noted_mips(struct abi_ctx *ctx, struct p9_task *t,
			  unsigned long arg)
{
	struct sigcontext32 sc;
	struct p9_ureg u;
	char note[P9_ERRMAX];
	u32 lframe, prev, args[2];
	unsigned long nureg = t->note_ureg;
	int i;

	if (!nureg || copy_from_user(&u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (u32 __user *)(nureg + sizeof(u))) ||
	    get_user(prev, (u32 __user *)(nureg - 4)) ||
	    copy_from_user(&sc, (void __user *)(unsigned long)lframe + MIPS_SC,
			   sizeof(sc))) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		if (strncpy_from_user(note, (char __user *)(nureg - 4 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	/* (registers are sign-extended words in an o32 task) */
	for (i = 1; i <= 28; i++)
		sc.sc_regs[i] = (s32)P9_UREG_R(&u, i);
	sc.sc_regs[29] = (s32)u.sp;
	sc.sc_regs[30] = (s32)u.r30;
	sc.sc_regs[31] = (s32)u.r31;
	sc.sc_pc = (s32)u.pc;
	sc.sc_mdhi = (s32)u.hi;
	sc.sc_mdlo = (s32)u.lo;
	if (arg == P9_NSAVE) {
		sc.sc_regs[29] = (s32)(nureg - 4 * 4 - P9_ERRMAX);
		sc.sc_regs[1] = (s32)nureg;
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)(unsigned long)(u32)sc.sc_regs[29],
				 args, sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user((void __user *)(unsigned long)lframe + MIPS_SC, &sc,
			 sizeof(sc)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif

#if defined(ABI_ARCH_PPC) && defined(CONFIG_COMPAT)
/*
 * A 32-bit power program's notes: its 48 word Ureg (/power/include/
 * ureg.h) from Linux's compat frame, which the handler is entered with
 * r1 80 bytes below (a 64 byte caller frame and 16); the siginfo
 * follows, then the ucontext, whose uc_regs points at the mcontext and
 * its 48 registers (PT_R0 ... PT_DSISR, as in a 64-bit sigcontext).
 * The handler gets R3 = the Ureg, and (0, Ureg *, note) on the stack,
 * as 9front's power notify() does.
 */
enum { UQ_CAUSE, UQ_STATUS, UQ_PC, UQ_PAD, UQ_LR, UQ_CR, UQ_XER, UQ_CTR,
       UQ_R0, UQ_DAR = 46, UQ_DSISR, UQ_N };
#define UQ_SIZE		(UQ_N * 4)
#define PPC32_SI	80		/* the siginfo in the rt frame */
#define PPC32_UCREGS	(PPC32_SI + 128 + 48)	/* the ucontext's uc_regs */
#define PPC32_NGREG	48

static int p9_sig_deliver_ppc32(struct abi_ctx *ctx, int lsig,
				unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	u32 g[PPC32_NGREG], u[UQ_N] = { 0 }, args[3], addr = 0, mc;
	unsigned long sp, nureg, msg;

	if (!t)
		return -ENOMEM;
	if (get_user(mc, (u32 __user *)(lframe + PPC32_UCREGS)) ||
	    copy_from_user(g, (void __user *)(unsigned long)mc, sizeof(g)))
		return -EFAULT;
	get_user(addr, (u32 __user *)(lframe + PPC32_SI + 12));	/* si_addr */
	memcpy(u + UQ_R0, g, 32 * 4);
	u[UQ_CAUSE] = g[PT_TRAP];
	u[UQ_STATUS] = g[PT_MSR];
	u[UQ_PC] = g[PT_NIP];
	u[UQ_LR] = g[PT_LNK];
	u[UQ_CR] = g[PT_CCR];
	u[UQ_XER] = g[PT_XER];
	u[UQ_CTR] = g[PT_CTR];
	u[UQ_DAR] = g[PT_DAR];
	u[UQ_DSISR] = g[PT_DSISR];
	strscpy(note, p9_note_name(lsig, buf, addr, u[UQ_PC]), sizeof(note));
	if ((lsig == SIGSEGV || lsig == SIGBUS) &&
	    (g[PT_DSISR] & DSISR_ISSTORE) &&
	    !strncmp(note, "sys: trap: fault read ", 22)) {
		snprintf(buf, sizeof(buf), "sys: trap: fault write %s",
			 note + 22);
		strscpy(note, buf, sizeof(note));
	}

	sp = (lframe - 256 - UQ_SIZE) & ~7UL;
	nureg = sp;
	sp -= 4 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 4;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user((u32)lframe, (u32 __user *)(nureg + UQ_SIZE)) ||
	    put_user((u32)t->note_ureg, (u32 __user *)(nureg - 4)))
		return -EFAULT;
	t->note_ureg = nureg;
	t->notified = true;
	regs->gpr[0] = 0;		/* (ql's r0iszero) */
	regs->gpr[1] = sp;
	regs->gpr[3] = nureg;
	regs->nip = handler;
	regs->link = 0;
	return 0;
}

static long p9_noted_ppc32(struct abi_ctx *ctx, struct p9_task *t,
			   unsigned long arg)
{
	char note[P9_ERRMAX];
	u32 g[PPC32_NGREG], u[UQ_N], lframe, prev, mc, args[2];
	unsigned long nureg = t->note_ureg;

	if (!nureg || copy_from_user(u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (u32 __user *)(nureg + UQ_SIZE)) ||
	    get_user(prev, (u32 __user *)(nureg - 4)) ||
	    get_user(mc, (u32 __user *)((unsigned long)lframe +
					PPC32_UCREGS)) ||
	    copy_from_user(g, (void __user *)(unsigned long)mc, sizeof(g))) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		if (strncpy_from_user(note, (char __user *)(nureg - 4 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	memcpy(g, u + UQ_R0, 32 * 4);
	g[PT_NIP] = u[UQ_PC];
	g[PT_LNK] = u[UQ_LR];
	g[PT_CCR] = u[UQ_CR];
	g[PT_XER] = u[UQ_XER];
	g[PT_CTR] = u[UQ_CTR];
	if (arg == P9_NSAVE) {
		g[1] = nureg - 4 * 4 - P9_ERRMAX;
		g[3] = nureg;
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)(unsigned long)g[1], args,
				 sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user((void __user *)(unsigned long)mc, g, sizeof(g)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif


#ifdef ABI_ARCH_M68K
/*
 * A 68020 program's notes: its Ureg (/68020/include/ureg.h: r0-r7,
 * a0-a6, sp, usp, magic, then the exception frame, sr, pc and vo, as
 * 16-bit aligned words) from Linux's m68k rt frame (pretcode, sig,
 * pinfo, puc, ...), whose ucontext has the 18 registers d0-d7, a0-a6,
 * sp, pc, sr at uc_mcontext.gregs (24 bytes in).  The handler gets
 * (0, Ureg *, note) on the stack, as the Plan 9 kernel's notify() did.
 */
#define UA_SIZE		104		/* sizeof(Ureg) with its 23 bytes */
#define M68K_UC_GREGS	offsetof(struct ucontext, uc_mcontext.gregs)
/* after the FPU state: the frame's format and vector, then its extra
 * words (arch/m68k/kernel/signal.c: uc_formatvec, uc_extra) */
#define M68K_UC_FMTVEC	(offsetof(struct ucontext, uc_filler) + 216)
#define M68K_UC_EXTRA	(M68K_UC_FMTVEC + 4)
enum { MG_D0, MG_A0 = 8, MG_SP = 15, MG_PC, MG_SR, MG_N };

static int p9_m68k_gregs(unsigned long lframe, u32 *g, unsigned long *at)
{
	u32 uc;

	if (get_user(uc, (u32 __user *)(lframe + 12)))
		return -EFAULT;
	*at = (unsigned long)uc + M68K_UC_GREGS;
	return copy_from_user(g, (void __user *)*at, MG_N * 4) ? -EFAULT : 0;
}

/*
 * Whether the access fault that the signal of @lframe reports was a
 * write: the special status word of the bus error frame that Linux
 * copied into the ucontext (68030: formats A and B; 68040: format 7;
 * 68060: format 4, its fault status long word)
 */
static bool p9_m68k_fault_write(unsigned long lframe)
{
	unsigned long uc;
	u32 uc32, fv, x;
	u16 ssw;

	if (get_user(uc32, (u32 __user *)(lframe + 12)))
		return false;
	uc = uc32;
	if (get_user(fv, (u32 __user *)(uc + M68K_UC_FMTVEC)))
		return false;
	switch (fv >> 12) {
	case 0x7:
		return !get_user(ssw, (u16 __user *)(uc + M68K_UC_EXTRA + 4)) &&
		       !(ssw & RW_040);
	case 0xa:
	case 0xb:
		return !get_user(ssw, (u16 __user *)(uc + M68K_UC_EXTRA + 2)) &&
		       !(ssw & RW);
	case 0x4:
		return !get_user(x, (u32 __user *)(uc + M68K_UC_EXTRA + 4)) &&
		       (x & MMU060_RW_W);	/* (write or read-modify-write) */
	}
	return false;
}

static int p9_sig_deliver_m68k(struct abi_ctx *ctx, int lsig,
			       unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	u8 u[UA_SIZE] = { 0 };
	u32 g[MG_N], args[3], addr = 0, pinfo;
	unsigned long sp, nureg, msg, at;
	__be32 w;
	__be16 h;

	if (!t)
		return -ENOMEM;
	if (p9_m68k_gregs(lframe, g, &at))
		return -EFAULT;
	if (!get_user(pinfo, (u32 __user *)(lframe + 8)))
		get_user(addr, (u32 __user *)((unsigned long)pinfo + 12));
	memcpy(u, g, 15 * 4);			/* r0-r7, a0-a6 (big-endian) */
	memcpy(u + 60, &g[MG_SP], 4);		/* sp */
	memcpy(u + 64, &g[MG_SP], 4);		/* usp */
	h = cpu_to_be16(g[MG_SR]);
	memcpy(u + 72, &h, 2);
	w = cpu_to_be32(g[MG_PC]);
	memcpy(u + 74, &w, 4);
	strscpy(note, p9_note_name(lsig, buf, addr, g[MG_PC]), sizeof(note));
	if ((lsig == SIGSEGV || lsig == SIGBUS) &&
	    p9_m68k_fault_write(lframe) &&
	    !strncmp(note, "sys: trap: fault read ", 22)) {
		snprintf(buf, sizeof(buf), "sys: trap: fault write %s",
			 note + 22);
		strscpy(note, buf, sizeof(note));
	}

	sp = (lframe - 256 - UA_SIZE) & ~3UL;
	nureg = sp;
	sp -= 4 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 4;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user((u32)lframe, (u32 __user *)(nureg + UA_SIZE)) ||
	    put_user((u32)t->note_ureg, (u32 __user *)(nureg - 4)))
		return -EFAULT;
	t->note_ureg = nureg;
	t->notified = true;
	abi_regs_set_sp(regs, sp);
	regs->d0 = nureg;
	regs->pc = handler;
	return 0;
}

static long p9_noted_m68k(struct abi_ctx *ctx, struct p9_task *t,
			  unsigned long arg)
{
	char note[P9_ERRMAX];
	u8 u[UA_SIZE];
	u32 g[MG_N], lframe, prev, args[2];
	unsigned long nureg = t->note_ureg, at;
	__be32 w;
	__be16 h;

	if (!nureg || copy_from_user(u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (u32 __user *)(nureg + UA_SIZE)) ||
	    get_user(prev, (u32 __user *)(nureg - 4)) ||
	    p9_m68k_gregs(lframe, g, &at)) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		if (strncpy_from_user(note, (char __user *)(nureg - 4 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	memcpy(g, u, 15 * 4);
	memcpy(&g[MG_SP], u + 64, 4);		/* usp */
	memcpy(&h, u + 72, 2);			/* (the kernel keeps the CCR) */
	g[MG_SR] = be16_to_cpu(h);
	memcpy(&w, u + 74, 4);
	g[MG_PC] = be32_to_cpu(w);
	if (arg == P9_NSAVE) {
		g[MG_SP] = nureg - 4 * 4 - P9_ERRMAX;
		g[MG_D0] = nureg;
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)(unsigned long)g[MG_SP], args,
				 sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user((void __user *)at, g, sizeof(g)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif

#ifndef P9_NO64
static int p9_sig_deliver64(struct abi_ctx *ctx, int lsig,
			    unsigned long handler, unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct p9_ureg u = { 0 };
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	unsigned long sp, nureg, msg, args[3];
	struct sigcontext *sc;
	int err = -EFAULT;

	if (!t)
		return -ENOMEM;
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	if (!lf)
		return -ENOMEM;
	if (copy_from_user(lf, (void __user *)lframe, ABI_SIGFRAME_COPY))
		goto out;
	sc = (struct sigcontext *)&lf->uc.uc_mcontext;

#ifdef ABI_ARCH_ARM64
	memcpy(u.r, sc->regs, sizeof(u.r));
	u.sp = sc->sp;
	u.pc = sc->pc;
	u.psr = sc->pstate;
	u.type = current->thread.fault_code;	/* the ESR */
	strscpy(note, p9_note_name(lsig, buf, (unsigned long)lf->info.si_addr,
				   sc->pc), sizeof(note));
#elif defined(ABI_ARCH_PPC)
	memcpy(u.r, sc->gp_regs, sizeof(u.r));
	u.pc = sc->gp_regs[PT_NIP];
	u.msr = sc->gp_regs[PT_MSR];
	u.lr = sc->gp_regs[PT_LNK];
	u.ctr = sc->gp_regs[PT_CTR];
	u.xer = sc->gp_regs[PT_XER];
	u.cr = sc->gp_regs[PT_CCR];
	u.cause = sc->gp_regs[PT_TRAP];
	strscpy(note, p9_note_name(lsig, buf, (unsigned long)lf->info.si_addr,
				   u.pc), sizeof(note));
	/* a data storage interrupt's DSISR says whether it was a store */
	if ((lsig == SIGSEGV || lsig == SIGBUS) &&
	    (sc->gp_regs[PT_DSISR] & DSISR_ISSTORE) &&
	    !strncmp(note, "sys: trap: fault read ", 22)) {
		snprintf(buf, sizeof(buf), "sys: trap: fault write %s",
			 note + 22);
		strscpy(note, buf, sizeof(note));
	}
#elif defined(ABI_ARCH_RISCV)
	memcpy(u.r, &sc->sc_regs, sizeof(u.r));	/* pc, x1-x31 */
	u.status = regs->status;
	u.cause = current->thread.bad_cause;
	u.tval = (unsigned long)lf->info.si_addr;
	strscpy(note, p9_note_name(lsig, buf, (unsigned long)lf->info.si_addr,
				   sc->sc_regs.pc), sizeof(note));
#else
	u.ax = sc->ax; u.bx = sc->bx; u.cx = sc->cx; u.dx = sc->dx;
	u.si = sc->si; u.di = sc->di; u.bp = sc->bp; u.r8 = sc->r8;
	u.r9 = sc->r9; u.r10 = sc->r10; u.r11 = sc->r11; u.r12 = sc->r12;
	u.r13 = sc->r13; u.r14 = sc->r14; u.r15 = sc->r15;
	u.type = sc->trapno; u.error = sc->err; u.pc = sc->ip; u.cs = sc->cs;
	u.flags = sc->flags; u.sp = sc->sp; u.ss = sc->ss;
	strscpy(note, p9_note_name(lsig, buf, (unsigned long)lf->info.si_addr,
				   sc->ip), sizeof(note));
#endif

	/* the same layout the Plan 9 kernel builds in notify() */
	sp = lframe - 256 - sizeof(u);
	nureg = sp &= ~15UL;
	sp -= 8 + P9_ERRMAX;
	msg = sp;
	sp -= 3 * 8;
	args[0] = 0;
	args[1] = nureg;
	args[2] = msg;
	if (copy_to_user((void __user *)nureg, &u, sizeof(u)) ||
	    copy_to_user((void __user *)msg, note, P9_ERRMAX) ||
	    copy_to_user((void __user *)sp, args, sizeof(args)) ||
	    put_user(lframe, (unsigned long __user *)(nureg + sizeof(u))) ||
	    put_user(t->note_ureg, (unsigned long __user *)(nureg - 8)))
		goto out;

	t->note_ureg = nureg;
	t->notified = true;
#ifndef ABI_ARCH_PPC
	regs->sp = sp;
#endif
#ifdef ABI_ARCH_ARM64
	regs->pc = handler;
	regs->regs[0] = nureg;		/* first argument in R0 */
	regs->regs[30] = 0;		/* as notify() sets the link */
#elif defined(ABI_ARCH_PPC)
	regs->gpr[0] = 0;		/* (9l's r0iszero) */
	regs->gpr[1] = sp;
	regs->nip = handler;
	regs->gpr[3] = nureg;		/* first argument in R3 */
	regs->link = 0;
#elif defined(ABI_ARCH_RISCV)
	regs->epc = handler;
	regs->s0 = nureg;		/* first argument in R8 */
	regs->ra = 0;
#else
	regs->ip = handler;
	regs->bp = nureg;		/* first argument in RARG */
#endif
	err = 0;
out:
	kfree(lf);
	return err;
}
#endif

int p9_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		   unsigned long lframe)
{
	long ret;

	/* a breakpoint: for the debugger, or with no handler the default */
	if (lsig == SIGTRAP && !abi_user32(ctx->regs) &&
	    p9_dbg_trap(ctx, handler, lframe, &ret))
		return ret;
#ifdef ABI_ARCH_X86_64
	if (abi_user32(ctx->regs))
		return p9_sig_deliver386(ctx, lsig, handler, lframe);
#elif defined(ABI_ARCH_MIPS)
	return p9_sig_deliver_mips(ctx, lsig, handler, lframe);
#elif defined(ABI_ARCH_M68K)
	return p9_sig_deliver_m68k(ctx, lsig, handler, lframe);
#elif defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
	if (abi_user32(ctx->regs))
		return p9_sig_deliver_arm(ctx, lsig, handler, lframe);
#elif defined(ABI_ARCH_PPC) && defined(CONFIG_COMPAT)
	if (abi_user32(ctx->regs))
		return p9_sig_deliver_ppc32(ctx, lsig, handler, lframe);
#endif
#ifndef P9_NO64
	return p9_sig_deliver64(ctx, lsig, handler, lframe);
#endif
}


/*
 * noted(int v): leave a note handler.
 *
 * NSAVE goes on at the pc of the Ureg, below it on the stack, and lets the
 * next note in; NRSTR, later, goes back to what the Ureg says.  In between
 * others may come and go, so each Ureg has the one before it in the word
 * below, as in the kernel, and here its Linux frame in the word above.
 */
#ifdef ABI_ARCH_X86_64
/* noted() of a 386 program: as below, with its Ureg and ia32 frame */
static long p9_noted386(struct abi_ctx *ctx, struct p9_task *t,
			unsigned long arg)
{
	struct abi_linux_sigframe32 f;
	struct abi_sigcontext32 sc;
	char note[P9_ERRMAX];
	u32 u[U386_N], lframe, prev, args[2];
	unsigned long nureg = t->note_ureg, uc;

	if (!nureg || copy_from_user(u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (u32 __user *)(nureg + U386_SIZE)) ||
	    get_user(prev, (u32 __user *)(nureg - 4)) ||
	    copy_from_user(&f, (void __user *)(unsigned long)lframe,
			   sizeof(f))) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		if (strncpy_from_user(note, (char __user *)(nureg - 4 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	uc = (unsigned long)f.puc + UC32_MCONTEXT;
	if (copy_from_user(&sc, (void __user *)uc, sizeof(sc)))
		return -EFAULT;
	sc.di = u[U386_DI]; sc.si = u[U386_SI]; sc.bp = u[U386_BP];
	sc.bx = u[U386_BX]; sc.dx = u[U386_DX]; sc.cx = u[U386_CX];
	sc.ax = u[U386_AX]; sc.ip = u[U386_PC]; sc.sp = u[U386_SP];
	sc.flags = u[U386_FLAGS];
	if (arg == P9_NSAVE) {
		sc.sp = nureg - 4 * 4 - P9_ERRMAX;
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)(unsigned long)sc.sp, args,
				 sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user((void __user *)uc, &sc, sizeof(sc)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif

#ifndef P9_NO64
static long p9_noted64(struct abi_ctx *ctx, struct p9_task *t,
		       unsigned long arg)
{
	struct ucontext __user *luc;
#ifdef ABI_ARCH_ARM64
	struct {			/* struct sigcontext up to __reserved */
		u64 fault_address, regs[31], sp, pc, pstate;
	} sc;
#elif defined(ABI_ARCH_PPC)
	struct {			/* struct sigcontext up to fp_regs */
		unsigned long _unused[4];
		int signal, _pad0;
		unsigned long handler, oldmask, regs;
		elf_gregset_t gp_regs;
	} sc;
#elif defined(ABI_ARCH_RISCV)
	struct {			/* struct sigcontext's sc_regs */
		u64 r[32];
	} sc;
#else
	struct sigcontext sc;
#endif
	struct p9_ureg u;
	char note[P9_ERRMAX];
	unsigned long lframe, nureg, prev;
	unsigned long args[2];

	nureg = t->note_ureg;
	if (!nureg || copy_from_user(&u, (void __user *)nureg, sizeof(u)) ||
	    get_user(lframe, (unsigned long __user *)(nureg + sizeof(u))) ||
	    get_user(prev, (unsigned long __user *)(nureg - 8))) {
		p9_exitmsg_put("Suicide");
		return abi_native1(ctx, __NR_exit_group, 1);
	}
	luc = (void __user *)(lframe + offsetof(struct abi_linux_sigframe, uc));

	if (arg != P9_NCONT && arg != P9_NSAVE && arg != P9_NRSTR) {
		/* the default action: die with the note as exit message */
		if (strncpy_from_user(note, (char __user *)(nureg - 8 -
							    P9_ERRMAX),
				      sizeof(note)) < 0)
			strscpy(note, "note", sizeof(note));
		note[P9_ERRMAX - 1] = 0;
		p9_exitmsg_put(note);
		return abi_native1(ctx, __NR_exit_group, 1);
	}

#ifdef ABI_ARCH_ARM64
	/* the registers only: the FP/SIMD records after them stay */
	if (copy_from_user(&sc, &luc->uc_mcontext, P9_SC_COPY))
		return -EFAULT;
	memcpy(sc.regs, u.r, sizeof(u.r));
	sc.sp = u.sp;
	sc.pc = u.pc;
	sc.pstate = (sc.pstate & ~P9_PSR_USER) | (u.psr & P9_PSR_USER);
	if (arg == P9_NSAVE) {
		sc.sp = nureg - 4 * 8 - P9_ERRMAX;
		sc.regs[0] = nureg;	/* first argument in R0 */
#elif defined(ABI_ARCH_PPC)
	if (copy_from_user(&sc, &luc->uc_mcontext, P9_SC_COPY))
		return -EFAULT;
	memcpy(sc.gp_regs, u.r, sizeof(u.r));
	sc.gp_regs[PT_NIP] = u.pc;
	sc.gp_regs[PT_LNK] = u.lr;
	sc.gp_regs[PT_CTR] = u.ctr;
	sc.gp_regs[PT_XER] = u.xer;
	sc.gp_regs[PT_CCR] = u.cr;
	if (arg == P9_NSAVE) {
		sc.gp_regs[1] = nureg - 4 * 8 - P9_ERRMAX;
		sc.gp_regs[3] = nureg;	/* first argument in R3 */
#elif defined(ABI_ARCH_RISCV)
	/* pc and x1-x31 are all of it: the FP registers stay */
	memcpy(sc.r, u.r, sizeof(sc.r));
	if (arg == P9_NSAVE) {
		sc.r[2] = nureg - 4 * 8 - P9_ERRMAX;
		sc.r[8] = nureg;	/* first argument in R8 */
#else
	if (copy_from_user(&sc, &luc->uc_mcontext, P9_SC_COPY))
		return -EFAULT;
	sc.ax = u.ax; sc.bx = u.bx; sc.cx = u.cx; sc.dx = u.dx;
	sc.si = u.si; sc.di = u.di; sc.bp = u.bp; sc.r8 = u.r8;
	sc.r9 = u.r9; sc.r10 = u.r10; sc.r11 = u.r11; sc.r12 = u.r12;
	sc.r13 = u.r13; sc.r14 = u.r14; sc.r15 = u.r15;
	sc.ip = u.pc; sc.sp = u.sp; sc.flags = u.flags;
	if (arg == P9_NSAVE) {
		sc.sp = nureg - 4 * 8 - P9_ERRMAX;
		sc.bp = nureg;		/* first argument in RARG */
#endif
		args[0] = 0;
		args[1] = nureg;
#ifdef ABI_ARCH_PPC
		if (copy_to_user((void __user *)sc.gp_regs[1], args,
				 sizeof(args)))
#elif defined(ABI_ARCH_RISCV)
		if (copy_to_user((void __user *)sc.r[2], args, sizeof(args)))
#else
		if (copy_to_user((void __user *)sc.sp, args, sizeof(args)))
#endif
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user(&luc->uc_mcontext, &sc, P9_SC_COPY))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
#endif

long p9_sys_noted(struct abi_ctx *ctx)
{
	struct p9_task *t = p9_task();
	unsigned long arg = (u32)ctx->args[0];

	if (!t || (!t->notified && arg != P9_NRSTR))
		return p9_error(ctx, "bad arg in system call");
#ifdef ABI_ARCH_X86_64
	if (abi_user32(ctx->regs))
		return p9_noted386(ctx, t, arg);
#elif defined(ABI_ARCH_MIPS)
	return p9_noted_mips(ctx, t, arg);
#elif defined(ABI_ARCH_M68K)
	return p9_noted_m68k(ctx, t, arg);
#elif defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
	if (abi_user32(ctx->regs))
		return p9_noted_arm(ctx, t, arg);
#elif defined(ABI_ARCH_PPC) && defined(CONFIG_COMPAT)
	if (abi_user32(ctx->regs))
		return p9_noted_ppc32(ctx, t, arg);
#endif
#ifndef P9_NO64
	return p9_noted64(ctx, t, arg);
#endif
}
