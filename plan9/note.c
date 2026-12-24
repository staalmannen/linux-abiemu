// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - notes
 *
 * notify(fn) registers one handler for all notes; we install it for the
 * signals that correspond to Plan 9 notes.  The handler is entered the
 * way the Plan 9 kernel does it: RARG and 8(SP) hold a Ureg *, 16(SP)
 * the note string.  It leaves with noted(NCONT) or noted(NDFLT).
 */
#include <asm/trapnr.h>
#include <asm/trap_pf.h>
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

int p9_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		   unsigned long lframe)
{
	struct p9_task *t = p9_task();
	struct pt_regs *regs = ctx->regs;
	struct abi_linux_sigframe *lf;
	struct p9_ureg u = { 0 };
	char note[P9_ERRMAX], buf[P9_ERRMAX];
	unsigned long sp, nureg, msg, args[3];
	struct sigcontext *sc;
	int err = -EFAULT;
	long ret;

	/* a breakpoint: for the debugger, or with no handler the default */
	if (lsig == SIGTRAP && p9_dbg_trap(ctx, handler, lframe, &ret))
		return ret;
	if (!t)
		return -ENOMEM;
	lf = kmalloc(sizeof(*lf), GFP_KERNEL);
	if (!lf)
		return -ENOMEM;
	if (copy_from_user(lf, (void __user *)lframe, sizeof(*lf)))
		goto out;
	sc = (struct sigcontext *)&lf->uc.uc_mcontext;

	u.ax = sc->ax; u.bx = sc->bx; u.cx = sc->cx; u.dx = sc->dx;
	u.si = sc->si; u.di = sc->di; u.bp = sc->bp; u.r8 = sc->r8;
	u.r9 = sc->r9; u.r10 = sc->r10; u.r11 = sc->r11; u.r12 = sc->r12;
	u.r13 = sc->r13; u.r14 = sc->r14; u.r15 = sc->r15;
	u.type = sc->trapno; u.error = sc->err; u.pc = sc->ip; u.cs = sc->cs;
	u.flags = sc->flags; u.sp = sc->sp; u.ss = sc->ss;
	strscpy(note, p9_note_name(lsig, buf, (unsigned long)lf->info.si_addr,
				   sc->ip), sizeof(note));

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
	regs->sp = sp;
	regs->ip = handler;
	regs->bp = nureg;		/* first argument in RARG */
	err = 0;
out:
	kfree(lf);
	return err;
}

#define P9_NCONT	0
#define P9_NDFLT	1
#define P9_NSAVE	2
#define P9_NRSTR	3

/*
 * noted(int v): leave a note handler.
 *
 * NSAVE goes on at the pc of the Ureg, below it on the stack, and lets the
 * next note in; NRSTR, later, goes back to what the Ureg says.  In between
 * others may come and go, so each Ureg has the one before it in the word
 * below, as in the kernel, and here its Linux frame in the word above.
 */
long p9_sys_noted(struct abi_ctx *ctx)
{
	struct p9_task *t = p9_task();
	struct ucontext __user *luc;
	struct sigcontext sc;
	struct p9_ureg u;
	char note[P9_ERRMAX];
	unsigned long lframe, nureg, prev, arg = (u32)ctx->args[0];
	unsigned long args[2];

	if (!t || (!t->notified && arg != P9_NRSTR))
		return p9_error(ctx, "bad arg in system call");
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

	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		return -EFAULT;
	sc.ax = u.ax; sc.bx = u.bx; sc.cx = u.cx; sc.dx = u.dx;
	sc.si = u.si; sc.di = u.di; sc.bp = u.bp; sc.r8 = u.r8;
	sc.r9 = u.r9; sc.r10 = u.r10; sc.r11 = u.r11; sc.r12 = u.r12;
	sc.r13 = u.r13; sc.r14 = u.r14; sc.r15 = u.r15;
	sc.ip = u.pc; sc.sp = u.sp; sc.flags = u.flags;
	if (arg == P9_NSAVE) {
		sc.sp = nureg - 4 * 8 - P9_ERRMAX;
		sc.bp = nureg;		/* first argument in RARG */
		args[0] = 0;
		args[1] = nureg;
		if (copy_to_user((void __user *)sc.sp, args, sizeof(args)))
			return -EFAULT;
	} else {
		t->note_ureg = prev;
	}
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)))
		return -EFAULT;
	t->notified = false;
	return abi_sigreturn(ctx, lframe);
}
