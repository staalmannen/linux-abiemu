// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - debugging through /proc, as acid and db do it
 *
 *	ctl	hang (stop at the next exec), stop, waitstop, startstop,
 *		start
 *	mem	the address space: offset = address, read and write
 *		(breakpoints are written into the text)
 *	regs	the user registers as a Plan 9 amd64 Ureg; kregs the same,
 *		read only
 *	fpregs	the FPU and SSE state; Plan 9's amd64 FPsave is the fxsave
 *		layout, which is what Linux's NT_PRFPREG regset gives
 *	text	the executable
 *	segment	Stack, Text, Data and Bss
 *	note	the note that stopped the process ("sys: breakpoint")
 *
 * Stopping is Linux's job control stop: the registers of a stopped
 * task are in its pt_regs, and SIGCONT starts it again.  A process is
 * "traced" once a debugger has stopped it or waited for it: an int3
 * then stops it with the note "sys: breakpoint" for the debugger,
 * instead of being delivered.  SIGTRAP reaches us for that even when
 * the program has no note handler (catch_sigs).
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#include <linux/sched/coredump.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/elf.h>
#include <linux/regset.h>
#ifdef CONFIG_X86_64
#include <asm/processor-flags.h>
#elif defined(CONFIG_ARM64)
#include <asm/esr.h>
#elif defined(CONFIG_RISCV)
#include <asm/csr.h>
#endif

#include "plan9.h"

struct p9dbg {
	u64	start;
	bool	traced;
	bool	hang;
	bool	bpt;			/* the last stop was a breakpoint */
	char	note[P9_ERRMAX];	/* for the debugger, from the last stop */
};

static DEFINE_XARRAY(p9_dbgs);		/* tgid -> struct p9dbg */
static DEFINE_MUTEX(p9_dbg_lock);

static u64 proc_start(struct task_struct *t)
{
	return t->group_leader->start_boottime;
}

/* the entry of @t, made if @create; p9_dbg_lock held */
static struct p9dbg *dbg_get(struct task_struct *t, bool create)
{
	unsigned long tgid = task_tgid_nr(t);
	struct p9dbg *d = xa_load(&p9_dbgs, tgid);

	if (d && d->start != proc_start(t)) {
		/* left by a dead process whose pid was reused */
		memset(d, 0, sizeof(*d));
		d->start = proc_start(t);
	}
	if (d || !create)
		return d;
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return NULL;
	d->start = proc_start(t);
	if (xa_err(xa_store(&p9_dbgs, tgid, d, GFP_KERNEL))) {
		kfree(d);
		return NULL;
	}
	return d;
}

static void dbg_set(struct task_struct *t, bool traced, bool hang)
{
	struct p9dbg *d;

	mutex_lock(&p9_dbg_lock);
	d = dbg_get(t, true);
	if (d) {
		d->traced |= traced;
		d->hang |= hang;
	}
	mutex_unlock(&p9_dbg_lock);
}

static bool dbg_traced(struct task_struct *t)
{
	struct p9dbg *d;
	bool traced;

	mutex_lock(&p9_dbg_lock);
	d = dbg_get(t, false);
	traced = d && d->traced;
	mutex_unlock(&p9_dbg_lock);
	return traced;
}

/* wait until the process is stopped; "process exited" if it is gone */
static int wait_stopped(struct pid *pid)
{
	struct task_struct *t;
	bool stopped, gone;

	for (;;) {
		t = get_pid_task(pid, PIDTYPE_TGID);
		gone = !t || t->exit_state || (t->flags & PF_EXITING);
		stopped = t && task_is_stopped(t);
		if (t)
			put_task_struct(t);
		if (gone) {
			p9_errsave_set("process exited");
			return -ESRCH;
		}
		if (stopped)
			return 0;
		if (msleep_interruptible(5) || signal_pending(current))
			return -EINTR;
	}
}

/*
 * A debugging message written to /proc/N/ctl; -ENOENT if @msg is not
 * one of them.
 */
int p9_dbg_ctl(struct pid *pid, const char *msg)
{
	struct task_struct *t;
	int err;

	if (strcmp(msg, "hang") && strcmp(msg, "stop") &&
	    strcmp(msg, "waitstop") && strcmp(msg, "startstop") &&
	    strcmp(msg, "start"))
		return -ENOENT;
	t = get_pid_task(pid, PIDTYPE_TGID);
	if (!t)
		return -ESRCH;
	if (!strcmp(msg, "hang"))
		dbg_set(t, false, true);
	else if (strcmp(msg, "start"))
		dbg_set(t, true, false);
	if (!strcmp(msg, "start") || !strcmp(msg, "startstop")) {
		struct p9dbg *d;

		mutex_lock(&p9_dbg_lock);
		d = dbg_get(t, false);
		if (d)
			d->bpt = false;
		mutex_unlock(&p9_dbg_lock);
	}
	put_task_struct(t);

	if (!strcmp(msg, "hang"))
		return 0;
	if (!strcmp(msg, "start"))
		return kill_pid(pid, SIGCONT, 1);
	if (!strcmp(msg, "stop")) {
		err = kill_pid(pid, SIGSTOP, 1);
		return err ?: wait_stopped(pid);
	}
	if (!strcmp(msg, "startstop")) {
		/* SIGCONT clears the stopped state before it returns */
		err = kill_pid(pid, SIGCONT, 1);
		if (err)
			return err;
	}
	return wait_stopped(pid);
}

/* exec of a process that wrote "hang": stop before its first instruction */
void p9_dbg_exec(void)
{
	struct p9dbg *d;
	bool hang = false;

	mutex_lock(&p9_dbg_lock);
	d = dbg_get(current, false);
	if (d && d->hang) {
		d->hang = false;
		d->traced = true;
		hang = true;
	}
	mutex_unlock(&p9_dbg_lock);
	if (hang)
		send_sig(SIGSTOP, current, 1);
}

/*
 * SIGTRAP entered the trampoline.  Returns 1 if it was dealt with here
 * (*ret is then the result for the trampoline call), 0 to deliver it
 * as the note "sys: breakpoint".
 */
int p9_dbg_trap(struct abi_ctx *ctx, unsigned long handler,
		unsigned long lframe, long *ret)
{
	struct abi_linux_sigframe __user *lf __maybe_unused =
		(void __user *)lframe;
	struct p9dbg *d;
	bool traced;

	traced = dbg_traced(current);
	if (!traced && handler)
		return 0;
#ifdef ABI_ARCH_X86_64
	{
		unsigned long ip;
		int code;

		/* Plan 9 reports a breakpoint at the int3, not after it */
		if (get_user(code, &lf->info.si_code) ||
		    get_user(ip, &lf->uc.uc_mcontext.ip) ||
		    (code == SI_KERNEL &&
		     put_user(ip - 1, &lf->uc.uc_mcontext.ip)))
			return 0;
	}
#endif
	/* (arm64 leaves the pc at the brk #0 already) */
	if (traced) {
		mutex_lock(&p9_dbg_lock);
		d = dbg_get(current, false);
		if (d) {
			snprintf(d->note, sizeof(d->note), "sys: breakpoint");
			d->bpt = true;
		}
		mutex_unlock(&p9_dbg_lock);
		send_sig(SIGSTOP, current, 1);
	} else {
		/* no handler, no debugger: the int3 again, and the default */
		spin_lock_irq(&current->sighand->siglock);
		current->sighand->action[SIGTRAP - 1].sa.sa_handler = SIG_DFL;
		spin_unlock_irq(&current->sighand->siglock);
	}
	*ret = abi_sigreturn(ctx, lframe);
	return 1;
}

/* /proc/N/note read: the note of the last stop, once */
int p9_dbg_note(struct task_struct *t, char *buf, size_t n)
{
	struct p9dbg *d;
	int len = 0;

	mutex_lock(&p9_dbg_lock);
	d = dbg_get(t, false);
	if (d && d->note[0]) {
		len = strscpy(buf, d->note, n);
		d->note[0] = 0;
	}
	mutex_unlock(&p9_dbg_lock);
	return len < 0 ? 0 : len;
}

/* ---- mem, regs, text, segment ---- */

/* may the caller look into @t? (ptrace_may_access is not exported) */
int p9_dbg_may_access(struct task_struct *t)
{
	struct mm_struct *mm;
	bool ok;

	if (capable(CAP_SYS_PTRACE))
		return 0;
	if (!uid_eq(task_uid(t), current_uid()))
		return -EPERM;
	mm = get_task_mm(t);
	if (!mm)
		return 0;
	ok = get_dumpable(mm) == SUID_DUMP_USER;	/* not "private" */
	mmput(mm);
	return ok ? 0 : -EPERM;
}

/*
 * The trap number in the Ureg, which libmach names: 3 for a breakpoint
 * ("breakpoint" when an int3 is at the pc), else 64, "system call", as
 * a process stopped by stop or hang is in a system call.  On arm64 the
 * Ureg has the ESR: the class of a BRK or of an SVC.
 */
#ifdef ABI_ARCH_ARM64
#define TYPE_BPT	((u64)ESR_ELx_EC_BRK64 << ESR_ELx_EC_SHIFT)
#define TYPE_SYSCALL	((u64)ESR_ELx_EC_SVC64 << ESR_ELx_EC_SHIFT)
#elif defined(ABI_ARCH_PPC)
/* power: the interrupt vector, a program check (trap) or a system call */
#define TYPE_BPT	0x700
#define TYPE_SYSCALL	0xc00
#elif defined(ABI_ARCH_RISCV)
/* riscv: scause */
#define TYPE_BPT	EXC_BREAKPOINT
#define TYPE_SYSCALL	EXC_SYSCALL
#elif defined(ABI_ARCH_M68K)
/* 68020: the vector offset, of trap #1 (the breakpoint) or trap #0 */
#define TYPE_BPT	(33 * 4)
#define TYPE_SYSCALL	(32 * 4)
#elif defined(ABI_ARCH_MIPS)
/* mips: the Cause register, whose exception code says Bp or Sys */
#define TYPE_BPT	(EXCCODE_BP << CAUSEB_EXCCODE)
#define TYPE_SYSCALL	(EXCCODE_SYS << CAUSEB_EXCCODE)
#else
#define TYPE_BPT	3
#define TYPE_SYSCALL	64
#endif
static u64 stop_type(struct task_struct *t)
{
	struct p9dbg *d;
	u64 type;

	mutex_lock(&p9_dbg_lock);
	d = dbg_get(t, false);
	type = d && d->bpt ? TYPE_BPT : TYPE_SYSCALL;
	mutex_unlock(&p9_dbg_lock);
	return type;
}

#ifdef ABI_ARCH_ARM64
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	memset(u, 0, sizeof(*u));
	memcpy(u->r, r->regs, sizeof(u->r));
	u->sp = r->sp;
	u->pc = r->pc;
	u->psr = r->pstate;
}

static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	memcpy(r->regs, u->r, sizeof(u->r));
	r->sp = u->sp;
	r->pc = u->pc;
	r->pstate = (r->pstate & ~P9_PSR_USER) | (u->psr & P9_PSR_USER);
}
#define UREG_TYPE(u)	((u).type)
#elif defined(ABI_ARCH_PPC)
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	memset(u, 0, sizeof(*u));
	memcpy(u->r, r->gpr, sizeof(u->r));
	u->pc = r->nip;
	u->msr = r->msr;
	u->lr = r->link;
	u->ctr = r->ctr;
	u->xer = r->xer;
	u->cr = r->ccr;
}

/* (all but R13, the thread pointer of the kernel's ABI, and the MSR) */
static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	unsigned long r13 = r->gpr[13];

	memcpy(r->gpr, u->r, sizeof(u->r));
	r->gpr[13] = r13;
	r->nip = u->pc;
	r->link = u->lr;
	r->ctr = u->ctr;
	r->xer = u->xer;
	r->ccr = u->cr;
}
#define UREG_TYPE(u)	((u).cause)
#elif defined(ABI_ARCH_RISCV)
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	memset(u, 0, sizeof(*u));
	memcpy(u->r, ABI_RV_X(r), sizeof(u->r));
	u->status = r->status;
}

static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	memcpy(ABI_RV_X(r), u->r, sizeof(u->r));
}
#define UREG_TYPE(u)	((u).cause)
#elif defined(ABI_ARCH_M68K)
/*
 * d6, d7 and a3-a6 are in the switch_stack below the pt_regs of a task
 * stopped in the kernel, where ptrace finds them too
 */
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	struct switch_stack *sw = (struct switch_stack *)r - 1;

	memset(u, 0, sizeof(*u));
	u->r[0] = r->d0; u->r[1] = r->d1; u->r[2] = r->d2; u->r[3] = r->d3;
	u->r[4] = r->d4; u->r[5] = r->d5; u->r[6] = sw->d6; u->r[7] = sw->d7;
	u->a[0] = r->a0; u->a[1] = r->a1; u->a[2] = r->a2; u->a[3] = sw->a3;
	u->a[4] = sw->a4; u->a[5] = sw->a5; u->a[6] = sw->a6;
	u->sp = u->usp = abi_regs_sp(r);
	u->sr = r->sr;
	u->pc = r->pc;
}

/* (the condition codes of the sr only) */
static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	struct switch_stack *sw = (struct switch_stack *)r - 1;

	r->d0 = u->r[0]; r->d1 = u->r[1]; r->d2 = u->r[2]; r->d3 = u->r[3];
	r->d4 = u->r[4]; r->d5 = u->r[5]; sw->d6 = u->r[6]; sw->d7 = u->r[7];
	r->a0 = u->a[0]; r->a1 = u->a[1]; r->a2 = u->a[2]; sw->a3 = u->a[3];
	sw->a4 = u->a[4]; sw->a5 = u->a[5]; sw->a6 = u->a[6];
	abi_regs_set_sp(r, u->usp);
	r->sr = (r->sr & ~0x1f) | (u->sr & 0x1f);
	r->pc = u->pc;
}
#define UREG_TYPE(u)	((u).vo)
#elif defined(ABI_ARCH_MIPS)
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	int i;

	memset(u, 0, sizeof(*u));
	u->status = r->cp0_status;
	u->pc = r->cp0_epc;
	u->sp = r->regs[29];
	u->cause = r->cp0_cause;
	u->badvaddr = r->cp0_badvaddr;
	u->hi = r->hi;
	u->lo = r->lo;
	u->r31 = r->regs[31];
	u->r30 = r->regs[30];
	for (i = 1; i <= 28; i++)
		P9_UREG_R(u, i) = r->regs[i];
}

/* (the registers of an o32 task hold sign-extended words) */
static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	int i;

	for (i = 1; i <= 28; i++)
		if (i != 26 && i != 27)		/* k0, k1 */
			r->regs[i] = (s32)P9_UREG_R(u, i);
	r->regs[29] = (s32)u->sp;
	r->regs[30] = (s32)u->r30;
	r->regs[31] = (s32)u->r31;
	r->cp0_epc = (s32)u->pc;
	r->hi = (s32)u->hi;
	r->lo = (s32)u->lo;
}
#define UREG_TYPE(u)	((u).cause)
#else
static void regs_to_ureg(struct pt_regs *r, struct p9_ureg *u)
{
	memset(u, 0, sizeof(*u));
	u->ax = r->ax; u->bx = r->bx; u->cx = r->cx; u->dx = r->dx;
	u->si = r->si; u->di = r->di; u->bp = r->bp; u->r8 = r->r8;
	u->r9 = r->r9; u->r10 = r->r10; u->r11 = r->r11; u->r12 = r->r12;
	u->r13 = r->r13; u->r14 = r->r14; u->r15 = r->r15;
	u->pc = r->ip; u->cs = r->cs; u->flags = r->flags;
	u->sp = r->sp; u->ss = r->ss;
}

#define USER_FLAGS	(X86_EFLAGS_CF | X86_EFLAGS_PF | X86_EFLAGS_AF | \
			 X86_EFLAGS_ZF | X86_EFLAGS_SF | X86_EFLAGS_DF | \
			 X86_EFLAGS_OF)

static void ureg_to_regs(struct p9_ureg *u, struct pt_regs *r)
{
	r->ax = u->ax; r->bx = u->bx; r->cx = u->cx; r->dx = u->dx;
	r->si = u->si; r->di = u->di; r->bp = u->bp; r->r8 = u->r8;
	r->r9 = u->r9; r->r10 = u->r10; r->r11 = u->r11; r->r12 = u->r12;
	r->r13 = u->r13; r->r14 = u->r14; r->r15 = u->r15;
	r->ip = u->pc; r->sp = u->sp;
	r->flags = (r->flags & ~USER_FLAGS) | (u->flags & USER_FLAGS);
}
#define UREG_TYPE(u)	((u).type)
#endif

static ssize_t mem_rw(struct task_struct *t, char __user *ubuf, size_t n,
		      loff_t *pos, bool write)
{
	unsigned long addr = *pos;
	size_t done = 0;
	char *kbuf;
	int k;

	kbuf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	while (done < n) {
		size_t c = min_t(size_t, n - done, PAGE_SIZE);

		if (write && copy_from_user(kbuf, ubuf + done, c))
			break;
		k = access_process_vm(t, addr + done, kbuf, c,
				      FOLL_FORCE | (write ? FOLL_WRITE : 0));
		if (k <= 0)
			break;
		if (!write && copy_to_user(ubuf + done, kbuf, k))
			break;
		done += k;
		if (k < c)
			break;
	}
	kfree(kbuf);
	if (!done)
		return -EFAULT;
	*pos += done;
	return done;
}

static ssize_t regs_rw(struct task_struct *t, char __user *ubuf, size_t n,
		       loff_t *pos, bool write)
{
	struct pt_regs *r = task_pt_regs(t);
	struct p9_ureg u;

	if (*pos < 0 || *pos >= sizeof(u))
		return 0;
	n = min_t(size_t, n, sizeof(u) - *pos);
	if (write && !task_is_stopped(t)) {
		p9_errsave_set("not stopped");
		return -EBUSY;
	}
	regs_to_ureg(r, &u);
	UREG_TYPE(u) = stop_type(t);
	if (write) {
		if (copy_from_user((char *)&u + *pos, ubuf, n))
			return -EFAULT;
		ureg_to_regs(&u, r);
	} else if (copy_to_user(ubuf, (char *)&u + *pos, n)) {
		return -EFAULT;
	}
	*pos += n;
	return n;
}

/* the executable of @t, referenced, or NULL */
struct file *p9_dbg_exe(struct task_struct *t)
{
	struct mm_struct *mm = get_task_mm(t);
	struct file *exe = NULL;

	if (mm) {
		rcu_read_lock();
		exe = get_file_rcu(&mm->exe_file);
		rcu_read_unlock();
		mmput(mm);
	}
	return exe;
}

#ifdef ABI_ARCH_ARM64
/*
 * Plan 9's arm64 FPsave is the 32 Q registers, then control (FPCR) and
 * status (FPSR); Linux's NT_PRFPREG the same with FPSR first and 8
 * bytes of padding.  Swapping the two words turns one into the other.
 */
#define FPSAVE	520
#define LFPSAVE	sizeof(struct user_fpsimd_state)
static void fp_swap(char *buf)
{
	u32 *w = (u32 *)(buf + 512), x = w[0];

	w[0] = w[1];
	w[1] = x;
}
#define fp_in	fp_swap
#define fp_out	fp_swap
#elif defined(ABI_ARCH_MIPS)
/*
 * spim's FPsave is f0-f31 and the status as 32-bit words; Linux's
 * NT_PRFPREG of an o32 (FR=0) task 32 doublewords, of which the even
 * ones hold the pairs (f0 in the low word of the first), then FCSR.
 */
#define FPSAVE	(33 * 4)
#define LFPSAVE	(33 * 8)
static void fp_in(char *buf)
{
	u64 *d = (u64 *)buf;
	u32 *w = (u32 *)buf;
	int k;

	for (k = 0; k < 16; k++) {
		u64 v = d[2 * k];

		w[2 * k] = (u32)v;
		w[2 * k + 1] = v >> 32;
	}
	w[32] = w[64];
}

static void fp_out(char *buf)
{
	u64 *d = (u64 *)buf;
	u32 *w = (u32 *)buf;
	int k;

	w[64] = w[32];
	for (k = 15; k >= 0; k--)
		d[2 * k] = (u64)w[2 * k + 1] << 32 | w[2 * k];
}
#elif defined(ABI_ARCH_M68K)
/* (no regsets on m68k but for FDPIC core dumps: fp_regset() is NULL) */
#define FPSAVE	(3 * 4 + 8 * 12)
#define LFPSAVE	FPSAVE
static void fp_in(char *buf) { }
static void fp_out(char *buf) { }
#elif defined(ABI_ARCH_PPC) || defined(ABI_ARCH_RISCV)
/* power's and riscv's FPsave and Linux's NT_PRFPREG: f0-f31, then the
 * FPSCR or fcsr */
#define FPSAVE	(33 * 8)
#define LFPSAVE	FPSAVE
static void fp_in(char *buf) { }
static void fp_out(char *buf) { }
#else
#define FPSAVE	512	/* sizeof(struct fxregs_state), Plan 9's FPsave */
#define LFPSAVE	FPSAVE
static void fp_in(char *buf) { }
static void fp_out(char *buf) { }
#endif

static const struct user_regset *fp_regset(struct task_struct *t)
{
#ifdef ABI_ARCH_M68K
	return NULL;
#else
	const struct user_regset_view *view = task_user_regset_view(t);
	unsigned int i;

	for (i = 0; i < view->n; i++)
		if (view->regsets[i].core_note_type == NT_PRFPREG &&
		    view->regsets[i].n * view->regsets[i].size == LFPSAVE)
			return &view->regsets[i];
	return NULL;
#endif
}

static ssize_t fpregs_rw(struct task_struct *t, char __user *ubuf, size_t n,
			 loff_t *pos, bool write)
{
	const struct user_regset *rs = fp_regset(t);
	char *kbuf;
	int err;

	if (!rs)
		return -ENODEV;
	if (*pos < 0 || *pos >= FPSAVE)
		return 0;
	n = min_t(size_t, n, FPSAVE - *pos);
	if (write && !task_is_stopped(t)) {
		p9_errsave_set("not stopped");
		return -EBUSY;
	}
	kbuf = kzalloc(LFPSAVE, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;
	err = regset_get(t, rs, LFPSAVE, kbuf);
	if (err >= 0) {
		err = 0;
		fp_in(kbuf);
		if (!write) {
			if (copy_to_user(ubuf, kbuf + *pos, n))
				err = -EFAULT;
		} else if (copy_from_user(kbuf + *pos, ubuf, n)) {
			err = -EFAULT;
		} else if (rs->set) {
			/* only whole writes are taken */
			fp_out(kbuf);
			err = rs->set(t, rs, 0, LFPSAVE, kbuf, NULL);
		} else {
			err = -EPERM;
		}
	}
	kfree(kbuf);
	if (err)
		return err;
	*pos += n;
	return n;
}

static ssize_t text_read(struct task_struct *t, char __user *ubuf, size_t n,
			 loff_t *pos)
{
	struct file *exe = p9_dbg_exe(t);
	char *kbuf;
	ssize_t r;

	if (!exe)
		return -ENOENT;
	n = min_t(size_t, n, 64 * 1024);
	kbuf = kvmalloc(n, GFP_KERNEL);
	r = -ENOMEM;
	if (kbuf) {
		r = kernel_read(exe, kbuf, n, pos);
		if (r > 0 && copy_to_user(ubuf, kbuf, r))
			r = -EFAULT;
		kvfree(kbuf);
	}
	fput(exe);
	return r;
}

/* segment: the stack first, as libmach's stacktop() expects */
int p9_dbg_segment(struct task_struct *t, char *buf, size_t n)
{
	struct mm_struct *mm = get_task_mm(t);
	struct vm_area_struct *vma;
	unsigned long sb = 0, st = 0;
	int len = 0;

	if (!mm)
		return 0;
	mmap_read_lock(mm);
	vma = find_vma(mm, mm->start_stack);
	if (vma && vma->vm_start <= mm->start_stack) {
		sb = vma->vm_start;
		st = vma->vm_end;
	}
	mmap_read_unlock(mm);
#define SEG(name, fl, b, e) \
	len += scnprintf(buf + len, n - len, "%-6s %c  %16lx %16lx    1\n", \
			 name, fl, b, e)
	if (st)
		SEG("Stack", ' ', sb, st);
	SEG("Text", 'R', mm->start_code, mm->end_code);
	SEG("Data", ' ', mm->start_data, mm->end_data);
	SEG("Bss", ' ', mm->end_data, mm->brk);
#undef SEG
	mmput(mm);
	return len;
}

ssize_t p9_dbg_rw(struct task_struct *t, int kind, char __user *ubuf,
		  size_t n, loff_t *pos, bool write)
{
	switch (kind) {
	case P9DBG_MEM:
		return mem_rw(t, ubuf, n, pos, write);
	case P9DBG_REGS:
		return regs_rw(t, ubuf, n, pos, write);
	case P9DBG_KREGS:
		return write ? -EPERM : regs_rw(t, ubuf, n, pos, false);
	case P9DBG_FPREGS:
		return fpregs_rw(t, ubuf, n, pos, write);
	case P9DBG_TEXT:
		return write ? -EPERM : text_read(t, ubuf, n, pos);
	}
	return -EINVAL;
}

void p9_dbg_exit(void)
{
	struct p9dbg *d;
	unsigned long i;

	xa_for_each(&p9_dbgs, i, d)
		kfree(d);
	xa_destroy(&p9_dbgs);
}
