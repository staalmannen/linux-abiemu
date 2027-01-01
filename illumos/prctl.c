// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - stopping and tracing processes through /proc ctl
 *
 * illumos debuggers (libproc, truss, mdb) stop a process by writing to
 * its /proc ctl file, and have it stop by itself at the entry or exit
 * of chosen system calls.  Here a stopped LWP (thread) is blocked in
 * the kernel, in il_stop(), until PCRUN; its user registers are then at
 * rest in task_pt_regs() and can be read and written.  It gets there
 *
 *	at a traced system call entry, from illumos_decode() before the
 *	arguments are read (a debugger may change them, or the call);
 *	at a traced exit, from illumos_set_result() with the result set;
 *	for a directed stop (PCSTOP, PCDSTOP), through task work added
 *	with TWA_SIGNAL, which runs on the way back to user mode and
 *	interrupts a sleeping system call (restarted after the stop);
 *	for a traced fault, then a traced signal, through task work that
 *	the signal_generate tracepoint adds: it runs in get_signal()
 *	before the signal is taken.  An ignored signal stops too, and is
 *	then gone; a blocked one stops once it is unblocked, which
 *	ilctl_sig_check() looks for at the end of each system call (only
 *	they change the mask).  A fault or signal the debugger
 *	cleared (PCCFAULT, PCCSIG, PCRUN's PRCFAULT and PRCSIG) is then
 *	taken off the pending set, and one PCSSIG put there is sent.
 *	A thread already in get_signal() past its task work takes the
 *	signal first (signal_deliver notes that), and the work runs just
 *	before the handler would: the stop is then made there, and a
 *	cleared signal's handler is skipped (illumos_sig_deliver()).
 *
 * A process is stopped when all its LWPs are.  An LWP that stops on an
 * event (a signal, fault or system call) directs the others to stop
 * too, as on illumos, unless PR_ASYNC is set; the status file then
 * describes it, as illumos' prchoose() prefers such an LWP.  The state is kept per
 * process, by tgid with the process's start time (an entry of a dead
 * process does not apply to the next one with its pid), and freed with
 * the last reference: the open ctl files, stopped LWPs and queued work.
 *
 * Watchpoints (PCWATCH) are in watch.c.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/task_work.h>
#include <linux/xarray.h>
#include <linux/wait.h>
#include <linux/mutex.h>
#include <linux/kref.h>
#include <linux/tracepoint.h>
#include <trace/events/signal.h>
#include <abiemu/bsd.h>
#include "illumos.h"

/* task_work_add(): sparc64 kernels do not export it, the core finds it */
#ifdef ABI_ARCH_SPARC
#define il_task_work_add	abi_task_work_add
#else
#define il_task_work_add	task_work_add
#endif

static DEFINE_XARRAY(ilctls);
static DEFINE_MUTEX(ilctls_lock);		/* creating and removing */

static void ilctl_free(struct ilctl *c)
{
	struct ilthr *th;
	unsigned long i;

	xa_for_each(&c->thr, i, th)
		kfree(th);
	xa_destroy(&c->thr);
	kfree(c);
}

static void ilctl_free_rcu(struct rcu_head *rcu)
{
	ilctl_free(container_of(rcu, struct ilctl, rcu));
}

static void ilctl_release(struct kref *ref)
{
	struct ilctl *c = container_of(ref, struct ilctl, ref);

	/* unlink now (lookups hold no reference yet), free after rcu */
	xa_cmpxchg(&ilctls, c->tgid, c, NULL, GFP_ATOMIC);
	call_rcu(&c->rcu, ilctl_free_rcu);
}

void ilctl_put(struct ilctl *c)
{
	if (c)
		kref_put(&c->ref, ilctl_release);
}

/* the control state of @t's process, with a reference, or NULL */
struct ilctl *ilctl_find(struct task_struct *t)
{
	struct ilctl *c;

	rcu_read_lock();
	c = xa_load(&ilctls, task_tgid_nr(t));
	if (c && (c->start != t->group_leader->start_time ||
		  !kref_get_unless_zero(&c->ref)))
		c = NULL;
	rcu_read_unlock();
	return c;
}

/* ... created if there is none (for a ctl file being opened) */
struct ilctl *ilctl_get(struct task_struct *t)
{
	struct ilctl *c = ilctl_find(t), *old;

	if (c)
		return c;
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return NULL;
	kref_init(&c->ref);
	c->tgid = task_tgid_nr(t);
	c->start = t->group_leader->start_time;
	spin_lock_init(&c->lock);
	init_waitqueue_head(&c->wq);
	xa_init(&c->thr);
	mutex_init(&c->wmutex);
	mutex_lock(&ilctls_lock);
	old = ilctl_find(t);
	if (old) {
		mutex_unlock(&ilctls_lock);
		kfree(c);
		return old;
	}
	/* an entry left behind by a dead process is replaced */
	old = xa_store(&ilctls, c->tgid, c, GFP_KERNEL);
	mutex_unlock(&ilctls_lock);
	if (xa_is_err(old)) {
		kfree(c);
		return NULL;
	}
	return c;
}

/* module exit: nothing refers to the entries any more */
void ilctl_exit(void)
{
	struct ilctl *c;
	unsigned long i;

	rcu_barrier();
	xa_for_each(&ilctls, i, c)
		ilctl_free(c);
	xa_destroy(&ilctls);
}

/* the record of thread @t, created if @create */
struct ilthr *ilctl_thr(struct ilctl *c, struct task_struct *t, bool create)
{
	struct ilthr *th = xa_load(&c->thr, task_pid_nr(t)), *old;

	if (th || !create)
		return th;
	th = kzalloc(sizeof(*th), GFP_KERNEL);
	if (!th)
		return NULL;
	old = xa_cmpxchg(&c->thr, task_pid_nr(t), NULL, th, GFP_KERNEL);
	if (old) {
		kfree(th);
		return xa_is_err(old) ? NULL : old;
	}
	return th;
}

/*
 * Stop the calling LWP until PCRUN (or SIGKILL).  Other signals wait:
 * a stopped illumos process does not act on them.
 */
#ifdef ABI_ARCH_SPARC
/*
 * A pc a debugger set while the LWP was stopped in a system call's
 * exit (or a new LWP's first return) would be lost: the return has read
 * tnpc already.  It is put in place on the way to user mode, by task
 * work, as the core does its own (core/sparc.c).  On the relay (in a
 * call) the pc is tnpc, see procfs.c.
 */
struct ilpcw {
	struct callback_head	cb;
	unsigned long		tpc, tnpc;
};

static void il_pc_fn(struct callback_head *cb)
{
	struct ilpcw *w = container_of(cb, struct ilpcw, cb);
	struct pt_regs *regs = current_pt_regs();

	regs->tpc = w->tpc;
	regs->tnpc = w->tnpc;
	kfree(w);
}

/* where the LWP goes on in user mode: on the relay, it is in a call */
static void il_pc_final(unsigned long *pc, unsigned long *npc)
{
	struct pt_regs *regs = current_pt_regs();
	unsigned long relay = test_thread_flag(TIF_32BIT) ?
		ABI_TRAMP_ADDR32 + ABI_TRAMP_RELAY32 :
		ABI_TRAMP_ADDR + ABI_TRAMP_RELAY;

	*pc = regs->tpc == relay ? regs->tnpc : regs->tpc;
	*npc = regs->tpc == relay ? regs->tnpc + 4 : regs->tnpc;
}

static void il_pc_keep(unsigned long tpc, unsigned long tnpc)
{
	struct pt_regs *regs = current_pt_regs();
	struct ilpcw *w;

	if (regs->tpc == tpc && regs->tnpc == tnpc)
		return;			/* not changed */
	w = kmalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return;
	il_pc_final(&w->tpc, &w->tnpc);
	init_task_work(&w->cb, il_pc_fn);
	if (abi_task_work_add(current, &w->cb, TWA_RESUME))
		kfree(w);
}

/*
 * PRSTEP.  Linux cannot single-step a sparc64 user task, so the step is
 * made as a debugger would: a ta 1 at each place the instruction at the
 * pc can go on to, taken out again at the next stop.  That is the npc,
 * unless the instruction is a branch with the annul bit, which skips
 * its delay slot when not taken (npc + 4), or always (ba,a: the target).
 */
#define IL_SPARC_BPT	0x91d02001u		/* ta 1 */

void il_step_remove(struct ilthr *th)
{
	u32 cur;
	int i;

	for (i = 0; i < th->nstep; i++)
		/* (only if it is still ours: exec gave it a new image) */
		if (access_process_vm(current, th->stepva[i], &cur, 4,
				      FOLL_FORCE) == 4 && cur == IL_SPARC_BPT)
			access_process_vm(current, th->stepva[i],
					  &th->stepsv[i], 4,
					  FOLL_FORCE | FOLL_WRITE);
	th->nstep = 0;
}

static void il_step_add(struct ilthr *th, unsigned long va)
{
	u32 bpt = IL_SPARC_BPT;
	int i;

	if (test_thread_flag(TIF_32BIT))
		va = (u32)va;
	for (i = 0; i < th->nstep; i++)
		if (th->stepva[i] == va)
			return;
	if (th->nstep == ARRAY_SIZE(th->stepva) ||
	    access_process_vm(current, va, &th->stepsv[th->nstep], 4,
			      FOLL_FORCE) != 4 ||
	    access_process_vm(current, va, &bpt, 4,
			      FOLL_FORCE | FOLL_WRITE) != 4)
		return;
	th->stepva[th->nstep++] = va;
}

void il_step_plant(struct ilthr *th)
{
	unsigned long pc, npc;
	u32 in;

	il_pc_final(&pc, &npc);
	il_step_add(th, npc);
	if (access_process_vm(current, pc, &in, 4, FOLL_FORCE) != 4)
		return;
	if ((in >> 30) == 0 && (in & (1u << 29))) {	/* annulled */
		long d;

		switch ((in >> 22) & 7) {
		case 2: case 6:		/* Bicc, FBfcc: disp22 */
			d = sign_extend64(in & 0x3fffff, 21);
			break;
		case 1: case 5:		/* BPcc, FBPfcc: disp19 */
			d = sign_extend64(in & 0x7ffff, 18);
			break;
		case 3:			/* BPr: d16 */
			d = sign_extend64(((in >> 20) & 3) << 14 |
					  (in & 0x3fff), 15);
			break;
		default:
			return;
		}
		il_step_add(th, npc + 4);
		il_step_add(th, pc + d * 4);
	}
}
#endif

static int dstop_lwps(struct ilctl *c, struct task_struct *only,
		      struct task_struct *skip);

static void il_stop(struct ilctl *c, int why, int what)
{
	struct ilthr *th = ilctl_thr(c, current, true);
	u32 hold[4];
	bool sethold;
	int newsig = 0;
#ifdef ABI_ARCH_SPARC
	unsigned long tpc = current_pt_regs()->tpc;
	unsigned long tnpc = current_pt_regs()->tnpc;
#endif

	if (!th)
		return;
#ifdef ABI_ARCH_SPARC
	if (th->nstep)			/* stopped before the step was done */
		il_step_remove(th);
#endif
	kref_get(&c->ref);
	spin_lock_irq(&c->lock);
	th->stopped = true;
	th->dstop = false;
	th->run = false;
	th->why = why;
	th->what = what;
	spin_unlock_irq(&c->lock);
	/*
	 * An LWP stopping on an event of interest stops the others too, as
	 * on illumos, unless the debugger set PR_ASYNC.
	 */
	/*
	 * (Not this one: the debugger may have seen its stop and set it
	 * running already, and a directed stop would then stop it again.)
	 */
	if (why != IL_PR_REQUESTED && !(READ_ONCE(c->flags) & IL_PR_ASYNC))
		dstop_lwps(c, NULL, current);
	wake_up_all(&c->wq);
	wait_event_killable(c->wq, READ_ONCE(th->run));
#ifdef ABI_ARCH_SPARC
	il_pc_keep(tpc, tnpc);
	ilctl_watch_sync(c);		/* a watch setting made at the stop */
	if (READ_ONCE(th->step) && !fatal_signal_pending(current))
		il_step_plant(th);
#endif
	spin_lock_irq(&c->lock);
	th->stopped = false;
	th->run = false;
	th->why = th->what = 0;
	sethold = th->sethold;
	th->sethold = false;
	memcpy(hold, th->hold, sizeof(hold));
	if (why != IL_PR_SIGNALLED && th->cursig) {
		/* PCSSIG while stopped for something else: sent now */
		newsig = th->cursig;
		th->cursig = 0;
	}
	spin_unlock_irq(&c->lock);
	if (newsig)
		send_sig(illumos_sig_to_linux(newsig), current, 1);
	if (sethold) {		/* PCSHOLD while stopped */
		sigset_t set = { .sig[0] = illumos_sigset_to_linux(hold) };

		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		sigprocmask(SIG_SETMASK, &set, NULL);
		ilctl_sig_check();
	}
	wake_up_all(&c->wq);
	ilctl_put(c);
}

static bool set_has(const u32 *set, int words, unsigned int n)
{
	return n >= 1 && n <= 32U * words &&
	       (set[(n - 1) / 32] & (1U << ((n - 1) % 32)));
}

/* the number of the call starting now (0 is syscall(nr, ...)) */
static unsigned int entry_nr(struct pt_regs *regs)
{
	unsigned int nr = abi_regs_nr(regs);

	return nr ? nr : (unsigned int)abi_regs_arg0(regs);
}

/*
 * From illumos_decode(), before the arguments are read.  Returns 0, 1
 * if the LWP stopped (the registers may have been changed), or 2 if it
 * stopped and PCRUN's PRSABORT aborted the call: it fails with EINTR.
 */
int ilctl_syscall_entry(struct abi_ctx *ctx)
{
	struct ilctl *c = ilctl_find(current);
	struct ilthr *th;
	int stopped = 0;
	unsigned int nr;

	if (likely(!c))
		return 0;
	th = ilctl_thr(c, current, true);
	nr = entry_nr(ctx->regs);
	if (th) {
		/* as illumos keeps them (lwp_ap): a successful exec has
		 * new registers at its exit stop, and a vfork child may
		 * write over a 32-bit caller's stack */
		struct pt_regs *r = ctx->regs;
		u32 a[6];
		int i;

#ifdef ABI_ARCH_SPARC
		(void)a;			/* %o0-%o5 */
		for (i = 0; i < 6; i++)
			th->args[i] = abi_user32(r) ?
				(u32)r->u_regs[UREG_I0 + i] :
				r->u_regs[UREG_I0 + i];
#else
		if (abi_user32(r)) {
			if (copy_from_user(a, (void __user *)(r->sp + 4),
					   sizeof(a)))
				memset(a, 0, sizeof(a));
			for (i = 0; i < 6; i++)
				th->args[i] = a[i];
		} else {
			th->args[0] = r->di; th->args[1] = r->si;
			th->args[2] = r->dx; th->args[3] = r->r10;
			th->args[4] = r->r8; th->args[5] = r->r9;
		}
#endif
		WRITE_ONCE(th->args_nr, nr);
	}
	if (th) {
		WRITE_ONCE(th->sysnr, nr);
		ilctl_watch_entry(c, th);
	}
	if (th && READ_ONCE(th->dstop)) {
		il_stop(c, IL_PR_REQUESTED, 0);
		stopped = 1;
	}
	if (!(th && READ_ONCE(th->abort)) && set_has(c->sysentry, 16, nr)) {
		il_stop(c, IL_PR_SYSENTRY, nr);
		stopped = 1;
	}
	if (th) {
		spin_lock_irq(&c->lock);
		th->sysnr = 0;
		if (th->abort)
			stopped = 2;
		th->abort = false;
		spin_unlock_irq(&c->lock);
	}
	ilctl_put(c);
	return stopped;
}

/* from illumos_set_result(), with the result in the registers */
void ilctl_syscall_exit(struct abi_ctx *ctx)
{
	struct ilctl *c = ilctl_find(current);

	if (likely(!c))
		return;
	ilctl_watch_syscall(c, ctx);	/* the stop comes on the way out */
	if (set_has(c->sysexit, 16, ctx->nr))
		il_stop(c, IL_PR_SYSEXIT, ctx->nr);
	ilctl_sig_check();
	ilctl_put(c);
}

/* the arguments saved at the entry of call @nr, if they were */
bool ilctl_lwp_args(struct ilctl *c, struct task_struct *t, int nr, u64 *a)
{
	struct ilthr *th = ilctl_thr(c, t, false);
	bool ok = false;

	if (!th)
		return false;
	spin_lock_irq(&c->lock);
	if (th->args_nr == nr) {
		memcpy(a, th->args, sizeof(th->args));
		ok = true;
	}
	spin_unlock_irq(&c->lock);
	return ok;
}

/*
 * Inherit-on-fork (PR_FORK): a child forked by a traced process gets
 * the tracing sets and flags, and stops at the exit of its fork(), where
 * truss -f grabs it.  The parent's fork hook (which may not sleep) only
 * notes which control state the child inherits; the child copies it on
 * its first return to user mode.
 */
static DEFINE_XARRAY(il_forked);	/* child tid -> parent's ilctl */

bool ilctl_inherits(void)
{
	struct ilctl *c = ilctl_find(current);
	bool r = c && (READ_ONCE(c->flags) & IL_PR_FORK);

	ilctl_put(c);
	return r;
}

void ilctl_fork_task(struct task_struct *child)
{
	struct ilctl *c = ilctl_find(current);

	if (c && (READ_ONCE(c->flags) & IL_PR_FORK) &&
	    !xa_is_err(xa_store(&il_forked, task_pid_nr(child), c,
				GFP_ATOMIC)))
		return;			/* the child takes the reference */
	ilctl_put(c);
}

void ilctl_fork_return(void)
{
	struct ilctl *p = xa_erase(&il_forked, task_pid_nr(current)), *c;
	bool stop;

	if (!p)
		return;
	c = ilctl_get(current);
	if (!c) {
		ilctl_put(p);
		return;
	}
	spin_lock_irq(&p->lock);
	spin_lock(&c->lock);
	c->flags = p->flags & (IL_PR_FORK | IL_PR_RLC | IL_PR_KLC | IL_PR_ASYNC);
	memcpy(c->sysentry, p->sysentry, sizeof(c->sysentry));
	memcpy(c->sysexit, p->sysexit, sizeof(c->sysexit));
	memcpy(c->sigtrace, p->sigtrace, sizeof(c->sigtrace));
	memcpy(c->flttrace, p->flttrace, sizeof(c->flttrace));
	spin_unlock(&c->lock);
	spin_unlock_irq(&p->lock);
	ilctl_put(p);
	stop = set_has(c->sysexit, 16, ILLUMOS_SYS_forksys);
	if (stop)
		il_stop(c, IL_PR_SYSEXIT, ILLUMOS_SYS_forksys);
	ilctl_put(c);
}

/*
 * A traced vfork is a clone(CLONE_VM) without CLONE_VFORK, so that the
 * parent's exit stop comes first, as illumos stops before vfwait();
 * then the parent waits here until the child has exec'd or exited.
 */
void ilctl_vfwait(struct abi_ctx *ctx, long ret)
{
	struct pid *pid;

	if (!(ctx->flags & IL_F_VFORK) || abi_is_error(ret) || ret <= 0)
		return;
	ctx->flags &= ~IL_F_VFORK;
	pid = find_get_pid(ret);
	if (!pid)
		return;
	for (;;) {
		struct task_struct *t;
		bool done;

		rcu_read_lock();
		t = pid_task(pid, PIDTYPE_PID);
		done = !t || t->exit_state || (t->flags & PF_EXITING) ||
		       READ_ONCE(t->mm) != current->mm;
		rcu_read_unlock();
		if (done || fatal_signal_pending(current))
			break;
		schedule_timeout_killable(1);
	}
	put_pid(pid);
}

/*
 * A successful execve() has no return into the old image: the stop at
 * its exit, which libproc's Pcreate() waits for, happens here, on the
 * way into the new one (from illumos_exec_setup()), with a 0 result.
 */
void ilctl_exec_exit(void)
{
	struct ilctl *c = ilctl_find(current);

	if (likely(!c))
		return;
	ilctl_watch_clear(c);		/* watchpoints do not survive exec */
	if (set_has(c->sysexit, 16, ILLUMOS_SYS_execve))
		il_stop(c, IL_PR_SYSEXIT, ILLUMOS_SYS_execve);
	ilctl_put(c);
}

/* directed stops: task work on the way back to user mode */
struct ilwork {
	struct callback_head	cb;
	struct ilctl		*c;
};

static void il_work(struct callback_head *cb)
{
	struct ilwork *w = container_of(cb, struct ilwork, cb);
	struct ilctl *c = w->c;
	struct ilthr *th;

	kfree(w);
	th = ilctl_thr(c, current, false);
	if (th && READ_ONCE(th->dstop) && !(current->flags & PF_EXITING))
		il_stop(c, IL_PR_REQUESTED, 0);
	ilctl_put(c);
}

/* the threads of @c's process (or @only), with references */
static int threads_of(struct ilctl *c, struct task_struct *only,
		      struct task_struct ***out)
{
	struct task_struct *p, *t, **ts;
	int n = 0, max;

	if (only) {
		ts = kmalloc(sizeof(*ts), GFP_KERNEL);
		if (!ts)
			return -ENOMEM;
		get_task_struct(only);
		ts[0] = only;
		*out = ts;
		return 1;
	}
	rcu_read_lock();
	p = pid_task(find_pid_ns(c->tgid, &init_pid_ns), PIDTYPE_PID);
	max = p ? get_nr_threads(p) + 8 : 0;
	rcu_read_unlock();
	if (!max)
		return -ESRCH;
	ts = kmalloc_array(max, sizeof(*ts), GFP_KERNEL);
	if (!ts)
		return -ENOMEM;
	rcu_read_lock();
	p = pid_task(find_pid_ns(c->tgid, &init_pid_ns), PIDTYPE_PID);
	if (p && p->group_leader->start_time == c->start)
		for_each_thread(p, t) {
			if (n == max)
				break;
			get_task_struct(t);
			ts[n++] = t;
		}
	rcu_read_unlock();
	if (!n) {
		kfree(ts);
		return -ESRCH;
	}
	*out = ts;
	return n;
}

static void threads_put(struct task_struct **ts, int n)
{
	while (n--)
		put_task_struct(ts[n]);
	kfree(ts);
}

/* direct the LWPs (all, or @only), but not @skip, to stop */
static int dstop_lwps(struct ilctl *c, struct task_struct *only,
		      struct task_struct *skip)
{
	struct task_struct **ts;
	struct ilthr *th;
	struct ilwork *w;
	int n, i;
	bool queue;

	n = threads_of(c, only, &ts);
	if (n < 0)
		return n;
	for (i = 0; i < n; i++) {
		if (ts[i] == skip || (ts[i]->flags & PF_EXITING))
			continue;
		th = ilctl_thr(c, ts[i], true);
		if (!th)
			continue;
		spin_lock_irq(&c->lock);
		queue = !th->stopped && !th->dstop;
		if (queue)
			th->dstop = true;
		spin_unlock_irq(&c->lock);
		if (!queue)
			continue;
		w = kmalloc(sizeof(*w), GFP_KERNEL);
		if (!w) {
			th->dstop = false;
			continue;
		}
		w->c = c;
		kref_get(&c->ref);
		init_task_work(&w->cb, il_work);
		if (il_task_work_add(ts[i], &w->cb, TWA_SIGNAL)) {
			th->dstop = false;		/* exiting */
			kfree(w);
			ilctl_put(c);
		}
	}
	threads_put(ts, n);
	return 0;
}

/* PCDSTOP: direct the LWPs (all, or @only) to stop */
int ilctl_dstop(struct ilctl *c, struct task_struct *only)
{
	return dstop_lwps(c, only, NULL);
}

/* all the LWPs (or @only) stopped?  -ESRCH: the process is gone */
static int all_stopped(struct ilctl *c, struct task_struct *only)
{
	struct task_struct **ts;
	struct ilthr *th;
	int n, i, ret = 1, live = 0;

	n = threads_of(c, only, &ts);
	if (n < 0)
		return n;
	for (i = 0; i < n; i++) {
		if (ts[i]->exit_state || (ts[i]->flags & PF_EXITING))
			continue;		/* going: it will not stop */
		live++;
		th = ilctl_thr(c, ts[i], false);
		if (!th || !READ_ONCE(th->stopped))
			ret = 0;
	}
	threads_put(ts, n);
	return live ? ret : -ESRCH;
}

/* PCWSTOP and PCTWSTOP (@msec > 0): wait for the stop */
int ilctl_wstop(struct ilctl *c, struct task_struct *only, long msec)
{
	unsigned long end = jiffies + msecs_to_jiffies(msec);
	int r;

	for (;;) {
		r = all_stopped(c, only);
		if (r)
			return r < 0 ? -ENOENT : 0;
		if (msec > 0 && time_after_eq(jiffies, end))
			return 0;		/* timed out: not an error */
		/* recheck now and then: a process may die meanwhile */
		if (wait_event_interruptible_timeout(c->wq,
				all_stopped(c, only) != 0, HZ / 10) < 0)
			return -EINTR;
	}
}

/*
 * PRSTEP: the stopped LWP @t runs one instruction.  The x86 trap flag
 * makes the CPU raise a debug exception after it, which Linux sends as
 * SIGTRAP/TRAP_TRACE: FLTTRACE, where il_sig_work() takes the flag off
 * again.
 */
int ilctl_step(struct ilctl *c, struct task_struct *t)
{
	struct ilthr *th;

	spin_lock_irq(&c->lock);
	th = xa_load(&c->thr, task_pid_nr(t));
	if (!th || !th->stopped) {
		spin_unlock_irq(&c->lock);
		return -EBUSY;
	}
	th->step = true;
#ifndef ABI_ARCH_SPARC		/* (sparc: il_step_plant() when it runs) */
	task_pt_regs(t)->flags |= X86_EFLAGS_TF;
#endif
	spin_unlock_irq(&c->lock);
	return 0;
}

/* PCRUN: let the stopped LWPs (all, or @only) go */
int ilctl_run(struct ilctl *c, struct task_struct *only, unsigned long flags)
{
	struct task_struct **ts;
	struct ilthr *th;
	int n, i;

	n = threads_of(c, only, &ts);
	if (n < 0)
		return n;
	spin_lock_irq(&c->lock);
	for (i = 0; i < n; i++) {
		th = xa_load(&c->thr, task_pid_nr(ts[i]));
		if (!th)
			continue;
		th->dstop = false;
		if (th->stopped && (flags & IL_PRCSIG))
			th->cursig = 0;
		if (th->stopped && (flags & IL_PRCFAULT))
			th->curflt = 0;
		/* abort the call it stopped at the entry of: EINTR */
		if (th->stopped && th->sysnr && (flags & IL_PRSABORT))
			th->abort = true;
		if (th->stopped) {
			/* running from now on: a PCWSTOP that follows waits
			 * for the next stop, not this one (the LWP may not
			 * have woken up yet) */
			th->run = true;
			th->stopped = false;
			th->why = th->what = 0;
		}
	}
	spin_unlock_irq(&c->lock);
	wake_up_all(&c->wq);
	threads_put(ts, n);
	if (flags & IL_PRSTOP)
		return ilctl_dstop(c, only);
	return 0;
}

/* how @t stands, for lwpstatus */
void ilctl_lwp_state(struct ilctl *c, struct task_struct *t, int *flags,
		     int *why, int *what, int *sysnr)
{
	struct ilthr *th = ilctl_thr(c, t, false);

	if (!th)
		return;
	spin_lock_irq(&c->lock);
	if (th->stopped) {
		*flags = IL_PR_STOPPED | IL_PR_ISTOP;
		*why = th->why;
		*what = th->what;
		*sysnr = th->sysnr;
	}
	if (th->dstop)
		*flags |= IL_PR_DSTOP;
	spin_unlock_irq(&c->lock);
}

/* a stopped LWP of the process, with a reference, or NULL */
struct task_struct *ilctl_stopped_lwp(struct ilctl *c)
{
	struct task_struct **ts, *r = ilctl_agent(c);
	struct ilthr *th;
	int n, i;

	if (r) {		/* the agent, while there is one */
		if (ilctl_is_stopped(c, r))
			return r;
		put_task_struct(r);
		r = NULL;
	}
	n = threads_of(c, NULL, &ts);
	if (n < 0)
		return NULL;
	/* as illumos' prchoose(): one stopped on an event, else any */
	for (i = 0; i < n && !r; i++) {
		th = ilctl_thr(c, ts[i], false);
		if (th && READ_ONCE(th->stopped) &&
		    READ_ONCE(th->why) != IL_PR_REQUESTED) {
			r = ts[i];
			get_task_struct(r);
		}
	}
	for (i = 0; i < n && !r; i++) {
		th = ilctl_thr(c, ts[i], false);
		if (th && READ_ONCE(th->stopped)) {
			r = ts[i];
			get_task_struct(r);
		}
	}
	threads_put(ts, n);
	return r;
}

bool ilctl_is_stopped(struct ilctl *c, struct task_struct *t)
{
	struct ilthr *th = ilctl_thr(c, t, false);

	return th && READ_ONCE(th->stopped);
}

/*
 * The agent LWP (PCAGENT).  A debugger makes a stopped process do system
 * calls through it (libproc's Psyscall(): pfiles asks what each file
 * descriptor is).  It is a new thread, and only the process itself can
 * make one: a stopped LWP is sent through the trampoline's
 * ABI_TRAMP_CALL with every signal held, clones the agent there
 * (illumos_tramp_call()), gets its own registers back and stops again.
 * The agent starts stopped with the registers PCAGENT gave, every signal
 * held, and is gone when it calls lwp_exit, as on illumos.
 */

/* the agent, with a reference, or NULL */
struct task_struct *ilctl_agent(struct ilctl *c)
{
	struct task_struct *t;
	pid_t tid = READ_ONCE(c->ag_tid);

	if (!tid)
		return NULL;
	rcu_read_lock();
	t = pid_task(find_pid_ns(tid, &init_pid_ns), PIDTYPE_PID);
	if (t && (task_tgid_nr(t) != c->tgid || (t->flags & PF_EXITING)))
		t = NULL;
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	return t;
}

static bool agent_settled(struct ilctl *c, struct task_struct *rep)
{
	struct task_struct *ag;
	bool ok;

	if (READ_ONCE(c->ag_state) == IL_AG_FAILED)
		return true;
	if (READ_ONCE(c->ag_state) != IL_AG_READY || !ilctl_is_stopped(c, rep))
		return false;
	ag = ilctl_agent(c);
	ok = ag && ilctl_is_stopped(c, ag);
	if (ag)
		put_task_struct(ag);
	return ok;
}

/* PCAGENT, on a stopped process: returns when the agent is stopped */
int ilctl_agent_create(struct ilctl *c, const struct pt_regs *regs,
		       unsigned long fsbase)
{
	struct task_struct **ts, *rep = NULL, *ag;
	struct ilthr *th;
	int n, i, err;
	long left;

	ag = ilctl_agent(c);
	if (ag) {
		put_task_struct(ag);
		return -EBUSY;
	}
	if (READ_ONCE(c->ag_state) == IL_AG_CLONING)
		return -EBUSY;
	n = threads_of(c, NULL, &ts);
	if (n < 0)
		return n;
	/*
	 * The cloner: a stopped LWP that is not inside a system call (at
	 * an entry stop the call goes on when it runs).  All must be
	 * stopped, as illumos wants.
	 */
	err = 0;
	for (i = 0; i < n; i++) {
		if (ts[i]->exit_state || (ts[i]->flags & PF_EXITING))
			continue;
		th = ilctl_thr(c, ts[i], false);
		if (!th || !READ_ONCE(th->stopped)) {
			err = -EBUSY;
			break;
		}
		if (!rep && th->why != IL_PR_SYSENTRY)
			rep = ts[i];
	}
	if (!err && !rep)
		err = -EBUSY;
	if (err) {
		threads_put(ts, n);
		return err;
	}
	get_task_struct(rep);
	threads_put(ts, n);

	th = ilctl_thr(c, rep, false);
	spin_lock_irq(&c->lock);
	c->ag_saved = *task_pt_regs(rep);
	c->ag_regs = *regs;
	c->ag_fsbase = fsbase;
	c->ag_mask = rep->blocked;		/* stable: it is stopped */
	c->ag_rep = task_pid_nr(rep);
	c->ag_tid = 0;
	c->ag_state = IL_AG_CLONING;
	/* nothing may run in between: hold every signal on the way */
	memset(th->hold, 0xff, sizeof(th->hold));
	th->sethold = true;
	spin_unlock_irq(&c->lock);
	/* the 32-bit stub (int $0x80, ta 0x10) for a 32-bit process */
#ifdef ABI_ARCH_SPARC
	{
		struct pt_regs *rr = task_pt_regs(rep);

		rr->tpc = test_tsk_thread_flag(rep, TIF_32BIT) ?
			  ABI_TRAMP_CALL32 : ABI_TRAMP_CALL;
		rr->tnpc = rr->tpc + 4;
		rr->tstate &= ~TSTATE_SYSCALL;	/* no restart */
	}
#else
	task_pt_regs(rep)->ip = abi_user32(task_pt_regs(rep)) ?
				ABI_TRAMP_CALL32 : ABI_TRAMP_CALL;
	task_pt_regs(rep)->orig_ax = -1;
#endif

	err = ilctl_run(c, rep, 0);
	if (!err) {
		left = wait_event_killable_timeout(c->wq,
				agent_settled(c, rep), 10 * HZ);
		if (left < 0)
			err = left;
		else if (!left || READ_ONCE(c->ag_state) != IL_AG_READY)
			err = -EAGAIN;
	}
	if (err && READ_ONCE(c->ag_state) == IL_AG_CLONING) {
		/* it never got there: put it back as it was */
		spin_lock_irq(&c->lock);
		c->ag_state = IL_AG_NONE;
		spin_unlock_irq(&c->lock);
	}
	put_task_struct(rep);
	return err;
}

/* the cloner's return from its clone(): back to itself, and stop */
static long agent_clone_post(struct abi_ctx *ctx, long ret)
{
	struct ilctl *c = ilctl_find(current);

	if (!c)
		return ret;
#ifdef ABI_ARCH_SPARC
	{
		/*
		 * back where it stopped, by task work: the pc and npc stay
		 * the trap's (the core resumes a call at a changed tnpc + 4)
		 */
		unsigned long tpc = ctx->regs->tpc, tnpc = ctx->regs->tnpc;

		*ctx->regs = c->ag_saved;
		ctx->regs->tpc = tpc;
		ctx->regs->tnpc = tnpc;
		ctx->regs->tstate &= ~TSTATE_SYSCALL;
		abi_sparc_resume_at(ctx, c->ag_saved.tpc, c->ag_saved.tnpc);
	}
#else
	*ctx->regs = c->ag_saved;
	ctx->regs->orig_ax = -1;
#endif
	ctx->flags |= ABI_F_NORESULT;
	sigprocmask(SIG_SETMASK, &c->ag_mask, NULL);
	spin_lock_irq(&c->lock);
	if (abi_is_error(ret)) {
		c->ag_tid = 0;
		c->ag_state = IL_AG_FAILED;
	} else {
		c->ag_state = IL_AG_READY;
	}
	spin_unlock_irq(&c->lock);
	if (!abi_is_error(ret))
		abi_lwp_detach(ret);	/* nobody lwp_wait()s for it */
	ilctl_dstop(c, current);
	wake_up_all(&c->wq);
	ilctl_put(c);
	return ret;
}

/* a "syscall" at ABI_TRAMP_CALL: the cloner, sent by ilctl_agent_create() */
long illumos_tramp_call(struct abi_ctx *ctx)
{
	struct ilctl *c = ilctl_find(current);
	long ret = -EINVAL;

	if (!c)
		return ret;
	if (READ_ONCE(c->ag_state) == IL_AG_CLONING &&
	    c->ag_rep == task_pid_nr(current)) {
		u32 all[2] = { ~0U, ~0U };

		ctx->priv[0] = illumos_sigset_to_linux(all);
		ctx->priv[1] = 0;		/* no id to store */
		ctx->priv[2] = 0;		/* not held: it stops itself */
		ctx->flags |= IL_F_AGENT;
		ctx->post = agent_clone_post;
#ifdef ABI_ARCH_SPARC
		ctx->flags |= BSD_F_RA;
		ctx->priv[5] = c->ag_regs.u_regs[UREG_I7];	/* %o7 */
		ret = abi_bsd_clone_thread(ctx, c->ag_regs.tpc,
					   c->ag_regs.u_regs[UREG_I0],
					   c->ag_regs.u_regs[UREG_FP],
					   c->ag_fsbase, 0, 0, false);
#else
		ctx->priv[5] = c->ag_regs.bp;
		ret = abi_bsd_clone_thread(ctx, c->ag_regs.ip, c->ag_regs.di,
					   c->ag_regs.sp, c->ag_fsbase, 0, 0,
					   false);
#endif
	}
	ilctl_put(c);
	return ret;
}

/* fork hooks, in the cloner: the agent's registers ... */
bool ilctl_agent_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
	struct ilctl *c;
	struct pt_regs *a;

	if (!(parent->flags & IL_F_AGENT))
		return false;
	c = ilctl_find(current);
	if (!c)
		return false;
	a = &c->ag_regs;
#ifdef ABI_ARCH_SPARC
	{
		int i;

		/* %g1-%o7 (%g7 and the stack: clone() set them the same) */
		for (i = 1; i < 16; i++)
			child->u_regs[i] = a->u_regs[i];
		child->y = a->y;
		child->tstate = (child->tstate & ~(TSTATE_ICC | TSTATE_XCC)) |
				(a->tstate & (TSTATE_ICC | TSTATE_XCC));
		abi_regs_set_pc(child, a->tpc);
	}
#else
	child->r15 = a->r15; child->r14 = a->r14; child->r13 = a->r13;
	child->r12 = a->r12; child->r11 = a->r11; child->r10 = a->r10;
	child->r9 = a->r9; child->r8 = a->r8; child->di = a->di;
	child->si = a->si; child->bp = a->bp; child->bx = a->bx;
	child->dx = a->dx; child->cx = a->cx; child->ax = a->ax;
	child->ip = a->ip; child->sp = a->sp;
	child->flags = (child->flags & ~0xcd5UL) | (a->flags & 0xcd5UL);
	child->orig_ax = -1;
#endif
	ilctl_put(c);
	return true;
}

/* ... and which thread it is, before it runs */
void ilctl_agent_fork_task(struct abi_ctx *parent, struct task_struct *child)
{
	struct ilctl *c;

	if (!(parent->flags & IL_F_AGENT))
		return;
	c = ilctl_find(current);
	if (!c)
		return;
	spin_lock_irq(&c->lock);
	c->ag_tid = task_pid_nr(child);
	spin_unlock_irq(&c->lock);
	ilctl_put(c);
}

/* in a new LWP, before user mode: the agent stops at once */
void ilctl_agent_fork_return(void)
{
	struct ilctl *c = ilctl_find(current);

	if (likely(!c))
		return;
	if (READ_ONCE(c->ag_tid) == task_pid_nr(current))
		il_stop(c, IL_PR_REQUESTED, 0);
	ilctl_put(c);
}

/* lwp_exit: the agent is gone */
void ilctl_agent_exit(void)
{
	struct ilctl *c = ilctl_find(current);

	if (likely(!c))
		return;
	spin_lock_irq(&c->lock);
	if (c->ag_tid == task_pid_nr(current)) {
		c->ag_tid = 0;
		c->ag_state = IL_AG_NONE;
	}
	spin_unlock_irq(&c->lock);
	wake_up_all(&c->wq);
	ilctl_put(c);
}

/* PCSHOLD: the held signals, set when the (stopped) LWP goes on */
int ilctl_set_hold(struct ilctl *c, struct task_struct *t, const u32 *hold)
{
	struct ilthr *th = ilctl_thr(c, t, false);
	int ret = -EBUSY;

	if (!th)
		return ret;
	spin_lock_irq(&c->lock);
	if (th->stopped) {
		memcpy(th->hold, hold, sizeof(th->hold));
		th->sethold = true;
		ret = 0;
	}
	spin_unlock_irq(&c->lock);
	return ret;
}

/*
 * The last ctl file opened for writing is closed: the tracing sets are
 * cleared, and the process is killed (PR_KLC) or set running (PR_RLC),
 * as illumos does.  Without either it stays stopped.
 */
void ilctl_last_close(struct ilctl *c)
{
	u32 flags = c->flags;

	ilctl_watch_clear(c);
	memset(c->sysentry, 0, sizeof(c->sysentry));
	memset(c->sysexit, 0, sizeof(c->sysexit));
	memset(c->sigtrace, 0, sizeof(c->sigtrace));
	memset(c->flttrace, 0, sizeof(c->flttrace));
	c->flags &= ~(IL_PR_RLC | IL_PR_KLC);
	if (flags & IL_PR_KLC) {
		rcu_read_lock();
		kill_pid(find_pid_ns(c->tgid, &init_pid_ns), SIGKILL, 1);
		rcu_read_unlock();
	} else if (flags & IL_PR_RLC) {
		ilctl_run(c, NULL, 0);
	}
}

/*
 * Signal and fault stops.  The signal_generate tracepoint runs in the
 * sender, often with the target's siglock held and interrupts off: it
 * only checks the traced sets (under RCU, no reference) and adds task
 * work to the target, which runs in the target's get_signal(), before
 * the signal is dequeued, where it may sleep.
 */
struct ilsigw {
	struct callback_head	cb;
	int			sig;	/* Linux number */
	int			flt;	/* illumos fault, if one */
	bool			wpg;	/* a page watch fault (pagewatch.c) */
	bool			ign;	/* ignored: it is not pending */
	kernel_siginfo_t	info;
};

#define FLTILL		1
#define FLTPRIV		2
#define FLTBPT		3
#define FLTTRACE	4
#define FLTACCESS	5
#define FLTBOUNDS	6
#define FLTIOVF		7
#define FLTIZDIV	8
#define FLTFPE		9
#define FLTWATCH	12

/* the illumos fault a signal from the kernel stands for, or 0 */
static int fault_of(int sig, const kernel_siginfo_t *info)
{
	int code = info->si_code;

	if (code <= 0 && code != SI_KERNEL)
		return 0;			/* sent by a process */
	switch (sig) {
	case SIGTRAP:
		return code == TRAP_TRACE ? FLTTRACE :
		       code == TRAP_HWBKPT ? FLTWATCH : FLTBPT;
	case SIGSEGV:
		return code == SEGV_ACCERR ? FLTACCESS : FLTBOUNDS;
	case SIGBUS:
		return FLTACCESS;
	case SIGILL:
		return code == ILL_PRVOPC || code == ILL_PRVREG ? FLTPRIV : FLTILL;
	case SIGFPE:
		return code == FPE_INTDIV ? FLTIZDIV :
		       code == FPE_INTOVF ? FLTIOVF : FLTFPE;
	}
	return 0;
}

/* is @sig still waiting for the current thread, and not blocked? */
static bool sig_waiting(int sig)
{
	bool r;

	spin_lock_irq(&current->sighand->siglock);
	r = !sigismember(&current->blocked, sig) &&
	    (sigismember(&current->pending.signal, sig) ||
	     sigismember(&current->signal->shared_pending.signal, sig));
	spin_unlock_irq(&current->sighand->siglock);
	return r;
}

/* take @sig off the current thread's (or process's) pending set */
static void sig_discard(int sig)
{
	kernel_siginfo_t info;
	enum pid_type type;
	sigset_t others;

	sigfillset(&others);
	sigdelset(&others, sig);
	spin_lock_irq(&current->sighand->siglock);
	dequeue_signal(&others, &info, &type);
	spin_unlock_irq(&current->sighand->siglock);
}

/* a signal that is not to be acted on: pending, or already taken */
static void sig_drop(struct ilctl *c, struct ilthr *th, int sig, bool taken)
{
	if (!taken) {
		sig_discard(sig);
		return;
	}
	spin_lock_irq(&c->lock);
	th->dropsig = sig;
	spin_unlock_irq(&c->lock);
}

/* illumos_sig_deliver(): is this delivery of @lsig one to skip? */
bool ilctl_drop_delivery(int lsig)
{
	struct ilctl *c = ilctl_find(current);
	struct ilthr *th;
	bool drop = false;

	if (!c)
		return false;
	th = ilctl_thr(c, current, false);
	if (th) {
		spin_lock_irq(&c->lock);
		if (th->dropsig == lsig) {
			th->dropsig = 0;
			drop = true;
		}
		spin_unlock_irq(&c->lock);
	}
	ilctl_put(c);
	return drop;
}

/* the pc of the instruction that trapped (on sparc, not where it goes) */
static unsigned long il_trap_pc(void)
{
#ifdef ABI_ARCH_SPARC
	return task_pt_regs(current)->tpc;
#else
	return abi_regs_pc(task_pt_regs(current));
#endif
}

static void il_sig_work(struct callback_head *cb)
{
	struct ilsigw *w = container_of(cb, struct ilsigw, cb);
	struct ilctl *c = ilctl_find(current);
	struct ilthr *th;
	int isig = illumos_sig_from_linux(w->sig), nsig;
	bool cleared, taken = false, ign = false;

	if (c) {
		ign = test_and_clear_bit(w->sig - 1, &c->sigign);
		if (!w->ign) {
			clear_bit(w->sig - 1, &c->sigq);
			taken = test_and_clear_bit(w->sig - 1, &c->sigdlv);
		}
	}
	if (!c || (current->flags & PF_EXITING) ||
	    (!taken && !ign && !sig_waiting(w->sig)))
		goto out;
#ifndef ABI_ARCH_SPARC		/* (sparc: the notifier emulates them) */
	/* the fast trap is a SIGSEGV that illumos_trap() emulates */
	if (w->sig == SIGSEGV && w->info.si_code == SI_KERNEL &&
	    illumos_is_fasttrap(task_pt_regs(current)->ip)) {
		set_bit(w->sig - 1, &c->sigok);
		goto out;
	}
#endif
	th = ilctl_thr(c, current, true);
	if (!th)
		goto out;
#ifdef ABI_ARCH_SPARC
	if (w->wpg) {			/* a watched page, or a step over one */
		switch (ilctl_watch_fault(c, th, w->sig, &w->info)) {
		case IL_WF_DROP:
			sig_drop(c, th, w->sig, taken);
			goto out;
		case IL_WF_TRACE:	/* that step was the debugger's too */
			th->step = false;
			w->flt = set_has(c->flttrace, 4, FLTTRACE) ? FLTTRACE : 0;
			w->info.si_code = TRAP_TRACE;
			break;
		}
	}
	if (w->sig == SIGTRAP && th->step && th->nstep) {
		unsigned long pc = il_trap_pc();
		int i;

		for (i = 0; i < th->nstep; i++)
			if (th->stepva[i] == pc)
				break;
		if (i < th->nstep) {	/* the step's own ta 1: FLTTRACE */
			il_step_remove(th);
			th->step = false;
			w->flt = FLTTRACE;
			w->info.si_code = TRAP_TRACE;
		}
	}
#else				/* (sparc: ta 1 leaves the pc on itself) */
	if (w->sig == SIGTRAP && w->info.si_code == TRAP_TRACE && th->step) {
		/* the single step we asked for is done */
		task_pt_regs(current)->flags &= ~X86_EFLAGS_TF;
		th->step = false;
	} else if (w->flt == FLTBPT && w->info.si_code == SI_KERNEL &&
		   (READ_ONCE(c->flags) & IL_PR_BPTADJ)) {
		/* int3 leaves the pc after itself; illumos moves it back */
		task_pt_regs(current)->ip--;
	}
#endif
	if (w->flt && set_has(c->flttrace, 4, w->flt)) {
		kernel_siginfo_t fi = w->info;

		/* pr_info at a fault stop: the trap's own details (mdb steps
		 * over a breakpoint only if si_addr is the pc) */
		if (w->sig == SIGTRAP && w->flt == FLTWATCH) {
			fi.si_code = th->wcode;	/* watch.c: si_addr is set */
		} else if (w->sig == SIGTRAP) {
			fi.si_code = w->flt == FLTTRACE ? TRAP_TRACE : TRAP_BRKPT;
			fi.si_addr = (void __user *)il_trap_pc();
		}
		spin_lock_irq(&c->lock);
		th->curflt = w->flt;
		th->info = fi;
		spin_unlock_irq(&c->lock);
		il_stop(c, IL_PR_FAULTED, w->flt);
		spin_lock_irq(&c->lock);
		cleared = !th->curflt;
		th->curflt = 0;
		spin_unlock_irq(&c->lock);
		if (cleared) {		/* no fault, so no signal */
			sig_drop(c, th, w->sig, taken);
			goto out;
		}
	}
	if (isig && set_has(c->sigtrace, 4, isig)) {
		spin_lock_irq(&c->lock);
		th->cursig = isig;
		th->info = w->info;
		spin_unlock_irq(&c->lock);
		il_stop(c, IL_PR_SIGNALLED, isig);
		spin_lock_irq(&c->lock);
		nsig = th->cursig;
		th->cursig = 0;
		spin_unlock_irq(&c->lock);
		if (nsig != isig) {	/* cleared, or PCSSIG put another */
			if (!ign)
				sig_drop(c, th, w->sig, taken);
			if (nsig)
				send_sig(illumos_sig_to_linux(nsig), current, 1);
		} else if (!ign && !taken) {
			set_bit(w->sig - 1, &c->sigok);
		}
	}
out:
	ilctl_put(c);
	kfree(w);
}

/* have @t stop for @sig before it goes back to user mode (atomic) */
static bool il_sig_queue(struct task_struct *t, int sig, int flt, bool wpg,
			 bool ign, const kernel_siginfo_t *info)
{
	struct ilsigw *w = kmalloc(sizeof(*w), GFP_ATOMIC);

	if (!w)
		return false;
	init_task_work(&w->cb, il_sig_work);
	w->sig = sig;
	w->flt = flt;
	w->wpg = wpg;
	w->ign = ign;
	w->info = *info;
	if (il_task_work_add(t, &w->cb, TWA_SIGNAL)) {
		kfree(w);
		return false;
	}
	return true;
}

/*
 * Signals that became takeable with no probe to tell: sent while blocked,
 * and now unblocked.  At the end of a system call, where the mask
 * changes, and before get_signal(), so before a default action too.
 */
void ilctl_sig_check(void)
{
	struct ilctl *c = ilctl_find(current);
	unsigned long pend;
	int i, sig, isig;

	if (likely(!c))
		return;
	spin_lock_irq(&current->sighand->siglock);
	pend = (current->pending.signal.sig[0] |
		current->signal->shared_pending.signal.sig[0]) &
	       ~current->blocked.sig[0] &
	       ~(sigmask(SIGKILL) | sigmask(SIGSTOP));
	for_each_set_bit(i, &pend, BITS_PER_LONG) {
		struct sigpending *p;
		struct sigqueue *q;
		kernel_siginfo_t ki;

		sig = i + 1;
		isig = illumos_sig_from_linux(sig);
		if (!isig || !set_has(c->sigtrace, 4, isig) ||
		    test_bit(i, &c->sigok) || test_and_set_bit(i, &c->sigq))
			continue;
		clear_siginfo(&ki);
		ki.si_signo = sig;
		ki.si_code = SI_USER;
		p = sigismember(&current->pending.signal, sig) ?
		    &current->pending : &current->signal->shared_pending;
		list_for_each_entry(q, &p->list, list) {
			if (q->info.si_signo == sig) {
				ki = q->info;
				break;
			}
		}
		if (!il_sig_queue(current, sig, 0, false, false, &ki))
			clear_bit(i, &c->sigq);
	}
	spin_unlock_irq(&current->sighand->siglock);
	ilctl_put(c);
}

static void il_sig_probe(void *data, int sig, struct kernel_siginfo *info,
			 struct task_struct *t, int group, int result)
{
	struct ilctl *c;
	kernel_siginfo_t ki;
	int isig, flt = 0;
	bool want = false, wpg = false, ign = result == TRACE_SIGNAL_IGNORED;

	if ((result != TRACE_SIGNAL_DELIVERED &&
	     result != TRACE_SIGNAL_LOSE_INFO && !ign) || sig == SIGKILL ||
	    sig == SIGSTOP || sig < 1 || sig > BITS_PER_LONG)
		return;
	if (sigismember(&t->blocked, sig)) {
		/*
		 * Another thread may have been woken for it instead (siglock
		 * is held).  Blocked in all, it waits for ilctl_sig_check().
		 */
		if (group)
			t = t->signal->curr_target;
		if (!group || !t || sigismember(&t->blocked, sig))
			return;
	}
	if (t->flags & PF_EXITING)
		return;
	if (info == SEND_SIG_NOINFO || info == SEND_SIG_PRIV) {
		clear_siginfo(&ki);
		ki.si_signo = sig;
		ki.si_code = info == SEND_SIG_PRIV ? SI_KERNEL : SI_USER;
	} else {
		ki = *info;
	}
	isig = illumos_sig_from_linux(sig);
	rcu_read_lock();
	c = xa_load(&ilctls, task_tgid_nr(t));
	if (c && c->start == t->group_leader->start_time) {
		unsigned long *bits = ign ? &c->sigign : &c->sigq;

		if (!ign) {
			clear_bit(sig - 1, &c->sigok);
			flt = fault_of(sig, &ki);
			if (flt && !set_has(c->flttrace, 4, flt))
				flt = 0;
			wpg = t == current && ilctl_watch_fault_probe(c, sig, &ki);
		}
		want = wpg || flt || (isig && set_has(c->sigtrace, 4, isig));
		/* (an ignored one is not pending: one stop at a time) */
		if (want && !(test_and_set_bit(sig - 1, bits) && ign) &&
		    !il_sig_queue(t, sig, flt, wpg, ign, &ki))
			clear_bit(sig - 1, bits);
	}
	rcu_read_unlock();
}

/* the signal @t is stopped for (or PCSSIG set), with its siginfo */
int ilctl_lwp_sig(struct ilctl *c, struct task_struct *t, kernel_siginfo_t *info)
{
	struct ilthr *th = ilctl_thr(c, t, false);
	int sig = 0;

	if (!th)
		return 0;
	spin_lock_irq(&c->lock);
	if (th->stopped && th->cursig) {
		sig = th->cursig;
		*info = th->info;
	}
	spin_unlock_irq(&c->lock);
	return sig;
}

/* the Linux signal of the fault @t is stopped on, its details in @info */
int ilctl_lwp_fault_info(struct ilctl *c, struct task_struct *t,
			 kernel_siginfo_t *info, int *trapno, u64 *pc)
{
	struct ilthr *th = ilctl_thr(c, t, false);
	int sig = 0;

	if (!th)
		return 0;
	spin_lock_irq(&c->lock);
	if (th->stopped && th->curflt && th->why == IL_PR_FAULTED) {
		*info = th->info;
		sig = info->si_signo;
		/* si_trapafter and si_pc of a watchpoint */
		*trapno = th->curflt == FLTWATCH && th->wafter;
		*pc = th->curflt == FLTWATCH ? th->wpc : 0;
	}
	spin_unlock_irq(&c->lock);
	return sig;
}

/* PCSSIG: @t's current signal becomes @isig (0: none) */
int ilctl_set_sig(struct ilctl *c, struct task_struct *t, int isig,
		  const kernel_siginfo_t *info)
{
	struct ilthr *th = ilctl_thr(c, t, false);
	int err = -EBUSY;

	if (!th)
		return err;
	spin_lock_irq(&c->lock);
	if (th->stopped) {
		th->cursig = isig;
		if (isig)
			th->info = *info;
		err = 0;
	}
	spin_unlock_irq(&c->lock);
	return err;
}

/* is an LWP stopped for @isig? (It is then no longer pending, on illumos) */
static bool sig_current(struct ilctl *c, int isig)
{
	struct ilthr *th;
	unsigned long i;
	bool r = false;

	rcu_read_lock();
	xa_for_each(&c->thr, i, th)
		if (READ_ONCE(th->stopped) && th->why == IL_PR_SIGNALLED &&
		    READ_ONCE(th->cursig) == isig)
			r = true;
	rcu_read_unlock();
	return r;
}

/*
 * PCUNKILL: take one @isig off @t's pending signals (@lwp), or off its
 * process's.  The queue entry can only be freed by dequeue_signal(), which
 * works on the caller: it is moved there and dequeued.
 */
int ilctl_unkill(struct ilctl *c, struct task_struct *t, int isig, bool lwp)
{
	int sig = illumos_sig_to_linux(isig);
	struct sigpending *p;
	struct sigqueue *q, *first = NULL;
	struct sighand_struct *sh;
	kernel_siginfo_t info;
	enum pid_type type;
	unsigned long flags, stop;
	sigset_t others;
	bool more = false, had;

	if (isig <= 0 || sig <= 0 || sig > _NSIG || sig == SIGKILL)
		return -EINVAL;
	if (sig_current(c, isig))
		return 0;
	sh = illumos_sighand_lock(t, &flags);
	if (!sh)
		return 0;
	p = lwp ? &t->pending : &t->signal->shared_pending;
	list_for_each_entry(q, &p->list, list) {
		if (q->info.si_signo != sig)
			continue;
		if (first) {
			more = true;
			break;
		}
		first = q;
	}
	if (first)
		list_del_init(&first->list);
	if (!more)
		sigdelset(&p->signal, sig);
	spin_unlock_irqrestore(&sh->siglock, flags);
	if (!first)
		return 0;

	sigfillset(&others);
	sigdelset(&others, sig);
	spin_lock_irq(&current->sighand->siglock);
	stop = current->jobctl & JOBCTL_STOP_DEQUEUED;
	had = sigismember(&current->pending.signal, sig);
	list_add(&first->list, &current->pending.list);
	sigaddset(&current->pending.signal, sig);
	dequeue_signal(&others, &info, &type);
	if (had)		/* one of our own stays */
		sigaddset(&current->pending.signal, sig);
	if (!stop)
		current->jobctl &= ~JOBCTL_STOP_DEQUEUED;
	recalc_sigpending();
	spin_unlock_irq(&current->sighand->siglock);
	return 0;
}

/* PCCSIG, PCCFAULT */
int ilctl_clear(struct ilctl *c, struct task_struct *t, bool sig)
{
	struct ilthr *th = ilctl_thr(c, t, false);

	if (!th)
		return 0;
	spin_lock_irq(&c->lock);
	if (sig)
		th->cursig = 0;
	else
		th->curflt = 0;
	spin_unlock_irq(&c->lock);
	return 0;
}

/*
 * In get_signal(), the signal taken (siglock held): note a race with the
 * work queued for it, or that none was, and have it stop on the way out.
 */
static void il_dlv_probe(void *data, int sig, struct kernel_siginfo *info,
			 struct k_sigaction *ka)
{
	struct ilctl *c;
	/* (no handler: nothing for ilctl_drop_delivery() to skip) */
	bool handler = ka->sa.sa_handler != SIG_IGN &&
		       ka->sa.sa_handler != SIG_DFL;
	int isig;

	if (sig < 1 || sig > BITS_PER_LONG || sig == SIGKILL)
		return;
	isig = illumos_sig_from_linux(sig);
	rcu_read_lock();
	c = xa_load(&ilctls, task_tgid_nr(current));
	if (!c || c->start != current->group_leader->start_time)
		goto out;
	if (test_and_clear_bit(sig - 1, &c->sigok))
		goto out;			/* it had its stop */
	if (test_bit(sig - 1, &c->sigq)) {
		set_bit(sig - 1, handler ? &c->sigdlv : &c->sigign);
	} else if (handler && isig && set_has(c->sigtrace, 4, isig)) {
		set_bit(sig - 1, &c->sigdlv);
		set_bit(sig - 1, &c->sigq);
		if (!il_sig_queue(current, sig, 0, false, false, info)) {
			clear_bit(sig - 1, &c->sigdlv);
			clear_bit(sig - 1, &c->sigq);
		}
	}
out:
	rcu_read_unlock();
}

static struct tracepoint *tp_signal_generate, *tp_signal_deliver;

static void __init find_tp(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "signal_generate"))
		tp_signal_generate = tp;
	else if (!strcmp(tp->name, "signal_deliver"))
		tp_signal_deliver = tp;
}

int __init ilctl_sig_init(void)
{
	int err;

	for_each_kernel_tracepoint(find_tp, NULL);
	if (!tp_signal_generate || !tp_signal_deliver) {
		pr_warn("abi_illumos: no signal tracepoints: no signal stops\n");
		tp_signal_generate = NULL;
		return 0;
	}
	err = tracepoint_probe_register(tp_signal_deliver, il_dlv_probe, NULL);
	if (err)
		return err;
	err = tracepoint_probe_register(tp_signal_generate, il_sig_probe, NULL);
	if (err)
		tracepoint_probe_unregister(tp_signal_deliver, il_dlv_probe, NULL);
	return err;
}

void ilctl_sig_exit(void)
{
	if (!tp_signal_generate)
		return;
	tracepoint_probe_unregister(tp_signal_generate, il_sig_probe, NULL);
	tracepoint_probe_unregister(tp_signal_deliver, il_dlv_probe, NULL);
	tracepoint_synchronize_unregister();
}
