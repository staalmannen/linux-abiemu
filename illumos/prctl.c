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
 *	interrupts a sleeping system call (restarted after the stop).
 *
 * A process is stopped when all its LWPs are.  The state is kept per
 * process, by tgid with the process's start time (an entry of a dead
 * process does not apply to the next one with its pid), and freed with
 * the last reference: the open ctl files, stopped LWPs and queued work.
 *
 * Not here: stops on signals (PCSTRACE) and faults (PCSFAULT), which
 * are recorded but never stop the process, single steps (PRSTEP),
 * watchpoints (PCWATCH) and the agent LWP (PCAGENT).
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
#include "illumos.h"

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
static void il_stop(struct ilctl *c, int why, int what)
{
	struct ilthr *th = ilctl_thr(c, current, true);
	u32 hold[4];
	bool sethold;

	if (!th)
		return;
	kref_get(&c->ref);
	spin_lock_irq(&c->lock);
	th->stopped = true;
	th->dstop = false;
	th->run = false;
	th->why = why;
	th->what = what;
	spin_unlock_irq(&c->lock);
	wake_up_all(&c->wq);
	wait_event_killable(c->wq, READ_ONCE(th->run));
	spin_lock_irq(&c->lock);
	th->stopped = false;
	th->run = false;
	th->why = th->what = 0;
	sethold = th->sethold;
	th->sethold = false;
	memcpy(hold, th->hold, sizeof(hold));
	spin_unlock_irq(&c->lock);
	if (sethold) {		/* PCSHOLD while stopped */
		sigset_t set = { .sig[0] = illumos_sigset_to_linux(hold) };

		sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
		sigprocmask(SIG_SETMASK, &set, NULL);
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
	unsigned int nr = regs->orig_ax;

	return nr ? nr : (unsigned int)regs->di;
}

/*
 * From illumos_decode(), before the arguments are read.  Returns true
 * if the LWP stopped: the registers may have been changed.
 */
bool ilctl_syscall_entry(struct abi_ctx *ctx)
{
	struct ilctl *c = ilctl_find(current);
	struct ilthr *th;
	bool stopped = false;
	unsigned int nr;

	if (likely(!c))
		return false;
	th = ilctl_thr(c, current, false);
	nr = entry_nr(ctx->regs);
	if (th && READ_ONCE(th->dstop)) {
		il_stop(c, IL_PR_REQUESTED, 0);
		stopped = true;
	}
	if (set_has(c->sysentry, 16, nr)) {
		il_stop(c, IL_PR_SYSENTRY, nr);
		stopped = true;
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
	if (set_has(c->sysexit, 16, ctx->nr))
		il_stop(c, IL_PR_SYSEXIT, ctx->nr);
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

/* PCDSTOP: direct the LWPs (all, or @only) to stop */
int ilctl_dstop(struct ilctl *c, struct task_struct *only)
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
		if (ts[i]->flags & PF_EXITING)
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
		if (task_work_add(ts[i], &w->cb, TWA_SIGNAL)) {
			th->dstop = false;		/* exiting */
			kfree(w);
			ilctl_put(c);
		}
	}
	threads_put(ts, n);
	return 0;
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
		     int *why, int *what)
{
	struct ilthr *th = ilctl_thr(c, t, false);

	if (!th)
		return;
	spin_lock_irq(&c->lock);
	if (th->stopped) {
		*flags = IL_PR_STOPPED | IL_PR_ISTOP;
		*why = th->why;
		*what = th->what;
	}
	if (th->dstop)
		*flags |= IL_PR_DSTOP;
	spin_unlock_irq(&c->lock);
}

/* a stopped LWP of the process, with a reference, or NULL */
struct task_struct *ilctl_stopped_lwp(struct ilctl *c)
{
	struct task_struct **ts, *r = NULL;
	struct ilthr *th;
	int n, i;

	n = threads_of(c, NULL, &ts);
	if (n < 0)
		return NULL;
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
