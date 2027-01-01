// SPDX-License-Identifier: GPL-2.0
/*
 * illumos interval timers, mq_notify()'s registrations and clocks.
 *
 * timer_create() with SIGEV_SIGNAL or SIGEV_NONE makes a Linux POSIX
 * timer: it counts overruns and queues its one signal as illumos does.
 * Linux cannot notify an event port, so SIGEV_PORT timers (and
 * SIGEV_THREAD ones, for which libc passes a port of its own that a
 * thread reads) are made here, each from an hrtimer.
 *
 * libc keeps an array of sysconf(_SC_TIMER_MAX) entries indexed by the
 * ids of its SIGEV_THREAD timers, so port timers get the ids below
 * IL_TIMER_MAX, and a Linux timer n is shown as IL_TIMER_MAX + n.
 *
 * A port timer fires once and then stays idle until its event is
 * collected: only then are the intervals that went by counted (the
 * event's portev_events) and the timer started again.  So one with a
 * tiny interval costs nothing while nobody looks.
 */
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/hrtimer.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/time64.h>
#include <linux/wait.h>
#include <linux/xarray.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/unistd_32_ia32.h>
#endif
#include <abiemu/bsd.h>
#include "illumos.h"

/* Linux's 32-bit call (on sparc64 the numbers are the same) */
#ifdef CONFIG_X86_64
#define NR(ctx, n)	(abi_user32((ctx)->regs) ? \
			 ABI_NR_I386 + __NR_ia32_##n : __NR_##n)
#else
#define NR(ctx, n)	(__NR_##n)
#endif

#define IL_SIGEV_NONE	1
#define IL_SIGEV_SIGNAL	2
#define IL_SIGEV_THREAD	3
#define IL_SIGEV_PORT	4
#define IL_TIMER_ABSTIME 1

struct iltimer {
	struct list_head	node;		/* iltimers */
	struct list_head	pnode;		/* its port's timers */
	struct list_head	fnode;		/* its port's fired ones */
	struct ilport_tq	*port;		/* NULL once that is closed */
	struct pid		*owner;
	u32			exec_id;	/* timers end at exec */
	int			id;
	u64			user;
	struct hrtimer		hr;
	ktime_t			interval;
	int			pending;	/* expirations not collected */
	bool			armed;		/* hr will fire */
	bool			idle;		/* fired; starts when collected */
};

static LIST_HEAD(iltimers);
static DEFINE_SPINLOCK(iltimer_lock);	/* all of the above; irqs off */

/*
 * The port's side
 */

void iltimer_port_init(struct ilport_tq *q, wait_queue_head_t *wq)
{
	INIT_LIST_HEAD(&q->timers);
	INIT_LIST_HEAD(&q->fired);
	q->wq = wq;
}

static bool iltimer_mine(const struct iltimer *t)
{
	return t->owner == task_tgid(current) &&
	       t->exec_id == READ_ONCE(current->self_exec_id);
}

/* collect one expired timer of this process on @q */
bool iltimer_next(struct ilport_tq *q, int *events, u64 *object, u64 *user)
{
	struct iltimer *t;
	unsigned long fl;
	bool found = false;

	spin_lock_irqsave(&iltimer_lock, fl);
	list_for_each_entry(t, &q->fired, fnode) {
		if (!iltimer_mine(t))
			continue;
		if (t->idle) {
			/* from the last expiry on, all that went by */
			u64 n = hrtimer_forward_now(&t->hr, t->interval);

			t->pending += min_t(u64, n ? n - 1 : 0,
					    INT_MAX - t->pending);
			t->idle = false;
			t->armed = true;
			hrtimer_restart(&t->hr);
		}
		*events = t->pending;
		*object = t->id;
		*user = t->user;
		t->pending = 0;
		list_del_init(&t->fnode);
		found = true;
		break;
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return found;
}

unsigned int iltimer_count(struct ilport_tq *q)
{
	struct iltimer *t;
	unsigned int n = 0;
	unsigned long fl;

	spin_lock_irqsave(&iltimer_lock, fl);
	list_for_each_entry(t, &q->fired, fnode)
		n += iltimer_mine(t);
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return n;
}

/* the port goes; its timers run on with nobody to tell, as on illumos */
void iltimer_port_close(struct ilport_tq *q)
{
	struct iltimer *t, *n;
	unsigned long fl;

	spin_lock_irqsave(&iltimer_lock, fl);
	list_for_each_entry_safe(t, n, &q->timers, pnode) {
		list_del_init(&t->pnode);
		list_del_init(&t->fnode);
		t->port = NULL;
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
}

static enum hrtimer_restart iltimer_fire(struct hrtimer *hr)
{
	struct iltimer *t = container_of(hr, struct iltimer, hr);
	unsigned long fl;

	spin_lock_irqsave(&iltimer_lock, fl);
	t->armed = false;
	t->idle = t->interval != 0;
	if (t->pending < INT_MAX)
		t->pending++;
	if (t->port && list_empty(&t->fnode)) {
		list_add_tail(&t->fnode, &t->port->fired);
		wake_up_interruptible_all(t->port->wq);
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return HRTIMER_NORESTART;
}

/*
 * The calls
 */

static struct iltimer *iltimer_find(int id)
{
	struct iltimer *t;

	list_for_each_entry(t, &iltimers, node)
		if (t->id == id && iltimer_mine(t))
			return t;
	return NULL;
}

static void iltimer_unlink(struct iltimer *t)
{
	list_del(&t->node);
	list_del_init(&t->pnode);
	list_del_init(&t->fnode);
	t->port = NULL;
}

static void iltimer_free(struct iltimer *t)
{
	hrtimer_cancel(&t->hr);
	put_pid(t->owner);
	kfree(t);
}

/* free the timers of processes that ended or called exec (or all) */
static void iltimer_sweep(bool all)
{
	struct iltimer *t, *n;
	struct task_struct *p;
	unsigned long fl;
	LIST_HEAD(dead);

	spin_lock_irqsave(&iltimer_lock, fl);
	rcu_read_lock();
	list_for_each_entry_safe(t, n, &iltimers, node) {
		p = pid_task(t->owner, PIDTYPE_TGID);
		if (!all && p && READ_ONCE(p->self_exec_id) == t->exec_id)
			continue;
		iltimer_unlink(t);
		list_add(&t->node, &dead);
	}
	rcu_read_unlock();
	spin_unlock_irqrestore(&iltimer_lock, fl);
	list_for_each_entry_safe(t, n, &dead, node)
		iltimer_free(t);
}

static int iltimer_clock(unsigned int id)
{
	switch (id) {
	case 0:
	case 3:	return CLOCK_REALTIME;
	case 4:	return CLOCK_MONOTONIC;
	}
	return -1;		/* the CPU time clocks have no timers */
}

static long iltimer_create_port(struct abi_ctx *ctx, int clock,
				unsigned long notify)
{
	struct ilport_tq *q;
	struct iltimer *t;
	unsigned long fl;
	struct file *f;
	int port, id;
	u64 user;

	/* port_notify_t: { int portnfy_port; void *portnfy_user; } */
	if (get_user(port, (int __user *)notify))
		return -EFAULT;
	if (abi_user32(ctx->regs)) {
		u32 u;

		if (get_user(u, (u32 __user *)(notify + 4)))
			return -EFAULT;
		user = u;
	} else if (get_user(user, (u64 __user *)(notify + 8)))
		return -EFAULT;

	iltimer_sweep(false);
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -EAGAIN;
	INIT_LIST_HEAD(&t->pnode);
	INIT_LIST_HEAD(&t->fnode);
	t->owner = get_pid(task_tgid(current));
	t->exec_id = READ_ONCE(current->self_exec_id);
	t->user = user;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	hrtimer_setup(&t->hr, iltimer_fire, clock, HRTIMER_MODE_ABS);
#else
	hrtimer_init(&t->hr, clock, HRTIMER_MODE_ABS);
	t->hr.function = iltimer_fire;
#endif
	q = ilport_tq_get(port, &f);
	if (IS_ERR(q)) {
		iltimer_free(t);
		return PTR_ERR(q);
	}
	spin_lock_irqsave(&iltimer_lock, fl);
	for (id = 0; id < IL_TIMER_MAX && iltimer_find(id); id++)
		;
	if (id < IL_TIMER_MAX) {
		t->id = id;
		t->port = q;
		list_add_tail(&t->node, &iltimers);
		list_add_tail(&t->pnode, &q->timers);
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
	fput(f);
	if (id == IL_TIMER_MAX) {
		iltimer_free(t);
		return -EAGAIN;
	}
	if (put_user(id, (int __user *)ctx->args[2])) {
		spin_lock_irqsave(&iltimer_lock, fl);
		iltimer_unlink(t);
		spin_unlock_irqrestore(&iltimer_lock, fl);
		iltimer_free(t);
		return -EFAULT;
	}
	return 0;
}

static long il_timer_create_post(struct abi_ctx *ctx, long ret)
{
	int id;

	if (ret)
		return ret;
	if (get_user(id, (int __user *)ctx->priv[0]) ||
	    put_user(IL_TIMER_MAX + id, (int __user *)ctx->args[2]))
		return -EFAULT;
	return 0;
}

/* timer_create(clockid_t, struct sigevent *, timer_t *) */
static long il_timer_create(struct abi_ctx *ctx)
{
	int clock = iltimer_clock(ctx->args[0]);
	bool is32 = abi_user32(ctx->regs);
	int notify = IL_SIGEV_SIGNAL, lsig = SIGALRM;
	u64 value = is32 ? IL_TIMER_SELF32 : IL_TIMER_SELF;
	char __user *g;

	if (clock < 0)
		return -EINVAL;
	if (ctx->args[1]) {
		struct { s32 notify, signo; u64 value; } ev;
		struct { s32 notify, signo; u32 value; } ev32;

		if (is32) {
			if (copy_from_user(&ev32, (void __user *)ctx->args[1],
					   sizeof(ev32)))
				return -EFAULT;
			ev.notify = ev32.notify;
			ev.signo = ev32.signo;
			ev.value = ev32.value;
		} else if (copy_from_user(&ev, (void __user *)ctx->args[1],
					  sizeof(ev)))
			return -EFAULT;
		switch (ev.notify) {
		case IL_SIGEV_NONE:
			break;
		case IL_SIGEV_SIGNAL:
			lsig = ev.signo > 0 ? illumos_sig_to_linux(ev.signo) : 0;
			if (lsig <= 0)
				return -EINVAL;
			break;
		case IL_SIGEV_THREAD:
		case IL_SIGEV_PORT:
			return iltimer_create_port(ctx, clock, ev.value);
		default:
			return -EINVAL;
		}
		notify = ev.notify;
		value = ev.value;
	}

	g = abi_gap(ctx, 64 + 16);
	if (!g || clear_user(g, 64 + 16))
		return -EFAULT;
	notify = notify == IL_SIGEV_NONE ? SIGEV_NONE : SIGEV_SIGNAL;
	if (is32) {
		s32 lev[3] = { value, lsig, notify };

		if (copy_to_user(g, lev, sizeof(lev)))
			return -EFAULT;
	} else {
		struct { u64 value; s32 signo, notify; } lev = {
			value, lsig, notify };

		if (copy_to_user(g, &lev, sizeof(lev)))
			return -EFAULT;
	}
	ctx->priv[0] = (unsigned long)(g + 64);
	ctx->post = il_timer_create_post;
	return abi_native3(ctx, NR(ctx, timer_create), clock,
			   (unsigned long)g, (unsigned long)(g + 64));
}

static long il_timer_delete(struct abi_ctx *ctx)
{
	int id = ctx->args[0];
	struct iltimer *t;
	unsigned long fl;

	if (id >= IL_TIMER_MAX)
		return abi_native1(ctx, NR(ctx, timer_delete), id - IL_TIMER_MAX);
	spin_lock_irqsave(&iltimer_lock, fl);
	t = iltimer_find(id);
	if (t)
		iltimer_unlink(t);
	spin_unlock_irqrestore(&iltimer_lock, fl);
	if (!t)
		return -EINVAL;
	iltimer_free(t);
	return 0;
}

static int il_put_its(struct abi_ctx *ctx, unsigned long u, ktime_t interval,
		      ktime_t value)
{
	struct timespec64 i = ktime_to_timespec64(interval);
	struct timespec64 v = ktime_to_timespec64(value);

	if (abi_user32(ctx->regs)) {
		s32 w[4] = { i.tv_sec, i.tv_nsec, v.tv_sec, v.tv_nsec };

		return copy_to_user((void __user *)u, w, sizeof(w)) ? -EFAULT : 0;
	} else {
		s64 w[4] = { i.tv_sec, i.tv_nsec, v.tv_sec, v.tv_nsec };

		return copy_to_user((void __user *)u, w, sizeof(w)) ? -EFAULT : 0;
	}
}

/* what is left until @t fires, 0 if it is not running (locked) */
static ktime_t iltimer_left(struct iltimer *t)
{
	ktime_t left;
	s64 past;

	if (t->armed) {
		left = hrtimer_expires_remaining(&t->hr);
		return left > 0 ? left : 1;
	}
	if (t->idle) {
		past = -hrtimer_expires_remaining(&t->hr);
		if (past < 0)
			past = 0;
		return t->interval -
		       (past - div64_s64(past, t->interval) * t->interval);
	}
	return 0;
}

static long il_timer_gettime(struct abi_ctx *ctx)
{
	int id = ctx->args[0];
	ktime_t left = 0, interval = 0;
	struct iltimer *t;
	unsigned long fl;

	if (id >= IL_TIMER_MAX)
		return abi_native2(ctx, NR(ctx, timer_gettime),
				   id - IL_TIMER_MAX, ctx->args[1]);
	spin_lock_irqsave(&iltimer_lock, fl);
	t = iltimer_find(id);
	if (t) {
		left = iltimer_left(t);
		interval = t->interval;
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return t ? il_put_its(ctx, ctx->args[1], interval, left) : -EINVAL;
}

/* timer_settime(timer_t, int flags, itimerspec_t *val, itimerspec_t *old) */
static long il_timer_settime(struct abi_ctx *ctx)
{
	int id = ctx->args[0];
	struct timespec64 i, v;
	ktime_t left, old, exp;
	struct iltimer *t;
	unsigned long fl;
	s64 w[4];

	if (id >= IL_TIMER_MAX)
		return abi_native4(ctx, NR(ctx, timer_settime),
				   id - IL_TIMER_MAX, ctx->args[1],
				   ctx->args[2], ctx->args[3]);
	if (abi_user32(ctx->regs)) {
		s32 w32[4];
		int k;

		if (copy_from_user(w32, (void __user *)ctx->args[2], sizeof(w32)))
			return -EFAULT;
		for (k = 0; k < 4; k++)
			w[k] = w32[k];
	} else if (copy_from_user(w, (void __user *)ctx->args[2], sizeof(w)))
		return -EFAULT;
	i = (struct timespec64){ w[0], w[1] };
	v = (struct timespec64){ w[2], w[3] };
	if (!timespec64_valid(&v) ||
	    ((v.tv_sec || v.tv_nsec) && !timespec64_valid(&i)))
		return -EINVAL;
again:
	spin_lock_irqsave(&iltimer_lock, fl);
	t = iltimer_find(id);
	if (!t) {
		spin_unlock_irqrestore(&iltimer_lock, fl);
		return -EINVAL;
	}
	if (hrtimer_try_to_cancel(&t->hr) < 0) {
		/* firing: it wants the lock */
		spin_unlock_irqrestore(&iltimer_lock, fl);
		cpu_relax();
		goto again;
	}
	left = iltimer_left(t);
	old = t->interval;
	t->armed = false;
	t->idle = false;
	t->interval = 0;
	if (v.tv_sec || v.tv_nsec) {
		t->interval = timespec64_to_ktime(i);
		exp = timespec64_to_ktime(v);
		if (!((int)ctx->args[1] & IL_TIMER_ABSTIME))
			exp = ktime_add_safe(hrtimer_cb_get_time(&t->hr), exp);
		t->armed = true;
		hrtimer_start(&t->hr, exp, HRTIMER_MODE_ABS);
	}
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return ctx->args[3] ? il_put_its(ctx, ctx->args[3], old, left) : 0;
}

static long il_timer_getoverrun(struct abi_ctx *ctx)
{
	int id = ctx->args[0];
	struct iltimer *t;
	unsigned long fl;

	if (id >= IL_TIMER_MAX)
		return abi_native1(ctx, NR(ctx, timer_getoverrun),
				   id - IL_TIMER_MAX);
	/* (a port's event has the count) */
	spin_lock_irqsave(&iltimer_lock, fl);
	t = iltimer_find(id);
	spin_unlock_irqrestore(&iltimer_lock, fl);
	return t ? 0 : -EINVAL;
}

long il_timer(struct abi_ctx *ctx)
{
	switch (ctx->nr) {
	case ILLUMOS_SYS_timer_create:		return il_timer_create(ctx);
	case ILLUMOS_SYS_timer_delete:		return il_timer_delete(ctx);
	case ILLUMOS_SYS_timer_settime:		return il_timer_settime(ctx);
	case ILLUMOS_SYS_timer_gettime:		return il_timer_gettime(ctx);
	case ILLUMOS_SYS_timer_getoverrun:	return il_timer_getoverrun(ctx);
	}
	return -ENOSYS;
}

/*
 * setitimer(), getitimer(): which and the signals are as on Linux
 * (ITIMER_REALPROF, 3, is not there).  A struct timeval differs only on
 * sparc64, where Linux's tv_usec is an int and illumos' a long.
 */
#ifdef ABI_ARCH_SPARC
static long il_itimer_post(struct abi_ctx *ctx, long ret)
{
	unsigned long u = ctx->priv[1];
	s32 w[8];

	if (ret || !u)
		return ret;
	if (copy_from_user(w, (void __user *)ctx->priv[0], sizeof(w)))
		return -EFAULT;
	w[3] = w[2]; w[2] = 0;
	w[7] = w[6]; w[6] = 0;
	return copy_to_user((void __user *)u, w, sizeof(w)) ? -EFAULT : 0;
}
#endif

long il_setitimer(struct abi_ctx *ctx)
{
#ifdef ABI_ARCH_SPARC
	if (!abi_user32(ctx->regs)) {
		char __user *g = abi_gap(ctx, 64);
		unsigned long val = 0;
		s64 w[4];

		if (!g)
			return -EFAULT;
		if (ctx->args[1]) {
			struct { s64 sec; s32 usec, pad; } l[2] = {};

			if (copy_from_user(w, (void __user *)ctx->args[1],
					   sizeof(w)))
				return -EFAULT;
			if (w[1] < 0 || w[1] >= USEC_PER_SEC ||
			    w[3] < 0 || w[3] >= USEC_PER_SEC)
				return -EINVAL;
			l[0].sec = w[0]; l[0].usec = w[1];
			l[1].sec = w[2]; l[1].usec = w[3];
			if (copy_to_user(g, l, sizeof(l)))
				return -EFAULT;
			val = (unsigned long)g;
		}
		ctx->priv[0] = (unsigned long)(g + 32);
		ctx->priv[1] = ctx->args[2];
		ctx->post = il_itimer_post;
		return abi_native3(ctx, __NR_setitimer, ctx->args[0], val,
				   ctx->args[2] ? (unsigned long)(g + 32) : 0);
	}
#endif
	return abi_native3(ctx, NR(ctx, setitimer), ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}

long il_getitimer(struct abi_ctx *ctx)
{
#ifdef ABI_ARCH_SPARC
	if (!abi_user32(ctx->regs)) {
		char __user *g = abi_gap(ctx, 32);

		if (!g)
			return -EFAULT;
		ctx->priv[0] = (unsigned long)g;
		ctx->priv[1] = ctx->args[1];
		ctx->post = il_itimer_post;
		return abi_native2(ctx, __NR_getitimer, ctx->args[0],
				   (unsigned long)g);
	}
#endif
	return abi_native2(ctx, NR(ctx, getitimer), ctx->args[0], ctx->args[1]);
}

long il_clock_getres(struct abi_ctx *ctx)
{
	int id = illumos_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_native2(ctx, NR(ctx, clock_getres), id, ctx->args[1]);
}

long il_clock_settime(struct abi_ctx *ctx)
{
	int id = illumos_clockid(ctx->args[0]);

	return id != CLOCK_REALTIME ? -EINVAL :
		abi_native2(ctx, NR(ctx, clock_settime), id, ctx->args[1]);
}

/*
 * signotify(cmd, siginfo_t *, signotify_id_t *): what mq_notify() is
 * made of.  A process registers a signal to itself (SN_PROC) and gets
 * an id, kept in the queue's shared memory; whoever puts a message in
 * the empty queue uses it up with SN_SEND.  Signal 0 (SIGEV_NONE, _PORT
 * and _THREAD) only registers: libc does the rest.
 */
#define SN_PROC		1
#define SN_CANCEL	2
#define SN_SEND		3
#define SN_MAX		32		/* per process, as on illumos */

struct ilsignotify {
	struct pid	*owner;
	int		signo;			/* illumos' */
	int		code;
	u32		uid;
	u64		value;
};

static DEFINE_XARRAY_ALLOC1(ilsn_ids);
static DEFINE_MUTEX(ilsn_lock);
static u32 ilsn_next;

static void ilsn_free(unsigned long id, struct ilsignotify *s)
{
	xa_erase(&ilsn_ids, id);
	put_pid(s->owner);
	kfree(s);
}

static bool ilsn_alive(struct ilsignotify *s)
{
	bool alive;

	rcu_read_lock();
	alive = pid_task(s->owner, PIDTYPE_TGID);
	rcu_read_unlock();
	return alive;
}

static long ilsn_proc(struct abi_ctx *ctx, s32 id[3])
{
	struct ilsignotify *s, *old;
	unsigned long i;
	int n = 0, err;
	u32 nid;

	old = id[0] > 0 ? xa_load(&ilsn_ids, id[1]) : NULL;
	if (old && pid_vnr(old->owner) == id[0] && ilsn_alive(old))
		return -EBUSY;
	xa_for_each(&ilsn_ids, i, old) {
		if (!ilsn_alive(old))
			ilsn_free(i, old);
		else
			n += old->owner == task_tgid(current);
	}
	if (n >= SN_MAX)
		return -EAGAIN;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -EAGAIN;
	err = illumos_get_sigval(ctx->args[1], &s->signo, &s->code, &s->value);
	if (!err && (s->signo < 0 ||
		     (s->signo && illumos_sig_to_linux(s->signo) <= 0)))
		err = -EINVAL;
	if (!err)
		err = xa_alloc_cyclic(&ilsn_ids, &nid, s, XA_LIMIT(1, INT_MAX),
				      &ilsn_next, GFP_KERNEL);
	if (err < 0) {
		kfree(s);
		return err;
	}
	s->owner = get_pid(task_tgid(current));
	s->uid = from_kuid_munged(current_user_ns(), current_uid());
	id[0] = task_tgid_vnr(current);
	id[1] = nid;
	return 0;
}

long il_signotify(struct abi_ctx *ctx)
{
	s32 __user *uid = (s32 __user *)ctx->args[2];
	int cmd = ctx->args[0], signo = 0, code = 0, pid = 0;
	struct ilsignotify *s;
	u64 value = 0;
	long ret = 0;
	u32 suid = 0;
	s32 id[3];

	if (copy_from_user(id, uid, sizeof(id)))
		return -EFAULT;
	if (id[1] < 0)
		return -EINVAL;
	mutex_lock(&ilsn_lock);
	switch (cmd) {
	case SN_PROC:
		ret = ilsn_proc(ctx, id);
		break;
	case SN_CANCEL:
	case SN_SEND:
		s = id[0] > 0 ? xa_load(&ilsn_ids, id[1]) : NULL;
		if (!s || pid_vnr(s->owner) != id[0] || !ilsn_alive(s) ||
		    (cmd == SN_CANCEL && s->owner != task_tgid(current))) {
			ret = -EINVAL;
			break;
		}
		if (cmd == SN_SEND) {
			signo = s->signo;
			code = s->code;
			value = s->value;
			suid = s->uid;
			pid = id[0];
		}
		ilsn_free(id[1], s);
		id[0] = 0;
		id[1] = 0;
		break;
	default:
		ret = -EINVAL;
	}
	mutex_unlock(&ilsn_lock);
	if (!ret && copy_to_user(uid, id, sizeof(id)))
		ret = -EFAULT;
	if (ret || !signo)
		return ret;
	return illumos_queue_signal(ctx, pid, signo, code, pid, suid, value);
}

/*
 * kaio(): asynchronous I/O in the kernel, for raw devices only.  For all
 * other files the kernel refuses and libc does the work with threads;
 * here it always refuses.  lio_listio() wants it said for each request,
 * with EBADFD as the request's error.
 */
#define AIOLIO		7
#define AIOLIOWAIT	10
#define AIOLIO64	13
#define AIOLIOWAIT64	16
#define IL_EBADFD	81
#define IL_LISTIO_MAX	4096

long il_kaio(struct abi_ctx *ctx)
{
	bool u32b = abi_user32(ctx->regs);
	unsigned long list = ctx->args[2], cb, res;
	u32 i, n = ctx->args[3], op, off;

	switch ((int)ctx->args[0]) {
	case AIOLIO:
	case AIOLIOWAIT:
		off = u32b ? 44 : 80;	/* aio_lio_opcode */
		break;
	case AIOLIO64:
	case AIOLIOWAIT64:
		if (!u32b)
			return -EINVAL;
		off = IS_ENABLED(CONFIG_X86_64) ? 48 : 52;
		break;
	default:
		return -ENOTSUPP;	/* illumos' ENOTSUP */
	}
	if (n > IL_LISTIO_MAX)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		if (u32b) {
			u32 v;

			if (get_user(v, (u32 __user *)list + i))
				return -EFAULT;
			cb = v;
		} else if (get_user(cb, (unsigned long __user *)list + i)) {
			return -EFAULT;
		}
		if (!cb || get_user(op, (u32 __user *)(cb + off)) || !op)
			continue;
		/* aio_resultp: aio_return, aio_errno */
		res = cb + off + (u32b ? 4 : 8);
		if (u32b ? put_user(-1, (s32 __user *)res) :
			   put_user(-1L, (long __user *)res))
			continue;
		if (put_user(IL_EBADFD, (u32 __user *)(res + (u32b ? 4 : 8))))
			continue;
	}
	return -ENOTSUPP;
}

void illumos_timer_exit(void)
{
	struct ilsignotify *s;
	unsigned long i;

	iltimer_sweep(true);
	xa_for_each(&ilsn_ids, i, s)
		ilsn_free(i, s);
	xa_destroy(&ilsn_ids);
}
