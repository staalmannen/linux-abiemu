// SPDX-License-Identifier: GPL-2.0
/*
 * illumos event ports: port(opcode, a0, a1, a2, a3, a4), which libc's
 * port_create(), port_associate(), port_get() ... call.
 *
 * A port is a file descriptor with a queue.  Its sources:
 *
 *  - PORT_SOURCE_USER: port_send() and port_sendn() queue an event.
 *  - PORT_SOURCE_FD: an association (fd, events, user) is one-shot, as
 *    on illumos: the first port_get that finds the descriptor ready
 *    reports it and drops the association.  Readiness is the file's
 *    own poll(); a getter sleeps on the wait queues of every associated
 *    file and of the port, through the kernel's poll_wqueues, as
 *    select() does.
 *  - PORT_SOURCE_FILE: a watch on a path (file_obj_t), also one-shot.
 *    The access, modification and change times are compared with those
 *    given (or, if all are zero, with those at association); a missing
 *    or replaced file reports FILE_DELETE.  There is no notification:
 *    a getter with file watches looks again every 100 ms.
 *  - PORT_SOURCE_ALERT: port_alert() puts the port in alert mode, in
 *    which every port_get returns the alert event at once.
 *
 *  - PORT_SOURCE_TIMER: timers with SIGEV_PORT, see timer.c.
 *  - PORT_SOURCE_AIO, PORT_SOURCE_MQ: libc does asynchronous I/O and
 *    message queues in user space and queues their events with
 *    port_dispatch().
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/namei.h>
#include <linux/anon_inodes.h>
#include <linux/sched/signal.h>
#include <linux/hrtimer.h>
#include <linux/time64.h>
#include <abiemu/bsd.h>
#include "illumos.h"

#define PORT_CREATE		0
#define PORT_ASSOCIATE		1
#define PORT_DISSOCIATE		2
#define PORT_SEND		3
#define PORT_SENDN		4
#define PORT_GET		5
#define PORT_GETN		6
#define PORT_ALERT		7
#define PORT_DISPATCH		8
#define PORT_SYS_NOPORT		0x100
#define PORT_SYS_NOSHARE	0x200	/* only for this process */
#define PORT_CODE_MASK		0xff
#define PORT_MAX_LIST		8192

#define PORT_SOURCE_AIO		1
#define PORT_SOURCE_TIMER	2
#define PORT_SOURCE_USER	3
#define PORT_SOURCE_FD		4
#define PORT_SOURCE_ALERT	5
#define PORT_SOURCE_MQ		6
#define PORT_SOURCE_FILE	7

#define PORT_ALERT_SET		0x01
#define PORT_ALERT_UPDATE	0x02
#define PORT_ALERT_INVALID	(PORT_ALERT_SET | PORT_ALERT_UPDATE)

#define FILE_ACCESS		0x00000001
#define FILE_MODIFIED		0x00000002
#define FILE_ATTRIB		0x00000004
#define FILE_DELETE		0x00000010
#define FILE_NOFOLLOW		0x10000000

/* illumos poll bits: as Linux's up to POLLRDBAND; POLLWRNORM is POLLOUT */
#define IL_POLLOUT		0x0004
#define IL_POLLERR		0x0008
#define IL_POLLHUP		0x0010
#define IL_POLLNVAL		0x0020
#define IL_POLLWRBAND		0x0100

#define IL_ETIME		62

struct ilport_ev {
	struct list_head	node;
	int			events;
	u16			source;
	pid_t			tgid;		/* whose, 0 for anybody */
	u64			object, user;
};

struct ilport_assoc {
	struct list_head	node;
	int			source, events;
	u64			object, user;
	/* PORT_SOURCE_FILE */
	char			*name;
	bool			follow;
	struct timespec64	t[3];		/* atime, mtime, ctime */
	u64			ino;
	dev_t			dev;
};

struct ilport {
	struct mutex		lock;
	struct list_head	q;		/* struct ilport_ev */
	unsigned int		nq;
	struct list_head	assoc;		/* struct ilport_assoc */
	unsigned int		nfile;
	struct ilport_tq	tq;		/* timers */
	wait_queue_head_t	wq;
	bool			alert;
	int			alert_events;
	u64			alert_user;
};

static unsigned int il_poll_in(int ev)
{
	unsigned int m = ev & 0xff;

	if (ev & IL_POLLWRBAND)
		m |= POLLWRBAND;
	return m;
}

static int il_poll_out(__poll_t m)
{
	int ev = (__force int)m & 0xff;

	if (m & POLLWRNORM)
		ev |= IL_POLLOUT;
	if (m & POLLWRBAND)
		ev |= IL_POLLWRBAND;
	return ev;
}

static __poll_t ilport_poll(struct file *f, poll_table *pt)
{
	struct ilport *p = f->private_data;
	__poll_t m = 0;

	poll_wait(f, &p->wq, pt);
	/* no lock: a port may be associated with itself, polled under it */
	if (READ_ONCE(p->nq) || READ_ONCE(p->alert) || iltimer_count(&p->tq))
		m = EPOLLIN | EPOLLRDNORM;
	return m;
}

static void ilport_free_assoc(struct ilport_assoc *a)
{
	list_del(&a->node);
	kfree(a->name);
	kfree(a);
}

static int ilport_release(struct inode *ino, struct file *f)
{
	struct ilport *p = f->private_data;
	struct ilport_assoc *a, *an;
	struct ilport_ev *e, *en;

	iltimer_port_close(&p->tq);
	list_for_each_entry_safe(e, en, &p->q, node)
		kfree(e);
	list_for_each_entry_safe(a, an, &p->assoc, node)
		ilport_free_assoc(a);
	kfree(p);
	return 0;
}

static const struct file_operations ilport_fops = {
	.owner		= THIS_MODULE,
	.poll		= ilport_poll,
	.release	= ilport_release,
	.llseek		= noop_llseek,
};

/* the port named by fd, with a reference in *fp */
static struct ilport *ilport_get(int fd, struct file **fp)
{
	struct file *f = fget(fd);

	if (!f)
		return ERR_PTR(-EBADF);
	if (f->f_op != &ilport_fops) {
		fput(f);
		return ERR_PTR(-EBADFD);
	}
	*fp = f;
	return f->private_data;
}

bool illumos_file_is_port(const struct file *f)
{
	return f->f_op == &ilport_fops;
}

struct ilport_tq *ilport_tq_get(int fd, struct file **fp)
{
	struct ilport *p = ilport_get(fd, fp);

	return IS_ERR(p) ? ERR_CAST(p) : &p->tq;
}

static long ilport_create(void)
{
	struct ilport *p = kzalloc(sizeof(*p), GFP_KERNEL);
	int fd;

	if (!p)
		return -ENOMEM;
	mutex_init(&p->lock);
	INIT_LIST_HEAD(&p->q);
	INIT_LIST_HEAD(&p->assoc);
	init_waitqueue_head(&p->wq);
	iltimer_port_init(&p->tq, &p->wq);
	fd = anon_inode_getfd("[port]", &ilport_fops, p, O_RDWR);
	if (fd < 0)
		kfree(p);
	return fd;
}

static int ilport_send(struct ilport *p, int source, int events, u64 object,
		       u64 user, bool noshare)
{
	struct ilport_ev *e = kmalloc(sizeof(*e), GFP_KERNEL);

	if (!e)
		return -EAGAIN;
	e->events = events;
	e->source = source;
	e->tgid = noshare ? task_tgid_nr(current) : 0;
	e->object = object;
	e->user = user;
	mutex_lock(&p->lock);
	list_add_tail(&e->node, &p->q);
	p->nq++;
	mutex_unlock(&p->lock);
	wake_up_interruptible_all(&p->wq);
	return 0;
}

static struct ilport_assoc *ilport_find(struct ilport *p, int source,
					u64 object)
{
	struct ilport_assoc *a;

	list_for_each_entry(a, &p->assoc, node)
		if (a->source == source && a->object == object)
			return a;
	return NULL;
}

/* the times, inode and device of a watched path */
static int ilport_stat(const char *name, bool follow, struct kstat *st)
{
	struct path path;
	int err;

	err = kern_path(name, follow ? LOOKUP_FOLLOW : 0, &path);
	if (err)
		return err;
	err = vfs_getattr(&path, st, STATX_BASIC_STATS,
			  AT_STATX_SYNC_AS_STAT);
	path_put(&path);
	return err;
}

/* a file_obj_t: three timestrucs, three pad words, the name pointer */
static int ilport_get_fobj(unsigned long u, struct timespec64 t[3],
			   unsigned long *name)
{
	int i;

	if (abi_user32(current_pt_regs())) {
		s32 w[10];

		if (copy_from_user(w, (void __user *)u, sizeof(w)))
			return -EFAULT;
		for (i = 0; i < 3; i++) {
			t[i].tv_sec = w[2 * i];
			t[i].tv_nsec = w[2 * i + 1];
		}
		*name = (u32)w[9];
	} else {
		s64 w[10];

		if (copy_from_user(w, (void __user *)u, sizeof(w)))
			return -EFAULT;
		for (i = 0; i < 3; i++) {
			t[i].tv_sec = w[2 * i];
			t[i].tv_nsec = w[2 * i + 1];
		}
		*name = w[9];
	}
	return 0;
}

static long ilport_associate(struct ilport *p, int source, u64 object,
			     int events, u64 user)
{
	struct ilport_assoc *a, *old;
	struct kstat st;
	struct file *f;
	unsigned long uname;
	int err;

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return -EAGAIN;
	a->source = source;
	a->object = object;
	a->user = user;
	if (source == PORT_SOURCE_FD) {
		f = fget(object);
		if (!f) {
			kfree(a);
			return -EBADF;
		}
		fput(f);
		a->events = events;
	} else {
		err = ilport_get_fobj(object, a->t, &uname);
		if (err)
			goto bad;
		a->name = strndup_user((const char __user *)uname, PATH_MAX);
		if (IS_ERR(a->name)) {
			err = PTR_ERR(a->name);
			a->name = NULL;
			goto bad;
		}
		a->follow = !(events & FILE_NOFOLLOW);
		a->events = events & ~FILE_NOFOLLOW;
		err = ilport_stat(a->name, a->follow, &st);
		if (err)
			goto bad;
		if (!a->t[0].tv_sec && !a->t[0].tv_nsec &&
		    !a->t[1].tv_sec && !a->t[1].tv_nsec &&
		    !a->t[2].tv_sec && !a->t[2].tv_nsec) {
			a->t[0] = st.atime;
			a->t[1] = st.mtime;
			a->t[2] = st.ctime;
		}
		a->ino = st.ino;
		a->dev = st.dev;
	}
	mutex_lock(&p->lock);
	old = ilport_find(p, source, object);
	if (old) {
		p->nfile -= old->source == PORT_SOURCE_FILE;
		ilport_free_assoc(old);
	}
	list_add_tail(&a->node, &p->assoc);
	p->nfile += source == PORT_SOURCE_FILE;
	mutex_unlock(&p->lock);
	wake_up_interruptible_all(&p->wq);	/* a getter looks again */
	return 0;
bad:
	kfree(a->name);
	kfree(a);
	return err;
}

static long ilport_dissociate(struct ilport *p, int source, u64 object)
{
	struct ilport_assoc *a;
	long ret = -ENOENT;

	mutex_lock(&p->lock);
	a = ilport_find(p, source, object);
	if (a) {
		p->nfile -= a->source == PORT_SOURCE_FILE;
		ilport_free_assoc(a);
		ret = 0;
	}
	mutex_unlock(&p->lock);
	return ret;
}

/* the events that have fired on an association, 0 if none, -1 if gone */
static int ilport_check(struct ilport_assoc *a, poll_table *pt)
{
	struct kstat st;
	struct file *f;
	__poll_t m;
	int ev = 0;

	if (a->source == PORT_SOURCE_FD) {
		f = fget(a->object);
		if (!f)
			return -1;		/* closed: the association goes */
		m = vfs_poll(f, pt);
		fput(f);
		return il_poll_out(m & (il_poll_in(a->events) | EPOLLERR |
					EPOLLHUP | EPOLLNVAL));
	}
	if (ilport_stat(a->name, a->follow, &st) || st.ino != a->ino ||
	    st.dev != a->dev)
		return FILE_DELETE;
	if ((a->events & FILE_ACCESS) && !timespec64_equal(&st.atime, &a->t[0]))
		ev |= FILE_ACCESS;
	if ((a->events & FILE_MODIFIED) && !timespec64_equal(&st.mtime, &a->t[1]))
		ev |= FILE_MODIFIED;
	if ((a->events & FILE_ATTRIB) && !timespec64_equal(&st.ctime, &a->t[2]))
		ev |= FILE_ATTRIB;
	return ev;
}

/*
 * Take up to max events; with peek, count them and take none.  Called
 * with the lock held.
 */
static unsigned int ilport_collect(struct ilport *p, struct ilport_ev *out,
				   unsigned int max, poll_table *pt, bool peek)
{
	struct ilport_assoc *a, *an;
	struct ilport_ev *e, *en, t;
	unsigned int n = 0;
	int ev;

	if (p->alert) {
		if (!peek) {
			out[0] = (struct ilport_ev){
				.events = p->alert_events,
				.source = PORT_SOURCE_ALERT,
				.user = p->alert_user,
			};
		}
		return 1;
	}
	list_for_each_entry_safe(e, en, &p->q, node) {
		if (!peek && n == max)
			break;
		if (e->tgid && e->tgid != task_tgid_nr(current))
			continue;
		n++;
		if (peek)
			continue;
		out[n - 1] = *e;
		list_del(&e->node);
		p->nq--;
		kfree(e);
	}
	if (peek)
		n += iltimer_count(&p->tq);
	while (!peek && n < max &&
	       iltimer_next(&p->tq, &t.events, &t.object, &t.user)) {
		t.source = PORT_SOURCE_TIMER;
		out[n++] = t;
	}
	list_for_each_entry_safe(a, an, &p->assoc, node) {
		if (!peek && n == max)
			pt = NULL;		/* only register the rest */
		ev = ilport_check(a, pt);
		if (ev < 0) {
			ilport_free_assoc(a);
			continue;
		}
		if (!ev || (!peek && n == max))
			continue;
		n++;
		if (peek)
			continue;
		out[n - 1] = (struct ilport_ev){
			.events = ev,
			.source = a->source,
			.object = a->object,
			.user = a->user,
		};
		p->nfile -= a->source == PORT_SOURCE_FILE;
		ilport_free_assoc(a);
	}
	return n;
}

/*
 * Wait for at least want events (or until the timeout, NULL for none)
 * and take up to max into out.  Returns the number taken, or -ETIME
 * (with *got set) or another error.
 */
static long ilport_wait(struct file *pf, struct ilport *p,
			struct ilport_ev *out, unsigned int max,
			unsigned int want, const struct timespec64 *ts,
			unsigned int *got)
{
	struct poll_wqueues pw;
	ktime_t end = 0, exp;
	unsigned int n = 0;
	bool files;
	long ret = 0;

	if (ts)
		end = ktime_add(ktime_get(), timespec64_to_ktime(*ts));
	for (;;) {
		poll_initwait(&pw);
		mutex_lock(&p->lock);
		poll_wait(pf, &p->wq, &pw.pt);
		n += ilport_collect(p, out + n, max - n, &pw.pt, false);
		files = p->nfile;
		mutex_unlock(&p->lock);
		if (n >= want || n == max)
			break;
		if (ts && ktime_compare(ktime_get(), end) >= 0) {
			ret = -ETIME;
			break;
		}
		if (signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		exp = files ? ktime_add_ms(ktime_get(), 100) : KTIME_MAX;
		if (ts && ktime_compare(end, exp) < 0)
			exp = end;
		set_current_state(TASK_INTERRUPTIBLE);
		if (!pw.triggered)
			schedule_hrtimeout_range(exp == KTIME_MAX ? NULL : &exp,
						 0, HRTIMER_MODE_ABS);
		__set_current_state(TASK_RUNNING);
		poll_freewait(&pw);
	}
	poll_freewait(&pw);
	*got = n;
	if (ret == -EINTR && n)		/* (events already taken are kept) */
		ret = 0;
	return ret ?: n;
}

/* port_event_t: 24 bytes, 16 for 32-bit programs */
static int ilport_put(unsigned long u, const struct ilport_ev *e,
		      unsigned int n)
{
	bool c32 = abi_user32(current_pt_regs());
	unsigned int i;

	for (i = 0; i < n; i++, e++) {
		if (c32) {
			struct { s32 ev; u16 src, pad; u32 obj, user; } k = {
				e->events, e->source, 0, e->object, e->user };

			if (copy_to_user((void __user *)u, &k, sizeof(k)))
				return -EFAULT;
			u += sizeof(k);
		} else {
			struct { s32 ev; u16 src, pad; u64 obj, user; } k = {
				e->events, e->source, 0, e->object, e->user };

			if (copy_to_user((void __user *)u, &k, sizeof(k)))
				return -EFAULT;
			u += sizeof(k);
		}
	}
	return 0;
}

static long ilport_getn(struct abi_ctx *ctx, struct file *pf, struct ilport *p,
			u32 *v2)
{
	unsigned int max = ctx->args[3], want = ctx->args[4], got = 0;
	struct __kernel_timespec k;
	struct timespec64 ts;
	struct ilport_ev *ev;
	long ret;

	if (want > max && max)
		return -EINVAL;
	if (!max) {				/* how many are there? */
		mutex_lock(&p->lock);
		ret = ilport_collect(p, NULL, 0, NULL, true);
		mutex_unlock(&p->lock);
		return ret;
	}
	if (!ctx->args[2])
		return -EFAULT;
	if (!want)
		return 0;
	if (max > PORT_MAX_LIST)
		max = PORT_MAX_LIST;
	if (ctx->args[5]) {
		if (il_get_ts(ctx->args[5], &k))
			return -EFAULT;
		ts.tv_sec = k.tv_sec;
		ts.tv_nsec = k.tv_nsec;
		if (!timespec64_valid(&ts))
			return -EINVAL;
	}
	ev = kvmalloc_array(max, sizeof(*ev), GFP_KERNEL);
	if (!ev)
		return -ENOMEM;
	ret = ilport_wait(pf, p, ev, max, want, ctx->args[5] ? &ts : NULL,
			  &got);
	if (ilport_put(ctx->args[2], ev, got))
		ret = -EFAULT;
	kvfree(ev);
	if (ret == -ETIME) {			/* not an error: rval2 says so */
		*v2 = IL_ETIME;
		return got;
	}
	return ret;
}

static long ilport_get1(struct abi_ctx *ctx, struct file *pf, struct ilport *p)
{
	struct timespec64 ts = {
		.tv_sec = abi_user32(ctx->regs) ? (s32)ctx->args[3] :
						  (s64)ctx->args[3],
		.tv_nsec = abi_user32(ctx->regs) ? (s32)ctx->args[4] :
						   (s64)ctx->args[4],
	};
	struct ilport_ev ev;
	unsigned int got;
	long ret;

	if (ctx->args[5] && !timespec64_valid(&ts))
		return -EINVAL;
	ret = ilport_wait(pf, p, &ev, 1, 1, ctx->args[5] ? &ts : NULL, &got);
	if (ret < 0)
		return ret;
	return ilport_put(ctx->args[2], &ev, 1);
}

/* port_sendn(ports[], errors[], nent, events, user): the count sent */
static long ilport_sendn(struct abi_ctx *ctx)
{
	unsigned int n = ctx->args[3], i, ok = 0;
	int __user *ports = (int __user *)ctx->args[1];
	int __user *errs = (int __user *)ctx->args[2];
	struct ilport *p;
	struct file *f;
	int fd, err;

	if (!n || n > PORT_MAX_LIST)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		if (get_user(fd, ports + i))
			return -EFAULT;
		p = ilport_get(fd, &f);
		if (IS_ERR(p)) {
			err = PTR_ERR(p);
		} else {
			err = ilport_send(p, PORT_SOURCE_USER, ctx->args[4], 0,
					  ctx->args[5], false);
			fput(f);
		}
		if (put_user(err ? abi_errno(ctx->pers, err) : 0, errs + i))
			return -EFAULT;
		ok += !err;
	}
	return ok;
}

/*
 * port() returns two values (SE_64RVAL): a 32-bit program gets them in
 * two registers, a 64-bit one in one register laid out as illumos'
 * rval_t, so the first is the low half on x86 and the high half on
 * SPARC (where libc takes it with srax).
 */
static long ilport_rvals(struct abi_ctx *ctx, u32 v1, u32 v2)
{
	if (abi_user32(ctx->regs)) {
		illumos_retval2(ctx, v2);
		return v1;
	}
#ifdef __BIG_ENDIAN
	return (long)((u64)v1 << 32 | v2);
#else
	return (long)((u64)v2 << 32 | v1);
#endif
}

static long il_port1(struct abi_ctx *ctx, u32 *v2);

/* port(opcode, a0, a1, a2, a3, a4): args[0] is the opcode */
long il_port(struct abi_ctx *ctx)
{
	u32 v2 = 0;
	long ret = il_port1(ctx, &v2);

	return abi_is_error(ret) ? ret : ilport_rvals(ctx, ret, v2);
}

static long il_port1(struct abi_ctx *ctx, u32 *v2)
{
	int op = ctx->args[0];
	struct ilport *p;
	struct file *f;
	long ret;

	if (op & PORT_SYS_NOPORT) {
		switch (op & PORT_CODE_MASK) {
		case PORT_CREATE:
			return ilport_create();
		case PORT_SENDN:
			return ilport_sendn(ctx);
		}
	}
	p = ilport_get((int)ctx->args[1], &f);
	if (IS_ERR(p))
		return PTR_ERR(p);
	switch (op & PORT_CODE_MASK) {
	case PORT_GET:
		ret = ilport_get1(ctx, f, p);
		break;
	case PORT_GETN:
		ret = ilport_getn(ctx, f, p, v2);
		break;
	case PORT_ASSOCIATE:
		if ((int)ctx->args[2] != PORT_SOURCE_FD &&
		    (int)ctx->args[2] != PORT_SOURCE_FILE)
			ret = -EINVAL;
		else
			ret = ilport_associate(p, (int)ctx->args[2],
					       ctx->args[3], (int)ctx->args[4],
					       ctx->args[5]);
		break;
	case PORT_DISSOCIATE:
		if ((int)ctx->args[2] != PORT_SOURCE_FD &&
		    (int)ctx->args[2] != PORT_SOURCE_FILE)
			ret = -EINVAL;
		else
			ret = ilport_dissociate(p, (int)ctx->args[2],
						ctx->args[3]);
		break;
	case PORT_SEND:
		ret = ilport_send(p, PORT_SOURCE_USER, (int)ctx->args[2], 0,
				  ctx->args[3], false);
		break;
	case PORT_ALERT:
		ret = 0;
		mutex_lock(&p->lock);
		if (((int)ctx->args[2] & PORT_ALERT_INVALID) ==
		    PORT_ALERT_INVALID)
			ret = -EINVAL;
		else if (!(int)ctx->args[3])
			p->alert = false;
		else if ((int)ctx->args[2] == PORT_ALERT_UPDATE && p->alert)
			ret = -EBUSY;
		else {
			p->alert = true;
			p->alert_events = ctx->args[3];
			p->alert_user = ctx->args[4];
		}
		mutex_unlock(&p->lock);
		if (!ret)
			wake_up_interruptible_all(&p->wq);
		break;
	case PORT_DISPATCH:	/* (port, source, events, object, user) */
		if ((int)ctx->args[2] == PORT_SOURCE_AIO ||
		    (int)ctx->args[2] == PORT_SOURCE_MQ)
			ret = ilport_send(p, (int)ctx->args[2],
					  (int)ctx->args[3], ctx->args[4],
					  ctx->args[5], op & PORT_SYS_NOSHARE);
		else
			ret = -EINVAL;
		break;
	default:
		ret = -EINVAL;
	}
	fput(f);
	return ret;
}
