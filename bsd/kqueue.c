// SPDX-License-Identifier: GPL-2.0
/*
 * abi_bsd - kqueue(2) and kevent(2) for FreeBSD, NetBSD and OpenBSD
 *
 * A kqueue is an anonymous-inode file.  Each registered event (knote)
 * is one of:
 *
 *  - a descriptor (EVFILT_READ, EVFILT_WRITE): the knote holds a
 *    reference to the file and hangs on its poll wait queues, as epoll
 *    does; a wakeup queues the knote, and its state (readable? how
 *    much?) is worked out when kevent() collects it.  Regular files are
 *    always readable to poll(), so for them (and EVFILT_VNODE) the
 *    knote is checked again every KQ_POLL_MS while kevent() waits;
 *  - a timer (EVFILT_TIMER): an hrtimer;
 *  - a user event (EVFILT_USER);
 *  - a signal or a process (EVFILT_SIGNAL, EVFILT_PROC): found by the
 *    signal_generate, sched_process_exit/fork/exec tracepoints.
 *
 * BSD drops the knotes of a descriptor when it is closed.  The knote's
 * file reference would keep e.g. a socket open, so the personalities
 * call bsd_kq_fdclose() from close(), dup2() and closefrom().
 *
 * The three systems agree on the flags and on most filters; they
 * differ in the layout of struct kevent and in the filter numbers,
 * which struct bsd_kq_abi describes.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/poll.h>
#include <linux/hrtimer.h>
#include <linux/slab.h>
#include <linux/sched/signal.h>
#include <linux/tracepoint.h>
#include <linux/net.h>
#include <asm/ioctls.h>
#include <linux/hashtable.h>
#include <linux/binfmts.h>
#include <net/sock.h>
#include <trace/events/signal.h>

#include <abiemu/bsd.h>

#define KQ_POLL_MS	100

/* flags, the same on all three */
#define EV_ADD		0x0001
#define EV_DELETE	0x0002
#define EV_ENABLE	0x0004
#define EV_DISABLE	0x0008
#define EV_ONESHOT	0x0010
#define EV_CLEAR	0x0020
#define EV_RECEIPT	0x0040
#define EV_DISPATCH	0x0080
#define EV_ERROR	0x4000
#define EV_EOF		0x8000

#define NOTE_FFCTRLMASK	0xc0000000
#define NOTE_FFAND	0x40000000
#define NOTE_FFOR	0x80000000
#define NOTE_FFCOPY	0xc0000000
#define NOTE_FFLAGSMASK	0x00ffffff
#define NOTE_TRIGGER	0x01000000

#define NOTE_LOWAT	0x0001

#define NOTE_DELETE	0x0001
#define NOTE_WRITE	0x0002
#define NOTE_EXTEND	0x0004
#define NOTE_ATTRIB	0x0008
#define NOTE_LINK	0x0010
#define NOTE_RENAME	0x0020

#define NOTE_EXIT	0x80000000
#define NOTE_FORK	0x40000000
#define NOTE_EXEC	0x20000000

#define NOTE_ABSTIME	0x00000010

struct kev {
	u64	ident;
	s32	filter;		/* as the program gave it */
	u32	flags;
	u32	fflags;
	s64	data;
	u64	udata;
	u64	ext[4];
};

struct kq {
	struct mutex		mtx;	/* changes and collection */
	spinlock_t		lock;	/* ready list, queued, state */
	wait_queue_head_t	wq;
	struct list_head	ready;
	struct list_head	polled;	/* checked every KQ_POLL_MS */
	DECLARE_HASHTABLE(knotes, 8);
	struct list_head	all;	/* kq_list */
	pid_t			tgid;
};

struct knote;

struct kn_pollent {
	wait_queue_entry_t	wait;
	wait_queue_head_t	*whead;
	struct knote		*kn;
};

struct knote {
	struct hlist_node	hash;
	struct list_head	rlink;	/* kq->ready or kq->polled */
	struct list_head	glink;	/* kq_sig / kq_proc */
	struct kq		*kq;
	int			type;	/* KF_* */
	struct kev		kev;	/* as registered */
	bool			queued, disabled, polled;
	/* descriptors */
	struct file		*file;
	struct kn_pollent	pe[2];
	int			npe;
	/* fired state (under kq->lock) */
	u64			count;	/* timer, signal */
	u32			fout;	/* fflags to report */
	s64			dout;	/* data to report */
	bool			eof;
	/* timer */
	struct hrtimer		timer;
	ktime_t			period;
	/* signal, process */
	int			lsig;
	pid_t			pid;
	/* vnode snapshot */
	loff_t			v_size;
	struct timespec64	v_mtime, v_ctime;
	unsigned int		v_nlink;
	struct dentry		*v_parent;
	u32			v_hash;
	s64			last_data;
	u32			kq_truncate;
};

static LIST_HEAD(kq_list);
static DEFINE_MUTEX(kq_list_mutex);
static atomic_t kq_count = ATOMIC_INIT(0);

/* knotes for signals and processes, found by the tracepoints */
static LIST_HEAD(kq_sig);
static LIST_HEAD(kq_proc);
static DEFINE_SPINLOCK(kq_glock);
static atomic_t kq_nsig = ATOMIC_INIT(0), kq_nproc = ATOMIC_INIT(0);

/* ---- layouts ---- */

static int filter_type(const struct bsd_kq_abi *abi, s32 filter)
{
	int i = abi->wide ? filter + 1 : -filter;

	if (i < 1 || i >= ARRAY_SIZE(abi->filt))
		return KF_NONE;
	return abi->filt[i];
}

/*
 * i386 programs: ident and udata are 4 bytes and 64-bit members only
 * 4-byte aligned; FreeBSD 11's data is pointer sized too.
 */
static bool kev32(void)
{
	return abi_user32(current_pt_regs());
}

/*
 * A 32-bit program's struct kevent: abi->size32 is the i386 one; on
 * arm (EABI) its 64-bit data and the ext array are 8-byte aligned,
 * which moves them and what follows by 4 bytes (TAIL: the struct's
 * size rounded to 8).
 */
#ifdef CONFIG_X86_64
#define KEV_ARM		0
#else
#define KEV_ARM		4
#endif

static size_t kev_size32(const struct bsd_kq_abi *abi)
{
	if (!KEV_ARM || abi->data_ptr)
		return abi->size32;
	return ALIGN(abi->size32 + (abi->wide ? 0 : KEV_ARM), 8);
}

static size_t kev_size(const struct bsd_kq_abi *abi)
{
	return kev32() ? kev_size32(abi) : abi->size;
}

static void kev_get32(const struct bsd_kq_abi *abi, const u8 *b,
		      struct kev *k)
{
	k->ident = *(u32 *)b;
	if (abi->wide) {
		k->filter = *(s32 *)(b + 4);
		k->flags = *(u32 *)(b + 8);
		k->fflags = *(u32 *)(b + 12);
		k->data = *(s64 *)(b + 16);
		k->udata = *(u32 *)(b + 24);
		if (abi->size32 >= 60)
			memcpy(k->ext, b + 28 + KEV_ARM, 32);
		return;
	}
	k->filter = *(s16 *)(b + 4);
	k->flags = *(u16 *)(b + 6);
	k->fflags = *(u32 *)(b + 8);
	if (abi->data_ptr) {
		k->data = *(s32 *)(b + 12);
		k->udata = *(u32 *)(b + 16);
		return;
	}
	k->data = *(s64 *)(b + 12 + KEV_ARM);
	k->udata = *(u32 *)(b + 20 + KEV_ARM);
	if (abi->size32 >= 56)
		memcpy(k->ext, b + 24 + 2 * KEV_ARM, 32);
}

static void kev_put32(const struct bsd_kq_abi *abi, u8 *b,
		      const struct kev *k)
{
	memset(b, 0, kev_size32(abi));
	*(u32 *)b = k->ident;
	if (abi->wide) {
		*(s32 *)(b + 4) = k->filter;
		*(u32 *)(b + 8) = k->flags;
		*(u32 *)(b + 12) = k->fflags;
		*(s64 *)(b + 16) = k->data;
		*(u32 *)(b + 24) = k->udata;
		if (abi->size32 >= 60)
			memcpy(b + 28 + KEV_ARM, k->ext, 32);
		return;
	}
	*(s16 *)(b + 4) = k->filter;
	*(u16 *)(b + 6) = k->flags;
	*(u32 *)(b + 8) = k->fflags;
	if (abi->data_ptr) {
		*(s32 *)(b + 12) = k->data;
		*(u32 *)(b + 16) = k->udata;
		return;
	}
	*(s64 *)(b + 12 + KEV_ARM) = k->data;
	*(u32 *)(b + 20 + KEV_ARM) = k->udata;
	if (abi->size32 >= 56)
		memcpy(b + 24 + 2 * KEV_ARM, k->ext, 32);
}

static int kev_get(const struct bsd_kq_abi *abi, const u8 __user *p,
		   struct kev *k)
{
	u8 b[80];

	if (kev32()) {
		if (!abi->size32 || copy_from_user(b, p, kev_size32(abi)))
			return -EFAULT;
		memset(k, 0, sizeof(*k));
		kev_get32(abi, b, k);
		return 0;
	}
	if (copy_from_user(b, p, abi->size))
		return -EFAULT;
	memset(k, 0, sizeof(*k));
	k->ident = *(u64 *)b;
	if (abi->wide) {
		k->filter = *(s32 *)(b + 8);
		k->flags = *(u32 *)(b + 12);
		k->fflags = *(u32 *)(b + 16);
		k->data = *(s64 *)(b + 24);
		k->udata = *(u64 *)(b + 32);
		if (abi->size >= 72)
			memcpy(k->ext, b + 40, 32);
	} else {
		k->filter = *(s16 *)(b + 8);
		k->flags = *(u16 *)(b + 10);
		k->fflags = *(u32 *)(b + 12);
		k->data = *(s64 *)(b + 16);
		k->udata = *(u64 *)(b + 24);
		if (abi->size >= 64)
			memcpy(k->ext, b + 32, 32);
	}
	return 0;
}

static int kev_put(const struct bsd_kq_abi *abi, u8 __user *p,
		   const struct kev *k)
{
	u8 b[80];

	memset(b, 0, sizeof(b));
	if (kev32()) {
		kev_put32(abi, b, k);
		return copy_to_user(p, b, kev_size32(abi)) ? -EFAULT : 0;
	}
	*(u64 *)b = k->ident;
	if (abi->wide) {
		*(s32 *)(b + 8) = k->filter;
		*(u32 *)(b + 12) = k->flags;
		*(u32 *)(b + 16) = k->fflags;
		*(s64 *)(b + 24) = k->data;
		*(u64 *)(b + 32) = k->udata;
		if (abi->size >= 72)
			memcpy(b + 40, k->ext, 32);
	} else {
		*(s16 *)(b + 8) = k->filter;
		*(u16 *)(b + 10) = k->flags;
		*(u32 *)(b + 12) = k->fflags;
		*(s64 *)(b + 16) = k->data;
		*(u64 *)(b + 24) = k->udata;
		if (abi->size >= 64)
			memcpy(b + 32, k->ext, 32);
	}
	return copy_to_user(p, b, abi->size) ? -EFAULT : 0;
}

/* ---- queueing ---- */

static void kn_queue(struct knote *kn)
{
	struct kq *kq = kn->kq;
	unsigned long flags;

	spin_lock_irqsave(&kq->lock, flags);
	if (!kn->queued && !kn->disabled && !kn->polled) {
		kn->queued = true;
		list_add_tail(&kn->rlink, &kq->ready);
	}
	spin_unlock_irqrestore(&kq->lock, flags);
	wake_up(&kq->wq);
}

static __poll_t kn_interest(struct knote *kn)
{
	if (kn->type == KF_WRITE)
		return EPOLLOUT | EPOLLWRNORM | EPOLLHUP | EPOLLERR;
	return EPOLLIN | EPOLLRDNORM | EPOLLHUP | EPOLLERR | EPOLLRDHUP;
}

static int kn_wake(wait_queue_entry_t *wait, unsigned int mode, int sync,
		   void *key)
{
	struct kn_pollent *pe = container_of(wait, struct kn_pollent, wait);
	__poll_t mask = key_to_poll(key);

	if (mask & POLLFREE) {	/* the queue is going away */
		list_del_init(&wait->entry);
		smp_store_release(&pe->whead, NULL);
		return 0;
	}
	if (mask && !(mask & kn_interest(pe->kn)))
		return 0;
	kn_queue(pe->kn);
	return 0;
}

struct kn_ptable {
	poll_table	pt;
	struct knote	*kn;
};

static void kn_qproc(struct file *file, wait_queue_head_t *whead,
		     poll_table *pt)
{
	struct knote *kn = container_of(pt, struct kn_ptable, pt)->kn;
	struct kn_pollent *pe;

	if (kn->npe >= ARRAY_SIZE(kn->pe))
		return;
	pe = &kn->pe[kn->npe++];
	pe->kn = kn;
	pe->whead = whead;
	init_waitqueue_func_entry(&pe->wait, kn_wake);
	add_wait_queue(whead, &pe->wait);
}

/* ---- evaluating a descriptor ---- */

static s64 kn_fionread(struct abi_ctx *ctx, struct file *file)
{
	int __user *u;
	int n;

	if (!file->f_op->unlocked_ioctl)
		return -1;
	u = abi_gap(ctx, sizeof(int));
	if (!u)
		return -1;
	if (file->f_op->unlocked_ioctl(file, FIONREAD, (unsigned long)u) ||
	    get_user(n, u))
		return -1;
	return n;
}

static void vnode_snap(struct knote *kn, u32 *changes)
{
	struct inode *inode = file_inode(kn->file);
	struct dentry *d = kn->file->f_path.dentry;
	struct timespec64 mt = inode_get_mtime(inode);
	struct timespec64 ct = inode_get_ctime(inode);
	loff_t size = i_size_read(inode);
	u32 c = 0;

	if (changes) {
		if (!inode->i_nlink || d_unhashed(d))
			c |= NOTE_DELETE;
		if (size > kn->v_size)
			c |= NOTE_EXTEND;
		if (size < kn->v_size)
			c |= kn->kq_truncate;
		if (!timespec64_equal(&mt, &kn->v_mtime) || size != kn->v_size)
			c |= NOTE_WRITE;
		else if (!timespec64_equal(&ct, &kn->v_ctime))
			c |= NOTE_ATTRIB;
		if (inode->i_nlink != kn->v_nlink && inode->i_nlink)
			c |= NOTE_LINK;
		if (READ_ONCE(d->d_parent) != kn->v_parent ||
		    READ_ONCE(d->d_name.hash) != kn->v_hash)
			c |= NOTE_RENAME;
		*changes = c;
	}
	kn->v_size = size;
	kn->v_mtime = mt;
	kn->v_ctime = ct;
	kn->v_nlink = inode->i_nlink;
	kn->v_parent = READ_ONCE(d->d_parent);
	kn->v_hash = READ_ONCE(d->d_name.hash);
}

/*
 * Is @kn ready to report?  Fills in out (flags EV_EOF, fflags, data).
 * Called with kq->mtx held, may sleep.
 */
static bool kn_ready(struct abi_ctx *ctx, struct knote *kn, struct kev *out)
{
	struct file *file = kn->file;
	unsigned long flags;
	bool ready = false;
	__poll_t mask;
	struct socket *sock;
	s64 n;

	*out = kn->kev;
	out->flags &= ~(EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE |
			EV_RECEIPT | EV_ERROR | EV_EOF);
	out->fflags = 0;
	out->data = 0;

	switch (kn->type) {
	case KF_READ:
	case KF_WRITE:
		if (S_ISREG(file_inode(file)->i_mode) && kn->type == KF_READ) {
			n = i_size_read(file_inode(file)) - file->f_pos;
			out->data = max_t(s64, n, 0);
			ready = n > 0;
			if (ready && (kn->kev.flags & EV_CLEAR))
				ready = n != kn->last_data;
			kn->last_data = n;
			return ready;
		}
		mask = vfs_poll(file, NULL);
		sock = sock_from_file(file);
		if (kn->type == KF_READ) {
			if (mask & (EPOLLHUP | EPOLLRDHUP))
				out->flags |= EV_EOF;
			if (sock && sock->sk && sock->sk->sk_state == 10 /* TCP_LISTEN */) {
				out->data = READ_ONCE(sock->sk->sk_ack_backlog);
				ready = out->data > 0;
				break;
			}
			ready = mask & (EPOLLIN | EPOLLRDNORM | EPOLLHUP |
					EPOLLERR | EPOLLRDHUP);
			if (ready) {
				n = kn_fionread(ctx, file);
				out->data = n >= 0 ? n : 1;
			}
			if (ready && (kn->kev.fflags & NOTE_LOWAT) &&
			    !(out->flags & EV_EOF) && out->data < kn->kev.data)
				ready = false;
		} else {
			if (mask & (EPOLLHUP | EPOLLERR))
				out->flags |= EV_EOF;
			ready = mask & (EPOLLOUT | EPOLLWRNORM | EPOLLHUP |
					EPOLLERR);
			if (sock && sock->sk)
				out->data = max_t(int, sock->sk->sk_sndbuf -
						  sock->sk->sk_wmem_queued, 0);
			else
				out->data = PAGE_SIZE;
		}
		if ((out->flags & EV_EOF) && sock && sock->sk)
			out->fflags = abi_errno(ctx->pers,
						-READ_ONCE(sock->sk->sk_err));
		return ready;

	case KF_VNODE: {
		u32 c;

		vnode_snap(kn, &c);
		spin_lock_irqsave(&kn->kq->lock, flags);
		kn->fout |= c & kn->kev.fflags;
		out->fflags = kn->fout;
		ready = kn->fout != 0;
		spin_unlock_irqrestore(&kn->kq->lock, flags);
		return ready;
	}

	case KF_TIMER:
	case KF_SIGNAL:
		spin_lock_irqsave(&kn->kq->lock, flags);
		out->data = kn->count;
		ready = kn->count > 0;
		spin_unlock_irqrestore(&kn->kq->lock, flags);
		return ready;

	case KF_USER:
		spin_lock_irqsave(&kn->kq->lock, flags);
		out->fflags = kn->fout;
		ready = kn->count > 0;
		spin_unlock_irqrestore(&kn->kq->lock, flags);
		return ready;

	case KF_PROC:
		spin_lock_irqsave(&kn->kq->lock, flags);
		out->fflags = kn->fout;
		out->data = kn->dout;
		ready = kn->fout != 0;
		if (kn->eof)
			out->flags |= EV_EOF | EV_ONESHOT;
		spin_unlock_irqrestore(&kn->kq->lock, flags);
		if (ready && (out->fflags & NOTE_EXIT))
			out->data = abi_bsd_wstatus(ctx, out->data);
		return ready;
	}
	return false;
}

/* after reporting: forget what was reported */
static void kn_clear(struct knote *kn)
{
	unsigned long flags;

	spin_lock_irqsave(&kn->kq->lock, flags);
	switch (kn->type) {
	case KF_TIMER:
	case KF_SIGNAL:
		kn->count = 0;
		break;
	case KF_USER:
		if (kn->kev.flags & EV_CLEAR) {
			kn->count = 0;
			kn->fout = 0;
		}
		break;
	case KF_VNODE:
	case KF_PROC:
		kn->fout = 0;
		break;
	}
	spin_unlock_irqrestore(&kn->kq->lock, flags);
}

/* Does the knote stay queued after it was reported? */
static bool kn_level(struct knote *kn)
{
	switch (kn->type) {
	case KF_READ:
	case KF_WRITE:
		return !(kn->kev.flags & EV_CLEAR);
	case KF_USER:
		return !(kn->kev.flags & EV_CLEAR);
	}
	return false;
}

/* ---- timers ---- */

static enum hrtimer_restart kn_timer_fn(struct hrtimer *t)
{
	struct knote *kn = container_of(t, struct knote, timer);
	enum hrtimer_restart r = HRTIMER_NORESTART;
	unsigned long flags;
	u64 n = 1;

	if (kn->period && !(kn->kev.flags & EV_ONESHOT)) {
		n = hrtimer_forward_now(t, kn->period);
		r = HRTIMER_RESTART;
	}
	spin_lock_irqsave(&kn->kq->lock, flags);
	kn->count += n ?: 1;
	spin_unlock_irqrestore(&kn->kq->lock, flags);
	kn_queue(kn);
	return r;
}

static int kn_timer_start(const struct bsd_kq_abi *abi, struct knote *kn)
{
	u32 ff = kn->kev.fflags;
	s64 v = kn->kev.data;
	u64 unit;	/* ns */
	bool abs = ff & NOTE_ABSTIME;

	if (v < 0)
		return -EINVAL;
	if (abi->timer_bits) {		/* FreeBSD: one bit per unit */
		unit = ff & 1 ? NSEC_PER_SEC : ff & 4 ? NSEC_PER_USEC :
		       ff & 8 ? 1 : NSEC_PER_MSEC;
	} else {			/* NetBSD, OpenBSD: a number */
		static const u64 u[4] = { NSEC_PER_MSEC, NSEC_PER_SEC,
					  NSEC_PER_USEC, 1 };
		unit = u[ff & 3];
	}
	if (v > KTIME_MAX / unit)
		v = KTIME_MAX / unit;
	hrtimer_setup(&kn->timer, kn_timer_fn,
		      abs ? CLOCK_REALTIME : CLOCK_MONOTONIC,
		      abs ? HRTIMER_MODE_ABS : HRTIMER_MODE_REL);
	if (abs) {
		kn->period = 0;
		hrtimer_start(&kn->timer, ns_to_ktime(v * unit), HRTIMER_MODE_ABS);
	} else {
		kn->period = ns_to_ktime(max_t(u64, v * unit, 1));
		hrtimer_start(&kn->timer, kn->period, HRTIMER_MODE_REL);
	}
	return 0;
}

/* ---- adding and removing knotes ---- */

static struct knote *kn_find(struct kq *kq, u64 ident, int type)
{
	struct knote *kn;

	hash_for_each_possible(kq->knotes, kn, hash, ident)
		if (kn->kev.ident == ident && kn->type == type)
			return kn;
	return NULL;
}

static void kn_free(struct knote *kn)
{
	struct kq *kq = kn->kq;
	unsigned long flags;
	int i;

	for (i = 0; i < kn->npe; i++) {
		wait_queue_head_t *wh;

		rcu_read_lock();
		wh = smp_load_acquire(&kn->pe[i].whead);
		if (wh)
			remove_wait_queue(wh, &kn->pe[i].wait);
		rcu_read_unlock();
	}
	if (kn->type == KF_TIMER)
		hrtimer_cancel(&kn->timer);
	if (kn->type == KF_SIGNAL || kn->type == KF_PROC) {
		spin_lock_irqsave(&kq_glock, flags);
		list_del(&kn->glink);
		spin_unlock_irqrestore(&kq_glock, flags);
		atomic_dec(kn->type == KF_SIGNAL ? &kq_nsig : &kq_nproc);
	}
	spin_lock_irqsave(&kq->lock, flags);
	if (kn->queued || kn->polled)
		list_del_init(&kn->rlink);
	kn->queued = false;
	spin_unlock_irqrestore(&kq->lock, flags);
	hash_del(&kn->hash);
	if (kn->file)
		fput(kn->file);
	kfree(kn);
}

static int kn_attach(struct abi_ctx *ctx, const struct bsd_kq_abi *abi,
		     struct kq *kq, struct knote *kn)
{
	struct task_struct *p;
	unsigned long flags;
	struct pid *pid;
	int err;

	switch (kn->type) {
	case KF_READ:
	case KF_WRITE:
	case KF_VNODE:
		if (kn->kev.ident > INT_MAX)
			return -EBADF;
		kn->file = fget(kn->kev.ident);
		if (!kn->file)
			return -EBADF;
		if (kn->type == KF_VNODE ||
		    (kn->type == KF_READ &&
		     S_ISREG(file_inode(kn->file)->i_mode))) {
			if (kn->type == KF_VNODE)
				vnode_snap(kn, NULL);
			kn->polled = true;
			spin_lock_irqsave(&kq->lock, flags);
			list_add_tail(&kn->rlink, &kq->polled);
			spin_unlock_irqrestore(&kq->lock, flags);
			return 0;
		} else {
			struct kn_ptable kpt = { .kn = kn };

			init_poll_funcptr(&kpt.pt, kn_qproc);
			kpt.pt._key = kn_interest(kn);
			vfs_poll(kn->file, &kpt.pt);
		}
		kn_queue(kn);		/* look at it at the next collection */
		return 0;

	case KF_TIMER:
		return kn_timer_start(abi, kn);

	case KF_USER:
		return 0;

	case KF_SIGNAL:
		kn->lsig = abi_bsd_sig_to_linux(kn->kev.ident);
		if (kn->kev.ident >= BSD_NSIG || !kn->lsig)
			return -EINVAL;
		kn->pid = current->tgid;
		spin_lock_irqsave(&kq_glock, flags);
		list_add(&kn->glink, &kq_sig);
		spin_unlock_irqrestore(&kq_glock, flags);
		atomic_inc(&kq_nsig);
		return 0;

	case KF_PROC:
		if (kn->kev.ident > INT_MAX)
			return -ESRCH;
		kn->pid = kn->kev.ident;
		pid = find_get_pid(kn->pid);
		p = pid ? get_pid_task(pid, PIDTYPE_TGID) : NULL;
		put_pid(pid);
		if (!p)
			return -ESRCH;
		spin_lock_irqsave(&kq_glock, flags);
		list_add(&kn->glink, &kq_proc);
		spin_unlock_irqrestore(&kq_glock, flags);
		atomic_inc(&kq_nproc);
		/* already gone: report its exit at once */
		err = 0;
		if (p->exit_state && (kn->kev.fflags & NOTE_EXIT)) {
			spin_lock_irqsave(&kq->lock, flags);
			kn->fout |= NOTE_EXIT;
			kn->dout = p->exit_code;
			kn->eof = true;
			spin_unlock_irqrestore(&kq->lock, flags);
			kn_queue(kn);
		}
		put_task_struct(p);
		return err;
	}
	return -EINVAL;
}

static void kn_user_fflags(struct knote *kn, u32 ff)
{
	u32 v = ff & NOTE_FFLAGSMASK;
	unsigned long flags;

	spin_lock_irqsave(&kn->kq->lock, flags);
	switch (ff & NOTE_FFCTRLMASK) {
	case NOTE_FFAND:
		kn->fout &= v;
		break;
	case NOTE_FFOR:
		kn->fout |= v;
		break;
	case NOTE_FFCOPY:
		kn->fout = v;
		break;
	}
	if (ff & NOTE_TRIGGER)
		kn->count = 1;
	spin_unlock_irqrestore(&kn->kq->lock, flags);
	if (ff & NOTE_TRIGGER)
		kn_queue(kn);
}

static void kn_enable(struct knote *kn, bool on)
{
	unsigned long flags;

	spin_lock_irqsave(&kn->kq->lock, flags);
	kn->disabled = !on;
	spin_unlock_irqrestore(&kn->kq->lock, flags);
	if (on)
		kn_queue(kn);
}

/* one entry of the changelist */
static int kq_change(struct abi_ctx *ctx, const struct bsd_kq_abi *abi,
		     struct kq *kq, struct kev *k)
{
	int type = filter_type(abi, k->filter);
	struct knote *kn;
	int err;

	if (type == KF_NONE)
		return -EINVAL;
	kn = kn_find(kq, k->ident, type);

	if (k->flags & EV_ADD) {
		if (kn) {
			/* modify */
			u32 keep = kn->kev.fflags;

			kn->kev.flags = k->flags;
			kn->kev.udata = k->udata;
			kn->kev.data = k->data;
			memcpy(kn->kev.ext, k->ext, sizeof(k->ext));
			if (type == KF_USER) {
				kn->kev.fflags = keep;
				kn_user_fflags(kn, k->fflags);
			} else {
				kn->kev.fflags = k->fflags;
			}
			if (type == KF_TIMER) {
				hrtimer_cancel(&kn->timer);
				kn->count = 0;
				err = kn_timer_start(abi, kn);
				if (err)
					return err;
			}
			if (!(k->flags & EV_DISABLE))
				kn_enable(kn, true);
		} else {
			kn = kzalloc(sizeof(*kn), GFP_KERNEL);
			if (!kn)
				return -ENOMEM;
			kn->kq = kq;
			kn->type = type;
			kn->kev = *k;
			kn->kq_truncate = abi->note_truncate;
			INIT_LIST_HEAD(&kn->rlink);
			INIT_LIST_HEAD(&kn->glink);
			kn->disabled = k->flags & EV_DISABLE;
			hash_add(kq->knotes, &kn->hash, k->ident);
			err = kn_attach(ctx, abi, kq, kn);
			if (err) {
				if (kn->type == KF_TIMER)
					kn->type = KF_USER;	/* no timer */
				if (kn->type == KF_SIGNAL ||
				    kn->type == KF_PROC)
					kn->type = KF_USER;	/* not listed */
				kn_free(kn);
				return err;
			}
			if (type == KF_USER)
				kn_user_fflags(kn, k->fflags);
		}
		if (k->flags & EV_DISABLE)
			kn_enable(kn, false);
		return 0;
	}
	if (!kn)
		return -ENOENT;
	if (k->flags & EV_DELETE) {
		kn_free(kn);
		return 0;
	}
	if (k->flags & EV_ENABLE)
		kn_enable(kn, true);
	if (k->flags & EV_DISABLE)
		kn_enable(kn, false);
	if (type == KF_USER)
		kn_user_fflags(kn, k->fflags);
	return 0;
}

/* ---- collecting ---- */

static int kq_collect(struct abi_ctx *ctx, const struct bsd_kq_abi *abi,
		      struct kq *kq, u8 __user *ulist, int max)
{
	struct knote *kn, *tmp;
	LIST_HEAD(local);
	LIST_HEAD(keep);
	unsigned long flags;
	struct kev out;
	int n = 0;

	/* descriptors that poll() cannot watch: look at them each time */
	list_for_each_entry_safe(kn, tmp, &kq->polled, rlink) {
		if (n >= max)
			break;
		if (kn->disabled || !kn_ready(ctx, kn, &out))
			continue;
		if (kev_put(abi, ulist + n * kev_size(abi), &out))
			return n ?: -EFAULT;
		n++;
		kn_clear(kn);
		if (kn->kev.flags & EV_ONESHOT)
			kn_free(kn);
		else if (kn->kev.flags & EV_DISPATCH)
			kn->disabled = true;
	}

	spin_lock_irqsave(&kq->lock, flags);
	list_splice_init(&kq->ready, &local);
	spin_unlock_irqrestore(&kq->lock, flags);

	list_for_each_entry_safe(kn, tmp, &local, rlink) {
		if (n >= max)
			break;
		if (kn->disabled || !kn_ready(ctx, kn, &out)) {
			spin_lock_irqsave(&kq->lock, flags);
			list_del_init(&kn->rlink);
			kn->queued = false;
			spin_unlock_irqrestore(&kq->lock, flags);
			continue;
		}
		if (kev_put(abi, ulist + n * kev_size(abi), &out)) {
			if (!n)
				n = -EFAULT;
			break;
		}
		n++;
		kn_clear(kn);
		if ((kn->kev.flags & EV_ONESHOT) ||
		    (kn->type == KF_PROC && (out.flags & EV_EOF))) {
			list_del_init(&kn->rlink);
			kn->queued = false;
			kn_free(kn);
			continue;
		}
		spin_lock_irqsave(&kq->lock, flags);
		if (kn->kev.flags & EV_DISPATCH)
			kn->disabled = true;
		if (!kn->disabled && kn_level(kn)) {
			list_move_tail(&kn->rlink, &keep);
		} else {
			list_del_init(&kn->rlink);
			kn->queued = false;
		}
		spin_unlock_irqrestore(&kq->lock, flags);
	}

	/* the rest stays queued; level-triggered ones go to the back */
	spin_lock_irqsave(&kq->lock, flags);
	list_splice(&local, &kq->ready);
	list_splice_tail(&keep, &kq->ready);
	spin_unlock_irqrestore(&kq->lock, flags);
	return n;
}

static bool kq_has_ready(struct kq *kq)
{
	unsigned long flags;
	bool r;

	spin_lock_irqsave(&kq->lock, flags);
	r = !list_empty(&kq->ready);
	spin_unlock_irqrestore(&kq->lock, flags);
	return r;
}

/* ---- the kqueue file ---- */

static __poll_t kq_poll(struct file *file, poll_table *pt)
{
	struct kq *kq = file->private_data;

	poll_wait(file, &kq->wq, pt);
	return kq_has_ready(kq) ? EPOLLIN | EPOLLRDNORM : 0;
}

static int kq_release(struct inode *inode, struct file *file)
{
	struct kq *kq = file->private_data;
	struct hlist_node *tmp;
	struct knote *kn;
	int b;

	mutex_lock(&kq_list_mutex);
	list_del(&kq->all);
	mutex_unlock(&kq_list_mutex);
	atomic_dec(&kq_count);
	mutex_lock(&kq->mtx);
	hash_for_each_safe(kq->knotes, b, tmp, kn, hash)
		kn_free(kn);
	mutex_unlock(&kq->mtx);
	kfree(kq);
	return 0;
}

static const struct file_operations kq_fops = {
	.owner		= THIS_MODULE,
	.release	= kq_release,
	.poll		= kq_poll,
	.llseek		= noop_llseek,
};

/* kqueue(), kqueue1(flags), kqueuex(): @oflags are Linux O_CLOEXEC/O_NONBLOCK */
long bsd_kq_create(unsigned int oflags)
{
	struct kq *kq = kzalloc(sizeof(*kq), GFP_KERNEL);
	int fd;

	if (!kq)
		return -ENOMEM;
	mutex_init(&kq->mtx);
	spin_lock_init(&kq->lock);
	init_waitqueue_head(&kq->wq);
	INIT_LIST_HEAD(&kq->ready);
	INIT_LIST_HEAD(&kq->polled);
	hash_init(kq->knotes);
	kq->tgid = current->tgid;
	fd = anon_inode_getfd("[kqueue]", &kq_fops, kq,
			      O_RDWR | (oflags & (O_CLOEXEC | O_NONBLOCK)));
	if (fd < 0) {
		kfree(kq);
		return fd;
	}
	mutex_lock(&kq_list_mutex);
	list_add(&kq->all, &kq_list);
	mutex_unlock(&kq_list_mutex);
	atomic_inc(&kq_count);
	return fd;
}
EXPORT_SYMBOL_GPL(bsd_kq_create);

/*
 * kevent(kq, changelist, nchanges, eventlist, nevents, timeout); the
 * timeout is a struct timespec with a 64-bit tv_sec on all three.
 */
long bsd_kq_kevent(struct abi_ctx *ctx, const struct bsd_kq_abi *abi)
{
	u8 __user *changes = (u8 __user *)ctx->args[1];
	u8 __user *events = (u8 __user *)ctx->args[3];
	int nchanges = (int)ctx->args[2], nevents = (int)ctx->args[4];
	const void __user *uts = (const void __user *)ctx->args[5];
	struct timespec64 ts;
	ktime_t deadline = KTIME_MAX;
	struct fd f;
	struct kq *kq;
	long ret = 0;
	int i, n = 0;

	if (nchanges < 0 || nevents < 0)
		return -EINVAL;
	if (uts) {
		if (abi_bsd_get_timespec(ctx, uts, &ts))
			return -EFAULT;
		if (!timespec64_valid(&ts))
			return -EINVAL;
		deadline = ktime_add_safe(ktime_get(), timespec64_to_ktime(ts));
	}
	f = fdget(ctx->args[0]);
	if (!fd_file(f))
		return -EBADF;
	if (fd_file(f)->f_op != &kq_fops) {
		fdput(f);
		return -EBADF;
	}
	kq = fd_file(f)->private_data;

	mutex_lock(&kq->mtx);
	for (i = 0; i < nchanges; i++) {
		struct kev k;
		int err;

		if (kev_get(abi, changes + i * kev_size(abi), &k)) {
			ret = -EFAULT;
			goto out;
		}
		err = kq_change(ctx, abi, kq, &k);
		if (err || (k.flags & EV_RECEIPT)) {
			if (n >= nevents) {
				if (err) {
					ret = err;
					goto out;
				}
				continue;
			}
			k.flags = EV_ERROR;
			k.data = err ? abi_errno(ctx->pers, err) : 0;
			if (kev_put(abi, events + n * kev_size(abi), &k)) {
				ret = -EFAULT;
				goto out;
			}
			n++;
		}
	}
	if (n) {			/* errors are all that is returned */
		ret = n;
		goto out;
	}

	for (;;) {
		ktime_t now, wait;
		long t;

		if (nevents == 0)
			break;
		ret = kq_collect(ctx, abi, kq, events, nevents);
		if (ret)
			break;
		now = ktime_get();
		if (ktime_compare(now, deadline) >= 0)
			break;
		wait = ktime_sub(deadline, now);
		if (!list_empty(&kq->polled))
			wait = min(wait, ms_to_ktime(KQ_POLL_MS));
		mutex_unlock(&kq->mtx);
		t = wait_event_interruptible_hrtimeout(kq->wq,
						       kq_has_ready(kq), wait);
		mutex_lock(&kq->mtx);
		if (t == -ERESTARTSYS) {
			ret = -EINTR;
			break;
		}
	}
out:
	mutex_unlock(&kq->mtx);
	fdput(f);
	return ret;
}
EXPORT_SYMBOL_GPL(bsd_kq_kevent);

/* descriptors [lo, hi] of the calling process are being closed */
void bsd_kq_fdclose(unsigned int lo, unsigned int hi)
{
	struct hlist_node *tmp;
	struct knote *kn;
	struct kq *kq;
	int b;

	if (!atomic_read(&kq_count))
		return;
	mutex_lock(&kq_list_mutex);
	list_for_each_entry(kq, &kq_list, all) {
		if (kq->tgid != current->tgid)
			continue;
		mutex_lock(&kq->mtx);
		hash_for_each_safe(kq->knotes, b, tmp, kn, hash)
			if (kn->file && kn->kev.ident >= lo &&
			    kn->kev.ident <= hi)
				kn_free(kn);
		mutex_unlock(&kq->mtx);
	}
	mutex_unlock(&kq_list_mutex);
}
EXPORT_SYMBOL_GPL(bsd_kq_fdclose);

/* close(fd) and dup2(old, new): drop the knotes of the closed fd */
long bsd_sys_close(struct abi_ctx *ctx)
{
	bsd_kq_fdclose(ctx->args[0], ctx->args[0]);
	return abi_native1(ctx, __NR_close, ctx->args[0]);
}
EXPORT_SYMBOL_GPL(bsd_sys_close);

long bsd_sys_dup2(struct abi_ctx *ctx)
{
	if (ctx->args[0] != ctx->args[1])
		bsd_kq_fdclose(ctx->args[1], ctx->args[1]);
	return abi_native2(ctx, __NR_dup2, ctx->args[0], ctx->args[1]);
}
EXPORT_SYMBOL_GPL(bsd_sys_dup2);

/* ---- signals and processes ---- */

static void kq_tp_signal(void *data, int sig, struct kernel_siginfo *info,
			 struct task_struct *task, int group, int result)
{
	struct knote *kn;
	unsigned long flags, kf;

	if (!atomic_read(&kq_nsig))
		return;
	spin_lock_irqsave(&kq_glock, flags);
	list_for_each_entry(kn, &kq_sig, glink) {
		if (kn->pid != task->tgid || kn->lsig != sig)
			continue;
		spin_lock_irqsave(&kn->kq->lock, kf);
		kn->count++;
		spin_unlock_irqrestore(&kn->kq->lock, kf);
		kn_queue(kn);
	}
	spin_unlock_irqrestore(&kq_glock, flags);
}

static void kq_proc_note(pid_t pid, u32 note, int status, bool eof)
{
	struct knote *kn;
	unsigned long flags, kf;

	if (!atomic_read(&kq_nproc))
		return;
	spin_lock_irqsave(&kq_glock, flags);
	list_for_each_entry(kn, &kq_proc, glink) {
		if (kn->pid != pid || !(kn->kev.fflags & note))
			continue;
		spin_lock_irqsave(&kn->kq->lock, kf);
		kn->fout |= note;
		if (note & NOTE_EXIT)
			kn->dout = status;
		if (eof)
			kn->eof = true;
		spin_unlock_irqrestore(&kn->kq->lock, kf);
		kn_queue(kn);
	}
	spin_unlock_irqrestore(&kq_glock, flags);
}

static void kq_tp_exit(void *data, struct task_struct *p, bool group_dead)
{
	int code;

	if (!group_dead)
		return;
	code = (p->signal->flags & SIGNAL_GROUP_EXIT) ?
		p->signal->group_exit_code : p->exit_code;
	kq_proc_note(p->tgid, NOTE_EXIT, code, true);
}

static void kq_tp_fork(void *data, struct task_struct *parent,
		       struct task_struct *child)
{
	if (thread_group_leader(child))
		kq_proc_note(parent->tgid, NOTE_FORK, 0, false);
}

static void kq_tp_exec(void *data, struct task_struct *p, pid_t old_pid,
		       struct linux_binprm *bprm)
{
	kq_proc_note(p->tgid, NOTE_EXEC, 0, false);
}

static struct tracepoint *tp_signal, *tp_exit, *tp_fork, *tp_exec;

static void kq_tp_lookup(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "signal_generate"))
		tp_signal = tp;
	else if (!strcmp(tp->name, "sched_process_exit"))
		tp_exit = tp;
	else if (!strcmp(tp->name, "sched_process_fork"))
		tp_fork = tp;
	else if (!strcmp(tp->name, "sched_process_exec"))
		tp_exec = tp;
}

int bsd_kq_init(void)
{
	for_each_kernel_tracepoint(kq_tp_lookup, NULL);
	if (!tp_signal || !tp_exit || !tp_fork || !tp_exec) {
		pr_warn("abi_bsd: kqueue: tracepoints missing, no EVFILT_SIGNAL/PROC\n");
		tp_signal = tp_exit = tp_fork = tp_exec = NULL;
		return 0;
	}
	tracepoint_probe_register(tp_signal, kq_tp_signal, NULL);
	tracepoint_probe_register(tp_exit, kq_tp_exit, NULL);
	tracepoint_probe_register(tp_fork, kq_tp_fork, NULL);
	tracepoint_probe_register(tp_exec, kq_tp_exec, NULL);
	return 0;
}

void bsd_kq_exit(void)
{
	if (!tp_signal)
		return;
	tracepoint_probe_unregister(tp_signal, kq_tp_signal, NULL);
	tracepoint_probe_unregister(tp_exit, kq_tp_exit, NULL);
	tracepoint_probe_unregister(tp_fork, kq_tp_fork, NULL);
	tracepoint_probe_unregister(tp_exec, kq_tp_exec, NULL);
	tracepoint_synchronize_unregister();
}
