// SPDX-License-Identifier: GPL-2.0
/*
 * abi_bsd - support for BSD threads
 *
 * Threads are Linux threads made with clone(CLONE_THREAD); the
 * personality sets up where they start.  Synchronisation primitives
 * are mapped onto Linux futexes where the semantics allow, and onto
 * small wait queues here where they do not (NetBSD's park/unpark
 * tokens, waiting for an LWP to exit, kernel condition variables).
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/atomic.h>
#include <linux/sched/signal.h>
#include <linux/hashtable.h>
#include <linux/mm.h>
#include <linux/hash.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/hrtimer.h>
#include <linux/time.h>
#include <linux/futex.h>
#include <asm/futex.h>
#include <asm/unistd.h>
#include <uapi/linux/sched.h>

#include <abiemu/bsd.h>

#define THREAD_FLAGS	(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | \
			 CLONE_THREAD | CLONE_SYSVSEM)

long abi_bsd_clone_thread(struct abi_ctx *ctx, unsigned long ip,
			  unsigned long arg, unsigned long sp,
			  unsigned long tls, unsigned long ptid,
			  unsigned long ctid, bool clear_ctid)
{
	unsigned long flags = THREAD_FLAGS;

	if (ptid)
		flags |= CLONE_PARENT_SETTID;
	if (ctid)
		flags |= clear_ctid ? CLONE_CHILD_CLEARTID : CLONE_CHILD_SETTID;
	if (ip) {
		ctx->flags |= BSD_F_THREAD;
		ctx->priv[3] = ip;
		ctx->priv[4] = arg;
	}
	/*
	 * i386: clone(flags, sp, ptid, tls, ctid), where tls would be a
	 * struct user_desc; the thread gets its %gs descriptor in
	 * abi_bsd_fork_task() instead.  (32-bit arm takes the TLS base, as
	 * 64-bit programs do: TPIDRURO.)
	 */
	if (abi_bsd_i386(ctx->regs)) {
		if (tls) {
			ctx->flags |= BSD_F_GS;
			ctx->priv[5] = tls;
		}
		return abi_native5(ctx, __NR_clone, flags, sp, ptid, 0, ctid);
	}
	if (tls)
		flags |= CLONE_SETTLS;
	return abi_native5(ctx, __NR_clone, flags, sp, ptid, ctid, tls);
}
EXPORT_SYMBOL_GPL(abi_bsd_clone_thread);

int abi_cmpxchg_user(u32 __user *uaddr, u32 old, u32 new, u32 *cur)
{
	int err;

	for (;;) {
		pagefault_disable();
		err = futex_atomic_cmpxchg_inatomic(cur, uaddr, old, new);
		pagefault_enable();
		if (err != -EFAULT)
			return err;
		/*
		 * Fault the page in for writing and try again (as the
		 * futex code does: writing back what was read would race
		 * with another process's atomic update of the word).
		 */
		mmap_read_lock(current->mm);
		err = fixup_user_fault(current->mm, (unsigned long)uaddr,
				       FAULT_FLAG_WRITE, NULL);
		mmap_read_unlock(current->mm);
		if (err)
			return -EFAULT;
	}
}
EXPORT_SYMBOL_GPL(abi_cmpxchg_user);

/* EAGAIN from FUTEX_WAIT means the word changed: that is a wakeup */
static long abi_futex_wait_post(struct abi_ctx *ctx, long ret)
{
	return ret == -EAGAIN ? 0 : ret;
}

/*
 * Wait on a 32 bit word.  @utime is a timeout: with @bsd_time it is a
 * FreeBSD struct _umtx_time (if tsize says so) or a relative timespec.
 */
long abi_futex_wait(struct abi_ctx *ctx, unsigned long uaddr, u32 val,
		    unsigned long utime, unsigned long tsize, bool bsd_time)
{
	struct __kernel_timespec __user *gts = NULL;
	int op = FUTEX_WAIT;
	/* i386: futex_time64, which takes the 64-bit timespec */
	int nr = abi_user32(ctx->regs) ? ABI_NR_I386 + 422 : __NR_futex;

	if (utime) {
		size_t tssize = abi_bsd_timespec_size(ctx);
		struct timespec64 ts;
		u32 ft[2] = { 0, 0 };		/* flags, clockid */

		if (abi_bsd_get_timespec(ctx, (void __user *)utime, &ts))
			return -EFAULT;
		if (bsd_time && tsize > tssize) {
			if (copy_from_user(ft, (void __user *)utime + tssize,
					   sizeof(ft)))
				return -EFAULT;
			if (ft[0] & 1) {		/* UMTX_ABSTIME */
				op = FUTEX_WAIT_BITSET;
				if (ft[1] == 0)		/* CLOCK_REALTIME */
					op |= FUTEX_CLOCK_REALTIME;
			}
		}
		gts = abi_gap(ctx, sizeof(*gts));
		if (put_timespec64(&ts, gts))
			return -EFAULT;
	}
	ctx->post = abi_futex_wait_post;
	return abi_native(ctx, nr, uaddr, op, val, (unsigned long)gts,
			  0, FUTEX_BITSET_MATCH_ANY);
}
EXPORT_SYMBOL_GPL(abi_futex_wait);

long abi_futex_wake(struct abi_ctx *ctx, unsigned long uaddr, int n)
{
	return abi_native3(ctx, __NR_futex, uaddr, FUTEX_WAKE, n);
}
EXPORT_SYMBOL_GPL(abi_futex_wake);

static long abi_sleep(wait_queue_head_t *wq, bool (*cond)(void *), void *arg,
		      const struct timespec64 *ts, bool abs, int clock)
{
	long ret;

	if (!ts) {
		ret = wait_event_interruptible(*wq, cond(arg));
		return ret ? -EINTR : 0;
	}
	if (abs) {
		struct timespec64 now;

		if (clock == CLOCK_MONOTONIC)
			ktime_get_ts64(&now);
		else
			ktime_get_real_ts64(&now);
		now = timespec64_sub(*ts, now);
		if (now.tv_sec < 0)
			return cond(arg) ? 0 : -ETIMEDOUT;
		ret = wait_event_interruptible_timeout(*wq, cond(arg),
						       timespec64_to_jiffies(&now) + 1);
	} else {
		ret = wait_event_interruptible_timeout(*wq, cond(arg),
						       timespec64_to_jiffies(ts) + 1);
	}
	if (ret < 0)
		return -EINTR;
	return ret ? 0 : -ETIMEDOUT;
}

/*
 * Park tokens.  One per thread, created on first use.
 */
struct lwp {
	struct hlist_node	node;
	pid_t			tid;		/* global pid of the thread */
	pid_t			vtid;		/* as the process sees it */
	pid_t			tgid;
	bool			token;
	bool			exited, detached;
	unsigned long		stamp;
};

static DEFINE_HASHTABLE(lwps, 8);
static DEFINE_SPINLOCK(lwp_lock);
static DECLARE_WAIT_QUEUE_HEAD(lwp_wq);

/* a global tid from a tid as the process sees it */
static pid_t lwp_global(pid_t vtid)
{
	struct task_struct *t;
	pid_t g = 0;

	rcu_read_lock();
	t = pid_task(find_vpid(vtid), PIDTYPE_PID);
	if (t && same_thread_group(t, current))
		g = task_pid_nr(t);
	rcu_read_unlock();
	return g;
}

static struct lwp *lwp_get(pid_t tid, bool create)
{
	struct lwp *l, *n = NULL;

again:
	spin_lock(&lwp_lock);
	hash_for_each_possible(lwps, l, node, tid)
		if (l->tid == tid) {
			spin_unlock(&lwp_lock);
			kfree(n);
			return l;
		}
	if (n) {
		hash_add(lwps, &n->node, tid);
		spin_unlock(&lwp_lock);
		return n;
	}
	spin_unlock(&lwp_lock);
	if (!create)
		return NULL;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return NULL;
	n->tid = tid;
	n->vtid = task_pid_vnr(current);	/* fixed below if not ours */
	n->tgid = task_tgid_nr(current);
	goto again;
}

static bool lwp_token(void *arg)
{
	struct lwp *l = arg;
	bool t;

	spin_lock(&lwp_lock);
	t = l->token;
	l->token = false;
	spin_unlock(&lwp_lock);
	return t;
}

long abi_lwp_park(const struct timespec64 *ts, bool abs, int clock)
{
	struct lwp *l = lwp_get(task_pid_nr(current), true);

	if (!l)
		return -ENOMEM;
	return abi_sleep(&lwp_wq, lwp_token, l, ts, abs, clock);
}
EXPORT_SYMBOL_GPL(abi_lwp_park);

int abi_lwp_unpark(pid_t vtid)
{
	pid_t tid = lwp_global(vtid);
	struct lwp *l;

	if (!tid)
		return -ESRCH;
	l = lwp_get(tid, true);
	if (!l)
		return -ENOMEM;
	spin_lock(&lwp_lock);
	l->token = true;
	spin_unlock(&lwp_lock);
	wake_up_interruptible_all(&lwp_wq);
	return 0;
}
EXPORT_SYMBOL_GPL(abi_lwp_unpark);

void abi_lwp_exited(pid_t vtid)
{
	struct lwp *l = lwp_get(task_pid_nr(current), true);

	if (!l)
		return;
	spin_lock(&lwp_lock);
	if (l->detached) {
		hash_del(&l->node);
		spin_unlock(&lwp_lock);
		kfree(l);
		wake_up_interruptible_all(&lwp_wq);	/* lwp_waitable() */
		return;
	}
	l->exited = true;
	l->vtid = task_pid_vnr(current);
	spin_unlock(&lwp_lock);
	wake_up_interruptible_all(&lwp_wq);
}
EXPORT_SYMBOL_GPL(abi_lwp_exited);

void abi_lwp_detach(pid_t vtid)
{
	pid_t tid = lwp_global(vtid);
	struct lwp *l;

	if (!tid)
		return;
	l = lwp_get(tid, true);
	if (l) {
		spin_lock(&lwp_lock);
		l->detached = true;
		spin_unlock(&lwp_lock);
	}
}
EXPORT_SYMBOL_GPL(abi_lwp_detach);

struct lwp_waitarg {
	pid_t	tid, tgid;
	struct lwp *found;
	int	err;
};

/*
 * Could another thread of ours still be waited for (lwp_lock held)?
 * Not if it is detached.  For @vtid, that one; else any.
 */
static bool lwp_waitable(pid_t vtid)
{
	struct task_struct *t;
	struct lwp *l;
	bool ok = false;

	rcu_read_lock();
	for_each_thread(current, t) {
		pid_t tid = task_pid_nr(t);
		bool detached = false;

		if (t == current || (vtid && task_pid_vnr(t) != vtid))
			continue;
		if (t->exit_state || (t->flags & PF_EXITING))
			continue;	/* its record, if any, says the rest */
		hash_for_each_possible(lwps, l, node, tid)
			if (l->tid == tid)
				detached = l->detached;
		if (!detached) {
			ok = true;
			break;
		}
	}
	rcu_read_unlock();
	return ok;
}

static bool lwp_find_exited(void *arg)
{
	struct lwp_waitarg *w = arg;
	struct lwp *l;
	int bkt;

	spin_lock(&lwp_lock);
	hash_for_each(lwps, bkt, l, node) {
		if (l->tgid != w->tgid || !l->exited)
			continue;
		if (w->tid && l->vtid != w->tid)
			continue;
		hash_del(&l->node);
		w->found = l;
		break;
	}
	/* nobody left to wait for: illumos and NetBSD fail, not sleep */
	if (!w->found && !lwp_waitable(w->tid))
		w->err = w->tid ? -ESRCH : -EDEADLK;
	spin_unlock(&lwp_lock);
	return w->found || w->err;
}

/* _lwp_wait: @vtid 0 means any LWP of the process */
long abi_lwp_wait(pid_t vtid, pid_t *departed)
{
	struct lwp_waitarg w = { .tgid = task_tgid_nr(current), .tid = vtid };
	long ret;

	if (vtid == task_pid_vnr(current))
		return -EDEADLK;
	/*
	 * A detached thread's exit wakes us before it is off the thread
	 * list, so look again now and then rather than sleep for good.
	 */
	do {
		struct timespec64 ts = { 0, 100 * NSEC_PER_MSEC };

		ret = abi_sleep(&lwp_wq, lwp_find_exited, &w, &ts, false,
				CLOCK_MONOTONIC);
	} while (ret == -ETIMEDOUT);
	if (ret)
		return ret;
	if (w.err)
		return w.err;
	if (departed)
		*departed = w.found->vtid;
	kfree(w.found);
	return 0;
}
EXPORT_SYMBOL_GPL(abi_lwp_wait);

/*
 * What a user address is: for a shared mapping, the file (an inode:
 * shared anonymous memory is a shmem file too) and the offset in it,
 * the same in every process that maps it; otherwise the process's mm
 * and the address.  This is how process-shared objects are found.
 */
int abi_shared_key(unsigned long uaddr, struct abi_skey *key)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;

	if (!mm)
		return -EFAULT;
	mmap_read_lock(mm);
	vma = vma_lookup(mm, uaddr);
	if (!vma) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	if ((vma->vm_flags & VM_SHARED) && vma->vm_file) {
		key->obj = file_inode(vma->vm_file);
		key->off = ((u64)vma->vm_pgoff << PAGE_SHIFT) +
			   (uaddr - vma->vm_start);
		key->shared = true;
	} else {
		key->obj = mm;
		key->off = uaddr;
		key->shared = false;
	}
	mmap_read_unlock(mm);
	return 0;
}
EXPORT_SYMBOL_GPL(abi_shared_key);

/*
 * Kernel condition variables: a sequence number, chosen by hashing what
 * the condition's address is (abi_shared_key), so that processes
 * sharing the memory share the sequence.  Two conditions that hash
 * alike only see each other's wakeups, which condition variables allow
 * (a waiter rechecks its predicate).  Nothing is ever allocated.
 */
#define KCV_BITS	8
static u32 kcv_seq[1 << KCV_BITS];
static DECLARE_WAIT_QUEUE_HEAD(kcv_wq);

static u32 *kcv_slot(unsigned long uaddr)
{
	struct abi_skey k;

	if (abi_shared_key(uaddr, &k)) {
		k.obj = current->mm;
		k.off = uaddr;
	}
	return &kcv_seq[hash_64((u64)(unsigned long)k.obj ^ k.off * 0x9e3779b97f4a7c15ULL,
				KCV_BITS)];
}

u32 abi_kcv_seq(unsigned long uaddr)
{
	return READ_ONCE(*kcv_slot(uaddr));
}
EXPORT_SYMBOL_GPL(abi_kcv_seq);

struct kcv_waitarg {
	u32		*slot;
	u32		seq;
};

static bool kcv_changed(void *arg)
{
	struct kcv_waitarg *w = arg;

	return READ_ONCE(*w->slot) != w->seq;
}

long abi_kcv_wait(unsigned long uaddr, u32 seq, const struct timespec64 *ts,
		  bool abs, int clock)
{
	struct kcv_waitarg w = { .slot = kcv_slot(uaddr), .seq = seq };

	return abi_sleep(&kcv_wq, kcv_changed, &w, ts, abs, clock);
}
EXPORT_SYMBOL_GPL(abi_kcv_wait);

void abi_kcv_wake(unsigned long uaddr, bool all)
{
	u32 *slot = kcv_slot(uaddr);

	/* atomic: wakers in other processes share the slot */
	atomic_inc((atomic_t *)slot);
	/* all sleepers recheck; waking one precisely is not worth it */
	wake_up_interruptible_all(&kcv_wq);
}
EXPORT_SYMBOL_GPL(abi_kcv_wake);

void abi_bsd_thread_exit(void);
void abi_bsd_thread_exit(void)
{
	struct hlist_node *tmp;
	struct lwp *l;
	int bkt;

	hash_for_each_safe(lwps, bkt, tmp, l, node) {
		hash_del(&l->node);
		kfree(l);
	}
}
