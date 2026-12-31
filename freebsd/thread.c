// SPDX-License-Identifier: GPL-2.0
/*
 * abi_freebsd - threads: thr_new(), thr_exit() and _umtx_op()
 *
 * libthr does almost everything in user space with atomic operations
 * on 32 bit words and calls _umtx_op() only to sleep and to wake
 * sleepers.  Those map onto Linux futexes on the same words.  Wakeups
 * of mutexes and semaphores wake every waiter: losers go back to
 * sleep after marking the word contested again, so no wakeup is lost.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/futex.h>
#include <linux/time.h>
#include <linux/shmem_fs.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/hashtable.h>
#include <asm/unistd.h>

#include "freebsd.h"

struct freebsd_thr_param {
	u64	start_func;
	u64	arg;
	u64	stack_base;
	u64	stack_size;
	u64	tls_base;
	u64	tls_size;
	u64	child_tid;
	u64	parent_tid;
	s32	flags;
	u64	rtp;
	u64	spare[3];
};

/*
 * i386: the same members, 4 bytes each.  The thread starts as if
 * start_func(arg) had been called: the argument above a null return
 * address, (sp + 4) 16-byte aligned.
 */
static long freebsd_thr_new32(struct abi_ctx *ctx)
{
	u32 p[13] = { };
	enum { START, ARG, STACK, SSIZE, TLS, TLSSIZE, CTID, PTID };
	unsigned long sp;

	if (ctx->args[1] < 8 * sizeof(u32))
		return -EINVAL;
	if (copy_from_user(p, (void __user *)ctx->args[0],
			   min_t(size_t, ctx->args[1], sizeof(p))))
		return -EFAULT;
	if ((p[CTID] && put_user(0U, (u32 __user *)(unsigned long)p[CTID])) ||
	    (p[PTID] && put_user(0U, (u32 __user *)(unsigned long)p[PTID])))
		return -EFAULT;
	if (!abi_bsd_i386(ctx->regs)) {
		/* arm: the argument in r0, sp the 8-aligned stack top */
		sp = ((unsigned long)p[STACK] + p[SSIZE]) & ~7UL;
		return abi_bsd_clone_thread(ctx, p[START], p[ARG], sp, p[TLS],
					    p[PTID], p[CTID], false);
	}
	sp = (((unsigned long)p[STACK] + p[SSIZE] - 4) & ~15UL) - 4;
	if (put_user(0U, (u32 __user *)sp) ||
	    put_user(p[ARG], (u32 __user *)(sp + 4)))
		return -EFAULT;
	return abi_bsd_clone_thread(ctx, p[START], p[ARG], sp, p[TLS],
				    p[PTID], p[CTID], false);
}

/* thr_new(struct thr_param *param, int param_size) */
static long freebsd_sys_thr_new(struct abi_ctx *ctx)
{
	struct freebsd_thr_param p = { };
	unsigned long sp;

	if (abi_user32(ctx->regs))
		return freebsd_thr_new32(ctx);

	if (ctx->args[1] < offsetof(struct freebsd_thr_param, flags))
		return -EINVAL;
	if (copy_from_user(&p, (void __user *)ctx->args[0],
			   min_t(size_t, ctx->args[1], sizeof(p))))
		return -EFAULT;
	/* the tid words are longs; Linux stores 32 bits into them */
	if ((p.child_tid && put_user(0L, (long __user *)p.child_tid)) ||
	    (p.parent_tid && put_user(0L, (long __user *)p.parent_tid)))
		return -EFAULT;
	/* entered as if called: (sp + 8) is 16 byte aligned */
#ifdef ABI_ARCH_ARM64
	sp = (p.stack_base + p.stack_size) & ~15UL;	/* lr, not the stack */
#elif defined(ABI_ARCH_PPC)
	/* room for a back chain and the saved LR (cpu_set_upcall) */
	sp = (p.stack_base + p.stack_size - 48) & ~0x1fUL;
	/* the thread pointer is 0x7010 past the TLS block (cpu_set_user_tls) */
	if (p.tls_base)
		p.tls_base += 0x7010;
#elif defined(ABI_ARCH_RISCV)
	sp = (p.stack_base + p.stack_size) & ~15UL;
	/* tp is the TLS block plus TP_OFFSET (16, the tcb), cpu_set_user_tls */
	if (p.tls_base)
		p.tls_base += 16;
#else
	sp = ((p.stack_base + p.stack_size) & ~15UL) - 8;
#endif
#ifdef __BIG_ENDIAN
	/* (the low half of a long, where Linux's 32-bit tid goes) */
	if (p.child_tid)
		p.child_tid += 4;
	if (p.parent_tid)
		p.parent_tid += 4;
#endif
	return abi_bsd_clone_thread(ctx, p.start_func, p.arg, sp, p.tls_base,
				    p.parent_tid, p.child_tid, false);
}

static long freebsd_clone_post(struct abi_ctx *ctx, long ret)
{
	return abi_is_error(ret) ? ret : 0;
}

long freebsd_sys_thr_new_entry(struct abi_ctx *ctx)
{
	ctx->post = freebsd_clone_post;	/* thr_new returns 0, not a tid */
	return freebsd_sys_thr_new(ctx);
}

/*
 * thr_exit(long *state): *state = 1, wake its waiters, end the thread.
 * Two native calls: wake, then (re-entered) exit.
 */
#define THR_EXIT_STAGE	0x7468725f65786974UL	/* "thr_exit" */

static long freebsd_thr_exit_post(struct abi_ctx *ctx, long ret)
{
	ctx->priv[5] = THR_EXIT_STAGE;
	ctx->flags |= ABI_F_REDO;
	return 0;
}

long freebsd_sys_thr_exit(struct abi_ctx *ctx)
{
	unsigned long state = ctx->args[0];

	if (ctx->priv[5] == THR_EXIT_STAGE || !state) {
		ctx->priv[5] = 0;
		return abi_native1(ctx, __NR_exit, 0);
	}
	if (abi_bsd_put_long(ctx, state, 1))
		return abi_native1(ctx, __NR_exit, 0);
	ctx->post = freebsd_thr_exit_post;
	return abi_futex_wake(ctx, state, INT_MAX);
}

/* thr_kill2(pid_t pid, long id, int sig) */
long freebsd_sys_thr_kill2(struct abi_ctx *ctx)
{
	int sig = abi_bsd_sig_to_linux(ctx->args[2]);

	if (sig < 0)
		return -EINVAL;
	return abi_native3(ctx, __NR_tgkill, ctx->args[0], ctx->args[1], sig);
}

/* thr_suspend(const struct timespec *timeout), thr_wake(long id) */
long freebsd_sys_thr_suspend(struct abi_ctx *ctx)
{
	struct timespec64 ts;

	if (ctx->args[0]) {
		if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[0], &ts))
			return -EFAULT;
	}
	return abi_lwp_park(ctx->args[0] ? &ts : NULL, false, 0);
}

long freebsd_sys_thr_wake(struct abi_ctx *ctx)
{
	return abi_lwp_unpark(ctx->args[0]);
}

/*
 * _umtx_op(void *obj, int op, u_long val, void *uaddr, void *uaddr2)
 */
enum {
	UMTX_OP_WAIT = 2, UMTX_OP_WAKE = 3, UMTX_OP_MUTEX_TRYLOCK = 4,
	UMTX_OP_MUTEX_LOCK = 5, UMTX_OP_MUTEX_UNLOCK = 6,
	UMTX_OP_SET_CEILING = 7, UMTX_OP_CV_WAIT = 8, UMTX_OP_CV_SIGNAL = 9,
	UMTX_OP_CV_BROADCAST = 10, UMTX_OP_WAIT_UINT = 11,
	UMTX_OP_RW_RDLOCK = 12, UMTX_OP_RW_WRLOCK = 13, UMTX_OP_RW_UNLOCK = 14,
	UMTX_OP_WAIT_UINT_PRIVATE = 15, UMTX_OP_WAKE_PRIVATE = 16,
	UMTX_OP_MUTEX_WAIT = 17, UMTX_OP_MUTEX_WAKE = 18,
	UMTX_OP_SEM_WAIT = 19, UMTX_OP_SEM_WAKE = 20,
	UMTX_OP_NWAKE_PRIVATE = 21, UMTX_OP_MUTEX_WAKE2 = 22,
	UMTX_OP_SEM2_WAIT = 23, UMTX_OP_SEM2_WAKE = 24, UMTX_OP_SHM = 25,
	UMTX_OP_ROBUST_LISTS = 26, UMTX_OP_GET_MIN_TIMEOUT = 27,
	UMTX_OP_SET_MIN_TIMEOUT = 28,
};

#define UMUTEX_CONTESTED	0x80000000U
#define UMUTEX_PRIO_PROTECT	0x0008
#define UMUTEX_NONCONSISTENT	0x0020
/* a robust mutex whose owner died, and one nobody made consistent */
#define UMUTEX_RB_OWNERDEAD	(UMUTEX_CONTESTED | 0x10)
#define UMUTEX_RB_NOTRECOV	(UMUTEX_CONTESTED | 0x11)
#define RTP_PRIO_MAX		31
#define USEM_HAS_WAITERS	0x80000000U
#define URWLOCK_WRITE_OWNER	0x80000000U
#define URWLOCK_WRITE_WAITERS	0x40000000U
#define URWLOCK_READ_WAITERS	0x20000000U
#define URWLOCK_MAX_READERS	0x1fffffffU

/*
 * Make sure @bit is set in *uaddr, unless the lock is free (the word
 * has none of @busy).  Returns the value to sleep on, or 0 if the
 * caller should simply try again.
 */
static u32 umtx_mark(u32 __user *uaddr, u32 busy, u32 bit)
{
	u32 v, cur;

	if (get_user(v, uaddr))
		return 0;
	for (;;) {
		if (!(v & busy))
			return 0;
		if (v & bit)
			return v;
		if (abi_cmpxchg_user(uaddr, v, v | bit, &cur))
			return 0;
		if (cur == v)
			return v | bit;
		v = cur;
	}
}

/* MUTEX_LOCK: loop (re-entering the call) until the lock is ours */
static long umtx_lock_post(struct abi_ctx *ctx, long ret)
{
	if (ret == -ETIMEDOUT || ret == -EINTR || ret == -EFAULT)
		return ret;
	ctx->flags |= ABI_F_REDO;
	return 0;
}

static long umtx_mutex_lock(struct abi_ctx *ctx, bool try)
{
	u32 __user *m = (u32 __user *)ctx->args[0];
	u32 id = task_pid_vnr(current), v, cur;
	long ret;

	for (;;) {
		if (get_user(v, m))
			return -EFAULT;
		if (v == UMUTEX_RB_OWNERDEAD) {
			/* ours, and the caller is told so (robust.c) */
			if (abi_cmpxchg_user(m, v, id | UMUTEX_CONTESTED, &cur))
				return -EFAULT;
			if (cur == v)
				return -EOWNERDEAD;
			continue;
		}
		if (v == UMUTEX_RB_NOTRECOV)
			return -ENOTRECOVERABLE;
		if ((v & ~UMUTEX_CONTESTED) == id)
			return -EDEADLK;
		if ((v & ~UMUTEX_CONTESTED) == 0) {
			if (abi_cmpxchg_user(m, v, id | v, &cur))
				return -EFAULT;
			if (cur == v)
				return 0;
			continue;
		}
		if (try)
			return -EBUSY;
		v = umtx_mark(m, ~UMUTEX_CONTESTED, UMUTEX_CONTESTED);
		if (!v)
			continue;
		ret = abi_futex_wait(ctx, (unsigned long)m, v, ctx->args[4],
				     ctx->args[3], true);
		ctx->post = umtx_lock_post;
		return ret;
	}
}

/* Release a umutex we own and wake everybody waiting for it. */
static long umtx_mutex_unlock(struct abi_ctx *ctx, unsigned long addr)
{
	u32 __user *m = (u32 __user *)addr;
	u32 v, cur, flags, unowned;

	if (get_user(v, m) || get_user(flags, m + 1))
		return -EFAULT;
	if ((v & ~UMUTEX_CONTESTED) != task_pid_vnr(current))
		return -EPERM;
	/* unlocked while inconsistent: nobody may use it again */
	unowned = (flags & UMUTEX_NONCONSISTENT) ? UMUTEX_RB_NOTRECOV : 0;
	do {
		if (abi_cmpxchg_user(m, v, unowned, &cur))
			return -EFAULT;
		if (cur == v)
			break;
		v = cur;
	} while (1);
	return abi_futex_wake(ctx, addr, INT_MAX);
}

/*
 * CV_WAIT(cv, flags, mutex, timeout): release the mutex, then sleep on
 * the condition.  The mutex release ends with a native wake, so the
 * sleep happens when the call is re-entered.
 */
#define CVWAIT_CHECK_UNPARKING	0x01
#define CVWAIT_ABSTIME		0x02
#define CVWAIT_CLOCKID		0x04
#define CV_STAGE		0x63765f7761697400UL	/* "cv_wait" */

static long umtx_cv_post(struct abi_ctx *ctx, long ret)
{
	ctx->priv[5] = CV_STAGE | (ctx->priv[2] & 0xff);
	ctx->flags |= ABI_F_REDO;
	return 0;
}

static long umtx_cv_wait(struct abi_ctx *ctx)
{
	unsigned long cv = ctx->args[0];
	struct timespec64 ts, *tsp = NULL;
	int clock = CLOCK_REALTIME;

	if ((ctx->priv[5] & ~0xffUL) != CV_STAGE) {
		/* first entry: note the sequence, mark waiters, unlock */
		ctx->priv[2] = abi_kcv_seq(cv);
		if (put_user(1U, (u32 __user *)cv))
			return -EFAULT;
		ctx->post = umtx_cv_post;
		return umtx_mutex_unlock(ctx, ctx->args[3]);
	}
	ctx->priv[5] = 0;
	if (ctx->args[4]) {

		if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[4], &ts))
			return -EFAULT;
		tsp = &ts;
		if ((ctx->args[2] & CVWAIT_CLOCKID) &&
		    get_user(clock, (u32 __user *)(cv + 8)) == 0 && clock == 4)
			clock = CLOCK_MONOTONIC;
	}
	return abi_kcv_wait(cv, ctx->priv[2], tsp,
			    ctx->args[2] & CVWAIT_ABSTIME, clock);
}

/* Reader/writer locks: same scheme, the waiter bits mark sleepers. */
static long umtx_rw_lock(struct abi_ctx *ctx, bool write)
{
	u32 __user *rw = (u32 __user *)ctx->args[0];
	u32 v, cur, busy, bit;
	long ret;

	for (;;) {
		if (get_user(v, rw))
			return -EFAULT;
		if (write ? !(v & (URWLOCK_WRITE_OWNER | URWLOCK_MAX_READERS)) :
			    !(v & (URWLOCK_WRITE_OWNER | URWLOCK_WRITE_WAITERS))) {
			u32 nv = write ? (v | URWLOCK_WRITE_OWNER) : v + 1;

			if (abi_cmpxchg_user(rw, v, nv, &cur))
				return -EFAULT;
			if (cur == v)
				return 0;
			continue;
		}
		busy = write ? URWLOCK_WRITE_OWNER | URWLOCK_MAX_READERS :
			       URWLOCK_WRITE_OWNER | URWLOCK_WRITE_WAITERS;
		bit = write ? URWLOCK_WRITE_WAITERS : URWLOCK_READ_WAITERS;
		v = umtx_mark(rw, busy, bit);
		if (!v)
			continue;
		ret = abi_futex_wait(ctx, (unsigned long)rw, v, ctx->args[4],
				     ctx->args[3], true);
		ctx->post = umtx_lock_post;
		return ret;
	}
}

static long umtx_rw_unlock(struct abi_ctx *ctx)
{
	u32 __user *rw = (u32 __user *)ctx->args[0];
	u32 v, nv, cur;

	for (;;) {
		if (get_user(v, rw))
			return -EFAULT;
		if (v & URWLOCK_WRITE_OWNER)
			nv = v & ~URWLOCK_WRITE_OWNER;
		else if (v & URWLOCK_MAX_READERS)
			nv = v - 1;
		else
			return -EPERM;
		if (!(nv & (URWLOCK_WRITE_OWNER | URWLOCK_MAX_READERS)))
			nv &= ~(URWLOCK_WRITE_WAITERS | URWLOCK_READ_WAITERS);
		if (abi_cmpxchg_user(rw, v, nv, &cur))
			return -EFAULT;
		if (cur == v)
			break;
	}
	return abi_futex_wake(ctx, (unsigned long)rw, INT_MAX);
}

/* NWAKE_PRIVATE(obj = array of addresses, val = count) */
static long umtx_nwake_post(struct abi_ctx *ctx, long ret)
{
	if (++ctx->priv[2] < ctx->args[2])
		ctx->flags |= ABI_F_REDO;
	else
		ctx->priv[5] = 0;
	return 0;
}

#define NWAKE_STAGE	0x6e77616b6500UL

static long umtx_nwake(struct abi_ctx *ctx)
{
	unsigned long addr;

	if (ctx->priv[5] != NWAKE_STAGE) {
		ctx->priv[5] = NWAKE_STAGE;
		ctx->priv[2] = 0;
	}
	if (ctx->priv[2] >= ctx->args[2]) {
		ctx->priv[5] = 0;
		return 0;
	}
	if (abi_bsd_get_ulong(ctx, ctx->args[0] + ctx->priv[2] *
			      (abi_user32(ctx->regs) ? 4 : 8), &addr)) {
		ctx->priv[5] = 0;
		return -EFAULT;
	}
	ctx->post = umtx_nwake_post;
	return abi_futex_wake(ctx, addr, INT_MAX);
}

/*
 * UMTX_OP_SHM: libthr keeps a process-shared mutex, condition variable,
 * rwlock or barrier on a page of its own, which the kernel finds for
 * every process by what the object's address is (the shared memory
 * under it, abi_shared_key).  The page is a shmem file; CREAT and
 * LOOKUP return a descriptor for it, DESTROY forgets it, and ALIVE
 * tells libthr whether a page it has mapped was destroyed meanwhile.
 */
#define UMTX_SHM_CREAT		0x0001
#define UMTX_SHM_LOOKUP		0x0002
#define UMTX_SHM_DESTROY	0x0004
#define UMTX_SHM_ALIVE		0x0008
#define UMTX_SHM_MAX		4096

struct ushm {
	struct hlist_node	node;
	struct abi_skey		key;
	struct file		*file;
};

static DEFINE_HASHTABLE(ushms, 8);
static DEFINE_MUTEX(ushm_lock);
static unsigned int nushm;

static u64 ushm_hash(const struct abi_skey *k)
{
	return (u64)(unsigned long)k->obj ^ k->off;
}

static struct ushm *ushm_find(const struct abi_skey *k)
{
	struct ushm *u;

	hash_for_each_possible(ushms, u, node, ushm_hash(k))
		if (u->key.obj == k->obj && u->key.off == k->off)
			return u;
	return NULL;
}

static bool ushm_registered(struct file *f)
{
	struct ushm *u;
	int b;

	hash_for_each(ushms, b, u, node)
		if (u->file == f)
			return true;
	return false;
}

static long umtx_shm(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[2];
	unsigned long addr = ctx->args[3];
	struct abi_skey key;
	struct ushm *u;
	long ret;
	int fd;

	if (hweight32(flags & 0xf) != 1 || (flags & ~0xfU))
		return -EINVAL;

	if (flags & UMTX_SHM_ALIVE) {
		struct mm_struct *mm = current->mm;
		struct vm_area_struct *vma;
		struct file *f = NULL;

		mmap_read_lock(mm);
		vma = vma_lookup(mm, addr);
		if (vma && vma->vm_file)
			f = get_file(vma->vm_file);
		mmap_read_unlock(mm);
		if (!vma)
			return -EFAULT;
		if (!f)
			return 0;
		mutex_lock(&ushm_lock);
		ret = 0;
		/* one of our pages that is no longer registered: destroyed */
		if (!strcmp(f->f_path.dentry->d_name.name, "umtx-shm") &&
		    !ushm_registered(f))
			ret = -ENOTTY;
		mutex_unlock(&ushm_lock);
		fput(f);
		return ret;
	}

	ret = abi_shared_key(addr, &key);
	if (ret)
		return ret;
	mutex_lock(&ushm_lock);
	u = ushm_find(&key);
	if (flags & UMTX_SHM_DESTROY) {
		ret = -ENOENT;
		if (u) {
			hash_del(&u->node);
			nushm--;
			fput(u->file);
			kfree(u);
			ret = 0;
		}
		goto out;
	}
	if (!u) {
		ret = -ENOENT;
		if (flags & UMTX_SHM_LOOKUP)
			goto out;
		ret = -ENOMEM;
		if (nushm >= UMTX_SHM_MAX)
			goto out;
		u = kzalloc(sizeof(*u), GFP_KERNEL);
		if (!u)
			goto out;
		u->file = shmem_file_setup("umtx-shm", PAGE_SIZE, 0);
		if (IS_ERR(u->file)) {
			ret = PTR_ERR(u->file);
			kfree(u);
			goto out;
		}
		u->key = key;
		hash_add(ushms, &u->node, ushm_hash(&key));
		nushm++;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	ret = fd;
	if (fd >= 0) {
		fd_install(fd, get_file(u->file));
		ret = fd;
	}
out:
	mutex_unlock(&ushm_lock);
	return ret;
}

void freebsd_umtx_exit(void)
{
	struct hlist_node *tmp;
	struct ushm *u;
	int b;

	hash_for_each_safe(ushms, b, tmp, u, node) {
		hash_del(&u->node);
		fput(u->file);
		kfree(u);
	}
}

/*
 * SET_CEILING(m, ceiling, old): the priority ceiling of a priority
 * protect mutex.  Priorities are not boosted (Linux schedules these
 * threads as it likes), but the ceiling is kept and reported.
 */
static long umtx_set_ceiling(unsigned long obj, unsigned long ceiling,
			     unsigned long old)
{
	u32 __user *m = (u32 __user *)obj;
	u32 flags, prev;

	if (get_user(flags, m + 1) || get_user(prev, m + 2))
		return -EFAULT;
	if (!(flags & UMUTEX_PRIO_PROTECT) || ceiling > RTP_PRIO_MAX)
		return -EINVAL;
	if (put_user((u32)ceiling, m + 2))
		return -EFAULT;
	if (old && put_user(prev, (u32 __user *)old))
		return -EFAULT;
	return 0;
}

static long umtx_op(struct abi_ctx *ctx)
{
	unsigned long obj = ctx->args[0], val = ctx->args[2];
	u32 v;

	switch ((int)ctx->args[1]) {
	case UMTX_OP_WAIT: {
		long cur;

		/* a long: the futex covers the low half, check the rest */
		if (!abi_user32(ctx->regs)) {
			if (get_user(cur, (long __user *)obj))
				return -EFAULT;
			if (cur != (long)val)
				return 0;
#ifdef __BIG_ENDIAN
			/* the futex word at @obj is the high half */
			val >>= 32;
#endif
		}
		return abi_futex_wait(ctx, obj, val, ctx->args[4], ctx->args[3],
				      true);
	}
	case UMTX_OP_WAIT_UINT:
	case UMTX_OP_WAIT_UINT_PRIVATE:
		return abi_futex_wait(ctx, obj, val, ctx->args[4], ctx->args[3],
				      true);
	case UMTX_OP_WAKE:
	case UMTX_OP_WAKE_PRIVATE:
		return abi_futex_wake(ctx, obj, min_t(unsigned long, val, INT_MAX));
	case UMTX_OP_NWAKE_PRIVATE:
		return umtx_nwake(ctx);
	case UMTX_OP_MUTEX_TRYLOCK:
		return umtx_mutex_lock(ctx, true);
	case UMTX_OP_MUTEX_LOCK:
		return umtx_mutex_lock(ctx, false);
	case UMTX_OP_MUTEX_UNLOCK:
		return umtx_mutex_unlock(ctx, obj);
	case UMTX_OP_MUTEX_WAIT:
		if (get_user(v, (u32 __user *)obj))
			return -EFAULT;
		if (v == UMUTEX_RB_OWNERDEAD || v == UMUTEX_RB_NOTRECOV)
			return 0;		/* the locker deals with it */
		v = umtx_mark((u32 __user *)obj, ~UMUTEX_CONTESTED,
			      UMUTEX_CONTESTED);
		if (!v)
			return 0;		/* free now: try again */
		return abi_futex_wait(ctx, obj, v, ctx->args[4], ctx->args[3],
				      true);
	case UMTX_OP_MUTEX_WAKE:
	case UMTX_OP_MUTEX_WAKE2:
		return abi_futex_wake(ctx, obj, INT_MAX);
	case UMTX_OP_CV_WAIT:
		return umtx_cv_wait(ctx);
	case UMTX_OP_CV_SIGNAL:
		abi_kcv_wake(obj, false);
		return 0;
	case UMTX_OP_CV_BROADCAST:
		put_user(0U, (u32 __user *)obj);
		abi_kcv_wake(obj, true);
		return 0;
	case UMTX_OP_RW_RDLOCK:
		return umtx_rw_lock(ctx, false);
	case UMTX_OP_RW_WRLOCK:
		return umtx_rw_lock(ctx, true);
	case UMTX_OP_RW_UNLOCK:
		return umtx_rw_unlock(ctx);
	case UMTX_OP_SEM2_WAIT: {
		u32 cur;

		if (get_user(v, (u32 __user *)obj))
			return -EFAULT;
		if (v & ~USEM_HAS_WAITERS)
			return 0;			/* a token is there */
		if (!(v & USEM_HAS_WAITERS)) {
			if (abi_cmpxchg_user((u32 __user *)obj, v,
					     v | USEM_HAS_WAITERS, &cur))
				return -EFAULT;
			if (cur != v)
				return 0;		/* changed: try again */
		}
		return abi_futex_wait(ctx, obj, v | USEM_HAS_WAITERS,
				      ctx->args[4], ctx->args[3], true);
	}
	case UMTX_OP_SEM2_WAKE:
		return abi_futex_wake(ctx, obj, INT_MAX);
	case UMTX_OP_SHM:
		return umtx_shm(ctx);
	case UMTX_OP_ROBUST_LISTS:
		return freebsd_umtx_robust_lists(val, ctx->args[3]);
	case UMTX_OP_GET_MIN_TIMEOUT:
	case UMTX_OP_SET_MIN_TIMEOUT:
		return 0;
	case UMTX_OP_SET_CEILING:
		return umtx_set_ceiling(obj, val, ctx->args[3]);
	}
	return -EOPNOTSUPP;
}

/*
 * A successful _umtx_op() returns 0 on FreeBSD, and libthr relies on
 * it: on amd64 its _umtx_op_err() is a bare system call stub that
 * returns %rax, any non-zero value being an error number.  So the
 * count of threads a native FUTEX_WAKE woke must not reach it: an
 * unlock that woke one waiter read as EPERM, and libthr then left the
 * loader lock's critical section counted ("exits with resources
 * held!").
 */
static long umtx_ok_post(struct abi_ctx *ctx, long ret)
{
	return abi_is_error(ret) ? ret : 0;
}

long freebsd_sys_umtx_op(struct abi_ctx *ctx)
{
	long ret = umtx_op(ctx);

	if (ctx->state == ABI_ST_NATIVE && !ctx->post)
		ctx->post = umtx_ok_post;
	return ret;
}
