// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - LWPs (threads)
 *
 * An illumos LWP is a Linux thread.  libc creates one with
 * lwp_create(ucontext, LWP_SUSPENDED, &id) and lets it go with
 * lwp_continue(id); the ucontext gives %rip, %rdi, %rsp, %rbp and the
 * thread pointer in REG_FSBASE.  Parking, waiting for an LWP and
 * detaching use the token and exit registry of abi_bsd.
 *
 * LWP ids: the main thread is LWP 1, every other LWP is known by its
 * Linux thread id.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/xarray.h>
#include <linux/wait.h>
#include <linux/slab.h>
#include <linux/time64.h>
#include <asm/unistd.h>
#include <abiemu/bsd.h>
#include "illumos.h"

#define LWP_DAEMON	0x20
#define LWP_DETACHED	0x40
#define LWP_SUSPENDED	0x80

/* ucontext_t: gregs start at offset 64, the signal mask at 16 */
#define UC_SIGMASK_OFF	16
#define UC_GREGS_OFF	64
#ifdef ABI_ARCH_SPARC
/* sparc: %ccr pc npc %y %g1-%g7 %o0-%o7 %asi %fprs; %g7 is curthread */
enum { G_PC = 1, G_G7 = 10, G_O0 = 11, G_O6 = 17, G_O7 = 18, G_NREGS = 21 };
#else
enum { G_RDI = 8, G_RBP = 10, G_RIP = 17, G_RSP = 20, G_FSBASE = 26,
       G_NREGS = 28 };
#endif

static pid_t il_vtid(u32 id)
{
	return id == 1 ? task_tgid_vnr(current) : (pid_t)id;
}

static u32 il_lwpid(pid_t vtid)
{
	return vtid == task_tgid_vnr(current) ? 1 : vtid;
}

/* LWPs created suspended, by global tid, until lwp_continue() */
static DEFINE_XARRAY(il_held);
static DECLARE_WAIT_QUEUE_HEAD(il_held_wq);

static long il_lwp_create_post(struct abi_ctx *ctx, long ret)
{
	u32 id;

	if (ret <= 0)
		return ret;
	id = ret;
	if (ctx->priv[2] & (LWP_DETACHED | LWP_DAEMON))
		abi_lwp_detach(ret);
	if (ctx->priv[1] && put_user(id, (u32 __user *)ctx->priv[1]))
		return -EFAULT;
	return id;
}

/* lwp_create(ucontext_t *uc, int flags, id_t *new_lwp) */
long il_lwp_create(struct abi_ctx *ctx)
{
	u64 g[G_NREGS];
	u32 mask[2];

	if (ctx->args[1] & ~(LWP_DAEMON | LWP_DETACHED | LWP_SUSPENDED))
		return -EINVAL;
	if (copy_from_user(g, (void __user *)ctx->args[0] + UC_GREGS_OFF,
			   sizeof(g)) ||
	    copy_from_user(mask, (void __user *)ctx->args[0] + UC_SIGMASK_OFF,
			   sizeof(mask)))
		return -EFAULT;
	ctx->priv[0] = illumos_sigset_to_linux(mask);
	ctx->priv[1] = ctx->args[2];
	ctx->priv[2] = ctx->args[1];
	ctx->post = il_lwp_create_post;
#ifdef ABI_ARCH_SPARC
	/* libc's _lwp_start as the return address, the stack biased */
	ctx->flags |= BSD_F_RA;
	ctx->priv[5] = g[G_O7];
	return abi_bsd_clone_thread(ctx, g[G_PC], g[G_O0], g[G_O6],
				    g[G_G7], 0, 0, false);
#else
	ctx->priv[5] = g[G_RBP];
	return abi_bsd_clone_thread(ctx, g[G_RIP], g[G_RDI], g[G_RSP],
				    g[G_FSBASE], 0, 0, false);
#endif
}

/*
 * lwp_create() of a 32-bit program: ucontext32_t has the mask at 8 and
 * the 19 registers at 36.  libc puts the thread pointer in the unused
 * ESP slot and LWPGS_SEL in GS "so __lwp_create() can setup %gs
 * atomically"; the new thread gets its own TLS descriptor for it in
 * illumos_lwp_fork_task(), before it first runs.
 */
#ifdef CONFIG_X86_64
long il32_lwp_create(struct abi_ctx *ctx)
{
	enum { EBP = 6, ESP = 7, EIP = 14, UESP = 17 };
	u32 g[19], mask[2];

	if (ctx->args[1] & ~(LWP_DAEMON | LWP_DETACHED | LWP_SUSPENDED))
		return -EINVAL;
	if (copy_from_user(g, (void __user *)ctx->args[0] + 36, sizeof(g)) ||
	    copy_from_user(mask, (void __user *)ctx->args[0] + 8, sizeof(mask)))
		return -EFAULT;
	ctx->priv[0] = illumos_sigset_to_linux(mask);
	ctx->priv[1] = ctx->args[2];
	ctx->priv[2] = ctx->args[1];
	ctx->priv[5] = g[EBP];
	ctx->post = il_lwp_create_post;
	/* the thread pointer travels as the "argument" (priv[4], %edi) */
	return abi_bsd_clone_thread(ctx, g[EIP], g[ESP], g[UESP], 0, 0, 0,
				    false);
}

#else
/*
 * lwp_create() of a 32-bit SPARC program: ucontext32_t has the mask at
 * 8 and the 19 registers (%psr, pc, npc, %y, %g1-%g7, %o0-%o7) at 40;
 * the stack pointer is not biased.
 */
long il32_lwp_create(struct abi_ctx *ctx)
{
	enum { PC = 1, G7 = 10, O0 = 11, O6 = 17, O7 = 18 };
	u32 g[19], mask[2];

	if (ctx->args[1] & ~(LWP_DAEMON | LWP_DETACHED | LWP_SUSPENDED))
		return -EINVAL;
	if (copy_from_user(g, (void __user *)ctx->args[0] + 40, sizeof(g)) ||
	    copy_from_user(mask, (void __user *)ctx->args[0] + 8, sizeof(mask)))
		return -EFAULT;
	ctx->priv[0] = illumos_sigset_to_linux(mask);
	ctx->priv[1] = ctx->args[2];
	ctx->priv[2] = ctx->args[1];
	ctx->post = il_lwp_create_post;
	ctx->flags |= BSD_F_RA;
	ctx->priv[5] = g[O7];
	return abi_bsd_clone_thread(ctx, g[PC], g[O0], g[O6], g[G7], 0, 0,
				    false);
}
#endif

/* fork hooks: the new LWP's registers, signal mask and hold */
void illumos_lwp_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
#ifdef CONFIG_X86_64
	child->bp = parent->priv[5];
	child->ax = 0;
#endif
}

void illumos_lwp_fork_task(struct abi_ctx *parent, struct task_struct *child)
{
	sigset_t set;

	if (!(parent->flags & BSD_F_THREAD)) {
		if (!(parent->flags & IL_F_AGENT))
			ilctl_fork_task(child);	/* PR_FORK */
		return;
	}
	set.sig[0] = parent->priv[0];
	sigdelsetmask(&set, sigmask(SIGKILL) | sigmask(SIGSTOP));
	child->blocked = set;		/* not running yet */
#ifdef CONFIG_X86_64
	if (abi_user32(parent->regs))
		abi32_set_task_gs(child, parent->priv[4]);
#endif
	if (parent->priv[2] & LWP_SUSPENDED)
		xa_store(&il_held, task_pid_nr(child), xa_mk_value(1),
			 GFP_ATOMIC);
	ilctl_agent_fork_task(parent, child);
}

void illumos_lwp_fork_return(struct pt_regs *regs)
{
	pid_t tid = task_pid_nr(current);

	if (xa_load(&il_held, tid) &&
	    wait_event_killable(il_held_wq, !xa_load(&il_held, tid)))
		xa_erase(&il_held, tid);
	ilctl_watch_thread();
	ilctl_agent_fork_return();
	ilctl_fork_return();
}

static struct task_struct *il_find(u32 id)
{
	struct task_struct *t;

	t = pid_task(find_vpid(il_vtid(id)), PIDTYPE_PID);
	return t && same_thread_group(t, current) ? t : NULL;
}

/* lwp_continue(id) */
long il_lwp_continue(struct abi_ctx *ctx)
{
	struct task_struct *t;
	pid_t tid = 0;

	rcu_read_lock();
	t = il_find(ctx->args[0]);
	if (t)
		tid = task_pid_nr(t);
	rcu_read_unlock();
	if (!tid)
		return -ESRCH;
	if (xa_erase(&il_held, tid))
		wake_up_all(&il_held_wq);
	return 0;
}

/* lwp_suspend(id): only an LWP that is still held can be "suspended" */
long il_lwp_suspend(struct abi_ctx *ctx)
{
	struct task_struct *t;
	bool held = false;

	rcu_read_lock();
	t = il_find(ctx->args[0]);
	if (t)
		held = xa_load(&il_held, task_pid_nr(t));
	rcu_read_unlock();
	if (!t)
		return -ESRCH;
	return held ? 0 : -ENOTSUPP;
}

long il_lwp_self(struct abi_ctx *ctx)
{
	return il_lwpid(task_pid_vnr(current));
}

/* lwp_exit(): this thread only */
long il_lwp_exit(struct abi_ctx *ctx)
{
	ilctl_agent_exit();
	abi_lwp_exited(task_pid_vnr(current));
	return abi_native1(ctx, __NR_exit, 0);
}

/* lwp_wait(id, id_t *departed): id 0 is any */
long il_lwp_wait(struct abi_ctx *ctx)
{
	pid_t d = 0;
	long ret;

	ret = abi_lwp_wait(ctx->args[0] ? il_vtid(ctx->args[0]) : 0, &d);
	if (ret)
		return ret;
	if (ctx->args[1] && put_user(il_lwpid(d), (u32 __user *)ctx->args[1]))
		return -EFAULT;
	return 0;
}

long il_lwp_detach(struct abi_ctx *ctx)
{
	abi_lwp_detach(il_vtid(ctx->args[0]));
	return 0;
}

static int il_unpark(u32 id)
{
	return abi_lwp_unpark(il_vtid(id));
}

/*
 * libc brackets each wait with set_parking_flag(1) and (0), which set
 * sc_park in the page that schedctl() shares with the kernel.  Without
 * that page (il_schedctl()) the second is an unpark of itself: if it
 * comes before the wait, because a signal is to be taken, the wait must
 * return EINTR at once; after the wait it means nothing.  Were it kept
 * for the next wait, that would return at once as well and libc, which
 * takes this for a spurious wakeup, would go round and round.
 */
struct il_parking {
	bool	waited;		/* since the last unpark of itself */
	bool	cancel;		/* the next wait returns EINTR */
};

static void il_unpark_self(void)
{
	struct il_parking *pk = abi_task_priv(sizeof(*pk));

	if (pk) {
		pk->cancel = !pk->waited;
		pk->waited = false;
	}
}

/* a wait with the flag begins: false if it is not to sleep */
static bool il_park_begin(void)
{
	struct il_parking *pk = abi_task_priv(sizeof(*pk));
	bool cancel;

	if (!pk)
		return true;
	cancel = pk->cancel;
	pk->cancel = false;
	pk->waited = true;
	return !cancel;
}

/*
 * lwp_park(0, timespec *rel, id): unpark id, then park until unparked;
 * the time left is written back.  1: unpark(id), 2: unpark_all(ids, n).
 */
/* a timespec of the caller's model (two 32-bit words for 32-bit code) */
int il_get_ts(unsigned long uaddr, struct __kernel_timespec *k)
{
	if (abi_user32(current_pt_regs())) {
		s32 t[2];

		if (copy_from_user(t, (void __user *)uaddr, sizeof(t)))
			return -EFAULT;
		k->tv_sec = t[0];
		k->tv_nsec = t[1];
		return 0;
	}
	return copy_from_user(k, (void __user *)uaddr, sizeof(*k)) ? -EFAULT : 0;
}

static int il_put_ts(unsigned long uaddr, const struct __kernel_timespec *k)
{
	if (abi_user32(current_pt_regs())) {
		s32 t[2] = { k->tv_sec, k->tv_nsec };

		return copy_to_user((void __user *)uaddr, t, sizeof(t)) ?
		       -EFAULT : 0;
	}
	return copy_to_user((void __user *)uaddr, k, sizeof(*k)) ? -EFAULT : 0;
}

long il_lwp_park(struct abi_ctx *ctx)
{
	struct __kernel_timespec __user *uts;
	struct __kernel_timespec kts;
	struct timespec64 ts, end, now;
	long ret;

	switch ((int)ctx->args[0]) {
	case 0:
	case 4:		/* the old libthread spelling of 0 */
		if (ctx->args[2])
			il_unpark(ctx->args[2]);
		if (!il_park_begin())
			return -EINTR;
		uts = (void __user *)ctx->args[1];
		if (!uts)
			return abi_lwp_park(NULL, false, CLOCK_MONOTONIC);
		if (il_get_ts((unsigned long)uts, &kts))
			return -EFAULT;
		ts.tv_sec = kts.tv_sec;
		ts.tv_nsec = kts.tv_nsec;
		if (!timespec64_valid(&ts))
			return -EINVAL;
		ktime_get_ts64(&now);
		end = timespec64_add(now, ts);
		ret = abi_lwp_park(&ts, false, CLOCK_MONOTONIC);
		if (ret == -ETIMEDOUT)
			ret = -ETIME;
		memset(&kts, 0, sizeof(kts));
		if (ret != -ETIME) {
			ktime_get_ts64(&now);
			ts = timespec64_sub(end, now);
			if (ts.tv_sec >= 0) {
				kts.tv_sec = ts.tv_sec;
				kts.tv_nsec = ts.tv_nsec;
			}
		}
		if (il_put_ts((unsigned long)uts, &kts))
			return -EFAULT;
		return ret;
	case 1:
		if (il_vtid(ctx->args[1]) == task_pid_vnr(current)) {
			il_unpark_self();
			return 0;
		}
		return il_unpark(ctx->args[1]);
	case 2: {
		u32 __user *ids = (void __user *)ctx->args[1];
		int n = ctx->args[2], i, err = 0;
		u32 id;

		if (n <= 0)
			return -EINVAL;
		for (i = 0; i < n; i++) {
			if (get_user(id, ids + i))
				return -EFAULT;
			if (il_unpark(id))
				err = -ESRCH;
		}
		return err;
	}
	case 3:		/* unpark_cancel: not used by libc */
		return 0;
	}
	return -EINVAL;
}

long il_yield(struct abi_ctx *ctx)
{
	return abi_native0(ctx, __NR_sched_yield);
}

/* uucopy(src, dst, n): copy between user addresses, all or nothing */
long il_uucopy(struct abi_ctx *ctx)
{
	unsigned long src = ctx->args[0], dst = ctx->args[1];
	size_t n = ctx->args[2], c;
	void *buf;
	long ret = 0;

	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	while (n) {
		c = min_t(size_t, n, PAGE_SIZE);
		if (copy_from_user(buf, (void __user *)src, c) ||
		    copy_to_user((void __user *)dst, buf, c)) {
			ret = -EFAULT;
			break;
		}
		src += c;
		dst += c;
		n -= c;
	}
	kfree(buf);
	return ret;
}

/*
 * lwp_mutex_t / lwp_cond_t: the kernel side of libc's locks, used when
 * spinning fails and for process-shared ones: the type at 4, ownerpid
 * at 8, the lock word at 12 (the lock byte first; where the waiters
 * byte is, and what is in it, depends on the architecture), the owner
 * at 16.  Sleepers wait on a sequence
 * number per address (abi_kcv); unlockers that see the waiters byte
 * call lwp_mutex_wakeup().
 */
#define M_TYPE		4
#define M_OWNERPID	8
#define M_LOCKWORD	12
#define M_OWNER		16
#define M_LOCKMASK	0xff000000u
#ifdef ABI_ARCH_SPARC
/* (libc's thr_uberdata.h: ldstub sets the lock byte to 0xff, the
 * waiters byte is the last, lock64.pad[7]; the spinners are in pad[5]) */
#define M_WAITERS	15
#define M_LOCKSET	0xff000000u
#define M_WAITER	0x00000001u
#define M_WAITERMASK	0x000000ffu
#else
/* x86: lock byte 1, the waiters in pad[6], the spinners in pad[5] */
#define M_WAITERS	14
#define M_LOCKSET	0x01000000u
#define M_WAITER	0x00010000u
#define M_WAITERMASK	0x00ff0000u
#endif
#define USYNC_PROCESS	0x1
#define C_WAITERS_KERNEL 3

static int il_rel_ts(unsigned long uts, struct timespec64 *ts)
{
	struct __kernel_timespec k;

	if (il_get_ts(uts, &k))
		return -EFAULT;
	ts->tv_sec = k.tv_sec;
	ts->tv_nsec = k.tv_nsec;
	return timespec64_valid(ts) ? 0 : -EINVAL;
}

/* one attempt: 0 if taken, -EBUSY if held */
static int il_mutex_try(unsigned long mp, unsigned long owner, bool waiter)
{
	u32 __user *lw = (u32 __user *)(mp + M_LOCKWORD);
	u32 v, cur;
	u16 type;			/* (mutex_type, a 16-bit field) */
	int err;

	if (get_user(v, lw))
		return -EFAULT;
	for (;;) {
		if (v & M_LOCKMASK)
			return -EBUSY;
		err = abi_cmpxchg_user(lw, v, v | M_LOCKSET |
				       (waiter ? M_WAITER : 0), &cur);
		if (err)
			return err;
		if (cur == v)
			break;
		v = cur;
	}
	if (get_user(type, (u16 __user *)(mp + M_TYPE)) ||
	    put_user((u64)owner, (u64 __user *)(mp + M_OWNER)) ||
	    put_user((type & USYNC_PROCESS) ? (u32)task_tgid_vnr(current) : 0,
		     (u32 __user *)(mp + M_OWNERPID)))
		return -EFAULT;
	return 0;
}

static long il_mutex_lock(unsigned long mp, unsigned long owner,
			  struct timespec64 *ts)
{
	struct timespec64 end, now;
	long ret;
	u32 seq;

	if (ts) {
		ktime_get_ts64(&now);
		end = timespec64_add(now, *ts);
	}
	for (;;) {
		seq = abi_kcv_seq(mp);
		if (put_user((u8)1, (u8 __user *)(mp + M_WAITERS)))
			return -EFAULT;
		ret = il_mutex_try(mp, owner, true);
		if (ret != -EBUSY)
			return ret;
		if (ts) {
			ktime_get_ts64(&now);
			now = timespec64_sub(end, now);
			if (now.tv_sec < 0)
				return -ETIME;
		}
		ret = abi_kcv_wait(mp, seq, ts ? &now : NULL, false,
				   CLOCK_MONOTONIC);
		if (ret == -ETIMEDOUT)
			return -ETIME;
		if (ret)
			return ret;
	}
}

static int il_mutex_release(unsigned long mp)
{
	u32 __user *lw = (u32 __user *)(mp + M_LOCKWORD);
	u32 v, cur;
	int err;

	if (put_user(0ULL, (u64 __user *)(mp + M_OWNER)) ||
	    put_user(0U, (u32 __user *)(mp + M_OWNERPID)) || get_user(v, lw))
		return -EFAULT;
	for (;;) {
		err = abi_cmpxchg_user(lw, v, 0, &cur);
		if (err)
			return err;
		if (cur == v)
			break;
		v = cur;
	}
	if (v & M_WAITERMASK)
		abi_kcv_wake(mp, false);
	return 0;
}

/* lwp_mutex_timedlock(mp, timespec *rel, owner) */
long il_lwp_mutex_timedlock(struct abi_ctx *ctx)
{
	struct timespec64 ts;
	int err;

	if (ctx->args[1]) {
		err = il_rel_ts(ctx->args[1], &ts);
		if (err)
			return err;
	}
	return il_mutex_lock(ctx->args[0], ctx->args[2],
			     ctx->args[1] ? &ts : NULL);
}

/* lwp_mutex_wakeup(mp, release_all) */
long il_lwp_mutex_wakeup(struct abi_ctx *ctx)
{
	abi_kcv_wake(ctx->args[0], true);
	return 0;
}

long il_lwp_mutex_trylock(struct abi_ctx *ctx)
{
	return il_mutex_try(ctx->args[0], ctx->args[1], false);
}

long il_lwp_mutex_unlock(struct abi_ctx *ctx)
{
	return il_mutex_release(ctx->args[0]);
}

long il_lwp_mutex_register(struct abi_ctx *ctx)
{
	return 0;
}

/* lwp_cond_wait(cv, mp, timespec *rel, check_park): returns unlocked */
long il_lwp_cond_wait(struct abi_ctx *ctx)
{
	unsigned long cv = ctx->args[0];
	struct timespec64 ts;
	long ret;
	u32 seq;

	if (ctx->args[2]) {
		ret = il_rel_ts(ctx->args[2], &ts);
		if (ret)
			return ret;
	}
	seq = abi_kcv_seq(cv);
	if (put_user((u8)1, (u8 __user *)(cv + C_WAITERS_KERNEL)))
		return -EFAULT;
	ret = il_mutex_release(ctx->args[1]);
	if (ret)
		return ret;
	if ((int)ctx->args[3] && !il_park_begin())
		return -EINTR;
	ret = abi_kcv_wait(cv, seq, ctx->args[2] ? &ts : NULL, false,
			   CLOCK_MONOTONIC);
	return ret == -ETIMEDOUT ? -ETIME : ret;
}

long il_lwp_cond_signal(struct abi_ctx *ctx)
{
	abi_kcv_wake(ctx->args[0], false);
	return 0;
}

long il_lwp_cond_broadcast(struct abi_ctx *ctx)
{
	abi_kcv_wake(ctx->args[0], true);
	return 0;
}

/*
 * lwp_sema_t: libc's semaphores that are process-shared (USYNC_PROCESS)
 * are kept by the kernel: the count at 0, the type at 4, the waiters
 * byte at 15 (flags[7]).  Sleepers wait as for the condition variables
 * above, on a sequence number per address, which is shared between
 * processes when the semaphore is in shared memory.
 */
#define S_COUNT		0
#define S_WAITERS	15
#define IL_SEM_VALUE_MAX 0x7fffffffu

static long il_sema_try(unsigned long sp)
{
	u32 __user *cp = (u32 __user *)(sp + S_COUNT);
	u32 v, cur;
	int err;

	if (get_user(v, cp))
		return -EFAULT;
	for (;;) {
		if (!v)
			return -EBUSY;
		err = abi_cmpxchg_user(cp, v, v - 1, &cur);
		if (err)
			return err;
		if (cur == v)
			return 0;
		v = cur;
	}
}

/* lwp_sema_trywait(sp) */
long il_lwp_sema_trywait(struct abi_ctx *ctx)
{
	return il_sema_try(ctx->args[0]);
}

/* lwp_sema_post(sp) */
long il_lwp_sema_post(struct abi_ctx *ctx)
{
	unsigned long sp = ctx->args[0];
	u32 __user *cp = (u32 __user *)(sp + S_COUNT);
	u32 v, cur;
	u8 w;
	int err;

	if (get_user(v, cp))
		return -EFAULT;
	for (;;) {
		if (v >= IL_SEM_VALUE_MAX)
			return -EOVERFLOW;
		err = abi_cmpxchg_user(cp, v, v + 1, &cur);
		if (err)
			return err;
		if (cur == v)
			break;
		v = cur;
	}
	if (!get_user(w, (u8 __user *)(sp + S_WAITERS)) && w)
		abi_kcv_wake(sp, true);
	return 0;
}

/* lwp_sema_timedwait(sp, timespec *rel, check_park) */
long il_lwp_sema_timedwait(struct abi_ctx *ctx)
{
	unsigned long sp = ctx->args[0];
	struct timespec64 ts, end, now;
	long ret;
	bool cancel;
	u32 seq;

	if (ctx->args[1]) {
		ret = il_rel_ts(ctx->args[1], &ts);
		if (ret)
			return ret;
		ktime_get_ts64(&now);
		end = timespec64_add(now, ts);
	}
	cancel = (int)ctx->args[2] && !il_park_begin();
	for (;;) {
		seq = abi_kcv_seq(sp);
		if (put_user((u8)1, (u8 __user *)(sp + S_WAITERS)))
			return -EFAULT;
		ret = il_sema_try(sp);
		if (ret != -EBUSY)
			return ret;
		if (cancel)
			return -EINTR;
		if (ctx->args[1]) {
			ktime_get_ts64(&now);
			ts = timespec64_sub(end, now);
			if (ts.tv_sec < 0)
				return -ETIME;
		}
		ret = abi_kcv_wait(sp, seq, ctx->args[1] ? &ts : NULL, false,
				   CLOCK_MONOTONIC);
		if (ret == -ETIMEDOUT)
			return -ETIME;
		if (ret)
			return ret;
	}
}

/*
 * lwp_rwlock_t of process-shared rwlocks: the state word at 0 (readers
 * in the low 30 bits, then URW_WRITE_LOCKED and URW_HAS_WAITERS), the
 * type at 4 and a process-shared mutex at 8, which libc holds when it
 * calls in and which these release.  libc takes and drops the lock
 * itself while URW_HAS_WAITERS is clear; once it is set, every lock
 * and unlock comes here.  The last unlock clears it and wakes all the
 * sleepers, who return EAGAIN; libc then sets it again and calls back
 * (as illumos does after a spurious wakeup).
 */
#define URW_HAS_WAITERS		0x80000000u
#define URW_WRITE_LOCKED	0x40000000u
#define URW_READERS_MASK	0x3fffffffu
#define RW_MUTEX		8

static long il_rwlock_lock(unsigned long rw, unsigned long uts, bool wr,
			   bool try)
{
	u32 __user *sp = (u32 __user *)rw;
	struct timespec64 ts;
	bool got;
	u32 v, nv, cur, seq;
	long ret;

	if (uts && !try) {
		ret = il_rel_ts(uts, &ts);
		if (ret)
			goto out;
	}
	seq = abi_kcv_seq(rw);
	if (get_user(v, sp)) {
		ret = -EFAULT;
		goto out;
	}
	for (;;) {
		got = !(v & URW_WRITE_LOCKED) &&
		      (!wr || !(v & URW_READERS_MASK));
		nv = got ? (wr ? v | URW_WRITE_LOCKED : v + 1) :
			   v | URW_HAS_WAITERS;
		ret = abi_cmpxchg_user(sp, v, nv, &cur);
		if (ret)
			goto out;
		if (cur == v)
			break;
		v = cur;
	}
	if (got || try) {
		ret = got ? 0 : -EBUSY;
		goto out;
	}
	ret = il_mutex_release(rw + RW_MUTEX);
	if (ret)
		return ret;
	ret = abi_kcv_wait(rw, seq, uts ? &ts : NULL, false, CLOCK_MONOTONIC);
	if (ret == -ETIMEDOUT)
		return -ETIME;
	return ret ?: -EAGAIN;
out:
	il_mutex_release(rw + RW_MUTEX);
	return ret;
}

/* called with the mutex held; libc releases it */
static long il_rwlock_unlock(unsigned long rw)
{
	u32 __user *sp = (u32 __user *)rw;
	u32 v, nv, cur;
	int err;

	if (get_user(v, sp))
		return -EFAULT;
	for (;;) {
		if (v & URW_WRITE_LOCKED)
			nv = 0;
		else if (v & URW_READERS_MASK)
			nv = (v & URW_READERS_MASK) == 1 ? 0 : v - 1;
		else
			return 0;
		err = abi_cmpxchg_user(sp, v, nv, &cur);
		if (err)
			return err;
		if (cur == v)
			break;
		v = cur;
	}
	if (!nv && (v & URW_HAS_WAITERS))
		abi_kcv_wake(rw, true);
	return 0;
}

/* lwp_rwlock_sys(subcode, rwlp, timespec *rel) */
long il_lwp_rwlock_sys(struct abi_ctx *ctx)
{
	unsigned long rw = ctx->args[1];
	u16 type;

	if (get_user(type, (u16 __user *)(rw + 4)))
		return -EFAULT;
	if (type != USYNC_PROCESS)
		return -EINVAL;
	switch (ctx->args[0]) {
	case 0:
	case 1:
	case 2:
	case 3:
		return il_rwlock_lock(rw, ctx->args[2], ctx->args[0] & 1,
				      ctx->args[0] >= 2);
	case 4:
		return il_rwlock_unlock(rw);
	}
	return -EINVAL;
}

/* schedctl(): no shared scheduler page; libc copes without one */
long il_schedctl(struct abi_ctx *ctx)
{
	return -EINVAL;
}

/* sysi86(): libc asks for FPU details (SI_GETFPCAP etc.); none here */
long il_sysi86(struct abi_ctx *ctx)
{
	return -EINVAL;
}
