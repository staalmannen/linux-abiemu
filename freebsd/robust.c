// SPDX-License-Identifier: GPL-2.0
/*
 * FreeBSD robust mutexes
 *
 * libthr links every robust umutex a thread holds into a list in user
 * memory, and tells the kernel where its list heads are
 * (UMTX_OP_ROBUST_LISTS: the shared and the private list, and the one
 * mutex being locked or unlocked right now, "inact").  When the thread
 * ends, however it ends, the kernel walks the lists and marks each
 * mutex the thread still owns UMUTEX_RB_OWNERDEAD, waking its waiters;
 * the next locker gets EOWNERDEAD.
 *
 * Linux's own robust futex lists have a different owner-died value, so
 * the walk is ours.  A thread may be killed, and at the exit tracepoint
 * its memory is going away and nothing may sleep.  So the registration
 * keeps a reference on the address space (mm_users), and the walk runs
 * from a worker that borrows it (kthread_use_mm), wakes waiters with
 * the futex system call, and then lets the address space go.
 *
 * As on FreeBSD the registration is copied into a forked child, and an
 * exec walks the lists of the old image.
 */
#include <linux/kernel.h>
#include <linux/futex.h>
#include <linux/kprobes.h>
#include <linux/kthread.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <linux/binfmts.h>

#include "freebsd.h"

#define UMUTEX_CONTESTED	0x80000000U
#define UMUTEX_ROBUST		0x0010
#define UMUTEX_RB_OWNERDEAD	(UMUTEX_CONTESTED | 0x10)
#define UMTX_MAX_RB		1000	/* FreeBSD's kern.ipc.umtx_max_robust */

/* struct umutex: m_owner, m_flags, m_ceilings[2], m_rb_lnk */
#define UM_FLAGS	4
#define UM_RB_LNK	16

struct rb_thread {
	struct mm_struct	*mm;		/* mm_users reference */
	pid_t			tid;		/* as the thread sees it */
	unsigned long		list, plist, inact;
	bool			is32;		/* 4-byte pointers */
	struct work_struct	work;
};

/* a pointer in the thread's memory: 4 bytes for a 32-bit program */
static int rb_get_ptr(const struct rb_thread *t, unsigned long addr,
		      unsigned long *v)
{
	u32 v32;

	if (!t->is32)
		return get_user(*v, (unsigned long __user *)addr);
	if (get_user(v32, (u32 __user *)addr))
		return -EFAULT;
	*v = v32;
	return 0;
}

static DEFINE_XARRAY(rb_threads);	/* global tid -> struct rb_thread */
static struct workqueue_struct *rb_wq;
static struct tracepoint *tp_exit, *tp_fork, *tp_exec;
typedef long (*syscall_fn_t)(const struct pt_regs *);
static syscall_fn_t sys_futex;

static void rb_wake(u32 __user *uaddr)
{
#ifdef ABI_ARCH_ARM64
	struct pt_regs r = { .regs = { (unsigned long)uaddr, FUTEX_WAKE,
				       INT_MAX } };
#elif defined(ABI_ARCH_PPC) && !defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER)
	/* (with COMPAT, ppc64 has no wrappers: the arguments as they are) */
	long (*f)(u32 __user *, int, u32, void *, u32 __user *, u32) =
		(void *)sys_futex;

	if (f)
		f(uaddr, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
#elif defined(ABI_ARCH_PPC)
	struct pt_regs r = { .gpr = { [3] = (unsigned long)uaddr,
				      [4] = FUTEX_WAKE, [5] = INT_MAX } };
#elif defined(ABI_ARCH_RISCV)
	/* (the wrappers take the first argument from orig_a0) */
	struct pt_regs r = { .orig_a0 = (unsigned long)uaddr,
			     .a1 = FUTEX_WAKE, .a2 = INT_MAX };
#else
	struct pt_regs r = { .di = (unsigned long)uaddr, .si = FUTEX_WAKE,
			     .dx = INT_MAX };
#endif
#if !defined(ABI_ARCH_PPC) || defined(CONFIG_ARCH_HAS_SYSCALL_WRAPPER)
	if (sys_futex)
		sys_futex(&r);
#endif
}

/* the thread is gone: whatever robust mutex it owns, its owner died */
static int rb_handle(struct rb_thread *t, unsigned long rbp,
		     unsigned long *next, bool inact)
{
	u32 __user *m = (u32 __user *)rbp;
	u32 owner, flags, cur;

	if (get_user(owner, m) || get_user(flags, m + UM_FLAGS / 4))
		return -EFAULT;
	if (next && rb_get_ptr(t, rbp + UM_RB_LNK, next))
		return -EFAULT;
	if (!(flags & UMUTEX_ROBUST))
		return -EINVAL;
	for (;;) {
		if ((owner & ~UMUTEX_CONTESTED) != t->tid)
			/* inact is cleared after the unlock: fine */
			return inact ? 0 : -EINVAL;
		if (abi_cmpxchg_user(m, owner, UMUTEX_RB_OWNERDEAD, &cur))
			return -EFAULT;
		if (cur == owner)
			break;
		owner = cur;
	}
	rb_wake(m);
	return 0;
}

static void rb_walk(struct rb_thread *t, unsigned long head,
		    unsigned long *inact)
{
	unsigned long rbp;
	int i, err;

	if (!head || rb_get_ptr(t, head, &rbp))
		return;
	for (i = 0, err = 0; !err && rbp && i < UMTX_MAX_RB; i++) {
		bool in = rbp == *inact;

		if (in)
			*inact = 0;
		err = rb_handle(t, rbp, &rbp, in);
	}
}

static void rb_work(struct work_struct *w)
{
	struct rb_thread *t = container_of(w, struct rb_thread, work);
	unsigned long inact = 0;

	kthread_use_mm(t->mm);
	if (t->inact && rb_get_ptr(t, t->inact, &inact))
		inact = 0;
	rb_walk(t, t->list, &inact);
	rb_walk(t, t->plist, &inact);
	if (inact)
		rb_handle(t, inact, NULL, true);
	kthread_unuse_mm(t->mm);
	mmput(t->mm);
	kfree(t);
}

/* atomic context: hand the walk to the worker */
static void rb_finish(pid_t key)
{
	struct rb_thread *t;

	if (xa_empty(&rb_threads))
		return;
	t = xa_erase(&rb_threads, key);
	if (!t)
		return;
	INIT_WORK(&t->work, rb_work);
	queue_work(rb_wq, &t->work);
}

static void rb_tp_exit(void *data, struct task_struct *p, bool group_dead)
{
	rb_finish(task_pid_nr(p));
}

static void rb_tp_exec(void *data, struct task_struct *p, pid_t old_pid,
		       struct linux_binprm *bprm)
{
	rb_finish(old_pid);
}

/* a new process (not a thread) gets the registration of its parent */
static void rb_tp_fork(void *data, struct task_struct *parent,
		       struct task_struct *child)
{
	struct rb_thread *t, *c;

	if (xa_empty(&rb_threads) || !thread_group_leader(child) || !child->mm)
		return;
	t = xa_load(&rb_threads, task_pid_nr(parent));
	if (!t)
		return;
	c = kmalloc(sizeof(*c), GFP_ATOMIC);
	if (!c)
		return;
	*c = *t;
	c->mm = child->mm;
	mmget(c->mm);
	c->tid = task_pid_nr_ns(child, task_active_pid_ns(child));
	if (xa_err(xa_store(&rb_threads, task_pid_nr(child), c, GFP_ATOMIC))) {
		mmput_async(c->mm);
		kfree(c);
	}
}

/* UMTX_OP_ROBUST_LISTS: val is the size, uaddr1 the parameters */
long freebsd_umtx_robust_lists(unsigned long size, unsigned long uaddr)
{
	bool is32 = abi_user32(current_pt_regs());
	unsigned long p[3] = { };
	struct rb_thread *t, *old;

	if (is32) {	/* three 4-byte uintptr_t */
		u32 p32[3] = { };
		int i;

		if (size > sizeof(p32))
			return -EINVAL;
		if (copy_from_user(p32, (void __user *)uaddr, size))
			return -EFAULT;
		for (i = 0; i < 3; i++)
			p[i] = p32[i];
	} else {
		if (size > sizeof(p))
			return -EINVAL;
		if (copy_from_user(p, (void __user *)uaddr, size))
			return -EFAULT;
	}
	if (!rb_wq || !tp_exit)
		return 0;	/* no cleanup possible: as before */
	if (!p[0] && !p[1] && !p[2]) {
		t = xa_erase(&rb_threads, task_pid_nr(current));
		if (t) {
			mmput(t->mm);
			kfree(t);
		}
		return 0;
	}
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	t->mm = current->mm;
	mmget(t->mm);
	t->tid = task_pid_vnr(current);
	t->list = p[0];
	t->plist = p[1];
	t->inact = p[2];
	t->is32 = is32;
	old = xa_store(&rb_threads, task_pid_nr(current), t, GFP_KERNEL);
	if (xa_is_err(old)) {
		mmput(t->mm);
		kfree(t);
		return xa_err(old);
	}
	if (old) {
		mmput(old->mm);
		kfree(old);
	}
	return 0;
}

static void rb_tp_lookup(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "sched_process_exit"))
		tp_exit = tp;
	else if (!strcmp(tp->name, "sched_process_fork"))
		tp_fork = tp;
	else if (!strcmp(tp->name, "sched_process_exec"))
		tp_exec = tp;
}

static void *rb_lookup(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr;

	if (register_kprobe(&kp))
		return NULL;
	addr = kp.addr;
	unregister_kprobe(&kp);
	return abi_kprobe_callable(addr);
}

int freebsd_robust_init(void)
{
#ifdef ABI_ARCH_ARM64
	sys_futex = rb_lookup("__arm64_sys_futex");
#elif defined(ABI_ARCH_PPC)
	sys_futex = rb_lookup("sys_futex");
#elif defined(ABI_ARCH_RISCV)
	sys_futex = rb_lookup("__riscv_sys_futex");
#else
	sys_futex = rb_lookup("__x64_sys_futex");
#endif
	for_each_kernel_tracepoint(rb_tp_lookup, NULL);
	if (!sys_futex || !tp_exit || !tp_fork || !tp_exec) {
		pr_warn("abi_freebsd: no robust mutex cleanup (futex or tracepoints missing)\n");
		tp_exit = NULL;
		return 0;
	}
	rb_wq = alloc_workqueue("freebsd_robust", WQ_UNBOUND, 0);
	if (!rb_wq) {
		tp_exit = NULL;
		return -ENOMEM;
	}
	tracepoint_probe_register(tp_exit, rb_tp_exit, NULL);
	tracepoint_probe_register(tp_fork, rb_tp_fork, NULL);
	tracepoint_probe_register(tp_exec, rb_tp_exec, NULL);
	return 0;
}

void freebsd_robust_exit(void)
{
	struct rb_thread *t;
	unsigned long i;

	if (!tp_exit)
		return;
	tracepoint_probe_unregister(tp_exit, rb_tp_exit, NULL);
	tracepoint_probe_unregister(tp_fork, rb_tp_fork, NULL);
	tracepoint_probe_unregister(tp_exec, rb_tp_exec, NULL);
	tracepoint_synchronize_unregister();
	destroy_workqueue(rb_wq);	/* finishes queued walks */
	xa_for_each(&rb_threads, i, t) {
		mmput(t->mm);
		kfree(t);
	}
	xa_destroy(&rb_threads);
}
