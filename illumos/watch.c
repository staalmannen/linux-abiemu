// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - /proc watchpoints (PCWATCH) with the x86 debug registers
 *
 * illumos watches any range of memory by taking away page permissions.
 * Here each watched area is covered by hardware breakpoints, the kernel's
 * register_user_hw_breakpoint(): at most 4 per thread (the debug
 * registers), each an aligned piece of 1, 2, 4 or 8 bytes, so an area
 * that needs more than 4 pieces in all is refused (ENOSPC).  Every
 * thread of the process gets every piece.
 *
 * Data breakpoints trap after the access, as illumos' WA_TRAPAFTER: the
 * stop reports si_trapafter set and si_pc 0 (the instruction's address
 * is not known), so debuggers do not step the instruction again.  Read
 * watching uses a read/write breakpoint; whether a hit was a read or a
 * write is told by the value changing (a write of the same value counts
 * as a read).  Execute breakpoints trap before the instruction, with
 * si_pc the pc, and libproc steps over them by clearing the watchpoint
 * for one PRSTEP.
 *
 * A thread created later gets them on its first way out to user mode
 * (ilctl_watch_thread(), from illumos_lwp_fork_return()), before it
 * runs any code of its own; the agent LWP does not.
 *
 * The debug registers trap the kernel's accesses too, in the context of
 * the thread it works for (a read() into a watched buffer, a write()
 * from one).  Those hits are only noted; at the system call's exit
 * ilctl_watch_syscall() tells a write (the value changed since the
 * call's entry) from a read and reports it then, as illumos does.  Our
 * own reads of the watched bytes (wp_peek()) are not counted.
 *
 * Not here: areas larger than the debug registers cover, and the
 * kernel's accesses outside system calls (a signal frame being written
 * onto a watched stack).  Watchpoints go at the last close of the
 * process's ctl files and at exec, as on illumos.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/mm.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/uaccess.h>
#include "illumos.h"

#define WA_EXEC		0x01
#define WA_WRITE	0x02
#define WA_READ		0x04
#define WA_TRAPAFTER	0x08

/* illumos si_code values of a FLTWATCH stop */
#define IL_TRAP_RWATCH	3
#define IL_TRAP_WWATCH	4
#define IL_TRAP_XWATCH	5

/* a hardware breakpoint hit in the current thread */
/* read a watched piece without counting it as the kernel's access */
static int wp_peek(struct ilthr *th, const struct ilwpiece *p, u64 *v)
{
	int r;

	*v = 0;
	th->wself = true;
	barrier();
	r = copy_from_user_nofault(v, (void __user *)p->addr, p->len);
	barrier();
	th->wself = false;
	return r;
}

static void wp_hit(struct perf_event *bp, struct perf_sample_data *d,
		   struct pt_regs *regs)
{
	u64 addr = bp->attr.bp_addr, v = 0, pc = 0;
	struct ilctl *c;
	struct ilwpiece *p = NULL;
	struct ilthr *th;
	kernel_siginfo_t info;
	unsigned long fl;
	bool after = true;
	int i, code = 0;

	c = ilctl_find(current);
	if (!c)
		return;
	th = ilctl_thr(c, current, false);
	if (!user_mode(regs)) {
		/*
		 * The kernel, for this thread (a system call's copy to or
		 * from the area): noted for ilctl_watch_syscall(), which
		 * decides at the call's exit.  Nothing is read here, and no
		 * lock taken: our own reads (wp_peek()) hold c->lock.
		 */
		if (th && !READ_ONCE(th->wself))
			for (i = 0; i < READ_ONCE(c->nwp) && i < IL_NWP; i++)
				if (c->wp[i].addr == addr &&
				    c->wp[i].type == bp->attr.bp_type)
					set_bit(i, &th->kbits);
		ilctl_put(c);
		return;
	}
	spin_lock_irqsave(&c->lock, fl);
	for (i = 0; i < c->nwp; i++)
		if (c->wp[i].addr == addr && c->wp[i].type == bp->attr.bp_type)
			p = &c->wp[i];
	if (!p || !th)
		goto out;
	if (p->type == HW_BREAKPOINT_X) {
		code = IL_TRAP_XWATCH;
		after = false;
		pc = regs->ip;
	} else {
		int flags = c->wa[p->wa].flags;
		bool changed;

		if (wp_peek(th, p, &v))
			v = p->val;
		changed = v != p->val;
		p->val = v;
		if (p->type == HW_BREAKPOINT_W || (changed && (flags & WA_WRITE)))
			code = IL_TRAP_WWATCH;
		else if (!changed && (flags & WA_READ))
			code = IL_TRAP_RWATCH;
		else
			goto out;	/* a write, and only reads are watched */
	}
	th->wcode = code;
	th->wafter = after;
	th->wpc = pc;
out:
	spin_unlock_irqrestore(&c->lock, fl);
	ilctl_put(c);
	if (!code)
		return;
	clear_siginfo(&info);
	info.si_signo = SIGTRAP;
	info.si_code = TRAP_HWBKPT;
	info.si_addr = (void __user *)addr;
	send_sig_info(SIGTRAP, &info, current);
}

/* drop every breakpoint of every thread; c->wmutex held */
static void wp_unregister_all(struct ilctl *c)
{
	struct ilthr *th;
	unsigned long i;
	int j;

	xa_for_each(&c->thr, i, th)
		for (j = 0; j < ARRAY_SIZE(th->wbp); j++)
			if (th->wbp[j]) {
				unregister_hw_breakpoint(th->wbp[j]);
				th->wbp[j] = NULL;
			}
}

/* add the pieces of @wa (index @n) to @pc[*np]: false if over 4 */
static bool wp_pieces(const struct ilwapt *wa, int n, struct ilwpiece *pc,
		      int *np)
{
	u64 a, end = wa->vaddr + wa->size;

	if (wa->flags & WA_EXEC)
		for (a = wa->vaddr; a < end; a++) {
			if (*np == IL_NWP)
				return false;
			pc[(*np)++] = (struct ilwpiece){ .addr = a, .len = 1,
				.type = HW_BREAKPOINT_X, .wa = n };
		}
	if (!(wa->flags & (WA_READ | WA_WRITE)))
		return true;
	for (a = wa->vaddr; a < end; ) {
		unsigned int len = 8;

		while (len > 1 && ((a & (len - 1)) || a + len > end))
			len >>= 1;
		if (*np == IL_NWP)
			return false;
		pc[(*np)++] = (struct ilwpiece){ .addr = a, .len = len,
			.type = (wa->flags & WA_READ) ? HW_BREAKPOINT_RW :
							HW_BREAKPOINT_W,
			.wa = n };
		a += len;
	}
	return true;
}

static struct perf_event *wp_register(const struct ilwpiece *p,
				      struct task_struct *t)
{
	struct perf_event_attr attr;

	hw_breakpoint_init(&attr);
	attr.bp_addr = p->addr;
	attr.bp_type = p->type;
	/* x86 wants an execute breakpoint's length as a long */
	attr.bp_len = p->type == HW_BREAKPOINT_X ? sizeof(long) : p->len;
	return register_user_hw_breakpoint(&attr, wp_hit, NULL, t);
}

/* (re)arm the pieces in every thread of @t's process; c->wmutex held */
static int wp_arm(struct ilctl *c, struct task_struct *t)
{
	struct task_struct *g, **ts;
	struct ilthr *th;
	int n = 0, max, i, j, err = 0;

	wp_unregister_all(c);
	if (!c->nwp)
		return 0;
	max = READ_ONCE(t->signal->nr_threads) + 8;
	ts = kcalloc(max, sizeof(*ts), GFP_KERNEL);
	if (!ts)
		return -ENOMEM;
	rcu_read_lock();
	for_each_thread(t, g) {
		if (n == max)
			break;
		if (g->flags & PF_EXITING)
			continue;
		get_task_struct(g);
		ts[n++] = g;
	}
	rcu_read_unlock();
	for (i = 0; i < n && !err; i++) {
		th = ilctl_thr(c, ts[i], true);
		if (!th) {
			err = -ENOMEM;
			break;
		}
		for (j = 0; j < c->nwp; j++) {
			struct perf_event *bp = wp_register(&c->wp[j], ts[i]);

			if (IS_ERR(bp)) {
				err = PTR_ERR(bp);
				break;
			}
			th->wbp[j] = bp;
		}
	}
	for (i = 0; i < n; i++)
		put_task_struct(ts[i]);
	kfree(ts);
	if (err)
		wp_unregister_all(c);
	return err;
}

/* the current value of each data piece, to tell writes from reads */
static void wp_snapshot(struct task_struct *t, struct ilwpiece *pc, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		pc[i].val = 0;
		if (pc[i].type != HW_BREAKPOINT_X)
			access_process_vm(t, pc[i].addr, &pc[i].val, pc[i].len,
					  FOLL_FORCE);
	}
}

/*
 * PCWATCH: watch [@vaddr, @vaddr + @size) for @flags, or with @flags 0
 * stop watching the area that starts at @vaddr.  @t is a thread of the
 * process.
 */
int ilctl_watch(struct ilctl *c, struct task_struct *t, u64 vaddr, u64 size,
		int flags)
{
	struct ilwapt wa[IL_NWATCH];
	struct ilwpiece pc[IL_NWP];
	int nwa = 0, np = 0, i, err;
	bool found = false;

	if (flags & ~(WA_EXEC | WA_WRITE | WA_READ | WA_TRAPAFTER))
		return -EINVAL;
	flags &= ~WA_TRAPAFTER;		/* data watchpoints are always after */
	if (flags && (!size || vaddr + size < vaddr || vaddr + size > TASK_SIZE_MAX))
		return -EINVAL;
	mutex_lock(&c->wmutex);
	for (i = 0; i < c->nwa; i++) {
		const struct ilwapt *w = &c->wa[i];

		if (w->vaddr == vaddr) {
			found = true;
			continue;
		}
		if (flags && vaddr < w->vaddr + w->size && w->vaddr < vaddr + size) {
			mutex_unlock(&c->wmutex);
			return -EINVAL;		/* overlaps another area */
		}
		wa[nwa++] = *w;
	}
	if (!flags && !found) {
		mutex_unlock(&c->wmutex);
		return 0;
	}
	if (flags) {
		if (nwa == IL_NWATCH) {
			mutex_unlock(&c->wmutex);
			return -ENOSPC;
		}
		wa[nwa++] = (struct ilwapt){ vaddr, size, flags };
	}
	for (i = 0; i < nwa; i++)
		if (!wp_pieces(&wa[i], i, pc, &np)) {
			mutex_unlock(&c->wmutex);
			return -ENOSPC;
		}
	wp_snapshot(t, pc, np);
	spin_lock_irq(&c->lock);
	memcpy(c->wa, wa, sizeof(wa));
	c->nwa = nwa;
	memcpy(c->wp, pc, sizeof(pc));
	c->nwp = np;
	c->wgen++;
	spin_unlock_irq(&c->lock);
	err = wp_arm(c, t);
	if (err) {
		spin_lock_irq(&c->lock);
		c->nwa = c->nwp = 0;
		spin_unlock_irq(&c->lock);
	}
	mutex_unlock(&c->wmutex);
	return err;
}

/* stop watching anything (last close, exec) */
void ilctl_watch_clear(struct ilctl *c)
{
	mutex_lock(&c->wmutex);
	wp_unregister_all(c);
	spin_lock_irq(&c->lock);
	c->nwa = c->nwp = 0;
	c->wgen++;
	spin_unlock_irq(&c->lock);
	mutex_unlock(&c->wmutex);
}

/* a new LWP of a watched process: the watchpoints in it too */
void ilctl_watch_thread(void)
{
	struct ilctl *c = ilctl_find(current);
	struct ilthr *th;
	int j;

	if (likely(!c))
		return;
	if (!READ_ONCE(c->nwp) || READ_ONCE(c->ag_tid) == task_pid_nr(current)) {
		ilctl_put(c);
		return;
	}
	mutex_lock(&c->wmutex);
	th = ilctl_thr(c, current, true);
	for (j = 0; th && j < c->nwp; j++) {
		struct perf_event *bp;

		if (th->wbp[j])		/* wp_arm() saw this thread already */
			continue;
		bp = wp_register(&c->wp[j], current);
		if (!IS_ERR(bp))
			th->wbp[j] = bp;
	}
	mutex_unlock(&c->wmutex);
	ilctl_put(c);
}

/*
 * At the entry of a system call: note the watched values, to tell the
 * kernel's writes from its reads at the exit.
 */
void ilctl_watch_entry(struct ilctl *c, struct ilthr *th)
{
	int i;

	th->wsok = false;
	th->kbits = 0;
	if (likely(!READ_ONCE(c->nwp)))
		return;
	spin_lock_irq(&c->lock);
	for (i = 0; i < c->nwp; i++) {
		struct ilwpiece *p = &c->wp[i];

		if (p->type == HW_BREAKPOINT_X ||
		    wp_peek(th, p, &th->wsval[i]))
			th->wsval[i] = p->val;
	}
	th->wsgen = c->wgen;
	th->wsok = true;
	spin_unlock_irq(&c->lock);
}

/*
 * After a system call: the pieces the kernel touched for this thread
 * (the debug registers trap its accesses too, in the thread's context).
 * A changed value was written, else read; a write-only breakpoint traps
 * only writes.  Reported as a data watchpoint is, after the access.
 */
void ilctl_watch_syscall(struct ilctl *c, struct abi_ctx *ctx)
{
	u64 addr = 0;
	kernel_siginfo_t info;
	struct ilthr *th;
	int i, code = 0;
	bool ok;

	th = ilctl_thr(c, current, false);
	if (!th || likely(!READ_ONCE(th->kbits)))
		return;
	spin_lock_irq(&c->lock);
	ok = th->wsok && th->wsgen == c->wgen;
	for (i = 0; i < c->nwp && !code; i++) {
		struct ilwpiece *p = &c->wp[i];
		int flags = c->wa[p->wa].flags;
		bool changed;
		u64 v;

		if (!test_bit(i, &th->kbits) || p->type == HW_BREAKPOINT_X ||
		    wp_peek(th, p, &v))
			continue;
		changed = v != (ok ? th->wsval[i] : p->val);
		p->val = v;
		if (p->type == HW_BREAKPOINT_W || (changed && (flags & WA_WRITE)))
			code = IL_TRAP_WWATCH;
		else if (!changed && (flags & WA_READ))
			code = IL_TRAP_RWATCH;
		else
			continue;
		addr = p->addr;
	}
	th->kbits = 0;
	th->wsok = false;
	if (code) {
		th->wcode = code;
		th->wafter = true;
		th->wpc = 0;
	}
	spin_unlock_irq(&c->lock);
	if (!code)
		return;
	clear_siginfo(&info);
	info.si_signo = SIGTRAP;
	info.si_code = TRAP_HWBKPT;
	info.si_addr = (void __user *)addr;
	send_sig_info(SIGTRAP, &info, current);
}
