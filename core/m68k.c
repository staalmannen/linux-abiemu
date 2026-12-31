// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - system call interception on m68k
 *
 * m68k kernels have no system call tracepoints (nor kprobes, ftrace or
 * any tracepoints at all), so the core takes the trap #0 vector, found
 * through the vector base register, once it is enabled.  The stub in
 * m68k-entry.S builds the same pt_regs as system_call and asks
 * abi_m68k_enter() whose call it is:
 *
 *  - a native task's goes on to the kernel's own system_call, as if we
 *    were not there (but an execve, whose image may be a foreign one);
 *  - a foreign task's passes abi_sys_enter(), which rewrites it into a
 *    native call or skips it (orig_d0 -1).  The stub then calls the
 *    entry of the kernel's sys_call_table itself, with the pt_regs where
 *    system_call has them (the sys_*() read their arguments from there,
 *    and fork, clone and sigreturn their frame), calls abi_m68k_leave(),
 *    and leaves through system_call's own return path (ret_from_syscall:
 *    signals, rescheduling).
 *
 * The table and that return path are found in system_call's code:
 * "jsr @(sys_call_table,%d0:l:4)@(0); movel %d0,%sp@(PT_OFF_D0)".
 *
 * What the tracepoints do elsewhere is done from abi_m68k_leave(): the
 * exec of a foreign image is branded when the execve returns 0, a new
 * task's registers are fixed up (abi_tp_fork()) when the fork returns
 * in the parent, which runs on: m68k kernels have one CPU and no
 * preemption, and a vfork runs as a fork (abi_native()).  A child that
 * needs its personality's fork_return starts at a trap #0 in the
 * trampoline page (+56), its pc kept here meanwhile (abi_m68k_forkpc).
 * Nothing in the parent's half may sleep: the child would run first.
 * Tasks are let go of in main.c (abi_tasks_reap()).
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>
#include <asm/traps.h>
#include <asm/unistd.h>
#include "core.h"

void abi_m68k_trap0(void);

/* used by m68k-entry.S */
e_vector abi_m68k_syscall;		/* the kernel's system_call */
void *abi_m68k_table;			/* its sys_call_table */
void *abi_m68k_ret;			/* its ret_from_syscall */

static e_vector *abi_m68k_vectors;
static bool abi_m68k_hooked;

#define ABI_M68K_FORKRET	(ABI_TRAMP_ADDR32 + 56)

/* pid -> the pc of a new task that starts at ABI_M68K_FORKRET */
static DEFINE_XARRAY(abi_m68k_forkpc);

static bool abi_m68k_is_exec(long nr)
{
	return nr == __NR_execve || nr == __NR_execveat;
}

static bool abi_m68k_is_fork(long nr)
{
	return nr == __NR_fork || nr == __NR_vfork || nr == __NR_clone ||
	       nr == __NR_clone3;
}

/*
 * 0: the kernel's own system_call takes it.  1: run the native call in
 * the pt_regs (if orig_d0 is not -1), then abi_m68k_leave().
 */
asmlinkage int abi_m68k_enter(struct pt_regs *regs)
{
	unsigned int per = current->personality & PER_MASK;

	if (likely(!abi_per_foreign(per))) {
		if (!abi_m68k_is_exec(regs->orig_d0))
			return 0;
		__module_get(THIS_MODULE);
		return 1;
	}
	__module_get(THIS_MODULE);
	if (unlikely(regs->pc - ABI_SC_INSN_LEN == ABI_M68K_FORKRET)) {
		/*
		 * A new task's first instruction: back to where it was going,
		 * and abi_sys_exit() runs its fork_return (no abi_task yet).
		 */
		void *pc = xa_erase(&abi_m68k_forkpc, current->pid);

		if (pc) {
			regs->pc = xa_to_value(pc) << 1;
			regs->orig_d0 = -1;
			return 1;
		}
		/* (a jump there of its own) */
	}
	abi_sys_enter(NULL, regs, regs->orig_d0);
	return 1;
}

/* the parent's half of a fork: see abi_tp_fork() */
static void abi_m68k_forked(pid_t pid)
{
	const struct abi_personality *p;
	struct task_struct *child;
	struct abi_task *t;
	struct pt_regs *cr;

	rcu_read_lock();
	child = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (child)
		get_task_struct(child);
	rcu_read_unlock();
	if (!child)
		return;
	abi_tp_fork(NULL, current, child);

	t = abi_task_current(false);
	p = t ? t->pers : NULL;
	if (p && p->fork_return) {
		cr = task_pt_regs(child);
		if (!xa_is_err(xa_store(&abi_m68k_forkpc, child->pid,
					xa_mk_value(cr->pc >> 1),	/* (even) */
					GFP_ATOMIC)))
			cr->pc = ABI_M68K_FORKRET;
	}
	put_task_struct(child);
}

asmlinkage void abi_m68k_leave(struct pt_regs *regs)
{
	long nr = regs->orig_d0, ret = regs->d0;
	struct abi_task *t;
	bool exec_done = false;

	if (abi_m68k_is_exec(nr)) {
		rcu_read_lock();
		t = abi_task_current(false);
		if (t && !ret) {
			abi_exec_done(t);
			exec_done = true;
		} else if (t) {
			t->exec_pers = NULL;
		}
		rcu_read_unlock();
	} else if (abi_m68k_is_fork(nr) && ret > 0 &&
		   abi_per_foreign(current->personality & PER_MASK)) {
		abi_m68k_forked(ret);
	}

	abi_sys_exit(NULL, regs, ret);

	/* children need the trampoline page for their first instruction */
	if (exec_done && abi_per_foreign(current->personality & PER_MASK) &&
	    abi_tramp_map(abi_tramp_base(regs)))
		pr_warn_ratelimited("no trampoline page\n");
	module_put(THIS_MODULE);
}

/* the kernel's sys_*() of system call @nr, for direct calls */
void *abi_m68k_sys_fn(int nr)
{
	return nr >= 0 && nr < NR_syscalls ?
	       ((void **)abi_m68k_table)[nr] : NULL;
}
EXPORT_SYMBOL_GPL(abi_m68k_sys_fn);

int abi_m68k_init(void)
{
	unsigned long vbr;
	const u16 *c;
	int i;

	asm volatile("movec %%vbr,%0" : "=r" (vbr));
	abi_m68k_vectors = (e_vector *)vbr;
	abi_m68k_syscall = abi_m68k_vectors[VEC_SYS];
	c = (const u16 *)abi_m68k_syscall;
	for (i = 0; i < 64; i++) {
		/* jsr ([bd.l,%d0.l*4]); movel %d0,%sp@(PT_OFF_D0) */
		if (c[i] == 0x4eb0 && c[i + 1] == 0x0db1 &&
		    c[i + 4] == 0x2f40 &&
		    c[i + 5] == offsetof(struct pt_regs, d0)) {
			abi_m68k_table = (void *)((unsigned long)c[i + 2] << 16 |
						  c[i + 3]);
			abi_m68k_ret = (void *)&c[i + 6];
			return 0;
		}
	}
	pr_err("system_call at %px: not the code expected\n", abi_m68k_syscall);
	return -ENODEV;
}

void abi_m68k_hook(void)
{
	abi_m68k_vectors[VEC_SYS] = abi_m68k_trap0;
	abi_m68k_hooked = true;
}

void abi_m68k_exit(void)
{
	if (abi_m68k_hooked)
		abi_m68k_vectors[VEC_SYS] = abi_m68k_syscall;
	xa_destroy(&abi_m68k_forkpc);
}
