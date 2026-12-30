// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - sparc64: getting foreign system calls into the kernel's
 * system call path
 *
 * Linux enters system calls only by its own traps (0x10, 0x6d).  The
 * BSDs trap with "t 0" (software trap 0x100), Solaris with 0x108 and
 * 0x140: those end in bad_trap(), which asks the die notifiers before
 * it raises SIGILL.  There, for a task of a personality whose trap it
 * is, the task is sent on to a "ta 0x6d" in its trampoline page (+64;
 * "ta 0x10" at +96 for 32-bit tasks) with tnpc left where it was: that
 * trap enters the system call path with tpc at the relay and tnpc at
 * the instruction after the foreign trap, so the sys_enter tracepoint
 * sees an ordinary call (the number in %g1, the arguments in %o0-%o5),
 * and it returns, as calls do, to tnpc.  The notifier runs in atomic
 * context, so the call itself cannot be made there.
 *
 * The system call path reads tnpc for the return before the sys_exit
 * tracepoint and stores it as tpc afterwards: a pc set at sys_exit (a
 * restart, the BSDs' return to %g2) is applied by task work, which runs
 * after that, on the way out (TWA_SIGNAL: before a signal frame is
 * built).  task_work_add() is not exported by every kernel; it is found
 * with a kprobe, as the Plan 9 module finds kallsyms_lookup_name().
 *
 * A personality's other software traps (illumos' fast traps for the
 * clocks) are emulated right there, by its sparc_trap hook.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kdebug.h>
#include <linux/kprobes.h>
#include <linux/task_work.h>
#include <linux/sched.h>
#include <asm/kdebug.h>

#include <abiemu/abiemu.h>
#include "core.h"

static int (*abi_task_work_add_p)(struct task_struct *, struct callback_head *,
				  enum task_work_notify_mode);

/* task_work_add() for the personalities (it is not exported here) */
int abi_task_work_add(struct task_struct *t, struct callback_head *cb,
		      enum task_work_notify_mode mode)
{
	return abi_task_work_add_p ? abi_task_work_add_p(t, cb, mode) : -ENOSYS;
}
EXPORT_SYMBOL_GPL(abi_task_work_add);

static int abi_sparc_die(struct notifier_block *nb, unsigned long val,
			 void *data)
{
	struct die_args *args = data;
	struct pt_regs *regs = args->regs;
	unsigned int per = current->personality & PER_MASK;
	const struct abi_personality *p;
	struct abi_task *t;
	bool is32, ours;
	long lvl;

	if (val != DIE_TRAP || args->trapnr < 0x100 ||
	    (regs->tstate & TSTATE_PRIV) || regs != current_pt_regs() ||
	    !abi_per_foreign(per))
		return NOTIFY_DONE;
	lvl = args->trapnr - 0x100;
	is32 = test_thread_flag(TIF_32BIT);
	rcu_read_lock();
	p = rcu_dereference(abi_pers[per]);
	ours = p && lvl == (is32 ? p->sc_trap32 : p->sc_trap);
	if (!ours && p && p->sparc_trap && p->sparc_trap(regs, lvl)) {
		/* emulated: on to the next instruction */
		rcu_read_unlock();
		regs->tpc = regs->tnpc;
		regs->tnpc += 4;
		if (is32) {
			regs->tpc &= 0xffffffffUL;
			regs->tnpc &= 0xffffffffUL;
		}
		return NOTIFY_STOP;
	}
	rcu_read_unlock();
	if (!ours)
		return NOTIFY_DONE;

	t = abi_task_current(false);
	if (t) {
		t->ctx.sv_tpc = regs->tpc;
		t->ctx.sv_tnpc = regs->tnpc;
	}
	regs->tpc = abi_tramp_base(regs) +
		    (is32 ? ABI_TRAMP_RELAY32 : ABI_TRAMP_RELAY);
	return NOTIFY_STOP;
}

static struct notifier_block abi_sparc_nb = {
	.notifier_call = abi_sparc_die,
};

static void abi_sparc_pc_fn(struct callback_head *cb)
{
	struct abi_ctx *ctx = container_of(cb, struct abi_ctx, sv_cb);
	struct pt_regs *regs = current_pt_regs();

	regs->tpc = ctx->sv_newtpc;
	regs->tnpc = ctx->sv_newtnpc;
	ctx->sv_cbq = false;
}

/* resume the task at @tpc, @tnpc once it leaves the kernel */
void abi_sparc_resume_at(struct abi_ctx *ctx, unsigned long tpc,
			 unsigned long tnpc)
{
	ctx->sv_newtpc = tpc;
	ctx->sv_newtnpc = tnpc;
	if (ctx->sv_cbq || !abi_task_work_add_p)
		return;
	init_task_work(&ctx->sv_cb, abi_sparc_pc_fn);
	if (!abi_task_work_add_p(current, &ctx->sv_cb, TWA_SIGNAL))
		ctx->sv_cbq = true;
}
EXPORT_SYMBOL_GPL(abi_sparc_resume_at);

static void *abi_kprobe_lookup(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr;

	if (register_kprobe(&kp))
		return NULL;
	addr = kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

/*
 * mprotect() of the current process's memory from the kernel (sparc64
 * has no syscall wrappers: sys_mprotect takes its arguments as they
 * are): illumos' watchpoints take page permissions away.
 */
static long (*abi_mprotect_p)(unsigned long, size_t, unsigned long);

long abi_mprotect(unsigned long start, size_t len, unsigned long prot)
{
	return abi_mprotect_p ? abi_mprotect_p(start, len, prot) : -ENOSYS;
}
EXPORT_SYMBOL_GPL(abi_mprotect);

int abi_sparc_init(void)
{
	abi_task_work_add_p = abi_kprobe_lookup("task_work_add");
	if (!abi_task_work_add_p)
		pr_warn("task_work_add not found: no restarts\n");
	abi_mprotect_p = abi_kprobe_lookup("sys_mprotect");
	return register_die_notifier(&abi_sparc_nb);
}

void abi_sparc_exit(void)
{
	unregister_die_notifier(&abi_sparc_nb);
}
