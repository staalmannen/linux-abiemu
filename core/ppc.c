// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - ppc64: foreign system call numbers outside Linux's range
 *
 * The entry runs the sys_enter tracepoint only for numbers below
 * NR_syscalls (do_syscall_trace_enter() fails the others with -ENOSYS
 * before it), and FreeBSD's go up to almost 600.  A kprobe on
 * do_syscall_trace_enter() moves such a number of a foreign task into
 * regs->result, marked in regs->dsisr, with 0 in r0 meanwhile: the
 * tracepoint then runs, and abi_regs_nr() (arch.h) reads the number
 * from there.  abi_save_regs() puts it back in r0.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/personality.h>

#include <abiemu/abiemu.h>
#include "core.h"

static int abi_ppc_trace_enter(struct kprobe *kp, struct pt_regs *kr)
{
	struct pt_regs *regs = (struct pt_regs *)kr->gpr[3];

	if (likely(!abi_per_foreign(current->personality & PER_MASK)))
		return 0;
	if (regs->gpr[0] >= NR_syscalls && regs->gpr[0] != ~0UL) {
		regs->result = regs->gpr[0];
		regs->dsisr = ABI_PPC_NR_STASHED;
		regs->gpr[0] = 0;
	} else {
		regs->dsisr = 0;
	}
	return 0;
}

static struct kprobe abi_ppc_kp = {
	.symbol_name	= "do_syscall_trace_enter",
	.pre_handler	= abi_ppc_trace_enter,
};

int abi_ppc_init(void)
{
	int err = register_kprobe(&abi_ppc_kp);

	if (err)
		pr_err("no kprobe on do_syscall_trace_enter (%d)\n", err);
	return err;
}

void abi_ppc_exit(void)
{
	unregister_kprobe(&abi_ppc_kp);
}
