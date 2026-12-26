// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - no /proc yet (sparc64)
 *
 * procfs.c and prctl.c lay out the register sets of amd64 and i386
 * (prgregset_t, the fxsave and XSAVE images, the debug registers).
 * Until they have the sparc ones, a sparc64 build has no /proc and no
 * process control: these are the hooks the rest of the module calls.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include "illumos.h"

int illumos_proc_init(void) { return 0; }
void illumos_proc_exit(void) { }
int ilctl_sig_init(void) { return 0; }
void ilctl_sig_exit(void) { }
void ilctl_exit(void) { }
int ilctl_syscall_entry(struct abi_ctx *ctx) { return 0; }
void ilctl_exec_exit(void) { }
void ilctl_syscall_exit(struct abi_ctx *ctx) { }
bool ilctl_inherits(void) { return false; }
void ilctl_fork_task(struct task_struct *child) { }
void ilctl_fork_return(void) { }
void ilctl_vfwait(struct abi_ctx *ctx, long ret) { }
void ilctl_watch_thread(void) { }
bool ilctl_agent_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
	return false;
}
void ilctl_agent_fork_task(struct abi_ctx *parent, struct task_struct *child) { }
void ilctl_agent_fork_return(void) { }
void ilctl_agent_exit(void) { }
bool ilctl_drop_delivery(int lsig) { return false; }
bool illumos_is_proc_dev(dev_t dev) { return false; }
