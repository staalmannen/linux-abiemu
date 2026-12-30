// SPDX-License-Identifier: GPL-2.0
/*
 * Watchpoints where Linux has no hardware breakpoints for user tasks
 * (sparc64): PCWATCH is refused, and there is nothing to arm or check.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include "illumos.h"

int ilctl_watch(struct ilctl *c, struct task_struct *t, u64 vaddr, u64 size,
		int flags)
{
	return -EINVAL;
}

void ilctl_watch_clear(struct ilctl *c) { }
void ilctl_watch_thread(void) { }
void ilctl_watch_entry(struct ilctl *c, struct ilthr *th) { }
void ilctl_watch_syscall(struct ilctl *c, struct abi_ctx *ctx) { }
