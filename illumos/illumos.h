/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ABI_ILLUMOS_H
#define _ABI_ILLUMOS_H

#include <abiemu/abiemu.h>
#include <linux/uaccess.h>
#include "syscall_nr.h"

#ifndef ELFOSABI_SOLARIS
#define ELFOSABI_SOLARIS	6
#endif

#define ILLUMOS_AT_FDCWD	0xffd19553U

extern const struct abi_sysent illumos_sysent[];
extern const unsigned int illumos_nsysent;

/* signals.c */
int illumos_sig_to_linux(int sig);
int illumos_sig_from_linux(int sig);
u64 illumos_sigset_to_linux(const u32 *set);
void illumos_sigset_from_linux(u64 lset, u32 *set);
long il_mmapobj(struct abi_ctx *ctx);
/* socket.c */
long il_so_socket(struct abi_ctx *ctx);
long il_so_socketpair(struct abi_ctx *ctx);
long il_so_bind(struct abi_ctx *ctx);
long il_so_listen(struct abi_ctx *ctx);
long il_so_accept(struct abi_ctx *ctx);
long il_so_connect(struct abi_ctx *ctx);
long il_so_shutdown(struct abi_ctx *ctx);
long il_so_recv(struct abi_ctx *ctx);
long il_so_recvfrom(struct abi_ctx *ctx);
long il_so_recvmsg(struct abi_ctx *ctx);
long il_so_send(struct abi_ctx *ctx);
long il_so_sendmsg(struct abi_ctx *ctx);
long il_so_sendto(struct abi_ctx *ctx);
long il_so_getpeername(struct abi_ctx *ctx);
long il_so_getsockname(struct abi_ctx *ctx);
long il_so_getsockopt(struct abi_ctx *ctx);
long il_so_setsockopt(struct abi_ctx *ctx);
/* procfs.c */
int illumos_proc_init(void);
void illumos_proc_exit(void);
bool illumos_is_proc_dev(dev_t dev);
/* priv.c */
long il_privsys(struct abi_ctx *ctx);
long il_zone(struct abi_ctx *ctx);
/* door.c */
long il_door(struct abi_ctx *ctx);
long il_mount(struct abi_ctx *ctx);
long il_umount2(struct abi_ctx *ctx);
bool illumos_is_door_dev(dev_t dev);
int illumos_door_init(void);
void illumos_door_exit(void);
/* lwp.c */
long il_lwp_create(struct abi_ctx *ctx);
long il_lwp_continue(struct abi_ctx *ctx);
long il_lwp_suspend(struct abi_ctx *ctx);
long il_lwp_self(struct abi_ctx *ctx);
long il_lwp_exit(struct abi_ctx *ctx);
long il_lwp_wait(struct abi_ctx *ctx);
long il_lwp_detach(struct abi_ctx *ctx);
long il_lwp_park(struct abi_ctx *ctx);
long il_yield(struct abi_ctx *ctx);
long il_uucopy(struct abi_ctx *ctx);
long il_lwp_cond_signal(struct abi_ctx *ctx);
long il_lwp_cond_wait(struct abi_ctx *ctx);
long il_lwp_mutex_timedlock(struct abi_ctx *ctx);
long il_lwp_mutex_wakeup(struct abi_ctx *ctx);
long il_lwp_mutex_trylock(struct abi_ctx *ctx);
long il_lwp_mutex_unlock(struct abi_ctx *ctx);
long il_lwp_mutex_register(struct abi_ctx *ctx);
long il_schedctl(struct abi_ctx *ctx);
long il_sysi86(struct abi_ctx *ctx);
long il_lwp_cond_broadcast(struct abi_ctx *ctx);
void illumos_lwp_fork_child(struct abi_ctx *parent, struct pt_regs *child);
void illumos_lwp_fork_task(struct abi_ctx *parent, struct task_struct *child);
void illumos_lwp_fork_return(struct pt_regs *regs);
long il_resolvepath(struct abi_ctx *ctx);
long illumos_sys_sigaction(struct abi_ctx *ctx);
long illumos_sys_sigprocmask(struct abi_ctx *ctx);
long illumos_sys_lwp_sigmask(struct abi_ctx *ctx);
long illumos_sys_sigsuspend(struct abi_ctx *ctx);
long illumos_sys_sigpending(struct abi_ctx *ctx);
long illumos_sys_sigaltstack(struct abi_ctx *ctx);
long illumos_sys_kill(struct abi_ctx *ctx);
long illumos_sys_lwp_kill(struct abi_ctx *ctx);
long illumos_sys_context(struct abi_ctx *ctx);
long illumos_sys_waitsys(struct abi_ctx *ctx);
int illumos_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
			unsigned long lframe);
long illumos_sig_return(struct abi_ctx *ctx);

/* Translate a directory file descriptor argument. */
static inline long illumos_dirfd(unsigned long fd)
{
	return (u32)fd == ILLUMOS_AT_FDCWD ? AT_FDCWD : (long)(int)fd;
}

/* rval2 */
static inline void illumos_retval2(struct abi_ctx *ctx, unsigned long v)
{
	ctx->sv_dx = v;
	ctx->regs->dx = v;
}

#endif
