/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ABI_NETBSD_H
#define _ABI_NETBSD_H

#include <abiemu/bsd.h>
#include "syscall_nr.h"

/* What we claim to be: NetBSD 10.1 */
#define NETBSD_OSRELEASE	"10.1"
#define NETBSD_OSREV		1001000000

extern const struct abi_sysent netbsd_sysent[];
extern const unsigned int netbsd_nsysent;

long netbsd_sys_sysctl(struct abi_ctx *ctx);
#ifdef ABI_ARCH_SPARC
unsigned long netbsd_low_area(unsigned long len, unsigned long align);
#endif

/* thread.c */
long netbsd_sys_lwp_create(struct abi_ctx *ctx);
long netbsd_sys_lwp_exit(struct abi_ctx *ctx);
long netbsd_sys_lwp_wait(struct abi_ctx *ctx);
long netbsd_sys_lwp_detach(struct abi_ctx *ctx);
long netbsd_sys_lwp_park(struct abi_ctx *ctx);
long netbsd_sys_lwp_unpark(struct abi_ctx *ctx);
long netbsd_sys_lwp_unpark_all(struct abi_ctx *ctx);
long netbsd_sys_lwp_ctl(struct abi_ctx *ctx);
long netbsd_sys_getcontext(struct abi_ctx *ctx);
long netbsd_sys_futex(struct abi_ctx *ctx);
long netbsd_sys_ksem_init(struct abi_ctx *ctx);
long netbsd_sys_ksem_post(struct abi_ctx *ctx);
long netbsd_sys_ksem_wait(struct abi_ctx *ctx);
long netbsd_sys_ksem_trywait(struct abi_ctx *ctx);
long netbsd_sys_ksem_timedwait(struct abi_ctx *ctx);
long netbsd_sys_ksem_getvalue(struct abi_ctx *ctx);
long netbsd_sys_ksem_destroy(struct abi_ctx *ctx);
void netbsd_ksem_exit(void);

long netbsd_sys_sigaction(struct abi_ctx *ctx);
long netbsd_sys_sigsuspend(struct abi_ctx *ctx);
long netbsd_sys_sigpending(struct abi_ctx *ctx);
long netbsd_sys_setcontext(struct abi_ctx *ctx);
#ifdef ABI_ARCH_SPARC
long netbsd_sparc_getcontext(struct abi_ctx *ctx);
#endif
int netbsd_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		       unsigned long lframe);
long netbsd_sig_return(struct abi_ctx *ctx);

#endif
