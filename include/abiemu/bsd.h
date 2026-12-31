/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Helpers shared by the BSD family personalities (abi_bsd.ko).
 *
 * FreeBSD, NetBSD and OpenBSD all descend from 4.4BSD and still agree
 * on the system call convention, the classic errno and signal numbers,
 * the termios layout and much of the flag encoding.  Where they have
 * diverged, the personality supplies a struct abi_bsd_ops.
 */
#ifndef _ABIEMU_BSD_H
#define _ABIEMU_BSD_H

#include <abiemu/abiemu.h>
#include <linux/uaccess.h>
#include <linux/time64.h>

struct abi_flagmap {
	unsigned int foreign;
	unsigned int native;
};

struct abi_bsd_ops {
	const struct abi_flagmap *oflags;	/* open(2) flags, 0 terminated */
	const struct abi_flagmap *atflags;	/* AT_* flags */
	unsigned int		wcontinued;	/* WCONTINUED option bit */
	unsigned int		wcont_status;	/* "continued" wait status */
	int			f_dupfd_cloexec; /* fcntl() command */
	/* sockets */
	int			af_inet6;
	unsigned int		sock_cloexec, sock_nonblock;
	unsigned int		msg_nosignal;
	/* SO_NOSIGPIPE (0x800) exists; NetBSD's SOCK_NOSIGPIPE type flag */
	bool			nosigpipe;
	unsigned int		sock_nosigpipe;
	/*
	 * i386 programs: the calls with 64-bit arguments (off_t, id_t),
	 * which take two stack words, and those returning 64 bits in
	 * %eax:%edx; the time_t of the system's i386 ABI.
	 */
	const struct abi_bsd_wide32 *wide32;	/* 0 terminated */
	bool			time64_32;	/* i386 time_t is 64 bits */
	bool			ppc_r0_err;	/* powerpc: r0 0 or the errno */
	/*
	 * riscv64 (NetBSD): the number in t6, and no error flag: an error
	 * returns to the instruction after the ecall (a jump to cerror),
	 * success 8 bytes further on
	 */
	bool			rv_pc_err;
	/* arm64: where the call number is (BSD_A64_*) */
	unsigned char		a64_conv;
	/* 32-bit arm (AArch32 tasks on arm64): the same (BSD_A32_*) */
	unsigned char		a32_conv;
	/* and its control message alignment (0: 4) */
	unsigned char		a32_cmsg_align;
	/* System V IPC structure layouts (BSD_IPC_*) */
	unsigned char		ipc;
};

#define BSD_IPC_FREEBSD		0
#define BSD_IPC_NETBSD		1
#define BSD_IPC_OPENBSD		2

/*
 * arm64 system calls: the arguments are in x0-x7, errors set PSTATE.C
 * with the errno in x0, a second result goes in x1.  The number:
 */
#define BSD_A64_X8		0	/* in x8 (OpenBSD) */
#define BSD_A64_X8_INDIRECT	1	/* in x8; 0 and 198 take it from x0
					   and shift the arguments (FreeBSD) */
#define BSD_A64_SVC_IMM		2	/* "svc #nr"; 0 and 198 take it from
					   x17 (NetBSD) */

/*
 * 32-bit arm system calls: the arguments are in r0-r3, then on the
 * stack from sp; a 64-bit one starts on an even word (EABI).  Errors
 * set the carry flag, with the errno in r0; a second (or the high
 * half of a 64-bit) result goes in r1.  The number:
 */
#define BSD_A32_R12		0	/* in r12 (OpenBSD) */
#define BSD_A32_R7		1	/* in r7; 0 and 198 take it from r0
					   (FreeBSD) */
#define BSD_A32_SWI_IMM		2	/* "svc #0xa000nn"; in Thumb state
					   r0, with r0 itself in r12; 0 and
					   198 take it from r0 (NetBSD) */

/*
 * 32-bit programs whose 64-bit members are 4-byte aligned: i386 ones.
 * On 32-bit arm (EABI) they are 8-byte aligned, which on a little
 * endian machine makes a structure without longs or pointers (stat,
 * timespec, timeval with a 64-bit time_t, dirent) the same as on a
 * 64-bit system.
 */
static inline bool abi_bsd_i386(struct pt_regs *regs)
{
	return IS_ENABLED(CONFIG_X86_64) && abi_user32(regs);
}

/*
 * A timespec in the 64-bit layout for a program of either width: a
 * 32-bit (arm, N32) program's tv_nsec is a 32-bit long at offset 8
 * followed by padding, so on a big-endian machine it is the upper half
 * of Linux's 64-bit field.
 */
static inline struct __kernel_timespec abi_bsd_kts(s64 sec, long nsec)
{
	struct __kernel_timespec t = { sec, nsec };

	if (IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) && abi_user32(current_pt_regs()))
		t.tv_nsec = (s64)nsec << 32;
	return t;
}

/* ... and its tv_nsec going in */
static inline long abi_bsd_kts_nsec(const struct __kernel_timespec *t)
{
	if (IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) && abi_user32(current_pt_regs()))
		return (s32)(t->tv_nsec >> 32);
	return (s32)t->tv_nsec;
}

/*
 * i386 timespecs: FreeBSD's time_t is 32 bits there, NetBSD's and
 * OpenBSD's 64 bits (with 4-byte alignment: 12 bytes).
 */
struct abi_bsd_ts32 {
	s32	tv_sec, tv_nsec;
};

struct abi_bsd_ts64_32 {
	s64	tv_sec;
	s32	tv_nsec;
} __packed __aligned(4);

/* an i386 signal, as read from the Linux frame */
struct abi_bsd_sig32 {
	struct abi_sigcontext32	sc;
	u64			lmask;		/* Linux blocked mask */
	u32			ss_sp, ss_size;
	bool			onstack;
	/* Linux compat siginfo: signo, errno, code, pid/addr, uid, status/value */
	s32			info[32];
};

/* what a handler may change, back from a BSD i386 frame */
struct abi_bsd_regs32 {
	u32	edi, esi, ebp, ebx, edx, ecx, eax, eip, eflags, esp;
};

int abi_bsd_sig32_get(unsigned long lframe, struct abi_bsd_sig32 *s);

/*
 * A 32-bit arm signal (AArch32 tasks on arm64), as read from Linux's
 * compat frame: r0-r12, sp, lr, pc, cpsr, as the BSDs' frames keep them
 */
#define ABI_ARM_NREG	17
struct abi_bsd_sigarm {
	u32	r[ABI_ARM_NREG];
	u32	trapno;
	u64	lmask;		/* Linux blocked mask */
	u32	ss_sp, ss_size;
	bool	onstack;
	/* Linux compat siginfo: signo, errno, code, pid/addr, uid, status/value */
	s32	info[32];
};

int abi_bsd_sigarm_get(unsigned long lframe, struct abi_bsd_sigarm *s);
/* back into the Linux frame (the user-settable cpsr bits only), and return */
long abi_bsd_sigarm_put(struct abi_ctx *ctx, unsigned long lframe,
			const u32 *r, u64 lmask);
/* enter @handler (Thumb if bit 0) on @sp, returning into the trampoline */
void abi_bsd_sigarm_enter(struct pt_regs *regs, unsigned long handler,
			  unsigned long sp);

/*
 * A 32-bit powerpc signal (on ppc64), as read from Linux's compat frame:
 * its 48 mc_gregs (r0-r31 and the PT_* registers after them)
 */
#define ABI_PPC_NGREG	48
struct abi_bsd_sigppc {
	u32	g[ABI_PPC_NGREG];
	u64	lmask;		/* Linux blocked mask */
	u32	ss_sp, ss_size;
	bool	onstack;
	/* Linux compat siginfo: signo, errno, code, pid/addr, uid, status/value */
	s32	info[32];
};

int abi_bsd_sigppc_get(unsigned long lframe, struct abi_bsd_sigppc *s);
/* back into the Linux frame (r0-r31, pc, lr, ctr, xer, cr), and return */
long abi_bsd_sigppc_put(struct abi_ctx *ctx, unsigned long lframe,
			const u32 *g, u64 lmask);

/* a long or pointer in the program's memory: 4 bytes for i386 ones */
static inline int abi_bsd_put_long(struct abi_ctx *ctx, unsigned long u,
				   long v)
{
	if (abi_user32(ctx->regs))
		return put_user((s32)v, (s32 __user *)u);
	return put_user(v, (long __user *)u);
}

static inline int abi_bsd_get_ulong(struct abi_ctx *ctx, unsigned long u,
				    unsigned long *v)
{
	u32 w;

	if (!abi_user32(ctx->regs))
		return get_user(*v, (unsigned long __user *)u);
	if (get_user(w, (u32 __user *)u))
		return -EFAULT;
	*v = w;
	return 0;
}

/*
 * hw.machine, hw.machine_arch; @arm32: the system's name for 32-bit arm
 * (i386 and powerpc have one each)
 */
static inline const char *abi_bsd_machine(const char *arm32)
{
	if (!abi_user32(current_pt_regs()))
		return ABI_ARCH_NAME;
	return IS_ENABLED(CONFIG_X86_64) ? "i386" :
	       IS_ENABLED(CONFIG_PPC64) ? "powerpc" : arm32;
}

/* a size_t in the calling program's memory (sysctl's *oldlenp) */
static inline int abi_bsd_get_size(const void __user *u, size_t *v)
{
	u32 w;

	if (!abi_user32(current_pt_regs()))
		return get_user(*v, (const size_t __user *)u);
	if (get_user(w, (const u32 __user *)u))
		return -EFAULT;
	*v = w;
	return 0;
}

static inline int abi_bsd_put_size(void __user *u, size_t v)
{
	if (abi_user32(current_pt_regs()))
		return put_user((u32)v, (u32 __user *)u);
	return put_user(v, (size_t __user *)u);
}

/* the thread pointer: %fs base, or for i386 programs %gs */
long abi_bsd_set_tls(struct abi_ctx *ctx, unsigned long base);
long abi_bsd_get_tls(struct abi_ctx *ctx, unsigned long *base);
/* a struct timespec of the calling program's ABI */
int abi_bsd_get_timespec(struct abi_ctx *ctx, const void __user *u,
			 struct timespec64 *ts);
size_t abi_bsd_timespec_size(struct abi_ctx *ctx);
long abi_bsd_sig32_put(struct abi_ctx *ctx, u32 lframe,
		       const struct abi_bsd_regs32 *r, u64 lmask);

struct abi_bsd_wide32 {
	unsigned short	nr;
	unsigned char	args;		/* bit n: argument n is 64 bits */
	bool		ret;		/* returns 64 bits */
};

static inline const struct abi_bsd_ops *abi_bsd_ops(struct abi_ctx *ctx)
{
	return ctx->pers->data;
}

/* errno values common to all BSDs, indexed by Linux errno */
#define BSD_ERRNO_COMMON \
	[EDEADLK] = 11, [EAGAIN] = 35, [EINPROGRESS] = 36, [EALREADY] = 37, \
	[ENOTSOCK] = 38, [EDESTADDRREQ] = 39, [EMSGSIZE] = 40, \
	[EPROTOTYPE] = 41, [ENOPROTOOPT] = 42, [EPROTONOSUPPORT] = 43, \
	[ESOCKTNOSUPPORT] = 44, [EOPNOTSUPP] = 45, [EPFNOSUPPORT] = 46, \
	[EAFNOSUPPORT] = 47, [EADDRINUSE] = 48, [EADDRNOTAVAIL] = 49, \
	[ENETDOWN] = 50, [ENETUNREACH] = 51, [ENETRESET] = 52, \
	[ECONNABORTED] = 53, [ECONNRESET] = 54, [ENOBUFS] = 55, \
	[EISCONN] = 56, [ENOTCONN] = 57, [ESHUTDOWN] = 58, \
	[ETOOMANYREFS] = 59, [ETIMEDOUT] = 60, [ECONNREFUSED] = 61, \
	[ELOOP] = 62, [ENAMETOOLONG] = 63, [EHOSTDOWN] = 64, \
	[EHOSTUNREACH] = 65, [ENOTEMPTY] = 66, [EUSERS] = 68, \
	[EDQUOT] = 69, [ESTALE] = 70, [EREMOTE] = 71, [ENOLCK] = 77, \
	[ENOSYS] = 78

/* calling convention */
int abi_bsd_decode(struct abi_ctx *ctx);
int abi_bsd_decode32(struct abi_ctx *ctx);
void abi_bsd_set_result(struct abi_ctx *ctx, long ret);
void abi_bsd_fork_child(struct abi_ctx *parent, struct pt_regs *child);
/* Return a second value in %rdx, x1 on arm64 (pipe(), fork(), ...). */
static inline void abi_bsd_retval2(struct abi_ctx *ctx, unsigned long v)
{
#if defined(ABI_ARCH_ARM64)
	ctx->sv_x[1] = v;
	ctx->regs->regs[1] = v;
#elif defined(ABI_ARCH_MIPS)
	ctx->sv_x[3] = v;		/* v1 */
	ctx->regs->regs[3] = v;
#elif defined(ABI_ARCH_SPARC)
	ctx->sv_x[UREG_I1] = v;		/* %o1 */
	ctx->regs->u_regs[UREG_I1] = v;
#elif defined(ABI_ARCH_PPC)
	ctx->sv_x[4] = v;		/* r4 */
	ctx->regs->gpr[4] = v;
#elif defined(ABI_ARCH_RISCV)
	ctx->sv_x[ABI_RV_A0 + 1] = v;	/* a1 */
	ctx->regs->a1 = v;
#else
	ctx->sv_dx = v;
	ctx->regs->dx = v;
#endif
}

/* Argument @n (>= 6) of a call made from a C stub: it is on the stack. */
static inline unsigned long abi_bsd_stackarg(struct abi_ctx *ctx, int n)
{
	unsigned long v = 0;

	if (abi_user32(ctx->regs))	/* all of them were on the stack */
		return n < ABI_MAXARGS ? ctx->args[n] : 0;
#if defined(ABI_ARCH_ARM64) || defined(ABI_ARCH_MIPS) || defined(ABI_ARCH_RISCV)
	/* eight in registers, the rest from sp up */
	if (n < 8)
		return ctx->args[n];
	if (get_user(v, (unsigned long __user *)(abi_regs_sp(ctx->regs) +
						 8 * (n - 8))))
		v = 0;
#elif defined(ABI_ARCH_SPARC)
	/* six in registers, the rest in the caller's argument area */
	if (n < ABI_MAXARGS)
		return ctx->args[n];
	if (get_user(v, (unsigned long __user *)(abi_regs_sp(ctx->regs) +
						 176 + 8 * (n - 6))))
		v = 0;
#elif defined(ABI_ARCH_PPC)
	/* eight in registers, the rest in the caller's parameter area */
	if (n < 8)
		return ctx->args[n];
	if (get_user(v, (unsigned long __user *)(abi_regs_sp(ctx->regs) +
						 32 + 8 * n)))
		v = 0;
#else
	if (get_user(v, (unsigned long __user *)(ctx->regs->sp + 8 * (n - 5))))
		v = 0;
#endif
	return v;
}

/* signals */
#define BSD_NSIG	32
int abi_bsd_sig_to_linux(int sig);
int abi_bsd_sig_from_linux(int sig);
u64 abi_bsd_sigset_to_linux(const u32 *set);
void abi_bsd_sigset_from_linux(u64 lset, u32 *set);
int abi_bsd_wstatus(struct abi_ctx *ctx, int status);

/* flags */
unsigned int abi_flags_to_linux(const struct abi_flagmap *map, unsigned int f);
unsigned int abi_flags_from_linux(const struct abi_flagmap *map, unsigned int f);
#define BSD_O_ACCMODE	0x3

/* handlers with the same signature on all BSDs */
long bsd_sys_nosys(struct abi_ctx *ctx);
long bsd_sys_zero(struct abi_ctx *ctx);
long bsd_sys_exit(struct abi_ctx *ctx);
long bsd_sys_fork(struct abi_ctx *ctx);
long bsd_sys_vfork(struct abi_ctx *ctx);
long bsd_sys_obreak(struct abi_ctx *ctx);
long bsd_sys_open(struct abi_ctx *ctx);
long bsd_sys_lseek(struct abi_ctx *ctx);
long bsd_sys_nanosleep(struct abi_ctx *ctx);
long abi_bsd_statfs(int fd, unsigned long upath, void __user *g);
void __user *abi_bsd_ts_in(struct abi_ctx *ctx, unsigned long uts);
long abi_bsd_clock(struct abi_ctx *ctx, bool res, int id, unsigned long uts);
long abi_bsd_ppoll(struct abi_ctx *ctx, void __user *gset);
long bsd_sys_gettimeofday(struct abi_ctx *ctx);
long bsd_sys_settimeofday(struct abi_ctx *ctx);
long abi_bsd_clock_settime(struct abi_ctx *ctx, int id, unsigned long uts);
long bsd_sys_utimes(struct abi_ctx *ctx);
long bsd_sys_lutimes(struct abi_ctx *ctx);
long bsd_sys_futimes(struct abi_ctx *ctx);
long abi_bsd_pselect(struct abi_ctx *ctx, const u64 *lmask);

/*
 * sigtimedwait: what Linux's siginfo held (sig the BSD number, code
 * Linux's), for the personality's @put to write as its siginfo
 */
struct abi_bsd_si {
	int	sig, code, errno_, pid, status;
	u32	uid;
	u64	value;
};
typedef int (*abi_bsd_siput_t)(struct abi_ctx *ctx, void __user *u,
			       const struct abi_bsd_si *si);
long abi_bsd_sigtimedwait(struct abi_ctx *ctx, u64 lset, unsigned long uinfo,
			  unsigned long uts, abi_bsd_siput_t put);
/* @bsd: the codes for SI_USER, QUEUE, TIMER, MESGQ, ASYNCIO, TKILL, KERNEL */
int abi_bsd_si_code(int code, const int *bsd);
long abi_bsd_timer_create(struct abi_ctx *ctx, int id, unsigned long uevp,
			  unsigned long utimer);
long bsd_sys_timer_settime(struct abi_ctx *ctx);
long bsd_sys_timer_gettime(struct abi_ctx *ctx);
long bsd_sys_getrusage(struct abi_ctx *ctx);
long bsd_sys_select(struct abi_ctx *ctx);
long bsd_sys_getitimer(struct abi_ctx *ctx);
long bsd_sys_setitimer(struct abi_ctx *ctx);
unsigned long abi_bsd_wait4_rusage(struct abi_ctx *ctx);
int abi_bsd_wait4_rusage_post(struct abi_ctx *ctx);
void abi_bsd_fork_task(struct abi_ctx *parent, struct task_struct *child);
long abi_bsd_lseek(struct abi_ctx *ctx, unsigned long fd, s64 off,
		   unsigned int whence);
long bsd_sys_openat(struct abi_ctx *ctx);
long bsd_sys_access(struct abi_ctx *ctx);
long bsd_sys_faccessat(struct abi_ctx *ctx);
long bsd_sys_unlinkat(struct abi_ctx *ctx);
long bsd_sys_fchmodat(struct abi_ctx *ctx);
long bsd_sys_fchownat(struct abi_ctx *ctx);
long bsd_sys_linkat(struct abi_ctx *ctx);
long bsd_sys_utimensat(struct abi_ctx *ctx);
long bsd_sys_futimens(struct abi_ctx *ctx);
long bsd_sys_wait4(struct abi_ctx *ctx);
long bsd_sys_kill(struct abi_ctx *ctx);
long bsd_sys_pipe(struct abi_ctx *ctx);
long bsd_sys_pipe2(struct abi_ctx *ctx);
long bsd_sys_fcntl(struct abi_ctx *ctx);
long bsd_sys_ioctl(struct abi_ctx *ctx);
long bsd_sys_getcwd(struct abi_ctx *ctx);
long bsd_sys_getlogin(struct abi_ctx *ctx);
long bsd_sys_getdtablesize(struct abi_ctx *ctx);
long bsd_sys_madvise(struct abi_ctx *ctx);
long bsd_sys_mprotect(struct abi_ctx *ctx);
long bsd_sys_sigprocmask_set(struct abi_ctx *ctx);
long bsd_sys_sigaltstack(struct abi_ctx *ctx);
long bsd_sys_getrlimit(struct abi_ctx *ctx);
long bsd_sys_setrlimit(struct abi_ctx *ctx);

/* sockets (bsd/socket.c), same numbers on all three BSDs */
long bsd_sys_socket(struct abi_ctx *ctx);
long bsd_sys_socketpair(struct abi_ctx *ctx);
long bsd_sys_connect(struct abi_ctx *ctx);
long bsd_sys_bind(struct abi_ctx *ctx);
long bsd_sys_listen(struct abi_ctx *ctx);
long bsd_sys_accept(struct abi_ctx *ctx);
long bsd_sys_accept4(struct abi_ctx *ctx);
long bsd_sys_paccept(struct abi_ctx *ctx);
long bsd_sys_getsockname(struct abi_ctx *ctx);
long bsd_sys_getpeername(struct abi_ctx *ctx);
long bsd_sys_sendto(struct abi_ctx *ctx);
long bsd_sys_recvfrom(struct abi_ctx *ctx);
long bsd_sys_sendmsg(struct abi_ctx *ctx);
long bsd_sys_recvmsg(struct abi_ctx *ctx);
long bsd_sys_setsockopt(struct abi_ctx *ctx);
long bsd_sys_getsockopt(struct abi_ctx *ctx);
long bsd_sys_shutdown(struct abi_ctx *ctx);

/* socket() itself is added by each personality (NetBSD: __socket30) */
#define BSD_SOCKET_SYSENT(P)						\
	[P##socketpair] = ABI_EMUL("socketpair", 4, bsd_sys_socketpair), \
	[P##connect] = ABI_EMUL("connect", 3, bsd_sys_connect),		\
	[P##bind] = ABI_EMUL("bind", 3, bsd_sys_bind),			\
	[P##listen] = ABI_EMUL("listen", 2, bsd_sys_listen),		\
	[P##accept] = ABI_EMUL("accept", 3, bsd_sys_accept),		\
	[P##getsockname] = ABI_EMUL("getsockname", 3, bsd_sys_getsockname), \
	[P##getpeername] = ABI_EMUL("getpeername", 3, bsd_sys_getpeername), \
	[P##sendto] = ABI_EMUL("sendto", 6, bsd_sys_sendto),		\
	[P##recvfrom] = ABI_EMUL("recvfrom", 6, bsd_sys_recvfrom),	\
	[P##sendmsg] = ABI_EMUL("sendmsg", 3, bsd_sys_sendmsg),		\
	[P##recvmsg] = ABI_EMUL("recvmsg", 3, bsd_sys_recvmsg),		\
	[P##setsockopt] = ABI_EMUL("setsockopt", 5, bsd_sys_setsockopt), \
	[P##getsockopt] = ABI_EMUL("getsockopt", 5, bsd_sys_getsockopt), \
	[P##shutdown] = ABI_EMUL("shutdown", 2, bsd_sys_shutdown)

/*
 * Threads (bsd/thread.c)
 *
 * abi_bsd_clone_thread() starts a thread with a native clone(); the
 * new thread begins at @ip with @arg in %rdi (BSD_F_THREAD) or, if
 * @ip is 0, returns from the system call with 0 like a fork child.
 */
#define BSD_F_THREAD	(ABI_F_PERS << 1)
/* an i386 call whose 64-bit result goes in %eax:%edx */
#define BSD_F_RET64	(ABI_F_PERS << 2)
#define BSD_F_GS	(ABI_F_PERS << 3)	/* 32-bit thread: %gs in priv[5] */
#define BSD_F_RA	(ABI_F_PERS << 4)	/* mips thread: ra in priv[5] */
long abi_bsd_clone_thread(struct abi_ctx *ctx, unsigned long ip,
			  unsigned long arg, unsigned long sp,
			  unsigned long tls, unsigned long ptid,
			  unsigned long ctid, bool clear_ctid);

/* SO_NOSIGPIPE (bsd/socket.c) */
int bsd_nosigpipe_set(int fd, bool on);
bool bsd_nosigpipe(int fd);
long bsd_sys_write(struct abi_ctx *ctx);
long bsd_sys_writev(struct abi_ctx *ctx);

/* System V IPC (bsd/ipc.c) */
long bsd_sys_shmget(struct abi_ctx *ctx);
long bsd_sys_shmat(struct abi_ctx *ctx);
long bsd_sys_shmdt(struct abi_ctx *ctx);
long bsd_sys_shmctl(struct abi_ctx *ctx);
long bsd_sys_semget(struct abi_ctx *ctx);
long bsd_sys_semop(struct abi_ctx *ctx);
long bsd_sys_semctl(struct abi_ctx *ctx);
long bsd_sys_msgget(struct abi_ctx *ctx);
long bsd_sys_msgsnd(struct abi_ctx *ctx);
long bsd_sys_msgrcv(struct abi_ctx *ctx);
long bsd_sys_msgctl(struct abi_ctx *ctx);

/* atomic compare and swap on a user word; returns the old value */
int abi_cmpxchg_user(u32 __user *uaddr, u32 old, u32 new, u32 *cur);

/* futex helpers: the native call ends the handler */
long abi_futex_wait(struct abi_ctx *ctx, unsigned long uaddr, u32 val,
		    unsigned long utime, unsigned long tsize, bool bsd_time);
long abi_futex_wake(struct abi_ctx *ctx, unsigned long uaddr, int n);

/* lwp parking: token based, like NetBSD's _lwp_park/_lwp_unpark */
long abi_lwp_park(const struct timespec64 *ts, bool abs, int clock);
int abi_lwp_unpark(pid_t tid);

/* lwp exit registry for _lwp_wait */
void abi_lwp_exited(pid_t tid);
void abi_lwp_detach(pid_t tid);
long abi_lwp_wait(pid_t tid, pid_t *departed);

/* condition variables waiting in the kernel, keyed by user address */
/* process-shared objects: what an address is (bsd/thread.c) */
struct abi_skey {
	void	*obj;		/* inode if shared, else mm */
	u64	off;		/* offset in the file, else the address */
	bool	shared;
};
int abi_shared_key(unsigned long uaddr, struct abi_skey *key);

u32 abi_kcv_seq(unsigned long uaddr);
long abi_kcv_wait(unsigned long uaddr, u32 seq, const struct timespec64 *ts,
		  bool abs, int clock);
void abi_kcv_wake(unsigned long uaddr, bool all);

/* 4.4BSD mmap(): the flag bits that everybody still shares */
#define BSD_MAP_SHARED		0x0001
#define BSD_MAP_PRIVATE		0x0002
#define BSD_MAP_FIXED		0x0010
#define BSD_MAP_STACK		0x0400
#define BSD_MAP_ANON		0x1000
/*
 * Map memory on behalf of a BSD program.  @lflags are Linux MAP_*
 * flags, @align is a power of two or 0.
 */
long abi_bsd_mmap(unsigned long addr, unsigned long len, int prot,
		  unsigned long lflags, int fd, loff_t off,
		  unsigned long align);
long abi_bsd_sys_munmap(struct abi_ctx *ctx);

/* sysctl (see bsd/sysctl.c) */
#define ABI_SYSCTL_BUFSZ	256
#define ABI_SYSCTL_MAXNAME	24
typedef int (*abi_sysctl_fn)(const int *mib, unsigned int len, void *buf,
			     size_t want);
long abi_bsd_sysctl(struct abi_ctx *ctx, abi_sysctl_fn value);
int abi_sysctl_str(void *buf, const char *s);
int abi_sysctl_int(void *buf, int v);
int abi_sysctl_quad(void *buf, u64 v);
int abi_sysctl_random(void *buf, size_t want);

/* directory entry encoders */
size_t abi_bsd_emit_dirent_freebsd(void *buf, size_t room, const char *name,
				   int namlen, u64 ino, unsigned int type,
				   loff_t next);
size_t abi_bsd_emit_dirent_netbsd(void *buf, size_t room, const char *name,
				  int namlen, u64 ino, unsigned int type,
				  loff_t next);
size_t abi_bsd_emit_dirent_openbsd(void *buf, size_t room, const char *name,
				   int namlen, u64 ino, unsigned int type,
				   loff_t next);

/* BSD dev_t <-> Linux */
static inline u64 abi_bsd_mkdev(unsigned int major, unsigned int minor)
{
	return ((u64)(major & 0xffffff00) << 32) | ((major & 0xff) << 8) |
	       ((u64)(minor & 0xff00) << 24) | (minor & 0xffff00ff);
}


/* kqueue (bsd/kqueue.c) */
enum { KF_NONE, KF_READ, KF_WRITE, KF_VNODE, KF_PROC, KF_SIGNAL,
       KF_TIMER, KF_USER };

struct bsd_kq_abi {
	u8	size;		/* sizeof(struct kevent) */
	u8	wide;		/* NetBSD: u32 filter and flags, filters from 0 */
	u8	timer_bits;	/* FreeBSD: NOTE_SECONDS etc. are bits */
	u32	note_truncate;	/* OpenBSD: NOTE_TRUNCATE, else 0 */
	u8	size32;		/* the i386 struct kevent */
	u8	data_ptr;	/* FreeBSD 11: data is intptr_t */
	/* filter type, indexed by -filter (or filter + 1 if wide) */
	u8	filt[16];
};

long bsd_kq_create(unsigned int oflags);
long bsd_kq_kevent(struct abi_ctx *ctx, const struct bsd_kq_abi *abi);
void bsd_kq_fdclose(unsigned int lo, unsigned int hi);
int bsd_kq_init(void);
void bsd_kq_exit(void);
long bsd_sys_close(struct abi_ctx *ctx);
long bsd_sys_dup2(struct abi_ctx *ctx);

#endif /* _ABIEMU_BSD_H */
