/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ABI_PLAN9_H
#define _ABI_PLAN9_H

#include <abiemu/abiemu.h>
#include <linux/uaccess.h>
#include "syscall_nr.h"

#define P9_ERRMAX	128

/*
 * a Linux call by name, or for a 386 program the i386 call numbered n32
 * (on arm64 the core finds an arm program's arm EABI call by name)
 */
#ifdef ABI_ARCH_X86_64
#define P9_NR(name, n32) \
	(abi_user32(ctx->regs) ? ABI_NR_I386 + (n32) : __NR_##name)
#else
#define P9_NR(name, n32)	__NR_##name
#endif
/*
 * A kernel system call entry point called directly (p9_ksym()), with
 * its arguments in a pt_regs as the system call path gives them.
 */
#ifdef ABI_ARCH_ARM64
#define P9_KSYS(name)	"__arm64_sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->regs[0] = a0; r->regs[1] = a1; r->regs[2] = a2;
	r->regs[3] = a3; r->regs[4] = a4;
}
#elif defined(ABI_ARCH_PPC)
/*
 * ppc64: with COMPAT (as here) no syscall wrappers, sys_*() take their
 * arguments as such; the pt_regs only carries them to p9_ksys_call()
 */
#ifdef CONFIG_ARCH_HAS_SYSCALL_WRAPPER
#error "abi_plan9 on ppc64 expects sys_*() without wrappers (COMPAT)"
#endif
#define P9_KSYS(name)	"sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->gpr[3] = a0; r->gpr[4] = a1; r->gpr[5] = a2;
	r->gpr[6] = a3; r->gpr[7] = a4;
}
#elif defined(ABI_ARCH_RISCV)
#define P9_KSYS(name)	"__riscv_sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->orig_a0 = r->a0 = a0; r->a1 = a1; r->a2 = a2;
	r->a3 = a3; r->a4 = a4;
}
#elif defined(ABI_ARCH_M68K)
/*
 * no syscall wrappers on m68k either; p9_ksym() finds the sys_*() in
 * the kernel's sys_call_table (no kprobes, so no kallsyms here)
 */
#define P9_KSYS(name)	"sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->d1 = a0; r->d2 = a1; r->d3 = a2; r->d4 = a3; r->d5 = a4;
}
#elif defined(ABI_ARCH_MIPS)
/* no syscall wrappers on mips: sys_*() take their arguments as such */
#define P9_KSYS(name)	"sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->regs[4] = a0; r->regs[5] = a1; r->regs[6] = a2;
	r->regs[7] = a3; r->regs[8] = a4;
}
#else
#define P9_KSYS(name)	"__x64_sys_" name
static inline void p9_ksys_args(struct pt_regs *r, unsigned long a0,
				unsigned long a1, unsigned long a2,
				unsigned long a3, unsigned long a4)
{
	r->di = a0; r->si = a1; r->dx = a2; r->r10 = a3; r->r8 = a4;
}
#endif

/* call such an entry point (from p9_ksym()) with the arguments in @r */
static inline long p9_ksys_call(void *fn, const struct pt_regs *r)
{
#ifdef ABI_ARCH_MIPS
	return ((long (*)(unsigned long, unsigned long, unsigned long,
			  unsigned long, unsigned long))fn)
		(r->regs[4], r->regs[5], r->regs[6], r->regs[7], r->regs[8]);
#elif defined(ABI_ARCH_PPC)
	return ((long (*)(unsigned long, unsigned long, unsigned long,
			  unsigned long, unsigned long))fn)
		(r->gpr[3], r->gpr[4], r->gpr[5], r->gpr[6], r->gpr[7]);
#elif defined(ABI_ARCH_M68K)
	return ((long (*)(unsigned long, unsigned long, unsigned long,
			  unsigned long, unsigned long))fn)
		(r->d1, r->d2, r->d3, r->d4, r->d5);
#else
	return ((long (*)(const struct pt_regs *))fn)(r);
#endif
}

#define P9_USTKSIZE	(16UL << 20)	/* the stack of a process */
#define P9_HDRSZ	40		/* with HDR_MAGIC: + a 64-bit entry */
#ifdef ABI_ARCH_ARM64
/*
 * arm64 binaries (7l): text at 64 KB, data on the next 64 KB.  The Tos
 * page cannot go below the text as for amd64; it goes at 64 GB, far
 * above the heap and below the stack and mappings even with 39-bit
 * addresses.
 */
#define P9_MAGIC	0x8c47		/* R_MAGIC: arm64, with HDR_MAGIC */
#define P9_UTZERO	0x10000UL
#define P9_DATARND	0x10000UL
#define P9_TOS_PAGE	((64UL << 30) - PAGE_SIZE)
#elif defined(ABI_ARCH_PPC)
/*
 * power64 binaries (9l): text at 4 KB + the 40 byte header, data on the
 * next 4 KB, as for 386 (the kernel has 4 KB pages).  The Tos page at
 * 64 GB as on arm64.
 */
#define P9_MAGIC	0x8b6b		/* T_MAGIC: power64, with HDR_MAGIC */
#define P9_UTZERO	0x1000UL
#define P9_DATARND	0x1000UL
#define P9_TOS_PAGE	((64UL << 30) - PAGE_SIZE)
#elif defined(ABI_ARCH_RISCV)
/*
 * riscv64 binaries (jl, of APExp; 9front has none): as arm64's, with the
 * next free magic number.  64 GB is in reach of Sv39 too.
 */
#define P9_MAGIC	0x8e17		/* _MAGIC(HDR_MAGIC, 30) */
#define P9_UTZERO	0x10000UL
#define P9_DATARND	0x10000UL
#define P9_TOS_PAGE	((64UL << 30) - PAGE_SIZE)
#elif defined(ABI_ARCH_MIPS) || defined(ABI_ARCH_M68K)
/*
 * no 64-bit Plan 9 programs on mips: 9front has no mips64 compiler;
 * and a 32-bit kernel on m68k
 */
#define P9_NO64		1
#define P9_MAGIC	0
#define P9_UTZERO	0UL
#define P9_DATARND	PAGE_SIZE
#define P9_TOS_PAGE	0UL
#else
#define P9_MAGIC	0x8a97		/* S_MAGIC: amd64, with HDR_MAGIC */
#define P9_UTZERO	0x200000UL
#define P9_DATARND	0x200000UL
#define P9_TOS_PAGE	(P9_UTZERO - PAGE_SIZE)
#endif

/* the Tos ("top of stack") page, shared between kernel and user */
#define P9_TOS_SIZE	72
#define P9_TOS		(P9_TOS_PAGE + PAGE_SIZE - P9_TOS_SIZE)
#define P9_TOS_PID	64		/* offsetof(Tos, pid) */

/*
 * 386 binaries (8l): text at 4096 + the 32 byte header, data on the next
 * page, the entry point a 32-bit word.  They run as 32-bit (compat)
 * processes; their Tos, with 4 byte pointers, is on a page of its own.
 * arm binaries (5l) on arm64 are laid out the same way, run as AArch32
 * tasks and have the same Tos: below, "386" stands for both.
 * Little-endian mips (spim, 0l) programs run as o32 tasks on a mips64
 * kernel: text at 16 KB, data rounded to 16 KB, the Tos page at the
 * top of the 2 GB a 32-bit task has.
 * 32-bit power programs (ql) run as 32-bit tasks on a ppc64 kernel:
 * text at 1 MB + the header, data rounded to 1 MB (ql's -H2 defaults).
 */
#define P9_I_MAGIC	0x01eb		/* 386 */
#define P9_E_MAGIC	0x0647		/* arm */
#define P9_P_MAGIC	0x0907		/* spim: mips little-endian */
#define P9_V_MAGIC	0x0407		/* mips: big-endian */
#define P9_Q_MAGIC	0x06eb		/* power (32-bit) */
#define P9_A_MAGIC	0x0107		/* 68020 */
#ifdef ABI_ARCH_MIPS
#define P9_UTZERO386	0x4000UL
#define P9_DATARND386	0x4000UL
#define P9_TOS386_PAGE	((0x7fff8000UL & PAGE_MASK) - PAGE_SIZE)
#elif defined(ABI_ARCH_PPC)
#define P9_UTZERO386	0x100000UL
#define P9_DATARND386	0x100000UL
#define P9_TOS386_PAGE	0xeffff000UL
#elif defined(ABI_ARCH_M68K)
/*
 * 68020 programs (2l) on a 32-bit m68k kernel: text at 8 KB + the
 * header, data rounded to 8 KB (2l's -H2 defaults), the Tos page under
 * 0xf0000000, where the kernel's TASK_SIZE ends
 */
#define P9_UTZERO386	0x2000UL
#define P9_DATARND386	0x2000UL
#define P9_TOS386_PAGE	0xeffff000UL
#else
#define P9_UTZERO386	0x1000UL
#define P9_DATARND386	PAGE_SIZE
#define P9_TOS386_PAGE	0xeffff000UL
#endif
#define P9_HDRSZ386	32
#define P9_TOS386_SIZE	56
#define P9_TOS386	(P9_TOS386_PAGE + PAGE_SIZE - P9_TOS386_SIZE)
#define P9_TOS386_PID	48

/*
 * a call's result: in RARG (AX, R0, R3; on riscv R8, which is s0, and not
 * Linux's a0), but in R1 on mips, sign-extended
 * as an o32 task's registers must be; on power as it is, -1 included
 * (not Linux's positive errno with CR0.SO)
 */
static inline void p9_set_ret(struct pt_regs *regs, unsigned long v)
{
#ifdef ABI_ARCH_MIPS
	regs->regs[1] = (long)(s32)v;
#elif defined(ABI_ARCH_PPC)
	regs->gpr[3] = abi_user32(regs) ? (long)(s32)v : v;
	regs->ccr &= ~ABI_PPC_SO;
#elif defined(ABI_ARCH_RISCV)
	regs->s0 = v;
#else
	abi_regs_set_ret(regs, v);
#endif
}

/*
 * A vlong argument (pread's and pwrite's offset, seek's): in one slot of
 * ctx->args on a 64-bit kernel; on a 32-bit one (m68k) the high half is
 * in ctx->args_hi.
 */
static inline s64 p9_arg64(struct abi_ctx *ctx, int i)
{
#ifdef CONFIG_64BIT
	return ctx->args[i];
#else
	return (s64)((u64)ctx->args_hi[i] << 32 | (u32)ctx->args[i]);
#endif
}

/* the Tos and its pid of the current program, by model */
static inline unsigned long p9_tos(struct pt_regs *regs)
{
	return abi_user32(regs) ? P9_TOS386 : P9_TOS;
}

static inline unsigned long p9_tos_pid(struct pt_regs *regs)
{
	return abi_user32(regs) ? P9_TOS386 + P9_TOS386_PID : P9_TOS + P9_TOS_PID;
}

/* open modes */
#define P9_OREAD	0
#define P9_OWRITE	1
#define P9_ORDWR	2
#define P9_OEXEC	3
#define P9_OTRUNC	0x10
#define P9_OCEXEC	0x20
#define P9_ORCLOSE	0x40
#define P9_OEXCL	0x1000

#define P9_DMDIR	0x80000000U
#define P9_DMAPPEND	0x40000000U
#define P9_DMEXCL	0x20000000U

/* ctx->flags: the error string has already been set */
#define P9_F_ERRSET	ABI_F_PERS

struct p9_task {
	char		errstr[P9_ERRMAX];
	bool		notified;	/* in a note handler, until noted() */
	unsigned long	note_ureg;	/* Plan 9 Ureg of the innermost note */
	unsigned int	notify_idx;	/* notify(): signals done so far */
	unsigned long	notify_fn;
	unsigned int	mlock;		/* P9_MLOCK_*: "noswap" to carry out */
	long		mlock_ret;	/* result of the write that asked */
};

/* p9_task.mlock */
#define P9_MLOCK_ASKED	1	/* lock memory before the next call */
#define P9_MLOCK_REPORT	2	/* lock memory; the result is mlock_ret */

extern const struct abi_sysent plan9_sysent[];
extern const unsigned int plan9_nsysent;

struct p9_task *p9_task(void);
long p9_error(struct abi_ctx *ctx, const char *msg);
const char *p9_errno_str(long err, char *buf);
void p9_exitmsg_put(const char *msg);

/* proc.c: the "private" and "noswap" ctl messages */
bool p9_mlock_prologue(struct abi_ctx *ctx);
long p9_mlock_write_post(struct abi_ctx *ctx, long ret);
void p9_mlock_fork(struct task_struct *child);

/* errstr.c */
bool p9_errsave_take(char *buf, size_t n);
bool p9_errsave_pending(void);
void p9_errsave_set(const char *s);
void p9_errsave_init(void);
void p9_errsave_exit(void);
bool p9_exitmsg_take(pid_t pid, char *buf);
void p9_exitmsg_forget(pid_t pid);
/* the Plan 9 amd64 Ureg */
#ifdef ABI_ARCH_ARM64
/* /arm64/include/ureg.h */
struct p9_ureg {
	u64	r[31];			/* r30 is the link register */
	u64	sp, pc, psr, type;
};
#define P9_PSR_USER	0xf0000000UL	/* NZCV: what a Ureg may change */
#elif defined(ABI_ARCH_PPC)
/* /power64/include/ureg.h */
struct p9_ureg {
	u64	cause, msr, pc, unused, lr;
	u32	pad, cr;
	u64	xer, ctr;
	u64	r[32];
};
#define P9_UREG_SP(u)	((u)->r[1])
#elif defined(ABI_ARCH_RISCV)
/* APExp's /riscv64/include/ureg.h: r[0] is the pc, r[2] the sp */
struct p9_ureg {
	u64	r[32];
	u64	status, cause, tval;
};
#define P9_UREG_SP(u)	((u)->r[2])
#elif defined(ABI_ARCH_MIPS)
/*
 * /spim/include/ureg.h: status, pc, sp, cause, badvaddr, tlbvirt, hi,
 * lo, r31, r30, then r28 down to r1, as 32-bit words
 */
struct p9_ureg {
	u32	status, pc, sp, cause, badvaddr, tlbvirt, hi, lo, r31, r30;
	u32	r[28];			/* r28 first, r1 last */
};
#define P9_UREG_R(u, n)	((u)->r[28 - (n)])	/* for n in 1..28 */
#elif defined(ABI_ARCH_M68K)
/*
 * /68020/include/ureg.h: r0-r7, a0-a6, sp, usp, magic, then the
 * exception frame (sr, pc, vo) and the 68040's 23 bytes, 16-bit aligned
 */
struct p9_ureg {
	u32	r[8], a[7], sp, usp, magic;
	u16	sr;
	u32	pc;
	u16	vo;
	u8	microstate[23], pad;
} __packed;
#define P9_UREG_SP(u)	((u)->usp)
#else
struct p9_ureg {
	u64	ax, bx, cx, dx, si, di, bp, r8, r9, r10, r11, r12, r13, r14, r15;
	u16	ds, es, fs, gs;
	u64	type, error, pc, cs, flags, sp, ss;
};
#endif

/* debug.c: /proc for debuggers */
enum { P9DBG_MEM, P9DBG_REGS, P9DBG_KREGS, P9DBG_FPREGS, P9DBG_TEXT };
int p9_dbg_ctl(struct pid *pid, const char *msg);
void p9_dbg_exec(void);
int p9_dbg_trap(struct abi_ctx *ctx, unsigned long handler,
		unsigned long lframe, long *ret);
int p9_dbg_note(struct task_struct *t, char *buf, size_t n);
int p9_dbg_may_access(struct task_struct *t);
struct file *p9_dbg_exe(struct task_struct *t);
int p9_dbg_segment(struct task_struct *t, char *buf, size_t n);
ssize_t p9_dbg_rw(struct task_struct *t, int kind, char __user *ubuf,
		  size_t n, loff_t *pos, bool write);
void p9_dbg_exit(void);

/* note.c: notes with no signal of their own travel as P9_SIGNOTE */
#define P9_SIGNOTE	(SIGRTMIN + 8)
int p9_note_post(struct task_struct *t, const char *msg);
void p9_note_exit(void);
void p9_note_last(pid_t pid, char *buf);
const char *p9_note_name(int lsig, char *buf, unsigned long addr,
			 unsigned long pc);

/* dir.c */
long p9_sys_stat(struct abi_ctx *ctx);
bool p9_fd_name(const char __user *uname, unsigned int *fd);
bool p9_fdctl_name(const char __user *uname, unsigned int *fd);
bool p9_is_fd_dir(const struct path *path);
int p9_fd_print(struct file *f, unsigned int fd, char *path, char *buf,
		size_t n);
long p9_sys_fstat(struct abi_ctx *ctx);
long p9_sys_wstat(struct abi_ctx *ctx);
long p9_sys_fwstat(struct abi_ctx *ctx);
long p9_dirread(struct abi_ctx *ctx, struct file *file, void __user *buf,
		size_t n);

/* note.c */
long p9_sys_notify(struct abi_ctx *ctx);
long p9_sys_noted(struct abi_ctx *ctx);
int p9_sig_deliver(struct abi_ctx *ctx, int lsig, unsigned long handler,
		   unsigned long lframe);

/* mem.c */
long p9_sys_segattach(struct abi_ctx *ctx);
long p9_sys_segdetach(struct abi_ctx *ctx);
long p9_sys_segfree(struct abi_ctx *ctx);
void p9_mem_fork_wait(void);
int p9_mem_share(void);
long p9_mem_brk(unsigned long addr);
bool p9_mem_shared(void);
void p9_mem_fork_task(struct task_struct *child);
void p9_mem_fork_return(void);

/* env.c */
int p9_env_init(void);
void p9_env_exit(void);
void *p9_env_prepare(bool clear);
void p9_env_drop(void *grp);
int p9_env_switch(void *grp);
void p9_env_fork(struct task_struct *child, void *grp);
void p9_env_exec(void);

/* srv.c */
int p9_srv_init(void);
void p9_srv_exit(void);

/* mux.c */
int p9_socketpair(struct file **a, struct file **b);
int p9_mux_session(int fd, u32 afid);
int p9_mux_auth(int fd, const char *uname, const char *aname, char *err,
		size_t errlen);
u32 p9_mux_afid(int fd);

char p9_devchar(const struct path *path);
const char *p9_pipe_name(const struct path *path, long *len);

/* union.c */
int p9_union_prepare(const char __user *unew, const char __user *uold,
		     bool before, bool create);
bool p9_union_mounted(const char __user *uold);
int p9_union_init(void);
void *p9_ksym(const char *name);
void *p9_ksym_data(const char *name);
rwlock_t *p9_tasklist(void);
int p9_setpgid_call(pid_t pid, pid_t pgid);
bool p9_proc_wait_fd(unsigned int fd);
void p9_rfork_child(struct abi_ctx *parent, struct task_struct *child);
void p9_rgroup_exit(void);
bool p9_union_any(void);
char *p9_union_name(const struct path *p, char *name, char *buf, size_t n);
void p9_union_exit(void);
/* dev.c */
long p9_devpath(struct abi_ctx *ctx, int i);
bool p9_dev_masked(const char *dev);
void p9_devmask_fork(struct task_struct *child);
void p9_devmask_exit(void);
int p9_drivers_read(char *buf, size_t n);
int p9_drivers_write(char *msg);
int p9_shr_init(void);
void p9_shr_exit(void);
struct vfsmount *p9_union_kern(const struct path *m, const bool *create, int n);
int p9_jump_link(const struct path *p);
int p9_union_layers(const char *mp, char **names, char *kind, int max);

/* proc.c */
int p9_proc_init(void);
void p9_proc_exit(void);

/* devcons.c */
#define P9_USERMAX	64
const char *p9_user(char *buf);	/* buf: P9_USERMAX bytes */
const char *p9_task_user(struct task_struct *t, char *buf);
void p9_user_fork(struct task_struct *child);
long p9_srv_open(const char __user *upath, bool cexec);

/* devcons.c */
int p9_devcons_init(void);
void p9_devcons_exit(void);

/* sys.c */
long p9_sys_exits(struct abi_ctx *ctx);

static inline char *p9_strdup_user(unsigned long uptr, size_t max)
{
	return strndup_user((const char __user *)uptr, max);
}

#endif
