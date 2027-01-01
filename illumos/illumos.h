/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ABI_ILLUMOS_H
#define _ABI_ILLUMOS_H

#include <abiemu/abiemu.h>
#include <linux/uaccess.h>
#include <linux/kref.h>
#include <linux/xarray.h>
#include <linux/wait.h>
#include <linux/mutex.h>
#include <abiemu/bsd.h>
#include "syscall_nr.h"

#ifndef ELFOSABI_SOLARIS
#define ELFOSABI_SOLARIS	6
#endif

#define ILLUMOS_AT_FDCWD	0xffd19553U

extern const struct abi_sysent illumos_sysent[];
extern const struct abi_sysent illumos_sysent32[];
extern const unsigned int illumos_nsysent32;

/* compat32.c: 32-bit programs */
int il32_patch(unsigned long start, unsigned long len);
int il32_patch_image(unsigned long base, unsigned long bias);
long il32_lwp_create(struct abi_ctx *ctx);
unsigned long il32_map_anon(unsigned long len);
struct sigcontext;
int illumos_fasttrap(struct sigcontext *sc);
long il32_sys_context(struct abi_ctx *ctx);
long il32_sys_waitsys(struct abi_ctx *ctx);
long il32_sys_sigaction(struct abi_ctx *ctx);
long il32_sys_sigaltstack(struct abi_ctx *ctx);
extern const unsigned int illumos_nsysent;

/* prctl.c: /proc ctl, stopping and tracing */
#define IL_PR_STOPPED	0x01
#define IL_PR_ISTOP	0x02
#define IL_PR_DSTOP	0x04
#define IL_PR_AGENT	0x80
#define IL_PR_FORK	0x00100000
#define IL_PR_RLC	0x00200000
#define IL_PR_KLC	0x00400000
#define IL_PR_ASYNC	0x00800000
#define IL_PR_BPTADJ	0x02000000	/* FLTBPT: pc back onto the int3 */
#define IL_PR_REQUESTED	1
#define IL_PR_SIGNALLED	2
#define IL_PR_FAULTED	6
#define IL_PR_SYSENTRY	3
#define IL_PR_SYSEXIT	4
#define IL_PRCSIG	0x01
#define IL_PRCFAULT	0x02
#define IL_PRSTEP	0x04
#define IL_PRSABORT	0x08
#define IL_PRSTOP	0x10

#define IL_NWP		4

struct ilthr {
	bool	stopped;		/* blocked in il_stop() */
	bool	dstop;			/* a directed stop is pending */
	bool	run;			/* PCRUN: leave the stop */
	bool	sethold;		/* apply hold when going on */
	s16	why, what;
	u32	hold[4];
	s16	cursig;			/* illumos number: the signal stopped
					   for, or one PCSSIG set; 0 cleared */
	s16	curflt;			/* the fault stopped for, 0 cleared */
	kernel_siginfo_t info;		/* of cursig */
	int	dropsig;		/* Linux number: cleared after it was
					   taken; its handler is skipped */
	s16	sysnr;			/* stopped at the entry of this call */
	s16	args_nr;		/* the arguments of this call, saved at */
	u64	args[6];		/* its entry: exec and vfork change them */
	bool	abort;			/* PRSABORT: it fails with EINTR */
	bool	step;			/* PRSTEP: we set the trap flag */
#ifdef ABI_ARCH_SPARC
	/* PRSTEP on sparc: the ta 1 put where it goes next, and what it
	 * replaced (prctl.c) */
	int	nstep;
	unsigned long stepva[3];
	u32	stepsv[3];
#endif
	/* watchpoints (watch.c): this thread's breakpoints, the last hit */
	struct perf_event *wbp[4];
	s16	wcode;			/* TRAP_[RWX]WATCH */
	bool	wafter;			/* trapped after the access */
	u64	wpc;			/* si_pc */
	/* at the entry of the current system call (the kernel's writes) */
	u64	wsval[IL_NWP];		/* the watched values */
	u32	wsgen;			/* of this watch setting */
	bool	wsok;
	unsigned long kbits;		/* pieces the kernel touched for it */
	bool	wself;			/* our own reads: not the program's */
#ifdef ABI_ARCH_SPARC
	/* watchpoints by page protection (pagewatch.c) */
	bool	wstep;			/* stepping an access with pages open */
	s16	wpend;			/* WA_TRAPAFTER: report after the step */
	u64	wpend_addr;
	bool	wsys;			/* pages opened for this system call */
	u32	whash[4];		/* the areas' contents at its entry */
#endif
};

/* PCWATCH areas, and the debug register pieces covering them */
#define IL_NWATCH	4
#define IL_NWPG		64		/* pages watched (sparc) */
struct ilwapt {
	u64	vaddr, size;
	int	flags;			/* WA_* */
};
struct ilwpiece {
	u64	addr;
	u8	len, type, wa;		/* bytes, HW_BREAKPOINT_*, area index */
	u64	val;			/* last value seen (reads vs writes) */
};

struct ilctl {
	struct kref		ref;
	struct rcu_head		rcu;
	pid_t			tgid;		/* in the initial pid namespace */
	u64			start;		/* the process's start time */
	spinlock_t		lock;
	wait_queue_head_t	wq;
	struct xarray		thr;		/* tid -> struct ilthr */
	u32			flags;		/* PR_FORK, PR_RLC, PR_KLC, PR_ASYNC */
	u32			sysentry[16], sysexit[16];
	u32			sigtrace[4], flttrace[4];
	int			nwriters;	/* ctl files open for writing */
	unsigned long		sigq;		/* bit sig-1: stop work queued */
	unsigned long		sigdlv;		/* ... and the signal taken first */
	unsigned long		sigign;		/* ... for a signal ignored */
	unsigned long		sigok;		/* stopped for, now to be taken */
	/* the agent LWP (PCAGENT), see ilctl_agent_create() */
	int			ag_state;	/* IL_AG_* */
	pid_t			ag_tid;		/* the agent, global tid */
	pid_t			ag_rep;		/* the LWP that clones it */
	struct pt_regs		ag_saved;	/* the cloner's own registers */
	struct pt_regs		ag_regs;	/* the agent's first ones */
	unsigned long		ag_fsbase;
	sigset_t		ag_mask;	/* the cloner's signal mask */
	/* watchpoints (watch.c); changed under wmutex, read under lock */
	struct mutex		wmutex;
	int			nwa, nwp;
	u32			wgen;		/* watch settings made */
	struct ilwapt		wa[IL_NWATCH];
	struct ilwpiece		wp[IL_NWP];
#ifdef ABI_ARCH_SPARC
	/* the pages the areas are on (pagewatch.c) */
	struct ilwpage {
		unsigned long	va;
		int		orig;		/* PROT_* of the mapping */
		int		take;		/* PROT_* taken away */
	}			wpg[IL_NWPG];
	int			nwpg;
	int			wopen;		/* users of the pages opened */
	u32			wapplied;	/* the wgen the pages are for */
	atomic_t		wnstep;		/* threads stepping (wstep) */
	struct mm_struct	*wmm;		/* (compared only) */
#endif
};

enum { IL_AG_NONE, IL_AG_CLONING, IL_AG_READY, IL_AG_FAILED };
#define IL_F_AGENT	(ABI_F_PERS << 5)	/* the clone() is the agent's */
#define IL_F_VFORK	(ABI_F_PERS << 6)	/* a traced vfork: vfwait */

struct ilctl *ilctl_find(struct task_struct *t);
struct ilctl *ilctl_get(struct task_struct *t);
void ilctl_put(struct ilctl *c);
void ilctl_exit(void);
struct ilthr *ilctl_thr(struct ilctl *c, struct task_struct *t, bool create);
int ilctl_syscall_entry(struct abi_ctx *ctx);
void ilctl_exec_exit(void);
void ilctl_syscall_exit(struct abi_ctx *ctx);
bool ilctl_inherits(void);
void ilctl_fork_task(struct task_struct *child);
void ilctl_fork_return(void);
void ilctl_vfwait(struct abi_ctx *ctx, long ret);
bool ilctl_lwp_args(struct ilctl *c, struct task_struct *t, int nr, u64 *a);
int ilctl_dstop(struct ilctl *c, struct task_struct *only);
int ilctl_wstop(struct ilctl *c, struct task_struct *only, long msec);
int ilctl_run(struct ilctl *c, struct task_struct *only, unsigned long flags);
int ilctl_step(struct ilctl *c, struct task_struct *t);
int ilctl_watch(struct ilctl *c, struct task_struct *t, u64 vaddr, u64 size,
		int flags);
void ilctl_watch_clear(struct ilctl *c);
void ilctl_watch_thread(void);
void ilctl_watch_syscall(struct ilctl *c, struct abi_ctx *ctx);
void ilctl_watch_entry(struct ilctl *c, struct ilthr *th);
#ifdef ABI_ARCH_SPARC
/* page protection watchpoints (pagewatch.c), and the software step
 * they use (prctl.c) */
enum { IL_WF_NONE, IL_WF_DROP, IL_WF_TRACE };
void ilctl_watch_sync(struct ilctl *c);
bool ilctl_watch_fault_probe(struct ilctl *c, int sig,
			     const kernel_siginfo_t *ki);
int ilctl_watch_fault(struct ilctl *c, struct ilthr *th, int sig,
		      const kernel_siginfo_t *info);
void il_step_plant(struct ilthr *th);
void il_step_remove(struct ilthr *th);
#else
static inline void ilctl_watch_sync(struct ilctl *c) { }
static inline bool ilctl_watch_fault_probe(struct ilctl *c, int sig,
					   const kernel_siginfo_t *ki)
{
	return false;
}
#endif
void ilctl_lwp_state(struct ilctl *c, struct task_struct *t, int *flags,
		     int *why, int *what, int *sysnr);
struct task_struct *ilctl_stopped_lwp(struct ilctl *c);
struct task_struct *ilctl_agent(struct ilctl *c);
int ilctl_agent_create(struct ilctl *c, const struct pt_regs *regs,
		       unsigned long fsbase);
long illumos_tramp_call(struct abi_ctx *ctx);
bool ilctl_agent_fork_child(struct abi_ctx *parent, struct pt_regs *child);
void ilctl_agent_fork_task(struct abi_ctx *parent, struct task_struct *child);
void ilctl_agent_fork_return(void);
void ilctl_agent_exit(void);
int ilctl_lwp_sig(struct ilctl *c, struct task_struct *t, kernel_siginfo_t *info);
int ilctl_lwp_fault_info(struct ilctl *c, struct task_struct *t,
			 kernel_siginfo_t *info, int *trapno, u64 *pc);
int ilctl_set_sig(struct ilctl *c, struct task_struct *t, int isig,
		  const kernel_siginfo_t *info);
int ilctl_unkill(struct ilctl *c, struct task_struct *t, int isig, bool lwp);
void ilctl_sig_check(void);
struct sighand_struct *illumos_sighand_lock(struct task_struct *t,
					    unsigned long *flags);
int ilctl_clear(struct ilctl *c, struct task_struct *t, bool sig);
bool ilctl_drop_delivery(int lsig);
int ilctl_sig_init(void);
void ilctl_sig_exit(void);
bool ilctl_is_stopped(struct ilctl *c, struct task_struct *t);
int ilctl_set_hold(struct ilctl *c, struct task_struct *t, const u32 *hold);
void ilctl_last_close(struct ilctl *c);

/* signals.c */
int illumos_sig_to_linux(int sig);
bool illumos_sig_inert(int sig);
int illumos_sig_from_linux(int sig);
#define ILLUMOS_SIGACT_SIZE	(73 * 32)
size_t illumos_fill_sigact(struct task_struct *t, void *buf);
void illumos_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg);
void illumos_sparc_auxv_fix(struct abi_auxv *av, bool is32);
u64 illumos_sigset_to_linux(const u32 *set);
void illumos_sigset_from_linux(u64 lset, u32 *set);
void illumos_siginfo_fill(const kernel_siginfo_t *info, int lsig, void *out);
void illumos_siginfo_fill_fault(const kernel_siginfo_t *info, int lsig,
				void *out, int trapno, u64 pc);
bool illumos_is_fasttrap(unsigned long ip);
long il_mmapobj(struct abi_ctx *ctx);
/* socket.c */
size_t il_sock_fdinfo(struct file *f, void *out, size_t room);
long il_so_socket(struct abi_ctx *ctx);
long il32_so_sendmsg(struct abi_ctx *ctx);
long il32_so_recvmsg(struct abi_ctx *ctx);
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
bool illumos_as_prw(unsigned int fd, void __user *buf, size_t n, u64 off,
		    bool write, long *ret);
void illumos_proc_exit(void);
bool illumos_is_proc_dev(dev_t dev);
/* priv.c */
long il_privsys(struct abi_ctx *ctx);
long il_ucredsys(struct abi_ctx *ctx);
unsigned int il_oflags_from_linux(unsigned int f);
#define ILLUMOS_PRPRIV_SIZE	(12 + 16 * 3 + 12)
size_t illumos_fill_prpriv(struct task_struct *t, void *buf);
long il_zone(struct abi_ctx *ctx);
/* door.c */
/* task_work_add(): sparc64 kernels do not export it, the core finds it */
#ifdef ABI_ARCH_SPARC
#define il_task_work_add	abi_task_work_add
#else
#define il_task_work_add	task_work_add
#endif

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
long il_lwp_sema_trywait(struct abi_ctx *ctx);
long il_lwp_sema_post(struct abi_ctx *ctx);
long il_lwp_sema_timedwait(struct abi_ctx *ctx);
long il_lwp_rwlock_sys(struct abi_ctx *ctx);
int il_get_ts(unsigned long uaddr, struct __kernel_timespec *k);
long il_port(struct abi_ctx *ctx);
bool illumos_file_is_port(const struct file *f);

/* timers that notify an event port (timer.c), as its port sees them */
struct ilport_tq {
	struct list_head	timers, fired;
	wait_queue_head_t	*wq;
};
struct ilport_tq *ilport_tq_get(int fd, struct file **fp);
void iltimer_port_init(struct ilport_tq *q, wait_queue_head_t *wq);
void iltimer_port_close(struct ilport_tq *q);
bool iltimer_next(struct ilport_tq *q, int *events, u64 *object, u64 *user);
unsigned int iltimer_count(struct ilport_tq *q);

/* ids below are port timers', above Linux's; also _SC_TIMER_MAX */
#define IL_TIMER_MAX	256
/* the value of a timer made without a sigevent: its own id, put in when
 * the signal is delivered (Linux tells it then) */
#define IL_TIMER_SELF	0x6162695f74696d65ULL
#define IL_TIMER_SELF32	0x7449696d

int illumos_clockid(unsigned int id);
long il_timer(struct abi_ctx *ctx);
long il_setitimer(struct abi_ctx *ctx);
long il_getitimer(struct abi_ctx *ctx);
long il_clock_getres(struct abi_ctx *ctx);
long il_clock_settime(struct abi_ctx *ctx);
long il_signotify(struct abi_ctx *ctx);
long il_kaio(struct abi_ctx *ctx);
void illumos_timer_exit(void);

int illumos_get_sigval(unsigned long u, int *signo, int *code, u64 *value);
long illumos_queue_signal(struct abi_ctx *ctx, int pid, int signo, int code,
			  int spid, u32 suid, u64 value);
long illumos_sys_sigqueue(struct abi_ctx *ctx);
long illumos_sys_sigtimedwait(struct abi_ctx *ctx);
long illumos_sys_upanic(struct abi_ctx *ctx);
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
long illumos_sys_sigresend(struct abi_ctx *ctx);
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
	abi_bsd_retval2(ctx, v);
}

/*
 * 32-bit programs.  i386 aligns 64-bit members of structures on 4
 * bytes (illumos' kernel packs its 32-bit forms to match), sparc on 8.
 * A 64-bit argument comes in two words, low word first on i386, high
 * word first on sparc; a 64-bit result goes back the same way, in
 * %eax:%edx or %o0:%o1.
 */
#ifdef CONFIG_X86_64
#define IL_PACK32	__packed
#else
#define IL_PACK32
#endif

const char *illumos_machine(void);

static inline u64 il32_arg64(struct abi_ctx *ctx, int i)
{
#ifdef ABI_ARCH_SPARC
	return (u64)ctx->args[i] << 32 | (u32)ctx->args[i + 1];
#else
	return (u64)ctx->args[i + 1] << 32 | (u32)ctx->args[i];
#endif
}

static inline long il32_ret64(struct abi_ctx *ctx, u64 v)
{
#ifdef ABI_ARCH_SPARC
	illumos_retval2(ctx, (u32)v);
	return (u32)(v >> 32);
#else
	illumos_retval2(ctx, v >> 32);
	return (u32)v;
#endif
}

#ifdef ABI_ARCH_SPARC		/* sparc.c */
struct linux_binprm;
int illumos_decode(struct abi_ctx *ctx);
void illumos_set_result(struct abi_ctx *ctx, long ret);
void illumos_fork_child(struct abi_ctx *parent, struct pt_regs *child);
int illumos_probe_elf(struct linux_binprm *bprm, const struct elfhdr *eh);
void illumos_exec_setup(struct pt_regs *regs);
int illumos_sparc_trap(struct pt_regs *regs, unsigned int lvl);
#endif

#endif
