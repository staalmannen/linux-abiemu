// SPDX-License-Identifier: GPL-2.0
/*
 * abi_netbsd - LWPs for libpthread
 *
 *	_lwp_create	clone a thread starting at the ucontext's pc/sp/tls
 *	_lwp_exit	record the exit for _lwp_wait, end the thread
 *	_lwp_wait	wait for an LWP of the process to exit
 *	_lwp_park	sleep until unparked (token semantics)
 *	_lwp_unpark(_all)
 *	_lwp_ctl	a per-thread lwpctl block (current CPU)
 *	getcontext	enough for _lwp_makecontext()
 *	__futex		the Linux interface, which NetBSD copied
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/mman.h>
#include <linux/futex.h>
#include <linux/time.h>
#include <asm/unistd.h>
#include <linux/xarray.h>
#include <linux/wait.h>
#include <linux/timekeeping.h>

#include "netbsd.h"

/* struct __ucontext, see signal.c */
#define UC_FLAGS	0
#define UC_SIGMASK	16
#ifdef ABI_ARCH_ARM64
#define UC_GREGS	64		/* the mcontext is 16 byte aligned */
#define NR_GREGS	35		/* x0-x30, sp, pc, spsr, tpidr */
#define UC_SIZE		944
enum { X0 = 0, X30 = 30, XSP, XPC, XSPSR, XTPIDR };
#elif defined(ABI_ARCH_SPARC)
#define UC_GREGS	64		/* the mcontext is 16 byte aligned */
#define NR_GREGS	21		/* ccr pc npc y g1-g7 o0-o7 asi fprs */
#define UC_SIZE		736
enum { S_PC = 1, S_G7 = 10, S_O0 = 11, S_O6 = 17, S_O7 = 18 };
#elif defined(ABI_ARCH_RISCV)
#define UC_GREGS	56
#define NR_GREGS	32		/* x1-x31, pc */
#define UC_SIZE		(UC_GREGS + (32 + 33 + 7) * 8)
enum { R_RA = 0, R_SP = 1, R_TP = 3, R_A0 = 9, R_PC = 31 };
#else
#define UC_GREGS	56
#define NR_GREGS	26
#define UC_TLSBASE	(UC_GREGS + NR_GREGS * 8)
#define UC_SIZE		(UC_TLSBASE + 8 + 512)
enum { RDI = 0, RSI, RDX, RCX, R8, R9, R10, R11, R12, R13, R14, R15, RBP,
       RBX, RAX, GS, FS, ES, DS, TRAPNO, ERR, RIP, CS, RFLAGS, RSP, SS };
#endif

#define NETBSD_UC_SIGMASK	0x01
#define NETBSD_UC_STACK		0x02
#define NETBSD_UC_CPU		0x04
#define NETBSD_UC_TLSBASE	0x00080000
#define LWP_DETACHED		0x00000040

static long lwp_create_post(struct abi_ctx *ctx, long ret)
{
	if (abi_is_error(ret))
		return ret;
	if (ctx->args[1] & LWP_DETACHED)
		abi_lwp_detach(ret);
	return 0;			/* the id went to *new_lwp */
}

/* _lwp_create(const ucontext_t *uc, u_long flags, lwpid_t *new_lwp) */
long netbsd_sys_lwp_create(struct abi_ctx *ctx)
{
	u64 gregs[NR_GREGS], tls __maybe_unused = 0;
	u32 flags;
	u8 __user *uc = (u8 __user *)ctx->args[0];

#ifdef ABI_ARCH_ARM64
	if (abi_user32(ctx->regs)) {
		/*
		 * 32-bit arm ucontext: r0-r15 and cpsr at 40, the TLS base
		 * at 384 (after the VFP registers); the thread starts at
		 * pc (Thumb if bit 0) with r0 its argument.
		 */
		u32 g[ABI_ARM_NREG], tls32 = 0;

		if (get_user(flags, (u32 __user *)uc) ||
		    copy_from_user(g, uc + 40, sizeof(g)))
			return -EFAULT;
		if ((flags & NETBSD_UC_TLSBASE) &&
		    get_user(tls32, (u32 __user *)(uc + 384)))
			return -EFAULT;
		ctx->post = lwp_create_post;
		return abi_bsd_clone_thread(ctx, g[15], g[0], g[13], tls32,
					    ctx->args[2], 0, false);
	}
#endif
#ifdef ABI_ARCH_MIPS
	if (abi_user32(ctx->regs)) {
		/*
		 * N32 ucontext: r0-r31, mdlo, mdhi, cause, epc, sr as 64-bit
		 * words at 40, the TLS base after 33 FP words; libc sets t9
		 * to the start too, and ra to _lwp_exit.
		 */
		u64 g[37], tls64 = 0;

		if (get_user(flags, (u32 __user *)uc) ||
		    copy_from_user(g, uc + 40, sizeof(g)))
			return -EFAULT;
		if ((flags & NETBSD_UC_TLSBASE) &&
		    get_user(tls64, (u64 __user *)(uc + 40 + 70 * 8)))
			return -EFAULT;
		ctx->flags |= BSD_F_RA;
		ctx->priv[5] = (u32)g[31];
		ctx->post = lwp_create_post;
		return abi_bsd_clone_thread(ctx, (u32)g[35], (u32)g[4],
					    (u32)g[29], (u32)tls64,
					    ctx->args[2], 0, false);
	}
#endif
#ifdef ABI_ARCH_PPC
	if (abi_user32(ctx->regs)) {
		/*
		 * powerpc ucontext: r0-r31, cr, lr, pc, ... at 48;
		 * _lwp_makecontext() sets pc, r3 the argument, r1 the stack,
		 * lr _lwp_exit and r2 the TLS base.
		 */
		u32 g[35];

		if (copy_from_user(g, uc + 48, sizeof(g)))
			return -EFAULT;
		ctx->flags |= BSD_F_RA;
		ctx->priv[5] = g[33];
		ctx->post = lwp_create_post;
		return abi_bsd_clone_thread(ctx, g[34], g[3], g[1], g[2],
					    ctx->args[2], 0, false);
	}
#endif
	if (abi_user32(ctx->regs)) {
		/*
		 * i386 ucontext: the 19 registers at 36, the TLS base after
		 * 512 bytes of FPU state; libc has put the argument and a
		 * return address on the new stack.
		 */
		enum { EIP = 14, UESP = 17 };
		u32 g[19], tls32 = 0;

		if (get_user(flags, (u32 __user *)uc) ||
		    copy_from_user(g, uc + 36, sizeof(g)))
			return -EFAULT;
		if ((flags & NETBSD_UC_TLSBASE) &&
		    get_user(tls32, (u32 __user *)(uc + 36 + 76 + 512)))
			return -EFAULT;
		ctx->post = lwp_create_post;
		return abi_bsd_clone_thread(ctx, g[EIP], 0, g[UESP], tls32,
					    ctx->args[2], 0, false);
	}

	if (get_user(flags, (u32 __user *)(uc + UC_FLAGS)) ||
	    copy_from_user(gregs, uc + UC_GREGS, sizeof(gregs)))
		return -EFAULT;
#ifdef ABI_ARCH_ARM64
	if (flags & NETBSD_UC_TLSBASE)
		tls = gregs[XTPIDR];
	ctx->post = lwp_create_post;
	return abi_bsd_clone_thread(ctx, gregs[XPC], gregs[X0], gregs[XSP],
				    tls, ctx->args[2], 0, false);
#elif defined(ABI_ARCH_X86_64)
	if ((flags & NETBSD_UC_TLSBASE) &&
	    get_user(tls, (u64 __user *)(uc + UC_TLSBASE)))
		return -EFAULT;
	ctx->post = lwp_create_post;
	return abi_bsd_clone_thread(ctx, gregs[RIP], gregs[RDI], gregs[RSP],
				    tls, ctx->args[2], 0, false);
#elif defined(ABI_ARCH_SPARC)
	/*
	 * _lwp_makecontext() sets pc, %o0 the argument, %o6 the (biased)
	 * stack, %o7 _lwp_exit - 8 and %g7 the TLS base.
	 */
	if (flags & NETBSD_UC_TLSBASE)
		tls = gregs[S_G7];
	ctx->flags |= BSD_F_RA;
	ctx->priv[5] = gregs[S_O7];
	ctx->post = lwp_create_post;
	return abi_bsd_clone_thread(ctx, gregs[S_PC], gregs[S_O0],
				    gregs[S_O6], tls, ctx->args[2], 0, false);
#elif defined(ABI_ARCH_RISCV)
	/*
	 * _lwp_makecontext() sets pc, a0 the argument, sp, ra _lwp_exit
	 * and tp the thread pointer.
	 */
	if (flags & NETBSD_UC_TLSBASE)
		tls = gregs[R_TP];
	ctx->flags |= BSD_F_RA;
	ctx->priv[5] = gregs[R_RA];
	ctx->post = lwp_create_post;
	return abi_bsd_clone_thread(ctx, gregs[R_PC], gregs[R_A0],
				    gregs[R_SP], tls, ctx->args[2], 0, false);
#else
	return -ENOSYS;		/* (mips: N32 programs need 32-bit tasks) */
#endif
}

long netbsd_sys_lwp_exit(struct abi_ctx *ctx)
{
	abi_lwp_exited(task_pid_vnr(current));
	return abi_native1(ctx, __NR_exit, 0);
}

/* _lwp_wait(lwpid_t wait_for, lwpid_t *departed) */
long netbsd_sys_lwp_wait(struct abi_ctx *ctx)
{
	pid_t departed;
	long ret = abi_lwp_wait(ctx->args[0], &departed);

	if (ret)
		return ret;
	if (ctx->args[1] && put_user(departed, (s32 __user *)ctx->args[1]))
		return -EFAULT;
	return 0;
}

long netbsd_sys_lwp_detach(struct abi_ctx *ctx)
{
	abi_lwp_detach(ctx->args[0]);
	return 0;
}

/*
 * ___lwp_park60(clockid_t clock, int flags, struct timespec *ts,
 *		 lwpid_t unpark, const void *hint, const void *unparkhint)
 */
long netbsd_sys_lwp_park(struct abi_ctx *ctx)
{
	struct timespec64 ts, *tsp = NULL;
	int clock = ctx->args[0] == 3 ? CLOCK_MONOTONIC : CLOCK_REALTIME;

	if (ctx->args[3])
		abi_lwp_unpark(ctx->args[3]);
	if (ctx->args[2]) {
		if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[2], &ts))
			return -EFAULT;
		tsp = &ts;
	}
	return abi_lwp_park(tsp, ctx->args[1] & 1 /* TIMER_ABSTIME */, clock);
}

/* _lwp_unpark(lwpid_t lwp, const void *hint) */
long netbsd_sys_lwp_unpark(struct abi_ctx *ctx)
{
	return abi_lwp_unpark(ctx->args[0]);
}

/* _lwp_unpark_all(const lwpid_t *targets, size_t ntargets, const void *hint) */
long netbsd_sys_lwp_unpark_all(struct abi_ctx *ctx)
{
	size_t i, n = ctx->args[1];
	s32 lid;

	if (!ctx->args[0])
		return 1024;		/* the most we take at once */
	if (n > 1024)
		return -EINVAL;
	for (i = 0; i < n; i++) {
		if (get_user(lid, (s32 __user *)ctx->args[0] + i))
			return -EFAULT;
		abi_lwp_unpark(lid);
	}
	return 0;
}

/*
 * _lwp_ctl(int features, struct lwpctl **address): a small block the
 * kernel keeps up to date.  Ours says CPU 0 and never preempted; one
 * page per thread is plenty.
 */
long netbsd_sys_lwp_ctl(struct abi_ctx *ctx)
{
	unsigned long page;
	s32 block[2] = { 0, 0 };

	page = abi_map_anon(0, PAGE_SIZE, PROT_READ | PROT_WRITE, 0);
	if (IS_ERR_VALUE(page))
		return page;
	if (copy_to_user((void __user *)page, block, sizeof(block)) ||
	    abi_bsd_put_long(ctx, ctx->args[1], page))
		return -EFAULT;
	return 0;
}

/*
 * The 32-bit programs' ucontexts: flags, link, sigmask and stack, then
 * the registers (at 40 on arm, 8-aligned, after which the VFP registers
 * and at 384 the TLS base; at 36 on i386, after which 512 bytes of FPU
 * state and the TLS base).  Writing the 64-bit one would run over the
 * caller's frame.
 */
static long netbsd_getcontext32(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	u32 uc[160] = { };		/* 628 bytes for i386, 400 for arm */
	size_t size;
	u32 *g;

	uc[0] = NETBSD_UC_SIGMASK | NETBSD_UC_CPU | NETBSD_UC_TLSBASE;
	abi_bsd_sigset_from_linux(current->blocked.sig[0], &uc[2]);
#ifdef ABI_ARCH_ARM64
	{
		int i;

		g = &uc[10];
		for (i = 0; i <= 12; i++)
			g[i] = ctx->sv_x[i];
		g[0] = 0;
		g[13] = regs->regs[13];
		g[14] = regs->regs[14];
		g[15] = regs->pc;
		g[16] = regs->pstate & ~ABI_PSR_C;
		uc[96] = current->thread.uw.tp_value;
		size = 400;
	}
#elif defined(ABI_ARCH_MIPS)
	{
		/* N32: 64-bit registers at 40, the TLS base at 600 */
		u64 *g64 = (u64 *)&uc[10];
		int i;

		for (i = 1; i < 32; i++)
			g64[i] = ctx->sv_x[i];
		g64[2] = 0;			/* v0: returns 0 */
		g64[7] = 0;			/* a3: no error */
		g64[32] = regs->lo;
		g64[33] = regs->hi;
		g64[35] = regs->cp0_epc;
		g64[36] = regs->cp0_status;
		*(u64 *)&uc[150] = current_thread_info()->tp_value;
		size = 608;
		(void)g;
	}
#elif defined(ABI_ARCH_PPC)
	{
		/*
		 * powerpc: r0-r31, cr, lr, pc, msr, ctr, xer at 48; the TLS
		 * base is r2.  It returns 0 to after the sc.
		 */
		int i;

		g = &uc[12];
		for (i = 0; i < 32; i++)
			g[i] = ctx->sv_x[i];
		g[1] = regs->gpr[1];
		g[2] = regs->gpr[2];
		g[3] = 0;
		g[32] = regs->ccr & ~ABI_PPC_SO;
		g[33] = regs->link;
		g[34] = regs->nip;
		g[35] = regs->msr;
		g[36] = regs->ctr;
		g[37] = regs->xer;
		size = 48 + 39 * 4;
	}
#elif !defined(ABI_ARCH_X86_64)
	(void)regs;
	(void)g;
	(void)size;
	return -ENOSYS;
#else
	{
		/* gs fs es ds edi esi ebp esp ebx edx ecx eax trapno err eip cs efl uesp ss */
		enum { EDI = 4, ESI, EBP, ESP, EBX, EDX, ECX, EAX, EIP = 14, CS,
		       EFL, UESP, SS };

		g = &uc[9];
		g[EDI] = regs->di; g[ESI] = regs->si; g[EBP] = regs->bp;
		g[ESP] = g[UESP] = regs->sp; g[EBX] = regs->bx;
		g[EDX] = regs->dx; g[ECX] = regs->cx; g[EAX] = 0;
		g[EIP] = regs->ip; g[CS] = regs->cs;
		g[EFL] = regs->flags & ~X86_EFLAGS_CF; g[SS] = regs->ss;
		size = 36 + 19 * 4 + 512 + 4;	/* the TLS base left 0 */
	}
#endif
	if (copy_to_user((void __user *)ctx->args[0], uc, size))
		return -EFAULT;
	return 0;
}

/* getcontext(ucontext_t *ucp) */
long netbsd_sys_getcontext(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	u8 *uc;
	u64 *g;
	long ret = 0;

#ifdef ABI_ARCH_SPARC
	return netbsd_sparc_getcontext(ctx);
#endif
	if (abi_user32(regs))
		return netbsd_getcontext32(ctx);
	uc = kzalloc(UC_SIZE, GFP_KERNEL);
	if (!uc)
		return -ENOMEM;
	g = (u64 *)(uc + UC_GREGS);
	*(u32 *)(uc + UC_FLAGS) = NETBSD_UC_SIGMASK | NETBSD_UC_CPU |
				  NETBSD_UC_TLSBASE;
	abi_bsd_sigset_from_linux(current->blocked.sig[0],
				  (u32 *)(uc + UC_SIGMASK));
#ifdef ABI_ARCH_ARM64
	{
		int i;

		for (i = 0; i <= X30; i++)
			g[i] = i < 18 ? ctx->sv_x[i] : regs->regs[i];
		g[X0] = 0;
		g[XSP] = regs->sp;
		g[XPC] = regs->pc;
		g[XSPSR] = regs->pstate & ~ABI_PSR_C;
		g[XTPIDR] = current->thread.uw.tp_value;
	}
#elif defined(ABI_ARCH_RISCV)
	{
		int i;

		for (i = 1; i < 32; i++)
			g[i - 1] = ctx->sv_x[i];
		g[R_SP] = regs->sp;
		g[R_TP] = regs->tp;
		g[R_A0] = 0;
		g[R_PC] = regs->epc + 8;	/* (past the jump to cerror) */
	}
#elif !defined(ABI_ARCH_X86_64)
	ret = -ENOSYS;
#else
	g[RDI] = ctx->sv_di; g[RSI] = ctx->sv_si; g[RDX] = ctx->sv_dx;
	g[RCX] = regs->cx; g[R8] = ctx->sv_r8; g[R9] = ctx->sv_r9;
	g[R10] = ctx->sv_r10; g[R11] = regs->r11; g[R12] = regs->r12;
	g[R13] = regs->r13; g[R14] = regs->r14; g[R15] = regs->r15;
	g[RBP] = regs->bp; g[RBX] = regs->bx; g[RAX] = 0;
	g[RIP] = regs->ip; g[CS] = regs->cs; g[RFLAGS] = regs->flags;
	g[RSP] = regs->sp; g[SS] = regs->ss;
	*(u64 *)(uc + UC_TLSBASE) = current->thread.fsbase;
#endif
	if (!ret && copy_to_user((void __user *)ctx->args[0], uc, UC_SIZE))
		ret = -EFAULT;
	kfree(uc);
	return ret;
}

/* __futex(int *uaddr, int op, int val, const struct timespec *timeout,
 *	   int *uaddr2, int val2, int val3): Linux semantics */
long netbsd_sys_futex(struct abi_ctx *ctx)
{
	unsigned long val3 = abi_bsd_stackarg(ctx, 6);
	int cmd = ctx->args[1] & FUTEX_CMD_MASK;
	unsigned long t = ctx->args[3];

	/* REQUEUE and friends take val2 where WAIT takes the timeout */
	if (cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE ||
	    cmd == FUTEX_WAKE_OP)
		t = ctx->args[5];
	return abi_native(ctx, __NR_futex, ctx->args[0], ctx->args[1],
			  ctx->args[2], t, ctx->args[4], val3);
}

/*
 * Kernel semaphores (_ksem_*): NetBSD's libpthread implements sem_t
 * with them.  Ids are global; names (_ksem_open) are not supported.
 */
struct ksem {
	u32			count;
	pid_t			tgid;
};

static DEFINE_XARRAY_ALLOC1(ksems);

/* process-shared ids: 'p' << 24 | id << 1 | 1 (sys/ksem.h) */
#define KSEM_PSHARED		0x50535244U
#define KSEM_MARKER_MASK	0xff000001U
#define KSEM_PSHARED_MARKER	0x70000001U
#define KSEM_MAXID		0x007fffffU
static DEFINE_SPINLOCK(ksem_lock);
static DECLARE_WAIT_QUEUE_HEAD(ksem_wq);

/* _ksem_init(unsigned int value, intptr_t *idp) */
long netbsd_sys_ksem_init(struct abi_ctx *ctx)
{
	struct ksem *s = kzalloc(sizeof(*s), GFP_KERNEL);
	u32 id;
	int err;

	if (!s)
		return -ENOMEM;
	long in = 0, out;

	s->count = ctx->args[0];
	s->tgid = task_tgid_nr(current);
	abi_bsd_get_ulong(ctx, ctx->args[1], (unsigned long *)&in);
	err = xa_alloc(&ksems, &id, s, XA_LIMIT(1, KSEM_MAXID), GFP_KERNEL);
	if (err) {
		kfree(s);
		return err;
	}
	/*
	 * sem_init(pshared) asks with *idp = KSEM_PSHARED and stores the
	 * id itself in the sem_t, which lives in the shared memory; the id
	 * must then carry the marker that tells it from a pointer.
	 */
	out = (u32)in == KSEM_PSHARED ? (long)(KSEM_PSHARED_MARKER | id << 1) : id;
	if (abi_bsd_put_long(ctx, ctx->args[1], out)) {
		kfree(xa_erase(&ksems, id));
		return -EFAULT;
	}
	return 0;
}

static unsigned long ksem_id(unsigned long id)
{
	if (id > U32_MAX)
		return 0;
	if ((id & KSEM_MARKER_MASK) == KSEM_PSHARED_MARKER)
		id = (id & ~KSEM_MARKER_MASK) >> 1;
	return id;
}

static struct ksem *ksem_get(unsigned long id)
{
	id = ksem_id(id);
	return id ? xa_load(&ksems, id) : NULL;
}

static bool ksem_take(struct ksem *s)
{
	bool ok = false;

	spin_lock(&ksem_lock);
	if (s->count) {
		s->count--;
		ok = true;
	}
	spin_unlock(&ksem_lock);
	return ok;
}

long netbsd_sys_ksem_post(struct abi_ctx *ctx)
{
	struct ksem *s = ksem_get(ctx->args[0]);

	if (!s)
		return -EINVAL;
	spin_lock(&ksem_lock);
	s->count++;
	spin_unlock(&ksem_lock);
	wake_up_interruptible_all(&ksem_wq);
	return 0;
}

long netbsd_sys_ksem_wait(struct abi_ctx *ctx)
{
	struct ksem *s = ksem_get(ctx->args[0]);

	if (!s)
		return -EINVAL;
	return wait_event_interruptible(ksem_wq, ksem_take(s)) ? -EINTR : 0;
}

long netbsd_sys_ksem_trywait(struct abi_ctx *ctx)
{
	struct ksem *s = ksem_get(ctx->args[0]);

	if (!s)
		return -EINVAL;
	return ksem_take(s) ? 0 : -EAGAIN;
}

/* _ksem_timedwait(intptr_t id, const struct timespec *abstime) */
long netbsd_sys_ksem_timedwait(struct abi_ctx *ctx)
{
	struct ksem *s = ksem_get(ctx->args[0]);
	struct timespec64 ts, now;
	long ret;

	if (!s)
		return -EINVAL;
	if (!ctx->args[1])
		return netbsd_sys_ksem_wait(ctx);
	if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[1], &ts))
		return -EFAULT;
	ktime_get_real_ts64(&now);
	now = timespec64_sub(ts, now);
	if (now.tv_sec < 0)
		return ksem_take(s) ? 0 : -ETIMEDOUT;
	ret = wait_event_interruptible_timeout(ksem_wq, ksem_take(s),
					       timespec64_to_jiffies(&now) + 1);
	if (ret < 0)
		return -EINTR;
	return ret ? 0 : -ETIMEDOUT;
}

/* _ksem_getvalue(intptr_t id, int *value) */
long netbsd_sys_ksem_getvalue(struct abi_ctx *ctx)
{
	struct ksem *s = ksem_get(ctx->args[0]);

	if (!s)
		return -EINVAL;
	return put_user((int)READ_ONCE(s->count), (int __user *)ctx->args[1]) ?
		-EFAULT : 0;
}

long netbsd_sys_ksem_destroy(struct abi_ctx *ctx)
{
	struct ksem *s;

	if (!ksem_id(ctx->args[0]))
		return -EINVAL;
	s = xa_erase(&ksems, ksem_id(ctx->args[0]));
	if (!s)
		return -EINVAL;
	kfree(s);
	return 0;
}

void netbsd_ksem_exit(void)
{
	struct ksem *s;
	unsigned long id;

	xa_for_each(&ksems, id, s)
		kfree(s);
	xa_destroy(&ksems);
}
