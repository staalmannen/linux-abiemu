// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - signal delivery to foreign handlers
 *
 * The kernel only knows how to build its own signal frame, and it
 * passes Linux signal numbers and structures.  So a foreign handler is
 * never registered with the kernel directly.  Instead:
 *
 *  - Every foreign process that installs a handler gets two pages at
 *    ABI_TRAMP_ADDR: a code page with "syscall" instructions (signal
 *    entry, signal return, and one a personality may send a thread to,
 *    see ->tramp_call) and a data page holding the real handler of
 *    each signal.  Living in the
 *    address space, the table is inherited by fork(), shared between
 *    threads and discarded by exec(), just like the kernel's own.
 *
 *  - The kernel is told that the handler is ABI_TRAMP_ENTRY.  When a
 *    signal arrives, Linux pushes its frame and "calls" the stub, which
 *    immediately traps back to us.  The personality's sig_deliver()
 *    hook builds the frame the foreign handler expects below the Linux
 *    one and redirects the task into the real handler.
 *
 *  - The handler returns to ABI_TRAMP_RETURN (or calls the foreign
 *    sigreturn), which traps again; sig_return() copies the possibly
 *    modified context back and we finish with a native rt_sigreturn.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/fs.h>
#include <linux/shmem_fs.h>
#include <linux/uaccess.h>
#include <linux/sched/signal.h>
#ifdef CONFIG_X86_64
#include <asm/desc.h>
#include <asm/gsseg.h>
#endif
#include <asm/unistd.h>
#ifndef CONFIG_SPARC64
#include <asm/ucontext.h>
#endif
#include <asm/sigcontext.h>

#include <abiemu/abiemu.h>
#include "core.h"

#ifdef ABI_ARCH_ARM64
static const u32 abi_tramp_code[] = {
	0xd4000001,		/* +0: svc #0	(signal entry) */
	0x00000000,		/*     udf #0 */
	0xd4000001,		/* +8: svc #0	(signal return) */
	0x00000000,
	0xd4000001,		/* +16: svc #0	(personality's tramp_call) */
	0x00000000,
	0x00000000, 0x00000000,
	/* AArch32 tasks, at +32 of their page (ABI_TRAMP_ADDR32) */
	0xef000000,		/* +32: svc #0 */
	0xe7f000f0,		/*      udf */
	0xef000000,		/* +40 */
	0xe7f000f0,
	0xef000000,		/* +48 */
	0xe7f000f0,
};
#elif defined(ABI_ARCH_MIPS)
static const u32 abi_tramp_code[] = {
	0x0000000c,		/* +0: syscall	(signal entry) */
	0x0000000d,		/*     break */
	0x0000000c,		/* +8: syscall	(signal return) */
	0x0000000d,
	0x0000000c,		/* +16: syscall	(personality's tramp_call) */
	0x0000000d,
	0x00000000, 0x00000000,
	/* n32 and o32 tasks, at +32 of their page (ABI_TRAMP_ADDR32) */
	0x0000000c,		/* +32 */
	0x0000000d,
	0x0000000c,		/* +40 */
	0x0000000d,
	0x0000000c,		/* +48 */
	0x0000000d,
};
#elif defined(ABI_ARCH_SPARC)
#define SPARC_TA_LINUX64	0x91d0206d	/* ta 0x6d */
#define SPARC_TA_LINUX32	0x91d02010	/* ta 0x10 */
static const u32 abi_tramp_code[] = {
	SPARC_TA_LINUX64,	/* +0: signal entry */
	0x00000000,		/*     illtrap */
	SPARC_TA_LINUX64,	/* +8: signal return */
	0x00000000,
	SPARC_TA_LINUX64,	/* +16: personality's tramp_call */
	0x00000000,
	0x00000000, 0x00000000,
	/* 32-bit tasks, at +32 of their page (ABI_TRAMP_ADDR32) */
	SPARC_TA_LINUX32,	/* +32 */
	0x00000000,
	SPARC_TA_LINUX32,	/* +40 */
	0x00000000,
	SPARC_TA_LINUX32,	/* +48 */
	0x00000000,
	0x00000000, 0x00000000,
	/* the relays of foreign system call traps, see sparc.c */
	SPARC_TA_LINUX64,	/* +64 (ABI_TRAMP_RELAY) */
	0x00000000,
	0x00000000, 0x00000000, 0x00000000, 0x00000000,
	0x00000000, 0x00000000,
	SPARC_TA_LINUX32,	/* +96 (ABI_TRAMP_RELAY32) */
	0x00000000,
};
#elif defined(ABI_ARCH_PPC)
#define PPC_SC		0x44000002	/* sc */
#define PPC_TRAP	0x7fe00008	/* trap */
static const u32 abi_tramp_code[] = {
	PPC_SC,			/* +0: signal entry */
	PPC_TRAP,
	PPC_SC,			/* +8: signal return */
	PPC_TRAP,
	PPC_SC,			/* +16: personality's tramp_call */
	PPC_TRAP,
	0x00000000, 0x00000000,
	/* 32-bit tasks, at +32 of their page (ABI_TRAMP_ADDR32) */
	PPC_SC,			/* +32 */
	PPC_TRAP,
	PPC_SC,			/* +40 */
	PPC_TRAP,
	PPC_SC,			/* +48 */
	PPC_TRAP,
};
#elif defined(ABI_ARCH_M68K)
#define M68K_TRAP0	0x4e40		/* trap #0 */
#define M68K_ILL	0x4afc		/* illegal */
#define M68K_ENT	M68K_TRAP0, M68K_ILL, M68K_ILL, M68K_ILL
static const u16 abi_tramp_code[] = {
	M68K_ENT,		/* +0: signal entry */
	M68K_ENT,		/* +8: signal return */
	M68K_ENT,		/* +16: personality's tramp_call */
	M68K_ILL, M68K_ILL, M68K_ILL, M68K_ILL,
	M68K_ENT,		/* +32: the same, where tasks use them */
	M68K_ENT,		/* +40 */
	M68K_ENT,		/* +48 */
	M68K_ENT,		/* +56: a new task's first, see m68k.c */
};
#elif defined(ABI_ARCH_RISCV)
#define RV_ECALL	0x00000073	/* ecall */
#define RV_UNIMP	0xc0001073	/* unimp */
static const u32 abi_tramp_code[] = {
	RV_ECALL,		/* +0: signal entry */
	RV_UNIMP,
	RV_ECALL,		/* +8: signal return */
	RV_UNIMP,
	RV_ECALL,		/* +16: personality's tramp_call */
	RV_UNIMP,
};
#else
static const u8 abi_tramp_code[] = {
	0x0f, 0x05,		/* +0: syscall	(signal entry) */
	0x0f, 0x0b,		/*     ud2 */
	0x0f, 0x05,		/* +4: syscall	(signal return) */
	0x0f, 0x0b,		/*     ud2 */
	0x0f, 0x05,		/* +8: syscall	(personality's tramp_call) */
	0x0f, 0x0b,		/*     ud2 */
	0x0f, 0x0b, 0x0f, 0x0b,	/* +12 */
	0xcd, 0x80,		/* +16: int $0x80, the same for 32-bit tasks */
	0x0f, 0x0b,
	0xcd, 0x80,		/* +20 */
	0x0f, 0x0b,
	0xcd, 0x80,		/* +24 */
	0x0f, 0x0b,
};
#endif

/* contents of the data page */
struct abi_tramp_data {
	u64	handler[_NSIG + 1];
	u64	flags[_NSIG + 1];	/* SA_* as requested by the program */
};

#ifdef ABI_ARCH_MIPS
/* mips: no restorer (handlers return through the vdso), 128 signals */
struct abi_ksigaction {
	u32	flags;
	u32	pad;
	u64	handler;
	u64	mask;
	u64	mask_hi;
};
#define SA_RESTORER	0
#elif defined(ABI_ARCH_PPC) || defined(ABI_ARCH_RISCV)
/*
 * ppc64 and riscv64: no restorer (handlers return through the vdso),
 * and so none in rt_sigaction()'s structure
 */
struct abi_ksigaction {
	u64	handler;
	u64	flags;
	u64	mask;
};
#undef SA_RESTORER
#define SA_RESTORER	0
#else
#ifdef ABI_ARCH_M68K
/*
 * m68k: no SA_RESTORER flag either; a handler returns to code the
 * kernel puts in its frame (ours never: they trap at once)
 */
#define SA_RESTORER	0
#endif
#ifdef ABI_ARCH_SPARC
/*
 * sparc: no SA_RESTORER flag; rt_sigaction() takes the restorer as an
 * argument, and a handler returns to it + 8 (in %o7)
 */
#define SA_RESTORER	0
#define ABI_SPARC_RESTORER	(ABI_TRAMP_RETURN - 8)
#endif
/* what the kernel's rt_sigaction() takes on x86_64 (and arm64, sparc) */
struct abi_ksigaction {
	u64	handler;
	u64	flags;
	u64	restorer;
	u64	mask;
};
#endif

#ifdef ABI_ARCH_MIPS
/* ... and the n32/o32 one (compat_sigaction) */
struct abi_ksigaction32 {
	u32	flags;
	u32	handler;
	u32	mask[4];
};
#elif defined(ABI_ARCH_PPC)
/* ... and the 32-bit one (compat_sigaction) */
struct abi_ksigaction32 {
	u32	handler;
	u32	flags;
	u32	mask[2];
};
#else
/* ... and the i386 one */
struct abi_ksigaction32 {
	u32	handler;
	u32	flags;
	u32	restorer;
	u32	mask[2];
};
#endif

/* the usual page of a 32-bit task */
#ifdef ABI_TRAMP_ADDR32
#define TRAMP_BASE32	ABI_TRAMP_ADDR32
#else
#define TRAMP_BASE32	ABI_TRAMP_ADDR
#endif
#define TRAMP_ENTRY32	(ABI_TRAMP_ENTRY32 - TRAMP_BASE32)	/* offsets */
#define TRAMP_RETURN32	(ABI_TRAMP_RETURN32 - TRAMP_BASE32)

/* where the trampoline of the current task is, of personality @p */
unsigned long abi_tramp_of(const struct abi_personality *p,
			   struct pt_regs *regs)
{
	return p->tramp32 && abi_user32(regs) ? p->tramp32 :
						abi_tramp_base(regs);
}

/* the trampoline a kernel handler @h is the entry of, or 0 */
static unsigned long abi_entry_base(const struct abi_personality *p,
				    unsigned long h)
{
	if (h == ABI_TRAMP_ENTRY)
		return ABI_TRAMP_ADDR;
	if (h == ABI_TRAMP_ENTRY32)
		return TRAMP_BASE32;
	if (p && p->tramp32 && h == p->tramp32 + TRAMP_ENTRY32)
		return p->tramp32;
	return 0;
}

static struct file *abi_tramp_file;

int abi_tramp_map(unsigned long base)
{
	unsigned long addr;

	addr = vm_mmap(abi_tramp_file, base, PAGE_SIZE,
		       PROT_READ | PROT_EXEC,
		       MAP_PRIVATE | MAP_FIXED_NOREPLACE, 0);
	if (addr == -EEXIST)
		return 0;		/* already there */
	if (IS_ERR_VALUE(addr))
		return addr;
	addr = vm_mmap(NULL, base + PAGE_SIZE, PAGE_SIZE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, 0);
	if (IS_ERR_VALUE(addr) && addr != -EEXIST)
		return addr;
	return 0;
}

#define TRAMP_SLOT(base, field, sig) \
	((u64 __user *)((base) + PAGE_SIZE + \
			offsetof(struct abi_tramp_data, field[sig])))

/*
 * Change a signal action on behalf of a foreign program.  Must be the
 * last thing a system call handler does: the kernel part is done by a
 * native rt_sigaction().  If @want_old, the post routine can fetch the
 * previous action with abi_sigaction_old().
 */
long abi_sigaction(struct abi_ctx *ctx, int lsig,
		   const struct abi_sigact *act, bool want_old)
{
	struct abi_ksigaction __user *gact = NULL, *goact = NULL;
	unsigned long base = abi_tramp_of(ctx->pers, ctx->regs);
	u64 ohandler = 0, oflags = 0;
	int err;

	if (lsig < 1 || lsig > _NSIG)
		return -EINVAL;
	if (act && (lsig == SIGKILL || lsig == SIGSTOP))
		return -EINVAL;

	/* The old values may be garbage if the pages are not there yet. */
	if (get_user(ohandler, TRAMP_SLOT(base, handler, lsig)) ||
	    get_user(oflags, TRAMP_SLOT(base, flags, lsig)))
		ohandler = oflags = 0;
	ctx->priv[4] = ohandler;
	ctx->priv[5] = oflags;

	if (act) {
		struct abi_ksigaction ka = {
			.handler = act->handler,
			.flags = act->flags | SA_RESTORER,
#if !defined(ABI_ARCH_MIPS) && !defined(ABI_ARCH_PPC) && !defined(ABI_ARCH_RISCV)
			.restorer = ABI_TRAMP_RETURN,
#endif
			.mask = act->mask,
		};

		if (act->handler > (unsigned long)SIG_IGN ||
		    (act->handler == (unsigned long)SIG_DFL &&
		     !abi_user32(ctx->regs) &&	/* (no traps in 32-bit) */
		     ((lsig == SIGSEGV && ctx->pers->trap) ||
		      (ctx->pers->catch_sigs & BIT_ULL(lsig - 1))))) {
			/* (SIGSEGV of a personality with traps: see below) */
			err = abi_tramp_map(base);
			if (err)
				return err;
			if (put_user(act->handler, TRAMP_SLOT(base, handler, lsig)) ||
			    put_user(act->flags, TRAMP_SLOT(base, flags, lsig)))
				return -EFAULT;
			ka.handler = ABI_TRAMP_ENTRY;
			ka.flags |= SA_SIGINFO;
		}
		if (abi_user32(ctx->regs)) {
			struct abi_ksigaction32 k32 = {
				.handler = ka.handler == ABI_TRAMP_ENTRY ?
					   base + TRAMP_ENTRY32 : ka.handler,
				.flags = ka.flags,
#if !defined(ABI_ARCH_MIPS) && !defined(ABI_ARCH_PPC) && !defined(ABI_ARCH_RISCV)
				.restorer = base + ABI_TRAMP_RETURN32,
#endif
				.mask = { ka.mask, ka.mask >> 32 },
			};

			gact = abi_gap(ctx, sizeof(k32));
			if (copy_to_user(gact, &k32, sizeof(k32)))
				return -EFAULT;
		} else {
			gact = abi_gap(ctx, sizeof(ka));
			if (copy_to_user(gact, &ka, sizeof(ka)))
				return -EFAULT;
		}
	}
	if (want_old)
		goact = abi_gap(ctx, sizeof(*goact));
	ctx->priv[3] = (unsigned long)goact;
#ifdef ABI_ARCH_SPARC
	return abi_native5(ctx, __NR_rt_sigaction, lsig, (unsigned long)gact,
			   (unsigned long)goact,
			   abi_user32(ctx->regs) ? ABI_TRAMP_RETURN32 - 8 :
						   ABI_SPARC_RESTORER,
			   sizeof(sigset_t));
#else
	return abi_native4(ctx, __NR_rt_sigaction, lsig, (unsigned long)gact,
			   (unsigned long)goact, sizeof(sigset_t));
#endif
}
EXPORT_SYMBOL_GPL(abi_sigaction);

int abi_sigaction_old(struct abi_ctx *ctx, struct abi_sigact *old)
{
	struct abi_ksigaction ka;

	if (!ctx->priv[3])
		return -EFAULT;
	if (abi_user32(ctx->regs)) {
		struct abi_ksigaction32 k32;

		if (copy_from_user(&k32, (void __user *)ctx->priv[3], sizeof(k32)))
			return -EFAULT;
		ka.handler = k32.handler;
		ka.flags = k32.flags;
		ka.mask = (u64)k32.mask[1] << 32 | k32.mask[0];
	} else if (copy_from_user(&ka, (void __user *)ctx->priv[3], sizeof(ka))) {
		return -EFAULT;
	}
	old->handler = ka.handler;
	old->flags = ka.flags & ~SA_RESTORER;
	old->mask = ka.mask;
	if (abi_entry_base(ctx->pers, ka.handler)) {
		old->handler = ctx->priv[4];
		old->flags = ctx->priv[5];
	}
	return 0;
}
EXPORT_SYMBOL_GPL(abi_sigaction_old);

/*
 * The action of @lsig in task @t as the program set it: the kernel's,
 * or, where that is our trampoline, the handler and flags kept for it
 * in the task's trampoline page.  For /proc readers.
 */
int abi_sigaction_task(struct task_struct *t, int lsig, struct abi_sigact *out)
{
	struct k_sigaction ka;
	unsigned long flags;
	u64 v;

	struct sighand_struct *sh;
	unsigned long base;

	if (lsig < 1 || lsig > _NSIG)
		return -ESRCH;
	/* lock_task_sighand() is not exported */
	for (;;) {
		rcu_read_lock();
		sh = rcu_dereference(t->sighand);
		if (!sh) {
			rcu_read_unlock();
			return -ESRCH;
		}
		spin_lock_irqsave(&sh->siglock, flags);
		if (likely(sh == rcu_access_pointer(t->sighand)))
			break;
		spin_unlock_irqrestore(&sh->siglock, flags);
		rcu_read_unlock();
	}
	ka = sh->action[lsig - 1];
	spin_unlock_irqrestore(&sh->siglock, flags);
	rcu_read_unlock();
	out->handler = (unsigned long)ka.sa.sa_handler;
	out->flags = ka.sa.sa_flags & ~SA_RESTORER;
	out->mask = ka.sa.sa_mask.sig[0];
	base = abi_entry_base(NULL, out->handler);	/* (nobody has tramp32) */
	if (base) {
		if (access_process_vm(t, (unsigned long)TRAMP_SLOT(base, handler, lsig),
				      &v, sizeof(v), FOLL_FORCE) == sizeof(v))
			out->handler = v;
		if (access_process_vm(t, (unsigned long)TRAMP_SLOT(base, flags, lsig),
				      &v, sizeof(v), FOLL_FORCE) == sizeof(v))
			out->flags = v;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(abi_sigaction_task);

long abi_sigreturn(struct abi_ctx *ctx, unsigned long lframe)
{
#ifdef ABI_ARCH_X86_64
	/* rt_sigreturn expects the stack as it is after the handler's ret */
	ctx->regs->sp = lframe + (abi_user32(ctx->regs) ? 4 : sizeof(u64));
#elif defined(ABI_ARCH_M68K)
	/* ... on m68k too (after its rts) */
	abi_regs_set_sp(ctx->regs, lframe + 4);
#elif defined(ABI_ARCH_PPC)
	/*
	 * ... on ppc64 at the ucontext, past the handler's caller frame;
	 * a 32-bit task's rt_sigreturn adds that frame (and 16) itself
	 */
	abi_regs_set_sp(ctx->regs, abi_user32(ctx->regs) ? lframe :
				   lframe + __SIGNAL_FRAMESIZE);
#else
	/* ... on arm64 and mips, at the frame */
	abi_regs_set_sp(ctx->regs, lframe);
#endif
	ctx->flags |= ABI_F_NORESULT;
	return abi_native0(ctx, __NR_rt_sigreturn);
}
EXPORT_SYMBOL_GPL(abi_sigreturn);

/*
 * Traps.  A personality with a trap() hook keeps the trampoline as the
 * kernel's SIGSEGV handler, with SIG_DFL in the table if the program
 * has none, from exec on; the same for the signals in catch_sigs.
 */
void abi_trap_setup(const struct abi_personality *p)
{
	unsigned long base = ABI_TRAMP_ADDR;	/* 64-bit only */
	u64 sigs = p->catch_sigs;
	struct k_sigaction *ka;
	int lsig;

	if (p->trap)
		sigs |= BIT_ULL(SIGSEGV - 1);
	if (!sigs || abi_tramp_map(base))
		return;
	for (lsig = 1; lsig <= 64; lsig++) {
		if (!(sigs & BIT_ULL(lsig - 1)) ||
		    put_user(0, TRAMP_SLOT(base, handler, lsig)) ||
		    put_user(0, TRAMP_SLOT(base, flags, lsig)))
			continue;
		spin_lock_irq(&current->sighand->siglock);
		ka = &current->sighand->action[lsig - 1];
		if (ka->sa.sa_handler == SIG_DFL) {
			ka->sa.sa_handler = (__sighandler_t)ABI_TRAMP_ENTRY;
			ka->sa.sa_flags = SA_SIGINFO | SA_RESTORER | SA_ONSTACK;
#if defined(ABI_ARCH_SPARC)
			ka->ka_restorer = (void __user *)ABI_SPARC_RESTORER;
#elif !defined(ABI_ARCH_MIPS) && !defined(ABI_ARCH_PPC) && !defined(ABI_ARCH_RISCV)
			ka->sa.sa_restorer = (__sigrestore_t)ABI_TRAMP_RETURN;
#endif
			sigemptyset(&ka->sa.sa_mask);
		}
		spin_unlock_irq(&current->sighand->siglock);
	}
}

/*
 * SIGSEGV entered the trampoline: let the personality emulate the
 * instruction.  Returns 1 if it did (and the task resumes after it),
 * 0 to deliver the signal to the program's handler, or -1 when there
 * is none: the default action is put back and the instruction faults
 * again.
 */
static int abi_trap(struct abi_ctx *ctx, u64 handler)
{
#ifdef ABI_ARCH_X86_64
	struct pt_regs *regs = ctx->regs;
	struct sigcontext __user *usc;
	struct sigcontext sc;
	int code;

	usc = (void __user *)(regs->dx + offsetof(struct ucontext, uc_mcontext));
	if (get_user(code, (int __user *)(regs->si + 8)))
		return 0;
	if (code == SI_KERNEL && !copy_from_user(&sc, usc, sizeof(sc)) &&
	    ctx->pers->trap(ctx, &sc) > 0)
		return copy_to_user(usc, &sc, sizeof(sc)) ? 0 : 1;
	if (handler)
		return 0;
	spin_lock_irq(&current->sighand->siglock);
	current->sighand->action[SIGSEGV - 1].sa.sa_handler = SIG_DFL;
	spin_unlock_irq(&current->sighand->siglock);
	return -1;
#else
	return 0;	/* (no trap hooks on arm64 yet) */
#endif
}

/* One of the two system calls in the trampoline page was executed. */
long abi_sig_trap(struct abi_ctx *ctx)
{
	const struct abi_personality *p = ctx->pers;
	struct pt_regs *regs = ctx->regs;
	long ret = -ENOSYS;

	if (ctx->nr == ABI_TRAMP_ENTRY - ABI_TRAMP_ADDR && p->sig_deliver) {
		/* entered like a Linux handler: (sig, info, uc), sp = frame */
		unsigned long base = abi_tramp_of(p, regs);
		bool is32 = abi_user32(regs);
		int lsig = abi_regs_arg0(regs);
		u64 handler;

#if defined(ABI_ARCH_X86_64) || defined(ABI_ARCH_M68K)
		/* (i386, m68k: on the stack; arm: in r0, as for 64-bit tasks) */
		if (is32 && get_user(lsig, (s32 __user *)(abi_regs_sp(regs) + 4)))
			lsig = 0;
#endif
		ret = -EFAULT;
		if (lsig >= 1 && lsig <= _NSIG &&
		    !get_user(handler, TRAMP_SLOT(base, handler, lsig))) {
			if (lsig == SIGSEGV && p->trap && !is32 &&
			    abi_trap(ctx, handler)) {
				/* emulated, or back to the default action */
				return abi_sigreturn(ctx, abi_regs_sp(regs));
			}
			ret = p->sig_deliver(ctx, lsig, handler,
					     abi_regs_sp(regs));
		}
		ctx->flags |= ABI_F_NORESULT;
	} else if (ctx->nr == ABI_TRAMP_RETURN - ABI_TRAMP_ADDR &&
		   p->sig_return) {
		ret = p->sig_return(ctx);
	} else if (ctx->nr == ABI_TRAMP_CALL - ABI_TRAMP_ADDR &&
		   p->tramp_call) {
		ret = p->tramp_call(ctx);
	}

	if (ret < 0) {
		pr_info_ratelimited("%s[%d:%s]: bad signal frame (%ld)\n",
				    p->name, task_pid_nr(current),
				    current->comm, ret);
		force_sig(SIGSEGV);
		ctx->flags |= ABI_F_NORESULT;
	}
	return ret;
}

int __init abi_tramp_init(void)
{
	loff_t pos = 0;
	ssize_t n;

	abi_tramp_file = shmem_kernel_file_setup("abiemu-tramp", PAGE_SIZE, 0);
	if (IS_ERR(abi_tramp_file))
		return PTR_ERR(abi_tramp_file);
	n = kernel_write(abi_tramp_file, abi_tramp_code,
			 sizeof(abi_tramp_code), &pos);
	if (n != sizeof(abi_tramp_code)) {
		fput(abi_tramp_file);
		return n < 0 ? n : -EIO;
	}
	return 0;
}

void abi_tramp_exit(void)
{
	fput(abi_tramp_file);
}

#ifdef ABI_ARCH_X86_64
/*
 * %gs for a 32-bit LWP: the first of Linux's TLS descriptors (what
 * set_thread_area() fills in), based at @base; returns the selector,
 * which illumos' lwp_private() hands back as its LWPGS_SEL.
 */
unsigned int abi32_set_gs(unsigned long base)
{
	struct user_desc u = {
		.entry_number	= GDT_ENTRY_TLS_MIN,
		.base_addr	= base,
		.limit		= 0xfffff,
		.seg_32bit	= 1,
		.limit_in_pages	= 1,
		.useable	= 1,
	};
	unsigned int sel = (GDT_ENTRY_TLS_MIN << 3) | 3;

	preempt_disable();
	fill_ldt(&current->thread.tls_array[0], &u);
	load_TLS(&current->thread, smp_processor_id());
	load_gs_index(sel);
	current->thread.gsindex = sel;
	current->thread.gsbase = base;
	preempt_enable();
	return sel;
}
EXPORT_SYMBOL_GPL(abi32_set_gs);

/*
 * The same for a new thread that has not run yet: its own copy of the
 * TLS descriptors (copied from the creator by clone()) gets the base,
 * and the context switch loads it with the selector.
 */
void abi32_set_task_gs(struct task_struct *t, unsigned long base)
{
	struct user_desc u = {
		.entry_number	= GDT_ENTRY_TLS_MIN,
		.base_addr	= base,
		.limit		= 0xfffff,
		.seg_32bit	= 1,
		.limit_in_pages	= 1,
		.useable	= 1,
	};

	fill_ldt(&t->thread.tls_array[0], &u);
	t->thread.gsindex = (GDT_ENTRY_TLS_MIN << 3) | 3;
	t->thread.gsbase = base;
}
EXPORT_SYMBOL_GPL(abi32_set_task_gs);
#endif
