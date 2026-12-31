// SPDX-License-Identifier: GPL-2.0
/*
 * The BSDs' i386 calling convention, for 32-bit programs on x86-64.
 *
 * "int $0x80" with the number in %eax and the arguments on the stack
 * above the return address of libc's stub, one 32-bit word each; an
 * off_t or id_t takes two (low word first).  The result is %eax, or
 * %eax:%edx for a 64-bit one (lseek), with the carry flag on errors.
 * Calls 0 ("syscall") and 198 ("__syscall") are indirect: the number is
 * the first argument, a quad for __syscall.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/signal.h>
#include <linux/time.h>
#ifdef CONFIG_X86_64
#include <asm/prctl.h>
#endif
#include <linux/time32.h>
#include <linux/timekeeping.h>
#include <linux/namei.h>
#include <linux/statfs.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <linux/mm.h>
#include <abiemu/abiemu.h>
#include <abiemu/bsd.h>

#define NWORDS	(2 * ABI_MAXARGS + 2)

#if defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
/*
 * 32-bit arm: the words are r0-r3, then the stack from sp.  Returns
 * the call number.
 */
static unsigned int bsd_arm32_words(struct abi_ctx *ctx, u32 *word)
{
	unsigned int conv = abi_bsd_ops(ctx)->a32_conv, i, nr;
	unsigned long sp = (u32)ctx->regs->regs[13];
	u32 insn;

	for (i = 0; i < 4; i++)
		word[i] = ctx->sv_x[i];
	for (i = 4; i < NWORDS; i++)
		if (get_user(word[i], (u32 __user *)(sp + 4 * (i - 4))))
			break;
	switch (conv) {
	case BSD_A32_R12:
		return (u32)ctx->sv_x[12];
	case BSD_A32_R7:
		return (u32)ctx->sv_x[7];
	}
	/* NetBSD: in the svc instruction ("svc #0xa000nn") */
	if (abi_arch_thumb(ctx->regs)) {
		nr = word[0];
		word[0] = ctx->sv_x[12];
		return nr & 0xfffff;
	}
	if (get_user(insn, (u32 __user *)(ctx->regs->pc - 4)))
		return 0xfffff;
	nr = insn & 0xfffff;
	return nr;
}
#endif

int abi_bsd_decode32(struct abi_ctx *ctx)
{
	const struct abi_bsd_ops *ops = abi_bsd_ops(ctx);
	const struct abi_bsd_wide32 *w;
	u32 word[NWORDS] = { 0 };
	unsigned int i, k = 0, mask = 0;
	bool arm = !IS_ENABLED(CONFIG_X86_64);

#if defined(ABI_ARCH_PPC)
	/*
	 * powerpc: r0 the number, the words r3-r10 and then the stack from
	 * sp + 8; a 64-bit argument starts on an even word (an odd
	 * register), high word first.  0 takes the number from r3, 198
	 * from the low word of the quad in r3:r4.
	 */
	unsigned long sp = (u32)abi_regs_sp(ctx->regs) + 8;

	for (i = 0; i < 8; i++)
		word[i] = ctx->sv_x[3 + i];
	for (i = 8; i < NWORDS; i++)
		if (get_user(word[i], (u32 __user *)(sp + 4 * (i - 8))))
			break;
	ctx->nr = (u32)ctx->sv_x[0];
	ctx->flags &= ~BSD_F_RET64;
	if (ctx->nr == 0) {
		ctx->nr = word[0];
		k = 1;
	} else if (ctx->nr == 198) {
		ctx->nr = word[1];
		k = 2;
		ctx->flags |= BSD_F_RET64;
	}
	for (w = ops->wide32; w && w->nr; w++) {
		if (w->nr == ctx->nr) {
			mask = w->args;
			if (w->ret)
				ctx->flags |= BSD_F_RET64;
			break;
		}
	}
	for (i = 0; i < ABI_MAXARGS; i++) {
		if (mask & (1 << i))
			k = ALIGN(k, 2);
		if (k >= NWORDS) {
			ctx->args[i] = 0;
		} else if ((mask & (1 << i)) && k + 1 < NWORDS) {
			ctx->args[i] = (u64)word[k] << 32 | word[k + 1];
			k += 2;
		} else {
			ctx->args[i] = word[k++];
		}
	}
	return 0;
#elif defined(ABI_ARCH_MIPS)
	/*
	 * n32: v0 the number, eight arguments in a0-a7 and the rest in
	 * 64-bit slots from sp; a 64-bit argument in one of them.  0 and
	 * 198 take the number from a0.
	 */
	u64 slot[ABI_MAXARGS + 1];
	unsigned long sp = (u32)abi_regs_sp(ctx->regs);

	for (i = 0; i < ABI_MAXARGS + 1; i++)
		if (i < 8)
			slot[i] = ctx->sv_x[4 + i];
		else if (get_user(slot[i], (u64 __user *)(sp + 8 * (i - 8))))
			slot[i] = 0;
	ctx->nr = (u32)ctx->sv_x[2];
	ctx->flags &= ~BSD_F_RET64;
	if (ctx->nr == 0 || ctx->nr == 198) {
		ctx->nr = (u32)slot[0];
		k = 1;
		if (ctx->nr == 198)
			ctx->flags |= BSD_F_RET64;
	}
	for (w = ops->wide32; w && w->nr; w++) {
		if (w->nr == ctx->nr) {
			mask = w->args;
			if (w->ret)
				ctx->flags |= BSD_F_RET64;
			break;
		}
	}
	for (i = 0; i < ABI_MAXARGS; i++, k++)
		ctx->args[i] = mask & (1 << i) ? slot[k] : (u32)slot[k];
	return 0;
#elif defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
	ctx->nr = bsd_arm32_words(ctx, word);
#else
	unsigned long sp = (u32)abi_regs_sp(ctx->regs) + 4;

	/* as many words as are readable: the stack may end close above */
	for (i = 0; i < NWORDS; i++)
		if (get_user(word[i], (u32 __user *)(sp + 4 * i)))
			break;
	ctx->nr = (u32)abi_regs_nr(ctx->regs);
#endif
	ctx->flags &= ~BSD_F_RET64;
	if (ctx->nr == 0) {
		ctx->nr = word[0];
		k = 1;
	} else if (ctx->nr == 198) {
		ctx->nr = word[0];
		k = 2;
		ctx->flags |= BSD_F_RET64;
	}
	for (w = ops->wide32; w && w->nr; w++) {
		if (w->nr == ctx->nr) {
			mask = w->args;
			if (w->ret)
				ctx->flags |= BSD_F_RET64;
			break;
		}
	}
	for (i = 0; i < ABI_MAXARGS; i++) {
		/* arm (EABI): a 64-bit argument starts on an even word */
		if (arm && (mask & (1 << i)))
			k = ALIGN(k, 2);
		if (k >= NWORDS) {
			ctx->args[i] = 0;
		} else if ((mask & (1 << i)) && k + 1 < NWORDS) {
			ctx->args[i] = word[k] | (u64)word[k + 1] << 32;
			k += 2;
		} else {
			ctx->args[i] = word[k++];
		}
	}
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_decode32);

/* lseek: an i386 program gets _llseek, whose result goes to memory */
static long bsd_llseek_post(struct abi_ctx *ctx, long ret)
{
	s64 off;

	if (abi_is_error(ret))
		return ret;
	if (get_user(off, (s64 __user *)ctx->priv[0]))
		return -EFAULT;
	return off;
}

long abi_bsd_lseek(struct abi_ctx *ctx, unsigned long fd, s64 off,
		   unsigned int whence)
{
	void __user *g;

	if (!abi_user32(ctx->regs))
		return abi_native3(ctx, __NR_lseek, fd, off, whence);
	g = abi_gap(ctx, sizeof(s64));
	ctx->priv[0] = (unsigned long)g;
	ctx->post = bsd_llseek_post;
	return abi_native5(ctx, ABI_NR_I386 + 140, fd, (u64)off >> 32,
			   (u32)off, (unsigned long)g, whence);
}
EXPORT_SYMBOL_GPL(abi_bsd_lseek);

/* lseek(int fd, off_t offset, int whence), FreeBSD's and OpenBSD's */
long bsd_sys_lseek(struct abi_ctx *ctx)
{
	return abi_bsd_lseek(ctx, ctx->args[0], ctx->args[1], ctx->args[2]);
}
EXPORT_SYMBOL_GPL(bsd_sys_lseek);

/*
 * Signal frames.  The core hands an i386 program's signal over as the
 * Linux ia32 frame (pretcode, sig, pinfo, puc); each BSD builds its own
 * frame below it from what abi_bsd_sig32_get() reads, and on return
 * abi_bsd_sig32_put() moves the registers and mask the handler may have
 * changed back into the Linux frame and returns through it.
 */
int abi_bsd_sig32_get(unsigned long lframe, struct abi_bsd_sig32 *s)
{
	struct abi_linux_sigframe32 lh;
	struct abi_ucontext32 luc;

	if (copy_from_user(&lh, (void __user *)lframe, sizeof(lh)) ||
	    copy_from_user(&luc, (void __user *)(unsigned long)lh.puc,
			   sizeof(luc)) ||
	    copy_from_user(s->info, (void __user *)(unsigned long)lh.pinfo,
			   sizeof(s->info)))
		return -EFAULT;
	s->sc = luc.uc_mcontext;
	s->lmask = (u64)luc.uc_sigmask[1] << 32 | luc.uc_sigmask[0];
	s->ss_sp = luc.ss_sp;
	s->ss_size = luc.ss_size;
	s->onstack = luc.ss_flags & SS_ONSTACK;
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_sig32_get);

#if defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
/*
 * Linux's compat rt frame: the siginfo (128 bytes), then the ucontext:
 * uc_flags, uc_link, uc_stack (ss_sp, ss_flags, ss_size), the
 * sigcontext and the blocked mask.
 */
#define ARM_UC_STACK	(128 + 8)
#define ARM_UC_SC	(128 + 20)
#define ARM_UC_MASK	(128 + 104)
#define ARM_PSR_USER	(0xf8000000U | PSR_AA32_T_BIT)	/* NZCVQ, Thumb */

struct arm_sc {
	u32	trap_no, error_code, oldmask;
	u32	r[ABI_ARM_NREG];
	u32	fault_address;
};

int abi_bsd_sigarm_get(unsigned long lframe, struct abi_bsd_sigarm *s)
{
	struct arm_sc sc;
	u32 st[3], m[2];

	if (copy_from_user(&sc, (void __user *)(lframe + ARM_UC_SC),
			   sizeof(sc)) ||
	    copy_from_user(st, (void __user *)(lframe + ARM_UC_STACK),
			   sizeof(st)) ||
	    copy_from_user(m, (void __user *)(lframe + ARM_UC_MASK),
			   sizeof(m)) ||
	    copy_from_user(s->info, (void __user *)lframe, sizeof(s->info)))
		return -EFAULT;
	memcpy(s->r, sc.r, sizeof(s->r));
	s->trapno = sc.trap_no;
	s->lmask = (u64)m[1] << 32 | m[0];
	s->ss_sp = st[0];
	s->onstack = st[1] & SS_ONSTACK;
	s->ss_size = st[2];
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_sigarm_get);

long abi_bsd_sigarm_put(struct abi_ctx *ctx, unsigned long lframe,
			const u32 *r, u64 lmask)
{
	void __user *usc = (void __user *)(lframe + ARM_UC_SC);
	u32 m[2] = { lmask, lmask >> 32 };
	struct arm_sc sc;
	u32 cpsr;

	if (copy_from_user(&sc, usc, sizeof(sc)))
		return -EFAULT;
	cpsr = (sc.r[16] & ~ARM_PSR_USER) | (r[16] & ARM_PSR_USER);
	memcpy(sc.r, r, 16 * sizeof(u32));
	sc.r[16] = cpsr;
	if (copy_to_user(usc, &sc, sizeof(sc)) ||
	    copy_to_user((void __user *)(lframe + ARM_UC_MASK), m, sizeof(m)))
		return -EFAULT;
	return abi_sigreturn(ctx, lframe);
}
EXPORT_SYMBOL_GPL(abi_bsd_sigarm_put);

void abi_bsd_sigarm_enter(struct pt_regs *regs, unsigned long handler,
			  unsigned long sp)
{
	regs->regs[13] = sp;
	regs->regs[14] = ABI_TRAMP_RETURN32;	/* A32 code */
	regs->pc = handler & ~1UL;
	regs->pstate &= ~(PSR_AA32_T_BIT | PSR_AA32_IT_MASK);
	if (handler & 1)
		regs->pstate |= PSR_AA32_T_BIT;
}
EXPORT_SYMBOL_GPL(abi_bsd_sigarm_enter);
#endif

#if defined(ABI_ARCH_PPC) && defined(CONFIG_COMPAT)
/*
 * Linux's 32-bit rt frame, from the handler's r1: its caller frame (64
 * bytes and 16), the compat siginfo, then the ucontext32: uc_flags,
 * uc_link, uc_stack (ss_sp, ss_flags, ss_size), padding, uc_regs (the
 * address of the mcontext) at 48 and the blocked mask at 52.
 */
#define PPC_SI		80
#define PPC_UC		(PPC_SI + 128)
#define PPC_UC_STACK	(PPC_UC + 8)
#define PPC_UC_REGS	(PPC_UC + 48)
#define PPC_UC_MASK	(PPC_UC + 52)

int abi_bsd_sigppc_get(unsigned long lframe, struct abi_bsd_sigppc *s)
{
	u32 st[3], m[2], mc;

	if (get_user(mc, (u32 __user *)(lframe + PPC_UC_REGS)) ||
	    copy_from_user(s->g, (void __user *)(unsigned long)mc,
			   sizeof(s->g)) ||
	    copy_from_user(st, (void __user *)(lframe + PPC_UC_STACK),
			   sizeof(st)) ||
	    copy_from_user(m, (void __user *)(lframe + PPC_UC_MASK),
			   sizeof(m)) ||
	    copy_from_user(s->info, (void __user *)(lframe + PPC_SI),
			   sizeof(s->info)))
		return -EFAULT;
	s->lmask = (u64)m[1] << 32 | m[0];
	s->ss_sp = st[0];
	s->onstack = st[1] & SS_ONSTACK;
	s->ss_size = st[2];
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_sigppc_get);

long abi_bsd_sigppc_put(struct abi_ctx *ctx, unsigned long lframe,
			const u32 *g, u64 lmask)
{
	static const u8 keep[] = { PT_NIP, PT_LNK, PT_CTR, PT_XER, PT_CCR };
	u32 m[2] = { lmask, lmask >> 32 }, lg[ABI_PPC_NGREG], mc, insn;
	int i;

	if (get_user(mc, (u32 __user *)(lframe + PPC_UC_REGS)) ||
	    copy_from_user(lg, (void __user *)(unsigned long)mc, sizeof(lg)))
		return -EFAULT;
	memcpy(lg, g, 32 * sizeof(u32));
	for (i = 0; i < ARRAY_SIZE(keep); i++)
		lg[keep[i]] = g[keep[i]];
	if (copy_to_user((void __user *)(unsigned long)mc, lg, sizeof(lg)) ||
	    copy_to_user((void __user *)(lframe + PPC_UC_MASK), m, sizeof(m)))
		return -EFAULT;
	/*
	 * Back onto an sc: a call the signal interrupted is restarted, or
	 * the signal came between the uprobe before the sc and the sc.  Its
	 * r9-r12 are in the frame, but the entry loses them again, and the
	 * handler's own calls have replaced the copy core/ppc.c kept.
	 */
	if (access_process_vm(current, g[PT_NIP], &insn, sizeof(insn),
			      FOLL_FORCE) == sizeof(insn) &&	/* (execute-only) */
	    insn == 0x44000002) {
		for (i = 0; i < 4; i++)
			ctx->sv_hi[i] = g[9 + i];
		ctx->sv_hi_pc = g[PT_NIP] + 4;
		ctx->sv_hi_li = false;
	}
	return abi_sigreturn(ctx, lframe);
}
EXPORT_SYMBOL_GPL(abi_bsd_sigppc_put);
#endif

long abi_bsd_sig32_put(struct abi_ctx *ctx, u32 lframe,
		       const struct abi_bsd_regs32 *r, u64 lmask)
{
	struct abi_linux_sigframe32 lh;
	struct abi_ucontext32 __user *luc;
	struct abi_sigcontext32 sc;
	u32 m[2] = { lmask, lmask >> 32 };

	if (copy_from_user(&lh, (void __user *)(unsigned long)lframe,
			   sizeof(lh)))
		return -EFAULT;
	luc = (void __user *)(unsigned long)lh.puc;
	if (copy_from_user(&sc, &luc->uc_mcontext, sizeof(sc)))
		return -EFAULT;
	sc.di = r->edi; sc.si = r->esi; sc.bp = r->ebp; sc.bx = r->ebx;
	sc.dx = r->edx; sc.cx = r->ecx; sc.ax = r->eax; sc.ip = r->eip;
	sc.sp = r->esp;
	sc.flags = r->eflags;		/* sanitised by rt_sigreturn */
	if (copy_to_user(&luc->uc_mcontext, &sc, sizeof(sc)) ||
	    copy_to_user(luc->uc_sigmask, m, sizeof(m)))
		return -EFAULT;
	return abi_sigreturn(ctx, lframe);
}
EXPORT_SYMBOL_GPL(abi_bsd_sig32_put);

/*
 * struct timespec: 16 bytes for x86-64 programs; for i386 ones 8 bytes
 * (FreeBSD's 32-bit time_t) or 12 (NetBSD's and OpenBSD's 64-bit
 * time_t, 4-byte aligned).  32-bit arm ones (every BSD's time_t is 64
 * bits there) have 16: the 64-bit layout, tv_nsec a 32-bit long
 * followed by padding, which is ignored going in.
 */
size_t abi_bsd_timespec_size(struct abi_ctx *ctx)
{
	if (!abi_bsd_i386(ctx->regs))
		return sizeof(struct __kernel_timespec);
	return abi_bsd_ops(ctx)->time64_32 ? sizeof(struct abi_bsd_ts64_32) :
					     sizeof(struct abi_bsd_ts32);
}
EXPORT_SYMBOL_GPL(abi_bsd_timespec_size);

int abi_bsd_get_timespec(struct abi_ctx *ctx, const void __user *u,
			 struct timespec64 *ts)
{
	if (!abi_user32(ctx->regs))
		return get_timespec64(ts, u);
	if (!abi_bsd_i386(ctx->regs)) {
		struct __kernel_timespec t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.tv_sec;
		ts->tv_nsec = abi_bsd_kts_nsec(&t);
		return 0;
	}
	if (abi_bsd_ops(ctx)->time64_32) {
		struct abi_bsd_ts64_32 t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.tv_sec;
		ts->tv_nsec = t.tv_nsec;
	} else {
		struct abi_bsd_ts32 t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.tv_sec;
		ts->tv_nsec = t.tv_nsec;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_get_timespec);

static int abi_bsd_put_timespec(struct abi_ctx *ctx, void __user *u,
				const struct timespec64 *ts)
{
	if (!abi_bsd_i386(ctx->regs)) {		/* (arm: as for 64 bits) */
		struct __kernel_timespec t = abi_bsd_kts(ts->tv_sec, ts->tv_nsec);

		return copy_to_user(u, &t, sizeof(t)) ? -EFAULT : 0;
	}
	if (abi_bsd_ops(ctx)->time64_32) {
		struct abi_bsd_ts64_32 t = { ts->tv_sec, ts->tv_nsec };

		return copy_to_user(u, &t, sizeof(t)) ? -EFAULT : 0;
	} else {
		struct abi_bsd_ts32 t = { ts->tv_sec, ts->tv_nsec };

		return copy_to_user(u, &t, sizeof(t)) ? -EFAULT : 0;
	}
}

/* nanosleep(const struct timespec *rqtp, struct timespec *rmtp) */
static long bsd_nanosleep_post(struct abi_ctx *ctx, long ret)
{
	struct timespec64 rem;

	if (ret != -EINTR || !ctx->args[1])
		return ret;
	if (get_timespec64(&rem, (void __user *)ctx->priv[1]) ||
	    abi_bsd_put_timespec(ctx, (void __user *)ctx->args[1], &rem))
		return -EFAULT;
	return ret;
}

long bsd_sys_nanosleep(struct abi_ctx *ctx)
{
	struct __kernel_timespec __user *g;
	struct timespec64 ts;

	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, __NR_nanosleep, ctx->args[0],
				   ctx->args[1]);
	if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[0], &ts))
		return -EFAULT;
	g = abi_gap(ctx, 2 * sizeof(*g));
	if (put_timespec64(&ts, g))
		return -EFAULT;
	ctx->priv[1] = (unsigned long)(g + 1);
	ctx->post = bsd_nanosleep_post;
	/* i386 clock_nanosleep_time64(CLOCK_MONOTONIC, 0, req, rem) */
	return abi_native4(ctx, ABI_NR_I386 + 407, CLOCK_MONOTONIC, 0,
			   (unsigned long)g, (unsigned long)(g + 1));
}
EXPORT_SYMBOL_GPL(bsd_sys_nanosleep);

long abi_bsd_set_tls(struct abi_ctx *ctx, unsigned long base)
{
#ifdef ABI_ARCH_ARM64
#ifdef CONFIG_COMPAT
	if (abi_user32(ctx->regs)) {
		/*
		 * arm's TPIDRURO: TPIDRRO_EL0, which the context switch
		 * loads from tp_value for a compat task (as Linux's compat
		 * set_tls; tp2_value is TPIDRURW there)
		 */
		preempt_disable();
		current->thread.uw.tp_value = (u32)base;
		write_sysreg((u32)base, tpidrro_el0);
		preempt_enable();
		return 0;
	}
#endif
	/* TPIDR_EL0, and the copy the context switch loads it from */
	preempt_disable();
	current->thread.uw.tp_value = base;
	write_sysreg(base, tpidr_el0);
	preempt_enable();
	return 0;
#elif defined(ABI_ARCH_MIPS)
	/* UserLocal (rdhwr $29), as Linux's own set_thread_area */
	return abi_native1(ctx, __NR_set_thread_area, base);
#elif defined(ABI_ARCH_SPARC)
	/* the thread pointer is %g7, which the core does not restore */
	ctx->regs->u_regs[UREG_G7] = abi_user32(ctx->regs) ? (u32)base : base;
	ctx->sv_x[UREG_G7] = ctx->regs->u_regs[UREG_G7];
	return 0;
#elif defined(ABI_ARCH_PPC)
	/* the thread pointer: r13 (r2 in 32-bit code), as clone() sets it */
	if (abi_user32(ctx->regs)) {
		ctx->regs->gpr[2] = (u32)base;
		ctx->sv_x[2] = (u32)base;
		return 0;
	}
	ctx->regs->gpr[13] = base;
	ctx->sv_x[13] = base;
	return 0;
#elif defined(ABI_ARCH_RISCV)
	/* the thread pointer is tp, which the core does not restore */
	ctx->regs->tp = base;
	ctx->sv_x[ABI_RV_TP] = base;
	return 0;
#else
	if (abi_user32(ctx->regs)) {
		abi32_set_gs((u32)base);
		return 0;
	}
	return abi_native2(ctx, __NR_arch_prctl, ARCH_SET_FS, base);
#endif
}
EXPORT_SYMBOL_GPL(abi_bsd_set_tls);

/* only for i386 programs: x86-64 ones read %fs with arch_prctl */
long abi_bsd_get_tls(struct abi_ctx *ctx, unsigned long *base)
{
#ifdef ABI_ARCH_ARM64
	*base = abi_user32(ctx->regs) ? current->thread.uw.tp_value :
					read_sysreg(tpidr_el0);
#elif defined(ABI_ARCH_MIPS)
	*base = current_thread_info()->tp_value;
#elif defined(ABI_ARCH_SPARC)
	*base = ctx->regs->u_regs[UREG_G7];
#elif defined(ABI_ARCH_PPC)
	*base = abi_user32(ctx->regs) ? ctx->regs->gpr[2] : ctx->regs->gpr[13];
#elif defined(ABI_ARCH_RISCV)
	*base = ctx->regs->tp;
#else
	*base = current->thread.gsbase;
#endif
	return 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_get_tls);

/*
 * Time in i386 programs.  Timeouts going in are read in the program's
 * form and handed to the i386 *_time64 calls as a 64-bit timespec in
 * the gap; times coming out are converted back in a post hook.
 */
void __user *abi_bsd_ts_in(struct abi_ctx *ctx, unsigned long uts)
{
	struct __kernel_timespec __user *g;
	struct timespec64 ts;

	if (!uts)
		return NULL;
	if (abi_bsd_get_timespec(ctx, (void __user *)uts, &ts))
		return ERR_PTR(-EFAULT);
	g = abi_gap(ctx, sizeof(*g));
	if (put_timespec64(&ts, g))
		return ERR_PTR(-EFAULT);
	return g;
}
EXPORT_SYMBOL_GPL(abi_bsd_ts_in);

/* priv[0]: the program's timespec, priv[1]: the gap's */
static long bsd_ts_out_post(struct abi_ctx *ctx, long ret)
{
	struct timespec64 ts;

	if (abi_is_error(ret) || !ctx->priv[0])
		return ret;
	if (get_timespec64(&ts, (void __user *)ctx->priv[1]) ||
	    abi_bsd_put_timespec(ctx, (void __user *)ctx->priv[0], &ts))
		return -EFAULT;
	return ret;
}

/* clock_gettime(id, ts) or clock_getres(id, ts), @id already Linux's */
long abi_bsd_clock(struct abi_ctx *ctx, bool res, int id, unsigned long uts)
{
	void __user *g;

	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, res ? __NR_clock_getres :
				   __NR_clock_gettime, id, uts);
	g = uts ? abi_gap(ctx, sizeof(struct __kernel_timespec)) : NULL;
	ctx->priv[0] = uts;
	ctx->priv[1] = (unsigned long)g;
	ctx->post = bsd_ts_out_post;
	return abi_native2(ctx, ABI_NR_I386 + (res ? 406 : 403), id,
			   (unsigned long)g);
}
EXPORT_SYMBOL_GPL(abi_bsd_clock);

/* ppoll(fds, nfds, ts, lset) with the Linux mask already in @gset */
long abi_bsd_ppoll(struct abi_ctx *ctx, void __user *gset)
{
	void __user *g;

	if (!abi_user32(ctx->regs))
		return abi_native5(ctx, __NR_ppoll, ctx->args[0], ctx->args[1],
				   ctx->args[2], (unsigned long)gset,
				   ABI_SIGSET_SIZE);
	/* a copy: the BSD timeout is const, Linux writes the rest back */
	g = abi_bsd_ts_in(ctx, ctx->args[2]);
	if (IS_ERR(g))
		return PTR_ERR(g);
	return abi_native5(ctx, ABI_NR_I386 + 414, ctx->args[0], ctx->args[1],
			   (unsigned long)g, (unsigned long)gset, 8);
}
EXPORT_SYMBOL_GPL(abi_bsd_ppoll);

/*
 * The calls below only need help when time_t is 64 bits in a 32-bit
 * program (NetBSD and OpenBSD on i386, every BSD on arm): there struct
 * timeval is { s64; s32 }, 12 bytes on i386 and 16 on arm (aligned),
 * where Linux's 32-bit calls use { s32; s32 }.
 */
static bool bsd_t64_32(struct abi_ctx *ctx)
{
	return abi_user32(ctx->regs) &&
	       (!IS_ENABLED(CONFIG_X86_64) || abi_bsd_ops(ctx)->time64_32);
}

#ifdef CONFIG_X86_64
struct bsd_tv64_32 {
	s64	tv_sec;
	s32	tv_usec;
} __packed __aligned(4);
#else
struct bsd_tv64_32 {
	s64	tv_sec;
	s32	tv_usec;
	u32	pad;
};
#endif
#define TV	sizeof(struct bsd_tv64_32)

static int tv_in(const void __user *u, struct old_timeval32 *tv)
{
	struct bsd_tv64_32 t;

	if (copy_from_user(&t, u, sizeof(t)))
		return -EFAULT;
	tv->tv_sec = t.tv_sec;
	tv->tv_usec = t.tv_usec;
	return 0;
}

static int tv_out(void __user *u, const struct old_timeval32 *tv)
{
	struct bsd_tv64_32 t = { tv->tv_sec, tv->tv_usec };

	return copy_to_user(u, &t, sizeof(t)) ? -EFAULT : 0;
}

/* gettimeofday(tv, tz) */
long bsd_sys_gettimeofday(struct abi_ctx *ctx)
{
	struct bsd_tv64_32 t;
	struct timespec64 now;

	if (!bsd_t64_32(ctx))
		return abi_native2(ctx, __NR_gettimeofday, ctx->args[0],
				   ctx->args[1]);
	ktime_get_real_ts64(&now);
	t.tv_sec = now.tv_sec;
	t.tv_usec = now.tv_nsec / NSEC_PER_USEC;
	if (ctx->args[0] &&
	    copy_to_user((void __user *)ctx->args[0], &t, sizeof(t)))
		return -EFAULT;
	if (ctx->args[1] && clear_user((void __user *)ctx->args[1], 8))
		return -EFAULT;
	return 0;
}
EXPORT_SYMBOL_GPL(bsd_sys_gettimeofday);

/*
 * struct rusage: two timevals and 14 longs; the Linux 32-bit one
 * (72 bytes) in the gap at priv[1] -> the program's (80 on i386, 88
 * on arm) at priv[0].
 */
static int bsd_rusage_out(unsigned long g, unsigned long u)
{
	struct { struct old_timeval32 ut, st; s32 rest[14]; } l;

	if (copy_from_user(&l, (void __user *)g, sizeof(l)) ||
	    tv_out((void __user *)u, &l.ut) ||
	    tv_out((void __user *)u + TV, &l.st) ||
	    copy_to_user((void __user *)u + 2 * TV, l.rest, sizeof(l.rest)))
		return -EFAULT;
	return 0;
}

static long bsd_getrusage_post(struct abi_ctx *ctx, long ret)
{
	if (abi_is_error(ret))
		return ret;
	return bsd_rusage_out(ctx->priv[1], ctx->priv[0]) ? -EFAULT : ret;
}

long bsd_sys_getrusage(struct abi_ctx *ctx)
{
	void __user *g;

	if (!bsd_t64_32(ctx) || !ctx->args[1])
		return abi_native2(ctx, __NR_getrusage, ctx->args[0],
				   ctx->args[1]);
	g = abi_gap(ctx, 72);
	ctx->priv[0] = ctx->args[1];
	ctx->priv[1] = (unsigned long)g;
	ctx->post = bsd_getrusage_post;
	return abi_native2(ctx, __NR_getrusage, ctx->args[0],
			   (unsigned long)g);
}
EXPORT_SYMBOL_GPL(bsd_sys_getrusage);

/* wait4's rusage, when bsd_sys_wait4() put it in the gap */
unsigned long abi_bsd_wait4_rusage(struct abi_ctx *ctx)
{
	if (!bsd_t64_32(ctx) || !ctx->args[3])
		return ctx->args[3];
	ctx->priv[0] = ctx->args[3];
	ctx->priv[1] = (unsigned long)abi_gap(ctx, 72);
	return ctx->priv[1];
}
EXPORT_SYMBOL_GPL(abi_bsd_wait4_rusage);

int abi_bsd_wait4_rusage_post(struct abi_ctx *ctx)
{
	if (!bsd_t64_32(ctx) || !ctx->args[3])
		return 0;
	return bsd_rusage_out(ctx->priv[1], ctx->priv[0]);
}
EXPORT_SYMBOL_GPL(abi_bsd_wait4_rusage_post);

/* select(nd, in, ou, ex, tv): the remaining time is written back */
static long bsd_select_post(struct abi_ctx *ctx, long ret)
{
	struct old_timeval32 tv;

	if (abi_is_error(ret) || !ctx->args[4])
		return ret;
	if (copy_from_user(&tv, (void __user *)ctx->priv[1], sizeof(tv)) ||
	    tv_out((void __user *)ctx->args[4], &tv))
		return -EFAULT;
	return ret;
}

long bsd_sys_select(struct abi_ctx *ctx)
{
	struct old_timeval32 tv, __user *g = NULL;

	if (!bsd_t64_32(ctx))
		return abi_native(ctx, __NR_select, ctx->args[0], ctx->args[1],
				  ctx->args[2], ctx->args[3], ctx->args[4], 0);
	if (ctx->args[4]) {
		if (tv_in((void __user *)ctx->args[4], &tv))
			return -EFAULT;
		g = abi_gap(ctx, sizeof(tv));
		if (copy_to_user(g, &tv, sizeof(tv)))
			return -EFAULT;
	}
	ctx->priv[1] = (unsigned long)g;
	ctx->post = bsd_select_post;
	/* i386 _newselect */
	return abi_native(ctx, ABI_NR_I386 + 142, ctx->args[0], ctx->args[1],
			  ctx->args[2], ctx->args[3], (unsigned long)g, 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_select);

/* getitimer(which, itv), setitimer(which, itv, oitv): two timevals */
static long bsd_itimer_post(struct abi_ctx *ctx, long ret)
{
	struct old_timeval32 tv[2];
	unsigned long u = ctx->priv[0];

	if (abi_is_error(ret) || !u)
		return ret;
	if (copy_from_user(tv, (void __user *)ctx->priv[1], sizeof(tv)) ||
	    tv_out((void __user *)u, &tv[0]) ||
	    tv_out((void __user *)u + TV, &tv[1]))
		return -EFAULT;
	return ret;
}

long bsd_sys_getitimer(struct abi_ctx *ctx)
{
	void __user *g;

	if (!bsd_t64_32(ctx) || !ctx->args[1])
		return abi_native2(ctx, __NR_getitimer, ctx->args[0],
				   ctx->args[1]);
	g = abi_gap(ctx, 2 * sizeof(struct old_timeval32));
	ctx->priv[0] = ctx->args[1];
	ctx->priv[1] = (unsigned long)g;
	ctx->post = bsd_itimer_post;
	return abi_native2(ctx, __NR_getitimer, ctx->args[0],
			   (unsigned long)g);
}
EXPORT_SYMBOL_GPL(bsd_sys_getitimer);

long bsd_sys_setitimer(struct abi_ctx *ctx)
{
	struct old_timeval32 tv[2], __user *gn = NULL, __user *go = NULL;

	if (!bsd_t64_32(ctx))
		return abi_native3(ctx, __NR_setitimer, ctx->args[0],
				   ctx->args[1], ctx->args[2]);
	if (ctx->args[1]) {
		if (tv_in((void __user *)ctx->args[1], &tv[0]) ||
		    tv_in((void __user *)ctx->args[1] + TV, &tv[1]))
			return -EFAULT;
		gn = abi_gap(ctx, sizeof(tv));
		if (copy_to_user(gn, tv, sizeof(tv)))
			return -EFAULT;
	}
	if (ctx->args[2])
		go = abi_gap(ctx, sizeof(tv));
	ctx->priv[0] = ctx->args[2];
	ctx->priv[1] = (unsigned long)go;
	ctx->post = bsd_itimer_post;
	return abi_native3(ctx, __NR_setitimer, ctx->args[0],
			   (unsigned long)gn, (unsigned long)go);
}
EXPORT_SYMBOL_GPL(bsd_sys_setitimer);

/*
 * statfs() of a path (@upath) or a descriptor, answered here and left
 * in the gap at @g as an x86-64 struct statfs for the personality's
 * converter: the same for i386 programs, whose native statfs has
 * another layout.
 */
long abi_bsd_statfs(int fd, unsigned long upath, void __user *g)
{
	struct kstatfs k;
	struct statfs s = { };
	struct path path;
	long ret;

	if (upath) {
		ret = user_path_at(AT_FDCWD, (const char __user *)upath,
				   LOOKUP_FOLLOW, &path);
		if (ret)
			return ret;
		ret = vfs_statfs(&path, &k);
		path_put(&path);
	} else {
		CLASS(fd, f)(fd);

		if (fd_empty(f))
			return -EBADF;
		ret = vfs_statfs(&fd_file(f)->f_path, &k);
	}
	if (ret)
		return ret;
	s.f_type = k.f_type;
	s.f_bsize = k.f_bsize;
	s.f_blocks = k.f_blocks;
	s.f_bfree = k.f_bfree;
	s.f_bavail = k.f_bavail;
	s.f_files = k.f_files;
	s.f_ffree = k.f_ffree;
	memcpy(&s.f_fsid, &k.f_fsid, sizeof(s.f_fsid));
	s.f_namelen = k.f_namelen;
	s.f_frsize = k.f_frsize;
	s.f_flags = k.f_flags;
	return copy_to_user(g, &s, sizeof(s)) ? -EFAULT : 0;
}
EXPORT_SYMBOL_GPL(abi_bsd_statfs);

/*
 * More calls that carry times: utimes, futimes and lutimes (as
 * utimensat), clock_settime and settimeofday, pselect, sigtimedwait and
 * the POSIX timers.  Each reads and writes the program's timeval and
 * timespec (abi_bsd_get_timespec and its kind); 32-bit programs get
 * the *_time64 calls, which every 32-bit Linux ABI numbers alike.
 */
static int bsd_get_timeval(struct abi_ctx *ctx, const void __user *u,
			   struct timespec64 *ts)
{
	if (!abi_user32(ctx->regs)) {
		/*
		 * { s64 sec; usec }, the usec a long (FreeBSD, OpenBSD) or an
		 * int followed by padding (NetBSD): the long when it is a
		 * usec, else the int, which on a big-endian machine is its
		 * upper half
		 */
		struct { s64 sec; union { s64 l; s32 i; }; } t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.sec;
		ts->tv_nsec = (t.l >= 0 && t.l < USEC_PER_SEC ? t.l : t.i) *
			      NSEC_PER_USEC;
	} else if (bsd_t64_32(ctx)) {
		struct bsd_tv64_32 t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.tv_sec;
		ts->tv_nsec = t.tv_usec * NSEC_PER_USEC;
	} else {
		struct old_timeval32 t;

		if (copy_from_user(&t, u, sizeof(t)))
			return -EFAULT;
		ts->tv_sec = t.tv_sec;
		ts->tv_nsec = t.tv_usec * NSEC_PER_USEC;
	}
	if (ts->tv_nsec < 0 || ts->tv_nsec >= NSEC_PER_SEC)
		return -EINVAL;
	return 0;
}

static size_t bsd_timeval_size(struct abi_ctx *ctx)
{
	if (!abi_user32(ctx->regs))
		return sizeof(struct __kernel_old_timeval);
	return bsd_t64_32(ctx) ? TV : sizeof(struct old_timeval32);
}

/* utimes(path, tv[2]) as utimensat(dfd, path, ts, flags) */
static long bsd_utimes_at(struct abi_ctx *ctx, int dfd, unsigned long path,
			  unsigned long utv, int flags)
{
	struct __kernel_timespec ts[2];
	void __user *gts = NULL;
	int i, err;

	if (utv) {
		for (i = 0; i < 2; i++) {
			struct timespec64 t;

			err = bsd_get_timeval(ctx, (void __user *)utv +
					      i * bsd_timeval_size(ctx), &t);
			if (err)
				return err;
			ts[i].tv_sec = t.tv_sec;
			ts[i].tv_nsec = t.tv_nsec;
		}
		gts = abi_gap(ctx, sizeof(ts));
		if (copy_to_user(gts, ts, sizeof(ts)))
			return -EFAULT;
	}
	return abi_native4(ctx, abi_user32(ctx->regs) ? ABI_NR_I386 + 412 :
			   __NR_utimensat, dfd, path, (unsigned long)gts, flags);
}

long bsd_sys_utimes(struct abi_ctx *ctx)
{
	return bsd_utimes_at(ctx, AT_FDCWD, ctx->args[0], ctx->args[1], 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_utimes);

long bsd_sys_lutimes(struct abi_ctx *ctx)
{
	return bsd_utimes_at(ctx, AT_FDCWD, ctx->args[0], ctx->args[1],
			     AT_SYMLINK_NOFOLLOW);
}
EXPORT_SYMBOL_GPL(bsd_sys_lutimes);

/* futimes(fd, tv[2]): utimensat with no path works on the fd itself */
long bsd_sys_futimes(struct abi_ctx *ctx)
{
	return bsd_utimes_at(ctx, ctx->args[0], 0, ctx->args[1], 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_futimes);

/* clock_settime(id, ts) with @id already Linux's */
long abi_bsd_clock_settime(struct abi_ctx *ctx, int id, unsigned long uts)
{
	void __user *g;

	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, __NR_clock_settime, id, uts);
	g = abi_bsd_ts_in(ctx, uts);
	if (IS_ERR(g))
		return PTR_ERR(g);
	return abi_native2(ctx, ABI_NR_I386 + 404, id, (unsigned long)g);
}
EXPORT_SYMBOL_GPL(abi_bsd_clock_settime);

/* settimeofday(tv, tz); a 32-bit program's timezone is ignored */
long bsd_sys_settimeofday(struct abi_ctx *ctx)
{
	struct __kernel_timespec __user *g;
	struct timespec64 ts;
	int err;

	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, __NR_settimeofday, ctx->args[0],
				   ctx->args[1]);
	if (!ctx->args[0])
		return 0;
	err = bsd_get_timeval(ctx, (void __user *)ctx->args[0], &ts);
	if (err)
		return err;
	g = abi_gap(ctx, sizeof(*g));
	if (put_timespec64(&ts, g))
		return -EFAULT;
	return abi_native2(ctx, ABI_NR_I386 + 404, CLOCK_REALTIME,
			   (unsigned long)g);
}
EXPORT_SYMBOL_GPL(bsd_sys_settimeofday);

/*
 * pselect(nd, in, ou, ex, ts, mask) with the mask already converted
 * (@lmask NULL for none)
 */
long abi_bsd_pselect(struct abi_ctx *ctx, const u64 *lmask)
{
	struct { u64 set; u64 size; } __user *garg = NULL, arg;
	u64 __user *gset;

	if (lmask) {
		gset = abi_gap_sigset(ctx);
		garg = abi_gap(ctx, sizeof(arg));
		arg.set = (unsigned long)gset;
		arg.size = ABI_SIGSET_SIZE;
		if (abi_put_lsigset(ctx, *lmask, gset) ||
		    copy_to_user(garg, &arg, sizeof(arg)))
			return -EFAULT;
	}
	if (abi_user32(ctx->regs)) {
		/* pselect6_time64: a 64-bit timespec, { u32 set, size } */
		void __user *g = abi_bsd_ts_in(ctx, ctx->args[4]);
		u32 __user *g32 = NULL;

		if (IS_ERR(g))
			return PTR_ERR(g);
		if (garg) {
			g32 = abi_gap(ctx, 2 * sizeof(u32));
			if (put_user((u32)arg.set, g32) ||
			    put_user((u32)ABI_SIGSET_SIZE, g32 + 1))
				return -EFAULT;
		}
		return abi_native(ctx, ABI_NR_I386 + 413, ctx->args[0],
				  ctx->args[1], ctx->args[2], ctx->args[3],
				  (unsigned long)g, (unsigned long)g32);
	}
	return abi_native(ctx, __NR_pselect6, ctx->args[0], ctx->args[1],
			  ctx->args[2], ctx->args[3], ctx->args[4],
			  (unsigned long)garg);
}
EXPORT_SYMBOL_GPL(abi_bsd_pselect);

/*
 * sigtimedwait(set, info, timeout): Linux's siginfo comes back in the
 * gap (the compat one for a 32-bit program), and the personality's
 * @put writes the BSD one from what it holds.
 */
static long bsd_sigtimedwait_post(struct abi_ctx *ctx, long ret)
{
	abi_bsd_siput_t put = (abi_bsd_siput_t)ctx->priv[3];
	struct abi_bsd_si si = { };
	void __user *g = (void __user *)ctx->priv[2];
	unsigned int u = abi_user32(ctx->regs) ? 12 : 16;
	s32 w[3];

	if (abi_is_error(ret) || ret <= 0)
		return ret;
	si.sig = abi_bsd_sig_from_linux(ret);
	if (!ctx->priv[1])
		return si.sig;
	if (copy_from_user(w, g, sizeof(w)) ||
	    get_user(si.pid, (s32 __user *)(g + u)) ||
	    get_user(si.uid, (u32 __user *)(g + u + 4)))
		return -EFAULT;
#ifdef __ARCH_HAS_SWAPPED_SIGINFO
	si.code = w[1];
	si.errno_ = w[2];
#else
	si.errno_ = w[1];
	si.code = w[2];
#endif
	if (abi_user32(ctx->regs)) {
		u32 v;

		if (get_user(v, (u32 __user *)(g + u + 8)))
			return -EFAULT;
		si.value = v;
		si.status = v;
	} else {
		u64 v;

		if (get_user(v, (u64 __user *)(g + u + 8)))
			return -EFAULT;
		si.value = v;
		si.status = (s32)v;
	}
	if (ret == SIGCHLD && si.code != CLD_EXITED)
		si.status = abi_bsd_sig_from_linux(si.status);
	return put(ctx, (void __user *)ctx->priv[1], &si) ? -EFAULT : si.sig;
}

long abi_bsd_sigtimedwait(struct abi_ctx *ctx, u64 lset, unsigned long uinfo,
			  unsigned long uts, abi_bsd_siput_t put)
{
	u64 __user *gset = abi_gap_sigset(ctx);
	void __user *ginfo = abi_gap(ctx, 128);
	void __user *g = (void __user *)uts;

	if (abi_put_lsigset(ctx, lset, gset))
		return -EFAULT;
	ctx->priv[1] = uinfo;
	ctx->priv[2] = (unsigned long)ginfo;
	ctx->priv[3] = (unsigned long)put;
	ctx->post = bsd_sigtimedwait_post;
	ctx->flags |= ABI_F_NORESTART;
	if (!abi_user32(ctx->regs))
		return abi_native4(ctx, __NR_rt_sigtimedwait,
				   (unsigned long)gset, (unsigned long)ginfo,
				   uts, ABI_SIGSET_SIZE);
	g = abi_bsd_ts_in(ctx, uts);
	if (IS_ERR(g))
		return PTR_ERR(g);
	return abi_native4(ctx, ABI_NR_I386 + 421, (unsigned long)gset,
			   (unsigned long)ginfo, (unsigned long)g,
			   ABI_SIGSET_SIZE);
}
EXPORT_SYMBOL_GPL(abi_bsd_sigtimedwait);

/* the BSD codes of a Linux si_code (SI_USER etc.; the others agree) */
int abi_bsd_si_code(int code, const int *bsd)
{
	switch (code) {
	case SI_USER:		return bsd[0];
	case SI_QUEUE:		return bsd[1];
	case SI_TIMER:		return bsd[2];
	case SI_MESGQ:		return bsd[3];
	case SI_ASYNCIO:	return bsd[4];
	case SI_TKILL:		return bsd[5];
	case SI_KERNEL:		return bsd[6];
	}
	return code < 0 ? bsd[0] : code;
}
EXPORT_SYMBOL_GPL(abi_bsd_si_code);

/*
 * POSIX timers (NetBSD's timer_*, FreeBSD's ktimer_*): the sigevent
 * starts { int notify; int signo; union sigval value; } on both, with
 * SIGEV_NONE 0 and SIGEV_SIGNAL 1; a timer is an int, as on Linux.
 */
long abi_bsd_timer_create(struct abi_ctx *ctx, int id, unsigned long uevp,
			  unsigned long utimer)
{
	void __user *g = NULL;
	s32 ev[2];

	if (uevp) {
		u8 lev[64] = { };
		int notify, sig;

		if (copy_from_user(ev, (void __user *)uevp, sizeof(ev)))
			return -EFAULT;
		switch (ev[0]) {
		case 0:
			notify = SIGEV_NONE;
			break;
		case 1:
			notify = SIGEV_SIGNAL;
			break;
		default:	/* (SIGEV_THREAD is libc's) */
			return -EINVAL;
		}
		sig = notify == SIGEV_SIGNAL ? abi_bsd_sig_to_linux(ev[1]) : 0;
		if (sig < 0 || (notify == SIGEV_SIGNAL && !sig))
			return -EINVAL;
		if (abi_user32(ctx->regs)) {
			/* compat_sigevent: { u32 value; signo; notify } */
			u32 v;

			if (get_user(v, (u32 __user *)(uevp + 8)))
				return -EFAULT;
			memcpy(lev, &v, 4);
			memcpy(lev + 4, &sig, 4);
			memcpy(lev + 8, &notify, 4);
		} else {
			u64 v;

			if (get_user(v, (u64 __user *)(uevp + 8)))
				return -EFAULT;
			memcpy(lev, &v, 8);
			memcpy(lev + 8, &sig, 4);
			memcpy(lev + 12, &notify, 4);
		}
		g = abi_gap(ctx, sizeof(lev));
		if (copy_to_user(g, lev, sizeof(lev)))
			return -EFAULT;
	}
	return abi_native3(ctx, __NR_timer_create, id, (unsigned long)g, utimer);
}
EXPORT_SYMBOL_GPL(abi_bsd_timer_create);

/* an itimerspec in the gap at priv[1] -> the program's at priv[0] */
static long bsd_its_out_post(struct abi_ctx *ctx, long ret)
{
	size_t n = abi_bsd_timespec_size(ctx);
	struct timespec64 ts;
	int i;

	if (abi_is_error(ret) || !ctx->priv[0])
		return ret;
	for (i = 0; i < 2; i++)
		if (get_timespec64(&ts, (void __user *)ctx->priv[1] +
				   i * sizeof(struct __kernel_timespec)) ||
		    abi_bsd_put_timespec(ctx, (void __user *)ctx->priv[0] +
					 i * n, &ts))
			return -EFAULT;
	return ret;
}

/* timer_settime(timer, flags, new, old); TIMER_ABSTIME is 1 on all */
long bsd_sys_timer_settime(struct abi_ctx *ctx)
{
	struct __kernel_timespec __user *g;
	size_t n = abi_bsd_timespec_size(ctx);
	struct timespec64 ts;
	int i;

	if (!abi_user32(ctx->regs))
		return abi_native4(ctx, __NR_timer_settime, ctx->args[0],
				   ctx->args[1] & 1, ctx->args[2],
				   ctx->args[3]);
	g = abi_gap(ctx, 4 * sizeof(*g));
	for (i = 0; i < 2; i++)
		if (abi_bsd_get_timespec(ctx, (void __user *)ctx->args[2] +
					 i * n, &ts) ||
		    put_timespec64(&ts, g + i))
			return -EFAULT;
	ctx->priv[0] = ctx->args[3];
	ctx->priv[1] = (unsigned long)(g + 2);
	ctx->post = bsd_its_out_post;
	return abi_native4(ctx, ABI_NR_I386 + 409, ctx->args[0],
			   ctx->args[1] & 1, (unsigned long)g,
			   ctx->args[3] ? (unsigned long)(g + 2) : 0);
}
EXPORT_SYMBOL_GPL(bsd_sys_timer_settime);

/* timer_gettime(timer, value) */
long bsd_sys_timer_gettime(struct abi_ctx *ctx)
{
	void __user *g;

	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, __NR_timer_gettime, ctx->args[0],
				   ctx->args[1]);
	g = abi_gap(ctx, 2 * sizeof(struct __kernel_timespec));
	ctx->priv[0] = ctx->args[1];
	ctx->priv[1] = (unsigned long)g;
	ctx->post = bsd_its_out_post;
	return abi_native2(ctx, ABI_NR_I386 + 408, ctx->args[0],
			   (unsigned long)g);
}
EXPORT_SYMBOL_GPL(bsd_sys_timer_gettime);
