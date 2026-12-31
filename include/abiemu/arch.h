/* SPDX-License-Identifier: GPL-2.0 */
/*
 * abiemu - what the core needs to know about the CPU: where the system
 * call number, the arguments, the result, the stack pointer and the
 * program counter are kept in struct pt_regs, and how Linux is told to
 * skip a system call.  One section per architecture.
 */
#ifndef _ABIEMU_ARCH_H
#define _ABIEMU_ARCH_H

#include <linux/ptrace.h>
#include <linux/string.h>

#if defined(CONFIG_X86_64)

#define ABI_ARCH_X86_64		1
#define ABI_ARCH_NAME		"amd64"
/* bytes of the system call instruction ("syscall", "int $0x80") */
#define ABI_SC_INSN_LEN		2
/* below the user stack pointer that a native call may not touch */
#define ABI_REDZONE		128

/* the length of the call instruction of this task */
static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->orig_ax; }
static inline void abi_regs_skip(struct pt_regs *r)		{ r->orig_ax = -1; }
static inline unsigned long abi_regs_sp(struct pt_regs *r)	{ return r->sp; }
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v) { r->sp = v; }
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->ip; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->ip = v; }
static inline unsigned long abi_regs_ret(struct pt_regs *r)	{ return r->ax; }
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v) { r->ax = v; }
/* the first argument of a Linux signal handler (the signal number) */
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->di; }

/* user registers a native call may change, saved at entry */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_di, sv_si, sv_dx, sv_r10, sv_r8, sv_r9, \
		      sv_bx, sv_cx, sv_bp;	/* 32-bit */

#elif defined(CONFIG_ARM64)

#include <asm/syscall.h>

#define ABI_ARCH_ARM64		1
#define ABI_ARCH_NAME		"arm64"
#define ABI_SC_INSN_LEN		4	/* svc #0 */
#define ABI_REDZONE		0

/* PSTATE.C: the BSDs' error flag, as CF is on x86 */
#define ABI_PSR_C		0x20000000UL

/*
 * 32-bit (AArch32) tasks, which a CONFIG_COMPAT kernel runs: their sp
 * is r13 (compat_sp), and their svc is 2 bytes long in Thumb state.
 */
#ifdef CONFIG_COMPAT
#define abi_arch_user32(r)	compat_user_mode(r)
#define abi_arch_thumb(r)	compat_thumb_mode(r)
#else
#define abi_arch_user32(r)	false
#define abi_arch_thumb(r)	false
#endif

static inline unsigned int abi_sc_insn_len(struct pt_regs *r)
{
	return abi_arch_thumb(r) ? 2 : ABI_SC_INSN_LEN;
}
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->syscallno; }
static inline void abi_regs_skip(struct pt_regs *r)		{ r->syscallno = NO_SYSCALL; }
static inline unsigned long abi_regs_sp(struct pt_regs *r)
{
	return abi_arch_user32(r) ? r->regs[13] : r->sp;
}
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v)
{
	if (abi_arch_user32(r))
		r->regs[13] = v;
	else
		r->sp = v;
}
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->pc; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->pc = v; }
static inline unsigned long abi_regs_ret(struct pt_regs *r)	{ return r->regs[0]; }
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v) { r->regs[0] = v; }
/* at a system call's entry; x0 is -ENOSYS already if x8 happened to be -1 */
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->orig_x0; }

/*
 * x0-x17 as they were at the svc: arguments (x0-x7), the number
 * (x8, NetBSD's x17) and the rest of the scratch registers, which the
 * foreign kernels preserve and a native call may not.
 */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_x[18];

#elif defined(CONFIG_MIPS) && defined(CONFIG_64BIT)

#include <linux/sched/task_stack.h>
#include <asm/syscall.h>

#define ABI_ARCH_MIPS		1
#ifdef CONFIG_CPU_LITTLE_ENDIAN
#define ABI_ARCH_NAME		"mips64el"
#else
#define ABI_ARCH_NAME		"mips64"
#endif
#define ABI_SC_INSN_LEN		4	/* syscall */
/*
 * Plan 9's spim call stub raises sp by 4 around "syscall", so the word
 * below it is the caller's saved return address
 */
#define ABI_REDZONE		16

/*
 * Every system call, from any ABI, enters through the o32 handler,
 * which hands the numbers outside its range on to n32 and n64: a
 * foreign number ends up in the n64 path, whose sys_enter tracepoint
 * comes before its range check.  The number is in v0 ($2) and in
 * thread_info->syscall, which decides whether the call is skipped.
 *
 * A 32-bit (n32 or o32) task's native calls must reach the n32 or o32
 * tables, which the n64 path cannot: the core skips the foreign call
 * and has the task issue the native one from its syscall instruction
 * (see "re-issue" in core/syscall.c).
 */
#define abi_arch_user32(r)	test_thread_flag(TIF_32BIT_ADDR)
/* (o32 tasks have 32-bit registers too; n32 ones 64-bit registers) */
static inline bool abi_mips_o32(void)	{ return test_thread_flag(TIF_32BIT_REGS); }

static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->regs[2]; }
/*
 * Skip the call (at sys_enter), and keep the kernel's restart logic
 * out of it ($0 holds the number to restart a failed call with).
 * A skipped call gets -ENOSYS from syscall_trace_enter() after the
 * tracepoint: the core puts its own result back at sys_exit.
 */
static inline void abi_regs_skip(struct pt_regs *r)
{
	r->regs[0] = 0;
	if (r == current_pt_regs())
		current_thread_info()->syscall = -1;
}
static inline unsigned long abi_regs_sp(struct pt_regs *r)	{ return r->regs[29]; }
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v) { r->regs[29] = v; }
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->cp0_epc; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->cp0_epc = v; }
/* (a Linux result: v0, with a3 the error flag; see abi_mips_ret()) */
static inline unsigned long abi_regs_ret(struct pt_regs *r)	{ return r->regs[2]; }
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v)
{
	if (IS_ERR_VALUE(v)) {
		r->regs[2] = -v;
		r->regs[7] = 1;
	} else {
		r->regs[2] = v;
		r->regs[7] = 0;
	}
}
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->regs[4]; }

/*
 * All 32 registers as they were at the syscall, indexed by number;
 * sv_res: v0, v1 and a3 as a call emulated at sys_enter left them,
 * put back at sys_exit (sv_fix set).  sv_re*: a native call of a 32-bit
 * task, which it issues itself (sv_reissue: ABI_RE_*): the number, the
 * arguments, the syscall instruction and the blocked mask meanwhile.
 */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_x[32], sv_res[3]; \
	bool sv_fix; \
	u8 sv_reissue; \
	long sv_rnr; \
	unsigned long sv_ra[6], sv_rpc; \
	sigset_t sv_rmask;

#define ABI_RE_PENDING		1	/* skipped; issue it at sys_exit */
#define ABI_RE_ISSUED		2	/* back in user space to issue it */
#define ABI_RE_RUNNING		3	/* passed sys_enter */

/* the one call n64 has only in a newer form (core/legacy.c) */
#include <asm/unistd.h>
#define ABI_NR_LEGACY		0x20000
#define __NR_vfork		(ABI_NR_LEGACY + 5)
#define __NR_select		__NR__newselect

#elif defined(CONFIG_SPARC64)

#include <linux/sched/task_stack.h>
#include <asm/pstate.h>

#define ABI_ARCH_SPARC		1
#define ABI_ARCH_NAME		"sparc64"
/*
 * The foreign systems trap with other numbers than Linux's ("t 0" on
 * the BSDs): those traps end in bad_trap(), where core/sparc.c catches
 * them and sends the task through a Linux system call trap in the
 * trampoline page (see there).  At sys_enter tpc is that trap and tnpc
 * where the foreign program goes on, which the core calls the pc:
 * "pc - 4" is then the foreign trap, as on mips.
 */
#define ABI_SC_INSN_LEN		4
#define ABI_REDZONE		0

#define abi_arch_user32(r)	test_thread_flag(TIF_32BIT)

static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->u_regs[UREG_G1]; }
/*
 * Skip the call: after the tracepoint the entry reloads %g1 from the
 * frame and fails a number out of range with -ENOSYS; the core puts its
 * own result back at sys_exit (sv_fix).  TSTATE_SYSCALL keeps the
 * kernel's restart logic in do_signal() away.
 */
static inline void abi_regs_skip(struct pt_regs *r)
{
	r->u_regs[UREG_G1] = ~0UL;
	r->tstate &= ~TSTATE_SYSCALL;
}
/* the real stack pointer: %o6 is biased by 2047 in 64-bit code */
static inline unsigned long abi_regs_sp(struct pt_regs *r)
{
	if (abi_arch_user32(r))
		return (u32)r->u_regs[UREG_FP];
	return r->u_regs[UREG_FP] + STACK_BIAS;
}
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v)
{
	r->u_regs[UREG_FP] = abi_arch_user32(r) ? v : v - STACK_BIAS;
}
/*
 * The pc: where the task goes on.  A system call returns to tnpc (as
 * pc, with tnpc + 4 after it), and the entry reads tnpc before
 * sys_exit: a pc set there is applied by core/sparc.c later.
 */
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->tnpc; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v)
{
	r->tpc = v - 4;
	r->tnpc = v;
}
/* (a Linux result: %o0, positive with the carry set for an error) */
#define ABI_TSTATE_CARRY	(TSTATE_ICARRY | TSTATE_XCARRY)
static inline unsigned long abi_regs_ret(struct pt_regs *r)
{
	if (r->tstate & ABI_TSTATE_CARRY)
		return -r->u_regs[UREG_I0];
	return r->u_regs[UREG_I0];
}
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v)
{
	if (IS_ERR_VALUE(v)) {
		r->u_regs[UREG_I0] = -v;
		r->tstate |= ABI_TSTATE_CARRY;
	} else {
		r->u_regs[UREG_I0] = v;
		r->tstate &= ~ABI_TSTATE_CARRY;
	}
}
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->u_regs[UREG_I0]; }

/*
 * sv_x: the 16 registers of pt_regs (%g0-%g7, %o0-%o7) and the
 * condition codes as they were at the trap.  sv_res: %o0, %o1 and the
 * carry of a call emulated at sys_enter, put back at sys_exit (sv_fix).
 * sv_tpc/sv_tnpc: the foreign trap and its tnpc (core/sparc.c).
 * sv_gret: where the call returns on success, if not to the pc (the
 * BSDs' SYSCALL_G2RFLAG), set by the personality's decode.
 */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_x[16], sv_tstate, sv_res[3]; \
	bool sv_fix; \
	unsigned long sv_tpc, sv_tnpc, sv_gret; \
	struct callback_head sv_cb; \
	unsigned long sv_newtpc, sv_newtnpc; \
	bool sv_cbq;

#elif defined(CONFIG_PPC64)

#include <linux/sched/task_stack.h>
#include <asm/unistd.h>

#define ABI_ARCH_PPC		1
#ifdef CONFIG_CPU_LITTLE_ENDIAN
#define ABI_ARCH_NAME		"ppc64le"
#else
#define ABI_ARCH_NAME		"ppc64"
#endif
#define ABI_SC_INSN_LEN		4	/* sc */
/* the ELF ABIs' red zone below the stack pointer */
#define ABI_REDZONE		512

#define abi_arch_user32(r)	test_thread_flag(TIF_32BIT)

/* CR0[SO]: the error flag of a system call, Linux's and the BSDs' */
#define ABI_PPC_SO		0x10000000UL

/*
 * The entry skips the sys_enter tracepoint for a number of Linux's
 * range (r0 >= NR_syscalls): a kprobe on do_syscall_trace_enter()
 * (core/ppc.c) moves such a foreign number into regs->result, marked
 * in regs->dsisr, and puts a valid one (0) in r0 meanwhile.  Neither
 * field means anything at a system call.
 */
#define ABI_PPC_NR_STASHED	0x61626965UL	/* "abie" */
/* a new child's r3, kept in orig_gpr3 until its sys_exit (core) */
#define ABI_PPC_CHILD		0x6368696cUL	/* "chil" */
static inline unsigned long abi_regs_nr(struct pt_regs *r)
{
	return r->dsisr == ABI_PPC_NR_STASHED ? r->result : r->gpr[0];
}
static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
/*
 * Skip the call: at sys_enter an invalid number in r0 makes the entry
 * return r3 as the result (the core puts its own back at sys_exit);
 * the trap's "no restart" bit keeps do_signal() out of it.  r0 is a
 * user register again by sys_exit: what it held is kept in regs->dar
 * and put back there (core/ppc.c).
 */
static inline void abi_regs_skip(struct pt_regs *r)
{
	if (r->gpr[0] != ~0UL)
		r->dar = r->gpr[0];
	r->gpr[0] = ~0UL;
	set_trap_norestart(r);
}
static inline unsigned long abi_regs_sp(struct pt_regs *r)	{ return r->gpr[1]; }
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v) { r->gpr[1] = v; }
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->nip; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->nip = v; }
/* (a Linux result: r3, positive with CR0[SO] set for an error) */
static inline unsigned long abi_regs_ret(struct pt_regs *r)
{
	if (r->ccr & ABI_PPC_SO)
		return -r->gpr[3];
	return r->gpr[3];
}
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v)
{
	if (IS_ERR_VALUE(v)) {
		r->gpr[3] = -v;
		r->ccr |= ABI_PPC_SO;
	} else {
		r->gpr[3] = v;
		r->ccr &= ~ABI_PPC_SO;
	}
}
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->gpr[3]; }

/*
 * sv_x: the 32 registers as they were at the sc (r0 the foreign
 * number, also when stashed), sv_ccr/ctr/xer the others a native call
 * may change.  sv_res: r3 and CR0[SO] of a call emulated at sys_enter,
 * put back at sys_exit (sv_fix).  sv_hi: r9-r12 just before the sc at
 * sv_hi_pc - 4, which the entry loses (see core/ppc.c); sv_hi_ok when
 * they are this call's, sv_hi_li when a "li r0,N" comes before the sc.
 */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_x[32], sv_ccr, sv_ctr, sv_xer, sv_res[2]; \
	unsigned long sv_hi[4], sv_hi_pc; \
	bool sv_fix, sv_hi_ok, sv_hi_li;

/* r9-r12 of a 32-bit program's call, see core/ppc.c */
struct file;
struct abi_ctx;
void abi_ppc_watch_file(struct file *file);
void abi_ppc_sigreturn_hi(struct abi_ctx *ctx, unsigned long pc,
			  const unsigned long hi[4]);

/* Linux's select() is _newselect on ppc64 (select is ni_syscall there) */
#undef __NR_select
#define __NR_select		__NR__newselect

#elif defined(CONFIG_RISCV) && defined(CONFIG_64BIT)

#include <asm/csr.h>

#include <linux/sched/task_stack.h>	/* (current_pt_regs) */
#define ABI_ARCH_RISCV		1
#define ABI_ARCH_NAME		"riscv64"
#define ABI_SC_INSN_LEN		4	/* ecall */
#define ABI_REDZONE		0

#define abi_arch_user32(r)	false

/*
 * The first 32 words of struct pt_regs: epc, then x1-x31 (ra, sp, gp,
 * tp, t0-t2, s0, s1, a0-a7, s2-s11, t3-t6).
 */
#define ABI_RV_X(r)		((unsigned long *)(r))
enum { ABI_RV_SP = 2, ABI_RV_TP = 4, ABI_RV_T0 = 5, ABI_RV_A0 = 10,
       ABI_RV_A7 = 17 };

/*
 * The BSDs pass their number in t0; Linux reads its own from a7 and
 * skips a call when a7 is -1.  a7 is a user register (the BSDs' eighth
 * argument): skipping keeps it in regs->badaddr, which means nothing at
 * an ecall, and the core puts it back at sys_exit.  cause -1 keeps
 * arch_do_signal_or_restart() from restarting the call itself.
 */
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->t0; }
static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
static inline void abi_regs_skip(struct pt_regs *r)
{
	if (r->a7 != -1UL)
		r->badaddr = r->a7;
	r->a7 = -1UL;
	r->cause = -1UL;
}
static inline unsigned long abi_regs_sp(struct pt_regs *r)	{ return r->sp; }
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v) { r->sp = v; }
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->epc; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->epc = v; }
static inline unsigned long abi_regs_ret(struct pt_regs *r)	{ return r->a0; }
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v) { r->a0 = v; }
/* (at the ecall: the kernel has put -ENOSYS in a0, and a0 in orig_a0) */
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->orig_a0; }

/* sv_x: epc and x1-x31 at the ecall (a0 as it was, from orig_a0) */
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_x[32];

#elif defined(CONFIG_M68K) && defined(CONFIG_MMU) && !defined(CONFIG_COLDFIRE)

#include <asm/traps.h>
#include <linux/sched/task_stack.h>	/* (current_pt_regs) */
#define ABI_ARCH_M68K		1
#define ABI_ARCH_NAME		"m68k"
#define ABI_SC_INSN_LEN		2	/* trap #0 */
#define ABI_REDZONE		0

/*
 * A 32-bit kernel: its tasks take the core's 32-bit paths (the i386
 * structures, ABI_TRAMP_ADDR32), which are its native ones.  There are
 * no system call tracepoints on m68k: core/m68k.c takes over the trap
 * #0 vector and calls the hooks itself (see there).
 */
#define abi_arch_user32(r)	true

/*
 * The system call: the number in d0 (kept in orig_d0), the arguments
 * in d1-d5 and a0, which the kernel's sys_*() read from this pt_regs
 * on the stack.  The user stack pointer is not in the pt_regs: it is
 * the usp register of the current task, thread.usp of another.
 */
static inline struct task_struct *abi_m68k_task_of(struct pt_regs *r)
{
	return ((struct thread_info *)((unsigned long)r &
				       ~(THREAD_SIZE - 1)))->task;
}
static inline unsigned long abi_regs_nr(struct pt_regs *r)	{ return r->orig_d0; }
static inline unsigned int abi_sc_insn_len(struct pt_regs *r)	{ return ABI_SC_INSN_LEN; }
static inline void abi_regs_skip(struct pt_regs *r)		{ r->orig_d0 = -1; }
static inline unsigned long abi_regs_sp(struct pt_regs *r)
{
	struct task_struct *t = abi_m68k_task_of(r);

	return t == current ? rdusp() : t->thread.usp;
}
static inline void abi_regs_set_sp(struct pt_regs *r, unsigned long v)
{
	struct task_struct *t = abi_m68k_task_of(r);

	if (t == current)
		wrusp(v);
	else
		t->thread.usp = v;
}
static inline unsigned long abi_regs_pc(struct pt_regs *r)	{ return r->pc; }
static inline void abi_regs_set_pc(struct pt_regs *r, unsigned long v) { r->pc = v; }
static inline unsigned long abi_regs_ret(struct pt_regs *r)	{ return r->d0; }
static inline void abi_regs_set_ret(struct pt_regs *r, unsigned long v) { r->d0 = v; }
/* (a signal handler gets its arguments on the stack, as on i386) */
static inline unsigned long abi_regs_arg0(struct pt_regs *r)	{ return r->d1; }

/* the kernel's sys_*() of a system call, see core/m68k.c */
void *abi_m68k_sys_fn(int nr);

/* sv_r: d1-d5, a0-a2 and d0, the first nine words of the pt_regs */
#define ABI_M68K_R(r)		((unsigned long *)(r))
#define ABI_ARCH_SAVED_REGS \
	unsigned long sv_nr, sv_r[9];

#else
#error "abiemu supports x86_64, arm64, mips64, sparc64, ppc64, riscv64 and m68k"
#endif

#if defined(ABI_ARCH_ARM64) || defined(ABI_ARCH_RISCV)
/*
 * The calls arm64 and riscv64 (asm-generic/unistd.h) have only in their
 * newer form: numbers of our own,
 * which abi_native() turns into the newer call (core/legacy.c), so
 * that the personalities can name them as on x86-64.
 */
#include <asm/unistd.h>
#define ABI_NR_LEGACY		0x20000
#define __NR_chmod		(ABI_NR_LEGACY + 0)
#define __NR_chown		(ABI_NR_LEGACY + 1)
#define __NR_lchown		(ABI_NR_LEGACY + 2)
#define __NR_dup2		(ABI_NR_LEGACY + 3)
#define __NR_fork		(ABI_NR_LEGACY + 4)
#define __NR_vfork		(ABI_NR_LEGACY + 5)
#define __NR_getpgrp		(ABI_NR_LEGACY + 6)
#define __NR_link		(ABI_NR_LEGACY + 7)
#define __NR_mkdir		(ABI_NR_LEGACY + 8)
#define __NR_poll		(ABI_NR_LEGACY + 9)
#define __NR_readlink		(ABI_NR_LEGACY + 10)
#define __NR_rename		(ABI_NR_LEGACY + 11)
#define __NR_rmdir		(ABI_NR_LEGACY + 12)
#define __NR_select		(ABI_NR_LEGACY + 13)
#define __NR_symlink		(ABI_NR_LEGACY + 14)
#define __NR_unlink		(ABI_NR_LEGACY + 15)
#define __NR_utimes		(ABI_NR_LEGACY + 16)
#ifndef __NR_renameat			/* (arm64 has it, riscv64 not) */
#define __NR_renameat		(ABI_NR_LEGACY + 17)
#endif
#endif


/*
 * A kernel function found through a kprobe (kp.addr), made fit for an
 * indirect call from a module, or NULL.  With x86 IBT the call must
 * land on an endbr64.  On ppc64 (ELFv2) kp.addr is the local entry,
 * past the two instructions that set r2 to the kernel's TOC from r12:
 * back up to the global entry, which an indirect call goes through.
 */
static inline void *abi_kprobe_callable(void *addr)
{
	if (!addr)
		return NULL;
	if (IS_ENABLED(CONFIG_X86_KERNEL_IBT) &&
	    memcmp(addr, "\xf3\x0f\x1e\xfa", 4))
		return NULL;
#ifdef CONFIG_PPC64_ELF_ABI_V2
	{
		const u32 *i = (const u32 *)addr - 2;

		/* addis r2,r12,hi; addi r2,r2,lo */
		if ((i[0] >> 16) == 0x3c4c && (i[1] >> 16) == 0x3842)
			return (void *)i;
	}
#endif
	return addr;
}

#endif /* _ABIEMU_ARCH_H */
