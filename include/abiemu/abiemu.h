/* SPDX-License-Identifier: GPL-2.0 */
/*
 * abiemu - foreign system call ABI emulation for Linux
 *
 * Interface between the core module (abiemu.ko) and the personality
 * modules (abi_freebsd.ko, abi_plan9.ko, ...).
 */
#ifndef _ABIEMU_ABIEMU_H
#define _ABIEMU_ABIEMU_H

#include <linux/types.h>
#include <linux/ptrace.h>
#include <linux/list.h>
#include <linux/personality.h>
#include <linux/sched.h>
#include <linux/elf.h>
#include <linux/signal.h>
#include <linux/task_work.h>
#ifndef CONFIG_SPARC64		/* (no ucontext in sparc's frame) */
#include <asm/ucontext.h>
#endif
#include <asm/page.h>

#include <abiemu/arch.h>

/*
 * Personality identifiers.  They live in the low byte of
 * current->personality, are inherited over fork() and are what marks a
 * task as "foreign".  The values are chosen to stay clear of the PER_*
 * constants the kernel itself knows about.
 */
#define PER_ABI_FREEBSD		0x41
#define PER_ABI_NETBSD		0x42
#define PER_ABI_OPENBSD		0x43
#define PER_ABI_ILLUMOS		0x44
#define PER_ABI_PLAN9		0x45

struct abi_ctx;
struct abi_task;
struct linux_binprm;

typedef long (*abi_handler_t)(struct abi_ctx *ctx);
typedef long (*abi_post_t)(struct abi_ctx *ctx, long ret);

/**
 * struct abi_sysent - one entry of a foreign system call table
 * @name:    name of the foreign call, NULL for an unassigned slot
 * @handler: emulation routine, or NULL for a 1:1 pass-through to @native
 * @native:  Linux system call number used for pass-through entries
 * @nargs:   number of arguments (used for tracing only)
 */
struct abi_sysent {
	const char	*name;
	abi_handler_t	handler;
	int		native;
	unsigned char	nargs;
};

#define ABI_PASS(_name, _nargs, _native) \
	{ .name = _name, .nargs = _nargs, .native = _native }
#define ABI_EMUL(_name, _nargs, _handler) \
	{ .name = _name, .nargs = _nargs, .handler = _handler, .native = -1 }

enum abi_state {
	ABI_ST_IDLE = 0,	/* not inside a foreign system call */
	ABI_ST_EMUL,		/* handler running, result produced by us */
	ABI_ST_NATIVE,		/* registers rewritten, Linux runs the call */
};

/* abi_ctx.flags */
#define ABI_F_NORESULT	0x01	/* handler loaded the registers itself */
#define ABI_F_NORESTART	0x02	/* never restart, always report EINTR */
#define ABI_F_REDO	0x04	/* post: run the whole foreign call again */
#define ABI_F_PERS	0x100	/* first bit free for personalities */

#define ABI_MAXARGS	8

/**
 * struct abi_ctx - state of the foreign system call in progress
 *
 * A handler runs at system call entry.  It either returns the final
 * result (a value or a negative Linux errno), or it calls abi_native()
 * which rewrites the user registers so that Linux executes a native
 * system call.  In the latter case @post, if set, is called at system
 * call exit to convert the native result.
 */
struct abi_ctx {
	struct pt_regs			*regs;
	const struct abi_personality	*pers;
	const struct abi_sysent		*ent;
	unsigned int			nr;
	unsigned long			args[ABI_MAXARGS];
#ifndef CONFIG_64BIT
	/* the high halves of 64-bit arguments on a 32-bit kernel */
	u32				args_hi[ABI_MAXARGS];
#endif
	abi_post_t			post;
	abi_post_t			lpost;	  /* the core's, before @post */
	unsigned long			priv[6];  /* handler -> post scratch */
	unsigned long			lpriv;	  /* ... and its scratch */
	unsigned int			flags;
	enum abi_state			state;
	unsigned long			gap;	  /* stack gap cursor */
	/* user registers saved at entry */
	ABI_ARCH_SAVED_REGS
};

/*
 * Is the task running 32-bit code?  (Its system calls then come in
 * through "int $0x80", with the personality's sysent32 table, and
 * abi_native() runs the i386 Linux call of the same name.)
 */
#ifdef ABI_ARCH_X86_64
/* %gs of a 32-bit task: a TLS descriptor based at @base */
unsigned int abi32_set_gs(unsigned long base);
void abi32_set_task_gs(struct task_struct *t, unsigned long base);

static inline bool abi_user32(struct pt_regs *regs)
{
	return !user_64bit_mode(regs);
}
#else
/* arm64: an AArch32 task (abi_native() runs the arm EABI call) */
static inline bool abi_user32(struct pt_regs *regs)
{
	return abi_arch_user32(regs);
}
#endif

/**
 * struct abi_personality - description of a foreign ABI
 * @decode:      extract system call number and arguments into the ctx;
 *               it may instead start a native call of its own first
 *               (abi_native), whose @post sets ABI_F_REDO
 * @set_result:  store a Linux style result using the foreign convention
 * @fork_child:  fix up the registers of a freshly forked child (atomic)
 * @probe_elf:   return > 0 if the ELF image belongs to this personality;
 *               the generic Linux ELF loader then maps it
 * @load_binary: loader for non-ELF formats (-ENOEXEC if not recognised)
 * @exec_setup:  called in the new image just before it first runs, to
 *               adjust the initial registers and stack (may sleep)
 */
struct abi_personality {
	const char		*name;
	unsigned int		per;
	struct module		*owner;
	const struct abi_sysent	*sysent;
	unsigned int		nsysent;
	/* for 32-bit programs; without it they are not this personality's */
	const struct abi_sysent	*sysent32;
	unsigned int		nsysent32;
	const unsigned short	*errno_map;	/* Linux errno -> foreign */
	unsigned int		nerrno;
	const void		*data;		/* for helper libraries */

	int  (*decode)(struct abi_ctx *ctx);
	void (*set_result)(struct abi_ctx *ctx, long ret);
	/* leaving a call without a result: a context set, or a restart */
	void (*no_result)(void);
	void (*fork_child)(struct abi_ctx *parent, struct pt_regs *child);
	/* the same moment, with the new task (atomic context) */
	void (*fork_task)(struct abi_ctx *parent, struct task_struct *child);
	int  (*probe_elf)(struct linux_binprm *bprm, const struct elfhdr *eh);
	int  (*load_binary)(struct linux_binprm *bprm);
	void (*exec_setup)(struct pt_regs *regs);
	/* first return to user space of a new task (fork/rfork child) */
	void (*fork_return)(struct pt_regs *regs);
	/* signal delivery, see core/signal.c */
	int  (*sig_deliver)(struct abi_ctx *ctx, int lsig,
			    unsigned long handler, unsigned long lframe);
	long (*sig_return)(struct abi_ctx *ctx);
	/*
	 * A fault (SIGSEGV with SI_KERNEL) at an instruction Linux does not
	 * have, such as an "int $N" gate: emulate it by changing @sc (the
	 * user registers, ip included) and return 1, or return 0.  With
	 * this hook the kernel's SIGSEGV handler is always the trampoline.
	 */
	/*
	 * A "syscall" at ABI_TRAMP_CALL, where the personality sent a
	 * thread itself (to make it do something only it can, such as
	 * clone()).  Like a system call handler.  Optional.
	 */
	long (*tramp_call)(struct abi_ctx *ctx);
	int  (*trap)(struct abi_ctx *ctx, struct sigcontext *sc);
	/*
	 * Signals (bit lsig - 1) whose kernel handler is the trampoline
	 * from exec on even when the program has none: sig_deliver() is
	 * then called with handler 0 and must deal with it.
	 */
	u64  catch_sigs;
	/*
	 * Where the trampoline is in a 32-bit program, if ABI_TRAMP_ADDR
	 * is in the way of its text and heap.  The ABI_TRAMP_*32 are then
	 * not the addresses of its three calls.
	 */
	unsigned long		tramp32;

	/*
	 * sparc: the software trap (0 for "t 0") that enters a system
	 * call of a 64-bit and of a 32-bit program (core/sparc.c)
	 */
	unsigned short sc_trap, sc_trap32;
	/*
	 * sparc: another software trap @lvl of the personality's tasks
	 * (illumos' fast traps): emulate it by changing @regs and return
	 * 1, and the task resumes after the trap; or return 0 (SIGILL).
	 * Called in atomic context.
	 */
	int  (*sparc_trap)(struct pt_regs *regs, unsigned int lvl);
	/*
	 * ppc64: the 64-bit programs too need r9-r12 kept across an sc
	 * (OpenBSD's stubs keep a return guard there; core/ppc.c)
	 */
	bool ppc_hi64;

	struct list_head	list;
};

/**
 * struct abi_task - per thread emulation state
 * @priv: personality private data, kfree()d with the task
 */
struct abi_task {
	struct hlist_node		node;
#ifdef ABI_ARCH_M68K
	struct hlist_node		reap;	/* see abi_tasks_reap() */
#endif
	struct rcu_head			rcu;
	struct task_struct		*task;
	const struct abi_personality	*pers;
	struct abi_ctx			ctx;
	void				*priv;
	unsigned int			priv_per;
	/* exec in progress */
	const struct abi_personality	*exec_pers;
	struct linux_binprm		*exec_bprm;
	struct mm_struct		*exec_mm;
	bool				exec_setup;
};

int abi_register_personality(struct abi_personality *p);
void abi_unregister_personality(struct abi_personality *p);

/* Make sure foreign system calls are intercepted from now on. */
int abi_enable(void);

struct abi_task *abi_task_current(bool create);
void *abi_task_priv(size_t size);

#ifdef ABI_NR_LEGACY
/* rewrite a legacy call for abi_native(); 0, or the result */
long abi_native_legacy(struct abi_ctx *ctx, int *nr, unsigned long *a);
#endif

/* the foreign SIGEMT: Linux has one on mips, elsewhere it takes SIGSTKFLT */
#ifdef SIGEMT
#define ABI_SIGEMT	SIGEMT
#else
#define ABI_SIGEMT	SIGSTKFLT
#endif

/* Run a native Linux system call in place of the foreign one. */
long abi_native(struct abi_ctx *ctx, int nr, unsigned long a0,
		unsigned long a1, unsigned long a2, unsigned long a3,
		unsigned long a4, unsigned long a5);

/*
 * For a 32-bit program @nr is translated to the i386 call of the same
 * name (-ENOSYS if there is none); ABI_NR_I386 + n names i386 call n.
 */
#define ABI_NR_I386			0x10000
/* (the same on arm64: ABI_NR_COMPAT + n names arm EABI call n) */
#define ABI_NR_COMPAT			ABI_NR_I386
int abi_nr32(int nr);

#define abi_native0(c, nr)		abi_native(c, nr, 0, 0, 0, 0, 0, 0)
#define abi_native1(c, nr, a)		abi_native(c, nr, a, 0, 0, 0, 0, 0)
#define abi_native2(c, nr, a, b)	abi_native(c, nr, a, b, 0, 0, 0, 0)
#define abi_native3(c, nr, a, b, d)	abi_native(c, nr, a, b, d, 0, 0, 0)
#define abi_native4(c, nr, a, b, d, e)	abi_native(c, nr, a, b, d, e, 0, 0)
#define abi_native5(c, nr, a, b, d, e, f) \
	abi_native(c, nr, a, b, d, e, f, 0)

/*
 * Reserve scratch space in user memory, below the user stack pointer
 * (and its red zone).  Used to hand converted structures to native
 * system calls, which only accept user pointers.
 */
void __user *abi_gap(struct abi_ctx *ctx, size_t size);

/* Copy a kernel string into the stack gap; returns NULL on fault. */
char __user *abi_gap_str(struct abi_ctx *ctx, const char *s);
/*
 * A Linux sigset_t in the gap, zeroed: 8 bytes, 16 on mips (128
 * signals).  The personalities only use the first 64 (the first u64).
 */
#define ABI_SIGSET_SIZE		sizeof(sigset_t)
u64 __user *abi_gap_sigset(struct abi_ctx *ctx);
/*
 * Store or load the first 64 signals of a Linux sigset in user memory
 * (the gap) for a native call.  A 32-bit task's is two 32-bit words, the
 * low one first, which on a big-endian machine is not the u64's order.
 */
static inline u64 abi_lsigset_order(struct abi_ctx *ctx, u64 set)
{
#ifdef __BIG_ENDIAN
	if (abi_user32(ctx->regs))
		return set << 32 | set >> 32;
#endif
	return set;
}

static inline int abi_put_lsigset(struct abi_ctx *ctx, u64 set,
				  u64 __user *g)
{
	return put_user(abi_lsigset_order(ctx, set), g);
}

static inline int abi_get_lsigset(struct abi_ctx *ctx, u64 *set,
				  const u64 __user *g)
{
	u64 v;

	if (get_user(v, g))
		return -EFAULT;
	*set = abi_lsigset_order(ctx, v);
	return 0;
}
/*
 * rt_sigprocmask's how from SIG_BLOCK/SIG_UNBLOCK/SIG_SETMASK = 1/2/3
 * (Linux has 0/1/2, 1/2/3 on mips and 1/2/4 on sparc)
 */
#define ABI_SIG_HOW(how)	((how) == 1 ? SIG_BLOCK : (how) == 2 ? SIG_UNBLOCK : \
				 (how) == 3 ? SIG_SETMASK : -1)

/* Generic helpers */
int abi_errno(const struct abi_personality *p, long err);
int abi_errno_result(const struct abi_personality *p, long err);

struct kstat;
int abi_stat_fd(int fd, struct kstat *st);
int abi_stat_path(int dfd, const char __user *path, bool follow,
		  bool empty_ok, struct kstat *st);

/*
 * Directory reading.  @emit is called for every entry and returns the
 * number of bytes it stored at @buf, or 0 if the entry does not fit in
 * @room bytes.  Returns the number of bytes produced or an error.
 */
typedef size_t (*abi_dirent_fn)(void *buf, size_t room, const char *name,
				int namlen, u64 ino, unsigned int type,
				loff_t next);
long abi_getdents(int fd, void __user *ubuf, size_t count, loff_t *basep,
		  abi_dirent_fn emit);

/* Map a trampoline/scratch area into the current process. */
unsigned long abi_map_anon(unsigned long addr, unsigned long len,
			   unsigned long prot, unsigned long flags);
int abi_elf_has_note(struct linux_binprm *bprm, const struct elfhdr *eh,
		     const char *owner, u32 type);
int abi_elf_interp(struct linux_binprm *bprm, const struct elfhdr *eh,
		   char *buf, size_t len);

/*
 * Signals.  Foreign handlers are never installed directly: Linux calls
 * a stub in a per process trampoline page which traps back into the
 * personality, which then builds the signal frame the foreign handler
 * expects.  All signal numbers, flags and masks here are Linux ones.
 */
#ifdef ABI_ARCH_X86_64
#define ABI_TRAMP_ADDR		0x100000UL
#define ABI_TRAMP_ENTRY		(ABI_TRAMP_ADDR + 0)
#define ABI_TRAMP_RETURN	(ABI_TRAMP_ADDR + 4)
#define ABI_TRAMP_CALL		(ABI_TRAMP_ADDR + 8)	/* ->tramp_call() */
/* the same three for 32-bit tasks ("int $0x80"); ctx->nr is 0, 4, 8 */
#define ABI_TRAMP_ENTRY32	(ABI_TRAMP_ADDR + 16)
#define ABI_TRAMP_RETURN32	(ABI_TRAMP_ADDR + 20)
#define ABI_TRAMP_CALL32	(ABI_TRAMP_ADDR + 24)
#define ABI_TRAMP_END		28	/* bytes of calls from ABI_TRAMP_ADDR */
#elif defined(ABI_ARCH_MIPS)
/* mips: a syscall and a break each, ctx->nr is 0, 8, 16; as on arm64 */
#define ABI_TRAMP_ADDR		((64UL << 30) - 0x40000)
#define ABI_TRAMP_ENTRY		(ABI_TRAMP_ADDR + 0)
#define ABI_TRAMP_RETURN	(ABI_TRAMP_ADDR + 8)
#define ABI_TRAMP_CALL		(ABI_TRAMP_ADDR + 16)
/*
 * n32 and o32 tasks: the same code at +32.  Not just under 2 GB: their
 * stack's top is 0x7fff8000 less at most 8 MB at random.  Here it is
 * in the gap the kernel keeps between the stack and the mmap area.
 */
#define ABI_TRAMP_ADDR32	0x7e000000UL
#define ABI_TRAMP_ENTRY32	(ABI_TRAMP_ADDR32 + 32)
#define ABI_TRAMP_RETURN32	(ABI_TRAMP_ADDR32 + 40)
#define ABI_TRAMP_CALL32	(ABI_TRAMP_ADDR32 + 48)
#define ABI_TRAMP_END		56
#elif defined(ABI_ARCH_M68K)
/*
 * m68k: a trap #0 and illegal instructions each, ctx->nr 0, 8, 16;
 * all tasks are 32-bit ones (the code at +32), the page at 2 GB as for
 * arm tasks
 */
#define ABI_TRAMP_ADDR32	0x7ffe0000UL
#define ABI_TRAMP_ADDR		ABI_TRAMP_ADDR32
#define ABI_TRAMP_ENTRY		(ABI_TRAMP_ADDR + 0)
#define ABI_TRAMP_RETURN	(ABI_TRAMP_ADDR + 8)
#define ABI_TRAMP_CALL		(ABI_TRAMP_ADDR + 16)
#define ABI_TRAMP_ENTRY32	(ABI_TRAMP_ADDR32 + 32)
#define ABI_TRAMP_RETURN32	(ABI_TRAMP_ADDR32 + 40)
#define ABI_TRAMP_CALL32	(ABI_TRAMP_ADDR32 + 48)
#define ABI_TRAMP_END		56
#else
/*
 * arm64: an svc and a udf each; ctx->nr is 0, 8, 16.  Not at 1 MB as on
 * x86: Plan 9 arm64 programs start at 64 KB and their heap would run
 * into it.  Just under 64 GB, below Plan 9's Tos page, nothing is put
 * (room for its data page and 64 KB alignment with 64 KB pages too).
 */
#define ABI_TRAMP_ADDR		((64UL << 30) - 0x40000)
#define ABI_TRAMP_ENTRY		(ABI_TRAMP_ADDR + 0)
#define ABI_TRAMP_RETURN	(ABI_TRAMP_ADDR + 8)
#define ABI_TRAMP_CALL		(ABI_TRAMP_ADDR + 16)
/*
 * AArch32 tasks have their own page below 4 GB, from the same file:
 * the A32 code at +32 (svc #0 and udf each).  At 2 GB: above the heap
 * of a program loaded low, below the mappings that the kernel puts
 * under the stack.
 */
#define ABI_TRAMP_ADDR32	0x7ffe0000UL
#define ABI_TRAMP_ENTRY32	(ABI_TRAMP_ADDR32 + 32)
#define ABI_TRAMP_RETURN32	(ABI_TRAMP_ADDR32 + 40)
#define ABI_TRAMP_CALL32	(ABI_TRAMP_ADDR32 + 48)
#define ABI_TRAMP_END		56
#ifdef ABI_ARCH_SPARC
/*
 * sparc: the Linux system call trap a foreign one is sent through, at
 * +64 ("ta 0x6d") and +96 for 32-bit tasks ("ta 0x10"), see sparc.c
 */
#define ABI_TRAMP_RELAY		64
#define ABI_TRAMP_RELAY32	96
/* task_work_add(), which sparc64 kernels do not export */
long abi_mprotect(unsigned long start, size_t len, unsigned long prot);
int abi_task_work_add(struct task_struct *t, struct callback_head *cb,
		      enum task_work_notify_mode mode);
/* resume the current task at @tpc, @tnpc once it leaves the kernel */
void abi_sparc_resume_at(struct abi_ctx *ctx, unsigned long tpc,
			 unsigned long tnpc);
#endif
#endif
#define ABI_TRAMP_DATA		(ABI_TRAMP_ADDR + PAGE_SIZE)

/*
 * Where argc is in a fresh image (exec_setup): at the stack pointer,
 * but on sparc above the register window save area there
 */
static inline unsigned long abi_exec_sp(struct pt_regs *regs)
{
#ifdef ABI_ARCH_SPARC
	return abi_regs_sp(regs) + (abi_user32(regs) ? 64 : 128);
#else
	return abi_regs_sp(regs);
#endif
}

/* the trampoline page of a task (and its data page after it) */
static inline unsigned long abi_tramp_base(struct pt_regs *regs)
{
#ifndef ABI_ARCH_X86_64
	if (abi_user32(regs))
		return ABI_TRAMP_ADDR32;
#endif
	return ABI_TRAMP_ADDR;
}

struct abi_sigact {
	unsigned long	handler;	/* SIG_DFL, SIG_IGN or user function */
	unsigned long	flags;		/* SA_* */
	u64		mask;
};

#ifdef ABI_ARCH_X86_64
/* Layout of the frame Linux pushes for a signal handler (x86_64). */
struct abi_linux_sigframe {
	u64			pretcode;
	struct ucontext		uc;
	struct siginfo		info;
};
#elif defined(ABI_ARCH_MIPS)
/*
 * mips (struct rt_sigframe): the handler is entered with sp at the
 * frame, a0 = sig, a1 = &info, a2 = &uc, ra at the vdso's sigreturn.
 */
struct abi_linux_sigframe {
	u32			rs_ass[4];
	u32			rs_pad[2];
	struct siginfo		info;
	struct ucontext		uc;
};

/*
 * ... and an n32 task's (struct rt_sigframe_n32): the same, with the
 * compat siginfo (128 bytes) and a ucontext of 32-bit words around the
 * same 64-bit sigcontext.
 */
struct abi_linux_ucontext_n32 {
	u32			uc_flags;
	s32			uc_link;
	s32			ss_sp;
	u32			ss_size;
	s32			ss_flags;
	struct sigcontext	uc_mcontext;	/* (8-aligned: at 24) */
	u32			uc_sigmask[4];
};

struct abi_linux_sigframe_n32 {
	u32			rs_ass[4];
	u32			rs_pad[2];
	s32			info[32];	/* compat siginfo */
	struct abi_linux_ucontext_n32 uc;
};
#elif defined(ABI_ARCH_SPARC)
/*
 * sparc64 (struct rt_signal_frame): the handler is entered with %sp
 * (less the bias) at the frame, %o0 = sig, %o1 = %o2 = &info, and %o7
 * at the restorer - 8.  The registers are a pt_regs; the FP state and
 * any register windows not yet spilled are saved after the frame, with
 * pointers to them here.
 */
struct abi_linux_sigframe {
	struct sparc_stackf	ss;
	struct siginfo		info;
	struct pt_regs		regs;
	u64			fpu_save;
	stack_t			stack;
	sigset_t		mask;
	u64			rwin_save;
};

/*
 * ... and a 32-bit task's (struct rt_signal_frame32): entered with %sp
 * at the frame (no bias) and the same arguments; the registers are a
 * pt_regs32 (%psr, pc, npc, %y, %g0-%o7), the upper halves of a V8+
 * program's globals and outs in v8plus when g_upper[0] is the magic.
 */
struct abi_linux_sigframe_sp32 {
	struct sparc_stackf32	ss;
	s32			info[32];	/* compat siginfo */
	u32			psr, pc, npc, y;
	u32			u_regs[16];
	u32			mask[2];
	u32			fpu_save;
	u32			insns[2];
	u32			ss_sp;
	s32			ss_flags;
	u32			ss_size;
	u32			extra_size;
	u32			g_upper[8], o_upper[8], asi;
	u32			rwin_save;
} __aligned(8);
#elif defined(ABI_ARCH_PPC)
/*
 * ppc64 (struct rt_sigframe): the handler is entered with r1 at a
 * dummy caller frame of __SIGNAL_FRAMESIZE bytes below it, r3 = sig,
 * r4 = &info, r5 = &uc, ctr = r12 = the handler, coming from the vdso's
 * trampoline (which called it and issues rt_sigreturn after it).
 */
struct abi_linux_sigframe {
	u8			callframe[__SIGNAL_FRAMESIZE];
	struct ucontext		uc;
#ifdef CONFIG_PPC_TRANSACTIONAL_MEM
	struct ucontext		uc_transact;
#endif
	unsigned long		_unused[2];
	unsigned int		tramp[7];
	unsigned long		pinfo, puc;
	struct siginfo		info;
};
#else
/*
 * arm64 (struct rt_sigframe): the handler is entered with sp at the
 * frame, x1 = &info, x2 = &uc, and lr at the restorer; a frame record
 * follows (where the uc_mcontext.__reserved records end).
 */
struct abi_linux_sigframe {
	struct siginfo		info;
	struct ucontext		uc;
};

/* (riscv64 as well, with ra at the vdso's rt_sigreturn, and all of it there) */
#ifdef ABI_ARCH_ARM64
/*
 * What is always there: Linux pushes only as much of __reserved as it has
 * records for, so near the top of a stack the whole struct is not mapped.
 */
#define ABI_SIGFRAME_COPY \
	offsetof(struct abi_linux_sigframe, uc.uc_mcontext.__reserved)
#endif
#endif

#ifndef ABI_SIGFRAME_COPY
#define ABI_SIGFRAME_COPY	sizeof(struct abi_linux_sigframe)
#endif

/*
 * ... and for a 32-bit task (rt_sigframe_ia32): the handler is entered
 * with sp at pretcode, and pinfo and puc point at the siginfo and the
 * ucontext_ia32 (flags, link, stack_t, sigcontext_32, sigmask).
 */
struct abi_linux_sigframe32 {
	u32	pretcode;
	s32	sig;
	u32	pinfo;
	u32	puc;
};

struct abi_sigcontext32 {
	u16	gs, gsh, fs, fsh, es, esh, ds, dsh;
	u32	di, si, bp, sp, bx, dx, cx, ax, trapno, err, ip;
	u16	cs, csh;
	u32	flags, sp_at_signal;
	u16	ss, ssh;
	u32	fpstate, oldmask, cr2;
};

struct abi_ucontext32 {
	u32	uc_flags, uc_link;
	u32	ss_sp;
	s32	ss_flags;
	u32	ss_size;
	struct abi_sigcontext32 uc_mcontext;
	u32	uc_sigmask[2];
};

long abi_sigaction(struct abi_ctx *ctx, int lsig,
		   const struct abi_sigact *act, bool want_old);
int abi_sigaction_task(struct task_struct *t, int lsig, struct abi_sigact *out);
int abi_sigaction_old(struct abi_ctx *ctx, struct abi_sigact *old);
/* Leave a signal handler: unwind the Linux frame at @lframe. */
long abi_sigreturn(struct abi_ctx *ctx, unsigned long lframe);

struct abi_auxv { unsigned long type, val; };
/*
 * Walk the ELF auxiliary vector of the fresh image at @sp and let @fn
 * rewrite each entry in place; @uaddr is the user address of the entry.
 */
int abi_auxv_rewrite(unsigned long sp,
		     void (*fn)(struct abi_auxv *av, unsigned long uaddr,
				void *arg), void *arg);

extern int abi_trace;
#define ABI_TRACE_UNIMPL	1
#define ABI_TRACE_CALLS		2

static inline bool abi_is_error(long ret)
{
	return (unsigned long)ret >= (unsigned long)-MAX_ERRNO;
}

#ifdef ABI_ARCH_ARM64
/*
 * arm64: the arguments in x0-x7 and the number in x8 (FreeBSD,
 * OpenBSD, illumos) or x17 (NetBSD)
 */
static inline void abi_decode_arm64(struct abi_ctx *ctx, int nrreg)
{
	int i;

	ctx->nr = ctx->sv_x[nrreg];
	for (i = 0; i < 8 && i < ABI_MAXARGS; i++)
		ctx->args[i] = ctx->sv_x[i];
}
#elif defined(ABI_ARCH_MIPS)
/* mips n64: the arguments in a0-a7 ($4-$11), the number in v0 ($2) */
static inline void abi_decode_mips(struct abi_ctx *ctx)
{
	int i;

	ctx->nr = ctx->sv_x[2];
	for (i = 0; i < 8 && i < ABI_MAXARGS; i++)
		ctx->args[i] = ctx->sv_x[4 + i];
}
#elif defined(ABI_ARCH_SPARC)
/*
 * sparc64 (the BSDs, illumos): the number in %g1, the arguments in
 * %o0-%o5 and then in the caller's argument area on the stack, after
 * its register window (16 words) and the dump area of the first six
 */
static inline void abi_decode_sparc(struct abi_ctx *ctx)
{
	unsigned long sp = abi_regs_sp(ctx->regs);
	int i;

	ctx->nr = ctx->sv_x[UREG_G1];
	for (i = 0; i < 6; i++)
		ctx->args[i] = ctx->sv_x[UREG_I0 + i];
	for (; i < ABI_MAXARGS; i++) {
		u64 v = 0;

		if (abi_user32(ctx->regs)) {
			u32 w = 0;

			if (get_user(w, (u32 __user *)(sp + 92 + 4 * (i - 6))))
				w = 0;
			v = w;
		} else if (get_user(v, (u64 __user *)(sp + 176 + 8 * (i - 6)))) {
			v = 0;
		}
		ctx->args[i] = v;
	}
}
#elif defined(ABI_ARCH_PPC)
/* ppc64 (the BSDs): the number in r0, the arguments in r3-r10 */
static inline void abi_decode_ppc(struct abi_ctx *ctx)
{
	int i;

	ctx->nr = ctx->sv_x[0];
	for (i = 0; i < 8 && i < ABI_MAXARGS; i++)
		ctx->args[i] = ctx->sv_x[3 + i];
}
#elif defined(ABI_ARCH_RISCV)
/* riscv64 (the BSDs): the number in t0, the arguments in a0-a7 */
static inline void abi_decode_riscv(struct abi_ctx *ctx)
{
	int i;

	ctx->nr = ctx->sv_x[ABI_RV_T0];
	for (i = 0; i < 8 && i < ABI_MAXARGS; i++)
		ctx->args[i] = ctx->sv_x[ABI_RV_A0 + i];
}
#elif defined(ABI_ARCH_M68K)
/* (m68k: Plan 9 only, which reads its own arguments) */
#else
/* x86_64 SysV style calling convention shared by the BSDs and illumos */
static inline void abi_decode_sysv(struct abi_ctx *ctx)
{
	ctx->nr = ctx->sv_nr;
	ctx->args[0] = ctx->sv_di;
	ctx->args[1] = ctx->sv_si;
	ctx->args[2] = ctx->sv_dx;
	ctx->args[3] = ctx->sv_r10;
	ctx->args[4] = ctx->sv_r8;
	ctx->args[5] = ctx->sv_r9;
}
#endif

#endif /* _ABIEMU_ABIEMU_H */
