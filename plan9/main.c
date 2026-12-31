// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - run Plan 9 (9front) amd64 binaries on Linux
 *
 * In the spirit of Glendix (https://github.com/anantn/glendix), Plan 9
 * a.out executables are loaded directly and their system calls are
 * translated to Linux.  Plan 9 passes the call number in RARG (%rbp)
 * and the arguments in 8 byte slots on the stack above the return
 * address; errors are reported as -1 plus a per process error string.
 *
 * Name spaces map onto Linux mount name spaces, mount(2) onto the 9P
 * file system client (trans=fd) and notes onto signals.  /net and
 * /dev/draw are provided by the abi_p9net and abi_p9draw modules.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/sched/task_stack.h>
#include <linux/sched/mm.h>
#include <asm/processor.h>
#include <asm/elf.h>
#ifdef CONFIG_X86_64
#include <asm/segment.h>
#endif
#ifdef CONFIG_RISCV
#include <asm/switch_to.h>
#endif
#ifdef CONFIG_MIPS
#include <asm/fpu.h>
#include <asm/dsemul.h>
#endif

#include "plan9.h"

struct p9_task *p9_task(void)
{
	return abi_task_priv(sizeof(struct p9_task));
}

/* Report an error by string; the system call then returns -1. */
long p9_error(struct abi_ctx *ctx, const char *msg)
{
	struct p9_task *t = p9_task();

	if (t)
		strscpy(t->errstr, msg, sizeof(t->errstr));
	ctx->flags |= P9_F_ERRSET;
	return -EINVAL;
}

const char *p9_errno_str(long err, char *buf)
{
	switch (-err) {
	case ENOENT:		return "file does not exist";
	case EEXIST:		return "file already exists";
	case ENOTDIR:		return "not a directory";
	case EISDIR:		return "file is a directory";
	case EPERM:
	case EACCES:		return "permission denied";
	case EINVAL:		return "bad arg in system call";
	case EBUSY:		return "device or object already in use";
	case EIO:		return "i/o error";
	case EPIPE:		return "i/o on hungup channel";
	case ECHILD:		return "no living children";
	case ENOMEM:		return "virtual memory allocation failed";
	case EBADF:		return "fd out of range or not open";
	case EMFILE:
	case ENFILE:		return "no free file descriptors";
	case ESPIPE:		return "seek on a stream";
	case ENOEXEC:		return "exec header invalid";
	case ETIMEDOUT:		return "connection timed out";
	case ECONNREFUSED:	return "connection refused";
	case EADDRINUSE:	return "network port not available";
	case EADDRNOTAVAIL:	return "not a local IP address";
	case EINTR:		return "interrupted";
	case ENOTEMPTY:		return "directory not empty";
	case EROFS:		return "file system is read only";
	case ENOSPC:		return "file system full";
	case ENAMETOOLONG:	return "file name too long";
	case EFAULT:		return "bad address in syscall";
	case E2BIG:		return "arg list too long";
	case ENOSYS:		return "not implemented";
	case EAGAIN:		return "resource temporarily unavailable";
	case EXDEV:		return "cross-device link";
	case ELOOP:		return "too many levels of symbolic links";
	case ENODEV:		return "no free devices";
	case ENOTTY:		return "inappropriate use of fd";
	case EHOSTUNREACH:
	case ENETUNREACH:	return "no route";
	}
	snprintf(buf, P9_ERRMAX, "linux error %ld", -err);
	return buf;
}

/*
 * Exit messages.  Linux only passes a number to the parent, so the
 * string given to exits() is kept here until the parent's await()
 * collects it.  As Plan 9's pexit does, it is kept as "program pid: msg".
 */
struct p9_exitmsg {
	struct list_head	list;
	pid_t			pid;
	char			msg[P9_ERRMAX];
};

static LIST_HEAD(p9_exitmsgs);
static DEFINE_SPINLOCK(p9_exitmsg_lock);
static unsigned int p9_nexitmsg;

void p9_exitmsg_put(const char *msg)
{
	struct p9_exitmsg *e = kmalloc(sizeof(*e), GFP_KERNEL), *old = NULL;

	if (!e)
		return;
	e->pid = task_tgid_vnr(current);
	snprintf(e->msg, sizeof(e->msg), "%s %d: %s",
		 current->group_leader->comm, e->pid, msg);
	spin_lock(&p9_exitmsg_lock);
	list_add_tail(&e->list, &p9_exitmsgs);
	if (++p9_nexitmsg > 4096) {	/* nobody waited for the oldest */
		old = list_first_entry(&p9_exitmsgs, struct p9_exitmsg, list);
		list_del(&old->list);
		p9_nexitmsg--;
	}
	spin_unlock(&p9_exitmsg_lock);
	kfree(old);
}

bool p9_exitmsg_take(pid_t pid, char *buf)
{
	struct p9_exitmsg *e, *found = NULL;

	spin_lock(&p9_exitmsg_lock);
	list_for_each_entry(e, &p9_exitmsgs, list) {
		if (e->pid == pid) {
			list_del(&e->list);
			p9_nexitmsg--;
			found = e;
			break;
		}
	}
	spin_unlock(&p9_exitmsg_lock);
	if (!found)
		return false;
	strscpy(buf, found->msg, P9_ERRMAX);
	kfree(found);
	return true;
}

/*
 * A new process has no exit message yet.  One kept for its pid is that of an
 * earlier process whose parent never waited, and once the pids had come round
 * await() gave it to the new one's parent: a compile that had gone well was
 * reported as "php 9152: exit".
 */
void p9_exitmsg_forget(pid_t pid)
{
	struct p9_exitmsg *e, *n;

	spin_lock(&p9_exitmsg_lock);
	list_for_each_entry_safe(e, n, &p9_exitmsgs, list)
		if (e->pid == pid) {
			list_del(&e->list);
			p9_nexitmsg--;
			kfree(e);
		}
	spin_unlock(&p9_exitmsg_lock);
}

static void p9_exitmsg_flush(void)
{
	struct p9_exitmsg *e, *n;

	list_for_each_entry_safe(e, n, &p9_exitmsgs, list)
		kfree(e);
}

/*
 * Calling convention
 */
/*
 * Argument types.  On Plan 9 amd64 only pointers and vlongs are 64 bit;
 * int, long and their unsigned forms are 32 bit, and the upper half of
 * their stack slot is garbage.  p: pointer, v: vlong, i: int/long
 * (sign extended), u: uint/ulong (zero extended).
 */
/* i: int, u: uint, v: vlong, p: pointer, n: file name (#X device paths) */
static const char *const p9_argtypes[] = {
	[PLAN9_SYS__errstr] = "p",	[PLAN9_SYS_bind] = "nni",
	[PLAN9_SYS_chdir] = "n",	[PLAN9_SYS_close] = "i",
	[PLAN9_SYS_dup] = "ii",		[PLAN9_SYS_alarm] = "u",
	[PLAN9_SYS_exec] = "np",	[PLAN9_SYS_exits] = "p",
	[PLAN9_SYS_fauth] = "ip",	[PLAN9_SYS__fstat] = "ip",
	[PLAN9_SYS_segbrk] = "pp",	[PLAN9_SYS_open] = "ni",
	[PLAN9_SYS__read] = "ipi",	[PLAN9_SYS_oseek] = "iii",
	[PLAN9_SYS_sleep] = "i",	[PLAN9_SYS__stat] = "np",
	[PLAN9_SYS_rfork] = "i",	[PLAN9_SYS__write] = "ipi",
	[PLAN9_SYS_pipe] = "p",		[PLAN9_SYS_create] = "niu",
	[PLAN9_SYS_fd2path] = "ipi",	[PLAN9_SYS_brk_] = "p",
	[PLAN9_SYS_remove] = "n",	[PLAN9_SYS_notify] = "p",
	[PLAN9_SYS_noted] = "i",	[PLAN9_SYS_segattach] = "ippu",
	[PLAN9_SYS_segdetach] = "p",	[PLAN9_SYS_segfree] = "pu",
	[PLAN9_SYS_segflush] = "pu",	[PLAN9_SYS_rendezvous] = "pp",
	[PLAN9_SYS_unmount] = "nn",	[PLAN9_SYS__wait] = "p",
	[PLAN9_SYS_semacquire] = "pi",	[PLAN9_SYS_semrelease] = "pi",
	[PLAN9_SYS_seek] = "pivi",	[PLAN9_SYS_fversion] = "iipi",
	[PLAN9_SYS_errstr] = "pu",	[PLAN9_SYS_stat] = "npi",
	[PLAN9_SYS_fstat] = "ipi",	[PLAN9_SYS_wstat] = "npi",
	[PLAN9_SYS_fwstat] = "ipi",	[PLAN9_SYS_mount] = "iinip",
	[PLAN9_SYS_await] = "pi",	[PLAN9_SYS_pread] = "ipiv",
	[PLAN9_SYS_pwrite] = "ipiv",	[PLAN9_SYS_tsemacquire] = "pu",
};

/*
 * A 386 call (int $64, rewritten): the number in AX, the arguments in
 * 4 byte slots above the return address, a vlong in two (va_arg, as the
 * Plan 9 kernel reads them).
 */
static int __maybe_unused p9_decode386(struct abi_ctx *ctx, const char *types)
{
	/*
	 * The arguments are at 0(FP), sp + 4; but spim's stubs add 4 to sp
	 * around the syscall (big-endian mips ones do not)
	 */
	u32 __user *ap = (u32 __user *)(abi_regs_sp(ctx->regs) +
					(IS_ENABLED(ABI_ARCH_MIPS) &&
					 IS_ENABLED(CONFIG_CPU_LITTLE_ENDIAN) ? 0 : 4));
	int i, slot = 0;

	for (i = 0; i < 6; i++) {
		char ty = types && i < strlen(types) ? types[i] : 0;
		u32 lo = 0, hi = 0;

		if (get_user(lo, ap + slot))
			lo = 0;
		slot++;
		if (ty == 'v') {
			if (get_user(hi, ap + slot))
				hi = 0;
			slot++;
			/* a vlong in memory order: big-endian has the high word first */
			if (IS_ENABLED(CONFIG_CPU_BIG_ENDIAN))
				swap(lo, hi);
#ifdef CONFIG_64BIT
			ctx->args[i] = ((u64)hi << 32) | lo;
#else
			ctx->args[i] = lo;	/* see p9_arg64() */
			ctx->args_hi[i] = hi;
#endif
		} else if (ty == 'i') {
			ctx->args[i] = (long)(s32)lo;
		} else {
			ctx->args[i] = lo;
		}
		if (ty == 'n') {
			long err = p9_devpath(ctx, i);

			if (err)
				return err;
		}
	}
	return 0;
}

static int p9_decode(struct abi_ctx *ctx)
{
	unsigned long __user *ap = (unsigned long __user *)(abi_regs_sp(ctx->regs) + 8);
	const char *types = NULL;
	int i;

#ifdef ABI_ARCH_X86_64
	if (abi_user32(ctx->regs)) {
		ctx->nr = (u32)ctx->regs->orig_ax;
		p9_errsave_take(NULL, 0);
		if (p9_mlock_prologue(ctx))
			return 0;
		if (ctx->nr < ARRAY_SIZE(p9_argtypes))
			types = p9_argtypes[ctx->nr];
		return p9_decode386(ctx, types);
	}
	ctx->nr = ctx->regs->bp;
#elif defined(ABI_ARCH_MIPS)
	/* spim: the number in R1, the arguments on the stack as on 386 */
	ctx->nr = (u32)ctx->sv_x[1];
	p9_errsave_take(NULL, 0);
	if (p9_mlock_prologue(ctx))
		return 0;
	if (ctx->nr < ARRAY_SIZE(p9_argtypes))
		types = p9_argtypes[ctx->nr];
	return p9_decode386(ctx, types);
#elif defined(ABI_ARCH_M68K)
	/* 68020: "MOVL $n, R0; TRAP $0", the arguments at 0(FP), sp + 4 */
	ctx->nr = (u32)ctx->sv_nr;
	p9_errsave_take(NULL, 0);
	if (p9_mlock_prologue(ctx))
		return 0;
	if (ctx->nr < ARRAY_SIZE(p9_argtypes))
		types = p9_argtypes[ctx->nr];
	return p9_decode386(ctx, types);
#elif defined(ABI_ARCH_PPC)
	/* power64: "MOVW $n, R3; SYSCALL", the arguments at 0(FP), sp + 8 */
	ctx->nr = (u32)ctx->sv_x[3];
	if (abi_user32(ctx->regs)) {	/* power: the same, at sp + 4 */
		p9_errsave_take(NULL, 0);
		if (p9_mlock_prologue(ctx))
			return 0;
		if (ctx->nr < ARRAY_SIZE(p9_argtypes))
			types = p9_argtypes[ctx->nr];
		return p9_decode386(ctx, types);
	}
#elif defined(ABI_ARCH_RISCV)
	/* riscv64: "MOVW $n, R8; ECALL", the arguments at 0(FP), sp + 8 */
	ctx->nr = (u32)ctx->sv_x[8];
#else
	if (abi_user32(ctx->regs)) {	/* arm: SWI 0, the same as 386 */
		ctx->nr = (u32)ctx->sv_x[0];
		p9_errsave_take(NULL, 0);
		if (p9_mlock_prologue(ctx))
			return 0;
		if (ctx->nr < ARRAY_SIZE(p9_argtypes))
			types = p9_argtypes[ctx->nr];
		return p9_decode386(ctx, types);
	}
	ctx->nr = ctx->sv_x[0];		/* svc #0 with the number in R0 */
#endif
	p9_errsave_take(NULL, 0);
	if (p9_mlock_prologue(ctx))
		return 0;	/* mlockall() first, then this call again */
	if (ctx->nr < ARRAY_SIZE(p9_argtypes))
		types = p9_argtypes[ctx->nr];
	for (i = 0; i < 6; i++) {
		if (get_user(ctx->args[i], ap + i))
			ctx->args[i] = 0;
		if (!types || !types[0] || i >= strlen(types))
			continue;
		if (types[i] == 'i')
			ctx->args[i] = (long)(s32)ctx->args[i];
		else if (types[i] == 'u')
			ctx->args[i] = (u32)ctx->args[i];
		else if (types[i] == 'n') {
			long err = p9_devpath(ctx, i);

			if (err)
				return err;
		}
	}
	return 0;
}

static void p9_set_result(struct abi_ctx *ctx, long ret)
{
	char buf[P9_ERRMAX];

	if (abi_is_error(ret)) {
		if (!(ctx->flags & P9_F_ERRSET)) {
			struct p9_task *t = p9_task();

			/* a 9P server's own error string beats the errno */
			if (t && !p9_errsave_take(t->errstr, sizeof(t->errstr)))
				strscpy(t->errstr, p9_errno_str(ret, buf),
					sizeof(t->errstr));
		}
		ret = -1;
	}
	p9_set_ret(ctx->regs, ret);
}

/* rfork() child: returns 0 */
static void p9_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
	p9_set_ret(child, 0);
}

/* The child's Tos still holds the parent's pid. */
static void p9_fork_return(struct pt_regs *regs)
{
	u32 pid = task_tgid_vnr(current);
	struct p9_task *t = p9_task();

	/* no handler, and in none: one that calls exec() blocks notes no more */
	if (t) {
		t->notified = false;
		t->note_ureg = 0;
		t->notify_idx = 0;
		t->notify_fn = 0;
	}
	spin_lock_irq(&current->sighand->siglock);
	sigemptyset(&current->blocked);
	recalc_sigpending();
	spin_unlock_irq(&current->sighand->siglock);

	put_user(pid, (u32 __user *)p9_tos_pid(regs));
	p9_mem_fork_return();
}

/* ctx->priv[5] is set by rfork when the child must not share memory */
static void p9_fork_task(struct abi_ctx *parent, struct task_struct *child)
{
	if (parent->priv[5])
		p9_mem_fork_task(child);
	p9_mlock_fork(child);
	p9_user_fork(child);
	p9_rfork_child(parent, child);
	p9_env_fork(child, (void *)parent->priv[3]);
	parent->priv[3] = 0;	/* the child has it now */
}

/*
 * The a.out loader
 */
static u32 be32(const u8 *p)
{
	return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static int p9_copy_from_file(struct file *file, loff_t pos,
			     unsigned long uaddr, size_t len)
{
	char *buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	int err = 0;

	if (!buf)
		return -ENOMEM;
	while (len && !err) {
		size_t n = min_t(size_t, len, PAGE_SIZE);
		ssize_t r = kernel_read(file, buf, n, &pos);

		if (r != n)
			err = r < 0 ? r : -EIO;
		else if (copy_to_user((void __user *)uaddr, buf, n))
			err = -EFAULT;
		uaddr += n;
		len -= n;
	}
	kfree(buf);
	return err;
}

/*
 * sp -> argc, argv[0..argc-1], nil; no environment (that is /env).
 * The words are 8 bytes for amd64, 4 for 386 (@w).
 */
static int p9_put_word(unsigned long sp, int i, unsigned long v, int w)
{
	return w == 4 ? put_user((u32)v, (u32 __user *)sp + i) :
			put_user(v, (unsigned long __user *)sp + i);
}

static int p9_create_tables(struct linux_binprm *bprm, unsigned long *spp,
			    int w)
{
	struct mm_struct *mm = current->mm;
	unsigned long p = mm->arg_start, sp;
	int i, argc = bprm->argc;

	sp = (bprm->p & ~7UL) - (argc + 2) * w;
	sp &= ~7UL;
	if (p9_put_word(sp, 0, argc, w))
		return -EFAULT;
	for (i = 0; i < argc; i++) {
		long len = strnlen_user((const char __user *)p, MAX_ARG_STRLEN);

		if (!len || len > MAX_ARG_STRLEN)
			return -EINVAL;
		if (p9_put_word(sp, 1 + i, p, w))
			return -EFAULT;
		p += len;
	}
	if (p9_put_word(sp, 1 + argc, 0, w))
		return -EFAULT;
	mm->arg_end = mm->env_start = mm->env_end = p;
	*spp = sp;
	return 0;
}

#ifdef ABI_ARCH_X86_64
/*
 * A 386 program's system calls are "movl $N, %eax; int $64" (the stubs
 * libc's 9syscall/mkfile makes, and APE's), which on Linux is a general
 * protection fault.  As compat32.c does for illumos, the stubs in the
 * text are rewritten to Linux's 32-bit gate, int $0x80, which is just as
 * long; the calls then come in through the core's hook.  The text is a
 * private mapping: the rewritten pages are private copies.
 *
 * Go's Syscall and Syscall6 take the number as an argument, and move the
 * others down over it: "movsl; movsl; movsl; int $64".
 */
static bool p9_is_int64(const u8 *p)
{
	static const u8 movs[] = { 0xa5, 0xa5, 0xa5, 0xcd, 0x40 };

	if (p[0] == 0xb8 && !p[2] && !p[3] && !p[4])
		return p[5] == 0xcd && p[6] == 0x40;
	return !memcmp(p + 2, movs, sizeof(movs));
}

#define P9_INT64_LEN	7	/* what p9_is_int64 looks at; the last is the 64 */

static int p9_patch386(struct file *file, unsigned long text)
{
	loff_t pos = 0;
	unsigned long off = 0, n = 0;
	u8 *buf;
	int err = 0;

	buf = kmalloc(PAGE_SIZE + P9_INT64_LEN, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	text += P9_HDRSZ386;		/* the header is mapped too */
	while (off < text && !err) {
		size_t want = min_t(unsigned long, text - off,
				    PAGE_SIZE + P9_INT64_LEN - 1);
		ssize_t r, i;

		pos = off;
		r = kernel_read(file, buf, want, &pos);
		if (r <= 0)
			break;
		for (i = 0; i + P9_INT64_LEN <= r; i++) {
			u8 b = 0x80;

			if (!p9_is_int64(buf + i))
				continue;
			if (access_process_vm(current,
					      P9_UTZERO386 + off + i + 6, &b, 1,
					      FOLL_FORCE | FOLL_WRITE) != 1) {
				err = -EFAULT;
				break;
			}
			n++;
		}
		if (r < P9_INT64_LEN)
			break;
		off += r - (P9_INT64_LEN - 1);
	}
	kfree(buf);
	return err;
}
#endif

#ifdef ABI_ARCH_MIPS
/*
 * The kernel's o32 ABI (signal frames, restarts), which the ELF loader
 * puts in thread.abi for an o32 program: not exported, so found by name.
 */
static void *p9_mips_abi32(void)
{
	static void *abi32;

	if (!abi32)
		abi32 = p9_ksym_data("mips_abi_32");
	return abi32;
}
#endif

/* the process in 32-bit (compat) or 64-bit mode, for the new image */
static void p9_set_model(bool is386)
{
#ifdef ABI_ARCH_X86_64
	if (is386) {
		set_personality_ia32(false);
		return;
	}
	/* as set_personality_64bit() (not exported): after a 386 image */
	clear_thread_flag(TIF_ADDR32);
#ifdef TS_COMPAT
	current_thread_info()->status &= ~TS_COMPAT;
#endif
#elif defined(ABI_ARCH_MIPS)
	/*
	 * as the ELF loader's __SET_PERSONALITY32_O32(): o32 registers and
	 * addresses, 32-bit FP registers (FR=0), and its ABI for signal
	 * frames and restarts (p9_load_binary() checked it is there)
	 */
	set_thread_flag(TIF_32BIT_REGS);
	set_thread_flag(TIF_32BIT_ADDR);
	clear_thread_flag(TIF_HYBRID_FPREGS);
	set_thread_flag(TIF_32BIT_FPREGS);
	current->thread.abi = p9_mips_abi32();
#elif defined(ABI_ARCH_PPC)
	/*
	 * a 64-bit task whose entry and handlers are plain addresses, as
	 * for an ELFv2 program (not function descriptors); or a 32-bit
	 * one, as the ELF loader's SET_PERSONALITY() makes it
	 */
	if (is386) {
		set_thread_flag(TIF_32BIT);
		clear_thread_flag(TIF_ELF2ABI);
	} else {
		clear_thread_flag(TIF_32BIT);
		set_thread_flag(TIF_ELF2ABI);
	}
#elif defined(CONFIG_COMPAT)
	/* as the ELF loader's COMPAT_SET_PERSONALITY(), or its undoing */
	if (is386)
		set_thread_flag(TIF_32BIT);
	else
		clear_thread_flag(TIF_32BIT);
#endif
}

#ifdef ABI_ARCH_RISCV
/*
 * What start_thread() (not exported) does: 64-bit user mode with the FP
 * registers on, and all of them, and fcsr, zero.
 */
static void p9_start_riscv(struct pt_regs *regs, unsigned long pc,
			   unsigned long sp)
{
	regs->status = SR_PIE | SR_UXL_64;
	regs->epc = pc;
	regs->sp = sp;
#ifdef CONFIG_FPU
	if (has_fpu()) {
		preempt_disable();
		csr_set(CSR_SSTATUS, SR_FS);
#define Z4(a, b, c, d) \
		asm volatile(".option push\n.option arch, +d\n" \
			     "fmv.d.x f" #a ", zero\nfmv.d.x f" #b ", zero\n" \
			     "fmv.d.x f" #c ", zero\nfmv.d.x f" #d ", zero\n" \
			     ".option pop")
		Z4(0, 1, 2, 3); Z4(4, 5, 6, 7); Z4(8, 9, 10, 11);
		Z4(12, 13, 14, 15); Z4(16, 17, 18, 19); Z4(20, 21, 22, 23);
		Z4(24, 25, 26, 27); Z4(28, 29, 30, 31);
#undef Z4
		asm volatile(".option push\n.option arch, +d\nfscsr zero\n"
			     ".option pop");
		csr_clear(CSR_SSTATUS, SR_FS);
		/* dirty: the state saved for this task is not this one */
		regs->status |= SR_FS_DIRTY;
		preempt_enable();
	}
#endif
}
#endif

static int p9_load_binary(struct linux_binprm *bprm)
{
	const u8 *h = bprm->buf;
	unsigned long text, data, bss, entry, textend, adata, abss, ebss, sp;
	unsigned long addr, utzero, hdrsz, tospage;
	bool is386;
	int err;

	if (be32(h) == P9_MAGIC && !IS_ENABLED(P9_NO64))
		is386 = false;
#ifdef ABI_ARCH_X86_64
	else if (be32(h) == P9_I_MAGIC && IS_ENABLED(CONFIG_IA32_EMULATION))
		is386 = true;
#elif defined(ABI_ARCH_MIPS)
	else if (be32(h) == (IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) ? P9_V_MAGIC :
							 P9_P_MAGIC) &&
		 IS_ENABLED(CONFIG_MIPS32_O32))
		is386 = true;
#elif defined(ABI_ARCH_PPC) && defined(CONFIG_COMPAT)
	else if (be32(h) == P9_Q_MAGIC)
		is386 = true;
#elif defined(ABI_ARCH_M68K)
	else if (be32(h) == P9_A_MAGIC)
		is386 = true;
#elif defined(ABI_ARCH_ARM64) && defined(CONFIG_COMPAT)
	else if (be32(h) == P9_E_MAGIC &&
		 /* system_supports_32bit_el0() but for asymmetric systems */
		 id_aa64pfr0_32bit_el0(read_sanitised_ftr_reg(SYS_ID_AA64PFR0_EL1)))
		is386 = true;
#endif
	else
		return -ENOEXEC;
	utzero = is386 ? P9_UTZERO386 : P9_UTZERO;
	hdrsz = is386 ? P9_HDRSZ386 : P9_HDRSZ;
	tospage = is386 ? P9_TOS386_PAGE : P9_TOS_PAGE;
	text = be32(h + 4);
	data = be32(h + 8);
	bss = be32(h + 12);
	entry = is386 ? be32(h + 20) :
			((u64)be32(h + 32) << 32) | be32(h + 36);
	textend = utzero + hdrsz + text;
	if (entry < utzero + hdrsz || entry >= textend)
		return -ENOEXEC;
	adata = ALIGN(textend, is386 ? P9_DATARND386 : P9_DATARND);
	abss = PAGE_ALIGN(adata + data);
	ebss = PAGE_ALIGN(adata + data + bss);
	if (is386 && ebss > tospage)
		return -ENOEXEC;
	if (i_size_read(file_inode(bprm->file)) < hdrsz + text + data)
		return -ENOEXEC;
#ifdef ABI_ARCH_MIPS
	if (!p9_mips_abi32()) {
		pr_warn_once("abi_plan9: mips_abi_32 not found (needs kallsyms through kprobes): no spim programs\n");
		return -ENOEXEC;
	}
#endif

	/* finalize_exec() makes this the limit of the process */
	if (bprm->rlim_stack.rlim_cur < P9_USTKSIZE)
		bprm->rlim_stack.rlim_cur = min(bprm->rlim_stack.rlim_max,
						P9_USTKSIZE);

	err = begin_new_exec(bprm);
	if (err)
		return err;
	p9_set_model(is386);
	setup_new_exec(bprm);

	/*
	 * The text segment starts with the header, at file offset 0.  A 386
	 * program's is at 4096, below the usual vm.mmap_min_addr: mapping it
	 * needs CAP_SYS_RAWIO, or vm.mmap_min_addr lowered to 4096.
	 */
	addr = vm_mmap(bprm->file, utzero, hdrsz + text,
		       PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, 0);
	if (IS_ERR_VALUE(addr)) {
		if (is386 && (addr == -EPERM || addr == -EACCES))
			pr_warn_once("abi_plan9: a 32-bit program's text is at %#lx: needs CAP_SYS_RAWIO or vm.mmap_min_addr=%lu\n",
				     utzero, utzero);
		return addr;
	}
#ifdef ABI_ARCH_X86_64
	if (is386) {
		err = p9_patch386(bprm->file, text);
		if (err)
			return err;
	}
#endif
	/* data is not page aligned in the file: copy it */
	if (ebss > adata) {
		addr = vm_mmap(NULL, adata, ebss - adata, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(addr))
			return addr;
		err = p9_copy_from_file(bprm->file, hdrsz + text, adata, data);
		if (err)
			return err;
	}
	/*
	 * A 386 stack ends under the Tos page, below 0xf0000000 as on
	 * Plan 9: near 4 GB, sprint()'s buf + 65536 would wrap around.
	 */
	/*
	 * (ppc64: with no vdso, Linux enters a signal handler through a
	 * trampoline it writes into the frame on the stack, which must
	 * then be executable)
	 */
	err = setup_arg_pages(bprm, is386 ? tospage : STACK_TOP,
			      IS_ENABLED(ABI_ARCH_PPC) ? EXSTACK_ENABLE_X :
							 EXSTACK_DISABLE_X);
	if (err)
		return err;
	/* after the stack moved: it may not pass another mapping */
	addr = vm_mmap(NULL, tospage, PAGE_SIZE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(addr))
		return addr;

	current->mm->start_code = utzero;
	current->mm->end_code = textend;
	current->mm->start_data = adata;
	current->mm->end_data = adata + data;
	current->mm->start_brk = current->mm->brk = ebss;
	current->mm->arg_start = bprm->p;
	current->mm->start_stack = bprm->p;

	err = p9_create_tables(bprm, &sp, is386 ? 4 : 8);
	if (err)
		return err;
	finalize_exec(bprm);
#ifdef ABI_ARCH_ARM64
	/*
	 * start_thread() (or compat_start_thread()) without its Spectre v4
	 * hook, which is not exported: SSBS stays clear, the safe setting.
	 */
	if (is386) {
		start_thread_common(current_pt_regs(), entry,
				    PSR_AA32_MODE_USR);
		current_pt_regs()->regs[13] = sp;
	} else {
		start_thread_common(current_pt_regs(), entry, PSR_MODE_EL0t);
		current_pt_regs()->sp = sp;
	}
#elif defined(ABI_ARCH_MIPS)
	/* what start_thread() (not exported) does, but for the DSP state */
	{
		struct pt_regs *r = current_pt_regs();

		r->cp0_status = (r->cp0_status & ~(ST0_CU0 | ST0_CU1 | ST0_CU2 |
						   ST0_FR | KU_MASK)) | KU_USER;
		lose_fpu(0);
		clear_thread_flag(TIF_MSA_CTX_LIVE);
		clear_used_math();
#ifdef CONFIG_MIPS_FP_SUPPORT
		atomic_set(&current->thread.bd_emu_frame, BD_EMUFRAME_NONE);
#endif
		r->cp0_epc = entry;
		r->regs[29] = sp;
	}
#elif defined(ABI_ARCH_RISCV)
	p9_start_riscv(current_pt_regs(), entry, sp);
#else
	start_thread(current_pt_regs(), entry, sp);
#endif
#ifdef ABI_ARCH_X86_64
	if (is386) {
		/* as compat_start_thread() (not exported) */
		current_pt_regs()->cs = __USER32_CS;
		current_pt_regs()->ss = __USER_DS;
		loadsegment(ds, __USER_DS);
		loadsegment(es, __USER_DS);
	}
#endif
	return 0;
}

/* Runs on the way out of exec(): _main expects the Tos in AX. */
static void p9_exec_setup(struct pt_regs *regs)
{
	u32 pid = task_tgid_vnr(current);

	put_user(pid, (u32 __user *)p9_tos_pid(regs));
#ifdef ABI_ARCH_ARM64
	{
		unsigned long sp32 = regs->regs[13];	/* an arm task's sp */

		memset(regs->regs, 0, sizeof(regs->regs));
		if (abi_user32(regs))
			regs->regs[13] = sp32;
	}
	regs->regs[0] = p9_tos(regs);	/* execregs() returns the Tos */
#elif defined(ABI_ARCH_MIPS)
	{
		unsigned long sp = regs->regs[29];

		memset(regs->regs, 0, sizeof(regs->regs));
		regs->regs[29] = sp;
		regs->regs[1] = p9_tos(regs);	/* _main takes the Tos in R1 */
	}
#elif defined(ABI_ARCH_PPC)
	{
		unsigned long sp = regs->gpr[1];

		/* R0 is zero (9l's r0iszero); _main takes the Tos in R3 */
		memset(regs->gpr, 0, sizeof(regs->gpr));
		regs->gpr[1] = sp;
		regs->gpr[3] = p9_tos(regs);
		regs->ctr = regs->link = regs->xer = regs->ccr = 0;
	}
#elif defined(ABI_ARCH_RISCV)
	{
		unsigned long pc = regs->epc, sp = regs->sp;

		memset(ABI_RV_X(regs), 0, 32 * sizeof(long));
		regs->epc = pc;
		regs->sp = sp;
		regs->s0 = p9_tos(regs);	/* _main takes the Tos in R8 */
	}
#elif defined(ABI_ARCH_M68K)
	/* _main takes the Tos in R0 (and sets A6 itself) */
	memset(ABI_M68K_R(regs), 0, 8 * sizeof(long));
	regs->d0 = p9_tos(regs);
#else
	regs->ax = p9_tos(regs);
	regs->bx = regs->cx = regs->dx = regs->si = regs->di = regs->bp = 0;
#endif
	p9_env_exec();
	p9_dbg_exec();		/* "hang": stop before the first instruction */
}

static struct abi_personality plan9_personality = {
	.name		= "plan9",
	.per		= PER_ABI_PLAN9,
	.owner		= THIS_MODULE,
	.sysent		= plan9_sysent,
	.decode		= p9_decode,
	.set_result	= p9_set_result,
	.fork_child	= p9_fork_child,
	.fork_return	= p9_fork_return,
	.fork_task	= p9_fork_task,
	.load_binary	= p9_load_binary,
	.exec_setup	= p9_exec_setup,
	.sig_deliver	= p9_sig_deliver,
#ifdef CONFIG_X86
	/*
	 * (x86 only: a 386 program's heap grows into ABI_TRAMP_ADDR32.  On
	 * mips and m68k this address is where the user address space ends,
	 * and elsewhere the usual page is out of the way.)
	 */
	.tramp32	= P9_TOS386_PAGE + PAGE_SIZE,	/* the heap is below */
#endif
	.catch_sigs	= BIT_ULL(SIGTRAP - 1),	/* breakpoints, see debug.c */
};

static int __init abi_plan9_init(void)
{
	int err;

	plan9_personality.nsysent = plan9_nsysent;
	/* 386 programs: the same calls, decoded from 4 byte slots */
	plan9_personality.sysent32 = plan9_sysent;
	plan9_personality.nsysent32 = plan9_nsysent;
	err = p9_devcons_init();
	if (err)
		return err;
	err = p9_srv_init();
	if (err)
		goto err_cons;
	err = p9_env_init();
	if (err)
		goto err_srv;
	err = p9_proc_init();
	if (err)
		goto err_env;
	err = p9_union_init();
	if (err)
		goto err_procfs;
	err = p9_shr_init();
	if (err)
		goto err_union;
	err = abi_register_personality(&plan9_personality);
	if (err)
		goto err_shr;
	p9_errsave_init();
	return 0;
err_shr:
	p9_shr_exit();
err_union:
	p9_union_exit();
err_procfs:
	p9_proc_exit();
err_env:
	p9_env_exit();
err_srv:
	p9_srv_exit();
err_cons:
	p9_devcons_exit();
	return err;
}

static void __exit abi_plan9_exit(void)
{
	abi_unregister_personality(&plan9_personality);
	p9_errsave_exit();
	p9_shr_exit();
	p9_union_exit();
	p9_proc_exit();
	p9_env_exit();
	p9_srv_exit();
	p9_devcons_exit();
	p9_exitmsg_flush();
	p9_rgroup_exit();
	p9_devmask_exit();
	p9_note_exit();
	p9_dbg_exit();
}

module_init(abi_plan9_init);
module_exit(abi_plan9_exit);

MODULE_DESCRIPTION("abiemu: Plan 9 (9front) amd64 emulation");
MODULE_LICENSE("GPL");
