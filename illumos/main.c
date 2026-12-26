// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - run illumos (OpenSolaris, OmniOS, SmartOS...) amd64
 * binaries on Linux
 *
 * illumos binaries are mostly branded ELFOSABI_SYSV; they are recognised
 * by ELFOSABI_SOLARIS, by the illumos run-time linker as interpreter, or
 * by the Sun specific program headers the illumos link-editor emits.
 *
 * The system call convention is the BSD one (carry flag plus positive
 * errno), but the numbering of errno values and signals is SVR4.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/slab.h>
#ifdef CONFIG_X86_64
#include <asm/processor-flags.h>
#include <asm/sigcontext.h>
#include <asm/msr.h>
#include <asm/segment.h>
#endif
#include <linux/timekeeping.h>
#include <linux/sched.h>

#include <abiemu/bsd.h>
#include "illumos.h"

static const unsigned short illumos_errno[] = {
	[ENOMSG] = 35, [EIDRM] = 36, [ECHRNG] = 37, [EL2NSYNC] = 38,
	[EL3HLT] = 39, [EL3RST] = 40, [ELNRNG] = 41, [EUNATCH] = 42,
	[ENOCSI] = 43, [EL2HLT] = 44, [EDEADLK] = 45, [ENOLCK] = 46,
	[ECANCELED] = 47, [EDQUOT] = 49, [EBADE] = 50, [EBADR] = 51,
	[EXFULL] = 52, [ENOANO] = 53, [EBADRQC] = 54, [EBADSLT] = 55,
	[EBFONT] = 57, [EOWNERDEAD] = 58, [ENOTRECOVERABLE] = 59,
	[ENOSTR] = 60, [ENODATA] = 61, [ETIME] = 62, [ENOSR] = 63,
	[ENONET] = 64, [ENOPKG] = 65, [EREMOTE] = 66, [ENOLINK] = 67,
	[EADV] = 68, [ESRMNT] = 69, [ECOMM] = 70, [EPROTO] = 71,
	[EMULTIHOP] = 74, [EBADMSG] = 77, [ENAMETOOLONG] = 78,
	[EOVERFLOW] = 79, [ENOTUNIQ] = 80, [EBADFD] = 81, [EREMCHG] = 82,
	[ELIBACC] = 83, [ELIBBAD] = 84, [ELIBSCN] = 85, [ELIBMAX] = 86,
	[ELIBEXEC] = 87, [EILSEQ] = 88, [ENOSYS] = 89, [ELOOP] = 90,
	[ERESTART] = 91, [ESTRPIPE] = 92, [ENOTEMPTY] = 93, [EUSERS] = 94,
	[ENOTSOCK] = 95, [EDESTADDRREQ] = 96, [EMSGSIZE] = 97,
	[EPROTOTYPE] = 98, [ENOPROTOOPT] = 99, [EPROTONOSUPPORT] = 120,
	[ESOCKTNOSUPPORT] = 121, [EOPNOTSUPP] = 122, [EPFNOSUPPORT] = 123,
	[EAFNOSUPPORT] = 124, [EADDRINUSE] = 125, [EADDRNOTAVAIL] = 126,
	[ENETDOWN] = 127, [ENETUNREACH] = 128, [ENETRESET] = 129,
	[ECONNABORTED] = 130, [ECONNRESET] = 131, [ENOBUFS] = 132,
	[EISCONN] = 133, [ENOTCONN] = 134, [ESHUTDOWN] = 143,
	[ETOOMANYREFS] = 144, [ETIMEDOUT] = 145, [ECONNREFUSED] = 146,
	[EHOSTDOWN] = 147, [EHOSTUNREACH] = 148, [EALREADY] = 149,
	[EINPROGRESS] = 150, [ESTALE] = 151, [ENOMEDIUM] = 6,
	[ENOTSUPP] = 48, [EUCLEAN] = 5, [ENOTNAM] = 22, [EREMOTEIO] = 5,
};

#ifdef CONFIG_X86_64	/* (sparc: sparc.c) */
/*
 * A 32-bit call: the number in %eax, the arguments on the user stack
 * above the return address of the libc stub; 0 is syscall(nr, ...).
 * Numbers from 0x1000 on are rewritten fast traps (compat32.c).
 */
static int il32_decode(struct abi_ctx *ctx)
{
	struct pt_regs *regs = ctx->regs;
	u32 a[ABI_MAXARGS + 2] = { 0 };
	int i, skip = 0;

	ctx->nr = (u32)regs->orig_ax;
	if (ctx->nr >= 0x1000 && ctx->nr < 0x1010) {
		struct sigcontext sc = { .ax = ctx->nr - 0x1000 };

		if (!illumos_fasttrap(&sc))
			return -ENOSYS;
		regs->ax = (u32)sc.ax;
		regs->dx = (u32)sc.dx;
		ctx->flags |= ABI_F_NORESULT;
		return 1;
	}
	/* what can be read: the stack may end just above the arguments */
	for (i = 0; i < ARRAY_SIZE(a); i++)
		if (get_user(a[i], (u32 __user *)regs->sp + 1 + i))
			break;
	if (ctx->nr == 0) {
		ctx->nr = a[0];
		skip = 1;
	}
	for (i = 0; i < ABI_MAXARGS; i++)
		ctx->args[i] = a[i + skip];
	return 0;
}

static int illumos_decode(struct abi_ctx *ctx)
{
	int stop;

	if (abi_user32(ctx->regs)) {
		int r = il32_decode(ctx);

		if (r || ilctl_syscall_entry(ctx) != 2)
			return r;
		return -EINTR;		/* PRSABORT */
	}
	stop = ilctl_syscall_entry(ctx);

	if (stop == 2) {
		/* PCRUN's PRSABORT: the call fails without running */
		ctx->nr = ctx->regs->orig_ax;
		return -EINTR;
	}
	if (stop) {
		/* stopped at the entry: a debugger may have changed them */
		struct pt_regs *r = ctx->regs;

		ctx->sv_nr = r->orig_ax;
		ctx->sv_di = r->di;
		ctx->sv_si = r->si;
		ctx->sv_dx = r->dx;
		ctx->sv_r10 = r->r10;
		ctx->sv_r8 = r->r8;
		ctx->sv_r9 = r->r9;
	}
	abi_decode_sysv(ctx);
	if (ctx->nr == 0) {		/* indirect: syscall(nr, ...) */
		unsigned long a6 = 0;

		if (get_user(a6, (unsigned long __user *)(ctx->regs->sp + 8)))
			a6 = 0;
		ctx->nr = ctx->args[0];
		memmove(&ctx->args[0], &ctx->args[1], 5 * sizeof(long));
		ctx->args[5] = a6;
	}
	return 0;
}

static void illumos_set_result(struct abi_ctx *ctx, long ret)
{
	struct pt_regs *regs = ctx->regs;

	if (abi_is_error(ret)) {
		int err = abi_errno(ctx->pers, ret);

		if (err == -ret && err > 34)	/* no SVR4 equivalent */
			err = EIO;
		regs->ax = err;
		regs->flags |= X86_EFLAGS_CF;
	} else {
		regs->ax = ret;
		regs->flags &= ~X86_EFLAGS_CF;
	}
	if (abi_user32(regs))
		regs->ax = (u32)regs->ax;
	else
		regs->r11 = regs->flags;
	ilctl_syscall_exit(ctx);	/* a traced exit stops here */
	/* then a traced vfork waits (an error has the carry flag) */
	ilctl_vfwait(ctx, (regs->flags & X86_EFLAGS_CF) ? -1 : (long)regs->ax);
}

/* forksys(): the child sees rval1 = parent pid, rval2 = 1 */
static void illumos_fork_child(struct abi_ctx *parent, struct pt_regs *child)
{
	if (ilctl_agent_fork_child(parent, child))
		return;				/* the /proc agent LWP */
	if (parent->flags & BSD_F_THREAD) {	/* a new LWP */
		abi_bsd_fork_child(parent, child);
		illumos_lwp_fork_child(parent, child);
		return;
	}
	child->ax = task_tgid_vnr(current);
	child->dx = 1;
	child->flags &= ~X86_EFLAGS_CF;
}

#define PT_SUNWBSS	0x6ffffffa
#define PT_SUNWSTACK	0x6ffffffb

static int illumos_probe_elf(struct linux_binprm *bprm, const struct elfhdr *eh)
{
	char interp[64];

	if (eh->e_ident[EI_OSABI] == ELFOSABI_SOLARIS)
		return 1;
	if (eh->e_ident[EI_OSABI] != ELFOSABI_NONE)
		return 0;
	if (!abi_elf_interp(bprm, eh, interp, sizeof(interp)))
		return 0;
	if (eh->e_ident[EI_CLASS] == ELFCLASS32)	/* see compat32.c */
		return !strcmp(interp, "/usr/lib/ld.so.1") ||
		       !strcmp(interp, "/lib/ld.so.1");
	return !strcmp(interp, "/usr/lib/amd64/ld.so.1") ||
	       !strcmp(interp, "/lib/amd64/ld.so.1");
}
#endif /* CONFIG_X86_64 */

/*
 * The auxiliary vector: AT_SUN_* entries replace the Linux specific
 * ones.  AT_SUN_PLATFORM must point to "i86pc", which we place in a
 * page of its own.
 */
#define AT_SUN_UID	2000
#define AT_SUN_RUID	2001
#define AT_SUN_GID	2002
#define AT_SUN_RGID	2003
#define AT_SUN_PLATFORM	2008
#define AT_SUN_HWCAP	2009
#define AT_SUN_EXECNAME	2014
#define AT_SUN_AUXFLAGS	2017
#define AF_SUN_SETUGID	0x1

void illumos_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	unsigned long platform = *(unsigned long *)arg;

	switch (av->type) {
	case AT_PHDR: case AT_PHENT: case AT_PHNUM: case AT_PAGESZ:
	case AT_BASE: case AT_FLAGS: case AT_ENTRY:
		break;
	case AT_UID:	av->type = AT_SUN_RUID; break;
	case AT_EUID:	av->type = AT_SUN_UID; break;
	case AT_GID:	av->type = AT_SUN_RGID; break;
	case AT_EGID:	av->type = AT_SUN_GID; break;
	case AT_EXECFN:	av->type = AT_SUN_EXECNAME; break;
	case AT_SECURE:
		/*
		 * ld.so.1 takes a missing AT_SUN_AUXFLAGS as all flags set,
		 * AF_SUN_NOPLM included, and then never sets up libc as the
		 * primary link map (no malloc, no static TLS).
		 */
		av->type = AT_SUN_AUXFLAGS;
		av->val = av->val ? AF_SUN_SETUGID : 0;
		break;
	case AT_HWCAP:
		av->type = AT_SUN_HWCAP;
		av->val = 0;
		break;
	case AT_PLATFORM:
		if (platform) {
			av->type = AT_SUN_PLATFORM;
			av->val = platform;
			break;
		}
		fallthrough;
	default:
		av->type = AT_IGNORE;
	}
}

#ifdef CONFIG_X86_64
/*
 * Point %fs at a zeroed page.  libc_init() reads the thread pointer from
 * %fs:0 before anything has set it; an illumos kernel starts processes
 * with a thread pointer that reads as NULL there.
 */
static void illumos_set_fsbase(unsigned long base)
{
	preempt_disable();
	loadsegment(fs, 0);
	wrmsrq(MSR_FS_BASE, base);
	current->thread.fsindex = 0;
	current->thread.fsbase = base;
	preempt_enable();
}

/* The page: zeroes at 0 (the NULL thread pointer), the platform name at 64. */
#define IL_PLATFORM_OFF	64

struct il32_aux {
	unsigned long plat;	/* first: illumos_auxv() reads only this */
	unsigned long base;	/* AT_BASE: where ld.so.1 is */
};

static void il32_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	struct il32_aux *x = arg;

	if (av->type == AT_BASE)
		x->base = av->val;
	illumos_auxv(av, uaddr, arg);
}

/* a 32-bit image: %gs at the zeroed page, ld.so.1's traps rewritten */
static void il32_exec_setup(struct pt_regs *regs)
{
	struct il32_aux x = { 0 };
	unsigned long page;

	page = il32_map_anon(PAGE_SIZE);
	if (!IS_ERR_VALUE(page)) {
		abi32_set_gs(page);
		if (!copy_to_user((void __user *)page + IL_PLATFORM_OFF,
				  "i86pc", 6))
			x.plat = page + IL_PLATFORM_OFF;
	}
	abi_auxv_rewrite(regs->sp, il32_auxv, &x);
	if (x.base)
		il32_patch_image(x.base, x.base);
	regs->dx = 0;
	ilctl_exec_exit();
}

static void illumos_exec_setup(struct pt_regs *regs)
{
	unsigned long page, plat = 0;

	if (abi_user32(regs)) {
		il32_exec_setup(regs);
		return;
	}

	page = abi_map_anon(0, PAGE_SIZE, PROT_READ | PROT_WRITE, 0);
	if (!IS_ERR_VALUE(page)) {
		illumos_set_fsbase(page);
		if (!copy_to_user((void __user *)page + IL_PLATFORM_OFF,
				  "i86pc", 6))
			plat = page + IL_PLATFORM_OFF;
	}
	abi_auxv_rewrite(regs->sp, illumos_auxv, &plat);
	regs->dx = 0;		/* no atexit() handler from a loader */
	ilctl_exec_exit();
}

/*
 * Fast traps: "int $0xd2" with the trap number in %eax, used by libc
 * and ld.so.1 for the clocks.  Linux has no gate there, so they arrive
 * as a SIGSEGV and are emulated here (see the core's trap hook).
 */
#define T_FASTTRAP	0xd2
enum { T_FNULL, T_FGETFP, T_FSETFP, T_GETHRTIME, T_GETHRVTIME,
       T_GETHRESTIME, T_GETLGRP };

/* is the instruction at @ip illumos' fast trap (emulated, see below)? */
bool illumos_is_fasttrap(unsigned long ip)
{
	u8 insn[2];

	return !copy_from_user(insn, (void __user *)ip, 2) &&
	       insn[0] == 0xcd && insn[1] == T_FASTTRAP;
}

/* fast trap sc->ax: the results in sc->ax and sc->dx; 0 if unknown */
int illumos_fasttrap(struct sigcontext *sc)
{
	u64 v;

	switch ((u32)sc->ax) {
	case T_FNULL:
	case T_FGETFP:
	case T_FSETFP:
		break;
	case T_GETHRTIME:			/* hrtime_t in %rax (and %edx) */
		v = ktime_get_ns();
		sc->ax = v;
		sc->dx = v >> 32;
		break;
	case T_GETHRVTIME:			/* this LWP's CPU time */
		v = current->se.sum_exec_runtime;
		sc->ax = v;
		sc->dx = v >> 32;
		break;
	case T_GETHRESTIME: {			/* seconds in %rax, ns in %edx */
		struct timespec64 ts;

		ktime_get_real_ts64(&ts);
		sc->ax = ts.tv_sec;
		sc->dx = ts.tv_nsec;
		break;
	}
	case T_GETLGRP:				/* CPU and home lgroup */
		sc->ax = raw_smp_processor_id();
		sc->dx = 0;
		break;
	default:
		return 0;
	}
	return 1;
}

static int illumos_trap(struct abi_ctx *ctx, struct sigcontext *sc)
{
	u8 insn[2];

	if (copy_from_user(insn, (void __user *)sc->ip, 2) ||
	    insn[0] != 0xcd || insn[1] != T_FASTTRAP ||
	    !illumos_fasttrap(sc))
		return 0;
	sc->ip += 2;
	return 1;
}
#endif /* CONFIG_X86_64 */

static struct abi_personality illumos_personality = {
	.name		= "illumos",
	.per		= PER_ABI_ILLUMOS,
	.owner		= THIS_MODULE,
	.sysent		= illumos_sysent,
#ifdef CONFIG_X86_64
	.sysent32	= illumos_sysent32,
#endif
	.errno_map	= illumos_errno,
	.nerrno		= ARRAY_SIZE(illumos_errno),
	.decode		= illumos_decode,
	.set_result	= illumos_set_result,
	.fork_child	= illumos_fork_child,
	.fork_task	= illumos_lwp_fork_task,
	.fork_return	= illumos_lwp_fork_return,
#ifdef CONFIG_X86_64
	.trap		= illumos_trap,
#else
	.sc_trap	= 0x40,
	.sc_trap32	= 8,
	.sparc_trap	= illumos_sparc_trap,
#endif
#ifdef CONFIG_X86_64
	.tramp_call	= illumos_tramp_call,
#endif
	.probe_elf	= illumos_probe_elf,
	.exec_setup	= illumos_exec_setup,
	.sig_deliver	= illumos_sig_deliver,
	.sig_return	= illumos_sig_return,
};

static int __init abi_illumos_init(void)
{
	int err;

	illumos_personality.nsysent = illumos_nsysent;
#ifdef CONFIG_X86_64
	illumos_personality.nsysent32 = illumos_nsysent32;
#endif
	err = illumos_door_init();
	if (err)
		return err;
	err = illumos_proc_init();
	if (err) {
		illumos_door_exit();
		return err;
	}
	err = ilctl_sig_init();
	if (err) {
		illumos_proc_exit();
		illumos_door_exit();
		return err;
	}
	err = abi_register_personality(&illumos_personality);
	if (err) {
		ilctl_sig_exit();
		illumos_proc_exit();
		illumos_door_exit();
	}
	return err;
}

static void __exit abi_illumos_exit(void)
{
	abi_unregister_personality(&illumos_personality);
	ilctl_sig_exit();
	illumos_proc_exit();
	illumos_door_exit();
	ilctl_exit();
}

module_init(abi_illumos_init);
module_exit(abi_illumos_exit);

MODULE_DESCRIPTION("abiemu: illumos (amd64, i386, sparc) system call emulation");
MODULE_LICENSE("GPL");
