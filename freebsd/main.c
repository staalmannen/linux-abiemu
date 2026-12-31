// SPDX-License-Identifier: GPL-2.0
/*
 * abi_freebsd - run FreeBSD/amd64 binaries on Linux
 *
 * FreeBSD executables are ELF files branded with EI_OSABI ==
 * ELFOSABI_FREEBSD.  The Linux ELF loader maps them (and their
 * /libexec/ld-elf.so.1) just fine; what is left to us is the start-up
 * convention, the auxiliary vector and of course the system calls.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/cpumask.h>
#include <linux/mman.h>
#include <linux/errno.h>

#include "freebsd.h"

static const unsigned short freebsd_errno[] = {
	BSD_ERRNO_COMMON,
	[EIDRM] = 82, [ENOMSG] = 83, [EOVERFLOW] = 84, [ECANCELED] = 85,
	[EILSEQ] = 86, [ENODATA] = 87 /* ENOATTR */, [EBADMSG] = 89,
	[EMULTIHOP] = 90, [ENOLINK] = 91, [EPROTO] = 92,
	[ENOTRECOVERABLE] = 95, [EOWNERDEAD] = 96, [ETIME] = 60,
	[ENOSR] = 55, [ENOSTR] = 22, [ENOMEDIUM] = 6, [EMEDIUMTYPE] = 79,
};

static const struct abi_flagmap freebsd_oflags[] = {
	{ 0x00000004, O_NONBLOCK }, { 0x00000008, O_APPEND },
	{ 0x00000040, FASYNC }, { 0x00000080, O_SYNC },
	{ 0x00000100, O_NOFOLLOW }, { 0x00000200, O_CREAT },
	{ 0x00000400, O_TRUNC }, { 0x00000800, O_EXCL },
	{ 0x00008000, O_NOCTTY }, { 0x00010000, O_DIRECT },
	{ 0x00020000, O_DIRECTORY }, { 0x00100000, O_CLOEXEC },
	{ 0x00400000, O_PATH }, { 0x01000000, O_DSYNC },
	{ 0 }
};

static const struct abi_flagmap freebsd_atflags[] = {
	{ 0x0100, AT_EACCESS }, { 0x0200, AT_SYMLINK_NOFOLLOW },
	{ 0x0400, AT_SYMLINK_FOLLOW }, { 0x0800, AT_REMOVEDIR },
	{ 0x4000, AT_EMPTY_PATH }, { 0 }
};

/* i386: calls with 64-bit arguments (bit n: argument n) */
static const struct abi_bsd_wide32 freebsd_wide32[] = {
	{ FREEBSD_SYS_lseek, 1<<1, true },
	{ FREEBSD_SYS_pread, 1<<3, false },
	{ FREEBSD_SYS_pwrite, 1<<3, false },
	{ FREEBSD_SYS_mmap, 1<<5, false },
	{ FREEBSD_SYS_truncate, 1<<1, false },
	{ FREEBSD_SYS_ftruncate, 1<<1, false },
	{ FREEBSD_SYS_preadv, 1<<3, false },
	{ FREEBSD_SYS_pwritev, 1<<3, false },
	{ FREEBSD_SYS_posix_fallocate, 1<<1 | 1<<2, false },
	{ FREEBSD_SYS_posix_fadvise, 1<<1 | 1<<2, false },
	{ FREEBSD_SYS_cpuset_getaffinity, 1<<2, false },
	{ FREEBSD_SYS_cpuset_setaffinity, 1<<2, false },
	{ FREEBSD_SYS_cpuset_getdomain, 1<<2, false },
	{ FREEBSD_SYS_cpuset_setdomain, 1<<2, false },
	{ FREEBSD_SYS_procctl, 1<<1, false },
	{ FREEBSD_SYS_wait6, 1<<1, false },
	{ FREEBSD_SYS_sendfile, 1<<2, false },
	{ 0 }
};

static const struct abi_bsd_ops freebsd_bsd_ops = {
	.wide32		= freebsd_wide32,
	.time64_32	= false,
	.ipc		= BSD_IPC_FREEBSD,
	.oflags		= freebsd_oflags,
	.atflags	= freebsd_atflags,
	.wcontinued	= 4,
	.wcont_status	= 0x13,
	.af_inet6	= 28,
	.sock_cloexec	= 0x10000000,
	.sock_nonblock	= 0x20000000,
	.nosigpipe	= true,
	.msg_nosignal	= 0x20000,
	.f_dupfd_cloexec = 17,
	.a64_conv	= BSD_A64_X8_INDIRECT,	/* number in x8; 0/198 take it from x0 */
	.a32_conv	= BSD_A32_R7,		/* number in r7 */
};

static int freebsd_probe_elf(struct linux_binprm *bprm,
			     const struct elfhdr *eh)
{
	if (eh->e_ident[EI_OSABI] == ELFOSABI_FREEBSD)
		return 1;
	/* riscv64: OS/ABI 0, and FreeBSD's ABI tag note (NT_FREEBSD_ABI_TAG) */
	if (eh->e_ident[EI_OSABI] != ELFOSABI_NONE)
		return 0;
	return abi_elf_has_note(bprm, eh, "FreeBSD", 1);
}

/* FreeBSD's auxiliary vector types where they differ from Linux */
#define FREEBSD_AT_IGNORE	1
#define FREEBSD_AT_EXECPATH	15
#define FREEBSD_AT_CANARY	16
#define FREEBSD_AT_CANARYLEN	17
#define FREEBSD_AT_OSRELDATE	18
#define FREEBSD_AT_NCPUS	19
#define FREEBSD_AT_PAGESIZES	20
#define FREEBSD_AT_PAGESIZESLEN	21
#define FREEBSD_AT_STACKPROT	23
#define FREEBSD_AT_BSDFLAGS	27

/* an auxiliary vector word: 4 bytes for an i386 program */
#define FREEBSD_WORD	(abi_user32(current_pt_regs()) ? 4 : 8)

struct freebsd_auxv_state {
	unsigned long pagesz_ptr;	/* user address of the AT_PAGESZ value */
	bool rewrite;
};

/*
 * The Linux loader has already built an auxiliary vector.  It cannot
 * grow, so reuse the slots of entries FreeBSD has no use for.
 */
static void freebsd_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	struct freebsd_auxv_state *st = arg;

	if (!st->rewrite) {
		if (av->type == AT_PAGESZ)
			st->pagesz_ptr = uaddr + FREEBSD_WORD;
		return;
	}

	switch (av->type) {
	case AT_PHDR: case AT_PHENT: case AT_PHNUM: case AT_PAGESZ:
	case AT_BASE: case AT_FLAGS: case AT_ENTRY:
	case AT_UID: case AT_EUID: case AT_GID: case AT_EGID:
		break;			/* same meaning */
	case AT_EXECFN:
		av->type = FREEBSD_AT_EXECPATH;
		break;
	case AT_RANDOM:			/* 16 random bytes */
		av->type = FREEBSD_AT_CANARY;
		break;
	case AT_HWCAP2:
		av->type = FREEBSD_AT_CANARYLEN;
		av->val = 16;
		break;
	case AT_CLKTCK:
		av->type = FREEBSD_AT_OSRELDATE;
		av->val = FREEBSD_OSRELDATE;
		break;
	case AT_HWCAP:
		av->type = FREEBSD_AT_NCPUS;
		av->val = num_online_cpus();
		break;
	case AT_SECURE:
		av->type = FREEBSD_AT_STACKPROT;
		av->val = PROT_READ | PROT_WRITE;
		break;
	case AT_PLATFORM:
		/* a one element array: the AT_PAGESZ value itself */
		if (st->pagesz_ptr) {
			av->type = FREEBSD_AT_PAGESIZES;
			av->val = st->pagesz_ptr;
			break;
		}
		fallthrough;
	default:
		av->type = FREEBSD_AT_IGNORE;
		break;
	case AT_SYSINFO_EHDR:
		if (st->pagesz_ptr) {
			av->type = FREEBSD_AT_PAGESIZESLEN;
			av->val = FREEBSD_WORD;
		} else {
			av->type = FREEBSD_AT_IGNORE;
		}
		break;
	}
}

static void freebsd_exec_setup(struct pt_regs *regs)
{
	struct freebsd_auxv_state st = { 0 };

	abi_auxv_rewrite(abi_regs_sp(regs), freebsd_auxv, &st);
	st.rewrite = true;
	abi_auxv_rewrite(abi_regs_sp(regs), freebsd_auxv, &st);

#ifdef ABI_ARCH_ARM64
	if (abi_user32(regs)) {
		/* arm, as exec_setregs: r0 the stack, lr the entry */
		regs->regs[0] = regs->regs[13];
		regs->regs[1] = 0;
		regs->regs[2] = 0;		/* no cleanup function */
		regs->regs[14] = regs->pc;
		return;
	}
	/* _start(ap): x0 at argc, x2 a cleanup function (none) */
	regs->regs[0] = regs->sp;
	regs->regs[2] = 0;
	regs->regs[30] = regs->pc;
#elif defined(ABI_ARCH_PPC)
	{
		/*
		 * as exec_setregs(): _start(argc, argv, envp, aux, cleanup,
		 * ps_strings), r12 the entry, and r1 48 bytes lower
		 */
		unsigned long sp = regs->gpr[1], argc = 0;

		if (get_user(argc, (unsigned long __user *)sp))
			argc = 0;
		regs->gpr[3] = argc;
		regs->gpr[4] = sp + 8;
		regs->gpr[5] = sp + 8 * (2 + argc);
		regs->gpr[6] = 0;
		regs->gpr[7] = 0;
		regs->gpr[8] = 0;
		regs->gpr[12] = regs->nip;
		regs->gpr[1] = (sp - 48) & ~15UL;
	}
#elif defined(ABI_ARCH_RISCV)
	/*
	 * as exec_setregs(): _start(ap, obj_main, cleanup), a0 at argc,
	 * ra the entry (rtld passes its exit function in a2)
	 */
	regs->a0 = regs->sp;
	regs->a1 = 0;
	regs->a2 = 0;
	regs->ra = regs->epc;
#else
	if (abi_user32(regs)) {
		/* i386 _start: %esp at argc, %edx a cleanup function */
		regs->dx = 0;
		return;
	}

	/*
	 * _start(char **ap, void (*cleanup)(void)) is entered like a C
	 * function: %rdi points at argc and the stack looks as if a
	 * return address had been pushed.
	 */
	regs->di = regs->sp;
	regs->si = 0;
	regs->sp = ((regs->sp - 8) & ~0xfUL) + 8;
#endif
}

static struct abi_personality freebsd_personality = {
	.name		= "freebsd",
	.per		= PER_ABI_FREEBSD,
	.owner		= THIS_MODULE,
	.sysent		= freebsd_sysent,
	.sysent32	= freebsd_sysent,
	.errno_map	= freebsd_errno,
	.nerrno		= ARRAY_SIZE(freebsd_errno),
	.data		= &freebsd_bsd_ops,
	.decode		= abi_bsd_decode,
	.set_result	= abi_bsd_set_result,
	.fork_child	= abi_bsd_fork_child,
	.fork_task	= abi_bsd_fork_task,
	.probe_elf	= freebsd_probe_elf,
	.exec_setup	= freebsd_exec_setup,
	.sig_deliver	= freebsd_sig_deliver,
	.sig_return	= freebsd_sig_return,
};

static int __init abi_freebsd_init(void)
{
	int err;

	freebsd_personality.nsysent = freebsd_nsysent;
	freebsd_personality.nsysent32 = freebsd_nsysent;
	err = freebsd_robust_init();
	if (err)
		return err;
	err = abi_register_personality(&freebsd_personality);
	if (err)
		freebsd_robust_exit();
	return err;
}

static void __exit abi_freebsd_exit(void)
{
	abi_unregister_personality(&freebsd_personality);
	freebsd_robust_exit();
	freebsd_umtx_exit();
}

module_init(abi_freebsd_init);
module_exit(abi_freebsd_exit);

MODULE_DESCRIPTION("abiemu: FreeBSD/amd64 system call emulation");
MODULE_LICENSE("GPL");
