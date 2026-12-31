// SPDX-License-Identifier: GPL-2.0
/*
 * abi_openbsd - run OpenBSD/amd64 binaries on Linux
 *
 * OpenBSD executables carry an ".note.openbsd.ident" ELF note.  Their
 * crt0 takes everything from the stack, so apart from the auxiliary
 * vector nothing needs to be set up at exec time.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/errno.h>

#include "openbsd.h"

static const unsigned short openbsd_errno[] = {
	BSD_ERRNO_COMMON,
	[ENODATA] = 83 /* ENOATTR */, [EILSEQ] = 84, [ENOMEDIUM] = 85,
	[EMEDIUMTYPE] = 86, [EOVERFLOW] = 87, [ECANCELED] = 88, [EIDRM] = 89,
	[ENOMSG] = 90, [EBADMSG] = 92, [ENOTRECOVERABLE] = 93,
	[EOWNERDEAD] = 94, [EPROTO] = 95,
	[EMULTIHOP] = 95, [ENOLINK] = 95, [ETIME] = 60, [ENOSR] = 55,
	[ENOSTR] = 22,
};

static const struct abi_flagmap openbsd_oflags[] = {
	{ 0x00004, O_NONBLOCK }, { 0x00008, O_APPEND }, { 0x00040, FASYNC },
	{ 0x00080, O_SYNC }, { 0x00100, O_NOFOLLOW }, { 0x00200, O_CREAT },
	{ 0x00400, O_TRUNC }, { 0x00800, O_EXCL }, { 0x08000, O_NOCTTY },
	{ 0x10000, O_CLOEXEC }, { 0x20000, O_DIRECTORY }, { 0 }
};

static const struct abi_flagmap openbsd_atflags[] = {
	{ 0x01, AT_EACCESS }, { 0x02, AT_SYMLINK_NOFOLLOW },
	{ 0x04, AT_SYMLINK_FOLLOW }, { 0x08, AT_REMOVEDIR }, { 0 }
};

/* i386: calls with 64-bit arguments (bit n: argument n) */
static const struct abi_bsd_wide32 openbsd_wide32[] = {
	{ OPENBSD_SYS_lseek, 1<<1, true },
	{ OPENBSD_SYS_pread, 1<<3, false },
	{ OPENBSD_SYS_pwrite, 1<<3, false },
	{ OPENBSD_SYS_mmap, 1<<5, false },
	{ OPENBSD_SYS_mquery, 1<<5, false },
	{ OPENBSD_SYS_truncate, 1<<1, false },
	{ OPENBSD_SYS_ftruncate, 1<<1, false },
	{ OPENBSD_SYS_preadv, 1<<3, false },
	{ OPENBSD_SYS_pwritev, 1<<3, false },
	{ 0 }
};

static const struct abi_bsd_ops openbsd_bsd_ops = {
	.ppc_r0_err	= true,
	.wide32		= openbsd_wide32,
	.time64_32	= true,
	.ipc		= BSD_IPC_OPENBSD,
	.oflags		= openbsd_oflags,
	.atflags	= openbsd_atflags,
	.wcontinued	= 8,
	.wcont_status	= 0xffff,
	.af_inet6	= 24,
	.sock_cloexec	= 0x8000,
	.sock_nonblock	= 0x4000,
	.msg_nosignal	= 0x400,
	.f_dupfd_cloexec = 10,
	.a64_conv	= BSD_A64_X8,	/* number in x8 */
	.a32_conv	= BSD_A32_R12,	/* number in r12 */
	.a32_cmsg_align	= 8,
};

#define NT_OPENBSD_IDENT	1

static int openbsd_probe_elf(struct linux_binprm *bprm, const struct elfhdr *eh)
{
	/* OpenBSD's own toolchain marks ELFOSABI_OPENBSD (12); others none */
	if (eh->e_ident[EI_OSABI] != ELFOSABI_NONE &&
	    eh->e_ident[EI_OSABI] != 12)
		return 0;
	return abi_elf_has_note(bprm, eh, "OpenBSD", NT_OPENBSD_IDENT);
}

/*
 * Where file offset 0 of the program is mapped: its load base.  OpenBSD
 * gives a static PIE (no interpreter) its own base in AUX_base, which
 * its self-relocation needs; Linux gives 0.
 */
static unsigned long openbsd_exe_base(unsigned long phdr)
{
	struct vm_area_struct *vma;
	unsigned long base = 0;

	mmap_read_lock(current->mm);
	vma = find_vma(current->mm, phdr);
	if (vma && vma->vm_start <= phdr && vma->vm_file)
		base = vma->vm_start - (vma->vm_pgoff << PAGE_SHIFT);
	mmap_read_unlock(current->mm);
	return base;
}

/* Only the classic SVR4 entries mean the same thing on OpenBSD. */
static void openbsd_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	unsigned long *phdr = arg;

	switch (av->type) {
	case AT_PHDR:
		*phdr = av->val;
		break;
	case AT_BASE:
		if (!av->val && *phdr)
			av->val = openbsd_exe_base(*phdr);
		break;
	case AT_PHENT: case AT_PHNUM: case AT_PAGESZ:
	case AT_FLAGS: case AT_ENTRY:
		break;
	default:
		av->type = AT_IGNORE;
	}
}

/*
 * OpenBSD's AuxInfo is { int au_id; long au_v; }: on a big-endian
 * 64-bit machine the id is the upper half of Linux's 64-bit type.
 */
static void __maybe_unused openbsd_auxv_be(struct abi_auxv *av,
					   unsigned long uaddr, void *arg)
{
	av->type <<= 32;
}

static void openbsd_exec_setup(struct pt_regs *regs)
{
	unsigned long phdr = 0;

	abi_auxv_rewrite(abi_exec_sp(regs), openbsd_auxv, &phdr);
#if defined(CONFIG_64BIT) && defined(CONFIG_CPU_BIG_ENDIAN)
	if (!abi_user32(regs))
		abi_auxv_rewrite(abi_exec_sp(regs), openbsd_auxv_be, NULL);
#endif
#if defined(ABI_ARCH_ARM64)
	regs->regs[2] = 0;	/* no cleanup function */
#elif defined(ABI_ARCH_MIPS)
	regs->regs[25] = regs->cp0_epc;	/* t9, as setregs(): abicalls */
#elif defined(ABI_ARCH_SPARC)
	/* (setregs(): all registers 0 but %sp, as Linux has them) */
#elif defined(ABI_ARCH_PPC)
	if (!abi_user32(regs)) {
		/*
		 * powerpc64 setregs(): r3 argc, r4 argv, r5 envp, r6 the
		 * AuxInfo, r12 the entry (an ELFv2 function's TOC comes
		 * from it); r7 is crt0's cleanup, none here
		 */
		unsigned long sp = abi_regs_sp(regs), e, v;
		unsigned long argc = 0;

		get_user(argc, (unsigned long __user *)sp);
		regs->gpr[3] = argc;
		regs->gpr[4] = sp + 8;
		e = sp + 8 * (argc + 2);
		regs->gpr[5] = e;
		while (!get_user(v, (unsigned long __user *)e) && v)
			e += 8;
		regs->gpr[6] = e + 8;
		regs->gpr[7] = 0;
		regs->gpr[12] = regs->nip;
	} else {
		/*
		 * setregs(): __start(argc, argv, envp, nenv), r1 32 below
		 * where it rounds the stack to (cleanup, from ld.so, is r7)
		 */
		unsigned long sp = abi_regs_sp(regs);
		u32 argc = 0, v, n = 0;
		unsigned long e;

		get_user(argc, (u32 __user *)sp);
		e = sp + 4 * (argc + 2);
		regs->gpr[3] = argc;
		regs->gpr[4] = sp + 4;
		regs->gpr[5] = e;
		while (!get_user(v, (u32 __user *)e) && v) {
			n++;
			e += 4;
		}
		regs->gpr[6] = n;
		regs->gpr[7] = 0;
		regs->gpr[1] = ((sp - 8) & ~15UL) - 32;
		put_user(0, (u32 __user *)regs->gpr[1]);
	}
#elif defined(ABI_ARCH_RISCV)
	/* setregs(): all registers 0 but sp, and ra the entry */
	regs->a0 = 0;
	regs->ra = regs->epc;
#else
	regs->dx = 0;		/* no cleanup function */
#endif
}

static struct abi_personality openbsd_personality = {
	.name		= "openbsd",
	.per		= PER_ABI_OPENBSD,
	.owner		= THIS_MODULE,
	.sysent		= openbsd_sysent,
	.sysent32	= openbsd_sysent,
	.errno_map	= openbsd_errno,
	.ppc_hi64	= true,
	.nerrno		= ARRAY_SIZE(openbsd_errno),
	.data		= &openbsd_bsd_ops,
	.decode		= abi_bsd_decode,
	.set_result	= abi_bsd_set_result,
	.fork_child	= abi_bsd_fork_child,
	.fork_task	= abi_bsd_fork_task,
	.probe_elf	= openbsd_probe_elf,
	.exec_setup	= openbsd_exec_setup,
	.sig_deliver	= openbsd_sig_deliver,
	.sig_return	= openbsd_sig_return,
};

static int __init abi_openbsd_init(void)
{
	openbsd_personality.nsysent = openbsd_nsysent;
	openbsd_personality.nsysent32 = openbsd_nsysent;
	return abi_register_personality(&openbsd_personality);
}

static void __exit abi_openbsd_exit(void)
{
	abi_unregister_personality(&openbsd_personality);
}

module_init(abi_openbsd_init);
module_exit(abi_openbsd_exit);

MODULE_DESCRIPTION("abiemu: OpenBSD/amd64 system call emulation");
MODULE_LICENSE("GPL");
