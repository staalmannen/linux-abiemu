// SPDX-License-Identifier: GPL-2.0
/*
 * abi_netbsd - run NetBSD/amd64 binaries on Linux
 *
 * NetBSD executables carry EI_OSABI == ELFOSABI_SYSV and are recognised
 * by their ".note.netbsd.ident" ELF note.  At start-up %rbx has to
 * point to a struct ps_strings, which crt0 uses to find argv and envp.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/sizes.h>

#include "netbsd.h"

static const unsigned short netbsd_errno[] = {
	BSD_ERRNO_COMMON,
	[EIDRM] = 82, [ENOMSG] = 83, [EOVERFLOW] = 84, [EILSEQ] = 85,
	[ECANCELED] = 87, [EBADMSG] = 88, [ENODATA] = 89, [ENOSR] = 90,
	[ENOSTR] = 91, [ETIME] = 92, [EMULTIHOP] = 94, [ENOLINK] = 95,
	[EPROTO] = 96, [EOWNERDEAD] = 97, [ENOTRECOVERABLE] = 98,
	[ENOMEDIUM] = 6, [EMEDIUMTYPE] = 79,
};

static const struct abi_flagmap netbsd_oflags[] = {
	{ 0x00000004, O_NONBLOCK }, { 0x00000008, O_APPEND },
	{ 0x00000040, FASYNC }, { 0x00000080, O_SYNC },
	{ 0x00000100, O_NOFOLLOW }, { 0x00000200, O_CREAT },
	{ 0x00000400, O_TRUNC }, { 0x00000800, O_EXCL },
	{ 0x00008000, O_NOCTTY }, { 0x00010000, O_DSYNC },
	{ 0x00080000, O_DIRECT }, { 0x00200000, O_DIRECTORY },
	{ 0x00400000, O_CLOEXEC }, { 0x00800000, O_PATH /* O_SEARCH */ },
	{ 0 }
};

static const struct abi_flagmap netbsd_atflags[] = {
	{ 0x0100, AT_EACCESS }, { 0x0200, AT_SYMLINK_NOFOLLOW },
	{ 0x0400, AT_SYMLINK_FOLLOW }, { 0x0800, AT_REMOVEDIR }, { 0 }
};

/* i386: calls with 64-bit arguments (bit n: argument n) */
static const struct abi_bsd_wide32 netbsd_wide32[] = {
	{ NETBSD_SYS_lseek, 1<<2, true },
	{ NETBSD_SYS_pread, 1<<4, false },
	{ NETBSD_SYS_pwrite, 1<<4, false },
	{ NETBSD_SYS_mmap, 1<<6, false },
	{ NETBSD_SYS_truncate, 1<<2, false },
	{ NETBSD_SYS_ftruncate, 1<<2, false },
	{ NETBSD_SYS_preadv, 1<<4, false },
	{ NETBSD_SYS_pwritev, 1<<4, false },
	{ NETBSD_SYS_posix_fallocate, 1<<2 | 1<<3, false },
	{ NETBSD_SYS___posix_fadvise50, 1<<2 | 1<<3, false },
	{ 0 }
};

static const struct abi_bsd_ops netbsd_bsd_ops = {
	.wide32		= netbsd_wide32,
	.time64_32	= true,
	.ipc		= BSD_IPC_NETBSD,
	.oflags		= netbsd_oflags,
	.atflags	= netbsd_atflags,
	.wcontinued	= 0x10,
	.wcont_status	= 0xffff,
	.af_inet6	= 24,
	.sock_cloexec	= 0x10000000,
	.sock_nonblock	= 0x20000000,
	.nosigpipe	= true,
	.sock_nosigpipe	= 0x40000000,
	.msg_nosignal	= 0x400,
	.f_dupfd_cloexec = 12,
	.a64_conv	= BSD_A64_SVC_IMM,	/* svc #number; 0/198 take it from x17 */
	.rv_pc_err	= true,
	.a32_conv	= BSD_A32_SWI_IMM,	/* svc #0xa000nn */
	.a32_cmsg_align	= 8,
};

#define NT_NETBSD_IDENT	1

static int netbsd_probe_elf(struct linux_binprm *bprm, const struct elfhdr *eh)
{
	if (eh->e_ident[EI_OSABI] != ELFOSABI_NONE)
		return 0;
	return abi_elf_has_note(bprm, eh, "NetBSD", NT_NETBSD_IDENT);
}

/* NetBSD auxiliary vector types that differ from Linux */
#define NETBSD_AT_IGNORE	1
#define NETBSD_AT_STACKBASE	13
#define NETBSD_AT_EUID		2000
#define NETBSD_AT_RUID		2001
#define NETBSD_AT_EGID		2002
#define NETBSD_AT_RGID		2003
#define NETBSD_AT_SUN_EXECNAME	2014

static void netbsd_auxv(struct abi_auxv *av, unsigned long uaddr, void *arg)
{
	unsigned long stackbase = *(unsigned long *)arg;

	switch (av->type) {
	case AT_PHDR: case AT_PHENT: case AT_PHNUM: case AT_PAGESZ:
	case AT_BASE: case AT_FLAGS: case AT_ENTRY:
		break;
	case AT_UID:	av->type = NETBSD_AT_RUID; break;
	case AT_EUID:	av->type = NETBSD_AT_EUID; break;
	case AT_GID:	av->type = NETBSD_AT_RGID; break;
	case AT_EGID:	av->type = NETBSD_AT_EGID; break;
	case AT_EXECFN:	av->type = NETBSD_AT_SUN_EXECNAME; break;
	case AT_PLATFORM:
		av->type = NETBSD_AT_STACKBASE;
		av->val = stackbase;
		break;
	default:
		av->type = NETBSD_AT_IGNORE;
		break;
	}
}

/*
 * NetBSD's Aux64Info is { Elf64_Half (32 bits) a_type; long a_v; }: on
 * a big-endian machine the type is the upper half of Linux's.
 */
static void __maybe_unused netbsd_auxv_be(struct abi_auxv *av,
					  unsigned long uaddr, void *arg)
{
	av->type <<= 32;
}

#ifdef ABI_ARCH_SPARC
/*
 * Move the interpreter, which has not run yet, below 4GB (see
 * netbsd_low_area()).  Its read-only mappings are mapped again from
 * the file; the writable ones are copied (the ELF loader has zeroed
 * the tail of the data); its bss is fresh zeroes anyway.  It finds its
 * own address from its pc: only AT_BASE and the entry move with it.
 */
#define NETBSD_MAXSEG	8

struct netbsd_seg {
	unsigned long start, end, pgoff;
	vm_flags_t flags;
	struct file *file;
};

static unsigned long netbsd_move_interp(struct pt_regs *regs,
					unsigned long base)
{
	struct mm_struct *mm = current->mm;
	struct netbsd_seg seg[NETBSD_MAXSEG];
	struct vm_area_struct *vma;
	struct file *f = NULL;
	unsigned long end = base, delta, a, nb, i, n = 0;
	void *buf = NULL;

	mmap_read_lock(mm);
	vma = find_vma(mm, base);
	if (vma && vma->vm_start == base && vma->vm_file)
		f = vma->vm_file;
	/*
	 * its mappings, and the anonymous bss right after one of them;
	 * the vdso can be in the hole between its text and data
	 */
	for (; f && vma && vma->vm_start < base + SZ_64M && n < NETBSD_MAXSEG;
	     vma = find_vma(mm, vma->vm_end)) {
		if (vma->vm_file != f &&
		    (!vma_is_anonymous(vma) || vma->vm_start != end || !n))
			continue;
		seg[n].start = vma->vm_start;
		seg[n].end = vma->vm_end;
		seg[n].pgoff = vma->vm_pgoff;
		seg[n].flags = vma->vm_flags;
		seg[n].file = vma->vm_file ? get_file(vma->vm_file) : NULL;
		end = vma->vm_end;
		n++;
	}
	mmap_read_unlock(mm);
	if (!n)
		return base;

	nb = netbsd_low_area(end - base, PAGE_SIZE);
	buf = (void *)__get_free_page(GFP_KERNEL);
	if (!nb || !buf)
		goto out;
	delta = nb - base;
	for (i = 0; i < n; i++) {
		unsigned long len = seg[i].end - seg[i].start;
		unsigned long prot = (seg[i].flags & VM_READ ? PROT_READ : 0) |
				     (seg[i].flags & VM_WRITE ? PROT_WRITE : 0) |
				     (seg[i].flags & VM_EXEC ? PROT_EXEC : 0);

		a = vm_mmap(seg[i].file, seg[i].start + delta, len,
			    prot | PROT_WRITE, MAP_PRIVATE | MAP_FIXED |
			    (seg[i].file ? 0 : MAP_ANONYMOUS),
			    seg[i].file ? seg[i].pgoff << PAGE_SHIFT : 0);
		if (IS_ERR_VALUE(a))
			goto undo;
		if (seg[i].file && (seg[i].flags & VM_WRITE)) {
			for (a = seg[i].start; a < seg[i].end; a += PAGE_SIZE)
				if (copy_from_user(buf, (void __user *)a,
						   PAGE_SIZE) ||
				    copy_to_user((void __user *)(a + delta),
						 buf, PAGE_SIZE))
					goto undo;
		}
		if (!(prot & PROT_WRITE)) {
			/* read-only again: from the file, or an mprotect */
			a = vm_mmap(seg[i].file, seg[i].start + delta, len,
				    prot, MAP_PRIVATE | MAP_FIXED |
				    (seg[i].file ? 0 : MAP_ANONYMOUS),
				    seg[i].file ? seg[i].pgoff << PAGE_SHIFT : 0);
			if (IS_ERR_VALUE(a))
				goto undo;
		}
	}
	for (i = 0; i < n; i++)
		vm_munmap(seg[i].start, seg[i].end - seg[i].start);
	if (regs->tnpc >= base && regs->tnpc < end) {
		regs->tpc += delta;
		regs->tnpc += delta;
	}
	base = nb;
	goto out;
undo:
	vm_munmap(nb, end - base);
out:
	for (i = 0; i < n; i++)
		if (seg[i].file)
			fput(seg[i].file);
	free_page((unsigned long)buf);
	return base;
}

static void netbsd_auxv_base(struct abi_auxv *av, unsigned long uaddr,
			     void *arg)
{
	unsigned long *base = arg;

	if (av->type == AT_BASE) {
		if (base[1])
			av->val = base[1];
		else
			base[0] = av->val;
	}
}
#endif

struct netbsd_ps_strings {
	u64	ps_argvstr;
	s32	ps_nargvstr;
	u64	ps_envstr;
	s32	ps_nenvstr;
};

static void netbsd_exec_setup(struct pt_regs *regs)
{
	struct netbsd_ps_strings ps = { 0 };
	struct vm_area_struct *vma;
	unsigned long sp = abi_exec_sp(regs), page, stackbase = 0, v;
	unsigned long __user *p;
	long argc;

	mmap_read_lock(current->mm);
	vma = find_vma(current->mm, sp);
	if (vma)
		stackbase = vma->vm_end;
	mmap_read_unlock(current->mm);
	abi_auxv_rewrite(sp, netbsd_auxv, &stackbase);
#ifdef ABI_ARCH_SPARC
	if (!abi_user32(regs)) {
		unsigned long base[2] = { 0, 0 };

		abi_auxv_rewrite(sp, netbsd_auxv_base, base);
		if (base[0]) {
			base[1] = netbsd_move_interp(regs, base[0]);
			if (base[1] != base[0])
				abi_auxv_rewrite(sp, netbsd_auxv_base, base);
		}
	}
#endif
#if defined(CONFIG_64BIT) && defined(CONFIG_CPU_BIG_ENDIAN)
	if (!abi_user32(regs))
		abi_auxv_rewrite(sp, netbsd_auxv_be, NULL);
#endif

	if (abi_user32(regs)) {
		/* the 32-bit struct ps_strings: four words */
		u32 ps32[4] = { 0 }, a, e;

		if (get_user(a, (u32 __user *)sp))
			return;
		ps32[0] = sp + 4;
		ps32[1] = a;
		ps32[2] = sp + 4 * (a + 2);
		for (e = ps32[2]; !get_user(v, (u32 __user *)(unsigned long)e) &&
				  (u32)v; e += 4)
			ps32[3]++;
		page = abi_map_anon(0, PAGE_SIZE, PROT_READ | PROT_WRITE, 0);
		if (IS_ERR_VALUE(page) ||
		    copy_to_user((void __user *)page, ps32, sizeof(ps32)))
			return;
#ifdef ABI_ARCH_X86_64
		regs->bx = page;
		regs->cx = 0;
		regs->dx = 0;
#elif defined(ABI_ARCH_MIPS)
		/* n32: as for n64 below */
		regs->regs[4] = sp;
		regs->regs[5] = 0;
		regs->regs[6] = 0;
		regs->regs[7] = page;
		regs->regs[25] = regs->cp0_epc;
#elif defined(ABI_ARCH_SPARC)
		regs->u_regs[UREG_G1] = page;
#elif defined(ABI_ARCH_PPC)
		/*
		 * as setregs(): _start(argc, argv, envp, obj, cleanup,
		 * ps_strings), r1 rounded down from 8 below argc (a callee
		 * stores its return address at 4(r1))
		 */
		regs->gpr[3] = a;
		regs->gpr[4] = ps32[0];
		regs->gpr[5] = ps32[2];
		regs->gpr[6] = 0;
		regs->gpr[7] = 0;
		regs->gpr[8] = page;
		regs->gpr[1] = (sp - 8) & ~15UL;
		put_user(0, (u32 __user *)regs->gpr[1]);
#elif defined(ABI_ARCH_ARM64)
		regs->regs[0] = page;	/* arm: as NetBSD's setregs() */
#endif
		return;
	}
	if (get_user(argc, (long __user *)sp))
		return;
	ps.ps_argvstr = sp + 8;
	ps.ps_nargvstr = argc;
	ps.ps_envstr = sp + 8 * (argc + 2);
	for (p = (unsigned long __user *)ps.ps_envstr;
	     !get_user(v, p) && v; p++)
		ps.ps_nenvstr++;

	page = abi_map_anon(0, PAGE_SIZE, PROT_READ | PROT_WRITE, 0);
	if (IS_ERR_VALUE(page) ||
	    copy_to_user((void __user *)page, &ps, sizeof(ps)))
		return;
#ifdef ABI_ARCH_ARM64
	/* __start(cleanup, obj, ps_strings) */
	regs->regs[0] = 0;
	regs->regs[1] = 0;
	regs->regs[2] = page;
#elif defined(ABI_ARCH_MIPS)
	/* _start(stack, obj, cleanup, ps_strings), t9 the entry (abicalls) */
	regs->regs[4] = abi_regs_sp(regs);
	regs->regs[5] = 0;
	regs->regs[6] = 0;
	regs->regs[7] = page;
	regs->regs[25] = regs->cp0_epc;
#elif defined(ABI_ARCH_SPARC)
	/* as setregs(): ps_strings in %g1, %o0-%o2 0 */
	regs->u_regs[UREG_G1] = page;
	regs->u_regs[UREG_I0] = 0;
	regs->u_regs[UREG_I1] = 0;
	regs->u_regs[UREG_I2] = 0;
#elif defined(ABI_ARCH_RISCV)
	/* as setregs(): ___start(cleanup, ps_strings) */
	regs->a0 = 0;
	regs->a1 = page;
#elif defined(ABI_ARCH_X86_64)
	regs->bx = page;
	regs->dx = 0;		/* no cleanup function */
#endif
}

static struct abi_personality netbsd_personality = {
	.name		= "netbsd",
	.per		= PER_ABI_NETBSD,
	.owner		= THIS_MODULE,
	.sysent		= netbsd_sysent,
	.sysent32	= netbsd_sysent,
	.errno_map	= netbsd_errno,
	.nerrno		= ARRAY_SIZE(netbsd_errno),
	.data		= &netbsd_bsd_ops,
	.decode		= abi_bsd_decode,
	.set_result	= abi_bsd_set_result,
	.fork_child	= abi_bsd_fork_child,
	.fork_task	= abi_bsd_fork_task,
	.probe_elf	= netbsd_probe_elf,
	.exec_setup	= netbsd_exec_setup,
	.sig_deliver	= netbsd_sig_deliver,
	.sig_return	= netbsd_sig_return,
};

static int __init abi_netbsd_init(void)
{
	netbsd_personality.nsysent = netbsd_nsysent;
	netbsd_personality.nsysent32 = netbsd_nsysent;
	return abi_register_personality(&netbsd_personality);
}

static void __exit abi_netbsd_exit(void)
{
	abi_unregister_personality(&netbsd_personality);
	netbsd_ksem_exit();
}

module_init(abi_netbsd_init);
module_exit(abi_netbsd_exit);

MODULE_DESCRIPTION("abiemu: NetBSD/amd64 system call emulation");
MODULE_LICENSE("GPL");
