// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - ppc64: foreign system call numbers outside Linux's range
 *
 * The entry runs the sys_enter tracepoint only for numbers below
 * NR_syscalls (do_syscall_trace_enter() fails the others with -ENOSYS
 * before it), and FreeBSD's go up to almost 600.  A kprobe on
 * do_syscall_trace_enter() moves such a number of a foreign task into
 * regs->result, marked in regs->dsisr, with 0 in r0 meanwhile: the
 * tracepoint then runs, and abi_regs_nr() (arch.h) reads the number
 * from there.  abi_save_regs() puts it back in r0.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/personality.h>

#include <linux/uprobes.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/elf.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/unaligned.h>

#include <abiemu/abiemu.h>
#include "core.h"

static int abi_ppc_trace_enter(struct kprobe *kp, struct pt_regs *kr)
{
	struct pt_regs *regs = (struct pt_regs *)kr->gpr[3];

	if (likely(!abi_per_foreign(current->personality & PER_MASK)))
		return 0;
	if (regs->gpr[0] >= NR_syscalls && regs->gpr[0] != ~0UL) {
		regs->result = regs->gpr[0];
		regs->dsisr = ABI_PPC_NR_STASHED;
		regs->gpr[0] = 0;
	} else {
		regs->dsisr = 0;
	}
	return 0;
}

static struct kprobe abi_ppc_kp = {
	.symbol_name	= "do_syscall_trace_enter",
	.pre_handler	= abi_ppc_trace_enter,
};

/*
 * r9-r12.  The BSDs pass up to eight arguments in r3-r10, and their
 * 32-bit programs a 64-bit one in a register pair: mmap()'s file offset
 * is in r9:r10.  OpenBSD's stubs also keep their return guard in r11
 * and r12 across the sc.  Linux takes six arguments and keeps none of
 * r9-r12: its sc entry overwrites them before anything saves them (at
 * sys_enter they read 0, at the return 0 too).  They are still in the
 * program's registers one instruction before: a uprobe on the one
 * before each sc (in the libc stubs "li r0,N", which the kernel
 * emulates, no single step) saves them, with the address after the sc.
 * Not on one that writes r9-r12 or branches: the sc is a branch target
 * then, or they are not what it sees.  abi_save_regs() takes them for a
 * call made from there, and abi_sys_exit() puts them back for the
 * return there.  A call that restarts goes back onto the li, if it is
 * one (abi_back_up()), to be seen again; after other instructions only
 * onto the sc, which then has what was saved last.
 *
 * The executable segments of a 32-bit foreign program's files (and of
 * a 64-bit one's, for a personality with ppc_hi64) are scanned for the
 * pair once per file: at exec (the program and its interpreter) and
 * when one is mapped executable (abi_ppc_watch_file).  An ELF file's
 * header and instructions are in its own byte order.
 */
#define ABI_PPC_LI_R0	0x38000000U	/* addi r0,0,N */
#define ABI_PPC_LI_MASK	0xffff0000U
#define ABI_PPC_SC		0x44000002U
#define ABI_PPC_SCAN_CHUNK	(64 * 1024)

struct abi_ppc_probe {
	struct list_head	node;
	struct uprobe		*up;
	struct uprobe_consumer	uc;
	bool			li;	/* on a "li r0,N" */
};

struct abi_ppc_file {
	struct list_head	node;
	struct inode		*inode;
	struct list_head	probes;
};

static LIST_HEAD(abi_ppc_files);
static DEFINE_MUTEX(abi_ppc_lock);

static int abi_ppc_li_hit(struct uprobe_consumer *uc, struct pt_regs *regs,
			  __u64 *data)
{
	struct abi_task *t;

	if (!abi_per_foreign(current->personality & PER_MASK))
		return 0;
	t = abi_task_current(true);	/* (a new child's first call) */
	if (t) {
		memcpy(t->ctx.sv_hi, &regs->gpr[9], sizeof(t->ctx.sv_hi));
		t->ctx.sv_hi_pc = regs->nip + 8;	/* past the sc */
		t->ctx.sv_hi_li = container_of(uc, struct abi_ppc_probe, uc)->li;
	}
	return 0;
}

static void abi_ppc_probe(struct abi_ppc_file *f, loff_t off, bool li)
{
	struct abi_ppc_probe *p = kzalloc(sizeof(*p), GFP_KERNEL);

	if (!p)
		return;
	p->li = li;
	p->uc.handler = abi_ppc_li_hit;
	p->up = uprobe_register(f->inode, off, 0, &p->uc);
	if (IS_ERR(p->up)) {
		pr_warn_ratelimited("no uprobe at %llx (%ld)\n", off,
				    PTR_ERR(p->up));
		kfree(p);
		return;
	}
	list_add(&p->node, &f->probes);
}

/*
 * Whether a uprobe on @w, just before an sc, sees r9-r12 as the sc
 * does: no branch (opcodes 16, 18, 19), and no write to them in its
 * D/X-form target field (a store's source or a compare's field there
 * may be one too; those are given up as well).
 */
static bool abi_ppc_probe_ok(u32 w)
{
	unsigned int op = w >> 26, rt = (w >> 21) & 31;

	return op != 16 && op != 18 && op != 19 && op != 17 &&
	       (rt < 9 || rt > 12);
}

/* a 16-, 32- or 64-bit field of an ELF file, big- or little-endian */
static u64 abi_elf_get(const void *p, int size, bool le)
{
	switch (size) {
	case 2:
		return le ? get_unaligned_le16(p) : get_unaligned_be16(p);
	case 4:
		return le ? get_unaligned_le32(p) : get_unaligned_be32(p);
	default:
		return le ? get_unaligned_le64(p) : get_unaligned_be64(p);
	}
}

/* the sc instructions in [start, end) of the file */
static void abi_ppc_scan(struct file *file, struct abi_ppc_file *f,
			 loff_t start, loff_t end, u32 *buf, bool le)
{
	loff_t pos = start & ~3LL;
	u32 prev = 0;

	while (pos < end) {
		loff_t rpos = pos;
		size_t n = min_t(loff_t, ABI_PPC_SCAN_CHUNK, end - pos);
		ssize_t got = kernel_read(file, buf, n, &rpos);
		size_t i;

		if (got < 4)
			return;
		for (i = 0; i < got / 4; i++) {
			u32 w = abi_elf_get(&buf[i], 4, le);

			if (w == ABI_PPC_SC && pos + 4 * i > start &&
			    abi_ppc_probe_ok(prev))
				abi_ppc_probe(f, pos + 4 * i - 4,
					(prev & ABI_PPC_LI_MASK) == ABI_PPC_LI_R0);
			prev = w;
		}
		pos += got & ~3UL;
	}
}

static void abi_ppc_watch(struct file *file)
{
	struct inode *inode = file_inode(file);
	struct abi_ppc_file *f;
	union {
		struct elf32_hdr e32;
		struct elf64_hdr e64;
	} eh;
	u8 *ph = NULL, *q;
	loff_t pos = 0;
	u32 *buf = NULL;
	bool le, is64;
	int i, phsz;

	if (!(file->f_mode & FMODE_READ))
		return;
	mutex_lock(&abi_ppc_lock);
	list_for_each_entry(f, &abi_ppc_files, node)
		if (f->inode == inode)
			goto out;
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		goto out;
	INIT_LIST_HEAD(&f->probes);
	f->inode = igrab(inode);
	if (!f->inode) {
		kfree(f);
		goto out;
	}
	list_add(&f->node, &abi_ppc_files);	/* (scanned once, even if not ELF) */
	if (kernel_read(file, &eh, sizeof(eh), &pos) < (ssize_t)sizeof(eh.e32) ||
	    memcmp(eh.e32.e_ident, ELFMAG, SELFMAG))
		goto out;
	le = eh.e32.e_ident[EI_DATA] == ELFDATA2LSB;
	is64 = eh.e32.e_ident[EI_CLASS] == ELFCLASS64;
	phsz = is64 ? sizeof(struct elf64_phdr) : sizeof(struct elf32_phdr);
	if (abi_elf_get(&eh.e32.e_machine, 2, le) != (is64 ? EM_PPC64 : EM_PPC))
		goto out;
	if (is64) {
		i = abi_elf_get(&eh.e64.e_phnum, 2, le);
		pos = abi_elf_get(&eh.e64.e_phoff, 8, le);
		if (abi_elf_get(&eh.e64.e_phentsize, 2, le) != phsz)
			goto out;
	} else {
		i = abi_elf_get(&eh.e32.e_phnum, 2, le);
		pos = abi_elf_get(&eh.e32.e_phoff, 4, le);
		if (abi_elf_get(&eh.e32.e_phentsize, 2, le) != phsz)
			goto out;
	}
	if (!i || i > 64)
		goto out;
	ph = kmalloc_array(i, phsz, GFP_KERNEL);
	buf = kmalloc(ABI_PPC_SCAN_CHUNK, GFP_KERNEL);
	if (!ph || !buf || kernel_read(file, ph, i * phsz, &pos) != i * phsz)
		goto out;
	while (i--) {
		loff_t off, sz;
		u32 type, flags;

		q = ph + i * phsz;
		if (is64) {
			struct elf64_phdr *p = (void *)q;

			type = abi_elf_get(&p->p_type, 4, le);
			flags = abi_elf_get(&p->p_flags, 4, le);
			off = abi_elf_get(&p->p_offset, 8, le);
			sz = abi_elf_get(&p->p_filesz, 8, le);
		} else {
			struct elf32_phdr *p = (void *)q;

			type = abi_elf_get(&p->p_type, 4, le);
			flags = abi_elf_get(&p->p_flags, 4, le);
			off = abi_elf_get(&p->p_offset, 4, le);
			sz = abi_elf_get(&p->p_filesz, 4, le);
		}
		if (type == PT_LOAD && (flags & PF_X))
			abi_ppc_scan(file, f, off, off + sz, buf, le);
	}
out:
	mutex_unlock(&abi_ppc_lock);
	kfree(ph);
	kfree(buf);
}

/*
 * A sigreturn to @pc with r9-r12 @hi (a signal frame's): back onto an
 * sc, a call the signal interrupted is restarted, or the signal came
 * between the uprobe before the sc and the sc.  The frame has r9-r12,
 * but the entry loses them again, and the handler's own calls have
 * replaced the copy the uprobe kept: keep the frame's for that sc.
 */
void abi_ppc_sigreturn_hi(struct abi_ctx *ctx, unsigned long pc,
			  const unsigned long hi[4])
{
	u32 insn;

	if (access_process_vm(current, pc, &insn, sizeof(insn),
			      FOLL_FORCE) == sizeof(insn) &&	/* (execute-only) */
	    insn == ABI_PPC_SC) {
		memcpy(ctx->sv_hi, hi, sizeof(ctx->sv_hi));
		ctx->sv_hi_pc = pc + 4;
		ctx->sv_hi_li = false;
	}
}
EXPORT_SYMBOL_GPL(abi_ppc_sigreturn_hi);

/* a foreign program maps @file executable: a 32-bit one, or ppc_hi64 */
void abi_ppc_watch_file(struct file *file)
{
	struct abi_task *t;

	if (!file)
		return;
	if (!abi_user32(current_pt_regs())) {
		t = abi_task_current(false);
		if (!t || !t->pers || !t->pers->ppc_hi64)
			return;
	}
	abi_ppc_watch(file);
}
EXPORT_SYMBOL_GPL(abi_ppc_watch_file);

/* ... and at exec: the executable mappings it starts with */
void abi_ppc_watch_mm(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct file *files[8];
	int i, n = 0;
	VMA_ITERATOR(vmi, mm, 0);

	mmap_read_lock(mm);
	for_each_vma(vmi, vma) {
		if (n < ARRAY_SIZE(files) && vma->vm_file &&
		    (vma->vm_flags & VM_EXEC))
			files[n++] = get_file(vma->vm_file);
	}
	mmap_read_unlock(mm);
	for (i = 0; i < n; i++) {
		abi_ppc_watch(files[i]);
		fput(files[i]);
	}
}

static void abi_ppc_unwatch(void)
{
	struct abi_ppc_file *f, *fn;
	struct abi_ppc_probe *p, *pn;

	list_for_each_entry(f, &abi_ppc_files, node)
		list_for_each_entry(p, &f->probes, node)
			uprobe_unregister_nosync(p->up, &p->uc);
	uprobe_unregister_sync();
	list_for_each_entry_safe(f, fn, &abi_ppc_files, node) {
		list_for_each_entry_safe(p, pn, &f->probes, node)
			kfree(p);
		iput(f->inode);
		kfree(f);
	}
	INIT_LIST_HEAD(&abi_ppc_files);
}

int abi_ppc_init(void)
{
	int err = register_kprobe(&abi_ppc_kp);

	if (err)
		pr_err("no kprobe on do_syscall_trace_enter (%d)\n", err);
	return err;
}

void abi_ppc_exit(void)
{
	unregister_kprobe(&abi_ppc_kp);
	abi_ppc_unwatch();
}
