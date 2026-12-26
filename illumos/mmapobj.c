// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - mmapobj(2) and resolvepath(2)
 *
 * ld.so.1 maps every shared object with mmapobj(fd, MMOBJ_INTERPRET, ...):
 * the kernel reads the ELF program headers, reserves room for the whole
 * object, maps each PT_LOAD segment and hands back one mmapobj_result_t
 * per segment.  This follows illumos' uts/common/os/mmapobj.c, minus the
 * library address cache.
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/elf.h>
#include <linux/slab.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include "illumos.h"

#define MMOBJ_PADDING	0x10000
#define MMOBJ_INTERPRET	0x20000
#define MR_PADDING	0x1
#define MR_HDR_ELF	0x2
#define PT_SUNWBSS	0x6ffffffa

struct il_mmapobj_result {
	u64	mr_addr;
	u64	mr_msize;
	u64	mr_fsize;
	u64	mr_offset;
	u32	mr_prot;
	u32	mr_flags;
};

#define IL_MAX_SEGS	16

static int pf_prot(u32 f)
{
	return (f & PF_R ? PROT_READ : 0) | (f & PF_W ? PROT_WRITE : 0) |
	       (f & PF_X ? PROT_EXEC : 0);
}

/* Map one segment at addr (not page aligned) and zero its bss. */
static int map_seg(struct file *file, unsigned long addr, u64 filesz,
		   u64 memsz, u64 off, int prot)
{
	unsigned long page = addr & PAGE_MASK, dif = addr & ~PAGE_MASK;
	unsigned long fend = addr + filesz, mend = addr + memsz;
	unsigned long r;

	if (filesz) {
		r = vm_mmap(file, page, filesz + dif, prot,
			    MAP_PRIVATE | MAP_FIXED, off - dif);
		if (IS_ERR_VALUE(r))
			return r;
	}
	if (memsz <= filesz)
		return 0;
	/* zero the tail of the last file page */
	if (filesz && (fend & ~PAGE_MASK)) {
		unsigned long n = min(PAGE_ALIGN(fend), mend) - fend;

		if (!(prot & PROT_WRITE))
			return -EINVAL;
		if (clear_user((void __user *)fend, n))
			return -EFAULT;
	}
	if (PAGE_ALIGN(mend) > PAGE_ALIGN(fend)) {
		r = vm_mmap(NULL, PAGE_ALIGN(fend),
			    PAGE_ALIGN(mend) - PAGE_ALIGN(fend), prot,
			    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0);
		if (IS_ERR_VALUE(r))
			return r;
	}
	return 0;
}

static int mmapobj_flat(struct file *file, struct il_mmapobj_result *mr,
			unsigned int *n, u64 pad)
{
	u64 len = i_size_read(file_inode(file));
	unsigned long base, r;
	int want = pad ? 3 : 1, i = 0;

	if (*n < want) {
		*n = want;
		return -E2BIG;
	}
	base = vm_mmap(NULL, 0, PAGE_ALIGN(len) + 2 * pad, PROT_NONE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(base))
		return base;
	r = vm_mmap(file, base + pad, len, PROT_READ,
		    MAP_PRIVATE | MAP_FIXED, 0);
	if (IS_ERR_VALUE(r)) {
		vm_munmap(base, PAGE_ALIGN(len) + 2 * pad);
		return r;
	}
	memset(mr, 0, want * sizeof(*mr));
	if (pad) {
		mr[i].mr_addr = base;
		mr[i++].mr_msize = pad;
		mr[0].mr_flags = MR_PADDING;
	}
	mr[i].mr_addr = base + pad;
	mr[i].mr_msize = mr[i].mr_fsize = len;
	mr[i++].mr_prot = PROT_READ;
	if (pad) {
		mr[i].mr_addr = base + pad + PAGE_ALIGN(len);
		mr[i].mr_msize = pad;
		mr[i].mr_flags = MR_PADDING;
	}
	*n = want;
	return 0;
}

/*
 * The ELF header and program headers of @file, a 32-bit x86 image for a
 * 32-bit caller (@is32), else an x86-64 one; in the 64-bit form.
 */
#ifdef ABI_ARCH_SPARC
#define IL_EM64		EM_SPARCV9
#define IL_EM32_OK(m)	((m) == EM_SPARC || (m) == EM_SPARC32PLUS)
#else
#define IL_EM64		EM_X86_64
#define IL_EM32_OK(m)	((m) == EM_386)
#endif

static int read_elf(struct file *file, bool is32, struct elf64_hdr *eh,
		    struct elf64_phdr **php)
{
	union { struct elf64_hdr h64; struct elf32_hdr h32; } u;
	size_t esz = is32 ? sizeof(struct elf32_phdr) : sizeof(**php);
	struct elf64_phdr *ph;
	loff_t pos = 0;
	int i;

	if (kernel_read(file, &u, sizeof(u), &pos) < (ssize_t)sizeof(u.h32) ||
	    memcmp(u.h32.e_ident, ELFMAG, SELFMAG))
		return -EOPNOTSUPP;
	if (is32) {
		if (u.h32.e_ident[EI_CLASS] != ELFCLASS32 ||
		    !IL_EM32_OK(u.h32.e_machine) ||
		    u.h32.e_phentsize != sizeof(struct elf32_phdr))
			return -EOPNOTSUPP;
		memset(eh, 0, sizeof(*eh));
		eh->e_type = u.h32.e_type;
		eh->e_phoff = u.h32.e_phoff;
		eh->e_phnum = u.h32.e_phnum;
		eh->e_phentsize = sizeof(**php);
	} else {
		*eh = u.h64;
		if (eh->e_ident[EI_CLASS] != ELFCLASS64 ||
		    eh->e_machine != IL_EM64 ||
		    eh->e_phentsize != sizeof(**php))
			return -EOPNOTSUPP;
	}
	if ((eh->e_type != ET_DYN && eh->e_type != ET_EXEC) ||
	    !eh->e_phnum || eh->e_phnum > 64)
		return -EOPNOTSUPP;
	ph = kmalloc_array(eh->e_phnum, sizeof(*ph), GFP_KERNEL);
	if (!ph)
		return -ENOMEM;
	pos = eh->e_phoff;
	if (kernel_read(file, ph, eh->e_phnum * esz, &pos) != eh->e_phnum * esz) {
		kfree(ph);
		return -EOPNOTSUPP;
	}
	for (i = eh->e_phnum - 1; is32 && i >= 0; i--) {
		struct elf32_phdr p = ((struct elf32_phdr *)ph)[i];

		ph[i].p_type = p.p_type;
		ph[i].p_flags = p.p_flags;
		ph[i].p_offset = p.p_offset;
		ph[i].p_vaddr = p.p_vaddr;
		ph[i].p_paddr = p.p_paddr;
		ph[i].p_filesz = p.p_filesz;
		ph[i].p_memsz = p.p_memsz;
		ph[i].p_align = p.p_align;
	}
	*php = ph;
	return 0;
}

static int mmapobj_elf(struct file *file, struct il_mmapobj_result *mr,
		       unsigned int *n, u64 pad, bool is32)
{
	struct elf64_hdr eh;
	struct elf64_phdr *ph = NULL;
	unsigned long lo = ~0UL, hi = 0, base = 0, bias, total;
	int i, nseg = 0, cur, ret;
	bool hdr_seen = false;

	ret = read_elf(file, is32, &eh, &ph);
	if (ret)
		return ret;
	ret = -EOPNOTSUPP;

	for (i = 0; i < eh.e_phnum; i++) {
		if ((ph[i].p_type != PT_LOAD && ph[i].p_type != PT_SUNWBSS) ||
		    !ph[i].p_memsz)
			continue;
		if (!nseg && eh.e_type == ET_DYN && ph[i].p_filesz) {
			/* the first segment also maps the ELF header */
			ph[i].p_vaddr -= ph[i].p_offset;
			ph[i].p_memsz += ph[i].p_offset;
			ph[i].p_filesz += ph[i].p_offset;
			ph[i].p_offset = 0;
		}
		if ((ph[i].p_vaddr ^ ph[i].p_offset) & ~PAGE_MASK)
			goto out;
		lo = min_t(unsigned long, lo, ph[i].p_vaddr & PAGE_MASK);
		hi = max_t(unsigned long, hi,
			   PAGE_ALIGN(ph[i].p_vaddr + ph[i].p_memsz));
		nseg++;
	}
	if (!nseg)
		goto out;
	if (nseg + (pad ? 2 : 0) > *n) {
		*n = nseg + (pad ? 2 : 0);
		ret = -E2BIG;
		goto out;
	}
	if (nseg + 2 > IL_MAX_SEGS)
		goto out;

	total = hi - lo + 2 * pad;
	if (eh.e_type == ET_DYN) {
		base = vm_mmap(NULL, 0, total, PROT_NONE,
			       MAP_PRIVATE | MAP_ANONYMOUS, 0);
		if (IS_ERR_VALUE(base)) {
			ret = base;
			goto out;
		}
		bias = base + pad - lo;
	} else {
		base = lo - pad;
		bias = 0;
	}

	cur = pad ? 1 : 0;
	for (i = 0; i < eh.e_phnum; i++) {
		unsigned long addr;

		if ((ph[i].p_type != PT_LOAD && ph[i].p_type != PT_SUNWBSS) ||
		    !ph[i].p_memsz)
			continue;
		addr = bias + ph[i].p_vaddr;
		ret = map_seg(file, addr, ph[i].p_filesz, ph[i].p_memsz,
			      ph[i].p_offset, pf_prot(ph[i].p_flags));
		if (ret)
			goto unmap;
#ifdef CONFIG_X86_64
		if (is32 && (ph[i].p_flags & PF_X))	/* see compat32.c */
			il32_patch(addr, ph[i].p_filesz);
#endif
		mr[cur].mr_addr = addr & PAGE_MASK;
		mr[cur].mr_msize = ph[i].p_memsz + (addr & ~PAGE_MASK);
		mr[cur].mr_fsize = ph[i].p_filesz;
		mr[cur].mr_offset = addr & ~PAGE_MASK;
		mr[cur].mr_prot = pf_prot(ph[i].p_flags);
		mr[cur].mr_flags = 0;
		if (!hdr_seen && ph[i].p_filesz) {
			mr[cur].mr_flags = MR_HDR_ELF;
			hdr_seen = true;
		}
		cur++;
	}

	/* give back the holes between segments */
	if (eh.e_type == ET_DYN) {
		for (i = pad ? 1 : 0; i < cur - 1; i++) {
			unsigned long e = PAGE_ALIGN(mr[i].mr_addr +
						     mr[i].mr_msize);

			if (mr[i + 1].mr_addr > e)
				vm_munmap(e, mr[i + 1].mr_addr - e);
		}
	}
	if (pad) {
		memset(&mr[0], 0, sizeof(mr[0]));
		mr[0].mr_addr = base;
		mr[0].mr_msize = pad;
		mr[0].mr_flags = MR_PADDING;
		memset(&mr[cur], 0, sizeof(mr[cur]));
		mr[cur].mr_addr = bias + hi;
		mr[cur].mr_msize = pad;
		mr[cur].mr_flags = MR_PADDING;
		cur++;
	}
	*n = cur;
	ret = 0;
	goto out;
unmap:
	if (eh.e_type == ET_DYN)
		vm_munmap(base, total);
out:
	kfree(ph);
	return ret;
}

/* mmapobj(int fd, uint_t flags, mmapobj_result_t *storage,
 *	   uint_t *elements, size_t *padding) */
long il_mmapobj(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[1], n;
	unsigned int __user *up = (void __user *)ctx->args[3];
	struct il_mmapobj_result mr[IL_MAX_SEGS];
	bool is32 = abi_user32(ctx->regs);
	struct file *file;
	u64 pad = 0;
	long ret;

	if (flags & ~(MMOBJ_PADDING | MMOBJ_INTERPRET))
		return -EINVAL;
	if (get_user(n, up))
		return -EFAULT;
	if (flags & MMOBJ_PADDING) {
		u32 p32;

		if (is32 ? get_user(p32, (u32 __user *)ctx->args[4]) :
		    get_user(pad, (u64 __user *)ctx->args[4]))
			return -EFAULT;
		if (is32)
			pad = p32;
		pad = PAGE_ALIGN(pad);
		if (!pad)
			return -EINVAL;
	}
	file = fget(ctx->args[0]);
	if (!file)
		return -EBADF;
	if (!(file->f_mode & FMODE_READ))
		ret = -EACCES;
	else if (flags & MMOBJ_INTERPRET)
		ret = mmapobj_elf(file, mr, &n, pad, is32);
	else
		ret = mmapobj_flat(file, mr, &n, pad);
	fput(file);
	if (ret == 0 || ret == -E2BIG) {
		if (put_user(n, up))
			return -EFAULT;
	}
	if (ret == 0 && is32) {
		/* mmapobj_result32_t: the same fields, all 32 bits */
		u32 __user *u = (void __user *)ctx->args[2];
		unsigned int i;

		for (i = 0; i < n && !ret; i++) {
			u32 r[6] = { mr[i].mr_addr, mr[i].mr_msize,
				     mr[i].mr_fsize, mr[i].mr_offset,
				     mr[i].mr_prot, mr[i].mr_flags };

			if (copy_to_user(u + 6 * i, r, sizeof(r)))
				ret = -EFAULT;
		}
	} else if (ret == 0 && copy_to_user((void __user *)ctx->args[2], mr,
					    n * sizeof(mr[0]))) {
		ret = -EFAULT;
	}
	return ret;
}

/* resolvepath(const char *path, char *buf, size_t bufsiz): length, no NUL */
long il_resolvepath(struct abi_ctx *ctx)
{
	struct path p;
	char *page, *s;
	size_t len;
	long ret;

	ret = user_path_at(AT_FDCWD, (const char __user *)ctx->args[0],
			   LOOKUP_FOLLOW, &p);
	if (ret)
		return ret;
	page = (char *)__get_free_page(GFP_KERNEL);
	if (!page) {
		path_put(&p);
		return -ENOMEM;
	}
	s = d_path(&p, page, PAGE_SIZE);
	path_put(&p);
	if (IS_ERR(s)) {
		ret = PTR_ERR(s);
	} else {
		len = strlen(s);
		if (len > ctx->args[2])
			len = ctx->args[2];
		ret = copy_to_user((void __user *)ctx->args[1], s, len) ?
		      -EFAULT : len;
	}
	free_page((unsigned long)page);
	return ret;
}
