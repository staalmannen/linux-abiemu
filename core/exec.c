// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - recognising and starting foreign binaries
 *
 * Our binfmt handler sits in front of all other loaders.  It never
 * loads an ELF image itself: if a personality claims the file, we note
 * that in the task state and return -ENOEXEC so that the kernel's own
 * ELF loader does the mapping.  Once the exec has succeeded the
 * sched_process_exec tracepoint switches the personality, and the
 * personality gets to fix up the start registers and the auxiliary
 * vector on the way out of execve() (see abi_sys_exit()).
 *
 * Non-ELF formats (Plan 9 a.out) are loaded by the personality.
 */
#define pr_fmt(fmt) "abiemu: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/mm.h>

#include <abiemu/abiemu.h>
#include "core.h"

static const struct abi_personality *abi_pers_get(unsigned int per)
{
	const struct abi_personality *p;

	rcu_read_lock();
	p = rcu_dereference(abi_pers[per]);
	if (p && !try_module_get(p->owner))
		p = NULL;
	rcu_read_unlock();
	return p;
}

static bool abi_elf_ok(const struct elfhdr *eh)
{
	return !memcmp(eh->e_ident, ELFMAG, SELFMAG) &&
	       eh->e_ident[EI_CLASS] == ELFCLASS64 &&
	       eh->e_ident[EI_DATA] == ELF_DATA &&
	       eh->e_machine == ELF_ARCH &&
	       (eh->e_type == ET_EXEC || eh->e_type == ET_DYN) &&
	       eh->e_phentsize == sizeof(struct elf_phdr) &&
	       eh->e_phnum > 0 && eh->e_phnum <= 64;
}

/*
 * A 32-bit image (i386 on x86-64, arm on arm64, n32 or o32 on mips64,
 * V8+ or V8 on sparc64, powerpc on ppc64):
 * its header in the 64-bit form (class still ELFCLASS32), for the
 * personalities that run 32-bit programs.
 */
#ifdef CONFIG_X86_64
#define ABI_EM32	EM_386
#elif defined(CONFIG_MIPS)
#define ABI_EM32	EM_MIPS
#elif defined(CONFIG_SPARC64)
#define ABI_EM32	EM_SPARC32PLUS	/* (and EM_SPARC, below) */
#elif defined(CONFIG_PPC64) && defined(CONFIG_COMPAT)
#define ABI_EM32	EM_PPC
#elif defined(CONFIG_ARM64) && defined(CONFIG_COMPAT)
#define ABI_EM32	EM_ARM
#else
#define ABI_EM32	(-1)
#endif

static bool abi_elf32_ok(const void *buf, struct elfhdr *eh)
{
	const struct elf32_hdr *h = buf;

	if (ABI_EM32 < 0)
		return false;	/* (no 32-bit programs here) */
	if (memcmp(h->e_ident, ELFMAG, SELFMAG) ||
	    h->e_ident[EI_CLASS] != ELFCLASS32 ||
	    h->e_ident[EI_DATA] != ELF_DATA ||
	    (h->e_machine != ABI_EM32 &&
	     !(IS_ENABLED(CONFIG_SPARC64) && h->e_machine == EM_SPARC)) ||
	    (h->e_type != ET_EXEC && h->e_type != ET_DYN) ||
	    h->e_phentsize != sizeof(struct elf32_phdr) ||
	    !h->e_phnum || h->e_phnum > 64)
		return false;
	memset(eh, 0, sizeof(*eh));
	memcpy(eh->e_ident, h->e_ident, EI_NIDENT);
	eh->e_type = h->e_type;
	eh->e_machine = h->e_machine;
	eh->e_version = h->e_version;
	eh->e_entry = h->e_entry;
	eh->e_phoff = h->e_phoff;
	eh->e_shoff = h->e_shoff;
	eh->e_flags = h->e_flags;
	eh->e_ehsize = h->e_ehsize;
	eh->e_phentsize = sizeof(struct elf_phdr);
	eh->e_phnum = h->e_phnum;
	return true;
}

/* the program headers, in the 64-bit form for a 32-bit image too */
static struct elf_phdr *abi_elf_phdrs(struct linux_binprm *bprm,
				      const struct elfhdr *eh)
{
	bool is32 = eh->e_ident[EI_CLASS] == ELFCLASS32;
	size_t esize = is32 ? sizeof(struct elf32_phdr) : sizeof(struct elf_phdr);
	size_t size = eh->e_phnum * esize;
	struct elf_phdr *ph;
	loff_t pos = eh->e_phoff;
	int i;

	ph = kmalloc_array(eh->e_phnum, sizeof(*ph), GFP_KERNEL);
	if (!ph)
		return NULL;
	if (kernel_read(bprm->file, ph, size, &pos) != size) {
		kfree(ph);
		return NULL;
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
	return ph;
}

/* Does the image carry an ELF note with the given owner and type? */
int abi_elf_has_note(struct linux_binprm *bprm, const struct elfhdr *eh,
		     const char *owner, u32 type)
{
	size_t olen = strlen(owner) + 1;
	struct elf_phdr *ph;
	char *buf = NULL;
	int i, found = 0;

	ph = abi_elf_phdrs(bprm, eh);
	if (!ph)
		return 0;
	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	for (i = 0; buf && i < eh->e_phnum && !found; i++) {
		loff_t pos = ph[i].p_offset;
		size_t len = min_t(size_t, ph[i].p_filesz, PAGE_SIZE);
		size_t off = 0;

		if (ph[i].p_type != PT_NOTE)
			continue;
		if (kernel_read(bprm->file, buf, len, &pos) != len)
			continue;
		while (off + sizeof(struct elf_note) <= len) {
			struct elf_note *n = (void *)(buf + off);
			size_t name = off + sizeof(*n);
			size_t desc = name + ALIGN(n->n_namesz, 4);

			if (desc > len || name + n->n_namesz > len)
				break;
			if (n->n_type == type && n->n_namesz == olen &&
			    !memcmp(buf + name, owner, olen)) {
				found = 1;
				break;
			}
			off = desc + ALIGN(n->n_descsz, 4);
		}
	}
	kfree(buf);
	kfree(ph);
	return found;
}
EXPORT_SYMBOL_GPL(abi_elf_has_note);

/* Copy the PT_INTERP path into @buf; returns 1 if there is one. */
int abi_elf_interp(struct linux_binprm *bprm, const struct elfhdr *eh,
		   char *buf, size_t len)
{
	struct elf_phdr *ph;
	int i, found = 0;

	ph = abi_elf_phdrs(bprm, eh);
	if (!ph)
		return 0;
	for (i = 0; i < eh->e_phnum; i++) {
		loff_t pos = ph[i].p_offset;
		size_t n = min_t(size_t, ph[i].p_filesz, len - 1);

		if (ph[i].p_type != PT_INTERP)
			continue;
		if (kernel_read(bprm->file, buf, n, &pos) == n) {
			buf[n] = 0;
			found = 1;
		}
		break;
	}
	kfree(ph);
	return found;
}
EXPORT_SYMBOL_GPL(abi_elf_interp);

int abi_auxv_rewrite(unsigned long sp,
		     void (*fn)(struct abi_auxv *av, unsigned long uaddr,
				void *arg), void *arg)
{
	unsigned long __user *p = (unsigned long __user *)sp;
	unsigned long v, argc;
	int i;

	if (abi_user32(current_pt_regs())) {
		/* the same, with 32-bit words */
		u32 __user *q = (u32 __user *)sp;
		u32 w, a[2];

		if (get_user(w, q))
			return -EFAULT;
		q += 1 + w + 1;
		for (i = 0; i < 0x100000; i++) {
			if (get_user(w, q++))
				return -EFAULT;
			if (!w)
				break;
		}
		for (i = 0; i < 64; i++, q += 2) {
			struct abi_auxv av;

			if (copy_from_user(a, q, sizeof(a)))
				return -EFAULT;
			if (a[0] == AT_NULL)
				break;
			av.type = a[0];
			av.val = a[1];
			fn(&av, (unsigned long)q, arg);
			a[0] = av.type;
			a[1] = av.val;
			if (copy_to_user(q, a, sizeof(a)))
				return -EFAULT;
		}
		return 0;
	}
	if (get_user(argc, p))
		return -EFAULT;
	p += 1 + argc + 1;			/* argc, argv[], NULL */
	for (i = 0; i < 0x100000; i++) {	/* envp[], NULL */
		if (get_user(v, p++))
			return -EFAULT;
		if (!v)
			break;
	}
	for (i = 0; i < 64; i++, p += 2) {
		struct abi_auxv av;

		if (copy_from_user(&av, p, sizeof(av)))
			return -EFAULT;
		if (av.type == AT_NULL)
			break;
		fn(&av, (unsigned long)p, arg);
		if (copy_to_user(p, &av, sizeof(av)))
			return -EFAULT;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(abi_auxv_rewrite);

static int abi_load_binary(struct linux_binprm *bprm)
{
	const struct elfhdr *eh = (const struct elfhdr *)bprm->buf;
	bool elf = abi_elf_ok(eh);
	struct elfhdr eh32;
	bool elf32 = !elf && abi_elf32_ok(bprm->buf, &eh32);
	const struct abi_personality *p;
	struct abi_task *t;
	unsigned int per;
	int ret;

	t = abi_task_current(false);
	if (t) {
		t->exec_pers = NULL;
		t->exec_bprm = NULL;
		t->exec_mm = NULL;
		t->exec_setup = false;
	}

	for (per = ABI_PER_MIN; per <= ABI_PER_MAX; per++) {
		p = abi_pers_get(per);
		if (!p)
			continue;

		if (elf32 && p->sysent32 && p->probe_elf &&
		    p->probe_elf(bprm, &eh32) > 0) {
			/* as below; the kernel's compat ELF loader maps it */
			ret = abi_enable();
			if (!ret && !t)
				t = abi_task_current(true);
			if (!ret && !t)
				ret = -ENOMEM;
			if (!ret) {
				t->exec_pers = p;
				t->exec_bprm = bprm;
				t->exec_mm = bprm->mm;
				ret = -ENOEXEC;
			}
			module_put(p->owner);
			return ret;
		}
		if (elf32) {
			module_put(p->owner);
			continue;
		}
		if (!elf && p->load_binary) {
			struct mm_struct *mm = bprm->mm;

			ret = abi_enable();
			if (!ret && !t)
				t = abi_task_current(true);
			if (!ret && !t)
				ret = -ENOMEM;
			if (!ret) {
				/* the loader replaces the image; brand it like ELF */
				t->exec_pers = p;
				t->exec_bprm = bprm;
				ret = p->load_binary(bprm);
				if (!ret)
					t->exec_mm = mm;
				else
					t->exec_pers = NULL;
			}
			if (ret != -ENOEXEC) {
				module_put(p->owner);
				return ret;
			}
		}
		if (elf && p->probe_elf && p->probe_elf(bprm, eh) > 0) {
			ret = abi_enable();
			if (!ret && !t)
				t = abi_task_current(true);
			if (!ret && !t)
				ret = -ENOMEM;
			if (!ret) {
				t->exec_pers = p;
				t->exec_bprm = bprm;
				t->exec_mm = bprm->mm;
				ret = -ENOEXEC;	/* let binfmt_elf map it */
			}
			module_put(p->owner);
			return ret;
		}
		module_put(p->owner);
	}

	/* A foreign task executing a native binary becomes native. */
	if (abi_per_foreign(current->personality & PER_MASK))
		bprm->per_clear |= PER_MASK;
	return -ENOEXEC;
}

/* The exec can no longer fail; called in atomic context. */
void abi_tp_exec(void *data, struct task_struct *tsk, pid_t old_pid,
		 struct linux_binprm *bprm)
{
	struct abi_task *t;

	rcu_read_lock();
	t = abi_task_current(false);
	if (!t)
		goto out;
	if (t->exec_bprm != bprm)
		t->exec_pers = NULL;
	abi_exec_done(t);
out:
	rcu_read_unlock();
}

/*
 * Brand the new image with the personality that claimed it; the exec
 * can no longer fail (or, on m68k, has returned 0).  Under RCU.
 */
void abi_exec_done(struct abi_task *t)
{
	const struct abi_personality *p = t->exec_pers;

	if (p) {
		unsigned int per;

		/* Careful: p is only valid if it is still registered. */
		for (per = ABI_PER_MIN; per <= ABI_PER_MAX; per++)
			if (rcu_access_pointer(abi_pers[per]) == p)
				break;
		if (per <= ABI_PER_MAX) {
			current->personality =
				(current->personality & ~PER_MASK) | per;
			t->exec_setup = true;
		}
	}
	t->exec_pers = NULL;
	t->exec_bprm = NULL;
	if (!abi_per_foreign(current->personality & PER_MASK))
		abi_task_release(t);
}

static struct linux_binfmt abi_binfmt = {
	.module		= THIS_MODULE,
	.load_binary	= abi_load_binary,
};

void abi_binfmt_init(void)
{
	insert_binfmt(&abi_binfmt);
}

void abi_binfmt_exit(void)
{
	unregister_binfmt(&abi_binfmt);
}
