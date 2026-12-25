// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - rfork(RFMEM): shared data, private stack
 *
 * In Plan 9, procs created with RFMEM share the data, bss and heap of
 * their parent, but each has its own copy of the stack, at the same
 * address.  libthread and lib9p depend on it (per-proc state lives on
 * the stack).  A Linux thread shares everything, so instead:
 *
 *  - the first time a process uses RFMEM, its data, bss and heap are
 *    moved into a sparse shmem mapping at the same address, large
 *    enough for the heap to grow (Plan 9 brk then only moves a marker);
 *  - the child is an ordinary fork: it inherits the shared mapping and
 *    gets a private copy of everything else, the stack included;
 *  - a fork without RFMEM of such a process converts the region back to
 *    private memory in the child.  The parent waits until the child has
 *    made its copy, which must be of the memory as it was at the fork.
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/sched/mm.h>
#include <linux/completion.h>

#include "plan9.h"

/* heap room of a shared region; a 386 program's ends below its stack */
#define P9_MEMRESERVE	(4UL << 30)
#define P9_MEMRESERVE386 (2UL << 30)

struct p9_mem {
	struct list_head	list;
	struct file		*shm;
	unsigned long		base, size;
	unsigned long		brk;		/* shared by all procs */
};

static LIST_HEAD(p9_mems);
static DEFINE_MUTEX(p9_mem_lock);

/* children that must get a private copy of the shared region */
struct p9_unshare {
	struct list_head	list;
	struct task_struct	*task, *parent;
	struct completion	*done;		/* the parent waits */
};
static LIST_HEAD(p9_unshares);
static DEFINE_SPINLOCK(p9_unshare_lock);

static long (*p9_mremap)(const struct pt_regs *);

/* drop regions no process maps any more */
static void p9_mem_gc(void)
{
	struct p9_mem *m, *n;

	list_for_each_entry_safe(m, n, &p9_mems, list) {
		if (file_count(m->shm) == 1) {
			list_del(&m->list);
			fput(m->shm);
			kfree(m);
		}
	}
}

/* The shared region of the current process, if it has one. */
static struct p9_mem *p9_mem_current(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct p9_mem *m, *found = NULL;

	mmap_read_lock(mm);
	vma = find_vma(mm, mm->start_data);
	if (vma && vma->vm_start <= mm->start_data && vma->vm_file) {
		mutex_lock(&p9_mem_lock);
		list_for_each_entry(m, &p9_mems, list)
			if (m->shm->f_mapping == vma->vm_file->f_mapping)
				found = m;
		mutex_unlock(&p9_mem_lock);
	}
	mmap_read_unlock(mm);
	return found;
}

/* Move data, bss and heap into a shared mapping. */
int p9_mem_share(void)
{
	struct mm_struct *mm = current->mm;
	unsigned long base = mm->start_data & PAGE_MASK;
	unsigned long end = PAGE_ALIGN(mm->brk), off, addr;
	unsigned long size = abi_user32(current_pt_regs()) ?
			     P9_MEMRESERVE386 : P9_MEMRESERVE;
	struct p9_mem *m;
	struct file *shm;
	void *buf;
	int err = 0;

	if (p9_mem_current())
		return 0;
	if (!p9_mremap)
		p9_mremap = p9_ksym("__x64_sys_mremap");
	if (!p9_mremap)
		return -ENOSYS;
	if (!base || end <= base)
		return -EINVAL;

	shm = shmem_file_setup("plan9-rfmem", size, VM_NORESERVE);
	if (IS_ERR(shm))
		return PTR_ERR(shm);
	buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	m = kzalloc(sizeof(*m), GFP_KERNEL);
	if (!buf || !m) {
		err = -ENOMEM;
		goto fail;
	}
	for (off = 0; off < end - base; off += PAGE_SIZE) {
		loff_t pos = off;

		if (copy_from_user(buf, (void __user *)(base + off), PAGE_SIZE))
			memset(buf, 0, PAGE_SIZE);
		if (!memchr_inv(buf, 0, PAGE_SIZE))
			continue;	/* leave a hole */
		if (kernel_write(shm, buf, PAGE_SIZE, &pos) != PAGE_SIZE) {
			err = -EIO;
			goto fail;
		}
	}
	addr = vm_mmap(shm, base, size, PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_FIXED, 0);
	if (IS_ERR_VALUE(addr)) {
		err = addr;
		goto fail;
	}
	kfree(buf);
	m->shm = shm;			/* our reference */
	m->base = base;
	m->size = size;
	m->brk = mm->brk;
	mutex_lock(&p9_mem_lock);
	p9_mem_gc();
	list_add(&m->list, &p9_mems);
	mutex_unlock(&p9_mem_lock);
	return 0;
fail:
	kfree(buf);
	kfree(m);
	fput(shm);
	return err;
}

/*
 * brk_ for a process with a shared region: just move the marker.
 * Returns -ENOENT if the process has no shared region.
 */
long p9_mem_brk(unsigned long addr)
{
	struct p9_mem *m = p9_mem_current();

	if (!m)
		return -ENOENT;
	if (addr < m->base || addr > m->base + m->size)
		return -ENOMEM;
	WRITE_ONCE(m->brk, addr);
	return 0;
}

bool p9_mem_shared(void)
{
	return p9_mem_current() != NULL;
}

/* rfork without RFMEM: the child gets its own copy (atomic context) */
void p9_mem_fork_task(struct task_struct *child)
{
	struct p9_unshare *u = kmalloc(sizeof(*u), GFP_ATOMIC);

	if (!u)
		return;
	u->task = child;
	u->parent = current;
	u->done = NULL;
	spin_lock(&p9_unshare_lock);
	list_add(&u->list, &p9_unshares);
	spin_unlock(&p9_unshare_lock);
}

/*
 * In the parent, after the fork: wait until the child has copied the
 * region.  A child killed before it ever ran would never say so, hence
 * the time limit.
 */
void p9_mem_fork_wait(void)
{
	struct p9_unshare *u;
	DECLARE_COMPLETION_ONSTACK(done);
	bool found = false;

	spin_lock(&p9_unshare_lock);
	list_for_each_entry(u, &p9_unshares, list)
		if (u->parent == current && !u->done) {
			u->done = &done;
			found = true;
			break;
		}
	spin_unlock(&p9_unshare_lock);
	if (!found)
		return;		/* it has copied already */
	if (wait_for_completion_killable_timeout(&done, 10 * HZ) > 0)
		return;
	/* the child must not complete() a dead stack frame */
	spin_lock(&p9_unshare_lock);
	list_for_each_entry(u, &p9_unshares, list)
		if (u->done == &done)
			u->done = NULL;
	spin_unlock(&p9_unshare_lock);
}

static void p9_mem_copied(struct p9_unshare *u)
{
	spin_lock(&p9_unshare_lock);
	list_del(&u->list);
	if (u->done)
		complete(u->done);
	spin_unlock(&p9_unshare_lock);
	kfree(u);
}

/*
 * Copy what the region holds to addr.  Most of a big heap has never been
 * written: go through the pages the file has, and pass over those that
 * are all zero, so that both stay holes.
 */
static int p9_mem_copy(struct p9_mem *m, unsigned long addr, loff_t len)
{
	void *buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	loff_t off = 0, pos;
	int err = 0;

	if (!buf)
		return -ENOMEM;
	while (off < len) {
		off = vfs_llseek(m->shm, off, SEEK_DATA);
		if (off < 0 || off >= len)
			break;		/* -ENXIO: no more data */
		off &= PAGE_MASK;
		pos = off;
		if (kernel_read(m->shm, buf, PAGE_SIZE, &pos) != PAGE_SIZE) {
			err = -EIO;
			break;
		}
		if (memchr_inv(buf, 0, PAGE_SIZE) &&
		    copy_to_user((void __user *)(addr + off), buf, PAGE_SIZE)) {
			err = -EFAULT;
			break;
		}
		off += PAGE_SIZE;
		if (fatal_signal_pending(current)) {
			err = -EINTR;
			break;
		}
		cond_resched();
	}
	kfree(buf);
	return err;
}

/*
 * In the child, at its first return to user space: copy the region to a
 * new mapping, let the parent go on, and move the copy into place.
 */
void p9_mem_fork_return(void)
{
	struct p9_unshare *u, *found = NULL;
	struct mm_struct *mm = current->mm;
	struct p9_mem *m;
	unsigned long base, len, addr, brk;
	struct pt_regs r;
	int err;

	spin_lock(&p9_unshare_lock);
	list_for_each_entry(u, &p9_unshares, list)
		if (u->task == current) {
			found = u;	/* stays listed until we have copied */
			break;
		}
	spin_unlock(&p9_unshare_lock);
	if (!found)
		return;

	m = p9_mem_current();
	if (!m) {
		p9_mem_copied(found);
		return;
	}
	brk = READ_ONCE(m->brk);
	base = m->base;
	len = PAGE_ALIGN(brk) - base;
	addr = vm_mmap(NULL, 0, len, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, 0);
	err = IS_ERR_VALUE(addr) ? (long)addr : p9_mem_copy(m, addr, len);
	p9_mem_copied(found);
	if (!err) {
		r = (struct pt_regs){
			.di = addr, .si = len, .dx = len,
			.r10 = MREMAP_MAYMOVE | MREMAP_FIXED, .r8 = base,
		};
		/* nothing may be mapped above the heap, or brk could not grow */
		if (vm_munmap(base, m->size) || p9_mremap(&r) != base)
			err = -ENOMEM;
	}
	if (err) {
		/* it must not run on in its parent's memory */
		pr_warn("abi_plan9: fork: no copy of the heap (%d)\n", err);
		send_sig(SIGKILL, current, 1);
		return;
	}
	/* from now on brk is ours alone: keep it in the mm */
	mmap_write_lock(mm);
	mm->brk = mm->start_brk = PAGE_ALIGN(brk);
	mmap_write_unlock(mm);
}

/*
 * Attached segments.  Each is a mapping of its own, with an unmapped
 * page on both sides, so that segdetach() can find its bounds from any
 * address in it and two of them never merge.  "shared" stays shared over
 * every fork, "memory" only over RFMEM.
 *
 * Unlike on Plan 9, where a process has NSEG slots, their number is not
 * limited, and an exec detaches shared segments too.
 */
#define P9_SG_RONLY	0040
#define P9_SG_CEXEC	0100

long p9_sys_segattach(struct abi_ctx *ctx)
{
	unsigned long va = ctx->args[2], len = ctx->args[3], addr, off;
	unsigned long flags = MAP_ANONYMOUS | MAP_NORESERVE, prot = PROT_READ;
	char class[32];
	long n;

	n = strncpy_from_user(class, (const char __user *)ctx->args[1],
			      sizeof(class));
	if (n < 0)
		return n;
	if (n == sizeof(class))
		return p9_error(ctx, "segattach: unknown class");
	if (!strcmp(class, "shared") ||
	    (!strcmp(class, "memory") && p9_mem_shared()))
		flags |= MAP_SHARED;
	else if (!strcmp(class, "memory"))
		flags |= MAP_PRIVATE;
	else
		return p9_error(ctx, "segattach: unknown class");
	if (!(ctx->args[0] & P9_SG_RONLY))
		prot |= PROT_WRITE;
	off = va & ~PAGE_MASK;
	va -= off;
	len = PAGE_ALIGN(len + off);
	if (!len)
		return p9_error(ctx, "bad arg in system call");
	if (va) {
		addr = vm_mmap(NULL, va, len, prot,
			       flags | MAP_FIXED_NOREPLACE, 0);
		if (addr == (unsigned long)-EEXIST)
			return p9_error(ctx, "segments overlap");
		return addr;
	}
	/* room for the page on either side, given back below */
	addr = vm_mmap(NULL, 0, len + 2 * PAGE_SIZE, prot, flags, 0);
	if (IS_ERR_VALUE(addr))
		return addr;
	vm_munmap(addr, PAGE_SIZE);
	vm_munmap(addr + PAGE_SIZE + len, PAGE_SIZE);
	return addr + PAGE_SIZE;
}

/* the bounds of the mappings around addr */
static int p9_seg_bounds(unsigned long addr, unsigned long *start,
			 unsigned long *end)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma, *v;
	int err = -EINVAL;

	mmap_read_lock(mm);
	vma = vma_lookup(mm, addr);
	if (vma) {
		*start = vma->vm_start;
		*end = vma->vm_end;
		while ((v = vma_lookup(mm, *start - 1)))
			*start = v->vm_start;
		while ((v = vma_lookup(mm, *end)))
			*end = v->vm_end;
		/* not text, data, bss, the Tos, or the stack */
		if (*start > mm->start_brk &&
		    !(mm->start_stack >= *start && mm->start_stack < *end))
			err = 0;
	}
	mmap_read_unlock(mm);
	return err;
}

long p9_sys_segdetach(struct abi_ctx *ctx)
{
	unsigned long start, end;

	if (p9_seg_bounds(ctx->args[0], &start, &end))
		return p9_error(ctx, "bad arg in system call");
	return vm_munmap(start, end - start);
}

/* advice only: private memory reads as zeros afterwards, the rest stays */
long p9_sys_segfree(struct abi_ctx *ctx)
{
	unsigned long va = PAGE_ALIGN(ctx->args[0]), start, end;
	unsigned long to = (ctx->args[0] + ctx->args[1]) & PAGE_MASK;

	if (to <= va || p9_seg_bounds(va, &start, &end) || to > end)
		return 0;
	return abi_native3(ctx, __NR_madvise, va, to - va, MADV_DONTNEED);
}
