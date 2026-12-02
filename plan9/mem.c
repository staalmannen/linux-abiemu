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
 *    private memory in the child.
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/sched/mm.h>

#include "plan9.h"

#define P9_MEMRESERVE	(4UL << 30)	/* heap room of a shared region */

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
	struct task_struct	*task;
};
static LIST_HEAD(p9_unshares);
static DEFINE_SPINLOCK(p9_unshare_lock);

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
	struct p9_mem *m;
	struct file *shm;
	void *buf;
	int err = 0;

	if (p9_mem_current())
		return 0;
	if (!base || end <= base)
		return -EINVAL;

	shm = shmem_file_setup("plan9-rfmem", P9_MEMRESERVE, VM_NORESERVE);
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
		if (kernel_write(shm, buf, PAGE_SIZE, &pos) != PAGE_SIZE) {
			err = -EIO;
			goto fail;
		}
	}
	addr = vm_mmap(shm, base, P9_MEMRESERVE, PROT_READ | PROT_WRITE,
		       MAP_SHARED | MAP_FIXED, 0);
	if (IS_ERR_VALUE(addr)) {
		err = addr;
		goto fail;
	}
	kfree(buf);
	m->shm = shm;			/* our reference */
	m->base = base;
	m->size = P9_MEMRESERVE;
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
	spin_lock(&p9_unshare_lock);
	list_add(&u->list, &p9_unshares);
	spin_unlock(&p9_unshare_lock);
}

/* In the child, at its first return to user space. */
void p9_mem_fork_return(void)
{
	struct p9_unshare *u, *found = NULL;
	struct mm_struct *mm = current->mm;
	struct p9_mem *m;
	unsigned long len, addr, brk;
	void *copy;

	spin_lock(&p9_unshare_lock);
	list_for_each_entry(u, &p9_unshares, list)
		if (u->task == current) {
			list_del(&u->list);
			found = u;
			break;
		}
	spin_unlock(&p9_unshare_lock);
	if (!found)
		return;
	kfree(found);

	m = p9_mem_current();
	if (!m)
		return;
	brk = READ_ONCE(m->brk);
	len = PAGE_ALIGN(brk) - m->base;
	copy = vmalloc(len ?: PAGE_SIZE);
	if (!copy || copy_from_user(copy, (void __user *)m->base, len))
		goto out;
	addr = vm_mmap(NULL, m->base, m->size, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | MAP_NORESERVE, 0);
	if (IS_ERR_VALUE(addr) ||
	    copy_to_user((void __user *)m->base, copy, len))
		goto out;
	/* from now on brk is ours alone: keep it in the mm */
	mmap_write_lock(mm);
	mm->brk = mm->start_brk = PAGE_ALIGN(brk);
	mmap_write_unlock(mm);
out:
	vfree(copy);
}
