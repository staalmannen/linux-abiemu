// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - /proc watchpoints (PCWATCH) by page protection (sparc64)
 *
 * sparc64 Linux has no hardware breakpoints, so this does what illumos
 * itself does: the pages an area is on lose the permissions it watches
 * (write for WA_WRITE, all of them for WA_READ, since an executable page
 * is readable on sparc64, execute for WA_EXEC),
 * and the faults that follow are sorted out here:
 *
 * - inside an area, for an access it watches: a watchpoint stop before
 *   the access (FLTWATCH, si_code TRAP_[RWX]WATCH, si_addr the address,
 *   si_pc the instruction), as illumos reports it.  libproc then takes
 *   the area away, steps the instruction and puts it back.  With
 *   WA_TRAPAFTER the instruction is stepped first (below) and the stop
 *   comes after it, with si_trapafter set.
 * - anywhere else on a watched page, or an access the area does not
 *   watch: the pages are opened (their own permissions back), the
 *   instruction is stepped with a ta 1 where it goes next (the software
 *   step of prctl.c), and at that trap the pages are closed again.
 *
 * Whether an access is a read or a write is told from the instruction
 * (load, store, or both for ldstub, swap and cas); an instruction fetch
 * faults at the pc itself.
 *
 * The kernel cannot copy to or from a page without its permissions, so
 * the pages are opened for the length of every system call of the
 * process, and closed when the last one in a call returns.  A write by
 * the kernel into an area (a read() into a watched buffer) is seen by
 * the area's contents changing and reported at the call's exit, after
 * the access; the kernel's reads are not reported.  A mapping changed
 * during a call (mprotect, munmap) is taken as it is then.
 *
 * Not here: while one thread is in a system call or stepping over an
 * access, the pages are open for the other threads too, and their
 * accesses then are missed.  The pages are changed by the process
 * itself (it is the only way into its address space), so a new setting
 * takes effect as its threads next leave the kernel: at once for the
 * stopped thread that is set running.  Watchpoints go at the last close
 * of the process's ctl files and at exec, as on illumos.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/pid.h>
#include <linux/jhash.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <asm/cacheflush.h>

#include "illumos.h"

#define WA_EXEC		0x01
#define WA_WRITE	0x02
#define WA_READ		0x04
#define WA_TRAPAFTER	0x08

#define IL_TRAP_RWATCH	3
#define IL_TRAP_WWATCH	4
#define IL_TRAP_XWATCH	5

static int wpg_find(struct ilctl *c, unsigned long addr)
{
	int i, n = READ_ONCE(c->nwpg);

	addr &= PAGE_MASK;
	for (i = 0; i < n && i < IL_NWPG; i++)
		if (READ_ONCE(c->wpg[i].va) == addr)
			return i;
	return -1;
}

/* the PROT_* of the current process's mapping at @va, or -1 */
static int vma_prot(unsigned long va)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	int prot = -1;

	mmap_read_lock(mm);
	vma = vma_lookup(mm, va);
	if (vma)
		prot = (vma->vm_flags & VM_READ ? PROT_READ : 0) |
		       (vma->vm_flags & VM_WRITE ? PROT_WRITE : 0) |
		       (vma->vm_flags & VM_EXEC ? PROT_EXEC : 0);
	mmap_read_unlock(mm);
	return prot;
}

static void pg_protect(const struct ilwpage *p)
{
	if (p->orig >= 0)
		abi_mprotect(p->va, PAGE_SIZE, p->orig & ~p->take);
}

static void pg_restore(const struct ilwpage *p)
{
	if (p->orig >= 0)
		abi_mprotect(p->va, PAGE_SIZE, p->orig);
}

/* open the pages for one more user; c->wmutex held, in the process */
static void wp_open(struct ilctl *c)
{
	int i;

	if (c->wopen++)
		return;
	for (i = 0; i < c->nwpg; i++)
		pg_restore(&c->wpg[i]);
}

/* ... and close them after the last; the mappings as they are now */
static void wp_close(struct ilctl *c)
{
	int i;

	if (WARN_ON_ONCE(c->wopen <= 0) || --c->wopen)
		return;
	for (i = 0; i < c->nwpg; i++) {
		c->wpg[i].orig = vma_prot(c->wpg[i].va);
		pg_protect(&c->wpg[i]);
	}
}

/*
 * Bring the pages up to the current setting (c->wgen): what was taken
 * from pages no longer watched is given back, and taken from the new
 * ones.  c->wmutex held, in a thread of the process.
 */
static void wp_sync_locked(struct ilctl *c)
{
	struct ilwpage *pg;
	int n = 0, i, j;

	/*
	 * An exiting thread, past exit_mm(): its task work and the last
	 * close of its own ctl file (exit_files()) still come here.  The
	 * pages went with the mm; just forget them.
	 */
	if (!current->mm) {
		WRITE_ONCE(c->nwpg, 0);
		c->wopen = 0;
		return;
	}
	if (c->wapplied == c->wgen && c->wmm == current->mm)
		return;
	if (c->wmm != current->mm) {	/* exec: the old pages are gone */
		c->nwpg = 0;
		c->wopen = 0;
	}
	pg = kcalloc(IL_NWPG, sizeof(*pg), GFP_KERNEL);
	if (!pg)
		return;
	for (i = 0; i < c->nwa; i++) {
		const struct ilwapt *w = &c->wa[i];
		/* (an executable page is readable on sparc64, so reads
		 * are watched with no access at all) */
		int take = (w->flags & WA_WRITE ? PROT_WRITE : 0) |
			   (w->flags & WA_READ ? PROT_READ | PROT_WRITE |
						 PROT_EXEC : 0) |
			   (w->flags & WA_EXEC ? PROT_EXEC : 0);
		unsigned long va;

		for (va = w->vaddr & PAGE_MASK; va < w->vaddr + w->size;
		     va += PAGE_SIZE) {
			for (j = 0; j < n && pg[j].va != va; j++)
				;
			if (j == n) {
				if (n == IL_NWPG)
					break;
				pg[n].va = va;
				pg[n].take = 0;
				pg[n].orig = -1;
				n++;
			}
			pg[j].take |= take;
		}
	}
	/* the mappings' own permissions: as saved for pages that are
	 * protected now, else as they are */
	for (j = 0; j < n; j++) {
		for (i = 0; i < c->nwpg && c->wpg[i].va != pg[j].va; i++)
			;
		pg[j].orig = i < c->nwpg && !c->wopen ? c->wpg[i].orig :
			     vma_prot(pg[j].va);
	}
	if (!c->wopen) {
		for (i = 0; i < c->nwpg; i++) {
			for (j = 0; j < n && pg[j].va != c->wpg[i].va; j++)
				;
			if (j == n)
				pg_restore(&c->wpg[i]);
		}
		for (j = 0; j < n; j++)
			pg_protect(&pg[j]);
	}
	spin_lock_irq(&c->lock);
	memcpy(c->wpg, pg, n * sizeof(*pg));
	WRITE_ONCE(c->nwpg, n);
	spin_unlock_irq(&c->lock);
	c->wapplied = c->wgen;
	c->wmm = current->mm;
	kfree(pg);
}

/* in a thread of a watched process: bring its pages up to date */
void ilctl_watch_sync(struct ilctl *c)
{
	if (likely(current->mm &&
		   READ_ONCE(c->wapplied) == READ_ONCE(c->wgen) &&
		   READ_ONCE(c->wmm) == current->mm))
		return;
	mutex_lock(&c->wmutex);
	wp_sync_locked(c);
	mutex_unlock(&c->wmutex);
}

/* task work: the same, for a setting made from outside the process */
struct ilwpw {
	struct callback_head	cb;
	int			n;
	struct ilwpage		pg[];	/* pages to give back (last close) */
};

static void wp_sync_fn(struct callback_head *cb)
{
	struct ilwpw *w = container_of(cb, struct ilwpw, cb);
	struct ilctl *c;
	int i;

	/*
	 * Task work also runs when the task exits (exit_task_work()),
	 * after exit_mm(): no pages to change or give back then.
	 */
	if (!current->mm) {
		kfree(w);
		return;
	}
	c = ilctl_find(current);
	if (c) {
		ilctl_watch_sync(c);
		ilctl_put(c);
	} else {
		for (i = 0; i < w->n; i++)
			pg_restore(&w->pg[i]);
	}
	kfree(w);
}

/* queue it to @t, a thread of the process (@pg: pages to give back) */
static void wp_queue(struct task_struct *t, const struct ilwpage *pg, int n)
{
	struct ilwpw *w = kzalloc(struct_size(w, pg, n), GFP_KERNEL);

	if (!w)
		return;
	w->n = n;
	memcpy(w->pg, pg, n * sizeof(*pg));
	init_task_work(&w->cb, wp_sync_fn);
	if (abi_task_work_add(t, &w->cb, TWA_SIGNAL))
		kfree(w);
}

/*
 * PCWATCH: watch [@vaddr, @vaddr + @size) for @flags, or with @flags 0
 * stop watching the area that starts at @vaddr.  @t is a thread of the
 * process.
 */
int ilctl_watch(struct ilctl *c, struct task_struct *t, u64 vaddr, u64 size,
		int flags)
{
	struct ilwapt wa[IL_NWATCH];
	int nwa = 0, i;
	bool found = false;
	u64 lim = test_tsk_thread_flag(t, TIF_32BIT) ? 1ULL << 32 : TASK_SIZE;

	if (flags & ~(WA_EXEC | WA_WRITE | WA_READ | WA_TRAPAFTER))
		return -EINVAL;
	if (flags && (!(flags & ~WA_TRAPAFTER) || !size ||
		      vaddr + size < vaddr || vaddr + size > lim))
		return -EINVAL;
	mutex_lock(&c->wmutex);
	for (i = 0; i < c->nwa; i++) {
		const struct ilwapt *w = &c->wa[i];

		if (w->vaddr == vaddr) {
			found = true;
			continue;
		}
		if (flags && vaddr < w->vaddr + w->size && w->vaddr < vaddr + size) {
			mutex_unlock(&c->wmutex);
			return -EINVAL;		/* overlaps another area */
		}
		wa[nwa++] = *w;
	}
	if (!flags && !found) {
		mutex_unlock(&c->wmutex);
		return 0;
	}
	if (flags) {
		unsigned long pages = 0;

		if (nwa == IL_NWATCH) {
			mutex_unlock(&c->wmutex);
			return -ENOSPC;
		}
		wa[nwa++] = (struct ilwapt){ vaddr, size, flags };
		for (i = 0; i < nwa; i++)
			pages += (PAGE_ALIGN(wa[i].vaddr + wa[i].size) -
				  (wa[i].vaddr & PAGE_MASK)) >> PAGE_SHIFT;
		if (pages > IL_NWPG) {
			mutex_unlock(&c->wmutex);
			return -ENOSPC;
		}
	}
	spin_lock_irq(&c->lock);
	memcpy(c->wa, wa, sizeof(wa));
	c->nwa = nwa;
	c->wgen++;
	spin_unlock_irq(&c->lock);
	if (t->mm == current->mm)
		wp_sync_locked(c);
	else
		wp_queue(t, NULL, 0);
	mutex_unlock(&c->wmutex);
	return 0;
}

/* stop watching anything (last close, exec) */
void ilctl_watch_clear(struct ilctl *c)
{
	struct ilwpage pg[IL_NWPG];
	struct task_struct *t = NULL;
	int n = 0;

	mutex_lock(&c->wmutex);
	spin_lock_irq(&c->lock);
	c->nwa = 0;
	c->wgen++;
	spin_unlock_irq(&c->lock);
	if (task_tgid_nr(current) == c->tgid) {
		wp_sync_locked(c);	/* (after exec: forgets them) */
	} else if (c->nwpg) {
		/* the debugger's last close: the process gives the pages
		 * back as it next runs, if it still has the old mapping */
		n = c->wopen ? 0 : c->nwpg;
		memcpy(pg, c->wpg, n * sizeof(*pg));
		rcu_read_lock();
		t = pid_task(find_pid_ns(c->tgid, &init_pid_ns), PIDTYPE_PID);
		if (t)
			get_task_struct(t);
		rcu_read_unlock();
	}
	mutex_unlock(&c->wmutex);
	if (t) {
		wp_queue(t, pg, n);
		put_task_struct(t);
	}
}

/* a new LWP: the pages are the process's, nothing to do */
void ilctl_watch_thread(void)
{
}

/* the contents of area @w, to tell the kernel's writes */
static u32 wa_hash(const struct ilwapt *w)
{
	u8 buf[256];
	u64 off = 0, n;
	u32 h = 0;

	while (off < w->size) {
		n = min_t(u64, sizeof(buf), w->size - off);
		if (access_process_vm(current, w->vaddr + off, buf, n,
				      FOLL_FORCE) != n)
			return h ^ 0xdeadbeef;
		h = jhash(buf, n, h);
		off += n;
	}
	return h;
}

/*
 * At the entry of a system call: open the pages for the kernel, and
 * note the areas' contents, to see its writes at the exit.  Not for the
 * calls that do not return.
 */
void ilctl_watch_entry(struct ilctl *c, struct ilthr *th)
{
	int i, nr = READ_ONCE(th->sysnr);

	th->wsys = false;
	if (likely(!READ_ONCE(c->nwa) && !READ_ONCE(c->nwpg)))
		return;
	if (nr == 1 || nr == ILLUMOS_SYS_execve || nr == 160)	/* exit, lwp_exit */
		return;
	mutex_lock(&c->wmutex);
	wp_sync_locked(c);
	if (c->nwpg) {
		for (i = 0; i < c->nwa; i++)
			th->whash[i] = c->wa[i].flags & WA_WRITE ?
				       wa_hash(&c->wa[i]) : 0;
		th->wsgen = c->wgen;
		wp_open(c);
		th->wsys = true;
	}
	mutex_unlock(&c->wmutex);
}

static void wp_report(struct ilthr *th, int code, u64 addr, bool after,
		      u64 pc)
{
	kernel_siginfo_t info;

	th->wcode = code;
	th->wafter = after;
	th->wpc = pc;
	clear_siginfo(&info);
	info.si_signo = SIGTRAP;
	info.si_code = TRAP_HWBKPT;
	info.si_addr = (void __user *)addr;
	send_sig_info(SIGTRAP, &info, current);
}

/* after a system call: close the pages, report what the kernel wrote */
void ilctl_watch_syscall(struct ilctl *c, struct abi_ctx *ctx)
{
	struct ilthr *th = ilctl_thr(c, current, false);
	u64 addr = 0;
	int i, code = 0;

	if (!th || likely(!th->wsys))
		return;
	mutex_lock(&c->wmutex);
	th->wsys = false;
	if (th->wsgen == c->wgen && c->wmm == current->mm)
		for (i = 0; i < c->nwa && !code; i++)
			if ((c->wa[i].flags & WA_WRITE) &&
			    wa_hash(&c->wa[i]) != th->whash[i]) {
				code = IL_TRAP_WWATCH;
				addr = c->wa[i].vaddr;
			}
	if (c->wmm == current->mm)
		wp_close(c);
	mutex_unlock(&c->wmutex);
	if (code)
		wp_report(th, code, addr, true, 0);
}

/* register @n (0-31) of the faulting window */
static unsigned long user_reg(struct pt_regs *r, int n)
{
	unsigned long sp = r->u_regs[UREG_FP], v = 0;

	if (n < 16)
		return n ? r->u_regs[n] : 0;
	/* %l0-%i7: in the window saved at the stack pointer */
	if (test_thread_flag(TIF_32BIT)) {
		u32 v32 = 0;

		if (get_user(v32, (u32 __user *)(unsigned long)((u32)sp + (n - 16) * 4)))
			return 0;
		return v32;
	}
	if (get_user(v, (unsigned long __user *)(sp + STACK_BIAS +
						 (n - 16) * 8)))
		return 0;
	return v;
}

/*
 * The data access of the instruction at @pc: returns 1 (reads), 2
 * (writes) or 3 (both: ldstub, swap, cas), and its address and size.
 * The kernel's fault address is not always the exact one.
 */
static int insn_access(struct pt_regs *r, unsigned long pc,
		       unsigned long *ea, int *size)
{
	static const u8 isz[16] = { 4, 1, 2, 8, 4, 1, 2, 8,
				    4, 1, 2, 8, 8, 1, 8, 4 };
	u32 insn;
	unsigned int op3;
	unsigned long a;

	*size = 1;
	if (access_process_vm(current, pc, &insn, 4, FOLL_FORCE) != 4 ||
	    (insn >> 30) != 3)
		return 1;
	op3 = (insn >> 19) & 0x3f;
	flushw_user();			/* %l and %i onto the stack */
	a = user_reg(r, (insn >> 14) & 31);
	if (insn & (1 << 13)) {
		if (op3 == 0x3c || op3 == 0x3e)	/* cas: [rs1] only */
			;
		else
			a += sign_extend64(insn & 0x1fff, 12);
	} else {
		a += user_reg(r, insn & 31);
	}
	if (test_thread_flag(TIF_32BIT))
		a = (u32)a;
	*ea = a;
	if (op3 >= 0x20)		/* FP: ldf/stf 4, lddf/stdf 8, q 16 */
		*size = (op3 & 3) == 3 ? 8 : (op3 & 3) == 2 ? 16 : 4;
	else
		*size = isz[op3 & 0xf];
	switch (op3) {
	case 0x0d: case 0x0f: case 0x1d: case 0x1f:	/* ldstub, swap */
		return 3;
	case 0x3c: case 0x3e:				/* casa, casxa */
		*size = op3 == 0x3c ? 4 : 8;
		return 3;
	case 0x2d: case 0x3d:				/* prefetch */
		return 1;
	}
	return op3 & 0x04 ? 2 : 1;	/* st*, stf*: the store bit */
}

/*
 * A signal for the current thread of a watched process, from the
 * tracepoint (atomic): one of ours?  A fault on a watched page, or the
 * trap of a step over one.
 */
bool ilctl_watch_fault_probe(struct ilctl *c, int sig,
			     const kernel_siginfo_t *ki)
{
	if (sig == SIGTRAP)
		return atomic_read(&c->wnstep) > 0;
	if (sig != SIGSEGV || ki->si_code != SEGV_ACCERR)
		return false;
	return wpg_find(c, (unsigned long)ki->si_addr) >= 0;
}

/*
 * ... and in the thread, before it takes the signal: IL_WF_NONE (not
 * ours: go on with it), IL_WF_DROP (dealt with here: drop it) or
 * IL_WF_TRACE (a step over an access ended a PRSTEP: FLTTRACE).
 */
int ilctl_watch_fault(struct ilctl *c, struct ilthr *th, int sig,
		      const kernel_siginfo_t *info)
{
	struct pt_regs *r = task_pt_regs(current);
	unsigned long pc = r->tpc, addr = (unsigned long)info->si_addr, ea;
	int i, acc, need, size = 1, code = 0, ret = IL_WF_DROP;
	const struct ilwapt *hit = NULL;
	const struct ilwpage *p;

	if (test_thread_flag(TIF_32BIT))
		pc = (u32)pc;
	if (sig == SIGTRAP) {
		u64 paddr;
		int pend;

		if (!th->wstep)
			return IL_WF_NONE;
		for (i = 0; i < th->nstep && th->stepva[i] != pc; i++)
			;
		if (i == th->nstep)
			return IL_WF_NONE;
		il_step_remove(th);
		mutex_lock(&c->wmutex);
		th->wstep = false;
		atomic_dec(&c->wnstep);
		if (c->wmm == current->mm)
			wp_close(c);
		pend = th->wpend;
		paddr = th->wpend_addr;
		th->wpend = 0;
		mutex_unlock(&c->wmutex);
		if (pend) {			/* WA_TRAPAFTER: now */
			th->step = false;
			wp_report(th, pend, paddr, true, 0);
		} else if (th->step) {
			ret = IL_WF_TRACE;	/* the debugger's step is done */
		}
		return ret;
	}
	/* SIGSEGV, SEGV_ACCERR on a watched page */
	mutex_lock(&c->wmutex);
	wp_sync_locked(c);
	i = wpg_find(c, addr);
	if (i < 0 || c->wopen) {
		/* not (or no longer) watched: go again, if the mapping
		 * allows the access now */
		int prot = vma_prot(addr);

		mutex_unlock(&c->wmutex);
		return prot > 0 && i < 0 ? IL_WF_DROP : IL_WF_NONE;
	}
	p = &c->wpg[i];
	if (addr == pc) {
		acc = 4;			/* the instruction fetch */
		need = PROT_EXEC;
	} else {
		acc = insn_access(r, pc, &ea, &size);
		if ((ea & PAGE_MASK) == (addr & PAGE_MASK) ||
		    ((ea + size - 1) & PAGE_MASK) == (addr & PAGE_MASK))
			addr = ea;
		need = (acc & 1 ? PROT_READ : 0) | (acc & 2 ? PROT_WRITE : 0);
	}
	if (p->orig < 0 || (need & ~p->orig)) {
		mutex_unlock(&c->wmutex);	/* a fault of its own */
		return IL_WF_NONE;
	}
	for (i = 0; i < c->nwa && !hit; i++) {
		const struct ilwapt *w = &c->wa[i];

		if (addr + size <= w->vaddr || addr >= w->vaddr + w->size)
			continue;
		if (acc == 4 && (w->flags & WA_EXEC))
			code = IL_TRAP_XWATCH;
		else if ((acc & 2) && (w->flags & WA_WRITE))
			code = IL_TRAP_WWATCH;
		else if ((acc & 1) && (w->flags & WA_READ))
			code = IL_TRAP_RWATCH;
		else
			continue;
		hit = w;
	}
	if (hit && (!(hit->flags & WA_TRAPAFTER) || acc == 4)) {
		mutex_unlock(&c->wmutex);
		wp_report(th, code, addr, false, pc);
		return IL_WF_DROP;
	}
	/* step over it with the pages open (and report after, if a hit) */
	wp_open(c);
	th->wstep = true;
	atomic_inc(&c->wnstep);
	th->wpend = hit ? code : 0;
	th->wpend_addr = addr;
	il_step_plant(th);
	mutex_unlock(&c->wmutex);
	return IL_WF_DROP;
}
