// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - 32-bit illumos programs
 *
 * A 32-bit illumos program enters the kernel with "int $0x91", and its
 * libc reads the clocks with "int $0xd2".  Linux has no gate at either
 * vector: both raise a general protection fault, a SIGSEGV.  So the
 * module rewrites them in the code it maps (ld.so.1 at exec, every
 * library through mmapobj()) into Linux's own 32-bit system call gate,
 * "int $0x80", which is just as long:
 *
 *	b8 NN 00 00 00 cd 91	movl $NN, %eax; int $0x91
 *	5a 58 52 cd 91		popl %edx; popl %eax; pushl %edx; int $0x91
 *	5a 59 58 52 cd 91	the same with popl %ecx (__systemcall())
 *				(syscall(): the number is the first argument)
 *	    -> the same with cd 80
 *	b8 TT 00 00 00 cd d2	movl $TT, %eax; int $0xd2	(fast trap TT)
 *	    -> b8 TT 10 00 00 cd 80	(number 0x1000 + TT, see il32_decode())
 *
 * Only these shapes, only in executable segments: every system call
 * stub of OmniOS' 32-bit ld.so.1 and libc has one of them, and a stray
 * cd 91 in data stays as it is.  The rewritten pages are private copies,
 * as a debugger's breakpoints are.  The calls then come in through the
 * core's system call hook like any other, with the arguments on the
 * user stack (illumos' i386 convention) and the results in %eax and
 * %edx, the carry flag set on an error.
 */
#define pr_fmt(fmt) "abi_illumos: " fmt

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/elf.h>
#include <asm/desc.h>
#include <asm/gsseg.h>

#include <abiemu/abiemu.h>
#include "illumos.h"

#define IL32_MAXSEG	(16 << 20)	/* scan at most this much per segment */

static int poke(unsigned long addr, const void *buf, int len)
{
	return access_process_vm(current, addr, (void *)buf, len,
				 FOLL_FORCE | FOLL_WRITE) == len ? 0 : -EFAULT;
}

/* rewrite the traps in [start, start + len); returns how many */
int il32_patch(unsigned long start, unsigned long len)
{
	u8 *buf;
	unsigned long i;
	int n = 0;

	if (!len || len > IL32_MAXSEG)
		return 0;
	buf = vmalloc(len);
	if (!buf)
		return -ENOMEM;
	if (copy_from_user(buf, (void __user *)start, len)) {
		vfree(buf);
		return -EFAULT;
	}
	for (i = 4; i + 1 < len; i++) {
		bool mov = i >= 5 && buf[i - 5] == 0xb8 && !buf[i - 3] &&
			   !buf[i - 2] && !buf[i - 1];
		bool ind = buf[i - 2] == 0x58 && buf[i - 1] == 0x52 &&
			   (buf[i - 3] == 0x5a ||
			    (buf[i - 3] == 0x59 && buf[i - 4] == 0x5a));

		if (buf[i] != 0xcd)
			continue;
		if (buf[i + 1] == 0x91 && (mov || ind)) {
			static const u8 gate = 0x80;

			if (!poke(start + i + 1, &gate, 1))
				n++;
		} else if (buf[i + 1] == 0xd2 && mov && buf[i - 4] < 16) {
			/* the trap number becomes 0x1000 + TT */
			u8 w[6] = { buf[i - 4], 0x10, 0, 0, 0xcd, 0x80 };

			if (!poke(start + i - 4, w, sizeof(w)))
				n++;
		}
	}
	vfree(buf);
	return n;
}

/*
 * The executable segments of the 32-bit ELF image whose header (and
 * program headers, as for every image ld.so.1 or the kernel maps) is
 * at @base, loaded with @bias.
 */
int il32_patch_image(unsigned long base, unsigned long bias)
{
	struct elf32_hdr eh;
	struct elf32_phdr ph;
	int i, n = 0;

	if (copy_from_user(&eh, (void __user *)base, sizeof(eh)) ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
	    eh.e_ident[EI_CLASS] != ELFCLASS32 || eh.e_phnum > 64)
		return -ENOEXEC;
	for (i = 0; i < eh.e_phnum; i++) {
		if (copy_from_user(&ph, (void __user *)base + eh.e_phoff +
				   i * sizeof(ph), sizeof(ph)))
			return -EFAULT;
		if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X))
			n += max(0, il32_patch(bias + ph.p_vaddr, ph.p_filesz));
	}
	return n;
}

/*
 * %gs for a 32-bit LWP: the first of Linux's TLS descriptors (what
 * set_thread_area() fills in), based at @base; returns the selector,
 * which lwp_private() hands back as illumos does its LWPGS_SEL.
 */
unsigned int il32_set_gs(unsigned long base)
{
	struct user_desc u = {
		.entry_number	= GDT_ENTRY_TLS_MIN,
		.base_addr	= base,
		.limit		= 0xfffff,
		.seg_32bit	= 1,
		.limit_in_pages	= 1,
		.useable	= 1,
	};
	unsigned int sel = (GDT_ENTRY_TLS_MIN << 3) | 3;

	preempt_disable();
	fill_ldt(&current->thread.tls_array[0], &u);
	load_TLS(&current->thread, smp_processor_id());
	load_gs_index(sel);
	current->thread.gsindex = sel;
	current->thread.gsbase = base;
	preempt_enable();
	return sel;
}

/*
 * The same for a new thread that has not run yet: its own copy of the
 * TLS descriptors (copied from the creator by clone()) gets the base,
 * and the context switch loads it with the selector.
 */
void il32_set_task_gs(struct task_struct *t, unsigned long base)
{
	struct user_desc u = {
		.entry_number	= GDT_ENTRY_TLS_MIN,
		.base_addr	= base,
		.limit		= 0xfffff,
		.seg_32bit	= 1,
		.limit_in_pages	= 1,
		.useable	= 1,
	};

	fill_ldt(&t->thread.tls_array[0], &u);
	t->thread.gsindex = (GDT_ENTRY_TLS_MIN << 3) | 3;
	t->thread.gsbase = base;
}

/* an anonymous mapping below 4 GiB, outside a 32-bit system call too */
unsigned long il32_map_anon(unsigned long len)
{
	u32 st = current_thread_info()->status;
	unsigned long r;

	current_thread_info()->status |= TS_COMPAT;	/* 32-bit layout */
	r = abi_map_anon(0, len, PROT_READ | PROT_WRITE, 0);
	current_thread_info()->status = st;
	return r;
}
