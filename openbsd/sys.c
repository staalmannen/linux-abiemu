// SPDX-License-Identifier: GPL-2.0
/*
 * abi_openbsd - system call table and OpenBSD specific calls
 */
#include <linux/kernel.h>
#include <linux/termios.h>	/* (sparc's ioctl numbers) */
#include <linux/random.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/kdev_t.h>
#include <linux/utsname.h>
#include <linux/cpumask.h>
#include <linux/sched/signal.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/prctl.h>
#endif
#include <asm/ioctls.h>
#include <linux/futex.h>

#include "openbsd.h"

/* OpenBSD's dev_t is 32 bits wide */
static u32 openbsd_dev(dev_t d)
{
	u32 ma = MAJOR(d), mi = MINOR(d);

	return ((ma & 0xff) << 8) | (mi & 0xff) | ((mi & 0xffff00) << 8);
}

struct openbsd_stat {
	u32	st_mode;
	s32	st_dev;
	u64	st_ino;
	u32	st_nlink;
	u32	st_uid;
	u32	st_gid;
	s32	st_rdev;
	struct __kernel_timespec st_atim, st_mtim, st_ctim;
	s64	st_size;
	s64	st_blocks;
	s32	st_blksize;
	u32	st_flags;
	u32	st_gen;
	struct __kernel_timespec st_birthtim;
};

/* i386: the same members, 4-byte aligned, 12-byte timespecs */
struct openbsd_stat32 {
	u32	st_mode;
	s32	st_dev;
	u64	st_ino;
	u32	st_nlink;
	u32	st_uid;
	u32	st_gid;
	s32	st_rdev;
	struct abi_bsd_ts64_32 st_atim, st_mtim, st_ctim;
	s64	st_size;
	s64	st_blocks;
	s32	st_blksize;
	u32	st_flags;
	u32	st_gen;
	struct abi_bsd_ts64_32 st_birthtim;
} __packed __aligned(4);

#define TS64_32(k)	((struct abi_bsd_ts64_32){ (k).tv_sec, (k).tv_nsec })

static long openbsd_put_stat32(const struct kstat *k, void __user *ubuf)
{
	struct openbsd_stat32 st;

	BUILD_BUG_ON(offsetof(struct openbsd_stat32, st_size) != 68);
	memset(&st, 0, sizeof(st));
	st.st_mode = k->mode;
	st.st_dev = openbsd_dev(k->dev);
	st.st_ino = k->ino;
	st.st_nlink = k->nlink;
	st.st_uid = from_kuid_munged(current_user_ns(), k->uid);
	st.st_gid = from_kgid_munged(current_user_ns(), k->gid);
	st.st_rdev = openbsd_dev(k->rdev);
	st.st_atim = TS64_32(k->atime);
	st.st_mtim = TS64_32(k->mtime);
	st.st_ctim = TS64_32(k->ctime);
	st.st_birthtim = st.st_ctim;
	st.st_size = k->size;
	st.st_blocks = k->blocks;
	st.st_blksize = k->blksize;
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
}

static long openbsd_put_stat(const struct kstat *k, void __user *ubuf)
{
	struct openbsd_stat st;

	/* (arm: the 64-bit layout, see abi_bsd_i386()) */
	if (abi_bsd_i386(current_pt_regs()))
		return openbsd_put_stat32(k, ubuf);

	memset(&st, 0, sizeof(st));
	st.st_mode = k->mode;
	st.st_dev = openbsd_dev(k->dev);
	st.st_ino = k->ino;
	st.st_nlink = k->nlink;
	st.st_uid = from_kuid_munged(current_user_ns(), k->uid);
	st.st_gid = from_kgid_munged(current_user_ns(), k->gid);
	st.st_rdev = openbsd_dev(k->rdev);
	st.st_atim = abi_bsd_kts(k->atime.tv_sec, k->atime.tv_nsec);
	st.st_mtim = abi_bsd_kts(k->mtime.tv_sec, k->mtime.tv_nsec);
	st.st_ctim = abi_bsd_kts(k->ctime.tv_sec, k->ctime.tv_nsec);
	st.st_birthtim = st.st_ctim;
	st.st_size = k->size;
	st.st_blocks = k->blocks;
	st.st_blksize = k->blksize;
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
}

static long openbsd_sys_fstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_fd(ctx->args[0], &k);

	return err ?: openbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

static long openbsd_sys_stat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(AT_FDCWD, (void __user *)ctx->args[0], true,
				false, &k);

	return err ?: openbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

static long openbsd_sys_lstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(AT_FDCWD, (void __user *)ctx->args[0], false,
				false, &k);

	return err ?: openbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

/* fstatat(fd, path, buf, flag): AT_SYMLINK_NOFOLLOW is 2 */
static long openbsd_sys_fstatat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(ctx->args[0], (void __user *)ctx->args[1],
				!(ctx->args[3] & 2), false, &k);

	return err ?: openbsd_put_stat(&k, (void __user *)ctx->args[2]);
}

static long openbsd_sys_getdents(struct abi_ctx *ctx)
{
	return abi_getdents(ctx->args[0], (void __user *)ctx->args[1],
			    ctx->args[2], NULL, abi_bsd_emit_dirent_openbsd);
}

static long openbsd_sys_fcntl(struct abi_ctx *ctx)
{
	if ((int)ctx->args[1] == 11) {	/* F_ISATTY */
		ctx->args[1] = 0;
		return abi_native3(ctx, __NR_ioctl, ctx->args[0], TCGETS,
				   (unsigned long)abi_gap(ctx, 64));
	}
	return bsd_sys_fcntl(ctx);
}

/* kqueue: struct kevent is 32 bytes */
static const struct bsd_kq_abi openbsd_kq = {
	.size = 32, .note_truncate = 0x80, .size32 = 24,
	.filt = { [1] = KF_READ, [2] = KF_WRITE, [4] = KF_VNODE,
		  [5] = KF_PROC, [6] = KF_SIGNAL, [7] = KF_TIMER,
		  [10] = KF_USER },
};

static long openbsd_sys_kqueue(struct abi_ctx *ctx)
{
	return bsd_kq_create(0);
}

static long openbsd_sys_kqueue1(struct abi_ctx *ctx)
{
	return bsd_kq_create(abi_flags_to_linux(abi_bsd_ops(ctx)->oflags,
						ctx->args[0]));
}

static long openbsd_sys_kevent(struct abi_ctx *ctx)
{
	return bsd_kq_kevent(ctx, &openbsd_kq);
}

static long openbsd_sys_dup3(struct abi_ctx *ctx)
{
	if (ctx->args[0] != ctx->args[1])
		bsd_kq_fdclose(ctx->args[1], ctx->args[1]);
	return abi_native3(ctx, __NR_dup3, ctx->args[0], ctx->args[1],
			   (ctx->args[2] & 0x10000) ? O_CLOEXEC : 0);
}

static long openbsd_sys_closefrom(struct abi_ctx *ctx)
{
	bsd_kq_fdclose(ctx->args[0], ~0U);
	return abi_native3(ctx, __NR_close_range, ctx->args[0], ~0U, 0);
}

/* pipe(int fds[2]) */
static long openbsd_sys_pipe(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_pipe2, ctx->args[0], 0);
}

static long openbsd_sys_mkfifo(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_mknodat, AT_FDCWD, ctx->args[0],
			   S_IFIFO | (ctx->args[1] & 07777), 0);
}

/*
 * The first free range of @len bytes at or above @addr, below the
 * task's address space limit, or 0.
 */
static unsigned long openbsd_free_above(unsigned long addr,
					unsigned long len)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long limit = TASK_SIZE, found = 0;

	mmap_read_lock(mm);
	while (addr && addr <= limit - len) {
		vma = find_vma(mm, addr);
		if (!vma || addr + len <= vma->vm_start) {
			found = addr;
			break;
		}
		addr = vma->vm_end;
	}
	mmap_read_unlock(mm);
	return found;
}

/*
 * mquery(addr, len, prot, flags, fd, off): where a mapping of @len
 * bytes could go: @addr if it is free, else the first free range above
 * it, as OpenBSD's uvm does (with MAP_FIXED only @addr).  ld.so asks
 * before it maps each library and, if the library does not fit there
 * after all, asks again with the same hint: an answer below the hint,
 * which Linux's top-down search can give, would loop for ever.  Each
 * answer is checked by mapping and unmapping a placeholder.
 */
static long openbsd_sys_mquery(struct abi_ctx *ctx)
{
	unsigned long addr = ctx->args[0] & PAGE_MASK;
	unsigned long len = PAGE_ALIGN(ctx->args[1]);
	unsigned long r;
	int tries;

	if (!len || len > TASK_SIZE)
		return -EINVAL;
	if (addr) {
		r = abi_map_anon(addr, len, PROT_NONE, MAP_FIXED_NOREPLACE);
		if (!IS_ERR_VALUE(r)) {
			vm_munmap(r, len);
			return r;
		}
		if (ctx->args[3] & MAP_FIXED)
			return -ENOMEM;
		/* (another thread may map in between: look again) */
		for (tries = 0; tries < 8; tries++) {
			unsigned long a = openbsd_free_above(addr, len);

			if (!a)
				break;
			r = abi_map_anon(a, len, PROT_NONE,
					 MAP_FIXED_NOREPLACE);
			if (!IS_ERR_VALUE(r)) {
				vm_munmap(r, len);
				return r;
			}
		}
	}
	r = abi_map_anon(addr, len, PROT_NONE, 0);
	if (IS_ERR_VALUE(r))
		return r;
	vm_munmap(r, len);
	return r;
}

/*
 * getentropy(void *buf, size_t len): at most 256 bytes, and 0 on
 * success (Linux's getrandom returns the count, which ld.so and libc
 * take for a failure).
 */
static long openbsd_sys_getentropy(struct abi_ctx *ctx)
{
	u8 buf[256];
	size_t n = ctx->args[1];

	if (n > sizeof(buf))
		return -EIO;
	get_random_bytes(buf, n);
	n = copy_to_user((void __user *)ctx->args[0], buf, n) ? -EFAULT : 0;
	memzero_explicit(buf, sizeof(buf));
	return n;
}

static long openbsd_sys_getthrid(struct abi_ctx *ctx)
{
	return task_pid_vnr(current);
}

static long openbsd_sys_set_tcb(struct abi_ctx *ctx)
{
	return abi_bsd_set_tls(ctx, ctx->args[0]);
}

#ifdef ABI_ARCH_X86_64
static long openbsd_get_tcb_post(struct abi_ctx *ctx, long ret)
{
	unsigned long v;

	if (ret)
		return ret;
	return get_user(v, (unsigned long __user *)ctx->priv[0]) ? -EFAULT : v;
}

#endif

static long openbsd_sys_get_tcb(struct abi_ctx *ctx)
{
	unsigned long base;

#ifdef ABI_ARCH_X86_64
	if (!abi_user32(ctx->regs)) {
		void __user *g = abi_gap(ctx, sizeof(long));

		ctx->priv[0] = (unsigned long)g;
		ctx->post = openbsd_get_tcb_post;
		return abi_native2(ctx, __NR_arch_prctl, ARCH_GET_FS,
				   (unsigned long)g);
	}
#endif
	abi_bsd_get_tls(ctx, &base);	/* %gs base, TPIDR_EL0 */
	return abi_user32(ctx->regs) ? (u32)base : base;
}

static long openbsd_sys_seteuid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresuid, -1, ctx->args[0], -1);
}

static long openbsd_sys_setegid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresgid, -1, ctx->args[0], -1);
}

/*
 * Threads
 */

/* __tfork(const struct __tfork *param, size_t psize): { tcb, tid, stack } */
long openbsd_sys_tfork(struct abi_ctx *ctx)
{
	struct { u64 tcb, tid, stack; } p = { };

	if (abi_user32(ctx->regs)) {	/* the same three, 4 bytes each */
		u32 w[3];

		if (ctx->args[1] < sizeof(w))
			return -EINVAL;
		if (copy_from_user(w, (void __user *)ctx->args[0], sizeof(w)))
			return -EFAULT;
		return abi_bsd_clone_thread(ctx, 0, 0, w[2], w[0], w[1], w[1],
					    true);
	}
	if (ctx->args[1] < sizeof(p))
		return -EINVAL;
	if (copy_from_user(&p, (void __user *)ctx->args[0], sizeof(p)))
		return -EFAULT;
#ifdef ABI_ARCH_MIPS
	/*
	 * libc's __tfork_thread keeps the thread's argument in t1 across
	 * the call, which OpenBSD's kernel preserves; Linux's entry code
	 * uses t0-t2 as scratch.  The argument is still in a3 here.
	 */
	ctx->sv_x[13] = ctx->sv_x[7];
#elif defined(ABI_ARCH_SPARC)
	/*
	 * The stack is its top; OpenBSD's cpu_fork() makes the thread's
	 * %sp of it as a biased pointer below a caller's frame (which
	 * Linux's clone() takes as it is).
	 */
	if (p.stack)
		p.stack -= 2047 + 176;
#endif
	/*
	 * The child returns 0 from the call on the new stack; the tid is
	 * stored for both and cleared with a futex wakeup at exit, which
	 * is what __threxit() and pthread_join() rely on.
	 */
	return abi_bsd_clone_thread(ctx, 0, 0, p.stack, p.tcb, p.tid, p.tid,
				    true);
}

/* __threxit(pid_t *notdead) */
long openbsd_sys_threxit(struct abi_ctx *ctx)
{
	if (ctx->args[0])
		put_user(0, (s32 __user *)ctx->args[0]);
	return abi_native1(ctx, __NR_exit, 0);
}

/*
 * futex(volatile uint32_t *p, int op, int val, const struct timespec *t,
 *	 volatile uint32_t *g): WAIT 1, WAKE 2, REQUEUE 3, PRIVATE 128
 */
long openbsd_sys_futex(struct abi_ctx *ctx)
{
	/*
	 * FUTEX_PRIVATE_FLAG (128) is ignored: abi_futex_wait() sleeps on
	 * the shared key, and a private wake would not find it.
	 */
	switch (ctx->args[1] & 127) {
	case 1:
		return abi_futex_wait(ctx, ctx->args[0], ctx->args[2],
				      ctx->args[3], 0, false);
	case 2:
		return abi_native3(ctx, __NR_futex, ctx->args[0],
				   FUTEX_WAKE, ctx->args[2]);
	case 3:	/* wake val, requeue up to (int)timeout onto g */
		return abi_native5(ctx, __NR_futex, ctx->args[0],
				   FUTEX_REQUEUE, ctx->args[2],
				   ctx->args[3], ctx->args[4]);
	}
	return -ENOSYS;
}

/*
 * kbind(const struct __kbind *param, size_t psize, int64_t cookie)
 *
 * ld.so's lazy binding: write into (read-only) PLT/GOT pages.
 */
struct openbsd_kbind {
	u64	kb_addr;
	u64	kb_size;
};

#define KBIND_BLOCK_MAX	2
#define KBIND_DATA_MAX	24

static long openbsd_sys_kbind(struct abi_ctx *ctx)
{
	u8 buf[KBIND_BLOCK_MAX * sizeof(struct openbsd_kbind) + KBIND_DATA_MAX];
	struct openbsd_kbind *kb = (void *)buf;
	size_t psize = ctx->args[1], s;
	int count, i;
	u8 *data;

	if (!ctx->args[0])
		return 0;
	if (abi_user32(current_pt_regs())) {
		/* 32-bit: { void *kb_addr; size_t kb_size; } blocks: widen */
		u8 in[KBIND_BLOCK_MAX * 8 + KBIND_DATA_MAX];
		u32 *k32 = (u32 *)in;

		if (psize < 8 || psize > sizeof(in))
			return -EINVAL;
		if (copy_from_user(in, (void __user *)ctx->args[0], psize))
			return -EFAULT;
		for (s = psize, count = 0; s >= 8 && count < KBIND_BLOCK_MAX; ) {
			u32 sz = k32[2 * count + 1];

			kb[count].kb_addr = k32[2 * count];
			kb[count].kb_size = sz;
			count++;
			s -= 8;
			if (sz > s)
				return -EINVAL;
			s -= sz;
		}
		/* the data follows the blocks */
		memcpy(&kb[count], in + 8 * count, psize - 8 * count);
		psize += 8 * count;
	} else {
		if (psize < sizeof(*kb) || psize > sizeof(buf))
			return -EINVAL;
		if (copy_from_user(buf, (void __user *)ctx->args[0], psize))
			return -EFAULT;
	}
	for (s = psize, count = 0; s > 0 && count < KBIND_BLOCK_MAX; count++) {
		if (s < sizeof(*kb))
			return -EINVAL;
		s -= sizeof(*kb);
		if (!kb[count].kb_addr || !kb[count].kb_size ||
		    kb[count].kb_size > KBIND_DATA_MAX || s < kb[count].kb_size)
			return -EINVAL;
		s -= kb[count].kb_size;
	}
	if (s)
		return -EINVAL;
	data = (u8 *)&kb[count];
	for (i = 0; i < count; i++) {
		if (access_process_vm(current, kb[i].kb_addr, data,
				      kb[i].kb_size,
				      FOLL_FORCE | FOLL_WRITE) != kb[i].kb_size)
			return -EFAULT;
		data += kb[i].kb_size;
	}
	return 0;
}

/*
 * Memory: mmap(addr, len, prot, flags, fd, pos)
 */
#define OPENBSD_MAP_STACK	0x4000
#define OPENBSD_MAP_NOREPLACE	0x0800	/* with MAP_FIXED: fail if in use */

static long openbsd_sys_mmap(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[3];
	int prot = ctx->args[2] & (PROT_READ | PROT_WRITE | PROT_EXEC);
	unsigned long lflags;

	lflags = (flags & BSD_MAP_SHARED) ? MAP_SHARED : MAP_PRIVATE;
	if (flags & BSD_MAP_FIXED)
		lflags |= (flags & OPENBSD_MAP_NOREPLACE) ? MAP_FIXED_NOREPLACE
							  : MAP_FIXED;
	if (flags & BSD_MAP_ANON)
		lflags |= MAP_ANONYMOUS;
	if (flags & OPENBSD_MAP_STACK)
		lflags |= MAP_ANONYMOUS;
	return abi_bsd_mmap(ctx->args[0], ctx->args[1], prot, lflags,
			    ctx->args[4], ctx->args[5], 0);
}

/* msync(addr, len, flags): MS_ASYNC 1, MS_SYNC 2, MS_INVALIDATE 4 */
static long openbsd_sys_msync(struct abi_ctx *ctx)
{
	unsigned int f = ctx->args[2], lf = 0;

	lf |= (f & 1) ? MS_ASYNC : MS_SYNC;
	if (f & 4)
		lf |= MS_INVALIDATE;
	return abi_native3(ctx, __NR_msync, ctx->args[0], ctx->args[1], lf);
}

/*
 * Time
 */
static int openbsd_clockid(unsigned int id)
{
	switch (id) {
	case 0:	return CLOCK_REALTIME;
	case 2:	return CLOCK_PROCESS_CPUTIME_ID;
	case 3:	return CLOCK_MONOTONIC;
	case 4:	return CLOCK_THREAD_CPUTIME_ID;
	case 5:	return CLOCK_MONOTONIC;		/* CLOCK_UPTIME */
	case 6:	return CLOCK_BOOTTIME;
	}
	return -1;
}

static long openbsd_sys_clock_gettime(struct abi_ctx *ctx)
{
	int id = openbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_bsd_clock(ctx, false, id, ctx->args[1]);
}

static long openbsd_sys_clock_getres(struct abi_ctx *ctx)
{
	int id = openbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_bsd_clock(ctx, true, id, ctx->args[1]);
}

static long openbsd_sys_clock_settime(struct abi_ctx *ctx)
{
	int id = openbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL : abi_bsd_clock_settime(ctx, id, ctx->args[1]);
}

/* pselect(nd, in, ou, ex, const struct timespec *ts, const sigset_t *mask) */
/*
 * struct statfs: 568 bytes; an i386 program's 64-bit fields are only
 * 4-byte aligned, so from f_blocks on it is 4 bytes lower (564).
 * Only the root is reported, as one file system.
 */
struct openbsd_statfs {
	u32	f_flags, f_bsize, f_iosize;
	u64	f_blocks, f_bfree;
	s64	f_bavail;
	u64	f_files, f_ffree;
	s64	f_favail;
	u64	f_syncwrites, f_syncreads, f_asyncwrites, f_asyncreads;
	s32	f_fsid[2];
	u32	f_namemax, f_owner;
	u64	f_ctime;
	char	f_fstypename[16];
	char	f_mntonname[90];
	char	f_mntfromname[90];
	char	f_mntfromspec[90];
	u64	mount_info[20];
};

#define OB_MNT_RDONLY	0x1
#define OB_MNT_NOSUID	0x8
#define OB_MNT_NOEXEC	0x4
#define OB_MNT_NODEV	0x10
#define OB_MNT_LOCAL	0x1000

static size_t openbsd_statfs_size(struct abi_ctx *ctx)
{
	if (IS_ENABLED(CONFIG_X86_64) && abi_user32(ctx->regs))
		return sizeof(struct openbsd_statfs) - 4;
	return sizeof(struct openbsd_statfs);
}

/* Linux's statfs in the gap (priv[0]) to OpenBSD's at args[1] */
static long openbsd_statfs_post(struct abi_ctx *ctx, long ret)
{
	struct openbsd_statfs *o;
	struct statfs ls;
	u8 *b;

	BUILD_BUG_ON(offsetof(struct openbsd_statfs, f_blocks) != 16 ||
		     offsetof(struct openbsd_statfs, f_ctime) != 112 ||
		     offsetof(struct openbsd_statfs, f_fstypename) != 120 ||
		     sizeof(struct openbsd_statfs) != 568);
	if (ret)
		return ret;
	if (copy_from_user(&ls, (void __user *)ctx->priv[0], sizeof(ls)))
		return -EFAULT;
	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return -ENOMEM;
	o->f_flags = OB_MNT_LOCAL |
		     (ls.f_flags & ST_RDONLY ? OB_MNT_RDONLY : 0) |
		     (ls.f_flags & ST_NOSUID ? OB_MNT_NOSUID : 0) |
		     (ls.f_flags & ST_NODEV ? OB_MNT_NODEV : 0) |
		     (ls.f_flags & ST_NOEXEC ? OB_MNT_NOEXEC : 0);
	o->f_bsize = ls.f_frsize ?: ls.f_bsize;
	o->f_iosize = ls.f_bsize;
	o->f_blocks = ls.f_blocks;
	o->f_bfree = ls.f_bfree;
	o->f_bavail = ls.f_bavail;
	o->f_files = ls.f_files;
	o->f_ffree = o->f_favail = ls.f_ffree;
	o->f_fsid[0] = ls.f_fsid.val[0];
	o->f_fsid[1] = ls.f_fsid.val[1];
	o->f_namemax = ls.f_namelen;
	strscpy(o->f_fstypename, "ffs", sizeof(o->f_fstypename));
	strscpy(o->f_mntonname, "/", sizeof(o->f_mntonname));
	strscpy(o->f_mntfromname, "linux", sizeof(o->f_mntfromname));
	strscpy(o->f_mntfromspec, "linux", sizeof(o->f_mntfromspec));
	b = (u8 *)o;
	if (openbsd_statfs_size(ctx) != sizeof(*o))	/* i386: close the gap */
		memmove(b + 12, b + 16, sizeof(*o) - 16);
	if (copy_to_user((void __user *)ctx->args[1], b,
			 openbsd_statfs_size(ctx)))
		ret = -EFAULT;
	kfree(o);
	return ret;
}

/* statfs(path, buf) and fstatfs(fd, buf) */
static long openbsd_sys_statfs(struct abi_ctx *ctx)
{
	void __user *g = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)g;
	return openbsd_statfs_post(ctx, abi_bsd_statfs(-1, ctx->args[0], g));
}

static long openbsd_sys_fstatfs(struct abi_ctx *ctx)
{
	void __user *g = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)g;
	return openbsd_statfs_post(ctx, abi_bsd_statfs(ctx->args[0], 0, g));
}

/* getfsstat(buf, bufsize, flags): the root, the only one reported */
static long openbsd_sys_getfsstat(struct abi_ctx *ctx)
{
	void __user *g;
	char __user *root;
	long ret;

	if (!ctx->args[0])
		return 1;
	if (ctx->args[1] < openbsd_statfs_size(ctx))
		return 0;
	root = abi_gap_str(ctx, "/");
	g = abi_gap(ctx, sizeof(struct statfs));
	if (!root)
		return -EFAULT;
	ctx->args[1] = ctx->args[0];	/* where the post routine stores */
	ctx->priv[0] = (unsigned long)g;
	ret = openbsd_statfs_post(ctx, abi_bsd_statfs(-1, (unsigned long)root, g));
	return ret ?: 1;
}

static long openbsd_sys_pselect(struct abi_ctx *ctx)
{
	u64 lmask;
	u32 mask;

	if (!ctx->args[5])
		return abi_bsd_pselect(ctx, NULL);
	if (get_user(mask, (u32 __user *)ctx->args[5]))
		return -EFAULT;
	lmask = openbsd_sigset_to_linux(mask);
	return abi_bsd_pselect(ctx, &lmask);
}

/*
 * siginfo (128 bytes): { signo, code, errno, then a union: { pid, then
 * { uid, value } for signals sent or { utime, status, stime } for
 * SIGCHLD } }.  The union is 4-byte aligned on i386, where it starts
 * at 12; elsewhere its clock_t (64 bits) and pointers put it at 16 and
 * the part after the pid at 24.
 */
static const int openbsd_si_codes[] = { 0, -2, -3, 0, 0, -1, 0 };

static int openbsd_siput(struct abi_ctx *ctx, void __user *u,
			 const struct abi_bsd_si *si)
{
	s32 w[3] = { si->sig, abi_bsd_si_code(si->code, openbsd_si_codes),
		     si->errno_ };
	bool i386 = abi_bsd_i386(ctx->regs), w32 = abi_user32(ctx->regs);
	unsigned int un = i386 ? 12 : 16, pd = i386 ? un + 4 : 24;
	u8 b[128] = { };

	memcpy(b, w, sizeof(w));
	memcpy(b + un, &si->pid, 4);
	if (si->sig == 20) {		/* SIGCHLD: after a clock_t */
		memcpy(b + pd + 8, &si->status, 4);
	} else {
		memcpy(b + pd, &si->uid, 4);
		if (w32) {
			u32 v = si->value;

			memcpy(b + pd + 4, &v, 4);
		} else {
			memcpy(b + pd + 8, &si->value, 8);
		}
	}
	return copy_to_user(u, b, sizeof(b)) ? -EFAULT : 0;
}

/* __thrsigdivert(sigset_t set, siginfo_t *info, const struct timespec *timeout) */
static long openbsd_sys_thrsigdivert(struct abi_ctx *ctx)
{
	return abi_bsd_sigtimedwait(ctx, openbsd_sigset_to_linux(ctx->args[0]),
				    ctx->args[1], ctx->args[2], openbsd_siput);
}

/* ppoll(fds, nfds, ts, const sigset_t *mask) */
static long openbsd_sys_ppoll(struct abi_ctx *ctx)
{
	u64 __user *gset = NULL;
	u32 mask;

	if (ctx->args[3]) {
		if (get_user(mask, (u32 __user *)ctx->args[3]))
			return -EFAULT;
		gset = abi_gap_sigset(ctx);
		if (abi_put_lsigset(ctx, openbsd_sigset_to_linux(mask), gset))
			return -EFAULT;
	}
	return abi_bsd_ppoll(ctx, gset);
}

/*
 * sysctl
 */
static int openbsd_sysctl_value(const int *mib, unsigned int len, void *buf,
				size_t want)
{
	u64 mem = totalram_pages() << PAGE_SHIFT;

	if (len != 2)
		return -ENOENT;
	switch (mib[0] << 16 | mib[1]) {
	case 1 << 16 | 1:	return abi_sysctl_str(buf, "OpenBSD");
	case 1 << 16 | 2:	return abi_sysctl_str(buf, OPENBSD_OSRELEASE);
	case 1 << 16 | 3:	return abi_sysctl_int(buf, OPENBSD_OSREV);
	case 1 << 16 | 4:
		return scnprintf(buf, ABI_SYSCTL_BUFSZ, "OpenBSD " OPENBSD_OSRELEASE
				 " (abiemu on Linux %s)\n",
				 utsname()->release) + 1;
	case 1 << 16 | 27:	return abi_sysctl_str(buf, "ABIEMU#0");
	case 1 << 16 | 7:	return abi_sysctl_int(buf, rlimit(RLIMIT_NOFILE));
	case 1 << 16 | 8:	return abi_sysctl_int(buf, 512 * 1024);
	case 1 << 16 | 10:	return abi_sysctl_str(buf, utsname()->nodename);
	case 1 << 16 | 18:	return abi_sysctl_int(buf, NGROUPS_MAX);
	case 1 << 16 | 22:	return abi_sysctl_str(buf, utsname()->domainname);
	case 6 << 16 | 1:	/* hw.machine: the platform on mips */
		return abi_sysctl_str(buf, IS_ENABLED(CONFIG_PPC64) ?
				      (abi_user32(current_pt_regs()) ?
				       "macppc" : "powerpc64") :
				      !IS_ENABLED(CONFIG_MIPS) ?
				      abi_bsd_machine("armv7") :
				      IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) ?
				      "octeon" : "loongson");
	case 6 << 16 | 2:	return abi_sysctl_str(buf, "Linux abiemu virtual CPU");
	case 6 << 16 | 3:
	case 6 << 16 | 25:	return abi_sysctl_int(buf, num_online_cpus());
	case 6 << 16 | 4:	return abi_sysctl_int(buf, IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) ? 4321 : 1234);
	case 6 << 16 | 5:
	case 6 << 16 | 6:	return abi_sysctl_int(buf, min_t(u64, INT_MAX, mem));
	case 6 << 16 | 19:
	case 6 << 16 | 20:	return abi_sysctl_quad(buf, mem);
	case 6 << 16 | 7:	return abi_sysctl_int(buf, PAGE_SIZE);
	case 8 << 16 | 1:	return abi_sysctl_str(buf, "/usr/bin:/bin:/usr/sbin:/sbin");
	}
	return -ENOENT;
}

static long openbsd_sys_sysctl(struct abi_ctx *ctx)
{
	return abi_bsd_sysctl(ctx, openbsd_sysctl_value);
}

#define S(nr)	[OPENBSD_SYS_##nr]

const struct abi_sysent openbsd_sysent[] = {
	/* processes */
	S(exit)		= ABI_EMUL("exit", 1, bsd_sys_exit),
	S(fork)		= ABI_EMUL("fork", 0, bsd_sys_fork),
	S(vfork)	= ABI_EMUL("vfork", 0, bsd_sys_vfork),
	S(execve)	= ABI_PASS("execve", 3, __NR_execve),
	S(wait4)	= ABI_EMUL("wait4", 4, bsd_sys_wait4),
	S(getpid)	= ABI_PASS("getpid", 0, __NR_getpid),
	S(getppid)	= ABI_PASS("getppid", 0, __NR_getppid),
	S(getthrid)	= ABI_EMUL("getthrid", 0, openbsd_sys_getthrid),
	S(getpgrp)	= ABI_PASS("getpgrp", 0, __NR_getpgrp),
	S(getpgid)	= ABI_PASS("getpgid", 1, __NR_getpgid),
	S(setpgid)	= ABI_PASS("setpgid", 2, __NR_setpgid),
	S(setsid)	= ABI_PASS("setsid", 0, __NR_setsid),
	S(getsid)	= ABI_PASS("getsid", 1, __NR_getsid),
	S(getuid)	= ABI_PASS("getuid", 0, __NR_getuid),
	S(geteuid)	= ABI_PASS("geteuid", 0, __NR_geteuid),
	S(getgid)	= ABI_PASS("getgid", 0, __NR_getgid),
	S(getegid)	= ABI_PASS("getegid", 0, __NR_getegid),
	S(setuid)	= ABI_PASS("setuid", 1, __NR_setuid),
	S(setgid)	= ABI_PASS("setgid", 1, __NR_setgid),
	S(seteuid)	= ABI_EMUL("seteuid", 1, openbsd_sys_seteuid),
	S(setegid)	= ABI_EMUL("setegid", 1, openbsd_sys_setegid),
	S(setreuid)	= ABI_PASS("setreuid", 2, __NR_setreuid),
	S(setregid)	= ABI_PASS("setregid", 2, __NR_setregid),
	S(setresuid)	= ABI_PASS("setresuid", 3, __NR_setresuid),
	S(setresgid)	= ABI_PASS("setresgid", 3, __NR_setresgid),
	S(getresuid)	= ABI_PASS("getresuid", 3, __NR_getresuid),
	S(getresgid)	= ABI_PASS("getresgid", 3, __NR_getresgid),
	S(getgroups)	= ABI_PASS("getgroups", 2, __NR_getgroups),
	S(setgroups)	= ABI_PASS("setgroups", 2, __NR_setgroups),
	S(getlogin_r)	= ABI_EMUL("getlogin_r", 2, bsd_sys_getlogin),
	S(issetugid)	= ABI_EMUL("issetugid", 0, bsd_sys_zero),
	S(umask)	= ABI_PASS("umask", 1, __NR_umask),
	S(getrlimit)	= ABI_EMUL("getrlimit", 2, bsd_sys_getrlimit),
	S(setrlimit)	= ABI_EMUL("setrlimit", 2, bsd_sys_setrlimit),
	S(getrusage)	= ABI_EMUL("getrusage", 2, bsd_sys_getrusage),
	S(getpriority)	= ABI_PASS("getpriority", 2, __NR_getpriority),
	S(setpriority)	= ABI_PASS("setpriority", 3, __NR_setpriority),
	S(sched_yield)	= ABI_PASS("sched_yield", 0, __NR_sched_yield),
	S(sysctl)	= ABI_EMUL("sysctl", 6, openbsd_sys_sysctl),
	S(__set_tcb)	= ABI_EMUL("__set_tcb", 1, openbsd_sys_set_tcb),
	S(__get_tcb)	= ABI_EMUL("__get_tcb", 0, openbsd_sys_get_tcb),
	S(getentropy)	= ABI_EMUL("getentropy", 2, openbsd_sys_getentropy),
	S(kbind)	= ABI_EMUL("kbind", 3, openbsd_sys_kbind),
	S(__tfork)	= ABI_EMUL("__tfork", 2, openbsd_sys_tfork),
	S(__threxit)	= ABI_EMUL("__threxit", 1, openbsd_sys_threxit),
	S(futex)	= ABI_EMUL("futex", 5, openbsd_sys_futex),
	/* security features with nothing to enforce here */
	S(pledge)	= ABI_EMUL("pledge", 2, bsd_sys_zero),
	S(unveil)	= ABI_EMUL("unveil", 2, bsd_sys_zero),
	S(pinsyscalls)	= ABI_EMUL("pinsyscalls", 2, bsd_sys_zero),
	S(mimmutable)	= ABI_EMUL("mimmutable", 2, bsd_sys_zero),
	S(utrace)	= ABI_EMUL("utrace", 3, bsd_sys_zero),
	S(setthrname)	= ABI_EMUL("setthrname", 2, bsd_sys_zero),
	S(sendsyslog)	= ABI_EMUL("sendsyslog", 3, bsd_sys_zero),

	/* signals */
	S(kill)		= ABI_EMUL("kill", 2, bsd_sys_kill),
	S(thrkill)	= ABI_EMUL("thrkill", 3, openbsd_sys_thrkill),
	S(sigaction)	= ABI_EMUL("sigaction", 3, openbsd_sys_sigaction),
	S(sigprocmask)	= ABI_EMUL("sigprocmask", 2, openbsd_sys_sigprocmask),
	S(sigsuspend)	= ABI_EMUL("sigsuspend", 1, openbsd_sys_sigsuspend),
	S(sigpending)	= ABI_EMUL("sigpending", 0, openbsd_sys_sigpending),
	S(sigaltstack)	= ABI_EMUL("sigaltstack", 2, bsd_sys_sigaltstack),
	S(sigreturn)	= ABI_EMUL("sigreturn", 1, openbsd_sys_sigreturn),

	/* sockets */
	S(socket)	= ABI_EMUL("socket", 3, bsd_sys_socket),
	S(accept4)	= ABI_EMUL("accept4", 4, bsd_sys_accept4),
	BSD_SOCKET_SYSENT(OPENBSD_SYS_),

	/* files */
	S(read)		= ABI_PASS("read", 3, __NR_read),
	S(write)	= ABI_PASS("write", 3, __NR_write),
	S(readv)	= ABI_PASS("readv", 3, __NR_readv),
	S(writev)	= ABI_PASS("writev", 3, __NR_writev),
	S(pread)	= ABI_PASS("pread", 4, __NR_pread64),
	S(pwrite)	= ABI_PASS("pwrite", 4, __NR_pwrite64),
	S(open)		= ABI_EMUL("open", 3, bsd_sys_open),
	S(obreak)	= ABI_EMUL("break", 1, bsd_sys_obreak),
	/* 7.9: libc's opens of files pledge allows anyway */
	S(__pledge_open) = ABI_EMUL("__pledge_open", 3, bsd_sys_open),
	S(openat)	= ABI_EMUL("openat", 4, bsd_sys_openat),
	S(close)	= ABI_EMUL("close", 1, bsd_sys_close),
	S(kqueue)	= ABI_EMUL("kqueue", 0, openbsd_sys_kqueue),
	S(kqueue1)	= ABI_EMUL("kqueue1", 1, openbsd_sys_kqueue1),
	S(kevent)	= ABI_EMUL("kevent", 6, openbsd_sys_kevent),
	S(closefrom)	= ABI_EMUL("closefrom", 1, openbsd_sys_closefrom),
	S(dup)		= ABI_PASS("dup", 1, __NR_dup),
	S(dup2)		= ABI_EMUL("dup2", 2, bsd_sys_dup2),
	S(dup3)		= ABI_EMUL("dup3", 3, openbsd_sys_dup3),
	S(pipe)		= ABI_EMUL("pipe", 1, openbsd_sys_pipe),
	S(pipe2)	= ABI_EMUL("pipe2", 2, bsd_sys_pipe2),
	S(fcntl)	= ABI_EMUL("fcntl", 3, openbsd_sys_fcntl),
	S(ioctl)	= ABI_EMUL("ioctl", 3, bsd_sys_ioctl),
	S(lseek)	= ABI_EMUL("lseek", 3, bsd_sys_lseek),
	S(truncate)	= ABI_PASS("truncate", 2, __NR_truncate),
	S(ftruncate)	= ABI_PASS("ftruncate", 2, __NR_ftruncate),
	S(fsync)	= ABI_PASS("fsync", 1, __NR_fsync),
	S(sync)		= ABI_PASS("sync", 0, __NR_sync),
	S(flock)	= ABI_PASS("flock", 2, __NR_flock),
	S(fstat)	= ABI_EMUL("fstat", 2, openbsd_sys_fstat),
	S(stat)		= ABI_EMUL("stat", 2, openbsd_sys_stat),
	S(lstat)	= ABI_EMUL("lstat", 2, openbsd_sys_lstat),
	S(fstatat)	= ABI_EMUL("fstatat", 4, openbsd_sys_fstatat),
	S(getdents)	= ABI_EMUL("getdents", 3, openbsd_sys_getdents),
	S(access)	= ABI_EMUL("access", 2, bsd_sys_access),
	S(faccessat)	= ABI_EMUL("faccessat", 4, bsd_sys_faccessat),
	S(readlink)	= ABI_PASS("readlink", 3, __NR_readlink),
	S(readlinkat)	= ABI_PASS("readlinkat", 4, __NR_readlinkat),
	S(chdir)	= ABI_PASS("chdir", 1, __NR_chdir),
	S(fchdir)	= ABI_PASS("fchdir", 1, __NR_fchdir),
	S(chroot)	= ABI_PASS("chroot", 1, __NR_chroot),
	S(__getcwd)	= ABI_EMUL("__getcwd", 2, bsd_sys_getcwd),
	S(unlink)	= ABI_PASS("unlink", 1, __NR_unlink),
	S(unlinkat)	= ABI_EMUL("unlinkat", 3, bsd_sys_unlinkat),
	S(rmdir)	= ABI_PASS("rmdir", 1, __NR_rmdir),
	S(mkdir)	= ABI_PASS("mkdir", 2, __NR_mkdir),
	S(mkdirat)	= ABI_PASS("mkdirat", 3, __NR_mkdirat),
	S(mkfifo)	= ABI_EMUL("mkfifo", 2, openbsd_sys_mkfifo),
	S(rename)	= ABI_PASS("rename", 2, __NR_rename),
	S(renameat)	= ABI_PASS("renameat", 4, __NR_renameat),
	S(link)		= ABI_PASS("link", 2, __NR_link),
	S(linkat)	= ABI_EMUL("linkat", 5, bsd_sys_linkat),
	S(symlink)	= ABI_PASS("symlink", 2, __NR_symlink),
	S(symlinkat)	= ABI_PASS("symlinkat", 3, __NR_symlinkat),
	S(chmod)	= ABI_PASS("chmod", 2, __NR_chmod),
	S(fchmod)	= ABI_PASS("fchmod", 2, __NR_fchmod),
	S(fchmodat)	= ABI_EMUL("fchmodat", 4, bsd_sys_fchmodat),
	S(chown)	= ABI_PASS("chown", 3, __NR_chown),
	S(lchown)	= ABI_PASS("lchown", 3, __NR_lchown),
	S(fchown)	= ABI_PASS("fchown", 3, __NR_fchown),
	S(fchownat)	= ABI_EMUL("fchownat", 5, bsd_sys_fchownat),
	S(futimens)	= ABI_EMUL("futimens", 2, bsd_sys_futimens),
	S(utimensat)	= ABI_EMUL("utimensat", 4, bsd_sys_utimensat),
	S(utimes)	= ABI_EMUL("utimes", 2, bsd_sys_utimes),
	/* System V IPC */
	S(semget)	= ABI_EMUL("semget", 3, bsd_sys_semget),
	S(semop)	= ABI_EMUL("semop", 3, bsd_sys_semop),
	S(msgget)	= ABI_EMUL("msgget", 2, bsd_sys_msgget),
	S(msgsnd)	= ABI_EMUL("msgsnd", 4, bsd_sys_msgsnd),
	S(msgrcv)	= ABI_EMUL("msgrcv", 5, bsd_sys_msgrcv),
	S(shmat)	= ABI_EMUL("shmat", 3, bsd_sys_shmat),
	S(shmdt)	= ABI_EMUL("shmdt", 1, bsd_sys_shmdt),
	S(shmget)	= ABI_EMUL("shmget", 3, bsd_sys_shmget),
	S(__semctl)	= ABI_EMUL("__semctl", 4, bsd_sys_semctl),
	S(msgctl)	= ABI_EMUL("msgctl", 3, bsd_sys_msgctl),
	S(shmctl)	= ABI_EMUL("shmctl", 3, bsd_sys_shmctl),
	S(getfsstat)	= ABI_EMUL("getfsstat", 3, openbsd_sys_getfsstat),
	S(statfs)	= ABI_EMUL("statfs", 2, openbsd_sys_statfs),
	S(fstatfs)	= ABI_EMUL("fstatfs", 2, openbsd_sys_fstatfs),
	S(futimes)	= ABI_EMUL("futimes", 2, bsd_sys_futimes),
	S(chflags)	= ABI_EMUL("chflags", 2, bsd_sys_zero),
	S(fchflags)	= ABI_EMUL("fchflags", 2, bsd_sys_zero),

	/* memory */
	S(mmap)		= ABI_EMUL("mmap", 6, openbsd_sys_mmap),
	S(mquery)	= ABI_EMUL("mquery", 6, openbsd_sys_mquery),
	S(munmap)	= ABI_EMUL("munmap", 2, abi_bsd_sys_munmap),
	S(mprotect)	= ABI_EMUL("mprotect", 3, bsd_sys_mprotect),
	S(madvise)	= ABI_EMUL("madvise", 3, bsd_sys_madvise),
	S(msync)	= ABI_EMUL("msync", 3, openbsd_sys_msync),
	S(minherit)	= ABI_EMUL("minherit", 3, bsd_sys_zero),
	S(mlock)	= ABI_PASS("mlock", 2, __NR_mlock),
	S(munlock)	= ABI_PASS("munlock", 2, __NR_munlock),

	/* time and polling */
	S(gettimeofday)	= ABI_EMUL("gettimeofday", 2, bsd_sys_gettimeofday),
	S(clock_gettime) = ABI_EMUL("clock_gettime", 2, openbsd_sys_clock_gettime),
	S(clock_getres)	= ABI_EMUL("clock_getres", 2, openbsd_sys_clock_getres),
	S(nanosleep)	= ABI_EMUL("nanosleep", 2, bsd_sys_nanosleep),
	S(getitimer)	= ABI_EMUL("getitimer", 2, bsd_sys_getitimer),
	S(setitimer)	= ABI_EMUL("setitimer", 3, bsd_sys_setitimer),
	S(select)	= ABI_EMUL("select", 5, bsd_sys_select),
	S(pselect)	= ABI_EMUL("pselect", 6, openbsd_sys_pselect),
	S(clock_settime) = ABI_EMUL("clock_settime", 2, openbsd_sys_clock_settime),
	S(settimeofday)	= ABI_EMUL("settimeofday", 2, bsd_sys_settimeofday),
	S(__thrsigdivert) = ABI_EMUL("__thrsigdivert", 3, openbsd_sys_thrsigdivert),
	S(poll)		= ABI_PASS("poll", 3, __NR_poll),
	S(ppoll)	= ABI_EMUL("ppoll", 4, openbsd_sys_ppoll),
};

const unsigned int openbsd_nsysent = ARRAY_SIZE(openbsd_sysent);
