// SPDX-License-Identifier: GPL-2.0
/*
 * abi_netbsd - system call table and NetBSD specific calls
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/stat.h>
#include <linux/mman.h>
#include <linux/cred.h>
#include <linux/kdev_t.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/time.h>
#include <linux/statfs.h>
#include <linux/slab.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/prctl.h>
#endif

#include "netbsd.h"

/* NetBSD makedev() */
static u64 netbsd_dev(dev_t d)
{
	u32 ma = MAJOR(d), mi = MINOR(d);

	return ((ma << 8) & 0x000fff00) | ((mi << 12) & 0xfff00000) |
	       (mi & 0xff);
}

struct netbsd_stat {
	u64	st_dev;
	u32	st_mode;
	u64	st_ino;
	u32	st_nlink;
	u32	st_uid;
	u32	st_gid;
	u64	st_rdev;
	struct __kernel_timespec st_atim, st_mtim, st_ctim, st_birthtim;
	s64	st_size;
	s64	st_blocks;
	u32	st_blksize;
	u32	st_flags;
	u32	st_gen;
	u32	st_spare[2];
};

/* i386: the same members, 4-byte aligned, 12-byte timespecs */
struct netbsd_stat32 {
	u64	st_dev;
	u32	st_mode;
	u64	st_ino;
	u32	st_nlink;
	u32	st_uid;
	u32	st_gid;
	u64	st_rdev;
	struct abi_bsd_ts64_32 st_atim, st_mtim, st_ctim, st_birthtim;
	s64	st_size;
	s64	st_blocks;
	u32	st_blksize;
	u32	st_flags;
	u32	st_gen;
	u32	st_spare[2];
} __packed __aligned(4);

#define TS64_32(k)	((struct abi_bsd_ts64_32){ (k).tv_sec, (k).tv_nsec })

static long netbsd_put_stat32(const struct kstat *k, void __user *ubuf)
{
	struct netbsd_stat32 st;

	BUILD_BUG_ON(offsetof(struct netbsd_stat32, st_size) != 88);
	memset(&st, 0, sizeof(st));
	st.st_dev = netbsd_dev(k->dev);
	st.st_mode = k->mode;
	st.st_ino = k->ino;
	st.st_nlink = k->nlink;
	st.st_uid = from_kuid_munged(current_user_ns(), k->uid);
	st.st_gid = from_kgid_munged(current_user_ns(), k->gid);
	st.st_rdev = netbsd_dev(k->rdev);
	st.st_atim = TS64_32(k->atime);
	st.st_mtim = TS64_32(k->mtime);
	st.st_ctim = TS64_32(k->ctime);
	st.st_birthtim = (k->result_mask & STATX_BTIME) ? TS64_32(k->btime) :
							   st.st_ctim;
	st.st_size = k->size;
	st.st_blocks = k->blocks;
	st.st_blksize = k->blksize;
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
}

static long netbsd_put_stat(const struct kstat *k, void __user *ubuf)
{
	struct netbsd_stat st;

	/* (arm: the 64-bit layout, see abi_bsd_i386()) */
	if (abi_bsd_i386(current_pt_regs()))
		return netbsd_put_stat32(k, ubuf);

	memset(&st, 0, sizeof(st));
	st.st_dev = netbsd_dev(k->dev);
	st.st_mode = k->mode;
	st.st_ino = k->ino;
	st.st_nlink = k->nlink;
	st.st_uid = from_kuid_munged(current_user_ns(), k->uid);
	st.st_gid = from_kgid_munged(current_user_ns(), k->gid);
	st.st_rdev = netbsd_dev(k->rdev);
	st.st_atim = abi_bsd_kts(k->atime.tv_sec, k->atime.tv_nsec);
	st.st_mtim = abi_bsd_kts(k->mtime.tv_sec, k->mtime.tv_nsec);
	st.st_ctim = abi_bsd_kts(k->ctime.tv_sec, k->ctime.tv_nsec);
	st.st_birthtim = (k->result_mask & STATX_BTIME) ?
		abi_bsd_kts(k->btime.tv_sec, k->btime.tv_nsec) :
		st.st_ctim;
	st.st_size = k->size;
	st.st_blocks = k->blocks;
	st.st_blksize = k->blksize;
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
}

static long netbsd_sys_fstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_fd(ctx->args[0], &k);

	return err ?: netbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

static long netbsd_sys_stat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(AT_FDCWD, (void __user *)ctx->args[0], true,
				false, &k);

	return err ?: netbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

static long netbsd_sys_lstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(AT_FDCWD, (void __user *)ctx->args[0], false,
				false, &k);

	return err ?: netbsd_put_stat(&k, (void __user *)ctx->args[1]);
}

/* fstatat(int fd, const char *path, struct stat *buf, int flag) */
static long netbsd_sys_fstatat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_path(ctx->args[0], (void __user *)ctx->args[1],
				!(ctx->args[3] & 0x200), false, &k);

	return err ?: netbsd_put_stat(&k, (void __user *)ctx->args[2]);
}

/* __getdents30(int fd, char *buf, size_t count) */
static long netbsd_sys_getdents(struct abi_ctx *ctx)
{
	return abi_getdents(ctx->args[0], (void __user *)ctx->args[1],
			    ctx->args[2], NULL, abi_bsd_emit_dirent_netbsd);
}

struct netbsd_statvfs {
	u64	f_flag, f_bsize, f_frsize, f_iosize;
	u64	f_blocks, f_bfree, f_bavail, f_bresvd;
	u64	f_files, f_ffree, f_favail, f_fresvd;
	u64	f_syncreads, f_syncwrites, f_asyncreads, f_asyncwrites;
	s32	f_fsidx[2];
	u64	f_fsid;
	u64	f_namemax;
	u32	f_owner;
	u64	f_spare[4];
	char	f_fstypename[32];
	char	f_mntonname[1024];
	char	f_mntfromname[1024];
	char	f_mntfromlabel[1024];
};

/*
 * 32-bit: the unsigned longs are 4 bytes; the u64s 4-byte aligned on
 * i386 (packed), 8-byte aligned on arm, where 4 bytes of padding come
 * before f_spare.
 */
#ifdef CONFIG_X86_64
#define NETBSD_STATVFS32_ATTR	__packed
#else
#define NETBSD_STATVFS32_ATTR
#endif
struct netbsd_statvfs32 {
	u32	f_flag, f_bsize, f_frsize, f_iosize;
	u64	f_cnt[12];		/* f_blocks .. f_asyncwrites */
	s32	f_fsidx[2];
	u32	f_fsid;
	u32	f_namemax;
	u32	f_owner;
	u64	f_spare[4];
	char	f_names[32 + 3 * 1024];
} NETBSD_STATVFS32_ATTR;

static int netbsd_put_statvfs(const struct netbsd_statvfs *v, void __user *u)
{
	struct netbsd_statvfs32 *w;
	int ret;

	if (!abi_user32(current_pt_regs()))
		return copy_to_user(u, v, sizeof(*v)) ? -EFAULT : 0;
	BUILD_BUG_ON(sizeof(struct netbsd_statvfs32) !=
		     (IS_ENABLED(CONFIG_X86_64) ? 164 : 168) + 32 + 3 * 1024);
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;
	w->f_flag = v->f_flag;
	w->f_bsize = v->f_bsize;
	w->f_frsize = v->f_frsize;
	w->f_iosize = v->f_iosize;
	memcpy(w->f_cnt, &v->f_blocks, sizeof(w->f_cnt));
	memcpy(w->f_fsidx, v->f_fsidx, sizeof(w->f_fsidx));
	w->f_fsid = v->f_fsid;
	w->f_namemax = v->f_namemax;
	w->f_owner = v->f_owner;
	memcpy(w->f_names, v->f_fstypename, sizeof(w->f_names));
	ret = copy_to_user(u, w, sizeof(*w)) ? -EFAULT : 0;
	kfree(w);
	return ret;
}

static long netbsd_statvfs_post(struct abi_ctx *ctx, long ret)
{
	struct netbsd_statvfs *v;
	struct statfs ls;

	if (ret)
		return ret;
	if (copy_from_user(&ls, (void __user *)ctx->priv[0], sizeof(ls)))
		return -EFAULT;
	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v)
		return -ENOMEM;
	v->f_flag = (ls.f_flags & ST_RDONLY ? 1 : 0) |
		    (ls.f_flags & ST_NOSUID ? 8 : 0);
	v->f_bsize = ls.f_bsize;
	v->f_frsize = ls.f_frsize ?: ls.f_bsize;
	v->f_iosize = ls.f_bsize;
	v->f_blocks = ls.f_blocks;
	v->f_bfree = ls.f_bfree;
	v->f_bavail = ls.f_bavail;
	v->f_bresvd = ls.f_bfree - ls.f_bavail;
	v->f_files = ls.f_files;
	v->f_ffree = v->f_favail = ls.f_ffree;
	v->f_fsidx[0] = ls.f_fsid.val[0];
	v->f_fsidx[1] = ls.f_fsid.val[1];
	v->f_fsid = (u32)ls.f_fsid.val[0];
	v->f_namemax = ls.f_namelen;
	strscpy(v->f_fstypename, "ffs", sizeof(v->f_fstypename));
	strscpy(v->f_mntonname, "/", sizeof(v->f_mntonname));
	strscpy(v->f_mntfromname, "linux", sizeof(v->f_mntfromname));
	if (netbsd_put_statvfs(v, (void __user *)ctx->args[1]))
		ret = -EFAULT;
	kfree(v);
	return ret;
}

/* __getvfsstat90(buf, bufsize, flags): we only report the root */
static long netbsd_getvfsstat_post(struct abi_ctx *ctx, long ret)
{
	ret = netbsd_statvfs_post(ctx, ret);
	return ret ?: 1;
}

static long netbsd_sys_getvfsstat(struct abi_ctx *ctx)
{
	void __user *g;
	char __user *root;

	if (!ctx->args[0])
		return 1;
	if (ctx->args[1] < (abi_user32(ctx->regs) ? sizeof(struct netbsd_statvfs32) :
			     sizeof(struct netbsd_statvfs)))
		return 0;
	root = abi_gap_str(ctx, "/");
	g = abi_gap(ctx, sizeof(struct statfs));
	if (!root)
		return -EFAULT;
	ctx->args[1] = ctx->args[0];	/* where the post routine stores */
	ctx->priv[0] = (unsigned long)g;
	return netbsd_getvfsstat_post(ctx, abi_bsd_statfs(-1,
					(unsigned long)root, g));
}

/* __statvfs190(path, buf, flags) and __fstatvfs190(fd, buf, flags) */
static long netbsd_sys_statvfs(struct abi_ctx *ctx)
{
	void __user *g = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)g;
	return netbsd_statvfs_post(ctx, abi_bsd_statfs(-1, ctx->args[0], g));
}

static long netbsd_sys_fstatvfs(struct abi_ctx *ctx)
{
	void __user *g = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)g;
	return netbsd_statvfs_post(ctx, abi_bsd_statfs(ctx->args[0], 0, g));
}

/* The calls with a padding argument in front of a 64 bit offset */
static long netbsd_sys_lseek(struct abi_ctx *ctx)	/* fd, PAD, off, whence */
{
	return abi_bsd_lseek(ctx, ctx->args[0], ctx->args[2], ctx->args[3]);
}

static long netbsd_sys_pread(struct abi_ctx *ctx)	/* fd, buf, n, PAD, off */
{
	return abi_native4(ctx, __NR_pread64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[4]);
}

static long netbsd_sys_pwrite(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_pwrite64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[4]);
}

static long netbsd_sys_truncate(struct abi_ctx *ctx)	/* path, PAD, len */
{
	return abi_native2(ctx, __NR_truncate, ctx->args[0], ctx->args[2]);
}

static long netbsd_sys_ftruncate(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_ftruncate, ctx->args[0], ctx->args[2]);
}

/* kqueue: struct kevent is 72 bytes (40 before NetBSD 10) */
static const struct bsd_kq_abi netbsd_kq = {
	.size = 72, .wide = 1, .size32 = 60,
	.filt = { [1] = KF_READ, [2] = KF_WRITE, [4] = KF_VNODE,
		  [5] = KF_PROC, [6] = KF_SIGNAL, [7] = KF_TIMER,
		  [9] = KF_USER },
};
static const struct bsd_kq_abi netbsd50_kq = {
	.size = 40, .wide = 1, .size32 = 28,
	.filt = { [1] = KF_READ, [2] = KF_WRITE, [4] = KF_VNODE,
		  [5] = KF_PROC, [6] = KF_SIGNAL, [7] = KF_TIMER,
		  [9] = KF_USER },
};

static long netbsd_sys_kqueue(struct abi_ctx *ctx)
{
	return bsd_kq_create(0);
}

static long netbsd_sys_kqueue1(struct abi_ctx *ctx)
{
	return bsd_kq_create(abi_flags_to_linux(abi_bsd_ops(ctx)->oflags,
						ctx->args[0]));
}

static long netbsd_sys_kevent(struct abi_ctx *ctx)
{
	return bsd_kq_kevent(ctx, &netbsd_kq);
}

static long netbsd_sys_kevent50(struct abi_ctx *ctx)
{
	return bsd_kq_kevent(ctx, &netbsd50_kq);
}

static long netbsd_sys_fcntl(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[1]) {
	case 10:	/* F_CLOSEM */
		bsd_kq_fdclose(ctx->args[0], ~0U);
		return abi_native3(ctx, __NR_close_range, ctx->args[0], ~0U, 0);
	case 13:	/* F_GETNOSIGPIPE */
		return bsd_nosigpipe(ctx->args[0]);
	case 14:	/* F_SETNOSIGPIPE: sockets; for others, accepted */
		bsd_nosigpipe_set(ctx->args[0], ctx->args[2] != 0);
		return 0;
	}
	return bsd_sys_fcntl(ctx);
}

/* __dup3100(int from, int to, int flags) */
static long netbsd_sys_dup3(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_dup3, ctx->args[0], ctx->args[1],
			   (ctx->args[2] & 0x400000) ? O_CLOEXEC : 0);
}

static long netbsd_sys_mkfifo(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_mknodat, AT_FDCWD, ctx->args[0],
			   S_IFIFO | (ctx->args[1] & 07777), 0);
}

static long netbsd_sys_pathconf(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[1]) {
	case 1:		return 32767;		/* _PC_LINK_MAX */
	case 2:
	case 3:		return 255;
	case 4:		return NAME_MAX;
	case 5:		return 1024;
	case 6:		return PIPE_BUF;
	case 7:
	case 8:		return 1;
	case 9:		return 0xff;
	}
	return -EINVAL;
}

/*
 * Memory
 */
#define NETBSD_MAP_STACK	0x2000
#define NETBSD_MAP_ALIGN_SHIFT	24

#ifdef ABI_ARCH_SPARC
/*
 * sparc64: NetBSD's ld.elf_so writes each PLT entry for the distance
 * and address of its target (sparc_write_branch()), and its sequence
 * for targets within 2GB above 4GB has the call's displacement wrong:
 * NetBSD's own address space never needs it.  So code goes below 4GB
 * here, as there, rather than at Linux's 0xfffff801...: ld.elf_so
 * (main.c) and the objects it maps, whose first mapping is executable.
 */
#define NETBSD_LOW_START	0x10000000UL
#define NETBSD_LOW_END		0x100000000UL

/* a free range of len bytes below 4GB, or 0 */
unsigned long netbsd_low_area(unsigned long len, unsigned long align)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	unsigned long a = NETBSD_LOW_START;

	len = PAGE_ALIGN(len);
	if (align < PAGE_SIZE)
		align = PAGE_SIZE;
	mmap_read_lock(mm);
	for (;;) {
		a = ALIGN(a, align);
		if (a + len > NETBSD_LOW_END || a + len < a) {
			a = 0;
			break;
		}
		vma = find_vma(mm, a);
		if (!vma || a + len <= vma->vm_start)
			break;
		a = vma->vm_end;
	}
	mmap_read_unlock(mm);
	return a;
}
#endif

/* mmap(addr, len, prot, flags, fd, PAD, pos): pos is on the stack */
static long netbsd_sys_mmap(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[3];
	unsigned int shift = flags >> NETBSD_MAP_ALIGN_SHIFT;
	int prot = ctx->args[2] & (PROT_READ | PROT_WRITE | PROT_EXEC);
	unsigned long lflags = 0, align = 0;
	loff_t pos = 0;

	lflags |= (flags & BSD_MAP_SHARED) ? MAP_SHARED : MAP_PRIVATE;
	if (flags & BSD_MAP_FIXED)
		lflags |= MAP_FIXED;
	if (flags & (BSD_MAP_ANON | NETBSD_MAP_STACK))
		lflags |= MAP_ANONYMOUS;
	else
		pos = abi_bsd_stackarg(ctx, 6);	/* only read when needed */
	if (shift >= PAGE_SHIFT && shift < 40)
		align = 1UL << shift;
#ifdef ABI_ARCH_SPARC
	if (!ctx->args[0] && !(lflags & (MAP_FIXED | MAP_ANONYMOUS)) &&
	    (prot & PROT_EXEC) && !offset_in_page(pos) && !abi_user32(ctx->regs)) {
		unsigned long a = netbsd_low_area(ctx->args[1], align);
		long ret;

		if (a) {
			ret = abi_bsd_mmap(a, ctx->args[1], prot,
					   lflags | MAP_FIXED_NOREPLACE,
					   ctx->args[4], pos, 0);
			if (ret != -EEXIST)
				return ret;
		}
	}
#endif
	return abi_bsd_mmap(ctx->args[0], ctx->args[1], prot, lflags,
			    ctx->args[4], pos, align);
}

/* __msync13(addr, len, flags): MS_ASYNC 1, MS_INVALIDATE 2, MS_SYNC 4 */
static long netbsd_sys_msync(struct abi_ctx *ctx)
{
	unsigned int f = ctx->args[2], lf = 0;

	if (f & 1)
		lf |= MS_ASYNC;
	if (f & 2)
		lf |= MS_INVALIDATE;
	if (f & 4 || !(f & 1))
		lf |= MS_SYNC;
	return abi_native3(ctx, __NR_msync, ctx->args[0], ctx->args[1], lf);
}

/*
 * Processes, LWPs and identity
 */
static long netbsd_sys_getpid(struct abi_ctx *ctx)
{
	pid_t ppid;

	rcu_read_lock();
	ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
	rcu_read_unlock();
	abi_bsd_retval2(ctx, ppid);
	return task_tgid_vnr(current);
}

static long netbsd_sys_getuid(struct abi_ctx *ctx)
{
	abi_bsd_retval2(ctx, from_kuid_munged(current_user_ns(), current_euid()));
	return from_kuid_munged(current_user_ns(), current_uid());
}

static long netbsd_sys_getgid(struct abi_ctx *ctx)
{
	abi_bsd_retval2(ctx, from_kgid_munged(current_user_ns(), current_egid()));
	return from_kgid_munged(current_user_ns(), current_gid());
}

static long netbsd_sys_seteuid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresuid, -1, ctx->args[0], -1);
}

static long netbsd_sys_setegid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresgid, -1, ctx->args[0], -1);
}

/*
 * rasctl: restartable atomic sequences, which a kernel restarts when
 * it preempts a thread inside one.  Not offered: libpthread then uses
 * its ll/sc locks.
 */
static long netbsd_sys_rasctl(struct abi_ctx *ctx)
{
	return -EOPNOTSUPP;
}

static long netbsd_sys_lwp_self(struct abi_ctx *ctx)
{
	return task_pid_vnr(current);
}

static long netbsd_sys_lwp_setprivate(struct abi_ctx *ctx)
{
	return abi_bsd_set_tls(ctx, ctx->args[0]);
}

#ifdef ABI_ARCH_X86_64
static long netbsd_lwp_getprivate_post(struct abi_ctx *ctx, long ret)
{
	unsigned long v;

	if (ret)
		return ret;
	return get_user(v, (unsigned long __user *)ctx->priv[0]) ? -EFAULT : v;
}

#endif

static long netbsd_sys_lwp_getprivate(struct abi_ctx *ctx)
{
	unsigned long base;

#ifdef ABI_ARCH_X86_64
	if (!abi_user32(ctx->regs)) {
		void __user *g = abi_gap(ctx, sizeof(long));

		ctx->priv[0] = (unsigned long)g;
		ctx->post = netbsd_lwp_getprivate_post;
		return abi_native2(ctx, __NR_arch_prctl, ARCH_GET_FS,
				   (unsigned long)g);
	}
#endif
	abi_bsd_get_tls(ctx, &base);	/* %gs base, TPIDR_EL0 */
	return abi_user32(ctx->regs) ? (u32)base : base;
}

/* _lwp_kill(lwpid_t lwp, int sig) */
static long netbsd_sys_lwp_kill(struct abi_ctx *ctx)
{
	int sig = abi_bsd_sig_to_linux(ctx->args[1]);

	if (sig < 0)
		return -EINVAL;
	return abi_native2(ctx, __NR_tkill, ctx->args[0], sig);
}

/* sysarch(int op, void *parms): X86_64_GET_FSBASE 14, SET_FSBASE 15 */
static long netbsd_sys_sysarch(struct abi_ctx *ctx)
{
#ifdef ABI_ARCH_X86_64
	unsigned long base;

	switch ((int)ctx->args[0]) {
	case 15:
		if (get_user(base, (unsigned long __user *)ctx->args[1]))
			return -EFAULT;
		return abi_native2(ctx, __NR_arch_prctl, ARCH_SET_FS, base);
	case 14:
		return abi_native2(ctx, __NR_arch_prctl, ARCH_GET_FS, ctx->args[1]);
	}
#endif
	return -EINVAL;
}

/*
 * Time
 */
static int netbsd_clockid(unsigned int id)
{
	switch (id) {
	case 0:			return CLOCK_REALTIME;
	case 3:			return CLOCK_MONOTONIC;
	case 0x20000000:	return CLOCK_THREAD_CPUTIME_ID;
	case 0x40000000:	return CLOCK_PROCESS_CPUTIME_ID;
	}
	return -1;
}

static long netbsd_sys_clock_gettime(struct abi_ctx *ctx)
{
	int id = netbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_bsd_clock(ctx, false, id, ctx->args[1]);
}

static long netbsd_sys_clock_getres(struct abi_ctx *ctx)
{
	int id = netbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_bsd_clock(ctx, true, id, ctx->args[1]);
}

static long netbsd_sys_clock_settime(struct abi_ctx *ctx)
{
	int id = netbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL : abi_bsd_clock_settime(ctx, id, ctx->args[1]);
}

/* timer_create(clockid, struct sigevent *evp, timer_t *timerid) */
static long netbsd_sys_timer_create(struct abi_ctx *ctx)
{
	int id = netbsd_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_bsd_timer_create(ctx, id, ctx->args[1], ctx->args[2]);
}

/* __pselect50(nd, in, ou, ex, const struct timespec *ts, const sigset_t *mask) */
static long netbsd_sys_pselect(struct abi_ctx *ctx)
{
	u64 lmask;
	u32 set[4];

	if (!ctx->args[5])
		return abi_bsd_pselect(ctx, NULL);
	if (copy_from_user(set, (void __user *)ctx->args[5], sizeof(set)))
		return -EFAULT;
	lmask = abi_bsd_sigset_to_linux(set);
	return abi_bsd_pselect(ctx, &lmask);
}

/*
 * siginfo (128 bytes): { signo, code, errno, then a union: { pid, uid,
 * value } for signals sent, { pid, uid, status, ... } for SIGCHLD },
 * the union at 12 in an i386 program and at 16 elsewhere (it holds a
 * uint64_t)
 */
static const int netbsd_si_codes[] = { 0, -1, -2, -4, -3, -5, 0 };

static int netbsd_siput(struct abi_ctx *ctx, void __user *u,
			const struct abi_bsd_si *si)
{
	s32 w[3] = { si->sig, abi_bsd_si_code(si->code, netbsd_si_codes),
		     si->errno_ };
	unsigned int un = abi_bsd_i386(ctx->regs) ? 12 : 16;
	u8 b[128] = { };

	memcpy(b, w, sizeof(w));
	memcpy(b + un, &si->pid, 4);
	memcpy(b + un + 4, &si->uid, 4);
	if (si->sig == 20) {		/* SIGCHLD */
		memcpy(b + un + 8, &si->status, 4);
	} else if (abi_user32(ctx->regs)) {
		u32 v = si->value;

		memcpy(b + un + 8, &v, 4);
	} else {
		memcpy(b + un + 8, &si->value, 8);
	}
	return copy_to_user(u, b, sizeof(b)) ? -EFAULT : 0;
}

/* ____sigtimedwait50(const sigset_t *set, siginfo_t *info, const struct timespec *timeout) */
static long netbsd_sys_sigtimedwait(struct abi_ctx *ctx)
{
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return -EFAULT;
	return abi_bsd_sigtimedwait(ctx, abi_bsd_sigset_to_linux(set),
				    ctx->args[1], ctx->args[2], netbsd_siput);
}

/* clock_nanosleep() reports errors as its return value, not via errno */
static long netbsd_clock_nanosleep_post(struct abi_ctx *ctx, long ret)
{
	struct timespec64 rem;

	/* 32-bit: the time left, from the gap to the program's timespec */
	if (ret == -EINTR && ctx->priv[1] && ctx->args[3] &&
	    !get_timespec64(&rem, (void __user *)ctx->priv[1])) {
		struct abi_bsd_ts64_32 t = { rem.tv_sec, rem.tv_nsec };
		struct __kernel_timespec t64 = abi_bsd_kts(rem.tv_sec, rem.tv_nsec);
		bool i386 = abi_bsd_i386(ctx->regs);

		if (copy_to_user((void __user *)ctx->args[3],
				 i386 ? (void *)&t : (void *)&t64,
				 i386 ? sizeof(t) : sizeof(t64)))
			ret = -EFAULT;
	}
	return abi_is_error(ret) ? abi_errno(ctx->pers, ret) : 0;
}

/* clock_nanosleep(clockid, flags, rqtp, rmtp); TIMER_ABSTIME is 1 on both */
static long netbsd_sys_clock_nanosleep(struct abi_ctx *ctx)
{
	int id = netbsd_clockid(ctx->args[0]);

	if (id < 0)
		return EINVAL;
	ctx->flags |= ABI_F_NORESTART;
	ctx->post = netbsd_clock_nanosleep_post;
	ctx->priv[1] = 0;
	if (abi_user32(ctx->regs)) {
		void __user *req = abi_bsd_ts_in(ctx, ctx->args[2]);
		void __user *rem = abi_gap(ctx, sizeof(struct __kernel_timespec));

		if (IS_ERR(req))
			return EFAULT;
		ctx->priv[1] = (unsigned long)rem;
		return abi_native4(ctx, ABI_NR_I386 + 407, id,
				   ctx->args[1] & 1, (unsigned long)req,
				   (unsigned long)rem);
	}
	return abi_native4(ctx, __NR_clock_nanosleep, id, ctx->args[1] & 1,
			   ctx->args[2], ctx->args[3]);
}

/* __pollts50(fds, nfds, const struct timespec *ts, const sigset_t *mask) */
static long netbsd_sys_pollts(struct abi_ctx *ctx)
{
	u64 __user *gset = NULL;
	u32 set[4];

	if (ctx->args[3]) {
		if (copy_from_user(set, (void __user *)ctx->args[3], sizeof(set)))
			return -EFAULT;
		gset = abi_gap_sigset(ctx);
		if (abi_put_lsigset(ctx, abi_bsd_sigset_to_linux(set), gset))
			return -EFAULT;
	}
	return abi_bsd_ppoll(ctx, gset);
}

#define S(nr)	[NETBSD_SYS_##nr]

const struct abi_sysent netbsd_sysent[] = {
	/* processes */
	S(exit)		= ABI_EMUL("exit", 1, bsd_sys_exit),
	S(fork)		= ABI_EMUL("fork", 0, bsd_sys_fork),
	S(__vfork14)	= ABI_EMUL("vfork", 0, bsd_sys_vfork),
	S(execve)	= ABI_PASS("execve", 3, __NR_execve),
	S(__wait450)	= ABI_EMUL("wait4", 4, bsd_sys_wait4),
	S(getpid_with_ppid) = ABI_EMUL("getpid", 0, netbsd_sys_getpid),
	S(getppid)	= ABI_PASS("getppid", 0, __NR_getppid),
	S(getpgrp)	= ABI_PASS("getpgrp", 0, __NR_getpgrp),
	S(getpgid)	= ABI_PASS("getpgid", 1, __NR_getpgid),
	S(setpgid)	= ABI_PASS("setpgid", 2, __NR_setpgid),
	S(setsid)	= ABI_PASS("setsid", 0, __NR_setsid),
	S(getsid)	= ABI_PASS("getsid", 1, __NR_getsid),
	S(getuid_with_euid) = ABI_EMUL("getuid", 0, netbsd_sys_getuid),
	S(geteuid)	= ABI_PASS("geteuid", 0, __NR_geteuid),
	S(getgid_with_egid) = ABI_EMUL("getgid", 0, netbsd_sys_getgid),
	S(getegid)	= ABI_PASS("getegid", 0, __NR_getegid),
	S(setuid)	= ABI_PASS("setuid", 1, __NR_setuid),
	S(setgid)	= ABI_PASS("setgid", 1, __NR_setgid),
	S(seteuid)	= ABI_EMUL("seteuid", 1, netbsd_sys_seteuid),
	S(setegid)	= ABI_EMUL("setegid", 1, netbsd_sys_setegid),
	S(setreuid)	= ABI_PASS("setreuid", 2, __NR_setreuid),
	S(setregid)	= ABI_PASS("setregid", 2, __NR_setregid),
	S(getgroups)	= ABI_PASS("getgroups", 2, __NR_getgroups),
	S(setgroups)	= ABI_PASS("setgroups", 2, __NR_setgroups),
	S(__getlogin)	= ABI_EMUL("__getlogin", 2, bsd_sys_getlogin),
	S(issetugid)	= ABI_EMUL("issetugid", 0, bsd_sys_zero),
	S(umask)	= ABI_PASS("umask", 1, __NR_umask),
	S(getrlimit)	= ABI_EMUL("getrlimit", 2, bsd_sys_getrlimit),
	S(setrlimit)	= ABI_EMUL("setrlimit", 2, bsd_sys_setrlimit),
	S(__getrusage50) = ABI_EMUL("getrusage", 2, bsd_sys_getrusage),
	S(getpriority)	= ABI_PASS("getpriority", 2, __NR_getpriority),
	S(setpriority)	= ABI_PASS("setpriority", 3, __NR_setpriority),
	S(sched_yield)	= ABI_PASS("sched_yield", 0, __NR_sched_yield),
	S(sysarch)	= ABI_EMUL("sysarch", 2, netbsd_sys_sysarch),
	S(__sysctl)	= ABI_EMUL("__sysctl", 6, netbsd_sys_sysctl),
	S(_lwp_self)	= ABI_EMUL("_lwp_self", 0, netbsd_sys_lwp_self),
	S(rasctl)	= ABI_EMUL("rasctl", 3, netbsd_sys_rasctl),
	S(_lwp_setprivate) = ABI_EMUL("_lwp_setprivate", 1, netbsd_sys_lwp_setprivate),
	S(_lwp_getprivate) = ABI_EMUL("_lwp_getprivate", 0, netbsd_sys_lwp_getprivate),
	S(_lwp_kill)	= ABI_EMUL("_lwp_kill", 2, netbsd_sys_lwp_kill),
	S(__posix_fadvise50) = ABI_EMUL("posix_fadvise", 5, bsd_sys_zero),
	S(_lwp_setname)	= ABI_EMUL("_lwp_setname", 2, bsd_sys_zero),
	S(_lwp_ctl)	= ABI_EMUL("_lwp_ctl", 2, netbsd_sys_lwp_ctl),
	S(_lwp_create)	= ABI_EMUL("_lwp_create", 3, netbsd_sys_lwp_create),
	S(_lwp_exit)	= ABI_EMUL("_lwp_exit", 0, netbsd_sys_lwp_exit),
	S(_lwp_wait)	= ABI_EMUL("_lwp_wait", 2, netbsd_sys_lwp_wait),
	S(_lwp_detach)	= ABI_EMUL("_lwp_detach", 1, netbsd_sys_lwp_detach),
	S(___lwp_park60) = ABI_EMUL("_lwp_park", 6, netbsd_sys_lwp_park),
	S(_lwp_unpark)	= ABI_EMUL("_lwp_unpark", 2, netbsd_sys_lwp_unpark),
	S(_lwp_unpark_all) = ABI_EMUL("_lwp_unpark_all", 3, netbsd_sys_lwp_unpark_all),
	S(getcontext)	= ABI_EMUL("getcontext", 1, netbsd_sys_getcontext),
	S(__futex)	= ABI_EMUL("__futex", 7, netbsd_sys_futex),
	S(_ksem_init)	= ABI_EMUL("_ksem_init", 2, netbsd_sys_ksem_init),
	S(_ksem_post)	= ABI_EMUL("_ksem_post", 1, netbsd_sys_ksem_post),
	S(_ksem_wait)	= ABI_EMUL("_ksem_wait", 1, netbsd_sys_ksem_wait),
	S(_ksem_trywait) = ABI_EMUL("_ksem_trywait", 1, netbsd_sys_ksem_trywait),
	S(_ksem_timedwait) = ABI_EMUL("_ksem_timedwait", 2, netbsd_sys_ksem_timedwait),
	S(_ksem_getvalue) = ABI_EMUL("_ksem_getvalue", 2, netbsd_sys_ksem_getvalue),
	S(_ksem_destroy) = ABI_EMUL("_ksem_destroy", 1, netbsd_sys_ksem_destroy),
	/* System V IPC */
	S(semget)	= ABI_EMUL("semget", 3, bsd_sys_semget),
	S(semop)	= ABI_EMUL("semop", 3, bsd_sys_semop),
	S(msgget)	= ABI_EMUL("msgget", 2, bsd_sys_msgget),
	S(msgsnd)	= ABI_EMUL("msgsnd", 4, bsd_sys_msgsnd),
	S(msgrcv)	= ABI_EMUL("msgrcv", 5, bsd_sys_msgrcv),
	S(shmat)	= ABI_EMUL("shmat", 3, bsd_sys_shmat),
	S(shmdt)	= ABI_EMUL("shmdt", 1, bsd_sys_shmdt),
	S(shmget)	= ABI_EMUL("shmget", 3, bsd_sys_shmget),
	S(____semctl50)	= ABI_EMUL("__semctl50", 4, bsd_sys_semctl),
	S(__msgctl50)	= ABI_EMUL("__msgctl50", 3, bsd_sys_msgctl),
	S(__shmctl50)	= ABI_EMUL("__shmctl50", 3, bsd_sys_shmctl),
	S(_sched_setaffinity) = ABI_EMUL("_sched_setaffinity", 4, bsd_sys_zero),
	S(_sched_getparam) = ABI_EMUL("_sched_getparam", 4, bsd_sys_zero),
	S(_sched_setparam) = ABI_EMUL("_sched_setparam", 4, bsd_sys_zero),
	S(utrace)	= ABI_EMUL("utrace", 3, bsd_sys_zero),
	S(getrandom)	= ABI_PASS("getrandom", 3, __NR_getrandom),

	/* signals */
	S(kill)		= ABI_EMUL("kill", 2, bsd_sys_kill),
	S(__sigaction_sigtramp) = ABI_EMUL("__sigaction_sigtramp", 5,
					   netbsd_sys_sigaction),
	S(__sigprocmask14) = ABI_EMUL("sigprocmask", 3, bsd_sys_sigprocmask_set),
	S(__sigsuspend14) = ABI_EMUL("sigsuspend", 1, netbsd_sys_sigsuspend),
	S(__sigpending14) = ABI_EMUL("sigpending", 1, netbsd_sys_sigpending),
	S(__sigaltstack14) = ABI_EMUL("sigaltstack", 2, bsd_sys_sigaltstack),
	S(setcontext)	= ABI_EMUL("setcontext", 1, netbsd_sys_setcontext),

	/* sockets */
	S(__socket30)	= ABI_EMUL("socket", 3, bsd_sys_socket),
	S(paccept)	= ABI_EMUL("paccept", 5, bsd_sys_paccept),
	BSD_SOCKET_SYSENT(NETBSD_SYS_),

	/* files */
	S(read)		= ABI_PASS("read", 3, __NR_read),
	S(write)	= ABI_EMUL("write", 3, bsd_sys_write),
	S(readv)	= ABI_PASS("readv", 3, __NR_readv),
	S(writev)	= ABI_EMUL("writev", 3, bsd_sys_writev),
	S(pread)	= ABI_EMUL("pread", 5, netbsd_sys_pread),
	S(pwrite)	= ABI_EMUL("pwrite", 5, netbsd_sys_pwrite),
	S(open)		= ABI_EMUL("open", 3, bsd_sys_open),
	S(obreak)	= ABI_EMUL("break", 1, bsd_sys_obreak),
	S(openat)	= ABI_EMUL("openat", 4, bsd_sys_openat),
	S(close)	= ABI_EMUL("close", 1, bsd_sys_close),
	S(kqueue)	= ABI_EMUL("kqueue", 0, netbsd_sys_kqueue),
	S(kqueue1)	= ABI_EMUL("kqueue1", 1, netbsd_sys_kqueue1),
	S(__kevent100)	= ABI_EMUL("kevent", 6, netbsd_sys_kevent),
	S(compat_100___kevent50) = ABI_EMUL("kevent50", 6, netbsd_sys_kevent50),
	S(dup)		= ABI_PASS("dup", 1, __NR_dup),
	S(dup2)		= ABI_EMUL("dup2", 2, bsd_sys_dup2),
	S(__dup3100)	= ABI_EMUL("dup3", 3, netbsd_sys_dup3),
	S(pipe)		= ABI_EMUL("pipe", 0, bsd_sys_pipe),
	S(pipe2)	= ABI_EMUL("pipe2", 2, bsd_sys_pipe2),
	S(fcntl)	= ABI_EMUL("fcntl", 3, netbsd_sys_fcntl),
	S(ioctl)	= ABI_EMUL("ioctl", 3, bsd_sys_ioctl),
	S(lseek)	= ABI_EMUL("lseek", 4, netbsd_sys_lseek),
	S(truncate)	= ABI_EMUL("truncate", 3, netbsd_sys_truncate),
	S(ftruncate)	= ABI_EMUL("ftruncate", 3, netbsd_sys_ftruncate),
	S(fsync)	= ABI_PASS("fsync", 1, __NR_fsync),
	S(fdatasync)	= ABI_PASS("fdatasync", 1, __NR_fdatasync),
	S(sync)		= ABI_PASS("sync", 0, __NR_sync),
	S(flock)	= ABI_PASS("flock", 2, __NR_flock),
	S(__fstat50)	= ABI_EMUL("fstat", 2, netbsd_sys_fstat),
	S(__stat50)	= ABI_EMUL("stat", 2, netbsd_sys_stat),
	S(__lstat50)	= ABI_EMUL("lstat", 2, netbsd_sys_lstat),
	S(fstatat)	= ABI_EMUL("fstatat", 4, netbsd_sys_fstatat),
	S(__statvfs190)	= ABI_EMUL("statvfs", 3, netbsd_sys_statvfs),
	S(__getvfsstat90) = ABI_EMUL("getvfsstat", 3, netbsd_sys_getvfsstat),
	S(__fstatvfs190) = ABI_EMUL("fstatvfs", 3, netbsd_sys_fstatvfs),
	S(__getdents30)	= ABI_EMUL("getdents", 3, netbsd_sys_getdents),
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
	S(mkfifo)	= ABI_EMUL("mkfifo", 2, netbsd_sys_mkfifo),
	S(rename)	= ABI_PASS("rename", 2, __NR_rename),
	S(__posix_rename) = ABI_PASS("rename", 2, __NR_rename),
	S(renameat)	= ABI_PASS("renameat", 4, __NR_renameat),
	S(link)		= ABI_PASS("link", 2, __NR_link),
	S(linkat)	= ABI_EMUL("linkat", 5, bsd_sys_linkat),
	S(symlink)	= ABI_PASS("symlink", 2, __NR_symlink),
	S(symlinkat)	= ABI_PASS("symlinkat", 3, __NR_symlinkat),
	S(chmod)	= ABI_PASS("chmod", 2, __NR_chmod),
	S(fchmod)	= ABI_PASS("fchmod", 2, __NR_fchmod),
	S(fchmodat)	= ABI_EMUL("fchmodat", 4, bsd_sys_fchmodat),
	S(chown)	= ABI_PASS("chown", 3, __NR_chown),
	S(__posix_chown) = ABI_PASS("chown", 3, __NR_chown),
	S(lchown)	= ABI_PASS("lchown", 3, __NR_lchown),
	S(__posix_lchown) = ABI_PASS("lchown", 3, __NR_lchown),
	S(fchown)	= ABI_PASS("fchown", 3, __NR_fchown),
	S(__posix_fchown) = ABI_PASS("fchown", 3, __NR_fchown),
	S(fchownat)	= ABI_EMUL("fchownat", 5, bsd_sys_fchownat),
	S(futimens)	= ABI_EMUL("futimens", 2, bsd_sys_futimens),
	S(utimensat)	= ABI_EMUL("utimensat", 4, bsd_sys_utimensat),
	S(__utimes50)	= ABI_EMUL("utimes", 2, bsd_sys_utimes),
	S(__lutimes50)	= ABI_EMUL("lutimes", 2, bsd_sys_lutimes),
	S(__futimes50)	= ABI_EMUL("futimes", 2, bsd_sys_futimes),
	S(pathconf)	= ABI_EMUL("pathconf", 2, netbsd_sys_pathconf),
	S(fpathconf)	= ABI_EMUL("fpathconf", 2, netbsd_sys_pathconf),
	S(lpathconf)	= ABI_EMUL("lpathconf", 2, netbsd_sys_pathconf),
	S(chflags)	= ABI_EMUL("chflags", 2, bsd_sys_zero),
	S(fchflags)	= ABI_EMUL("fchflags", 2, bsd_sys_zero),
	S(lchflags)	= ABI_EMUL("lchflags", 2, bsd_sys_zero),

	/* memory */
	S(mmap)		= ABI_EMUL("mmap", 7, netbsd_sys_mmap),
	S(munmap)	= ABI_EMUL("munmap", 2, abi_bsd_sys_munmap),
	S(mprotect)	= ABI_EMUL("mprotect", 3, bsd_sys_mprotect),
	S(madvise)	= ABI_EMUL("madvise", 3, bsd_sys_madvise),
	S(__msync13)	= ABI_EMUL("msync", 3, netbsd_sys_msync),
	S(minherit)	= ABI_EMUL("minherit", 3, bsd_sys_zero),
	S(mlock)	= ABI_PASS("mlock", 2, __NR_mlock),
	S(munlock)	= ABI_PASS("munlock", 2, __NR_munlock),

	/* time and polling */
	S(__gettimeofday50) = ABI_EMUL("gettimeofday", 2, bsd_sys_gettimeofday),
	S(__clock_gettime50) = ABI_EMUL("clock_gettime", 2, netbsd_sys_clock_gettime),
	S(__clock_getres50) = ABI_EMUL("clock_getres", 2, netbsd_sys_clock_getres),
	S(clock_nanosleep) = ABI_EMUL("clock_nanosleep", 4, netbsd_sys_clock_nanosleep),
	S(__nanosleep50) = ABI_EMUL("nanosleep", 2, bsd_sys_nanosleep),
	S(__getitimer50) = ABI_EMUL("getitimer", 2, bsd_sys_getitimer),
	S(__setitimer50) = ABI_EMUL("setitimer", 3, bsd_sys_setitimer),
	S(__select50)	= ABI_EMUL("select", 5, bsd_sys_select),
	S(__pselect50)	= ABI_EMUL("pselect", 6, netbsd_sys_pselect),
	S(__clock_settime50) = ABI_EMUL("clock_settime", 2, netbsd_sys_clock_settime),
	S(__settimeofday50) = ABI_EMUL("settimeofday", 2, bsd_sys_settimeofday),
	S(____sigtimedwait50) = ABI_EMUL("sigtimedwait", 3, netbsd_sys_sigtimedwait),
	S(timer_create)	= ABI_EMUL("timer_create", 3, netbsd_sys_timer_create),
	S(timer_delete)	= ABI_PASS("timer_delete", 1, __NR_timer_delete),
	S(__timer_settime50) = ABI_EMUL("timer_settime", 4, bsd_sys_timer_settime),
	S(__timer_gettime50) = ABI_EMUL("timer_gettime", 2, bsd_sys_timer_gettime),
	S(timer_getoverrun) = ABI_PASS("timer_getoverrun", 1, __NR_timer_getoverrun),
	S(poll)		= ABI_PASS("poll", 3, __NR_poll),
	S(__pollts50)	= ABI_EMUL("pollts", 4, netbsd_sys_pollts),
};

const unsigned int netbsd_nsysent = ARRAY_SIZE(netbsd_sysent);
