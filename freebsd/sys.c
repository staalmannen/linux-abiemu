// SPDX-License-Identifier: GPL-2.0
/*
 * abi_freebsd - system call table and FreeBSD specific calls
 */
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/sizes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <uapi/linux/magic.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/kdev_t.h>
#include <linux/time.h>
#include <linux/namei.h>
#include <linux/uuid.h>
#include <linux/dcache.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/prctl.h>
#endif

#include "freebsd.h"

/*
 * Files
 */
struct freebsd_stat {
	u64	st_dev;
	u64	st_ino;
	u64	st_nlink;
	u16	st_mode;
	s16	st_padding0;
	u32	st_uid;
	u32	st_gid;
	s32	st_padding1;
	u64	st_rdev;
	struct __kernel_timespec st_atim, st_mtim, st_ctim, st_birthtim;
	s64	st_size;
	s64	st_blocks;
	s32	st_blksize;
	u32	st_flags;
	u64	st_gen;
	u64	st_spare[10];
};

/* i386: 32-bit time_t, each timespec after a word for its high bits */
struct freebsd_stat32 {
	u64	st_dev;
	u64	st_ino;
	u64	st_nlink;
	u16	st_mode;
	s16	st_padding0;
	u32	st_uid;
	u32	st_gid;
	s32	st_padding1;
	u64	st_rdev;
	s32	st_atim_ext;
	struct abi_bsd_ts32 st_atim;
	s32	st_mtim_ext;
	struct abi_bsd_ts32 st_mtim;
	s32	st_ctim_ext;
	struct abi_bsd_ts32 st_ctim;
	s32	st_btim_ext;
	struct abi_bsd_ts32 st_birthtim;
	s64	st_size;
	s64	st_blocks;
	s32	st_blksize;
	u32	st_flags;
	u64	st_gen;
	u64	st_spare[10];
} __packed __aligned(4);

#define FB_TS32(ts, ext, k) \
	do { (ts).tv_sec = (k).tv_sec; (ts).tv_nsec = (k).tv_nsec; \
	     ext = (k).tv_sec >> 32; } while (0)

static long freebsd_put_stat32(const struct kstat *k, void __user *ubuf)
{
	struct freebsd_stat32 st = {
		.st_dev = abi_bsd_mkdev(MAJOR(k->dev), MINOR(k->dev)),
		.st_ino = k->ino,
		.st_nlink = k->nlink,
		.st_mode = k->mode,
		.st_uid = from_kuid_munged(current_user_ns(), k->uid),
		.st_gid = from_kgid_munged(current_user_ns(), k->gid),
		.st_rdev = abi_bsd_mkdev(MAJOR(k->rdev), MINOR(k->rdev)),
		.st_size = k->size,
		.st_blocks = k->blocks,
		.st_blksize = k->blksize,
	};

	BUILD_BUG_ON(offsetof(struct freebsd_stat32, st_size) != 96);
	FB_TS32(st.st_atim, st.st_atim_ext, k->atime);
	FB_TS32(st.st_mtim, st.st_mtim_ext, k->mtime);
	FB_TS32(st.st_ctim, st.st_ctim_ext, k->ctime);
	if (k->result_mask & STATX_BTIME)
		FB_TS32(st.st_birthtim, st.st_btim_ext, k->btime);
	else
		FB_TS32(st.st_birthtim, st.st_btim_ext, k->ctime);
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
}

static long freebsd_put_stat(const struct kstat *k, void __user *ubuf)
{
	/* (32-bit arm's has the 64-bit layout: 64-bit time_t, EABI) */
	if (abi_bsd_i386(current_pt_regs()))
		return freebsd_put_stat32(k, ubuf);
	{
	struct freebsd_stat st = {
		.st_dev = abi_bsd_mkdev(MAJOR(k->dev), MINOR(k->dev)),
		.st_ino = k->ino,
		.st_nlink = k->nlink,
		.st_mode = k->mode,
		.st_uid = from_kuid_munged(current_user_ns(), k->uid),
		.st_gid = from_kgid_munged(current_user_ns(), k->gid),
		.st_rdev = abi_bsd_mkdev(MAJOR(k->rdev), MINOR(k->rdev)),
		.st_atim = { k->atime.tv_sec, k->atime.tv_nsec },
		.st_mtim = { k->mtime.tv_sec, k->mtime.tv_nsec },
		.st_ctim = { k->ctime.tv_sec, k->ctime.tv_nsec },
		.st_birthtim = { k->btime.tv_sec, k->btime.tv_nsec },
		.st_size = k->size,
		.st_blocks = k->blocks,
		.st_blksize = k->blksize,
	};

	if (!(k->result_mask & STATX_BTIME))
		st.st_birthtim = st.st_ctim;
	return copy_to_user(ubuf, &st, sizeof(st)) ? -EFAULT : 0;
	}
}

/* fstat(int fd, struct stat *sb) */
static long freebsd_sys_fstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = abi_stat_fd(ctx->args[0], &k);

	return err ?: freebsd_put_stat(&k, (void __user *)ctx->args[1]);
}

/* fstatat(int fd, const char *path, struct stat *buf, int flag) */
static long freebsd_sys_fstatat(struct abi_ctx *ctx)
{
	unsigned int flag = ctx->args[3];
	struct kstat k;
	int err;

	err = abi_stat_path(ctx->args[0], (void __user *)ctx->args[1],
			    !(flag & 0x200), flag & 0x4000, &k);
	return err ?: freebsd_put_stat(&k, (void __user *)ctx->args[2]);
}

/* getdirentries(int fd, char *buf, size_t count, off_t *basep) */
static long freebsd_sys_getdirentries(struct abi_ctx *ctx)
{
	loff_t base = 0;
	long ret;

	ret = abi_getdents(ctx->args[0], (void __user *)ctx->args[1],
			   ctx->args[2], &base, abi_bsd_emit_dirent_freebsd);
	if (ret >= 0 && ctx->args[3] &&
	    put_user(base, (s64 __user *)ctx->args[3]))
		return -EFAULT;
	return ret;
}

struct freebsd_statfs {
	u32	f_version;
	u32	f_type;
	u64	f_flags;
	u64	f_bsize;
	u64	f_iosize;
	u64	f_blocks;
	u64	f_bfree;
	s64	f_bavail;
	u64	f_files;
	s64	f_ffree;
	u64	f_syncwrites, f_asyncwrites, f_syncreads, f_asyncreads;
	u32	f_nvnodelistsize;
	u32	f_spare0;
	u64	f_spare[9];
	u32	f_namemax;
	u32	f_owner;
	s32	f_fsid[2];
	char	f_charspare[80];
	char	f_fstypename[16];
	char	f_mntfromname[1024];
	char	f_mntonname[1024];
};

static long freebsd_statfs_post(struct abi_ctx *ctx, long ret)
{
	struct freebsd_statfs *fs;
	struct statfs ls;

	if (ret)
		return ret;
	if (copy_from_user(&ls, (void __user *)ctx->priv[0], sizeof(ls)))
		return -EFAULT;
	fs = kzalloc(sizeof(*fs), GFP_KERNEL);
	if (!fs)
		return -ENOMEM;
	fs->f_version = 0x20140518;
	fs->f_bsize = ls.f_frsize ?: ls.f_bsize;
	fs->f_iosize = ls.f_bsize;
	fs->f_blocks = ls.f_blocks;
	fs->f_bfree = ls.f_bfree;
	fs->f_bavail = ls.f_bavail;
	fs->f_files = ls.f_files;
	fs->f_ffree = ls.f_ffree;
	fs->f_namemax = ls.f_namelen;
	fs->f_fsid[0] = ls.f_fsid.val[0];
	fs->f_fsid[1] = ls.f_fsid.val[1];
	strscpy(fs->f_fstypename, "ufs", sizeof(fs->f_fstypename));
	strscpy(fs->f_mntfromname, "linux", sizeof(fs->f_mntfromname));
	strscpy(fs->f_mntonname, "/", sizeof(fs->f_mntonname));
	if (copy_to_user((void __user *)ctx->args[1], fs, sizeof(*fs)))
		ret = -EFAULT;
	kfree(fs);
	return ret;
}

static long freebsd_sys_statfs(struct abi_ctx *ctx)
{
	void __user *gap = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)gap;
	return freebsd_statfs_post(ctx, abi_bsd_statfs(-1, ctx->args[0], gap));
}

static long freebsd_sys_fstatfs(struct abi_ctx *ctx)
{
	void __user *gap = abi_gap(ctx, sizeof(struct statfs));

	ctx->priv[0] = (unsigned long)gap;
	return freebsd_statfs_post(ctx, abi_bsd_statfs(ctx->args[0], 0, gap));
}

/* getfsstat(buf, bufsize, mode): the root, the only one reported */
static long freebsd_sys_getfsstat(struct abi_ctx *ctx)
{
	char __user *root;
	void __user *gap;
	long ret;

	if (!ctx->args[0])
		return 1;
	if (ctx->args[1] < sizeof(struct freebsd_statfs))
		return 0;
	root = abi_gap_str(ctx, "/");
	gap = abi_gap(ctx, sizeof(struct statfs));
	if (!root)
		return -EFAULT;
	ctx->args[1] = ctx->args[0];	/* where the post routine stores */
	ctx->priv[0] = (unsigned long)gap;
	ret = freebsd_statfs_post(ctx, abi_bsd_statfs(-1, (unsigned long)root,
						      gap));
	return ret ?: 1;
}

/* F_DUP2FD is FreeBSD's own; record locks are not translated yet. */
static long freebsd_sys_fcntl(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[1]) {
	case 10:	/* F_DUP2FD */
		return abi_native2(ctx, __NR_dup2, ctx->args[0], ctx->args[2]);
	case 18:	/* F_DUP2FD_CLOEXEC */
		return abi_native3(ctx, __NR_dup3, ctx->args[0], ctx->args[2],
				   O_CLOEXEC);
	}
	return bsd_sys_fcntl(ctx);
}

/* pathconf(), lpathconf(), fpathconf(): (path or fd, name) */
static long freebsd_sys_pathconf(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[1]) {
	case 1:		return 32767;		/* _PC_LINK_MAX */
	case 2:					/* _PC_MAX_CANON */
	case 3:		return 255;		/* _PC_MAX_INPUT */
	case 4:		return NAME_MAX;	/* _PC_NAME_MAX */
	case 5:		return 1024;		/* _PC_PATH_MAX */
	case 6:		return PIPE_BUF;	/* _PC_PIPE_BUF */
	case 7:		return 1;		/* _PC_CHOWN_RESTRICTED */
	case 8:		return 1;		/* _PC_NO_TRUNC */
	case 9:		return 0xff;		/* _PC_VDISABLE */
	}
	return -EINVAL;				/* ACLs and friends */
}

static long freebsd_sys_eopnotsupp(struct abi_ctx *ctx)
{
	return -EOPNOTSUPP;
}

/* mkfifo(const char *path, mode_t mode) */
static long freebsd_sys_mkfifo(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_mknodat, AT_FDCWD, ctx->args[0],
			   S_IFIFO | (ctx->args[1] & 07777), 0);
}

/* kqueue: struct kevent is 64 bytes (32 before FreeBSD 12) */
static const struct bsd_kq_abi freebsd_kq = {
	.size = 64, .timer_bits = 1, .size32 = 56,
	.filt = { [1] = KF_READ, [2] = KF_WRITE, [4] = KF_VNODE,
		  [5] = KF_PROC, [6] = KF_SIGNAL, [7] = KF_TIMER,
		  [11] = KF_USER },
};
static const struct bsd_kq_abi freebsd11_kq = {
	.size = 32, .timer_bits = 1, .size32 = 20, .data_ptr = 1,
	.filt = { [1] = KF_READ, [2] = KF_WRITE, [4] = KF_VNODE,
		  [5] = KF_PROC, [6] = KF_SIGNAL, [7] = KF_TIMER,
		  [11] = KF_USER },
};

static long freebsd_sys_kqueue(struct abi_ctx *ctx)
{
	return bsd_kq_create(0);
}

/* kqueuex(u_int flags): KQUEUE_CLOEXEC = 1 */
static long freebsd_sys_kqueuex(struct abi_ctx *ctx)
{
	if (ctx->args[0] & ~3UL)
		return -EINVAL;
	return bsd_kq_create(ctx->args[0] & 1 ? O_CLOEXEC : 0);
}

static long freebsd_sys_kevent(struct abi_ctx *ctx)
{
	return bsd_kq_kevent(ctx, &freebsd_kq);
}

static long freebsd_sys_kevent11(struct abi_ctx *ctx)
{
	return bsd_kq_kevent(ctx, &freebsd11_kq);
}

/* close_range(lo, hi, flags) */
static long freebsd_sys_close_range(struct abi_ctx *ctx)
{
	if (!(ctx->args[2] & 4))	/* CLOSE_RANGE_CLOEXEC */
		bsd_kq_fdclose(ctx->args[0], ctx->args[1]);
	return abi_native3(ctx, __NR_close_range, ctx->args[0], ctx->args[1],
			   ctx->args[2]);
}

/* closefrom(int lowfd) */
static long freebsd_sys_closefrom(struct abi_ctx *ctx)
{
	bsd_kq_fdclose(ctx->args[0], ~0U);
	return abi_native3(ctx, __NR_close_range, ctx->args[0], ~0U, 0);
}

/* __realpathat(int fd, const char *path, char *buf, size_t size, int flags) */
static long freebsd_sys_realpathat(struct abi_ctx *ctx)
{
	struct path path;
	char *tmp, *p;
	long err;

	err = user_path_at(ctx->args[0], (const char __user *)ctx->args[1],
			   LOOKUP_FOLLOW, &path);
	if (err)
		return err;
	tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!tmp) {
		path_put(&path);
		return -ENOMEM;
	}
	p = d_path(&path, tmp, PATH_MAX);
	path_put(&path);
	if (IS_ERR(p))
		err = PTR_ERR(p);
	else if (strlen(p) + 1 > ctx->args[3])
		err = -ENAMETOOLONG;
	else if (copy_to_user((void __user *)ctx->args[2], p, strlen(p) + 1))
		err = -EFAULT;
	kfree(tmp);
	return err;
}

/* copy_file_range(infd, inoffp, outfd, outoffp, len, flags) */
/*
 * Linux copies only within one file system (EXDEV otherwise); FreeBSD
 * between any two files.  Across file systems: up to 1 MB through a
 * kernel buffer, a short count the caller loops on.
 */
static long freebsd_copy_range_post(struct abi_ctx *ctx, long ret)
{
	loff_t __user *uin = (loff_t __user *)ctx->args[1];
	loff_t __user *uout = (loff_t __user *)ctx->args[3];
	size_t len = min_t(size_t, ctx->args[4], SZ_1M);
	loff_t in, out, *pin, *pout;
	ssize_t n = 0, r, w;
	void *buf;

	if (ret != -EXDEV)
		return ret;
	CLASS(fd, fi)(ctx->args[0]);
	CLASS(fd, fo)(ctx->args[2]);
	if (fd_empty(fi) || fd_empty(fo))
		return -EBADF;
	if ((uin && get_user(in, uin)) || (uout && get_user(out, uout)))
		return -EFAULT;
	pin = uin ? &in : &fd_file(fi)->f_pos;
	pout = uout ? &out : &fd_file(fo)->f_pos;
	buf = kvmalloc(min_t(size_t, len, SZ_64K), GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	while (n < len) {
		r = kernel_read(fd_file(fi), buf, min_t(size_t, len - n, SZ_64K), pin);
		if (r <= 0) {
			if (!n)
				n = r;
			break;
		}
		w = kernel_write(fd_file(fo), buf, r, pout);
		if (w != r) {
			/* what was read and not written is read again */
			*pin -= r - max_t(ssize_t, w, 0);
			if (w > 0)
				n += w;
			else if (!n)
				n = w;
			break;
		}
		n += w;
		if (fatal_signal_pending(current))
			break;
	}
	kvfree(buf);
	if ((uin && put_user(in, uin)) || (uout && put_user(out, uout)))
		return -EFAULT;
	return n;
}

static long freebsd_sys_copy_file_range(struct abi_ctx *ctx)
{
	if (ctx->args[5])
		return -EINVAL;
	ctx->post = freebsd_copy_range_post;
	return abi_native(ctx, __NR_copy_file_range, ctx->args[0], ctx->args[1],
			  ctx->args[2], ctx->args[3], ctx->args[4], 0);
}

/*
 * Process descriptors: Linux's pidfds.  pdfork(int *fdp, int flags) is
 * a fork whose child sends no SIGCHLD and that wait() does not see
 * (an exit signal of 0), with its descriptor in *fdp.  Closing the
 * last descriptor does not kill the child, as it does on FreeBSD
 * without PD_DAEMON.
 */
static long freebsd_pdfork_post(struct abi_ctx *ctx, long ret)
{
	int fd;

	if (ret < 0)
		return ret;
	abi_bsd_retval2(ctx, 0);	/* as fork */
	if (!ret)		/* the child */
		return 0;
	if (get_user(fd, (int __user *)ctx->priv[0]) ||
	    put_user(fd, (int __user *)ctx->args[0]))
		return -EFAULT;
	return ret;
}

static long freebsd_sys_pdfork(struct abi_ctx *ctx)
{
	int __user *g = abi_gap(ctx, sizeof(int));

	if (!g)
		return -EFAULT;
	ctx->priv[0] = (unsigned long)g;
	ctx->post = freebsd_pdfork_post;
	return abi_native5(ctx, __NR_clone, CLONE_PIDFD, 0, (unsigned long)g, 0, 0);
}

/* pdkill(int fd, int signum) */
static long freebsd_sys_pdkill(struct abi_ctx *ctx)
{
	int sig = abi_bsd_sig_to_linux(ctx->args[1]);

	if (sig < 0)
		return -EINVAL;
	return abi_native4(ctx, __NR_pidfd_send_signal, ctx->args[0], sig, 0, 0);
}

/* pdgetpid(int fd, pid_t *pidp): a pidfd's file holds its struct pid */
static long freebsd_sys_pdgetpid(struct abi_ctx *ctx)
{
	CLASS(fd, f)(ctx->args[0]);
	pid_t pid;

	if (fd_empty(f))
		return -EBADF;
	if (fd_file(f)->f_path.dentry->d_sb->s_magic != PID_FS_MAGIC ||
	    !fd_file(f)->private_data)
		return -EBADF;
	pid = pid_vnr(fd_file(f)->private_data);
	return put_user(pid, (pid_t __user *)ctx->args[1]) ? -EFAULT : 0;
}

/* uuidgen(struct uuid *store, int count) */
static long freebsd_sys_uuidgen(struct abi_ctx *ctx)
{
	u8 __user *store = (u8 __user *)ctx->args[0];
	int i, count = ctx->args[1];

	if (count < 1 || count > 2048)
		return -EINVAL;
	for (i = 0; i < count; i++) {
		u8 u[16];

		generate_random_uuid(u);
		if (copy_to_user(store + 16 * i, u, 16))
			return -EFAULT;
	}
	return 0;
}

/* kenv(int action, const char *name, char *value, int len) */
static long freebsd_sys_kenv(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	case 0:		/* KENV_GET */
		return -ENOENT;
	case 3:		/* KENV_DUMP: an empty environment */
		return 0;
	}
	return -EPERM;
}

/*
 * Memory
 */
#define FREEBSD_MAP_GUARD	0x00002000
#define FREEBSD_MAP_EXCL	0x00004000
#define FREEBSD_MAP_32BIT	0x00080000
#define FREEBSD_MAP_ALIGN_SHIFT	24

/* mmap(void *addr, size_t len, int prot, int flags, int fd, off_t pos) */
static long freebsd_sys_mmap(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[3];
	unsigned int shift = flags >> FREEBSD_MAP_ALIGN_SHIFT;
	int prot = ctx->args[2] & (PROT_READ | PROT_WRITE | PROT_EXEC);
	unsigned long lflags = 0, align = 0;

	lflags |= (flags & BSD_MAP_SHARED) ? MAP_SHARED : MAP_PRIVATE;
	if (flags & BSD_MAP_FIXED)
		lflags |= (flags & FREEBSD_MAP_EXCL) ? MAP_FIXED_NOREPLACE :
						       MAP_FIXED;
	if (flags & (BSD_MAP_ANON | BSD_MAP_STACK))
		lflags |= MAP_ANONYMOUS;
	if (flags & FREEBSD_MAP_32BIT)
		lflags |= MAP_32BIT;
	if (flags & FREEBSD_MAP_GUARD) {
		/* reserve address space that faults on access */
		lflags |= MAP_ANONYMOUS | MAP_NORESERVE;
		prot = PROT_NONE;
	}
	if (shift == 1)			/* MAP_ALIGNED_SUPER */
		shift = 21;
	if (shift >= PAGE_SHIFT && shift < 40)
		align = 1UL << shift;

	return abi_bsd_mmap(ctx->args[0], ctx->args[1], prot, lflags,
			    ctx->args[4], ctx->args[5], align);
}

/* msync(): MS_SYNC is 0 on FreeBSD */
static long freebsd_sys_msync(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[2], lflags = 0;

	lflags |= (flags & 1) ? MS_ASYNC : MS_SYNC;
	if (flags & 2)
		lflags |= MS_INVALIDATE;
	return abi_native3(ctx, __NR_msync, ctx->args[0], ctx->args[1], lflags);
}

/*
 * Machine dependent: sysarch(int op, void *parms) sets the TLS base.
 */
static long freebsd_sys_sysarch(struct abi_ctx *ctx)
{
	unsigned long base;

#ifdef ABI_ARCH_ARM64
	if (abi_user32(ctx->regs)) {
		switch ((int)ctx->args[0]) {
		case 0:		/* ARM_SYNC_ICACHE */
		case 1:		/* ARM_DRAIN_WRITEBUF */
			return 0;
		case 2:		/* ARM_SET_TP: parms is the TLS pointer */
			return abi_bsd_set_tls(ctx, (u32)ctx->args[1]);
		case 3:		/* ARM_GET_TP: returned */
			abi_bsd_get_tls(ctx, &base);
			return base;
		}
		return -EINVAL;
	}
#endif
	if (abi_user32(ctx->regs)) {
		switch ((int)ctx->args[0]) {
		case 10:	/* I386_SET_GSBASE */
			if (abi_bsd_get_ulong(ctx, ctx->args[1], &base))
				return -EFAULT;
			return abi_bsd_set_tls(ctx, base);
		case 9:		/* I386_GET_GSBASE */
			abi_bsd_get_tls(ctx, &base);
			return abi_bsd_put_long(ctx, ctx->args[1], base) ?
				-EFAULT : 0;
		}
		return -EINVAL;
	}
#if defined(ABI_ARCH_ARM64) || defined(ABI_ARCH_PPC) || defined(ABI_ARCH_RISCV)
	/* (arm64 programs set TPIDR_EL0 themselves, powerpc ones r13, riscv tp) */
	return -EINVAL;
#else
	switch ((int)ctx->args[0]) {
	case 129:	/* AMD64_SET_FSBASE */
		if (get_user(base, (unsigned long __user *)ctx->args[1]))
			return -EFAULT;
		return abi_native2(ctx, __NR_arch_prctl, ARCH_SET_FS, base);
	case 131:	/* AMD64_SET_GSBASE */
		if (get_user(base, (unsigned long __user *)ctx->args[1]))
			return -EFAULT;
		return abi_native2(ctx, __NR_arch_prctl, ARCH_SET_GS, base);
	case 128:	/* AMD64_GET_FSBASE */
		return abi_native2(ctx, __NR_arch_prctl, ARCH_GET_FS, ctx->args[1]);
	case 130:	/* AMD64_GET_GSBASE */
		return abi_native2(ctx, __NR_arch_prctl, ARCH_GET_GS, ctx->args[1]);
	}
	return -EINVAL;
#endif
}

/*
 * Processes and threads
 */

/* wait6(idtype, id, status, options, wrusage, info) for the common cases */
static long freebsd_sys_wait6(struct abi_ctx *ctx)
{
	long pid;

	switch ((int)ctx->args[0]) {
	case 0:		pid = ctx->args[1]; break;		/* P_PID */
	case 2:		pid = -(long)ctx->args[1]; break;	/* P_PGID */
	case 7:		pid = -1; break;			/* P_ALL */
	default:	return -EINVAL;
	}
	/* siginfo: not filled in */
	if (ctx->args[5] && clear_user((void __user *)ctx->args[5], 80))
		return -EFAULT;
	/* struct __wrusage starts with the rusage of the child itself */
	ctx->args[0] = pid;
	ctx->args[1] = ctx->args[2];
	ctx->args[2] = ctx->args[3];
	ctx->args[3] = ctx->args[4];
	return bsd_sys_wait4(ctx);
}

/* thr_self(long *id) */
static long freebsd_sys_thr_self(struct abi_ctx *ctx)
{
	return abi_bsd_put_long(ctx, ctx->args[0], task_pid_vnr(current)) ?
		-EFAULT : 0;
}

/* cpuset_getaffinity(level, which, id, setsize, mask) */
static long freebsd_sys_cpuset_getaffinity(struct abi_ctx *ctx)
{
	size_t size = ctx->args[3];
	unsigned long mask[4] = { 0 };
	unsigned int cpu;

	if (size < sizeof(long) || size > sizeof(mask))
		size = min(size, sizeof(mask));
	for_each_online_cpu(cpu)
		if (cpu < size * 8)
			mask[cpu / 64] |= 1UL << (cpu % 64);
	if (clear_user((void __user *)ctx->args[4], ctx->args[3]) ||
	    copy_to_user((void __user *)ctx->args[4], mask, size))
		return -EFAULT;
	return 0;
}

static long freebsd_sys_seteuid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresuid, -1, ctx->args[0], -1);
}

static long freebsd_sys_setegid(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_setresgid, -1, ctx->args[0], -1);
}

/*
 * Time
 */
static int freebsd_clockid(unsigned int id)
{
	switch (id) {
	case 0: case 9: case 10:	return CLOCK_REALTIME;
	case 4: case 11: case 12:	return CLOCK_MONOTONIC;
	case 5: case 7: case 8:		return CLOCK_BOOTTIME;
	case 13:			return CLOCK_REALTIME_COARSE;
	case 1: case 2: case 15:	return CLOCK_PROCESS_CPUTIME_ID;
	case 14:			return CLOCK_THREAD_CPUTIME_ID;
	}
	return -1;
}

static long freebsd_sys_clock_gettime(struct abi_ctx *ctx)
{
	int id = freebsd_clockid(ctx->args[0]);

	if (id < 0)
		return -EINVAL;
	return abi_bsd_clock(ctx, false, id, ctx->args[1]);
}

static long freebsd_sys_clock_getres(struct abi_ctx *ctx)
{
	int id = freebsd_clockid(ctx->args[0]);

	if (id < 0)
		return -EINVAL;
	return abi_bsd_clock(ctx, true, id, ctx->args[1]);
}

/* ppoll(fds, nfds, const struct timespec *ts, const sigset_t *set) */
static long freebsd_sys_ppoll(struct abi_ctx *ctx)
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

/* pselect(nd, in, ou, ex, const struct timespec *ts, const sigset_t *sm) */
static long freebsd_sys_pselect(struct abi_ctx *ctx)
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

static long freebsd_sys_clock_settime(struct abi_ctx *ctx)
{
	int id = freebsd_clockid(ctx->args[0]);

	if (id < 0)
		return -EINVAL;
	return abi_bsd_clock_settime(ctx, id, ctx->args[1]);
}

/*
 * siginfo: { signo, errno, code, pid, uid, status, addr, value, ... },
 * 64 bytes in a 32-bit program and 80 in a 64-bit one
 */
static const int freebsd_si_codes[] = {
	0x10001, 0x10002, 0x10003, 0x10005, 0x10004, 0x10007, 0x10006
};

static int freebsd_siput(struct abi_ctx *ctx, void __user *u,
			 const struct abi_bsd_si *si)
{
	s32 w[6] = { si->sig, si->errno_,
		     abi_bsd_si_code(si->code, freebsd_si_codes),
		     si->pid, si->uid, si->sig == 20 ? si->status : 0 };
	u8 b[80] = { };
	bool w32 = abi_user32(ctx->regs);

	memcpy(b, w, sizeof(w));
	if (w32) {
		u32 v = si->value;

		memcpy(b + 28, &v, 4);
	} else {
		memcpy(b + 32, &si->value, 8);
	}
	return copy_to_user(u, b, w32 ? 64 : 80) ? -EFAULT : 0;
}

/* sigtimedwait(set, info, timeout), sigwaitinfo(set, info) */
static long freebsd_sys_sigtimedwait(struct abi_ctx *ctx)
{
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return -EFAULT;
	return abi_bsd_sigtimedwait(ctx, abi_bsd_sigset_to_linux(set),
				    ctx->args[1], ctx->args[2], freebsd_siput);
}

static long freebsd_sys_sigwaitinfo(struct abi_ctx *ctx)
{
	ctx->args[2] = 0;
	return freebsd_sys_sigtimedwait(ctx);
}

/*
 * sigwait(const sigset_t *set, int *sig): the error is the result (0,
 * EINTR, ...), not errno
 */
static long freebsd_sigwait_post(struct abi_ctx *ctx, long ret)
{
	if (abi_is_error(ret))
		return abi_errno(ctx->pers, ret);
	return put_user(abi_bsd_sig_from_linux(ret),
			(int __user *)ctx->args[1]) ? EFAULT : 0;
}

static long freebsd_sys_sigwait(struct abi_ctx *ctx)
{
	u64 __user *gset = abi_gap_sigset(ctx);
	u32 set[4];

	if (copy_from_user(set, (void __user *)ctx->args[0], sizeof(set)))
		return EFAULT;
	if (abi_put_lsigset(ctx, abi_bsd_sigset_to_linux(set), gset))
		return EFAULT;
	ctx->post = freebsd_sigwait_post;
	ctx->flags |= ABI_F_NORESTART;
	return abi_native4(ctx, abi_user32(ctx->regs) ? ABI_NR_I386 + 421 :
			   __NR_rt_sigtimedwait, (unsigned long)gset, 0, 0,
			   ABI_SIGSET_SIZE);
}

/* ktimer_create(clockid, struct sigevent *evp, int *timerid) */
static long freebsd_sys_ktimer_create(struct abi_ctx *ctx)
{
	int id = freebsd_clockid(ctx->args[0]);

	if (id < 0)
		return -EINVAL;
	return abi_bsd_timer_create(ctx, id, ctx->args[1], ctx->args[2]);
}

#define S(nr)	[FREEBSD_SYS_##nr]

const struct abi_sysent freebsd_sysent[] = {
	/* processes */
	S(_exit)	= ABI_EMUL("exit", 1, bsd_sys_exit),
	S(fork)		= ABI_EMUL("fork", 0, bsd_sys_fork),
	S(pdfork)	= ABI_EMUL("pdfork", 2, freebsd_sys_pdfork),
	S(pdkill)	= ABI_EMUL("pdkill", 2, freebsd_sys_pdkill),
	S(pdgetpid)	= ABI_EMUL("pdgetpid", 2, freebsd_sys_pdgetpid),
	S(vfork)	= ABI_EMUL("vfork", 0, bsd_sys_vfork),
	S(execve)	= ABI_PASS("execve", 3, __NR_execve),
	S(wait4)	= ABI_EMUL("wait4", 4, bsd_sys_wait4),
	S(wait6)	= ABI_EMUL("wait6", 6, freebsd_sys_wait6),
	S(getpid)	= ABI_PASS("getpid", 0, __NR_getpid),
	S(getppid)	= ABI_PASS("getppid", 0, __NR_getppid),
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
	S(seteuid)	= ABI_EMUL("seteuid", 1, freebsd_sys_seteuid),
	S(setegid)	= ABI_EMUL("setegid", 1, freebsd_sys_setegid),
	S(setreuid)	= ABI_PASS("setreuid", 2, __NR_setreuid),
	S(setregid)	= ABI_PASS("setregid", 2, __NR_setregid),
	S(setresuid)	= ABI_PASS("setresuid", 3, __NR_setresuid),
	S(setresgid)	= ABI_PASS("setresgid", 3, __NR_setresgid),
	S(getresuid)	= ABI_PASS("getresuid", 3, __NR_getresuid),
	S(getresgid)	= ABI_PASS("getresgid", 3, __NR_getresgid),
	S(getgroups)	= ABI_PASS("getgroups", 2, __NR_getgroups),
	S(setgroups)	= ABI_PASS("setgroups", 2, __NR_setgroups),
	S(freebsd14_getgroups) = ABI_PASS("getgroups", 2, __NR_getgroups),
	S(freebsd14_setgroups) = ABI_PASS("setgroups", 2, __NR_setgroups),
	S(uuidgen)	= ABI_EMUL("uuidgen", 2, freebsd_sys_uuidgen),
	S(kenv)		= ABI_EMUL("kenv", 4, freebsd_sys_kenv),
	/* Capsicum: limits are accepted, capability mode is not available */
	S(cap_enter)	= ABI_EMUL("cap_enter", 0, bsd_sys_nosys),
	S(cap_getmode)	= ABI_EMUL("cap_getmode", 1, bsd_sys_nosys),
	S(cap_rights_limit) = ABI_EMUL("cap_rights_limit", 2, bsd_sys_zero),
	S(cap_ioctls_limit) = ABI_EMUL("cap_ioctls_limit", 3, bsd_sys_zero),
	S(cap_fcntls_limit) = ABI_EMUL("cap_fcntls_limit", 2, bsd_sys_zero),
	S(getlogin)	= ABI_EMUL("getlogin", 2, bsd_sys_getlogin),
	S(issetugid)	= ABI_EMUL("issetugid", 0, bsd_sys_zero),
	S(umask)	= ABI_PASS("umask", 1, __NR_umask),
	S(getrlimit)	= ABI_EMUL("getrlimit", 2, bsd_sys_getrlimit),
	S(setrlimit)	= ABI_EMUL("setrlimit", 2, bsd_sys_setrlimit),
	S(getrusage)	= ABI_EMUL("getrusage", 2, bsd_sys_getrusage),
	S(setpriority)	= ABI_PASS("setpriority", 3, __NR_setpriority),
	S(sched_yield)	= ABI_PASS("sched_yield", 0, __NR_sched_yield),
	S(sysarch)	= ABI_EMUL("sysarch", 2, freebsd_sys_sysarch),
	S(__sysctl)	= ABI_EMUL("__sysctl", 6, freebsd_sys_sysctl),
	S(__sysctlbyname) = ABI_EMUL("__sysctlbyname", 6, freebsd_sys_sysctlbyname),
	S(thr_self)	= ABI_EMUL("thr_self", 1, freebsd_sys_thr_self),
	S(thr_exit)	= ABI_EMUL("thr_exit", 1, freebsd_sys_thr_exit),
	S(thr_new)	= ABI_EMUL("thr_new", 2, freebsd_sys_thr_new_entry),
	S(thr_kill2)	= ABI_EMUL("thr_kill2", 3, freebsd_sys_thr_kill2),
	S(thr_suspend)	= ABI_EMUL("thr_suspend", 1, freebsd_sys_thr_suspend),
	S(thr_wake)	= ABI_EMUL("thr_wake", 1, freebsd_sys_thr_wake),
	S(thr_set_name)	= ABI_EMUL("thr_set_name", 2, bsd_sys_zero),
	S(rtprio_thread) = ABI_EMUL("rtprio_thread", 3, bsd_sys_zero),
	S(cpuset_setaffinity) = ABI_EMUL("cpuset_setaffinity", 5, bsd_sys_zero),
	S(getcontext)	= ABI_EMUL("getcontext", 1, freebsd_sys_getcontext),
	S(thr_kill)	= ABI_EMUL("thr_kill", 2, freebsd_sys_thr_kill),
	S(_umtx_op)	= ABI_EMUL("_umtx_op", 5, freebsd_sys_umtx_op),
	S(cpuset_getaffinity) = ABI_EMUL("cpuset_getaffinity", 5,
					 freebsd_sys_cpuset_getaffinity),
	S(utrace)	= ABI_EMUL("utrace", 2, bsd_sys_zero),
	S(sigfastblock)	= ABI_EMUL("sigfastblock", 2, bsd_sys_zero),

	/* signals */
	S(kill)		= ABI_EMUL("kill", 2, bsd_sys_kill),
	S(sigaction)	= ABI_EMUL("sigaction", 3, freebsd_sys_sigaction),
	S(sigprocmask)	= ABI_EMUL("sigprocmask", 3, bsd_sys_sigprocmask_set),
	S(sigsuspend)	= ABI_EMUL("sigsuspend", 1, freebsd_sys_sigsuspend),
	S(sigpending)	= ABI_EMUL("sigpending", 1, freebsd_sys_sigpending),
	S(sigaltstack)	= ABI_EMUL("sigaltstack", 2, bsd_sys_sigaltstack),
	S(sigreturn)	= ABI_EMUL("sigreturn", 1, freebsd_sys_sigreturn),
	S(setcontext)	= ABI_EMUL("setcontext", 1, freebsd_sys_sigreturn),

	/* sockets */
	S(socket)	= ABI_EMUL("socket", 3, bsd_sys_socket),
	S(accept4)	= ABI_EMUL("accept4", 4, bsd_sys_accept4),
	BSD_SOCKET_SYSENT(FREEBSD_SYS_),

	/* files */
	S(read)		= ABI_PASS("read", 3, __NR_read),
	S(write)	= ABI_EMUL("write", 3, bsd_sys_write),
	S(readv)	= ABI_PASS("readv", 3, __NR_readv),
	S(writev)	= ABI_EMUL("writev", 3, bsd_sys_writev),
	S(pread)	= ABI_PASS("pread", 4, __NR_pread64),
	S(pwrite)	= ABI_PASS("pwrite", 4, __NR_pwrite64),
	S(open)		= ABI_EMUL("open", 3, bsd_sys_open),
	S(break)	= ABI_EMUL("break", 1, bsd_sys_obreak),
	S(openat)	= ABI_EMUL("openat", 4, bsd_sys_openat),
	S(close)	= ABI_EMUL("close", 1, bsd_sys_close),
	S(close_range)	= ABI_EMUL("close_range", 3, freebsd_sys_close_range),
	S(kqueue)	= ABI_EMUL("kqueue", 0, freebsd_sys_kqueue),
	S(kqueuex)	= ABI_EMUL("kqueuex", 1, freebsd_sys_kqueuex),
	S(kevent)	= ABI_EMUL("kevent", 6, freebsd_sys_kevent),
	S(freebsd11_kevent) = ABI_EMUL("freebsd11_kevent", 6, freebsd_sys_kevent11),
	S(freebsd12_closefrom)	= ABI_EMUL("closefrom", 1, freebsd_sys_closefrom),
	S(dup)		= ABI_PASS("dup", 1, __NR_dup),
	S(dup2)		= ABI_EMUL("dup2", 2, bsd_sys_dup2),
	S(freebsd10_pipe) = ABI_EMUL("pipe", 0, bsd_sys_pipe),
	S(pipe2)	= ABI_EMUL("pipe2", 2, bsd_sys_pipe2),
	S(fcntl)	= ABI_EMUL("fcntl", 3, freebsd_sys_fcntl),
	S(ioctl)	= ABI_EMUL("ioctl", 3, bsd_sys_ioctl),
	S(lseek)	= ABI_EMUL("lseek", 3, bsd_sys_lseek),
	S(truncate)	= ABI_PASS("truncate", 2, __NR_truncate),
	S(ftruncate)	= ABI_PASS("ftruncate", 2, __NR_ftruncate),
	S(fsync)	= ABI_PASS("fsync", 1, __NR_fsync),
	S(fdatasync)	= ABI_PASS("fdatasync", 1, __NR_fdatasync),
	S(sync)		= ABI_PASS("sync", 0, __NR_sync),
	S(flock)	= ABI_PASS("flock", 2, __NR_flock),
	S(fstat)	= ABI_EMUL("fstat", 2, freebsd_sys_fstat),
	S(fstatat)	= ABI_EMUL("fstatat", 4, freebsd_sys_fstatat),
	S(statfs)	= ABI_EMUL("statfs", 2, freebsd_sys_statfs),
	S(fstatfs)	= ABI_EMUL("fstatfs", 2, freebsd_sys_fstatfs),
	S(getdirentries) = ABI_EMUL("getdirentries", 4, freebsd_sys_getdirentries),
	S(access)	= ABI_EMUL("access", 2, bsd_sys_access),
	S(eaccess)	= ABI_EMUL("eaccess", 2, bsd_sys_access),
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
	S(mkfifo)	= ABI_EMUL("mkfifo", 2, freebsd_sys_mkfifo),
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
	S(__acl_get_fd)	= ABI_EMUL("__acl_get_fd", 3, freebsd_sys_eopnotsupp),
	S(__acl_get_file) = ABI_EMUL("__acl_get_file", 3, freebsd_sys_eopnotsupp),
	S(__acl_get_link) = ABI_EMUL("__acl_get_link", 3, freebsd_sys_eopnotsupp),
	S(__acl_aclcheck_fd) = ABI_EMUL("__acl_aclcheck_fd", 3, freebsd_sys_eopnotsupp),
	S(utimensat)	= ABI_EMUL("utimensat", 4, bsd_sys_utimensat),
	S(pathconf)	= ABI_EMUL("pathconf", 2, freebsd_sys_pathconf),
	S(lpathconf)	= ABI_EMUL("lpathconf", 2, freebsd_sys_pathconf),
	S(fpathconf)	= ABI_EMUL("fpathconf", 2, freebsd_sys_pathconf),
	S(__realpathat)	= ABI_EMUL("__realpathat", 5, freebsd_sys_realpathat),
	S(copy_file_range) = ABI_EMUL("copy_file_range", 6, freebsd_sys_copy_file_range),
	S(getdtablesize) = ABI_EMUL("getdtablesize", 0, bsd_sys_getdtablesize),
	S(extattr_get_file) = ABI_EMUL("extattr_get_file", 5, freebsd_sys_eopnotsupp),
	S(extattr_get_link) = ABI_EMUL("extattr_get_link", 5, freebsd_sys_eopnotsupp),
	S(extattr_get_fd) = ABI_EMUL("extattr_get_fd", 5, freebsd_sys_eopnotsupp),
	S(extattr_list_file) = ABI_EMUL("extattr_list_file", 4, freebsd_sys_eopnotsupp),
	S(extattr_list_link) = ABI_EMUL("extattr_list_link", 4, freebsd_sys_eopnotsupp),
	S(extattr_list_fd) = ABI_EMUL("extattr_list_fd", 4, freebsd_sys_eopnotsupp),

	/* memory */
	S(mmap)		= ABI_EMUL("mmap", 6, freebsd_sys_mmap),
	S(munmap)	= ABI_EMUL("munmap", 2, abi_bsd_sys_munmap),
	S(mprotect)	= ABI_EMUL("mprotect", 3, bsd_sys_mprotect),
	S(madvise)	= ABI_EMUL("madvise", 3, bsd_sys_madvise),
	S(msync)	= ABI_EMUL("msync", 3, freebsd_sys_msync),
	S(minherit)	= ABI_EMUL("minherit", 3, bsd_sys_zero),
	S(mlock)	= ABI_PASS("mlock", 2, __NR_mlock),
	S(munlock)	= ABI_PASS("munlock", 2, __NR_munlock),

	/* time and polling */
	S(gettimeofday)	= ABI_EMUL("gettimeofday", 2, bsd_sys_gettimeofday),
	S(clock_gettime) = ABI_EMUL("clock_gettime", 2, freebsd_sys_clock_gettime),
	S(clock_getres)	= ABI_EMUL("clock_getres", 2, freebsd_sys_clock_getres),
	S(nanosleep)	= ABI_EMUL("nanosleep", 2, bsd_sys_nanosleep),
	S(getitimer)	= ABI_EMUL("getitimer", 2, bsd_sys_getitimer),
	S(setitimer)	= ABI_EMUL("setitimer", 3, bsd_sys_setitimer),
	S(select)	= ABI_EMUL("select", 5, bsd_sys_select),
	S(pselect)	= ABI_EMUL("pselect", 6, freebsd_sys_pselect),
	S(clock_settime) = ABI_EMUL("clock_settime", 2, freebsd_sys_clock_settime),
	S(settimeofday)	= ABI_EMUL("settimeofday", 2, bsd_sys_settimeofday),
	S(utimes)	= ABI_EMUL("utimes", 2, bsd_sys_utimes),
	S(getfsstat)	= ABI_EMUL("getfsstat", 3, freebsd_sys_getfsstat),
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
	S(lutimes)	= ABI_EMUL("lutimes", 2, bsd_sys_lutimes),
	S(futimes)	= ABI_EMUL("futimes", 2, bsd_sys_futimes),
	S(sigtimedwait)	= ABI_EMUL("sigtimedwait", 3, freebsd_sys_sigtimedwait),
	S(sigwaitinfo)	= ABI_EMUL("sigwaitinfo", 2, freebsd_sys_sigwaitinfo),
	S(sigwait)	= ABI_EMUL("sigwait", 2, freebsd_sys_sigwait),
	S(ktimer_create) = ABI_EMUL("ktimer_create", 3, freebsd_sys_ktimer_create),
	S(ktimer_delete) = ABI_PASS("ktimer_delete", 1, __NR_timer_delete),
	S(ktimer_settime) = ABI_EMUL("ktimer_settime", 4, bsd_sys_timer_settime),
	S(ktimer_gettime) = ABI_EMUL("ktimer_gettime", 2, bsd_sys_timer_gettime),
	S(ktimer_getoverrun) = ABI_PASS("ktimer_getoverrun", 1, __NR_timer_getoverrun),
	S(poll)		= ABI_PASS("poll", 3, __NR_poll),
	S(ppoll)	= ABI_EMUL("ppoll", 4, freebsd_sys_ppoll),
	S(getrandom)	= ABI_PASS("getrandom", 3, __NR_getrandom),
};

const unsigned int freebsd_nsysent = ARRAY_SIZE(freebsd_sysent);
