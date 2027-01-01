// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - system call table
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/falloc.h>
#include <linux/compat.h>
#include <linux/file.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/namei.h>
#include <linux/mman.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/kdev_t.h>
#include <linux/utsname.h>
#include <linux/cpumask.h>
#include <linux/termios.h>
#include <linux/resource.h>
#include <linux/sched/signal.h>
#include <asm/unistd.h>
#ifdef CONFIG_X86_64
#include <asm/unistd_32_ia32.h>
#include <asm/prctl.h>
#endif
#include <asm/ioctls.h>

#include "illumos.h"

#define IL_RELEASE	"5.11"
#define IL_VERSION	"illumos-abiemu"

static long il_zero(struct abi_ctx *ctx) { return 0; }

/*
 * Flags
 */
static const struct { unsigned int il, lx; } il_oflags[] = {
	{ 0x000004, O_NDELAY }, { 0x000008, O_APPEND }, { 0x000010, O_SYNC },
	{ 0x000040, O_DSYNC }, { 0x000080, O_NONBLOCK }, { 0x000100, O_CREAT },
	{ 0x000200, O_TRUNC }, { 0x000400, O_EXCL }, { 0x000800, O_NOCTTY },
	{ 0x002000, O_LARGEFILE }, { 0x020000, O_NOFOLLOW },
	{ 0x200000, O_PATH }, { 0x800000, O_CLOEXEC },
	{ 0x1000000, O_DIRECTORY }, { 0x2000000, O_DIRECT },
};

static unsigned int il_oflags_to_linux(unsigned int f)
{
	unsigned int out = f & 3;
	int i;

	for (i = 0; i < ARRAY_SIZE(il_oflags); i++)
		if (f & il_oflags[i].il)
			out |= il_oflags[i].lx;
	return out;
}

unsigned int il_oflags_from_linux(unsigned int f)
{
	unsigned int out = f & 3;
	int i;

	for (i = 0; i < ARRAY_SIZE(il_oflags); i++)
		if ((f & il_oflags[i].lx) == il_oflags[i].lx && il_oflags[i].lx)
			out |= il_oflags[i].il;
	return out;
}

/* AT_REMOVEDIR 1, AT_EACCESS 4, AT_SYMLINK_NOFOLLOW 0x1000, _FOLLOW 0x2000 */
static unsigned int il_atflags(unsigned int f)
{
	return ((f & 0x0001) ? AT_REMOVEDIR : 0) |
	       ((f & 0x0004) ? AT_EACCESS : 0) |
	       ((f & 0x1000) ? AT_SYMLINK_NOFOLLOW : 0) |
	       ((f & 0x2000) ? AT_SYMLINK_FOLLOW : 0);
}

/*
 * Processes and identity
 */
static long il_getpid(struct abi_ctx *ctx)
{
	pid_t ppid;

	rcu_read_lock();
	ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
	rcu_read_unlock();
	illumos_retval2(ctx, ppid);
	return task_tgid_vnr(current);
}

static long il_getuid(struct abi_ctx *ctx)
{
	illumos_retval2(ctx, from_kuid_munged(current_user_ns(), current_euid()));
	return from_kuid_munged(current_user_ns(), current_uid());
}

static long il_getgid(struct abi_ctx *ctx)
{
	illumos_retval2(ctx, from_kgid_munged(current_user_ns(), current_egid()));
	return from_kgid_munged(current_user_ns(), current_gid());
}

static long il_exit(struct abi_ctx *ctx)
{
	return abi_native1(ctx, __NR_exit_group, ctx->args[0]);
}

static long il_fork_post(struct abi_ctx *ctx, long ret)
{
	if (!abi_is_error(ret))
		illumos_retval2(ctx, 0);
	return ret;
}

/*
 * vfork: a native one, unless the process is traced with inherit-on-fork
 * (truss -f): then the parent must stop at the exit before it waits for
 * the child (ilctl_vfwait()), so the wait is ours.
 */
static long il_vfork_common(struct abi_ctx *ctx)
{
	if (!ilctl_inherits())
		return abi_native0(ctx, __NR_vfork);
	ctx->flags |= IL_F_VFORK;
	return abi_native5(ctx, __NR_clone, CLONE_VM | SIGCHLD, 0, 0, 0, 0);
}

/* forksys(int subcode, int flags): 0 forkx, 1 forkallx, 2 vforkx */
static long il_forksys(struct abi_ctx *ctx)
{
	ctx->post = il_fork_post;
	if (ctx->args[0] == 2)
		return il_vfork_common(ctx);
	return abi_native0(ctx, __NR_fork);
}

static long il_vfork(struct abi_ctx *ctx)
{
	ctx->post = il_fork_post;
	return il_vfork_common(ctx);
}

/* pgrpsys(int subcode, ...) */
static long il_pgrpsys(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	case 0: return abi_native0(ctx, __NR_getpgrp);
	case 1: return abi_native2(ctx, __NR_setpgid, 0, 0);	/* setpgrp */
	case 2: return abi_native1(ctx, __NR_getsid, ctx->args[1]);
	case 3: return abi_native0(ctx, __NR_setsid);
	case 4: return abi_native1(ctx, __NR_getpgid, ctx->args[1]);
	case 5: return abi_native2(ctx, __NR_setpgid, ctx->args[1], ctx->args[2]);
	}
	return -EINVAL;
}

/* lwp_private(int op, int which, uintptr_t base) */
#ifdef CONFIG_X86_64
static long il_lwp_private_post(struct abi_ctx *ctx, long ret)
{
	unsigned long v;

	if (ret)
		return ret;
	return get_user(v, (unsigned long __user *)ctx->priv[0]) ? -EFAULT : v;
}
#endif

static long il_lwp_private(struct abi_ctx *ctx)
{
#ifdef CONFIG_X86_64
	bool gs = ctx->args[1] == 1;

	if (ctx->args[0] == 0)
		return abi_native2(ctx, __NR_arch_prctl,
				   gs ? ARCH_SET_GS : ARCH_SET_FS, ctx->args[2]);
	if (ctx->args[0] == 1) {
		void __user *g = abi_gap(ctx, sizeof(long));

		ctx->priv[0] = (unsigned long)g;
		ctx->post = il_lwp_private_post;
		return abi_native2(ctx, __NR_arch_prctl,
				   gs ? ARCH_GET_GS : ARCH_GET_FS,
				   (unsigned long)g);
	}
#endif
	/* sparc: libc keeps the thread pointer in %g7 itself */
	return -EINVAL;
}

/*
 * Resource limits: RLIM_INFINITY is (rlim_t)-3
 */
#define IL_RLIM_INFINITY	((u64)-3)

static int il_rlimit(unsigned int r)
{
	static const signed char map[] = {
		RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK,
		RLIMIT_CORE, RLIMIT_NOFILE, RLIMIT_AS,
	};

	return r < ARRAY_SIZE(map) ? map[r] : -1;
}

static long il_getrlimit_post(struct abi_ctx *ctx, long ret)
{
	struct rlimit __user *u = (void __user *)ctx->args[1];
	struct rlimit r;

	if (ret)
		return ret;
	if (copy_from_user(&r, u, sizeof(r)))
		return -EFAULT;
	if (r.rlim_cur == RLIM_INFINITY)
		r.rlim_cur = IL_RLIM_INFINITY;
	if (r.rlim_max == RLIM_INFINITY)
		r.rlim_max = IL_RLIM_INFINITY;
	return copy_to_user(u, &r, sizeof(r)) ? -EFAULT : 0;
}

static long il_getrlimit(struct abi_ctx *ctx)
{
	int r = il_rlimit(ctx->args[0]);

	if (r < 0)
		return -EINVAL;
	ctx->post = il_getrlimit_post;
	return abi_native2(ctx, __NR_getrlimit, r, ctx->args[1]);
}

static long il_setrlimit(struct abi_ctx *ctx)
{
	int r = il_rlimit(ctx->args[0]);
	struct rlimit __user *g;
	struct rlimit rl;

	if (r < 0)
		return -EINVAL;
	if (copy_from_user(&rl, (void __user *)ctx->args[1], sizeof(rl)))
		return -EFAULT;
	if (rl.rlim_cur == IL_RLIM_INFINITY)
		rl.rlim_cur = RLIM_INFINITY;
	if (rl.rlim_max == IL_RLIM_INFINITY)
		rl.rlim_max = RLIM_INFINITY;
	g = abi_gap(ctx, sizeof(rl));
	if (copy_to_user(g, &rl, sizeof(rl)))
		return -EFAULT;
	return abi_native2(ctx, __NR_setrlimit, r, (unsigned long)g);
}

/*
 * System information
 */
static long il_put_str(void __user *buf, size_t len, const char *s)
{
	size_t n = strlen(s) + 1;

	if (len && copy_to_user(buf, s, min(n, len)))
		return -EFAULT;
	if (len && len < n && put_user(0, (char __user *)buf + len - 1))
		return -EFAULT;
	return n;
}

/* the machine, as an illumos kernel names it */
#ifdef ABI_ARCH_SPARC
#define IL_MACHINE	"sun4u"
#define IL_ARCH32	"sparc"
#define IL_ARCH64	"sparcv9"
#define IL_ISALIST	"sparcv9+vis sparcv9 sparcv8plus+vis sparcv8plus " \
			"sparcv8 sparcv8-fsmuld sparcv7 sparc"
#else
#define IL_MACHINE	"i86pc"
#define IL_ARCH32	"i386"
#define IL_ARCH64	"amd64"
#define IL_ISALIST	"amd64 pentium_pro+mmx pentium_pro pentium+mmx " \
			"pentium i486 i386 i86"
#endif

/*
 * machine=: the machine (and platform) name to report.  ld.so.1 picks
 * libc's machine-specific routines by it; on sparc64 QEMU, whose
 * guests lose the VIS %gsr register now and then (native Linux
 * programs too), the sun4u ones copy memory wrongly, and a name with
 * no such routines ("sun4") makes libc use its generic ones.
 */
static char *machine = IL_MACHINE;
module_param(machine, charp, 0444);
MODULE_PARM_DESC(machine, "machine name for uname and systeminfo (default " IL_MACHINE ")");

const char *illumos_machine(void)
{
	return machine;
}

/* uname(struct utsname *): five fields of 257 bytes */
static long il_uname(struct abi_ctx *ctx)
{
	char __user *u = (char __user *)ctx->args[0];
	const char *f[5] = { "SunOS", utsname()->nodename, IL_RELEASE,
			     IL_VERSION, machine };
	int i;

	for (i = 0; i < 5; i++)
		if (il_put_str(u + 257 * i, 257, f[i]) < 0)
			return -EFAULT;
	return 1;
}

/* systeminfo(int command, char *buf, long count) */
static long il_systeminfo(struct abi_ctx *ctx)
{
	void __user *buf = (void __user *)ctx->args[1];
	size_t len = ctx->args[2];
	const char *s;

	switch ((int)ctx->args[0]) {
	case 1:		s = "SunOS"; break;
	case 2:		s = utsname()->nodename; break;
	case 3:		s = IL_RELEASE; break;
	case 4:		s = IL_VERSION; break;
	case 5:		s = machine; break;	/* SI_MACHINE */
	case 6:		s = IL_ARCH32; break;	/* SI_ARCHITECTURE */
	case 7:		s = "0"; break;
	case 8:		s = "abiemu"; break;
	case 9:		s = utsname()->domainname; break;
	case 513:	s = machine; break;	/* SI_PLATFORM */
	case 514:	s = IL_ISALIST; break;
	case 516:	s = IL_ARCH32; break;
	case 517:
	case 518:	s = IL_ARCH64; break;
	case 519:	/* SI_ARCHITECTURE_NATIVE: the caller's own */
		s = abi_user32(ctx->regs) ? IL_ARCH32 : IL_ARCH64;
		break;
	case 520:	s = "64"; break;
	default:	return -EINVAL;
	}
	return il_put_str(buf, len, s);
}

/* sysconfig(int name) */
static long il_sysconfig(struct abi_ctx *ctx)
{
	switch ((int)ctx->args[0]) {
	/* ngroups_max: it sizes a ucred_t, which libproc's Psyscall() takes
	 * only up to 4 KiB (Linux's 65536 is far too many); illumos has 16 */
	case 2:		return 256;
	case 3:		return task_rlimit(current, RLIMIT_NPROC);
	case 4:		return rlimit(RLIMIT_NOFILE);
	case 5:		return 200112;			/* _POSIX_VERSION */
	case 6:		return PAGE_SIZE;
	case 7:
	case 10:	return USER_HZ;
	case 8:		return 600;			/* _XOPEN_VERSION */
	case 11:
	case 45:	return num_possible_cpus();
	case 12:	return num_online_cpus();
	case 13:	return 4096;			/* AIO_LISTIO_MAX */
	case 14:	return -1;			/* AIO_MAX: no limit */
	case 15:	return 0;			/* AIO_PRIO_DELTA_MAX */
	case 16:	return INT_MAX;			/* DELAYTIMER_MAX */
	case 17:	return -1;			/* MQ_OPEN_MAX: no limit */
	case 18:	return 32;			/* MQ_PRIO_MAX */
	case 19:	return SIGRTMAX - SIGRTMIN - 1;
	case 20:	return INT_MAX;			/* SEM_NSEMS_MAX */
	case 21:	return INT_MAX;			/* SEM_VALUE_MAX */
	case 22:	return min_t(u64, rlimit(RLIMIT_SIGPENDING), INT_MAX);
	case 23:	return 42;			/* SIGRTMIN */
	case 24:	return 73;			/* SIGRTMAX */
	case 25:	return IL_TIMER_MAX;
	case 26:
	case 27:	return totalram_pages();
	case 42:	return PID_MAX_DEFAULT;
	case 43:	return PROT_READ | PROT_WRITE;	/* _CONFIG_STACK_PROT */
	}
	return -EINVAL;
}

/* getpagesizes(size_t *buf, int nelem) */
static long il_getpagesizes(struct abi_ctx *ctx)
{
	if (!ctx->args[0] || !ctx->args[1])
		return 1;
	return put_user((unsigned long)PAGE_SIZE,
			(unsigned long __user *)ctx->args[0]) ? -EFAULT : 1;
}

/*
 * Files
 */
static long il_open(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_openat, AT_FDCWD, ctx->args[0],
			   il_oflags_to_linux(ctx->args[1]), ctx->args[2]);
}

static long il_openat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_openat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], il_oflags_to_linux(ctx->args[2]),
			   ctx->args[3]);
}

static long il_unlinkat(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_unlinkat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], il_atflags(ctx->args[2]) & AT_REMOVEDIR);
}

static long il_mkdirat(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_mkdirat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], ctx->args[2]);
}

static long il_mknodat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_mknodat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], ctx->args[2], ctx->args[3]);
}

static long il_renameat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_renameat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], illumos_dirfd(ctx->args[2]),
			   ctx->args[3]);
}

static long il_readlinkat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_readlinkat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], ctx->args[2], ctx->args[3]);
}

static long il_symlinkat(struct abi_ctx *ctx)	/* (target, fd, path) */
{
	return abi_native3(ctx, __NR_symlinkat, ctx->args[0],
			   illumos_dirfd(ctx->args[1]), ctx->args[2]);
}

static long il_faccessat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_faccessat2, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], ctx->args[2],
			   il_atflags(ctx->args[3]) & AT_EACCESS);
}

/* fchownat(fd, path, uid, gid, flag); path NULL means fd */
static long il_fchownat(struct abi_ctx *ctx)
{
	if (!ctx->args[1])
		return abi_native3(ctx, __NR_fchown, ctx->args[0],
				   ctx->args[2], ctx->args[3]);
	return abi_native5(ctx, __NR_fchownat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1], ctx->args[2], ctx->args[3],
			   il_atflags(ctx->args[4]) & AT_SYMLINK_NOFOLLOW);
}

static long il_getcwd_post(struct abi_ctx *ctx, long ret)
{
	return ret > 0 ? 0 : ret;
}

static long il_getcwd(struct abi_ctx *ctx)
{
	ctx->post = il_getcwd_post;
	return abi_native2(ctx, __NR_getcwd, ctx->args[0], ctx->args[1]);
}

/* struct stat for LP64: illumos dev_t is major << 32 | minor */
struct illumos_stat {
	u64	st_dev;
	u64	st_ino;
	u32	st_mode;
	u32	st_nlink;
	u32	st_uid;
	u32	st_gid;
	u64	st_rdev;
	s64	st_size;
	struct __kernel_timespec st_atim, st_mtim, st_ctim;
	s32	st_blksize;
	s64	st_blocks;
	char	st_fstype[16];
};

static u64 il_dev(dev_t d)
{
	return ((u64)MAJOR(d) << 32) | MINOR(d);
}

static const char *il_fstype(dev_t d)
{
	return illumos_is_proc_dev(d) ? "proc" :
	       illumos_is_door_dev(d) ? "doorfs" : "zfs";
}

static long il_put_stat(const struct kstat *k, void __user *u)
{
	struct illumos_stat st;

	memset(&st, 0, sizeof(st));
	st.st_dev = il_dev(k->dev);
	st.st_ino = k->ino;
	st.st_mode = k->mode;
	if (illumos_is_door_dev(k->dev))
		st.st_mode = (k->mode & ~S_IFMT) | 0xd000;	/* S_IFDOOR */
	st.st_nlink = k->nlink;
	st.st_uid = from_kuid_munged(current_user_ns(), k->uid);
	st.st_gid = from_kgid_munged(current_user_ns(), k->gid);
	st.st_rdev = il_dev(k->rdev);
	st.st_size = k->size;
	st.st_atim = (struct __kernel_timespec){ k->atime.tv_sec, k->atime.tv_nsec };
	st.st_mtim = (struct __kernel_timespec){ k->mtime.tv_sec, k->mtime.tv_nsec };
	st.st_ctim = (struct __kernel_timespec){ k->ctime.tv_sec, k->ctime.tv_nsec };
	st.st_blksize = k->blksize;
	st.st_blocks = k->blocks;
	strscpy(st.st_fstype, il_fstype(k->dev), sizeof(st.st_fstype));
	return copy_to_user(u, &st, sizeof(st)) ? -EFAULT : 0;
}

/*
 * statvfs(path, statvfs_t *), fstatvfs(fd, statvfs_t *).  f_fsid is the
 * 32 bit "compressed" dev (major << 18 | minor) even for LP64, as in
 * illumos; /etc/mnttab's dev= options (abiemu-chroot) match it.
 */
struct illumos_statvfs {
	u64	f_bsize, f_frsize, f_blocks, f_bfree, f_bavail;
	u64	f_files, f_ffree, f_favail, f_fsid;
	char	f_basetype[16];
	u64	f_flag, f_namemax;
	char	f_fstr[32];
};

static int il_fill_statvfs(const struct path *path, struct illumos_statvfs *s)
{
	struct illumos_statvfs sv;
	struct kstatfs kst;
	dev_t d = path->dentry->d_sb->s_dev;
	int err = vfs_statfs(path, &kst);

	if (err)
		return err;
	memset(&sv, 0, sizeof(sv));
	sv.f_bsize = kst.f_bsize;
	sv.f_frsize = kst.f_frsize ?: kst.f_bsize;
	sv.f_blocks = kst.f_blocks;
	sv.f_bfree = kst.f_bfree;
	sv.f_bavail = kst.f_bavail;
	sv.f_files = kst.f_files;
	sv.f_ffree = kst.f_ffree;
	sv.f_favail = kst.f_ffree;
	sv.f_fsid = ((u64)(MAJOR(d) & 0x3fff) << 18) | (MINOR(d) & 0x3ffff);
	strscpy(sv.f_basetype, il_fstype(d), sizeof(sv.f_basetype));
	if (kst.f_flags & ST_RDONLY)
		sv.f_flag |= 0x1;		/* ST_RDONLY */
	if (kst.f_flags & ST_NOSUID)
		sv.f_flag |= 0x2;		/* ST_NOSUID */
	sv.f_namemax = kst.f_namelen;
	*s = sv;
	return 0;
}

/*
 * 32-bit: statvfs32_t (32-bit counts; EOVERFLOW past them, as illumos'
 * cstatvfs32) and statvfs64_32_t (64-bit counts at 4 byte alignment).
 * wide = statvfs64.
 */
struct il_statvfs32 {
	u32	f_bsize, f_frsize;
	u32	f_blocks, f_bfree, f_bavail, f_files, f_ffree, f_favail;
	u32	f_fsid;
	char	f_basetype[16];
	u32	f_flag, f_namemax;
	char	f_fstr[32];
	u32	f_filler[16];
};
static_assert(sizeof(struct il_statvfs32) == 156);

struct il_statvfs64_32 {
	u32	f_bsize, f_frsize;
	u64	f_cnt[6];	/* blocks bfree bavail files ffree favail */
	u32	f_fsid;
	char	f_basetype[16];
	u32	f_flag, f_namemax;
	char	f_fstr[32];
	u32	f_filler[16];
} IL_PACK32;
static_assert(sizeof(struct il_statvfs64_32) ==
	      (IS_ENABLED(CONFIG_X86_64) ? 180 : 184));

static long il32_put_statvfs(const struct path *path, void __user *u,
			     bool wide)
{
	struct illumos_statvfs sv;
	u64 c[6];
	int i, err = il_fill_statvfs(path, &sv);

	if (err)
		return err;
	c[0] = sv.f_blocks; c[1] = sv.f_bfree; c[2] = sv.f_bavail;
	c[3] = sv.f_files; c[4] = sv.f_ffree; c[5] = sv.f_favail;
	if (wide) {
		struct il_statvfs64_32 w = { };

		w.f_bsize = sv.f_bsize; w.f_frsize = sv.f_frsize;
		for (i = 0; i < 6; i++)
			w.f_cnt[i] = c[i];
		w.f_fsid = sv.f_fsid; w.f_flag = sv.f_flag;
		w.f_namemax = sv.f_namemax;
		memcpy(w.f_basetype, sv.f_basetype, 16);
		return copy_to_user(u, &w, sizeof(w)) ? -EFAULT : 0;
	} else {
		struct il_statvfs32 n = { };
		u32 *p = &n.f_blocks;

		if (sv.f_bsize > U32_MAX || sv.f_frsize > U32_MAX)
			return -EOVERFLOW;
		for (i = 0; i < 6; i++) {
			/* free counts are capped, the totals must fit */
			if (c[i] > U32_MAX && (i == 0 || i == 3))
				return -EOVERFLOW;
			p[i] = min_t(u64, c[i], U32_MAX);
		}
		n.f_bsize = sv.f_bsize; n.f_frsize = sv.f_frsize;
		n.f_fsid = sv.f_fsid; n.f_flag = sv.f_flag;
		n.f_namemax = sv.f_namemax;
		memcpy(n.f_basetype, sv.f_basetype, 16);
		return copy_to_user(u, &n, sizeof(n)) ? -EFAULT : 0;
	}
}

static long il_put_statvfs(const struct path *path, void __user *u)
{
	struct illumos_statvfs sv;
	int err = il_fill_statvfs(path, &sv);

	if (err)
		return err;
	return copy_to_user(u, &sv, sizeof(sv)) ? -EFAULT : 0;
}

static long il32_statvfs_common(struct abi_ctx *ctx, bool wide)
{
	struct path path;
	long ret = user_path_at(AT_FDCWD, (const char __user *)ctx->args[0],
				LOOKUP_FOLLOW, &path);

	if (ret)
		return ret;
	ret = il32_put_statvfs(&path, (void __user *)ctx->args[1], wide);
	path_put(&path);
	return ret;
}

static long il32_fstatvfs_common(struct abi_ctx *ctx, bool wide)
{
	CLASS(fd, f)(ctx->args[0]);

	if (fd_empty(f))
		return -EBADF;
	return il32_put_statvfs(&fd_file(f)->f_path,
				(void __user *)ctx->args[1], wide);
}

static long il32_statvfs(struct abi_ctx *ctx) { return il32_statvfs_common(ctx, false); }
static long il32_statvfs64(struct abi_ctx *ctx) { return il32_statvfs_common(ctx, true); }
static long il32_fstatvfs(struct abi_ctx *ctx) { return il32_fstatvfs_common(ctx, false); }
static long il32_fstatvfs64(struct abi_ctx *ctx) { return il32_fstatvfs_common(ctx, true); }

static long il_statvfs(struct abi_ctx *ctx)
{
	struct path path;
	long ret = user_path_at(AT_FDCWD, (const char __user *)ctx->args[0],
				LOOKUP_FOLLOW, &path);

	if (ret)
		return ret;
	ret = il_put_statvfs(&path, (void __user *)ctx->args[1]);
	path_put(&path);
	return ret;
}

/*
 * acl()/facl(): Linux file systems here have no illumos ACLs, so as on
 * an illumos file system without them the kernel answers with the
 * trivial ACL made from the mode bits (owner, group, class, other).
 * Setting one is allowed when it is trivial too: it becomes a chmod.
 * The ACE (NFSv4) commands are not supported, as on UFS.
 */
#define IL_GETACL	1
#define IL_SETACL	2
#define IL_GETACLCNT	3
#define IL_USER_OBJ	0x01
#define IL_GROUP_OBJ	0x04
#define IL_CLASS_OBJ	0x10
#define IL_OTHER_OBJ	0x20

struct il_aclent { s32 type; u32 id; u16 perm; u16 pad; };

static long il_acl_do(struct abi_ctx *ctx, struct inode *ino, bool by_fd)
{
	int cmd = ctx->args[1], n = ctx->args[2], i;
	void __user *u = (void __user *)ctx->args[3];
	umode_t m = ino->i_mode, nm = 0, grp = 0;
	struct il_aclent e[4], in[16];
	bool cls = false;

	switch (cmd) {
	case IL_GETACLCNT:
		return 4;
	case IL_GETACL:
		if (n < 4)
			return -ENOSPC;
		memset(e, 0, sizeof(e));
		e[0].type = IL_USER_OBJ;
		e[0].id = from_kuid_munged(current_user_ns(), ino->i_uid);
		e[0].perm = (m >> 6) & 7;
		e[1].type = IL_GROUP_OBJ;
		e[1].id = from_kgid_munged(current_user_ns(), ino->i_gid);
		e[1].perm = (m >> 3) & 7;
		e[2].type = IL_CLASS_OBJ;
		e[2].perm = (m >> 3) & 7;
		e[3].type = IL_OTHER_OBJ;
		e[3].perm = m & 7;
		return copy_to_user(u, e, sizeof(e)) ? -EFAULT : 4;
	case IL_SETACL:
		if (n < 3 || n > ARRAY_SIZE(in))
			return -EINVAL;
		if (copy_from_user(in, u, n * sizeof(in[0])))
			return -EFAULT;
		for (i = 0; i < n; i++) {
			u16 p = in[i].perm & 7;

			switch (in[i].type) {
			case IL_USER_OBJ:	nm |= p << 6; break;
			case IL_GROUP_OBJ:	grp = p; break;
			case IL_CLASS_OBJ:	cls = true; nm |= p << 3; break;
			case IL_OTHER_OBJ:	nm |= p; break;
			default:		return -ENOSYS;	/* not trivial */
			}
		}
		if (!cls)
			nm |= grp << 3;
		nm |= m & ~0777;
		if (by_fd)
			return abi_native2(ctx, __NR_fchmod, ctx->args[0], nm);
		return abi_native2(ctx, __NR_chmod, ctx->args[0], nm);
	}
	return -ENOSYS;
}

static long il_acl(struct abi_ctx *ctx)
{
	struct path path;
	long ret = user_path_at(AT_FDCWD, (const char __user *)ctx->args[0],
				LOOKUP_FOLLOW, &path);

	if (ret)
		return ret;
	ret = il_acl_do(ctx, d_inode(path.dentry), false);
	path_put(&path);
	return ret;
}

static long il_facl(struct abi_ctx *ctx)
{
	CLASS(fd, f)(ctx->args[0]);

	if (fd_empty(f))
		return -EBADF;
	return il_acl_do(ctx, file_inode(fd_file(f)), true);
}

/*
 * utimesys(0, fd, times) is futimens(), utimesys(1, dirfd, path, times,
 * flag) utimensat().  illumos' UTIME_NOW and UTIME_OMIT are -1 and -2;
 * a 32-bit program's timespecs are two 32-bit words, and it goes to the
 * i386 utimensat_time64(), which takes 64-bit ones.
 */
static long il_utimesys(struct abi_ctx *ctx)
{
	bool is32 = abi_user32(ctx->regs);
	struct __kernel_timespec ts[2], __user *g = NULL;
	unsigned long dfd, path = 0, flag = 0, uts;
	int i, nr;

	switch ((int)ctx->args[0]) {
	case 0:
		dfd = ctx->args[1];
		uts = ctx->args[2];
		break;
	case 1:
		dfd = illumos_dirfd(ctx->args[1]);
		path = ctx->args[2];
		uts = ctx->args[3];
		if (ctx->args[4] & ~0x1000UL)
			return -EINVAL;
		if (ctx->args[4] & 0x1000)	/* AT_SYMLINK_NOFOLLOW */
			flag = AT_SYMLINK_NOFOLLOW;
		break;
	default:
		return -EINVAL;
	}
	if (uts) {
		for (i = 0; i < 2; i++) {
			if (is32) {
				s32 t[2];

				if (copy_from_user(t, (void __user *)uts + 8 * i, 8))
					return -EFAULT;
				ts[i].tv_sec = t[0];
				ts[i].tv_nsec = t[1];
			} else if (copy_from_user(&ts[i], (void __user *)uts + 16 * i, 16)) {
				return -EFAULT;
			}
			if (ts[i].tv_nsec == -1)
				ts[i].tv_nsec = UTIME_NOW;
			else if (ts[i].tv_nsec == -2)
				ts[i].tv_nsec = UTIME_OMIT;
		}
		g = abi_gap(ctx, sizeof(ts));
		if (copy_to_user(g, ts, sizeof(ts)))
			return -EFAULT;
	}
#ifdef CONFIG_X86_64
	nr = is32 ? ABI_NR_I386 + __NR_ia32_utimensat_time64 : __NR_utimensat;
#else
	/* (sparc: 412 is utimensat_time64 in the 32-bit table) */
	nr = is32 ? 412 : __NR_utimensat;
#endif
	return abi_native4(ctx, nr, dfd, path, (unsigned long)g, flag);
}

/*
 * pathconf(path, name), fpathconf(fd, name): illumos' limits, with the
 * name length from the file system; no ACLs (libsec then uses the
 * POSIX draft interface, see il_acl) and no extended attributes.
 */
static long il_pathconf_do(const struct path *path, int name)
{
	struct kstatfs st;

	switch (name) {
	case 1:  return 32767;			/* _PC_LINK_MAX */
	case 2:  return 256;			/* _PC_MAX_CANON */
	case 3:  return 512;			/* _PC_MAX_INPUT */
	case 4:					/* _PC_NAME_MAX */
		if (vfs_statfs(path, &st))
			return 255;
		return min_t(long, st.f_namelen, 255);
	case 5:  return 1024;			/* _PC_PATH_MAX */
	case 6:  return PIPE_BUF;		/* _PC_PIPE_BUF */
	case 7:  return 1;			/* _PC_NO_TRUNC */
	case 8:  return 0;			/* _PC_VDISABLE */
	case 9:  return 1;			/* _PC_CHOWN_RESTRICTED */
	case 12: return 1;			/* _PC_SYNC_IO */
	case 10: case 11: case 13: case 14: case 15: case 16: case 17:
		return 0;
	case 18: return 1024;			/* _PC_SYMLINK_MAX */
	case 19: return 1;			/* _PC_2_SYMLINKS */
	case 20: return 0;			/* _PC_ACL_ENABLED */
	case 21: return PAGE_SIZE;		/* _PC_MIN_HOLE_SIZE */
	case 22: case 23: case 24: case 25:
		return 0;
	case 26: return 1;			/* _PC_TIMESTAMP_RESOLUTION */
	case 67: return 64;			/* _PC_FILESIZEBITS */
	case 100: case 101:
		return 0;			/* _PC_XATTR_* */
	}
	return -EINVAL;
}

static long il_pathconf(struct abi_ctx *ctx)
{
	struct path path;
	long ret = user_path_at(AT_FDCWD, (const char __user *)ctx->args[0],
				LOOKUP_FOLLOW, &path);

	if (ret)
		return ret;
	ret = il_pathconf_do(&path, ctx->args[1]);
	path_put(&path);
	return ret;
}

static long il_fpathconf(struct abi_ctx *ctx)
{
	CLASS(fd, f)(ctx->args[0]);

	if (fd_empty(f))
		return -EBADF;
	return il_pathconf_do(&fd_file(f)->f_path, ctx->args[1]);
}

/* rusagesys(code, rusage *): struct rusage is Linux's, in both models */
static long il_rusagesys(struct abi_ctx *ctx)
{
	static const int who[] = { RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD };

	if (ctx->args[0] >= ARRAY_SIZE(who))
		return -EINVAL;
	return abi_native2(ctx, __NR_getrusage, who[ctx->args[0]],
			   ctx->args[1]);
}

static long il_fstatvfs(struct abi_ctx *ctx)
{
	CLASS(fd, f)(ctx->args[0]);

	if (fd_empty(f))
		return -EBADF;
	return il_put_statvfs(&fd_file(f)->f_path, (void __user *)ctx->args[1]);
}

/* abi_stat_fd(), with the type illumos gives an event port */
static int il_stat_fd(int fd, struct kstat *k)
{
	int err = abi_stat_fd(fd, k);
	struct file *f;

	if (err || (k->mode & S_IFMT) == S_IFDIR)
		return err;
	f = fget_raw(fd);
	if (f) {
		if (illumos_file_is_port(f))
			k->mode = (k->mode & ~S_IFMT) | 0xe000;	/* S_IFPORT */
		fput(f);
	}
	return 0;
}

static long il_fstat(struct abi_ctx *ctx)
{
	struct kstat k;
	int err = il_stat_fd(ctx->args[0], &k);

	return err ?: il_put_stat(&k, (void __user *)ctx->args[1]);
}

static long il_stat_common(int dfd, unsigned long path, bool follow,
			   unsigned long buf)
{
	struct kstat k;
	int err = abi_stat_path(dfd, (void __user *)path, follow, false, &k);

	return err ?: il_put_stat(&k, (void __user *)buf);
}

static long il_stat(struct abi_ctx *ctx)
{
	return il_stat_common(AT_FDCWD, ctx->args[0], true, ctx->args[1]);
}

static long il_lstat(struct abi_ctx *ctx)
{
	return il_stat_common(AT_FDCWD, ctx->args[0], false, ctx->args[1]);
}

/* fstatat(fd, path, buf, flag): a NULL path means the fd itself */
static long il_fstatat(struct abi_ctx *ctx)
{
	if (!ctx->args[1]) {
		struct kstat k;
		int err = il_stat_fd(ctx->args[0], &k);

		return err ?: il_put_stat(&k, (void __user *)ctx->args[2]);
	}
	return il_stat_common(illumos_dirfd(ctx->args[0]), ctx->args[1],
			      !(ctx->args[3] & 0x1000), ctx->args[2]);
}

/* struct dirent { ino_t d_ino; off_t d_off; u16 d_reclen; char d_name[]; } */
static size_t il_emit_dirent(void *buf, size_t room, const char *name,
			     int namlen, u64 ino, unsigned int type, loff_t next)
{
	size_t reclen = ALIGN(18 + namlen + 1, 8);
	u8 *d = buf;

	if (reclen > room)
		return 0;
	memset(d, 0, reclen);
	*(u64 *)d = ino;
	*(s64 *)(d + 8) = next;
	*(u16 *)(d + 16) = reclen;
	memcpy(d + 18, name, namlen);
	return reclen;
}

static long il_getdents(struct abi_ctx *ctx)
{
	return abi_getdents(ctx->args[0], (void __user *)ctx->args[1],
			    ctx->args[2], NULL, il_emit_dirent);
}

/* pipe(int *fds, int flags), or the old form returning both in registers */
static long il_pipe_post(struct abi_ctx *ctx, long ret)
{
	int fds[2];

	if (ret)
		return ret;
	if (copy_from_user(fds, (void __user *)ctx->priv[0], sizeof(fds)))
		return -EFAULT;
	illumos_retval2(ctx, fds[1]);
	return fds[0];
}

static long il_pipe(struct abi_ctx *ctx)
{
	unsigned int fl = il_oflags_to_linux(ctx->args[1]) &
			  (O_CLOEXEC | O_NONBLOCK);
	void __user *g;

	if (ctx->args[0])
		return abi_native2(ctx, __NR_pipe2, ctx->args[0], fl);
	g = abi_gap(ctx, 2 * sizeof(int));
	ctx->priv[0] = (unsigned long)g;
	ctx->post = il_pipe_post;
	return abi_native2(ctx, __NR_pipe2, (unsigned long)g, 0);
}

static long il_getfl_post(struct abi_ctx *ctx, long ret)
{
	return ret < 0 ? ret : il_oflags_from_linux(ret);
}

#ifdef CONFIG_X86_64
#define IL_NR_FCNTL64		(ABI_NR_I386 + __NR_ia32_fcntl64)
#define IL_NR_FTRUNCATE64	(ABI_NR_I386 + __NR_ia32_ftruncate64)
#define IL_NR_FLOCK(ctx)	(abi_user32((ctx)->regs) ? \
				 ABI_NR_I386 + __NR_ia32_flock : __NR_flock)
#define IL_PAIR0(v)		lower_32_bits(v)
#define IL_PAIR1(v)		upper_32_bits(v)
#else	/* sparc64: calls that only the 32-bit table has */
#define IL_NR_FCNTL64		155
#define IL_NR_FTRUNCATE64	84
#define IL_NR_FLOCK(ctx)	__NR_flock
#define IL_PAIR0(v)		upper_32_bits(v)
#define IL_PAIR1(v)		lower_32_bits(v)
#endif

/*
 * struct flock, as F_SETLK and F_FREESP take it: two shorts, l_start,
 * l_len, l_sysid, l_pid.  32-bit programs have one with 32-bit offsets
 * and, under other command numbers, one with 64-bit offsets, aligned to
 * 4 bytes on x86 and to 8 on sparc.
 */
struct il_lock {
	s16	type, whence;
	s64	start, len;
};

enum { IL_FLOCK_64, IL_FLOCK_32, IL_FLOCK_32LF };

#ifdef CONFIG_X86_64
#define IL_LF_START	4
#else
#define IL_LF_START	8
#endif
/* l_start, l_len, l_sysid (and l_pid after it) */
static const u8 il_flock_off[][3] = {
	[IL_FLOCK_64]	= { 8, 16, 24 },
	[IL_FLOCK_32]	= { 4, 8, 12 },
	[IL_FLOCK_32LF]	= { IL_LF_START, IL_LF_START + 8, IL_LF_START + 16 },
};

static int il_get_flock(unsigned long arg, int model, struct il_lock *l)
{
	const u8 *off = il_flock_off[model];
	s16 tw[2];
	s32 v[2];

	if (copy_from_user(tw, (void __user *)arg, sizeof(tw)))
		return -EFAULT;
	l->type = tw[0];
	l->whence = tw[1];
	if (model == IL_FLOCK_32) {
		if (copy_from_user(v, (void __user *)(arg + off[0]), sizeof(v)))
			return -EFAULT;
		l->start = v[0];
		l->len = v[1];
		return 0;
	}
	return copy_from_user(&l->start, (void __user *)(arg + off[0]), 8) ||
	       copy_from_user(&l->len, (void __user *)(arg + off[1]), 8) ?
	       -EFAULT : 0;
}

static int il_put_flock(unsigned long arg, int model, const struct il_lock *l,
			s32 pid)
{
	const u8 *off = il_flock_off[model];
	s16 tw[2] = { l->type, l->whence };
	s32 id[2] = { 0, pid };

	if (copy_to_user((void __user *)arg, tw, sizeof(tw)))
		return -EFAULT;
	if (l->type == 3)	/* not locked: the rest stays as it was */
		return 0;
	if (model == IL_FLOCK_32) {
		s32 v[2] = { l->start, l->len };

		if (l->start > S32_MAX || l->len > S32_MAX)
			return -EOVERFLOW;
		if (copy_to_user((void __user *)(arg + off[0]), v, sizeof(v)))
			return -EFAULT;
	} else if (copy_to_user((void __user *)(arg + off[0]), &l->start, 8) ||
		   copy_to_user((void __user *)(arg + off[1]), &l->len, 8)) {
		return -EFAULT;
	}
	return copy_to_user((void __user *)(arg + off[2]), id, sizeof(id)) ?
	       -EFAULT : 0;
}

/* illumos numbers the types F_RDLCK 1, F_WRLCK 2, F_UNLCK 3 */
static const s16 il_lock_types[] = { F_RDLCK, F_WRLCK, F_UNLCK };

static long il_getlk_post(struct abi_ctx *ctx, long ret)
{
	struct il_lock l = { 0 };
	s32 pid;
	int i;

	if (ret)
		return ret;
	if (abi_user32(ctx->regs)) {
		struct compat_flock64 fl;

		if (copy_from_user(&fl, (void __user *)ctx->priv[0], sizeof(fl)))
			return -EFAULT;
		l = (struct il_lock){ fl.l_type, fl.l_whence, fl.l_start,
				      fl.l_len };
		pid = fl.l_pid;
	} else {
		struct flock fl;

		if (copy_from_user(&fl, (void __user *)ctx->priv[0], sizeof(fl)))
			return -EFAULT;
		l = (struct il_lock){ fl.l_type, fl.l_whence, fl.l_start,
				      fl.l_len };
		pid = fl.l_pid;
	}
	for (i = 0; i < 3; i++)
		if (l.type == il_lock_types[i])
			break;
	l.type = i + 1;
	return il_put_flock(ctx->args[2], ctx->priv[1], &l, pid);
}

/* record locks; op 0: get, 1: set, 2: set and wait */
static long il_setlk(struct abi_ctx *ctx, int model, int op, bool ofd)
{
	static const int cmds[2][3] = { { F_GETLK, F_SETLK, F_SETLKW },
				{ F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW } };
	void __user *g = abi_gap(ctx, sizeof(struct flock));
	struct il_lock l;
	int err;

	err = il_get_flock(ctx->args[2], model, &l);
	if (err)
		return err;
	if (l.type < 1 || l.type > 3)
		return -EINVAL;
	l.type = il_lock_types[l.type - 1];
	if (op == 0) {
		ctx->priv[0] = (unsigned long)g;
		ctx->priv[1] = model;
		ctx->post = il_getlk_post;
	}
	if (abi_user32(ctx->regs)) {
		static const int cmds64[3] = { F_GETLK64, F_SETLK64,
					       F_SETLKW64 };
		struct compat_flock64 fl;

		memset(&fl, 0, sizeof(fl));
		fl.l_type = l.type;
		fl.l_whence = l.whence;
		fl.l_start = l.start;
		fl.l_len = l.len;
		if (copy_to_user(g, &fl, sizeof(fl)))
			return -EFAULT;
		return abi_native3(ctx, IL_NR_FCNTL64, ctx->args[0],
				   ofd ? cmds[1][op] : cmds64[op],
				   (unsigned long)g);
	} else {
		struct flock fl;

		memset(&fl, 0, sizeof(fl));
		fl.l_type = l.type;
		fl.l_whence = l.whence;
		fl.l_start = l.start;
		fl.l_len = l.len;
		if (copy_to_user(g, &fl, sizeof(fl)))
			return -EFAULT;
		return abi_native3(ctx, __NR_fcntl, ctx->args[0],
				   cmds[ofd][op], (unsigned long)g);
	}
}

/* flock() */
static long il_flock(struct abi_ctx *ctx, int model, bool wait)
{
	struct il_lock l;
	int err, op;

	err = il_get_flock(ctx->args[2], model, &l);
	if (err)
		return err;
	switch (l.type) {
	case 1: op = LOCK_SH; break;
	case 2: op = LOCK_EX; break;
	case 3: op = LOCK_UN; break;
	default: return -EINVAL;
	}
	return abi_native2(ctx, IL_NR_FLOCK(ctx), ctx->args[0],
			   op | (wait ? 0 : LOCK_NB));
}

/*
 * F_FREESP: ftruncate() is this with l_len 0; else the bytes of the range
 * become zeroes, and a range that reaches the end of the file is cut off.
 * F_ALLOCSP: posix_fallocate().
 */
static long il_space(struct abi_ctx *ctx, int model, bool alloc)
{
	struct il_lock l;
	struct file *f;
	loff_t size;
	long ret;

	ret = il_get_flock(ctx->args[2], model, &l);
	if (ret)
		return ret;
	f = fget(ctx->args[0]);
	if (!f)
		return -EBADF;
	size = i_size_read(file_inode(f));
	ret = -EINVAL;
	if (!S_ISREG(file_inode(f)->i_mode))
		goto out;
	ret = -EBADF;
	if (!(f->f_mode & FMODE_WRITE))
		goto out;
	ret = -EINVAL;
	if (l.whence == SEEK_CUR)
		l.start += f->f_pos;
	else if (l.whence == SEEK_END)
		l.start += size;
	else if (l.whence != SEEK_SET)
		goto out;
	if (l.len < 0) {
		l.start += l.len;
		l.len = -l.len;
	}
	if (l.start < 0 || l.len < 0)
		goto out;
	if (alloc) {
		if (l.len)
			ret = vfs_fallocate(f, 0, l.start, l.len);
		if (ret == -EOPNOTSUPP)
			ret = -EINVAL;
		goto out;
	}
	if (l.len && l.len < size - l.start) {
		ret = vfs_fallocate(f, FALLOC_FL_PUNCH_HOLE |
				    FALLOC_FL_KEEP_SIZE, l.start, l.len);
		if (ret == -EOPNOTSUPP)
			ret = -EINVAL;
		goto out;
	}
	fput(f);
	if (l.len && l.start >= size)
		return 0;	/* past the end: nothing to free */
	if (!abi_user32(ctx->regs))
		return abi_native2(ctx, __NR_ftruncate, ctx->args[0], l.start);
	return abi_native3(ctx, IL_NR_FTRUNCATE64, ctx->args[0],
			   IL_PAIR0(l.start), IL_PAIR1(l.start));
out:
	fput(f);
	return ret;
}

static long il_fcntl(struct abi_ctx *ctx)
{
	unsigned long fd = ctx->args[0], arg = ctx->args[2];
	int cmd = (int)ctx->args[1], model = IL_FLOCK_64;

	if (abi_user32(ctx->regs)) {
		model = IL_FLOCK_32;
		switch (cmd) {		/* the ones with 64-bit offsets */
		case 27: cmd = 11; break;	/* F_FREESP64 */
		case 28: cmd = 10; break;	/* F_ALLOCSP64 */
		case 33: cmd = 14; break;	/* F_GETLK64 */
		case 34: cmd = 6; break;	/* F_SETLK64 */
		case 35: cmd = 7; break;	/* F_SETLKW64 */
		case 44: cmd = 42; break;	/* F_SETLK64_NBMAND */
		case 50: cmd = 47; break;	/* F_OFD_GETLK64 */
		case 51: cmd = 48; break;	/* F_OFD_SETLK64 */
		case 52: cmd = 49; break;	/* F_OFD_SETLKW64 */
		case 55: cmd = 53; break;	/* F_FLOCK64 */
		case 56: cmd = 54; break;	/* F_FLOCKW64 */
		}
		if (cmd != (int)ctx->args[1])
			model = IL_FLOCK_32LF;
	}
	switch (cmd) {
	case 0:  return abi_native3(ctx, __NR_fcntl, fd, F_DUPFD, arg);
	case 1:  return abi_native3(ctx, __NR_fcntl, fd, F_GETFD, 0);
	case 2:  return abi_native3(ctx, __NR_fcntl, fd, F_SETFD, arg);
	case 3:
		ctx->post = il_getfl_post;
		return abi_native3(ctx, __NR_fcntl, fd, F_GETFL, 0);
	case 4:  return abi_native3(ctx, __NR_fcntl, fd, F_SETFL,
				    il_oflags_to_linux(arg));
	case 9:  return abi_native2(ctx, __NR_dup2, fd, arg);	/* F_DUP2FD */
	case 23: return abi_native3(ctx, __NR_fcntl, fd, F_GETOWN, 0);
	case 24: return abi_native3(ctx, __NR_fcntl, fd, F_SETOWN, arg);
	case 37: return abi_native3(ctx, __NR_fcntl, fd, F_DUPFD_CLOEXEC, arg);
	case 36: return abi_native3(ctx, __NR_dup3, fd, arg, O_CLOEXEC);
	case 6:				/* F_SETLK */
	case 42: return il_setlk(ctx, model, 1, false);	/* F_SETLK_NBMAND */
	case 7:  return il_setlk(ctx, model, 2, false);	/* F_SETLKW */
	case 14: return il_setlk(ctx, model, 0, false);	/* F_GETLK */
	case 47: return il_setlk(ctx, model, 0, true);	/* F_OFD_GETLK */
	case 48: return il_setlk(ctx, model, 1, true);	/* F_OFD_SETLK */
	case 49: return il_setlk(ctx, model, 2, true);	/* F_OFD_SETLKW */
	case 53: return il_flock(ctx, model, false);	/* F_FLOCK */
	case 54: return il_flock(ctx, model, true);	/* F_FLOCKW */
	case 10: return il_space(ctx, model, true);	/* F_ALLOCSP */
	case 11: return il_space(ctx, model, false);	/* F_FREESP */
	}
	return -EINVAL;
}

/*
 * Terminals: struct termios { u32 flags[4]; cc_t c_cc[19]; }
 * The flag bits are the SVR4 ones, which Linux inherited; only the
 * c_cc slots and the ioctl numbers differ.
 */
#define IL_NCCS	19

struct illumos_termios {
	u32	c_iflag, c_oflag, c_cflag, c_lflag;
	u8	c_cc[IL_NCCS];
};

static const signed char il_cc[IL_NCCS] = {
	VINTR, VQUIT, VERASE, VKILL, VEOF, VEOL, VEOL2, VSWTC, VSTART,
	VSTOP, VSUSP, -1, VREPRINT, VDISCARD, VWERASE, VLNEXT, -1, -1, -1,
};

static long il_tcgets_post(struct abi_ctx *ctx, long ret)
{
	struct illumos_termios it = { 0 };
	struct termios lt;
	int i;

	if (ret)
		return ret;
	if (copy_from_user(&lt, (void __user *)ctx->priv[0], sizeof(lt)))
		return -EFAULT;
	it.c_iflag = lt.c_iflag;
	it.c_oflag = lt.c_oflag;
	it.c_cflag = lt.c_cflag & 0xffff;
	it.c_lflag = lt.c_lflag;
	for (i = 0; i < IL_NCCS; i++)
		if (il_cc[i] >= 0)
			it.c_cc[i] = lt.c_cc[il_cc[i]];
	/* in canonical mode VMIN/VTIME share the VEOF/VEOL slots */
	if (!(lt.c_lflag & ICANON)) {
		it.c_cc[4] = lt.c_cc[VMIN];
		it.c_cc[5] = lt.c_cc[VTIME];
	}
	return copy_to_user((void __user *)ctx->args[2], &it, sizeof(it)) ?
		-EFAULT : 0;
}

static long il_tcsets(struct abi_ctx *ctx, unsigned int lcmd)
{
	struct termios __user *g = abi_gap(ctx, sizeof(struct termios));
	struct illumos_termios it;
	struct termios lt;
	int i;

	if (copy_from_user(&it, (void __user *)ctx->args[2], sizeof(it)))
		return -EFAULT;
	memset(&lt, 0, sizeof(lt));
	lt.c_iflag = it.c_iflag;
	lt.c_oflag = it.c_oflag;
	lt.c_cflag = it.c_cflag;
	lt.c_lflag = it.c_lflag;
	for (i = 0; i < IL_NCCS; i++)
		if (il_cc[i] >= 0)
			lt.c_cc[il_cc[i]] = it.c_cc[i];
	if (!(it.c_lflag & ICANON)) {
		lt.c_cc[VMIN] = it.c_cc[4];
		lt.c_cc[VTIME] = it.c_cc[5];
		lt.c_cc[VEOF] = 4;
		lt.c_cc[VEOL] = 0;
	}
	if (copy_to_user(g, &lt, sizeof(lt)))
		return -EFAULT;
	return abi_native3(ctx, __NR_ioctl, ctx->args[0], lcmd, (unsigned long)g);
}

/*
 * /etc/mnttab is mntfs on illumos, and getextmntent() (df, mount -p)
 * reads it only through MNTIOC_GETEXTMNTENT: the next entry, its text
 * copied into the caller's buffer and pointed at from its extmnttab,
 * with the major and minor numbers.  Here /etc/mnttab is a text file
 * (abiemu-chroot writes it, with dev=); the ioctl reads its next line
 * from the file offset, so rewinding with lseek works as on mntfs.
 * Returns 0, MNTFS_EOF (1) or MNTFS_TOOLONG (2).
 */
static long il_mnttab_ioctl(unsigned int fd, unsigned long arg, bool ext)
{
	enum { NF = 5 };
	CLASS(fd, f)(fd);
	bool is32 = abi_user32(current_pt_regs());
	u64 emp, ubuf, bufsize, ptr[NF] = { 0 };
	unsigned int maj = 0, min = 0;
	char *k, *nl, *p, *dev;
	loff_t pos;
	ssize_t n;
	size_t len;
	long ret = 0;
	int i;

	if (fd_empty(f))
		return -EBADF;
	if (!S_ISREG(file_inode(fd_file(f))->i_mode) ||
	    !strstr(fd_file(f)->f_path.dentry->d_name.name, "mnttab"))
		return -ENOTTY;
	if (is32) {
		u32 b[3];

		if (copy_from_user(b, (void __user *)arg, sizeof(b)))
			return -EFAULT;
		emp = b[0]; bufsize = b[1]; ubuf = b[2];
	} else {
		u64 b[3];

		if (copy_from_user(b, (void __user *)arg, sizeof(b)))
			return -EFAULT;
		emp = b[0]; bufsize = b[1]; ubuf = b[2];
	}
	k = kmalloc(PAGE_SIZE + 1, GFP_KERNEL);
	if (!k)
		return -ENOMEM;
	pos = fd_file(f)->f_pos;
	n = kernel_read(fd_file(f), k, PAGE_SIZE, &pos);
	if (n <= 0) {
		ret = n < 0 ? n : 1;		/* MNTFS_EOF */
		goto out;
	}
	k[n] = 0;
	nl = strchr(k, '\n');
	len = nl ? nl - k : n;
	k[len] = 0;
	if (len + 1 > bufsize) {
		ret = 2;			/* MNTFS_TOOLONG */
		goto out;
	}
	/* the fields, each NUL terminated, at their offsets in the buffer */
	for (i = 0, p = k; i < NF && p; i++) {
		char *tab = strchr(p, '\t');

		if (tab)
			*tab = 0;
		ptr[i] = ubuf + (p - k);
		p = tab ? tab + 1 : NULL;
	}
	dev = ptr[3] ? strstr(k + (ptr[3] - ubuf), "dev=") : NULL;
	if (dev) {
		unsigned long d = simple_strtoul(dev + 4, NULL, 16);

		maj = d >> 18;
		min = d & 0x3ffff;
	}
	if (copy_to_user((void __user *)ubuf, k, len + 1)) {
		ret = -EFAULT;
		goto out;
	}
	if (is32) {
		u32 e[NF + 2];

		for (i = 0; i < NF; i++)
			e[i] = ptr[i];
		e[NF] = maj;
		e[NF + 1] = min;
		ret = copy_to_user((void __user *)emp, e,
				   ext ? sizeof(e) : NF * 4) ? -EFAULT : 0;
	} else {
		struct { u64 p[NF]; u32 maj, min; } e;

		memcpy(e.p, ptr, sizeof(e.p));
		e.maj = maj;
		e.min = min;
		ret = copy_to_user((void __user *)emp, &e,
				   ext ? sizeof(e) : sizeof(e.p)) ? -EFAULT : 0;
	}
	if (!ret)
		fd_file(f)->f_pos += nl ? len + 1 : len;
out:
	kfree(k);
	return ret;
}

static long il_ioctl(struct abi_ctx *ctx)
{
	unsigned long fd = ctx->args[0], arg = ctx->args[2];
	u32 cmd = ctx->args[1];

	switch (cmd) {
	case 0x6d07: return il_mnttab_ioctl(fd, arg, false); /* GETMNTENT */
	case 0x6d08: return il_mnttab_ioctl(fd, arg, true);  /* GETEXTMNTENT */
	case 0x540d: {					/* TCGETS */
		void __user *g = abi_gap(ctx, sizeof(struct termios));

		ctx->priv[0] = (unsigned long)g;
		ctx->post = il_tcgets_post;
		return abi_native3(ctx, __NR_ioctl, fd, TCGETS, (unsigned long)g);
	}
	case 0x540e: return il_tcsets(ctx, TCSETS);
	case 0x540f: return il_tcsets(ctx, TCSETSW);
	case 0x5410: return il_tcsets(ctx, TCSETSF);
	case 0x5405: return abi_native3(ctx, __NR_ioctl, fd, TCSBRK, arg);
	case 0x5406: return abi_native3(ctx, __NR_ioctl, fd, TCXONC, arg);
	case 0x5407: return abi_native3(ctx, __NR_ioctl, fd, TCFLSH, arg);
	case 0x5468: return abi_native3(ctx, __NR_ioctl, fd, TIOCGWINSZ, arg);
	case 0x5467: return abi_native3(ctx, __NR_ioctl, fd, TIOCSWINSZ, arg);
	case 0x7414: return abi_native3(ctx, __NR_ioctl, fd, TIOCGPGRP, arg);
	case 0x7415: return abi_native3(ctx, __NR_ioctl, fd, TIOCSPGRP, arg);
	case 0x7484: return abi_native3(ctx, __NR_ioctl, fd, TIOCSCTTY, 0);
	case 0x7471: return abi_native3(ctx, __NR_ioctl, fd, TIOCNOTTY, 0);
	case 0x4004667f: return abi_native3(ctx, __NR_ioctl, fd, FIONREAD, arg);
	case 0x8004667e: return abi_native3(ctx, __NR_ioctl, fd, FIONBIO, arg);
	case 0x20006601: return abi_native3(ctx, __NR_ioctl, fd, FIOCLEX, 0);
	case 0x20006602: return abi_native3(ctx, __NR_ioctl, fd, FIONCLEX, 0);
	}
	if (abi_trace)
		pr_info("abiemu: illumos[%d]: unsupported ioctl 0x%x\n",
			task_pid_nr(current), cmd);
	return -ENOTTY;
}

/*
 * Memory
 */
static long il_mmap(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[3];
	int prot = ctx->args[2] & (PROT_READ | PROT_WRITE | PROT_EXEC);
	unsigned long lflags, addr = ctx->args[0];
	struct file *file = NULL;
	long ret;

	lflags = (flags & 0xf) == 1 ? MAP_SHARED : MAP_PRIVATE;
	if (flags & 0x10)
		lflags |= MAP_FIXED;
	if (flags & 0x40)
		lflags |= MAP_NORESERVE;
	if (flags & 0x100)
		lflags |= MAP_ANONYMOUS;
	if (!(lflags & MAP_ANONYMOUS)) {
		file = fget(ctx->args[4]);
		if (!file)
			return -EBADF;
	}
	if ((flags & 0x200) && !(lflags & MAP_FIXED) && addr > PAGE_SIZE) {
		/* MAP_ALIGN: addr is the alignment; over-reserve and trim */
		unsigned long align = addr, len = PAGE_ALIGN(ctx->args[1]);
		unsigned long r, a;

		ret = -EINVAL;
		if (align & (align - 1) || len + align < len)
			goto out;
		r = vm_mmap(NULL, 0, len + align, PROT_NONE,
			    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, 0);
		ret = r;
		if (IS_ERR_VALUE(r))
			goto out;
		a = ALIGN(r, align);
		if (a > r)
			vm_munmap(r, a - r);
		if (r + len + align > a + len)
			vm_munmap(a + len, r + align - a);
		ret = vm_mmap(file, a, len, prot, lflags | MAP_FIXED,
			      (lflags & MAP_ANONYMOUS) ? 0 : ctx->args[5]);
		if (IS_ERR_VALUE(ret))
			vm_munmap(a, len);
		goto out;
	}
	if (flags & 0x200)	/* MAP_ALIGN of a page or less */
		addr = 0;
	ret = vm_mmap(file, addr, ctx->args[1], prot, lflags,
		      (lflags & MAP_ANONYMOUS) ? 0 : ctx->args[5]);
out:
	if (file)
		fput(file);
	return ret;
}

/* brk(void *addr): 0 or -1/ENOMEM; brk(0) returns the current break */
static long il_brk_post(struct abi_ctx *ctx, long ret)
{
	if (!ctx->args[0])
		return ret;
	return (unsigned long)ret == ctx->args[0] ? 0 : -ENOMEM;
}

static long il_brk(struct abi_ctx *ctx)
{
	ctx->post = il_brk_post;
	return abi_native1(ctx, __NR_brk, ctx->args[0]);
}

/*
 * Time
 */
int illumos_clockid(unsigned int id)
{
	switch (id) {
	case 1:	return CLOCK_PROCESS_CPUTIME_ID;	/* CLOCK_VIRTUAL */
	case 2:	return CLOCK_THREAD_CPUTIME_ID;
	case 3:	return CLOCK_REALTIME;
	case 4:	return CLOCK_MONOTONIC;
	case 5:	return CLOCK_PROCESS_CPUTIME_ID;
	}
	return -1;
}

static long il_clock_gettime(struct abi_ctx *ctx)
{
	int id = illumos_clockid(ctx->args[0]);

	return id < 0 ? -EINVAL :
		abi_native2(ctx, __NR_clock_gettime, id, ctx->args[1]);
}

static long il_time(struct abi_ctx *ctx)
{
	return ktime_get_real_seconds();
}

/* pollsys(fds, nfds, const timespec *, const sigset_t *) */
static long il_pollsys(struct abi_ctx *ctx)
{
	u64 __user *gset = NULL;
	u32 set[4];

	if (ctx->args[3]) {
		if (copy_from_user(set, (void __user *)ctx->args[3], sizeof(set)))
			return -EFAULT;
		gset = abi_gap(ctx, sizeof(u64));
		if (abi_put_lsigset(ctx, illumos_sigset_to_linux(set), gset))
			return -EFAULT;
	}
	return abi_native5(ctx, __NR_ppoll, ctx->args[0], ctx->args[1],
			   ctx->args[2], (unsigned long)gset, 8);
}

/*
 * pause(): ppoll() of no descriptors without a timeout, which sleeps
 * until a signal just as pause does (sparc64 Linux has no pause for
 * 64-bit tasks)
 */
static long il_pause(struct abi_ctx *ctx)
{
	return abi_native(ctx, __NR_ppoll, 0, 0, 0, 0, 8, 0);
}

/* pread, pwrite: as Linux's, but of /proc/N/as at any address */
static long il_prw(struct abi_ctx *ctx, int nr, bool write)
{
	long ret;

	if ((s64)ctx->args[3] < 0 &&
	    illumos_as_prw(ctx->args[0], (void __user *)ctx->args[1],
			   ctx->args[2], ctx->args[3], write, &ret))
		return ret;
	return abi_native(ctx, nr, ctx->args[0], ctx->args[1], ctx->args[2],
			  ctx->args[3], 0, 0);
}

static long il_pread(struct abi_ctx *ctx)
{
	return il_prw(ctx, __NR_pread64, false);
}

static long il_pwrite(struct abi_ctx *ctx)
{
	return il_prw(ctx, __NR_pwrite64, true);
}

#define S(nr)	[ILLUMOS_SYS_##nr]

const struct abi_sysent illumos_sysent[] = {
	/* processes */
	S(exit)		= ABI_EMUL("exit", 1, il_exit),
	S(forksys)	= ABI_EMUL("forksys", 2, il_forksys),
	S(vfork)	= ABI_EMUL("vfork", 0, il_vfork),
	S(execve)	= ABI_PASS("execve", 3, __NR_execve),
	S(waitid)	= ABI_EMUL("waitsys", 4, illumos_sys_waitsys),
	S(getpid)	= ABI_EMUL("getpid", 0, il_getpid),
	S(getuid)	= ABI_EMUL("getuid", 0, il_getuid),
	S(getgid)	= ABI_EMUL("getgid", 0, il_getgid),
	S(setuid)	= ABI_PASS("setuid", 1, __NR_setuid),
	S(setgid)	= ABI_PASS("setgid", 1, __NR_setgid),
	S(pgrpsys)	= ABI_EMUL("pgrpsys", 3, il_pgrpsys),
	S(umask)	= ABI_PASS("umask", 1, __NR_umask),
	S(alarm)	= ABI_PASS("alarm", 1, __NR_alarm),
	S(getrlimit)	= ABI_EMUL("getrlimit", 2, il_getrlimit),
	S(setrlimit)	= ABI_EMUL("setrlimit", 2, il_setrlimit),
	S(lwp_private)	= ABI_EMUL("lwp_private", 3, il_lwp_private),
	S(lwp_self)	= ABI_EMUL("lwp_self", 0, il_lwp_self),
	S(lwp_create)	= ABI_EMUL("lwp_create", 3, il_lwp_create),
	S(lwp_exit)	= ABI_EMUL("lwp_exit", 0, il_lwp_exit),
	S(lwp_continue)	= ABI_EMUL("lwp_continue", 1, il_lwp_continue),
	S(lwp_suspend)	= ABI_EMUL("lwp_suspend", 1, il_lwp_suspend),
	S(lwp_wait)	= ABI_EMUL("lwp_wait", 2, il_lwp_wait),
	S(lwp_detach)	= ABI_EMUL("lwp_detach", 1, il_lwp_detach),
	S(lwp_park)	= ABI_EMUL("lwp_park", 3, il_lwp_park),
	S(yield)	= ABI_EMUL("yield", 0, il_yield),
	S(so_socket)	= ABI_EMUL("so_socket", 5, il_so_socket),
	S(so_socketpair)	= ABI_EMUL("so_socketpair", 1, il_so_socketpair),
	S(bind)	= ABI_EMUL("bind", 4, il_so_bind),
	S(listen)	= ABI_EMUL("listen", 3, il_so_listen),
	S(accept)	= ABI_EMUL("accept", 5, il_so_accept),
	S(connect)	= ABI_EMUL("connect", 4, il_so_connect),
	S(shutdown)	= ABI_EMUL("shutdown", 3, il_so_shutdown),
	S(recv)	= ABI_EMUL("recv", 4, il_so_recv),
	S(recvfrom)	= ABI_EMUL("recvfrom", 6, il_so_recvfrom),
	S(recvmsg)	= ABI_EMUL("recvmsg", 3, il_so_recvmsg),
	S(send)	= ABI_EMUL("send", 4, il_so_send),
	S(sendmsg)	= ABI_EMUL("sendmsg", 3, il_so_sendmsg),
	S(sendto)	= ABI_EMUL("sendto", 6, il_so_sendto),
	S(getpeername)	= ABI_EMUL("getpeername", 4, il_so_getpeername),
	S(getsockname)	= ABI_EMUL("getsockname", 4, il_so_getsockname),
	S(getsockopt)	= ABI_EMUL("getsockopt", 6, il_so_getsockopt),
	S(setsockopt)	= ABI_EMUL("setsockopt", 6, il_so_setsockopt),
	S(schedctl)	= ABI_EMUL("schedctl", 0, il_schedctl),
	S(sysi86)	= ABI_EMUL("sysi86", 4, il_sysi86),
	S(uucopy)	= ABI_EMUL("uucopy", 3, il_uucopy),
	S(lwp_cond_signal) = ABI_EMUL("lwp_cond_signal", 1, il_lwp_cond_signal),
	S(lwp_cond_wait) = ABI_EMUL("lwp_cond_wait", 4, il_lwp_cond_wait),
	S(lwp_mutex_timedlock) = ABI_EMUL("lwp_mutex_timedlock", 3, il_lwp_mutex_timedlock),
	S(lwp_mutex_wakeup) = ABI_EMUL("lwp_mutex_wakeup", 2, il_lwp_mutex_wakeup),
	S(lwp_mutex_trylock) = ABI_EMUL("lwp_mutex_trylock", 2, il_lwp_mutex_trylock),
	S(lwp_mutex_unlock) = ABI_EMUL("lwp_mutex_unlock", 1, il_lwp_mutex_unlock),
	S(lwp_mutex_register) = ABI_EMUL("lwp_mutex_register", 2, il_lwp_mutex_register),
	S(lwp_cond_broadcast) = ABI_EMUL("lwp_cond_broadcast", 1, il_lwp_cond_broadcast),
	S(lwp_sema_post) = ABI_EMUL("lwp_sema_post", 1, il_lwp_sema_post),
	S(lwp_sema_trywait) = ABI_EMUL("lwp_sema_trywait", 1, il_lwp_sema_trywait),
	S(lwp_sema_timedwait) = ABI_EMUL("lwp_sema_timedwait", 3, il_lwp_sema_timedwait),
	S(lwp_rwlock_sys) = ABI_EMUL("lwp_rwlock_sys", 3, il_lwp_rwlock_sys),
	S(port)		= ABI_EMUL("port", 6, il_port),
	S(sigqueue)	= ABI_EMUL("sigqueue", 5, illumos_sys_sigqueue),
	S(sigtimedwait)	= ABI_EMUL("sigtimedwait", 3, illumos_sys_sigtimedwait),
	S(signotify)	= ABI_EMUL("signotify", 3, il_signotify),
	S(upanic)	= ABI_EMUL("upanic", 2, illumos_sys_upanic),
	S(kaio)		= ABI_EMUL("kaio", 6, il_kaio),
	S(timer_create)	= ABI_EMUL("timer_create", 3, il_timer),
	S(timer_delete)	= ABI_EMUL("timer_delete", 1, il_timer),
	S(timer_settime) = ABI_EMUL("timer_settime", 4, il_timer),
	S(timer_gettime) = ABI_EMUL("timer_gettime", 2, il_timer),
	S(timer_getoverrun) = ABI_EMUL("timer_getoverrun", 1, il_timer),
	S(setitimer)	= ABI_EMUL("setitimer", 3, il_setitimer),
	S(getitimer)	= ABI_EMUL("getitimer", 2, il_getitimer),
	S(clock_getres)	= ABI_EMUL("clock_getres", 2, il_clock_getres),
	S(clock_settime) = ABI_EMUL("clock_settime", 2, il_clock_settime),
	S(mmapobj)	= ABI_EMUL("mmapobj", 5, il_mmapobj),
	S(door)		= ABI_EMUL("door", 6, il_door),
	S(mount)	= ABI_EMUL("mount", 6, il_mount),
	S(umount2)	= ABI_EMUL("umount2", 2, il_umount2),
	S(resolvepath)	= ABI_EMUL("resolvepath", 3, il_resolvepath),
	S(uname)	= ABI_EMUL("uname", 1, il_uname),
	S(systeminfo)	= ABI_EMUL("systeminfo", 3, il_systeminfo),
	S(sysconfig)	= ABI_EMUL("sysconfig", 1, il_sysconfig),
	S(getpagesizes)	= ABI_EMUL("getpagesizes", 2, il_getpagesizes),
	S(memcntl)	= ABI_EMUL("memcntl", 6, il_zero),
	S(privsys)	= ABI_EMUL("privsys", 6, il_privsys),
	S(ucredsys)	= ABI_EMUL("ucredsys", 3, il_ucredsys),
	S(zone)		= ABI_EMUL("zone", 5, il_zone),
	S(getrandom)	= ABI_PASS("getrandom", 3, __NR_getrandom),

	/* signals */
	S(kill)		= ABI_EMUL("kill", 2, illumos_sys_kill),
	S(lwp_kill)	= ABI_EMUL("lwp_kill", 2, illumos_sys_lwp_kill),
	S(sigaction)	= ABI_EMUL("sigaction", 3, illumos_sys_sigaction),
	S(sigprocmask)	= ABI_EMUL("sigprocmask", 3, illumos_sys_sigprocmask),
	S(lwp_sigmask)	= ABI_EMUL("lwp_sigmask", 4, illumos_sys_lwp_sigmask),
	S(sigsuspend)	= ABI_EMUL("sigsuspend", 1, illumos_sys_sigsuspend),
	S(sigpending)	= ABI_EMUL("sigpending", 2, illumos_sys_sigpending),
	S(sigaltstack)	= ABI_EMUL("sigaltstack", 2, illumos_sys_sigaltstack),
	S(sigresend)	= ABI_EMUL("sigresend", 3, illumos_sys_sigresend),
	S(context)	= ABI_EMUL("context", 2, illumos_sys_context),

	/* files */
	S(read)		= ABI_PASS("read", 3, __NR_read),
	S(write)	= ABI_PASS("write", 3, __NR_write),
	S(readv)	= ABI_PASS("readv", 3, __NR_readv),
	S(writev)	= ABI_PASS("writev", 3, __NR_writev),
	S(pread)	= ABI_EMUL("pread", 4, il_pread),
	S(pwrite)	= ABI_EMUL("pwrite", 4, il_pwrite),
	S(open)		= ABI_EMUL("open", 3, il_open),
	S(openat)	= ABI_EMUL("openat", 4, il_openat),
	S(close)	= ABI_PASS("close", 1, __NR_close),
	S(pipe)		= ABI_EMUL("pipe", 2, il_pipe),
	S(fcntl)	= ABI_EMUL("fcntl", 3, il_fcntl),
	S(ioctl)	= ABI_EMUL("ioctl", 3, il_ioctl),
	S(lseek)	= ABI_PASS("lseek", 3, __NR_lseek),
	S(fdsync)	= ABI_PASS("fdsync", 1, __NR_fsync),
	S(stat)		= ABI_EMUL("stat", 2, il_stat),
	S(statvfs)	= ABI_EMUL("statvfs", 2, il_statvfs),
	S(pause)	= ABI_EMUL("pause", 0, il_pause),
	S(times)	= ABI_PASS("times", 1, __NR_times),
	S(fstatvfs)	= ABI_EMUL("fstatvfs", 2, il_fstatvfs),
	S(lstat)	= ABI_EMUL("lstat", 2, il_lstat),
	S(fstat)	= ABI_EMUL("fstat", 2, il_fstat),
	S(fstatat)	= ABI_EMUL("fstatat", 4, il_fstatat),
	S(getdents)	= ABI_EMUL("getdents", 3, il_getdents),
	S(access)	= ABI_PASS("access", 2, __NR_access),
	S(faccessat)	= ABI_EMUL("faccessat", 4, il_faccessat),
	S(readlink)	= ABI_PASS("readlink", 3, __NR_readlink),
	S(readlinkat)	= ABI_EMUL("readlinkat", 4, il_readlinkat),
	S(chdir)	= ABI_PASS("chdir", 1, __NR_chdir),
	S(fchdir)	= ABI_PASS("fchdir", 1, __NR_fchdir),
	S(chroot)	= ABI_PASS("chroot", 1, __NR_chroot),
	S(getcwd)	= ABI_EMUL("getcwd", 2, il_getcwd),
	S(unlink)	= ABI_PASS("unlink", 1, __NR_unlink),
	S(unlinkat)	= ABI_EMUL("unlinkat", 3, il_unlinkat),
	S(rmdir)	= ABI_PASS("rmdir", 1, __NR_rmdir),
	S(mkdir)	= ABI_PASS("mkdir", 2, __NR_mkdir),
	S(mkdirat)	= ABI_EMUL("mkdirat", 3, il_mkdirat),
	S(mknod)	= ABI_PASS("mknod", 3, __NR_mknod),
	S(mknodat)	= ABI_EMUL("mknodat", 4, il_mknodat),
	S(rename)	= ABI_PASS("rename", 2, __NR_rename),
	S(renameat)	= ABI_EMUL("renameat", 4, il_renameat),
	S(link)		= ABI_PASS("link", 2, __NR_link),
	S(symlink)	= ABI_PASS("symlink", 2, __NR_symlink),
	S(symlinkat)	= ABI_EMUL("symlinkat", 3, il_symlinkat),
	S(chmod)	= ABI_PASS("chmod", 2, __NR_chmod),
	S(fchmod)	= ABI_PASS("fchmod", 2, __NR_fchmod),
	S(chown)	= ABI_PASS("chown", 3, __NR_chown),
	S(fchown)	= ABI_PASS("fchown", 3, __NR_fchown),
	S(fchownat)	= ABI_EMUL("fchownat", 5, il_fchownat),

	/* memory */
	S(mmap)		= ABI_EMUL("mmap", 6, il_mmap),
	S(munmap)	= ABI_PASS("munmap", 2, __NR_munmap),
	S(mprotect)	= ABI_PASS("mprotect", 3, __NR_mprotect),
	S(brk)		= ABI_EMUL("brk", 1, il_brk),

	/* time and polling */
	S(time)		= ABI_EMUL("time", 0, il_time),
	S(gettimeofday)	= ABI_PASS("gettimeofday", 1, __NR_gettimeofday),
	S(clock_gettime) = ABI_EMUL("clock_gettime", 2, il_clock_gettime),
	S(nanosleep)	= ABI_PASS("nanosleep", 2, __NR_nanosleep),
	S(pollsys)	= ABI_EMUL("pollsys", 4, il_pollsys),
	S(acl)		= ABI_EMUL("acl", 4, il_acl),
	S(facl)		= ABI_EMUL("facl", 4, il_facl),
	S(utimesys)	= ABI_EMUL("utimesys", 5, il_utimesys),
	S(pathconf)	= ABI_EMUL("pathconf", 2, il_pathconf),
	S(fpathconf)	= ABI_EMUL("fpathconf", 2, il_fpathconf),
	S(rusagesys)	= ABI_EMUL("rusagesys", 2, il_rusagesys),
};

const unsigned int illumos_nsysent = ARRAY_SIZE(illumos_sysent);

/*
 * 32-bit programs (see compat32.c and sparc.c).  The calls whose
 * arguments mean the same in both models share the handlers above;
 * these are the ones that pass 32-bit structures or split 64-bit values
 * in two words.  I386(n): Linux's 32-bit call n (on sparc64 the 32-bit
 * table has the same numbers as the 64-bit one).
 */
#ifdef CONFIG_X86_64
#define I386(n)		(ABI_NR_I386 + __NR_ia32_##n)
#else
#define I386(n)		(__NR_##n)
#endif
/* a 64-bit value as two arguments of a Linux 32-bit call */
#ifdef ABI_ARCH_SPARC
#define IL32_NPAIR(v)	(u32)((u64)(v) >> 32), (u32)(v)
#else
#define IL32_NPAIR(v)	(u32)(v), (u32)((u64)(v) >> 32)
#endif
#define IL_RLIM32_INFINITY	0x7fffffffU

/* illumos' 32-bit dev_t: major << 18 | minor */
static u32 il_dev32(dev_t d)
{
	return ((MAJOR(d) & 0x3fff) << 18) | (MINOR(d) & 0x3ffff);
}

/* struct stat32: everything 32 bits */
struct il_stat32 {
	u32	st_dev, st_pad1[3], st_ino, st_mode, st_nlink, st_uid, st_gid;
	u32	st_rdev, st_pad2[2];
	s32	st_size, st_pad3;
	s32	st_atim[2], st_mtim[2], st_ctim[2];
	s32	st_blksize, st_blocks;
	char	st_fstype[16];
	s32	st_pad4[8];
};

/* struct stat64 of a 32-bit program (64-bit members 4-byte aligned on i386) */
struct il_stat64_32 {
	u32	st_dev, st_pad1[3];
	u64	st_ino;
	u32	st_mode, st_nlink, st_uid, st_gid, st_rdev, st_pad2[2];
	s64	st_size;
	s32	st_atim[2], st_mtim[2], st_ctim[2];
	s32	st_blksize;
	s64	st_blocks;
	char	st_fstype[16];
	s32	st_pad4[8];
} IL_PACK32;
static_assert(sizeof(struct il_stat64_32) ==
	      (IS_ENABLED(CONFIG_X86_64) ? 144 : 152));

static long il32_put_stat(const struct kstat *k, void __user *u, bool big)
{
	u32 mode = k->mode, uid, gid;

	if (illumos_is_door_dev(k->dev))
		mode = (mode & ~S_IFMT) | 0xd000;	/* S_IFDOOR */
	uid = from_kuid_munged(current_user_ns(), k->uid);
	gid = from_kgid_munged(current_user_ns(), k->gid);
	if (big) {
		struct il_stat64_32 st = {
			.st_dev = il_dev32(k->dev), .st_ino = k->ino,
			.st_mode = mode, .st_nlink = k->nlink,
			.st_uid = uid, .st_gid = gid,
			.st_rdev = il_dev32(k->rdev), .st_size = k->size,
			.st_atim = { k->atime.tv_sec, k->atime.tv_nsec },
			.st_mtim = { k->mtime.tv_sec, k->mtime.tv_nsec },
			.st_ctim = { k->ctime.tv_sec, k->ctime.tv_nsec },
			.st_blksize = k->blksize, .st_blocks = k->blocks,
		};

		strscpy(st.st_fstype, il_fstype(k->dev), sizeof(st.st_fstype));
		return copy_to_user(u, &st, sizeof(st)) ? -EFAULT : 0;
	} else {
		struct il_stat32 st = {
			.st_dev = il_dev32(k->dev), .st_ino = k->ino,
			.st_mode = mode, .st_nlink = k->nlink,
			.st_uid = uid, .st_gid = gid,
			.st_rdev = il_dev32(k->rdev), .st_size = k->size,
			.st_atim = { k->atime.tv_sec, k->atime.tv_nsec },
			.st_mtim = { k->mtime.tv_sec, k->mtime.tv_nsec },
			.st_ctim = { k->ctime.tv_sec, k->ctime.tv_nsec },
			.st_blksize = k->blksize, .st_blocks = k->blocks,
		};

		/* what does not fit is an error, as on illumos */
		if (k->size > S32_MAX || k->ino > U32_MAX ||
		    k->blocks > S32_MAX)
			return -EOVERFLOW;
		strscpy(st.st_fstype, il_fstype(k->dev), sizeof(st.st_fstype));
		return copy_to_user(u, &st, sizeof(st)) ? -EFAULT : 0;
	}
}

static long il32_stat_path(int dfd, unsigned long path, bool follow,
			   unsigned long buf, bool big)
{
	struct kstat k;
	int err = abi_stat_path(dfd, (void __user *)path, follow, false, &k);

	return err ?: il32_put_stat(&k, (void __user *)buf, big);
}

static long il32_stat_fd(unsigned int fd, unsigned long buf, bool big)
{
	struct kstat k;
	int err = il_stat_fd(fd, &k);

	return err ?: il32_put_stat(&k, (void __user *)buf, big);
}

static long il32_fstatat_common(struct abi_ctx *ctx, bool big)
{
	if (!ctx->args[1])
		return il32_stat_fd(ctx->args[0], ctx->args[2], big);
	return il32_stat_path(illumos_dirfd(ctx->args[0]), ctx->args[1],
			      !(ctx->args[3] & 0x1000), ctx->args[2], big);
}

static long il32_fstatat(struct abi_ctx *ctx)
{
	return il32_fstatat_common(ctx, false);
}

static long il32_fstatat64(struct abi_ctx *ctx)
{
	return il32_fstatat_common(ctx, true);
}

static long il32_stat(struct abi_ctx *ctx)
{
	return il32_stat_path(AT_FDCWD, ctx->args[0], true, ctx->args[1], false);
}

static long il32_lstat(struct abi_ctx *ctx)
{
	return il32_stat_path(AT_FDCWD, ctx->args[0], false, ctx->args[1], false);
}

static long il32_fstat(struct abi_ctx *ctx)
{
	return il32_stat_fd(ctx->args[0], ctx->args[1], false);
}

static long il32_stat64(struct abi_ctx *ctx)
{
	return il32_stat_path(AT_FDCWD, ctx->args[0], true, ctx->args[1], true);
}

static long il32_lstat64(struct abi_ctx *ctx)
{
	return il32_stat_path(AT_FDCWD, ctx->args[0], false, ctx->args[1], true);
}

static long il32_fstat64(struct abi_ctx *ctx)
{
	return il32_stat_fd(ctx->args[0], ctx->args[1], true);
}

/* struct dirent32 { ino32_t d_ino; off32_t d_off; u16 d_reclen; d_name } */
static size_t il32_emit_dirent(void *buf, size_t room, const char *name,
			       int namlen, u64 ino, unsigned int type,
			       loff_t next)
{
	size_t reclen = ALIGN(10 + namlen + 1, 4);
	u8 *d = buf;

	if (reclen > room)
		return 0;
	memset(d, 0, reclen);
	*(u32 *)d = ino;
	*(s32 *)(d + 4) = next;
	*(u16 *)(d + 8) = reclen;
	memcpy(d + 10, name, namlen);
	return reclen;
}

static long il32_getdents(struct abi_ctx *ctx)
{
	return abi_getdents(ctx->args[0], (void __user *)ctx->args[1],
			    ctx->args[2], NULL, il32_emit_dirent);
}

/* open64(), openat64(): the same, large files allowed */
static long il32_open(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_openat, AT_FDCWD, ctx->args[0],
			   il_oflags_to_linux(ctx->args[1]) | O_LARGEFILE,
			   ctx->args[2]);
}

static long il32_openat(struct abi_ctx *ctx)
{
	return abi_native4(ctx, __NR_openat, illumos_dirfd(ctx->args[0]),
			   ctx->args[1],
			   il_oflags_to_linux(ctx->args[2]) | O_LARGEFILE,
			   ctx->args[3]);
}

/* llseek(fd, off (two words), whence): the offset in two registers */
static long il32_llseek(struct abi_ctx *ctx)
{
	loff_t off = (loff_t)il32_arg64(ctx, 1);
	CLASS(fd, f)(ctx->args[0]);
	loff_t r;

	if (fd_empty(f))
		return -EBADF;
	r = vfs_llseek(fd_file(f), off, ctx->args[3]);
	if (r < 0)
		return r;
	return il32_ret64(ctx, r);
}

/* lseek(fd, off32, whence) */
static long il32_lseek(struct abi_ctx *ctx)
{
	return abi_native3(ctx, I386(lseek), ctx->args[0], (s32)ctx->args[1],
			   ctx->args[2]);
}

/*
 * pread(fd, buf, n, off32), pread64(fd, buf, n, off (two words)): the
 * words come in the order Linux's 32-bit pread64 takes them
 */
static long il32_pread(struct abi_ctx *ctx)
{
	return abi_native(ctx, I386(pread64), ctx->args[0], ctx->args[1],
			  ctx->args[2], IL32_NPAIR((u32)ctx->args[3]), 0);
}

static long il32_pwrite(struct abi_ctx *ctx)
{
	return abi_native(ctx, I386(pwrite64), ctx->args[0], ctx->args[1],
			  ctx->args[2], IL32_NPAIR((u32)ctx->args[3]), 0);
}

static long il32_pread64(struct abi_ctx *ctx)
{
	return abi_native5(ctx, I386(pread64), ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3], ctx->args[4]);
}

static long il32_pwrite64(struct abi_ctx *ctx)
{
	return abi_native5(ctx, I386(pwrite64), ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3], ctx->args[4]);
}

/* mmap(..., off32), mmap64(addr, len, prot, flags, fd, off (two words)) */
static long il32_mmap64(struct abi_ctx *ctx)
{
	ctx->args[5] = il32_arg64(ctx, 5);
	return il_mmap(ctx);
}

/*
 * getrlimit(r, struct rlimit32 *), getrlimit64(r, struct rlimit64 *),
 * and set: through the i386 prlimit64(), which has 64-bit limits.
 */
static long il32_getrlimit_post(struct abi_ctx *ctx, long ret)
{
	struct rlimit64 r;

	if (ret)
		return ret;
	if (copy_from_user(&r, (void __user *)ctx->priv[0], sizeof(r)))
		return -EFAULT;
	if (ctx->priv[1]) {			/* rlimit64 */
		u64 v[2] = { r.rlim_cur, r.rlim_max };
		int i;

		for (i = 0; i < 2; i++)
			if (v[i] == RLIM64_INFINITY)
				v[i] = IL_RLIM_INFINITY;
		return copy_to_user((void __user *)ctx->args[1], v,
				    sizeof(v)) ? -EFAULT : 0;
	} else {
		u32 v[2];
		u64 w[2] = { r.rlim_cur, r.rlim_max };
		int i;

		for (i = 0; i < 2; i++)
			v[i] = w[i] >= IL_RLIM32_INFINITY ?
			       IL_RLIM32_INFINITY : w[i];
		return copy_to_user((void __user *)ctx->args[1], v,
				    sizeof(v)) ? -EFAULT : 0;
	}
}

static long il32_getrlimit_common(struct abi_ctx *ctx, bool big)
{
	int r = il_rlimit(ctx->args[0]);
	void __user *g;

	if (r < 0)
		return -EINVAL;
	g = abi_gap(ctx, sizeof(struct rlimit64));
	ctx->priv[0] = (unsigned long)g;
	ctx->priv[1] = big;
	ctx->post = il32_getrlimit_post;
	return abi_native4(ctx, I386(prlimit64), 0, r, 0, (unsigned long)g);
}

static long il32_getrlimit(struct abi_ctx *ctx)
{
	return il32_getrlimit_common(ctx, false);
}

static long il32_getrlimit64(struct abi_ctx *ctx)
{
	return il32_getrlimit_common(ctx, true);
}

static long il32_setrlimit_common(struct abi_ctx *ctx, bool big)
{
	int r = il_rlimit(ctx->args[0]), i;
	struct rlimit64 rl;
	void __user *g;
	u64 v[2];

	if (r < 0)
		return -EINVAL;
	if (big) {
		if (copy_from_user(v, (void __user *)ctx->args[1], sizeof(v)))
			return -EFAULT;
		for (i = 0; i < 2; i++)
			if (v[i] == IL_RLIM_INFINITY)
				v[i] = RLIM64_INFINITY;
	} else {
		u32 w[2];

		if (copy_from_user(w, (void __user *)ctx->args[1], sizeof(w)))
			return -EFAULT;
		for (i = 0; i < 2; i++)
			v[i] = w[i] == IL_RLIM32_INFINITY ? RLIM64_INFINITY : w[i];
	}
	rl.rlim_cur = v[0];
	rl.rlim_max = v[1];
	g = abi_gap(ctx, sizeof(rl));
	if (copy_to_user(g, &rl, sizeof(rl)))
		return -EFAULT;
	return abi_native4(ctx, I386(prlimit64), 0, r, (unsigned long)g, 0);
}

static long il32_setrlimit(struct abi_ctx *ctx)
{
	return il32_setrlimit_common(ctx, false);
}

static long il32_setrlimit64(struct abi_ctx *ctx)
{
	return il32_setrlimit_common(ctx, true);
}

#ifdef CONFIG_X86_64
/* lwp_private(op, which, base): %gs is the 32-bit thread pointer */
static long il32_lwp_private(struct abi_ctx *ctx)
{
	if (ctx->args[1] != 1)		/* _LWP_GSBASE only */
		return -EINVAL;
	if (ctx->args[0] == 0)		/* _LWP_SETPRIVATE */
		return abi32_set_gs((u32)ctx->args[2]);
	if (ctx->args[0] == 1)		/* _LWP_GETPRIVATE */
		return put_user((u32)current->thread.gsbase,
				(u32 __user *)ctx->args[2]) ? -EFAULT : 0;
	return -EINVAL;
}

#endif

static long il32_getpagesizes(struct abi_ctx *ctx)
{
	if (!ctx->args[0] || !ctx->args[1])
		return 1;
	return put_user((u32)PAGE_SIZE, (u32 __user *)ctx->args[0]) ?
	       -EFAULT : 1;
}

/*
 * sysi86(SI86FPSTART, &_fp_hw, fcw, mxcsr): 32-bit libc's start-up
 * asks for the FPU kind (FP_387) and whether there is SSE (1), and must
 * get an answer.  The control words it asks for are Linux's defaults.
 */
#ifdef CONFIG_X86_64
static long il32_sysi86(struct abi_ctx *ctx)
{
	if (ctx->args[0] != 0x29)		/* SI86FPSTART */
		return il_sysi86(ctx);
	return put_user(3, (u32 __user *)ctx->args[1]) ? -EFAULT : 1;
}
#endif

const struct abi_sysent illumos_sysent32[] = {
	/* the same in both models */
	S(exit)		= ABI_EMUL("exit", 1, il_exit),
	S(getpid)	= ABI_EMUL("getpid", 0, il_getpid),
	S(getuid)	= ABI_EMUL("getuid", 0, il_getuid),
	S(getgid)	= ABI_EMUL("getgid", 0, il_getgid),
	S(umask)	= ABI_PASS("umask", 1, __NR_umask),
	S(alarm)	= ABI_PASS("alarm", 1, __NR_alarm),
	S(read)		= ABI_PASS("read", 3, __NR_read),
	S(write)	= ABI_PASS("write", 3, __NR_write),
	S(readv)	= ABI_PASS("readv", 3, __NR_readv),
	S(writev)	= ABI_PASS("writev", 3, __NR_writev),
	S(close)	= ABI_PASS("close", 1, __NR_close),
	S(pipe)		= ABI_EMUL("pipe", 2, il_pipe),
	S(fdsync)	= ABI_PASS("fdsync", 1, __NR_fsync),
	S(access)	= ABI_PASS("access", 2, __NR_access),
	S(faccessat)	= ABI_EMUL("faccessat", 4, il_faccessat),
	S(readlink)	= ABI_PASS("readlink", 3, __NR_readlink),
	S(readlinkat)	= ABI_EMUL("readlinkat", 4, il_readlinkat),
	S(chdir)	= ABI_PASS("chdir", 1, __NR_chdir),
	S(fchdir)	= ABI_PASS("fchdir", 1, __NR_fchdir),
	S(getcwd)	= ABI_EMUL("getcwd", 2, il_getcwd),
	S(unlink)	= ABI_PASS("unlink", 1, __NR_unlink),
	S(unlinkat)	= ABI_EMUL("unlinkat", 3, il_unlinkat),
	S(rmdir)	= ABI_PASS("rmdir", 1, __NR_rmdir),
	S(mkdir)	= ABI_PASS("mkdir", 2, __NR_mkdir),
	S(mkdirat)	= ABI_EMUL("mkdirat", 3, il_mkdirat),
	S(rename)	= ABI_PASS("rename", 2, __NR_rename),
	S(renameat)	= ABI_EMUL("renameat", 4, il_renameat),
	S(link)		= ABI_PASS("link", 2, __NR_link),
	S(symlink)	= ABI_PASS("symlink", 2, __NR_symlink),
	S(symlinkat)	= ABI_EMUL("symlinkat", 3, il_symlinkat),
	S(chmod)	= ABI_PASS("chmod", 2, __NR_chmod),
	S(fchmod)	= ABI_PASS("fchmod", 2, __NR_fchmod),
	S(chown)	= ABI_PASS("chown", 3, __NR_chown),
	S(fchown)	= ABI_PASS("fchown", 3, __NR_fchown),
	S(fchownat)	= ABI_EMUL("fchownat", 5, il_fchownat),
	S(munmap)	= ABI_PASS("munmap", 2, __NR_munmap),
	S(mprotect)	= ABI_PASS("mprotect", 3, __NR_mprotect),
	S(brk)		= ABI_EMUL("brk", 1, il_brk),
	S(mmap)		= ABI_EMUL("mmap", 6, il_mmap),
	S(mmapobj)	= ABI_EMUL("mmapobj", 5, il_mmapobj),
	S(memcntl)	= ABI_EMUL("memcntl", 6, il_zero),
	S(resolvepath)	= ABI_EMUL("resolvepath", 3, il_resolvepath),
	S(uname)	= ABI_EMUL("uname", 1, il_uname),
	S(systeminfo)	= ABI_EMUL("systeminfo", 3, il_systeminfo),
	S(sysconfig)	= ABI_EMUL("sysconfig", 1, il_sysconfig),
	S(lwp_self)	= ABI_EMUL("lwp_self", 0, il_lwp_self),
	S(yield)	= ABI_EMUL("yield", 0, il_yield),
	S(time)		= ABI_EMUL("time", 0, il_time),
	S(gettimeofday)	= ABI_PASS("gettimeofday", 1, __NR_gettimeofday),
	S(clock_gettime) = ABI_EMUL("clock_gettime", 2, il_clock_gettime),
	S(nanosleep)	= ABI_PASS("nanosleep", 2, __NR_nanosleep),
	S(getrandom)	= ABI_PASS("getrandom", 3, __NR_getrandom),
	S(execve)	= ABI_PASS("execve", 3, __NR_execve),
	S(lwp_sigmask)	= ABI_EMUL("lwp_sigmask", 4, illumos_sys_lwp_sigmask),
	S(open)		= ABI_EMUL("open", 3, il32_open),
	S(context)	= ABI_EMUL("context", 2, il32_sys_context),
	/* threads: lwp_create reads a ucontext32_t, the rest pass ids */
	S(lwp_create)	= ABI_EMUL("lwp_create", 3, il32_lwp_create),
	S(lwp_exit)	= ABI_EMUL("lwp_exit", 0, il_lwp_exit),
	S(lwp_continue)	= ABI_EMUL("lwp_continue", 1, il_lwp_continue),
	S(lwp_suspend)	= ABI_EMUL("lwp_suspend", 1, il_lwp_suspend),
	S(lwp_wait)	= ABI_EMUL("lwp_wait", 2, il_lwp_wait),
	S(lwp_detach)	= ABI_EMUL("lwp_detach", 1, il_lwp_detach),
	S(pathconf)	= ABI_EMUL("pathconf", 2, il_pathconf),
	S(fpathconf)	= ABI_EMUL("fpathconf", 2, il_fpathconf),
	S(rusagesys)	= ABI_EMUL("rusagesys", 2, il_rusagesys),
	S(sigaltstack)	= ABI_EMUL("sigaltstack", 2, il32_sys_sigaltstack),
	S(sigsuspend)	= ABI_EMUL("sigsuspend", 1, illumos_sys_sigsuspend),
	S(pollsys)	= ABI_EMUL("pollsys", 4, il_pollsys),
	S(privsys)	= ABI_EMUL("privsys", 6, il_privsys),
	S(zone)		= ABI_EMUL("zone", 5, il_zone),
	S(uucopy)	= ABI_EMUL("uucopy", 3, il_uucopy),
	S(umount2)	= ABI_EMUL("umount2", 2, il_umount2),
	/* sockets: the calls without pointer-sized fields */
	S(so_socket)	= ABI_EMUL("so_socket", 5, il_so_socket),
	S(so_socketpair) = ABI_EMUL("so_socketpair", 1, il_so_socketpair),
	S(bind)		= ABI_EMUL("bind", 4, il_so_bind),
	S(connect)	= ABI_EMUL("connect", 4, il_so_connect),
	S(listen)	= ABI_EMUL("listen", 3, il_so_listen),
	S(accept)	= ABI_EMUL("accept", 5, il_so_accept),
	S(shutdown)	= ABI_EMUL("shutdown", 3, il_so_shutdown),
	S(getsockname)	= ABI_EMUL("getsockname", 4, il_so_getsockname),
	S(getpeername)	= ABI_EMUL("getpeername", 4, il_so_getpeername),
	S(getsockopt)	= ABI_EMUL("getsockopt", 6, il_so_getsockopt),
	S(setsockopt)	= ABI_EMUL("setsockopt", 6, il_so_setsockopt),
	S(send)		= ABI_EMUL("send", 4, il_so_send),
	S(recv)		= ABI_EMUL("recv", 4, il_so_recv),
	S(sendto)	= ABI_EMUL("sendto", 6, il_so_sendto),
	S(recvfrom)	= ABI_EMUL("recvfrom", 6, il_so_recvfrom),
	S(ucredsys)	= ABI_EMUL("ucredsys", 3, il_ucredsys),
	S(door)		= ABI_EMUL("door", 6, il_door),
	S(mount)	= ABI_EMUL("mount", 6, il_mount),	/* fattach */
	S(sendmsg)	= ABI_EMUL("sendmsg", 3, il32_so_sendmsg),
	S(recvmsg)	= ABI_EMUL("recvmsg", 3, il32_so_recvmsg),
	S(statvfs)	= ABI_EMUL("statvfs", 2, il32_statvfs),
	S(fstatvfs)	= ABI_EMUL("fstatvfs", 2, il32_fstatvfs),
	S(statvfs64)	= ABI_EMUL("statvfs64", 2, il32_statvfs64),
	S(fstatvfs64)	= ABI_EMUL("fstatvfs64", 2, il32_fstatvfs64),
	S(acl)		= ABI_EMUL("acl", 4, il_acl),
	S(facl)		= ABI_EMUL("facl", 4, il_facl),
	S(utimesys)	= ABI_EMUL("utimesys", 5, il_utimesys),
	S(forksys)	= ABI_EMUL("forksys", 2, il_forksys),
	S(vfork)	= ABI_EMUL("vfork", 0, il_vfork),
	S(waitid)	= ABI_EMUL("waitsys", 4, il32_sys_waitsys),
	S(pgrpsys)	= ABI_EMUL("pgrpsys", 3, il_pgrpsys),
	S(setuid)	= ABI_PASS("setuid", 1, __NR_setuid),
	S(setgid)	= ABI_PASS("setgid", 1, __NR_setgid),
	S(kill)		= ABI_EMUL("kill", 2, illumos_sys_kill),
	S(lwp_kill)	= ABI_EMUL("lwp_kill", 2, illumos_sys_lwp_kill),
	S(sigprocmask)	= ABI_EMUL("sigprocmask", 3, illumos_sys_sigprocmask),
	S(sigpending)	= ABI_EMUL("sigpending", 2, illumos_sys_sigpending),
	S(ioctl)	= ABI_EMUL("ioctl", 3, il_ioctl),
	S(fcntl)	= ABI_EMUL("fcntl", 3, il_fcntl),
	S(mknod)	= ABI_PASS("mknod", 3, __NR_mknod),
	S(mknodat)	= ABI_EMUL("mknodat", 4, il_mknodat),
	S(chroot)	= ABI_PASS("chroot", 1, __NR_chroot),
	S(times)	= ABI_PASS("times", 1, __NR_times),
	S(pause)	= ABI_PASS("pause", 0, __NR_pause),
#ifdef CONFIG_X86_64
	S(sysi86)	= ABI_EMUL("sysi86", 4, il32_sysi86),
#endif
	S(schedctl)	= ABI_EMUL("schedctl", 0, il_schedctl),
	S(lwp_park)	= ABI_EMUL("lwp_park", 3, il_lwp_park),
	S(lwp_cond_signal) = ABI_EMUL("lwp_cond_signal", 1, il_lwp_cond_signal),
	S(lwp_cond_broadcast) = ABI_EMUL("lwp_cond_broadcast", 1, il_lwp_cond_broadcast),
	S(lwp_sema_post) = ABI_EMUL("lwp_sema_post", 1, il_lwp_sema_post),
	S(lwp_sema_trywait) = ABI_EMUL("lwp_sema_trywait", 1, il_lwp_sema_trywait),
	S(lwp_sema_timedwait) = ABI_EMUL("lwp_sema_timedwait", 3, il_lwp_sema_timedwait),
	S(lwp_rwlock_sys) = ABI_EMUL("lwp_rwlock_sys", 3, il_lwp_rwlock_sys),
	S(port)		= ABI_EMUL("port", 6, il_port),
	S(sigqueue)	= ABI_EMUL("sigqueue", 5, illumos_sys_sigqueue),
	S(sigtimedwait)	= ABI_EMUL("sigtimedwait", 3, illumos_sys_sigtimedwait),
	S(sigresend)	= ABI_EMUL("sigresend", 3, illumos_sys_sigresend),
	S(signotify)	= ABI_EMUL("signotify", 3, il_signotify),
	S(upanic)	= ABI_EMUL("upanic", 2, illumos_sys_upanic),
	S(kaio)		= ABI_EMUL("kaio", 6, il_kaio),
	S(timer_create)	= ABI_EMUL("timer_create", 3, il_timer),
	S(timer_delete)	= ABI_EMUL("timer_delete", 1, il_timer),
	S(timer_settime) = ABI_EMUL("timer_settime", 4, il_timer),
	S(timer_gettime) = ABI_EMUL("timer_gettime", 2, il_timer),
	S(timer_getoverrun) = ABI_EMUL("timer_getoverrun", 1, il_timer),
	S(setitimer)	= ABI_EMUL("setitimer", 3, il_setitimer),
	S(getitimer)	= ABI_EMUL("getitimer", 2, il_getitimer),
	S(clock_getres)	= ABI_EMUL("clock_getres", 2, il_clock_getres),
	S(clock_settime) = ABI_EMUL("clock_settime", 2, il_clock_settime),
	S(lwp_cond_wait) = ABI_EMUL("lwp_cond_wait", 4, il_lwp_cond_wait),
	S(lwp_mutex_timedlock) = ABI_EMUL("lwp_mutex_timedlock", 3, il_lwp_mutex_timedlock),
	S(lwp_mutex_wakeup) = ABI_EMUL("lwp_mutex_wakeup", 2, il_lwp_mutex_wakeup),
	S(lwp_mutex_trylock) = ABI_EMUL("lwp_mutex_trylock", 2, il_lwp_mutex_trylock),
	S(lwp_mutex_unlock) = ABI_EMUL("lwp_mutex_unlock", 1, il_lwp_mutex_unlock),
	S(lwp_mutex_register) = ABI_EMUL("lwp_mutex_register", 2, il_lwp_mutex_register),
	S(openat)	= ABI_EMUL("openat", 4, il32_openat),
	/* 32-bit layouts */
	S(open64)	= ABI_EMUL("open64", 3, il32_open),
	S(openat64)	= ABI_EMUL("openat64", 4, il32_openat),
	S(fstatat)	= ABI_EMUL("fstatat", 4, il32_fstatat),
	S(fstatat64)	= ABI_EMUL("fstatat64", 4, il32_fstatat64),
	S(stat)		= ABI_EMUL("stat", 2, il32_stat),
	S(lstat)	= ABI_EMUL("lstat", 2, il32_lstat),
	S(fstat)	= ABI_EMUL("fstat", 2, il32_fstat),
	S(stat64)	= ABI_EMUL("stat64", 2, il32_stat64),
	S(lstat64)	= ABI_EMUL("lstat64", 2, il32_lstat64),
	S(fstat64)	= ABI_EMUL("fstat64", 2, il32_fstat64),
	S(getdents)	= ABI_EMUL("getdents", 3, il32_getdents),
	S(getdents64)	= ABI_EMUL("getdents64", 3, il_getdents),
	S(lseek)	= ABI_EMUL("lseek", 3, il32_lseek),
	S(llseek)	= ABI_EMUL("llseek", 4, il32_llseek),
	S(pread)	= ABI_EMUL("pread", 4, il32_pread),
	S(pwrite)	= ABI_EMUL("pwrite", 4, il32_pwrite),
	S(pread64)	= ABI_EMUL("pread64", 5, il32_pread64),
	S(pwrite64)	= ABI_EMUL("pwrite64", 5, il32_pwrite64),
	S(mmap64)	= ABI_EMUL("mmap64", 7, il32_mmap64),
	S(getrlimit)	= ABI_EMUL("getrlimit", 2, il32_getrlimit),
	S(setrlimit)	= ABI_EMUL("setrlimit", 2, il32_setrlimit),
	S(getrlimit64)	= ABI_EMUL("getrlimit64", 2, il32_getrlimit64),
	S(setrlimit64)	= ABI_EMUL("setrlimit64", 2, il32_setrlimit64),
#ifdef CONFIG_X86_64
	S(lwp_private)	= ABI_EMUL("lwp_private", 3, il32_lwp_private),
#endif
	S(getpagesizes)	= ABI_EMUL("getpagesizes", 2, il32_getpagesizes),
	S(sigaction)	= ABI_EMUL("sigaction", 3, il32_sys_sigaction),
};

const unsigned int illumos_nsysent32 = ARRAY_SIZE(illumos_sysent32);
