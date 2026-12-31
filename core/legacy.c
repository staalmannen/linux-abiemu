// SPDX-License-Identifier: GPL-2.0
/*
 * abiemu core - the Linux calls that arm64 (and the other architectures
 * of asm-generic/unistd.h) have only in their newer form.  Personalities
 * name them as on x86-64 (__NR_mkdir, __NR_fork, __NR_select, ...);
 * abi_native() hands them here to become mkdirat(AT_FDCWD, ...),
 * clone(SIGCHLD, ...), pselect6(...) and so on.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/fcntl.h>
#include <linux/time.h>
#include <linux/uaccess.h>
#include <abiemu/abiemu.h>

/* dup2(fd, fd) checks fd and returns it: an F_GETFD of fd */
static long abi_dup2_same_post(struct abi_ctx *ctx, long ret)
{
	return ret < 0 ? ret : (long)ctx->lpriv;
}

/* a struct timeval (or none) in user memory as a timespec in the gap */
static int abi_tv_to_ts(struct abi_ctx *ctx, unsigned long utv, int n,
			unsigned long *uts)
{
	struct __kernel_old_timeval tv[2];
	struct __kernel_timespec ts[2];
	void __user *g;
	int i;

	if (!utv) {
		*uts = 0;
		return 0;
	}
	if (copy_from_user(tv, (void __user *)utv, n * sizeof(tv[0])))
		return -EFAULT;
	for (i = 0; i < n; i++) {
		ts[i].tv_sec = tv[i].tv_sec;
		ts[i].tv_nsec = tv[i].tv_usec * NSEC_PER_USEC;
	}
	g = abi_gap(ctx, n * sizeof(ts[0]));
	if (copy_to_user(g, ts, n * sizeof(ts[0])))
		return -EFAULT;
	*uts = (unsigned long)g;
	return 0;
}

long abi_native_legacy(struct abi_ctx *ctx, int *nr, unsigned long *a)
{
	unsigned long t;
	int err;

	switch (*nr) {
	case __NR_chmod:	/* (path, mode) */
		*nr = __NR_fchmodat;
		a[2] = a[1]; a[1] = a[0]; a[0] = AT_FDCWD;
		return 0;
	case __NR_chown:	/* (path, uid, gid) */
	case __NR_lchown:
		a[4] = *nr == __NR_lchown ? AT_SYMLINK_NOFOLLOW : 0;
		*nr = __NR_fchownat;
		a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = AT_FDCWD;
		return 0;
	case __NR_dup2:		/* (old, new) */
		if (a[0] == a[1]) {
			ctx->lpriv = a[1];
			ctx->lpost = abi_dup2_same_post;
			*nr = __NR_fcntl;
			a[1] = F_GETFD;
			return 0;
		}
		*nr = __NR_dup3;
		a[2] = 0;
		return 0;
	case __NR_fork:		/* clone(flags, sp, ptid, ctid, tls) */
	case __NR_vfork:
		a[0] = SIGCHLD | (*nr == __NR_vfork ? CLONE_VM | CLONE_VFORK : 0);
		a[1] = a[2] = a[3] = a[4] = 0;
		*nr = __NR_clone;
		return 0;
	case __NR_getpgrp:
		*nr = __NR_getpgid;
		a[0] = 0;
		return 0;
	case __NR_link:		/* (old, new) */
		*nr = __NR_linkat;
		a[3] = a[1]; a[2] = AT_FDCWD; a[1] = a[0]; a[0] = AT_FDCWD;
		a[4] = 0;
		return 0;
	case __NR_mkdir:	/* (path, mode) */
		*nr = __NR_mkdirat;
		a[2] = a[1]; a[1] = a[0]; a[0] = AT_FDCWD;
		return 0;
	case __NR_poll: {	/* (fds, n, ms) -> ppoll(fds, n, ts, NULL, 0) */
		long ms = (int)a[2];

		t = 0;
		if (ms >= 0) {
			struct __kernel_timespec ts = {
				.tv_sec = ms / MSEC_PER_SEC,
				.tv_nsec = (ms % MSEC_PER_SEC) * NSEC_PER_MSEC,
			};
			void __user *g = abi_gap(ctx, sizeof(ts));

			if (copy_to_user(g, &ts, sizeof(ts)))
				return -EFAULT;
			t = (unsigned long)g;
		}
		*nr = __NR_ppoll;
		a[2] = t; a[3] = 0; a[4] = 0;
		return 0;
	}
	case __NR_readlink:	/* (path, buf, size) */
		*nr = __NR_readlinkat;
		a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = AT_FDCWD;
		return 0;
	case __NR_rename:	/* (old, new) */
		*nr = __NR_renameat2;
		a[3] = a[1]; a[2] = AT_FDCWD; a[1] = a[0]; a[0] = AT_FDCWD;
		a[4] = 0;
		return 0;
#if __NR_renameat >= ABI_NR_LEGACY
	case __NR_renameat:	/* (olddir, old, newdir, new) */
		*nr = __NR_renameat2;
		a[4] = 0;
		return 0;
#endif
	case __NR_rmdir:	/* (path) */
	case __NR_unlink:
		a[2] = *nr == __NR_rmdir ? AT_REMOVEDIR : 0;
		*nr = __NR_unlinkat;
		a[1] = a[0]; a[0] = AT_FDCWD;
		return 0;
	case __NR_select:	/* (n, r, w, e, tv): the BSDs leave tv alone */
		err = abi_tv_to_ts(ctx, a[4], 1, &t);
		if (err)
			return err;
		*nr = __NR_pselect6;
		a[4] = t; a[5] = 0;
		return 0;
	case __NR_symlink:	/* (target, path) */
		*nr = __NR_symlinkat;
		a[2] = a[1]; a[1] = AT_FDCWD;
		return 0;
	case __NR_utimes:	/* (path, tv[2]) */
		err = abi_tv_to_ts(ctx, a[1], 2, &t);
		if (err)
			return err;
		*nr = __NR_utimensat;
		a[2] = t; a[1] = a[0]; a[0] = AT_FDCWD; a[3] = 0;
		return 0;
	}
	return -ENOSYS;
}
EXPORT_SYMBOL_GPL(abi_native_legacy);
