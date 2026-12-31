// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - system calls
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/anon_inodes.h>
#include <linux/pid_namespace.h>
#include <linux/namei.h>
#include <linux/stat.h>
#include <linux/slab.h>
#include <linux/mman.h>
#include <linux/mount.h>
#include <linux/dcache.h>
#include <linux/uaccess.h>
#include <linux/timekeeping.h>
#include <linux/hashtable.h>
#include <linux/wait.h>
#include <linux/sched/signal.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/resource.h>
#include <linux/time.h>
#include <uapi/linux/sched.h>
#include <uapi/linux/magic.h>
#include <linux/uio.h>
#include <linux/module.h>
#include <uapi/linux/mount.h>
#include <asm/unistd.h>

#include <linux/xarray.h>

#include "plan9.h"

/*
 * Errors
 */

/* errstr(char *buf, uint n): swap the error string with buf */
static long p9_sys_errstr(struct abi_ctx *ctx)
{
	struct p9_task *t = p9_task();
	char *ubuf = (char __user *)ctx->args[0];
	size_t n = min_t(size_t, ctx->args[1], P9_ERRMAX);
	char new[P9_ERRMAX];
	long len;

	if (!t)
		return -ENOMEM;
	if (!n)
		return 0;
	len = strncpy_from_user(new, ubuf, n);
	if (len < 0)
		return len;
	new[min_t(long, len, n - 1)] = 0;
	if (copy_to_user(ubuf, t->errstr, min(strlen(t->errstr) + 1, n)) ||
	    put_user(0, ubuf + n - 1))
		return -EFAULT;
	strscpy(t->errstr, new, sizeof(t->errstr));
	return 0;
}

static long p9_sys_old_errstr(struct abi_ctx *ctx)
{
	ctx->args[1] = 64;
	return p9_sys_errstr(ctx);
}

/*
 * Files
 */
/*
 * Plan 9 has no controlling terminals: a daemon opening the console
 * (syslog opens #c/cons) must not get it as one, and then the hangups
 * and job control signals of that terminal, hence O_NOCTTY.
 */
static unsigned int p9_omode(unsigned long mode)
{
	unsigned int f = O_NOCTTY;

	switch (mode & 3) {
	case P9_OWRITE:	f |= O_WRONLY; break;
	case P9_ORDWR:	f |= O_RDWR; break;
	default:	f |= O_RDONLY; break;
	}
	if (mode & P9_OTRUNC)
		f |= O_TRUNC;
	if (mode & P9_OCEXEC)
		f |= O_CLOEXEC;
	if (mode & P9_OEXCL)
		f |= O_EXCL;
	return f;
}

/* is @path the dup device's directory, /fd, wherever it is bound? */
bool p9_is_fd_dir(const struct path *path)
{
	struct path fdd;
	bool ret = false;

	if (!kern_path("/fd", LOOKUP_FOLLOW, &fdd)) {
		ret = path->dentry == fdd.dentry;
		path_put(&fdd);
	}
	return ret;
}

/*
 * The dup device (#d, bound on /fd): is @uname /fd/N (or /fd/Nctl if
 * @ctl), by any name (as ./fd/N from exportfs -r /)?  Then *fd = N.
 */
static bool p9_fd_name_ctl(const char __user *uname, unsigned int *fd,
			   bool ctl)
{
	struct path dir;
	char *name, *slash;
	bool ret = false;
	long len;

	name = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!name)
		return false;
	len = strncpy_from_user(name, uname, PATH_MAX);
	if (len <= 0 || len >= PATH_MAX)
		goto out;
	if (ctl) {
		if (len < 4 || strcmp(name + len - 3, "ctl"))
			goto out;
		name[len - 3] = 0;
	}
	slash = strrchr(name, '/');
	if (!slash || !slash[1] || kstrtouint(slash + 1, 10, fd))
		goto out;
	if (!strncmp(name, "/fd/", 4) && slash == name + 3) {
		ret = true;
		goto out;
	}
	*slash = 0;
	if (kern_path(name[0] ? name : "/", LOOKUP_FOLLOW, &dir))
		goto out;
	ret = p9_is_fd_dir(&dir);
	path_put(&dir);
out:
	kfree(name);
	return ret;
}

bool p9_fd_name(const char __user *uname, unsigned int *fd)
{
	return p9_fd_name_ctl(uname, fd, false);
}

bool p9_fdctl_name(const char __user *uname, unsigned int *fd)
{
	return p9_fd_name_ctl(uname, fd, true);
}

/* /fd/Nctl: a read-only file holding N's line, as in /proc/n/fd */
static ssize_t p9_fdctl_read(struct file *f, char __user *u, size_t n,
			     loff_t *pos)
{
	const char *s = f->private_data;

	return simple_read_from_buffer(u, n, pos, s, strlen(s));
}

static int p9_fdctl_release(struct inode *inode, struct file *f)
{
	kfree(f->private_data);
	return 0;
}

static const struct file_operations p9_fdctl_fops = {
	.read		= p9_fdctl_read,
	.release	= p9_fdctl_release,
	.llseek		= default_llseek,
};

static long p9_fdctl_open(unsigned int fd, bool cexec)
{
	struct file *f = fget_raw(fd);
	char *path, *line;
	long ret;

	if (!f)
		return -ENOENT;
	path = kmalloc(PATH_MAX, GFP_KERNEL);
	line = kmalloc(PATH_MAX + 128, GFP_KERNEL);
	if (!path || !line) {
		fput(f);
		kfree(path);
		kfree(line);
		return -ENOMEM;
	}
	p9_fd_print(f, fd, path, line, PATH_MAX + 128);
	fput(f);
	kfree(path);
	ret = anon_inode_getfd("p9fdctl", &p9_fdctl_fops, line,
			       O_RDONLY | (cexec ? O_CLOEXEC : 0));
	if (ret < 0)
		kfree(line);
	return ret;
}

/*
 * Plan 9 lets the file of a running program be replaced (mk install over
 * the grep that a pipeline is just using); Linux says ETXTBSY.  If @uname
 * is such a file take the name away, so that the native open makes a new
 * file; the program keeps the old one.  Returns the mode for the new
 * file, or 0 if there was nothing to do.
 */
static umode_t p9_unbusy(const char __user *uname)
{
	struct dentry *parent;
	struct inode *inode, *dir;
	struct path path;
	umode_t mode = 0;

	if (user_path_at(AT_FDCWD, uname, LOOKUP_FOLLOW, &path))
		return 0;
	inode = d_inode(path.dentry);
	if (!S_ISREG(inode->i_mode) ||
	    atomic_read(&inode->i_writecount) >= 0 ||
	    inode_permission(mnt_idmap(path.mnt), inode, MAY_WRITE) ||
	    mnt_want_write(path.mnt))
		goto out;
	parent = dget_parent(path.dentry);
	dir = d_inode(parent);
	inode_lock_nested(dir, I_MUTEX_PARENT);
	if (path.dentry->d_parent == parent && !d_unhashed(path.dentry) &&
	    !inode_permission(mnt_idmap(path.mnt), dir, MAY_WRITE | MAY_EXEC) &&
	    !vfs_unlink(mnt_idmap(path.mnt), dir, path.dentry, NULL))
		mode = inode->i_mode & 0777;
	inode_unlock(dir);
	dput(parent);
	mnt_drop_write(path.mnt);
out:
	path_put(&path);
	return mode;
}

/* open for writing with truncation */
static long p9_open_trunc(struct abi_ctx *ctx, unsigned int flags,
			  unsigned long perm)
{
	umode_t mode = p9_unbusy((const char __user *)ctx->args[0]);

	if (mode) {
		flags |= O_CREAT;
		perm = mode;
	}
	return abi_native4(ctx, __NR_openat, AT_FDCWD, ctx->args[0], flags,
			   perm);
}

static long p9_open_post(struct abi_ctx *ctx, long ret);

/*
 * OEXEC opens for reading and asks for execute permission; Linux has no
 * open that does.  APE's access(X_OK) is such an open and nothing else.
 */
static int p9_may_exec(const char __user *uname)
{
	struct inode *inode;
	struct path path;
	int err;

	err = user_path_at(AT_FDCWD, uname, LOOKUP_FOLLOW, &path);
	if (err)
		return err;
	inode = d_inode(path.dentry);
	err = S_ISDIR(inode->i_mode) ? -EACCES :
	      inode_permission(mnt_idmap(path.mnt), inode, MAY_EXEC);
	path_put(&path);
	return err;
}

/* open(char *name, int mode) */
static long p9_sys_open(struct abi_ctx *ctx)
{
	char name[64];
	long len;
	unsigned int fd;

	/*
	 * The dup device (#d, bound on /fd): opening /fd/N gives a new
	 * descriptor for the channel of N.  acme relies on it.
	 */
	len = strncpy_from_user(name, (const char __user *)ctx->args[0],
				sizeof(name));
	if (p9_fd_name((const char __user *)ctx->args[0], &fd))
		return abi_native3(ctx, P9_NR(fcntl, 55), fd,
				   (ctx->args[1] & P9_OCEXEC) ? F_DUPFD_CLOEXEC :
								F_DUPFD, 0);
	if (p9_fdctl_name((const char __user *)ctx->args[0], &fd))
		return p9_fdctl_open(fd, ctx->args[1] & P9_OCEXEC);

	/*
	 * a posted /srv entry opens as the posted channel, the data files
	 * of a #| pipe as its ends
	 */
	if ((len > 5 && !strncmp(name, "/srv/", 5)) ||
	    (len > 0 && len < sizeof(name) &&
	     (!strcmp(name + max(0L, len - 4), "data") ||
	      !strcmp(name + max(0L, len - 5), "data1")))) {
		long fd = p9_srv_open((const char __user *)ctx->args[0],
				      ctx->args[1] & P9_OCEXEC);

		if (fd != -ENOENT)
			return fd;
	}

	if ((ctx->args[1] & 3) == P9_OEXEC) {
		int err = p9_may_exec((const char __user *)ctx->args[0]);

		if (err)
			return err;
	}

	ctx->post = p9_open_post;
	if (ctx->args[1] & P9_OTRUNC)
		return p9_open_trunc(ctx, p9_omode(ctx->args[1]) | O_LARGEFILE,
				     0);
	return abi_native4(ctx, __NR_openat, AT_FDCWD, ctx->args[0],
			   p9_omode(ctx->args[1]) | O_LARGEFILE, 0);
}

/* Plan 9's cleanname, for an absolute name: by the text alone */
static void p9_cleanname(char *name)
{
	char *r = name, *w = name, *e;

	while (*r) {
		while (*r == '/')
			r++;
		if (!*r)
			break;
		e = strchrnul(r, '/');
		if (e - r == 2 && r[0] == '.' && r[1] == '.') {
			while (w > name && *--w != '/')
				;
		} else if (e - r != 1 || r[0] != '.') {
			*w++ = '/';
			memmove(w, r, e - r);
			w += e - r;
		}
		r = e;
	}
	if (w == name)
		*w++ = '/';
	*w = 0;
}

/*
 * A file in a member of a union can be opened by the union's name or by
 * its own, and fd2path says which it was.  Later only the member's path is
 * left, so a file opened by its own name is marked, in a bit of f_flags
 * that Linux neither uses nor lets fcntl change.
 */
#define P9_OWNNAME	(1U << 30)

static void p9_mark_name(const char __user *uname, long fd)
{
	char *name, *buf, *p;
	struct file *file;
	struct path cwd;

	if (!p9_union_any())
		return;
	file = fget_raw(fd);
	if (!file)
		return;
	name = p9_strdup_user((unsigned long)uname, PATH_MAX);
	buf = kmalloc(2 * PATH_MAX, GFP_KERNEL);
	if (IS_ERR(name) || !buf)
		goto out;
	if (name[0] == '/') {
		strscpy(buf, name, PATH_MAX);
	} else {
		/* in a directory of a member there is no telling: as before */
		get_fs_pwd(current->fs, &cwd);
		p = d_path(&cwd, buf + PATH_MAX, PATH_MAX);
		if (!IS_ERR(p) && p9_union_name(&cwd, p, buf, PATH_MAX) != p)
			p = ERR_PTR(-ENOENT);
		path_put(&cwd);
		if (IS_ERR(p) || strlen(p) + strlen(name) + 2 > PATH_MAX)
			goto out;
		snprintf(buf, PATH_MAX, "%s/%s", p, name);
	}
	p9_cleanname(buf);
	p = d_path(&file->f_path, buf + PATH_MAX, PATH_MAX);
	if (!IS_ERR(p) && !strcmp(p, buf)) {
		spin_lock(&file->f_lock);
		file->f_flags |= P9_OWNNAME;
		spin_unlock(&file->f_lock);
	}
out:
	if (!IS_ERR(name))
		kfree(name);
	kfree(buf);
	fput(file);
}

/*
 * ORCLOSE: the file goes when its last descriptor does, by close or by
 * exit, whoever has it by then.  Linux has O_TMPFILE, which has no name,
 * and nothing for this; so the file gets operations of its own, which
 * are those it had but for release.
 */
struct p9_rclose {
	struct file_operations fops;
	const struct file_operations *orig;
};

static int p9_rclose_release(struct inode *inode, struct file *file)
{
	struct p9_rclose *rc = container_of(file->f_op, struct p9_rclose, fops);
	struct dentry *dentry = file->f_path.dentry, *parent;
	struct mnt_idmap *idmap = mnt_idmap(file->f_path.mnt);
	struct inode *dir;
	int err = 0;

	file->f_op = rc->orig;
	kfree(rc);
	if (file->f_op->release)
		err = file->f_op->release(inode, file);
	if (!mnt_want_write(file->f_path.mnt)) {
		parent = dget_parent(dentry);
		dir = d_inode(parent);
		inode_lock_nested(dir, I_MUTEX_PARENT);
		if (dentry->d_parent == parent && !d_unhashed(dentry)) {
			if (d_is_dir(dentry))
				vfs_rmdir(idmap, dir, dentry);
			else
				vfs_unlink(idmap, dir, dentry, NULL);
		}
		inode_unlock(dir);
		dput(parent);
		mnt_drop_write(file->f_path.mnt);
	}
	module_put(THIS_MODULE);
	return err;
}

static long p9_rclose(struct abi_ctx *ctx, long fd)
{
	struct p9_rclose *rc;
	struct file *file;

	if (fd < 0 || !(ctx->args[1] & P9_ORCLOSE))
		return fd;
	file = fget(fd);
	if (!file)
		return fd;
	rc = kmalloc(sizeof(*rc), GFP_KERNEL);
	if (rc) {
		rc->orig = file->f_op;
		rc->fops = *file->f_op;
		rc->fops.release = p9_rclose_release;
		__module_get(THIS_MODULE);
		file->f_op = &rc->fops;
	}
	fput(file);
	return fd;
}

static long p9_open_post(struct abi_ctx *ctx, long ret)
{
	p9_rclose(ctx, ret);
	if (ret >= 0)
		p9_mark_name((const char __user *)ctx->args[0], ret);
	return ret;
}

/* create(char *name, int mode, ulong perm) */
static long p9_sys_create(struct abi_ctx *ctx)
{
	unsigned long perm = ctx->args[2];
	unsigned int fd;

	ctx->post = p9_rclose;

	/* of a file that exists, create is an open: rc's >/fd/1 */
	if (!(perm & P9_DMDIR) &&
	    p9_fd_name((const char __user *)ctx->args[0], &fd))
		return abi_native3(ctx, P9_NR(fcntl, 55), fd,
				   (ctx->args[1] & P9_OCEXEC) ? F_DUPFD_CLOEXEC :
								F_DUPFD, 0);

	if (perm & P9_DMDIR) {
		struct dentry *dentry;
		struct path path;
		char *name;
		int err;

		name = p9_strdup_user(ctx->args[0], PATH_MAX);
		if (IS_ERR(name))
			return PTR_ERR(name);
		dentry = kern_path_create(AT_FDCWD, name, &path, LOOKUP_DIRECTORY);
		kfree(name);
		if (IS_ERR(dentry))
			return PTR_ERR(dentry);
		dentry = vfs_mkdir(mnt_idmap(path.mnt), d_inode(path.dentry),
				   dentry, (perm & 0777) & ~current_umask());
		err = IS_ERR(dentry) ? PTR_ERR(dentry) : 0;
		done_path_create(&path, dentry);
		if (err)
			return err;
		return abi_native4(ctx, __NR_openat, AT_FDCWD, ctx->args[0],
				   O_RDONLY | O_DIRECTORY |
				   (ctx->args[1] & P9_OCEXEC ? O_CLOEXEC : 0), 0);
	}
	return p9_open_trunc(ctx, p9_omode(ctx->args[1]) | O_CREAT | O_TRUNC |
			     O_LARGEFILE, perm & 0777);
}

/* remove(char *name) */
static long p9_sys_remove(struct abi_ctx *ctx)
{
	struct kstat k;
	int err;

	err = abi_stat_path(AT_FDCWD, (const char __user *)ctx->args[0], false,
			    false, &k);
	if (err)
		return err;
	return abi_native1(ctx, S_ISDIR(k.mode) ? __NR_rmdir : __NR_unlink,
			   ctx->args[0]);
}

static bool p9_isdir(int fd, struct file **fp)
{
	struct file *file = fget(fd);

	*fp = NULL;
	if (!file)
		return false;
	if (S_ISDIR(file_inode(file)->i_mode)) {
		*fp = file;
		return true;
	}
	fput(file);
	return false;
}

/*
 * A read of a file served over 9P is one Tread, as in Plan 9.  Linux's
 * 9P client reads through netfs, which takes a short read as part of a
 * file and asks for the rest; for rio's cons, which returns one line
 * per read and then waits for the next, that never returns.  The 9P
 * client is looked up by name when such a file is read, so this module
 * does not depend on it.  Returns -ENOSYS for other files.
 */
struct p9_fid;
/* from net/9p/client.h, whose 9p.h clashes with our names */
int p9_client_read_once(struct p9_fid *fid, u64 offset, struct iov_iter *to,
			int *err);

static long p9_read_9p(unsigned int fd, void __user *buf, size_t n,
		       loff_t off)
{
	typeof(p9_client_read_once) *read_once;
	struct file *file = fget(fd);
	struct iov_iter iter;
	loff_t pos;
	int err = 0;
	long ret = -ENOSYS;

	if (!file)
		return -EBADF;
	if (file_inode(file)->i_sb->s_magic != V9FS_MAGIC ||
	    !S_ISREG(file_inode(file)->i_mode) || !file->private_data ||
	    !(file->f_mode & FMODE_READ))
		goto out;
	/* the open file keeps the 9P modules loaded while we call them */
	read_once = p9_ksym("p9_client_read_once");
	if (!read_once)
		goto out;
	pos = off == -1 ? file->f_pos : off;
	iov_iter_ubuf(&iter, ITER_DEST, buf, min_t(size_t, n, MAX_RW_COUNT));
	ret = read_once(file->private_data, pos, &iter, &err);
	if (err)
		ret = err;
	else if (off == -1)
		file->f_pos = pos + ret;
out:
	fput(file);
	return ret;
}

/* Plan 9 ignores the offset on streams (pipes, sockets, ttys); Linux
 * refuses pread and pwrite there with ESPIPE */
static bool p9_noseek(unsigned int fd, fmode_t need)
{
	struct file *f = fget_raw(fd);
	bool ret;

	if (!f)
		return false;
	ret = !(f->f_mode & need);
	fput(f);
	return ret;
}

static long p9_sys_await(struct abi_ctx *ctx);

/* pread(int fd, void *buf, long n, vlong off); off -1: current offset */
static long p9_sys_pread(struct abi_ctx *ctx)
{
	struct file *dir;
	long ret;

	/* /proc/<own pid>/wait: the next child's wait message, as await */
	if (p9_proc_wait_fd(ctx->args[0])) {
		ctx->args[0] = ctx->args[1];
		ctx->args[1] = ctx->args[2];
		return p9_sys_await(ctx);
	}
	if (p9_isdir(ctx->args[0], &dir)) {
		ret = p9_dirread(ctx, dir, (void __user *)ctx->args[1],
				 ctx->args[2]);
		fput(dir);
		return ret;
	}
	ret = p9_read_9p(ctx->args[0], (void __user *)ctx->args[1],
			 ctx->args[2], (long)ctx->args[3]);
	if (ret != -ENOSYS)
		return ret;
	if ((long)ctx->args[3] == -1 || p9_noseek(ctx->args[0], FMODE_PREAD))
		return abi_native3(ctx, __NR_read, ctx->args[0], ctx->args[1],
				   ctx->args[2]);
	/* i386 pread64: the offset in halves (arm: the core splits it) */
	if (IS_ENABLED(CONFIG_X86_64) && abi_user32(ctx->regs))
		return abi_native5(ctx, ABI_NR_I386 + 180, ctx->args[0],
				   ctx->args[1], ctx->args[2], (u32)ctx->args[3],
				   (u64)p9_arg64(ctx, 3) >> 32);
#ifndef CONFIG_64BIT
	/* m68k: the loff_t in two words, the high one first */
	return abi_native5(ctx, __NR_pread64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args_hi[3], ctx->args[3]);
#else
	return abi_native4(ctx, __NR_pread64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3]);
#endif
}

/*
 * Linux's netfs layer (6.x) loses the error of an unbuffered write
 * to a 9P file: the write returns 0 instead.  A server's Rerror was
 * seen though (errstr.c), so report it as Plan 9 would.
 */
static long p9_write_post(struct abi_ctx *ctx, long ret)
{
	if (ret == 0 && ctx->args[2] && p9_errsave_pending())
		return -EIO;
	return p9_mlock_write_post(ctx, ret);
}

static long p9_sys_pwrite(struct abi_ctx *ctx)
{
	ctx->post = p9_write_post;
	if ((long)ctx->args[3] == -1 || p9_noseek(ctx->args[0], FMODE_PWRITE))
		return abi_native3(ctx, __NR_write, ctx->args[0], ctx->args[1],
				   ctx->args[2]);
	if (IS_ENABLED(CONFIG_X86_64) && abi_user32(ctx->regs))
		return abi_native5(ctx, ABI_NR_I386 + 181, ctx->args[0],
				   ctx->args[1], ctx->args[2], (u32)ctx->args[3],
				   (u64)p9_arg64(ctx, 3) >> 32);
#ifndef CONFIG_64BIT
	return abi_native5(ctx, __NR_pwrite64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args_hi[3], ctx->args[3]);
#else
	return abi_native4(ctx, __NR_pwrite64, ctx->args[0], ctx->args[1],
			   ctx->args[2], ctx->args[3]);
#endif
}

static long p9_sys_old_read(struct abi_ctx *ctx)
{
	ctx->args[3] = -1;
	return p9_sys_pread(ctx);
}

static long p9_sys_old_write(struct abi_ctx *ctx)
{
	ctx->args[3] = -1;
	return p9_sys_pwrite(ctx);
}

/* seek(vlong *ret, int fd, vlong n, int type) */
static long p9_seek_post(struct abi_ctx *ctx, long ret)
{
	s64 off = ret;

	if (abi_is_error(ret))
		return ret;
	/* i386 _llseek left the offset in the gap */
	if (ctx->priv[0] && get_user(off, (s64 __user *)ctx->priv[0]))
		return -EFAULT;
	return put_user(off, (s64 __user *)ctx->args[0]) ? -EFAULT : 0;
}

static long p9_sys_seek(struct abi_ctx *ctx)
{
	struct file *dir;

	if (ctx->args[3] > 2)
		return -EINVAL;
	if (p9_isdir(ctx->args[1], &dir)) {
		fput(dir);
		if (p9_arg64(ctx, 2) || ctx->args[3] != 0)
			return p9_error(ctx, "seek on a directory");
	}
	ctx->post = p9_seek_post;
	ctx->priv[0] = 0;
	/* _llseek(fd, hi, lo, &res, whence): 140 on i386 and arm alike */
	if (abi_user32(ctx->regs)) {
		void __user *g = abi_gap(ctx, sizeof(s64));

		ctx->priv[0] = (unsigned long)g;
		return abi_native5(ctx, ABI_NR_COMPAT + 140, ctx->args[1],
				   (u64)p9_arg64(ctx, 2) >> 32, (u32)ctx->args[2],
				   (unsigned long)g, ctx->args[3]);
	}
	return abi_native3(ctx, __NR_lseek, ctx->args[1], ctx->args[2],
			   ctx->args[3]);
}

/* dup(int oldfd, int newfd): newfd -1 picks the lowest free one */
static long p9_sys_dup(struct abi_ctx *ctx)
{
	if ((int)ctx->args[1] == -1)
		return abi_native1(ctx, __NR_dup, ctx->args[0]);
	return abi_native2(ctx, __NR_dup2, ctx->args[0], ctx->args[1]);
}

/* pipe(int fd[2]): Plan 9 pipes are bidirectional */
static long p9_sys_pipe(struct abi_ctx *ctx)
{
	struct file *f[2];
	int fd[2], err;

	fd[0] = get_unused_fd_flags(0);
	if (fd[0] < 0)
		return fd[0];
	fd[1] = get_unused_fd_flags(0);
	if (fd[1] < 0) {
		put_unused_fd(fd[0]);
		return fd[1];
	}
	err = p9_socketpair(&f[0], &f[1]);
	if (!err && copy_to_user((void __user *)ctx->args[0], fd, sizeof(fd))) {
		fput(f[0]);
		fput(f[1]);
		err = -EFAULT;
	}
	if (err) {
		put_unused_fd(fd[0]);
		put_unused_fd(fd[1]);
		return err;
	}
	fd_install(fd[0], f[0]);
	fd_install(fd[1], f[1]);
	return 0;
}

/* fd2path(int fd, char *buf, int nbuf) */
static long p9_sys_fd2path(struct abi_ctx *ctx)
{
	struct file *file = fget_raw(ctx->args[0]);
	const char *pipe;
	char *buf, *p;
	long ret;

	if (!file)
		return -EBADF;
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf) {
		fput(file);
		return -ENOMEM;
	}
	pipe = p9_pipe_name(&file->f_path, NULL);
	if (pipe) {
		snprintf(buf, PATH_MAX, "#|/%s", pipe);
		p = buf;
	} else {
		p = d_path(&file->f_path, buf, PATH_MAX);
	}
	if (!pipe && !IS_ERR(p) && !(file->f_flags & P9_OWNNAME))
		p = p9_union_name(&file->f_path, p, buf, PATH_MAX);
	fput(file);
	if (IS_ERR(p))
		ret = PTR_ERR(p);
	else if (!ctx->args[2])
		ret = 0;
	else {
		size_t n = min_t(size_t, strlen(p) + 1, ctx->args[2]);

		ret = copy_to_user((void __user *)ctx->args[1], p, n) ||
		      put_user(0, (char __user *)ctx->args[1] + n - 1) ?
			-EFAULT : 0;
	}
	kfree(buf);
	return ret;
}

/*
 * Name spaces
 */

/*
 * bind(char *name, char *old, int flag): a Linux bind mount, or for
 * MBEFORE and MAFTER of two directories a union (union.c) mounted over
 * old.
 */
#define P9_MORDER	3
#define P9_MBEFORE	1
#define P9_MCREATE	4

/* bind /bin /bin is a no-op on Plan 9; a Linux bind mount of a
 * directory on itself would hide what is mounted there already. */
static bool p9_same_path(const char __user *a, const char __user *b)
{
	struct path pa, pb;
	bool same = false;

	if (user_path_at(AT_FDCWD, a, LOOKUP_FOLLOW, &pa))
		return false;
	if (!user_path_at(AT_FDCWD, b, LOOKUP_FOLLOW, &pb)) {
		same = path_equal(&pa, &pb);
		path_put(&pb);
	}
	path_put(&pa);
	return same;
}

/*
 * bind or mount on /: a lookup from Plan 9's root goes through what is
 * mounted on it.  Linux starts at the root directory the process has, and
 * the new mount would never be seen: make it the root, as pivot_root(2)
 * does, of every process in this name space (bind is a program of its own).
 * A union on / is not followed: its names would lead into the old root.
 */
static void p9_root_mounted(unsigned long uold)
{
	void (*move_root)(const struct path *from, const struct path *to);
	struct path was, root;
	char old[2];

	if (strncpy_from_user(old, (const char __user *)uold, 2) != 1 ||
	    old[0] != '/')
		return;
	move_root = p9_ksym("chroot_fs_refs");
	if (!move_root)
		return;
	get_fs_root(current->fs, &was);
	root = was;
	path_get(&root);
	while (follow_down_one(&root))
		;
	if (!path_equal(&was, &root))
		move_root(&was, &root);
	path_put(&root);
	path_put(&was);
}

static long p9_bind_post(struct abi_ctx *ctx, long ret)
{
	if (!ret)
		p9_root_mounted(ctx->args[1]);
	return ret;
}

static long p9_sys_bind(struct abi_ctx *ctx)
{
	char opts[24], __user *uopts, *ufs, dev[3];
	int id;

	if (p9_same_path((const char __user *)ctx->args[0],
			 (const char __user *)ctx->args[1]))
		return 0;

	/* #|: a new pipe, as the files data and data1 */
	if (strncpy_from_user(dev, (const char __user *)ctx->args[0], 3) >= 2 &&
	    dev[0] == '#' && dev[1] == '|') {
		ufs = abi_gap_str(ctx, "p9pipe");
		if (!ufs)
			return -EFAULT;
		return abi_native5(ctx, __NR_mount, (unsigned long)ufs,
				   ctx->args[1], (unsigned long)ufs, 0, 0);
	}

	if (ctx->args[2] & P9_MORDER) {
		id = p9_union_prepare((const char __user *)ctx->args[0],
				      (const char __user *)ctx->args[1],
				      (ctx->args[2] & P9_MORDER) == P9_MBEFORE,
				      ctx->args[2] & P9_MCREATE);
		if (id >= 0) {
			snprintf(opts, sizeof(opts), "id=%d", id);
			uopts = abi_gap_str(ctx, opts);
			ufs = abi_gap_str(ctx, "p9union");
			if (!uopts || !ufs)
				return -EFAULT;
			return abi_native5(ctx, __NR_mount, (unsigned long)ufs,
					   ctx->args[1], (unsigned long)ufs, 0,
					   (unsigned long)uopts);
		}
		if (id != -ENOTDIR && id != -EOPNOTSUPP)
			return id;
	}
	ctx->post = p9_bind_post;
	return abi_native5(ctx, __NR_mount, ctx->args[0], ctx->args[1], 0,
			   MS_BIND | MS_REC, 0);
}

/*
 * mount(int fd, int afd, char *old, int flag, char *aname): attach the
 * 9P server on fd, using the Linux 9P client.
 */

static long p9_umount_call(unsigned long where)
{
	void *umount = p9_ksym(P9_KSYS("umount"));
	struct pt_regs r = { };

	p9_ksys_args(&r, where, MNT_DETACH, 0, 0, 0);

	return umount ? p9_ksys_call(umount, &r) : -ENOSYS;
}

/* MBEFORE, MAFTER: a union over the server and what it was mounted on */
static long p9_mount_union(struct abi_ctx *ctx)
{
	void *mount = p9_ksym(P9_KSYS("mount"));
	char __user *ufs = abi_gap_str(ctx, "p9union"), *uopts;
	struct pt_regs r = { };
	char opts[24];
	int id;

	if (!mount || !ufs)
		return 0;		/* it replaces, as it did */
	id = p9_union_prepare(NULL, (const char __user *)ctx->args[2],
			      (ctx->args[3] & P9_MORDER) == P9_MBEFORE,
			      ctx->args[3] & P9_MCREATE);
	if (id == -ENOTDIR || id == -EOPNOTSUPP)
		return 0;
	if (id < 0)
		return id;
	snprintf(opts, sizeof(opts), "id=%d", id);
	uopts = abi_gap_str(ctx, opts);
	if (!uopts)
		return -EFAULT;
	p9_ksys_args(&r, (unsigned long)ufs, ctx->args[2], (unsigned long)ufs,
		     0, (unsigned long)uopts);
	return p9_ksys_call(mount, &r);
}

static long p9_mount_post(struct abi_ctx *ctx, long ret)
{
	close_fd(ctx->priv[0]);		/* the 9P client has its own reference */
	if (!ret && (ctx->args[3] & P9_MORDER)) {
		ret = p9_mount_union(ctx);
		if (ret)
			p9_umount_call(ctx->args[2]);
	} else if (!ret)
		p9_root_mounted(ctx->args[2]);
	return ret;
}

static long p9_sys_mount(struct abi_ctx *ctx)
{
	char *aname = NULL, *opts, me[P9_USERMAX];
	char __user *uopts, *usrc, *ufs;
	int fd;

	if (p9_dev_masked("M"))		/* chdev took #M away */
		return p9_error(ctx, "mount/attach disallowed");
	/* every mount gets its own session on the channel (mux.c) */
	fd = p9_mux_session(ctx->args[0], (int)ctx->args[1] >= 0 ?
			    p9_mux_afid(ctx->args[1]) : ~0u);
	if (fd < 0)
		return fd;
	ctx->priv[0] = fd;

	if (ctx->args[4]) {
		aname = p9_strdup_user(ctx->args[4], 256);
		if (IS_ERR(aname)) {
			close_fd(fd);
			return PTR_ERR(aname);
		}
	}
	opts = kasprintf(GFP_KERNEL,
			 "trans=fd,rfdno=%d,wfdno=%d,version=9p2000,uname=%s,aname=%s,cache=none,dfltuid=%u,dfltgid=%u",
			 fd, fd, p9_user(me), aname ?: "",
			 from_kuid_munged(current_user_ns(), current_fsuid()),
			 from_kgid_munged(current_user_ns(), current_fsgid()));
	kfree(aname);
	if (!opts) {
		close_fd(fd);
		return -ENOMEM;
	}
	uopts = abi_gap_str(ctx, opts);
	usrc = abi_gap_str(ctx, "#M");
	ufs = abi_gap_str(ctx, "9p");
	kfree(opts);
	if (!uopts || !usrc || !ufs) {
		close_fd(fd);
		return -EFAULT;
	}
	ctx->post = p9_mount_post;
	return abi_native5(ctx, __NR_mount, (unsigned long)usrc, ctx->args[2],
			   (unsigned long)ufs, 0, (unsigned long)uopts);
}

/* the union is gone: now the server under it */
static long p9_unmount_post(struct abi_ctx *ctx, long ret)
{
	return ret ?: p9_umount_call(ctx->args[1]);
}

/* unmount(char *name, char *old) */
static long p9_sys_unmount(struct abi_ctx *ctx)
{
	if (p9_union_mounted((const char __user *)ctx->args[1]))
		ctx->post = p9_unmount_post;
	return abi_native2(ctx, __NR_umount2, ctx->args[1], MNT_DETACH);
}

/* fversion(int fd, int bufsize, char *version, int nversion) */
static long p9_sys_fversion(struct abi_ctx *ctx)
{
	static const char v[] = "9P2000";

	if (ctx->args[3] >= sizeof(v) &&
	    copy_to_user((void __user *)ctx->args[2], v, sizeof(v)))
		return -EFAULT;
	return sizeof(v) - 1;
}

/* fauth(int fd, char *aname): Tauth on the channel (mux.c) */
static long p9_sys_fauth(struct abi_ctx *ctx)
{
	char *aname = NULL, err[128] = "", me[P9_USERMAX];
	long ret;

	if (ctx->args[1]) {
		aname = p9_strdup_user(ctx->args[1], 256);
		if (IS_ERR(aname))
			return PTR_ERR(aname);
	}
	ret = p9_mux_auth(ctx->args[0], p9_user(me), aname ?: "", err,
			  sizeof(err));
	kfree(aname);
	if (ret == -EREMOTEIO)
		return p9_error(ctx, err);
	return ret;
}

/*
 * Processes
 */
#define RFNAMEG		(1 << 0)
#define RFENVG		(1 << 1)
#define RFFDG		(1 << 2)
#define RFNOTEG		(1 << 3)
#define RFPROC		(1 << 4)
#define RFMEM		(1 << 5)
#define RFNOWAIT	(1 << 6)
#define RFCNAMEG	(1 << 10)
#define RFCENVG		(1 << 11)
#define RFCFDG		(1 << 12)
#define RFREND		(1 << 13)
#define RFNOMNT		(1 << 14)

/*
 * A note group is a Linux process group.  setpgid is called in the
 * kernel, so that it can go with the other rfork flags, and for a new
 * process before it runs (p9_rfork_child, from the fork hook).
 *
 * RFNOWAIT: nobody will wait for the child.  On Linux it would stay a
 * zombie until its parent exits, one per rio window, so it is given to
 * init as an orphan would be, before it runs.
 */
#define P9_FORK_NOTEG	1
#define P9_FORK_NOWAIT	2
#define P9_FORK_REND	4

/*
 * Rendezvous groups.  rendezvous() only meets processes of the same
 * group: two programs that use the same tags (two copies of exportfs,
 * whose slave procs wait on the address of their Proc) must not meet.
 * A group is kept across fork and exec; RFREND makes a new one.  The
 * group of each process is kept by tgid; group 0, the first, has no
 * entry.  An entry is set or cleared at every Plan 9 fork, so one left
 * behind by a dead process is replaced when its pid is used again.
 */
static DEFINE_XARRAY(p9_rgroups);
static atomic_t p9_rgroup_next = ATOMIC_INIT(0);

static u32 p9_rgroup(struct task_struct *t)
{
	void *e = xa_load(&p9_rgroups, task_tgid_nr(t));

	return e ? xa_to_value(e) : 0;
}

static void p9_rgroup_set(struct task_struct *t, u32 grp, gfp_t gfp)
{
	if (grp)
		xa_store(&p9_rgroups, task_tgid_nr(t), xa_mk_value(grp), gfp);
	else
		xa_erase(&p9_rgroups, task_tgid_nr(t));
}

static u32 p9_rgroup_new(void)
{
	return (atomic_inc_return(&p9_rgroup_next) & 0x7fffffff) ?: 1;
}

void p9_rgroup_exit(void)
{
	xa_destroy(&p9_rgroups);
}

static void *p9_setpgid;
static rwlock_t *p9_tasklist_lock;

/* the kernel's tasklist_lock (not exported), or NULL */
rwlock_t *p9_tasklist(void)
{
	if (!p9_tasklist_lock)
		p9_tasklist_lock = p9_ksym_data("tasklist_lock");
	return p9_tasklist_lock;
}

int p9_setpgid_call(pid_t pid, pid_t pgid)
{
	struct pt_regs r = { };

	p9_ksys_args(&r, pid, pgid, 0, 0, 0);
	if (!p9_setpgid)
		p9_setpgid = p9_ksym(P9_KSYS("setpgid"));

	return p9_setpgid ? p9_ksys_call(p9_setpgid, &r) : -ENOSYS;
}

static void p9_orphan(struct task_struct *child)
{
	struct task_struct *reaper = task_active_pid_ns(child)->child_reaper;

	if (!p9_tasklist_lock || !reaper || reaper == current)
		return;
	write_lock_irq(p9_tasklist_lock);
	if (child->real_parent == current && !child->ptrace &&
	    !(reaper->flags & PF_EXITING)) {
		child->real_parent = reaper;
		child->parent = reaper;
		list_move_tail(&child->sibling, &reaper->children);
		child->exit_signal = SIGCHLD;
		child->parent_exec_id = reaper->self_exec_id;
	}
	write_unlock_irq(p9_tasklist_lock);
}

void p9_rfork_child(struct abi_ctx *parent, struct task_struct *child)
{
	p9_exitmsg_forget(task_tgid_vnr(child));
	if (parent->priv[4] & P9_FORK_NOTEG)
		p9_setpgid_call(task_tgid_vnr(child), 0);
	if (parent->priv[4] & P9_FORK_NOWAIT)
		p9_orphan(child);
	p9_rgroup_set(child, parent->priv[4] & P9_FORK_REND ? p9_rgroup_new() :
			     p9_rgroup(current), GFP_ATOMIC);
	p9_devmask_fork(child);
}

/* back in the parent */
static long p9_rfork_post(struct abi_ctx *ctx, long ret)
{
	if (ctx->priv[3]) {		/* no child was made */
		p9_env_drop((void *)ctx->priv[3]);
		ctx->priv[3] = 0;
	} else if (ctx->priv[5] && !abi_is_error(ret)) {
		p9_mem_fork_wait();	/* until the child has its copy */
	}
	return ret;
}

/* rfork(int flags) */
static long p9_sys_rfork(struct abi_ctx *ctx)
{
	unsigned int flags = ctx->args[0];
	unsigned long cf = 0;

	if ((flags & RFNOTEG) && !p9_setpgid)
		p9_setpgid = p9_ksym(P9_KSYS("setpgid"));
	if ((flags & RFNOWAIT) && !p9_tasklist_lock)
		p9_tasklist_lock = p9_ksym_data("tasklist_lock");
	ctx->priv[3] = ctx->priv[4] = ctx->priv[5] = 0;
	if ((flags & (RFFDG | RFCFDG)) == (RFFDG | RFCFDG) ||
	    (flags & (RFNAMEG | RFCNAMEG)) == (RFNAMEG | RFCNAMEG) ||
	    (flags & (RFENVG | RFCENVG)) == (RFENVG | RFCENVG))
		return -EINVAL;
	if (flags & (RFENVG | RFCENVG)) {
		ctx->priv[3] = (unsigned long)p9_env_prepare(flags & RFCENVG);
		if (!ctx->priv[3])
			return -ENOMEM;
	}
	if (!(flags & RFPROC)) {
		/* change the current process */
		if (ctx->priv[3]) {
			int err = p9_env_switch((void *)ctx->priv[3]);

			ctx->priv[3] = 0;
			if (err)
				return err;
		}
		if (flags & RFNOTEG)
			p9_setpgid_call(0, 0);
		if (flags & RFREND)
			p9_rgroup_set(current, p9_rgroup_new(), GFP_KERNEL);
		if (flags & (RFNAMEG | RFCNAMEG))
			cf |= CLONE_NEWNS;
		if (flags & RFFDG)
			cf |= CLONE_FILES;
		if (flags & RFCFDG)
			return abi_native3(ctx, __NR_close_range, 0, ~0U, 0);
		if (!cf)
			return 0;
		return abi_native1(ctx, __NR_unshare, cf);
	}
	ctx->priv[4] = (flags & RFNOTEG ? P9_FORK_NOTEG : 0) |
		       (flags & RFNOWAIT ? P9_FORK_NOWAIT : 0) |
		       (flags & RFREND ? P9_FORK_REND : 0);

	/* RFMEM: share data and heap, but not the stack (see mem.c) */
	ctx->priv[5] = 0;
	if (flags & RFMEM) {
		int err = p9_mem_share();

		if (err) {
			p9_env_drop((void *)ctx->priv[3]);
			ctx->priv[3] = 0;
			return err;
		}
	} else if (p9_mem_shared()) {
		ctx->priv[5] = 1;	/* the child gets a private copy */
	}
	cf = (flags & RFNOWAIT) ? 0 : SIGCHLD;
	if (!(flags & (RFFDG | RFCFDG)))
		cf |= CLONE_FILES;
	if (flags & (RFNAMEG | RFCNAMEG))
		cf |= CLONE_NEWNS;
	ctx->post = p9_rfork_post;
	return abi_native5(ctx, __NR_clone, cf, 0, 0, 0, 0);
}

/* exec(char *name, char *argv[]): the environment lives in /env */
static long p9_sys_exec(struct abi_ctx *ctx)
{
	return abi_native3(ctx, __NR_execve, ctx->args[0], ctx->args[1], 0);
}

/* exits(char *msg) */
long p9_sys_exits(struct abi_ctx *ctx)
{
	char msg[P9_ERRMAX] = "";
	long n = 0;

	if (ctx->args[0]) {
		n = strncpy_from_user(msg, (char __user *)ctx->args[0],
				      sizeof(msg) - 1);
		if (n < 0)
			n = 0;
		msg[n] = 0;
	}
	if (n)
		p9_exitmsg_put(msg);
	return abi_native1(ctx, __NR_exit_group, n ? 1 : 0);
}

/* Plan 9's %q */
static int p9_quote(char *out, size_t size, const char *s)
{
	size_t i, o = 0;
	bool q = !*s;

	for (i = 0; s[i]; i++)
		if (strchr(" \t\n'=", s[i]))
			q = true;
	if (!q)
		return scnprintf(out, size, "%s", s);
	out[o++] = '\'';
	for (i = 0; s[i] && o + 3 < size; i++) {
		if (s[i] == '\'')
			out[o++] = '\'';
		out[o++] = s[i];
	}
	out[o++] = '\'';
	out[o] = 0;
	return o;
}

/* await(char *buf, int n): "pid utime stime realtime 'msg'" */
static long p9_await_post(struct abi_ctx *ctx, long ret)
{
	struct rusage ru;
	char msg[P9_ERRMAX], tmp[P9_ERRMAX], *out;
	u64 ut, st;
	int status, len;

	if (abi_is_error(ret))
		return ret == -ECHILD ? p9_error(ctx, "no living children") : ret;
	if (get_user(status, (int __user *)ctx->priv[0]) ||
	    copy_from_user(&ru, (void __user *)ctx->priv[1], sizeof(ru)))
		return -EFAULT;
	if (abi_user32(ctx->regs)) {	/* compat rusage: 32-bit timevals */
		s32 *tv = (s32 *)&ru;
		s32 us = tv[0], uu = tv[1], ss = tv[2], su = tv[3];

		ru.ru_utime.tv_sec = us;
		ru.ru_utime.tv_usec = uu;
		ru.ru_stime.tv_sec = ss;
		ru.ru_stime.tv_usec = su;
	}

	if (!p9_exitmsg_take(ret, msg)) {
		if ((status & 0x7f) == 0) {
			int code = (status >> 8) & 0xff;

			if (code)
				snprintf(msg, sizeof(msg), "process %ld: exit %d",
					 ret, code);
			else
				msg[0] = 0;
		} else {
			const char *name = p9_note_name(status & 0x7f, tmp, 0, 0);

			if ((status & 0x7f) == P9_SIGNOTE) {
				strscpy(tmp, "note", sizeof(tmp));
				p9_note_last(ret, tmp);
				name = tmp;
			}
			snprintf(msg, sizeof(msg), "process %ld: %s", ret, name);
		}
	}
	ut = ru.ru_utime.tv_sec * 1000 + ru.ru_utime.tv_usec / 1000;
	st = ru.ru_stime.tv_sec * 1000 + ru.ru_stime.tv_usec / 1000;
	out = kmalloc(2 * P9_ERRMAX + 64, GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	len = scnprintf(out, 64, "%ld %llu %llu %llu ", ret, ut, st, ut + st);
	len += p9_quote(out + len, 2 * P9_ERRMAX, msg);
	len = min_t(long, len, ctx->args[1]);
	ret = copy_to_user((void __user *)ctx->args[0], out, len) ? -EFAULT : len;
	kfree(out);
	return ret;
}

static long p9_sys_await(struct abi_ctx *ctx)
{
	void __user *gstatus = abi_gap(ctx, sizeof(int));
	void __user *gru = abi_gap(ctx, sizeof(struct rusage));

	ctx->priv[0] = (unsigned long)gstatus;
	ctx->priv[1] = (unsigned long)gru;
	ctx->post = p9_await_post;
	return abi_native4(ctx, __NR_wait4, -1, (unsigned long)gstatus, 0,
			   (unsigned long)gru);
}

/* brk_(void *addr): 0 or -1 */
static long p9_brk_post(struct abi_ctx *ctx, long ret)
{
	return (unsigned long)ret >= PAGE_ALIGN(ctx->args[0]) ? 0 : -ENOMEM;
}

static long p9_sys_brk(struct abi_ctx *ctx)
{
	long ret = p9_mem_brk(ctx->args[0]);

	if (ret != -ENOENT)
		return ret;
	ctx->post = p9_brk_post;
	return abi_native1(ctx, __NR_brk, PAGE_ALIGN(ctx->args[0]));
}

/* segbrk(void *saddr, void *addr): only for the bss segment */
static long p9_sys_segbrk(struct abi_ctx *ctx)
{
	ctx->args[0] = ctx->args[1];
	return p9_sys_brk(ctx);
}

static long p9_sys_zero(struct abi_ctx *ctx)
{
	return 0;
}

/*
 * Time
 */

/* sleep(long ms) */
static long p9_sys_sleep(struct abi_ctx *ctx)
{
	struct __kernel_timespec ts, __user *g;
	long ms = ctx->args[0];

	if (ms <= 0)
		return abi_native0(ctx, __NR_sched_yield);
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * NSEC_PER_MSEC;
	g = abi_gap(ctx, sizeof(ts));
	if (copy_to_user(g, &ts, sizeof(ts)))
		return -EFAULT;
	ctx->flags |= ABI_F_NORESTART;
	if (abi_user32(ctx->regs))	/* clock_nanosleep_time64 (i386, arm) */
		return abi_native4(ctx, ABI_NR_COMPAT + 407, CLOCK_MONOTONIC, 0,
				   (unsigned long)g, 0);
	return abi_native2(ctx, __NR_nanosleep, (unsigned long)g, 0);
}

/* alarm(ulong ms): returns the time left of the previous alarm */
static long p9_alarm_post(struct abi_ctx *ctx, long ret)
{
	struct __kernel_old_itimerval old;

	if (ret)
		return ret;
	if (abi_user32(ctx->regs)) {	/* compat itimerval: 4 x s32 */
		s32 o[4];

		if (copy_from_user(o, (void __user *)ctx->priv[0], sizeof(o)))
			return -EFAULT;
		return (long)o[2] * 1000 + o[3] / 1000;
	}
	if (copy_from_user(&old, (void __user *)ctx->priv[0], sizeof(old)))
		return -EFAULT;
	return old.it_value.tv_sec * 1000 + old.it_value.tv_usec / 1000;
}

static long p9_sys_alarm(struct abi_ctx *ctx)
{
	struct __kernel_old_itimerval it = { 0 }, __user *g, __user *gold;
	unsigned long ms = ctx->args[0];

	it.it_value.tv_sec = ms / 1000;
	it.it_value.tv_usec = (ms % 1000) * 1000;
	g = abi_gap(ctx, sizeof(it));
	gold = abi_gap(ctx, sizeof(it));
	if (abi_user32(ctx->regs)) {	/* compat itimerval: 4 x s32 */
		s32 n[4] = { 0, 0, ms / 1000, (ms % 1000) * 1000 };

		if (copy_to_user(g, n, sizeof(n)))
			return -EFAULT;
	} else if (copy_to_user(g, &it, sizeof(it))) {
		return -EFAULT;
	}
	ctx->priv[0] = (unsigned long)gold;
	ctx->post = p9_alarm_post;
	return abi_native3(ctx, __NR_setitimer, ITIMER_REAL, (unsigned long)g,
			   (unsigned long)gold);
}

static long p9_sys_nsec(struct abi_ctx *ctx)
{
	/* 386: vlong nsec(void) passes where to put the result */
	if (abi_user32(ctx->regs))
		return put_user(ktime_get_real_ns(), (u64 __user *)ctx->args[0]);
	return ktime_get_real_ns();
}

/*
 * Synchronisation: rendezvous() within a rendezvous group (above), and
 * the semaphores, which are memory addresses.
 */
struct p9_rv {
	struct hlist_node	node;
	u32			grp;
	unsigned long		tag;
	unsigned long		val;
	unsigned long		other;
	bool			done;
};

static DEFINE_HASHTABLE(p9_rvs, 6);
static DEFINE_SPINLOCK(p9_rv_lock);
static DECLARE_WAIT_QUEUE_HEAD(p9_rv_wq);

/* rendezvous(void *tag, void *value) */
static long p9_sys_rendezvous(struct abi_ctx *ctx)
{
	unsigned long tag = ctx->args[0], val = ctx->args[1];
	u32 grp = p9_rgroup(current);
	struct p9_rv *r, me = { .grp = grp, .tag = tag, .val = val };
	long ret;

	spin_lock(&p9_rv_lock);
	hash_for_each_possible(p9_rvs, r, node, tag ^ grp) {
		if (r->tag == tag && r->grp == grp && !r->done) {
			/*
			 * r is on the waiter's stack: once done is set and
			 * the lock dropped it may return, so take its value
			 * first.
			 */
			ret = r->val;
			hash_del(&r->node);
			r->other = val;
			r->done = true;
			spin_unlock(&p9_rv_lock);
			wake_up_all(&p9_rv_wq);
			return ret;
		}
	}
	hash_add(p9_rvs, &me.node, tag ^ grp);
	spin_unlock(&p9_rv_lock);

	ret = wait_event_interruptible(p9_rv_wq, READ_ONCE(me.done));
	spin_lock(&p9_rv_lock);
	if (!me.done) {
		hash_del(&me.node);
		spin_unlock(&p9_rv_lock);
		return p9_error(ctx, "interrupted");
	}
	spin_unlock(&p9_rv_lock);
	return me.other;
}

static DEFINE_MUTEX(p9_sem_lock);
static DECLARE_WAIT_QUEUE_HEAD(p9_sem_wq);

/* Plan 9 semaphores are longs: 32 bit */
static int p9_sem_try(s32 __user *addr)
{
	s32 v;
	int ret = 0;

	mutex_lock(&p9_sem_lock);
	if (get_user(v, addr))
		ret = -EFAULT;
	else if (v > 0)
		ret = put_user(v - 1, addr) ? -EFAULT : 1;
	mutex_unlock(&p9_sem_lock);
	return ret;
}

/* semacquire(long *addr, int block) / tsemacquire(long *addr, ulong ms) */
static long p9_semacquire(struct abi_ctx *ctx, bool block, long timeout)
{
	s32 __user *addr = (s32 __user *)ctx->args[0];
	long ret;

	for (;;) {
		ret = p9_sem_try(addr);
		if (ret)
			return ret;
		if (!block || !timeout)
			return 0;
		/* semrelease() wakes us; poll in case user space bumped it */
		ret = wait_event_interruptible_timeout(p9_sem_wq, false,
						       min(timeout, HZ / 50L));
		if (ret == -ERESTARTSYS)
			return p9_error(ctx, "interrupted");
		if (timeout != MAX_SCHEDULE_TIMEOUT)
			timeout -= min(timeout, HZ / 50L);
	}
}

static long p9_sys_semacquire(struct abi_ctx *ctx)
{
	return p9_semacquire(ctx, ctx->args[1], MAX_SCHEDULE_TIMEOUT);
}

static long p9_sys_tsemacquire(struct abi_ctx *ctx)
{
	return p9_semacquire(ctx, true, msecs_to_jiffies(ctx->args[1]) ?: 1);
}

/* semrelease(long *addr, long count): long is 32 bit */
static long p9_sys_semrelease(struct abi_ctx *ctx)
{
	s32 __user *addr = (s32 __user *)ctx->args[0];
	s32 v;
	long ret;

	mutex_lock(&p9_sem_lock);
	ret = get_user(v, addr) ? -EFAULT : 0;
	if (!ret)
		ret = put_user(v + (s32)ctx->args[1], addr) ? -EFAULT :
		      v + (s32)ctx->args[1];
	mutex_unlock(&p9_sem_lock);
	wake_up_all(&p9_sem_wq);
	return ret;
}

#define S(nr)	[PLAN9_SYS_##nr]

const struct abi_sysent plan9_sysent[] = {
	S(sysr1)	= ABI_EMUL("sysr1", 0, p9_sys_zero),
	S(_errstr)	= ABI_EMUL("_errstr", 1, p9_sys_old_errstr),
	S(bind)		= ABI_EMUL("bind", 3, p9_sys_bind),
	S(chdir)	= ABI_PASS("chdir", 1, __NR_chdir),
	S(close)	= ABI_PASS("close", 1, __NR_close),
	S(dup)		= ABI_EMUL("dup", 2, p9_sys_dup),
	S(alarm)	= ABI_EMUL("alarm", 1, p9_sys_alarm),
	S(exec)		= ABI_EMUL("exec", 2, p9_sys_exec),
	S(exits)	= ABI_EMUL("exits", 1, p9_sys_exits),
	S(fauth)	= ABI_EMUL("fauth", 2, p9_sys_fauth),
	S(segbrk)	= ABI_EMUL("segbrk", 2, p9_sys_segbrk),
	S(open)		= ABI_EMUL("open", 2, p9_sys_open),
	S(_read)	= ABI_EMUL("_read", 3, p9_sys_old_read),
	S(sleep)	= ABI_EMUL("sleep", 1, p9_sys_sleep),
	S(rfork)	= ABI_EMUL("rfork", 1, p9_sys_rfork),
	S(_write)	= ABI_EMUL("_write", 3, p9_sys_old_write),
	S(pipe)		= ABI_EMUL("pipe", 1, p9_sys_pipe),
	S(create)	= ABI_EMUL("create", 3, p9_sys_create),
	S(fd2path)	= ABI_EMUL("fd2path", 3, p9_sys_fd2path),
	S(brk_)		= ABI_EMUL("brk_", 1, p9_sys_brk),
	S(remove)	= ABI_EMUL("remove", 1, p9_sys_remove),
	S(notify)	= ABI_EMUL("notify", 1, p9_sys_notify),
	S(noted)	= ABI_EMUL("noted", 1, p9_sys_noted),
	S(segattach)	= ABI_EMUL("segattach", 4, p9_sys_segattach),
	S(segdetach)	= ABI_EMUL("segdetach", 1, p9_sys_segdetach),
	S(segfree)	= ABI_EMUL("segfree", 2, p9_sys_segfree),
	S(segflush)	= ABI_EMUL("segflush", 2, p9_sys_zero),
	S(rendezvous)	= ABI_EMUL("rendezvous", 2, p9_sys_rendezvous),
	S(unmount)	= ABI_EMUL("unmount", 2, p9_sys_unmount),
	S(semacquire)	= ABI_EMUL("semacquire", 2, p9_sys_semacquire),
	S(semrelease)	= ABI_EMUL("semrelease", 2, p9_sys_semrelease),
	S(seek)		= ABI_EMUL("seek", 4, p9_sys_seek),
	S(fversion)	= ABI_EMUL("fversion", 4, p9_sys_fversion),
	S(errstr)	= ABI_EMUL("errstr", 2, p9_sys_errstr),
	S(stat)		= ABI_EMUL("stat", 3, p9_sys_stat),
	S(fstat)	= ABI_EMUL("fstat", 3, p9_sys_fstat),
	S(wstat)	= ABI_EMUL("wstat", 3, p9_sys_wstat),
	S(fwstat)	= ABI_EMUL("fwstat", 3, p9_sys_fwstat),
	S(mount)	= ABI_EMUL("mount", 5, p9_sys_mount),
	S(await)	= ABI_EMUL("await", 2, p9_sys_await),
	S(pread)	= ABI_EMUL("pread", 4, p9_sys_pread),
	S(pwrite)	= ABI_EMUL("pwrite", 4, p9_sys_pwrite),
	S(tsemacquire)	= ABI_EMUL("tsemacquire", 2, p9_sys_tsemacquire),
	S(_nsec)	= ABI_EMUL("nsec", 0, p9_sys_nsec),
};

const unsigned int plan9_nsysent = ARRAY_SIZE(plan9_sysent);
