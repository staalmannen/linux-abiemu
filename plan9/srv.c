// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - /srv, the service registry (#s)
 *
 *	mount -t p9srv none /srv
 *
 * A process creates /srv/name and writes the number of one of its
 * descriptors into it: the channel is "posted".  Whoever opens
 * /srv/name afterwards gets that very channel (a pipe end, usually,
 * with a 9P server on the other side) as a new descriptor, ready for
 * mount().  The Plan 9 open() call does the substitution, see
 * p9_srv_open(); other programs just see small files.  Posted channels
 * live until the entry is removed.  There is one /srv for the system,
 * as in Plan 9.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "plan9.h"

#define P9SRV_MAGIC	0x39737276	/* "9srv" */

struct srvent {
	spinlock_t	lock;
	struct file	*chan;
};

static const struct file_operations srv_fops;
static const struct inode_operations srv_dir_iops;

static struct inode *srv_inode(struct super_block *sb, umode_t mode)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	inode_init_owner(&nop_mnt_idmap, inode, NULL, mode);
	simple_inode_init_ts(inode);
	return inode;
}

/* create(): a new, unposted entry */
static int srv_create(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode, bool excl)
{
	struct inode *inode;
	struct srvent *se;

	se = kzalloc(sizeof(*se), GFP_KERNEL);
	if (!se)
		return -ENOMEM;
	spin_lock_init(&se->lock);
	inode = srv_inode(dir->i_sb, S_IFREG | (mode & 0777));
	if (!inode) {
		kfree(se);
		return -ENOMEM;
	}
	inode_init_owner(idmap, inode, dir, S_IFREG | (mode & 0777));
	inode->i_fop = &srv_fops;
	inode->i_private = se;
	d_instantiate(dentry, inode);
	dget(dentry);			/* the entry stays until removed */
	inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
	return 0;
}

static void srv_evict(struct inode *inode)
{
	struct srvent *se = inode->i_private;

	clear_inode(inode);
	if (se && S_ISREG(inode->i_mode)) {
		if (se->chan)
			fput(se->chan);
		kfree(se);
	}
}

/* writing a descriptor number posts the channel */
static ssize_t srv_write(struct file *f, const char __user *buf, size_t n,
			 loff_t *pos)
{
	struct srvent *se = file_inode(f)->i_private;
	struct file *chan;
	char num[16];
	unsigned int fd;

	if (n >= sizeof(num))
		return -EINVAL;
	if (copy_from_user(num, buf, n))
		return -EFAULT;
	num[n] = 0;
	if (kstrtouint(strim(num), 10, &fd))
		return -EINVAL;
	chan = fget(fd);
	if (!chan)
		return -EBADF;
	spin_lock(&se->lock);
	if (se->chan) {
		spin_unlock(&se->lock);
		fput(chan);
		return -EEXIST;		/* "already posted" */
	}
	se->chan = chan;
	spin_unlock(&se->lock);
	return n;
}

static ssize_t srv_read(struct file *f, char __user *buf, size_t n,
			loff_t *pos)
{
	return 0;
}

static const struct file_operations srv_fops = {
	.owner	= THIS_MODULE,
	.read	= srv_read,
	.write	= srv_write,
	.llseek	= noop_llseek,
};

static const struct inode_operations srv_dir_iops = {
	.lookup	= simple_lookup,
	.create	= srv_create,
	.unlink	= simple_unlink,
};

/*
 * For the Plan 9 open(): if @upath names a posted /srv entry, install
 * its channel as a new descriptor and return it; -ENOENT otherwise.
 */
long p9_srv_open(const char __user *upath, bool cexec)
{
	struct srvent *se;
	struct file *chan = NULL;
	struct path path;
	long fd;

	if (user_path_at(AT_FDCWD, upath, LOOKUP_FOLLOW, &path))
		return -ENOENT;
	if (path.dentry->d_sb->s_magic == P9SRV_MAGIC &&
	    d_inode(path.dentry) && S_ISREG(d_inode(path.dentry)->i_mode)) {
		se = d_inode(path.dentry)->i_private;
		spin_lock(&se->lock);
		if (se->chan)
			chan = get_file(se->chan);
		spin_unlock(&se->lock);
	}
	path_put(&path);
	if (!chan)
		return -ENOENT;
	fd = get_unused_fd_flags(cexec ? O_CLOEXEC : 0);
	if (fd < 0) {
		fput(chan);
		return fd;
	}
	fd_install(fd, chan);
	return fd;
}

static const struct super_operations srv_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= srv_evict,
};

static int srv_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = P9SRV_MAGIC;
	sb->s_op = &srv_sops;
	sb->s_time_gran = 1;
	root = srv_inode(sb, S_IFDIR | 01777);
	if (!root)
		return -ENOMEM;
	root->i_op = &srv_dir_iops;
	root->i_fop = &simple_dir_operations;
	set_nlink(root, 2);
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

static int srv_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, srv_fill_super);
}

static const struct fs_context_operations srv_context_ops = {
	.get_tree = srv_get_tree,
};

static int srv_init_fs_context(struct fs_context *fc)
{
	fc->ops = &srv_context_ops;
	return 0;
}

static struct file_system_type srv_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9srv",
	.init_fs_context	= srv_init_fs_context,
	.kill_sb		= kill_litter_super,
};

int p9_srv_init(void)
{
	return register_filesystem(&srv_fs_type);
}

void p9_srv_exit(void)
{
	unregister_filesystem(&srv_fs_type);
}

MODULE_ALIAS_FS("p9srv");
