// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - #σ, 9front's global mount points (shr(3))
 *
 * A share is a mount point outside every private name space: services
 * mounted in it are seen by all processes.  9front's nusb posts its
 * devices there (#σ/usb, #σ/usbnet), and /lib/namespace binds #σ on
 * /shr.  Two trees, two global file systems that abiemu-chroot mounts:
 *
 *	#σc  p9shrctl at /dev/shr: mkdir makes a share; a file created in
 *	     a share and written a file descriptor number mounts that 9P
 *	     service there; removing the file unmounts it
 *	#σ   p9shr at /shr: each share, a "magic link" (as /proc/N/fd/N
 *	     is) into what is mounted there
 *
 * Linux mounts belong to a mount name space, so a service is attached
 * with vfs_kern_mount(), mounted nowhere, and a walk into #σ/share jumps
 * to its root.  Several services in a share are a union of them, newest
 * first (union.c builds it from the roots).
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/uaccess.h>
#include <linux/cred.h>

#include "plan9.h"

#define P9SHR_MAGIC	0x39736872	/* "9shr" */

struct serv {
	struct list_head	list;	/* in its share, newest first */
	struct vfsmount		*mnt;	/* the service, once written */
	bool			create;	/* first in the share: MCREATE */
	struct shr		*shr;
};

struct shr {
	struct list_head	list;
	char			*name;
	struct list_head	servs;
	struct vfsmount		*view;	/* what #σ/name shows, or NULL */
};

static LIST_HEAD(shrs);
static DEFINE_MUTEX(shr_lock);

static struct shr *shr_find(const char *name)
{
	struct shr *s;

	list_for_each_entry(s, &shrs, list)
		if (!strcmp(s->name, name))
			return s;
	return NULL;
}

/* what the share shows: none, its service, or their union (locked) */
static void shr_rebuild(struct shr *s)
{
	struct path m[16];
	bool create[16];
	struct vfsmount *old = s->view, *v = NULL;
	struct serv *sv;
	int n = 0;

	list_for_each_entry(sv, &s->servs, list)
		if (sv->mnt && n < ARRAY_SIZE(m)) {
			m[n].mnt = sv->mnt;
			m[n].dentry = sv->mnt->mnt_root;
			create[n] = sv->create;
			n++;
		}
	if (n == 1 && create[0])
		v = mntget(m[0].mnt);	/* the service as it is */
	else if (n) {			/* a union, or creating forbidden */
		v = p9_union_kern(m, create, n);
		if (IS_ERR(v))
			v = mntget(m[0].mnt);	/* at least the newest */
	}
	s->view = v;
	mntput(old);
}

/* mount the 9P service on @fd, nowhere (in the writer's context) */
static struct vfsmount *serv_attach(int fd)
{
	struct file_system_type *fs;
	struct vfsmount *mnt;
	char me[P9_USERMAX], *opts;
	int sfd;

	sfd = p9_mux_session(fd, ~0u);	/* its own session, as mount does */
	if (sfd < 0)
		return ERR_PTR(sfd);
	opts = kasprintf(GFP_KERNEL,
			 "trans=fd,rfdno=%d,wfdno=%d,version=9p2000,uname=%s,aname=,cache=none,dfltuid=%u,dfltgid=%u",
			 sfd, sfd, p9_user(me),
			 from_kuid_munged(current_user_ns(), current_fsuid()),
			 from_kgid_munged(current_user_ns(), current_fsgid()));
	fs = get_fs_type("9p");
	if (!opts || !fs) {
		mnt = ERR_PTR(opts ? -ENODEV : -ENOMEM);
	} else {
		mnt = vfs_kern_mount(fs, 0, "#\xcf\x83", opts);
	}
	if (fs)
		module_put(fs->owner);
	kfree(opts);
	close_fd(sfd);			/* the 9P client has its own reference */
	return mnt;
}

/*
 * #σc: the control tree
 */
static const struct inode_operations ctl_root_iops, ctl_shr_iops;
static const struct file_operations serv_fops;

static struct inode *shr_inode(struct super_block *sb, umode_t mode)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	inode->i_uid = current_fsuid();
	inode->i_gid = current_fsgid();
	simple_inode_init_ts(inode);
	return inode;
}

static struct dentry *ctl_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				struct dentry *dentry, umode_t mode)
{
	struct inode *inode;
	struct shr *s;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	inode = shr_inode(dir->i_sb, S_IFDIR | (mode & 0777));
	if (!s || !inode)
		goto nomem;
	s->name = kstrdup(dentry->d_name.name, GFP_KERNEL);
	if (!s->name)
		goto nomem;
	INIT_LIST_HEAD(&s->servs);
	mutex_lock(&shr_lock);
	if (shr_find(s->name)) {
		mutex_unlock(&shr_lock);
		kfree(s->name);
		kfree(s);
		iput(inode);
		return ERR_PTR(-EEXIST);
	}
	list_add_tail(&s->list, &shrs);
	mutex_unlock(&shr_lock);
	inode->i_private = s;
	inode->i_op = &ctl_shr_iops;
	inode->i_fop = &simple_dir_operations;
	set_nlink(inode, 2);
	inc_nlink(dir);
	d_instantiate(dentry, inode);
	dget(dentry);			/* pinned, as ramfs does */
	return NULL;
nomem:
	if (s)
		kfree(s->name);
	kfree(s);
	if (inode)
		iput(inode);
	return ERR_PTR(-ENOMEM);
}

static int ctl_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct shr *s = d_inode(dentry)->i_private;
	int err = simple_rmdir(dir, dentry);	/* -ENOTEMPTY with services */

	if (err)
		return err;
	mutex_lock(&shr_lock);
	list_del(&s->list);
	mutex_unlock(&shr_lock);
	return 0;			/* s goes with the inode (evict) */
}

static int serv_create(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *dentry, umode_t mode, bool excl)
{
	struct inode *inode = shr_inode(dir->i_sb, S_IFREG | (mode & 0777));
	struct serv *sv = kzalloc(sizeof(*sv), GFP_KERNEL);

	if (!inode || !sv) {
		kfree(sv);
		if (inode)
			iput(inode);
		return -ENOMEM;
	}
	sv->shr = dir->i_private;
	INIT_LIST_HEAD(&sv->list);
	inode->i_private = sv;
	inode->i_fop = &serv_fops;
	d_instantiate(dentry, inode);
	dget(dentry);
	return 0;
}

/* removing the service file unmounts it from the share */
static int serv_unlink(struct inode *dir, struct dentry *dentry)
{
	struct serv *sv = d_inode(dentry)->i_private;
	struct vfsmount *mnt;

	mutex_lock(&shr_lock);
	mnt = sv->mnt;
	sv->mnt = NULL;
	if (!list_empty(&sv->list)) {
		list_del_init(&sv->list);
		shr_rebuild(sv->shr);
	}
	mutex_unlock(&shr_lock);
	mntput(mnt);
	return simple_unlink(dir, dentry);
}

/* "N": the 9P service on file descriptor N is mounted in the share */
static ssize_t serv_write(struct file *f, const char __user *buf, size_t n,
			  loff_t *pos)
{
	struct serv *sv = file_inode(f)->i_private;
	struct vfsmount *mnt;
	char s[16];
	int fd;

	if (n >= sizeof(s))
		return -EINVAL;
	if (copy_from_user(s, buf, n))
		return -EFAULT;
	s[n] = 0;
	if (kstrtoint(strim(s), 0, &fd) || fd < 0)
		return -EINVAL;
	mutex_lock(&shr_lock);
	if (sv->mnt) {
		mutex_unlock(&shr_lock);
		return -EBUSY;
	}
	mutex_unlock(&shr_lock);
	mnt = serv_attach(fd);
	if (IS_ERR(mnt))
		return PTR_ERR(mnt);
	mutex_lock(&shr_lock);
	if (sv->mnt || d_unhashed(f->f_path.dentry)) {	/* raced, or removed */
		mutex_unlock(&shr_lock);
		mntput(mnt);
		return -EBUSY;
	}
	sv->mnt = mnt;
	sv->create = list_empty(&sv->shr->servs);	/* as devshr */
	list_add(&sv->list, &sv->shr->servs);	/* new ones go before */
	shr_rebuild(sv->shr);
	mutex_unlock(&shr_lock);
	return n;
}

static const struct file_operations serv_fops = {
	.owner	= THIS_MODULE,
	.write	= serv_write,
	.llseek	= noop_llseek,
};

static const struct inode_operations ctl_root_iops = {
	.lookup	= simple_lookup,
	.mkdir	= ctl_mkdir,
	.rmdir	= ctl_rmdir,
};

static const struct inode_operations ctl_shr_iops = {
	.lookup	= simple_lookup,
	.create	= serv_create,
	.unlink	= serv_unlink,
};

static void shr_evict(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (S_ISDIR(inode->i_mode) && inode->i_private) {
		struct shr *s = inode->i_private;

		mntput(s->view);
		kfree(s->name);
		kfree(s);
	} else if (S_ISREG(inode->i_mode) && inode->i_private) {
		struct serv *sv = inode->i_private;

		mntput(sv->mnt);
		kfree(sv);
	}
}

static const struct super_operations ctl_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= shr_evict,
};

static int ctl_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_magic = P9SHR_MAGIC;
	sb->s_op = &ctl_sops;
	sb->s_time_gran = 1;
	root = shr_inode(sb, S_IFDIR | 0777);
	if (!root)
		return -ENOMEM;
	root->i_uid = GLOBAL_ROOT_UID;
	root->i_gid = GLOBAL_ROOT_GID;
	root->i_op = &ctl_root_iops;
	root->i_fop = &simple_dir_operations;
	set_nlink(root, 2);
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

static int ctl_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, ctl_fill_super);
}

static const struct fs_context_operations ctl_context_ops = {
	.get_tree = ctl_get_tree,
};

static int ctl_init_fs_context(struct fs_context *fc)
{
	fc->ops = &ctl_context_ops;
	return 0;
}

static struct file_system_type shrctl_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9shrctl",
	.init_fs_context	= ctl_init_fs_context,
	.kill_sb		= kill_litter_super,
};

/*
 * #σ: the mount tree, made up on each lookup
 */
static const char *mpt_get_link(struct dentry *d, struct inode *inode,
				struct delayed_call *done)
{
	struct shr *s;
	struct path p = {};
	int err;

	if (!d)
		return ERR_PTR(-ECHILD);
	mutex_lock(&shr_lock);
	s = shr_find(d->d_name.name);
	if (s && s->view) {
		p.mnt = mntget(s->view);
		p.dentry = dget(s->view->mnt_root);
	}
	mutex_unlock(&shr_lock);
	if (!p.mnt)
		return ERR_PTR(-ENOENT);	/* nothing mounted there yet */
	err = p9_jump_link(&p);			/* takes the reference */
	return err ? ERR_PTR(err) : NULL;
}

static int mpt_readlink(struct dentry *d, char __user *buf, int len)
{
	char s[64];
	int n = scnprintf(s, sizeof(s), "#\xcf\x83/%s", d->d_name.name);

	n = min(n, len);
	return copy_to_user(buf, s, n) ? -EFAULT : n;
}

static const struct inode_operations mpt_link_iops = {
	.get_link	= mpt_get_link,
	.readlink	= mpt_readlink,
};

static struct dentry *mpt_lookup(struct inode *dir, struct dentry *d,
				 unsigned int flags)
{
	struct inode *inode = NULL;
	bool found;

	mutex_lock(&shr_lock);
	found = shr_find(d->d_name.name) != NULL;
	mutex_unlock(&shr_lock);
	if (found) {
		inode = shr_inode(dir->i_sb, S_IFLNK | 0777);
		if (!inode)
			return ERR_PTR(-ENOMEM);
		inode->i_uid = GLOBAL_ROOT_UID;
		inode->i_gid = GLOBAL_ROOT_GID;
		inode->i_op = &mpt_link_iops;
	}
	return d_splice_alias(inode, d);
}

static int mpt_iterate(struct file *file, struct dir_context *ctx)
{
	struct shr *s;
	loff_t i = 2;

	if (!dir_emit_dots(file, ctx))
		return 0;
	mutex_lock(&shr_lock);
	list_for_each_entry(s, &shrs, list) {
		if (i++ < ctx->pos)
			continue;
		if (!dir_emit(ctx, s->name, strlen(s->name), 0, DT_LNK))
			break;
		ctx->pos++;
	}
	mutex_unlock(&shr_lock);
	return 0;
}

static const struct inode_operations mpt_root_iops = {
	.lookup	= mpt_lookup,
};

static const struct file_operations mpt_root_fops = {
	.read		= generic_read_dir,
	.iterate_shared	= mpt_iterate,
	.llseek		= generic_file_llseek,
};

/* shares come and go: nothing in the dcache outlives its use */
static const struct dentry_operations mpt_dops = {
	.d_delete	= always_delete_dentry,
};

static const struct super_operations mpt_sops = {
	.statfs		= simple_statfs,
};

static int mpt_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_magic = P9SHR_MAGIC;
	sb->s_op = &mpt_sops;
	sb->s_time_gran = 1;
	set_default_d_op(sb, &mpt_dops);
	root = shr_inode(sb, S_IFDIR | 0555);
	if (!root)
		return -ENOMEM;
	root->i_uid = GLOBAL_ROOT_UID;
	root->i_gid = GLOBAL_ROOT_GID;
	root->i_op = &mpt_root_iops;
	root->i_fop = &mpt_root_fops;
	set_nlink(root, 2);
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

static int mpt_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, mpt_fill_super);
}

static const struct fs_context_operations mpt_context_ops = {
	.get_tree = mpt_get_tree,
};

static int mpt_init_fs_context(struct fs_context *fc)
{
	fc->ops = &mpt_context_ops;
	return 0;
}

static struct file_system_type shr_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9shr",
	.init_fs_context	= mpt_init_fs_context,
	.kill_sb		= kill_anon_super,
};

int p9_shr_init(void)
{
	int err = register_filesystem(&shrctl_fs_type);

	if (err)
		return err;
	err = register_filesystem(&shr_fs_type);
	if (err)
		unregister_filesystem(&shrctl_fs_type);
	return err;
}

void p9_shr_exit(void)
{
	unregister_filesystem(&shr_fs_type);
	unregister_filesystem(&shrctl_fs_type);
}
