// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - union directories for bind -a / bind -b
 *
 * Plan 9's bind(2) can put a directory before (MBEFORE) or after
 * (MAFTER) another one: lookups then try each in turn, and a directory
 * read shows the names of all of them.  rio depends on it: every window
 * runs "bind -b /mnt/wsys /dev", so that its cons, mouse and winname
 * come from rio while /dev/draw and the rest stay visible.
 *
 * Linux has no union mounts, so this is a small file system, p9union,
 * mounted over the target.  It holds the member directories (struct
 * paths, taken at bind time) in order.  Each name in it is a "magic
 * link", like those in /proc/N/fd: following it jumps straight to the
 * member's own dentry and mount, so opening, reading, writing, stat and
 * mmap are the member file system's own.  Directories below a union are
 * not unions, as in Plan 9.
 *
 * A namespace copied by rfork(RFNAMEG) has copies of these mounts, but
 * the members still name the original's, and once that namespace is
 * gone their mounts (/dev/draw on /dev, say) are no longer attached.
 * So the union also keeps the namespace it was made in and each
 * member's name: elsewhere the members are found again by name, and
 * the bound-on directory as whatever is under the union.
 *
 * mount(2) with MBEFORE or MAFTER makes one too (aux/stub, ramfs -b,
 * exportfs): the server is mounted on the directory as usual, and the
 * union over it, with the server's root and what that covers as members.
 *
 * Jumping needs nd_jump_link(), which only procfs may use; its address
 * is looked up once through a kprobe.  Without it bind -a/-b replace,
 * as before.  Creating a file or directory in a union goes to the first
 * member bound with MCREATE (bind -c), as in Plan 9, and fails without
 * one; removing a name removes it from the member it lives in.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/idr.h>
#include <linux/kprobes.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/fs_struct.h>
#include <linux/nsproxy.h>

#include "plan9.h"

#define P9UNION_MAGIC	0x39756e69	/* "9uni" */
#define P9UNION_MAX	16

struct p9union {
	struct list_head list;		/* on unions, while mounted */
	int		n;
	struct path	m[P9UNION_MAX];
	char		*name[P9UNION_MAX];	/* m[i] by name, or NULL */
	bool		under[P9UNION_MAX];	/* m[i] is the bound-on dir */
	bool		srv[P9UNION_MAX];	/* m[i] is a server mounted at @where */
	bool		create[P9UNION_MAX];	/* m[i] was bound with MCREATE */
	void		*ns[P9UNION_MAX];	/* m[i]'s mount namespace (compared only) */
	bool		mounted;	/* made by mount(2), not bind(2) */
	char		*where;		/* the bound-on directory, as named */
};

static LIST_HEAD(unions);
static DEFINE_SPINLOCK(unions_lock);

static int (*jump_link)(const struct path *path);
static DEFINE_IDR(pending);		/* bind in progress: id -> union */
static DEFINE_MUTEX(pending_lock);

static struct file_system_type union_fs_type;
static const struct inode_operations union_dir_iops, union_link_iops;
static const struct file_operations union_dir_fops;

static void union_free(struct p9union *u)
{
	int i;

	if (!u)
		return;
	for (i = 0; i < u->n; i++) {
		path_put(&u->m[i]);
		kfree(u->name[i]);
	}
	kfree(u->where);
	kfree(u);
}

static void *cur_ns(void)
{
	return current->nsproxy ? (void *)current->nsproxy->mnt_ns : NULL;
}

static bool is_union_root(const struct path *p)
{
	return p->dentry->d_sb->s_type == &union_fs_type &&
	       p->dentry == p->mnt->mnt_root;
}

/* the root of a server that is a member of @u */
static bool is_union_srv(struct p9union *u, const struct path *p)
{
	int i;

	if (p->dentry != p->mnt->mnt_root)
		return false;
	for (i = 0; i < u->n; i++)
		if (u->srv[i] && u->m[i].mnt->mnt_sb == p->mnt->mnt_sb)
			return true;
	return false;
}

/* member @i as seen from the current namespace (a reference) */
static void union_member(struct p9union *u, int i, struct path *p)
{
	if (u->ns[i] != cur_ns()) {
		if (u->srv[i] && u->where && !kern_path(u->where, LOOKUP_FOLLOW, p)) {
			/* this namespace's own mount of the same server */
			do {
				if (p->dentry == p->mnt->mnt_root &&
				    p->mnt->mnt_sb == u->m[i].mnt->mnt_sb)
					return;
			} while ((is_union_root(p) || is_union_srv(u, p)) &&
				 follow_up(p));
			path_put(p);
		} else if (u->under[i] && u->where &&
			   !kern_path(u->where, LOOKUP_FOLLOW, p)) {
			/* the union(s) here: step down to what they cover */
			bool down = false;

			while ((is_union_root(p) || is_union_srv(u, p)) &&
			       follow_up(p))
				down = true;
			if (down && !is_union_root(p))
				return;
			path_put(p);
		} else if (!u->under[i] && !u->srv[i] && u->name[i] &&
			   !kern_path(u->name[i], LOOKUP_FOLLOW, p)) {
			/*
			 * A directory reached through one union and bound on
			 * under that name (/sys/include/ape in a union on
			 * /sys/include) has this union on it here.  Go down
			 * to it, or the lookup would wait for itself.
			 */
			while (p->dentry != u->m[i].dentry &&
			       (is_union_root(p) || is_union_srv(u, p)) &&
			       follow_up(p))
				;
			return;
		}
	}
	*p = u->m[i];
	path_get(p);
}

/* @p up one level, not above the process's root (a reference kept) */
static void union_up(struct path *p)
{
	struct path root;
	struct dentry *parent;

	get_fs_root(current->fs, &root);
	while (!path_equal(p, &root) && p->dentry == p->mnt->mnt_root &&
	       follow_up(p))
		;
	if (!path_equal(p, &root) && p->dentry != p->mnt->mnt_root) {
		parent = dget_parent(p->dentry);
		dput(p->dentry);
		p->dentry = parent;
	}
	path_put(&root);
}

/*
 * The symbolic link @name in @dir, followed.  vfs_path_lookup() would
 * follow it with @dir as root, so ../amd64/bin/echo in /bin could not
 * leave /bin; and looking it up by its full name would come back here
 * through the union mounted on @dir.  So leading ..s climb from @dir,
 * and an absolute target is looked up from the process's root.
 */
static int union_follow(const struct path *dir, struct dentry *link,
			struct path *p)
{
	DEFINE_DELAYED_CALL(done);
	const char *t = vfs_get_link(link, &done);
	struct path start;
	int err;

	if (IS_ERR(t))
		return PTR_ERR(t);
	if (*t == '/') {
		err = kern_path(t, LOOKUP_FOLLOW, p);
	} else {
		start = *dir;
		path_get(&start);
		while (t[0] == '.' && t[1] == '.' && (t[2] == '/' || !t[2])) {
			union_up(&start);
			t += t[2] ? 3 : 2;
			while (*t == '/')
				t++;
		}
		if (*t)
			err = vfs_path_lookup(start.dentry, start.mnt, t,
					      LOOKUP_FOLLOW, p);
		else {
			*p = start;
			path_get(p);
			err = 0;
		}
		path_put(&start);
	}
	do_delayed_call(&done);
	return err;
}

/* the first member that has @name */
static int union_find(struct p9union *u, const char *name, struct path *p)
{
	struct path m;
	int i, err;

	for (i = 0; i < u->n; i++) {
		union_member(u, i, &m);
		err = vfs_path_lookup(m.dentry, m.mnt, name, 0, p);
		if (!err && d_is_symlink(p->dentry)) {
			struct path l = *p;

			err = union_follow(&m, l.dentry, p);
			path_put(&l);
		}
		path_put(&m);
		if (!err)
			return 0;
	}
	return -ENOENT;
}

static struct inode *union_inode(struct super_block *sb, umode_t mode)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	simple_inode_init_ts(inode);
	return inode;
}

static struct dentry *union_lookup(struct inode *dir, struct dentry *d,
				   unsigned int flags)
{
	struct inode *inode = NULL;
	struct path p;

	if (!union_find(dir->i_sb->s_fs_info, d->d_name.name, &p)) {
		path_put(&p);
		inode = union_inode(dir->i_sb, S_IFLNK | 0777);
		if (!inode)
			return ERR_PTR(-ENOMEM);
		inode->i_op = &union_link_iops;
	} else if (p9_errsave_pending()) {
		/* a member server's "not found" is not the answer (errstr.c) */
		char buf[P9_ERRMAX];

		p9_errsave_take(buf, sizeof(buf));
	}
	return d_splice_alias(inode, d);
}

static const char *union_get_link(struct dentry *d, struct inode *inode,
				  struct delayed_call *done)
{
	struct path p;
	int err;

	if (!d)
		return ERR_PTR(-ECHILD);
	err = union_find(d->d_sb->s_fs_info, d->d_name.name, &p);
	if (err)
		return ERR_PTR(err);
	err = jump_link(&p);		/* takes the reference */
	return err ? ERR_PTR(err) : NULL;
}

static int union_readlink(struct dentry *d, char __user *buf, int len)
{
	struct path p;
	char *tmp, *s;
	int err;

	err = union_find(d->d_sb->s_fs_info, d->d_name.name, &p);
	if (err)
		return err;
	tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!tmp) {
		path_put(&p);
		return -ENOMEM;
	}
	s = d_path(&p, tmp, PATH_MAX);
	path_put(&p);
	if (IS_ERR(s))
		err = PTR_ERR(s);
	else {
		err = min_t(int, strlen(s), len);
		if (copy_to_user(buf, s, err))
			err = -EFAULT;
	}
	kfree(tmp);
	return err;
}

/* ---- reading the directory: the names of all members ---- */

struct uname {
	struct list_head list;
	unsigned char	type;
	int		len;
	char		name[];
};

struct ureader {
	struct dir_context ctx;
	struct list_head names;
	int		n;
	int		err;
};

static bool union_collect(struct dir_context *ctx, const char *name, int len,
			  loff_t off, u64 ino, unsigned int type)
{
	struct ureader *r = container_of(ctx, struct ureader, ctx);
	struct uname *un;

	if ((len == 1 && name[0] == '.') ||
	    (len == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	list_for_each_entry(un, &r->names, list)
		if (un->len == len && !memcmp(un->name, name, len))
			return true;
	un = kmalloc(sizeof(*un) + len + 1, GFP_KERNEL);
	if (!un) {
		r->err = -ENOMEM;
		return false;
	}
	un->type = type;
	un->len = len;
	memcpy(un->name, name, len);
	un->name[len] = 0;
	list_add_tail(&un->list, &r->names);
	r->n++;
	return true;
}

static int union_iterate(struct file *file, struct dir_context *ctx)
{
	struct p9union *u = file_inode(file)->i_sb->s_fs_info;
	struct ureader r = { .ctx.actor = union_collect };
	struct uname *un, *next;
	loff_t i = 2;
	int k;

	if (!dir_emit_dots(file, ctx))
		return 0;
	INIT_LIST_HEAD(&r.names);
	for (k = 0; k < u->n && !r.err; k++) {
		struct path m;
		struct file *f;

		union_member(u, k, &m);
		f = dentry_open(&m, O_RDONLY | O_DIRECTORY, current_cred());
		path_put(&m);
		if (IS_ERR(f))
			continue;
		r.ctx.pos = 0;
		iterate_dir(f, &r.ctx);
		fput(f);
	}
	list_for_each_entry_safe(un, next, &r.names, list) {
		if (i++ >= ctx->pos && !r.err) {
			if (!dir_emit(ctx, un->name, un->len, 0, DT_LNK))
				r.err = 1;
			else
				ctx->pos++;
		}
		kfree(un);
	}
	return r.err < 0 ? r.err : 0;
}

/* members can change under us: never trust a cached name */
static int union_revalidate(struct inode *dir, const struct qstr *name,
			    struct dentry *d, unsigned int flags)
{
	return 0;
}

static const struct dentry_operations union_dops = {
	.d_revalidate	= union_revalidate,
	.d_delete	= always_delete_dentry,
};

/*
 * Creating: in the first member with MCREATE.  The new name in the union
 * is a magic link like the others; open goes on through it.
 */
static int union_create_dir(struct inode *dir, struct path *m)
{
	struct p9union *u = dir->i_sb->s_fs_info;
	int i;

	for (i = 0; i < u->n; i++)
		if (u->create[i]) {
			union_member(u, i, m);
			return 0;
		}
	p9_errsave_set("mounted directory forbids creation");	/* Plan 9's words */
	return -EACCES;
}

static void union_new_link(struct inode *dir, struct dentry *d)
{
	struct inode *inode = union_inode(dir->i_sb, S_IFLNK | 0777);

	if (inode) {
		inode->i_op = &union_link_iops;
		d_instantiate(d, inode);
	}
}

/* make @d's name in the member @m: a file, or a directory if @dir */
static int union_make(struct path *m, struct dentry *d, umode_t mode, bool isdir)
{
	struct inode *mdir = d_inode(m->dentry);
	struct mnt_idmap *idmap = mnt_idmap(m->mnt);
	struct dentry *nd, *r;
	int err;

	err = mnt_want_write(m->mnt);
	if (err)
		return err;
	inode_lock_nested(mdir, I_MUTEX_PARENT);
	nd = lookup_one(idmap, &d->d_name, m->dentry);
	if (IS_ERR(nd)) {
		err = PTR_ERR(nd);
	} else if (d_is_positive(nd)) {
		err = -EEXIST;
		dput(nd);
	} else if (isdir) {
		r = vfs_mkdir(idmap, mdir, nd, mode);	/* consumes nd */
		err = IS_ERR(r) ? PTR_ERR(r) : 0;
		if (!IS_ERR(r))
			dput(r);
	} else {
		err = vfs_create(idmap, mdir, nd, mode, true);
		dput(nd);
	}
	inode_unlock(mdir);
	mnt_drop_write(m->mnt);
	return err;
}

static int union_atomic_open(struct inode *dir, struct dentry *d,
			     struct file *file, unsigned int flags, umode_t mode)
{
	struct dentry *res = NULL;
	struct path m;
	int err;

	/* called for every open of a name not looked up yet, not only O_CREAT */
	if (d_in_lookup(d)) {
		res = union_lookup(dir, d, 0);
		if (IS_ERR(res))
			return PTR_ERR(res);
		if (res)
			d = res;
	}
	if (!(flags & O_CREAT) || d_really_is_positive(d))
		return finish_no_open(file, res);
	dput(res);			/* negative: d itself is still ours */
	err = union_create_dir(dir, &m);
	if (err)
		return err;
	err = union_make(&m, d, mode, false);
	path_put(&m);
	if (err == -EEXIST && !(flags & O_EXCL))
		err = 0;		/* made meanwhile: open it */
	if (err)
		return err;
	union_new_link(dir, d);
	if (d_really_is_negative(d))
		return -ENOMEM;
	/* not FMODE_CREATED: open follows the link into the member */
	return finish_no_open(file, NULL);
}

static struct dentry *union_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				  struct dentry *d, umode_t mode)
{
	struct path m;
	int err;

	err = union_create_dir(dir, &m);
	if (err)
		return ERR_PTR(err);
	err = union_make(&m, d, mode, true);
	path_put(&m);
	if (err)
		return ERR_PTR(err);
	union_new_link(dir, d);
	return d_really_is_negative(d) ? ERR_PTR(-ENOMEM) : NULL;
}

/* removing a name: from the member it was found in, file or directory */
static int union_unlink(struct inode *dir, struct dentry *d)
{
	struct path p;
	struct dentry *parent;
	struct inode *pdir;
	struct mnt_idmap *idmap;
	int err;

	err = union_find(dir->i_sb->s_fs_info, d->d_name.name, &p);
	if (err)
		return err;
	idmap = mnt_idmap(p.mnt);
	parent = dget_parent(p.dentry);
	pdir = d_inode(parent);
	err = mnt_want_write(p.mnt);
	if (err)
		goto out;
	inode_lock_nested(pdir, I_MUTEX_PARENT);
	if (p.dentry->d_parent != parent || d_unhashed(p.dentry))
		err = -ENOENT;		/* moved or gone meanwhile */
	else if (d_is_dir(p.dentry))
		err = vfs_rmdir(idmap, pdir, p.dentry);
	else
		err = vfs_unlink(idmap, pdir, p.dentry, NULL);
	inode_unlock(pdir);
	mnt_drop_write(p.mnt);
	if (!err)
		clear_nlink(d_inode(d));
out:
	dput(parent);
	path_put(&p);
	return err;
}

static const struct inode_operations union_dir_iops = {
	.lookup		= union_lookup,
	.atomic_open	= union_atomic_open,
	.mkdir		= union_mkdir,
	.unlink		= union_unlink,
};

static const struct inode_operations union_link_iops = {
	.get_link	= union_get_link,
	.readlink	= union_readlink,
};

static const struct file_operations union_dir_fops = {
	.read		= generic_read_dir,
	.iterate_shared	= union_iterate,
	.llseek		= generic_file_llseek,
};

/* ---- the file system ---- */

static void union_put_super(struct super_block *sb)
{
	struct p9union *u = sb->s_fs_info;

	spin_lock(&unions_lock);
	list_del(&u->list);
	spin_unlock(&unions_lock);
	union_free(u);
	sb->s_fs_info = NULL;
}

static const struct super_operations union_sops = {
	.statfs		= simple_statfs,
	.drop_inode	= generic_delete_inode,
	.put_super	= union_put_super,
};

static int union_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = P9UNION_MAGIC;
	sb->s_op = &union_sops;
	sb->s_time_gran = 1;
	sb->s_fs_info = fc->fs_private;
	fc->fs_private = NULL;
	spin_lock(&unions_lock);
	list_add(&((struct p9union *)sb->s_fs_info)->list, &unions);
	spin_unlock(&unions_lock);
	set_default_d_op(sb, &union_dops);
	root = union_inode(sb, S_IFDIR | 0775);
	if (!root)
		return -ENOMEM;
	root->i_op = &union_dir_iops;
	root->i_fop = &union_dir_fops;
	set_nlink(root, 2);
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

/* the mount data is "id=N", naming a union prepared by p9_union_prepare */
static int union_parse(struct fs_context *fc, void *data)
{
	unsigned int id;

	if (!data || sscanf(data, "id=%u", &id) != 1)
		return -EINVAL;
	mutex_lock(&pending_lock);
	fc->fs_private = idr_remove(&pending, id);
	mutex_unlock(&pending_lock);
	return fc->fs_private ? 0 : -ENOENT;
}

static int union_get_tree(struct fs_context *fc)
{
	if (!fc->fs_private)
		return -EINVAL;
	return get_tree_nodev(fc, union_fill_super);
}

static void union_fc_free(struct fs_context *fc)
{
	union_free(fc->fs_private);
}

static const struct fs_context_operations union_context_ops = {
	.parse_monolithic	= union_parse,
	.get_tree		= union_get_tree,
	.free			= union_fc_free,
};

static int union_init_fs_context(struct fs_context *fc)
{
	fc->ops = &union_context_ops;
	return 0;
}

static struct file_system_type union_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9union",
	.init_fs_context	= union_init_fs_context,
	.kill_sb		= kill_anon_super,
};

/* name the members not named yet, from the binder's root */
static void union_names(struct p9union *u)
{
	char *buf = kmalloc(PATH_MAX, GFP_KERNEL), *s;
	int i;

	if (!buf)
		return;
	for (i = 0; i < u->n; i++) {
		if (u->name[i] || u->under[i])
			continue;		/* copied from another union */
		if (u->ns[i])
			continue;
		u->ns[i] = cur_ns();
		if (u->srv[i]) {
			u->name[i] = kstrdup("#M", GFP_KERNEL);
			continue;
		}
		s = d_path(&u->m[i], buf, PATH_MAX);
		if (IS_ERR(s))
			continue;
		if (u->where && !strcmp(s, u->where))
			u->under[i] = true;
		else
			u->name[i] = kstrdup(s, GFP_KERNEL);
	}
	kfree(buf);
}

/*
 * For /proc/N/ns: the members of the union mounted at @mp (as the caller
 * sees it), in search order, as bind lines would make them.  kind[i] is
 * 'b' before the covered directory, 'a' after it, and 'r' for the first
 * member of a union that covers nothing.  The names are kmalloc'ed.
 */
int p9_union_layers(const char *mp, char **names, char *kind, int max)
{
	struct p9union *u;
	struct path p;
	bool under = false;
	int i, cnt = 0;

	if (kern_path(mp, LOOKUP_FOLLOW, &p))
		return -ENOENT;
	if (!is_union_root(&p)) {
		path_put(&p);
		return -EINVAL;
	}
	u = p.dentry->d_sb->s_fs_info;
	for (i = 0; i < u->n; i++)
		under |= u->under[i];
	for (i = 0; i < u->n && cnt < max; i++) {
		if (u->under[i]) {
			under = false;		/* the rest come after it */
			continue;
		}
		names[cnt] = kstrdup(u->name[i] ?: "?", GFP_KERNEL);
		if (!names[cnt])
			break;
		kind[cnt] = under ? 'b' : (cnt == 0 && i == 0 ? 'r' : 'a');
		cnt++;
	}
	path_put(&p);
	return cnt;
}

/*
 * bind(new, old, MBEFORE or MAFTER): build the union of @old (or of its
 * members, if it already is one) and @new, and return an id for the
 * mount data.  -ENOTDIR means "not two directories: bind as usual",
 * -EOPNOTSUPP that unions are unavailable.  With @unew NULL, the new
 * directory is the server just mounted on @old, and the old one what
 * that covers.
 */
int p9_union_prepare(const char __user *unew, const char __user *uold,
		     bool before, bool create)
{
	struct path pn, po;
	struct p9union *u;
	int err, i, id;

	if (!jump_link)
		return -EOPNOTSUPP;
	err = user_path_at(AT_FDCWD, unew ?: uold, LOOKUP_FOLLOW, &pn);
	if (err)
		return err;
	if (unew) {
		err = user_path_at(AT_FDCWD, uold, LOOKUP_FOLLOW, &po);
	} else {
		po = pn;
		path_get(&po);
		if (po.dentry != po.mnt->mnt_root || !follow_up(&po)) {
			path_put(&po);
			err = -EINVAL;
		}
	}
	if (err) {
		path_put(&pn);
		return err;
	}
	err = -ENOTDIR;
	if (!d_is_dir(pn.dentry) || !d_is_dir(po.dentry))
		goto out;
	err = -ENOMEM;
	u = kzalloc(sizeof(*u), GFP_KERNEL);
	if (!u)
		goto out;
	u->mounted = !unew;
	if (before) {
		u->srv[u->n] = !unew;
		u->create[u->n] = create;
		u->m[u->n++] = pn;
	}
	if (po.dentry->d_sb->s_type == &union_fs_type &&
	    po.dentry == po.mnt->mnt_root) {
		/* stack on an existing union: copy its members */
		struct p9union *old = po.dentry->d_sb->s_fs_info;

		for (i = 0; i < old->n && u->n < P9UNION_MAX - 1; i++) {
			u->m[u->n] = old->m[i];
			path_get(&u->m[u->n]);
			if (old->name[i])
				u->name[u->n] = kstrdup(old->name[i], GFP_KERNEL);
			u->ns[u->n] = old->ns[i];
			u->srv[u->n] = old->srv[i];
			u->create[u->n] = old->create[i];
			u->under[u->n++] = old->under[i];
		}
		path_put(&po);
	} else {
		u->m[u->n++] = po;
	}
	if (!before) {
		u->srv[u->n] = !unew;
		u->create[u->n] = create;
		u->m[u->n++] = pn;
	}
	INIT_LIST_HEAD(&u->list);
	u->where = strndup_user(uold, PATH_MAX);
	if (IS_ERR(u->where)) {
		u->where = NULL;
	} else if (u->where[0] != '/') {
		/* make it absolute, as fd2path wants */
		char *buf = kmalloc(PATH_MAX, GFP_KERNEL), *cwd = NULL, *abs;
		struct path pwd;

		if (buf) {
			get_fs_pwd(current->fs, &pwd);
			cwd = d_path(&pwd, buf, PATH_MAX);
			path_put(&pwd);
		}
		abs = (buf && !IS_ERR(cwd)) ?
			kasprintf(GFP_KERNEL, "%s/%s", strcmp(cwd, "/") ? cwd : "",
				  u->where) : NULL;
		kfree(buf);
		kfree(u->where);
		u->where = abs;
	}
	union_names(u);
	mutex_lock(&pending_lock);
	id = idr_alloc(&pending, u, 1, 0, GFP_KERNEL);
	mutex_unlock(&pending_lock);
	if (id < 0)
		union_free(u);
	return id;
out:
	path_put(&pn);
	path_put(&po);
	return err;
}

/* is what is mounted on @uold a union that mount(2) made? */
bool p9_union_mounted(const char __user *uold)
{
	struct path p;
	bool ret;

	if (user_path_at(AT_FDCWD, uold, LOOKUP_FOLLOW, &p))
		return false;
	ret = is_union_root(&p) &&
	      ((struct p9union *)p.dentry->d_sb->s_fs_info)->mounted;
	path_put(&p);
	return ret;
}

/*
 * A union of @n directories given as paths, newest first, mounted
 * nowhere (for #σ, shr.c): the members are used as they are, from any
 * name space.
 */
struct vfsmount *p9_union_kern(const struct path *m, const bool *create, int n)
{
	struct vfsmount *mnt;
	struct p9union *u, *left;
	char opts[24];
	int i, id;

	if (!jump_link)
		return ERR_PTR(-EOPNOTSUPP);
	u = kzalloc(sizeof(*u), GFP_KERNEL);
	if (!u)
		return ERR_PTR(-ENOMEM);
	for (i = 0; i < n && i < P9UNION_MAX; i++) {
		u->m[i] = m[i];
		u->create[i] = create[i];
		path_get(&u->m[i]);
	}
	u->n = i;
	mutex_lock(&pending_lock);
	id = idr_alloc(&pending, u, 1, 0, GFP_KERNEL);
	mutex_unlock(&pending_lock);
	if (id < 0) {
		union_free(u);
		return ERR_PTR(id);
	}
	snprintf(opts, sizeof(opts), "id=%d", id);
	mnt = vfs_kern_mount(&union_fs_type, 0, "p9union", opts);
	if (IS_ERR(mnt)) {
		mutex_lock(&pending_lock);
		left = idr_remove(&pending, id);	/* if not taken */
		mutex_unlock(&pending_lock);
		union_free(left);
	}
	return mnt;
}

/* nd_jump_link(), for magic links elsewhere (shr.c); takes @p's reference */
int p9_jump_link(const struct path *p)
{
	if (!jump_link) {
		path_put((struct path *)p);
		return -EOPNOTSUPP;
	}
	return jump_link(p);
}

bool p9_union_any(void)
{
	return !list_empty_careful(&unions);
}

/*
 * fd2path: a file reached through a union is named, as in Plan 9, by
 * the union's directory, not the member it really lives in (rc only
 * reads commands interactively from something called /dev/cons).
 * Rewrites @name (from d_path, in @buf) if @p lies in a member.
 */
char *p9_union_name(const struct path *p, char *name, char *buf, size_t n)
{
	struct p9union *u;
	char *mbuf, *m, *res = name;
	int i;

	mbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!mbuf)
		return name;
	spin_lock(&unions_lock);
	list_for_each_entry(u, &unions, list) {
		for (i = 0; i < u->n && u->where; i++) {
			size_t l;

			if (u->ns[i] == cur_ns()) {
				if (!path_is_under((struct path *)p, &u->m[i]))
					continue;
				m = d_path(&u->m[i], mbuf, PATH_MAX);
				if (IS_ERR(m))
					continue;
			} else {
				/* a copied namespace: by name only */
				m = u->under[i] ? u->where : u->name[i];
				if (u->srv[i] || !m || !strcmp(m, "/"))
					continue;
			}
			l = strlen(m);
			if (strncmp(name, m, l) || (name[l] && name[l] != '/' &&
						    strcmp(m, "/")))
				continue;
			if (!strcmp(m, u->where))
				goto out;	/* the directory itself */
			if (strlen(u->where) + strlen(name + l) + 1 > n)
				goto out;
			/* name may live in buf: build the result in mbuf */
			snprintf(mbuf, PATH_MAX, "%s%s", u->where,
				 strcmp(m, "/") ? name + l : name);
			strscpy(buf, mbuf, n);
			res = buf;
			goto out;
		}
	}
out:
	spin_unlock(&unions_lock);
	kfree(mbuf);
	return res;
}

/* the address of a kernel function we may call indirectly, or NULL */
static void *callable(void *addr)
{
	return abi_kprobe_callable(addr);
}

static void *kprobe_lookup(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr;

	if (register_kprobe(&kp))
		return NULL;
	addr = kp.addr;
	unregister_kprobe(&kp);
	return callable(addr);
}

static unsigned long (*lookup_name)(const char *name);

#ifdef ABI_ARCH_M68K
/*
 * m68k has no kprobes, and so no kallsyms_lookup_name: the system calls
 * we call directly come from the kernel's sys_call_table instead, and
 * tasklist_lock is a lock that takes no memory (one CPU, no lock
 * debugging), for which any rwlock does.
 */
static const struct { const char *name; int nr; } p9_m68k_sys[] = {
	{ P9_KSYS("mremap"), __NR_mremap },
	{ P9_KSYS("mount"), __NR_mount },
	{ P9_KSYS("umount"), __NR_umount2 },
	{ P9_KSYS("setpgid"), __NR_setpgid },
};
#if !defined(CONFIG_SMP) && !defined(CONFIG_DEBUG_SPINLOCK)
static DEFINE_RWLOCK(p9_up_tasklist_lock);
#endif
#endif

/*
 * A function of another module that it does not export to us (only
 * GPL-only exports may be taken with symbol_get).  The caller must
 * know that the module stays loaded while it uses the address.
 */
void *p9_ksym(const char *name)
{
#ifdef ABI_ARCH_M68K
	int i;

	for (i = 0; i < ARRAY_SIZE(p9_m68k_sys); i++)
		if (!strcmp(name, p9_m68k_sys[i].name))
			return abi_m68k_sys_fn(p9_m68k_sys[i].nr);
#endif
	return lookup_name ? callable((void *)lookup_name(name)) : NULL;
}

/* the same for data: no check that it is code */
void *p9_ksym_data(const char *name)
{
#if defined(ABI_ARCH_M68K) && !defined(CONFIG_SMP) && \
	!defined(CONFIG_DEBUG_SPINLOCK)
	if (!strcmp(name, "tasklist_lock"))
		return &p9_up_tasklist_lock;
#endif
	return lookup_name ? (void *)lookup_name(name) : NULL;
}

int p9_union_init(void)
{
	jump_link = kprobe_lookup("nd_jump_link");
	lookup_name = kprobe_lookup("kallsyms_lookup_name");
	if (!jump_link)
		pr_warn("nd_jump_link not found: bind -a/-b will replace\n");
	return register_filesystem(&union_fs_type);
}

void p9_union_exit(void)
{
	struct p9union *u;
	int id;

	unregister_filesystem(&union_fs_type);
	idr_for_each_entry(&pending, u, id)
		union_free(u);
	idr_destroy(&pending);
}

MODULE_ALIAS_FS("p9union");
