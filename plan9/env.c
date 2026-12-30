// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - /env, the environment device (#e)
 *
 *	mount -t p9env env /env
 *
 * The files of /env are the variables of the reader's environment
 * group.  rfork(RFENVG) gives a process a copy of its group,
 * rfork(RFCENVG) an empty one, and otherwise a child shares its
 * parent's, as in Plan 9.  mk, for one, depends on it: it starts several
 * recipes at a time, each with RFENVG, and writes their variables into
 * /env.
 *
 * There is a single directory.  Each dentry is made for the group of the
 * process that looks the name up (d_init) and is only found by processes
 * of that group (d_compare), as /proc/sys does for name spaces.
 *
 * Group 0 is the template: it belongs to every process that has no group
 * of its own, all Linux ones (abiemu-chroot puts $user, $home, ... there).
 * A Plan 9 program started by a Linux one gets a copy of it, so sessions
 * do not see each other's variables.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/xarray.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/tracepoint.h>
#include <linux/workqueue.h>

#include "plan9.h"

#define P9ENV_MAGIC	0x39656e76	/* "9env" */
#define P9ENV_MAXVAL	(1 << 20)

/* a variable; the group holds one reference, each inode another */
struct p9_evar {
	struct list_head	list;		/* in the group */
	refcount_t		ref;
	struct mutex		lock;		/* data, size, cap, mtime */
	char			*name;
	char			*data;
	size_t			size, cap;
	umode_t			mode;
	u64			ino;
	struct timespec64	mtime;
};

struct p9_egrp {
	u32			id;
	refcount_t		ref;
	struct mutex		lock;		/* vars */
	struct list_head	vars;		/* in order of creation */
	struct work_struct	work;
};

static struct workqueue_struct *p9_env_wq;

static struct p9_egrp p9_egrp0 = {
	.ref	= REFCOUNT_INIT(1),
	.lock	= __MUTEX_INITIALIZER(p9_egrp0.lock),
	.vars	= LIST_HEAD_INIT(p9_egrp0.vars),
};
static DEFINE_XARRAY(p9_etasks);	/* tgid -> its group */

#ifdef CONFIG_TRACEPOINTS
#define P9_ENV_EXIT_TP	1	/* sched_process_exit drops a process's */
#else
/*
 * No tracepoints (m68k): nothing tells us that a process is gone, and
 * its tgid may be reused.  Each entry remembers the struct pid it was
 * made for; one for a struct pid other than the process's is stale.
 */
static DEFINE_XARRAY(p9_etask_pids);	/* tgid -> its struct pid */
#endif

/* the group entry of a process, or NULL */
static struct p9_egrp *etask_load(struct task_struct *t)
{
	struct p9_egrp *g = xa_load(&p9_etasks, task_tgid_nr(t));

#ifndef P9_ENV_EXIT_TP
	if (g && xa_load(&p9_etask_pids, task_tgid_nr(t)) != task_tgid(t))
		return NULL;
#endif
	return g;
}

/* the entry (and its struct pid) of a process taken out */
static struct p9_egrp *etask_erase(struct task_struct *t)
{
#ifndef P9_ENV_EXIT_TP
	put_pid(xa_erase(&p9_etask_pids, task_tgid_nr(t)));
#endif
	return xa_erase(&p9_etasks, task_tgid_nr(t));
}
static atomic64_t p9_env_ino = ATOMIC64_INIT(2);
static atomic_t p9_egrp_next = ATOMIC_INIT(0);

static void evar_put(struct p9_evar *v)
{
	if (v && refcount_dec_and_test(&v->ref)) {
		kvfree(v->data);
		kfree(v->name);
		kfree(v);
	}
}

static struct p9_evar *evar_new(const char *name, umode_t mode)
{
	struct p9_evar *v = kzalloc(sizeof(*v), GFP_KERNEL);

	if (!v)
		return NULL;
	v->name = kstrdup(name, GFP_KERNEL);
	if (!v->name) {
		kfree(v);
		return NULL;
	}
	refcount_set(&v->ref, 1);
	mutex_init(&v->lock);
	v->mode = mode & 0777;
	v->ino = atomic64_inc_return(&p9_env_ino);
	ktime_get_real_ts64(&v->mtime);
	return v;
}

/* the group is gone from p9_etasks: no process can look into it */
static void egrp_free(struct p9_egrp *g)
{
	struct p9_evar *v, *n;

	list_for_each_entry_safe(v, n, &g->vars, list) {
		list_del(&v->list);
		evar_put(v);
	}
	kfree(g);
}

static void egrp_work(struct work_struct *w)
{
	egrp_free(container_of(w, struct p9_egrp, work));
}

/* may be called in atomic context */
static void egrp_put(struct p9_egrp *g)
{
	if (g && g != &p9_egrp0 && refcount_dec_and_test(&g->ref))
		queue_work(p9_env_wq, &g->work);
}

/*
 * The group of a process.  Only the process itself changes its group,
 * and it holds a reference, so for current the pointer stays good.
 */
static struct p9_egrp *egrp_of(struct task_struct *t)
{
	return etask_load(t) ?: &p9_egrp0;
}

static struct p9_egrp *egrp_new(struct p9_egrp *from)
{
	struct p9_egrp *g = kzalloc(sizeof(*g), GFP_KERNEL);
	struct p9_evar *v, *n;

	if (!g)
		return NULL;
	do {
		g->id = atomic_inc_return(&p9_egrp_next);
	} while (!g->id);
	refcount_set(&g->ref, 1);
	mutex_init(&g->lock);
	INIT_LIST_HEAD(&g->vars);
	INIT_WORK(&g->work, egrp_work);
	if (!from)
		return g;
	mutex_lock(&from->lock);
	list_for_each_entry(v, &from->vars, list) {
		n = evar_new(v->name, v->mode);
		if (!n)
			goto fail;
		list_add_tail(&n->list, &g->vars);
		mutex_lock(&v->lock);
		n->mtime = v->mtime;
		if (v->size) {
			n->data = kvmalloc(v->size, GFP_KERNEL);
			if (n->data) {
				memcpy(n->data, v->data, v->size);
				n->size = n->cap = v->size;
			}
		}
		mutex_unlock(&v->lock);
		if (v->size && !n->data)
			goto fail;
	}
	mutex_unlock(&from->lock);
	return g;
fail:
	mutex_unlock(&from->lock);
	egrp_free(g);
	return NULL;
}

/*
 * rfork.  p9_env_prepare() makes the new group for RFENVG or RFCENVG
 * while it is still possible to sleep; p9_env_fork() hands it, or a
 * reference to the parent's, to the child (from the fork hook);
 * p9_env_switch() makes it current's own.
 */
void *p9_env_prepare(bool clear)
{
	return egrp_new(clear ? NULL : egrp_of(current));
}

void p9_env_drop(void *grp)
{
	egrp_put(grp);
}

static int egrp_set(struct task_struct *t, struct p9_egrp *g, gfp_t gfp)
{
	void *old;

	if (g == &p9_egrp0) {
		old = etask_erase(t);
	} else {
#ifndef P9_ENV_EXIT_TP
		struct pid *pid = get_pid(task_tgid(t));
		void *opid = xa_store(&p9_etask_pids, task_tgid_nr(t), pid,
				      gfp);

		if (xa_is_err(opid)) {
			put_pid(pid);
			egrp_put(g);
			return xa_err(opid);
		}
		put_pid(opid);
#endif
		old = xa_store(&p9_etasks, task_tgid_nr(t), g, gfp);
	}
	if (xa_is_err(old)) {
		egrp_put(g);
		return xa_err(old);
	}
	egrp_put(old);
	return 0;
}

int p9_env_switch(void *grp)
{
	return egrp_set(current, grp, GFP_KERNEL);
}

void p9_env_fork(struct task_struct *child, void *grp)
{
	struct p9_egrp *g = grp;

	if (child->tgid == current->tgid)
		return;
	if (!g) {
		g = egrp_of(current);
		if (g != &p9_egrp0)
			refcount_inc(&g->ref);
	}
	egrp_set(child, g, GFP_ATOMIC);
}

/* exec: a program started by a Linux one gets its own copy of group 0 */
void p9_env_exec(void)
{
	struct p9_egrp *g;

	if (etask_load(current))
		return;
	g = egrp_new(&p9_egrp0);
	if (g)
		egrp_set(current, g, GFP_KERNEL);
}

#ifdef P9_ENV_EXIT_TP
/* sched_process_exit: the last thread of a process */
static void p9_env_exit_probe(void *data, struct task_struct *t)
{
	if (thread_group_leader(t))
		egrp_put(etask_erase(t));
}
#endif

/*
 * The file system
 */
static const struct inode_operations env_dir_iops, env_file_iops;
static const struct file_operations env_dir_fops, env_file_fops;

static u32 env_id(void)
{
	struct p9_egrp *g;
	u32 id = 0;

	rcu_read_lock();
	g = etask_load(current);
	if (g)
		id = g->id;
	rcu_read_unlock();
	return id;
}

static int env_d_init(struct dentry *d)
{
	d->d_fsdata = (void *)(unsigned long)env_id();
	return 0;
}

static int env_d_compare(const struct dentry *d, unsigned int len,
			 const char *str, const struct qstr *name)
{
	if (len != name->len || memcmp(str, name->name, len))
		return 1;
	return READ_ONCE(d->d_fsdata) != (void *)(unsigned long)env_id();
}

/* nothing is cached: the group has the variables */
static int env_d_delete(const struct dentry *d)
{
	return 1;
}

static const struct dentry_operations env_dops = {
	.d_init		= env_d_init,
	.d_compare	= env_d_compare,
	.d_delete	= env_d_delete,
};

static struct inode *env_inode(struct super_block *sb, struct p9_evar *v)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = v ? v->ino : 1;
	inode->i_mode = v ? S_IFREG | v->mode : S_IFDIR | 01777;
	inode_init_owner(&nop_mnt_idmap, inode, NULL, inode->i_mode);
	simple_inode_init_ts(inode);
	if (v) {
		refcount_inc(&v->ref);
		inode->i_private = v;
		inode->i_op = &env_file_iops;
		inode->i_fop = &env_file_fops;
		mutex_lock(&v->lock);
		i_size_write(inode, v->size);
		inode_set_mtime_to_ts(inode, v->mtime);
		mutex_unlock(&v->lock);
	}
	return inode;
}

static struct p9_evar *egrp_find(struct p9_egrp *g, const struct qstr *name)
{
	struct p9_evar *v;

	list_for_each_entry(v, &g->vars, list)
		if (!strncmp(v->name, name->name, name->len) &&
		    !v->name[name->len])
			return v;
	return NULL;
}

static struct dentry *env_lookup(struct inode *dir, struct dentry *dentry,
				 unsigned int flags)
{
	struct p9_egrp *g = egrp_of(current);
	struct inode *inode = NULL;
	struct p9_evar *v;

	if (dentry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	mutex_lock(&g->lock);
	v = egrp_find(g, &dentry->d_name);
	if (v) {
		inode = env_inode(dir->i_sb, v);
		if (!inode) {
			mutex_unlock(&g->lock);
			return ERR_PTR(-ENOMEM);
		}
	}
	mutex_unlock(&g->lock);
	d_add(dentry, inode);
	return NULL;
}

static int env_create(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode, bool excl)
{
	struct p9_egrp *g = egrp_of(current);
	struct p9_evar *v = evar_new(dentry->d_name.name, mode);
	struct inode *inode;

	if (!v)
		return -ENOMEM;
	inode = env_inode(dir->i_sb, v);
	if (!inode) {
		evar_put(v);
		return -ENOMEM;
	}
	mutex_lock(&g->lock);
	if (egrp_find(g, &dentry->d_name)) {
		mutex_unlock(&g->lock);
		iput(inode);
		evar_put(v);
		return -EEXIST;
	}
	list_add_tail(&v->list, &g->vars);
	mutex_unlock(&g->lock);
	d_instantiate(dentry, inode);
	inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
	return 0;
}

static int env_unlink(struct inode *dir, struct dentry *dentry)
{
	struct p9_egrp *g = egrp_of(current);
	struct p9_evar *v = d_inode(dentry)->i_private, *w;
	bool found = false;

	mutex_lock(&g->lock);
	list_for_each_entry(w, &g->vars, list)
		if (w == v) {
			list_del_init(&v->list);
			found = true;
			break;
		}
	mutex_unlock(&g->lock);
	if (!found)
		return -ENOENT;
	drop_nlink(d_inode(dentry));
	evar_put(v);
	return 0;
}

/* several inodes may stand for one variable: the size is the variable's */
static int env_getattr(struct mnt_idmap *idmap, const struct path *path,
		       struct kstat *st, u32 mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct p9_evar *v = inode->i_private;

	generic_fillattr(idmap, mask, inode, st);
	mutex_lock(&v->lock);
	st->size = v->size;
	st->mtime = v->mtime;
	mutex_unlock(&v->lock);
	return 0;
}

/* with v->lock held */
static int evar_resize(struct p9_evar *v, size_t size)
{
	char *p;

	if (size > P9ENV_MAXVAL)
		return -ENOSPC;
	if (size > v->cap) {
		size_t cap = max_t(size_t, roundup_pow_of_two(size), 32);

		p = kvmalloc(cap, GFP_KERNEL);
		if (!p)
			return -ENOMEM;
		if (v->size)
			memcpy(p, v->data, v->size);
		kvfree(v->data);
		v->data = p;
		v->cap = cap;
	}
	if (size > v->size)
		memset(v->data + v->size, 0, size - v->size);
	v->size = size;
	ktime_get_real_ts64(&v->mtime);
	return 0;
}

static int env_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		       struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct p9_evar *v = inode->i_private;
	int err = setattr_prepare(idmap, dentry, attr);

	if (err)
		return err;
	if (attr->ia_valid & ATTR_SIZE) {
		mutex_lock(&v->lock);
		err = evar_resize(v, attr->ia_size);
		if (!err)
			i_size_write(inode, v->size);
		mutex_unlock(&v->lock);
		if (err)
			return err;
	}
	setattr_copy(idmap, inode, attr);
	v->mode = inode->i_mode & 0777;
	return 0;
}

static ssize_t env_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct p9_evar *v = file_inode(iocb->ki_filp)->i_private;
	loff_t pos = iocb->ki_pos;
	ssize_t n = 0;

	mutex_lock(&v->lock);
	if (pos >= 0 && pos < v->size) {
		size_t want = min_t(size_t, v->size - pos, iov_iter_count(to));

		n = copy_to_iter(v->data + pos, want, to);
		if (!n && want)
			n = -EFAULT;
	}
	mutex_unlock(&v->lock);
	if (n > 0)
		iocb->ki_pos += n;
	return n;
}

static ssize_t env_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct p9_evar *v = inode->i_private;
	size_t want = iov_iter_count(from);
	ssize_t n = 0;
	loff_t pos;

	if (!want)
		return 0;
	mutex_lock(&v->lock);
	pos = iocb->ki_flags & IOCB_APPEND ? v->size : iocb->ki_pos;
	if (pos < 0 || pos > P9ENV_MAXVAL || want > P9ENV_MAXVAL - pos)
		n = -ENOSPC;
	else if (pos + want > v->size)
		n = evar_resize(v, pos + want);
	if (!n) {
		n = copy_from_iter(v->data + pos, want, from);
		if (!n)
			n = -EFAULT;
		ktime_get_real_ts64(&v->mtime);
		i_size_write(inode, v->size);
	}
	mutex_unlock(&v->lock);
	if (n > 0)
		iocb->ki_pos = pos + n;
	return n;
}

static loff_t env_llseek(struct file *f, loff_t off, int whence)
{
	struct p9_evar *v = file_inode(f)->i_private;

	return generic_file_llseek_size(f, off, whence, P9ENV_MAXVAL,
					READ_ONCE(v->size));
}

static int env_readdir(struct file *f, struct dir_context *ctx)
{
	struct p9_egrp *g = egrp_of(current);
	struct p9_evar *v;
	loff_t i = 2;

	if (!dir_emit_dots(f, ctx))
		return 0;
	mutex_lock(&g->lock);
	list_for_each_entry(v, &g->vars, list) {
		if (i++ < ctx->pos)
			continue;
		if (!dir_emit(ctx, v->name, strlen(v->name), v->ino, DT_REG))
			break;
		ctx->pos = i;
	}
	mutex_unlock(&g->lock);
	return 0;
}

static const struct inode_operations env_file_iops = {
	.getattr	= env_getattr,
	.setattr	= env_setattr,
};

static const struct file_operations env_file_fops = {
	.owner		= THIS_MODULE,
	.read_iter	= env_read_iter,
	.write_iter	= env_write_iter,
	.llseek		= env_llseek,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
};

static const struct inode_operations env_dir_iops = {
	.lookup	= env_lookup,
	.create	= env_create,
	.unlink	= env_unlink,
};

static const struct file_operations env_dir_fops = {
	.owner		= THIS_MODULE,
	.read		= generic_read_dir,
	.iterate_shared	= env_readdir,
	.llseek		= default_llseek,
};

static void env_evict(struct inode *inode)
{
	clear_inode(inode);
	evar_put(inode->i_private);
}

static const struct super_operations env_sops = {
	.statfs		= simple_statfs,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	.drop_inode	= inode_just_drop,
#else
	.drop_inode	= generic_delete_inode,
#endif
	.evict_inode	= env_evict,
};

static int env_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_maxbytes = P9ENV_MAXVAL;
	sb->s_magic = P9ENV_MAGIC;
	sb->s_op = &env_sops;
	sb->s_time_gran = 1;
	/* before the root is made: d_compare is taken from the parent */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
	set_default_d_op(sb, &env_dops);
#else
	sb->s_d_op = &env_dops;
#endif
	root = env_inode(sb, NULL);
	if (!root)
		return -ENOMEM;
	root->i_op = &env_dir_iops;
	root->i_fop = &env_dir_fops;
	set_nlink(root, 2);
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;
	return 0;
}

static int env_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, env_fill_super);
}

static const struct fs_context_operations env_context_ops = {
	.get_tree = env_get_tree,
};

static int env_init_fs_context(struct fs_context *fc)
{
	fc->ops = &env_context_ops;
	return 0;
}

static struct file_system_type env_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9env",
	.init_fs_context	= env_init_fs_context,
	.kill_sb		= kill_anon_super,
};

#ifdef P9_ENV_EXIT_TP
static struct tracepoint *p9_env_tp;

static void p9_env_find_tp(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "sched_process_exit"))
		p9_env_tp = tp;
}
#endif

int p9_env_init(void)
{
	int err;

#ifdef P9_ENV_EXIT_TP
	for_each_kernel_tracepoint(p9_env_find_tp, NULL);
	if (!p9_env_tp)
		return -ENOENT;
#endif
	p9_env_wq = alloc_workqueue("p9env", WQ_UNBOUND, 0);
	if (!p9_env_wq)
		return -ENOMEM;
#ifdef P9_ENV_EXIT_TP
	err = tracepoint_probe_register(p9_env_tp, p9_env_exit_probe, NULL);
	if (err)
		goto err_wq;
#endif
	err = register_filesystem(&env_fs_type);
	if (!err)
		return 0;
#ifdef P9_ENV_EXIT_TP
	tracepoint_probe_unregister(p9_env_tp, p9_env_exit_probe, NULL);
	tracepoint_synchronize_unregister();
err_wq:
#endif
	destroy_workqueue(p9_env_wq);
	return err;
}

void p9_env_exit(void)
{
	struct p9_evar *v, *n;
	struct p9_egrp *g;
	unsigned long i;

	unregister_filesystem(&env_fs_type);
#ifdef P9_ENV_EXIT_TP
	tracepoint_probe_unregister(p9_env_tp, p9_env_exit_probe, NULL);
	tracepoint_synchronize_unregister();
#else
	{
		struct pid *pid;

		xa_for_each(&p9_etask_pids, i, pid)
			put_pid(xa_erase(&p9_etask_pids, i));
		xa_destroy(&p9_etask_pids);
	}
#endif
	xa_for_each(&p9_etasks, i, g)
		egrp_put(xa_erase(&p9_etasks, i));
	xa_destroy(&p9_etasks);
	destroy_workqueue(p9_env_wq);	/* frees the last groups */
	list_for_each_entry_safe(v, n, &p9_egrp0.vars, list) {
		list_del(&v->list);
		evar_put(v);
	}
	rcu_barrier();
}

MODULE_ALIAS_FS("p9env");
