// SPDX-License-Identifier: GPL-2.0
/*
 * abi_illumos - doors
 *
 * A door is a file descriptor naming a procedure in a server process.
 * door_call() hands the arguments to a server thread parked in
 * door_return(), which returns to user space on a fresh frame (the
 * arguments copied to the top of its stack, %rsp at struct
 * door_results, as illumos' door_layout() builds it); the server's next
 * door_return() hands the results back and parks again.
 *
 * Doors are files of a small filesystem (ildoorfs) so that stat() can
 * tell them (S_IFDOOR) and fattach() can put one on a path: libc's
 * fattach() is mount(namefs) with the descriptor, done here as a mount
 * of ildoorfs whose root is that door; fdetach() is umount2().
 *
 * Server threads wait in the pool of their process (or of a
 * DOOR_PRIVATE door they bound to with door_bind()).  Descriptors are
 * passed as on illumos: the file itself goes along, DOOR_RELEASE
 * closes the sender's.  Not done: door_ucred() privilege sets.
 *
 * Unreferenced notifications (DOOR_UNREF, DOOR_UNREF_MULTI): when closing
 * a descriptor leaves one reference to the door, its server procedure is
 * called with DOOR_UNREF_DATA, by a thread of libc's that waits in
 * door_unref().  References are the counts of the door's open files and
 * the paths it is attached to.  A close is seen by the files' ->flush,
 * before the count drops, so task work looks at the count afterwards.
 */
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/mount.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/xarray.h>
#include <linux/cred.h>
#include <linux/pid_namespace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/wait.h>
#include <linux/task_work.h>
#include "illumos.h"

#define DOOR_CREATE	0
#define DOOR_REVOKE	1
#define DOOR_INFO	2
#define DOOR_CALL	3
#define DOOR_BIND	6
#define DOOR_UNBIND	7
#define DOOR_UNREFSYS	8
#define DOOR_UCRED	9
#define DOOR_RETURN	10
#define DOOR_GETPARAM	11
#define DOOR_SETPARAM	12

#define DOOR_UNREF		0x01
#define DOOR_PRIVATE		0x02
#define DOOR_LOCAL		0x04
#define DOOR_REVOKED		0x08
#define DOOR_UNREF_MULTI	0x10
#define DOOR_IS_UNREF		0x20
#define DOOR_REFUSE_DESC	0x40
#define DOOR_NO_CANCEL		0x80
#define DOOR_NO_DEPLETION_CB	0x100
#define DOOR_PRIVCREATE		0x200
#define DOOR_KERNEL_ONLY	0x800
#define DOOR_CREATE_MASK	(DOOR_UNREF | DOOR_PRIVATE | DOOR_UNREF_MULTI | \
				 DOOR_REFUSE_DESC | DOOR_NO_CANCEL | \
				 DOOR_NO_DEPLETION_CB | DOOR_PRIVCREATE | \
				 DOOR_KERNEL_ONLY)
#define DOOR_ATTR_MASK		(DOOR_CREATE_MASK | DOOR_LOCAL | \
				 DOOR_REVOKED | DOOR_IS_UNREF)
#define DOOR_DESCRIPTOR		0x10000
#define DOOR_RELEASE		0x40000

#define DOOR_QUERY		(-2)
#define DOOR_UNREF_DATA		1	/* data_ptr of a notification */

#define DOOR_PARAM_DESC_MAX	1
#define DOOR_PARAM_DATA_MAX	2
#define DOOR_PARAM_DATA_MIN	3

#define DOOR_MAX_DATA		(16 << 20)	/* our limit on one transfer */
#define DOOR_MAX_DESC		1024

/*
 * The illumos structures.  door_desc_t and door_info_t are pack(4) on
 * amd64 only (to match i386); elsewhere their 64-bit members are
 * aligned, and either way they are the same in both models.
 */
#ifdef CONFIG_X86_64
struct il_door_desc {
	u32	d_attributes;
	s32	d_descriptor;
	u32	d_id[2];		/* u64, 4 byte aligned */
	s32	d_resv[2];
} __packed;
#define IL_DOOR_DESC_SIZE	24
#define IL_DOOR_INFO_SIZE	48
#else
struct il_door_desc {
	u32	d_attributes, pad0;
	s32	d_descriptor, pad1;	/* the union is 8 byte aligned */
	u32	d_id[2];		/* u64, in memory order */
	s32	d_resv[2];
};
#define IL_DOOR_DESC_SIZE	32
#define IL_DOOR_INFO_SIZE	56
#endif

struct il_door_info {
	s32	di_target;
	u64	di_proc;
	u64	di_data;
	u32	di_attributes;
	u64	di_uniquifier;
	s32	di_resv[4];
} IL_PACK32;

struct il_door_arg {
	u64	data_ptr;
	u64	data_size;
	u64	desc_ptr;
	u32	desc_num;
	u32	pad;
	u64	rbuf;
	u64	rsize;
};

struct il_door_results {
	u64	cookie;
	u64	data_ptr;
	u64	data_size;
	u64	desc_ptr;
	u64	desc_num;
	u64	pc;
	s32	nservers;
	s32	pad;
	u64	door_info;
};

struct il_door_return_desc {
	u64	desc_ptr;
	u32	desc_num;
	u32	pad;
};

/*
 * The 32-bit forms (door_desc_t and door_info_t are the same in both):
 * door_arg_t and door_return_desc_t with 32-bit pointers and sizes, and
 * struct door_results32, whose first five words are the server
 * procedure's arguments (libc's i386 __door_return calls it there).
 */
struct il_door_arg32 {
	u32	data_ptr, data_size, desc_ptr, desc_num, rbuf, rsize;
};

struct il_door_results32 {
	u32	cookie, data_ptr, data_size, desc_ptr, desc_num, pc;
	s32	nservers;
	u32	door_info;
};

struct il_door_return_desc32 {
	u32	desc_ptr, desc_num;
};

static_assert(sizeof(struct il_door_results32) == 32);
static_assert(sizeof(struct il_door_desc) == IL_DOOR_DESC_SIZE);
static_assert(sizeof(struct il_door_info) == IL_DOOR_INFO_SIZE);
static_assert(sizeof(struct il_door_results) == 64);

/* where server threads wait: a process, or a DOOR_PRIVATE door */
struct il_dpool {
	struct kref		ref;
	pid_t			key;	/* process pools: global tgid, else 0 */
	struct list_head	calls;
	int			waiting;
	wait_queue_head_t	wq;
	/* process pools: the process's DOOR_UNREF doors (no references) */
	struct list_head	udoors;
	wait_queue_head_t	uwq;	/* door_unref() */
	struct task_struct	*uthread;	/* (only compared) */
};

struct il_door {
	struct kref		ref;
	u64			id;
	struct pid		*owner;		/* server process */
	struct il_dpool		*pool;		/* its pool, or the private one */
	unsigned long		pc, cookie;
	u32			attr;
	bool			revoked;
	size_t			desc_max, data_min, data_max;
	/* unreferenced notifications; under door_lock */
	struct list_head	files;		/* il_dfile */
	int			nmounts;	/* paths it is attached to */
	int			active;		/* calls being made */
	struct il_dpool		*upool;		/* the server's process pool */
	struct list_head	unode;		/* in upool->udoors */
	bool			dropping;	/* a close: look at the count */
	bool			unref;		/* to be notified */
};

/* an open file of a door: its private_data */
struct il_dfile {
	struct list_head	node;
	struct file		*file;
	struct il_door		*door;
	bool			flushed;	/* its last close was seen */
};

enum { CALL_QUEUED, CALL_TAKEN, CALL_DONE };

struct il_dcall {
	struct kref		ref;
	struct list_head	node;
	struct il_door		*door;
	int			state;
	struct task_struct	*server;	/* the thread serving it */
	wait_queue_head_t	wq;
	/* arguments */
	void			*data;
	size_t			size;
	bool			unref;		/* a notification, no data */
	struct file		**files;
	unsigned int		nfiles;
	struct pid		*client;
	const struct cred	*cred;
	/* results */
	long			err;
	void			*rdata;
	size_t			rsize;
	struct file		**rfiles;
	unsigned int		nrfiles;
};

/* a server thread: the call it serves, the private door it is bound to */
struct il_dthread {
	struct task_struct	*task;
	struct il_dcall		*call;
	struct il_door		*bound;
};

static DEFINE_SPINLOCK(door_lock);	/* pools, calls, revoked */
static DEFINE_MUTEX(door_xa_lock);
static DEFINE_XARRAY(door_pools);	/* global tgid -> process pool */
static DEFINE_XARRAY(door_threads);	/* global tid -> il_dthread */
static atomic64_t door_ids;
static struct vfsmount *door_mnt;
static const struct file_operations door_fops;

/*
 * Objects
 */

static struct il_dpool *pool_new(pid_t key)
{
	struct il_dpool *p = kzalloc(sizeof(*p), GFP_KERNEL);

	if (!p)
		return NULL;
	kref_init(&p->ref);
	p->key = key;
	INIT_LIST_HEAD(&p->calls);
	init_waitqueue_head(&p->wq);
	INIT_LIST_HEAD(&p->udoors);
	init_waitqueue_head(&p->uwq);
	return p;
}

static void pool_release(struct kref *k)
{
	struct il_dpool *p = container_of(k, struct il_dpool, ref);

	if (p->key)
		xa_cmpxchg(&door_pools, p->key, p, NULL, GFP_KERNEL);
	kfree(p);
}

static void pool_put(struct il_dpool *p)
{
	if (!p)
		return;
	mutex_lock(&door_xa_lock);
	kref_put(&p->ref, pool_release);
	mutex_unlock(&door_xa_lock);
}

/* the pool of the current process, made if need be */
static struct il_dpool *pool_mine(void)
{
	pid_t key = task_tgid_nr(current);
	struct il_dpool *p;

	mutex_lock(&door_xa_lock);
	p = xa_load(&door_pools, key);
	if (p) {
		kref_get(&p->ref);
	} else {
		p = pool_new(key);
		if (p && xa_err(xa_store(&door_pools, key, p, GFP_KERNEL))) {
			kfree(p);
			p = NULL;
		}
	}
	mutex_unlock(&door_xa_lock);
	return p;
}

static void door_release(struct kref *k)
{
	struct il_door *d = container_of(k, struct il_door, ref);

	spin_lock(&door_lock);
	list_del(&d->unode);
	spin_unlock(&door_lock);
	pool_put(d->pool);
	pool_put(d->upool);
	put_pid(d->owner);
	kfree(d);
}

static void door_put(struct il_door *d)
{
	if (d)
		kref_put(&d->ref, door_release);
}

static struct il_door *file_door(struct file *f)
{
	return ((struct il_dfile *)f->private_data)->door;
}

/*
 * Unreferenced doors
 */

/* the references to @d: descriptors, files in flight, paths (door_lock) */
static unsigned long door_refs(struct il_door *d)
{
	unsigned long n = d->nmounts;
	struct il_dfile *df;

	list_for_each_entry(df, &d->files, node)
		n += file_count(df->file);
	return n;
}

/* a reference is about to go: if it is the last but one, notify (door_lock) */
static void unref_drop(struct il_door *d)
{
	if ((d->attr & (DOOR_UNREF | DOOR_UNREF_MULTI)) && door_refs(d) > 1)
		d->dropping = true;
}

/* references have gone, or a call has ended (door_lock) */
static void unref_check(struct il_door *d)
{
	if (!d->dropping || d->active || door_refs(d) != 1)
		return;
	d->dropping = false;
	d->attr &= ~DOOR_UNREF;		/* once; DOOR_UNREF_MULTI stays */
	d->unref = true;
	wake_up(&d->upool->uwq);
}

struct unref_work {
	struct callback_head	cb;
	struct il_door		*door;
};

static void unref_work_fn(struct callback_head *cb)
{
	struct unref_work *w = container_of(cb, struct unref_work, cb);

	spin_lock(&door_lock);
	unref_check(w->door);
	spin_unlock(&door_lock);
	door_put(w->door);
	kfree(w);
}

/* closing a descriptor, also by exec or exit: the reference goes next */
static int door_flush(struct file *file, fl_owner_t id)
{
	struct il_door *d = file_door(file);
	struct unref_work *w;
	bool drop;

	if (!(READ_ONCE(d->attr) & (DOOR_UNREF | DOOR_UNREF_MULTI)))
		return 0;
	spin_lock(&door_lock);
	if (file_count(file) == 1)
		((struct il_dfile *)file->private_data)->flushed = true;
	unref_drop(d);
	drop = d->dropping;
	spin_unlock(&door_lock);
	if (!drop)
		return 0;
	w = kmalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return 0;
	init_task_work(&w->cb, unref_work_fn);
	kref_get(&d->ref);
	w->door = d;
	if (il_task_work_add(current, &w->cb, TWA_RESUME)) {
		door_put(d);
		kfree(w);
	}
	return 0;
}

static void files_put(struct file **f, unsigned int n)
{
	unsigned int i;

	if (!f)
		return;
	for (i = 0; i < n; i++)
		if (f[i])
			fput(f[i]);
	kfree(f);
}

/* ... passed along, but not received: for a door, a reference less */
static void files_drop(struct file **f, unsigned int n)
{
	unsigned int i;

	for (i = 0; f && i < n; i++) {
		struct il_door *d;

		if (!f[i] || f[i]->f_op != &door_fops)
			continue;
		d = file_door(f[i]);
		kref_get(&d->ref);
		spin_lock(&door_lock);
		unref_drop(d);
		spin_unlock(&door_lock);
		fput(f[i]);
		f[i] = NULL;
		spin_lock(&door_lock);
		unref_check(d);
		spin_unlock(&door_lock);
		door_put(d);
	}
	files_put(f, n);
}

static void call_release(struct kref *k)
{
	struct il_dcall *c = container_of(k, struct il_dcall, ref);

	door_put(c->door);
	kvfree(c->data);
	kvfree(c->rdata);
	files_drop(c->files, c->nfiles);
	files_drop(c->rfiles, c->nrfiles);
	if (c->server)
		put_task_struct(c->server);
	put_pid(c->client);
	if (c->cred)
		put_cred(c->cred);
	kfree(c);
}

static void call_put(struct il_dcall *c)
{
	kref_put(&c->ref, call_release);
}

/* the door of a descriptor, with a reference */
static struct il_door *door_get(int fd)
{
	struct file *f = fget(fd);
	struct il_door *d = NULL;

	if (!f)
		return NULL;
	if (f->f_op == &door_fops) {
		d = file_door(f);
		kref_get(&d->ref);
	}
	fput(f);
	if (d && READ_ONCE(d->dropping)) {
		/* another thread's close may have counted our reference */
		spin_lock(&door_lock);
		unref_check(d);
		spin_unlock(&door_lock);
	}
	return d;
}

static bool door_mine(struct il_door *d)
{
	return d->owner == task_tgid(current);
}

static struct il_dthread *thread_mine(bool make)
{
	unsigned long key = task_pid_nr(current);
	struct il_dthread *t, *stale = NULL;

	mutex_lock(&door_xa_lock);
	t = xa_load(&door_threads, key);
	if (t && t->task != current) {
		/* a dead thread's, whose id came back */
		xa_erase(&door_threads, key);
		stale = t;
		t = NULL;
	}
	if (!t && make) {
		t = kzalloc(sizeof(*t), GFP_KERNEL);
		if (t) {
			t->task = current;
			if (xa_err(xa_store(&door_threads, key, t, GFP_KERNEL))) {
				kfree(t);
				t = NULL;
			}
		}
	}
	mutex_unlock(&door_xa_lock);
	if (stale) {
		if (stale->call)
			call_put(stale->call);
		door_put(stale->bound);
		kfree(stale);
	}
	return t;
}

/*
 * The filesystem
 */

struct door_fs_ctx {
	int	fd;
};

static void door_evict(struct inode *inode)
{
	struct il_door *d = inode->i_private;

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (d && inode->i_generation) {		/* an attached path's root */
		spin_lock(&door_lock);
		unref_drop(d);
		d->nmounts--;
		unref_check(d);
		spin_unlock(&door_lock);
	}
	door_put(d);
}

static const struct super_operations door_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= door_evict,
	.drop_inode	= generic_delete_inode,
};

static struct inode *door_inode(struct super_block *sb, struct il_door *d)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = S_IFREG | 0644;
	inode->i_uid = current_fsuid();
	inode->i_gid = current_fsgid();
	simple_inode_init_ts(inode);
	inode->i_fop = &door_fops;
	kref_get(&d->ref);
	inode->i_private = d;
	return inode;
}

static int door_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_magic = 0x646f6f72;	/* "door" */
	sb->s_op = &door_sops;
	sb->s_time_gran = 1;
	root = new_inode(sb);
	if (!root)
		return -ENOMEM;
	root->i_ino = 1;
	root->i_mode = S_IFDIR | 0555;
	simple_inode_init_ts(root);
	root->i_op = &simple_dir_inode_operations;
	root->i_fop = &simple_dir_operations;
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

/*
 * One superblock: the kernel's own mount holds the descriptors' files,
 * and a mount with fd=N (fattach) has a root of its own for that door.
 */
static int door_get_tree(struct fs_context *fc)
{
	struct door_fs_ctx *ctx = fc->fs_private;
	struct inode *inode;
	struct dentry *root;
	struct il_door *d;
	int err;

	if (ctx->fd < 0 && !(fc->sb_flags & SB_KERNMOUNT))
		return -EINVAL;
	d = ctx->fd >= 0 ? door_get(ctx->fd) : NULL;
	if (ctx->fd >= 0 && !d)
		return -EINVAL;
	err = get_tree_single(fc, door_fill_super);
	if (err || !d)
		goto out;
	inode = door_inode(fc->root->d_sb, d);
	root = inode ? d_make_root(inode) : NULL;
	if (!root) {
		err = -ENOMEM;
		goto out;
	}
	inode->i_generation = 1;	/* counted, see door_evict() */
	spin_lock(&door_lock);
	d->nmounts++;
	spin_unlock(&door_lock);
	dput(fc->root);
	fc->root = root;
out:
	door_put(d);
	return err;
}

enum { Opt_fd };

static const struct fs_parameter_spec door_params[] = {
	fsparam_s32("fd", Opt_fd),
	{}
};

static int door_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct door_fs_ctx *ctx = fc->fs_private;
	struct fs_parse_result result;
	int opt = fs_parse(fc, door_params, param, &result);

	if (opt < 0)
		return opt;
	if (opt == Opt_fd)
		ctx->fd = result.int_32;
	return 0;
}

static void door_free_fc(struct fs_context *fc)
{
	kfree(fc->fs_private);
}

static const struct fs_context_operations door_fc_ops = {
	.parse_param	= door_parse_param,
	.get_tree	= door_get_tree,
	.free		= door_free_fc,
};

static int door_init_fs_context(struct fs_context *fc)
{
	struct door_fs_ctx *ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);

	if (!ctx)
		return -ENOMEM;
	ctx->fd = -1;
	fc->fs_private = ctx;
	fc->ops = &door_fc_ops;
	return 0;
}

static struct file_system_type door_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "ildoorfs",
	.init_fs_context	= door_init_fs_context,
	.parameters		= door_params,
	.kill_sb		= kill_anon_super,
};

static int door_file_init(struct file *file, struct il_door *d)
{
	struct il_dfile *df = kmalloc(sizeof(*df), GFP_KERNEL);

	if (!df)
		return -ENOMEM;
	kref_get(&d->ref);
	df->door = d;
	df->file = file;
	file->private_data = df;
	spin_lock(&door_lock);
	list_add(&df->node, &d->files);
	spin_unlock(&door_lock);
	return 0;
}

/* opening an fattach()ed path */
static int door_open(struct inode *inode, struct file *file)
{
	struct il_door *d = inode->i_private;

	return d ? door_file_init(file, d) : -ENXIO;
}

static int door_file_release(struct inode *inode, struct file *file)
{
	struct il_dfile *df = file->private_data;

	if (!df)
		return 0;
	spin_lock(&door_lock);
	list_del(&df->node);
	/* one that went without a close, as in a Unix socket's queue */
	if (!df->flushed && (df->door->attr & (DOOR_UNREF | DOOR_UNREF_MULTI)) &&
	    door_refs(df->door) == 1)
		df->door->dropping = true;
	unref_check(df->door);
	spin_unlock(&door_lock);
	door_put(df->door);
	kfree(df);
	return 0;
}

static const struct file_operations door_fops = {
	.owner		= THIS_MODULE,
	.open		= door_open,
	.flush		= door_flush,
	.release	= door_file_release,
	.llseek		= noop_llseek,
};

bool illumos_is_door_dev(dev_t dev)
{
	return door_mnt && dev == door_mnt->mnt_sb->s_dev;
}

/* a new descriptor for door @d */
static int door_fd(struct il_door *d)
{
	struct inode *inode = door_inode(door_mnt->mnt_sb, d);
	struct file *f;
	int fd;

	if (!inode)
		return -ENOMEM;
	__module_get(THIS_MODULE);	/* the last fput() puts it */
	f = alloc_file_pseudo(inode, door_mnt, "[door]", O_RDWR, &door_fops);
	if (IS_ERR(f)) {
		module_put(THIS_MODULE);
		iput(inode);
		return PTR_ERR(f);
	}
	fd = door_file_init(f, d);
	if (fd) {
		f->private_data = NULL;
		fput(f);
		return fd;
	}
	fd = get_unused_fd_flags(0);
	if (fd < 0) {
		fput(f);
		return fd;
	}
	fd_install(fd, f);
	return fd;
}

/*
 * Descriptors passed along
 */

/* take the files of @n door_desc_t at @u; DOOR_RELEASE closes ours */
static long desc_take(u64 u, unsigned int n, struct file ***out)
{
	struct il_door_desc *dd;
	struct file **f;
	unsigned int i;
	long err = 0;

	*out = NULL;
	if (!n)
		return 0;
	if (n > DOOR_MAX_DESC)
		return -ENFILE;
	dd = memdup_array_user(u64_to_user_ptr(u), n, sizeof(*dd));
	if (IS_ERR(dd))
		return PTR_ERR(dd);
	f = kcalloc(n, sizeof(*f), GFP_KERNEL);
	if (!f) {
		kfree(dd);
		return -ENOMEM;
	}
	for (i = 0; i < n; i++) {
		if (!(dd[i].d_attributes & DOOR_DESCRIPTOR) ||
		    !(f[i] = fget(dd[i].d_descriptor))) {
			err = -EBADF;
			break;
		}
	}
	if (err) {
		files_put(f, n);
	} else {
		for (i = 0; i < n; i++)
			if (dd[i].d_attributes & DOOR_RELEASE)
				close_fd(dd[i].d_descriptor);
		*out = f;
	}
	kfree(dd);
	return err;
}

/* install @n files (the references go) and describe them in @dd */
static long desc_give(struct file **f, unsigned int n, struct il_door_desc *dd)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		int fd = get_unused_fd_flags(0);

		if (fd < 0) {
			while (i--)
				close_fd(dd[i].d_descriptor);
			return -EMFILE;
		}
		memset(&dd[i], 0, sizeof(dd[i]));
		dd[i].d_attributes = DOOR_DESCRIPTOR;
		dd[i].d_descriptor = fd;
		if (f[i]->f_op == &door_fops) {
			struct il_door *d = file_door(f[i]);

			dd[i].d_attributes |= d->attr & DOOR_ATTR_MASK;
			if (door_mine(d))
				dd[i].d_attributes |= DOOR_LOCAL;
			if (d->revoked)
				dd[i].d_attributes |= DOOR_REVOKED;
			put_unaligned(d->id, (u64 *)dd[i].d_id);
		}
		fd_install(fd, f[i]);
		f[i] = NULL;
	}
	return 0;
}

/*
 * The calls
 */

static long door_create(struct abi_ctx *ctx)
{
	u32 attr = ctx->args[2];
	struct il_door *d;
	long fd;

	if ((attr & ~DOOR_CREATE_MASK) ||
	    (attr & (DOOR_UNREF | DOOR_UNREF_MULTI)) ==
	    (DOOR_UNREF | DOOR_UNREF_MULTI))
		return -EINVAL;
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return -ENOMEM;
	kref_init(&d->ref);
	d->id = atomic64_inc_return(&door_ids);
	d->owner = get_pid(task_tgid(current));
	d->pc = ctx->args[0];
	d->cookie = ctx->args[1];
	d->attr = attr;
	d->desc_max = attr & DOOR_REFUSE_DESC ? 0 : INT_MAX;
	d->data_max = SIZE_MAX;
	INIT_LIST_HEAD(&d->files);
	INIT_LIST_HEAD(&d->unode);
	d->pool = attr & DOOR_PRIVATE ? pool_new(0) : pool_mine();
	if (d->pool && (attr & (DOOR_UNREF | DOOR_UNREF_MULTI)))
		d->upool = pool_mine();
	if (!d->pool ||
	    (attr & (DOOR_UNREF | DOOR_UNREF_MULTI) && !d->upool)) {
		door_put(d);
		return -ENOMEM;
	}
	if (d->upool) {
		spin_lock(&door_lock);
		list_add_tail(&d->unode, &d->upool->udoors);
		spin_unlock(&door_lock);
	}
	fd = door_fd(d);
	door_put(d);
	return fd;
}

static void info_fill(struct il_door *d, struct il_door_info *di)
{
	struct task_struct *t;

	memset(di, 0, sizeof(*di));
	rcu_read_lock();
	t = pid_task(d->owner, PIDTYPE_TGID);
	di->di_target = t ? task_tgid_vnr(t) : -1;
	rcu_read_unlock();
	di->di_proc = d->pc;
	di->di_data = d->cookie;
	di->di_attributes = d->attr & DOOR_ATTR_MASK;
	if (door_mine(d))
		di->di_attributes |= DOOR_LOCAL;
	if (d->revoked)
		di->di_attributes |= DOOR_REVOKED;
	spin_lock(&door_lock);
	if (door_refs(d) <= 1)
		di->di_attributes |= DOOR_IS_UNREF;
	spin_unlock(&door_lock);
	di->di_uniquifier = d->id;
}

static long door_info(struct abi_ctx *ctx)
{
	struct il_door_info di;
	struct il_door *d;

	if ((int)ctx->args[0] == DOOR_QUERY) {
		struct il_dthread *t = thread_mine(false);

		mutex_lock(&door_xa_lock);
		d = t && t->call ? t->call->door : NULL;
		if (d)
			kref_get(&d->ref);
		mutex_unlock(&door_xa_lock);
	} else {
		d = door_get(ctx->args[0]);
	}
	if (!d)
		return -EBADF;
	info_fill(d, &di);
	door_put(d);
	return copy_to_user((void __user *)ctx->args[1], &di, sizeof(di)) ?
	       -EFAULT : 0;
}

/* finish @c with @err (under door_lock) */
static void call_fail(struct il_dcall *c, long err)
{
	c->err = err;
	c->state = CALL_DONE;
	wake_up_all(&c->wq);
}

static long door_revoke(struct abi_ctx *ctx)
{
	struct il_door *d = door_get(ctx->args[0]);
	struct il_dcall *c, *n;

	if (!d)
		return -EBADF;
	if (!door_mine(d)) {
		door_put(d);
		return -EPERM;
	}
	spin_lock(&door_lock);
	d->revoked = true;
	list_for_each_entry_safe(c, n, &d->pool->calls, node) {
		if (c->door != d)
			continue;
		list_del_init(&c->node);
		call_fail(c, -EBADF);
		call_put(c);	/* the queue's */
	}
	spin_unlock(&door_lock);
	door_put(d);
	return close_fd(ctx->args[0]);	/* as illumos does */
}

static bool server_gone(struct il_dcall *c)
{
	struct task_struct *t;
	bool gone;

	if (c->state == CALL_TAKEN)
		return c->server->flags & PF_EXITING;
	rcu_read_lock();
	t = pid_task(c->door->owner, PIDTYPE_TGID);
	gone = !t || (t->signal->flags & SIGNAL_GROUP_EXIT);
	rcu_read_unlock();
	return gone;
}

/* door_call: wait for the results, then copy them out as illumos does */
static long call_results(struct il_dcall *c, struct il_door_arg *a,
			 void __user *uarg)
{
	struct il_door_desc *dd = NULL;
	size_t dsz = c->nrfiles * sizeof(*dd);
	size_t need = c->nrfiles ? round_up(c->rsize, sizeof(*dd)) + dsz
				 : c->rsize;
	long err;

	if (!uarg)
		return 0;
	if (need && (!a->rbuf || a->rsize < need)) {
		unsigned long addr = vm_mmap(NULL, 0, PAGE_ALIGN(need),
					     PROT_READ | PROT_WRITE,
					     MAP_PRIVATE | MAP_ANONYMOUS, 0);

		if (IS_ERR_VALUE(addr))
			return addr;
		a->rbuf = addr;
		a->rsize = PAGE_ALIGN(need);
	}
	if (c->rsize) {
		if (copy_to_user(u64_to_user_ptr(a->rbuf), c->rdata, c->rsize))
			return -EFAULT;
		a->data_ptr = a->rbuf;
	}
	a->data_size = c->rsize;
	a->desc_num = c->nrfiles;
	if (c->nrfiles) {
		dd = kcalloc(c->nrfiles, sizeof(*dd), GFP_KERNEL);
		if (!dd)
			return -ENOMEM;
		err = desc_give(c->rfiles, c->nrfiles, dd);
		if (err) {
			kfree(dd);
			return err;
		}
		a->desc_ptr = a->rbuf + round_up(c->rsize, sizeof(*dd));
		err = copy_to_user(u64_to_user_ptr(a->desc_ptr), dd, dsz) ?
		      -EFAULT : 0;
		kfree(dd);
		if (err)
			return err;
	}
	if (abi_user32(current_pt_regs())) {
		struct il_door_arg32 a32 = {
			.data_ptr = a->data_ptr, .data_size = a->data_size,
			.desc_ptr = a->desc_ptr, .desc_num = a->desc_num,
			.rbuf = a->rbuf, .rsize = a->rsize,
		};

		return copy_to_user(uarg, &a32, sizeof(a32)) ? -EFAULT : 0;
	}
	return copy_to_user(uarg, a, sizeof(*a)) ? -EFAULT : 0;
}

/* have a server thread take @c, and wait until it is done */
static long call_run(struct il_dcall *c)
{
	struct il_door *d = c->door;
	bool sig = false;
	long err;

	spin_lock(&door_lock);
	if (d->revoked) {
		spin_unlock(&door_lock);
		return -EBADF;
	}
	d->active++;
	kref_get(&c->ref);		/* the queue's */
	list_add_tail(&c->node, &d->pool->calls);
	wake_up(&d->pool->wq);

	for (;;) {
		long r;

		spin_unlock(&door_lock);
		if (sig)
			r = wait_event_killable_timeout(c->wq,
					READ_ONCE(c->state) == CALL_DONE, HZ);
		else
			r = wait_event_interruptible_timeout(c->wq,
					READ_ONCE(c->state) == CALL_DONE, HZ);
		spin_lock(&door_lock);
		if (c->state == CALL_DONE) {
			err = c->err;
			break;
		}
		if (r < 0 && (c->state == CALL_QUEUED || fatal_signal_pending(current))) {
			/* not taken yet: withdraw it; else the server's results go */
			if (c->state == CALL_QUEUED) {
				list_del_init(&c->node);
				call_put(c);
			}
			c->state = CALL_DONE;
			err = -EINTR;
			break;
		}
		if (r < 0)
			sig = true;	/* being served: wait on */
		if (r == 0 && server_gone(c)) {
			bool queued = c->state == CALL_QUEUED;

			if (queued) {
				list_del_init(&c->node);
				call_put(c);
			}
			err = queued ? -EBADF : -EINTR;
			call_fail(c, err);
			break;
		}
	}
	d->active--;
	unref_check(d);
	spin_unlock(&door_lock);
	return err;
}

static struct il_dcall *call_new(struct il_door *d)	/* takes the reference */
{
	struct il_dcall *c = kzalloc(sizeof(*c), GFP_KERNEL);

	if (!c) {
		door_put(d);
		return NULL;
	}
	kref_init(&c->ref);
	INIT_LIST_HEAD(&c->node);
	init_waitqueue_head(&c->wq);
	c->door = d;
	c->client = get_pid(task_tgid(current));
	c->cred = get_current_cred();
	return c;
}

static long door_call(struct abi_ctx *ctx)
{
	void __user *uarg = (void __user *)ctx->args[1];
	struct il_door_arg a = {};
	struct il_dcall *c;
	struct il_door *d;
	long err;

	d = door_get(ctx->args[0]);
	if (!d)
		return -EBADF;
	if (uarg && abi_user32(ctx->regs)) {
		struct il_door_arg32 a32;

		if (copy_from_user(&a32, uarg, sizeof(a32))) {
			door_put(d);
			return -EFAULT;
		}
		a.data_ptr = a32.data_ptr; a.data_size = a32.data_size;
		a.desc_ptr = a32.desc_ptr; a.desc_num = a32.desc_num;
		a.rbuf = a32.rbuf; a.rsize = a32.rsize;
	} else if (uarg && copy_from_user(&a, uarg, sizeof(a))) {
		door_put(d);
		return -EFAULT;
	}
	if (d->revoked) {
		door_put(d);
		return -EBADF;
	}
	if (a.desc_num && (d->attr & DOOR_REFUSE_DESC)) {
		door_put(d);
		return -EOPNOTSUPP;
	}
	if (a.data_size < d->data_min || a.data_size > d->data_max ||
	    a.desc_num > d->desc_max) {
		door_put(d);
		return -ENOBUFS;
	}
	if (a.data_size > DOOR_MAX_DATA) {
		door_put(d);
		return -E2BIG;
	}
	c = call_new(d);
	if (!c)
		return -ENOMEM;
	c->size = a.data_size;
	if (c->size) {
		c->data = vmemdup_user(u64_to_user_ptr(a.data_ptr), c->size);
		if (IS_ERR(c->data)) {
			err = PTR_ERR(c->data);
			c->data = NULL;
			goto out;
		}
	}
	err = desc_take(a.desc_ptr, a.desc_num, &c->files);
	if (err)
		goto out;
	c->nfiles = a.desc_num;

	err = call_run(c) ?: call_results(c, &a, uarg);
out:
	call_put(c);
	return err;
}

/* door_return: hand back the results of the call being served */
static void return_results(struct il_dcall *c, struct abi_ctx *ctx)
{
	void *rdata = NULL;
	struct file **rfiles = NULL;
	size_t rsize = ctx->args[1];
	unsigned int n = 0;
	long err = 0;

	if (rsize > DOOR_MAX_DATA)
		err = -E2BIG;
	else if (rsize) {
		rdata = vmemdup_user((void __user *)ctx->args[0], rsize);
		if (IS_ERR(rdata)) {
			err = PTR_ERR(rdata);
			rdata = NULL;
		}
	}
	if (!err && ctx->args[2]) {
		struct il_door_return_desc rd;

		if (abi_user32(ctx->regs)) {
			struct il_door_return_desc32 r32;

			if (copy_from_user(&r32, (void __user *)ctx->args[2],
					   sizeof(r32)))
				err = -EFAULT;
			rd.desc_ptr = r32.desc_ptr;
			rd.desc_num = r32.desc_num;
		} else if (copy_from_user(&rd, (void __user *)ctx->args[2],
					  sizeof(rd)))
			err = -EFAULT;
		if (!err)
			err = desc_take(rd.desc_ptr, rd.desc_num, &rfiles);
		if (!err)
			n = rd.desc_num;
	}
	spin_lock(&door_lock);
	if (c->state == CALL_TAKEN && c->server == current) {
		c->err = err;
		c->rdata = rdata;
		c->rsize = rsize;
		c->rfiles = rfiles;
		c->nrfiles = n;
		c->state = CALL_DONE;
		wake_up_all(&c->wq);
		rdata = NULL;
		rfiles = NULL;
	}
	spin_unlock(&door_lock);
	kvfree(rdata);
	files_drop(rfiles, n);
}

/* lay the call out on the server's stack, as illumos' door_layout() */
static long dispatch(struct abi_ctx *ctx, struct il_dcall *c, int nservers,
		     bool info_needed)
{
	unsigned long base = ctx->args[3], ssize = ctx->args[4];
	unsigned long descp, datap, infop, resp;
	struct il_door_results dr = {};
	struct il_door_desc *dd = NULL;
	size_t dsz = c->nfiles * sizeof(*dd);
	bool is32 = abi_user32(ctx->regs);
	long err;

	descp = ALIGN_DOWN(base - dsz, 16);
	datap = ALIGN_DOWN(descp - c->size, 16);
	infop = info_needed ? ALIGN_DOWN(datap - sizeof(struct il_door_info), 16)
			    : datap;
	resp = ALIGN_DOWN(infop - (is32 ? sizeof(struct il_door_results32)
					: sizeof(dr)), 16);
	if (resp > base || (ssize && base - resp > ssize))
		return -E2BIG;

	if (c->nfiles) {
		dd = kcalloc(c->nfiles, sizeof(*dd), GFP_KERNEL);
		if (!dd)
			return -ENOMEM;
		err = desc_give(c->files, c->nfiles, dd);
		if (!err && copy_to_user((void __user *)descp, dd, dsz))
			err = -E2BIG;
		kfree(dd);
		if (err)
			return err;
		dr.desc_ptr = descp;
		dr.desc_num = c->nfiles;
	}
	if (c->size) {
		if (copy_to_user((void __user *)datap, c->data, c->size))
			return -E2BIG;
		dr.data_ptr = datap;
		dr.data_size = c->size;
	}
	if (c->unref)
		dr.data_ptr = DOOR_UNREF_DATA;
	if (info_needed) {
		struct il_door_info di;

		info_fill(c->door, &di);
		if (copy_to_user((void __user *)infop, &di, sizeof(di)))
			return -E2BIG;
		dr.door_info = infop;
	}
	dr.cookie = c->door->cookie;
	dr.pc = c->door->pc;
	dr.nservers = nservers;
	if (is32) {
		struct il_door_results32 r32 = {
			.cookie = dr.cookie, .data_ptr = dr.data_ptr,
			.data_size = dr.data_size, .desc_ptr = dr.desc_ptr,
			.desc_num = dr.desc_num, .pc = dr.pc,
			.nservers = dr.nservers, .door_info = dr.door_info,
		};

		if (copy_to_user((void __user *)resp, &r32, sizeof(r32)))
			return -E2BIG;
	} else if (copy_to_user((void __user *)resp, &dr, sizeof(dr)))
		return -E2BIG;
#ifdef ABI_ARCH_SPARC
	/* libc finds the results at %sp + BIAS + MINFRAME (176; 96 32-bit) */
	if (ssize && base - resp + (is32 ? 96 : 176) > ssize)
		return -E2BIG;
	abi_regs_set_sp(ctx->regs, resp - (is32 ? 96 : 176));
	ctx->regs->u_regs[UREG_I7] = 0;	/* the stack ends here */
#else
	ctx->regs->sp = resp;
	ctx->regs->bp = 0;	/* the stack ends here */
#endif
	return 0;
}

static long door_return(struct abi_ctx *ctx)
{
	struct il_dthread *t = thread_mine(true);
	struct il_dpool *pool;
	struct il_dcall *c;
	long err;

	if (!t)
		return -ENOMEM;
	mutex_lock(&door_xa_lock);
	c = t->call;
	t->call = NULL;
	mutex_unlock(&door_xa_lock);
	if (c) {
		return_results(c, ctx);
		call_put(c);
	}

	if (t->bound) {
		pool = t->bound->pool;
		kref_get(&pool->ref);
	} else {
		pool = pool_mine();
		if (!pool)
			return -ENOMEM;
	}
	for (;;) {
		int nservers;
		bool private;

		spin_lock(&door_lock);
		pool->waiting++;
		while (list_empty(&pool->calls)) {
			spin_unlock(&door_lock);
			err = wait_event_interruptible_exclusive(pool->wq,
					!list_empty_careful(&pool->calls));
			spin_lock(&door_lock);
			if (err) {
				pool->waiting--;
				spin_unlock(&door_lock);
				pool_put(pool);
				return -EINTR;
			}
		}
		c = list_first_entry(&pool->calls, struct il_dcall, node);
		list_del_init(&c->node);
		pool->waiting--;
		nservers = pool->waiting;
		if (c->door->revoked) {
			call_fail(c, -EBADF);
			spin_unlock(&door_lock);
			call_put(c);
			continue;
		}
		c->state = CALL_TAKEN;
		c->server = get_task_struct(current);
		spin_unlock(&door_lock);

		private = c->door->attr & DOOR_PRIVATE;
		err = dispatch(ctx, c, nservers, private && !nservers);
		if (!err)
			break;
		spin_lock(&door_lock);
		if (c->state == CALL_TAKEN)
			call_fail(c, err);
		spin_unlock(&door_lock);
		call_put(c);
	}
	pool_put(pool);
	mutex_lock(&door_xa_lock);
	t->call = c;		/* the queue's reference */
	mutex_unlock(&door_xa_lock);
	return 0;
}

static long door_bind(struct abi_ctx *ctx)
{
	struct il_door *d = door_get(ctx->args[0]);
	struct il_dthread *t;

	if (!d)
		return -EBADF;
	if (!door_mine(d) || !(d->attr & DOOR_PRIVATE)) {
		door_put(d);
		return -EINVAL;
	}
	t = thread_mine(true);
	if (!t) {
		door_put(d);
		return -ENOMEM;
	}
	if (t->bound) {
		door_put(d);
		return -EBUSY;
	}
	t->bound = d;
	return 0;
}

static long door_unbind(struct abi_ctx *ctx)
{
	struct il_dthread *t = thread_mine(false);

	if (!t || !t->bound)
		return -EBADF;
	door_put(t->bound);
	t->bound = NULL;
	return 0;
}

static long door_getparam(struct abi_ctx *ctx)
{
	struct il_door *d = door_get(ctx->args[0]);
	size_t v;

	if (!d)
		return -EBADF;
	switch (ctx->args[1]) {
	case DOOR_PARAM_DESC_MAX:
		v = d->desc_max;
		break;
	case DOOR_PARAM_DATA_MIN:
		v = d->data_min;
		break;
	case DOOR_PARAM_DATA_MAX:
		v = d->data_max;
		break;
	default:
		door_put(d);
		return -EINVAL;
	}
	door_put(d);
	if (abi_user32(ctx->regs))		/* size32_t: capped */
		return put_user((u32)min_t(size_t, v, U32_MAX),
				(u32 __user *)ctx->args[2]);
	return put_user(v, (size_t __user *)ctx->args[2]);
}

static long door_setparam(struct abi_ctx *ctx)
{
	struct il_door *d = door_get(ctx->args[0]);
	size_t v = ctx->args[2];
	long err = 0;

	if (!d)
		return -EBADF;
	if (!door_mine(d)) {
		door_put(d);
		return -EPERM;
	}
	spin_lock(&door_lock);
	switch (ctx->args[1]) {
	case DOOR_PARAM_DESC_MAX:
		if (d->attr & DOOR_REFUSE_DESC && v)
			err = -EOPNOTSUPP;
		else
			d->desc_max = v;
		break;
	case DOOR_PARAM_DATA_MIN:
		if (v > d->data_max)
			err = -EINVAL;
		else
			d->data_min = v;
		break;
	case DOOR_PARAM_DATA_MAX:
		if (v < d->data_min)
			err = -EINVAL;
		else
			d->data_max = v;
		break;
	default:
		err = -EINVAL;
	}
	spin_unlock(&door_lock);
	door_put(d);
	return err;
}

/*
 * door_ucred(ucred_t *): the client's credentials, as struct ucred_s
 * with a prcred_t and no privilege, audit or label parts.
 */
static long door_ucred(struct abi_ctx *ctx)
{
	void __user *u = (void __user *)ctx->args[0];
	struct il_dthread *t = thread_mine(false);
	struct user_namespace *ns = current_user_ns();
	const struct cred *cr;
	struct group_info *gi;
	u32 size, *buf, *pc;
	unsigned int ng, room, i;
	struct il_dcall *c;
	long err = 0;

	if (get_user(size, (u32 __user *)u))
		return -EFAULT;
	mutex_lock(&door_xa_lock);
	c = t ? t->call : NULL;
	if (c)
		kref_get(&c->ref);
	mutex_unlock(&door_xa_lock);
	if (!c)
		return -EINVAL;
	cr = c->cred;
	gi = cr->group_info;
	/* header (8 words), prcred_t (7 words + groups) */
	if (size < 4 * (8 + 8)) {
		call_put(c);
		return -EINVAL;
	}
	room = size / 4 - 8 - 7;
	ng = min_t(unsigned int, gi->ngroups, room);
	buf = kzalloc(4 * (8 + 7 + max(ng, 1U)), GFP_KERNEL);
	if (!buf) {
		call_put(c);
		return -ENOMEM;
	}
	buf[0] = size;			/* uc_size */
	buf[1] = 32;			/* uc_credoff */
	buf[2] = 0;			/* uc_privoff */
	buf[3] = pid_nr_ns(c->client, task_active_pid_ns(current));
	pc = buf + 8;
	pc[0] = from_kuid_munged(ns, cr->euid);
	pc[1] = from_kuid_munged(ns, cr->uid);
	pc[2] = from_kuid_munged(ns, cr->suid);
	pc[3] = from_kgid_munged(ns, cr->egid);
	pc[4] = from_kgid_munged(ns, cr->gid);
	pc[5] = from_kgid_munged(ns, cr->sgid);
	pc[6] = ng;
	for (i = 0; i < ng; i++)
		pc[7 + i] = from_kgid_munged(ns, gi->gid[i]);
	if (copy_to_user(u, buf, 4 * (8 + 7 + max(ng, 1U))))
		err = -EFAULT;
	kfree(buf);
	call_put(c);
	return err;
}

/* a door of @p to notify about, with a reference (door_lock) */
static struct il_door *unref_next(struct il_dpool *p)
{
	struct il_door *d;

	list_for_each_entry(d, &p->udoors, unode) {
		if (d->unref && kref_get_unless_zero(&d->ref)) {
			d->unref = false;
			return d;
		}
	}
	return NULL;
}

/*
 * door_unref(): a thread of libc's, one per process, that makes the
 * notifying calls, as the client of each.  Returns only for a signal.
 */
static long door_unrefsys(struct abi_ctx *ctx)
{
	struct il_dpool *p = pool_mine();
	struct il_door *d;
	struct il_dcall *c;
	long err;

	if (!p)
		return -ENOMEM;
	spin_lock(&door_lock);
	if (p->uthread) {
		spin_unlock(&door_lock);
		pool_put(p);
		return -EALREADY;
	}
	p->uthread = current;
	for (;;) {
		d = unref_next(p);
		if (!d) {
			DEFINE_WAIT(wait);

			prepare_to_wait(&p->uwq, &wait, TASK_INTERRUPTIBLE);
			spin_unlock(&door_lock);
			if (!signal_pending(current))
				schedule();
			finish_wait(&p->uwq, &wait);
			spin_lock(&door_lock);
			if (signal_pending(current))
				break;
			continue;
		}
		spin_unlock(&door_lock);
		c = call_new(d);
		err = -ENOMEM;
		if (c) {
			c->unref = true;
			kref_get(&d->ref);
			err = call_run(c);
			spin_lock(&door_lock);
			if (err == -EINTR && !c->server)
				d->unref = true;	/* not taken: again */
			spin_unlock(&door_lock);
			call_put(c);
			door_put(d);
		}
		spin_lock(&door_lock);
		if (signal_pending(current))
			break;
	}
	p->uthread = NULL;
	spin_unlock(&door_lock);
	pool_put(p);
	return -EINTR;
}

/* door(a0, a1, a2, a3, a4, subcode) */
long il_door(struct abi_ctx *ctx)
{
	switch (ctx->args[5]) {
	case DOOR_CREATE:	return door_create(ctx);
	case DOOR_REVOKE:	return door_revoke(ctx);
	case DOOR_INFO:		return door_info(ctx);
	case DOOR_CALL:		return door_call(ctx);
	case DOOR_RETURN:	return door_return(ctx);
	case DOOR_BIND:		return door_bind(ctx);
	case DOOR_UNBIND:	return door_unbind(ctx);
	case DOOR_UNREFSYS:	return door_unrefsys(ctx);
	case DOOR_UCRED:	return door_ucred(ctx);
	case DOOR_GETPARAM:	return door_getparam(ctx);
	case DOOR_SETPARAM:	return door_setparam(ctx);
	}
	return -EINVAL;
}

/*
 * mount(spec, dir, flags, "namefs", struct namefd *, len): fattach(),
 * as a mount of ildoorfs with fd=N.  Other file systems: not here.
 */
long il_mount(struct abi_ctx *ctx)
{
	char fstype[16], opt[24];
	char __user *g;
	int fd;
	long n;

	n = strncpy_from_user(fstype, (char __user *)ctx->args[3], sizeof(fstype));
	if (n < 0)
		return n;
	if (n == sizeof(fstype) || strcmp(fstype, "namefs"))
		return -EINVAL;
	if (ctx->args[5] < sizeof(int) ||
	    get_user(fd, (int __user *)ctx->args[4]))
		return -EINVAL;
	n = scnprintf(opt, sizeof(opt), "fd=%d", fd) + 1;
	g = abi_gap(ctx, n + 16);
	if (!g || copy_to_user(g, opt, n) ||
	    copy_to_user(g + n, "ildoorfs", 9) ||
	    copy_to_user(g + n + 9, "door", 5))
		return -EFAULT;
	return abi_native5(ctx, __NR_mount, (unsigned long)(g + n + 9),
			   ctx->args[1], (unsigned long)(g + n), 0,
			   (unsigned long)g);
}

/* umount2(path, flags): MS_FORCE 0x400 */
long il_umount2(struct abi_ctx *ctx)
{
	return abi_native2(ctx, __NR_umount2, ctx->args[0],
			   ctx->args[1] & 0x400 ? MNT_FORCE : 0);
}

int illumos_door_init(void)
{
	int err = register_filesystem(&door_fs_type);

	if (err)
		return err;
	door_mnt = kern_mount(&door_fs_type);
	if (IS_ERR(door_mnt)) {
		err = PTR_ERR(door_mnt);
		door_mnt = NULL;
		unregister_filesystem(&door_fs_type);
	}
	return err;
}

void illumos_door_exit(void)
{
	struct il_dthread *t;
	unsigned long i;

	xa_for_each(&door_threads, i, t) {
		if (t->call)
			call_put(t->call);
		door_put(t->bound);
		kfree(t);
	}
	xa_destroy(&door_threads);
	kern_unmount(door_mnt);
	unregister_filesystem(&door_fs_type);
	xa_destroy(&door_pools);
}
