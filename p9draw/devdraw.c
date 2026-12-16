// SPDX-License-Identifier: GPL-2.0
/*
 * abi_p9draw - the /dev/draw file system
 *
 *	mount -t p9draw none /dev/draw
 *
 *	new		opening it creates a client; reading gives the
 *			client number and the screen image (draw(3))
 *	N/ctl		the same information for the image last named
 *	N/data		draw messages in, 'r' results out
 *	N/refresh	never produces events (no backing store needed)
 *	N/colormap	empty
 */
#define pr_fmt(fmt) "p9draw: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>

#include "draw.h"

#define P9DRAW_MAGIC	0x39647261	/* "9dra" */
#define MAXCLIENT	256

static DEFINE_MUTEX(clients_lock);
static struct dclient *clients[MAXCLIENT];
static struct super_block *draw_sb;

enum { F_CTL, F_DATA, F_REFRESH, F_COLORMAP, F_NEW };
static const char *const client_files[] = { "ctl", "data", "refresh", "colormap" };
static const struct file_operations draw_fops[F_NEW + 1];

static struct inode *draw_inode(struct super_block *sb, umode_t mode,
				const struct file_operations *fops, void *priv)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = get_next_ino();
	inode->i_mode = mode;
	simple_inode_init_ts(inode);
	inode->i_private = priv;
	if (S_ISDIR(mode)) {
		inode->i_op = &simple_dir_inode_operations;
		inode->i_fop = &simple_dir_operations;
		set_nlink(inode, 2);
	} else {
		inode->i_fop = fops;
	}
	return inode;
}

static struct dentry *draw_add(struct dentry *parent, const char *name,
			       umode_t mode, const struct file_operations *fops,
			       void *priv)
{
	struct inode *dir = d_inode(parent), *inode;
	struct dentry *d;

	inode_lock(dir);
	d = d_alloc_name(parent, name);
	if (d) {
		inode = draw_inode(parent->d_sb, mode, fops, priv);
		if (!inode) {
			dput(d);
			d = NULL;
		} else {
			if (S_ISDIR(mode))
				inc_nlink(dir);
			d_add(d, inode);
		}
	}
	inode_unlock(dir);
	return d;
}

static void client_mkdir(struct dclient *c)
{
	char name[12];
	int i;

	if (!draw_sb || c->dir)
		return;
	snprintf(name, sizeof(name), "%d", c->id);
	c->dir = draw_add(draw_sb->s_root, name, S_IFDIR | 0555, NULL, NULL);
	if (c->dir)
		for (i = 0; i < ARRAY_SIZE(client_files); i++)
			draw_add(c->dir, client_files[i], S_IFREG | 0666,
				 &draw_fops[i], c);
}

static void client_reset(struct dclient *c)
{
	struct dimg *i;
	struct dscreen *s;
	unsigned long id;

	xa_for_each(&c->images, id, i) {
		xa_erase(&c->images, id);
		dimg_put(i);
	}
	xa_for_each(&c->screens, id, s) {
		xa_erase(&c->screens, id);
		dimg_put(s->image);
		dimg_put(s->fill);
		kfree(s);
	}
	vfree(c->rbuf);
	c->rbuf = NULL;
	c->rlen = 0;
}

static struct dclient *client_new(void)
{
	struct dclient *c;
	int i, err;

	mutex_lock(&draw_lock);
	err = draw_init();
	mutex_unlock(&draw_lock);
	if (err)
		return ERR_PTR(err);

	mutex_lock(&clients_lock);
	for (i = 1; i < MAXCLIENT; i++) {
		c = clients[i];
		if (!c) {
			c = kzalloc(sizeof(*c), GFP_KERNEL);
			if (!c)
				break;
			c->id = i;
			mutex_init(&c->lock);
			xa_init(&c->images);
			xa_init(&c->screens);
			init_waitqueue_head(&c->refresh_wq);
			clients[i] = c;
			client_mkdir(c);
		}
		if (c->ref == 0) {
			c->ref = 1;
			c->dead = false;
			c->infoid = 0;
			c->op = 11;		/* SoverD */
			mutex_lock(&draw_lock);
			screen_image->ref++;
			xa_store(&c->images, 0, screen_image, GFP_KERNEL);
			mutex_unlock(&draw_lock);
			mutex_unlock(&clients_lock);
			return c;
		}
	}
	mutex_unlock(&clients_lock);
	return ERR_PTR(-ENFILE);
}

static void client_put(struct dclient *c)
{
	mutex_lock(&clients_lock);
	if (--c->ref == 0) {
		c->dead = true;
		wake_up_all(&c->refresh_wq);
		mutex_lock(&draw_lock);
		client_reset(c);
		mutex_unlock(&draw_lock);
	}
	mutex_unlock(&clients_lock);
}

static int client_open(struct inode *inode, struct file *f)
{
	struct dclient *c = inode->i_private;

	mutex_lock(&clients_lock);
	if (!c->ref) {
		mutex_unlock(&clients_lock);
		return -ENOENT;
	}
	c->ref++;
	mutex_unlock(&clients_lock);
	f->private_data = c;
	return 0;
}

static int new_open(struct inode *inode, struct file *f)
{
	struct dclient *c = client_new();

	if (IS_ERR(c))
		return PTR_ERR(c);
	f->private_data = c;
	return 0;
}

static int client_release(struct inode *inode, struct file *f)
{
	client_put(f->private_data);
	return 0;
}

/* 12 fields of 12 characters, see draw(3) */
static ssize_t ctl_read(struct file *f, char __user *buf, size_t n,
			loff_t *pos)
{
	struct dclient *c = f->private_data;
	char s[160], chan[16];
	struct dimg *i;
	int len;

	mutex_lock(&draw_lock);
	i = xa_load(&c->images, c->infoid);
	if (!i) {
		mutex_unlock(&draw_lock);
		return -ENOENT;
	}
	chan_to_str(i->chan, chan, sizeof(chan));
	len = scnprintf(s, sizeof(s),
			"%11d %11d %11s %11d %11d %11d %11d %11d %11d %11d %11d %11d ",
			c->id, c->infoid, chan, i->repl, i->r.min.x, i->r.min.y,
			i->r.max.x, i->r.max.y, i->clipr.min.x, i->clipr.min.y,
			i->clipr.max.x, i->clipr.max.y);
	mutex_unlock(&draw_lock);
	return simple_read_from_buffer(buf, n, pos, s, len);
}

/* writing an image id selects what ctl reports */
static ssize_t ctl_write(struct file *f, const char __user *buf, size_t n,
			 loff_t *pos)
{
	struct dclient *c = f->private_data;
	u8 id[4];

	if (n != 4)
		return -EINVAL;
	if (copy_from_user(id, buf, 4))
		return -EFAULT;
	mutex_lock(&draw_lock);
	c->infoid = id[0] | id[1] << 8 | id[2] << 16 | id[3] << 24;
	mutex_unlock(&draw_lock);
	return n;
}

static ssize_t data_write(struct file *f, const char __user *buf, size_t n,
			  loff_t *pos)
{
	struct dclient *c = f->private_data;
	u8 *msg;
	int err;

	if (n > (1 << 20))
		return -EINVAL;
	msg = vmalloc(n ?: 1);
	if (!msg)
		return -ENOMEM;
	if (copy_from_user(msg, buf, n)) {
		vfree(msg);
		return -EFAULT;
	}
	mutex_lock(&draw_lock);
	err = draw_mesg(c, msg, n);
	mutex_unlock(&draw_lock);
	vfree(msg);
	return err ?: n;
}

static ssize_t data_read(struct file *f, char __user *buf, size_t n,
			 loff_t *pos)
{
	struct dclient *c = f->private_data;
	ssize_t ret;

	mutex_lock(&draw_lock);
	if (!c->rbuf) {
		mutex_unlock(&draw_lock);
		return -EINVAL;		/* no 'r' message before */
	}
	ret = min(n, c->rlen);
	if (copy_to_user(buf, c->rbuf, ret))
		ret = -EFAULT;
	vfree(c->rbuf);
	c->rbuf = NULL;
	mutex_unlock(&draw_lock);
	return ret;
}

static ssize_t refresh_read(struct file *f, char __user *buf, size_t n,
			    loff_t *pos)
{
	struct dclient *c = f->private_data;

	if (wait_event_interruptible(c->refresh_wq, READ_ONCE(c->dead)))
		return -ERESTARTSYS;
	return 0;
}

static ssize_t colormap_read(struct file *f, char __user *buf, size_t n,
			     loff_t *pos)
{
	return 0;
}

static const struct file_operations draw_fops[F_NEW + 1] = {
	[F_CTL] = { .owner = THIS_MODULE, .open = client_open,
		    .release = client_release, .read = ctl_read,
		    .write = ctl_write, .llseek = default_llseek },
	[F_DATA] = { .owner = THIS_MODULE, .open = client_open,
		     .release = client_release, .read = data_read,
		     .write = data_write, .llseek = noop_llseek },
	[F_REFRESH] = { .owner = THIS_MODULE, .open = client_open,
			.release = client_release, .read = refresh_read,
			.llseek = noop_llseek },
	[F_COLORMAP] = { .owner = THIS_MODULE, .open = client_open,
			 .release = client_release, .read = colormap_read,
			 .llseek = noop_llseek },
	[F_NEW] = { .owner = THIS_MODULE, .open = new_open,
		    .release = client_release, .read = ctl_read,
		    .write = ctl_write, .llseek = default_llseek },
};

static const struct super_operations draw_sops = {
	.statfs		= simple_statfs,
	.drop_inode	= generic_delete_inode,
};

static int draw_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;
	int i;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = P9DRAW_MAGIC;
	sb->s_op = &draw_sops;
	sb->s_time_gran = 1;
	root = draw_inode(sb, S_IFDIR | 0555, NULL, NULL);
	if (!root)
		return -ENOMEM;
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;
	mutex_lock(&clients_lock);
	draw_sb = sb;
	draw_add(sb->s_root, "new", S_IFREG | 0666, &draw_fops[F_NEW], NULL);
	for (i = 1; i < MAXCLIENT; i++)
		if (clients[i])
			client_mkdir(clients[i]);
	mutex_unlock(&clients_lock);
	return 0;
}

static void draw_kill_sb(struct super_block *sb)
{
	int i;

	mutex_lock(&clients_lock);
	draw_sb = NULL;
	for (i = 1; i < MAXCLIENT; i++)
		if (clients[i])
			clients[i]->dir = NULL;
	mutex_unlock(&clients_lock);
	kill_litter_super(sb);
}

static int draw_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, draw_fill_super);
}

static const struct fs_context_operations draw_context_ops = {
	.get_tree = draw_get_tree,
};

static int draw_init_fs_context(struct fs_context *fc)
{
	fc->ops = &draw_context_ops;
	return 0;
}

static struct file_system_type draw_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9draw",
	.init_fs_context	= draw_init_fs_context,
	.kill_sb		= draw_kill_sb,
};

static int __init p9draw_init(void)
{
	int err;

	fb_probe();
	err = mouse_init();
	if (err)
		return err;
	err = kbd_init();
	if (err)
		goto err_mouse;
	err = register_filesystem(&draw_fs_type);
	if (err)
		goto err_kbd;
	return 0;
err_kbd:
	kbd_exit();
err_mouse:
	mouse_exit();
	return err;
}

static void __exit p9draw_exit(void)
{
	int i;

	unregister_filesystem(&draw_fs_type);
	kbd_exit();
	mouse_exit();
	for (i = 1; i < MAXCLIENT; i++) {
		if (clients[i]) {
			client_reset(clients[i]);
			kfree(clients[i]);
		}
	}
	draw_exit();
}

module_init(p9draw_init);
module_exit(p9draw_exit);

MODULE_ALIAS_FS("p9draw");
MODULE_DESCRIPTION("abiemu: Plan 9 /dev/draw, /dev/mouse, /dev/cursor and /dev/cons");
MODULE_SOFTDEP("pre: abi_plan9");
MODULE_LICENSE("GPL");
