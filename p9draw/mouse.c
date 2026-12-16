// SPDX-License-Identifier: GPL-2.0
/*
 * abi_p9draw - /dev/mouse and /dev/cursor
 *
 * Two misc devices, p9mouse and p9cursor; link them to /dev/mouse and
 * /dev/cursor in a Plan 9 tree.  Mouse state comes from every Linux
 * input device with relative or absolute pointer axes.  Reads return
 * the 49 byte messages of mouse(3):
 *
 *	m%11d %11d %11d %11ld 	(x, y, buttons, msec)
 *
 * and block until the state changes.  Writes of "m x y" move the
 * pointer.  Cursor images written to /dev/cursor are drawn over the
 * frame buffer by draw.c, once a program reads the mouse.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/input.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/slab.h>

#include "draw.h"

static DEFINE_SPINLOCK(mouse_lock);
static DECLARE_WAIT_QUEUE_HEAD(mouse_wq);
static int mx, my, mbuttons;
static unsigned long mseq;

static void mouse_clamp(void)
{
	int w = screen_image ? rect_dx(&screen_image->r) : 1024;
	int h = screen_image ? rect_dy(&screen_image->r) : 768;

	mx = clamp(mx, 0, w - 1);
	my = clamp(my, 0, h - 1);
}

/* also called by kbd.c for the pointer half of a device it has grabbed */
void mouse_input(struct input_dev *dev, unsigned int type, unsigned int code,
		 int value)
{
	unsigned long flags;
	int bit = 0;

	spin_lock_irqsave(&mouse_lock, flags);
	switch (type) {
	case EV_REL:
		if (code == REL_X)
			mx += value;
		else if (code == REL_Y)
			my += value;
		else if (code == REL_WHEEL)
			mbuttons ^= value > 0 ? 8 : 16;	/* a click: 8 or 16 */
		break;
	case EV_ABS: {
		int w = screen_image ? rect_dx(&screen_image->r) : 1024;
		int h = screen_image ? rect_dy(&screen_image->r) : 768;
		int min = dev->absinfo ? dev->absinfo[code].minimum : 0;
		int max = dev->absinfo ? dev->absinfo[code].maximum : 0;

		if (max <= min)
			break;
		if (code == ABS_X)
			mx = (value - min) * (w - 1) / (max - min);
		else if (code == ABS_Y)
			my = (value - min) * (h - 1) / (max - min);
		break;
	}
	case EV_KEY:
		if (code == BTN_LEFT)
			bit = 1;
		else if (code == BTN_MIDDLE)
			bit = 2;
		else if (code == BTN_RIGHT)
			bit = 4;
		if (bit)
			mbuttons = value ? mbuttons | bit : mbuttons & ~bit;
		break;
	case EV_SYN:
		mouse_clamp();
		mseq++;
		spin_unlock_irqrestore(&mouse_lock, flags);
		wake_up_interruptible(&mouse_wq);
		return;
	}
	spin_unlock_irqrestore(&mouse_lock, flags);
}

static void mouse_event(struct input_handle *handle, unsigned int type,
			unsigned int code, int value)
{
	mouse_input(handle->dev, type, code, value);
}

static int mouse_connect(struct input_handler *handler, struct input_dev *dev,
			 const struct input_device_id *id)
{
	struct input_handle *handle;
	int err;

	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle)
		return -ENOMEM;
	handle->dev = dev;
	handle->handler = handler;
	handle->name = "p9mouse";
	err = input_register_handle(handle);
	if (err)
		goto err_free;
	err = input_open_device(handle);
	if (err)
		goto err_unregister;
	return 0;
err_unregister:
	input_unregister_handle(handle);
err_free:
	kfree(handle);
	return err;
}

static void mouse_disconnect(struct input_handle *handle)
{
	input_close_device(handle);
	input_unregister_handle(handle);
	kfree(handle);
}

static const struct input_device_id mouse_ids[] = {
	{ .flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_RELBIT,
	  .evbit = { BIT_MASK(EV_REL) },
	  .relbit = { BIT_MASK(REL_X) | BIT_MASK(REL_Y) } },
	{ .flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_ABSBIT,
	  .evbit = { BIT_MASK(EV_ABS) },
	  .absbit = { BIT_MASK(ABS_X) | BIT_MASK(ABS_Y) } },
	{ },
};

static struct input_handler mouse_handler = {
	.event		= mouse_event,
	.connect	= mouse_connect,
	.disconnect	= mouse_disconnect,
	.name		= "p9mouse",
	.id_table	= mouse_ids,
};

struct mouse_reader {
	unsigned long seq;
};

static int p9mouse_open(struct inode *inode, struct file *f)
{
	struct mouse_reader *r = kzalloc(sizeof(*r), GFP_KERNEL);

	if (!r)
		return -ENOMEM;
	r->seq = READ_ONCE(mseq) - 1;	/* the first read returns at once */
	f->private_data = r;
	return 0;
}

static int p9mouse_release(struct inode *inode, struct file *f)
{
	kfree(f->private_data);
	return 0;
}

static ssize_t p9mouse_read(struct file *f, char __user *buf, size_t n,
			    loff_t *pos)
{
	struct mouse_reader *r = f->private_data;
	char s[64];
	int x, y, b, len;

	if (n < 49)
		return -EINVAL;
	if (wait_event_interruptible(mouse_wq, READ_ONCE(mseq) != r->seq))
		return -ERESTARTSYS;
	spin_lock_irq(&mouse_lock);
	r->seq = mseq;
	x = mx;
	y = my;
	b = mbuttons;
	mbuttons &= ~(8 | 16);			/* wheel clicks are momentary */
	spin_unlock_irq(&mouse_lock);
	draw_cursor_move(x, y);
	len = scnprintf(s, sizeof(s), "m%11d %11d %11d %11u ", x, y, b,
			jiffies_to_msecs(jiffies));
	return copy_to_user(buf, s, len) ? -EFAULT : len;
}

/* "m x y": move the pointer */
static ssize_t p9mouse_write(struct file *f, const char __user *buf, size_t n,
			     loff_t *pos)
{
	char s[64];
	int x, y;

	if (n >= sizeof(s))
		return -EINVAL;
	if (copy_from_user(s, buf, n))
		return -EFAULT;
	s[n] = 0;
	if (sscanf(s, "m%d %d", &x, &y) != 2 && sscanf(s, "%d %d", &x, &y) != 2)
		return -EINVAL;
	spin_lock_irq(&mouse_lock);
	mx = x;
	my = y;
	mouse_clamp();
	x = mx;
	y = my;
	mseq++;
	spin_unlock_irq(&mouse_lock);
	wake_up_interruptible(&mouse_wq);
	if (current->mm)
		draw_cursor_move(x, y);
	return n;
}

static const struct file_operations p9mouse_fops = {
	.owner = THIS_MODULE, .open = p9mouse_open, .release = p9mouse_release,
	.read = p9mouse_read, .write = p9mouse_write, .llseek = noop_llseek,
};

static ssize_t p9cursor_write(struct file *f, const char __user *buf,
			      size_t n, loff_t *pos)
{
	u8 c[72];

	if (n >= sizeof(c) && copy_from_user(c, buf, sizeof(c)))
		return -EFAULT;
	draw_cursor_set(c, n >= sizeof(c) ? sizeof(c) : 0);
	return n;
}

static ssize_t p9cursor_read(struct file *f, char __user *buf, size_t n,
			     loff_t *pos)
{
	return 0;
}

static const struct file_operations p9cursor_fops = {
	.owner = THIS_MODULE, .read = p9cursor_read, .write = p9cursor_write,
	.llseek = noop_llseek,
};

static struct miscdevice p9mouse_dev = {
	.minor = MISC_DYNAMIC_MINOR, .name = "p9mouse", .fops = &p9mouse_fops,
	.mode = 0666,
};

static struct miscdevice p9cursor_dev = {
	.minor = MISC_DYNAMIC_MINOR, .name = "p9cursor", .fops = &p9cursor_fops,
	.mode = 0666,
};

int mouse_init(void)
{
	int err = misc_register(&p9mouse_dev);

	if (err)
		return err;
	err = misc_register(&p9cursor_dev);
	if (err)
		goto err_mouse;
	err = input_register_handler(&mouse_handler);
	if (err)
		goto err_cursor;
	return 0;
err_cursor:
	misc_deregister(&p9cursor_dev);
err_mouse:
	misc_deregister(&p9mouse_dev);
	return err;
}

void mouse_exit(void)
{
	input_unregister_handler(&mouse_handler);
	misc_deregister(&p9cursor_dev);
	misc_deregister(&p9mouse_dev);
}
