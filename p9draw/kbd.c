// SPDX-License-Identifier: GPL-2.0
/*
 * abi_p9draw - /dev/cons from the keyboard (misc device p9cons)
 *
 * For Plan 9 programs that own the screen (rio, acme...), keystrokes
 * come from Linux input devices, are translated with a US keymap into
 * Plan 9 runes (arrows are Kup, Kleft... see keyboard.h) and read from
 * p9cons as UTF-8.  While a process has written "rawon" to
 * /dev/consctl (see abi_plan9), every rune is delivered at once;
 * otherwise input is line edited (backspace, ^U, ^D).  Keyboards are
 * grabbed while p9cons is open, so the Linux console does not see the
 * same keys.  Writes are discarded: there is no text console here.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/input.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/slab.h>
#include <linux/kfifo.h>
#include <linux/list.h>

#include "draw.h"

/* raw mode count, maintained by abi_plan9's consctl */
extern atomic_t p9_cons_raw;

enum {
	KF = 0xF000, Spec = 0xF800,
	Khome = KF | 0x0D, Kup = KF | 0x0E, Kdown = Spec | 0x00,
	Kpgup = KF | 0x0F, Kprint = KF | 0x10, Kleft = KF | 0x11,
	Kright = KF | 0x12, Kpgdown = KF | 0x13, Kins = KF | 0x14,
	Kend = KF | 0x18, Kscroll = KF | 0x19,
	Kbs = 0x08, Kdel = 0x7f, Kesc = 0x1b, Keof = 0x04,
};

/* US layout: unshifted and shifted characters by key code */
static const char kmap[][2] = {
	[KEY_1] = "1!", [KEY_2] = "2@", [KEY_3] = "3#", [KEY_4] = "4$",
	[KEY_5] = "5%", [KEY_6] = "6^", [KEY_7] = "7&", [KEY_8] = "8*",
	[KEY_9] = "9(", [KEY_0] = "0)", [KEY_MINUS] = "-_",
	[KEY_EQUAL] = "=+", [KEY_TAB] = "\t\t",
	[KEY_Q] = "qQ", [KEY_W] = "wW", [KEY_E] = "eE", [KEY_R] = "rR",
	[KEY_T] = "tT", [KEY_Y] = "yY", [KEY_U] = "uU", [KEY_I] = "iI",
	[KEY_O] = "oO", [KEY_P] = "pP", [KEY_LEFTBRACE] = "[{",
	[KEY_RIGHTBRACE] = "]}", [KEY_ENTER] = "\n\n",
	[KEY_A] = "aA", [KEY_S] = "sS", [KEY_D] = "dD", [KEY_F] = "fF",
	[KEY_G] = "gG", [KEY_H] = "hH", [KEY_J] = "jJ", [KEY_K] = "kK",
	[KEY_L] = "lL", [KEY_SEMICOLON] = ";:", [KEY_APOSTROPHE] = "'\"",
	[KEY_GRAVE] = "`~", [KEY_BACKSLASH] = "\\|",
	[KEY_Z] = "zZ", [KEY_X] = "xX", [KEY_C] = "cC", [KEY_V] = "vV",
	[KEY_B] = "bB", [KEY_N] = "nN", [KEY_M] = "mM", [KEY_COMMA] = ",<",
	[KEY_DOT] = ".>", [KEY_SLASH] = "/?", [KEY_SPACE] = "  ",
	[KEY_KPASTERISK] = "**", [KEY_KPMINUS] = "--", [KEY_KPPLUS] = "++",
	[KEY_KPSLASH] = "//", [KEY_KPENTER] = "\n\n", [KEY_KPDOT] = "..",
	[KEY_KP0] = "00", [KEY_KP1] = "11", [KEY_KP2] = "22", [KEY_KP3] = "33",
	[KEY_KP4] = "44", [KEY_KP5] = "55", [KEY_KP6] = "66", [KEY_KP7] = "77",
	[KEY_KP8] = "88", [KEY_KP9] = "99",
};

static int special(unsigned int code)
{
	switch (code) {
	case KEY_ESC:		return Kesc;
	case KEY_BACKSPACE:	return Kbs;
	case KEY_DELETE:	return Kdel;
	case KEY_UP:		return Kup;
	case KEY_DOWN:		return Kdown;
	case KEY_LEFT:		return Kleft;
	case KEY_RIGHT:		return Kright;
	case KEY_HOME:		return Khome;
	case KEY_END:		return Kend;
	case KEY_PAGEUP:	return Kpgup;
	case KEY_PAGEDOWN:	return Kpgdown;
	case KEY_INSERT:	return Kins;
	case KEY_SYSRQ:		return Kprint;
	case KEY_SCROLLLOCK:	return Kscroll;
	}
	if (code >= KEY_F1 && code <= KEY_F10)
		return KF | (code - KEY_F1 + 1);
	if (code == KEY_F11 || code == KEY_F12)
		return KF | (code - KEY_F11 + 11);
	return 0;
}

static DEFINE_SPINLOCK(kbd_lock);
static DECLARE_WAIT_QUEUE_HEAD(kbd_wq);
static DEFINE_KFIFO(kbd_fifo, u8, 4096);	/* bytes ready for readers */
static char line[1024];				/* cooked mode line */
static int linelen;
static bool shift, ctrl, caps, eof;
static int nopen;
static LIST_HEAD(kbd_handles);
static DEFINE_MUTEX(kbd_grab_lock);

struct kbd_handle {
	struct input_handle	handle;
	struct list_head	list;
	bool			grabbed;
};

static int rune_to_utf8(unsigned int r, char *u)
{
	if (r < 0x80) {
		u[0] = r;
		return 1;
	}
	if (r < 0x800) {
		u[0] = 0xc0 | r >> 6;
		u[1] = 0x80 | (r & 0x3f);
		return 2;
	}
	u[0] = 0xe0 | r >> 12;
	u[1] = 0x80 | ((r >> 6) & 0x3f);
	u[2] = 0x80 | (r & 0x3f);
	return 3;
}

/* called with kbd_lock held */
static void kbd_rune(unsigned int r)
{
	char u[4];
	int n = rune_to_utf8(r, u);

	if (atomic_read(&p9_cons_raw)) {
		kfifo_in(&kbd_fifo, u, n);
		return;
	}
	switch (r) {
	case Kbs:				/* erase a rune */
		while (linelen > 0 && (line[--linelen] & 0xc0) == 0x80)
			;
		return;
	case 0x15:				/* ^U: erase the line */
		linelen = 0;
		return;
	case Keof:
		kfifo_in(&kbd_fifo, line, linelen);
		if (!linelen)
			eof = true;
		linelen = 0;
		return;
	}
	if (linelen + n < sizeof(line)) {
		memcpy(line + linelen, u, n);
		linelen += n;
	}
	if (r == '\n') {
		kfifo_in(&kbd_fifo, line, linelen);
		linelen = 0;
	}
}

static void kbd_event(struct input_handle *handle, unsigned int type,
		      unsigned int code, int value)
{
	struct kbd_handle *h = container_of(handle, struct kbd_handle, handle);
	struct input_dev *dev = handle->dev;
	unsigned long flags;
	unsigned int r = 0;

	/*
	 * A grab takes all of a device's events, so the pointer of a
	 * combined keyboard and mouse (a wireless receiver, a laptop)
	 * would stop: hand its events on to the mouse.
	 */
	if (h->grabbed && (test_bit(EV_REL, dev->evbit) ||
			   test_bit(EV_ABS, dev->evbit)) &&
	    (type != EV_KEY || (code >= BTN_MISC && code < KEY_OK))) {
		mouse_input(dev, type, code, value);
		return;
	}
	if (type != EV_KEY)
		return;
	spin_lock_irqsave(&kbd_lock, flags);
	switch (code) {
	case KEY_LEFTSHIFT:
	case KEY_RIGHTSHIFT:
		shift = value;
		goto out;
	case KEY_LEFTCTRL:
	case KEY_RIGHTCTRL:
		ctrl = value;
		goto out;
	case KEY_CAPSLOCK:
		if (value == 1)
			caps = !caps;
		goto out;
	}
	if (!value)			/* key up */
		goto out;
	if (code < ARRAY_SIZE(kmap) && kmap[code][0]) {
		char c = kmap[code][shift];

		if (caps && c >= 'a' && c <= 'z')
			c -= 'a' - 'A';
		else if (caps && shift && c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		r = c;
		if (ctrl && ((c >= 'a' && c <= 'z') || (c >= '@' && c <= '_')))
			r = c & 0x1f;
	} else {
		r = special(code);
	}
	if (r)
		kbd_rune(r);
out:
	spin_unlock_irqrestore(&kbd_lock, flags);
	if (r)
		wake_up_interruptible(&kbd_wq);
}

/* take the keyboards away from the Linux console while p9cons is open */
static void kbd_grab(bool on)
{
	struct kbd_handle *h;

	list_for_each_entry(h, &kbd_handles, list) {
		if (on && !h->grabbed) {
			h->grabbed = !input_grab_device(&h->handle);
		} else if (!on && h->grabbed) {
			input_release_device(&h->handle);
			h->grabbed = false;
		}
	}
}

static int kbd_connect(struct input_handler *handler, struct input_dev *dev,
		       const struct input_device_id *id)
{
	struct kbd_handle *h;
	int err;

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return -ENOMEM;
	h->handle.dev = dev;
	h->handle.handler = handler;
	h->handle.name = "p9cons";
	err = input_register_handle(&h->handle);
	if (err)
		goto err_free;
	err = input_open_device(&h->handle);
	if (err)
		goto err_unregister;
	mutex_lock(&kbd_grab_lock);
	list_add(&h->list, &kbd_handles);
	if (nopen)
		h->grabbed = !input_grab_device(&h->handle);
	mutex_unlock(&kbd_grab_lock);
	return 0;
err_unregister:
	input_unregister_handle(&h->handle);
err_free:
	kfree(h);
	return err;
}

static void kbd_disconnect(struct input_handle *handle)
{
	struct kbd_handle *h = container_of(handle, struct kbd_handle, handle);

	mutex_lock(&kbd_grab_lock);
	list_del(&h->list);
	if (h->grabbed)
		input_release_device(handle);
	mutex_unlock(&kbd_grab_lock);
	input_close_device(handle);
	input_unregister_handle(handle);
	kfree(h);
}

static const struct input_device_id kbd_ids[] = {
	{ .flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_KEYBIT,
	  .evbit = { BIT_MASK(EV_KEY) },
	  .keybit = { [BIT_WORD(KEY_A)] = BIT_MASK(KEY_A) } },
	{ },
};

static struct input_handler kbd_handler = {
	.event		= kbd_event,
	.connect	= kbd_connect,
	.disconnect	= kbd_disconnect,
	.name		= "p9cons",
	.id_table	= kbd_ids,
};

static int p9cons_open(struct inode *inode, struct file *f)
{
	mutex_lock(&kbd_grab_lock);
	if (nopen++ == 0)
		kbd_grab(true);
	mutex_unlock(&kbd_grab_lock);
	return 0;
}

static int p9cons_release(struct inode *inode, struct file *f)
{
	mutex_lock(&kbd_grab_lock);
	if (--nopen == 0)
		kbd_grab(false);
	mutex_unlock(&kbd_grab_lock);
	return 0;
}

static ssize_t p9cons_read(struct file *f, char __user *buf, size_t n,
			   loff_t *pos)
{
	unsigned int copied;
	u8 tmp[256];

	if (!n)
		return 0;
	if (wait_event_interruptible(kbd_wq, !kfifo_is_empty(&kbd_fifo) ||
				     READ_ONCE(eof)))
		return -ERESTARTSYS;
	spin_lock_irq(&kbd_lock);
	if (kfifo_is_empty(&kbd_fifo) && eof) {
		eof = false;
		spin_unlock_irq(&kbd_lock);
		return 0;
	}
	copied = kfifo_out(&kbd_fifo, tmp, min(n, sizeof(tmp)));
	spin_unlock_irq(&kbd_lock);
	return copy_to_user(buf, tmp, copied) ? -EFAULT : copied;
}

static ssize_t p9cons_write(struct file *f, const char __user *buf, size_t n,
			    loff_t *pos)
{
	return n;
}

static const struct file_operations p9cons_fops = {
	.owner = THIS_MODULE, .open = p9cons_open, .release = p9cons_release,
	.read = p9cons_read, .write = p9cons_write, .llseek = noop_llseek,
};

static struct miscdevice p9cons_dev = {
	.minor = MISC_DYNAMIC_MINOR, .name = "p9cons", .fops = &p9cons_fops,
	.mode = 0666,
};

int kbd_init(void)
{
	int err = misc_register(&p9cons_dev);

	if (err)
		return err;
	err = input_register_handler(&kbd_handler);
	if (err)
		misc_deregister(&p9cons_dev);
	return err;
}

void kbd_exit(void)
{
	input_unregister_handler(&kbd_handler);
	misc_deregister(&p9cons_dev);
}
