// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - the files of the Plan 9 console device (#c)
 *
 * Modern Plan 9 C libraries learn the time, their pid and the user
 * from these files.  They are misc devices named p9<file>;
 * abiemu-chroot links them into the Plan 9 /dev.  Glendix started the
 * same way with /dev/pid.
 *
 *	bintime		8 byte big endian nanoseconds (+ ticks, + hz)
 *	time		"sec nsec ticks hz"
 *	pid, ppid	"%11d "
 *	user, hostowner	the name given by the module parameter "user"
 *	sysname		the host name
 *	cputime		6 times in ms
 *	osversion	"2000"
 *	consctl		rawon/rawoff, see consctl_raw()
 *	caphash		factotum writes the SHA1 HMAC of each capability
 *	capuse		"from@to@key" there switches the writer to user "to"
 *	drivers		the devices; "chdev" takes some away (dev.c)
 *
 * The Plan 9 user is the module parameter "user" until a process
 * changes it through capuse (auth_chuid, as tlssrv -a and rcpu's server
 * do); the new name is the process's own and is inherited over fork.
 * It is only the Plan 9 name: the Linux uid stays the same.
 */
#include <linux/math64.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/timekeeping.h>
#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/sched/cputime.h>
#include <linux/sched/signal.h>

#include <linux/slab.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/termios.h>
#include <asm/ioctls.h>
#include <linux/xarray.h>
#include <linux/rcupdate.h>
#include <crypto/sha1.h>
#include <crypto/utils.h>

#include "plan9.h"

static char *user = "glenda";
module_param(user, charp, 0644);
MODULE_PARM_DESC(user, "the Plan 9 user name in /dev/user and /dev/hostowner");

/*
 * Users set through capuse, by tgid.  An entry belongs to the process
 * that started at @start; one left behind by a dead process whose pid
 * was reused is ignored (and replaced at the next fork or capuse).
 */
struct p9user {
	struct rcu_head	rcu;
	u64		start;
	char		name[P9_USERMAX];
};
static DEFINE_XARRAY(p9_users);

static u64 proc_start(struct task_struct *t)
{
	return t->group_leader->start_boottime;
}

const char *p9_task_user(struct task_struct *t, char *buf)
{
	struct p9user *u;

	rcu_read_lock();
	u = xa_load(&p9_users, task_tgid_nr(t));
	if (u && u->start == proc_start(t))
		strscpy(buf, u->name, P9_USERMAX);
	else
		strscpy(buf, user, P9_USERMAX);
	rcu_read_unlock();
	return buf;
}

const char *p9_user(char *buf)
{
	return p9_task_user(current, buf);
}

static int p9_user_store(struct task_struct *t, const char *name)
{
	struct p9user *u = kzalloc(sizeof(*u), GFP_ATOMIC), *old;

	if (!u)
		return -ENOMEM;
	u->start = proc_start(t);
	strscpy(u->name, name, sizeof(u->name));
	old = xa_store(&p9_users, task_tgid_nr(t), u, GFP_ATOMIC);
	if (xa_is_err(old)) {
		kfree(u);
		return xa_err(old);
	}
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

/* a new process inherits its parent's user (called from fork_task) */
void p9_user_fork(struct task_struct *child)
{
	struct p9user *u;
	char name[P9_USERMAX];
	bool set = false;

	if (child->tgid == current->tgid)
		return;
	rcu_read_lock();
	u = xa_load(&p9_users, task_tgid_nr(current));
	if (u && u->start == proc_start(current)) {
		strscpy(name, u->name, sizeof(name));
		set = true;
	}
	rcu_read_unlock();
	if (set)
		p9_user_store(child, name);
	else {
		u = xa_erase(&p9_users, task_tgid_nr(child));
		if (u)
			kfree_rcu(u, rcu);
	}
}

/*
 * caphash: the hashes factotum has handed out, used at most once.
 * Plan 9 keeps them until used; we keep the newest Maxcaps.
 */
#define MAXCAPS	128
static u8 caps[MAXCAPS][SHA1_DIGEST_SIZE];
static unsigned int ncaps, capnext;
static DEFINE_SPINLOCK(caplock);

/* only the host owner (root here) may hand out capabilities */
static int caphash_fopen(struct inode *ino, struct file *f)
{
	return capable(CAP_SYS_ADMIN) ? 0 : -EPERM;
}

static ssize_t caphash_write(struct file *f, const char __user *buf,
			     size_t n, loff_t *pos)
{
	u8 h[SHA1_DIGEST_SIZE];

	if (n < sizeof(h))
		return -EINVAL;
	if (copy_from_user(h, buf, sizeof(h)))
		return -EFAULT;
	spin_lock(&caplock);
	memcpy(caps[capnext], h, sizeof(h));
	capnext = (capnext + 1) % MAXCAPS;
	if (ncaps < MAXCAPS)
		ncaps++;
	spin_unlock(&caplock);
	memzero_explicit(h, sizeof(h));
	return n;
}

static bool cap_take(const u8 *h)
{
	unsigned int i, j;
	bool found = false;

	spin_lock(&caplock);
	for (i = 0; i < ncaps; i++) {
		j = (capnext + MAXCAPS - 1 - i) % MAXCAPS;
		if (!crypto_memneq(caps[j], h, SHA1_DIGEST_SIZE)) {
			/* move the oldest one into the hole */
			unsigned int last = (capnext + MAXCAPS - ncaps) % MAXCAPS;

			memcpy(caps[j], caps[last], SHA1_DIGEST_SIZE);
			memzero_explicit(caps[last], SHA1_DIGEST_SIZE);
			ncaps--;
			found = true;
			break;
		}
	}
	spin_unlock(&caplock);
	return found;
}

static ssize_t capuse_write(struct file *f, const char __user *buf,
			    size_t n, loff_t *pos)
{
	char *cp, *key, *from, *to, me[P9_USERMAX];
	u8 h[SHA1_DIGEST_SIZE];
	ssize_t ret;

	if (n >= 1024)
		return -E2BIG;
	cp = memdup_user_nul(buf, n);
	if (IS_ERR(cp))
		return PTR_ERR(cp);
	ret = -EINVAL;
	from = cp;
	key = strrchr(cp, '@');
	if (!key) {
		p9_errsave_set("read or write too short");
		goto out;
	}
	*key++ = 0;
	hmac_sha1_usingrawkey(key, strlen(key), from, strlen(from), h);
	to = strchr(from, '@');
	if (!to) {
		to = from;
	} else {
		*to++ = 0;
		if (strcmp(from, p9_user(me))) {
			p9_errsave_set("capability must match user");
			goto out;
		}
	}
	if (!*to || strlen(to) >= P9_USERMAX || !cap_take(h)) {
		char err[128];

		snprintf(err, sizeof(err), "invalid capability %s@%s", from, key);
		p9_errsave_set(err);
		ret = -EPERM;
		goto out;
	}
	ret = p9_user_store(current, to);
	if (!ret)
		ret = n;
out:
	memzero_explicit(h, sizeof(h));
	kfree_sensitive(cp);
	return ret;
}

static const struct file_operations caphash_fops = {
	.owner	= THIS_MODULE,
	.open	= caphash_fopen,
	.write	= caphash_write,
	.llseek	= noop_llseek,
};

static const struct file_operations capuse_fops = {
	.owner	= THIS_MODULE,
	.write	= capuse_write,
	.llseek	= noop_llseek,
};

/* drivers: the devices, and chdev (dev.c) */
static ssize_t drivers_read(struct file *f, char __user *buf, size_t n,
			    loff_t *pos)
{
	char s[512];
	int len = p9_drivers_read(s, sizeof(s));

	return simple_read_from_buffer(buf, n, pos, s, len);
}

static ssize_t drivers_write(struct file *f, const char __user *buf,
			     size_t n, loff_t *pos)
{
	char *msg;
	int err;

	if (n > 256)
		return -EINVAL;
	msg = memdup_user_nul(buf, n);
	if (IS_ERR(msg))
		return PTR_ERR(msg);
	err = p9_drivers_write(msg);
	kfree(msg);
	return err ? err : n;
}

static const struct file_operations drivers_fops = {
	.owner	= THIS_MODULE,
	.read	= drivers_read,
	.write	= drivers_write,
	.llseek	= default_llseek,
};

enum { C_BINTIME, C_TIME, C_PID, C_PPID, C_USER, C_HOSTOWNER, C_SYSNAME,
       C_CPUTIME, C_OSVERSION, C_CONSCTL, C_CAPHASH, C_CAPUSE, C_DRIVERS, NCONS };

static const char *const cons_names[NCONS] = {
	"p9bintime", "p9time", "p9pid", "p9ppid", "p9user", "p9hostowner",
	"p9sysname", "p9cputime", "p9osversion", "p9consctl",
	"p9caphash", "p9capuse", "p9drivers",
};

static struct miscdevice cons_dev[NCONS];

static int cons_which(struct file *f)
{
	struct miscdevice *m = f->private_data;

	return m - cons_dev;
}

static ssize_t cons_read(struct file *f, char __user *buf, size_t n,
			 loff_t *pos)
{
	char s[160];
	int len = 0;
	u64 ns = ktime_get_real_ns();
	pid_t ppid;

	switch (cons_which(f)) {
	case C_BINTIME: {
		u8 b[24];
		u64 v[3] = { ns, get_jiffies_64(), HZ };
		int i, j;

		/* bintime is read with pread at offset 0 */
		for (i = 0; i < 3; i++)
			for (j = 0; j < 8; j++)
				b[8 * i + j] = v[i] >> (56 - 8 * j);
		len = min_t(size_t, n, sizeof(b));
		return copy_to_user(buf, b, len) ? -EFAULT : len;
	}
	case C_TIME:
		len = scnprintf(s, sizeof(s), "%12llu %21llu %21llu %21u ",
				div_u64(ns, NSEC_PER_SEC), ns, get_jiffies_64(), HZ);
		break;
	case C_PID:
		len = scnprintf(s, sizeof(s), "%11d ", task_tgid_vnr(current));
		break;
	case C_PPID:
		rcu_read_lock();
		ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
		rcu_read_unlock();
		len = scnprintf(s, sizeof(s), "%11d ", ppid);
		break;
	case C_USER:
		p9_user(s);
		len = strlen(s);
		break;
	case C_HOSTOWNER:
		len = scnprintf(s, sizeof(s), "%s", user);
		break;
	case C_SYSNAME:
		len = scnprintf(s, sizeof(s), "%s", utsname()->nodename);
		break;
	case C_CPUTIME: {
		u64 ut, st, rt = ktime_to_ms(ktime_get_boottime()) -
			div_u64(current->start_boottime, NSEC_PER_MSEC);

		task_cputime_adjusted(current, &ut, &st);
		len = scnprintf(s, sizeof(s), "%11llu %11llu %11llu %11lu %11lu %11lu ",
				div_u64(ut, NSEC_PER_MSEC), div_u64(st, NSEC_PER_MSEC),
				rt, 0UL, 0UL, 0UL);
		break;
	}
	case C_OSVERSION:
		len = scnprintf(s, sizeof(s), "2000");
		break;
	}
	return simple_read_from_buffer(buf, n, pos, s, len);
}

/* consctl: rawon/rawoff and friends are accepted (see the README) */
static const struct file_operations cons_fops = {
	.owner	= THIS_MODULE,
	.read	= cons_read,
	.llseek	= default_llseek,
};

/*
 * consctl: "rawon" and "rawoff", in effect while the file is open.
 * p9cons (abi_p9draw) follows p9_cons_raw; if /dev/cons is a tty, the
 * tty itself is put into raw mode and restored afterwards.
 */
atomic_t p9_cons_raw = ATOMIC_INIT(0);
EXPORT_SYMBOL_GPL(p9_cons_raw);

struct consctl {
	bool		raw;
	struct file	*tty;
	struct termios	saved;
};

/* TCGETS/TCSETS on @tty through a scratch page of the caller */
static int tty_termios(struct file *tty, unsigned int cmd, struct termios *t)
{
	unsigned long page;
	long err;

	if (!tty->f_op->unlocked_ioctl)
		return -ENOTTY;
	page = vm_mmap(NULL, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(page))
		return page;
	err = -EFAULT;
	if (cmd == TCGETS || !copy_to_user((void __user *)page, t, sizeof(*t)))
		err = tty->f_op->unlocked_ioctl(tty, cmd, page);
	if (!err && cmd == TCGETS &&
	    copy_from_user(t, (void __user *)page, sizeof(*t)))
		err = -EFAULT;
	vm_munmap(page, PAGE_SIZE);
	return err;
}

static void consctl_raw(struct consctl *cc, bool on)
{
	struct termios t;

	if (cc->raw == on)
		return;
	cc->raw = on;
	if (!on) {
		atomic_dec(&p9_cons_raw);
		if (cc->tty) {
			tty_termios(cc->tty, TCSETS, &cc->saved);
			fput(cc->tty);
			cc->tty = NULL;
		}
		return;
	}
	atomic_inc(&p9_cons_raw);
	/* /dev/cons as the caller sees it, in its own root */
	cc->tty = filp_open("/dev/cons", O_RDWR | O_NOCTTY, 0);
	if (IS_ERR(cc->tty)) {
		cc->tty = NULL;
		return;
	}
	if (tty_termios(cc->tty, TCGETS, &cc->saved)) {
		fput(cc->tty);			/* p9cons or a file: no tty */
		cc->tty = NULL;
		return;
	}
	t = cc->saved;
	t.c_lflag &= ~(ICANON | ECHO | ECHONL | ISIG | IEXTEN);
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	tty_termios(cc->tty, TCSETS, &t);
}

static int consctl_open(struct inode *inode, struct file *f)
{
	f->private_data = kzalloc(sizeof(struct consctl), GFP_KERNEL);
	return f->private_data ? 0 : -ENOMEM;
}

static int consctl_release(struct inode *inode, struct file *f)
{
	consctl_raw(f->private_data, false);
	kfree(f->private_data);
	return 0;
}

static ssize_t consctl_write(struct file *f, const char __user *buf, size_t n,
			     loff_t *pos)
{
	char cmd[32];
	size_t len = min(n, sizeof(cmd) - 1);

	if (copy_from_user(cmd, buf, len))
		return -EFAULT;
	cmd[len] = 0;
	strim(cmd);
	if (!strcmp(cmd, "rawon"))
		consctl_raw(f->private_data, true);
	else if (!strcmp(cmd, "rawoff"))
		consctl_raw(f->private_data, false);
	/* holdon, holdoff, winchon... are accepted and ignored */
	return n;
}

static const struct file_operations consctl_fops = {
	.owner	= THIS_MODULE,
	.open	= consctl_open,
	.release = consctl_release,
	.write	= consctl_write,
	.llseek	= noop_llseek,
};

int p9_devcons_init(void)
{
	int i, err;

	for (i = 0; i < NCONS; i++) {
		cons_dev[i] = (struct miscdevice){
			.minor = MISC_DYNAMIC_MINOR, .name = cons_names[i],
			.fops = &cons_fops, .mode = 0444,
		};
		if (i == C_CONSCTL)
			cons_dev[i].fops = &consctl_fops, cons_dev[i].mode = 0666;
		else if (i == C_CAPHASH)
			cons_dev[i].fops = &caphash_fops, cons_dev[i].mode = 0200;
		else if (i == C_CAPUSE)
			cons_dev[i].fops = &capuse_fops, cons_dev[i].mode = 0222;
		else if (i == C_DRIVERS)
			cons_dev[i].fops = &drivers_fops, cons_dev[i].mode = 0666;
		err = misc_register(&cons_dev[i]);
		if (err) {
			while (i--)
				misc_deregister(&cons_dev[i]);
			return err;
		}
	}
	return 0;
}

void p9_devcons_exit(void)
{
	int i;

	struct p9user *u;
	unsigned long idx;

	for (i = 0; i < NCONS; i++)
		misc_deregister(&cons_dev[i]);
	xa_for_each(&p9_users, idx, u)
		kfree(u);
	xa_destroy(&p9_users);
	memzero_explicit(caps, sizeof(caps));
}
