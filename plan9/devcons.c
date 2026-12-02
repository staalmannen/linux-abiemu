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
 *	consctl		writes are accepted and ignored
 */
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

#include "plan9.h"

static char *user = "glenda";
module_param(user, charp, 0644);
MODULE_PARM_DESC(user, "the Plan 9 user name in /dev/user and /dev/hostowner");

enum { C_BINTIME, C_TIME, C_PID, C_PPID, C_USER, C_HOSTOWNER, C_SYSNAME,
       C_CPUTIME, C_OSVERSION, C_CONSCTL, NCONS };

static const char *const cons_names[NCONS] = {
	"p9bintime", "p9time", "p9pid", "p9ppid", "p9user", "p9hostowner",
	"p9sysname", "p9cputime", "p9osversion", "p9consctl",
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
				ns / NSEC_PER_SEC, ns, get_jiffies_64(), HZ);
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
static ssize_t cons_write(struct file *f, const char __user *buf, size_t n,
			  loff_t *pos)
{
	return cons_which(f) == C_CONSCTL ? n : -EPERM;
}

static const struct file_operations cons_fops = {
	.owner	= THIS_MODULE,
	.read	= cons_read,
	.write	= cons_write,
	.llseek	= default_llseek,
};

int p9_devcons_init(void)
{
	int i, err;

	for (i = 0; i < NCONS; i++) {
		cons_dev[i] = (struct miscdevice){
			.minor = MISC_DYNAMIC_MINOR, .name = cons_names[i],
			.fops = &cons_fops,
			.mode = i == C_CONSCTL ? 0666 : 0444,
		};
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

	for (i = 0; i < NCONS; i++)
		misc_deregister(&cons_dev[i]);
}
