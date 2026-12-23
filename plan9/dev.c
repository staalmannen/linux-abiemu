// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - kernel device names (#c, #e, ...) and #c/drivers
 *
 * #X[spec][/path] names device X directly, as /lib/namespace binds them
 * (bind #c /dev).  Here each device lives at a place in the root
 * (abiemu-chroot puts them there), so the name is rewritten to that
 * place.  #| and #M are left to bind and mount.
 *
 * #c/cons is the machine's console, which is not /dev/cons: in a rio
 * window or a terminal session /dev/cons is that window, and syslog
 * writes to #c/cons to reach the console instead.  It is the Linux
 * console here.
 *
 * #c/drivers lists the devices, and "chdev" written to it takes some
 * away for good, as 9front's sandboxing does (chdev in a name space
 * file, see namespace(6)):
 *
 *	chdev & devs	keep only devs
 *	chdev &~ devs	take devs away
 *	chdev ~		take all away
 *
 * A device taken away can no longer be named with #: that fails with
 * "mount/attach disallowed", as does mount once #M is gone.  What is
 * already bound stays.
 *
 * Plan 9 keeps the mask in the name space group, which every process
 * forked without RFNAMEG shares: rc's echo, a process of its own, can
 * write chdev for the shell.  Here each process has a mask, which its
 * children inherit, and chdev adds to the masks of all processes in the
 * writer's mount name space.  A mask is kept by tgid together with the
 * process's start time, so an entry left behind by a dead process does
 * not apply to the next one with its pid.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/xarray.h>
#include <linux/rcupdate.h>
#include <linux/uaccess.h>
#include <linux/nsproxy.h>
#include <linux/mutex.h>
#include <linux/sched/signal.h>

#include "plan9.h"

static const struct {
	const char	*dev;		/* the rune, UTF-8 */
	const char	*dir;		/* where it is, NULL: bind/mount do it */
	const char	*name;		/* as #c/drivers lists it */
} p9_devs[] = {
	{ "/",		"/",	 "root" },
	{ "c",		"/dev",	 "cons" },	/* cons, time, pid, user, ... */
	{ "d",		"/fd",	 "dup" },
	{ "e",		"/env",	 "env" },
	{ "p",		"/proc", "proc" },
	{ "s",		"/srv",	 "srv" },
	{ "I",		"/net",	 "ip" },
	{ "a",		"/net",	 "tls" },
	{ "i",		"/dev",	 "draw" },
	{ "m",		"/dev",	 "mouse" },	/* mouse, cursor */
	{ "\xc2\xa4",	"/dev",	 "cap" },	/* ¤: caphash, capuse */
	{ "\xcf\x83",	"/shr",	 "shr" },	/* σ; σc: /dev/p9shr (shr.c) */
	{ "|",		NULL,	 "pipe" },
	{ "M",		NULL,	 "mnt" },
};
#define P9_DEVS_ALL	((1UL << ARRAY_SIZE(p9_devs)) - 1)

struct devmask {
	u64		start;		/* the process's start time */
	unsigned long	mask;		/* bit k: p9_devs[k] taken away */
	struct rcu_head	rcu;
};

static DEFINE_XARRAY(p9_devmasks);
static DEFINE_MUTEX(p9_chdev_lock);	/* chdev writers, one at a time */

/* the device whose rune starts @s (its length in *@n), or -1 */
static int dev_index(const char *s, unsigned int *n)
{
	unsigned int k, l;

	l = (*s & 0xe0) == 0xc0 ? 2 : (*s & 0xf0) == 0xe0 ? 3 :
	    (*s & 0xf8) == 0xf0 ? 4 : 1;
	if (n)
		*n = l;
	for (k = 0; k < ARRAY_SIZE(p9_devs); k++)
		if (strlen(p9_devs[k].dev) == l && !strncmp(s, p9_devs[k].dev, l))
			return k;
	return -1;
}

static unsigned long mask_of(struct task_struct *t)
{
	struct devmask *m;
	unsigned long mask = 0;

	rcu_read_lock();
	m = xa_load(&p9_devmasks, task_tgid_nr(t));
	if (m && m->start == t->group_leader->start_time)
		mask = m->mask;
	rcu_read_unlock();
	return mask;
}

static int mask_set(struct task_struct *t, unsigned long mask, gfp_t gfp)
{
	struct devmask *m = NULL, *old;

	if (mask) {
		m = kmalloc(sizeof(*m), gfp);
		if (!m)
			return -ENOMEM;
		m->start = t->group_leader->start_time;
		m->mask = mask;
		old = xa_store(&p9_devmasks, task_tgid_nr(t), m, gfp);
		if (xa_is_err(old)) {
			kfree(m);
			return xa_err(old);
		}
	} else {
		old = xa_erase(&p9_devmasks, task_tgid_nr(t));
	}
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

bool p9_dev_masked(const char *dev)
{
	int k = dev_index(dev, NULL);

	return k >= 0 && (mask_of(current) & BIT(k));
}

/* a Plan 9 fork: the child gets the parent's mask (or none) */
void p9_devmask_fork(struct task_struct *child)
{
	unsigned long mask = mask_of(current);

	if (mask || xa_load(&p9_devmasks, task_tgid_nr(child)))
		mask_set(child, mask, GFP_ATOMIC);
}

void p9_devmask_exit(void)
{
	struct devmask *m;
	unsigned long i;

	xa_for_each(&p9_devmasks, i, m)
		kfree(m);
	xa_destroy(&p9_devmasks);
}

/* #c/drivers: the devices not taken away, "#X name" a line */
int p9_drivers_read(char *buf, size_t n)
{
	unsigned long mask = mask_of(current);
	unsigned int k;
	int len = 0;

	for (k = 0; k < ARRAY_SIZE(p9_devs); k++)
		if (!(mask & BIT(k)))
			len += scnprintf(buf + len, n - len, "#%s %s\n",
					 p9_devs[k].dev, p9_devs[k].name);
	return len;
}

static struct mnt_namespace *mnt_ns_of(struct task_struct *t)
{
	struct mnt_namespace *ns = NULL;

	task_lock(t);
	if (t->nsproxy)
		ns = t->nsproxy->mnt_ns;
	task_unlock(t);
	return ns;
}

/* add @add to the mask of every process in our mount name space */
static int mask_add_ns(unsigned long add)
{
	struct mnt_namespace *ns = mnt_ns_of(current);
	struct task_struct *p, **ts;
	int n = 0, max = 0, i, err;

	rcu_read_lock();
	for_each_process(p)
		max++;
	rcu_read_unlock();
	max += 32;			/* a few forked meanwhile */
	ts = kvmalloc_array(max, sizeof(*ts), GFP_KERNEL);
	if (!ts)
		return -ENOMEM;
	rcu_read_lock();
	for_each_process(p) {
		if (n == max)
			break;
		if (p != current->group_leader && mnt_ns_of(p) != ns)
			continue;
		get_task_struct(p);
		ts[n++] = p;
	}
	rcu_read_unlock();
	err = 0;
	mutex_lock(&p9_chdev_lock);
	for (i = 0; i < n; i++) {
		if (!err && !(ts[i]->flags & PF_EXITING))
			err = mask_set(ts[i], mask_of(ts[i]) | add, GFP_KERNEL);
		put_task_struct(ts[i]);
	}
	mutex_unlock(&p9_chdev_lock);
	kvfree(ts);
	return err;
}

/* the devices named in @s */
static unsigned long devs_of(const char *s)
{
	unsigned long m = 0;
	unsigned int n;
	int k;

	while (*s) {
		k = dev_index(s, &n);
		if (k >= 0)
			m |= BIT(k);
		while (n-- && *s)
			s++;
	}
	return m;
}

/* "chdev & devs", "chdev &~ devs" or "chdev ~"; a mask only grows */
int p9_drivers_write(char *msg)
{
	char *f[4], *p = strim(msg);
	unsigned long add;
	int nf = 0;

	while (nf < ARRAY_SIZE(f) && (f[nf] = strsep(&p, " \t")) != NULL)
		if (*f[nf])
			nf++;
	if (nf < 2 || strcmp(f[0], "chdev"))
		return -EINVAL;
	if (!strcmp(f[1], "~") && nf == 2)
		add = P9_DEVS_ALL;
	else if (!strcmp(f[1], "&") && nf == 3)
		add = P9_DEVS_ALL & ~devs_of(f[2]);
	else if (!strcmp(f[1], "&~") && nf == 3)
		add = devs_of(f[2]);
	else
		return -EINVAL;
	return mask_add_ns(add);
}

/*
 * The path argument @i of the call: #X... to where X is.  unmount of a
 * bare #X is allowed when X is taken away, as on Plan 9: it walks
 * nothing.
 */
long p9_devpath(struct abi_ctx *ctx, int i)
{
	char *name, *p, *out;
	char __user *g;
	unsigned int n;
	unsigned int c;
	bool ctl;
	int k;

	if (!ctx->args[i])
		return 0;
	if (get_user(c, (const u8 __user *)ctx->args[i]) || c != '#')
		return 0;
	name = strndup_user((const char __user *)ctx->args[i], PATH_MAX);
	if (IS_ERR(name))
		return 0;
	p = name + 1;
	k = *p ? dev_index(p, &n) : -1;
	if (k < 0) {
		kfree(name);
		return 0;
	}
	if ((mask_of(current) & BIT(k)) &&
	    !(ctx->nr == PLAN9_SYS_unmount && !p[n])) {
		kfree(name);
		return p9_error(ctx, "mount/attach disallowed");
	}
	if (!p9_devs[k].dir) {
		kfree(name);
		return 0;
	}
	/* skip the spec (#I0, #s$spec): the rest starts at the slash */
	p += n;
	ctl = !strcmp(p9_devs[k].name, "shr") && *p == 'c';
	while (*p && *p != '/')
		p++;
	if (ctl)			/* #σc, shr's control tree */
		out = kasprintf(GFP_KERNEL, "/dev/p9shr%s", p);
	else if (!strcmp(p9_devs[k].dir, "/"))
		out = kstrdup(*p ? p : "/", GFP_KERNEL);
	else if (p9_devs[k].dev[0] == 'c' && !strcmp(p, "/cons"))
		out = kstrdup("/dev/console", GFP_KERNEL);
	else
		out = kasprintf(GFP_KERNEL, "%s%s", p9_devs[k].dir, p);
	kfree(name);
	if (!out)
		return 0;
	g = abi_gap_str(ctx, out);
	kfree(out);
	if (g)
		ctx->args[i] = (unsigned long)g;
	return 0;
}
