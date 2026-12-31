// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - keep the error strings of 9P servers
 *
 * Plan 9 programs see the exact string a file server put in its
 * Rerror ("window deleted", "no such message", ...), and some of
 * them compare it.  Linux's 9P client turns the string into an errno
 * in p9_errstr2errno() and throws the text away: anything it does not
 * know becomes ESERVERFAULT.  A kprobe on that function keeps the
 * text, for the calling task, until its system call returns; the
 * error then reported to the Plan 9 program is the server's own.
 *
 * Errors are rare, so a small table under a spinlock does.
 */
#include <linux/kprobes.h>
#include <linux/kmod.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/string.h>

#include "plan9.h"

#define P9_NERRSAVE	16

struct p9_errsave {
	pid_t	pid;		/* 0: free */
	char	str[P9_ERRMAX];
};

static struct p9_errsave p9_errtab[P9_NERRSAVE];
static DEFINE_SPINLOCK(p9_errtab_lock);
static atomic_t p9_errtab_used = ATOMIC_INIT(0);
static unsigned int p9_errtab_next;
static bool p9_errprobe_on;

/* keep s (len bytes) as the current task's error string */
static void p9_errsave_put(const char *s, int len)
{
	struct p9_errsave *e = NULL;
	unsigned long flags;
	pid_t pid = current->pid;
	int i;

	len = min(len, P9_ERRMAX - 1);

	spin_lock_irqsave(&p9_errtab_lock, flags);
	for (i = 0; i < P9_NERRSAVE; i++)
		if (p9_errtab[i].pid == pid) {
			e = &p9_errtab[i];
			break;
		}
	if (!e) {
		for (i = 0; i < P9_NERRSAVE; i++)
			if (!p9_errtab[i].pid) {
				e = &p9_errtab[i];
				break;
			}
		if (!e)		/* full: reuse the oldest-ish slot */
			e = &p9_errtab[p9_errtab_next++ % P9_NERRSAVE];
		else
			atomic_inc(&p9_errtab_used);
		e->pid = pid;
	}
	memcpy(e->str, s, len);
	e->str[len] = '\0';
	spin_unlock_irqrestore(&p9_errtab_lock, flags);
}

/* the first arguments of a probed kernel function (mips has no helper) */
#ifdef CONFIG_MIPS
#define regs_get_kernel_argument(regs, n)	((regs)->regs[4 + (n)])
#elif !defined(CONFIG_KPROBES)
/* (no kprobes, m68k: the probe is never registered) */
#define regs_get_kernel_argument(regs, n)	0UL
#endif

/* p9_errstr2errno(char *errstr, int len) */
static int p9_errprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	const char *s = (const char *)regs_get_kernel_argument(regs, 0);
	int len = (int)regs_get_kernel_argument(regs, 1);

	if (s && len > 0 && current->mm)
		p9_errsave_put(s, len);
	return 0;
}

/*
 * For the kernel's own Plan 9 devices (abi_p9net's /net/tls): the
 * error string the current system call should report, if it fails.
 */
void p9_errsave_set(const char *s)
{
	if (s && *s && current->mm)
		p9_errsave_put(s, strlen(s));
}
EXPORT_SYMBOL_GPL(p9_errsave_set);

static struct kprobe p9_errprobe = {
	.symbol_name	= "p9_errstr2errno",
	.pre_handler	= p9_errprobe_pre,
};

/*
 * Take the string saved for the current task, if any.  With buf NULL
 * it is only dropped (at the start of a system call, so a string from
 * an earlier call that succeeded is never reported).
 */
bool p9_errsave_take(char *buf, size_t n)
{
	pid_t pid = current->pid;
	unsigned long flags;
	bool found = false;
	int i;

	if (!atomic_read(&p9_errtab_used))
		return false;
	spin_lock_irqsave(&p9_errtab_lock, flags);
	for (i = 0; i < P9_NERRSAVE; i++) {
		if (p9_errtab[i].pid != pid)
			continue;
		if (buf)
			strscpy(buf, p9_errtab[i].str, n);
		p9_errtab[i].pid = 0;
		atomic_dec(&p9_errtab_used);
		found = true;
		break;
	}
	spin_unlock_irqrestore(&p9_errtab_lock, flags);
	return found;
}

/* Is a server error string waiting for the current task? */
bool p9_errsave_pending(void)
{
	pid_t pid = current->pid;
	unsigned long flags;
	bool found = false;
	int i;

	if (!atomic_read(&p9_errtab_used))
		return false;
	spin_lock_irqsave(&p9_errtab_lock, flags);
	for (i = 0; i < P9_NERRSAVE; i++)
		if (p9_errtab[i].pid == pid)
			found = true;
	spin_unlock_irqrestore(&p9_errtab_lock, flags);
	return found;
}

void p9_errsave_init(void)
{
	int err;

	/* the probe needs the 9P client loaded */
	request_module("9pnet");
	err = register_kprobe(&p9_errprobe);
	if (err) {
		pr_info("abi_plan9: 9P error strings not kept (%d)\n", err);
		return;
	}
	p9_errprobe_on = true;
}

void p9_errsave_exit(void)
{
	if (p9_errprobe_on)
		unregister_kprobe(&p9_errprobe);
	p9_errprobe_on = false;
}
