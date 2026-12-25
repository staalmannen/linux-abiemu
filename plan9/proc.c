// SPDX-License-Identifier: GPL-2.0
/*
 * abi_plan9 - /proc, the process device (#p)
 *
 *	mount -t p9proc none /proc
 *
 * One directory per process (thread group) in the caller's pid
 * namespace, holding the files Plan 9 programs such as ps, kill, slay,
 * pstree and ns read:
 *
 *	status	text, user, state, six times in ms, memory in KB, priorities
 *	args	the arguments, quoted as by %q
 *	note	writing a note posts it (as the matching Linux signal)
 *	notepg	the same, for the whole note group (process group)
 *	ctl	kill, stop, start; the rest is accepted and ignored
 *	noteid	the note group; writing joins one
 *	ppid
 *	fd	the current directory, then one line per descriptor
 *	ns	the name space as bind/mount commands, then "cd dir"
 *
 * Linux processes show up too, as everything shares one kernel.  The
 * name space comes from the target's /proc/N/mountinfo, read through a
 * private procfs instance, so it reflects what the process really sees
 * (paths relative to its root, which is the chroot).  As in Plan 9, fd
 * and ns hand out one line per read().
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_struct.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/cputime.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/mman.h>
#include <linux/sched/coredump.h>
#include <linux/xarray.h>

#include "plan9.h"

#define P9PROC_MAGIC	0x39707263	/* "9prc" */
#define P9PROC_BUF	(16 * 1024)

enum {
	Qdir, Qargs, Qctl, Qfd, Qnote, Qnoteid, Qnotepg, Qns, Qppid, Qstatus,
	Qsegment, Qmem, Qregs, Qkregs, Qfpregs, Qtext, Qwait,
	Qmax	/* at most 32: the inode number has 5 bits for it */
};

static const struct {
	const char	*name;
	umode_t		mode;
	bool		lines;		/* one line per read() */
} procfiles[Qmax] = {
	[Qargs]		= { "args",	0644 },
	[Qctl]		= { "ctl",	0222 },
	[Qfd]		= { "fd",	0444, true },
	[Qnote]		= { "note",	0666 },
	[Qnoteid]	= { "noteid",	0644 },
	[Qnotepg]	= { "notepg",	0222 },
	[Qns]		= { "ns",	0444, true },
	[Qppid]		= { "ppid",	0444 },
	[Qstatus]	= { "status",	0444 },
	[Qsegment]	= { "segment",	0444 },
	[Qmem]		= { "mem",	0600 },
	[Qregs]		= { "regs",	0600 },
	[Qkregs]	= { "kregs",	0400 },
	[Qfpregs]	= { "fpregs",	0600 },
	[Qtext]		= { "text",	0400 },
	[Qwait]		= { "wait",	0400 },
};

/* the debugger's files (debug.c), read and written at an offset */
static int dbg_kind(int q)
{
	switch (q) {
	case Qmem:	return P9DBG_MEM;
	case Qregs:	return P9DBG_REGS;
	case Qkregs:	return P9DBG_KREGS;
	case Qfpregs:	return P9DBG_FPREGS;
	case Qtext:	return P9DBG_TEXT;
	}
	return -1;
}

/* inode->i_private: the process; the file is in i_generation */
#define PROC_PID(i)	((struct pid *)(i)->i_private)
#define PROC_Q(i)	((i)->i_generation)

static struct vfsmount *linux_proc;	/* for mountinfo */

static const struct inode_operations proc_root_iops, proc_pid_iops;
static const struct file_operations proc_root_fops, proc_pid_fops,
				    proc_file_fops;

/* ---- helpers ---- */

/*
 * A process that has exited is not in Plan 9's /proc, only its message is
 * kept for wait(); a Linux zombie would look like a live process.
 */
static bool proc_gone(struct task_struct *t)
{
	return t->exit_state && thread_group_empty(t);
}

static struct task_struct *proc_pid_task(struct pid *pid)
{
	struct task_struct *t = get_pid_task(pid, PIDTYPE_TGID);

	if (t && proc_gone(t)) {
		put_task_struct(t);
		t = NULL;
	}
	return t;
}

static bool proc_pid_there(struct pid *pid)
{
	struct task_struct *t;
	bool r;

	rcu_read_lock();
	t = pid_task(pid, PIDTYPE_TGID);
	r = t && !proc_gone(t);
	rcu_read_unlock();
	return r;
}

static struct task_struct *proc_task(struct inode *inode)
{
	return proc_pid_task(PROC_PID(inode));
}

static const char *task_user(struct task_struct *t, char *buf, size_t n)
{
	uid_t uid = from_kuid_munged(current_user_ns(), task_uid(t));

	if (uid == from_kuid_munged(current_user_ns(), current_uid()))
		return p9_task_user(t, buf);
	snprintf(buf, n, "%u", uid);
	return buf;
}

static const char *task_state(struct task_struct *t)
{
	switch (task_state_to_char(t)) {
	case 'R':	return "Running";
	case 'S':	return "Sleep";
	case 'D':	return "Wakeme";
	case 'T':
	case 't':	return "Stopped";
	case 'Z':
	case 'X':	return "Moribund";
	case 'I':	return "Idle";
	}
	return "Ready";
}

/* Plan 9 %q: quote when needed, doubling quotes */
static int quote(char *buf, size_t n, const char *s)
{
	const char *p;
	size_t i = 0;
	bool q = !*s;

	for (p = s; *p; p++)
		if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\'' ||
		    *p == '`' || *p == '^' || *p == '#' || *p == '=' ||
		    *p == ';' || *p == '|' || *p == '&' || *p == '(' ||
		    *p == ')' || *p == '{' || *p == '}' || *p == '<' ||
		    *p == '>' || *p == '$')
			q = true;
	if (!q)
		return scnprintf(buf, n, "%s", s);
#define PUT(c) do { if (i + 1 < n) buf[i++] = (c); } while (0)
	PUT('\'');
	for (p = s; *p; p++) {
		if (*p == '\'')
			PUT('\'');
		PUT(*p);
	}
	PUT('\'');
#undef PUT
	if (n)
		buf[i] = 0;
	return i;
}

static int gen_status(struct task_struct *t, char *buf, size_t n)
{
	char text[TASK_COMM_LEN], ubuf[P9_USERMAX], *c;
	struct task_struct *th;
	u64 ut = 0, st = 0, real, cut, cst, mem = 0;
	struct mm_struct *mm;
	int nice;

	strscpy(text, t->comm, sizeof(text));
	for (c = text; *c; c++)
		if (*c == ' ')
			*c = '_';
	rcu_read_lock();
	for_each_thread(t, th) {
		ut += th->utime;
		st += th->stime;
	}
	rcu_read_unlock();
	cut = t->signal->cutime;
	cst = t->signal->cstime;
	real = ktime_get_boottime_ns() - t->start_boottime;
	mm = get_task_mm(t);
	if (mm) {
		mem = (u64)(get_mm_counter_sum(mm, MM_FILEPAGES) +
			    get_mm_counter_sum(mm, MM_ANONPAGES) +
			    get_mm_counter_sum(mm, MM_SHMEMPAGES))
		      << (PAGE_SHIFT - 10);
		mmput(mm);
	}
	nice = task_nice(t);
	return scnprintf(buf, n,
		"%-27s %-27s %-11s "
		"%11llu %11llu %11llu "
		"%11llu %11llu %11llu "
		"%11llu %11d %11d\n",
		text, task_user(t, ubuf, sizeof(ubuf)), task_state(t),
		div_u64(ut, NSEC_PER_MSEC), div_u64(st, NSEC_PER_MSEC),
		div_u64(real, NSEC_PER_MSEC),
		div_u64(cut, NSEC_PER_MSEC), div_u64(cst, NSEC_PER_MSEC), 0ULL,
		mem, 10 - nice / 2, 10 - nice / 2);
}

/*
 * Text written to args replaces what reading it gives, as on Plan 9
 * (rcpu and rconnect label themselves this way).  By tgid; an entry
 * left by a dead process whose pid was reused is ignored.
 */
struct p9args {
	struct rcu_head	rcu;
	u64		start;
	char		text[];
};
static DEFINE_XARRAY(p9_args);

static int args_set(struct task_struct *t, const char *text)
{
	size_t len = strlen(text) + 1;
	struct p9args *a = kmalloc(sizeof(*a) + len, GFP_KERNEL), *old;

	if (!a)
		return -ENOMEM;
	a->start = t->group_leader->start_boottime;
	memcpy(a->text, text, len);
	old = xa_store(&p9_args, task_tgid_nr(t), a, GFP_KERNEL);
	if (xa_is_err(old)) {
		kfree(a);
		return xa_err(old);
	}
	if (old)
		kfree_rcu(old, rcu);
	return 0;
}

static void args_exit(void)
{
	struct p9args *a;
	unsigned long i;

	xa_for_each(&p9_args, i, a)
		kfree(a);
	xa_destroy(&p9_args);
}

static int gen_args(struct task_struct *t, char *buf, size_t n)
{
	struct mm_struct *mm;
	struct p9args *sa;
	unsigned long len;
	char *raw, *a, *end;
	int got, i = 0;

	rcu_read_lock();
	sa = xa_load(&p9_args, task_tgid_nr(t));
	if (sa && sa->start == t->group_leader->start_boottime) {
		i = scnprintf(buf, n, "%s", sa->text);
		rcu_read_unlock();
		return i;
	}
	rcu_read_unlock();
	mm = get_task_mm(t);
	if (!mm)
		return 0;
	len = min_t(unsigned long, mm->arg_end - mm->arg_start, PAGE_SIZE - 1);
	raw = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!raw) {
		mmput(mm);
		return -ENOMEM;
	}
	got = access_process_vm(t, mm->arg_start, raw, len, FOLL_FORCE);
	mmput(mm);
	if (got <= 0) {
		kfree(raw);
		return 0;
	}
	raw[got] = 0;
	end = raw + got;
	for (a = raw; a < end; a += strlen(a) + 1) {
		if (i)
			i += scnprintf(buf + i, n - i, " ");
		i += quote(buf + i, n - i, a);
	}
	kfree(raw);
	return i;
}

struct fdgen {
	char	*buf;
	size_t	n;
	int	i;
	char	*path;
};

static const char *fs_dev(const char *fstype);

/*
 * Dir.type, the letter of the device that serves @path; 'M' is a mounted
 * file server, which is what an ordinary file system is here.  Programs
 * tell a pipe or a terminal from a file by it.  pipe(2) makes unix
 * socket pairs.
 */
char p9_devchar(const struct path *path)
{
	umode_t m = d_inode(path->dentry)->i_mode;
	const char *dev;

	if (S_ISFIFO(m) || S_ISSOCK(m))
		return '|';
	if (S_ISCHR(m) || S_ISBLK(m))
		return 'c';
	dev = fs_dev(path->dentry->d_sb->s_type->name);
	return dev ? dev[1] : 'M';
}

/* the line of /proc/N/fd and of the dup device's Nctl files */
int p9_fd_print(struct file *f, unsigned int fd, char *path, char *buf,
		size_t n)
{
	static const char modes[] = "r w rw";
	const char *pipe;
	char dc, *p;
	int acc;

	if ((f->f_mode & FMODE_READ) && (f->f_mode & FMODE_WRITE))
		acc = 2;
	else if (f->f_mode & FMODE_WRITE)
		acc = 1;
	else
		acc = 0;
	dc = p9_devchar(&f->f_path);
	pipe = p9_pipe_name(&f->f_path, NULL);
	p = d_path(&f->f_path, path, PATH_MAX);
	if (IS_ERR(p))
		p = "?";
	if (pipe) {
		snprintf(path, PATH_MAX, "#|/%s", pipe);
		p = path;
	}
	return scnprintf(buf, n,
		"%3u %.2s %c %4d (%.16llx %u %.2x) %5d %8lld %s\n",
		fd, &modes[acc * 2], dc, 0,
		(unsigned long long)file_inode(f)->i_ino, 0,
		S_ISDIR(file_inode(f)->i_mode) ? 0x80 : 0, 0,
		(long long)f->f_pos, p);
}

static int fd_line(const void *v, struct file *f, unsigned int fd)
{
	struct fdgen *g = (struct fdgen *)v;

	g->i += p9_fd_print(f, fd, g->path, g->buf + g->i, g->n - g->i);
	return g->i >= g->n - 1;	/* stop when full */
}

static int task_cwd(struct task_struct *t, char *path, char *buf, size_t n)
{
	struct path pwd;
	char *p;

	task_lock(t);
	if (!t->fs) {
		task_unlock(t);
		return scnprintf(buf, n, "/\n");
	}
	get_fs_pwd(t->fs, &pwd);
	task_unlock(t);
	p = d_path(&pwd, path, PATH_MAX);
	path_put(&pwd);
	return scnprintf(buf, n, "%s\n", IS_ERR(p) ? "/" : p);
}

static int gen_fd(struct task_struct *t, char *buf, size_t n)
{
	struct fdgen g = { .buf = buf, .n = n };

	g.path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!g.path)
		return -ENOMEM;
	g.i = task_cwd(t, g.path, buf, n);
	task_lock(t);
	if (t->files)
		iterate_fd(t->files, 0, fd_line, &g);
	task_unlock(t);
	kfree(g.path);
	return g.i;
}

/* the device letter Plan 9 would show for a Linux file system */
static const char *fs_dev(const char *fstype)
{
	static const struct { const char *fs, *dev; } map[] = {
		{ "p9srv", "#s" }, { "p9proc", "#p" }, { "p9net", "#I" },
		{ "p9draw", "#i" }, { "devtmpfs", "#c" },
		{ "proc", "#p" }, { "sysfs", "#$" }, { "p9env", "#e" },
		{ "devpts", "#c" }, { "p9pipe", "#|" },
		{ "p9shr", "#\xcf\x83" }, { "p9shrctl", "#\xcf\x83" "c" },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(map); i++)
		if (!strcmp(map[i].fs, fstype))
			return map[i].dev;
	return NULL;
}

/* unescape the \040 octal escapes of mountinfo */
static void unoct(char *s)
{
	char *d = s;

	while (*s) {
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '7' &&
		    s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
			*d++ = (s[1] - '0') * 64 + (s[2] - '0') * 8 + (s[3] - '0');
			s += 4;
		} else
			*d++ = *s++;
	}
	*d = 0;
}

/* where the reader's root is: its device and its path inside that */
struct nsroot {
	char	dev[24];
	char	*pre;		/* "" for a filesystem's own root */
};

/* a union: one bind line per member, as they were bound */
static int ns_union(const char *mp, const char *qmp, char *buf, size_t n)
{
	char *names[16], kind[16], q1[300];
	int cnt, i, len = 0;

	cnt = p9_union_layers(mp, names, kind, ARRAY_SIZE(names));
	if (cnt < 0)
		return -1;
	for (i = 0; i < cnt; i++) {
		quote(q1, sizeof(q1), names[i]);
		len += scnprintf(buf + len, n - len, "%s %s%s %s\n",
				 strcmp(names[i], "#M") ? "bind" : "mount",
				 kind[i] == 'r' ? "" : kind[i] == 'b' ? "-b " : "-a ",
				 q1, qmp);
		kfree(names[i]);
	}
	return len;
}

/* one mountinfo line to one ns line */
static int ns_line(char *l, char *buf, size_t n, const struct nsroot *r)
{
	char *f[12], *dev, *root, src[256], q1[300], q2[300];
	int nf = 0, i, dash = -1;
	size_t pl;

	while (nf < ARRAY_SIZE(f) && (f[nf] = strsep(&l, " ")) != NULL) {
		if (!strcmp(f[nf], "-"))
			dash = nf;
		if (dash < 0 && nf >= 6) {	/* skip optional fields */
			continue;
		}
		nf++;
	}
	/* f: 0 id 1 parent 2 dev 3 root 4 mountpoint 5 opts [6 -] 7 fstype 8 source */
	if (dash < 0 || nf < dash + 3)
		return 0;
	for (i = 3; i <= 4; i++)
		unoct(f[i]);
	unoct(f[dash + 2]);
	quote(q2, sizeof(q2), f[4]);
	if (!strcmp(f[dash + 1], "9p")) {
		quote(q1, sizeof(q1), f[dash + 2]);
		return scnprintf(buf, n, "mount -c %s %s\n", q1, q2);
	}
	if (!strcmp(f[dash + 1], "p9union")) {
		i = ns_union(f[4], q2, buf, n);
		if (i >= 0)
			return i;
	}
	if (strcmp(f[3], "/")) {		/* a bind of a subtree */
		/* inside our root: as the reader names it */
		root = f[3];
		pl = strlen(r->pre);
		if (pl && !strcmp(f[2], r->dev) && !strncmp(root, r->pre, pl) &&
		    (root[pl] == '/' || !root[pl]))
			root = root[pl] ? root + pl : "/";
		quote(q1, sizeof(q1), root);
		return scnprintf(buf, n, "bind %s %s\n", q1, q2);
	}
	/* abiemu-chroot mounts the environment as a tmpfs called "env" */
	if (!strcmp(f[dash + 1], "tmpfs") && !strcmp(f[dash + 2], "env"))
		dev = "#e";
	else
		dev = (char *)fs_dev(f[dash + 1]);
	if (!dev) {
		snprintf(src, sizeof(src), "#%s", f[dash + 1]);
		dev = src;
	}
	quote(q1, sizeof(q1), dev);
	return scnprintf(buf, n, "bind %s %s\n", q1, q2);
}

/* the reader's root, in its own filesystem (e.g. /srv/roots/9front) */
static void ns_root(struct nsroot *r, char *buf)
{
	struct path root;
	char *p;

	r->pre = "";
	get_fs_root(current->fs, &root);
	snprintf(r->dev, sizeof(r->dev), "%u:%u", MAJOR(root.mnt->mnt_sb->s_dev),
		 MINOR(root.mnt->mnt_sb->s_dev));
	p = dentry_path_raw(root.dentry, buf, PATH_MAX);
	path_put(&root);
	if (!IS_ERR(p) && strcmp(p, "/"))
		r->pre = p;
}

static int gen_ns(struct task_struct *t, char *buf, size_t n)
{
	char name[32], *mi, *l, *next, *path;
	struct nsroot r;
	struct file *f;
	loff_t pos = 0;
	ssize_t got;
	int i = 0;

	if (!linux_proc)
		return -ENOSYS;
	snprintf(name, sizeof(name), "%d/mountinfo",
		 pid_nr_ns(task_tgid(t), proc_pid_ns(linux_proc->mnt_sb)));
	f = file_open_root_mnt(linux_proc, name, O_RDONLY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);
	mi = kvmalloc(P9PROC_BUF, GFP_KERNEL);
	path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!mi || !path) {
		fput(f);
		kvfree(mi);
		kfree(path);
		return -ENOMEM;
	}
	got = kernel_read(f, mi, P9PROC_BUF - 1, &pos);
	fput(f);
	if (got < 0)
		got = 0;
	mi[got] = 0;
	ns_root(&r, path);
	for (l = mi; l && *l; l = next) {
		next = strchr(l, '\n');
		if (next)
			*next++ = 0;
		i += ns_line(l, buf + i, n - i, &r);
	}
	if (task_cwd(t, path, mi, P9PROC_BUF) > 0) {
		strim(mi);
		quote(path, PATH_MAX, mi);
		i += scnprintf(buf + i, n - i, "cd %s\n", path);
	}
	kvfree(mi);
	kfree(path);
	return i;
}

/* ---- files ---- */

struct procbuf {
	int	len;
	int	next;		/* for line files: byte offset of next line */
	char	buf[];
};

static int proc_file_open(struct inode *inode, struct file *file)
{
	struct task_struct *t;
	struct procbuf *pb;
	int q = PROC_Q(inode), len = 0;

	if (!(file->f_mode & FMODE_READ))
		return 0;
	if (q == Qwait)
		return 0;	/* read in pread, by the process itself */
	t = proc_task(inode);
	if (!t)
		return -ESRCH;
	pb = kvzalloc(sizeof(*pb) + P9PROC_BUF, GFP_KERNEL);
	if (!pb) {
		put_task_struct(t);
		return -ENOMEM;
	}
	switch (q) {
	case Qstatus:	len = gen_status(t, pb->buf, P9PROC_BUF); break;
	case Qargs:	len = gen_args(t, pb->buf, P9PROC_BUF); break;
	case Qfd:	len = gen_fd(t, pb->buf, P9PROC_BUF); break;
	case Qns:	len = gen_ns(t, pb->buf, P9PROC_BUF); break;
	case Qsegment:	len = p9_dbg_segment(t, pb->buf, P9PROC_BUF); break;
	case Qnote:	len = p9_dbg_note(t, pb->buf, P9PROC_BUF); break;
	case Qnoteid:
		len = scnprintf(pb->buf, P9PROC_BUF, "%11d ",
				pid_vnr(task_pgrp(t)));
		break;
	case Qppid:
		rcu_read_lock();
		len = scnprintf(pb->buf, P9PROC_BUF, "%11d ",
				task_tgid_vnr(rcu_dereference(t->real_parent)));
		rcu_read_unlock();
		break;
	}
	put_task_struct(t);
	if (len < 0) {
		kvfree(pb);
		return len;
	}
	pb->len = len;
	file->private_data = pb;
	return 0;
}

static int proc_file_release(struct inode *inode, struct file *file)
{
	kvfree(file->private_data);
	return 0;
}

static ssize_t proc_file_read(struct file *file, char __user *ubuf,
			      size_t n, loff_t *ppos)
{
	struct procbuf *pb = file->private_data;
	char *s, *e;
	size_t len;

	if (!pb && PROC_Q(file_inode(file)) == Qwait) {
		p9_errsave_set("only the process itself can wait");
		return -EPERM;
	}
	if (!pb)
		return -EBADF;
	if (!procfiles[PROC_Q(file_inode(file))].lines)
		return simple_read_from_buffer(ubuf, n, ppos, pb->buf, pb->len);
	if (pb->next >= pb->len)
		return 0;
	s = pb->buf + pb->next;
	e = memchr(s, '\n', pb->len - pb->next);
	len = e ? e - s + 1 : pb->len - pb->next;
	if (len > n)
		return -ENAMETOOLONG;	/* Plan 9: "buffer too small" */
	if (copy_to_user(ubuf, s, len))
		return -EFAULT;
	pb->next += len;
	*ppos += len;
	return len;
}

static int note_sig(const char *note)
{
	static const struct { const char *n; int sig; } map[] = {
		{ "interrupt", SIGINT }, { "hangup", SIGHUP },
		{ "quit", SIGQUIT }, { "alarm", SIGALRM },
		{ "kill", SIGTERM }, { "usr1", SIGUSR1 }, { "usr2", SIGUSR2 },
		{ "sys: write on closed pipe", SIGPIPE },
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(map); i++)
		if (!strcmp(map[i].n, note))
			return map[i].sig;
	return 0;	/* queued with its text, sent as P9_SIGNOTE */
}

/* a note for one process */
static int note_proc(struct pid *pid, const char *msg)
{
	struct task_struct *t;
	int sig = note_sig(msg), err;

	t = proc_pid_task(pid);
	if (!t)
		return -ESRCH;
	if (sig) {
		put_task_struct(t);
		return kill_pid(pid, sig, 1);
	}
	err = p9_note_post(t, msg);
	put_task_struct(t);
	return err ?: kill_pid(pid, P9_SIGNOTE, 1);
}

#define NOTE_GROUP_MAX	1024

/* a note for every process of the group but the one that writes it */
static int note_group(struct pid *pg, const char *msg)
{
	struct task_struct *t, **ts;
	int sig = note_sig(msg), n = 0, i;

	ts = kmalloc_array(NOTE_GROUP_MAX, sizeof(*ts), GFP_KERNEL);
	if (!ts)
		return -ENOMEM;
	rcu_read_lock();
	do_each_pid_task(pg, PIDTYPE_PGID, t) {
		if (n < NOTE_GROUP_MAX && !same_thread_group(t, current))
			ts[n++] = get_task_struct(t);
	} while_each_pid_task(pg, PIDTYPE_PGID, t);
	rcu_read_unlock();
	for (i = 0; i < n; i++) {
		if (!sig)
			p9_note_post(ts[i], msg);	/* the text first */
		kill_pid(task_tgid(ts[i]), sig ?: P9_SIGNOTE, 1);
		put_task_struct(ts[i]);
	}
	kfree(ts);
	return 0;
}

/*
 * "private": nobody may debug the process or read its memory.  Linux
 * calls that not dumpable: ptrace and /proc/N/mem then need
 * CAP_SYS_PTRACE, and there is no core dump.  It is kept across fork,
 * as on Plan 9.
 */
static int p9_ctl_private(struct pid *pid)
{
	struct task_struct *t = get_pid_task(pid, PIDTYPE_TGID);
	struct mm_struct *mm;

	if (!t)
		return -ESRCH;
	mm = get_task_mm(t);
	put_task_struct(t);
	if (!mm)
		return -ESRCH;
	set_mask_bits(&mm->flags, MMF_DUMPABLE_MASK, SUID_DUMP_DISABLE);
	mmput(mm);
	return 0;
}

/*
 * "noswap": keep the memory of the process in RAM, mlockall() on Linux.
 * That is a system call the process has to make itself, so it is made
 * on its behalf at its next system call (p9_mlock_prologue), which is
 * then run as usual.  When a process asks for itself, the write that
 * asks carries the result.  Linux does not keep memory locks across
 * fork, Plan 9 does: a child of a locked process locks itself too.
 */
static DEFINE_XARRAY(p9_mlock_pending);	/* tgid -> lock at next call */

static int p9_ctl_noswap(struct pid *pid)
{
	struct task_struct *task;
	struct p9_task *t;
	bool plan9;

	if (pid != task_tgid(current)) {
		/* only a Plan 9 process makes the Plan 9 calls that lock */
		task = get_pid_task(pid, PIDTYPE_TGID);
		if (!task)
			return -ESRCH;
		plan9 = (task->personality & PER_MASK) ==
			(current->personality & PER_MASK);
		put_task_struct(task);
		if (!plan9)
			return 0;
		return xa_err(xa_store(&p9_mlock_pending, pid_nr(pid),
				       xa_mk_value(1), GFP_KERNEL));
	}
	t = p9_task();
	if (!t)
		return -ENOMEM;
	t->mlock = P9_MLOCK_ASKED;
	return 0;
}

void p9_mlock_fork(struct task_struct *child)
{
	if (current->mm && (current->mm->def_flags & VM_LOCKED))
		xa_store(&p9_mlock_pending, task_tgid_nr(child),
			 xa_mk_value(1), GFP_ATOMIC);
}

/* the write to ctl is over: now lock, and let that be its result */
long p9_mlock_write_post(struct abi_ctx *ctx, long ret)
{
	struct p9_task *t = p9_task();

	if (t && t->mlock == P9_MLOCK_ASKED && ret > 0) {
		t->mlock = P9_MLOCK_REPORT;
		t->mlock_ret = ret;
		ctx->flags |= ABI_F_REDO;
	}
	return ret;
}

static long p9_mlock_post(struct abi_ctx *ctx, long ret)
{
	struct p9_task *t = p9_task();

	if (ctx->priv[0] == P9_MLOCK_REPORT)
		return abi_is_error(ret) || !t ? ret : t->mlock_ret;
	if (abi_is_error(ret))
		pr_info_ratelimited("%s[%d]: noswap: mlockall: error %ld\n",
				    current->comm, task_pid_nr(current), ret);
	ctx->flags |= ABI_F_REDO;	/* now the call the process made */
	return 0;
}

bool p9_mlock_prologue(struct abi_ctx *ctx)
{
	struct p9_task *t;
	bool asked = false;

	if (unlikely(!xa_empty(&p9_mlock_pending)))
		asked = xa_erase(&p9_mlock_pending, task_tgid_nr(current));
	t = p9_task();
	if (!t)
		return false;
	if (asked && !t->mlock)
		t->mlock = P9_MLOCK_ASKED;
	if (likely(!t->mlock))
		return false;
	ctx->priv[0] = t->mlock;
	t->mlock = 0;
	ctx->post = p9_mlock_post;
	/*
	 * MCL_ONFAULT: lock pages as they are touched.  Populating
	 * everything at once would fill the 4 GB heap reservation of a
	 * process that shares memory (mem.c).
	 */
	abi_native1(ctx, __NR_mlockall, MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT);
	return true;
}

/* pri n: as in status, 10 is normal, more is better, and two of nice each */
static int p9_ctl_pri(struct pid *pid, const char *arg)
{
	struct task_struct *t;
	int pri, err = -EPERM;

	if (kstrtoint(skip_spaces(arg), 10, &pri))
		return -EINVAL;
	pri = clamp(pri, 0, 19);
	t = get_pid_task(pid, PIDTYPE_TGID);
	if (!t)
		return -ESRCH;
	if ((uid_eq(task_uid(t), current_uid()) && pri <= 10) ||
	    capable(CAP_SYS_NICE)) {
		set_user_nice(t, clamp((10 - pri) * 2, MIN_NICE, MAX_NICE));
		err = 0;
	}
	put_task_struct(t);
	return err;
}

static ssize_t proc_file_write(struct file *file, const char __user *ubuf,
			       size_t n, loff_t *ppos)
{
	struct inode *inode = file_inode(file);
	struct pid *pid = PROC_PID(inode);
	char msg[P9_ERRMAX];
	struct task_struct *t;
	struct pid *pg;
	int sig, err;

	if (n >= sizeof(msg))
		return -EINVAL;
	if (copy_from_user(msg, ubuf, n))
		return -EFAULT;
	msg[n] = 0;
	/* a note is delivered as written ("go: exit "), but for echo's newline */
	if (PROC_Q(inode) != Qnote && PROC_Q(inode) != Qnotepg)
		strim(msg);
	else if (n && msg[n - 1] == '\n')
		msg[n - 1] = 0;
	switch (PROC_Q(inode)) {
	case Qargs:
		t = get_pid_task(pid, PIDTYPE_TGID);
		if (!t)
			return -ESRCH;
		err = -EPERM;
		if (uid_eq(task_uid(t), current_uid()) || capable(CAP_KILL))
			err = args_set(t, msg);
		put_task_struct(t);
		break;
	case Qnote:
		err = note_proc(pid, msg);
		break;
	case Qnotepg:
		t = get_pid_task(pid, PIDTYPE_TGID);
		if (!t)
			return -ESRCH;
		pg = get_pid(task_pgrp(t));
		put_task_struct(t);
		err = note_group(pg, msg);
		put_pid(pg);
		break;
	case Qnoteid:
		/* join a note group, or have one of its own */
		if (kstrtoint(skip_spaces(msg), 10, &sig) || sig <= 0)
			return -EINVAL;
		t = get_pid_task(pid, PIDTYPE_TGID);
		if (!t)
			return -ESRCH;
		err = sig == pid_vnr(task_pgrp(t)) ? 0 :
		      p9_setpgid_call(task_tgid_vnr(t), sig);
		put_task_struct(t);
		break;
	case Qctl:
		err = p9_dbg_ctl(pid, msg);
		if (err != -ENOENT)
			break;
		if (!strcmp(msg, "kill"))
			sig = SIGKILL;
		else if (!strcmp(msg, "private"))
			return p9_ctl_private(pid) ?: n;
		else if (!strcmp(msg, "noswap"))
			return p9_ctl_noswap(pid) ?: n;
		else if (!strncmp(msg, "pri ", 4))
			return p9_ctl_pri(pid, msg + 4) ?: n;
		else
			return n;	/* hang, wired, ...: ignored */
		err = kill_pid(pid, sig, 1);
		break;
	default:
		return -EPERM;
	}
	return err ? err : n;
}

static int proc_dbg_open(struct inode *inode, struct file *file)
{
	struct task_struct *t = proc_task(inode);
	int err;

	if (!t)
		return -ESRCH;
	err = p9_dbg_may_access(t);
	put_task_struct(t);
	return err;
}

static ssize_t proc_dbg_rw(struct file *file, char __user *ubuf, size_t n,
			   loff_t *ppos, bool write)
{
	struct inode *inode = file_inode(file);
	struct task_struct *t = proc_task(inode);
	ssize_t r;

	if (!t) {
		p9_errsave_set("process exited");
		return -ESRCH;
	}
	r = p9_dbg_rw(t, dbg_kind(PROC_Q(inode)), ubuf, n, ppos, write);
	put_task_struct(t);
	return r;
}

static ssize_t proc_dbg_read(struct file *file, char __user *ubuf, size_t n,
			     loff_t *ppos)
{
	return proc_dbg_rw(file, ubuf, n, ppos, false);
}

static ssize_t proc_dbg_write(struct file *file, const char __user *ubuf,
			      size_t n, loff_t *ppos)
{
	return proc_dbg_rw(file, (char __user *)ubuf, n, ppos, true);
}

/* text: the executable's attributes, for the qid acid compares */
static int proc_text_getattr(struct mnt_idmap *idmap, const struct path *path,
			     struct kstat *stat, u32 mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct task_struct *t = proc_task(inode);
	struct file *exe = t ? p9_dbg_exe(t) : NULL;
	int err;

	if (t)
		put_task_struct(t);
	if (!exe) {
		generic_fillattr(idmap, mask, inode, stat);
		return 0;
	}
	err = vfs_getattr(&exe->f_path, stat, mask, flags);
	fput(exe);
	return err;
}

static const struct inode_operations proc_text_iops = {
	.getattr	= proc_text_getattr,
};

/*
 * wait: its length is the number of children that have exited and not
 * been waited for (APE's WNOHANG and listen1 look at that).  Reading it
 * is await, done in pread for the process itself (p9_proc_wait_fd).
 */
static int proc_wait_getattr(struct mnt_idmap *idmap, const struct path *path,
			     struct kstat *stat, u32 mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct task_struct *t = proc_task(inode), *th, *c;
	rwlock_t *lk = p9_tasklist();
	loff_t n = 0;

	generic_fillattr(idmap, mask, inode, stat);
	if (!t)
		return 0;
	if (lk) {
		read_lock(lk);
		for_each_thread(t, th)
			list_for_each_entry(c, &th->children, sibling)
				if (c->exit_state == EXIT_ZOMBIE)
					n++;
		read_unlock(lk);
	}
	put_task_struct(t);
	stat->size = n;
	return 0;
}

static const struct inode_operations proc_wait_iops = {
	.getattr	= proc_wait_getattr,
};

bool p9_proc_wait_fd(unsigned int fd)
{
	struct file *f = fget(fd);
	struct inode *inode;
	bool ret = false;

	if (!f)
		return false;
	inode = file_inode(f);
	if (inode->i_sb->s_magic == P9PROC_MAGIC && PROC_Q(inode) == Qwait &&
	    PROC_PID(inode) == task_tgid(current))
		ret = true;
	fput(f);
	return ret;
}

static const struct file_operations proc_dbg_fops = {
	.owner		= THIS_MODULE,
	.open		= proc_dbg_open,
	.read		= proc_dbg_read,
	.write		= proc_dbg_write,
	.llseek		= default_llseek,
};

static const struct file_operations proc_file_fops = {
	.owner		= THIS_MODULE,
	.open		= proc_file_open,
	.release	= proc_file_release,
	.read		= proc_file_read,
	.write		= proc_file_write,
	.llseek		= noop_llseek,
};

/* ---- directories ---- */

static struct inode *proc_inode(struct super_block *sb, struct pid *pid,
				int q, struct task_struct *t)
{
	struct inode *inode = new_inode(sb);

	if (!inode)
		return NULL;
	inode->i_ino = pid ? ((u64)pid_vnr(pid) << 5 | q) : 1;
	inode->i_private = pid ? get_pid(pid) : NULL;
	inode->i_generation = q;
	if (t) {
		const struct cred *c;

		rcu_read_lock();
		c = __task_cred(t);
		inode->i_uid = c->euid;
		inode->i_gid = c->egid;
		rcu_read_unlock();
	}
	simple_inode_init_ts(inode);
	if (q == Qdir) {
		inode->i_mode = S_IFDIR | 0555;
		inode->i_op = pid ? &proc_pid_iops : &proc_root_iops;
		inode->i_fop = pid ? &proc_pid_fops : &proc_root_fops;
		set_nlink(inode, 2);
	} else {
		inode->i_mode = S_IFREG | procfiles[q].mode;
		inode->i_fop = dbg_kind(q) >= 0 ? &proc_dbg_fops :
						  &proc_file_fops;
		if (q == Qtext)
			inode->i_op = &proc_text_iops;
		else if (q == Qwait)
			inode->i_op = &proc_wait_iops;
	}
	return inode;
}

static struct dentry *proc_root_lookup(struct inode *dir, struct dentry *d,
				       unsigned int flags)
{
	struct task_struct *t;
	struct inode *inode;
	struct pid *pid;
	unsigned int nr;

	if (kstrtouint(d->d_name.name, 10, &nr))
		return ERR_PTR(-ENOENT);
	pid = find_get_pid(nr);
	t = pid ? proc_pid_task(pid) : NULL;
	if (!t) {
		put_pid(pid);
		return ERR_PTR(-ENOENT);
	}
	inode = proc_inode(dir->i_sb, pid, Qdir, t);
	put_task_struct(t);
	put_pid(pid);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	return d_splice_alias(inode, d);
}

static int proc_root_iterate(struct file *file, struct dir_context *ctx)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	char name[16];
	struct pid *pid;
	int nr, len;

	if (!dir_emit_dots(file, ctx))
		return 0;
	for (nr = ctx->pos - 2 + 1; ; nr++) {
		rcu_read_lock();
		pid = find_ge_pid(nr, ns);
		if (!pid) {
			rcu_read_unlock();
			break;
		}
		nr = pid_nr_ns(pid, ns);
		if (!proc_pid_there(pid)) {
			rcu_read_unlock();
			continue;
		}
		rcu_read_unlock();
		len = snprintf(name, sizeof(name), "%d", nr);
		ctx->pos = nr + 2 - 1;
		if (!dir_emit(ctx, name, len, (u64)nr << 5, DT_DIR))
			return 0;
		ctx->pos = nr + 2;
	}
	ctx->pos = INT_MAX;
	return 0;
}

static struct dentry *proc_pid_lookup(struct inode *dir, struct dentry *d,
				      unsigned int flags)
{
	struct task_struct *t;
	struct inode *inode;
	int q;

	for (q = Qdir + 1; q < Qmax; q++)
		if (!strcmp(d->d_name.name, procfiles[q].name))
			break;
	if (q == Qmax)
		return ERR_PTR(-ENOENT);
	t = proc_task(dir);
	if (!t)
		return ERR_PTR(-ENOENT);
	inode = proc_inode(dir->i_sb, PROC_PID(dir), q, t);
	put_task_struct(t);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	return d_splice_alias(inode, d);
}

static int proc_pid_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	int q;

	if (!proc_pid_there(PROC_PID(dir)))
		return -ENOENT;
	if (!dir_emit_dots(file, ctx))
		return 0;
	for (q = ctx->pos - 2 + 1; q < Qmax; q++) {
		if (!dir_emit(ctx, procfiles[q].name, strlen(procfiles[q].name),
			      dir->i_ino | q, DT_REG))
			return 0;
		ctx->pos = q + 2;
	}
	return 0;
}

/* pid directories go away with their process */
static int proc_revalidate(struct inode *dir, const struct qstr *name,
			   struct dentry *d, unsigned int flags)
{
	struct inode *inode = d_inode_rcu(d);

	if (!inode)
		return 0;
	if (!PROC_PID(inode))
		return 1;
	return proc_pid_there(PROC_PID(inode));
}

static const struct dentry_operations proc_dops = {
	.d_revalidate	= proc_revalidate,
	.d_delete	= always_delete_dentry,
};

static const struct inode_operations proc_root_iops = {
	.lookup	= proc_root_lookup,
};

static const struct inode_operations proc_pid_iops = {
	.lookup	= proc_pid_lookup,
};

static const struct file_operations proc_root_fops = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_root_iterate,
	.llseek		= generic_file_llseek,
};

static const struct file_operations proc_pid_fops = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_pid_iterate,
	.llseek		= generic_file_llseek,
};

static void proc_evict(struct inode *inode)
{
	clear_inode(inode);
	put_pid(PROC_PID(inode));
}

static const struct super_operations proc_sops = {
	.statfs		= simple_statfs,
	.evict_inode	= proc_evict,
	.drop_inode	= generic_delete_inode,
};

static int proc_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = P9PROC_MAGIC;
	sb->s_op = &proc_sops;
	sb->s_time_gran = 1;
	set_default_d_op(sb, &proc_dops);
	root = proc_inode(sb, NULL, Qdir, NULL);
	if (!root)
		return -ENOMEM;
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

static int proc_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, proc_fill_super);
}

static const struct fs_context_operations proc_context_ops = {
	.get_tree = proc_get_tree,
};

static int proc_init_fs_context(struct fs_context *fc)
{
	fc->ops = &proc_context_ops;
	return 0;
}

static struct file_system_type proc_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "p9proc",
	.init_fs_context	= proc_init_fs_context,
	.kill_sb		= kill_anon_super,
};

int p9_proc_init(void)
{
	struct file_system_type *lp = get_fs_type("proc");

	if (lp) {
		linux_proc = kern_mount(lp);
		module_put(lp->owner);
		if (IS_ERR(linux_proc)) {
			pr_warn("no private procfs, /proc/N/ns will be empty\n");
			linux_proc = NULL;
		}
	}
	return register_filesystem(&proc_fs_type);
}

void p9_proc_exit(void)
{
	unregister_filesystem(&proc_fs_type);
	xa_destroy(&p9_mlock_pending);
	args_exit();
	if (linux_proc)
		kern_unmount(linux_proc);
}

MODULE_ALIAS_FS("p9proc");
