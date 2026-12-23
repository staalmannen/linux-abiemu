/* SPDX-License-Identifier: GPL-2.0 */
/*
 * procfs - illumos' /proc, read through illumos' own libc and libproc:
 * psinfo, status, cred, map, as, lpsinfo, lwp/, path/, self, and the
 * pid directories, for this process, a thread of it and a child.
 * Structures written out from illumos' procfs.h (amd64); no illumos
 * headers needed.
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef long off_t;
typedef struct { long tv_sec, tv_nsec; } timestruc_t;

typedef struct lwpsinfo {
	int pr_flag, pr_lwpid;
	unsigned long pr_addr, pr_wchan;
	char pr_stype, pr_state, pr_sname, pr_nice;
	short pr_syscall;
	char pr_oldpri, pr_cpu;
	int pr_pri;
	unsigned short pr_pctcpu, pr_pad;
	timestruc_t pr_start, pr_time;
	char pr_clname[8], pr_name[16];
	int pr_onpro, pr_bindpro, pr_bindpset, pr_lgrp, pr_filler[4];
} lwpsinfo_t;

typedef struct psinfo {
	int pr_flag, pr_nlwp;
	pid_t pr_pid, pr_ppid, pr_pgid, pr_sid;
	uid_t pr_uid, pr_euid, pr_gid, pr_egid;
	unsigned long pr_addr, pr_size, pr_rssize, pr_pad1, pr_ttydev;
	unsigned short pr_pctcpu, pr_pctmem;
	timestruc_t pr_start, pr_time, pr_ctime;
	char pr_fname[16], pr_psargs[80];
	int pr_wstat, pr_argc;
	unsigned long pr_argv, pr_envp;
	char pr_dmodel, pr_pad2[3];
	int pr_taskid, pr_projid, pr_nzomb, pr_poolid, pr_zoneid;
	int pr_contract, pr_filler[1];
	lwpsinfo_t pr_lwp;
} psinfo_t;

typedef struct prmap {
	unsigned long pr_vaddr, pr_size;
	char pr_mapname[64];
	long pr_offset;
	int pr_mflags, pr_pagesize, pr_shmid, pr_filler[1];
} prmap_t;

typedef struct prcred {
	uid_t pr_euid, pr_ruid, pr_suid, pr_egid, pr_rgid, pr_sgid;
	int pr_ngroups;
	uid_t pr_groups[16];
} prcred_t;

struct dirent { unsigned long d_ino; long d_off; unsigned short d_reclen;
		char d_name[1]; };
typedef struct DIR DIR;
struct ps_prochandle;
typedef unsigned int pthread_t;

#define O_RDONLY	0
#define O_RDWR		2
#define MA_EXEC		0x01
#define MA_READ		0x04
#define MA_STACK	0x20
#define PR_MODEL_LP64	2
#define PGRAB_RDONLY	0x04
#define PR_ARG_PIDS	0x1
#define ST_PID		8	/* offsets in pstatus_t */
#define ST_NLWP		4
#define ST_DMODEL	304
#define ST_LWPID	(384 + 4)
#define ST_RIP		(384 + 544 + 17 * 8)

extern int printf(const char *, ...);
extern int snprintf(char *, size_t, const char *, ...);
extern int open(const char *, int, ...);
extern int close(int);
extern ssize_t read(int, void *, size_t);
extern ssize_t write(int, const void *, size_t);
extern ssize_t pread(int, void *, size_t, off_t);
extern ssize_t pwrite(int, const void *, size_t, off_t);
extern ssize_t readlink(const char *, char *, size_t);
extern int pipe(int *);
extern pid_t fork(void);
extern pid_t getpid(void);
extern pid_t getppid(void);
extern uid_t getuid(void);
extern uid_t geteuid(void);
extern pid_t waitpid(pid_t, int *, int);
extern int kill(pid_t, int);
extern void _exit(int);
extern DIR *opendir(const char *);
extern struct dirent *readdir(DIR *);
extern int closedir(DIR *);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size_t);
extern int atoi(const char *);
extern void *memset(void *, int, size_t);
extern int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
extern int pthread_join(pthread_t, void **);
extern pid_t proc_arg_psinfo(const char *, int, psinfo_t *, int *);
extern int proc_get_cred(pid_t, prcred_t *, int);
extern struct ps_prochandle *Pgrab(pid_t, int, int *);
extern const psinfo_t *Ppsinfo(struct ps_prochandle *);
extern const void *Pstatus(struct ps_prochandle *);
extern ssize_t Pread(struct ps_prochandle *, void *, size_t, unsigned long);
extern void Prelease(struct ps_prochandle *, int);

static int fails;
static volatile long marker = 0x1234abcd;
static int go[2], done[2];

static void ok(const char *what, int good)
{
	printf("%-44s %s\n", what, good ? "ok" : "FAILED");
	if (!good)
		fails++;
}

static int readfile(const char *path, void *buf, size_t n)
{
	int fd = open(path, O_RDONLY), r;

	if (fd < 0)
		return -1;
	r = read(fd, buf, n);
	close(fd);
	return r;
}

static int in_dir(const char *dir, const char *name)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int found = 0;

	if (!d)
		return 0;
	while ((e = readdir(d)))
		if (!strcmp(e->d_name, name))
			found = 1;
	closedir(d);
	return found;
}

static int count_dir(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	int n = 0;

	if (!d)
		return -1;
	while ((e = readdir(d)))
		if (e->d_name[0] != '.')
			n++;
	closedir(d);
	return n;
}

static void *thread(void *a)
{
	char c;

	write(go[1], "x", 1);
	read(done[0], &c, 1);
	return 0;
}

int main(int argc, char **argv)
{
	static char buf[65536];
	psinfo_t ps;
	prcred_t cr;
	char path[64], link[256];
	int n, i, fd, p[2], err, stack_var = 0;
	int exec_seen = 0, stack_seen = 0;
	long v;
	pid_t me = getpid(), kid;
	pthread_t th;
	struct ps_prochandle *P;
	char c;

	/* psinfo of this process */
	n = readfile("/proc/self/psinfo", &ps, sizeof(ps));
	ok("psinfo: 416 bytes", n == sizeof(ps) && sizeof(ps) == 416);
	ok("psinfo: pid, ppid, uid",
	   ps.pr_pid == me && ps.pr_ppid == getppid() && ps.pr_uid == getuid());
	ok("psinfo: fname and psargs",
	   !strcmp(ps.pr_fname, "procfs") &&
	   !strncmp(ps.pr_psargs, "/tmp/procfs arg1", 16));
	ok("psinfo: argc, argv, data model",
	   ps.pr_argc == argc && ps.pr_argv == (unsigned long)argv &&
	   ps.pr_dmodel == PR_MODEL_LP64);
	ok("psinfo: one lwp, running, id 1",
	   ps.pr_nlwp == 1 && ps.pr_lwp.pr_lwpid == 1 &&
	   (ps.pr_lwp.pr_sname == 'O' || ps.pr_lwp.pr_sname == 'R'));

	/* status */
	n = readfile("/proc/self/status", buf, sizeof(buf));
	ok("status: 1680 bytes, pid, nlwp, model, lwp 1",
	   n == 1680 && *(int *)(buf + ST_PID) == me &&
	   *(int *)(buf + ST_NLWP) == 1 && buf[ST_DMODEL] == PR_MODEL_LP64 &&
	   *(int *)(buf + ST_LWPID) == 1 && *(unsigned long *)(buf + ST_RIP));

	/* cred */
	n = readfile("/proc/self/cred", &cr, sizeof(cr));
	ok("cred: euid, ruid", n >= 28 && cr.pr_euid == geteuid() &&
	   cr.pr_ruid == getuid());

	/* map: the program, the stack */
	n = readfile("/proc/self/map", buf, sizeof(buf));
	for (i = 0; n > 0 && i < n / (int)sizeof(prmap_t); i++) {
		prmap_t *m = (prmap_t *)buf + i;
		unsigned long sv = (unsigned long)&stack_var;

		if (!strcmp(m->pr_mapname, "a.out") && (m->pr_mflags & MA_EXEC))
			exec_seen = 1;
		if (sv >= m->pr_vaddr && sv < m->pr_vaddr + m->pr_size &&
		    (m->pr_mflags & MA_STACK))
			stack_seen = 1;
	}
	ok("map: a.out text, the stack", exec_seen && stack_seen);

	/* as: our own memory, read and written */
	fd = open("/proc/self/as", O_RDWR);
	v = 0;
	ok("as: read a variable",
	   fd >= 0 && pread(fd, &v, sizeof(v), (off_t)&marker) == sizeof(v) &&
	   v == 0x1234abcd);
	v = 0x55aa;
	ok("as: write a variable",
	   fd >= 0 && pwrite(fd, &v, sizeof(v), (off_t)&marker) == sizeof(v) &&
	   marker == 0x55aa);
	if (fd >= 0)
		close(fd);

	/* links */
	n = readlink("/proc/self/path/a.out", link, sizeof(link) - 1);
	ok("path/a.out", n > 0 && (link[n] = 0, !strcmp(link, "/tmp/procfs")));
	fd = open("/tmp/procfs", O_RDONLY);
	snprintf(path, sizeof(path), "/proc/self/path/%d", fd);
	n = readlink(path, link, sizeof(link) - 1);
	ok("path/N: an open file's path",
	   n > 0 && (link[n] = 0, !strcmp(link, "/tmp/procfs")));
	snprintf(path, sizeof(path), "%d", fd);
	ok("fd/: lists it", in_dir("/proc/self/fd", path));
	close(fd);
	n = readlink("/proc/self/cwd", link, sizeof(link) - 1);
	ok("cwd", n > 0 && (link[n] = 0, !strcmp(link, "/")));
	n = readlink("/proc/self", link, sizeof(link) - 1);
	ok("self", n > 0 && (link[n] = 0, atoi(link) == me));

	/* a second lwp */
	pipe(go);
	pipe(done);
	pthread_create(&th, 0, thread, 0);
	read(go[0], &c, 1);
	ok("lwp/: two lwps", count_dir("/proc/self/lwp") == 2 &&
	   in_dir("/proc/self/lwp", "1"));
	n = readfile("/proc/self/lpsinfo", buf, sizeof(buf));
	ok("lpsinfo: header and two entries",
	   n == 16 + 2 * 128 && ((long *)buf)[0] == 2 && ((long *)buf)[1] == 128);
	n = readfile("/proc/self/lwp/1/lwpsinfo", buf, sizeof(buf));
	ok("lwp/1/lwpsinfo", n == 128 && ((lwpsinfo_t *)buf)->pr_lwpid == 1);
	write(done[1], "x", 1);
	pthread_join(th, 0);

	/* a child waiting on a pipe */
	pipe(p);
	kid = fork();
	if (kid == 0) {
		read(p[0], &c, 1);
		_exit(0);
	}
	snprintf(path, sizeof(path), "%d", kid);
	ok("/proc lists the child and us",
	   in_dir("/proc", path) && in_dir("/proc", "self"));
	snprintf(path, sizeof(path), "/proc/%d/psinfo", kid);
	for (i = 0; i < 100; i++) {	/* until it sleeps */
		n = readfile(path, &ps, sizeof(ps));
		if (n == sizeof(ps) && ps.pr_lwp.pr_sname == 'S')
			break;
	}
	ok("child psinfo: pid, ppid, sleeping",
	   n == sizeof(ps) && ps.pr_pid == kid && ps.pr_ppid == me &&
	   ps.pr_lwp.pr_sname == 'S');

	/* libproc */
	snprintf(path, sizeof(path), "%d", kid);
	memset(&ps, 0, sizeof(ps));
	ok("libproc: proc_arg_psinfo",
	   proc_arg_psinfo(path, PR_ARG_PIDS, &ps, &err) == kid &&
	   ps.pr_ppid == me);
	ok("libproc: proc_get_cred",
	   proc_get_cred(kid, &cr, 16) == 0 && cr.pr_euid == geteuid());
	P = Pgrab(kid, PGRAB_RDONLY, &err);
	if (!P)
		printf("Pgrab: error %d\n", err);
	v = 0;
	ok("libproc: Pgrab read-only, Pstatus, Pread",
	   P && Ppsinfo(P) && Ppsinfo(P)->pr_pid == kid && Pstatus(P) &&
	   *(int *)((char *)Pstatus(P) + ST_PID) == kid &&
	   Pread(P, &v, sizeof(v), (unsigned long)&marker) == sizeof(v) &&
	   v == 0x55aa);
	if (P)
		Prelease(P, 0);
	write(p[1], "x", 1);
	waitpid(kid, 0, 0);

	printf("RESULT procfs: %s\n", fails ? "FAIL" : "PASS");
	return 0;
}
