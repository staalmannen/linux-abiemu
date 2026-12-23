/* SPDX-License-Identifier: GPL-2.0 */
/*
 * procctl - stopping and tracing through illumos' /proc ctl, with
 * illumos' own libc and libproc: PCSTOP and PCRUN, stops at a system
 * call's entry and exit (PCSENTRY, PCSEXIT), changing its result with
 * PCSREG, a sleeping process, run- and kill-on-last-close, one LWP
 * through lwpctl, and libproc's Pgrab and Prelease.
 * Structures and numbers written out from illumos' procfs.h (amd64).
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef int pid_t;
typedef long off_t;
typedef unsigned int pthread_t;
struct ps_prochandle;
struct timespec { long tv_sec, tv_nsec; };

#define O_WRONLY	1
#define O_RDONLY	0
#define WNOHANG		0x40
#define SYS_getpid	20

enum { PCSTOP = 1, PCDSTOP, PCWSTOP, PCTWSTOP, PCRUN, PCCSIG, PCCFAULT,
       PCSSIG, PCKILL, PCUNKILL, PCSHOLD, PCSTRACE, PCSFAULT, PCSENTRY,
       PCSEXIT, PCSET, PCUNSET, PCSREG };
#define PR_STOPPED	0x01
#define PR_ISTOP	0x02
#define PR_RLC		0x00200000
#define PR_KLC		0x00400000
#define PR_REQUESTED	1
#define PR_SYSENTRY	3
#define PR_SYSEXIT	4
#define PS_STOP		2

/* offsets in pstatus_t; pr_lwp (an lwpstatus_t) starts at 384 */
#define ST_FLAGS	0
#define ST_LWP		384
#define LW_FLAGS	0
#define LW_WHY		8
#define LW_WHAT		10
#define LW_SYSCALL	368
#define LW_RVAL1	440
#define LW_REG		544
#define R_RAX		14
#define PSTATUS_SIZE	1680
#define LWPSTATUS_SIZE	1296

extern int printf(const char *, ...);
extern int fflush(void *);
extern int snprintf(char *, size_t, const char *, ...);
extern int open(const char *, int, ...);
extern int close(int);
extern ssize_t write(int, const void *, size_t);
extern ssize_t pread(int, void *, size_t, off_t);
extern pid_t fork(void);
extern pid_t getpid(void);
extern pid_t waitpid(pid_t, int *, int);
extern int kill(pid_t, int);
extern void _exit(int);
extern void *mmap(void *, size_t, int, int, int, off_t);
extern int usleep(unsigned int);
extern int nanosleep(const struct timespec *, struct timespec *);
extern void *memset(void *, int, size_t);
extern void *memcpy(void *, const void *, size_t);
extern int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
extern int _lwp_self(void);
extern struct ps_prochandle *Pgrab(pid_t, int, int *);
extern int Pstate(struct ps_prochandle *);
extern void Prelease(struct ps_prochandle *, int);

static int fails;
static volatile long *shm;	/* [0] counter, [1] last getpid(), [2] lwp,
				   [3] its counter, [4] getpid() gave 12345 */

static void ok(const char *what, int good)
{
	printf("%-48s %s\n", what, good ? "ok" : "FAILED");
	fflush(0);
	if (!good)
		fails++;
}

static int ctl_open(pid_t pid)
{
	char path[64];

	snprintf(path, sizeof(path), "/proc/%d/ctl", pid);
	return open(path, O_WRONLY);
}

static int ctl1(int fd, long code)
{
	return write(fd, &code, sizeof(code)) == sizeof(code);
}

static int ctl2(int fd, long code, long arg)
{
	long m[2] = { code, arg };

	return write(fd, m, sizeof(m)) == sizeof(m);
}

/* PCSENTRY or PCSEXIT with one call, or none */
static int ctl_set(int fd, long code, int nr)
{
	struct { long code; unsigned int set[16]; } m;

	memset(&m, 0, sizeof(m));
	m.code = code;
	if (nr)
		m.set[(nr - 1) / 32] |= 1U << ((nr - 1) % 32);
	return write(fd, &m, sizeof(m)) == sizeof(m);
}

static char st[PSTATUS_SIZE];

static int status(pid_t pid)
{
	char path[64];
	int fd, r;

	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	r = pread(fd, st, sizeof(st), 0) == sizeof(st);
	close(fd);
	return r;
}

#define LWPI(off)	(*(int *)(st + ST_LWP + (off)))
#define LWPS(off)	(*(short *)(st + ST_LWP + (off)))
#define LWPL(off)	(*(long *)(st + ST_LWP + (off)))

static void child_loop(void)
{
	for (;;) {
		shm[1] = getpid();
		if (shm[1] == 12345)
			shm[4] = 1;	/* seen once: PCSREG worked */
		shm[0]++;
	}
}

static void *thread_loop(void *a)
{
	shm[2] = _lwp_self();
	for (;;)
		shm[3]++;		/* no system calls at all */
	return 0;
}

int main(void)
{
	struct ps_prochandle *P;
	pid_t a, b;
	pthread_t th;
	long c0, regs[28], *msg;
	int fd, wst, err;
	char path[64], buf[8 + 28 * 8];

	shm = mmap(0, 4096, 3, 0x101, -1, 0);	/* shared, anonymous */
	a = fork();
	if (a == 0)
		child_loop();
	usleep(100000);

	/* a directed stop: the counter stands still */
	fd = ctl_open(a);
	ok("open ctl", fd >= 0);
	ok("PCSTOP", ctl1(fd, PCSTOP));
	ok("status: stopped, requested",
	   status(a) && (LWPI(LW_FLAGS) & (PR_STOPPED | PR_ISTOP)) ==
	   (PR_STOPPED | PR_ISTOP) && LWPS(LW_WHY) == PR_REQUESTED &&
	   (*(int *)(st + ST_FLAGS) & PR_STOPPED));
	c0 = shm[0];
	usleep(200000);
	ok("stopped: the process does not run", shm[0] == c0);

	/* stop at getpid()'s entry */
	ok("PCSENTRY getpid, PCRUN", ctl_set(fd, PCSENTRY, SYS_getpid) &&
	   ctl2(fd, PCRUN, 0));
	ok("PCWSTOP", ctl1(fd, PCWSTOP));
	ok("status: system call entry, getpid",
	   status(a) && LWPS(LW_WHY) == PR_SYSENTRY &&
	   LWPS(LW_WHAT) == SYS_getpid && LWPS(LW_SYSCALL) == SYS_getpid &&
	   LWPL(LW_REG + R_RAX * 8) == SYS_getpid);

	/* ... and at its exit, with the result */
	ok("PCSEXIT getpid, PCRUN", ctl_set(fd, PCSENTRY, 0) &&
	   ctl_set(fd, PCSEXIT, SYS_getpid) && ctl2(fd, PCRUN, 0) &&
	   ctl1(fd, PCWSTOP));
	ok("status: system call exit, result is the pid",
	   status(a) && LWPS(LW_WHY) == PR_SYSEXIT &&
	   LWPS(LW_WHAT) == SYS_getpid && LWPL(LW_RVAL1) == a);

	/* PCSREG: getpid() returns what we say */
	memcpy(regs, st + ST_LWP + LW_REG, sizeof(regs));
	regs[R_RAX] = 12345;
	msg = (long *)buf;
	msg[0] = PCSREG;
	memcpy(buf + 8, regs, sizeof(regs));
	ok("PCSREG %rax = 12345", write(fd, buf, sizeof(buf)) == sizeof(buf));
	ok("clear PCSEXIT, PCRUN", ctl_set(fd, PCSEXIT, 0) && ctl2(fd, PCRUN, 0));
	for (err = 0; err < 50 && !shm[4]; err++)
		usleep(10000);
	ok("getpid() returned the changed value", shm[4] == 1);
	usleep(50000);
	ok("running again", shm[1] == a);

	/* run-on-last-close */
	ok("PCSTOP, PCSET PR_RLC, close", ctl1(fd, PCSTOP) &&
	   ctl2(fd, PCSET, PR_RLC) && close(fd) == 0);
	c0 = shm[0];
	usleep(100000);
	ok("runs after the last close", shm[0] != c0);

	/* libproc: Pgrab stops it, Prelease lets it go */
	P = Pgrab(a, 0, &err);
	ok("Pgrab", P != 0);
	ok("Pstate is PS_STOP", P && Pstate(P) == PS_STOP);
	c0 = shm[0];
	usleep(100000);
	ok("grabbed: stopped", shm[0] == c0);
	if (P)
		Prelease(P, 0);
	usleep(100000);
	ok("released: runs", shm[0] != c0);

	/* kill-on-last-close */
	fd = ctl_open(a);
	ok("PCSET PR_KLC, close", fd >= 0 && ctl2(fd, PCSET, PR_KLC) &&
	   close(fd) == 0);
	ok("killed", waitpid(a, &wst, 0) == a && (wst & 0x7f) == 9);

	/* a process asleep in a system call stops, and sleeps on after */
	b = fork();
	if (b == 0) {
		struct timespec ts = { 100, 0 };

		nanosleep(&ts, 0);
		_exit(7);
	}
	usleep(100000);
	fd = ctl_open(b);
	ok("sleeping process: PCSTOP", fd >= 0 && ctl1(fd, PCSTOP));
	ok("sleeping process: stopped", status(b) &&
	   (LWPI(LW_FLAGS) & PR_STOPPED));
	ok("PCRUN", ctl2(fd, PCRUN, 0));
	usleep(100000);
	ok("sleeps on", waitpid(b, &wst, WNOHANG) == 0 && status(b) &&
	   !(LWPI(LW_FLAGS) & PR_STOPPED));
	close(fd);
	kill(b, 9);
	waitpid(b, &wst, 0);

	/* one LWP through lwpctl: the other one runs on */
	pthread_create(&th, 0, thread_loop, 0);
	while (!shm[2])
		usleep(1000);
	snprintf(path, sizeof(path), "/proc/%d/lwp/%ld/lwpctl", getpid(),
		 shm[2]);
	fd = open(path, O_WRONLY);
	ok("open lwpctl of a thread", fd >= 0);
	ok("PCSTOP on it (a loop without system calls)", ctl1(fd, PCSTOP));
	c0 = shm[3];
	usleep(100000);
	ok("the LWP is stopped, this one runs", shm[3] == c0);
	ok("PCRUN", ctl2(fd, PCRUN, 0));
	usleep(50000);
	ok("the LWP runs again", shm[3] != c0);
	close(fd);

	printf("RESULT procctl: %s\n", fails ? "FAIL" : "PASS");
	fflush(0);
	_exit(fails ? 1 : 0);
}
