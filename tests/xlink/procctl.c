/* SPDX-License-Identifier: GPL-2.0 */
/*
 * procctl - stopping and tracing through illumos' /proc ctl, with
 * illumos' own libc and libproc: PCSTOP and PCRUN, stops at a system
 * call's entry and exit (PCSENTRY, PCSEXIT), changing its result with
 * PCSREG, a sleeping process, run- and kill-on-last-close, one LWP
 * through lwpctl, and libproc's Pgrab and Prelease.  Signal stops
 * (PCSTRACE) with PCRUN, PRCSIG and PCSSIG; a breakpoint as a fault
 * stop (PCSFAULT) cleared with PRCFAULT; the emulated fast trap stops
 * for nothing.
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
#define SYS_getuid	24
#define PCSXREG		20
#define PRX_XSAVE	2
#define PRX_YMM		3

enum { PCSTOP = 1, PCDSTOP, PCWSTOP, PCTWSTOP, PCRUN, PCCSIG, PCCFAULT,
       PCSSIG, PCKILL, PCUNKILL, PCSHOLD, PCSTRACE, PCSFAULT, PCSENTRY,
       PCSEXIT, PCSET, PCUNSET, PCSREG, PCWATCH = 23 };
#define PR_STOPPED	0x01
#define PR_ISTOP	0x02
#define PR_RLC		0x00200000
#define PR_KLC		0x00400000
#define PR_REQUESTED	1
#define PR_SYSENTRY	3
#define PR_SYSEXIT	4
#define PS_STOP		2
#define PR_SIGNALLED	2
#define PR_FAULTED	6
#define PRCSIG		1
#define PRCFAULT	2
#define SIGUSR1		16		/* illumos numbers */
#define SIGUSR2		17
#define SIGSEGV		11
#define FLTBPT		3
#define FLTACCESS	5
#define FLTBOUNDS	6
#define FLTTRACE	4
#define FLTWATCH	12
#define PRSTEP		4
#define WA_EXEC		1
#define WA_WRITE	2
#define WA_READ		4
#define TRAP_RWATCH	3
#define TRAP_WWATCH	4
#define TRAP_XWATCH	5
#define R_RIP		17
#define LW_CURSIG	12
#define LW_INFO		16		/* siginfo_t: signo, code, errno, pad, pid */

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
extern ssize_t read(int, void *, size_t);
extern int pipe(int *);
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
extern int memcmp(const void *, const void *, size_t);
extern int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
extern int _lwp_self(void);
extern long long gethrtime(void);
extern void (*signal(int, void (*)(int)))(int);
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

/* PCWATCH: a prwatch_t (pr_vaddr, pr_size, pr_wflags) */
static int ctl_watch(int fd, const volatile void *a, long size, int flags)
{
	long m[4] = { PCWATCH, (long)a, size, flags };

	return write(fd, m, sizeof(m)) == sizeof(m);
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

/* System V signal(): the handler is reset when it runs, so set again */
static void h1(int s) { shm[10]++; signal(SIGUSR1, h1); }
static void h2(int s) { shm[11]++; signal(SIGUSR2, h2); }

/* PCSTRACE, PCSFAULT: a set of illumos signals or faults, 1-based */
static int ctl_set4(int fd, long code, int a, int b, int c)
{
	struct { long code; unsigned int set[4]; } m;
	int n[3] = { a, b, c }, i;

	memset(&m, 0, sizeof(m));
	m.code = code;
	for (i = 0; i < 3; i++)
		if (n[i])
			m.set[(n[i] - 1) / 32] |= 1U << ((n[i] - 1) % 32);
	return write(fd, &m, sizeof(m)) == sizeof(m);
}

/* started by the child on request: writes shm[14] */
static void *writer(void *a)
{
	for (;;) {
		shm[14]++;
		usleep(1000);
	}
	return 0;
}

/* called each time round the loop: for an execute watchpoint */
static __attribute__((noinline)) void tick(void)
{
	shm[12]++;
}

static void child_loop(void)
{
	signal(SIGUSR1, h1);
	signal(SIGUSR2, h2);
	for (;;) {
		if (shm[5] == 1) {
			shm[5] = 0;
			__asm__ volatile("int3");
			shm[6] = 1;		/* went on after the breakpoint */
		}
		if (shm[7]) {
			gethrtime();
			shm[8]++;
		}
		tick();
		if (shm[15]) {	/* the kernel writes shm[20] or reads shm[21] */
			long m = shm[15];
			int pp[2];
			char b[8];

			shm[15] = 0;	/* taken: the parent may ask again */
			pipe(pp);
			if (m == 1) {
				write(pp[1], "abcdefgh", 8);
				read(pp[0], (char *)&shm[20], 8);
			} else {
				write(pp[1], (char *)&shm[21], 8);
				read(pp[0], b, 8);
			}
			close(pp[0]);
			close(pp[1]);
		}
		if (shm[16] == 1) {	/* %ymm1 across a (stopped) getuid() */
			unsigned long y[4], ax;

			shm[16] = 0;
			__asm__ volatile("vpxor %%ymm1, %%ymm1, %%ymm1\n\t"
					 "movl $24, %%eax\n\t"
					 "syscall\n\t"
					 "vmovdqu %%ymm1, (%1)\n\t"
					 "vzeroupper"
					 : "=&a"(ax) : "r"(y)
					 : "rcx", "rdx", "r11", "xmm1", "memory");
			memcpy((void *)&shm[24], y, sizeof(y));
			shm[30] = 1;
		}
		if (shm[13] == 1) {
			pthread_t w;

			shm[13] = 2;
			pthread_create(&w, 0, writer, 0);
		}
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

	/* PCSXREG: the upper half of %ymm1, set while stopped */
	shm[30] = 0;
	ok("PCSEXIT getuid", ctl_set(fd, PCSEXIT, SYS_getuid));
	shm[16] = 1;
	ok("PCWSTOP at getuid's exit", ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHY) == PR_SYSEXIT && LWPS(LW_WHAT) == SYS_getuid);
	{
		static unsigned char xb[8 + 8192];
		unsigned int *h = (unsigned int *)(xb + 8), i, sz;
		unsigned char *ymm = 0, *xs = 0;
		int xf, n;

		snprintf(path, sizeof(path), "/proc/%d/lwp/1/xregs", a);
		xf = open(path, O_RDONLY);
		n = xf >= 0 ? read(xf, xb + 8, 8192) : -1;
		close(xf);
		sz = n > 32 ? h[1] : 0;
		ok("read xregs", n > 32 && h[0] == 1 && sz == (unsigned)n);
		for (i = 0; sz && i < h[7]; i++) {
			if (h[8 + 4 * i] == PRX_YMM)
				ymm = xb + 8 + h[8 + 4 * i + 3];
			if (h[8 + 4 * i] == PRX_XSAVE)
				xs = xb + 8 + h[8 + 4 * i + 3];
		}
		ok("xregs: XSAVE and YMM items", xs && ymm);
		if (xs && ymm) {
			*(long *)xb = PCSXREG;
			for (i = 0; i < 16; i++)	/* %ymm1's upper half */
				ymm[16 + i] = 0xa0 + i;
			*(unsigned long *)(xs + 512) |= 4;	/* xstate_bv: YMM */
			ok("PCSXREG", write(fd, xb, 8 + sz) == 8 + (int)sz);
			h[0] = 2;		/* not PR_TYPE_XSAVE */
			ok("PCSXREG: a bad header is refused",
			   write(fd, xb, 8 + sz) < 0);
			h[0] = 1;
		}
	}
	ok("clear PCSEXIT, PCRUN", ctl_set(fd, PCSEXIT, 0) && ctl2(fd, PCRUN, 0));
	for (err = 0; err < 50 && !shm[30]; err++)
		usleep(10000);
	ok("%ymm1: low half as it was, upper half as set",
	   shm[30] && shm[24] == 0 && shm[25] == 0 &&
	   (unsigned long)shm[26] == 0xa7a6a5a4a3a2a1a0UL &&
	   (unsigned long)shm[27] == 0xafaeadacabaaa9a8UL);

	/* a signal stop; then the handler runs */
	ok("PCSTRACE SIGUSR1", ctl_set4(fd, PCSTRACE, SIGUSR1, 0, 0));
	kill(a, SIGUSR1);
	ok("PCWSTOP", ctl1(fd, PCWSTOP));
	ok("status: signalled, SIGUSR1, cursig, siginfo from us",
	   status(a) && LWPS(LW_WHY) == PR_SIGNALLED &&
	   LWPS(LW_WHAT) == SIGUSR1 && LWPS(LW_CURSIG) == SIGUSR1 &&
	   LWPI(LW_INFO) == SIGUSR1 && LWPI(LW_INFO + 16) == getpid());
	ok("the handler has not run yet", shm[10] == 0);
	ok("PCRUN", ctl2(fd, PCRUN, 0));
	for (err = 0; err < 50 && shm[10] != 1; err++)
		usleep(10000);
	ok("the handler ran", shm[10] == 1);

	/* PRCSIG: the signal is dropped */
	kill(a, SIGUSR1);
	ok("stopped for it again", ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHY) == PR_SIGNALLED);
	ok("PCRUN PRCSIG", ctl2(fd, PCRUN, PRCSIG));
	c0 = shm[0];
	usleep(150000);
	ok("dropped: no handler, runs on", shm[10] == 1 && shm[0] != c0);

	/* PCSSIG: SIGUSR2 instead */
	kill(a, SIGUSR1);
	ok("stopped for it a third time", ctl1(fd, PCWSTOP));
	{
		struct { long code; int si[64]; } m;

		memset(&m, 0, sizeof(m));
		m.code = PCSSIG;
		m.si[0] = SIGUSR2;
		ok("PCSSIG SIGUSR2", write(fd, &m, sizeof(m)) == sizeof(m));
	}
	ok("status: cursig SIGUSR2", status(a) && LWPS(LW_CURSIG) == SIGUSR2);
	ok("PCRUN", ctl2(fd, PCRUN, 0));
	for (err = 0; err < 50 && shm[11] != 1; err++)
		usleep(10000);
	ok("SIGUSR2's handler ran, not SIGUSR1's", shm[11] == 1 && shm[10] == 1);
	ok("PCSTRACE none", ctl_set4(fd, PCSTRACE, 0, 0, 0));

	/* a breakpoint: a fault stop, cleared, so no SIGTRAP */
	ok("PCSFAULT FLTBPT", ctl_set4(fd, PCSFAULT, FLTBPT, 0, 0));
	shm[5] = 1;
	ok("PCWSTOP", ctl1(fd, PCWSTOP));
	ok("status: faulted, FLTBPT", status(a) &&
	   LWPS(LW_WHY) == PR_FAULTED && LWPS(LW_WHAT) == FLTBPT);
	ok("PCRUN PRCFAULT", ctl2(fd, PCRUN, PRCFAULT));
	for (err = 0; err < 50 && shm[6] != 1; err++)
		usleep(10000);
	ok("went on after the breakpoint, alive",
	   shm[6] == 1 && waitpid(a, &wst, WNOHANG) == 0);

	/* the fast trap (a SIGSEGV that is emulated) stops for nothing */
	ok("PCSFAULT FLTBOUNDS FLTACCESS, PCSTRACE SIGSEGV",
	   ctl_set4(fd, PCSFAULT, FLTBOUNDS, FLTACCESS, 0) &&
	   ctl_set4(fd, PCSTRACE, SIGSEGV, 0, 0));
	shm[7] = 1;
	usleep(150000);
	c0 = shm[8];
	usleep(100000);
	ok("gethrtime() in a loop: not stopped", shm[8] != c0 && status(a) &&
	   !(LWPI(LW_FLAGS) & PR_STOPPED));
	shm[7] = 0;
	ok("tracing off", ctl_set4(fd, PCSFAULT, 0, 0, 0) &&
	   ctl_set4(fd, PCSTRACE, 0, 0, 0));

	/* watchpoints: written, read, executed */
	ok("PCSFAULT FLTWATCH FLTTRACE",
	   ctl_set4(fd, PCSFAULT, FLTWATCH, FLTTRACE, 0));
	ok("PCWATCH write shm[0]", ctl_watch(fd, &shm[0], 8, WA_WRITE));
	ok("PCWSTOP", ctl1(fd, PCWSTOP));
	ok("status: faulted, FLTWATCH", status(a) &&
	   LWPS(LW_WHY) == PR_FAULTED && LWPS(LW_WHAT) == FLTWATCH);
	ok("pr_info: TRAP_WWATCH at shm[0], trapped after",
	   LWPI(LW_INFO + 4) == TRAP_WWATCH &&
	   LWPL(LW_INFO + 16) == (long)&shm[0] && LWPI(LW_INFO + 24) == 1);
	c0 = shm[0];
	ok("PCRUN PRCFAULT, PCWSTOP: the next write",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && shm[0] == c0 + 1);
	ok("PCWATCH off", ctl_watch(fd, &shm[0], 8, 0));
	ok("PCWATCH read shm[7]", ctl_watch(fd, &shm[7], 8, WA_READ));
	ok("PCRUN, stops: TRAP_RWATCH at shm[7]",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && LWPI(LW_INFO + 4) == TRAP_RWATCH &&
	   LWPL(LW_INFO + 16) == (long)&shm[7]);
	ok("PCWATCH off", ctl_watch(fd, &shm[7], 8, 0));
	ok("PCWATCH execute tick", ctl_watch(fd, (void *)tick, 1, WA_EXEC));
	ok("PCRUN, stops on it: TRAP_XWATCH, pc there, before",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && LWPI(LW_INFO + 4) == TRAP_XWATCH &&
	   LWPL(LW_REG + 8 * R_RIP) == (long)tick &&
	   LWPL(LW_INFO + 32) == (long)tick && LWPI(LW_INFO + 24) == 0);
	/* stepping over it, as libproc's Pxecwapt() does */
	ok("off, PRSTEP: one instruction on (FLTTRACE)",
	   ctl_watch(fd, (void *)tick, 1, 0) &&
	   ctl2(fd, PCRUN, PRCFAULT | PRSTEP) && ctl1(fd, PCWSTOP) &&
	   status(a) && LWPS(LW_WHAT) == FLTTRACE &&
	   LWPL(LW_REG + 8 * R_RIP) != (long)tick);
	ok("on again, PCRUN: stops at the next call",
	   ctl_watch(fd, (void *)tick, 1, WA_EXEC) &&
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH &&
	   LWPL(LW_REG + 8 * R_RIP) == (long)tick);
	ok("PCWATCH off", ctl_watch(fd, (void *)tick, 1, 0));
	/* a thread created after the watchpoint was set has it too */
	ok("PCWATCH write shm[14], then a new thread writes it",
	   ctl_watch(fd, &shm[14], 8, WA_WRITE));
	shm[13] = 1;
	ok("PCRUN, stops: FLTWATCH in the new LWP",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && LWPI(LW_INFO + 4) == TRAP_WWATCH &&
	   LWPL(LW_INFO + 16) == (long)&shm[14] && LWPI(4) != 1);
	ok("PCWATCH off", ctl_watch(fd, &shm[14], 8, 0));
	/* accesses by the kernel, in system calls */
	ok("PCWATCH write shm[20], the child read()s into it",
	   ctl_watch(fd, &shm[20], 8, WA_WRITE));
	shm[15] = 1;
	/* in the LWP that read(), not the writer thread asleep meanwhile */
	ok("PCRUN, stops after read(): TRAP_WWATCH at shm[20], LWP 1",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && LWPI(LW_INFO + 4) == TRAP_WWATCH &&
	   LWPI(4) == 1 &&
	   LWPL(LW_INFO + 16) == (long)&shm[20] && LWPI(LW_INFO + 24) == 1 &&
	   !memcmp((char *)&shm[20], "abcdefgh", 8));
	ok("PCWATCH off", ctl_watch(fd, &shm[20], 8, 0));
	ok("PCWATCH read shm[21], the child write()s it",
	   ctl_watch(fd, &shm[21], 8, WA_READ));
	shm[15] = 2;
	ok("PCRUN, stops after write(): TRAP_RWATCH at shm[21]",
	   ctl2(fd, PCRUN, PRCFAULT) && ctl1(fd, PCWSTOP) && status(a) &&
	   LWPS(LW_WHAT) == FLTWATCH && LWPI(LW_INFO + 4) == TRAP_RWATCH &&
	   LWPL(LW_INFO + 16) == (long)&shm[21]);
	ok("PCWATCH off", ctl_watch(fd, &shm[21], 8, 0));
	ok("PCWATCH: 40 bytes (5 debug registers) refused",
	   !ctl_watch(fd, &shm[16], 40, WA_WRITE));
	ok("PCWATCH: overlapping areas refused",
	   ctl_watch(fd, &shm[16], 8, WA_WRITE) &&
	   !ctl_watch(fd, (char *)&shm[16] + 4, 8, WA_READ) &&
	   ctl_watch(fd, &shm[16], 8, 0));
	ok("PCRUN: runs on", ctl2(fd, PCRUN, PRCFAULT));
	c0 = shm[0];
	usleep(50000);
	ok("no watchpoints: not stopped", shm[0] != c0);
	ok("tracing off", ctl_set4(fd, PCSFAULT, 0, 0, 0));

	/* run-on-last-close; it takes the watchpoint away (or SIGTRAP kills) */
	ok("PCSTOP, PCWATCH left set, PCSET PR_RLC, close", ctl1(fd, PCSTOP) &&
	   ctl_watch(fd, &shm[0], 8, WA_WRITE) &&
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
