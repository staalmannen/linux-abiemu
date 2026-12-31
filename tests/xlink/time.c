/* SPDX-License-Identifier: GPL-2.0 */
/*
 * time - the calls that carry a timeval or timespec, through a BSD's
 * own libc: utimes, futimes, lutimes, pselect, sigtimedwait, the POSIX
 * timers, clock_settime and settimeofday.  The interesting builds are
 * the i386 ones (OS_I386), where NetBSD's and OpenBSD's time_t is 64
 * bits and Linux's 32-bit calls take 32: the times set here are after
 * 2038 there.  No BSD headers: the layouts are spelled out below.
 */
#if defined(OS_I386) && defined(OS_FREEBSD)
typedef long bsd_time_t;		/* FreeBSD i386: 32 bits */
#else
typedef long long bsd_time_t;
#endif
struct ts { bsd_time_t s; long ns; };
#if defined(OS_NETBSD)
struct tv { bsd_time_t s; int us; };	/* (suseconds_t is an int) */
#else
struct tv { bsd_time_t s; long us; };
#endif
struct its { struct ts interval, value; };
#if defined(OS_OPENBSD)
typedef unsigned int sigset_t;
#define SIGADD(set, n)	(*(set) |= 1U << ((n) - 1))
#define SIGZERO(set)	(*(set) = 0)
#else
typedef struct { unsigned int w[4]; } sigset_t;
#define SIGADD(set, n)	((set)->w[0] |= 1U << ((n) - 1))
#define SIGZERO(set)	((set)->w[0] = (set)->w[1] = (set)->w[2] = (set)->w[3] = 0)
#endif

#if defined(OS_NETBSD)
#define utimes		__utimes50
#define futimes		__futimes50
#define lutimes		__lutimes50
#define stat		__stat50
#define lstat		__lstat50
#define sigtimedwait	__sigtimedwait50
#define sigprocmask	__sigprocmask14
#define pselect		__pselect50
#define clock_gettime	__clock_gettime50
#define clock_settime	__clock_settime50
#define gettimeofday	__gettimeofday50
#define settimeofday	__settimeofday50
#define timer_settime	__timer_settime50
#define timer_gettime	__timer_gettime50
#define ERRNO		(*__errno())
#define CLOCK_MONO	3
#define SI_USER_CODE	0
#define SI_TIMER_CODE	(-2)
int *__errno(void);
#elif defined(OS_FREEBSD)
#define ERRNO		(*__error())
#define CLOCK_MONO	4
#define SI_USER_CODE	0x10001
#define SI_TIMER_CODE	0x10003
int *__error(void);
#else
#define ERRNO		(*__errno())
#define CLOCK_MONO	3
#define SI_USER_CODE	0
int *__errno(void);
#endif

/*
 * siginfo: where the pid and the sigval are.  i386 aligns 64-bit
 * members to 4 bytes; every other 32-bit ABI to 8, which gives NetBSD's
 * and OpenBSD's 32-bit siginfo and stat the 64-bit offsets.
 */
#if defined(OS_I386)
#define I386	1
#else
#define I386	0
#endif
#if defined(OS_FREEBSD)
#define SI_PID	12
#define SI_VAL	(sizeof(long) == 4 ? 28 : 32)
#elif defined(OS_NETBSD)
#define SI_PID	(I386 ? 12 : 16)
#define SI_VAL	(SI_PID + 8)
#else
#define SI_PID	(I386 ? 12 : 16)
#endif

/* struct stat: where st_atim and st_mtim are */
#if defined(OS_FREEBSD)
#define ST_ATIM	(I386 ? 52 : 48)	/* (i386: after st_atim_ext) */
#define ST_MTIM	64
#elif defined(OS_NETBSD)
#define ST_ATIM	(I386 ? 40 : 48)
#define ST_MTIM	(I386 ? 52 : 64)
#else
#define ST_ATIM	32
#define ST_MTIM	(I386 ? 44 : 48)
#endif

#define SIGALRM	14
#define SIGUSR1	30
#define SIGUSR2	31
#define EAGAIN	35

int printf(const char *, ...);
int fflush(void *);
int open(const char *, int, ...);
int close(int);
int unlink(const char *);
int symlink(const char *, const char *);
int getpid(void);
int kill(int, int);
int utimes(const char *, const struct tv *);
int futimes(int, const struct tv *);
int lutimes(const char *, const struct tv *);
int stat(const char *, void *);
int lstat(const char *, void *);
int sigprocmask(int, const sigset_t *, sigset_t *);
#if defined(OS_OPENBSD)
/* (no sigtimedwait in its libc: sigwait calls this) */
int __thrsigdivert(sigset_t, void *, const struct ts *);
#define sigtimedwait(set, info, ts)	__thrsigdivert(*(set), info, ts)
#else
int sigtimedwait(const sigset_t *, void *, const struct ts *);
#endif
int pselect(int, void *, void *, void *, const struct ts *, const sigset_t *);
int sigwait(const sigset_t *, int *);
int clock_gettime(int, struct ts *);
int clock_settime(int, const struct ts *);
int gettimeofday(struct tv *, void *);
int settimeofday(const struct tv *, const void *);
#if defined(OS_FREEBSD)
/* (librt's timer_* wrap these, which are in libc) */
#define timer_create	ktimer_create
#define timer_delete	ktimer_delete
#define timer_settime	ktimer_settime
#define timer_gettime	ktimer_gettime
#endif
#if !defined(OS_OPENBSD)
int timer_create(int, void *, int *);
int timer_delete(int);
int timer_settime(int, int, const struct its *, struct its *);
int timer_gettime(int, struct its *);
#endif

static int fails;

static void ok(const char *what, int cond)
{
	printf("%s %s\n", cond ? "ok" : "not ok", what);
	fflush(0);	/* (what a signal would lose) */
	if (!cond)
		fails++;
}

static long long elapsed_ms(const struct ts *t0)
{
	struct ts t1;

	clock_gettime(CLOCK_MONO, &t1);
	return (t1.s - t0->s) * 1000LL + (t1.ns - t0->ns) / 1000000;
}

static int stat_time(const char *path, int follow, int off,
		     bsd_time_t s, long ns)
{
	char sb[256];
	struct ts *t = (struct ts *)(sb + off);

	if ((follow ? stat(path, sb) : lstat(path, sb)) != 0)
		return 0;
	if (t->s != s || t->ns != ns) {
		printf("  %s: %lld.%09ld, want %lld.%09ld\n", path,
		       (long long)t->s, t->ns, (long long)s, ns);
		return 0;
	}
	return 1;
}

int main(void)
{
#if defined(OS_I386) && defined(OS_FREEBSD)
	bsd_time_t base = 2000000000;	/* (2033) */
#else
	bsd_time_t base = 4102444800LL;	/* 2100-01-01 */
#endif
	struct tv tv[2];
	struct ts t0, to;
	char info[128];
	sigset_t set;
	int fd, r, e;

	/* utimes, futimes, lutimes */
	fd = open("/tmp/tfile", 0x201, 0644);	/* O_WRONLY | O_CREAT */
	tv[0].s = base; tv[0].us = 250000;
	tv[1].s = base + 1; tv[1].us = 500000;
	ok("utimes", utimes("/tmp/tfile", tv) == 0);
	ok("utimes atime", stat_time("/tmp/tfile", 1, ST_ATIM, base, 250000000));
	ok("utimes mtime", stat_time("/tmp/tfile", 1, ST_MTIM, base + 1, 500000000));
	tv[1].s = base + 2; tv[1].us = 750000;
	ok("futimes", futimes(fd, tv) == 0);
	ok("futimes mtime", stat_time("/tmp/tfile", 1, ST_MTIM, base + 2, 750000000));
	close(fd);
#if !defined(OS_OPENBSD)		/* (OpenBSD has no lutimes) */
	unlink("/tmp/tlink");
	symlink("tfile", "/tmp/tlink");
	tv[1].s = base + 3; tv[1].us = 0;
	ok("lutimes", lutimes("/tmp/tlink", tv) == 0);
	ok("lutimes link mtime", stat_time("/tmp/tlink", 0, ST_MTIM, base + 3, 0));
	ok("lutimes target untouched",
	   stat_time("/tmp/tfile", 1, ST_MTIM, base + 2, 750000000));
	unlink("/tmp/tlink");
#endif
	unlink("/tmp/tfile");

	/* pselect: 150 ms with nothing to wait for */
	to.s = 0; to.ns = 150000000;
	clock_gettime(CLOCK_MONO, &t0);
	SIGZERO(&set);
	r = pselect(0, 0, 0, 0, &to, &set);
	e = elapsed_ms(&t0);
	printf("  pselect %d errno %d after %d ms\n", r, r ? ERRNO : 0, e);
	ok("pselect timeout", r == 0 && e >= 120 && e < 2000);

	/* sigtimedwait: a timeout, then a signal sent to ourselves */
	SIGZERO(&set);
	SIGADD(&set, SIGUSR1);
	SIGADD(&set, SIGUSR2);
	SIGADD(&set, SIGALRM);
	sigprocmask(1, &set, 0);		/* SIG_BLOCK */
	SIGZERO(&set);
	SIGADD(&set, SIGUSR1);
	to.s = 0; to.ns = 200000000;
	clock_gettime(CLOCK_MONO, &t0);
	r = sigtimedwait(&set, info, &to);
	e = elapsed_ms(&t0);
	printf("  sigtimedwait %d errno %d after %d ms\n", r, ERRNO, e);
	ok("sigtimedwait timeout", r == -1 && ERRNO == EAGAIN && e >= 170 &&
	   e < 2000);
	kill(getpid(), SIGUSR1);
	to.s = 1; to.ns = 0;
	r = sigtimedwait(&set, info, &to);
	printf("  sigtimedwait %d signo %d code %#x pid %d (we are %d)\n", r,
	       *(int *)info, ((int *)info)[1 + (SI_USER_CODE != 0)],
	       *(int *)(info + SI_PID), getpid());
	ok("sigtimedwait signal", r == SIGUSR1 && *(int *)info == SIGUSR1);
	ok("sigtimedwait pid", *(int *)(info + SI_PID) == getpid());
	kill(getpid(), SIGUSR1);
	r = sigwait(&set, &e);
	ok("sigwait", r == 0 && e == SIGUSR1);

#if !defined(OS_OPENBSD)		/* (OpenBSD has no timers) */
	{
		/* { notify, signo, value }: SIGEV_SIGNAL with SIGUSR2 */
		struct { int notify, signo; void *value; void *pad[8]; } ev = {
			1, SIGUSR2, (void *)0x5a5a
		};
		struct its it = { { 0, 0 }, { 0, 100000000 } }, cur;
		int t = -1;

		r = timer_create(CLOCK_MONO, &ev, &t);
		ok("timer_create", r == 0);
		ok("timer_settime", timer_settime(t, 0, &it, 0) == 0);
		r = timer_gettime(t, &cur);
		printf("  timer_gettime %d: %lld.%09ld left\n", r,
		       (long long)cur.value.s, cur.value.ns);
		ok("timer_gettime", r == 0 && cur.value.s == 0 &&
		   cur.value.ns > 0 && cur.value.ns <= 100000000);
		SIGZERO(&set);
		SIGADD(&set, SIGUSR2);
		to.s = 2; to.ns = 0;
		clock_gettime(CLOCK_MONO, &t0);
		r = sigtimedwait(&set, info, &to);
		e = elapsed_ms(&t0);
		printf("  timer signal %d after %d ms, value %#lx code %d\n", r,
		       e, *(unsigned long *)(info + SI_VAL),
		       ((int *)info)[1 + (SI_USER_CODE != 0)]);
		ok("timer signal", r == SIGUSR2 && e < 1000);
		ok("timer value", *(unsigned long *)(info + SI_VAL) == 0x5a5a);
		ok("timer code",
		   ((int *)info)[1 + (SI_USER_CODE != 0)] == SI_TIMER_CODE);
		ok("timer_delete", timer_delete(t) == 0);
	}
#endif

	/* setting the clock to what it is (as root) */
	clock_gettime(0, &to);
	ok("clock_settime", clock_settime(0, &to) == 0);
	gettimeofday(&tv[0], 0);
	ok("settimeofday", settimeofday(&tv[0], 0) == 0);

	printf("RESULT time: %s\n", fails ? "FAIL" : "PASS");
	return fails != 0;
}
