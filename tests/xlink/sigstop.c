/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sigstop - signal stops (PCSTRACE) of illumos' /proc for signals that
 * are ignored or blocked when sent, and PCUNKILL.  An ignored signal
 * stops the process and is gone; a blocked one stops it once it is
 * unblocked (by sigprocmask, sigsuspend or the return from a handler),
 * also before a default action that would end the process.
 * No illumos headers; structures and numbers from its procfs.h.
 */
typedef struct { unsigned int s[4]; } sigset_t;
struct sigaction {
	int sa_flags;
	void (*sa_handler)(int);
	sigset_t sa_mask;
	int sa_resv[2];
};

int printf(const char *, ...);
int snprintf(char *, unsigned long, const char *, ...);
int open(const char *, int, ...);
long write(int, const void *, unsigned long);
long read(int, void *, unsigned long);
int close(int);
int fork(void);
int kill(int, int);
int getpid(void);
int getppid(void);
int waitpid(int, int *, int);
int usleep(unsigned);
void _exit(int);
unsigned alarm(unsigned);
int sigaction(int, const struct sigaction *, struct sigaction *);
int sigprocmask(int, const sigset_t *, sigset_t *);
int sigsuspend(const sigset_t *);
void *mmap(void *, unsigned long, int, int, int, long);
void *memset(void *, int, unsigned long);
void *memcpy(void *, const void *, unsigned long);

enum { PCSTOP = 1, PCTWSTOP = 4, PCRUN = 5, PCUNKILL = 10, PCSTRACE = 12 };
#define PRCSIG		1
#define PR_REQUESTED	1
#define PR_SIGNALLED	2
#define SIGTERM		15
#define SIGUSR1		16
#define SIGUSR2		17
#define SIGCLD		18
#define SIG_SETMASK	3
#define WNOHANG		0x40
#define EINVAL		22
int *___errno(void);

/* pstatus_t: pr_sigpend, and pr_lwp's pr_why, pr_what, pr_cursig, pr_info */
#define ST_SIGPEND	32
#define ST_LWP		(sizeof(long) == 8 ? 384 : 336)
#define LW_WHY		(ST_LWP + 8)
#define LW_WHAT		(ST_LWP + 10)
#define LW_CURSIG	(ST_LWP + 12)
#define LW_INFO		(ST_LWP + 16)
#define SI_PID		(sizeof(long) == 8 ? 16 : 12)

static volatile int *shm;
enum { CMD, ACK, USR1, USR2, HOLD, LOOPS, WSTAT };
enum { C_BLOCK = 1, C_UNBLOCK, C_SUSPEND, C_FORK, C_EXIT };

static int nfail, ntest, pid, ctl;
static char st[2048];

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

static sigset_t set2(int a, int b)
{
	sigset_t s = { { 0 } };

	if (a)
		s.s[(a - 1) / 32] |= 1u << (a - 1) % 32;
	if (b)
		s.s[(b - 1) / 32] |= 1u << (b - 1) % 32;
	return s;
}

static void h1(int s) { shm[USR1]++; }
static void h2(int s)
{
	shm[USR2]++;
	while (shm[HOLD])
		usleep(1000);
}

static void child(void)
{
	struct sigaction sa;
	sigset_t none = set2(0, 0), some = set2(SIGUSR1, SIGTERM);
	int i, c, w;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = h1;
	sigaction(SIGUSR1, &sa, 0);
	sa.sa_handler = h2;
	sa.sa_mask = set2(SIGTERM, 0);	/* held while h2 runs */
	sigaction(SIGUSR2, &sa, 0);
	for (;;) {
		usleep(2000);
		shm[LOOPS]++;
		c = shm[CMD];
		if (!c)
			continue;
		shm[CMD] = 0;
		switch (c) {
		case C_BLOCK:
			sigprocmask(SIG_SETMASK, &some, 0);
			break;
		case C_UNBLOCK:
			sigprocmask(SIG_SETMASK, &none, 0);
			break;
		case C_SUSPEND:
			sigsuspend(&none);
			break;
		case C_FORK:
			i = fork();
			if (!i)
				_exit(7);
			while (waitpid(i, &w, 0) < 0)
				;
			shm[WSTAT] = w;
			break;
		case C_EXIT:
			_exit(3);
		}
		shm[ACK]++;
	}
}

static int ctlmsg(long code, const void *arg, int len)
{
	char b[64];

	memcpy(b, &code, sizeof(code));
	memcpy(b + sizeof(code), arg, len);
	return write(ctl, b, sizeof(code) + len) == (long)sizeof(code) + len;
}

static int ctl1(long code, long arg)
{
	return ctlmsg(code, &arg, sizeof(arg));
}

static int trace(int a, int b)
{
	sigset_t s = set2(a, b);

	return ctlmsg(PCSTRACE, &s, sizeof(s));
}

static int half(int off) { return *(short *)(st + off); }
static int word(int off) { return *(int *)(st + off); }

static int status(void)
{
	char name[64];
	int fd, n;

	memset(st, 0, sizeof(st));
	snprintf(name, sizeof(name), "/proc/%d/status", pid);
	fd = open(name, 0);
	n = read(fd, st, sizeof(st));
	close(fd);
	return n > LW_INFO + 32;
}

/* wait until stopped for @sig (by @from, if set) */
static int stopped_for(int sig, int from)
{
	return ctl1(PCTWSTOP, 3000) && status() &&
	       half(LW_WHY) == PR_SIGNALLED && half(LW_WHAT) == sig &&
	       half(LW_CURSIG) == sig && word(LW_INFO) == sig &&
	       (!from || word(LW_INFO + SI_PID) == from);
}

static int runs_on(void)	/* not stopped, and going round its loop */
{
	int i, c = shm[LOOPS];

	for (i = 0; i < 300 && shm[LOOPS] < c + 3; i++)
		usleep(5000);
	return shm[LOOPS] >= c + 3 && status() && !half(LW_WHY);
}

static int reach(int what, int v)
{
	int i;

	for (i = 0; i < 400 && shm[what] != v; i++)
		usleep(5000);
	return shm[what] == v;
}

static int cmd(int c)		/* ... and wait until it is done */
{
	int a = shm[ACK];

	shm[CMD] = c;
	return reach(ACK, a + 1);
}

static int pending(int sig)
{
	return status() &&
	       (word(ST_SIGPEND + (sig - 1) / 32 * 4) >> (sig - 1) % 32 & 1);
}

int main(void)
{
	char name[64];
	int w, me = getpid();

	alarm(50);
	shm = mmap(0, 4096, 3, 0x101, -1, 0);
	pid = fork();
	if (!pid)
		child();
	snprintf(name, sizeof(name), "/proc/%d/ctl", pid);
	ctl = open(name, 1);
	check(ctl >= 0 && runs_on(), "open ctl, the child runs");

	/* ignored (by default) */
	check(trace(SIGCLD, SIGUSR1), "PCSTRACE SIGCLD SIGUSR1");
	kill(pid, SIGCLD);
	check(stopped_for(SIGCLD, me), "an ignored signal: stopped for it");
	check(ctl1(PCRUN, 0) && runs_on(), "PCRUN: ignored, runs on");
	kill(pid, SIGCLD);
	check(stopped_for(SIGCLD, me), "stopped for the next one");
	kill(pid, SIGCLD);
	check(ctl1(PCRUN, PRCSIG), "another while stopped, PCRUN PRCSIG");
	check(stopped_for(SIGCLD, me) && ctl1(PCRUN, 0) && runs_on(),
	      "stopped for that one too, runs on");
	shm[CMD] = C_FORK;
	check(stopped_for(SIGCLD, 0), "a child ends: stopped for SIGCLD");
	check(ctl1(PCRUN, 0) && reach(WSTAT, 7 << 8), "its status is there");

	/* blocked, with a handler */
	check(cmd(C_BLOCK), "SIGUSR1 and SIGTERM blocked");
	kill(pid, SIGUSR1);
	check(runs_on() && pending(SIGUSR1), "sent: pending, not stopped");
	shm[CMD] = C_UNBLOCK;
	check(stopped_for(SIGUSR1, me) && !shm[USR1],
	      "unblocked: stopped for it, its handler not run");
	check(ctl1(PCRUN, 0) && reach(USR1, 1) && runs_on(),
	      "PCRUN: the handler ran");

	/* blocked, default action: end */
	check(trace(SIGTERM, 0) && cmd(C_BLOCK), "PCSTRACE SIGTERM, blocked");
	kill(pid, SIGTERM);
	check(runs_on(), "SIGTERM sent: not stopped");
	shm[CMD] = C_UNBLOCK;
	check(stopped_for(SIGTERM, me), "unblocked: stopped, not ended");
	check(ctl1(PCRUN, PRCSIG) && runs_on(), "PCRUN PRCSIG: lives on");

	check(cmd(C_BLOCK), "blocked");
	kill(pid, SIGTERM);
	shm[CMD] = C_SUSPEND;
	check(stopped_for(SIGTERM, me), "sigsuspend: stopped for it");
	check(ctl1(PCRUN, PRCSIG), "PCRUN PRCSIG");
	usleep(50000);
	check(waitpid(pid, &w, WNOHANG) == 0, "alive, in sigsuspend");
	kill(pid, SIGUSR1);		/* (not traced) */
	check(reach(USR1, 2) && cmd(C_UNBLOCK) && runs_on(),
	      "SIGUSR1 ends the sigsuspend");

	shm[HOLD] = 1;
	kill(pid, SIGUSR2);
	check(reach(USR2, 1), "in a handler that holds SIGTERM");
	kill(pid, SIGTERM);
	usleep(50000);
	check(status() && !half(LW_WHY), "SIGTERM sent: not stopped");
	shm[HOLD] = 0;
	check(stopped_for(SIGTERM, me), "the handler returns: stopped");
	check(ctl1(PCRUN, PRCSIG) && runs_on(), "PCRUN PRCSIG: lives on");

	/* PCUNKILL */
	check(trace(0, 0) && cmd(C_BLOCK), "no tracing, blocked");
	kill(pid, SIGTERM);
	kill(pid, SIGUSR1);
	check(pending(SIGTERM) && pending(SIGUSR1), "both pending");
	check(ctl1(PCUNKILL, SIGTERM) && !pending(SIGTERM) &&
	      pending(SIGUSR1), "PCUNKILL SIGTERM: only SIGUSR1 pending");
	check(cmd(C_UNBLOCK) && reach(USR1, 3) && runs_on(),
	      "unblocked: lives on, SIGUSR1's handler ran");
	check(ctl1(PCUNKILL, SIGTERM) && runs_on(), "PCUNKILL, not pending: 0");
	check(!ctl1(PCUNKILL, 9) && *___errno() == EINVAL,
	      "PCUNKILL SIGKILL: EINVAL");
	check(trace(SIGUSR1, 0), "PCSTRACE SIGUSR1");
	kill(pid, SIGUSR1);
	check(stopped_for(SIGUSR1, me) && ctl1(PCUNKILL, SIGUSR1) &&
	      ctl1(PCRUN, 0) && reach(USR1, 4),
	      "PCUNKILL spares the signal stopped for");

	check(trace(0, 0), "no tracing");
	shm[CMD] = C_EXIT;
	check(waitpid(pid, &w, 0) == pid && w == 3 << 8, "the child ends");
	printf("RESULT sigstop: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
