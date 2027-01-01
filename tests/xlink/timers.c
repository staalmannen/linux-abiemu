/* SPDX-License-Identifier: GPL-2.0 */
/*
 * timers - illumos timers, queued signals, asynchronous I/O and message
 * queues through illumos' own libc, and their notifications by signal,
 * by thread and on an event port.  No illumos headers.
 */
typedef unsigned long size_t;
typedef unsigned long uintptr_t;
typedef long ssize_t;
typedef int pid_t;
typedef int timer_t;
typedef void *mqd_t;

union sigval { int sival_int; void *sival_ptr; };
struct timespec { long tv_sec, tv_nsec; };
struct itimerspec { struct timespec it_interval, it_value; };
struct timeval { long tv_sec, tv_usec; };
struct itimerval { struct timeval it_interval, it_value; };

struct sigevent {
	int		sigev_notify, sigev_signo;
	union sigval	sigev_value;
	void		(*sigev_notify_function)(union sigval);
	void		*sigev_notify_attributes;
	int		pad2;
};

typedef struct port_notify { int portnfy_port; void *portnfy_user; } port_notify_t;

typedef struct port_event {
	int		portev_events;
	unsigned short	portev_source, portev_pad;
	uintptr_t	portev_object;
	void		*portev_user;
} port_event_t;

typedef struct { unsigned int w[4]; } sigset_t;

typedef union siginfo {
	struct {
		int	si_signo, si_code, si_errno;
#ifdef __LP64__
		int	pad;
#endif
		int	si_pid;
#ifdef __LP64__
		int	pad2;	/* (a union with a clock_t follows) */
#endif
		int	si_uid;
		union sigval si_value;
	} i;
	char	room[256];
} siginfo_t;

struct sigaction {
	int		sa_flags;
	void		(*sa_sigaction)(int, siginfo_t *, void *);
	sigset_t	sa_mask;
#ifndef __LP64__
	int		sa_resv[2];
#endif
};

typedef struct aiocb {
	int		aio_fildes;
	void		*aio_buf;
	size_t		aio_nbytes;
	long		aio_offset;
	int		aio_reqprio;
	struct sigevent	aio_sigevent;
	int		aio_lio_opcode;
	struct { ssize_t aio_return; int aio_errno; } aio_resultp;
	int		aio_state;
	int		aio_pad[8];
} aiocb_t;

struct mq_attr { long mq_flags, mq_maxmsg, mq_msgsize, mq_curmsgs; int pad[12]; };
struct stat_room { char b[256]; };

int timer_create(int, struct sigevent *, timer_t *);
int timer_delete(timer_t);
int timer_settime(timer_t, int, const struct itimerspec *, struct itimerspec *);
int timer_gettime(timer_t, struct itimerspec *);
int timer_getoverrun(timer_t);
int setitimer(int, const struct itimerval *, struct itimerval *);
int getitimer(int, struct itimerval *);
int clock_gettime(int, struct timespec *);
int clock_getres(int, struct timespec *);
int port_create(void);
int port_get(int, port_event_t *, struct timespec *);
int port_getn(int, port_event_t *, unsigned, unsigned *, struct timespec *);
int sigaction(int, const struct sigaction *, struct sigaction *);
int sigemptyset(sigset_t *);
int sigaddset(sigset_t *, int);
int sigprocmask(int, const sigset_t *, sigset_t *);
int sigwaitinfo(const sigset_t *, siginfo_t *);
int sigtimedwait(const sigset_t *, siginfo_t *, const struct timespec *);
int sigwait(const sigset_t *, int *);
int sigqueue(pid_t, int, union sigval);
int kill(pid_t, int);
int aio_read(aiocb_t *);
int aio_write(aiocb_t *);
int aio_error(const aiocb_t *);
ssize_t aio_return(aiocb_t *);
int aio_suspend(const aiocb_t *const [], int, const struct timespec *);
int lio_listio(int, aiocb_t *const [], int, struct sigevent *);
mqd_t mq_open(const char *, int, ...);
int mq_close(mqd_t);
int mq_unlink(const char *);
int mq_notify(mqd_t, const struct sigevent *);
int mq_send(mqd_t, const char *, size_t, unsigned);
ssize_t mq_receive(mqd_t, char *, size_t, unsigned *);
int *___errno(void);
int printf(const char *, ...);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
int fstat(int, void *);
int open(const char *, int, ...);
int close(int);
int unlink(const char *);
pid_t fork(void);
pid_t getpid(void);
pid_t getppid(void);
unsigned getuid(void);
pid_t waitpid(pid_t, int *, int);
int usleep(unsigned);
unsigned alarm(unsigned);
long sysconf(int);
void _exit(int);

#define errno			(*___errno())
#define CLOCK_REALTIME		3
#define CLOCK_HIGHRES		4
#define CLOCK_VIRTUAL		1
#define TIMER_ABSTIME		1
#define SIGEV_NONE		1
#define SIGEV_SIGNAL		2
#define SIGEV_THREAD		3
#define SIGEV_PORT		4
#define PORT_SOURCE_AIO		1
#define PORT_SOURCE_TIMER	2
#define PORT_SOURCE_MQ		6
#define SIGALRM			14
#define SIGUSR1			16
#define SIGCLD			18
#define SIGRTMIN		42
#define SA_SIGINFO		8
#define SIG_BLOCK		1
#define SI_USER			0
#define SI_QUEUE		(-2)
#define SI_TIMER		(-3)
#define SI_ASYNCIO		(-4)
#define SI_MESGQ		(-5)
#define EINTR			4
#define EAGAIN			11
#define EINVAL			22
#define ETIME			62
#define EINPROGRESS		150
#define O_RDWR			2
#define O_CREAT			0x100
#define O_TRUNC			0x200
#define LIO_NOWAIT		0
#define LIO_WAIT		1
#define LIO_READ		1
#define LIO_WRITE		2
#define _SC_TIMER_MAX		44
#define MS			1000000L

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

static struct timespec zero = { 0, 0 }, sec = { 3, 0 }, brief = { 0, 60 * MS };
static int cookie, cookie2;

static volatile int nsig, sig_code, sig_val, sig_pid, sig_uid;

static void on_sig(int sig, siginfo_t *si, void *uc)
{
	sig_code = si->i.si_code;
	sig_val = si->i.si_value.sival_int;
	sig_pid = si->i.si_pid;
	sig_uid = si->i.si_uid;
	nsig++;
}

static int wait_for(volatile int *v, int n)
{
	int i;

	for (i = 0; i < 600 && *v < n; i++)
		usleep(5000);
	return *v >= n;
}

static volatile int nthr, thr_val;

static void on_thread(union sigval v)
{
	thr_val = v.sival_int;
	nthr++;
}

static void set(struct itimerspec *it, long val_ms, long int_ms)
{
	it->it_value.tv_sec = val_ms / 1000;
	it->it_value.tv_nsec = val_ms % 1000 * MS;
	it->it_interval.tv_sec = int_ms / 1000;
	it->it_interval.tv_nsec = int_ms % 1000 * MS;
}

static int is_port(int fd)
{
	struct stat_room st;
	int off = sizeof(long) == 8 ? 16 : 20;

	return fstat(fd, &st) == 0 &&
	       (*(unsigned *)(st.b + off) & 0xf000) == 0xe000;
}

static void signal_timers(void)
{
	struct itimerspec it, old;
	struct itimerval iv, ov;
	struct sigevent ev;
	struct timespec ts;
	siginfo_t si;
	sigset_t ss;
	timer_t t;
	int r;

	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_SIGNAL;
	ev.sigev_signo = SIGUSR1;
	ev.sigev_value.sival_int = 77;
	r = timer_create(CLOCK_REALTIME, &ev, &t);
	check(r == 0, "timer_create: SIGEV_SIGNAL");
	set(&it, 30, 0);
	nsig = 0;
	check(timer_settime(t, 0, &it, 0) == 0 && wait_for(&nsig, 1) &&
	      sig_code == SI_TIMER && sig_val == 77 && sig_pid == getpid() &&
	      sig_uid == getuid(), "its signal: SI_TIMER, value, pid, uid");
	set(&it, 5000, 2000);
	r = timer_settime(t, 0, &it, 0);
	r |= timer_gettime(t, &old);
	check(r == 0 && old.it_interval.tv_sec == 2 &&
	      (old.it_value.tv_sec == 4 || old.it_value.tv_sec == 5),
	      "timer_gettime");
	check(timer_delete(t) == 0 && timer_gettime(t, &old) == -1 &&
	      errno == EINVAL, "timer_delete");

	/* without a sigevent: SIGALRM with the timer's id */
	nsig = 0;
	r = timer_create(CLOCK_HIGHRES, 0, &t);
	set(&it, 20, 0);
	check(r == 0 && timer_settime(t, 0, &it, 0) == 0 &&
	      wait_for(&nsig, 1) && sig_code == SI_TIMER && sig_val == t,
	      "no sigevent: SIGALRM with the id");
	timer_delete(t);

	/* a blocked signal: overruns */
	ev.sigev_signo = SIGRTMIN + 1;
	timer_create(CLOCK_HIGHRES, &ev, &t);
	set(&it, 10, 10);
	timer_settime(t, 0, &it, 0);
	usleep(200000);
	sigemptyset(&ss);
	sigaddset(&ss, SIGRTMIN + 1);
	r = sigwaitinfo(&ss, &si);
	check(r == SIGRTMIN + 1 && si.i.si_code == SI_TIMER &&
	      si.i.si_value.sival_int == 77 && timer_getoverrun(t) >= 5,
	      "overruns, sigwaitinfo");
	timer_delete(t);

	check(timer_create(CLOCK_VIRTUAL, &ev, &t) == -1 && errno == EINVAL,
	      "no timers on CLOCK_VIRTUAL");
	check(clock_getres(CLOCK_HIGHRES, &ts) == 0 && ts.tv_sec == 0 &&
	      ts.tv_nsec > 0, "clock_getres");

	nsig = 0;
	iv.it_value.tv_sec = 0;
	iv.it_value.tv_usec = 20000;
	iv.it_interval = iv.it_value;
	r = setitimer(0, &iv, 0);
	check(r == 0 && wait_for(&nsig, 2), "setitimer: SIGALRM, repeated");
	memset(&iv, 0, sizeof(iv));
	r = setitimer(0, &iv, &ov);
	check(r == 0 && ov.it_interval.tv_sec == 0 &&
	      ov.it_interval.tv_usec == 20000 && getitimer(0, &ov) == 0 &&
	      !ov.it_value.tv_sec && !ov.it_value.tv_usec,
	      "setitimer's old value, getitimer");
}

static void queued_signals(void)
{
	struct timespec ts = brief;
	union sigval v;
	siginfo_t si;
	sigset_t ss;
	int st, sig;
	pid_t pid;

	nsig = 0;
	v.sival_int = 1234;
	check(sigqueue(getpid(), SIGUSR1, v) == 0 && wait_for(&nsig, 1) &&
	      sig_code == SI_QUEUE && sig_val == 1234 && sig_pid == getpid(),
	      "sigqueue: SI_QUEUE, value");
	check(sigqueue(getpid(), 999, v) == -1 && errno == EINVAL,
	      "sigqueue: a bad signal");
	sigemptyset(&ss);
	sigaddset(&ss, SIGRTMIN);
	check(sigtimedwait(&ss, &si, &ts) == -1 && errno == EAGAIN,
	      "sigtimedwait: EAGAIN");
	pid = fork();
	if (pid == 0) {
		v.sival_int = 5;
		sigqueue(getppid(), SIGRTMIN, v);
		v.sival_int = 6;
		sigqueue(getppid(), SIGRTMIN, v);
		_exit(0);
	}
	check(sigwaitinfo(&ss, &si) == SIGRTMIN && si.i.si_pid == pid &&
	      si.i.si_code == SI_QUEUE && si.i.si_value.sival_int == 5 &&
	      sigtimedwait(&ss, &si, &sec) == SIGRTMIN &&
	      si.i.si_value.sival_int == 6, "from a child, in order");
	waitpid(pid, &st, 0);
	kill(getpid(), SIGRTMIN);
	sig = 0;
	check(sigwait(&ss, &sig) == SIGRTMIN || sig == SIGRTMIN, "sigwait");
}

static void port_timers(int port)
{
	struct sigevent ev;
	struct itimerspec it, old;
	struct timespec now;
	port_notify_t pn;
	port_event_t pe;
	timer_t t, t2;
	unsigned n;
	pid_t pid;
	int r, st;

	check(is_port(port), "fstat: S_IFPORT");
	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_PORT;
	ev.sigev_value.sival_ptr = &pn;
	pn.portnfy_port = port;
	pn.portnfy_user = &cookie;
	check(timer_create(CLOCK_REALTIME, &ev, &t) == 0 &&
	      t < sysconf(_SC_TIMER_MAX), "timer_create: SIGEV_PORT");
	check(port_get(port, &pe, &zero) == -1 && errno == ETIME,
	      "not started: no event");
	set(&it, 30, 0);
	timer_settime(t, 0, &it, 0);
	r = port_get(port, &pe, &sec);
	check(r == 0 && pe.portev_source == PORT_SOURCE_TIMER &&
	      pe.portev_object == (uintptr_t)t && pe.portev_events == 1 &&
	      pe.portev_user == &cookie, "port event of a timer");
	check(port_get(port, &pe, &brief) == -1 && errno == ETIME &&
	      timer_gettime(t, &old) == 0 && !old.it_value.tv_sec &&
	      !old.it_value.tv_nsec, "once only");

	set(&it, 10, 10);
	timer_settime(t, 0, &it, 0);
	usleep(200000);
	n = 0;
	port_getn(port, &pe, 0, &n, 0);
	r = port_get(port, &pe, &zero);
	check(n == 1 && r == 0 && pe.portev_events >= 10,
	      "interval: one event counts the expirations");
	r = port_get(port, &pe, &sec);
	check(r == 0 && pe.portev_events >= 1 && pe.portev_events < 10,
	      "... and goes on");
	r = timer_gettime(t, &old);
	check(r == 0 && old.it_interval.tv_nsec == 10 * MS &&
	      old.it_value.tv_nsec > 0 && old.it_value.tv_nsec <= 10 * MS,
	      "timer_gettime of a port timer");
	set(&it, 0, 0);
	timer_settime(t, 0, &it, &old);
	while (port_get(port, &pe, &zero) == 0)
		;
	check(port_get(port, &pe, &brief) == -1, "stopped");

	pn.portnfy_user = &cookie2;
	check(timer_create(CLOCK_HIGHRES, &ev, &t2) == 0 && t2 != t,
	      "a second timer");
	clock_gettime(CLOCK_HIGHRES, &now);
	it.it_value = now;
	it.it_value.tv_nsec += 50 * MS;
	if (it.it_value.tv_nsec >= 1000 * MS) {
		it.it_value.tv_nsec -= 1000 * MS;
		it.it_value.tv_sec++;
	}
	r = timer_settime(t2, TIMER_ABSTIME, &it, 0);
	check(r == 0 && port_get(port, &pe, &sec) == 0 &&
	      pe.portev_object == (uintptr_t)t2 && pe.portev_user == &cookie2,
	      "TIMER_ABSTIME");

	/* a child has neither the timers nor their events */
	set(&it, 1, 0);
	timer_settime(t2, 0, &it, 0);
	usleep(20000);
	pid = fork();
	if (pid == 0)
		_exit(!(timer_gettime(t2, &old) == -1 && errno == EINVAL &&
			port_get(port, &pe, &zero) == -1));
	st = -1;
	waitpid(pid, &st, 0);
	check(st == 0 && port_get(port, &pe, &zero) == 0,
	      "fork: the timers stay with the parent");
	set(&it, 1, 1);
	timer_settime(t2, 0, &it, 0);
	usleep(20000);
	check(timer_delete(t2) == 0 && timer_delete(t) == 0 &&
	      port_get(port, &pe, &brief) == -1 && errno == ETIME,
	      "timer_delete takes its event back");
	pn.portnfy_port = 999;
	check(timer_create(CLOCK_HIGHRES, &ev, &t) == -1, "a bad port");

	/* SIGEV_THREAD: libc's thread reads a port of its own */
	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_THREAD;
	ev.sigev_notify_function = on_thread;
	ev.sigev_value.sival_int = 99;
	r = timer_create(CLOCK_REALTIME, &ev, &t);
	set(&it, 20, 20);
	check(r == 0 && timer_settime(t, 0, &it, 0) == 0 &&
	      wait_for(&nthr, 3) && thr_val == 99, "SIGEV_THREAD");
	check(timer_delete(t) == 0, "... timer_delete");
	usleep(50000);
	r = nthr;
	usleep(100000);
	check(nthr == r, "... stops it");
}

#define FILE "/tmp/timers-aio"

static void aio(int port)
{
	static aiocb_t a, b;
	aiocb_t *list[2] = { &a, &b };
	const aiocb_t *one[1] = { &a };
	char buf[16], buf2[16];
	port_notify_t pn = { port, &cookie };
	struct sigevent ev;
	port_event_t pe;
	int fd, r;

	fd = open(FILE, O_RDWR | O_CREAT | O_TRUNC, 0644);
	a.aio_fildes = fd;
	a.aio_buf = "hello, aio";
	a.aio_nbytes = 10;
	a.aio_sigevent.sigev_notify = SIGEV_PORT;
	a.aio_sigevent.sigev_value.sival_ptr = &pn;
	r = aio_write(&a);
	check(r == 0 && port_get(port, &pe, &sec) == 0 &&
	      pe.portev_source == PORT_SOURCE_AIO &&
	      pe.portev_object == (uintptr_t)&a &&
	      pe.portev_user == &cookie && aio_error(&a) == 0 &&
	      aio_return(&a) == 10, "aio_write: port event");

	memset(&a, 0, sizeof(a));
	memset(buf, 0, sizeof(buf));
	a.aio_fildes = fd;
	a.aio_buf = buf;
	a.aio_nbytes = 5;
	a.aio_offset = 7;
	a.aio_sigevent.sigev_notify = SIGEV_SIGNAL;
	a.aio_sigevent.sigev_signo = SIGUSR1;
	a.aio_sigevent.sigev_value.sival_int = 31;
	nsig = 0;
	r = aio_read(&a);
	check(r == 0 && wait_for(&nsig, 1) && sig_code == SI_ASYNCIO &&
	      sig_val == 31 && aio_return(&a) == 3 && !memcmp(buf, "aio", 3),
	      "aio_read: signal with SI_ASYNCIO");

	memset(&a, 0, sizeof(a));
	a.aio_fildes = fd;
	a.aio_buf = buf;
	a.aio_nbytes = 5;
	a.aio_sigevent.sigev_notify = SIGEV_NONE;
	b = a;
	a.aio_lio_opcode = b.aio_lio_opcode = LIO_READ;
	b.aio_buf = buf2;
	b.aio_offset = 5;
	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_PORT;
	ev.sigev_value.sival_ptr = &pn;
	pn.portnfy_user = &cookie2;
	r = lio_listio(LIO_NOWAIT, list, 2, &ev);
	check(r == 0 && port_get(port, &pe, &sec) == 0 &&
	      pe.portev_source == PORT_SOURCE_AIO &&
	      pe.portev_user == &cookie2 && aio_return(&a) == 5 &&
	      aio_return(&b) == 5 && !memcmp(buf, "hello", 5) &&
	      !memcmp(buf2, ", aio", 5), "lio_listio: one port event");

	r = aio_read(&a);
	check(r == 0 && aio_suspend(one, 1, &sec) == 0 && aio_error(&a) == 0 &&
	      aio_return(&a) == 5, "aio_suspend");

	nthr = 0;
	a.aio_sigevent.sigev_notify = SIGEV_THREAD;
	a.aio_sigevent.sigev_notify_function = on_thread;
	a.aio_sigevent.sigev_value.sival_int = 41;
	r = aio_read(&a);
	check(r == 0 && wait_for(&nthr, 1) && thr_val == 41,
	      "aio_read: SIGEV_THREAD");
	close(fd);
	unlink(FILE);
}

/* a child puts a message in the queue */
static int sender(mqd_t q)
{
	int st = -1;
	pid_t pid = fork(), r;

	if (pid == 0)
		_exit(mq_send(q, "msg", 3, 1) != 0);
	while ((r = waitpid(pid, &st, 0)) == -1 && errno == EINTR)
		;	/* by the notification */
	return r == pid && st == 0 ? pid : -1;
}

static void mqueues(int port)
{
	struct mq_attr at = { 0, 4, 32, 0, { 0 } };
	port_notify_t pn = { port, &cookie };
	struct sigevent ev;
	port_event_t pe;
	unsigned prio;
	char buf[32];
	mqd_t q;
	int r;

	mq_unlink("/timers-mq");
	q = mq_open("/timers-mq", O_RDWR | O_CREAT, 0600, &at);
	check(q != (mqd_t)-1, "mq_open");
	if (q == (mqd_t)-1)
		return;
	memset(&ev, 0, sizeof(ev));
	ev.sigev_notify = SIGEV_SIGNAL;
	ev.sigev_signo = SIGUSR1;
	ev.sigev_value.sival_int = 55;
	nsig = 0;
	r = mq_notify(q, &ev);
	check(r == 0 && mq_notify(q, &ev) == -1, "mq_notify, once at a time");
	check(sender(q) > 0 && wait_for(&nsig, 1) && sig_code == SI_MESGQ &&
	      sig_val == 55, "a child's mq_send: SI_MESGQ");
	check(mq_receive(q, buf, sizeof(buf), &prio) == 3 && prio == 1 &&
	      !memcmp(buf, "msg", 3), "mq_receive");
	sender(q);
	usleep(50000);
	check(nsig == 1, "notified once");
	mq_receive(q, buf, sizeof(buf), &prio);

	r = mq_notify(q, &ev);
	r |= mq_notify(q, 0);
	sender(q);
	usleep(50000);
	check(r == 0 && nsig == 1, "mq_notify(NULL) cancels");
	mq_receive(q, buf, sizeof(buf), &prio);

	ev.sigev_notify = SIGEV_PORT;
	ev.sigev_value.sival_ptr = &pn;
	r = mq_notify(q, &ev);
	check(r == 0 && sender(q) > 0 && port_get(port, &pe, &sec) == 0 &&
	      pe.portev_source == PORT_SOURCE_MQ &&
	      pe.portev_object == (uintptr_t)q && pe.portev_user == &cookie,
	      "mq_notify: port event");
	mq_receive(q, buf, sizeof(buf), &prio);
	mq_close(q);
	mq_unlink("/timers-mq");
}

int main(void)
{
	struct sigaction sa;
	sigset_t ss;
	int port;

	alarm(50);
	memset(&sa, 0, sizeof(sa));
	sa.sa_flags = SA_SIGINFO;
	sa.sa_sigaction = on_sig;
	sigaction(SIGUSR1, &sa, 0);
	sigemptyset(&ss);
	sigaddset(&ss, SIGRTMIN);
	sigaddset(&ss, SIGRTMIN + 1);
	sigprocmask(SIG_BLOCK, &ss, 0);
	queued_signals();
	sigaction(SIGALRM, &sa, 0);
	signal_timers();
	port = port_create();
	port_timers(port);
	aio(port);
	mqueues(port);
	printf("RESULT timers: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
