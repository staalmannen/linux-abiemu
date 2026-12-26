/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kqueue - kqueue(2)/kevent(2) through a BSD's own libc
 *
 * No BSD headers: struct kevent and the constants are written out for
 * FreeBSD (the only BSD with a libc in ../roots/ that has kevent with
 * this layout; NetBSD's would need its 72-byte struct).
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long uintptr_t;
typedef long long int64_t;
typedef unsigned long long uint64_t;

struct kevent {
	uintptr_t	ident;
	short		filter;
	unsigned short	flags;
	unsigned int	fflags;
	int64_t		data;
	void		*udata;
	uint64_t	ext[4];
};
struct timespec { int64_t tv_sec; long tv_nsec; };	/* 64-bit time_t */

#define EVFILT_READ	(-1)
#define EVFILT_WRITE	(-2)
#define EVFILT_VNODE	(-4)
#define EVFILT_PROC	(-5)
#define EVFILT_SIGNAL	(-6)
#define EVFILT_TIMER	(-7)
#define EVFILT_USER	(-11)
#define EV_ADD		0x0001
#define EV_DELETE	0x0002
#define EV_ENABLE	0x0004
#define EV_DISABLE	0x0008
#define EV_ONESHOT	0x0010
#define EV_CLEAR	0x0020
#define EV_RECEIPT	0x0040
#define EV_ERROR	0x4000
#define EV_EOF		0x8000
#define NOTE_FFCOPY	0xc0000000
#define NOTE_TRIGGER	0x01000000
#define NOTE_DELETE	0x0001
#define NOTE_WRITE	0x0002
#define NOTE_EXTEND	0x0004
#define NOTE_EXIT	0x80000000
#define SIGUSR1		30
#define SIGPIPE		13
#define SIG_IGN		((void (*)(int))1)
#define O_RDWR		2
#define O_CREAT		0x200
#define O_TRUNC		0x400
#define AF_UNIX		1
#define SOCK_STREAM	1
#define ENOENT		2
#define EBADF		9
#define EPIPE		32

int printf(const char *, ...);
int kqueue(void);
int kevent(int, const struct kevent *, int, struct kevent *, int,
	   const struct timespec *);
int pipe(int *);
int socketpair(int, int, int, int *);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int close(int);
int open(const char *, int, ...);
int unlink(const char *);
int fork(void);
void _exit(int);
int kill(int, int);
int getpid(void);
int usleep(unsigned);
void (*signal(int, void (*)(int)))(int);
int *__error(void);

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

static void set(struct kevent *k, uintptr_t id, short f, unsigned short fl,
		unsigned ff, long data, void *ud)
{
	int i;

	k->ident = id; k->filter = f; k->flags = fl; k->fflags = ff;
	k->data = data; k->udata = ud;
	for (i = 0; i < 4; i++)
		k->ext[i] = 0;
}

static const struct timespec zero = { 0, 0 }, sec = { 1, 0 };

int main(void)
{
	struct kevent ch, ev[4];
	int kq, p[2], q[2], s[2], n, fd, fd2, pid;
	char buf[16];

	signal(SIGPIPE, SIG_IGN);
	kq = kqueue();
	check(kq >= 0, "kqueue");

	/* a pipe: level triggered, data = bytes waiting, then EOF */
	pipe(p);
	set(&ch, p[0], EVFILT_READ, EV_ADD, 0, 0, (void *)0x1234);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 0, "empty pipe not readable");
	write(p[1], "hello", 5);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 1 && ev[0].ident == (uintptr_t)p[0] &&
	      ev[0].filter == EVFILT_READ && ev[0].data == 5 &&
	      ev[0].udata == (void *)0x1234, "pipe readable, data 5, udata kept");
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 1, "level triggered: still readable");
	read(p[0], buf, 5);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "drained pipe not readable");
	close(p[1]);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && (ev[0].flags & EV_EOF), "writer closed: EV_EOF");
	set(&ch, p[0], EVFILT_READ, EV_DELETE, 0, 0, 0);
	n = kevent(kq, &ch, 1, 0, 0, &zero);
	check(n == 0, "EV_DELETE");
	close(p[0]);

	/* EV_CLEAR: reported once per change */
	pipe(p);
	set(&ch, p[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	write(p[1], "x", 1);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1, "EV_CLEAR: first report");
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "EV_CLEAR: not again without a change");
	write(p[1], "y", 1);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && ev[0].data == 2, "EV_CLEAR: reported after more data");

	/* closing a descriptor drops its knote and really closes it */
	close(p[0]);
	set(&ch, p[0], EVFILT_READ, EV_DELETE, 0, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 1 && (ev[0].flags & EV_ERROR) && ev[0].data == ENOENT,
	      "close() removed the knote (ENOENT)");
	check(write(p[1], "z", 1) < 0 && *__error() == EPIPE,
	      "reader really closed (EPIPE)");
	close(p[1]);

	/* bad descriptor, EV_RECEIPT */
	set(&ch, 999, EVFILT_READ, EV_ADD, 0, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 1 && (ev[0].flags & EV_ERROR) && ev[0].data == EBADF,
	      "bad fd: EV_ERROR EBADF");

	/* sockets: writable, readable after a send */
	socketpair(AF_UNIX, SOCK_STREAM, 0, s);
	set(&ch, s[0], EVFILT_WRITE, EV_ADD | EV_RECEIPT, 0, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 1 && (ev[0].flags & EV_ERROR) && ev[0].data == 0,
	      "EV_RECEIPT: EV_ERROR with data 0");
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 1 && ev[0].filter == EVFILT_WRITE && ev[0].data > 0,
	      "socket writable");
	set(&ch, s[0], EVFILT_WRITE, EV_DISABLE, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "EV_DISABLE");
	set(&ch, s[1], EVFILT_READ, EV_ADD | EV_ONESHOT, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	write(s[0], "abc", 3);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && ev[0].ident == (uintptr_t)s[1] && ev[0].data == 3,
	      "socket readable, data 3");
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "EV_ONESHOT: gone after one report");
	close(s[0]);
	close(s[1]);

	/* timer, 50 ms, periodic */
	set(&ch, 1, EVFILT_TIMER, EV_ADD, 0, 50, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && ev[0].filter == EVFILT_TIMER && ev[0].data >= 1,
	      "timer fired");
	usleep(220000);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 1 && ev[0].data >= 3, "timer counts expirations");
	set(&ch, 1, EVFILT_TIMER, EV_DELETE, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);

	/* user event */
	set(&ch, 2, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "user event not triggered");
	set(&ch, 2, EVFILT_USER, 0, NOTE_TRIGGER | NOTE_FFCOPY | 0x123, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 1 && ev[0].filter == EVFILT_USER &&
	      (ev[0].fflags & 0xffffff) == 0x123, "user event triggered");

	/* signals: counted even though ignored */
	signal(SIGUSR1, SIG_IGN);
	set(&ch, SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	kill(getpid(), SIGUSR1);
	kill(getpid(), SIGUSR1);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && ev[0].filter == EVFILT_SIGNAL &&
	      ev[0].ident == SIGUSR1 && ev[0].data == 2, "signal counted twice");

	/* a child's exit */
	pid = fork();
	if (pid == 0) {
		usleep(100000);
		_exit(7);
	}
	set(&ch, pid, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 0, "child still running");
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && ev[0].filter == EVFILT_PROC &&
	      (ev[0].fflags & NOTE_EXIT) && ev[0].data == (7 << 8) &&
	      (ev[0].flags & EV_EOF), "NOTE_EXIT with status 7");

	/* a regular file: readable while not at the end; vnode events */
	fd = open("/tmp/kqtest", O_RDWR | O_CREAT | O_TRUNC, 0644);
	write(fd, "0123456789", 10);
	fd2 = open("/tmp/kqtest", O_RDWR);
	set(&ch, fd2, EVFILT_READ, EV_ADD, 0, 0, 0);
	n = kevent(kq, &ch, 1, ev, 4, &zero);
	check(n == 1 && ev[0].data == 10, "regular file: data 10 to read");
	read(fd2, buf, 10);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "regular file at its end");
	set(&ch, fd2, EVFILT_READ, EV_DELETE, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	set(&ch, fd2, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	    NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	n = kevent(kq, 0, 0, ev, 4, &zero);
	check(n == 0, "vnode: nothing yet");
	write(fd, "more", 4);
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && (ev[0].fflags & (NOTE_WRITE | NOTE_EXTEND)) ==
	      (NOTE_WRITE | NOTE_EXTEND), "vnode: NOTE_WRITE|NOTE_EXTEND");
	unlink("/tmp/kqtest");
	n = kevent(kq, 0, 0, ev, 4, &sec);
	check(n == 1 && (ev[0].fflags & NOTE_DELETE), "vnode: NOTE_DELETE");
	close(fd);
	close(fd2);

	/* a blocking wait woken by another process */
	pipe(p);
	set(&ch, p[0], EVFILT_READ, EV_ADD, 0, 0, 0);
	kevent(kq, &ch, 1, 0, 0, &zero);
	pid = fork();
	if (pid == 0) {
		usleep(100000);
		write(p[1], "w", 1);
		_exit(0);
	}
	n = kevent(kq, 0, 0, ev, 4, 0);
	check(n == 1 && ev[0].ident == (uintptr_t)p[0],
	      "blocking kevent woken by a write");

	close(kq);
	printf("RESULT kqueue: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
