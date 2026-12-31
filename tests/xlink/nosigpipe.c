/* SPDX-License-Identifier: GPL-2.0 */
/*
 * nosigpipe - SO_NOSIGPIPE through a BSD's own libc (FreeBSD, NetBSD):
 * writing to a socket whose peer is gone fails with EPIPE instead of
 * killing the program with SIGPIPE, by write, writev and send; without
 * the option the signal still comes.  NetBSD's SOCK_NOSIGPIPE and
 * F_SETNOSIGPIPE too.  No BSD headers.
 */
#if defined(OS_FREEBSD)
#define ERRNO		(*__error())
int *__error(void);
#else
#define ERRNO		(*__errno())
int *__errno(void);
#endif

struct iovec { void *base; unsigned long len; };

int socketpair(int d, int type, int proto, int *sv);
int setsockopt(int s, int level, int name, const void *val, unsigned int len);
int getsockopt(int s, int level, int name, void *val, unsigned int *len);
long write(int fd, const void *buf, unsigned long n);
long writev(int fd, const struct iovec *iov, int n);
long send(int s, const void *buf, unsigned long n, int flags);
int close(int fd);
int fcntl(int fd, int cmd, ...);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int printf(const char *fmt, ...);

#define AF_UNIX		1
#define SOCK_STREAM	1
#define SOCK_NOSIGPIPE	0x40000000	/* NetBSD */
#define SOL_SOCKET	0xffff
#define SO_NOSIGPIPE	0x0800
#define F_GETNOSIGPIPE	13		/* NetBSD */
#define F_SETNOSIGPIPE	14
#define EPIPE		32
#define SIGPIPE		13

static int fails;

static void check(int ok, const char *what)
{
	printf("%s: %s\n", what, ok ? "ok" : "FAIL");
	if (!ok)
		fails++;
}

/* a socket whose peer is closed, with the option set by @how */
static int broken(int how)
{
	int sv[2], one = 1;

	if (socketpair(AF_UNIX, SOCK_STREAM | (how == 2 ? SOCK_NOSIGPIPE : 0),
		       0, sv))
		return -1;
	close(sv[1]);
	if (how == 1)
		setsockopt(sv[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
	if (how == 3)
		fcntl(sv[0], F_SETNOSIGPIPE, 1);
	return sv[0];
}

/* in a child, so that a SIGPIPE shows as its status: 0 if all three
 * writes failed with EPIPE and it lived */
static int writes(int how)
{
	int pid, st = -1;

	pid = fork();
	if (pid == 0) {
		struct iovec iov = { "x", 1 };
		int s = broken(how);

		if (s < 0)
			_exit(2);
		if (write(s, "x", 1) != -1 || ERRNO != EPIPE)
			_exit(3);
		if (writev(s, &iov, 1) != -1 || ERRNO != EPIPE)
			_exit(4);
		if (send(s, "x", 1, 0) != -1 || ERRNO != EPIPE)
			_exit(5);
		_exit(0);
	}
	waitpid(pid, &st, 0);
	return st;
}

int main(void)
{
	unsigned int len = sizeof(int);
	int s, v = -1, st;

	s = broken(1);
	check(s >= 0 && getsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &v, &len) == 0 &&
	      v != 0 && len == sizeof(int), "getsockopt SO_NOSIGPIPE");
	close(s);
	st = writes(1);
	printf("with SO_NOSIGPIPE: status %#x\n", st);
	check(st == 0, "write, writev, send: EPIPE, no signal");
	st = writes(0);
	printf("without: status %#x\n", st);
	check((st & 0x7f) == SIGPIPE, "without it: killed by SIGPIPE");
#if defined(OS_NETBSD)
	st = writes(2);
	check(st == 0, "SOCK_NOSIGPIPE");
	st = writes(3);
	check(st == 0, "F_SETNOSIGPIPE");
	s = broken(3);
	check(s >= 0 && fcntl(s, F_GETNOSIGPIPE) == 1, "F_GETNOSIGPIPE");
	close(s);
#endif
	printf("RESULT nosigpipe: %s\n", fails ? "FAIL" : "PASS");
	return fails != 0;
}
