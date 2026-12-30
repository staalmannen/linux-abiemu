/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sockets - BSD socket API test linked against illumos' own libsocket
 * and libc (declarations written out; no illumos headers needed).
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned int socklen_t;

struct sockaddr { unsigned short sa_family; char sa_data[14]; };
/* 127.0.0.1 in network byte order, on either endianness */
#define LOOPBACK (*(const unsigned int *)"\177\0\0\1")

struct sockaddr_in {
	unsigned short sin_family, sin_port;
	unsigned int sin_addr;
	char sin_zero[8];
};
struct sockaddr_in6 {
	unsigned short sin6_family, sin6_port;
	unsigned int sin6_flowinfo;
	unsigned char sin6_addr[16];
	unsigned int sin6_scope_id, __sin6_src_id;
};
struct iovec { void *iov_base; size_t iov_len; };
struct msghdr {
	void *msg_name; socklen_t msg_namelen;
	struct iovec *msg_iov; int msg_iovlen;
	void *msg_control; socklen_t msg_controllen;
	int msg_flags;
};
struct cmsghdr { socklen_t cmsg_len; int cmsg_level, cmsg_type; };

#define AF_UNIX		1
#define AF_INET		2
#define AF_INET6	26
#define SOCK_STREAM	2
#define SOCK_DGRAM	1
#define SOL_SOCKET	0xffff
#define SO_REUSEADDR	0x0004
#define SO_TYPE		0x1008
#define SO_ERROR	0x1007
#define SCM_RIGHTS	0x1010
#define MSG_PEEK	0x2

int printf(const char *, ...);
int socket(int, int, int);
int socketpair(int, int, int, int *);
int bind(int, const struct sockaddr *, socklen_t);
int listen(int, int);
int accept(int, struct sockaddr *, socklen_t *);
int connect(int, const struct sockaddr *, socklen_t);
int getsockname(int, struct sockaddr *, socklen_t *);
int getpeername(int, struct sockaddr *, socklen_t *);
int getsockopt(int, int, int, void *, socklen_t *);
int setsockopt(int, int, int, const void *, socklen_t);
ssize_t send(int, const void *, size_t, int);
ssize_t recv(int, void *, size_t, int);
ssize_t sendto(int, const void *, size_t, int, const struct sockaddr *,
	       socklen_t);
ssize_t recvfrom(int, void *, size_t, int, struct sockaddr *, socklen_t *);
ssize_t sendmsg(int, const struct msghdr *, int);
ssize_t recvmsg(int, struct msghdr *, int);
int pipe(int *);
ssize_t write(int, const void *, size_t);
ssize_t read(int, void *, size_t);
int close(int);
int memcmp(const void *, const void *, size_t);
void *memset(void *, int, size_t);
void *memcpy(void *, const void *, size_t);
int fork(void);
int open(const char *, int, ...);
int snprintf(char *, size_t, const char *, ...);
int getpid(void);
unsigned int geteuid(void);
int waitpid(int, int *, int);
void _exit(int);
int *___errno(void);

typedef struct ucred_s ucred_t;
ucred_t *ucred_get(int);
int getpeerucred(int, ucred_t **);
int ucred_getpid(const ucred_t *);
unsigned int ucred_geteuid(const ucred_t *);
int ucred_getgroups(const ucred_t *, const unsigned int **);
void ucred_free(ucred_t *);

static int fails;

static void check(const char *what, int ok)
{
	printf("%-36s %s\n", what, ok ? "ok" : "FAILED");
	if (!ok)
		fails++;
}

static unsigned short be16(unsigned short v) { return v << 8 | v >> 8; }

/*
 * An item of /proc/self/fdinfo/@fd: a prfdinfo_t (196 bytes), then
 * pr_misc items (size with the header, type), then one of size 0.
 * Copies the item's data to @out; returns its size or -1.
 */
#define PR_SOCKETNAME		1
#define PR_PEERSOCKNAME		2
#define PR_SOCKOPTS_BOOL_OPTS	3
#define PR_SOCKOPT_SNDBUF	5
#define PR_SOCKOPT_TYPE		9
#define PR_SO_REUSEADDR		(1 << 1)
#define PR_SO_ACCEPTCONN	(1 << 13)

static int fdinfo_item(int fd, unsigned int type, void *out, int room)
{
	static unsigned char b[4096];
	char path[64];
	unsigned int off = 196;
	int f, n;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
	f = open(path, 0);
	if (f < 0)
		return -1;
	n = read(f, b, sizeof(b));
	close(f);
	while (n > 0 && off + 8 <= (unsigned int)n) {
		unsigned int size = *(unsigned int *)(b + off);
		unsigned int t = *(unsigned int *)(b + off + 4);

		if (size < 8 || off + size > (unsigned int)n)
			break;
		if (t == type) {
			n = size - 8 < (unsigned int)room ? size - 8 : room;
			memcpy(out, b + off + 8, n);
			return size - 8;
		}
		off += size;
	}
	return -1;
}

static void test_tcp4(void)
{
	struct sockaddr_in a, b;
	socklen_t len = sizeof(a);
	int s, c, d, v0, one = 1, type = 0;
	char buf[16];

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr = LOOPBACK;
	s = socket(AF_INET, SOCK_STREAM, 0);
	check("tcp: socket", s >= 0);
	check("tcp: SO_REUSEADDR",
	      setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);
	check("tcp: bind", bind(s, (void *)&a, sizeof(a)) == 0);
	check("tcp: listen", listen(s, 5) == 0);
	check("tcp: getsockname",
	      getsockname(s, (void *)&a, &len) == 0 && len == sizeof(a) &&
	      a.sin_family == AF_INET && a.sin_port != 0);
	len = sizeof(type);
	check("tcp: SO_TYPE is SOCK_STREAM",
	      getsockopt(s, SOL_SOCKET, SO_TYPE, &type, &len) == 0 &&
	      type == SOCK_STREAM);
	c = socket(AF_INET, SOCK_STREAM, 0);
	check("tcp: connect", connect(c, (void *)&a, sizeof(a)) == 0);
	len = sizeof(b);
	d = accept(s, (void *)&b, &len);
	check("tcp: accept",
	      d >= 0 && b.sin_family == AF_INET && b.sin_addr == LOOPBACK);
	len = sizeof(b);
	check("tcp: getpeername",
	      getpeername(c, (void *)&b, &len) == 0 && b.sin_port == a.sin_port);
	/* /proc/self/fdinfo: not where there is no /proc (sparc, so far) */
	if ((v0 = open("/proc/self/fdinfo", 0)) < 0) {
		printf("fdinfo: skipped (no /proc)\n");
	} else {
		struct sockaddr_in n;
		int v = 0;

		close(v0);
		check("fdinfo: SOCK_STREAM",
		      fdinfo_item(s, PR_SOCKOPT_TYPE, &v, 4) == 4 &&
		      v == SOCK_STREAM);
		check("fdinfo: listener has SO_REUSEADDR, ACCEPTCONN",
		      fdinfo_item(s, PR_SOCKOPTS_BOOL_OPTS, &v, 4) == 4 &&
		      (v & PR_SO_REUSEADDR) && (v & PR_SO_ACCEPTCONN));
		check("fdinfo: sockname is the bound address",
		      fdinfo_item(s, PR_SOCKETNAME, &n, sizeof(n)) >= 16 &&
		      n.sin_family == AF_INET && n.sin_port == a.sin_port &&
		      n.sin_addr == LOOPBACK);
		check("fdinfo: listener has no peername",
		      fdinfo_item(s, PR_PEERSOCKNAME, &n, sizeof(n)) < 0);
		check("fdinfo: connected peername is the listener",
		      fdinfo_item(c, PR_PEERSOCKNAME, &n, sizeof(n)) >= 16 &&
		      n.sin_port == a.sin_port);
		check("fdinfo: SO_SNDBUF",
		      fdinfo_item(c, PR_SOCKOPT_SNDBUF, &v, 4) == 4 && v > 0);
	}
	check("tcp: send", send(c, "hello", 5, 0) == 5);
	memset(buf, 0, sizeof(buf));
	check("tcp: recv MSG_PEEK", recv(d, buf, 5, MSG_PEEK) == 5);
	check("tcp: recv", recv(d, buf, sizeof(buf), 0) == 5 &&
	      !memcmp(buf, "hello", 5));
	close(c);
	close(d);
	close(s);
	(void)be16;
}

static void test_udp6(void)
{
	struct sockaddr_in6 a, from;
	socklen_t len = sizeof(a);
	int s, c;
	char buf[8];

	memset(&a, 0, sizeof(a));
	a.sin6_family = AF_INET6;
	a.sin6_addr[15] = 1;			/* ::1 */
	s = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s < 0) {
		printf("udp6: no IPv6, skipped\n");
		return;
	}
	check("udp6: bind ::1", bind(s, (void *)&a, sizeof(a)) == 0);
	check("udp6: getsockname is 32 bytes",
	      getsockname(s, (void *)&a, &len) == 0 && len == 32 &&
	      a.sin6_family == AF_INET6);
	c = socket(AF_INET6, SOCK_DGRAM, 0);
	check("udp6: sendto",
	      sendto(c, "ping", 4, 0, (void *)&a, sizeof(a)) == 4);
	len = sizeof(from);
	check("udp6: recvfrom",
	      recvfrom(s, buf, sizeof(buf), 0, (void *)&from, &len) == 4 &&
	      !memcmp(buf, "ping", 4) && from.sin6_family == AF_INET6 &&
	      from.sin6_addr[15] == 1);
	close(c);
	close(s);
}

static void test_unix_rights(void)
{
	int sv[2], p[2], got = -1;
	struct msghdr m;
	struct iovec iov;
	union { struct cmsghdr h; char b[64]; } ctl;
	struct cmsghdr *cm = &ctl.h;
	char c = 'x', buf[8];

	check("unix: socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	check("unix: pipe", pipe(p) == 0);
	memset(&m, 0, sizeof(m));
	memset(&ctl, 0, sizeof(ctl));
	iov.iov_base = &c;
	iov.iov_len = 1;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = &ctl;
	m.msg_controllen = sizeof(*cm) + sizeof(int);
	cm->cmsg_len = sizeof(*cm) + sizeof(int);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	*(int *)(cm + 1) = p[0];
	check("unix: sendmsg SCM_RIGHTS", sendmsg(sv[0], &m, 0) == 1);
	memset(&ctl, 0, sizeof(ctl));
	m.msg_controllen = sizeof(ctl);
	check("unix: recvmsg", recvmsg(sv[1], &m, 0) == 1);
	if (m.msg_controllen >= sizeof(*cm) + sizeof(int) &&
	    cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS)
		got = *(int *)(cm + 1);
	check("unix: received a descriptor", got >= 0);
	write(p[1], "fd!", 3);
	check("unix: the descriptor is the pipe",
	      got >= 0 && read(got, buf, 3) == 3 && !memcmp(buf, "fd!", 3));
}

/*
 * socketpair(): libc makes two sockets and so_socketpair connects them.
 * Datagram ones in place; for stream ones the second stays and the
 * first is replaced by an accepted socket in the next free descriptor
 * (libc closes the listener), as on illumos.
 */
static void test_socketpair(void)
{
	int sv[2], dv[2], n;
	char buf[8];

	check("socketpair stream", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	check("stream: descriptors as on illumos (N+2, N+1)",
	      sv[0] == sv[1] + 1);
	n = socket(AF_UNIX, SOCK_STREAM, 0);
	check("stream: the listener's descriptor is free again",
	      n == sv[1] - 1);
	close(n);
	check("stream: data both ways",
	      write(sv[0], "ab", 2) == 2 && read(sv[1], buf, 8) == 2 &&
	      write(sv[1], "cd", 2) == 2 && read(sv[0], buf, 8) == 2 &&
	      !memcmp(buf, "cd", 2));
	close(sv[0]);
	check("stream: EOF when the other end closes", read(sv[1], buf, 8) == 0);
	close(sv[1]);
	check("socketpair dgram", socketpair(AF_UNIX, SOCK_DGRAM, 0, dv) == 0);
	check("dgram: descriptors in place (N, N+1)", dv[1] == dv[0] + 1);
	check("dgram: data both ways",
	      send(dv[0], "ef", 2, 0) == 2 && recv(dv[1], buf, 8, 0) == 2 &&
	      send(dv[1], "gh", 2, 0) == 2 && recv(dv[0], buf, 8, 0) == 2 &&
	      !memcmp(buf, "gh", 2));
	close(dv[0]);
	close(dv[1]);
}

/* ucred_get() and getpeerucred() (ucredsys) */
static void test_ucred(void)
{
	ucred_t *uc = ucred_get(-1), *pu = 0;
	const unsigned int *g;
	int sv[2], p[2], child, st;
	char c;

	check("ucred: ucred_get(P_MYID)", uc != 0);
	if (uc) {
		check("ucred: pid", ucred_getpid(uc) == getpid());
		check("ucred: euid", ucred_geteuid(uc) == geteuid());
		check("ucred: groups", ucred_getgroups(uc, &g) >= 0);
		ucred_free(uc);
	}
	check("ucred: ucred_get(no such pid)", ucred_get(999999) == 0);
	socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	child = fork();
	if (child == 0) {	/* the peer: holds sv[1] until told to go */
		close(sv[0]);
		read(sv[1], &c, 1);
		_exit(0);
	}
	close(sv[1]);
	check("ucred: getpeerucred(socket)", getpeerucred(sv[0], &pu) == 0);
	if (pu) {
		/* the peer of a socketpair is whoever made it: this process */
		check("ucred: peer pid", ucred_getpid(pu) == getpid());
		check("ucred: peer euid", ucred_geteuid(pu) == geteuid());
		ucred_free(pu);
	}
	write(sv[0], "x", 1);
	waitpid(child, &st, 0);
	close(sv[0]);
	pipe(p);
	pu = 0;
	check("ucred: getpeerucred(pipe) is ENOTSUP",
	      getpeerucred(p[0], &pu) != 0 && *___errno() == 48);
}

int main(void)
{
	test_tcp4();
	test_udp6();
	test_unix_rights();
	test_socketpair();
	test_ucred();
	printf("RESULT sockets: %s\n", fails ? "FAIL" : "PASS");
	return 0;
}
