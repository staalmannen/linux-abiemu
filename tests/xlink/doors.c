/* SPDX-License-Identifier: GPL-2.0 */
/*
 * doors - illumos doors through illumos' own libc: a server in this
 * process, calls from here and from forked clients through fattach(),
 * descriptors passed both ways, large results, concurrent calls,
 * door_info, door_ucred, revoke and fdetach.  Declarations are written
 * out; no illumos headers needed.
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned long long door_ptr_t, door_id_t;
typedef unsigned int door_attr_t;

/* (as in illumos' door.h: packed on amd64 only, to match i386) */
#ifdef __x86_64__
#pragma pack(4)
#endif
typedef struct door_desc {
	door_attr_t d_attributes;
	union {
		struct { int d_descriptor; door_id_t d_id; } d_desc;
		int d_resv[5];
	} d_data;
} door_desc_t;

typedef struct door_info {
	pid_t di_target;
	door_ptr_t di_proc, di_data;
	door_attr_t di_attributes;
	door_id_t di_uniquifier;
	int di_resv[4];
} door_info_t;
#ifdef __x86_64__
#pragma pack()
#endif

typedef struct door_arg {
	char *data_ptr;
	size_t data_size;
	door_desc_t *desc_ptr;
	unsigned int desc_num;
	char *rbuf;
	size_t rsize;
} door_arg_t;

typedef struct ucred_s ucred_t;

#define DOOR_LOCAL	0x04
#define DOOR_REVOKED	0x08
#define DOOR_UNREF	0x01
#define DOOR_PRIVATE	0x02
#define DOOR_UNREF_MULTI 0x10
#define DOOR_IS_UNREF	0x20
#define DOOR_UNREF_DATA	((char *)1)
#define EINVAL		22
#define DOOR_DESCRIPTOR	0x10000
#define DOOR_RELEASE	0x40000
#define DOOR_PARAM_DATA_MAX 2
#define O_RDONLY	0
#define O_RDWR		2
#define O_CREAT		0x100
#define EBADF		9
#define ENOBUFS		132

extern int door_create(void (*)(void *, char *, size_t, door_desc_t *,
				unsigned int), void *, unsigned int);
extern int door_call(int, door_arg_t *);
extern int door_return(char *, size_t, door_desc_t *, unsigned int);
extern int door_info(int, door_info_t *);
extern int door_revoke(int);
extern int door_bind(int);
typedef void (*server_func_t)(door_info_t *);
extern server_func_t door_server_create(server_func_t);
extern int thr_create(void *, size_t, void *(*)(void *), void *, long,
		      unsigned int *);
#define THR_DETACHED	0x40
extern int door_setparam(int, int, size_t);
extern int door_ucred(ucred_t **);
extern uid_t ucred_geteuid(const ucred_t *);
extern pid_t ucred_getpid(const ucred_t *);
extern void ucred_free(ucred_t *);
extern int fattach(int, const char *);
extern int fdetach(const char *);
extern int printf(const char *, ...);
extern int open(const char *, int, ...);
extern int close(int);
extern int dup(int);
extern ssize_t read(int, void *, size_t);
extern ssize_t write(int, const void *, size_t);
extern int pipe(int *);
extern pid_t fork(void);
extern pid_t getpid(void);
extern uid_t geteuid(void);
extern pid_t waitpid(pid_t, int *, int);
extern int unlink(const char *);
extern int stat(const char *, void *);
extern int munmap(void *, size_t);
extern int usleep(unsigned int);
extern void _exit(int);
extern void *memcpy(void *, const void *, size_t);
extern int memcmp(const void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern size_t strlen(const char *);
extern long time(long *);
extern int *___errno(void);
#define errno (*___errno())

static int fails;
static char cookie[] = "cookie";
static int last_peer = -1;	/* client pid seen by door_ucred */
static uid_t last_euid = -1;

static void ok(const char *what, int good)
{
	printf("%-40s %s\n", what, good ? "ok" : "FAILED");
	if (!good)
		fails++;
}

/*
 * The server procedure.  Requests: "up <text>" -> upper case text,
 * "big" -> 100000 bytes, "fd" -> read the passed descriptor and answer
 * with what was read plus a pipe of our own, "slow" -> 1 s nap,
 * "who" -> door_ucred().
 */
static void serve(void *c, char *argp, size_t n, door_desc_t *dp,
		  unsigned int nd)
{
	static char big[100000];
	char buf[256];
	size_t i;

	if (c != cookie) {
		door_return("bad cookie", 10, 0, 0);
	}
	if (n >= 3 && !memcmp(argp, "up ", 3)) {
		for (i = 3; i < n && i - 3 < sizeof(buf); i++)
			buf[i - 3] = argp[i] >= 'a' && argp[i] <= 'z' ?
				     argp[i] - 32 : argp[i];
		door_return(buf, n - 3, 0, 0);
	}
	if (n == 3 && !memcmp(argp, "big", 3)) {
		for (i = 0; i < sizeof(big); i++)
			big[i] = i % 251;
		door_return(big, sizeof(big), 0, 0);
	}
	if (n == 2 && !memcmp(argp, "fd", 2)) {
		door_desc_t d;
		int p[2];
		ssize_t r = -1;

		if (nd == 1 && (dp->d_attributes & DOOR_DESCRIPTOR)) {
			r = read(dp->d_data.d_desc.d_descriptor, buf, sizeof(buf));
			close(dp->d_data.d_desc.d_descriptor);
		}
		if (r < 0)
			door_return("no fd", 5, 0, 0);
		pipe(p);
		write(p[1], "from server", 11);
		close(p[1]);
		d.d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE;
		d.d_data.d_desc.d_descriptor = p[0];
		door_return(buf, r, &d, 1);
	}
	if (n == 4 && !memcmp(argp, "slow", 4)) {
		usleep(1000000);
		door_return("slept", 5, 0, 0);
	}
	if (n == 3 && !memcmp(argp, "who", 3)) {
		ucred_t *uc = 0;

		if (door_ucred(&uc) == 0) {
			last_peer = ucred_getpid(uc);
			last_euid = ucred_geteuid(uc);
			ucred_free(uc);
			door_return("known", 5, 0, 0);
		}
		door_return("unknown", 7, 0, 0);
	}
	door_return("?", 1, 0, 0);
}

static int call(int d, const char *req, char *rbuf, size_t rsize,
		door_arg_t *a)
{
	memset(a, 0, sizeof(*a));
	a->data_ptr = (char *)req;
	a->data_size = strlen(req);
	a->rbuf = rbuf;
	a->rsize = rsize;
	return door_call(d, a);
}

static int is(door_arg_t *a, const char *s)
{
	return a->data_size == strlen(s) && !memcmp(a->data_ptr, s, a->data_size);
}

#define PATH "/tmp/doortest"

/* a forked client: the door by its path */
static int client(void)
{
	char rbuf[256], buf[64];
	door_arg_t a;
	door_desc_t d;
	door_info_t di;
	int bad = 0, fd, p[2];
	ssize_t r;

	fd = open(PATH, O_RDONLY);
	if (fd < 0)
		return 1;
	if (door_info(fd, &di) || (di.di_attributes & DOOR_LOCAL))
		bad |= 2;
	if (call(fd, "up across", rbuf, sizeof(rbuf), &a) || !is(&a, "ACROSS"))
		bad |= 4;
	/* a pipe to the server, a pipe back */
	pipe(p);
	write(p[1], "from client", 11);
	close(p[1]);
	memset(&a, 0, sizeof(a));
	a.data_ptr = "fd";
	a.data_size = 2;
	d.d_attributes = DOOR_DESCRIPTOR | DOOR_RELEASE;
	d.d_data.d_desc.d_descriptor = p[0];
	a.desc_ptr = &d;
	a.desc_num = 1;
	a.rbuf = rbuf;
	a.rsize = sizeof(rbuf);
	if (door_call(fd, &a) || !is(&a, "from client") || a.desc_num != 1)
		bad |= 8;
	else {
		r = read(a.desc_ptr->d_data.d_desc.d_descriptor, buf, sizeof(buf));
		if (r != 11 || memcmp(buf, "from server", 11))
			bad |= 16;
	}
	if (call(fd, "who", rbuf, sizeof(rbuf), &a) || !is(&a, "known"))
		bad |= 32;
	return bad;
}

/*
 * Unreferenced notifications: the server procedure is called with
 * DOOR_UNREF_DATA once closing a descriptor leaves one.
 */
static volatile int nunref, unref_is, ncalls;

static void unref_serve(void *c, char *argp, size_t n, door_desc_t *dp,
			unsigned int nd)
{
	door_info_t di;

	if (argp == DOOR_UNREF_DATA) {
		unref_is = n == 0 && nd == 0 && !dp &&
			   door_info(*(int *)c, &di) == 0 &&
			   (di.di_attributes & DOOR_IS_UNREF);
		nunref++;
		door_return(0, 0, 0, 0);
	}
	ncalls++;
	if (n == 4)			/* "slow" */
		usleep(400000);
	door_return("ok", 2, 0, 0);
}

static int unrefs(int n)	/* @n of them, and no more */
{
	int i;

	for (i = 0; i < 400 && nunref < n; i++)
		usleep(5000);
	usleep(60000);
	return nunref == n;
}

static int client_of(int d, const char *req)
{
	char rb[16];
	door_arg_t a;
	pid_t pid = fork();

	if (pid == 0)
		_exit(call(d, req, rb, sizeof(rb), &a) || !is(&a, "ok"));
	return pid;
}

static int ended(pid_t pid)
{
	int st = -1;

	return waitpid(pid, &st, 0) == pid && st == 0;
}

/* server threads for a private door must bind to it themselves */
static volatile int priv = -1;
static server_func_t old_server;

static void *priv_thread(void *arg)
{
	while (priv < 0)
		usleep(1000);
	if (door_bind(priv) == 0)
		door_return(0, 0, 0, 0);
	return 0;
}

static void priv_server(door_info_t *di)
{
	if (di)
		thr_create(0, 0, priv_thread, 0, THR_DETACHED, 0);
	else
		old_server(di);
}

static void unref_tests(void)
{
	static int d, e;
	door_info_t di;
	pid_t pid;
	int fd, p[2];
	char b;

	ok("DOOR_UNREF with _MULTI: EINVAL",
	   door_create(unref_serve, &d, DOOR_UNREF | DOOR_UNREF_MULTI) == -1 &&
	   errno == EINVAL);

	d = door_create(unref_serve, &d, DOOR_UNREF);
	ok("DOOR_UNREF: unreferenced, not notified yet",
	   door_info(d, &di) == 0 && (di.di_attributes & DOOR_IS_UNREF) &&
	   (di.di_attributes & DOOR_UNREF) && unrefs(0));
	e = dup(d);
	ok("dup: referenced", door_info(d, &di) == 0 &&
	   !(di.di_attributes & DOOR_IS_UNREF));
	fd = dup(d);
	close(fd);
	ok("close of one of three: no notification", unrefs(0));
	close(e);
	ok("close of one of two: notified", unrefs(1) && unref_is);
	e = dup(d);
	close(e);
	ok("... once only, and the flag is gone", unrefs(1) &&
	   door_info(d, &di) == 0 && !(di.di_attributes & DOOR_UNREF));
	close(d);

	nunref = 0;
	d = door_create(unref_serve, &d, DOOR_UNREF_MULTI);
	pipe(p);
	pid = fork();			/* its descriptor is a reference */
	if (pid == 0) {
		close(p[1]);
		read(p[0], &b, 1);
		_exit(0);
	}
	close(p[0]);
	ok("a child has the door: no notification", unrefs(0));
	close(p[1]);
	ok("DOOR_UNREF_MULTI: the child exits", ended(pid) && unrefs(1));
	pid = client_of(d, "call");
	ok("a client calls and exits: again", ended(pid) && unrefs(2) &&
	   ncalls == 1);
	e = dup(d);
	pid = client_of(d, "slow");
	usleep(100000);
	close(e);
	ok("closed during a call: not yet", nunref == 2);
	ok("... but after it", ended(pid) && unrefs(3));

	/* a path is a reference; so is its opened file */
	fd = open(PATH, O_RDWR | O_CREAT, 0644);
	close(fd);
	ok("fattach", fattach(d, PATH) == 0);
	fd = open(PATH, O_RDONLY);
	close(fd);
	ok("attached: no notification", unrefs(3));
	ok("fdetach: notified", fdetach(PATH) == 0 && unrefs(4));
	unlink(PATH);
	door_revoke(d);

	nunref = 0;
	old_server = door_server_create(priv_server);
	d = door_create(unref_serve, &d, DOOR_UNREF | DOOR_PRIVATE);
	priv = d;
	close(dup(d));
	ok("DOOR_PRIVATE: notified", unrefs(1));
	e = dup(d);
	door_revoke(d);
	ok("a revoked door is not", unrefs(1));
	close(e);
}

int main(void)
{
	char rbuf[64];
	/* st_mode: after st_dev and st_ino (amd64), or st_dev, st_pad1[3]
	 * and st_ino (i386) */
	enum { ST_MODE = sizeof(long) == 8 ? 16 : 20 };
	char st[256];
	door_arg_t a;
	door_info_t di;
	int d, fd, i, status, bad;
	unsigned int mode;
	pid_t pid, kids[3];
	long t0;

	d = door_create(serve, cookie, 0);
	ok("door_create", d >= 0);
	if (d < 0)
		goto out;
	ok("door_info: local, cookie, us",
	   door_info(d, &di) == 0 && (di.di_attributes & DOOR_LOCAL) &&
	   di.di_data == (door_ptr_t)(unsigned long)cookie && di.di_target == getpid());

	ok("door_call in process",
	   call(d, "up hello doors", rbuf, sizeof(rbuf), &a) == 0 &&
	   is(&a, "HELLO DOORS") && a.rbuf == rbuf);

	ok("large result in a new mapping",
	   call(d, "big", rbuf, sizeof(rbuf), &a) == 0 &&
	   a.data_size == 100000 && a.rbuf != rbuf &&
	   (unsigned char)a.data_ptr[99999] == 99999 % 251 &&
	   (unsigned char)a.data_ptr[777] == 777 % 251);
	if (a.rbuf != rbuf)
		munmap(a.rbuf, a.rsize);

	/* fattach: the door on a path, stat sees a door */
	unlink(PATH);
	fd = open(PATH, O_RDWR | O_CREAT, 0644);
	close(fd);
	ok("fattach", fattach(d, PATH) == 0);
	mode = stat(PATH, st) == 0 ? *(unsigned int *)(st + ST_MODE) : 0;
	ok("stat: S_IFDOOR", (mode & 0xf000) == 0xd000);

	pid = fork();
	if (pid == 0)
		_exit(client());
	status = -1;
	waitpid(pid, &status, 0);
	bad = (status >> 8) & 0xff;
	if (status & 0x7f)
		bad = 0xff;
	ok("client: open the fattached path", !(bad & 1));
	ok("client: door_info not local", !(bad & 3));
	ok("client: door_call across processes", !(bad & 5));
	ok("client: descriptors both ways", !(bad & 25));
	ok("door_ucred: the client's pid and uid",
	   !(bad & 33) && last_peer == pid && last_euid == geteuid());

	/*
	 * three clients at once, each call naps 1 s: served one after
	 * another they would take 3 s, so this needs more server threads
	 */
	t0 = time(0);
	for (i = 0; i < 3; i++) {
		kids[i] = fork();
		if (kids[i] == 0) {
			char rb[16];
			door_arg_t ka;
			int kfd = open(PATH, O_RDONLY);

			_exit(kfd < 0 || call(kfd, "slow", rb, sizeof(rb), &ka) ||
			      !is(&ka, "slept"));
		}
	}
	bad = 0;
	for (i = 0; i < 3; i++) {
		status = -1;
		waitpid(kids[i], &status, 0);
		bad |= status != 0;
	}
	ok("three concurrent callers", !bad && time(0) - t0 <= 2);

	ok("door_setparam: data_max enforced",
	   door_setparam(d, DOOR_PARAM_DATA_MAX, 4) == 0 &&
	   call(d, "up toolong", rbuf, sizeof(rbuf), &a) == -1 &&
	   errno == ENOBUFS);
	door_setparam(d, DOOR_PARAM_DATA_MAX, ~0UL);

	ok("fdetach", fdetach(PATH) == 0);
	mode = stat(PATH, st) == 0 ? *(unsigned int *)(st + ST_MODE) : 0;
	ok("path is a plain file again", (mode & 0xf000) == 0x8000);
	unlink(PATH);

	ok("door_revoke", door_revoke(d) == 0);
	ok("call after revoke: EBADF",
	   call(d, "up x", rbuf, sizeof(rbuf), &a) == -1 && errno == EBADF);
	ok("... which closed the descriptor",
	   door_info(d, &di) == -1 && errno == EBADF && close(d) == -1);

	unref_tests();
out:
	printf("RESULT doors: %s\n", fails ? "FAIL" : "PASS");
	return 0;
}
