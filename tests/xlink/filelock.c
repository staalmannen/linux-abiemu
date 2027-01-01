/* SPDX-License-Identifier: GPL-2.0 */
/*
 * filelock - illumos' fcntl() with a struct flock: record locks, locks of
 * the open file, flock(), and the commands behind ftruncate() and
 * posix_fallocate().  No illumos headers.
 */
typedef unsigned long size_t;
typedef long ssize_t;
typedef long off_t;
typedef long long off64_t;
typedef int pid_t;

struct flock {
	short	l_type, l_whence;
	off_t	l_start, l_len;
	int	l_sysid;
	pid_t	l_pid;
	long	l_pad[4];
};

struct flock64 {
	short	l_type, l_whence;
	off64_t	l_start, l_len;
	int	l_sysid;
	pid_t	l_pid;
	long	l_pad[4];
};

int open(const char *, int, ...);
int close(int);
int unlink(const char *);
int fcntl(int, int, ...);
int lockf(int, int, off_t);
int ftruncate(int, off_t);
int truncate(const char *, off_t);
int posix_fallocate(int, off_t, off_t);
off_t lseek(int, off_t, int);
ssize_t write(int, const void *, size_t);
ssize_t pread(int, void *, size_t, off_t);
int pipe(int *);
ssize_t read(int, void *, size_t);
pid_t fork(void);
pid_t waitpid(pid_t, int *, int);
int usleep(unsigned);
unsigned alarm(unsigned);
int *___errno(void);
int printf(const char *, ...);
int memcmp(const void *, const void *, size_t);
void *memset(void *, int, size_t);
void _exit(int);
#ifndef __LP64__
int ftruncate64(int, off64_t);
off64_t lseek64(int, off64_t, int);
#else
#define ftruncate64	ftruncate
#define lseek64		lseek
#endif

#define errno		(*___errno())
#define EBADF		9
#define EAGAIN		11
#define EACCES		13
#define EINVAL		22
#define O_RDWR		2
#define O_CREAT		0x100
#define O_TRUNC		0x200
#define F_SETLK		6
#define F_SETLKW	7
#define F_FREESP	11
#define F_GETLK		14
#define F_OFD_GETLK	47
#define F_OFD_SETLK	48
#define F_FLOCK		53
#ifdef __LP64__
#define F_SETLK64	F_SETLK
#define F_GETLK64	F_GETLK
#else
#define F_SETLK64	34
#define F_GETLK64	33
#endif
#define F_RDLCK		1
#define F_WRLCK		2
#define F_UNLCK		3
#define F_TLOCK		2
#define F_ULOCK		0

#define FILE	"/tmp/filelock"
#define BIG	0x140000000LL

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

static int lock(int fd, int cmd, int type, off_t start, off_t len)
{
	struct flock l;

	memset(&l, 0, sizeof(l));
	l.l_type = type;
	l.l_start = start;
	l.l_len = len;
	return fcntl(fd, cmd, &l);
}

static off_t size(int fd)
{
	return lseek(fd, 0, 2);
}

/* run @fn in a child: its exit status */
static int child(int (*fn)(int), int fd)
{
	pid_t pid = fork();
	int st = -1;

	if (pid == 0)
		_exit(fn(fd));
	return waitpid(pid, &st, 0) == pid ? st >> 8 : -1;
}

static pid_t parent;

static int conflicts(int fd)
{
	struct flock l;
	int bad = 0;

	if (lock(fd, F_SETLK, F_WRLCK, 15, 10) != -1 ||
	    (errno != EAGAIN && errno != EACCES))
		bad |= 1;
	if (lock(fd, F_SETLK, F_RDLCK, 30, 5))
		bad |= 2;
	memset(&l, 0, sizeof(l));
	l.l_type = F_RDLCK;
	l.l_len = 0;
	if (fcntl(fd, F_GETLK, &l) || l.l_type != F_WRLCK || l.l_start != 10 ||
	    l.l_len != 10 || l.l_pid != parent)
		bad |= 4;
	l.l_type = F_WRLCK;
	l.l_start = 40;
	l.l_len = 7;
	if (fcntl(fd, F_GETLK, &l) || l.l_type != F_UNLCK || l.l_start != 40 ||
	    l.l_len != 7)
		bad |= 8;
	if (lockf(fd, F_TLOCK, 0) != -1)	/* from the offset, 0 */
		bad |= 16;
	return bad;
}

static int waits(int fd)
{
	return lock(fd, F_SETLKW, F_WRLCK, 10, 1) != 0;
}

static int big(int fd)
{
	struct flock64 l;

	memset(&l, 0, sizeof(l));
	l.l_type = F_RDLCK;
	if (fcntl(fd, F_GETLK64, &l))
		return 1;
	return l.l_type != F_WRLCK || l.l_start != BIG || l.l_len != 3 ||
	       l.l_pid != parent;
}

int getpid(void);

int main(void)
{
	char buf[64], zero[64];
	struct flock64 l64;
	struct flock l;
	int fd, fd2, p[2], i, st;
	pid_t pid;

	alarm(50);
	parent = getpid();
	memset(zero, 0, sizeof(zero));
	unlink(FILE);
	fd = open(FILE, O_RDWR | O_CREAT, 0644);
	for (i = 0; i < 64; i++)
		buf[i] = 'a' + i % 26;
	write(fd, buf, 64);
	lseek(fd, 0, 0);

	check(lock(fd, F_SETLK, F_WRLCK, 10, 10) == 0, "F_SETLK");
	st = child(conflicts, fd);
	check(st == 0, "a child's: conflict, F_GETLK, lockf");
	if (st)
		printf("# %x\n", st);
	pid = fork();
	if (pid == 0)
		_exit(waits(fd));
	usleep(100000);
	check(waitpid(pid, &st, 0100) == 0, "F_SETLKW waits");
	lock(fd, F_SETLK, F_UNLCK, 0, 0);
	check(waitpid(pid, &st, 0) == pid && st == 0, "... until unlocked");
	check(lock(fd, F_SETLK, 9, 0, 0) == -1 && errno == EINVAL,
	      "no such type: EINVAL");

	memset(&l64, 0, sizeof(l64));
	l64.l_type = F_WRLCK;
	l64.l_start = BIG;
	l64.l_len = 3;
	check(fcntl(fd, F_SETLK64, &l64) == 0 && child(big, fd) == 0,
	      "a lock past 4 GB");

	fd2 = open(FILE, O_RDWR);
	check(lock(fd, F_OFD_SETLK, F_WRLCK, 0, 5) == 0 &&
	      lock(fd2, F_OFD_SETLK, F_RDLCK, 4, 5) == -1, "F_OFD_SETLK");
	memset(&l, 0, sizeof(l));
	l.l_type = F_RDLCK;
	l.l_len = 100;		/* (not the one past 4 GB) */
	check(fcntl(fd2, F_OFD_GETLK, &l) == 0 && l.l_type == F_WRLCK &&
	      l.l_start == 0 && l.l_len == 5 && l.l_pid == -1, "F_OFD_GETLK");
	check(lock(fd, F_FLOCK, F_WRLCK, 0, 0) == 0 &&
	      lock(fd2, F_FLOCK, F_RDLCK, 0, 0) == -1 && errno == EAGAIN &&
	      lock(fd, F_FLOCK, F_UNLCK, 0, 0) == 0 &&
	      lock(fd2, F_FLOCK, F_RDLCK, 0, 0) == 0, "flock()");
	close(fd2);

	check(ftruncate(fd, 40) == 0 && size(fd) == 40, "ftruncate: shorter");
	check(ftruncate(fd, 64) == 0 && size(fd) == 64 &&
	      pread(fd, zero + 32, 24, 40) == 24 &&
	      !memcmp(zero + 32, zero, 24), "ftruncate: longer");
	check(truncate(FILE, 50) == 0 && size(fd) == 50, "truncate");
	memset(&l, 0, sizeof(l));
	l.l_start = 10;
	l.l_len = 5;
	check(fcntl(fd, F_FREESP, &l) == 0 && size(fd) == 50 &&
	      pread(fd, zero, 20, 5) == 20 && !memcmp(zero, buf + 5, 5) &&
	      !memcmp(zero + 5, "\0\0\0\0\0", 5) &&
	      !memcmp(zero + 10, buf + 15, 10), "F_FREESP in the middle");
	l.l_whence = 2;
	l.l_start = -20;
	l.l_len = 30;
	check(fcntl(fd, F_FREESP, &l) == 0 && size(fd) == 30,
	      "F_FREESP to the end cuts the file");
	check(ftruncate64(fd, BIG) == 0 && lseek64(fd, 0, 2) == BIG,
	      "ftruncate past 4 GB");
	check(ftruncate(fd, 0) == 0 && posix_fallocate(fd, 0, 8192) == 0 &&
	      size(fd) == 8192, "posix_fallocate");
	fd2 = open(FILE, 0);
	check(ftruncate(fd2, 1) == -1 && errno == EBADF, "read only: EBADF");
	pipe(p);
	check(ftruncate(p[1], 1) == -1 && errno == EINVAL, "a pipe: EINVAL");
	unlink(FILE);
	printf("RESULT filelock: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
