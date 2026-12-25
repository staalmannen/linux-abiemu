/* SPDX-License-Identifier: GPL-2.0 */
/*
 * rawsys - a libc free system call test for the abiemu personalities
 *
 * Built once per target OS (-DOS_FREEBSD, -DOS_NETBSD, -DOS_OPENBSD,
 * -DOS_ILLUMOS) with that system's call numbers, structure layouts and
 * ELF branding.  It runs on Linux only through abiemu.  Every check
 * prints "ok"/"not ok" lines in TAP style.  Built with -m32 for the
 * BSDs, it tests their i386 ABI: "int $0x80", arguments on the stack,
 * 64-bit arguments in two words.
 */
typedef unsigned long long u64;
typedef long long s64;
typedef unsigned int u32;
typedef unsigned long ul;		/* pointer sized */
#define STR_(x)	#x
#define STR(x)	STR_(x)

#if defined(OS_FREEBSD)
# include "../../freebsd/syscall_nr.h"
# define P(x)		FREEBSD_SYS_##x
# define NR_exit	P(_exit)
# define NR_open	P(open)
# define NR_fork	P(fork)
# define NR_fstat	P(fstat)
# define NR_getdents	P(getdirentries)
# define NR_wait4	P(wait4)
# define NR_sigaction	P(sigaction)
# define NR_pipe	P(pipe2)
# define NR_nanosleep	P(nanosleep)
# define NR_clock_gettime P(clock_gettime)
# define NR_gettimeofday P(gettimeofday)
# define NR_getpid	P(getpid)
# define NR_uname	0
# define O_CREAT_	0x200
# define O_TRUNC_	0x400
# define MAP_ANON_	0x1000
# define SIGUSR1_	30
# define STAT_SIZE_OFF	112
# define OSNAME		"FreeBSD"
#elif defined(OS_NETBSD)
# include "../../netbsd/syscall_nr.h"
# define P(x)		NETBSD_SYS_##x
# define NR_exit	P(exit)
# define NETBSD_SYS_socket NETBSD_SYS___socket30
# define NR_open	P(open)
# define NR_fork	P(fork)
# define NR_fstat	P(__fstat50)
# define NR_getdents	P(__getdents30)
# define NR_wait4	P(__wait450)
# define NR_sigaction	P(__sigaction_sigtramp)
# define NR_pipe	P(pipe2)
# define NR_nanosleep	P(__nanosleep50)
# define NR_clock_gettime P(__clock_gettime50)
# define NR_gettimeofday P(__gettimeofday50)
# define NR_getpid	P(getpid_with_ppid)
# define NR_uname	0
# define O_CREAT_	0x200
# define O_TRUNC_	0x400
# define MAP_ANON_	0x1000
# define SIGUSR1_	30
# define STAT_SIZE_OFF	112
# define OSNAME		"NetBSD"
#elif defined(OS_OPENBSD)
# include "../../openbsd/syscall_nr.h"
# define P(x)		OPENBSD_SYS_##x
# define NR_exit	P(exit)
# define NR_open	P(open)
# define NR_fork	P(fork)
# define NR_fstat	P(fstat)
# define NR_getdents	P(getdents)
# define NR_wait4	P(wait4)
# define NR_sigaction	P(sigaction)
# define NR_pipe	P(pipe2)
# define NR_nanosleep	P(nanosleep)
# define NR_clock_gettime P(clock_gettime)
# define NR_gettimeofday P(gettimeofday)
# define NR_getpid	P(getpid)
# define NR_uname	0
# define O_CREAT_	0x200
# define O_TRUNC_	0x400
# define MAP_ANON_	0x1000
# define SIGUSR1_	30
# define STAT_SIZE_OFF	80
# define OSNAME		"OpenBSD"
#elif defined(OS_ILLUMOS)
# include "../../illumos/syscall_nr.h"
# define P(x)		ILLUMOS_SYS_##x
# define NR_exit	P(exit)
# define NR_open	P(open)
# define NR_fstat	P(fstat)
# define NR_getdents	P(getdents)
# define NR_wait4	0
# define NR_sigaction	P(sigaction)
# define NR_pipe	P(pipe)
# define NR_nanosleep	P(nanosleep)
# define NR_getpid	P(getpid)
# define NR_uname	P(uname)
# define O_CREAT_	0x100
# define O_TRUNC_	0x200
# define MAP_ANON_	0x100
# define SIGUSR1_	16
# define STAT_SIZE_OFF	40
# define OSNAME		"SunOS"
#else
# error "define OS_<name>"
#endif

#if defined(__i386__)
# if defined(OS_ILLUMOS)
#  error "the illumos tests have their own 32-bit programs"
# endif
# undef STAT_SIZE_OFF
# if defined(OS_FREEBSD)
#  define STAT_SIZE_OFF	96	/* time_t is 32 bits, with st_*_ext pads */
typedef long time_t_;
# elif defined(OS_NETBSD)
#  define STAT_SIZE_OFF	88
typedef s64 time_t_;
# else
#  define STAT_SIZE_OFF	68
typedef s64 time_t_;
# endif
#else
typedef long time_t_;
#endif
struct ts { time_t_ sec; long nsec; };

#define NR_write	P(write)
#define NR_read		P(read)
#define NR_close	P(close)
#define NR_kill		P(kill)
#define NR_mkdir	P(mkdir)
#define NR_unlink	P(unlink)
#define NR_rmdir	P(rmdir)
#define NR_mmap		P(mmap)
#define NR_munmap	P(munmap)

static u64 rdx_out;
static int err_out;

#if defined(__i386__)
/*
 * i386: the number in %eax, n words of arguments on the stack above a
 * return address (libc's stubs are called), %eax:%edx back, CF on error.
 */
static s64 sysw(long nr, const u32 *w)
{
	u32 lo, hi, cf;

	__asm__ volatile("pushl 28(%%esi)\n	pushl 24(%%esi)\n"
			 "	pushl 20(%%esi)\n	pushl 16(%%esi)\n"
			 "	pushl 12(%%esi)\n	pushl 8(%%esi)\n"
			 "	pushl 4(%%esi)\n	pushl (%%esi)\n"
			 "	pushl $0\n	int $0x80\n"
			 "	setc %%cl\n	movzbl %%cl, %%ecx\n"
			 "	addl $36, %%esp"
			 : "=a"(lo), "=d"(hi), "=c"(cf)
			 : "a"(nr), "S"(w), "d"(0)
			 : "memory");
	rdx_out = hi;
	if (cf) {
		err_out = lo;
		return -1;
	}
	err_out = 0;
	return (int)lo;
}

static s64 sys6(long nr, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f)
{
	u32 w[8] = { a, b, c, d, e, f, 0, 0 };

	return sysw(nr, w);
}
#else
/* All four use %rax/args in rdi rsi rdx r10 r8 r9 and set CF on error. */
static s64 sys6(long nr, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f)
{
	register u64 r10 __asm__("r10") = d;
	register u64 r8 __asm__("r8") = e;
	register u64 r9 __asm__("r9") = f;
	u64 ret, rdx = c;
	unsigned char cf;

	__asm__ volatile("syscall; setc %2"
			 : "=a"(ret), "+d"(rdx), "=r"(cf), "+r"(r10),
			   "+r"(r8), "+r"(r9), "+D"(a), "+S"(b)
			 : "a"(nr)
			 : "rcx", "r11", "memory");
	rdx_out = rdx;
	if (cf) {
		err_out = ret;
		return -1;
	}
	err_out = 0;
	return ret;
}
#endif

#define sys0(n)			sys6(n, 0, 0, 0, 0, 0, 0)
#define sys1(n, a)		sys6(n, (ul)(a), 0, 0, 0, 0, 0)
#define sys2(n, a, b)		sys6(n, (ul)(a), (ul)(b), 0, 0, 0, 0)
#define sys3(n, a, b, c)	sys6(n, (ul)(a), (ul)(b), (ul)(c), 0, 0, 0)
#define sys4(n, a, b, c, d)	sys6(n, (ul)(a), (ul)(b), (ul)(c), (ul)(d), 0, 0)

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }

static void puts_(const char *s) { sys3(NR_write, 1, s, slen(s)); }

static void putnum(long v)
{
	char b[24]; int i = 23;

	b[i] = 0;
	if (v < 0) { puts_("-"); v = -v; }
	do { b[--i] = '0' + v % 10; v /= 10; } while (v);
	puts_(b + i);
}

static int ntest, nfail;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	puts_(ok ? "ok " : "not ok ");
	putnum(ntest);
	puts_(" - ");
	puts_(what);
	puts_("\n");
}

static int memfind(const char *h, long n, const char *needle)
{
	long i, j, m = slen(needle);

	for (i = 0; i + m <= n; i++) {
		for (j = 0; j < m && h[i + j] == needle[j]; j++)
			;
		if (j == m)
			return 1;
	}
	return 0;
}

static volatile int got_signal;

/*
 * Threads: two threads add to a counter under a lock built the way the
 * system's thread library builds it, then the thread exits and is
 * joined the system's way.
 */
#if !defined(OS_ILLUMOS)
#define NLOOP 20000
static volatile unsigned lockword;
static volatile long counter;
static char tstack[64 * 1024] __attribute__((aligned(16)));

static unsigned cas(volatile unsigned *p, unsigned old, unsigned new)
{
	return __sync_val_compare_and_swap(p, old, new);
}

#if defined(OS_FREEBSD)
static volatile long thr_state;

static unsigned self_id(void)
{
	long id;

	sys1(P(thr_self), &id);
	return id;
}

/* libthr's umutex protocol: owner id, contested bit, MUTEX_WAIT/WAKE2 */
static void lock(void)
{
	unsigned id = self_id(), o;

	for (;;) {
		o = lockword;
		if ((o & 0x7fffffff) == 0 && cas(&lockword, o, id | o) == o)
			return;
		sys6(P(_umtx_op), (ul)&lockword, 17, 0, 0, 0, 0);
	}
}

static void unlock(void)
{
	unsigned o;

	do o = lockword; while (cas(&lockword, o, 0) != o);
	if (o & 0x80000000)
		sys6(P(_umtx_op), (ul)&lockword, 22, 0, 0, 0, 0);
}
#else
/* a plain futex style lock: 0 free, 1 locked, 2 contended */
static void lock(void)
{
	unsigned c = cas(&lockword, 0, 1);

	if (!c)
		return;
	if (c != 2)
		c = __sync_lock_test_and_set(&lockword, 2);
	while (c) {
# if defined(OS_NETBSD)
		sys6(P(__futex), (ul)&lockword, 0 /* WAIT */, 2, 0, 0, 0);
# else
		sys6(P(futex), (ul)&lockword, 1 /* WAIT */, 2, 0, 0, 0);
# endif
		c = __sync_lock_test_and_set(&lockword, 2);
	}
}

static void unlock(void)
{
	if (__sync_fetch_and_sub(&lockword, 1) != 1) {
		lockword = 0;
# if defined(OS_NETBSD)
		sys6(P(__futex), (ul)&lockword, 1 /* WAKE */, 1, 0, 0, 0);
# else
		sys6(P(futex), (ul)&lockword, 2 /* WAKE */, 1, 0, 0, 0);
# endif
	}
}
#endif

static void work(void)
{
	int i;

	for (i = 0; i < NLOOP; i++) {
		lock();
		counter++;
		unlock();
	}
}

#if defined(OS_NETBSD)
static volatile int parked_ok;
#endif

void thread_main(void *arg)
{
	(void)arg;
#if defined(OS_NETBSD)
	/* wait to be unparked by the main thread */
	parked_ok = sys6(P(___lwp_park60), 0, 0, 0, 0, 0, 0) == 0;
#endif
	work();
#if defined(OS_FREEBSD)
	sys1(P(thr_exit), &thr_state);
#elif defined(OS_NETBSD)
	sys0(P(_lwp_exit));
#endif
	for (;;)
		;
}

#if defined(OS_OPENBSD)
/* like libc's __tfork_thread: the child returns 0 on the new stack */
long tfork_thread(void *param, ul size, void (*fn)(void *), void *arg);
#if defined(__i386__)
__asm__(".text\ntfork_thread:\n"
	"	pushl %esi\n	pushl %edi\n"
	"	movl 20(%esp), %esi\n	movl 24(%esp), %edi\n"
	"	pushl 16(%esp)\n	pushl 16(%esp)\n	pushl $0\n"
	"	movl $" STR(OPENBSD_SYS___tfork) ", %eax\n	int $0x80\n"
	"	jb 2f\n	testl %eax, %eax\n	jz 1f\n"
	"	addl $12, %esp\n	popl %edi\n	popl %esi\n	ret\n"
	"1:	pushl %edi\n	call *%esi\n	ud2\n"
	"2:	addl $12, %esp\n	popl %edi\n	popl %esi\n"
	"	negl %eax\n	ret\n");
#else
__asm__(".text\ntfork_thread:\n"
	"	movq %rdx, %r8\n	movq %rcx, %r9\n"
	"	movq $" STR(OPENBSD_SYS___tfork) ", %rax\n	syscall\n"
	"	jb 2f\n	testq %rax, %rax\n	jz 1f\n	ret\n"
	"1:	movq %r9, %rdi\n	call *%r8\n	ud2\n"
	"2:	negq %rax\n	ret\n");
#endif
static void tfork_main(void *arg)
{
	work();
	sys1(P(__threxit), (ul)arg);
	for (;;)
		;
}
#endif
#endif /* !OS_ILLUMOS */

static void handler(int sig)
{
	got_signal = sig;
}

static int install_handler(int sig)
{
#if defined(OS_FREEBSD)
	struct { ul h; int flags; u32 mask[4]; } sa = { (ul)handler, 2, {0} };
	return sys3(NR_sigaction, sig, &sa, 0);
#elif defined(OS_NETBSD)
	struct { ul h; u32 mask[4]; int flags; } sa = { (ul)handler, {0}, 2 };
	return sys6(NR_sigaction, sig, (ul)&sa, 0, 0, 0, 0);
#elif defined(OS_OPENBSD)
	struct { ul h; u32 mask; int flags; } sa = { (ul)handler, 0, 2 };
	return sys3(NR_sigaction, sig, &sa, 0);
#elif defined(OS_ILLUMOS)
	struct { int flags; u64 h; u32 mask[4]; int resv[2]; } sa =
		{ 4 /* SA_RESTART */, (ul)handler, {0}, {0} };
	return sys3(NR_sigaction, sig, &sa, 0);
#endif
}

static long wait_child(long pid, int *status)
{
#if defined(OS_ILLUMOS)
	/* waitsys(P_PID, pid, siginfo_t *, WEXITED) */
	int si[64] = { 0 };
	long r = sys4(P(waitid), 0, pid, si, 1);

	/* si_code CLD_EXITED (1), si_status (offset 32) = exit code */
	*status = (si[1] == 1) ? (si[8] << 8) : -1;
	return r < 0 ? r : pid;
#else
	return sys4(NR_wait4, pid, status, 0, 0);
#endif
}

int main(void)
{
	static char buf[4096];
	const char *path = "/tmp/rawsys.file";
	long fd, n, pid;
	int fds[2], status = 0;

	puts_("# rawsys for " OSNAME "\n");

	check(sys0(NR_getpid) > 1, "getpid");

	fd = sys3(NR_open, "/nonexistent/x", 0, 0);
	check(fd == -1 && err_out == 2, "open of a missing file fails with ENOENT");

	fd = sys3(NR_open, path, 1 | O_CREAT_ | O_TRUNC_, 0644);
	check(fd >= 0, "open(O_CREAT)");
	check(sys3(NR_write, fd, "hello world\n", 12) == 12, "write");
	check(sys1(NR_close, fd) == 0, "close");

	fd = sys3(NR_open, path, 0, 0);
	n = sys3(NR_read, fd, buf, sizeof(buf));
	check(n == 12 && buf[0] == 'h' && buf[10] == 'd', "read back");
	check(sys2(NR_fstat, fd, buf) == 0 &&
	      *(s64 *)(buf + STAT_SIZE_OFF) == 12, "fstat st_size");
	sys1(NR_close, fd);

	check(sys2(NR_mkdir, "/tmp/rawsys.dir", 0755) == 0, "mkdir");
	fd = sys3(NR_open, "/tmp", 0, 0);
	n = sys4(NR_getdents, fd, buf, sizeof(buf), 0);
	check(n > 0 && memfind(buf, n, "rawsys.dir") && memfind(buf, n, "rawsys.file"),
	      "getdents lists the new entries");
	sys1(NR_close, fd);
	check(sys1(NR_rmdir, "/tmp/rawsys.dir") == 0, "rmdir");
	check(sys1(NR_unlink, path) == 0, "unlink");

	{
#if defined(__i386__) && defined(OS_NETBSD)	/* off_t after a pad word */
		u32 w[8] = { 0, 8192, 3, 2 | MAP_ANON_, -1, 0, 0, 0 };
		ul p = sysw(NR_mmap, w);
#elif defined(__i386__)				/* off_t in two words */
		u32 w[8] = { 0, 8192, 3, 2 | MAP_ANON_, -1, 0, 0, 0 };
		ul p = sysw(NR_mmap, w);
#else
		ul p = sys6(NR_mmap, 0, 8192, 3, 2 | MAP_ANON_, -1, 0);
#endif
		check(p && p != (ul)-1 && (*(volatile int *)p = 42) == 42 &&
		      sys2(NR_munmap, p, 8192) == 0, "anonymous mmap");
	}

#if defined(OS_ILLUMOS)
	fds[0] = sys0(NR_pipe);
	fds[1] = rdx_out;
	check(fds[0] >= 0, "pipe");
#else
	check(sys2(NR_pipe, fds, 0) == 0, "pipe2");
#endif
#if defined(OS_ILLUMOS)
	pid = sys2(P(forksys), 0, 0);
#else
	pid = sys0(NR_fork);
#endif
	if (pid >= 0 && rdx_out == 1) {			/* child */
		sys3(NR_write, fds[1], "child", 5);
		sys1(NR_exit, 7);
	}
	check(pid > 0, "fork");
	n = sys3(NR_read, fds[0], buf, 5);
	check(n == 5 && buf[0] == 'c', "data from the child through the pipe");
	check(wait_child(pid, &status) == pid && status == (7 << 8),
	      "wait for the child, exit status 7");

	check(install_handler(SIGUSR1_) == 0, "sigaction");
	sys2(NR_kill, sys0(NR_getpid), SIGUSR1_);
	check(got_signal == SIGUSR1_, "signal handler ran with the native number");

	{
		struct ts ts = { 0, 1000000 };
		check(sys2(NR_nanosleep, &ts, 0) == 0, "nanosleep");
	}

#if !defined(OS_ILLUMOS)
	{
		/* each OS's own timespec and timeval; the two agree */
		struct ts now = { 0, -1 };
		struct { time_t_ sec; long usec; } tv = { 0, -1 };

		check(sys2(NR_clock_gettime, 0, &now) == 0 &&
		      now.sec > 1000000000 && now.nsec >= 0 &&
		      now.nsec < 1000000000, "clock_gettime(CLOCK_REALTIME)");
		check(sys2(NR_gettimeofday, &tv, 0) == 0 &&
		      tv.usec >= 0 && tv.usec < 1000000 &&
		      tv.sec - now.sec >= 0 && tv.sec - now.sec < 5,
		      "gettimeofday agrees with clock_gettime");
	}
#endif

#if !defined(OS_ILLUMOS)
	/*
	 * kqueue: each BSD's own struct kevent.  A pipe with data in it,
	 * then a 10 ms timer.
	 */
	{
# if defined(OS_NETBSD)
#  if defined(__i386__)	/* 64-bit members are 4-byte aligned */
		struct kev { ul ident; u32 filter, flags, fflags;
			     s64 data; ul udata; u64 ext[4]; };
#  else
		struct kev { ul ident; u32 filter, flags, fflags, pad;
			     s64 data; ul udata; u64 ext[4]; };
#  endif
#  define KF_READ 0
#  define KF_TIMER 6
#  define NR_kevent P(__kevent100)
# elif defined(OS_FREEBSD)
		struct kev { ul ident; short filter; unsigned short flags;
			     u32 fflags; s64 data; ul udata; u64 ext[4]; };
#  define KF_READ (-1)
#  define KF_TIMER (-7)
#  define NR_kevent P(kevent)
# else
		struct kev { ul ident; short filter; unsigned short flags;
			     u32 fflags; s64 data; ul udata; };
#  define KF_READ (-1)
#  define KF_TIMER (-7)
#  define NR_kevent P(kevent)
# endif
		struct kev ch = { 0 }, ev = { 0 };
		struct ts t0 = { 0, 0 }, t1 = { 1, 0 };
		long kq = sys0(P(kqueue));

		check(kq >= 0, "kqueue");
		ch.ident = fds[0];
		ch.filter = KF_READ;
		ch.flags = 1;			/* EV_ADD */
		ch.udata = 0x55;
		sys3(NR_write, fds[1], "kq", 2);
		n = sys6(NR_kevent, kq, (ul)&ch, 1, (ul)&ev, 1, (ul)&t0);
		check(n == 1 && ev.ident == (ul)fds[0] && ev.filter == KF_READ &&
		      ev.data == 2 && ev.udata == 0x55,
		      "kevent: pipe readable with 2 bytes");
		sys3(NR_read, fds[0], buf, 2);
		ch.ident = 9;
		ch.filter = KF_TIMER;
		ch.flags = 0x11;		/* EV_ADD | EV_ONESHOT */
		ch.data = 10;			/* ms */
		n = sys6(NR_kevent, kq, (ul)&ch, 1, (ul)&ev, 1, (ul)&t1);
		check(n == 1 && ev.ident == 9 && ev.filter == KF_TIMER &&
		      ev.data == 1, "kevent: 10 ms timer");
		sys1(NR_close, kq);
	}

	/* sockets: same numbers on the three BSDs; sockaddr has sa_len */
	{
		struct { unsigned char len, fam; unsigned short port; unsigned addr; char z[8]; }
			sin = { 16, 2, 0x5c22 /* 8796 */, 0x0100007f, {0} }, peer;
		unsigned plen = sizeof(peer);
		long ls, cs, as, one = 1;
		int sv[2], gotfd = -1;

		ls = sys3(P(socket), 2, 1, 0);
		check(ls >= 0, "socket(AF_INET, SOCK_STREAM)");
		check(sys6(P(setsockopt), ls, 0xffff, 4, (ul)&one, 4, 0) == 0,
		      "setsockopt(SOL_SOCKET, SO_REUSEADDR)");
		check(sys3(P(bind), ls, &sin, 16) == 0 && sys2(P(listen), ls, 5) == 0,
		      "bind and listen on 127.0.0.1:8796");
		cs = sys3(P(socket), 2, 1, 0);
		check(sys3(P(connect), cs, &sin, 16) == 0, "connect");
		as = sys3(P(accept), ls, &peer, &plen);
		check(as >= 0 && plen == 16 && peer.len == 16 && peer.fam == 2 &&
		      peer.addr == 0x0100007f, "accept returns a BSD sockaddr");
		sys6(P(sendto), cs, (ul)"ping", 4, 0, 0, 0);
		n = sys6(P(recvfrom), as, (ul)buf, sizeof(buf), 0, 0, 0);
		check(n == 4 && buf[0] == 'p', "TCP data over loopback");
		plen = sizeof(peer);
		check(sys3(P(getsockname), cs, &peer, &plen) == 0 && peer.fam == 2 &&
		      peer.len == 16, "getsockname");

		/* pass a descriptor with SCM_RIGHTS */
		check(sys4(P(socketpair), 1, 1, 0, sv) == 0, "socketpair(AF_UNIX)");
		{
#if defined(__i386__)	/* CMSG data aligned to 4 */
			struct { unsigned len; int level, type; int fd; }
				cm = { 16, 0xffff, 1, 0 }, rcm;
# define CM_SPACE 16
#else
			struct { unsigned len; int level, type; int pad; int fd; int pad2; }
				cm = { 20, 0xffff, 1, 0, 0, 0 }, rcm;
# define CM_SPACE 24
#endif
			struct { ul base; ul len; } iov = { (ul)"x", 1 };
			struct { ul name; unsigned namelen; ul iov; int iovlen;
				 ul control; unsigned controllen; int flags; } m;

			cm.fd = as;
			m = (typeof(m)){ 0, 0, (ul)&iov, 1, (ul)&cm, CM_SPACE, 0 };
			check(sys3(P(sendmsg), sv[0], &m, 0) == 1, "sendmsg with SCM_RIGHTS");
			iov.base = (ul)buf;
			m = (typeof(m)){ 0, 0, (ul)&iov, 1, (ul)&rcm, sizeof(rcm), 0 };
			n = sys3(P(recvmsg), sv[1], &m, 0);
			gotfd = rcm.fd;
			check(n == 1 && rcm.level == 0xffff && rcm.type == 1 &&
			      gotfd > 2 && gotfd != as, "recvmsg receives a descriptor");
			sys6(P(sendto), cs, (ul)"pong", 4, 0, 0, 0);
			n = sys3(NR_read, gotfd, buf, 4);
			check(n == 4 && buf[1] == 'o', "the received descriptor works");
		}
	}
#endif

#if defined(OS_FREEBSD)
	{
		struct { ul start, arg, stack, ssize, tls, tlssize, ctid, ptid;
			 int flags; ul rtp, spare[3]; } tp = {
			(ul)thread_main, 0, (ul)tstack, sizeof(tstack), 0, 0,
			(ul)&thr_state, (ul)&thr_state, 0, 0, {0} };
		long tid;

		check(sys2(P(thr_new), &tp, sizeof(tp)) == 0, "thr_new");
		tid = thr_state;
		work();
		/* pthread_join: wait for the tid word to become 1 */
		while (thr_state != 1)
			sys6(P(_umtx_op), (ul)&thr_state, 2 /* WAIT */,
			     thr_state, 0, 0, 0);
		check(tid > 1 && counter == 2 * NLOOP,
		      "two threads, umutex contention, thr_exit join");
	}
#elif defined(OS_NETBSD)
	{
		int lid = 0, departed = 0;
# if defined(__i386__)
		/* mcontext at 36: __gregs[19] (EIP 14, UESP 17), then FPU */
		static u32 uc[256];
		u32 *g = &uc[9], *sp = (u32 *)(tstack + sizeof(tstack) - 16);

		uc[0] = 0x4;			/* _UC_CPU */
		sp[0] = 0;			/* return address */
		sp[1] = 0;			/* the argument */
		g[14] = (ul)thread_main;	/* EIP */
		g[17] = (ul)sp;			/* UESP */
		g[7] = (ul)sp;			/* ESP */
# else
		static u64 uc[128];
		u64 *g = &uc[7];	/* gregs at offset 56 */

		uc[0] = 0x4 | 0x00080000;	/* _UC_CPU | _UC_TLSBASE */
		g[21] = (ul)thread_main;	/* RIP */
		g[0] = 0;			/* RDI */
		g[24] = (ul)(tstack + sizeof(tstack) - 8);	/* RSP */
		uc[7 + 26] = 0;			/* no TLS */
# endif
		check(sys3(P(_lwp_create), uc, 0, &lid) == 0 && lid > 0,
		      "_lwp_create");
		sys2(P(_lwp_unpark), lid, 0);
		work();
		check(sys2(P(_lwp_wait), lid, &departed) == 0 && departed == lid,
		      "_lwp_wait");
		check(parked_ok && counter == 2 * NLOOP,
		      "two LWPs, park/unpark, futex contention");
	}
#elif defined(OS_OPENBSD)
	{
		static volatile int tid;
		struct { ul tcb, tid, stack; } tf = { 0, (ul)&tid,
			(ul)(tstack + sizeof(tstack) - 16) };
		long r = tfork_thread(&tf, sizeof(tf), tfork_main, (void *)&tid);
		int t;

		check(r > 0 && tid == r, "__tfork");
		work();
		while ((t = tid) != 0)
			sys6(P(futex), (ul)&tid, 1, t, 0, 0, 0);
		check(counter == 2 * NLOOP, "two threads, futex contention, join");
	}
#endif

#if defined(OS_ILLUMOS)
	n = sys1(NR_uname, buf);	/* struct utsname: 5 x 257 bytes */
	check(n >= 0 && memfind(buf, 257, "SunOS"), "uname says SunOS");
#endif

	puts_(nfail ? "# FAILED " : "# all passed ");
	putnum(ntest - nfail);
	puts_("/");
	putnum(ntest);
	puts_("\n");
	return nfail != 0;
}


#if defined(__i386__)
__asm__(".text\n.globl _start\n_start:\n"
	"	andl $-16, %esp\n"
	"	call main\n"
	"	pushl %eax\n	pushl $0\n"
	"	movl $" STR(NR_exit) ", %eax\n"
	"	int $0x80\n"
	"	hlt\n");
#else
__asm__(".text\n.globl _start\n_start:\n"
	"	andq $-16, %rsp\n"
	"	call main\n"
	"	movl %eax, %edi\n"
	"	movq $" STR(NR_exit) ", %rax\n"
	"	syscall\n"
	"	hlt\n");
#endif
