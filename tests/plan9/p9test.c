/* SPDX-License-Identifier: GPL-2.0 */
/*
 * p9test - exercises the Plan 9 personality through the real Plan 9
 * system call convention (see sys.S).  TAP style output.
 */
typedef unsigned long u64;
typedef long vlong;
typedef unsigned char uchar;

#include "../../plan9/syscall_nr.h"
#define SYS(x)	PLAN9_SYS_##x

long p9sys(long nr, ...);
void notetramp(void);
extern struct { char prof[40]; u64 cyclefreq; vlong kc, pc; unsigned pid, clock; } *_tos;

#define OREAD	0
#define OWRITE	1
#define ORDWR	2
#define OTRUNC	16
#define DMDIR	0x80000000UL
#define RFPROC	(1 << 4)
#define RFNOTEG	(1 << 3)
#define RFFDG	(1 << 2)
#define RFNAMEG	(1 << 0)
#define NCONT	0

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) a++, b++;
	return *a == *b;
}
static int contains(const char *h, long n, const char *needle)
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

static long write(int fd, const void *b, long n) { return p9sys(SYS(pwrite), fd, b, n, -1L); }
static long read(int fd, void *b, long n) { return p9sys(SYS(pread), fd, b, n, -1L); }
static void puts_(const char *s) { write(1, s, slen(s)); }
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
	nfail += !ok;
	puts_(ok ? "ok " : "not ok ");
	putnum(ntest);
	puts_(" - ");
	puts_(what);
	puts_("\n");
}

static char errbuf[128];
static const char *errstr(void)
{
	errbuf[0] = 0;
	p9sys(SYS(errstr), errbuf, sizeof(errbuf));
	return errbuf;
}

/* parse a Dir: name and length */
static unsigned g16(const uchar *p) { return p[0] | p[1] << 8; }
static u64 g64(const uchar *p) { u64 v = 0; int i; for (i = 7; i >= 0; i--) v = v << 8 | p[i]; return v; }
static void dirname_(const uchar *d, char *out)
{
	unsigned n = g16(d + 41), i;

	for (i = 0; i < n && i < 63; i++)
		out[i] = d[43 + i];
	out[i] = 0;
}

static volatile int notes;
static char lastnote[128];

/* APE runs signal handlers so: NSAVE, the handler, NRSTR */
#ifdef __aarch64__
enum { NSAVE = 2, NRSTR = 3, UPC = 32 };	/* r0-r30, sp, pc */
#else
enum { NSAVE = 2, NRSTR = 3, UPC = 18 };
#endif
void aftersave(void);
static volatile int saving, saved;
static u64 savedpc;
static int open_proc(long pid, const char *name, int mode);

void aftersave1(u64 *u)
{
	u64 pc = savedpc;

	saved++;
	if (saving)		/* another, now that notes are let in again */
		p9sys(SYS(pwrite), open_proc(_tos->pid, "note", OWRITE),
		      "two", 3L, -1L);
	u[UPC] = pc;
	p9sys(SYS(noted), NRSTR);
}

void notehandler(void *ureg, char *note)
{
	int i;

	for (i = 0; note[i] && i < 127; i++)
		lastnote[i] = note[i];
	lastnote[i] = 0;
	notes++;
	if (saving) {
		u64 *u = ureg;

		savedpc = u[UPC];
		u[UPC] = (u64)aftersave;
		saving--;
		p9sys(SYS(noted), NSAVE);
	}
	p9sys(SYS(noted), NCONT);
}

/* wstat with every field "don't care" except the name */
static int rename_to(const char *path, const char *nn)
{
	static uchar d[64];
	int k, l = slen(nn), sz = 49 + l;

	for (k = 0; k < sz; k++)
		d[k] = 0xff;
	d[0] = (sz - 2) & 0xff;
	d[1] = (sz - 2) >> 8;
	d[41] = l;
	d[42] = 0;
	for (k = 0; k < l; k++)
		d[43 + k] = nn[k];
	for (k = 43 + l; k < sz; k += 2)
		d[k] = d[k + 1] = 0;	/* empty uid, gid, muid */
	return p9sys(SYS(wstat), path, d, (long)sz) == sz;
}

/* open /proc/pid/name */
static int open_proc(long pid, const char *name, int mode)
{
	char path[40] = "/p9proc/", num[12];
	int i = 8, j = 0;

	do
		num[j++] = '0' + pid % 10;
	while (pid /= 10);
	while (j > 0)
		path[i++] = num[--j];
	path[i++] = '/';
	for (j = 0; name[j]; j++)
		path[i++] = name[j];
	path[i] = 0;
	return p9sys(SYS(open), path, mode);
}

static long proc_io(long pid, const char *name, int mode, void *buf, long n)
{
	int fd = open_proc(pid, name, mode);

	if (fd < 0)
		return -1;
	if (mode == OWRITE)
		n = p9sys(SYS(pwrite), fd, buf, n, -1L);
	else
		n = p9sys(SYS(pread), fd, buf, n, -1L);
	p9sys(SYS(close), fd);
	return n;
}

/* n frames of a bit more than 1 KB */
static __attribute__((noinline)) int deep(int n)
{
	volatile char b[1000];

	b[0] = 1;
	return n ? deep(n - 1) + b[0] : 0;
}

int main(int argc, char **argv)
{
	static uchar buf[8192];
	char name[64];
	long fd, n, pid;
	int pfd[2], i, found;

	if (argc > 1 && streq(argv[1], "child-exec")) {
		puts_("# exec'd child says hi\n");
		p9sys(SYS(exits), "from exec");
	}

	puts_("# p9test\n");
	check(_tos && _tos->pid > 1, "Tos has our pid");
	check(argc >= 1 && contains(argv[0], slen(argv[0]), "p9test"), "argv[0]");

	fd = p9sys(SYS(open), "/nonexistent", OREAD);
	check(fd == -1 && streq(errstr(), "file does not exist"),
	      "open of a missing file sets the error string");

	fd = p9sys(SYS(create), "/tmp/p9file", ORDWR, 0644L);
	check(fd >= 0, "create");
	check(write(fd, "hello plan 9\n", 13) == 13, "write");
	{
		vlong off = -1;

		check(p9sys(SYS(seek), &off, fd, 6L, 0L) == 0 && off == 6, "seek");
	}
	n = read(fd, buf, 100);
	check(n == 7 && buf[0] == 'p', "read after seek");
	n = p9sys(SYS(fstat), fd, buf, sizeof(buf));
	dirname_(buf, name);
	check(n > 49 && streq(name, "p9file") && g64(buf + 33) == 13,
	      "fstat: name and length");
	check(p9sys(SYS(fd2path), fd, name, sizeof(name)) == 0 &&
	      streq(name, "/tmp/p9file"), "fd2path");
	p9sys(SYS(close), fd);

	/* rename through wstat: every field "don't care" except the name */
	check(rename_to("/tmp/p9file", "p9renamed"), "wstat renames");
	n = p9sys(SYS(stat), "/tmp/p9renamed", buf, sizeof(buf));
	dirname_(buf, name);
	check(n > 0 && streq(name, "p9renamed"), "stat of the new name");
	/* as in Plan 9, a name that is taken is not replaced */
	fd = p9sys(SYS(create), "/tmp/p9taken", OWRITE, 0600L);
	p9sys(SYS(close), fd);
	check(!rename_to("/tmp/p9renamed", "p9taken") &&
	      streq(errstr(), "file already exists") &&
	      p9sys(SYS(stat), "/tmp/p9renamed", buf, sizeof(buf)) > 0,
	      "wstat to a taken name: file already exists");
	p9sys(SYS(remove), "/tmp/p9taken");

	fd = p9sys(SYS(create), "/tmp/p9dir", OREAD, DMDIR | 0755);
	check(fd >= 0, "create a directory");
	p9sys(SYS(close), fd);
	fd = p9sys(SYS(create), "/tmp/p9dir/inner", OWRITE, 0600L);
	p9sys(SYS(close), fd);
	fd = p9sys(SYS(open), "/tmp", OREAD);
	found = 0;
	while ((n = read(fd, buf, sizeof(buf))) > 0) {
		for (i = 0; i < n; i += g16(buf + i) + 2) {
			dirname_(buf + i, name);
			if (streq(name, "p9dir") && (buf[i + 21] & 0x80))
				found |= 1;
			if (streq(name, "p9renamed"))
				found |= 2;
		}
	}
	check(found == 3, "directory read returns Dir records");
	p9sys(SYS(close), fd);
	check(p9sys(SYS(remove), "/tmp/p9dir") == -1, "remove of a full directory fails");
	check(p9sys(SYS(remove), "/tmp/p9dir/inner") == 0 &&
	      p9sys(SYS(remove), "/tmp/p9dir") == 0 &&
	      p9sys(SYS(remove), "/tmp/p9renamed") == 0, "remove");

	/* pipes are bidirectional */
	check(p9sys(SYS(pipe), pfd) == 0, "pipe");
	write(pfd[1], "back", 4);
	check(read(pfd[0], buf, 4) == 4 && buf[0] == 'b', "pipe works backwards");
	/* 256 kB in pieces of 4 kB fit; the alarm ends a write that waits */
	{
		static char piece[4096];
		int n;

		p9sys(SYS(alarm), 5000);
		for (n = 0; n < 64; n++)
			if (write(pfd[1], piece, sizeof(piece)) != sizeof(piece))
				break;
		p9sys(SYS(alarm), 0);
		check(n == 64, "a pipe holds 256 kB");
		while (n-- > 0)
			read(pfd[0], piece, sizeof(piece));
	}

	/* rfork, exits and await */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		char b[16];
		long cp = _tos->pid;

		for (i = 0; i < 12; i++) { b[11 - i] = '0' + cp % 10; cp /= 10; }
		write(pfd[0], b, 12);
		p9sys(SYS(exits), "child failed politely");
	}
	check(pid > 0, "rfork");
	n = read(pfd[1], buf, 12);
	{
		long cp = 0;

		for (i = 0; i < 12; i++) cp = cp * 10 + buf[i] - '0';
		check(n == 12 && cp == pid, "child's Tos has the child's pid");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	check(n > 0 && contains((char *)buf, n, ": child failed politely'"),
	      "await returns the exits() message");

	/* a pid used again: an unwaited exit message is not the new one's */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		long g = p9sys(SYS(rfork), RFPROC | RFFDG);
		char b[16];

		if (g == 0)
			p9sys(SYS(exits), "stale");
		p9sys(SYS(sleep), 200L);
		for (i = 0; i < 12; i++) { b[11 - i] = '0' + g % 10; g /= 10; }
		write(pfd[0], b, 12);
		p9sys(SYS(exits), 0);
	}
	n = read(pfd[1], buf, 12);
	p9sys(SYS(await), buf + 16, sizeof(buf) - 17);
	{
		long g = 0;

		for (i = 0; i < 12; i++) g = g * 10 + buf[i] - '0';
		g--;
		for (i = 0; i < 12; i++) { buf[11 - i] = '0' + g % 10; g /= 10; }
		fd = p9sys(SYS(open), "/proc/sys/kernel/ns_last_pid", OWRITE);
		for (i = 0; i < 11 && buf[i] == '0'; i++)
			;		/* a leading 0 would be octal */
		write(fd, buf + i, 12 - i);
		p9sys(SYS(close), (long)fd);
		for (g = 0, i = 0; i < 12; i++) g = g * 10 + buf[i] - '0';
		pid = p9sys(SYS(rfork), RFPROC | RFFDG);
		if (pid == 0)
			p9sys(SYS(exits), 0);
		n = p9sys(SYS(await), buf, sizeof(buf) - 1);
		buf[n > 0 ? n : 0] = 0;
		check(pid == g + 1 && n > 0 && contains((char *)buf, n, "''"),
		      "a pid used again has no old exit message");
	}

	/* exec */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		char *av[] = { argv[0], "child-exec", 0 };

		p9sys(SYS(exec), argv[0], av);
		p9sys(SYS(exits), "exec failed");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, ": from exec'"), "exec of an a.out");

	/* notes */
	check(p9sys(SYS(notify), notetramp) == 0, "notify");
	p9sys(SYS(alarm), 50L);
	p9sys(SYS(sleep), 500L);
	check(notes == 1 && streq(lastnote, "alarm"), "alarm note delivered");

	saving = 2;
	fd = open_proc(_tos->pid, "note", OWRITE);
	n = p9sys(SYS(pwrite), fd, "one", 3L, -1L);
	p9sys(SYS(close), fd);
	check(n == 3 && saved == 2 && notes == 3 && streq(lastnote, "two"),
	      "noted: NSAVE, a note in between, NRSTR");
	check(p9sys(SYS(noted), (long)NCONT) == -1, "noted outside a handler");
	notes = 1;

	/* as written: Go looks for "go: exit " and an exit message */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		notes = 0;
		p9sys(SYS(sleep), 3000L);
		p9sys(SYS(exits), notes == 1 && streq(lastnote, "go: exit ") ?
		      0 : "wrong note");
	}
	p9sys(SYS(sleep), 200L);
	fd = open_proc(pid, "note", OWRITE);
	check(p9sys(SYS(pwrite), fd, "go: exit ", 9L, -1L) == 9, "write a note");
	p9sys(SYS(close), fd);
	p9sys(SYS(sleep), 200L);
	check(open_proc(pid, "note", OWRITE) < 0, "no /proc entry once it has exited");
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, "''"),
	      "a note is delivered with its spaces");

	/* note groups: join the child's, write to it, and go back */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG | RFNOTEG);
	if (pid == 0) {
		p9sys(SYS(notify), 0L);
		p9sys(SYS(sleep), 5000L);
		p9sys(SYS(exits), "nobody wrote");
	}
	{
		char old[16], new[16];
		long me = _tos->pid;

		p9sys(SYS(rfork), RFNOTEG);	/* one that we can go back to */
		p9sys(SYS(sleep), 300L);	/* the child drops our handler */
		check(proc_io(me, "noteid", OREAD, old, 12) == 12 &&
		      proc_io(pid, "noteid", OREAD, new, 12) == 12, "read noteid");
		n = proc_io(me, "noteid", OWRITE, new, 12);
		check(n == 12, "join a note group");
		/* else it would go to whoever runs this test */
		check(n == 12 && proc_io(me, "notepg", OWRITE, "go: away", 8) == 8,
		      "write notepg, and live");
		check(proc_io(me, "noteid", OWRITE, old, 12) == 12, "go back");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, ": go: away"), "the group got the note");

	/* the words for a fault, and who died of it */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		p9sys(SYS(notify), 0L);
		*(volatile int *)8 = 1;
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, ": sys: trap: fault"),
	      "exit message of a fault");
#ifdef __x86_64__	/* (arm64 divides by 0 without a trap) */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		p9sys(SYS(notify), 0L);
		__asm__ volatile("divl %0" : : "r"(0) : "eax", "edx");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, ": sys: trap: divide error"),
	      "exit message of a division by 0");
#endif

	/* time */
	{
		vlong t1 = p9sys(SYS(_nsec)), t2;

		p9sys(SYS(sleep), 20L);
		t2 = p9sys(SYS(_nsec));
		check(t1 > 1000000000000000000L && t2 - t1 >= 20000000, "nsec and sleep");
	}

	/* rendezvous between two processes */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0) {
		long v = p9sys(SYS(rendezvous), 0x1234L, 7L);

		p9sys(SYS(exits), v == 9 ? 0 : "bad rendezvous");
	}
	n = p9sys(SYS(rendezvous), 0x1234L, 9L);
	check(n == 7, "rendezvous exchanges values");
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	check(n > 0 && contains((char *)buf, n, "''"), "rendezvous child exits cleanly");

	/* name spaces: a private bind */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG | RFNAMEG);
	if (pid == 0) {
		p9sys(SYS(create), "/tmp/bindsrc", OREAD, DMDIR | 0755);
		p9sys(SYS(create), "/tmp/bindsrc/marker", OWRITE, 0644L);
		p9sys(SYS(create), "/tmp/bindtgt", OREAD, DMDIR | 0755);
		if (p9sys(SYS(bind), "/tmp/bindsrc", "/tmp/bindtgt", 0L) < 0)
			p9sys(SYS(exits), "bind failed");
		fd = p9sys(SYS(open), "/tmp/bindtgt/marker", OREAD);
		p9sys(SYS(exits), fd >= 0 ? 0 : "marker missing");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	check(n > 0 && contains((char *)buf, n, "''"), "bind in a private name space");
	fd = p9sys(SYS(open), "/tmp/bindtgt/marker", OREAD);
	check(fd == -1, "the bind is not visible outside");

	/* a new root: later lookups start in the directory bound on / */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG | RFNAMEG);
	if (pid == 0) {
		if (p9sys(SYS(bind), "/tmp/bindsrc", "/", 0L) < 0)
			p9sys(SYS(exits), "bind failed");
		fd = p9sys(SYS(open), "/marker", OREAD);
		p9sys(SYS(exits), fd >= 0 ? 0 : "marker missing");
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	check(n > 0 && contains((char *)buf, n, "''"), "bind on /");
	fd = p9sys(SYS(open), "/marker", OREAD);
	check(fd == -1, "the new root is not visible outside");

	/* in a union fd2path gives the name that the file was opened by */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG | RFNAMEG);
	if (pid == 0) {
		static char names[][40] = {
			"/tmp/bindsrc", "/tmp/bindtgt", "/tmp/bindsrc/marker",
			"/tmp/bindtgt/marker", "/tmp/./bindtgt/../bindsrc//marker",
		};

		if (p9sys(SYS(bind), "/tmp/bindsrc", "/tmp/bindtgt", 1L) < 0)
			p9sys(SYS(exits), "bind failed");
		for (i = 0; i < 5; i++) {
			fd = p9sys(SYS(open), names[i], OREAD);
			if (p9sys(SYS(fd2path), fd, name, sizeof(name)) < 0 ||
			    !streq(name, names[i == 4 ? 2 : i]))
				p9sys(SYS(exits), name);
		}
		p9sys(SYS(exits), 0L);
	}
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	check(n > 0 && contains((char *)buf, n, "''"),
	      "fd2path in a union: the name it was opened by");

	/* 16 MB of stack, more than Linux gives */
	pid = p9sys(SYS(rfork), RFPROC | RFFDG);
	if (pid == 0)
		p9sys(SYS(exits), deep(15 * 1024) == 15 * 1024 ? 0 : "deep");
	n = p9sys(SYS(await), buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = 0;
	check(n > 0 && contains((char *)buf, n, "''"), "15 MB of stack");

	/* OEXEC opens for reading what may be executed; root is no exception */
	fd = p9sys(SYS(create), "/tmp/p9noexec", OWRITE, 0644L);
	p9sys(SYS(close), fd);
	fd = p9sys(SYS(create), "/tmp/p9exec", OWRITE, 0755L);
	p9sys(SYS(close), fd);
	check(p9sys(SYS(open), "/tmp/p9noexec", 3L) < 0 &&
	      p9sys(SYS(open), "/tmp/p9exec", 3L) >= 0 &&
	      p9sys(SYS(open), "/tmp", 3L) < 0,
	      "open with OEXEC asks for execute permission");

	/* ORCLOSE, 0x40: gone with the last descriptor */
	fd = p9sys(SYS(create), "/tmp/p9rclose", 0x40L | OWRITE, 0644L);
	n = p9sys(SYS(dup), (long)fd, -1L);
	p9sys(SYS(close), fd);
	fd = p9sys(SYS(open), "/tmp/p9rclose", OREAD);
	p9sys(SYS(close), fd);
	p9sys(SYS(close), (long)n);
	check(fd >= 0 && n >= 0 && p9sys(SYS(open), "/tmp/p9rclose", OREAD) < 0,
	      "ORCLOSE");

	puts_(nfail ? "# FAILED " : "# all passed ");
	putnum(ntest - nfail);
	puts_("/");
	putnum(ntest);
	puts_("\n");
	p9sys(SYS(exits), nfail ? "fail" : 0);
	return 0;
}
