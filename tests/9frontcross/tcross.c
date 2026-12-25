/* Plan 9 calls, notes and formats for arm64 and arm (7c/7l, 5c/5l): tests/9frontcross */
#include <u.h>
#include <libc.h>

int fails;
int got;

void
ok(char *what, int good)
{
	print("%s %s\n", good ? "ok" : "not ok", what);
	if(!good)
		fails++;
}

void
handler(void *u, char *msg)
{
	USED(u);
	if(strcmp(msg, "alarm") == 0){
		got++;
		noted(NCONT);
	}
	if(strncmp(msg, "sys: fp:", 8) == 0 || strstr(msg, "divide") != nil){
		got += 10;
		noted(NDFLT);
	}
	noted(NDFLT);
}

void
main(int argc, char **argv)
{
	int fd, n, pid;
	char buf[64];
	Waitmsg *w;
	vlong t0;

	ok("argv", argc == 3 && strcmp(argv[1], "a") == 0);
	fd = create("/tmp/tcross.dat", ORDWR, 0644);
	ok("create", fd >= 0);
	ok("write", write(fd, "0123456789abcdef", 16) == 16);
	ok("seek", seek(fd, 4, 0) == 4);
	ok("seek cur", seek(fd, 0, 1) == 4);
	ok("seek end", seek(fd, 0, 2) == 16);
	n = pread(fd, buf, 4, 10);
	ok("pread", n == 4 && memcmp(buf, "abcd", 4) == 0);
	ok("pwrite", pwrite(fd, "XY", 2, 2) == 2);
	n = pread(fd, buf, 6, 0);
	ok("pwrite landed", n == 6 && memcmp(buf, "01XY45", 6) == 0);
	ok("seek big", seek(fd, 0x123456789LL, 0) == 0x123456789LL);
	close(fd);
	remove("/tmp/tcross.dat");
	ok("error string", open("/nonexistent", OREAD) < 0 &&
	   (rerrstr(buf, sizeof buf), strstr(buf, "does not exist") != nil));
	ok("getpid", getpid() > 1);

	pid = fork();
	if(pid == 0)
		exits("child done");
	w = wait();
	ok("fork and wait", w != nil && w->pid == pid &&
	   strstr(w->msg, "child done") != nil);
	free(w);

	t0 = nsec();
	sleep(200);
	ok("sleep", nsec() - t0 >= 150000000LL);

	notify(handler);
	alarm(100);
	sleep(1000);
	ok("alarm note", got == 1);

	/* (arm divides by 0 without a trap: a fault instead) */
	pid = fork();
	if(pid == 0){
		*(volatile int*)0 = 1;
		exits("no trap");
	}
	w = wait();
	ok("fault note", w != nil &&
	   strstr(w->msg, "sys: trap: fault write addr=0x0") != nil);
	if(w) print("# trap: %s\n", w->msg);

	{
		char fb[64];
		uvlong uv = 5;
		int k;

		k = sprint(fb, " %7llud", uv);
		print("# sprint llud: k=%d [%s]\n", k, fb);
		print("# llud %llud lld %lld lud %lud d %d\n", (uvlong)7, (vlong)-3, 9UL, 11);
		ok("formats uvlong", strcmp(fb, "       5") == 0);
	}
	print("tcross fails: %d\n", fails);
	exits(fails ? "fail" : nil);
}
