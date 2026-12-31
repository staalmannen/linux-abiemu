/* Plan 9 386 calls, notes and formats: built with 8c/8l in tests/9front386 */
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
	fd = create("/tmp/t386.dat", ORDWR, 0644);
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
	remove("/tmp/t386.dat");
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

	pid = fork();
	if(pid == 0){
		volatile int z = 0;
		print("%d\n", 1 / z);
		exits("no trap");
	}
	w = wait();
	ok("divide by zero note", w != nil && w->msg[0] != 0 &&
	   strstr(w->msg, "no trap") == nil);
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
	{
		static int shared;
		char *big;

		/* past 0x100000, where the signal trampoline was */
		big = malloc(8*1024*1024);
		if(big != nil)
			memset(big, 1, 8*1024*1024);
		ok("a heap of 8 MB", big != nil);
		got = 0;
		alarm(100);
		sleep(1000);
		ok("a note after that", got == 1);
		switch(rfork(RFPROC|RFMEM)){
		case 0:
			shared = 1;
			exits(nil);
		case -1:
			break;
		default:
			free(wait());
		}
		ok("rfork(RFMEM)", shared == 1);
	}
	print("t386 fails: %d\n", fails);
	exits(fails ? "fail" : nil);
}
