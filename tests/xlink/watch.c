/* SPDX-License-Identifier: GPL-2.0 */
/*
 * watch - a target for debugger watchpoints (mdb ::wp, see
 * illumossparc/guest.sh): a counter it writes, a table it reads, a
 * function it calls, and a buffer the kernel read()s into.
 */
typedef unsigned long size_t;
typedef long ssize_t;
int pipe(int *);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int printf(const char *, ...);

volatile long counter;
volatile long table[4] = { 1, 2, 3, 4 };
char buf[16];

__attribute__((noinline)) long tick(long i)
{
	return table[i & 3];
}

int main(void)
{
	long sum = 0;
	int i, p[2];

	for (i = 0; i < 3; i++) {
		sum += tick(i);
		counter++;
	}
	pipe(p);
	write(p[1], "abcdefgh", 8);
	read(p[0], buf, 8);
	printf("counter %ld sum %ld buf %.8s\n", counter, sum, buf);
	return 0;
}
