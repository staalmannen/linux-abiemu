/* SPDX-License-Identifier: GPL-2.0 */
/*
 * p9mem - rfork(RFMEM): data, bss and heap are shared with the child,
 * the stack is not.
 */
#include "p9lib.h"

#define RFMEM	(1 << 5)
#define RFNOWAIT (1 << 6)

static volatile int data_word = 1;	/* .data */
static volatile int bss_word;		/* .bss */
extern char end[];			/* end of bss, from the linker */

static void *sbrk_(long n)
{
	static char *cur;
	char *old;

	if (!cur)
		cur = (char *)(((unsigned long)end + 7) & ~7UL);
	old = cur;
	if (p9sys(SYS(brk_), cur + n) < 0)
		return 0;
	cur += n;
	return old;
}

int main(int argc, char **argv)
{
	volatile int stack_word = 5, *heap;
	long pid;
	int i;

	puts_("# p9mem\n");
	heap = sbrk_(4096);
	check(heap != 0, "brk before sharing");
	*heap = 0;
	pid = p9sys(SYS(rfork), RFPROC | RFMEM | RFNOWAIT);
	if (pid == 0) {
		volatile int *more;

		data_word = 2;
		bss_word = 3;
		*heap = 4;
		stack_word = 99;	/* private: the parent must not see it */
		more = sbrk_(8192);	/* grow the shared heap from the child */
		if (more)
			more[100] = 7;
		bss_word = more ? (int)((long)more >> 3) : -1;
		data_word = 20;		/* "done" */
		p9sys(SYS(exits), 0);
	}
	check(pid > 0, "rfork(RFPROC|RFMEM)");
	for (i = 0; i < 200 && data_word != 20; i++)
		p9sys(SYS(sleep), 10L);
	check(data_word == 20, "child's write to .data is visible");
	check(*heap == 4, "child's write to the heap is visible");
	check(stack_word == 5, "the stack is private");
	{
		volatile int *more = (int *)((long)bss_word << 3);

		check(bss_word > 0 && more[100] == 7,
		      "heap grown by the child is shared");
	}
	return done();
}
