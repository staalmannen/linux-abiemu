// SPDX-License-Identifier: GPL-2.0
/*
 * peek -x CMD... - run CMD without CAP_SYS_PTRACE, even after exec
 * peek PID        - may a root process without CAP_SYS_PTRACE open the
 *                   memory of PID?  Prints "readable" or "private".
 *
 * Linux allows that only when PID is dumpable (and, Linux's other rule,
 * when PID has no capability the caller lacks: hence -x).  So it tells
 * whether a Plan 9 program's "private" took effect.  Yama's ptrace_scope
 * must be 0 for a fair answer.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/capability.h>

int main(int argc, char **argv)
{
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct d[2];
	char path[64];

	if (argc < 2 || (!strcmp(argv[1], "-x") && argc < 3)) {
		fprintf(stderr, "usage: peek pid | peek -x cmd...\n");
		return 2;
	}
	if (!strcmp(argv[1], "-x") &&
	    prctl(PR_CAPBSET_DROP, CAP_SYS_PTRACE, 0, 0, 0) < 0)
		return perror("PR_CAPBSET_DROP"), 1;
	if (syscall(SYS_capget, &h, d) < 0)
		return perror("capget"), 1;
	d[CAP_TO_INDEX(CAP_SYS_PTRACE)].effective &= ~CAP_TO_MASK(CAP_SYS_PTRACE);
	if (!strcmp(argv[1], "-x"))
		d[CAP_TO_INDEX(CAP_SYS_PTRACE)].permitted &=
			~CAP_TO_MASK(CAP_SYS_PTRACE);
	if (syscall(SYS_capset, &h, d) < 0)
		return perror("capset"), 1;
	if (!strcmp(argv[1], "-x")) {
		execvp(argv[2], argv + 2);
		perror(argv[2]);
		return 127;
	}
	snprintf(path, sizeof(path), "/proc/%s/mem", argv[1]);
	if (open(path, O_RDONLY) >= 0)
		puts("readable");
	else
		puts(errno == EACCES || errno == EPERM ? "private"
						       : strerror(errno));
	return 0;
}
