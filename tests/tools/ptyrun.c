// SPDX-License-Identifier: GPL-2.0
/*
 * ptyrun [-e PROMPT ANSWER]... -- CMD...
 *
 * Runs CMD on a new pseudo terminal (its controlling terminal, so
 * /dev/tty and a Plan 9 /dev/cons are that terminal) and answers its
 * questions: when the output since the last answer contains PROMPT, the
 * line ANSWER is typed.  A prompt nobody listed (output that stops after
 * ": " or "]") is answered with an empty line, taking the default.
 * Everything CMD prints is copied to standard output.  The exit status
 * is CMD's.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#define MAXPAIR	32

int main(int argc, char **argv)
{
	const char *prompt[MAXPAIR], *answer[MAXPAIR];
	char seen[8192];
	size_t nseen = 0;
	int npair = 0, master, i, st, quiet = 0;
	pid_t pid;

	for (i = 1; i < argc && strcmp(argv[i], "--"); i++) {
		if (strcmp(argv[i], "-e") || i + 2 >= argc || npair == MAXPAIR) {
			fprintf(stderr, "usage: ptyrun [-e prompt answer]... -- cmd...\n");
			return 2;
		}
		prompt[npair] = argv[i + 1];
		answer[npair++] = argv[i + 2];
		i += 2;
	}
	if (++i >= argc) {
		fprintf(stderr, "ptyrun: no command\n");
		return 2;
	}
	master = posix_openpt(O_RDWR | O_NOCTTY);
	if (master < 0 || grantpt(master) || unlockpt(master))
		return perror("ptyrun: pty"), 1;
	pid = fork();
	if (pid == 0) {
		int s;

		setsid();
		s = open(ptsname(master), O_RDWR);
		if (s < 0)
			return perror("ptyrun: slave"), 127;
		ioctl(s, TIOCSCTTY, 0);
		dup2(s, 0); dup2(s, 1); dup2(s, 2);
		if (s > 2)
			close(s);
		close(master);
		execvp(argv[i], argv + i);
		perror(argv[i]);
		_exit(127);
	}
	for (;;) {
		struct pollfd p = { master, POLLIN, 0 };
		char buf[1024];
		ssize_t n;
		int r = poll(&p, 1, 200);

		if (r > 0) {
			n = read(master, buf, sizeof(buf));
			if (n <= 0)
				break;		/* EIO: the command is gone */
			fwrite(buf, 1, n, stdout);
			fflush(stdout);
			if (nseen + n >= sizeof(seen))
				nseen = 0;
			memcpy(seen + nseen, buf, n);
			nseen += n;
			seen[nseen] = 0;
			quiet = 0;
			for (int k = 0; k < npair; k++) {
				if (!strstr(seen, prompt[k]))
					continue;
				dprintf(master, "%s\n", answer[k]);
				nseen = 0;
				break;
			}
			continue;
		}
		if (waitpid(pid, &st, WNOHANG) == pid)
			goto done;
		/* half a second of silence after something like a prompt */
		if (++quiet == 3 && nseen &&
		    (strstr(seen + (nseen > 2 ? nseen - 2 : 0), ": ") ||
		     seen[nseen - 1] == ']' || seen[nseen - 1] == ':')) {
			dprintf(master, "\n");
			nseen = 0;
		}
	}
	waitpid(pid, &st, 0);
done:
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}
