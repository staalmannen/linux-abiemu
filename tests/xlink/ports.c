/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ports - illumos event ports through illumos' own libc: user events,
 * one-shot file descriptor events (also waking a blocked port_get from
 * another process), port_getn, alert mode, file watches, dissociation,
 * and polling the port itself.  No illumos headers.
 */
typedef unsigned long uintptr_t;

typedef struct port_event {
	int		portev_events;
	unsigned short	portev_source, portev_pad;
	uintptr_t	portev_object;
	void		*portev_user;
} port_event_t;

struct timespec { long tv_sec, tv_nsec; };

typedef struct file_obj {
	struct timespec	fo_atime, fo_mtime, fo_ctime;
	uintptr_t	fo_pad[3];
	char		*fo_name;
} file_obj_t;

struct pollfd { int fd; short events, revents; };

int port_create(void);
int port_associate(int, int, uintptr_t, int, void *);
int port_dissociate(int, int, uintptr_t);
int port_send(int, int, void *);
int port_get(int, port_event_t *, struct timespec *);
int port_getn(int, port_event_t *, unsigned, unsigned *, struct timespec *);
int port_alert(int, int, int, void *);
int *___errno(void);
int printf(const char *, ...);
int pipe(int *);
long write(int, const void *, unsigned long);
long read(int, void *, unsigned long);
int open(const char *, int, ...);
int close(int);
int unlink(const char *);
int fork(void);
int waitpid(int, int *, int);
int usleep(unsigned);
void _exit(int);
unsigned alarm(unsigned);
int poll(struct pollfd *, unsigned long, int);

#define errno			(*___errno())
#define PORT_SOURCE_USER	3
#define PORT_SOURCE_FD		4
#define PORT_SOURCE_ALERT	5
#define PORT_SOURCE_FILE	7
#define PORT_ALERT_SET		1
#define FILE_MODIFIED		2
#define POLLIN			1
#define ETIME			62
#define ENOENT			2
#define O_WRONLY		1
#define O_CREAT			0x100
#define O_TRUNC			0x200

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

int main(void)
{
	struct timespec zero = { 0, 0 }, short_ = { 0, 50000000 },
			sec = { 2, 0 };
	port_event_t pe, list[8];
	struct pollfd pfd;
	file_obj_t fo = { 0 };
	unsigned n;
	int port, fds[2], pid, st, fd, r, c = 0;
	char ch;

	alarm(30);
	port = port_create();
	check(port >= 0, "port_create");

	/* user events */
	r = port_send(port, 42, &c);
	check(r == 0 && port_get(port, &pe, &zero) == 0 &&
	      pe.portev_source == PORT_SOURCE_USER &&
	      pe.portev_events == 42 && pe.portev_user == &c, "port_send, port_get");
	check(port_get(port, &pe, &zero) == -1 && errno == ETIME,
	      "empty port: ETIME");

	/* a descriptor, one-shot */
	pipe(fds);
	check(port_associate(port, PORT_SOURCE_FD, fds[0], POLLIN, &n) == 0,
	      "port_associate fd");
	check(port_get(port, &pe, &zero) == -1 && errno == ETIME,
	      "not ready: ETIME");
	write(fds[1], "x", 1);
	r = port_get(port, &pe, &sec);
	check(r == 0 && pe.portev_source == PORT_SOURCE_FD &&
	      pe.portev_object == (uintptr_t)fds[0] &&
	      (pe.portev_events & POLLIN) && pe.portev_user == &n,
	      "fd event");
	check(port_get(port, &pe, &short_) == -1 && errno == ETIME,
	      "one-shot: no second event");
	read(fds[0], &ch, 1);

	/* a blocked port_get woken by a write from another process */
	port_associate(port, PORT_SOURCE_FD, fds[0], POLLIN, 0);
	pid = fork();
	if (pid == 0) {
		usleep(200000);
		write(fds[1], "y", 1);
		_exit(0);
	}
	r = port_get(port, &pe, 0);
	check(r == 0 && pe.portev_object == (uintptr_t)fds[0],
	      "blocked port_get woken by another process");
	waitpid(pid, &st, 0);
	read(fds[0], &ch, 1);

	/* port_getn: a count, then at least 2 of 3 */
	port_send(port, 1, 0);
	port_send(port, 2, 0);
	n = 0;
	check(port_getn(port, list, 0, &n, 0) == 0 && n == 2,
	      "port_getn with max 0 counts the events");
	port_send(port, 3, 0);
	n = 2;
	r = port_getn(port, list, 8, &n, &sec);
	check(r == 0 && n == 3 && list[0].portev_events == 1 &&
	      list[2].portev_events == 3, "port_getn takes all three");
	n = 1;
	r = port_getn(port, list, 8, &n, &short_);
	check(r == -1 && errno == ETIME && n == 0, "port_getn times out");

	/* alert mode */
	check(port_alert(port, PORT_ALERT_SET, 7, &c) == 0 &&
	      port_get(port, &pe, &zero) == 0 &&
	      pe.portev_source == PORT_SOURCE_ALERT && pe.portev_events == 7 &&
	      port_get(port, &pe, &zero) == 0, "alert, delivered every time");
	port_alert(port, PORT_ALERT_SET, 0, 0);
	check(port_get(port, &pe, &zero) == -1 && errno == ETIME,
	      "alert cleared");

	/* a file watch */
	fd = open("/tmp/port-watch", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	fo.fo_name = "/tmp/port-watch";
	check(fd >= 0 && port_associate(port, PORT_SOURCE_FILE,
					(uintptr_t)&fo, FILE_MODIFIED, &fo) == 0,
	      "port_associate file");
	check(port_get(port, &pe, &zero) == -1 && errno == ETIME,
	      "unchanged file: ETIME");
	usleep(20000);
	write(fd, "z", 1);
	r = port_get(port, &pe, &sec);
	check(r == 0 && pe.portev_source == PORT_SOURCE_FILE &&
	      (pe.portev_events & FILE_MODIFIED) &&
	      pe.portev_object == (uintptr_t)&fo, "file modified");
	close(fd);
	unlink("/tmp/port-watch");

	/* dissociation */
	port_associate(port, PORT_SOURCE_FD, fds[0], POLLIN, 0);
	check(port_dissociate(port, PORT_SOURCE_FD, fds[0]) == 0 &&
	      port_dissociate(port, PORT_SOURCE_FD, fds[0]) == -1 &&
	      errno == ENOENT, "port_dissociate");

	/* the port itself in poll() */
	pfd.fd = port;
	pfd.events = POLLIN;
	pfd.revents = 0;
	check(poll(&pfd, 1, 0) == 0, "poll: empty port");
	port_send(port, 9, 0);
	check(poll(&pfd, 1, 1000) == 1 && (pfd.revents & POLLIN),
	      "poll: port with an event");

	printf("RESULT ports: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
