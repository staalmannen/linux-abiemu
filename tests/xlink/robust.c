/* SPDX-License-Identifier: GPL-2.0 */
/*
 * robust - FreeBSD robust mutexes through libthr, and the priority
 * protect and priority inheritance mutex types.
 *
 * A robust mutex whose owner dies (exits, is killed, or is a thread
 * that ends) is handed to the next locker with EOWNERDEAD; made
 * consistent it works again, unlocked without that it is unusable
 * (ENOTRECOVERABLE).
 */
typedef unsigned long size_t;
typedef void *pthread_mutex_t, *pthread_mutexattr_t, *pthread_t;

#define PTHREAD_PROCESS_SHARED	1
#define PTHREAD_MUTEX_ROBUST	1
#define PTHREAD_PRIO_INHERIT	1
#define PTHREAD_PRIO_PROTECT	2
#define EOWNERDEAD		96
#define ENOTRECOVERABLE		95
#define SIGKILL			9
#define PROT_RW			3
#define MAP_SHARED		1
#define MAP_ANON		0x1000
#define NLOOP			20000

int printf(const char *, ...);
void *mmap(void *, size_t, int, int, int, long);
int fork(void);
int kill(int, int);
int waitpid(int, int *, int);
void _exit(int);
unsigned alarm(unsigned);
int usleep(unsigned);
int pthread_mutexattr_init(pthread_mutexattr_t *);
int pthread_mutexattr_setpshared(pthread_mutexattr_t *, int);
int pthread_mutexattr_setrobust(pthread_mutexattr_t *, int);
int pthread_mutexattr_setprotocol(pthread_mutexattr_t *, int);
int pthread_mutexattr_setprioceiling(pthread_mutexattr_t *, int);
int pthread_mutex_init(pthread_mutex_t *, const pthread_mutexattr_t *);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
int pthread_mutex_consistent(pthread_mutex_t *);
int pthread_mutex_getprioceiling(pthread_mutex_t *, int *);
int pthread_mutex_setprioceiling(pthread_mutex_t *, int, int *);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);

struct shared {
	pthread_mutex_t	a, b, c;
	volatile int	ready, waiter_ret;
};

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %s\n", ok ? "ok" : "not ok", what);
}

static void robust_init(pthread_mutex_t *m, int pshared)
{
	pthread_mutexattr_t at;

	pthread_mutexattr_init(&at);
	if (pshared)
		pthread_mutexattr_setpshared(&at, PTHREAD_PROCESS_SHARED);
	pthread_mutexattr_setrobust(&at, PTHREAD_MUTEX_ROBUST);
	pthread_mutex_init(m, &at);
}

/* a child that locks @m and ends without unlocking it */
static int die_holding(pthread_mutex_t *m)
{
	int pid = fork(), st;

	if (pid == 0) {
		pthread_mutex_lock(m);
		_exit(0);
	}
	return waitpid(pid, &st, 0) == pid;
}

static pthread_mutex_t private_m;

static void *thread_dies(void *arg)
{
	pthread_mutex_lock(&private_m);
	return arg;			/* ends holding it */
}

static pthread_mutex_t pi_m;
static volatile int pi_count;

static void *pi_adder(void *arg)
{
	int i;

	for (i = 0; i < NLOOP; i++) {
		pthread_mutex_lock(&pi_m);
		pi_count++;
		pthread_mutex_unlock(&pi_m);
	}
	return arg;
}

int main(void)
{
	struct shared *s = mmap(0, 4096, PROT_RW, MAP_SHARED | MAP_ANON, -1, 0);
	pthread_mutexattr_t at;
	pthread_t t1, t2;
	int r, owner, waiter, st, old, ceil;

	alarm(30);
	robust_init(&s->a, 1);
	robust_init(&s->b, 1);
	robust_init(&s->c, 1);

	/* 1: the owner exits; the next locker repairs it */
	check(die_holding(&s->a), "child locked a and exited");
	r = pthread_mutex_lock(&s->a);
	check(r == EOWNERDEAD, "lock after the owner exited: EOWNERDEAD");
	check(pthread_mutex_consistent(&s->a) == 0, "pthread_mutex_consistent");
	check(pthread_mutex_unlock(&s->a) == 0, "unlock the repaired mutex");
	check(pthread_mutex_lock(&s->a) == 0, "lock it again: 0");
	pthread_mutex_unlock(&s->a);

	/* 2: not made consistent: unusable from then on */
	check(die_holding(&s->b), "child locked b and exited");
	check(pthread_mutex_lock(&s->b) == EOWNERDEAD, "b: EOWNERDEAD");
	pthread_mutex_unlock(&s->b);
	check(pthread_mutex_lock(&s->b) == ENOTRECOVERABLE,
	      "b unlocked inconsistent: ENOTRECOVERABLE");

	/* 3: the owner is killed while another process waits for it */
	s->waiter_ret = -1;
	owner = fork();
	if (owner == 0) {
		pthread_mutex_lock(&s->c);
		s->ready = 1;
		for (;;)
			usleep(100000);
	}
	while (!s->ready)
		usleep(1000);
	waiter = fork();
	if (waiter == 0) {
		r = pthread_mutex_lock(&s->c);
		if (r == EOWNERDEAD)
			pthread_mutex_consistent(&s->c);
		s->waiter_ret = r;
		pthread_mutex_unlock(&s->c);
		_exit(0);
	}
	usleep(200000);			/* let the waiter sleep in the kernel */
	kill(owner, SIGKILL);
	waitpid(owner, &st, 0);
	waitpid(waiter, &st, 0);
	check(s->waiter_ret == EOWNERDEAD,
	      "waiter woken by the owner's death: EOWNERDEAD");
	check(pthread_mutex_lock(&s->c) == 0, "c usable after repair");
	pthread_mutex_unlock(&s->c);

	/* 4: a thread ends holding a private robust mutex */
	robust_init(&private_m, 0);
	pthread_create(&t1, 0, thread_dies, 0);
	pthread_join(t1, 0);
	r = pthread_mutex_lock(&private_m);
	check(r == EOWNERDEAD, "thread ended holding it: EOWNERDEAD");

	/* 5: priority protect: the ceiling is kept */
	pthread_mutexattr_init(&at);
	pthread_mutexattr_setprotocol(&at, PTHREAD_PRIO_PROTECT);
	pthread_mutexattr_setprioceiling(&at, 10);
	check(pthread_mutex_init(&pi_m, &at) == 0, "priority protect mutex");
	check(pthread_mutex_lock(&pi_m) == 0 && pthread_mutex_unlock(&pi_m) == 0,
	      "priority protect lock and unlock");
	ceil = -1;
	pthread_mutex_getprioceiling(&pi_m, &ceil);
	check(ceil == 10, "prioceiling 10");
	old = -1;
	r = pthread_mutex_setprioceiling(&pi_m, 20, &old);
	ceil = -1;
	pthread_mutex_getprioceiling(&pi_m, &ceil);
	check(r == 0 && old == 10 && ceil == 20, "setprioceiling 20, was 10");

	/* 6: priority inheritance, contended by two threads */
	pthread_mutexattr_init(&at);
	pthread_mutexattr_setprotocol(&at, PTHREAD_PRIO_INHERIT);
	check(pthread_mutex_init(&pi_m, &at) == 0, "priority inherit mutex");
	pthread_create(&t1, 0, pi_adder, 0);
	pthread_create(&t2, 0, pi_adder, 0);
	pthread_join(t1, 0);
	pthread_join(t2, 0);
	printf("counter %d (want %d)\n", pi_count, 2 * NLOOP);
	check(pi_count == 2 * NLOOP, "priority inherit mutex excludes");

	printf("RESULT robust: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
