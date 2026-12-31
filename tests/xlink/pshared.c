/* SPDX-License-Identifier: GPL-2.0 */
/*
 * pshared - process-shared thread objects through a BSD's own thread
 * library: two forked children and the parent share a page.
 *
 * FreeBSD (libthr): mutex, condition variable, barrier, rwlock and
 * semaphore.  NetBSD (libpthread) only has process-shared semaphores
 * (it does not even export pthread_mutexattr_setpshared).  illumos
 * (libc): all five, the objects in the page itself; its semaphores and
 * contended rwlocks are kept by the kernel (lwp_sema_*, lwp_rwlock_sys).
 */
typedef unsigned long size_t;
typedef void *pthread_attr_ptr;
#if defined(OS_NETBSD)
typedef long sem_t;
#elif defined(OS_ILLUMOS)
typedef struct { unsigned long long w[16]; } pthread_mutex_t,
	pthread_cond_t, pthread_barrier_t, pthread_rwlock_t, sem_t;
typedef void *pthread_mutexattr_t, *pthread_condattr_t,
	     *pthread_barrierattr_t, *pthread_rwlockattr_t;
#else
typedef void *pthread_mutex_t, *pthread_mutexattr_t, *pthread_cond_t,
	     *pthread_condattr_t, *pthread_barrier_t, *pthread_barrierattr_t,
	     *pthread_rwlock_t, *pthread_rwlockattr_t;
typedef struct { unsigned b[4]; } sem_t;
#endif

#define PTHREAD_PROCESS_SHARED	1
#define PROT_RW			3
#define MAP_SHARED		1
#if defined(OS_ILLUMOS)
#define MAP_ANON		0x100
#else
#define MAP_ANON		0x1000
#endif
#define NLOOP			20000

int printf(const char *, ...);
void *mmap(void *, size_t, int, int, int, long);
int fork(void);
int waitpid(int, int *, int);
void _exit(int);
unsigned alarm(unsigned);
int usleep(unsigned);
int sem_init(sem_t *, int, unsigned);
int sem_wait(sem_t *);
int sem_post(sem_t *);
int sem_getvalue(sem_t *, int *);
#if !defined(OS_NETBSD)
int pthread_mutexattr_init(pthread_mutexattr_t *);
int pthread_mutexattr_setpshared(pthread_mutexattr_t *, int);
int pthread_mutex_init(pthread_mutex_t *, const pthread_mutexattr_t *);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
int pthread_condattr_init(pthread_condattr_t *);
int pthread_condattr_setpshared(pthread_condattr_t *, int);
int pthread_cond_init(pthread_cond_t *, const pthread_condattr_t *);
int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
int pthread_cond_broadcast(pthread_cond_t *);
int pthread_barrierattr_init(pthread_barrierattr_t *);
int pthread_barrierattr_setpshared(pthread_barrierattr_t *, int);
int pthread_barrier_init(pthread_barrier_t *, const pthread_barrierattr_t *,
			 unsigned);
int pthread_barrier_wait(pthread_barrier_t *);
int pthread_rwlockattr_init(pthread_rwlockattr_t *);
int pthread_rwlockattr_setpshared(pthread_rwlockattr_t *, int);
int pthread_rwlock_init(pthread_rwlock_t *, const pthread_rwlockattr_t *);
int pthread_rwlock_rdlock(pthread_rwlock_t *);
int pthread_rwlock_wrlock(pthread_rwlock_t *);
int pthread_rwlock_unlock(pthread_rwlock_t *);
#endif

struct shared {
	sem_t			go, done;
#if !defined(OS_NETBSD)
	pthread_mutex_t		m;
	pthread_cond_t		c;
	pthread_barrier_t	b;
	pthread_rwlock_t	rw;
#endif
	volatile int		counter, waiting, flag, rwsum, rdseen;
};

static int nfail, ntest;

static void check(int ok, const char *what)
{
	ntest++;
	if (!ok)
		nfail++;
	printf("%s %d - %s\n", ok ? "ok" : "not ok", ntest, what);
}

static void child(struct shared *s)
{
#if !defined(OS_NETBSD)
	int i;

	pthread_barrier_wait(&s->b);
	for (i = 0; i < NLOOP; i++) {
		pthread_mutex_lock(&s->m);
		s->counter++;
		pthread_mutex_unlock(&s->m);
	}
	pthread_mutex_lock(&s->m);
	s->waiting++;
	while (!s->flag)
		pthread_cond_wait(&s->c, &s->m);
	pthread_mutex_unlock(&s->m);
	pthread_rwlock_rdlock(&s->rw);	/* waits for the parent's write lock */
	pthread_mutex_lock(&s->m);
	s->rdseen++;
	pthread_mutex_unlock(&s->m);
	pthread_rwlock_unlock(&s->rw);
	pthread_rwlock_wrlock(&s->rw);
	s->rwsum++;
	pthread_rwlock_unlock(&s->rw);
#endif
	sem_wait(&s->go);	/* blocks until the parent posts */
	sem_post(&s->done);
	_exit(0);
}

int main(void)
{
	struct shared *s = mmap(0, 4096, PROT_RW, MAP_SHARED | MAP_ANON, -1, 0);
	int pid[2], st[2], i, v = -1;

	alarm(30);
	check(s != (void *)-1, "shared page");
#if !defined(OS_NETBSD)
	{
		pthread_mutexattr_t ma;
		pthread_condattr_t ca;
		pthread_barrierattr_t ba;
		pthread_rwlockattr_t ra;

		pthread_mutexattr_init(&ma);
		check(pthread_mutexattr_setpshared(&ma, PTHREAD_PROCESS_SHARED) == 0 &&
		      pthread_mutex_init(&s->m, &ma) == 0, "shared mutex");
		pthread_condattr_init(&ca);
		pthread_condattr_setpshared(&ca, PTHREAD_PROCESS_SHARED);
		check(pthread_cond_init(&s->c, &ca) == 0, "shared condition variable");
		pthread_barrierattr_init(&ba);
		pthread_barrierattr_setpshared(&ba, PTHREAD_PROCESS_SHARED);
		check(pthread_barrier_init(&s->b, &ba, 3) == 0, "shared barrier");
		pthread_rwlockattr_init(&ra);
		pthread_rwlockattr_setpshared(&ra, PTHREAD_PROCESS_SHARED);
		check(pthread_rwlock_init(&s->rw, &ra) == 0, "shared rwlock");
	}
#endif
	check(sem_init(&s->go, 1, 0) == 0 && sem_init(&s->done, 1, 0) == 0,
	      "shared semaphores");
#if !defined(OS_NETBSD)
	check(pthread_rwlock_wrlock(&s->rw) == 0, "rwlock write-locked");
#endif

	for (i = 0; i < 2; i++) {
		pid[i] = fork();
		if (pid[i] == 0)
			child(s);
	}
#if !defined(OS_NETBSD)
	pthread_barrier_wait(&s->b);
	check(1, "barrier passed by three processes");
	for (i = 0; i < NLOOP; i++) {
		pthread_mutex_lock(&s->m);
		s->counter++;
		pthread_mutex_unlock(&s->m);
	}
	for (;;) {			/* both children in cond_wait */
		pthread_mutex_lock(&s->m);
		v = s->waiting;
		pthread_mutex_unlock(&s->m);
		if (v == 2)
			break;
		usleep(10000);
	}
	usleep(50000);
	pthread_mutex_lock(&s->m);
	s->flag = 1;
	pthread_cond_broadcast(&s->c);
	pthread_mutex_unlock(&s->m);
	usleep(200000);			/* children wait in rwlock_rdlock */
	check(s->rdseen == 0, "readers kept out by the write lock");
	pthread_rwlock_unlock(&s->rw);
#endif
	usleep(100000);			/* children are in sem_wait now */
	sem_post(&s->go);
	sem_post(&s->go);
	sem_wait(&s->done);
	sem_wait(&s->done);
	check(1, "semaphores passed between processes");
	sem_getvalue(&s->go, &v);
	check(v == 0, "semaphore count back to 0");
	for (i = 0; i < 2; i++)
		check(waitpid(pid[i], &st[i], 0) == pid[i] && st[i] == 0,
		      "child exited cleanly");
#if !defined(OS_NETBSD)
	check(s->counter == 3 * NLOOP, "no lost updates under the shared mutex");
	check(s->rdseen == 2 && s->rwsum == 2, "shared rwlock");
	printf("counter %d (expect %d)\n", s->counter, 3 * NLOOP);
#endif
	printf("RESULT pshared: %s (%d/%d)\n", nfail ? "FAIL" : "PASS",
	       ntest - nfail, ntest);
	return nfail != 0;
}
