/* SPDX-License-Identifier: GPL-2.0 */
/*
 * pthreads - a POSIX threads test linked against a BSD's own libc and
 * thread library (no BSD headers needed: the types used are opaque).
 * Built by the Makefile for FreeBSD (libthr), NetBSD (libpthread) and
 * illumos (threads are in libc).
 */
typedef unsigned long size_t;
#if defined(OS_ILLUMOS)
typedef unsigned int pthread_t;		/* illumos: an LWP-ish id */
#else
typedef void *pthread_t;
#endif
#if defined(OS_NETBSD) || defined(OS_ILLUMOS)
/* NetBSD's and illumos' pthread types are structures (with pointers: sparc traps on misalignment) */
typedef struct { char b[64]; } __attribute__((aligned(8))) pthread_mutex_t;
typedef struct { char b[64]; } __attribute__((aligned(8))) pthread_cond_t;
typedef struct { char b[64]; } __attribute__((aligned(8))) sem_t;
#define MUTEX_INIT(m)	pthread_mutex_init(&(m), 0)
#define COND_INIT(c)	pthread_cond_init(&(c), 0)
#else
typedef void *pthread_mutex_t;
typedef void *pthread_cond_t;
typedef struct { unsigned c, f, s[2]; } __attribute__((aligned(8))) sem_t;
#define MUTEX_INIT(m)	pthread_mutex_init(&(m), 0)
#define COND_INIT(c)	pthread_cond_init(&(c), 0)
#endif

int printf(const char *, ...);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_mutex_init(pthread_mutex_t *, const void *);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
int pthread_cond_init(pthread_cond_t *, const void *);
int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
int pthread_cond_broadcast(pthread_cond_t *);
int sem_init(sem_t *, int, unsigned);
int sem_wait(sem_t *);
int sem_post(sem_t *);
pthread_t pthread_self(void);

#define NTHREAD	4
#define NLOOP	100000

static pthread_mutex_t lock;
static pthread_cond_t cv;
static sem_t sem;
static int counter, ready, go;
static pthread_t self[NTHREAD];

static void *worker(void *arg)
{
	int i;

	/* the thread's own id, through its thread pointer (%fs, %gs) */
	self[(long)arg - 1] = pthread_self();

	pthread_mutex_lock(&lock);
	ready++;
	while (!go)
		pthread_cond_wait(&cv, &lock);
	pthread_mutex_unlock(&lock);
	for (i = 0; i < NLOOP; i++) {
		pthread_mutex_lock(&lock);
		counter++;
		pthread_mutex_unlock(&lock);
	}
	sem_post(&sem);
	return arg;
}

int main(void)
{
	pthread_t t[NTHREAD];
	void *ret;
	int i, ok = 1, n;

	MUTEX_INIT(lock);
	COND_INIT(cv);
	sem_init(&sem, 0, 0);
	for (i = 0; i < NTHREAD; i++)
		if (pthread_create(&t[i], 0, worker, (void *)(long)(i + 1)))
			ok = 0;
	printf("created %d threads: %s\n", NTHREAD, ok ? "ok" : "FAILED");
	for (;;) {
		pthread_mutex_lock(&lock);
		n = ready;
		if (n == NTHREAD) {
			go = 1;
			pthread_cond_broadcast(&cv);
		}
		pthread_mutex_unlock(&lock);
		if (n == NTHREAD)
			break;
	}
	for (i = 0; i < NTHREAD; i++)
		sem_wait(&sem);
	for (i = 0; i < NTHREAD; i++) {
		if (pthread_join(t[i], &ret) || ret != (void *)(long)(i + 1))
			ok = 0;
		if (self[i] != t[i]) {
			printf("thread %d: pthread_self() is not its id\n", i + 1);
			ok = 0;
		}
	}
	printf("counter %d (expect %d), joins %s\n", counter, NTHREAD * NLOOP,
	       ok ? "ok" : "FAILED");
	printf("RESULT pthreads: %s\n",
	       ok && counter == NTHREAD * NLOOP ? "PASS" : "FAIL");
	return 0;
}
