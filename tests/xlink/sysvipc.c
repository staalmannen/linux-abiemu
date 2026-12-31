/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sysvipc - System V shared memory, semaphores and message queues
 * through a BSD's own libc: create, use across a fork, IPC_STAT and
 * IPC_SET, remove.  No BSD headers: the structures are spelled out
 * below, so the compiler lays them out as the system's own does (the
 * i386 builds, OS_I386, with 4-byte aligned 64-bit members).
 */
#if defined(OS_I386) && defined(OS_FREEBSD)
typedef long bsd_time_t;		/* FreeBSD i386: 32 bits */
#else
typedef long long bsd_time_t;
#endif

#if defined(OS_FREEBSD)
typedef unsigned short mode_t;
typedef unsigned int shmatt_t;
#elif defined(OS_NETBSD)
typedef unsigned int mode_t;
typedef unsigned int shmatt_t;
#else
typedef unsigned int mode_t;
typedef short shmatt_t;
#endif

#if defined(OS_NETBSD)
struct ipc_perm {
	unsigned int	uid, gid, cuid, cgid;
	mode_t		mode;
	unsigned short	seq;
	long		key;
};
#else
struct ipc_perm {
	unsigned int	cuid, cgid, uid, gid;
	mode_t		mode;
	unsigned short	seq;
	long		key;
};
#endif

#if defined(OS_FREEBSD)
struct shmid_ds {
	struct ipc_perm	shm_perm;
	unsigned long	shm_segsz;
	int		shm_lpid, shm_cpid;
	shmatt_t	shm_nattch;
	bsd_time_t	shm_atime, shm_dtime, shm_ctime;
};
struct semid_ds {
	struct ipc_perm	sem_perm;
	void		*base;
	unsigned short	sem_nsems;
	bsd_time_t	sem_otime, sem_ctime;
};
struct msqid_ds {
	struct ipc_perm	msg_perm;
	void		*first, *last;
	unsigned long	msg_cbytes, msg_qnum, msg_qbytes;
	int		msg_lspid, msg_lrpid;
	bsd_time_t	msg_stime, msg_rtime, msg_ctime;
};
#elif defined(OS_NETBSD)
struct shmid_ds {
	struct ipc_perm	shm_perm;
	unsigned long	shm_segsz;
	int		shm_lpid, shm_cpid;
	shmatt_t	shm_nattch;
	bsd_time_t	shm_atime, shm_dtime, shm_ctime;
	void		*internal;
};
struct semid_ds {
	struct ipc_perm	sem_perm;
	unsigned short	sem_nsems;
	bsd_time_t	sem_otime, sem_ctime;
	void		*base;
};
struct msqid_ds {
	struct ipc_perm	msg_perm;
	unsigned long	msg_qnum, msg_qbytes;
	int		msg_lspid, msg_lrpid;
	bsd_time_t	msg_stime, msg_rtime, msg_ctime;
	void		*first, *last;
	unsigned long	msg_cbytes;
};
#define shmctl	__shmctl50
#define semctl	__semctl50
#define msgctl	__msgctl50
#define time	__time50
#else
struct shmid_ds {
	struct ipc_perm	shm_perm;
	int		shm_segsz;
	int		shm_lpid, shm_cpid;
	shmatt_t	shm_nattch;
	bsd_time_t	shm_atime;
	long		ansec;
	bsd_time_t	shm_dtime;
	long		dnsec;
	bsd_time_t	shm_ctime;
	long		cnsec;
	void		*internal;
};
struct semid_ds {
	struct ipc_perm	sem_perm;
	void		*base;
	unsigned short	sem_nsems;
	bsd_time_t	sem_otime;
	long		pad1;
	bsd_time_t	sem_ctime;
	long		pad2, pad3[4];
};
struct msqid_ds {
	struct ipc_perm	msg_perm;
	void		*first, *last;
	unsigned long	msg_cbytes, msg_qnum, msg_qbytes;
	int		msg_lspid, msg_lrpid;
	bsd_time_t	msg_stime;
	long		pad1;
	bsd_time_t	msg_rtime;
	long		pad2;
	bsd_time_t	msg_ctime;
	long		pad3, pad4[4];
};
#endif

#if defined(OS_FREEBSD)
#define ERRNO		(*__error())
int *__error(void);
#else
#define ERRNO		(*__errno())
int *__errno(void);
#endif

struct sembuf { unsigned short num; short op, flg; };
union semun { int val; struct semid_ds *buf; unsigned short *array; };
struct msg { long type; char text[16]; };

int shmget(long key, unsigned long size, int flags);
void *shmat(int id, const void *addr, int flags);
int shmdt(const void *addr);
int shmctl(int id, int cmd, struct shmid_ds *buf);
int semget(long key, int n, int flags);
int semop(int id, struct sembuf *ops, unsigned long n);
int semctl(int id, int num, int cmd, ...);
int msgget(long key, int flags);
int msgsnd(int id, const void *msg, unsigned long size, int flags);
long msgrcv(int id, void *msg, unsigned long size, long type, int flags);	/* (OpenBSD: int) */
int msgctl(int id, int cmd, struct msqid_ds *buf);
int fork(void);
int getpid(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
long time(bsd_time_t *t);
int printf(const char *fmt, ...);
int strcmp(const char *a, const char *b);
char *strcpy(char *d, const char *s);

#define IPC_PRIVATE	0L
#define IPC_CREAT	001000
#define IPC_NOWAIT	004000
#define IPC_RMID	0
#define IPC_SET		1
#define IPC_STAT	2
#define GETVAL		5
#define GETALL		6
#define SETVAL		8
#define EAGAIN		35

static int fails;

static void check(int ok, const char *what)
{
	printf("%s: %s\n", what, ok ? "ok" : "FAIL");
	if (!ok)
		fails++;
}

/* a time of now, or within a minute of it */
static int recent(bsd_time_t t)
{
	bsd_time_t now = 0;

	time(&now);		/* (a 32-bit powerpc time_t comes back in r3:r4) */

	return t <= now && t > now - 60;
}

static void test_shm(void)
{
	struct shmid_ds ds;
	char *p;
	int id, pid, st;

	id = shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0600);
	check(id >= 0, "shmget");
	p = shmat(id, 0, 0);
	check(p != (char *)-1, "shmat");
	if (id < 0 || p == (char *)-1)
		return;
	strcpy(p, "parent");
	pid = fork();
	if (pid == 0) {
		char *q = shmat(id, 0, 0);

		if (q == (char *)-1 || strcmp(q, "parent"))
			_exit(1);
		strcpy(q, "child");
		_exit(0);
	}
	st = -1;
	waitpid(pid, &st, 0);
	check(st == 0 && !strcmp(p, "child"), "shm shared with a child");
	check(shmctl(id, IPC_STAT, &ds) == 0, "shmctl IPC_STAT");
	printf("shm: segsz %ld nattch %d cpid ok %d mode %o\n",
	       (long)ds.shm_segsz, (int)ds.shm_nattch,
	       ds.shm_cpid == getpid(), (unsigned)ds.shm_perm.mode);
	check(ds.shm_segsz == 8192 && ds.shm_nattch == 1 &&
	      ds.shm_cpid == getpid() && (ds.shm_perm.mode & 0777) == 0600 &&
	      recent(ds.shm_atime) && recent(ds.shm_ctime), "shm id structure");
	ds.shm_perm.mode = 0640;
	check(shmctl(id, IPC_SET, &ds) == 0, "shmctl IPC_SET");
	check(shmctl(id, IPC_STAT, &ds) == 0 &&
	      (ds.shm_perm.mode & 0777) == 0640, "shm mode changed");
	check(shmdt(p) == 0, "shmdt");
	check(shmctl(id, IPC_RMID, 0) == 0, "shmctl IPC_RMID");
	check(shmctl(id, IPC_STAT, &ds) == -1, "shm gone");
}

static void test_sem(void)
{
	struct semid_ds ds;
	struct sembuf op;
	unsigned short all[2] = { 9, 9 };
	union semun arg;
	int id;

	id = semget(IPC_PRIVATE, 2, IPC_CREAT | 0600);
	check(id >= 0, "semget");
	if (id < 0)
		return;
	arg.val = 5;
	check(semctl(id, 1, SETVAL, arg) == 0, "semctl SETVAL");
	check(semctl(id, 1, GETVAL) == 5, "semctl GETVAL");
	op.num = 1; op.op = -2; op.flg = 0;
	check(semop(id, &op, 1) == 0 && semctl(id, 1, GETVAL) == 3, "semop");
	op.num = 0; op.op = -1; op.flg = IPC_NOWAIT;
	check(semop(id, &op, 1) == -1 && ERRNO == EAGAIN, "semop would block");
	arg.array = all;
	check(semctl(id, 0, GETALL, arg) == 0 && all[0] == 0 && all[1] == 3,
	      "semctl GETALL");
	arg.buf = &ds;
	check(semctl(id, 0, IPC_STAT, arg) == 0, "semctl IPC_STAT");
	printf("sem: nsems %d mode %o\n", ds.sem_nsems,
	       (unsigned)ds.sem_perm.mode);
	check(ds.sem_nsems == 2 && (ds.sem_perm.mode & 0777) == 0600 &&
	      recent(ds.sem_otime), "sem id structure");
	check(semctl(id, 0, IPC_RMID) == 0, "semctl IPC_RMID");
}

static void test_msg(void)
{
	struct msqid_ds ds;
	struct msg m = { 7, "abc" };
	int id;

	id = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
	check(id >= 0, "msgget");
	if (id < 0)
		return;
	check(msgsnd(id, &m, 4, 0) == 0, "msgsnd");
	check(msgctl(id, IPC_STAT, &ds) == 0, "msgctl IPC_STAT");
	printf("msg: qnum %ld cbytes %ld lspid ok %d\n", (long)ds.msg_qnum,
	       (long)ds.msg_cbytes, ds.msg_lspid == getpid());
	check(ds.msg_qnum == 1 && ds.msg_cbytes == 4 &&
	      ds.msg_lspid == getpid() && recent(ds.msg_stime),
	      "msg id structure");
	m.type = 0; m.text[0] = 0;
	check((int)msgrcv(id, &m, sizeof(m.text), 0, 0) == 4 && m.type == 7 &&
	      !strcmp(m.text, "abc"), "msgrcv");
	check((int)msgrcv(id, &m, sizeof(m.text), 0, IPC_NOWAIT) == -1,
	      "msgrcv empty queue");
	check(msgctl(id, IPC_STAT, &ds) == 0 && ds.msg_qnum == 0,
	      "msg queue empty");
	check(msgctl(id, IPC_RMID, 0) == 0, "msgctl IPC_RMID");
}

int main(void)
{
	test_shm();
	test_sem();
	test_msg();
	printf("RESULT sysvipc: %s\n", fails ? "FAIL" : "PASS");
	return fails != 0;
}
