/* check branch only: races between the copy-on-write fault and other page cache paths */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define PAGES   64
#define PSZ     4096
#define LEN     (PAGES * PSZ)
#define SECONDS 60

#define check(c) do { if (!(c)) { printf("check failed at line %d: %s\n", __LINE__, #c); \
                                  exit(EXIT_FAILURE); } } while (0)

static int fd;
static volatile int stop;
static volatile unsigned long count_a, count_b;
static unsigned char *shared, *private;

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* dirties the shared mapping and has it scanned, without the vmap lock held */
static void *scanner(void *arg)
{
    unsigned char v = 0;
    while (!stop) {
        v++;
        for (int i = 0; i < PAGES; i++)
            shared[i * PSZ + 100] = v;
        check(fsync(fd) == 0);
        count_a++;
    }
    return 0;
}

static void *puncher(void *arg)
{
    static unsigned char buf[LEN];
    memset(buf, 0x5a, sizeof(buf));
    while (!stop) {
        check(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, LEN) == 0);
        check(pwrite(fd, buf, LEN, 0) == LEN);
        count_a++;
    }
    return 0;
}

static int read_only;    /* control: the same faults and unmaps without copy-on-write */

static void *cow(void *arg)
{
    while (!stop) {
        for (int i = 0; i < PAGES; i++) {
            if (read_only)
                (void)*(volatile unsigned char *)&private[i * PSZ];
            else
                private[i * PSZ] = 1;
            count_b++;
        }
        check(madvise(private, LEN, MADV_DONTNEED) == 0);
    }
    return 0;
}

static pthread_barrier_t before, after;

/* both threads spin until the other one has arrived */
static void meet(void)
{
    unsigned long n = __atomic_add_fetch(&count_a, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&count_a, __ATOMIC_SEQ_CST) < ((n + 1) & ~1ul))
        ;
}

static void *second_writer(void *arg)
{
    while (1) {
        pthread_barrier_wait(&before);
        if (stop)
            return 0;
        for (int i = 0; i < PAGES; i++) {
            /* meet on each page */
            meet();
            private[i * PSZ + 1] = 0x22;
        }
        pthread_barrier_wait(&after);
    }
}

static void two_faults(void)
{
    pthread_t t;
    pthread_barrier_init(&before, 0, 2);
    pthread_barrier_init(&after, 0, 2);
    check(pthread_create(&t, 0, second_writer, 0) == 0);
    double start = now(), last = start;
    unsigned long rounds = 0, lost = 0;
    while (now() - start < SECONDS) {
        pthread_barrier_wait(&before);
        for (int i = 0; i < PAGES; i++) {
            meet();
            private[i * PSZ] = 0x11;
        }
        pthread_barrier_wait(&after);
        for (int i = 0; i < PAGES; i++) {
            if ((private[i * PSZ] != 0x11) || (private[i * PSZ + 1] != 0x22))
                lost++;
            check(private[i * PSZ + 2] == 0x33);
        }
        check(madvise(private, LEN, MADV_DONTNEED) == 0);
        rounds++;
        if (now() - last > 2) {
            last = now();
            printf("rounds %lu lost %lu\n", rounds, lost);
        }
    }
    stop = 1;
    pthread_barrier_wait(&before);
    pthread_join(t, 0);
    printf("rounds %lu lost %lu\n", rounds, lost);
    check(lost == 0);
}

int main(int argc, char **argv)
{
    static unsigned char buf[LEN];
    setvbuf(stdout, 0, _IONBF, 0);
    check(argc > 1);
    char *mode = argv[1];
    memset(buf, 0x33, sizeof(buf));
    fd = open("stressfile", O_RDWR | O_CREAT, 0644);
    check(fd >= 0);
    check(pwrite(fd, buf, LEN, 0) == LEN);
    check(fsync(fd) == 0);
    private = mmap(0, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    check(private != MAP_FAILED);
    printf("mode %s\n", mode);

    if (!strncmp(mode, "read", 4)) {
        int src = fd;
        if (strcmp(mode, "readsame")) {
            src = open("otherfile", O_RDWR | O_CREAT, 0644);
            check(src >= 0);
            check(pwrite(src, buf, LEN, 0) == LEN);
        }
        /* the buffer is a page of a private file mapping that has not been written yet */
        volatile unsigned char c = private[PSZ];
        (void)c;
        if (!strcmp(mode, "readcowed"))
            private[PSZ] = 1;   /* control: the copy is done before the read */
        check(pread(src, private + PSZ, PSZ, 0) == PSZ);
        printf("all tests passed\n");
        return 0;
    }
    if (!strcmp(mode, "twofaults")) {
        two_faults();
        printf("all tests passed\n");
        return 0;
    }

    pthread_t a, b;
    if (!strcmp(mode, "scan")) {
        shared = mmap(0, LEN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        check(shared != MAP_FAILED);
        check(pthread_create(&a, 0, scanner, 0) == 0);
    } else {
        check(!strncmp(mode, "punch", 5));
        check(pthread_create(&a, 0, puncher, 0) == 0);
    }
    /* punchonly: control without any copy-on-write fault */
    int with_cow = strcmp(mode, "punchonly") != 0;
    read_only = !strcmp(mode, "punchread");
    if (with_cow)
        check(pthread_create(&b, 0, cow, 0) == 0);
    double start = now();
    while (now() - start < SECONDS) {
        sleep(2);
        printf("other %lu cow writes %lu\n", count_a, count_b);
    }
    stop = 1;
    pthread_join(a, 0);
    if (with_cow)
        pthread_join(b, 0);
    printf("all tests passed\n");
    return 0;
}
