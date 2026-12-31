#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>

#define RW "/mnt/oci"
#define RO "/mnt/oci-ro"
#define P(...) do { printf("SCEN " __VA_ARGS__); printf("\n"); } while (0)

static int mounted(const char *mount)
{
    char marker[64];
    snprintf(marker, sizeof(marker), "%s/.local-marker", mount);
    for (int i = 0; i < 60; i++) {
        if (access(marker, F_OK) < 0 && errno == ENOENT)
            return 1;
        sleep(1);
    }
    return 0;
}

static void put(const char *p, const char *s)
{
    int fd = open(p, O_CREAT | O_RDWR, 0644);
    int n = write(fd, s, strlen(s));
    P("put %s fd=%d n=%d close=%d", p, fd, n, close(fd));
}

static void show(const char *tag, const char *p)
{
    struct stat st;
    char b[64];
    int r = stat(p, &st), e = errno;
    int fd = open(p, O_RDONLY);
    int n = fd < 0 ? -1 : read(fd, b, sizeof(b));
    P("%s %s stat=%d errno=%d size=%ld read=%d", tag, p, r, r ? e : 0, r ? -1L : (long)st.st_size, n);
    if (fd >= 0)
        close(fd);
}

static void evict(void)
{
    int n = 0;
    DIR *d = opendir(RW "/many");
    while (d && readdir(d))
        n++;
    P("readdir entries=%d (40 objects on the server)", n);
    int fd = open(RW "/many/f000", O_RDONLY);
    P("open O_RDONLY f000 fd=%d errno=%d", fd, fd < 0 ? errno : 0);
    if (fd >= 0)
        close(fd);
    struct stat st = { 0 };
    fd = open(RW "/many/f000", O_RDWR | O_CREAT, 0644);
    if (fd >= 0)
        fstat(fd, &st);
    P("open O_RDWR|O_CREAT f000 fd=%d size=%ld", fd, (long)st.st_size);
}

static void inflight(const char *op)
{
    put(RW "/old", "hello");
    sleep(9);   /* the background write-back has sent the PUT, which the server delays */
    int r = -1;
    if (!strcmp(op, "rename"))
        r = rename(RW "/old", RW "/new");
    else if (!strcmp(op, "unlink"))
        r = unlink(RW "/old");
    else
        r = close(open(RW "/old", O_WRONLY | O_TRUNC));
    P("%s ret=%d", op, r);
    sleep(20);
    show("rw", RW "/old");
    show("rw", RW "/new");
    show("ro", RO "/old");
    show("ro", RO "/new");
}

static void shortread(void)
{
    static char b[1 << 20];
    memset(b, 0xa5, sizeof(b));
    int fd = open(RW "/pad", O_CREAT | O_RDWR, 0644);
    for (int i = 0; i < 8; i++)
        write(fd, b, sizeof(b));
    fsync(fd);
    close(fd);
    P("unlink pad %d", unlink(RW "/pad"));
    sleep(2);
    fd = open(RO "/short", O_RDONLY);
    memset(b, 0, sizeof(b));
    int n = read(fd, b, 65536), junk = 0;
    for (int i = 100; i < n; i++)
        junk += b[i] != 0;
    P("short read=%d errno=%d nonzero bytes past the 100 received=%d", n, n < 0 ? errno : 0, junk);
}

static void oom(long fixed)
{
    static char b[1 << 20];
    memset(b, 'z', sizeof(b));
    struct sysinfo si;
    sysinfo(&si);
    long mb = (si.freeram >> 20) * 40 / 100;
    if (fixed)
        mb = fixed;
    else if (mb > 110)
        mb = 110;
    P("free=%ld MB, writing %ld MB", (long)(si.freeram >> 20), mb);
    int fd = open(RW "/huge", O_CREAT | O_RDWR, 0644);
    for (long i = 0; i < mb; i++)
        if (write(fd, b, sizeof(b)) != sizeof(b)) {
            P("write failed at %ld errno=%d", i, errno);
            break;
        }
    int r = fsync(fd);
    P("fsync=%d errno=%d", r, r ? errno : 0);
    if (fixed == 70) {
        r = pwrite(fd, "P", 1, 1 << 20);
        P("patched %d byte", r);
        r = fsync(fd);
        P("fsync=%d errno=%d", r, r ? errno : 0);
    }
}

static void *sync_thread(void *a)
{
    int r = fsync((int)(long)a);
    P("fsync=%d errno=%d", r, r ? errno : 0);
    return 0;
}

static void stack(int count)
{
    int fd = open(RW "/sparse", O_CREAT | O_RDWR, 0644);
    int n = 0;
    for (int i = 0; i < count; i++)
        n += pwrite(fd, "x", 1, i * 8192L);
    P("dirty ranges=%d", n);
    pthread_t t;
    pthread_create(&t, 0, sync_thread, (void *)(long)fd);
    sleep(3);
    P("unlink=%d", unlink(RW "/sparse"));
    pthread_join(t, 0);
}

static void *hole_thread(void *a)
{
    P("open blackhole");
    int fd = open(RW "/blackhole", O_RDONLY);
    P("open blackhole returned fd=%d", fd);
    return 0;
}

static volatile int done;
static void *other_thread(void *a)
{
    show("rw", RW "/fine");
    done = 1;
    return 0;
}

static void stall(void)
{
    pthread_t t;
    show("rw", RW "/fine");
    pthread_create(&t, 0, hole_thread, 0);
    sleep(3);
    pthread_create(&t, 0, other_thread, 0);
    for (int i = 0; i < 120 && !done; i++)
        sleep(1);
    P("other file %s", done ? "accessible" : "blocked for 120 s");
}

static void authstall(void)
{
    char p[64];
    for (int i = 0; i < 9; i++) {
        snprintf(p, sizeof(p), RW "/t%d", i);
        int fd = open(p, O_CREAT | O_RDWR, 0644);
        P("t=%d create fd=%d errno=%d", i * 30, fd, fd < 0 ? errno : 0);
        if (fd >= 0)
            close(fd);
        sleep(30);
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    char *s = argv[1];
    P("start %s", s);
    P("mounted rw=%d ro=%d", mounted(RW), mounted(RO));
    if (!strcmp(s, "evict"))
        evict();
    else if (!strcmp(s, "rename") || !strcmp(s, "unlink") || !strcmp(s, "trunc"))
        inflight(s);
    else if (!strcmp(s, "short"))
        shortread();
    else if (!strcmp(s, "oom"))
        oom(0);
    else if (!strncmp(s, "big", 3))
        oom(atol(s + 3));
    else if (!strcmp(s, "patch70"))
        oom(70);
    else if (!strcmp(s, "stack"))
        stack(3000);
    else if (!strcmp(s, "stackfew"))
        stack(20);
    else if (!strcmp(s, "stall"))
        stall();
    else if (!strcmp(s, "authstall"))
        authstall();
    else
        show("rw", RW "/fine");
    P("DONE");
    sleep(8);
    return 0;
}
