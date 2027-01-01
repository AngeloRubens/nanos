#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>

/* The second mount is read-only, except in the scenarios that need two writers. */
#define RW "/mnt/oci"
#define RO "/mnt/oci-ro"

static int failed;
static char buf[1 << 20];

static void check(int ok, const char *step)
{
    printf("REG_%s step=%s errno=%d\n", ok ? "PASS" : "FAIL", step, ok ? 0 : errno);
    if (!ok)
        failed = 1;
}

static void mounted(const char *mount)
{
    char marker[64];
    snprintf(marker, sizeof(marker), "%s/.local-marker", mount);
    for (int i = 0; i < 120; i++) {
        if (access(marker, F_OK) < 0 && errno == ENOENT)
            return;
        sleep(1);
    }
    check(0, "mounts");
}

static int put(const char *p, const char *s)
{
    int fd = open(p, O_CREAT | O_WRONLY, 0644);
    if (fd < 0)
        return 0;
    int ok = write(fd, s, strlen(s)) == strlen(s);
    return !close(fd) && ok;
}

/* True if the file has exactly the given content. */
static int has(const char *p, const char *s)
{
    char b[256];
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return 0;
    int n = read(fd, b, sizeof(b));
    close(fd);
    return n == strlen(s) && !memcmp(b, s, n);
}

static int absent(const char *p)
{
    struct stat st;
    return stat(p, &st) < 0 && errno == ENOENT;
}

static int entries(const char *p)
{
    int n = 0;
    struct dirent *e;
    DIR *d = opendir(p);
    if (!d)
        return -1;
    while ((e = readdir(d)))
        if (e->d_name[0] != '.')
            n++;
    closedir(d);
    return n;
}

static void evict(void)
{
    char x[101];
    memset(x, 'x', 100);
    x[100] = 0;
    check(put(RW "/dirty", "not yet written"), "dirty_write");
    entries(RW "/many");
    check(has(RW "/many/f000", x), "evicted_read");
    entries(RW "/many");
    struct stat st = { 0 };
    int fd = open(RW "/many/f001", O_RDWR | O_CREAT, 0644);
    check(fd >= 0 && !fstat(fd, &st) && st.st_size == 100, "evicted_create");
    close(fd);
    check(has(RO "/many/f001", x), "evicted_server");
    sleep(12);
    check(has(RO "/dirty", "not yet written"), "dirty_server");
}

static void dirs(void)
{
    char p[64];
    int ok = 1;
    entries(RW);
    for (int i = 0; ok && i < 30; i++) {
        snprintf(p, sizeof(p), RW "/d%02d/x", i);
        ok = has(p, "y");
    }
    check(ok, "dirs_all");
}

/* True if reading the directory fails because its entries do not fit in the cache. */
static int too_big(const char *p)
{
    DIR *d = opendir(p);
    if (!d)
        return 0;
    errno = 0;
    int ok = !readdir(d) && errno == ENOMEM;
    closedir(d);
    return ok;
}

static void toobig(void)
{
    check(entries(RW "/small") == 5, "small_listed");
    check(entries(RW "/other") == 12, "other_listed");
    check(entries(RW "/small") == 5, "small_relisted");
    check(too_big(RW "/many"), "toobig_error");
    check(has(RW "/many/f000", "x"), "toobig_lookup");
    char b[64];
    int fd = open(RW "/small", O_RDONLY | O_DIRECTORY);
    check(syscall(SYS_getdents64, fd, b, sizeof(b)) > 0, "first_entries");
    entries(RW "/other");
    check(syscall(SYS_getdents64, fd, b, sizeof(b)) < 0 && errno == ENOMEM, "partial_error");
    close(fd);
}

/* Listing a large directory evicts everything that can be evicted. */
static void inuse(void)
{
    struct stat st;
    check(!entries(RW "/cwd") && !entries(RW "/held"), "empty_dirs");
    int fd = open(RW "/held", O_RDONLY | O_DIRECTORY);
    check(fd >= 0 && !chdir(RW "/cwd"), "use_dirs");
    entries(RW "/many");
    check(!stat(".", &st), "cwd_kept");
    check(!fstat(fd, &st) && close(openat(fd, "new", O_CREAT | O_WRONLY, 0644)) == 0,
          "dirfd_kept");
}

/* The token expires every 70 seconds, and one refresh fails. */
static void rekey(void)
{
    sleep(200);
    check(put(RW "/late", "ok") && has(RW "/late", "ok"), "write_after_refreshes");
}

/* A second writer creates an object that the cached listing of the first one does not have. */
static void excl(void)
{
    entries(RW);
    check(put(RO "/excl", "precious"), "excl_first");
    sleep(2);
    int fd = open(RW "/excl", O_WRONLY | O_CREAT, 0644);
    if (fd >= 0)
        close(fd);
    sleep(6);
    check(has(RO "/excl", "precious") && has(RW "/excl", "precious"), "excl_kept");
}

static void samename(void)
{
    struct stat st;
    check(put(RW "/swap", "file"), "swap_write");
    sleep(8);
    check(!stat(RO "/swap", &st) && S_ISREG(st.st_mode), "swap_file");
    check(!unlink(RW "/swap") && !mkdir(RW "/swap", 0755) && put(RW "/swap/in", "dir"),
          "swap_replace");
    sleep(12);
    entries(RO);
    check(!stat(RO "/swap", &st) && S_ISDIR(st.st_mode) && has(RO "/swap/in", "dir"), "swap_dir");
}

static void inflight(const char *op)
{
    check(put(RW "/old", "hello"), "old_write");
    sleep(9);   /* the background write-back has sent the PUT, which the server delays */
    if (!strcmp(op, "rename")) {
        check(!rename(RW "/old", RW "/new"), "rename");
        sleep(20);
        check(absent(RO "/old") && has(RO "/new", "hello"), "renamed");
    } else if (!strcmp(op, "unlink")) {
        check(!unlink(RW "/old"), "unlink");
        sleep(20);
        check(absent(RO "/old"), "unlinked");
    } else {
        check(!truncate(RW "/old", 0), "truncate");
        sleep(20);
        check(has(RO "/old", ""), "truncated");
    }
}

static void truncpath(void)
{
    struct stat st = { 0 };
    check(put(RW "/cut", "content"), "cut_write");
    sleep(10);
    char events[1024];
    int in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, RW "/cut", IN_MODIFY);
    check(!truncate(RW "/cut", 0), "truncate");
    check(read(in, events, sizeof(events)) > 0, "truncate_event");
    check(!stat(RW "/cut", &st) && st.st_size == 0 && has(RO "/cut", ""), "truncated");
}

static void shortread(void)
{
    int fd = open(RW "/short", O_RDONLY);
    memset(buf, 0, sizeof(buf));
    int n = read(fd, buf, 65536);
    check(n < 0 && errno == EIO, "short_error");
}

static void *sync_thread(void *a)
{
    check(!fsync((int)(long)a), "held_fsync");
    return 0;
}

static int sparse(const char *p, int ranges, pthread_t *t)
{
    int fd = open(p, O_CREAT | O_RDWR, 0644);
    int ok = 1;
    for (int i = 0; i < ranges; i++)
        ok &= pwrite(fd, "x", 1, i * 8192L) == 1;
    check(ok, "dirty_ranges");
    pthread_create(t, 0, sync_thread, (void *)(long)fd);
    sleep(3);
    return fd;
}

/* The server delays each write of these files. */
static void stack(void)
{
    pthread_t t;
    struct stat st = { 0 };
    int fd = sparse(RW "/sparse", 120, &t);
    time_t start = time(0);
    check(!unlink(RW "/sparse"), "unlink");
    check(time(0) - start < 30, "unlink_prompt");
    pthread_join(t, 0);
    check(pwrite(fd, "y", 1, 0) == 1 && !fsync(fd), "deleted_fsync");
    close(fd);
    fd = sparse(RW "/keep", 20, &t);
    check(unlink(RW "/keep") < 0, "unlink_refused");
    pthread_join(t, 0);
    sleep(8);
    check(!stat(RO "/keep", &st) && st.st_size == 19 * 8192 + 1, "kept");
}

static void flaky(void)
{
    int fd = open(RW "/flaky", O_CREAT | O_WRONLY, 0644);
    check(write(fd, "retried", 7) == 7 && !fsync(fd), "flaky_write");
    close(fd);
    sleep(8);
    check(has(RO "/flaky", "retried"), "flaky_server");
}

static void meta(void)
{
    check(put(RW "/m", "ok") && has(RW "/m", "ok"), "mounted_after_refetch");
}

/* The listing takes about 3 MB of JSON per 1000 entries. */
static void biglist(void)
{
    check(entries(RW "/big") >= 0, "big_listing");
}

static void stale(void)
{
    check(has(RW "/kept/f", "y"), "stale_before");
    check(put(RW "/faillist", "now"), "stale_trigger");
    sleep(8);
    check(has(RW "/kept/f", "y"), "stale_after");
}

static void *hole_thread(void *a)
{
    int fd = open(RW "/blackhole", O_RDONLY);
    check(fd < 0, "blackhole_open_fails");
    return 0;
}

static volatile int done;
static void *other_thread(void *a)
{
    check(has(RW "/fine", "fine"), "other_file");
    done = 1;
    return 0;
}

static void stall(void)
{
    pthread_t t1, t2;
    check(has(RW "/fine", "fine"), "fine_before");
    pthread_create(&t1, 0, hole_thread, 0);
    sleep(3);
    pthread_create(&t2, 0, other_thread, 0);
    for (int i = 0; i < 420 && !done; i++)
        sleep(1);
    check(done, "not_blocked");
}

/* The token expires after 70 seconds, and one refresh request is never answered. */
static void authstall(void)
{
    sleep(200);
    check(put(RW "/late", "ok") && has(RW "/late", "ok"), "write_after_stalled_refresh");
}

static void bigwrite(long mb, int patch)
{
    memset(buf, 'z', sizeof(buf));
    int fd = open(RW "/huge", O_CREAT | O_RDWR, 0644);
    int ok = 1;
    for (long i = 0; ok && i < mb; i++)
        ok = write(fd, buf, sizeof(buf)) == sizeof(buf);
    check(ok, "huge_write");
    check(!fsync(fd), "huge_fsync");
    if (patch) {
        check(pwrite(fd, "P", 1, 1 << 20) == 1 && !fsync(fd), "huge_patch");
        check(!close(fd) && (fd = open(RO "/huge", O_RDONLY)) >= 0 &&
              pread(fd, buf, 2, 1 << 20) == 2 && buf[0] == 'P' && buf[1] == 'z', "huge_server");
    }
}

static void lower(void)
{
    check(has(RW "/fine", "fine"), "lowercase_headers");
}

static void logs(void)
{
    printf("EARLYMARKER\n");
    sleep(60);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    char *s = argv[1];
    alarm(600);
    mounted(RW);
    mounted(RO);
    if (!strcmp(s, "evict"))
        evict();
    else if (!strcmp(s, "toobig"))
        toobig();
    else if (!strcmp(s, "inuse"))
        inuse();
    else if (!strcmp(s, "rekey"))
        rekey();
    else if (!strcmp(s, "dirs"))
        dirs();
    else if (!strcmp(s, "excl"))
        excl();
    else if (!strcmp(s, "samename"))
        samename();
    else if (!strcmp(s, "rename") || !strcmp(s, "unlink") || !strcmp(s, "trunc"))
        inflight(s);
    else if (!strcmp(s, "truncpath"))
        truncpath();
    else if (!strcmp(s, "short"))
        shortread();
    else if (!strcmp(s, "stack"))
        stack();
    else if (!strcmp(s, "flaky"))
        flaky();
    else if (!strcmp(s, "meta"))
        meta();
    else if (!strcmp(s, "biglist"))
        biglist();
    else if (!strcmp(s, "stale"))
        stale();
    else if (!strcmp(s, "stall"))
        stall();
    else if (!strcmp(s, "authstall"))
        authstall();
    else if (!strcmp(s, "oom"))
        bigwrite(95, 0);
    else if (!strcmp(s, "patch70"))
        bigwrite(70, 1);
    else if (!strcmp(s, "lower"))
        lower();
    else if (!strcmp(s, "logs"))
        logs();
    else
        check(0, "unknown_scenario");
    printf("REG_DONE result=%s\n", failed ? "FAIL" : "PASS");
    sleep(15);
    return 0;
}
