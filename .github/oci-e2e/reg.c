#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>

#define RW "/mnt/oci"
#define RO "/mnt/oci-ro"
#define KB 1024
#define MB (KB * KB)
#define MAX_LEN (8 * MB)

static int failed;
static char data[MAX_LEN], scratch[MAX_LEN + 1], expected[MAX_LEN];

static void check(int ok, const char *step)
{
    printf("REG_%s step=%s errno=%d\n", ok ? "PASS" : "FAIL", step, ok ? 0 : errno);
    if (!ok)
        failed = 1;
}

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

static int write_at(const char *p, int flags, const void *buf, size_t len, off_t off)
{
    int fd = open(p, O_WRONLY | O_CREAT | flags, 0644);
    if (fd < 0)
        return 0;
    int ok = pwrite(fd, buf, len, off) == (ssize_t)len;
    ok = !fsync(fd) && ok;
    return !close(fd) && ok;
}

static int same(const char *p, const void *buf, size_t len)
{
    int fd = -1;
    for (int i = 0; i < 10 && (fd = open(p, O_RDONLY)) < 0; i++)
        sleep(1);
    if (fd < 0)
        return 0;
    size_t used = 0;
    ssize_t n;
    while (used < sizeof(scratch) && (n = read(fd, scratch + used, sizeof(scratch) - used)) > 0)
        used += n;
    close(fd);
    return used == len && !memcmp(scratch, buf, len);
}

/* Writes a file of len bytes, then optionally patches it, and compares what the server has. */
static void round_trip(const char *name, size_t len, off_t off, size_t patch_len)
{
    char rw[64], ro[64], step[64];
    snprintf(rw, sizeof(rw), RW "/%s", name);
    snprintf(ro, sizeof(ro), RO "/%s", name);
    memcpy(expected, data, len);
    int ok = write_at(rw, O_TRUNC, data, len, 0);
    snprintf(step, sizeof(step), "%s_write", name);
    check(ok, step);
    if (patch_len) {
        static char patch[64 * KB];
        memset(patch, 'Z', patch_len);
        ok = write_at(rw, 0, patch, patch_len, off);
        if (off > len)
            memset(expected + len, 0, off - len);
        memcpy(expected + off, patch, patch_len);
        if (off + patch_len > len)
            len = off + patch_len;
        snprintf(step, sizeof(step), "%s_patch", name);
        check(ok, step);
    }
    snprintf(step, sizeof(step), "%s_server_read", name);
    check(same(ro, expected, len), step);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(300);
    for (size_t i = 0; i < MAX_LEN; i++)
        data[i] = (char)(i * 31 + (i >> 8) * 7 + (i >> 16));
    check(mounted(RW) && mounted(RO), "mounts");

    struct stat st;
    check(write_at(RW "/small", O_TRUNC, "abc", 3, 0), "small_write");
    int ok = 0;
    for (int i = 0; i < 10 && !(ok = !stat(RO "/small", &st)); i++)
        sleep(1);
    check(ok && time(NULL) - st.st_mtime < 600 && st.st_mtime - time(NULL) < 600, "ro_mtime");
    check(!stat(RW "/small", &st) && st.st_mtime > 0, "rw_mtime");

    check(write_at(RW "/speed", O_TRUNC, data, 3 * MB, 0), "speed_write");
    time_t t0 = time(NULL);
    ok = same(RO "/speed", data, 3 * MB);
    long secs = time(NULL) - t0;
    printf("REG_INFO read_seconds=%ld\n", secs);
    check(ok && secs < 60, "read_speed");

    round_trip("big", 3 * MB + 123, 0, 0);
    round_trip("patched", 3 * MB + 123, 2 * MB + 500, 1000);
    round_trip("chunks", MB, 100, 10);
    round_trip("grown", MB + 512 * KB, 2 * MB + 5, 1000);
    round_trip("huge", MAX_LEN, 5 * MB + 1, 1000);

    struct sysinfo before, after;
    check(write_at(RW "/again", O_TRUNC, data, MAX_LEN, 0), "again_first");
    sysinfo(&before);
    ok = 1;
    for (int i = 0; ok && i < 12; i++)
        ok = write_at(RW "/again", O_TRUNC, data, MAX_LEN, 0);
    check(ok, "again_writes");
    sleep(2);
    sysinfo(&after);
    long drop = ((long)before.freeram - (long)after.freeram) / MB;
    printf("REG_INFO free_ram_drop_mb=%ld\n", drop);
    check(drop < 48, "no_leak");

    while (time(NULL) > 0) {
        static time_t start;
        if (!start)
            start = time(NULL);
        if (time(NULL) - start > 70)
            break;
        sleep(1);
    }
    printf("REG_DONE result=%s\n", failed ? "FAIL" : "PASS");
    sleep(5);
    return 0;
}
