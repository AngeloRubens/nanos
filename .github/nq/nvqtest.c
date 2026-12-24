/* NVMe storage check for a Nanos guest, also usable on the host to make the input file.
 * host:   nvqtest gen PATH SIZE SEED            writes PATH and prints its FNV-1a 64 hash
 * guest:  nvqtest /big.bin HEXHASH [WRITE_MIB]     WRITE_MIB defaults to 16
 *   1. reads /big.bin, compares the FNV-1a 64 hash with HEXHASH       NVQ_READ_OK / NVQ_READ_FAIL
 *   2. if /wdata does not exist: writes WRITE_MIB MiB of generated data, fsync   NVQ_WRITE_OK
 *      else: reads /wdata back (written by an earlier boot) and compares  NVQ_VERIFY_OK / NVQ_VERIFY_FAIL */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>

#define CHUNK (256 * 1024)
#define WSIZE_DEFAULT (16ull * 1024 * 1024)
#define WSEED 0x9e3779b97f4a7c15ull

static unsigned char buf[CHUNK], ref[CHUNK];
static uint64_t WSIZE = WSIZE_DEFAULT;

static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000ull + t.tv_nsec / 1000;
}

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static void fill(unsigned char *b, size_t n, uint64_t *s)
{
    for (size_t i = 0; i < n; i += 8) {
        uint64_t x = *s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        *s = x;
        uint64_t v = x * 0x2545F4914F6CDD1Dull;
        memcpy(b + i, &v, 8);
    }
}

static int full_write(int fd, const void *p, size_t n)
{
    const unsigned char *c = p;
    while (n) {
        ssize_t r = write(fd, c, n);
        if (r <= 0)
            return -1;
        c += r;
        n -= r;
    }
    return 0;
}

static ssize_t full_read(int fd, void *p, size_t n)
{
    unsigned char *c = p;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, c + got, n - got);
        if (r < 0)
            return -1;
        if (r == 0)
            break;
        got += r;
    }
    return got;
}

static int gen(const char *path, uint64_t size, uint64_t seed)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return 1;
    uint64_t s = seed, h = 0xcbf29ce484222325ull;
    for (uint64_t off = 0; off < size; off += CHUNK) {
        fill(buf, CHUNK, &s);
        h = fnv(h, buf, CHUNK);
        if (full_write(fd, buf, CHUNK))
            return 1;
    }
    close(fd);
    printf("%016llx\n", (unsigned long long)h);
    return 0;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 5 && !strcmp(argv[1], "gen"))
        return gen(argv[2], strtoull(argv[3], 0, 0), strtoull(argv[4], 0, 0));
    if (argc != 3 && argc != 4) {
        printf("NVQ_USAGE\n");
        return 2;
    }
    if (argc == 4) {
        WSIZE = strtoull(argv[3], 0, 0) * 1024 * 1024;
        if (!WSIZE || WSIZE % CHUNK) {
            printf("NVQ_USAGE write size\n");
            return 2;
        }
    }
    int rc = 0;
    uint64_t t0 = now_us();
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        printf("NVQ_READ_FAIL open\n");
        return 2;
    }
    uint64_t h = 0xcbf29ce484222325ull, total = 0;
    ssize_t r;
    while ((r = full_read(fd, buf, CHUNK)) > 0) {
        h = fnv(h, buf, r);
        total += r;
    }
    close(fd);
    uint64_t t1 = now_us();
    uint64_t want = strtoull(argv[2], 0, 16);
    if (h == want && total)
        printf("NVQ_READ_OK bytes=%llu us=%llu\n", (unsigned long long)total, (unsigned long long)(t1 - t0));
    else {
        printf("NVQ_READ_FAIL bytes=%llu got=%016llx want=%016llx\n", (unsigned long long)total,
               (unsigned long long)h, (unsigned long long)want);
        rc = 2;
    }
    struct stat st;
    uint64_t s = WSEED;
    if (stat("/wdata", &st) == 0) {
        t0 = now_us();
        fd = open("/wdata", O_RDONLY);
        uint64_t off = 0, bad = 0;
        if (fd < 0)
            bad = 1;
        else {
            for (; off < WSIZE; off += CHUNK) {
                fill(ref, CHUNK, &s);
                if (full_read(fd, buf, CHUNK) != CHUNK || memcmp(buf, ref, CHUNK)) {
                    bad = off + 1;
                    break;
                }
            }
            close(fd);
        }
        t1 = now_us();
        if (!bad)
            printf("NVQ_VERIFY_OK bytes=%llu us=%llu\n", (unsigned long long)WSIZE, (unsigned long long)(t1 - t0));
        else {
            printf("NVQ_VERIFY_FAIL first_bad_chunk_offset=%llu size=%lld\n", (unsigned long long)(bad - 1),
                   (long long)st.st_size);
            rc = 2;
        }
    } else {
        t0 = now_us();
        fd = open("/wdata", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            printf("NVQ_WRITE_FAIL open\n");
            return 2;
        }
        for (uint64_t off = 0; off < WSIZE; off += CHUNK) {
            fill(buf, CHUNK, &s);
            if (full_write(fd, buf, CHUNK)) {
                printf("NVQ_WRITE_FAIL write at %llu\n", (unsigned long long)off);
                return 2;
            }
        }
        t1 = now_us();
        int fr = fsync(fd);
        uint64_t t2 = now_us();
        close(fd);
        if (fr == 0)
            printf("NVQ_WRITE_OK bytes=%llu us=%llu fsync_us=%llu\n", (unsigned long long)WSIZE, (unsigned long long)(t1 - t0),
                   (unsigned long long)(t2 - t1));
        else {
            printf("NVQ_WRITE_FAIL fsync\n");
            rc = 2;
        }
    }
    fflush(stdout);
    return rc;
}
