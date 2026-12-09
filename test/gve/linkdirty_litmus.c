/* Litmus for the GVE_FLAG_LINK_DIRTY handshake between
 * gve_global_unlock (holder) and gve_link_task (contender), built from the
 * kernel's own primitives for each arch (modelled on src/<arch>/machine.h
 * and src/runtime/lock.h, KERNEL && SMP_ENABLE path).
 *
 * Holder  (gve_global_unlock): smp_write_barrier; lock = 0;
 *                              r_a = atomic_test_and_clear_bit(flags, DIRTY)
 * Contender (gve_link_task):   r_b1 = spin_try(lock)          -- fails, held
 *                              atomic_test_and_set_bit(flags, DIRTY)
 *                              r_b2 = spin_try(lock)
 * Lost wakeup: r_b1 == 0 && r_b2 == 0 && r_a == 0 (the contender returns,
 * the holder saw no flag and queues nothing).  This is store buffering:
 * each side stores one word and then reads the other's.
 *
 * The driver puts memory_barrier() after the store on each side.  The default
 * build here uses dmb ish (arm64) / mfence (x86): the kernel's memory_barrier()
 * on aarch64 is dmb sy, which is stronger, so the model is conservative.  The
 * barrier in the driver is justified by this model and by review; removing it
 * from the driver fails no driver test.  -DNOFENCE builds the pattern as it was
 * without them: on arm64 the holder's lock release is a plain store behind a
 * store barrier and the flag access a relaxed atomic, so each side can read
 * the other's old value (a lost wakeup is rare and not seen on every run: one
 * CI run saw none in 2x24M trials on arm64; x86 never).  A clean run of the
 * barrier build therefore does not show by itself that the barrier matters,
 * and the b_first_fail check only proves that the window opened.  This is a standalone model of the two sequences built
 * from the kernel's own primitives, not a test of the driver binary.
 *
 * Exit: 0 = no lost wakeup, 1 = lost wakeup seen, 2 = the contender's first
 * try never failed (the window was never opened: the run proves nothing),
 * 77 = fewer than 2 CPUs.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>

typedef uint64_t u64;
typedef uint8_t u8;
#define DIRTY 3

#if defined(__x86_64__)
static inline void smp_write_barrier(void) { __asm__ __volatile__("" ::: "memory"); }
static inline void full_mb(void) { __asm__ __volatile__("mfence" ::: "memory"); }
static inline u8 test_and_set(u64 *t, u64 bit)
{
    u8 old;
    __asm__ __volatile__("lock btsq %2, %0" : "+m"(*t), "=@ccc"(old) : "r"(bit) : "memory");
    return old;
}
static inline u8 test_and_clear(u64 *t, u64 bit)
{
    u8 old;
    __asm__ __volatile__("lock btrq %2, %0" : "+m"(*t), "=@ccc"(old) : "r"(bit) : "memory");
    return old;
}
static inline u8 cas64(u64 *p, u64 o, u64 n) { return __sync_bool_compare_and_swap(p, o, n); }
#elif defined(__aarch64__)
static inline void smp_write_barrier(void) { __asm__ __volatile__("dmb st" ::: "memory"); }
static inline void full_mb(void) { __asm__ __volatile__("dmb ish" ::: "memory"); }
static inline u8 test_and_set(u64 *t, u64 bit)
{
    u64 m = 1ull << bit;
    return (__atomic_fetch_or(t, m, __ATOMIC_RELAXED) & m) != 0;
}
static inline u8 test_and_clear(u64 *t, u64 bit)
{
    u64 m = 1ull << bit;
    return (__atomic_fetch_and(t, ~m, __ATOMIC_RELAXED) & m) != 0;
}
static inline u8 cas64(u64 *p, u64 o, u64 n)
{
    __asm__ __volatile__("prfm pstl1strm, %0" :: "Q" (*p));
    return __sync_bool_compare_and_swap(p, o, n);
}
#else
# error unsupported
#endif

#ifdef NOFENCE
# define FENCE() __asm__ __volatile__("" ::: "memory")
#else
# define FENCE() full_mb()
#endif

static u64 lockw __attribute__((aligned(64)));
static u64 flags __attribute__((aligned(64)));
static volatile int r_a __attribute__((aligned(64)));
static volatile int r_b1 __attribute__((aligned(64)));
static volatile int r_b2 __attribute__((aligned(64)));
static long iters = 2000000;
static long lost, b_first_fail;

static int bar_count, bar_sense;
static void rendezvous(int *sense)
{
    *sense = !*sense;
    if (__atomic_add_fetch(&bar_count, 1, __ATOMIC_ACQ_REL) == 2) {
        __atomic_store_n(&bar_count, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&bar_sense, *sense, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&bar_sense, __ATOMIC_ACQUIRE) != *sense)
            __asm__ __volatile__("" ::: "memory");
    }
}

static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void *holder(void *arg)
{
    (void)arg;
    int sense = 0;
    pin(0);
    for (long i = 0; i < iters; i++) {
        rendezvous(&sense);                 /* lock held, flags clear */
        smp_write_barrier();                /* spin_unlock */
        *(volatile u64 *)&lockw = 0;
        FENCE();
        r_a = test_and_clear(&flags, DIRTY);
        rendezvous(&sense);
    }
    return NULL;
}

static void *contender(void *arg)
{
    (void)arg;
    int sense = 0;
    pin(1);
    for (long i = 0; i < iters; i++) {
        lockw = 1;
        flags = 0;
        r_a = r_b1 = r_b2 = -1;
        rendezvous(&sense);
        int b1 = cas64(&lockw, 0, 1);
        int b2 = -1;
        if (!b1) {
            test_and_set(&flags, DIRTY);
            FENCE();
            b2 = cas64(&lockw, 0, 1);
        }
        r_b1 = b1;
        r_b2 = b2;
        rendezvous(&sense);
        if (!r_b1) {
            b_first_fail++;
            if (r_b2 == 0 && r_a == 0)
                lost++;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc > 1)
        iters = atol(argv[1]);
    if (sysconf(_SC_NPROCESSORS_ONLN) < 2) {
        printf("SKIP: need 2 CPUs\n");
        return 77;
    }
    pthread_t a, b;
    pthread_create(&a, NULL, holder, NULL);
    pthread_create(&b, NULL, contender, NULL);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
#ifdef NOFENCE
    const char *v = "without the barriers";
#else
    const char *v = "with the driver's barriers";
#endif
    printf("linkdirty litmus %s iters=%ld contender-first-try-failed=%ld "
           "LOST WAKEUPS=%ld\n", v, iters, b_first_fail, lost);
    if (!b_first_fail) {
        printf("VACUOUS: the contender never found the lock taken\n");
        return 2;
    }
    return lost ? 1 : 0;
}
