/* Fault trap for the gve harness.
 *
 * Lets a scenario run a piece of driver code that is EXPECTED not to touch
 * some memory (e.g. device resources a concurrent reset has already freed and
 * NULLed) and learn, instead of crashing the whole run, whether it did.  A
 * SIGSEGV raised while a trap is armed is turned into a return value.
 *
 * Kept in its own translation unit because it needs <signal.h>, <setjmp.h>
 * and friends, which must not be mixed into harness.c with the nanos runtime
 * headers.  Also home of sleep_ms() for the same reason. */
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <time.h>

/* Sleep for ms milliseconds (the concurrency scenarios use it to hold a
 * thread inside the driver while another one acts). */
void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static sigjmp_buf trap_env;
static volatile sig_atomic_t trap_armed;

static void trap_handler(int sig, siginfo_t *si, void *ctx)
{
    (void)si;
    (void)ctx;
    if (trap_armed)
        siglongjmp(trap_env, 1);
    /* not ours: fall back to the default action so a genuine crash dies */
    signal(sig, SIG_DFL);
}

/* Run fn(arg).  Returns 1 if it took a SIGSEGV/SIGBUS (the fault is
 * swallowed), 0 if it completed. */
int trap_call(void (*fn)(void *), void *arg)
{
    struct sigaction sa, old_segv, old_bus;
    sa.sa_sigaction = trap_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGBUS, &sa, &old_bus);

    int hit = 0;
    if (sigsetjmp(trap_env, 1) == 0) {
        trap_armed = 1;
        fn(arg);
    } else {
        hit = 1;
    }
    trap_armed = 0;
    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    return hit;
}
