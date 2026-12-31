/* nanos runtime headers have no include guards (deliberate), so pull
 * <runtime.h> exactly once behind this guard; every shim includes this
 * instead of <runtime.h> directly. */
#ifndef GVE_HARNESS_RUNTIME_INCLUDED
#define GVE_HARNESS_RUNTIME_INCLUDED
#ifndef NULL
#define NULL ((void *)0)   /* the kernel build gets this elsewhere */
#endif
#include <runtime.h>

/* Run g_dequeue_hook after a successful dequeue(), where another producer can
 * refill the software ring before a re-queue. */
extern void (*g_dequeue_hook)(queue q);
static inline void *harness_dequeue(queue q)
{
    void *p = dequeue(q);
    if (p != INVALID_ADDRESS && g_dequeue_hook)
        g_dequeue_hook(q);
    return p;
}
#define dequeue harness_dequeue
#endif
