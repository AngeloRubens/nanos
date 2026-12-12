/* nanos runtime headers have no include guards (deliberate), so pull
 * <runtime.h> exactly once behind this guard; every shim includes this
 * instead of <runtime.h> directly. */
#ifndef GVE_HARNESS_RUNTIME_INCLUDED
#define GVE_HARNESS_RUNTIME_INCLUDED
#ifndef NULL
#define NULL ((void *)0)   /* the kernel build gets this elsewhere */
#endif
#include <runtime.h>

/* Test seam on the software TX queue.  queue.h's dequeue()/enqueue() are
 * static inline, so they cannot be intercepted by the linker; the real ones
 * are already defined above, and from here on the driver's calls to
 * dequeue() go through this wrapper.  If g_dequeue_hook is set it runs right
 * after a successful dequeue — the window in which, on a real system, a
 * producer on another CPU can refill the ring before the drain re-queues a
 * packet it could not send.  Unset (the default) it is a plain dequeue. */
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
