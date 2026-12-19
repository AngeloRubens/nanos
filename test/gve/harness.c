/* gve DQO datapath host harness.
 *
 * Includes the real src/gcp/gve/gve_dqo.c into this translation unit (its
 * datapath functions are static), provides host implementations of the
 * device/kernel glue declared by the shims, models a DQO device, and drives
 * the driver through scripted completion sequences with invariant checks.
 *
 * Built and run via test/gve/Makefile.  Uses only nanos runtime APIs
 * (rprintf, the process heap) to avoid clashing with libc headers.
 */

#include "gve_dqo.c"

/* ------------------------------------------------------------------ */
/* Descriptor layout cross-check against the official Google driver.    */
/*                                                                      */
/* These _Static_asserts are the one check independent of the driver    */
/* itself: the sizes and field offsets are transcribed as literals from */
/* the public Google headers (gve_desc.h, gve_desc_dqo.h, gve_adminq.h  */
/* in GoogleCloudPlatform/compute-virtual-ethernet-linux), so a         */
/* reordered field or wrong type in gve_priv.h fails the build even     */
/* though the driver and the device model would agree with each other.  */
/* Only fields the driver/device actually read or write are pinned.     */
/* ------------------------------------------------------------------ */
#define OFF(t, m) __builtin_offsetof(t, m)

/* --- GQI: gve_desc.h --- */
_Static_assert(sizeof(struct gve_tx_pkt_desc) == 16, "gve_tx_pkt_desc 16B");
_Static_assert(OFF(struct gve_tx_pkt_desc, l4_csum_offset) == 1, "");
_Static_assert(OFF(struct gve_tx_pkt_desc, l4_hdr_offset) == 2, "");
_Static_assert(OFF(struct gve_tx_pkt_desc, len) == 4, "");
_Static_assert(OFF(struct gve_tx_pkt_desc, seg_len) == 6, "");
_Static_assert(OFF(struct gve_tx_pkt_desc, seg_addr) == 8, "");
_Static_assert(sizeof(struct gve_tx_seg_desc) == 16, "gve_tx_seg_desc 16B");
_Static_assert(OFF(struct gve_tx_seg_desc, mss) == 4, "");
_Static_assert(OFF(struct gve_tx_seg_desc, seg_len) == 6, "");
_Static_assert(OFF(struct gve_tx_seg_desc, seg_addr) == 8, "");
_Static_assert(sizeof(struct gve_rx_desc) == 64, "gve_rx_desc 64B");
_Static_assert(OFF(struct gve_rx_desc, len) == 60, "");
_Static_assert(OFF(struct gve_rx_desc, flags_seq) == 62, "");

/* --- adminq: gve_adminq.h --- */
_Static_assert(sizeof(struct gve_queue_resources) == 64, "gve_queue_resources 64B");
_Static_assert(OFF(struct gve_queue_resources, db_index) == 0, "");
_Static_assert(OFF(struct gve_queue_resources, counter_index) == 4, "");

/* --- DQO: gve_desc_dqo.h --- */
_Static_assert(sizeof(struct gve_tx_pkt_desc_dqo) == 16, "gve_tx_pkt_desc_dqo 16B");
_Static_assert(OFF(struct gve_tx_pkt_desc_dqo, dtype_flags) == 8, "");
_Static_assert(OFF(struct gve_tx_pkt_desc_dqo, compl_tag) == 12, "");
_Static_assert(OFF(struct gve_tx_pkt_desc_dqo, buf_size) == 14, "");
_Static_assert(sizeof(struct gve_tx_ctx_desc_dqo) == 16, "gve_tx_ctx_desc_dqo 16B");
_Static_assert(OFF(struct gve_tx_ctx_desc_dqo, cmd_dtype) == 8, "");
_Static_assert(sizeof(struct gve_tx_compl_desc_dqo) == 8, "gve_tx_compl_desc_dqo 8B");
_Static_assert(OFF(struct gve_tx_compl_desc_dqo, completion_tag) == 2, "");
_Static_assert(sizeof(struct gve_rx_buf_desc_dqo) == 32, "gve_rx_buf_desc_dqo 32B");
_Static_assert(OFF(struct gve_rx_buf_desc_dqo, buf_addr) == 8, "");
_Static_assert(OFF(struct gve_rx_buf_desc_dqo, header_buf_addr) == 16, "");
_Static_assert(sizeof(struct gve_rx_compl_desc_dqo) == 32, "gve_rx_compl_desc_dqo 32B");
_Static_assert(OFF(struct gve_rx_compl_desc_dqo, err_flags) == 1, "");
_Static_assert(OFF(struct gve_rx_compl_desc_dqo, pkt_len_gen) == 4, "");
_Static_assert(OFF(struct gve_rx_compl_desc_dqo, status0) == 8, "");
_Static_assert(OFF(struct gve_rx_compl_desc_dqo, buf_id) == 12, "");

#undef OFF

/* ------------------------------------------------------------------ */
/* Test harness state and assertions                                    */
/* ------------------------------------------------------------------ */

static heap gh;                 /* global process heap */
static int  failures;
static int  checks;

/* Concurrency harness (GVE_HARNESS_SMP): a mutex serialises pbuf alloc/free
 * and the refcount, modelling lwIP's SYS_ARCH_PROTECT and the kernel's locked
 * general heap.  Without it, concurrent service/linkoutput threads would race
 * in the (host) allocator itself and TSan would flag the heap rather than the
 * driver logic under test.  In the normal build these are no-ops. */
#ifdef GVE_HARNESS_SMP
#include <pthread.h>
static pthread_mutex_t g_heap_mtx = PTHREAD_MUTEX_INITIALIZER;
#define HEAP_LOCK()   pthread_mutex_lock(&g_heap_mtx)
#define HEAP_UNLOCK() pthread_mutex_unlock(&g_heap_mtx)
#else
#define HEAP_LOCK()   ((void)0)
#define HEAP_UNLOCK() ((void)0)
#endif

/* The runtime memcpy copies a string with aligned whole-word reads, which
 * run past the end of a short __func__ literal and trip AddressSanitizer
 * (global-buffer-overflow).  Format the name from a padded local copy. */
static sstring fail_func_name(char *buf, bytes size, const char *f)
{
    bytes n = __builtin_strlen(f);
    if (n > size - 1)
        n = size - 1;
    __builtin_memset(buf, 0, size);
    __builtin_memcpy(buf, f, n);
    return isstring(buf, n);
}

#define CHECK(cond, ...) do {                                           \
    checks++;                                                           \
    if (!(cond)) {                                                      \
        char fnbuf_[64];                                                \
        failures++;                                                     \
        rprintf("  FAIL %s:%d: ",                                       \
                fail_func_name(fnbuf_, sizeof(fnbuf_), __func__),       \
                __LINE__);                                              \
        rprintf(__VA_ARGS__);                                          \
        rprintf("\n");                                                  \
    }                                                                   \
} while (0)

/* True if the adapter finished bring-up (DEVICE_RUNNING).  A scenario that
 * sends traffic must not do so on an adapter whose setup failed (queue
 * arrays NULL); when it did not, this records the failure itself. */
static boolean check_running(gve a, int line)
{
    checks++;
    if ((a->flags >> GVE_FLAG_DEVICE_RUNNING) & 1)
        return true;
    failures++;
    rprintf("  FAIL line %d: adapter setup did not complete\n", line);
    return false;
}
#define CHECK_RUNNING(a) check_running((a), __LINE__)

/* ------------------------------------------------------------------ */
/* Kernel/heap glue                                                     */
/* ------------------------------------------------------------------ */

heap heap_locked(kernel_heaps kh)        { return gh; }

/* Model of the real contiguous heap: it serves no single request above
 * 2 MiB (measured on GCP: every 4 MiB request failed with gigabytes free,
 * 2 MiB requests succeeded).  Every heap that stands for the contiguous heap
 * below applies it; g_contig_rejects counts the refusals, so a scenario can
 * tell "the driver asked for too much" from other failures. */
#define HARNESS_CONTIG_MAX  (2u << 20)
static u64 g_contig_rejects;
static boolean contig_too_big(bytes b)
{
    if (b <= HARNESS_CONTIG_MAX)
        return false;
    __atomic_fetch_add(&g_contig_rejects, 1, __ATOMIC_SEQ_CST);
    return true;
}

/* The default contiguous heap: gh with the size limit, and a count of the
 * live blocks so a scenario can assert that a failed setup gave everything
 * back. */
static u64 g_contig_live;
static u64 conthp_alloc(struct heap *h, bytes b)
{
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    u64 a = gh->alloc(gh, b);
    if (a != INVALID_PHYSICAL)
        __atomic_fetch_add(&g_contig_live, 1, __ATOMIC_SEQ_CST);
    return a;
}
static void conthp_dealloc(struct heap *h, u64 a, bytes b)
{
    __atomic_fetch_sub(&g_contig_live, 1, __ATOMIC_SEQ_CST);
    gh->dealloc(gh, a, b);
}
static struct heap g_conthp;
static heap contig_heap(void)
{
    g_conthp.alloc = conthp_alloc;
    g_conthp.dealloc = conthp_dealloc;
    g_conthp.pagesize = gh->pagesize;
    return &g_conthp;
}

/* The contiguous (DMA) heap handed to the driver at init_gve().  A scenario
 * can point it at record_heap() to observe what the driver frees from it. */
static heap g_contig_override;
heap heap_linear_backed(kernel_heaps kh) { return g_contig_override ? g_contig_override : contig_heap(); }

/* Failing-heap wrapper: delegates to gh but returns INVALID after a set
 * number of allocations, so the driver's alloc-failure cascades and the
 * ring-size backoff can be exercised. */
static int g_alloc_fail_after = -1;       /* -1 = never fail */
static int g_alloc_fail_once;             /* fail exactly the next allocation */
static u64 failheap_alloc(struct heap *h, bytes b)
{
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    if (g_alloc_fail_once) {
        g_alloc_fail_once = 0;
        return INVALID_PHYSICAL;
    }
    if (g_alloc_fail_after == 0)
        return INVALID_PHYSICAL;
    if (g_alloc_fail_after > 0)
        g_alloc_fail_after--;
    return gh->alloc(gh, b);
}
static void failheap_dealloc(struct heap *h, u64 a, bytes b)
{
    gh->dealloc(gh, a, b);
}
static struct heap g_failheap;
static heap fail_heap(void)
{
    g_failheap.alloc = failheap_alloc;
    g_failheap.dealloc = failheap_dealloc;
    g_failheap.pagesize = gh->pagesize;
    return &g_failheap;
}

/* Counting heap: delegates to gh but tallies alloc/free, so a scenario can
 * assert how many allocations the driver makes (e.g. that the TX-RDA hot
 * path makes none per packet). */
static u64 g_heap_allocs, g_heap_frees;
static u64 counthp_alloc(struct heap *h, bytes b)
{
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    g_heap_allocs++;
    return gh->alloc(gh, b);
}
static void counthp_dealloc(struct heap *h, u64 a, bytes b) { g_heap_frees++; gh->dealloc(gh, a, b); }
static struct heap g_counthp;
static heap count_heap(void)
{
    g_counthp.alloc = counthp_alloc;
    g_counthp.dealloc = counthp_dealloc;
    g_counthp.pagesize = gh->pagesize;
    return &g_counthp;
}

/* Recording heap: delegates to gh but logs every range the driver frees, so
 * a scenario can assert that a teardown did NOT free memory something else
 * still owns.  gh is the unix_process mcache, not malloc, so a
 * use-after-free is invisible to ASan here — this is the observer that makes
 * it visible. */
/* Admin queue event log: when g_ev_on, the fake device and the recording
 * heap append, in order, every ADMINQ_PFN write, the first read of 0 that
 * acknowledges a release, every doorbell and every page-sized free, so a
 * scenario can assert the ORDER of a reset's steps. */
enum { EV_PFN_W, EV_PFN_ACK, EV_DB, EV_FREE, EV_STALL, EV_PBUF_FREE };
#define EV_MAX 8192
static struct { int type; u64 val; } g_ev[EV_MAX];
static int g_nev;
static boolean g_ev_on;
static void ev_log(int type, u64 val)
{
    if (g_ev_on && g_nev < EV_MAX) {
        g_ev[g_nev].type = type;
        g_ev[g_nev].val = val;
        g_nev++;
    }
}
/* g_rec_nofree: the recording heap logs a free but does not hand the memory
 * back, so a page freed twice does not crash the harness and a new page can
 * never reuse the address of an old one. */
static boolean g_rec_nofree;
static boolean g_rec_fail_page;   /* the next page-sized allocation fails */

#define REC_MAX_FREES 1024
/* tag: snapshot of g_rec_tag when the range was freed, so a scenario can
 * record WHEN a free happened relative to something another thread was doing
 * (the concurrency scenarios set it to "the service is inside the stack"). */
/* ev: index in the event log at the time of the free (-1: log off) */
static struct { u64 addr; bytes len; int tag; int ev; } g_rec_frees[REC_MAX_FREES];
/* every allocation the recording heap served, with the event log index at
 * the time (-1: log off) */
#define REC_MAX_ALLOCS 4096
static struct { u64 addr; bytes len; int ev; } g_rec_allocs[REC_MAX_ALLOCS];
static int g_rec_nallocs;
static int g_rec_nfrees;
static int g_rec_tag;
static u64 rechp_alloc(struct heap *h, bytes b)
{
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    if (g_rec_fail_page && b == PAGESIZE) {
        g_rec_fail_page = false;
        return INVALID_PHYSICAL;
    }
    HEAP_LOCK();
    u64 a = gh->alloc(gh, b);
    if (a != INVALID_PHYSICAL && g_rec_nallocs < REC_MAX_ALLOCS) {
        g_rec_allocs[g_rec_nallocs].addr = a;
        g_rec_allocs[g_rec_nallocs].len = b;
        g_rec_allocs[g_rec_nallocs].ev = g_ev_on ? g_nev : -1;
        g_rec_nallocs++;
    }
    HEAP_UNLOCK();
    return a;
}
static void rechp_dealloc(struct heap *h, u64 a, bytes b)
{
    HEAP_LOCK();
    if (g_rec_nfrees < REC_MAX_FREES) {
        g_rec_frees[g_rec_nfrees].addr = a;
        g_rec_frees[g_rec_nfrees].len  = b;
        g_rec_frees[g_rec_nfrees].tag  = __atomic_load_n(&g_rec_tag, __ATOMIC_SEQ_CST);
        g_rec_frees[g_rec_nfrees].ev   = g_ev_on ? g_nev : -1;
        g_rec_nfrees++;
    }
    ev_log(EV_FREE, a);
    if (!g_rec_nofree)
        gh->dealloc(gh, a, b);
    HEAP_UNLOCK();
}
static struct heap g_rechp;
static heap record_heap(void)
{
    g_rechp.alloc = rechp_alloc;
    g_rechp.dealloc = rechp_dealloc;
    g_rechp.pagesize = gh->pagesize;
    return &g_rechp;
}
/* true if p falls inside any range freed since g_rec_nfrees was reset */
static boolean was_freed(void *p)
{
    u64 a = u64_from_pointer(p);
    for (int i = 0; i < g_rec_nfrees; i++)
        if (a >= g_rec_frees[i].addr && a < g_rec_frees[i].addr + g_rec_frees[i].len)
            return true;
    return false;
}

/* Poisoning heap: delegates to gh but fills the Nth page-sized allocation
 * with a pattern that reads as a stream of DQO-RDA device options, so a
 * buffer the driver was supposed to zero but did not shows up as a format
 * the device never offered.  g_poison_nth == 0 disables it. */
static int g_poison_nth;
static int g_poison_seen;
static u64 g_poisoned_addr;
static u64 poisonhp_alloc(struct heap *h, bytes b)
{
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    u64 a = gh->alloc(gh, b);
    if (g_poison_nth && b == PAGESIZE && a != INVALID_PHYSICAL &&
        ++g_poison_seen == g_poison_nth) {
        u8 *m = pointer_from_u64(a);
        for (bytes i = 0; i < b; i += 2) {
            m[i] = 0x00;
            m[i + 1] = 0x04;
        }
        g_poisoned_addr = a;
    }
    return a;
}
static void poisonhp_dealloc(struct heap *h, u64 a, bytes b)
{
    gh->dealloc(gh, a, b);
}
static struct heap g_poisonhp;
static heap poison_heap(void)
{
    g_poisonhp.alloc = poisonhp_alloc;
    g_poisonhp.dealloc = poisonhp_dealloc;
    g_poisonhp.pagesize = gh->pagesize;
    return &g_poisonhp;
}

int total_processors = 1;
static struct harness_cpu the_cpu = { .id = 0 };
#ifdef GVE_HARNESS_SMP
/* Per-thread cpuinfo so concurrent producer/consumer threads model distinct
 * CPUs (linkoutput picks its queue by current_cpu()->id). */
static __thread struct harness_cpu tls_cpu = { .id = 0 };
cpuinfo current_cpu(void) { return &tls_cpu; }
static void set_cpu(u32 id) { tls_cpu.id = id; }
#else
/* Lets a scenario run code at the point where linkoutput has passed its
 * NETIF_FLAG_UP check and picks its queue (one shot). */
static void (*g_cpu_hook)(void);
cpuinfo current_cpu(void)
{
    if (g_cpu_hook) {
        void (*h)(void) = g_cpu_hook;
        g_cpu_hook = NULL;
        h();
    }
    return &the_cpu;
}
static void set_cpu(u32 id) { the_cpu.id = id; }
#endif

/* Deferred work: run synchronously (single-threaded harness). */
/* Every thunk the driver schedules (runqueue or bottom half) is logged, so a
 * scenario can assert what the driver asked to have run — the observer for
 * "does X re-schedule itself" questions that a synchronous harness would
 * otherwise hide behind recursion.  Slots are claimed atomically: the
 * concurrency scenarios schedule from several threads. */
#define SCHED_LOG_MAX 64
static thunk g_sched_log[SCHED_LOG_MAX];
static int g_sched_log_n;
static void sched_log(thunk t)
{
    int i = __atomic_fetch_add(&g_sched_log_n, 1, __ATOMIC_RELAXED);
    if (i < SCHED_LOG_MAX)
        g_sched_log[i] = t;
}
static void sched_log_reset(void) { g_sched_log_n = 0; }
static boolean sched_log_has(thunk t)
{
    int n = g_sched_log_n < SCHED_LOG_MAX ? g_sched_log_n : SCHED_LOG_MAX;
    for (int i = 0; i < n; i++)
        if (g_sched_log[i] == t)
            return true;
    return false;
}

/* Deferred thunks, in scheduling order (single-threaded scenarios only). */
static thunk g_deferred_list[SCHED_LOG_MAX];
static int g_deferred_n;
static void defer_push(thunk t)
{
    if (g_deferred_n < SCHED_LOG_MAX)
        g_deferred_list[g_deferred_n++] = t;
}
/* Run everything deferred so far, including what those runs defer in turn. */
static void drain_deferred(void)
{
    for (int i = 0; i < g_deferred_n; i++)
        apply(g_deferred_list[i]);
    g_deferred_n = 0;
}

/* Runqueue work runs synchronously by default; g_defer_async defers it too
 * (needed to observe a self-reschedule without it recursing into the run
 * that scheduled it). */
static int g_defer_async;
void async_apply(thunk t)
{
    sched_log(t);
    if (g_defer_async) {
        defer_push(t);
        return;
    }
    apply(t);
}
/* Bottom halves run synchronously by default.  g_defer_bh makes the harness
 * record the thunk instead of running it, so a scenario can inspect the
 * state a driver leaves behind AT THE MOMENT it schedules the BH — on real
 * nanos the BH runs later, on any CPU's runloop.  Needed to observe what the
 * watchdog does before its deferred reset erases the evidence.
 * g_bh_hook, when set, runs first and lets a scenario model what another CPU
 * does between the schedule and the BH (e.g. the reset it queued starting). */
static int g_defer_bh;
static thunk g_deferred_bh;
static int g_deferred_bh_count;
static void (*g_bh_hook)(thunk t);
void async_apply_bh(thunk t)
{
    sched_log(t);
    if (g_bh_hook)
        g_bh_hook(t);
    if (g_defer_bh) {
        g_deferred_bh = t;
        g_deferred_bh_count++;
        defer_push(t);
        return;
    }
    apply(t);
}

/* Forget everything scheduled so far (start of a scheduling-sensitive
 * scenario). */
static void sched_reset(void)
{
    sched_log_reset();
    g_deferred_n = 0;
    g_deferred_bh = 0;
    g_deferred_bh_count = 0;
}

/* ------------------------------------------------------------------ */
/* pbuf model (real refcount so ownership transfers are observable)     */
/* ------------------------------------------------------------------ */

static int pbufs_live;          /* outstanding pbufs (alloc - free-to-zero) */
static u64 pbuf_alloc_calls;    /* monotonic count of pbuf_alloc calls */
static int pbuf_alloc_fail_after = -1;  /* >=0: fail once the counter hits 0 */

struct pbuf *pbuf_alloc(int layer, u16 length, int type)
{
    HEAP_LOCK();
    pbuf_alloc_calls++;
    if (pbuf_alloc_fail_after == 0) {
        HEAP_UNLOCK();
        return 0;
    }
    if (pbuf_alloc_fail_after > 0)
        pbuf_alloc_fail_after--;
    struct pbuf *p = allocate(gh, sizeof(*p));
    if (p == INVALID_ADDRESS) {
        HEAP_UNLOCK();
        return 0;
    }
    p->payload = (length ? allocate(gh, length) : 0);
    if (length && p->payload == INVALID_ADDRESS) {
        deallocate(gh, p, sizeof(*p));
        HEAP_UNLOCK();
        return 0;
    }
    p->next = 0;
    p->len = p->tot_len = length;
    p->ref = 1;
    p->type_internal = type;
    p->flags = 0;
    p->if_idx = NETIF_NO_INDEX;
    p->napi_id = 0;
    pbufs_live++;
    HEAP_UNLOCK();
    return p;
}

void pbuf_ref(struct pbuf *p) { HEAP_LOCK(); p->ref++; HEAP_UNLOCK(); }

u8 pbuf_free(struct pbuf *p)
{
    u8 freed = 0;
    ev_log(EV_PBUF_FREE, u64_from_pointer(p));
    HEAP_LOCK();
    while (p) {
        struct pbuf *next = p->next;
        if (--p->ref == 0) {
            if (p->payload)
                deallocate(gh, p->payload, p->len ? p->len : 1);
            deallocate(gh, p, sizeof(*p));
            pbufs_live--;
            freed++;
            p = next;          /* chain: free the rest too */
        } else {
            break;             /* still referenced: stop */
        }
    }
    HEAP_UNLOCK();
    return freed;
}

void pbuf_cat(struct pbuf *head, struct pbuf *tail)
{
    struct pbuf *p = head;
    while (p->next)
        p = p->next;
    p->next = tail;
    for (p = head; p; p = p->next)
        p->tot_len = head->tot_len;   /* approx; tot_len recomputed below */
    /* recompute tot_len as sum of lens */
    u16 tot = 0;
    for (p = head; p; p = p->next)
        tot += p->len;
    for (p = head; p; p = p->next)
        tot -= 0;
    head->tot_len = tot;
}

err_t pbuf_take(struct pbuf *buf, const void *dataptr, u16 len)
{
    runtime_memcpy(buf->payload, dataptr, len);
    return ERR_OK;
}

/* ------------------------------------------------------------------ */
/* netif glue                                                           */
/* ------------------------------------------------------------------ */

/* Link state is a SEPARATE flag from the administrative NETIF_FLAG_UP, as in
 * real lwIP.  Modelling both with the same bit made netif_set_link_down()
 * clear the driver's datapath fence, so after any bring_up whose device model
 * reports the link down every linkoutput silently returned ERR_IF — several
 * scenarios were sending no packet at all while claiming to. */
void netif_set_link_up(struct netif *n)   { n->flags |= NETIF_FLAG_LINK_UP; }
void netif_set_link_down(struct netif *n) { n->flags &= ~NETIF_FLAG_LINK_UP; }
u16  net_get_napi_id(u8 netif_num, u16 queue_idx) { return queue_idx + 1; }

static int rx_delivered;        /* packets handed to net_if->input */
/* Runs at the top of every input() call, i.e. while the RX service is inside
 * the stack and still holding its service_lock. */
static void (*g_input_hook)(struct pbuf *p);
static int g_input_hold;        /* 1 = lwIP keeps the pbuf (models a held ref) */
static int g_input_err;         /* 1 = input returns !=ERR_OK (driver frees) */
static struct pbuf *g_last_input;  /* last pbuf handed to input (for inspection) */
static u16 g_last_input_totlen;    /* its tot_len, captured before any free */
static u16 g_last_input_napi;      /* its napi_id, captured before any free */
static err_t harness_input(struct pbuf *p, struct netif *inp)
{
    if (g_input_hook)
        g_input_hook(p);
    rx_delivered++;
    g_last_input = p;
    g_last_input_totlen = p->tot_len;
    g_last_input_napi = p->napi_id;
    if (g_input_err)
        return ERR_MEM;         /* the stack rejects it; the driver frees p */
    if (!g_input_hold)
        pbuf_free(p);           /* the stack consumes it */
    return ERR_OK;
}
err_t ethernet_input(struct pbuf *p, struct netif *netif) { return harness_input(p, netif); }

/* ------------------------------------------------------------------ */
/* DQO device model                                                     */
/* ------------------------------------------------------------------ */

typedef struct dqo_device {
    /* TX completion ring the driver polls (== tx->compl). */
    struct gve_tx_compl_desc_dqo *tx_compl;
    u32 tx_compl_mask;
    u32 tx_compl_tail;          /* device write cursor */
    u8  tx_compl_gen;           /* device generation bit (starts 1) */
    u32 last_tx_doorbell;       /* last TX head the driver rang */
} *dqo_device;

static struct dqo_device the_dev;

/* ---- register BAR (adminq) model, for the negotiation scenarios ---- */
static int g_delays;                   /* kernel_delay calls */
static u64 g_delay_units;              /* sum of the delays asked for (timestamp units) */
/* Delayed answer: the device processes the doorbell only after this many
 * kernel_delay calls (0: at once); g_late_db is the doorbell value held. */
static int g_answer_after;
static boolean g_late_db_valid;
static u32 g_late_db;
static void dev_process_doorbell(u32 d);
void kernel_delay(timestamp t)
{
    g_delays++;
    g_delay_units += t;
    if (g_late_db_valid && g_delays >= g_answer_after) {
        g_late_db_valid = false;
        dev_process_doorbell(g_late_db);
    }
}
static int g_msix = 64;
static u32 g_cfg_irq_dbs;             /* num_irq_dbs of the last CONFIGURE_DEVICE_RESOURCES */
static int g_cfg_count;               /* how many were seen */
int pci_get_msix_count(pci_dev d) { return g_msix; }

static struct pci_bar *g_reg_bar;     /* the adapter's register BAR */
static struct gve_adminq_command *g_adminq;  /* the device's view of the ring */
static u32  g_adminq_mask;
static u32  g_evt_cnt;                 /* adminq event counter */
static u32  g_dev_cons;                /* the device's own consumer index: the
                                        * next command slot it will read */
static u32  g_adminq_noanswer_op;      /* opcode the device never answers (0 =
                                        * none): it stalls on that command */
static boolean g_stalled;              /* a stall was logged since the last
                                        * registration */
static boolean g_pfn0_stomp;           /* a PFN-0 write: the device scribbles
                                        * over every block it may still own */
static boolean g_fail_page_after_ack;  /* arm: after the next PFN-0
                                        * acknowledgement the record heap
                                        * fails one page-sized allocation */
static u32  g_max_tx = 8, g_max_rx = 8;
static u16  g_desc_opts[8];           /* device options to advertise */
static int  g_desc_nopts;
static u32  g_adminq_fail_op;          /* opcode to fail (0 = none) */
/* Refusal with a chosen status: the device answers g_status_val to every
 * command with opcode g_status_op (0 = none), without carrying it out;
 * g_status_hits counts those commands.  g_op_count counts the commands
 * processed per opcode (< 64). */
static u32  g_status_op;
static s32  g_status_val;
static u32  g_status_hits;
static u32  g_status_skip;             /* matching commands that pass before the
                                        * refusal starts (0 = the first one) */
static u32  g_op_count[64];
/* Rules of a real gVNIC measured on GCE n4 / c3 (DQO-QPL) and c4: while any
 * TX or RX queue exists the device refuses UNREGISTER_PAGE_LIST of page list
 * 0 with FAILED_PRECONDITION, and it refuses DECONFIGURE_DEVICE_RESOURCES
 * while any page list is registered.  g_dev_strict_teardown (default on)
 * enables both; queue state follows CREATE/DESTROY.  g_dev_rss_c4 (default
 * off) makes CONFIGURE_RSS answer INVALID_ARGUMENT to a table with an entry
 * of 2 or more, as c4 does; the key alone and tables of 0/1 pass. */
/* Called with every write to the doorbell BAR (null = none). */
static void (*g_db_hook)(u64 offset, u32 val);
static boolean g_dev_strict_teardown = true;
static boolean g_dev_rss_c4;
static boolean g_txq_live[GVE_MAX_IO_QUEUES + 1], g_rxq_live[GVE_MAX_IO_QUEUES + 1];
static void dev_queues_reset(void)
{
    zero(g_txq_live, sizeof(g_txq_live));
    zero(g_rxq_live, sizeof(g_rxq_live));
}
static boolean dev_any_queue(void)
{
    for (unsigned i = 0; i < sizeof(g_txq_live) / sizeof(g_txq_live[0]); i++)
        if (g_txq_live[i] || g_rxq_live[i])
            return true;
    return false;
}
/* Order of the commands (opcode, argument, status) while g_opseq_on. */
#define OPSEQ_MAX 512
static boolean g_opseq_on;
static u32 g_opseq_n;
static struct { u32 op; u32 arg; s32 status; } g_opseq[OPSEQ_MAX];
static void opseq_start(void) { g_opseq_n = 0; g_opseq_on = true; }
static void opseq_stop(void) { g_opseq_on = false; }
static int  g_adminq_no_answer;        /* 1 = device never writes a status */
static u32  g_rss_lut[128];           /* captured from CONFIGURE_RSS */
static u16  g_rss_lut_size;
static u8   g_rss_key[40];            /* captured Toeplitz key */
static u16  g_rss_key_size;
static u16  g_rss_hash_types;
static u8   g_rss_hash_alg;
static u32  g_dev_status;             /* value returned for DEVICE_STATUS */
static u32  g_adminq_pfn_last;        /* last ADMINQ_PFN register write (0 = released) */
static int  g_adminq_pfn_writes;      /* number of ADMINQ_PFN writes seen */
/* Release model: a write of 0 to ADMINQ_PFN is not acknowledged at once.
 * g_pfn_hold > 0: the register reads the old value that many more times
 * before reading 0; g_pfn_hold < 0: it never reads 0 (device stuck);
 * 0: immediate (the default). */
static int  g_pfn_hold;
static boolean g_pfn_zero_pending;
static int  g_pfn_hold_on_reg;        /* !=0: set g_pfn_hold to this when a
                                       * nonzero PFN is written (the next
                                       * release of that page) */
static struct pci_bar *g_dead_bar;    /* a BAR passed to pci_bar_deinit */
static int  g_dead_bar_access;        /* register accesses after that unmap */
static int  g_pfn_reads;

/* Describe-model extensions.  All default to "off" (the historical fixed
 * descriptor with zero-length options), so existing scenarios are unchanged;
 * a scenario that sets one must call desc_model_reset() when done. */
static int  g_desc_tx_entries = -1;   /* >=0: override tx_queue_entries */
static int  g_desc_rx_entries = -1;   /* >=0: override rx_queue_entries */
static int  g_desc_tx_pages = -1;     /* >=0: override tx_pages_per_qpl */
static int  g_desc_rx_pages = -1;     /* >=0: override rx_pages_per_qpl */
static int  g_desc_total_length = -1;
static int  g_desc_first_option_length = -1;
static int  g_desc_claim_opts = -1;   /* >=0: num_device_options as reported */
static int  g_desc_no_zero;           /* 1: leave the descriptor page as the
                                       * driver handed it over */
static u64  g_desc_addr;              /* page of the last DESCRIBE_DEVICE */
static u64  g_desc_max_reg_pages;     /* 0 = reported as 0 / no device limit */
static u8   g_desc_opt_len[8];        /* payload bytes following option i */
static u8   g_desc_opt_data[8][16];   /* payload of option i */
static void desc_model_reset(void)
{
    g_desc_tx_entries = g_desc_rx_entries = -1;
    g_desc_tx_pages = g_desc_rx_pages = -1;
    g_desc_max_reg_pages = 0;
    g_desc_total_length = g_desc_first_option_length = -1;
    g_desc_claim_opts = -1;
    g_desc_no_zero = 0;
    zero(g_desc_opt_len, sizeof(g_desc_opt_len));
    zero(g_desc_opt_data, sizeof(g_desc_opt_data));
}

/* Page-list registration accounting.  The model remembers how many pages
 * each registered list holds and the highest total the driver ever ASKED to
 * have registered (counted even when the request is refused), so a scenario
 * can check the driver respects max_registered_pages up front instead of
 * relying on the device to reject it.  When g_desc_max_reg_pages is non-zero
 * the model also rejects a registration that would exceed it, like a real
 * device. */
static u32 g_qpl_pages[64];           /* pages held by list id (mod 64) */
static u64 g_reg_pages;               /* currently registered */
static u64 g_reg_pages_peak;          /* highest total ever requested */
static void qpl_model_reset(void)
{
    zero(g_qpl_pages, sizeof(g_qpl_pages));
    g_reg_pages = g_reg_pages_peak = 0;
    dev_queues_reset();
}
static boolean dev_any_qpl(void)
{
    for (unsigned i = 0; i < sizeof(g_qpl_pages) / sizeof(g_qpl_pages[0]); i++)
        if (g_qpl_pages[i])
            return true;
    return false;
}

/* Process one admin-queue command: build any response the driver reads back,
 * then mark it passed.  Enough commands are handled to drive the full
 * lifecycle (describe / configure-resources / create-queues / rss / page
 * lists / teardown). */
static void adminq_process_inner(struct gve_adminq_command *cmd)
{
    u32 op = be32toh(cmd->opcode);
    if (op < 64)
        g_op_count[op]++;
    if (g_status_op && op == g_status_op) {
        if (g_status_skip) {
            g_status_skip--;
        } else {
            g_status_hits++;
            cmd->status = htobe32((u32)g_status_val);
            return;
        }
    }
    switch (op) {
    case GVE_ADMINQ_DESCRIBE_DEVICE: {
        struct gve_device_descriptor *d =
            pointer_from_u64(be64toh(cmd->describe_device.device_descriptor_addr));
        g_desc_addr = u64_from_pointer(d);
        if (!g_desc_no_zero)
            zero(d, PAGESIZE);
        d->mtu              = htobe16(1460);
        d->counters         = htobe16(16);
        d->tx_queue_entries = htobe16(g_desc_tx_entries >= 0 ? g_desc_tx_entries : 256);
        d->rx_queue_entries = htobe16(g_desc_rx_entries >= 0 ? g_desc_rx_entries : 256);
        d->tx_pages_per_qpl = htobe16(g_desc_tx_pages >= 0 ? g_desc_tx_pages : 64);
        d->rx_pages_per_qpl = htobe16(g_desc_rx_pages >= 0 ? g_desc_rx_pages : 256);
        d->max_registered_pages = htobe64(g_desc_max_reg_pages);
        d->num_device_options = htobe16(g_desc_claim_opts >= 0 ?
                                        g_desc_claim_opts : g_desc_nopts);
        struct gve_device_option *opt = (struct gve_device_option *)(d + 1);
        for (int i = 0; i < g_desc_nopts; i++) {
            u8 len = g_desc_opt_len[i];
            opt->option_id = htobe16(g_desc_opts[i]);
            opt->option_length = htobe16(len);
            opt->required_features_mask = 0;
            runtime_memcpy(opt + 1, g_desc_opt_data[i], len);
            opt = (struct gve_device_option *)((u8 *)(opt + 1) + len);
        }
        d->total_length = htobe16(g_desc_total_length >= 0 ?
                                  g_desc_total_length : (u16)((u8 *)opt - (u8 *)d));
        if (g_desc_nopts && g_desc_first_option_length >= 0)
            ((struct gve_device_option *)(d + 1))->option_length =
                htobe16(g_desc_first_option_length);
        break;
    }
    case GVE_ADMINQ_CREATE_TX_QUEUE: {
        struct gve_queue_resources *q =
            pointer_from_u64(be64toh(cmd->create_tx_queue.queue_resources_addr));
        u32 qid = be32toh(cmd->create_tx_queue.queue_id);
        q->db_index      = htobe32(qid);
        q->counter_index = htobe32(qid);
        if (qid < GVE_MAX_IO_QUEUES)
            g_txq_live[qid] = true;
        break;
    }
    case GVE_ADMINQ_CREATE_RX_QUEUE: {
        struct gve_queue_resources *q =
            pointer_from_u64(be64toh(cmd->create_rx_queue.queue_resources_addr));
        u32 qid = be32toh(cmd->create_rx_queue.queue_id);
        q->db_index      = htobe32(8 + qid);
        q->counter_index = htobe32(8 + qid);
        if (qid < GVE_MAX_IO_QUEUES)
            g_rxq_live[qid] = true;
        break;
    }
    case GVE_ADMINQ_DESTROY_TX_QUEUE: {
        u32 qid = be32toh(cmd->destroy_tx_queue.queue_id);
        if (qid < GVE_MAX_IO_QUEUES)
            g_txq_live[qid] = false;
        break;
    }
    case GVE_ADMINQ_DESTROY_RX_QUEUE: {
        u32 qid = be32toh(cmd->destroy_rx_queue.queue_id);
        if (qid < GVE_MAX_IO_QUEUES)
            g_rxq_live[qid] = false;
        break;
    }
    case GVE_ADMINQ_CONFIGURE_RSS: {
        u32 *lut = pointer_from_u64(be64toh(cmd->configure_rss.hash_lut_addr));
        u16 n = be16toh(cmd->configure_rss.hash_lut_size);
        if (g_dev_rss_c4 && n) {
            for (u16 i = 0; i < n && i < 128; i++)
                if (be32toh(lut[i]) >= 2) {
                    cmd->status =
                        htobe32(GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT);
                    return;
                }
        }
        g_rss_lut_size = n;
        for (u16 i = 0; i < n && i < 128; i++)
            g_rss_lut[i] = be32toh(lut[i]);
        g_rss_hash_types = be16toh(cmd->configure_rss.hash_types);
        g_rss_hash_alg   = cmd->configure_rss.hash_alg;
        g_rss_key_size   = be16toh(cmd->configure_rss.hash_key_size);
        u8 *key = pointer_from_u64(be64toh(cmd->configure_rss.hash_key_addr));
        for (u16 i = 0; i < g_rss_key_size && i < sizeof(g_rss_key); i++)
            g_rss_key[i] = key[i];
        break;
    }
    case GVE_ADMINQ_REGISTER_PAGE_LIST: {
        u32 id = be32toh(cmd->register_page_list.page_list_id);
        u32 n  = be32toh(cmd->register_page_list.num_pages);
        u64 want = g_reg_pages + n;
        if (want > g_reg_pages_peak)
            g_reg_pages_peak = want;
        if (g_desc_max_reg_pages && want > g_desc_max_reg_pages) {
            cmd->status = htobe32(GVE_ADMINQ_COMMAND_ERROR_ABORTED);
            return;                 /* refused: nothing registered */
        }
        g_qpl_pages[id & 63] = n;
        g_reg_pages = want;
        break;
    }
    case GVE_ADMINQ_UNREGISTER_PAGE_LIST: {
        u32 id = be32toh(cmd->unregister_page_list.page_list_id);
        if (g_dev_strict_teardown && id == 0 && dev_any_queue()) {
            cmd->status =
                htobe32(GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION);
            return;
        }
        g_reg_pages -= g_qpl_pages[id & 63];
        g_qpl_pages[id & 63] = 0;
        break;
    }
    case GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES: {
        /* Model of the real device: it takes the notify blocks only, the
         * MSI-X vectors minus the management one.  Measured on GCP gVNIC:
         * with 5 vectors it rejected 5 and accepted 4; with 9 vectors (c3)
         * it accepted 4 doorbells for 2 queues and 8 for 4 queues. */
        u32 n = be32toh(cmd->cfg_dev_resources.num_irq_dbs);
        g_cfg_irq_dbs = n;
        g_cfg_count++;
        if (g_msix > 1 && n > (u32)(g_msix - 1)) {
            cmd->status = htobe32(GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT);
            return;
        }
        break;
    }
    case GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES:
        if (g_dev_strict_teardown && dev_any_qpl()) {
            cmd->status =
                htobe32(GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION);
            return;
        }
        break;
    default:
        break;   /* verify / ptype */
    }
    if (op == g_adminq_fail_op)
        cmd->status = htobe32(GVE_ADMINQ_COMMAND_ERROR_ABORTED);
    else
        cmd->status = htobe32(GVE_ADMINQ_COMMAND_PASSED);
}

static void adminq_process(struct gve_adminq_command *cmd)
{
    adminq_process_inner(cmd);
    if (g_opseq_on && g_opseq_n < OPSEQ_MAX) {
        u32 op = be32toh(cmd->opcode);
        g_opseq[g_opseq_n].op = op;
        g_opseq[g_opseq_n].arg = op == GVE_ADMINQ_UNREGISTER_PAGE_LIST ?
            be32toh(cmd->unregister_page_list.page_list_id) : 0;
        g_opseq[g_opseq_n].status = (s32)be32toh(cmd->status);
        g_opseq_n++;
    }
}

/* ---- lifecycle link/stub glue (only the full-lifecycle scenario uses it) ---- */
timerqueue kernel_timers;
static pci_probe g_probe;            /* recorded by register_pci_driver */
static struct netif *g_life_netif;   /* captured by netif_add */

void register_pci_driver(pci_probe p, pci_remove remove) { g_probe = p; }
static int g_msix_avail = 64;             /* vectors pci_enable_msix reports */
/* MSI-X "enabled" state, as the PCI function sees it: set by
 * pci_enable_msix(), cleared by pci_disable_msix().  A setup that fails after
 * enabling must leave it cleared, or the device keeps MSI-X on with no
 * handlers behind it. */
static boolean g_msix_enabled;
int  pci_enable_msix(pci_dev dev) { g_msix_enabled = true; return g_msix_avail; }
static int g_msix_setup_fail_after = -1;  /* >=0: fail that many calls in */
static int g_msix_slots[2 * GVE_MAX_IO_QUEUES + 1];  /* slots requested */
static int g_msix_nslots;
/* Per-slot setup state, so teardown can be checked for pairing.  On real
 * nanos pci_teardown_msix on a slot that was never set up reads the untouched
 * MSI-X table entry, derives vector 0, and unregister_interrupt(0) calls
 * halt() (x86_64/interrupt.c:300) — a no-op stub cannot see that. */
static boolean g_msix_configured[2 * GVE_MAX_IO_QUEUES + 1];
static int g_msix_unbalanced_teardown;   /* teardown of a never-set-up slot */
u64  pci_setup_msix_aff(pci_dev dev, int s, thunk h, sstring n, range a)
{
    if (g_msix_setup_fail_after == 0)
        return INVALID_PHYSICAL;
    if (g_msix_setup_fail_after > 0)
        g_msix_setup_fail_after--;
    if (g_msix_nslots < (int)(sizeof(g_msix_slots) / sizeof(g_msix_slots[0])))
        g_msix_slots[g_msix_nslots++] = s;
    if (s >= 0 && s < (int)(sizeof(g_msix_configured) / sizeof(g_msix_configured[0])))
        g_msix_configured[s] = true;
    return 0;
}
void pci_teardown_msix(pci_dev dev, int msi_slot)
{
    if (msi_slot < 0 ||
        msi_slot >= (int)(sizeof(g_msix_configured) / sizeof(g_msix_configured[0])))
        return;
    if (!g_msix_configured[msi_slot])
        g_msix_unbalanced_teardown++;
    else
        g_msix_configured[msi_slot] = false;
}
static void msix_state_reset(void)
{
    for (unsigned i = 0; i < sizeof(g_msix_configured) / sizeof(g_msix_configured[0]); i++)
        g_msix_configured[i] = false;
    g_msix_unbalanced_teardown = 0;
    g_msix_enabled = false;
}
void pci_disable_msix(pci_dev dev) { g_msix_enabled = false; }
void pci_bar_deinit(struct pci_bar *b)
{
    if (b == g_reg_bar)
        g_dead_bar = b;
}
void pci_enable_io_and_memory(pci_dev dev) { }
u16  pci_get_vendor(pci_dev dev) { return PCI_VENDOR_ID_GOOGLE; }
u16  pci_get_device(pci_dev dev) { return PCI_DEV_ID_GVNIC; }

void pci_bar_init(pci_dev dev, struct pci_bar *b, int bar, bytes o, bytes l)
{
    b->vaddr = pointer_from_u64(0x10000 + bar);
    if (bar == GVE_REGISTER_BAR) {
        g_reg_bar = b;             /* route adminq register access here */
        g_dead_bar = NULL;
        /* capture the ring: the PFN write is lossy on a 64-bit host (the
         * physical address does not fit u32 >> PAGELOG), so recover the
         * adapter from its embedded reg_bar instead.  adapter->adminq is
         * not allocated yet here (gve_adminq_setup runs after the BAR is
         * initialised); the PFN write handler picks the page up. */
        gve adapter = (gve)((u8 *)b - offsetof(gve, reg_bar));
        g_adminq = adapter->adminq;
        g_adminq_mask = PAGESIZE / sizeof(struct gve_adminq_command) - 1;
    }
}

struct netif *netif_add(struct netif *netif, const void *ip, const void *nm,
                        const void *gw, void *state, netif_init_fn init,
                        netif_input_fn input)
{
    netif->state = state;
    netif->input = input;
    g_life_netif = netif;
    if (init) init(netif);
    return netif;
}

/* One-shot hook run right AFTER a DEVICE_STATUS read has taken its value and
 * before the reader acts on it: whatever the hook does (a link event on
 * another CPU, say) comes after the status the reader holds. */
static void (*g_status_read_hook)(void);

u32 pci_bar_read_4(struct pci_bar *b, u64 offset)
{
    if (b == g_dead_bar)
        g_dead_bar_access++;
    if (b == g_reg_bar) {
        if (offset == GVE_REG_DEVICE_STATUS && g_status_read_hook) {
            void (*h)(void) = g_status_read_hook;
            u32 v = g_dev_status;
            g_status_read_hook = NULL;
            h();
            return v;
        }
        switch (offset) {
        case GVE_REG_ADMINQ_EVT_CNT: return htobe32(g_evt_cnt);
        case GVE_REG_ADMINQ_PFN:
            g_pfn_reads++;
            if (g_pfn_zero_pending) {
                if (g_pfn_hold < 0)
                    return g_adminq_pfn_last;
                if (g_pfn_hold > 0) {
                    g_pfn_hold--;
                    return g_adminq_pfn_last;
                }
                g_pfn_zero_pending = false;
                g_adminq_pfn_last = 0;
                ev_log(EV_PFN_ACK, 0);
                if (g_fail_page_after_ack) {
                    g_fail_page_after_ack = false;
                    g_rec_fail_page = true;
                }
            }
            return g_adminq_pfn_last;
        case GVE_REG_MAX_TX_QUEUES:  return htobe32(g_max_tx);
        case GVE_REG_MAX_RX_QUEUES:  return htobe32(g_max_rx);
        case GVE_REG_DEVICE_STATUS:  return g_dev_status;
        default:                     return 0;
        }
    }
    return 0;   /* doorbell BAR */
}

/* The device still owns every block the driver has not freed: it writes
 * into the first bytes of each (the memory is valid, the recording heap
 * never hands it back). */
static boolean rec_block_freed(u64 addr, bytes len)
{
    for (int j = 0; j < g_rec_nfrees; j++)
        if (g_rec_frees[j].addr == addr && g_rec_frees[j].len == len)
            return true;
    return false;
}
/* What the device scribbles into the first bytes of a block it still owns:
 * a pointer to a decoy {next = NULL, size = PAGESIZE} followed by 0x41
 * bytes.  A driver that keeps its list in those bytes would follow the
 * pointer and free the decoy; one that does not never touches it. */
static u64 g_decoy[2] = { 0, 4096 };
static void stomp_live_blocks(void)
{
    for (int i = 0; i < g_rec_nallocs; i++) {
        if (rec_block_freed(g_rec_allocs[i].addr, g_rec_allocs[i].len))
            continue;
        volatile u8 *b = pointer_from_u64(g_rec_allocs[i].addr);
        for (bytes k = 0; k < MIN(g_rec_allocs[i].len, 64); k++)
            b[k] = 0x41;
        if (g_rec_allocs[i].len >= 16) {
            ((volatile u64 *)b)[0] = u64_from_pointer(g_decoy);
            ((volatile u64 *)b)[1] = 4096;
        }
    }
}

/* Like hardware: the device reads the slots from its own consumer index up
 * to the doorbell value and bumps the event counter once per command.  A
 * slot that holds no command (opcode 0) or the command the scenario chose
 * not to answer stalls it: the driver's command is then never completed and
 * times out. */
static void dev_process_doorbell(u32 d)
{
    while ((s32)(d - g_dev_cons) > 0) {
            struct gve_adminq_command *c =
                &g_adminq[g_dev_cons & g_adminq_mask];
            u32 op = be32toh(c->opcode);
            if (g_adminq_noanswer_op && op == g_adminq_noanswer_op &&
                !g_stalled) {
                g_stalled = true;
                ev_log(EV_STALL, op);
            }
            if (op == 0 || (g_adminq_noanswer_op &&
                            op == g_adminq_noanswer_op))
                break;
            adminq_process(c);
            g_dev_cons++;
            g_evt_cnt = g_dev_cons;
        }
}

void pci_bar_write_4(struct pci_bar *b, u64 offset, u32 val)
{
    if (b == g_dead_bar)
        g_dead_bar_access++;
    if (b == g_reg_bar) {
        if (offset == GVE_REG_ADMINQ_DOORBELL) {
            u32 d = be32toh(val);
            ev_log(EV_DB, d);
            /* A device that never replies neither processes the command nor
             * advances the event counter, so gve_adminq_wait polls the
             * unchanged counter to its retry limit and times out. */
            if (!g_adminq_no_answer) {
                if (g_answer_after > 0 && g_delays < g_answer_after) {
                    g_late_db_valid = true;
                    g_late_db = d;
                } else {
                    dev_process_doorbell(d);
                }
            }
        } else if (offset == GVE_REG_ADMINQ_PFN) {
            g_adminq_pfn_writes++;
            ev_log(EV_PFN_W, val);
            /* Taking the admin queue back resets the device side of every
             * registration: the page lists it still holds are gone. */
            if (val == 0) {
                zero(g_qpl_pages, sizeof(g_qpl_pages));
                g_reg_pages = 0;
                dev_queues_reset();
            }
            if (val == 0 && g_pfn0_stomp)
                stomp_live_blocks();
            if (val == 0 && g_pfn_hold != 0) {
                g_pfn_zero_pending = true;
            } else {
                if (val != 0) {
                    /* a fresh admin queue: the device holds no queue and no
                     * page list of an earlier adapter */
                    zero(g_qpl_pages, sizeof(g_qpl_pages));
                    g_reg_pages = 0;
                    dev_queues_reset();
                    g_pfn_zero_pending = false;
                    /* A new queue: the device restarts its event counter
                     * and reads commands from the new page.  The PFN is
                     * lossy on a 64-bit host, so find the page through the
                     * adapter (the driver stores it before the write). */
                    gve adapter = (gve)((u8 *)g_reg_bar - offsetof(gve, reg_bar));
                    g_adminq = adapter->adminq;
                    g_evt_cnt = 0; g_dev_cons = 0;
                    g_stalled = false;
                    if (g_pfn_hold_on_reg)
                        g_pfn_hold = g_pfn_hold_on_reg;
                }
                g_adminq_pfn_last = val;
            }
        }
        return;
    }
    if (g_db_hook)
        g_db_hook(offset, val);
    /* Doorbell BAR — telemetry only.  Atomic so concurrent service/drain
     * threads in the TSan harness don't race on this harness-side field
     * (it is not driver state). */
    __atomic_store_n(&the_dev.last_tx_doorbell, val, __ATOMIC_RELAXED);
}

/* Device posts one PKT completion for `tag` into the TX completion ring. */
static void dqo_dev_complete_pkt(dqo_device dev, u16 tag, u8 type)
{
    u32 slot = dev->tx_compl_tail & dev->tx_compl_mask;
    struct gve_tx_compl_desc_dqo *c = &dev->tx_compl[slot];
    u16 itg = (u16)(((u16)type & 0x7) << GVE_DQO_COMPL_TYPE_SHIFT);
    if (dev->tx_compl_gen)
        itg |= GVE_DQO_COMPL_GEN_BIT;
    c->completion_tag = tag;
    write_barrier();
    c->id_type_gen = itg;       /* gen last: announce after fields written */
    dev->tx_compl_tail++;
    if ((dev->tx_compl_tail & dev->tx_compl_mask) == 0)
        dev->tx_compl_gen ^= 1; /* flip on wrap, like real HW */
}

/* ------------------------------------------------------------------ */
/* Build a DQO TX queue (mirrors gve_create_tx_queue_dqo init, RDA mode) */
/* ------------------------------------------------------------------ */

static void make_tx_dqo_mode(gve adapter, gve_tx_dqo_queue tx, u16 desc_cnt,
                             boolean qpl)
{
    tx->desc       = allocate_zero(gh, desc_cnt * sizeof(*tx->desc));
    tx->compl      = allocate_zero(gh, desc_cnt * sizeof(*tx->compl));
    tx->pending    = allocate_zero(gh, desc_cnt * sizeof(*tx->pending));
    tx->seg_counts = allocate_zero(gh, desc_cnt * sizeof(*tx->seg_counts));
    tx->miss_times = allocate_zero(gh, desc_cnt * sizeof(*tx->miss_times));
    tx->tx_timestamps = allocate_zero(gh, desc_cnt * sizeof(*tx->tx_timestamps));
    tx->free_tags  = allocate(gh, desc_cnt * sizeof(*tx->free_tags));
    tx->br         = allocate_queue(gh, GVE_BUF_RING_SIZE);

    tx->mask = desc_cnt - 1;
    tx->head = 0;
    tx->desc_tail = 0;
    tx->compl_head = 0;
    tx->expected_gen = 1;
    tx->adapter = adapter;
    tx->stuck = false;
    tx->running = true;
    tx->last_re_idx = 0;
    tx->db_idx = 0;
    for (u16 i = 0; i < desc_cnt; i++)
        tx->free_tags[i] = i;
    tx->tags_ntu = 0;
    tx->tags_ntc = desc_cnt;

    adapter->dqo_qpl = qpl;
    if (qpl) {
        adapter->tx_pages_per_qpl = 64;
        u32 qsize = adapter->tx_pages_per_qpl * PAGESIZE;
        tx->qpl_base = allocate(gh, qsize);
        tx->qpl_base_phys = physical_from_virtual(tx->qpl_base);
        tx->qpl_num_slots = adapter->tx_pages_per_qpl * (PAGESIZE / GVE_DQO_BUF_SIZE);
        tx->qpl_slot_list = allocate(gh, tx->qpl_num_slots * sizeof(*tx->qpl_slot_list));
        for (u32 i = 0; i < tx->qpl_num_slots; i++)
            tx->qpl_slot_list[i] = (u16)i;
        tx->qpl_slot_head = tx->qpl_slot_tail = 0;
        tx->qpl_free_slots = tx->qpl_num_slots;
        tx->tag_qpl_slots = allocate(gh, desc_cnt * sizeof(*tx->tag_qpl_slots));
        tx->tag_qpl_n = allocate_zero(gh, desc_cnt * sizeof(*tx->tag_qpl_n));
    }

    zero(&tx->tx_stats, sizeof(tx->tx_stats));
    gve_tx_init_dqo(tx);

    /* wire the device model to this queue's completion ring */
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = desc_cnt - 1;
    the_dev.tx_compl_tail = 0;
    the_dev.tx_compl_gen = 1;
}

static void make_tx_dqo(gve adapter, gve_tx_dqo_queue tx, u16 desc_cnt)
{
    make_tx_dqo_mode(adapter, tx, desc_cnt, false);
}

static gve make_adapter_common(void)
{
    gve adapter = allocate_zero(gh, sizeof(struct gve));
    adapter->num_queues = 1;
    adapter->flags = 0;
    adapter->ndev.n.flags = NETIF_FLAG_UP;
    adapter->ndev.n.input = harness_input;
    adapter->ndev.n.num = 0;
    adapter->ndev.n.state = adapter;   /* netif_add does this in the driver */
    adapter->num_event_counters = 16;
    adapter->event_counters = allocate_zero(gh, 16 * sizeof(u32));
    return adapter;
}

static gve make_adapter(void)                 /* DQO */
{
    gve adapter = make_adapter_common();
    adapter->dqo = true;
    adapter->dqo_qpl = false;
    return adapter;
}

static gve make_adapter_gqi(boolean raw_addressing)
{
    gve adapter = make_adapter_common();
    adapter->dqo = false;
    adapter->dqo_qpl = false;
    adapter->raw_addressing = raw_addressing;
    adapter->tx_desc_cnt = 256;
    adapter->rx_desc_cnt = 256;
    return adapter;
}

/* ------------------------------------------------------------------ */
/* Scenarios                                                            */
/* ------------------------------------------------------------------ */

/* A 1-segment packet posts ctx desc + 1 pkt desc (total_descs == 2). */
static struct pbuf *make_pkt(u16 len)
{
    struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
    return p;
}

/* Scenario 1: TX RDA, single packet, in-order PKT completion.
 * Assert: pbuf retired (freed), tag returned to pool, desc_tail advanced. */
static void scenario_tx_inorder(void)
{
    rprintf("scenario_tx_inorder\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    int live_before = pbufs_live;
    struct pbuf *p = make_pkt(100);
    int tags_free_before = (int)(tx->tags_ntc - tx->tags_ntu);

    /* linkoutput takes its own ref then enqueues; empty ring + free lock
     * drains inline: writes ctx+pkt descs, rings the doorbell. */
    /* The test plays lwIP: it owns one ref on p (from make_pkt).  The driver
     * takes its own ref at linkoutput and releases it at TX completion. */
    err_t e = gve_linkoutput_dqo(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "linkoutput returned %d", e);
    CHECK(tx->head == 2, "head expected 2 (ctx+pkt), got %d", tx->head);
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == tags_free_before - 1,
          "one tag should be taken");
    CHECK(p->ref == 2, "lwIP ref + driver ref expected (2), got %d", p->ref);

    /* The EOP descriptor carries the completion tag; read it back. */
    u16 tag = tx->desc[(0 + 1) & tx->mask].compl_tag; /* ctx@0, pkt@1 */
    CHECK(tx->seg_counts[tag] == 2, "seg_counts[%d] expected 2, got %d",
          tag, tx->seg_counts[tag]);

    /* Device completes the packet, then a drain runs cleanup. */
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    spin_lock(&tx->ring_mtx);
    gve_tx_dqo_cleanup(tx);
    spin_unlock(&tx->ring_mtx);

    CHECK(tx->seg_counts[tag] == 0, "tag should be retired (seg_counts 0)");
    CHECK(tx->desc_tail == 2, "desc_tail should advance by 2, got %d", tx->desc_tail);
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == tags_free_before,
          "tag should be returned to the pool");
    CHECK(p->ref == 1, "driver should have released its ref (1 left), got %d", p->ref);
    CHECK(pbufs_live == live_before + 1, "only the lwIP-owned pbuf remains");

    pbuf_free(p);   /* lwIP releases its ref */
    CHECK(pbufs_live == live_before, "pbuf fully freed after lwIP releases");
}

/* Send one packet on tx; returns its completion tag. */
static u16 send_pkt(gve_tx_dqo_queue tx, gve adapter, struct pbuf *p)
{
    u32 head_before = tx->head;
    gve_linkoutput_dqo(&adapter->ndev.n, p);
    /* EOP desc is the last one written; its compl_tag is the pool tag. */
    return tx->desc[(tx->head - 1) & tx->mask].compl_tag;
}

static void run_cleanup(gve_tx_dqo_queue tx)
{
    spin_lock(&tx->ring_mtx);
    gve_tx_dqo_cleanup(tx);
    spin_unlock(&tx->ring_mtx);
}

/* Scenario 2: a MISSed packet keeps its tag/pbuf until REINJECT, and a
 * packet sent in between gets a DIFFERENT tag (the collision the tag pool
 * exists to prevent).  Then REINJECT retires the missed packet. */
static void scenario_tx_miss_reinject(void)
{
    rprintf("scenario_tx_miss_reinject\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);

    struct pbuf *A = make_pkt(100);
    u16 tA = send_pkt(tx, adapter, A);

    /* Device MISSes A: record only, do not retire, do not return the tag. */
    dqo_dev_complete_pkt(&the_dev, tA, GVE_DQO_COMPL_TYPE_MISS);
    run_cleanup(tx);
    CHECK(tx->seg_counts[tA] == 2, "missed A not retired (seg_counts stays)");
    CHECK(tx->miss_times[tA] != 0, "miss recorded for A");
    CHECK(tx->pending[tA] == A, "A still pending");
    CHECK(A->ref == 2, "A still held by the driver");
    CHECK(tx->desc_tail == 0, "no descriptors retired on miss");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0 - 1, "A's tag still out");

    /* A packet sent while A is missed must get a different tag. */
    struct pbuf *B = make_pkt(200);
    u16 tB = send_pkt(tx, adapter, B);
    CHECK(tB != tA, "B must not reuse the missed tag tA (%d)", tA);

    dqo_dev_complete_pkt(&the_dev, tB, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    CHECK(tx->seg_counts[tB] == 0, "B retired");
    CHECK(tx->seg_counts[tA] == 2, "A still pending after B retires");
    CHECK(tx->miss_times[tA] != 0, "A's miss still pending");

    /* REINJECT retires A. */
    dqo_dev_complete_pkt(&the_dev, tA, GVE_DQO_COMPL_TYPE_REINJECT);
    run_cleanup(tx);
    CHECK(tx->seg_counts[tA] == 0, "A retired on reinject");
    CHECK(tx->miss_times[tA] == 0, "A's miss state cleared");
    CHECK(tx->pending[tA] == NULL, "A no longer pending");
    CHECK(A->ref == 1, "driver released A's ref");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "both tags returned");

    pbuf_free(A);
    pbuf_free(B);
    CHECK(pbufs_live == live_before, "all pbufs freed");
}

/* ------------------------------------------------------------------ */
/* RX device model + queue setup                                        */
/* ------------------------------------------------------------------ */

/* Device RX cursors, per queue (indexed by rx->idx) so multiple RX queues
 * can be driven independently. */
static u32 rx_buf_cursor[GVE_MAX_IO_QUEUES];    /* next buf_ring entry to consume */
static u32 rx_compl_cursor[GVE_MAX_IO_QUEUES];  /* next compl_ring entry to write */
static u8  rx_compl_gen[GVE_MAX_IO_QUEUES];     /* device generation bit */

static void make_rx_dqo_mode(gve adapter, gve_rx_dqo_queue rx, u16 num_bufs,
                             boolean qpl)
{
    adapter->dqo_qpl = qpl;
    if (qpl) {
        u32 pages = (num_bufs * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG;
        rx->qpl_base = allocate(gh, pages * PAGESIZE);
        rx->qpl_base_phys = physical_from_virtual(rx->qpl_base);
    }
    rx->pbufs     = allocate_zero(gh, num_bufs * sizeof(*rx->pbufs));
    rx->free_ids  = allocate(gh, num_bufs * sizeof(*rx->free_ids));
    rx->buf_ring  = allocate_zero(gh, num_bufs * sizeof(*rx->buf_ring));
    rx->compl_ring = allocate_zero(gh, num_bufs * sizeof(*rx->compl_ring));
    static u32 irq_db; irq_db = 0;
    rx->irq_db_index = &irq_db;

    rx->mask = num_bufs - 1;
    rx->num_bufs = num_bufs;
    rx->buf_head = 0;
    rx->compl_head = 0;
    rx->expected_gen = 1;
    for (u16 i = 0; i < num_bufs; i++)
        rx->free_ids[i] = i;
    rx->next_to_use = 0;
    rx->next_to_clean = num_bufs;
    rx->adapter = adapter;
    rx->db_idx = 0;
    rx->idx = (u16)(rx - adapter->rx_dqo);   /* array position = queue index */
    rx->ctx_head = NULL;
    rx->drop_pkt = false;
    rx->db_head = 0;
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue = 0;
    zero(&rx->rx_stats, sizeof(rx->rx_stats));
    gve_rx_dqo_init(rx);

    rx_buf_cursor[rx->idx] = rx_compl_cursor[rx->idx] = 0;
    rx_compl_gen[rx->idx] = 1;
}

static void make_rx_dqo(gve adapter, gve_rx_dqo_queue rx, u16 num_bufs)
{
    make_rx_dqo_mode(adapter, rx, num_bufs, false);
}

/* Device consumes the next posted buffer and writes a completion for it. */
static void dqo_dev_rx_complete(gve_rx_dqo_queue rx, u16 len, boolean eop,
                                boolean err)
{
    u16 q = rx->idx;
    u16 buf_id = rx->buf_ring[rx_buf_cursor[q] & rx->mask].buf_id;
    rx_buf_cursor[q]++;
    /* DQO-QPL: the device writes the payload into the registered slot the
     * driver will copy out. */
    if (rx->adapter->dqo_qpl && !err && len) {
        u8 *dst = (u8 *)rx->qpl_base + (u64)buf_id * GVE_DQO_BUF_SIZE;
        for (u16 i = 0; i < len; i++) dst[i] = (u8)(i + 7);
    }
    u32 slot = rx_compl_cursor[q] & rx->mask;
    struct gve_rx_compl_desc_dqo *c = &rx->compl_ring[slot];
    c->buf_id   = buf_id;
    c->err_flags = err ? GVE_DQO_RX_ERR : 0;
    c->status0  = eop ? GVE_DQO_RX_EOP : 0;
    write_barrier();
    c->pkt_len_gen = (u16)(len & GVE_DQO_RX_PKT_LEN_MASK) |
                     (rx_compl_gen[q] ? GVE_DQO_RX_GEN : 0);
    rx_compl_cursor[q]++;
    if ((rx_compl_cursor[q] & rx->mask) == 0)
        rx_compl_gen[q] ^= 1;
}

/* Free every pbuf the queue still holds (posted buffers + partial chain). */
static void free_rx_dqo(gve_rx_dqo_queue rx)
{
    if (rx->ctx_head) { pbuf_free(rx->ctx_head); rx->ctx_head = NULL; }
    for (u32 i = 0; i < rx->num_bufs; i++)
        if (rx->pbufs[i]) { pbuf_free(rx->pbufs[i]); rx->pbufs[i] = NULL; }
}

static void run_rx_service(gve_rx_dqo_queue rx)
{
    apply((thunk)&rx->service);
}

/* Scenario 3: RX single-buffer packet delivered in order. */
static void scenario_rx_inorder(void)
{
    rprintf("scenario_rx_inorder\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);
    int delivered_before = rx_delivered;

    gve_rx_dqo_fill(rx);
    CHECK(rx->buf_head > 0, "fill posted buffers, got %d", rx->buf_head);
    u16 first_buf = rx->buf_ring[0].buf_id;
    CHECK(rx->pbufs[first_buf] != NULL, "posted buffer has a pbuf");

    dqo_dev_rx_complete(rx, 100, true, false);
    run_rx_service(rx);

    CHECK(rx_delivered == delivered_before + 1, "one packet delivered");
    CHECK(rx->compl_head == 1, "compl_head advanced past the completion");
    CHECK(rx->ctx_head == NULL, "no partial chain left");

    free_rx_dqo(rx);
}

/* Scenario 4: RX multi-buffer packet (chain) delivered once at EOP. */
static void scenario_rx_chain(void)
{
    rprintf("scenario_rx_chain\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);
    int delivered_before = rx_delivered;

    gve_rx_dqo_fill(rx);
    dqo_dev_rx_complete(rx, 1400, false, false);  /* fragment 1, !EOP */
    dqo_dev_rx_complete(rx, 600,  true,  false);  /* fragment 2, EOP  */
    run_rx_service(rx);

    CHECK(rx_delivered == delivered_before + 1,
          "a 2-buffer packet is delivered exactly once");
    CHECK(rx->ctx_head == NULL, "chain fully delivered, no partial left");
    free_rx_dqo(rx);
}

/* Scenario 5: an error mid-chain drops to end-of-packet, and the next
 * packet is delivered cleanly (no corrupt frame from the chain tail). */
static void scenario_rx_drop_eop(void)
{
    rprintf("scenario_rx_drop_eop\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);
    int delivered_before = rx_delivered;

    gve_rx_dqo_fill(rx);
    dqo_dev_rx_complete(rx, 1400, false, true);   /* frag 1: error, !EOP */
    dqo_dev_rx_complete(rx, 600,  true,  false);  /* frag 2: EOP (tail)  */
    dqo_dev_rx_complete(rx, 100,  true,  false);  /* a fresh clean packet */
    run_rx_service(rx);

    CHECK(rx_delivered == delivered_before + 1,
          "only the clean packet is delivered, the dropped chain tail is not");
    CHECK(rx->drop_pkt == false, "drop state cleared at the chain's EOP");
    CHECK(rx->rx_stats.rx_dropped >= 1, "the errored packet was counted dropped");
    free_rx_dqo(rx);
}

/* Scenario 6: tag-pool / ring-cursor wrap.  Send many packets, completing
 * each before the next, so head/compl_head/tags_ntu all wrap repeatedly;
 * assert every packet retires cleanly and no completion is ever rejected. */
static void scenario_tx_wrap(void)
{
    rprintf("scenario_tx_wrap\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);

    const int N = 4000;          /* >> ring size: forces many wraps */
    for (int i = 0; i < N; i++) {
        struct pbuf *p = make_pkt(64);
        u16 tag = send_pkt(tx, adapter, p);
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        pbuf_free(p);            /* lwIP releases its ref */
    }
    CHECK(tx->tx_stats.bad_compl_tag == 0, "no completion ever rejected");
    CHECK(tx->tx_stats.cnt == (u64)N, "all %d packets accounted", N);
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "tag pool fully returned");
    CHECK(tx->head == tx->desc_tail, "ring fully drained (head == desc_tail)");
    CHECK(pbufs_live == live_before, "no pbuf leak across the wrap");
}

/* Build a pbuf chain of nsegs segments. */
static struct pbuf *make_chain(int nsegs, u16 seglen)
{
    struct pbuf *head = NULL, *tail = NULL;
    for (int i = 0; i < nsegs; i++) {
        struct pbuf *p = pbuf_alloc(PBUF_RAW, seglen, PBUF_RAM);
        p->tot_len = (u16)(seglen * nsegs);
        if (!head) head = p; else tail->next = p;
        tail = p;
    }
    return head;
}

/* Scenario 7: a packet with more than GVE_TX_MAX_DATA_DESCS segments is
 * dropped (consumed) rather than wedging the queue. */
static void scenario_tx_drop_oversize(void)
{
    rprintf("scenario_tx_drop_oversize\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);

    struct pbuf *p = make_chain(GVE_TX_MAX_DATA_DESCS + 1, 64);
    err_t e = gve_linkoutput_dqo(&adapter->ndev.n, p);

    CHECK(e == ERR_OK, "linkoutput accepts then drops, returns OK");
    CHECK(tx->head == 0, "no descriptors written for the dropped packet");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "no tag consumed");
    CHECK(tx->running == true, "queue not wedged");
    CHECK(p->ref == 1, "driver released its ref on the dropped packet");

    pbuf_free(p);
    CHECK(pbufs_live == live_before, "dropped packet fully freed");
}

/* Scenario 8: RX fill tolerates a pbuf allocation failure (partial fill,
 * no crash, the failure is counted) and recovers on the next fill. */
static void scenario_rx_alloc_fail(void)
{
    rprintf("scenario_rx_alloc_fail\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);

    pbuf_alloc_fail_after = 5;        /* 5 succeed, then alloc fails */
    gve_rx_dqo_fill(rx);
    pbuf_alloc_fail_after = -1;       /* recover */

    CHECK(rx->buf_head == 5, "fill stopped at the alloc failure (5), got %d",
          rx->buf_head);
    CHECK(rx->rx_stats.refil_partial >= 1, "partial refill counted");

    gve_rx_dqo_fill(rx);             /* recovers, posts more */
    CHECK(rx->buf_head > 5, "fill resumes after allocations recover");
    free_rx_dqo(rx);
}

/* Scenario 9: DQO-QPL TX bounces the payload into a registered slot, frees
 * the pbuf inline, and returns the slot on completion. */
static void scenario_tx_qpl(void)
{
    rprintf("scenario_tx_qpl\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo_mode(adapter, tx, 256, true);
    int live_before = pbufs_live;
    u32 slots_before = tx->qpl_free_slots;

    struct pbuf *p = make_pkt(128);
    /* fill the payload with a known pattern to verify the bounce copy */
    for (int i = 0; i < 128; i++) ((u8 *)p->payload)[i] = (u8)(i + 1);

    u16 tag = send_pkt(tx, adapter, p);
    CHECK(p->ref == 1, "QPL frees the driver's ref inline (1 left), got %d", p->ref);
    CHECK(tx->qpl_free_slots == slots_before - 1, "one bounce slot taken");
    CHECK(tx->tag_qpl_n[tag] == 1, "one slot recorded for the tag");
    u16 sid = tx->tag_qpl_slots[tag][0];
    u8 *bounce = (u8 *)tx->qpl_base + (u64)sid * GVE_DQO_BUF_SIZE;
    boolean copied = true;
    for (int i = 0; i < 128; i++) if (bounce[i] != (u8)(i + 1)) copied = false;
    CHECK(copied, "payload bounce-copied into the QPL slot");

    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    CHECK(tx->qpl_free_slots == slots_before, "bounce slot returned on completion");
    CHECK(tx->tag_qpl_n[tag] == 0, "slot record cleared");

    pbuf_free(p);
    CHECK(pbufs_live == live_before, "no pbuf leak (QPL)");
}

/* Scenario 10: alternate-miss encoding (a PKT-type completion whose
 * completion_tag has bit 15 set is a miss, not a retirement). */
static void scenario_tx_alt_miss(void)
{
    rprintf("scenario_tx_alt_miss\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    struct pbuf *p = make_pkt(80);
    u16 tag = send_pkt(tx, adapter, p);

    dqo_dev_complete_pkt(&the_dev, tag | GVE_DQO_ALT_MISS_COMPL_BIT,
                         GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    CHECK(tx->miss_times[tag] != 0, "alt-miss recorded as a miss");
    CHECK(tx->seg_counts[tag] == 2, "alt-miss did not retire the packet");
    CHECK(tx->tx_stats.bad_compl_tag == 0, "alt-miss is not a bad tag");

    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_REINJECT);
    run_cleanup(tx);
    CHECK(tx->seg_counts[tag] == 0, "reinject retired the alt-missed packet");
    pbuf_free(p);
}

/* Scenario 11: a stale/duplicate completion for a tag not in flight is
 * counted and skipped, the ring cursor advances, and NO reset is scheduled
 * (the trust-line fix; Google rate-limit-logs and continues). */
static void scenario_tx_stale_tag(void)
{
    rprintf("scenario_tx_stale_tag\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    struct pbuf *p = make_pkt(80);
    u16 tag = send_pkt(tx, adapter, p);
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);                       /* tag retired */
    pbuf_free(p);

    u32 ch_before = tx->compl_head;
    u64 reset_before = (adapter->flags >> GVE_FLAG_RESETTING) & 1;
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);  /* stale */
    run_cleanup(tx);
    CHECK(tx->tx_stats.bad_compl_tag == 1, "stale tag counted");
    CHECK(tx->compl_head == ch_before + 1, "ring cursor advanced past stale");
    CHECK(((adapter->flags >> GVE_FLAG_RESETTING) & 1) == reset_before,
          "no reset scheduled for a stale completion");
}

/* deterministic xorshift PRNG for the fuzzer */
static u64 rng_state = 0x123456789abcdef0ull;
static u64 rng(void) {
    u64 x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

/* Scenario 12: fuzz out-of-order completions.  Keep a bounded set of
 * outstanding packets; randomly send new ones or complete an arbitrary
 * outstanding one (by tag, i.e. out of order) — the exact stress the tag
 * pool exists for.  Assert no crash, no rejected completion, and that at
 * quiescence the tag pool and ring are fully restored with no pbuf leak. */
static void scenario_tx_fuzz(void)
{
    rprintf("scenario_tx_fuzz\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);

    enum { CAP = 40 };
    struct pbuf *out_p[CAP];
    u16          out_tag[CAP];
    int n = 0;

    for (int step = 0; step < 20000; step++) {
        boolean do_send = (n < CAP) && (n == 0 || (rng() & 1));
        if (do_send) {
            struct pbuf *p = make_pkt(32 + (rng() & 63));
            out_tag[n] = send_pkt(tx, adapter, p);
            out_p[n] = p;
            n++;
        } else {
            int i = (int)(rng() % (u64)n);     /* complete an arbitrary one */
            dqo_dev_complete_pkt(&the_dev, out_tag[i], GVE_DQO_COMPL_TYPE_PKT);
            run_cleanup(tx);
            pbuf_free(out_p[i]);
            out_p[i] = out_p[n - 1];
            out_tag[i] = out_tag[n - 1];
            n--;
        }
    }
    /* drain the remainder */
    while (n > 0) {
        dqo_dev_complete_pkt(&the_dev, out_tag[n - 1], GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        pbuf_free(out_p[n - 1]);
        n--;
    }

    CHECK(tx->tx_stats.bad_compl_tag == 0, "fuzz: no completion rejected");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "fuzz: tag pool restored");
    CHECK(tx->head == tx->desc_tail, "fuzz: ring fully drained");
    CHECK(pbufs_live == live_before, "fuzz: no pbuf leak");
}

/* ------------------------------------------------------------------ */
/* GQI datapath (gve_datapath.c, separate TU): event-counter completion */
/* ------------------------------------------------------------------ */

static void make_tx_gqi(gve adapter, gve_tx_queue tx, u16 desc_cnt)
{
    boolean rda = adapter->raw_addressing;
    adapter->tx_desc_cnt = desc_cnt;   /* the GQI space check uses this */
    tx->desc = allocate_zero(gh, desc_cnt * sizeof(*tx->desc));
    tx->tx_timestamps = allocate_zero(gh, desc_cnt * sizeof(*tx->tx_timestamps));
    tx->br = allocate_queue(gh, GVE_BUF_RING_SIZE);
    if (rda) {
        tx->qpl_base = NULL;
        tx->pending = allocate_zero(gh, desc_cnt * sizeof(*tx->pending));
    } else {
        adapter->tx_pages_per_qpl = 64;
        u32 qsize = adapter->tx_pages_per_qpl * PAGESIZE;
        tx->qpl_base = allocate(gh, qsize);
        tx->qpl_allocated = allocate_zero(gh, desc_cnt * sizeof(*tx->qpl_allocated));
        tx->qpl_head = 0;
        tx->qpl_used = 0;
        tx->qpl_size = qsize;
    }
    tx->mask = desc_cnt - 1;
    tx->head = tx->tail = 0;
    tx->adapter = adapter;
    tx->stuck = false;
    tx->running = true;
    tx->event_counter_idx = 0;
    tx->db_idx = 0;
    zero(&tx->tx_stats, sizeof(tx->tx_stats));
    gve_tx_init_gqi(tx);
}

/* GQI device: advance the event counter to N descriptors completed. */
static void gqi_dev_tx_complete_all(gve adapter, gve_tx_queue tx)
{
    adapter->event_counters[tx->event_counter_idx] = htobe32(tx->head);
}

static void run_tx_gqi_cleanup(gve_tx_queue tx)
{
    apply((thunk)&tx->enqueue_task);   /* drains (br empty) -> cleanup */
}

/* Scenario 13: GQI-RDA TX, single packet, event-counter completion. */
static void scenario_gqi_tx_rda(void)
{
    rprintf("scenario_gqi_tx_rda\n");
    gve adapter = make_adapter_gqi(true);
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    struct pbuf *p = make_pkt(100);
    err_t e = adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "gqi-rda linkoutput ok");
    CHECK(tx->head == 1, "one descriptor written, got %d", tx->head);
    CHECK(p->ref == 2, "lwIP + driver ref");
    CHECK(tx->pending[0] == p, "pbuf pending in RDA slot");

    gqi_dev_tx_complete_all(adapter, tx);
    run_tx_gqi_cleanup(tx);
    CHECK(tx->tail == tx->head, "all descriptors retired");
    CHECK(tx->pending[0] == NULL, "pending slot cleared");
    CHECK(p->ref == 1, "driver released its ref");

    pbuf_free(p);
    CHECK(pbufs_live == live_before, "no leak (gqi-rda)");
}

/* Scenario 14: GQI-QPL TX, single packet, payload copied into the QPL
 * byte FIFO, qpl_used released on completion. */
static void scenario_gqi_tx_qpl(void)
{
    rprintf("scenario_gqi_tx_qpl\n");
    gve adapter = make_adapter_gqi(false);
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    struct pbuf *p = make_pkt(128);
    for (int i = 0; i < 128; i++) ((u8 *)p->payload)[i] = (u8)(i + 3);
    err_t e = adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "gqi-qpl linkoutput ok");
    CHECK(tx->head == 1, "one descriptor written");
    CHECK(tx->qpl_used > 0, "QPL bytes consumed");
    CHECK(p->ref == 1, "QPL frees the pbuf inline after the copy");
    boolean copied = true;
    for (int i = 0; i < 128; i++)
        if (((u8 *)tx->qpl_base)[i] != (u8)(i + 3)) copied = false;
    CHECK(copied, "payload copied into the QPL FIFO");

    gqi_dev_tx_complete_all(adapter, tx);
    run_tx_gqi_cleanup(tx);
    CHECK(tx->tail == tx->head, "all descriptors retired");
    CHECK(tx->qpl_used == 0, "QPL bytes released on completion");
    CHECK(p->ref == 1, "only the lwIP ref remains");
    pbuf_free(p);          /* lwIP releases its ref */
    CHECK(pbufs_live == live_before, "no leak (gqi-qpl)");
}

/* GQI RX setup (mirrors gve_create_rx_queue; n = rx_desc_cnt ==
 * rx_data_slot_cnt, the GQI invariant). */
static u32 gqi_rx_cursor;        /* device: next desc/data slot to fill */
static boolean gqi_dev_in_packet;   /* device-side: currently mid-packet? */

/* The GQI RX pages are kept in chunks of 512 pages (2 MiB).  The harness
 * knows the layout on its own, not through the driver's gve_rx_page, so a
 * wrong translation in the driver shows as data in the wrong place. */
#define H_CHUNK_PAGES 512u
static u32 h_rx_nchunks(gve_rx_queue rx)
{
    return (rx->qpl_count + H_CHUNK_PAGES - 1) / H_CHUNK_PAGES;
}
static bytes h_rx_chunk_bytes(gve_rx_queue rx, u32 c)
{
    return (bytes)MIN(rx->qpl_count - c * H_CHUNK_PAGES, H_CHUNK_PAGES) * PAGESIZE;
}
static void *h_rx_page(gve_rx_queue rx, u32 idx)
{
    return (u8 *)rx->qpl_chunks[idx / H_CHUNK_PAGES] +
           (u64)(idx % H_CHUNK_PAGES) * PAGESIZE;
}
/* What the device does with a data ring entry: QPL mode, an offset into the
 * registered page list; RDA mode, a physical address, which lies in one of
 * the chunks. */
static u8 *h_dev_va(gve_rx_queue rx, u64 entry)
{
    if (!rx->rda)
        return (u8 *)h_rx_page(rx, entry / PAGESIZE) + entry % PAGESIZE;
    for (u32 c = 0; c < h_rx_nchunks(rx); c++) {
        u64 base = physical_from_virtual(rx->qpl_chunks[c]);
        if (entry >= base && entry < base + h_rx_chunk_bytes(rx, c))
            return (u8 *)rx->qpl_chunks[c] + (entry - base);
    }
    return NULL;
}

static void make_rx_gqi(gve adapter, gve_rx_queue rx, u16 n)
{
    boolean rda = adapter->raw_addressing;
    adapter->rx_desc_cnt = n;
    adapter->rx_data_slot_cnt = n;
    u16 num_pages = n;

    rx->rda = rda;
    rx->qpl_count = num_pages;
    rx->qpl_chunks = allocate(gh, h_rx_nchunks(rx) * sizeof(void *));
    for (u32 c = 0; c < h_rx_nchunks(rx); c++)
        rx->qpl_chunks[c] = allocate(gh, h_rx_chunk_bytes(rx, c));
    rx->qpl_available = rx->qpl_count = num_pages;
    rx->pbufs = allocate(gh, rx->qpl_count * sizeof(*rx->pbufs));
    rx->desc  = allocate_zero(gh, n * sizeof(*rx->desc));
    rx->data  = allocate_zero(gh, n * sizeof(*rx->data));
    static u32 irq_db; irq_db = 0;
    rx->irq_db_index = &irq_db;

    rx->mask = n - 1;
    rx->head = rx->tail = 0;
    rx->qpl_head = 0;
    for (u32 i = 0; i < rx->qpl_count; i++) {
        struct pbuf *pb = &rx->pbufs[i];
        pb->next = NULL; pb->type_internal = PBUF_REF; pb->flags = 0;
        pb->ref = 1; pb->if_idx = NETIF_NO_INDEX;
    }
    rx->adapter = adapter;
    rx->event_counter_idx = 1;
    rx->db_idx = 0;
    rx->idx = 0;
    rx->ctx_head = NULL;
    rx->drop_pkt = false;
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue = 0;
    zero(&rx->rx_stats, sizeof(rx->rx_stats));
    gve_rx_init(rx);
    gve_rx_fill(rx);
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
}

/* GQI device: write packet data into the posted QPL slot and a descriptor,
 * then advance the event counter.  flags carries ERR / PKT_CONT (be16).
 * Real GQI prepends the 2-byte IP-alignment pad on the FIRST buffer of a
 * packet only (Google gve_rx.c), so the model pads only when starting a new
 * packet; pkt_len is the data length the device delivers in this buffer. */
static void gqi_dev_rx_complete(gve_rx_queue rx, u16 pkt_len, u16 flags)
{
    u32 slot = gqi_rx_cursor & rx->mask;
    u16 pad = gqi_dev_in_packet ? 0 : GVE_RX_PADDING;   /* pad first buffer only */
    u8 *dst = h_dev_va(rx, be64toh(rx->data[slot]));
    if (!dst) {
        CHECK(false, "the data ring entry of slot %u is in no page of the list",
              slot);
        return;
    }
    dst += pad;
    for (u16 i = 0; i < pkt_len; i++) dst[i] = (u8)(i + 1);
    rx->desc[slot].len = htobe16(pkt_len + pad);
    rx->desc[slot].flags_seq = flags;
    /* PKT_CONT means more buffers follow -> stay in-packet; otherwise the
     * next buffer starts a fresh packet. */
    gqi_dev_in_packet = !!(flags & GVE_RXF_PKT_CONT);
    gqi_rx_cursor++;
    rx->adapter->event_counters[rx->event_counter_idx] = htobe32(gqi_rx_cursor);
}

/* Scenario 15: GQI-RDA RX single-buffer packet (zero-copy fast path). */
static void scenario_gqi_rx(void)
{
    rprintf("scenario_gqi_rx\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    gve_setup_linkoutput(adapter, &adapter->ndev.n); /* sets net_if->num path */
    int delivered_before = rx_delivered;

    CHECK(rx->head == 64, "fill posted all buffers, got %d", rx->head);
    u32 pool0_ref = rx->pbufs[0].ref;

    gqi_dev_rx_complete(rx, 100, 0);    /* normal single-buffer packet */
    apply((thunk)&rx->service);

    CHECK(rx_delivered == delivered_before + 1, "one packet delivered");
    CHECK(rx->tail == 1, "tail advanced past the completion");
    CHECK(rx->pbufs[0].ref == pool0_ref,
          "zero-copy pool pbuf recycled (ref back to %d)", pool0_ref);
}

/* Scenario 16: GQI RX multi-buffer chain delivered once at the final
 * (non-CONT) buffer. */
static void scenario_gqi_rx_chain(void)
{
    rprintf("scenario_gqi_rx_chain\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    int delivered_before = rx_delivered;
    int live_before = pbufs_live;

    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);  /* fragment 1 */
    gqi_dev_rx_complete(rx, 600,  0);                 /* fragment 2 (final) */
    apply((thunk)&rx->service);

    CHECK(rx_delivered == delivered_before + 1, "chain delivered exactly once");
    CHECK(rx->ctx_head == NULL, "no partial chain left");
    CHECK(rx->tail == 2, "both completions consumed");
    CHECK(pbufs_live == live_before, "chain copy pbufs freed after delivery");
}

/* Scenario 17: GQI-QPL RX (same service path as RDA with base 0). */
static void scenario_gqi_rx_qpl(void)
{
    rprintf("scenario_gqi_rx_qpl\n");
    gve adapter = make_adapter_gqi(false);  /* QPL */
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    int delivered_before = rx_delivered;

    gqi_dev_rx_complete(rx, 120, 0);
    apply((thunk)&rx->service);
    CHECK(rx_delivered == delivered_before + 1, "gqi-qpl rx delivered");
    CHECK(rx->tail == 1, "completion consumed");
}

/* Scenario 18: DQO-QPL RX copies the payload out of the registered slot
 * into a fresh pbuf and recycles the buffer id. */
static void scenario_dqo_rx_qpl(void)
{
    rprintf("scenario_dqo_rx_qpl\n");
    gve adapter = make_adapter();
    adapter->dqo_qpl = true;
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo_mode(adapter, rx, 256, true);
    int delivered_before = rx_delivered;
    int live_before = pbufs_live;

    gve_rx_dqo_fill(rx);                 /* posts QPL slots, no pbufs */
    CHECK(pbufs_live == live_before, "QPL fill allocates no pbufs");

    dqo_dev_rx_complete(rx, 128, true, false);
    run_rx_service(rx);
    CHECK(rx_delivered == delivered_before + 1, "dqo-qpl rx delivered (copied out)");
    CHECK(rx->compl_head == 1, "completion consumed");
    CHECK(pbufs_live == live_before, "copy-out pbuf freed on delivery");
}

/* ------------------------------------------------------------------ */
/* Device negotiation / fallback (gve_adminq.c, third TU)               */
/* ------------------------------------------------------------------ */

static gve negotiate(const u16 *opts, int nopts)
{
    gve adapter = make_adapter_common();
    adapter->contiguous = contig_heap();
    adapter->adminq = allocate(gh, PAGESIZE);
    adapter->adminq_mask = PAGESIZE / sizeof(struct gve_adminq_command) - 1;
    adapter->adminq_head = 0;
    adapter->adminq_running = true;
    adapter->reg_bar.vaddr = pointer_from_u64(0x1000);
    adapter->db_bar.vaddr  = pointer_from_u64(0x2000);
    g_reg_bar = &adapter->reg_bar;
    g_adminq = adapter->adminq;
    g_adminq_mask = adapter->adminq_mask;
    g_evt_cnt = 0; g_dev_cons = 0;
    g_desc_nopts = nopts;
    for (int i = 0; i < nopts; i++) g_desc_opts[i] = opts[i];

    boolean ok = gve_describe_device(adapter);
    CHECK(ok, "describe_device succeeded");
    return adapter;
}

/* Scenario 19: format negotiation and the GQI-QPL fallback. */
static void scenario_negotiate_formats(void)
{
    rprintf("scenario_negotiate_formats\n");

    /* No options at all -> GQI-QPL fallback (the common case on older
     * devices; the allocate_zero fix makes this deterministic). */
    gve a = negotiate(NULL, 0);
    CHECK(!a->dqo && !a->dqo_qpl && !a->raw_addressing,
          "no options -> GQI-QPL fallback (all format flags false)");
    CHECK(!a->rss_supported, "no RSS option -> rss_supported false");

    u16 o_dqo_rda[] = { GVE_DEV_OPT_ID_DQO_RDA };
    a = negotiate(o_dqo_rda, 1);
    CHECK(a->dqo && !a->dqo_qpl, "DQO_RDA option -> DQO-RDA");

    u16 o_dqo_qpl[] = { GVE_DEV_OPT_ID_DQO_QPL };
    a = negotiate(o_dqo_qpl, 1);
    CHECK(a->dqo && a->dqo_qpl, "DQO_QPL option -> DQO-QPL");

    u16 o_gqi_rda[] = { GVE_DEV_OPT_ID_GQI_RDA };
    a = negotiate(o_gqi_rda, 1);
    CHECK(!a->dqo && a->raw_addressing, "GQI_RDA option -> GQI-RDA");

    /* Priority: DQO-RDA beats GQI-RDA when both are offered. */
    u16 o_both[] = { GVE_DEV_OPT_ID_GQI_RDA, GVE_DEV_OPT_ID_DQO_RDA };
    a = negotiate(o_both, 2);
    CHECK(a->dqo, "DQO-RDA wins over GQI-RDA (priority)");

    u16 o_rss[] = { GVE_DEV_OPT_ID_RSS_CONFIG };
    a = negotiate(o_rss, 1);
    CHECK(a->rss_supported, "RSS_CONFIG option -> rss_supported");
    CHECK(!a->dqo && !a->raw_addressing, "RSS option alone keeps GQI-QPL");

    /* Real devices attach data to their options (the DQO-QPL option carries
     * the page counts, for one).  Every option above has a zero-length
     * payload, which cannot tell a walk that steps over the payload from one
     * that reads the next header from the wrong place.  The first option's
     * payload is made to look like a DQO-QPL header, so a walk that does not
     * skip it picks up a format the device never offered. */
    u16 o_payload[] = { GVE_DEV_OPT_ID_GQI_RDA, GVE_DEV_OPT_ID_DQO_RDA,
                        GVE_DEV_OPT_ID_RSS_CONFIG };
    zero(g_desc_opt_data, sizeof(g_desc_opt_data));
    g_desc_opt_len[0] = 8;
    g_desc_opt_data[0][0] = 0x00;           /* option_id 0x0007 (DQO-QPL) */
    g_desc_opt_data[0][1] = GVE_DEV_OPT_ID_DQO_QPL;
    g_desc_opt_len[1] = 4;
    g_desc_opt_data[1][0] = 0xff;
    a = negotiate(o_payload, 3);
    desc_model_reset();
    CHECK(a->dqo && !a->dqo_qpl,
          "DQO-RDA found behind a payload-carrying option, and the payload "
          "was not parsed as an option of its own");
    CHECK(a->rss_supported,
          "RSS option found behind two payload-carrying options");

    /* A partial header and an option whose payload extends past total_length
     * must not enable a format, even if the option ID itself is present. */
    g_desc_total_length = sizeof(struct gve_device_descriptor) +
                          sizeof(struct gve_device_option) - 1;
    a = negotiate(o_dqo_rda, 1);
    CHECK(!a->dqo, "truncated option header must not select DQO");
    desc_model_reset();
    g_desc_first_option_length = 16;
    a = negotiate(o_dqo_rda, 1);
    CHECK(!a->dqo, "payload beyond descriptor end must not select DQO");
    desc_model_reset();

    /* Even a larger advertised total_length cannot extend the actual DMA
     * allocation: this option's payload would cross the page boundary. */
    g_desc_total_length = 65535;
    g_desc_first_option_length = PAGESIZE;
    a = negotiate(o_dqo_rda, 1);
    CHECK(!a->dqo, "option beyond the DMA page must not select DQO");
    desc_model_reset();
}

/* Scenario 20: queue-count negotiation and the dev_max==0 fallback. */
static void scenario_negotiate_queue_count(void)
{
    rprintf("scenario_negotiate_queue_count\n");
    gve a = make_adapter_common();
    a->reg_bar.vaddr = pointer_from_u64(0x1000);
    g_reg_bar = &a->reg_bar;
    int saved_tp = total_processors;

    /* device reports 0 max queues -> fall back to 1 */
    g_max_tx = g_max_rx = 0; g_msix = 64; total_processors = 8;
    CHECK(gve_calc_num_queues(a, 0) == 1, "dev_max 0 -> 1 queue");

    /* min over device max / msix / cpu */
    g_max_tx = g_max_rx = 8; g_msix = 64; total_processors = 4;
    CHECK(gve_calc_num_queues(a, 0) == 4, "capped by cpu count (4)");

    g_max_tx = g_max_rx = 8; g_msix = 64; total_processors = 16;
    CHECK(gve_calc_num_queues(a, 0) == 8, "capped by device max (8)");

    g_max_tx = g_max_rx = 32; g_msix = 9; total_processors = 16;
    CHECK(gve_calc_num_queues(a, 0) == 4, "capped by MSI-X ((9-1)/2 = 4)");

    total_processors = saved_tp;
    g_max_tx = g_max_rx = 8; g_msix = 64;
}

/* Scenario 21: DQO TX multi-segment packet (chain -> ctx + N pkt descs,
 * one tag, retired as a unit). */
static void scenario_dqo_tx_multiseg(void)
{
    rprintf("scenario_dqo_tx_multiseg\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);

    struct pbuf *p = make_chain(3, 200);     /* 3 segments */
    u16 tag = send_pkt(tx, adapter, p);
    CHECK(tx->head == 4, "ctx + 3 pkt descs written, got %d", tx->head);
    CHECK(tx->seg_counts[tag] == 4, "4 descriptors recorded for the tag");
    CHECK(tx->pending[tag] == p, "chain held pending in RDA");

    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    CHECK(tx->desc_tail == 4, "all 4 descriptors retired");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "tag returned");

    pbuf_free(p);
    CHECK(pbufs_live == live_before, "multi-seg chain fully freed");
}

/* Scenario 22: GQI-RDA TX multi-segment packet (pkt + seg descriptors,
 * each segment slot holds its own pbuf reference). */
static void scenario_gqi_tx_multiseg(void)
{
    rprintf("scenario_gqi_tx_multiseg\n");
    gve adapter = make_adapter_gqi(true);
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    struct pbuf *p = make_chain(3, 200);
    err_t e = adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "gqi multi-seg linkoutput ok");
    CHECK(tx->head == 3, "pkt + 2 seg descriptors written, got %d", tx->head);
    CHECK(tx->pending[0] == p && tx->pending[1] == p->next, "chain segments pending");

    gqi_dev_tx_complete_all(adapter, tx);
    run_tx_gqi_cleanup(tx);
    CHECK(tx->tail == tx->head, "all segments retired");

    pbuf_free(p);
    CHECK(pbufs_live == live_before, "no leak across segment refs");
}

/* Scenario 23: TX backpressure — fill the ring until the queue stops, then
 * a completion lets a queued packet through (queue_wakeup). */
static void scenario_dqo_tx_backpressure(void)
{
    rprintf("scenario_dqo_tx_backpressure\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 16);            /* small ring */
    int live_before = pbufs_live;

    /* send (without completing) until the queue stops accepting */
    int sent = 0;
    struct pbuf *kept[32];
    while (tx->running && sent < 32) {
        struct pbuf *p = make_pkt(64);
        kept[sent++] = p;
        adapter->ndev.n.state = adapter;
        gve_linkoutput_dqo(&adapter->ndev.n, p);
    }
    CHECK(!tx->running, "queue stopped under backpressure");
    CHECK(tx->tx_stats.queue_stop >= 1, "queue_stop counted");
    CHECK(!queue_empty(tx->br), "a packet is held in the software queue");

    /* complete the outstanding packets, then kick the drain */
    for (u32 t = tx->tags_ntu; t != tx->tags_ntc; t++) { }   /* (no-op) */
    /* complete in submission order via the descriptor EOP tags */
    u32 done = 0;
    while (tx->desc_tail != tx->head && done < 64) {
        u16 tag = tx->desc[(tx->desc_tail + 1) & tx->mask].compl_tag;
        if (tx->seg_counts[tag]) {
            dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
            run_cleanup(tx);
        } else {
            run_cleanup(tx);
        }
        done++;
    }
    apply((thunk)&tx->enqueue_task);         /* wakeup + drain the held pkt */
    CHECK(tx->running, "queue resumed after completions");
    CHECK(tx->tx_stats.queue_wakeup >= 1, "queue_wakeup counted");
    CHECK(queue_empty(tx->br), "software queue drained");

    /* drain everything to balance pbufs */
    while (tx->desc_tail != tx->head) {
        u16 tag = tx->desc[(tx->desc_tail + 1) & tx->mask].compl_tag;
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
    }
    for (int i = 0; i < sent; i++) pbuf_free(kept[i]);
    CHECK(pbufs_live == live_before, "no leak under backpressure");
}

/* ------------------------------------------------------------------ */
/* Full lifecycle: init_gve -> probe -> setup -> watchdog -> reset      */
/* ------------------------------------------------------------------ */

/* Scenario 24: drive the real bring-up end to end, then fire the watchdog
 * and let it reset.  This is the only scenario that runs gve_main.c's
 * probe/setup/watchdog/reset (their closures can only be initialised by the
 * driver's own lifecycle, not from the harness). */
static void scenario_lifecycle(void)
{
    rprintf("scenario_lifecycle\n");

    /* device presents a DQO-RDA option, 8 max queues, plenty of MSI-X */
    g_desc_nopts = 1;
    g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8;
    g_msix = 64;
    int saved_tp = total_processors;
    total_processors = 2;
    g_adminq = NULL;

    /* init_gve registers the probe; apply it with a fake gVNIC device */
    init_gve((kernel_heaps)0);
    CHECK(g_probe != 0, "init_gve registered a probe");
    boolean ok = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    CHECK(ok, "probe matched and brought the device up to netif_add");

    gve adapter = g_life_netif->state;
    CHECK(adapter->dqo && !adapter->dqo_qpl, "negotiated DQO-RDA");

    /* net.c applies the setup closure once the config tuple is available */
    boolean up = apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    CHECK(up, "setup completed (queues, interrupts, RSS, watchdog)");
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1, "DEVICE_RUNNING set");
    CHECK(adapter->num_queues == 2, "queue count capped by cpus (2), got %d",
          adapter->num_queues);

    /* a healthy tick must NOT reset */
    u64 wd0 = adapter->dev_stats.wd_expired;
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(adapter->dev_stats.wd_expired == wd0, "healthy watchdog tick: no reset");

    /* a MISS that never reinjects: the watchdog must reset the adapter */
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    tx->miss_times[5] = now(CLOCK_ID_MONOTONIC) -
                        milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    u64 wd_before = adapter->dev_stats.wd_expired;

    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);

    CHECK(adapter->dev_stats.wd_expired == wd_before + 1,
          "watchdog detected the stuck queue and counted a reset");
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1,
          "adapter is RUNNING again after the reset recreated the queues");
    CHECK(!adapter->tx_dqo[0].stuck, "recreated queue is not stuck");

    total_processors = saved_tp;
}

/* Scenario 25: GQI-QPL lifecycle — the no-option fallback registers page
 * lists at create; an explicit reset unregisters and recreates them. */
static void scenario_lifecycle_gqi_qpl(void)
{
    rprintf("scenario_lifecycle_gqi_qpl\n");
    g_desc_nopts = 0;                 /* no options -> GQI-QPL fallback */
    g_max_tx = g_max_rx = 8;
    g_msix = 64;
    int saved_tp = total_processors;
    total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;

    init_gve((kernel_heaps)0);
    boolean ok = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    CHECK(ok, "gqi-qpl probe up to netif_add");
    gve adapter = g_life_netif->state;
    CHECK(!adapter->dqo && !adapter->raw_addressing, "GQI-QPL fallback selected");

    boolean up = apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    CHECK(up, "gqi-qpl setup: page lists registered, queues created");
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1, "running");

    /* explicit reset: teardown unregisters the page lists, recreate
     * re-registers them — exercise the QPL teardown/recreate path. */
    gve_trigger_reset(adapter);
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1,
          "running again after the QPL reset");
    CHECK(!((adapter->flags >> GVE_FLAG_RESETTING) & 1), "reset flag cleared");

    total_processors = saved_tp;
}

/* complete and retire every outstanding single-segment packet on a DQO TX
 * queue (re-points the device completion ring at this queue first). */
static void drain_tx_dqo_all(gve_tx_dqo_queue tx)
{
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;
    while (tx->desc_tail != tx->head) {
        u16 tag = tx->desc[(tx->desc_tail + 1) & tx->mask].compl_tag;
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
    }
}

/* Scenario 26: per-CPU TX queue dispatch — a packet from CPU n goes to
 * queue n % num_queues, and the queues stay independent (own tags). */
static void scenario_multiqueue_dispatch(void)
{
    rprintf("scenario_multiqueue_dispatch\n");
    gve adapter = make_adapter();
    adapter->num_queues = 4;
    for (int q = 0; q < 4; q++)
        make_tx_dqo(adapter, &adapter->tx_dqo[q], 256);
    int live_before = pbufs_live;

    struct pbuf *kept[8];
    for (int cpu = 0; cpu < 8; cpu++) {
        set_cpu(cpu);
        struct pbuf *p = make_pkt(64);
        kept[cpu] = p;
        u32 q = cpu % 4;
        u32 head_before = adapter->tx_dqo[q].head;
        gve_linkoutput_dqo(&adapter->ndev.n, p);
        CHECK(adapter->tx_dqo[q].head == head_before + 2,
              "cpu %d -> queue %d (head advanced)", cpu, q);
    }
    set_cpu(0);
    for (int q = 0; q < 4; q++)
        CHECK(adapter->tx_dqo[q].head == 4,
              "queue %d received exactly 2 packets, got %d",
              q, adapter->tx_dqo[q].head);
    /* isolation: each queue used its own tag pool (tags 0 and 1) */
    for (int q = 0; q < 4; q++)
        CHECK(adapter->tx_dqo[q].tags_ntu == 2, "queue %d took 2 tags", q);

    for (int q = 0; q < 4; q++)
        drain_tx_dqo_all(&adapter->tx_dqo[q]);
    for (int cpu = 0; cpu < 8; cpu++)
        pbuf_free(kept[cpu]);
    CHECK(pbufs_live == live_before, "no leak across queues");
}

/* Scenario 27: the RSS indirection table is built round-robin over the RX
 * queues (the driver's contribution to multi-queue RX; the device's actual
 * Toeplitz steering is a hardware behaviour, measured on real GCP HW). */
static void scenario_multiqueue_rss(void)
{
    rprintf("scenario_multiqueue_rss\n");
    gve adapter = make_adapter_common();
    adapter->contiguous = contig_heap();
    adapter->num_queues = 6;
    adapter->rss_supported = true;
    adapter->adminq = allocate(gh, PAGESIZE);
    adapter->adminq_mask = PAGESIZE / sizeof(struct gve_adminq_command) - 1;
    adapter->adminq_head = 0;
    adapter->adminq_running = true;
    adapter->reg_bar.vaddr = pointer_from_u64(0x1000);
    g_reg_bar = &adapter->reg_bar;
    g_adminq = adapter->adminq;
    g_adminq_mask = adapter->adminq_mask;
    g_evt_cnt = 0; g_dev_cons = 0;
    g_rss_lut_size = 0;

    boolean ok = gve_configure_rss(adapter);
    CHECK(ok, "configure_rss succeeded");
    CHECK(g_rss_lut_size == GVE_RSS_INDIR_SIZE, "LUT size %d", GVE_RSS_INDIR_SIZE);
    boolean roundrobin = true;
    for (int i = 0; i < g_rss_lut_size; i++)
        if (g_rss_lut[i] != (u32)(i % 6)) roundrobin = false;
    CHECK(roundrobin, "LUT spreads round-robin over the 6 RX queues");
}

/* Scenario 28: GQI RX error and drop-to-EOP paths. */
static void scenario_gqi_rx_errors(void)
{
    rprintf("scenario_gqi_rx_errors\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    int delivered_before = rx_delivered;

    /* single-buffer error packet -> dropped */
    gqi_dev_rx_complete(rx, 100, GVE_RXF_ERR);
    /* errored fragment mid-chain -> drop the rest to EOP */
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_ERR | GVE_RXF_PKT_CONT);
    gqi_dev_rx_complete(rx, 600, 0);                /* EOP of dropped chain */
    /* a clean packet still delivered afterwards */
    gqi_dev_rx_complete(rx, 120, 0);
    apply((thunk)&rx->service);

    CHECK(rx_delivered == delivered_before + 1, "only the clean packet delivered");
    CHECK(rx->rx_stats.rx_dropped >= 2, "errored packets counted dropped");
    CHECK(!rx->drop_pkt, "drop state cleared at EOP");
}

/* Scenario 30: GQI-QPL TX byte-FIFO wrap (qpl_head wraps around qpl_size). */
static void scenario_gqi_qpl_wrap(void)
{
    rprintf("scenario_gqi_qpl_wrap\n");
    gve adapter = make_adapter_gqi(false);     /* QPL */
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    /* send enough bytes (large packets) to wrap the QPL byte FIFO twice */
    u32 sent = 0;
    for (int i = 0; i < 4 * (int)(tx->qpl_size / 2048); i++) {
        struct pbuf *p = make_pkt(2000);
        adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
        gqi_dev_tx_complete_all(adapter, tx);
        run_tx_gqi_cleanup(tx);
        pbuf_free(p);            /* lwIP's ref (QPL freed the driver's inline) */
        sent++;
    }
    CHECK(sent > 0 && tx->qpl_head < tx->qpl_size, "qpl_head wrapped and stayed in range");
    CHECK(tx->qpl_used == 0, "all QPL bytes released after completions");
    CHECK(pbufs_live == live_before, "no leak across the QPL wrap");
}

/* Scenario 31: GQI TX backpressure (ring fills, queue stops, then resumes). */
static void scenario_gqi_tx_backpressure(void)
{
    rprintf("scenario_gqi_tx_backpressure\n");
    gve adapter = make_adapter_gqi(true);
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 16);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    struct pbuf *kept[64]; int n = 0;
    while (tx->running && n < 64) {
        struct pbuf *p = make_pkt(64);
        kept[n++] = p;
        adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    }
    CHECK(!tx->running, "GQI queue stopped under backpressure");
    CHECK(tx->tx_stats.queue_stop >= 1, "queue_stop counted");

    gqi_dev_tx_complete_all(adapter, tx);       /* complete what's posted */
    apply((thunk)&tx->enqueue_task);            /* wakeup + drain held pkt */
    CHECK(tx->running, "GQI queue resumed");
    CHECK(tx->tx_stats.queue_wakeup >= 1, "queue_wakeup counted");

    /* drain fully */
    while (tx->tail != tx->head) {
        gqi_dev_tx_complete_all(adapter, tx);
        apply((thunk)&tx->enqueue_task);
    }
    for (int i = 0; i < n; i++) pbuf_free(kept[i]);
    CHECK(pbufs_live == live_before, "no leak (gqi backpressure)");
}

/* Bring an adapter up through the real lifecycle and return it. */
static gve bring_up(u16 opt, int ncpu)
{
    g_desc_nopts = opt ? 1 : 0;
    g_desc_opts[0] = opt;
    g_max_tx = g_max_rx = 8;
    g_msix = 64; g_msix_avail = 64; g_msix_setup_fail_after = -1;
    msix_state_reset();
    total_processors = ncpu;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    gve adapter = g_life_netif->state;
    apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    return adapter;
}

/* Scenario 32: management interrupt (link up/down, device-requested reset)
 * and the RX interrupt trampoline. */
static void scenario_main_irqs(void)
{
    rprintf("scenario_main_irqs\n");
    int saved_tp = total_processors;
    gve adapter = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 2);
    struct netif *nif = &adapter->ndev.n;

    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;       /* link up */
    apply((thunk)&adapter->mgmt_irq_handler);
    CHECK(nif->flags & NETIF_FLAG_LINK_UP, "mgmt IRQ brought the link up");
    CHECK(nif->flags & NETIF_FLAG_UP, "link state does not disturb the UP fence");

    g_dev_status = 0;                                   /* link down */
    apply((thunk)&adapter->mgmt_irq_handler);
    CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "mgmt IRQ took the link down");
    CHECK(nif->flags & NETIF_FLAG_UP,
          "link down must not clear the datapath fence (NETIF_FLAG_UP)");

    /* device-requested reset (live migration): mgmt IRQ schedules a reset */
    g_dev_status = GVE_DEVICE_STATUS_RESET;
    apply((thunk)&adapter->mgmt_irq_handler);
    g_dev_status = 0;
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1,
          "running again after a device-requested reset");

    /* RX interrupt trampoline marks first_interrupt and runs the service */
    adapter->rx_dqo[0].first_interrupt = false;
    apply((thunk)&adapter->rx_dqo[0].irq_handler);
    CHECK(adapter->rx_dqo[0].first_interrupt, "RX IRQ set first_interrupt");

    total_processors = saved_tp;
}

/* Scenario 33: the GQI watchdog branch (a healthy tick on a GQI adapter). */
static void scenario_gqi_watchdog(void)
{
    rprintf("scenario_gqi_watchdog\n");
    int saved_tp = total_processors;
    gve adapter = bring_up(0, 1);          /* GQI-QPL fallback, 1 queue */
    CHECK(!adapter->dqo, "GQI adapter for the GQI watchdog path");
    u64 wd0 = adapter->dev_stats.wd_expired;
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(adapter->dev_stats.wd_expired == wd0, "healthy GQI watchdog: no reset");

    /* The tick above scanned an empty TX queue, so it could not have gone
     * wrong.  Repeat it with a packet in flight whose stamp is recent: the
     * scan must look at it (stamp still set) and leave it alone. */
    gve_tx_queue gtx = &adapter->tx[0];
    int live_before = pbufs_live;
    struct pbuf *gp = make_pkt(64);
    adapter->ndev.n.linkoutput(&adapter->ndev.n, gp);
    CHECK(gtx->head == 1 && gtx->tx_timestamps[0] != 0,
          "a packet is in flight with a submit stamp");
    adapter->next_monitored_tx_qid = 0;
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(adapter->dev_stats.wd_expired == wd0 && !gtx->stuck,
          "in-flight packet within the deadline is not stuck");
    CHECK(gtx->tx_timestamps[0] != 0 && gtx->tail == 0,
          "the healthy tick left the in-flight packet untouched");
    gqi_dev_tx_complete_all(adapter, gtx);
    run_tx_gqi_cleanup(gtx);
    CHECK(gtx->tail == gtx->head && gtx->tx_timestamps[0] == 0,
          "completion retires the packet and clears its stamp");
    pbuf_free(gp);
    CHECK(pbufs_live == live_before, "no leak (gqi watchdog)");

    /* GQI RX interrupt trampoline: marks first_interrupt, runs the service. */
    adapter->rx[0].first_interrupt = false;
    apply((thunk)&adapter->rx[0].irq_handler);
    CHECK(adapter->rx[0].first_interrupt, "GQI RX IRQ set first_interrupt");

    total_processors = saved_tp;
}

/* Scenario 34: watchdog stuck-TX and no-RX-interrupt detection. */
static void scenario_watchdog_detect(void)
{
    rprintf("scenario_watchdog_detect\n");
    int saved_tp = total_processors;

    /* no-interrupt RX: a non-empty completion ring with first_interrupt
     * never set makes the watchdog count missed interrupts. */
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    u32 slot = rx->compl_head & rx->mask;
    rx->compl_ring[slot].pkt_len_gen =
        rx->expected_gen ? GVE_DQO_RX_GEN : 0;     /* CQ appears non-empty */
    for (int t = 0; t < GVE_MAX_NO_INTERRUPT_ITERATIONS; t++) {
        rx->first_interrupt = false;
        a->next_monitored_tx_qid = 0;
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    }
    CHECK(rx->no_interrupt_event_cnt >= 2, "watchdog counted missed RX interrupts");

    /* stuck-TX: more than the threshold of packets timed out -> reset. */
    gve b = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &b->tx_dqo[0];
    timestamp old = now(CLOCK_ID_MONOTONIC) - milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (int i = 0; i <= GVE_TX_STUCK_THRESHOLD + 1; i++)
        tx->tx_timestamps[i] = old;
    u64 wd0 = b->dev_stats.wd_expired;
    b->next_monitored_tx_qid = 0;
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    CHECK(b->dev_stats.wd_expired == wd0 + 1, "stuck-TX threshold -> reset");

    total_processors = saved_tp;
}

/* Bring an adapter through probe (describe) + queue-count + cfg-resources,
 * stopping BEFORE setup_queues so a failing heap can be injected there. */
static gve bring_up_to_cfg(u16 opt, int ncpu)
{
    g_desc_nopts = opt ? 1 : 0;
    g_desc_opts[0] = opt;
    g_max_tx = g_max_rx = 8;
    g_msix = 64;
    total_processors = ncpu;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    gve adapter = g_life_netif->state;
    adapter->num_queues = gve_calc_num_queues(adapter, (tuple)0);
    gve_cfg_device_resources(adapter);
    return adapter;
}

/* Scenario 35: queue setup under allocation failure — the create-queue
 * error cascades and the ring-size backoff (the driver halves and retries
 * down to GVE_MIN_RING_SIZE, then gives up). */
static void scenario_setup_alloc_fail(void)
{
    rprintf("scenario_setup_alloc_fail\n");
    int saved_tp = total_processors;

    gve a = bring_up_to_cfg(GVE_DEV_OPT_ID_DQO_RDA, 2);
    a->contiguous = fail_heap();
    a->general = fail_heap();
    g_alloc_fail_after = 6;            /* fail mid first-queue create */
    CHECK(!gve_setup_queues(a), "DQO setup fails (early alloc failure)");
    g_alloc_fail_after = 20;           /* create one queue, fail the next */
    CHECK(!gve_setup_queues(a), "DQO setup fails (inter-queue failure)");
    g_alloc_fail_after = -1;
    a->contiguous = contig_heap(); a->general = gh;

    gve b = bring_up_to_cfg(0, 1);     /* GQI-QPL fallback */
    b->contiguous = fail_heap();
    b->general = fail_heap();
    g_alloc_fail_after = 4;
    CHECK(!gve_setup_queues(b), "GQI-QPL setup fails under alloc failure");
    g_alloc_fail_after = -1;
    b->contiguous = contig_heap(); b->general = gh;

    /* Failed reset: a full adapter is reset, but the re-create allocation
     * fails (cfg succeeds, setup_queues does not), so the reset takes its
     * failure epilogue — DEVICE_RUNNING cleared, RESETTING/ONGOING_RESET
     * left set (the adapter is dead until restart). */
    gve c = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    c->contiguous = fail_heap();
    c->general = fail_heap();
    g_alloc_fail_after = 8;            /* cfg+ptype pass, setup_queues fails */
    /* a link event that met the lock while the reset ran: the failure
     * epilogue releases through gve_global_unlock, which consumes the flag */
    atomic_test_and_set_bit(&c->flags, GVE_FLAG_LINK_DIRTY);
    sched_reset();
    gve_trigger_reset(c);              /* async_apply_bh runs synchronously */
    g_alloc_fail_after = -1;
    c->contiguous = contig_heap(); c->general = gh;
    CHECK(!(c->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "failed reset clears DEVICE_RUNNING");
    CHECK(c->flags & (1ULL << GVE_FLAG_ONGOING_RESET),
          "failed reset leaves ONGOING_RESET set (adapter dead)");
    CHECK(sched_log_has((thunk)&c->link_task),
          "the failed reset's unlock re-queued the link task");

    total_processors = saved_tp;
}

/* Bring an adapter through probe (gve_init: describe) only, so the netif
 * setup closure can be applied by hand with failures injected. */
static gve bring_up_probe_only(u16 opt, int ncpu)
{
    g_desc_nopts = opt ? 1 : 0;
    g_desc_opts[0] = opt;
    g_max_tx = g_max_rx = 8;
    g_msix = 64; g_msix_avail = 64; g_msix_setup_fail_after = -1;
    msix_state_reset();
    total_processors = ncpu;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    return g_life_netif->state;
}

/* Scenario 35b: gve_setup failure paths — cfg failure, interrupt-init
 * failure (too few vectors, mgmt/RX MSI-X setup failure), queue setup
 * failure (the err_intr deinit path), plus the success tail with the link
 * up and a device-requested reset caught during bring-up. */
static void scenario_setup_failpaths(void)
{
    rprintf("scenario_setup_failpaths\n");
    int saved_tp = total_processors;
    u32 saved_status = g_dev_status;

    /* cfg fails: the device rejects CONFIGURE_DEVICE_RESOURCES (covers the
     * cfg cleanup path that deallocates both arrays). */
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    CHECK(!apply((netif_dev_setup)&a->ndev.setup, (tuple)0),
          "setup fails when the device rejects cfg-resources");
    g_adminq_fail_op = 0;

    /* too few MSI-X vectors. */
    gve b = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_msix_avail = 2;                  /* need 2*nq+1 = 3 */
    CHECK(!apply((netif_dev_setup)&b->ndev.setup, (tuple)0),
          "setup fails with too few MSI-X vectors");
    g_msix_avail = 64;
    CHECK(!g_msix_enabled,
          "MSI-X still enabled after setup gave up for lack of vectors");

    /* mgmt MSI-X setup fails (first pci_setup_msix call). */
    gve c = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_msix_setup_fail_after = 0;
    CHECK(!apply((netif_dev_setup)&c->ndev.setup, (tuple)0),
          "setup fails when mgmt MSI-X setup fails");
    g_msix_setup_fail_after = -1;

    /* mgmt MSI-X failure must not tear down anything: nothing was set up. */
    CHECK(g_msix_unbalanced_teardown == 0,
          "mgmt MSI-X failure tore down %d slot(s) never configured",
          g_msix_unbalanced_teardown);
    CHECK(!g_msix_enabled, "MSI-X still enabled after a mgmt setup failure");

    /* RX MSI-X setup fails (mgmt ok, first RX slot fails -> teardown). */
    gve d = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_msix_setup_fail_after = 1;
    CHECK(!apply((netif_dev_setup)&d->ndev.setup, (tuple)0),
          "setup fails when RX MSI-X setup fails");
    g_msix_setup_fail_after = -1;

    /* The error path must tear down only the slots it actually configured.
     * On real nanos pci_teardown_msix of an untouched MSI-X entry reads
     * vector 0 and unregister_interrupt(0) calls halt() — so an over-broad
     * teardown loop turns a recoverable vector shortage into a kernel panic.
     * ENA's invariant: on partial failure ena_request_io_irq returns and the
     * caller does NOT call ena_free_io_irq (ena.c:1350-1353, 1403); it leaks
     * the requested vectors rather than touching an unset slot. */
    CHECK(g_msix_unbalanced_teardown == 0,
          "RX MSI-X failure tore down %d slot(s) that were never configured",
          g_msix_unbalanced_teardown);
    CHECK(!g_msix_enabled, "MSI-X still enabled after an RX setup failure");

    /* the watchdog's bitmap is the first allocation of setup: its failure
     * must fail the setup (and leave nothing behind), not continue with an
     * unusable bitmap. */
    gve w = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    w->general = fail_heap();
    g_alloc_fail_once = 1;
    CHECK(!apply((netif_dev_setup)&w->ndev.setup, (tuple)0),
          "setup fails when the watchdog bitmap cannot be allocated");
    g_alloc_fail_once = 0;
    w->general = gh;
    CHECK(w->wd_seen == NULL && w->wd_seen_words == 0,
          "no watchdog bitmap left behind by the failed setup");

    /* a failed setup frees the software TX rings it created (nothing can
     * send yet); the RX create fails after every TX queue exists. */
    gve r = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_adminq_fail_op = GVE_ADMINQ_CREATE_RX_QUEUE;
    CHECK(!apply((netif_dev_setup)&r->ndev.setup, (tuple)0),
          "setup fails when RX queue creation is rejected");
    g_adminq_fail_op = 0;
    CHECK(r->tx_dqo[0].br == NULL,
          "the failed setup left a software TX ring behind");
    /* the netif was UP from netif_add: a send after the failed setup must
     * return before it touches the (freed) ring. */
    CHECK(!gve_netif_up(&r->ndev.n), "the failed setup left NETIF_FLAG_UP set");
    gve_setup_linkoutput(r, &r->ndev.n);
    struct pbuf *rp = make_pkt(64);
    r->ndev.n.linkoutput(&r->ndev.n, rp);
    pbuf_free(rp);

    /* queue setup fails after interrupts are up -> err_intr deinit path. */
    gve e = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    e->contiguous = fail_heap(); e->general = fail_heap();
    g_alloc_fail_after = 13;           /* bitmap+cfg+ptype pass, queues fail */
    CHECK(!apply((netif_dev_setup)&e->ndev.setup, (tuple)0),
          "setup fails at queue creation (deinit interrupts path)");
    g_alloc_fail_after = -1; e->contiguous = contig_heap(); e->general = gh;

    /* success tail: link up and a device-requested reset during setup. */
    gve f = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS | GVE_DEVICE_STATUS_RESET;
    boolean ok = apply((netif_dev_setup)&f->ndev.setup, (tuple)0);
    g_dev_status = saved_status;
    CHECK(ok, "setup succeeds with link up + device-requested reset");
    CHECK(f->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "device-requested-reset-during-setup recovered");

    total_processors = saved_tp;
}

/* Scenario 36: watchdog branches not reached by the healthy/stuck DQO
 * cases — the per-tick TX wakeup and RX empty-ring kicks, the
 * first_interrupt-seen reset, the GQI stuck-TX and no-interrupt resets, and
 * the DQO miss-reinject timeout that frees the pbuf and resets. */
static void scenario_watchdog_branches(void)
{
    rprintf("scenario_watchdog_branches\n");
    int saved_tp = total_processors;
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);

    /* DQO healthy tick: TX wakeup (full ring free, not running), RX
     * empty-ring kick, and the first_interrupt-seen branch — no reset. */
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue atx = &a->tx_dqo[0];
    gve_rx_dqo_queue arx = &a->rx_dqo[0];
    atx->running = false; atx->stuck = false;
    atx->head = atx->desc_tail = 0;
    arx->first_interrupt = true;
    arx->empty_rx_queue = 3;
    u64 er0 = arx->rx_stats.empty_rx_ring, wd0 = a->dev_stats.wd_expired;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->dev_stats.wd_expired == wd0, "DQO healthy watchdog: no reset");
    CHECK(arx->rx_stats.empty_rx_ring == er0 + 1, "DQO watchdog empty-ring kick");
    CHECK(arx->empty_rx_queue == 0 && !arx->first_interrupt,
          "DQO watchdog cleared empty/first-interrupt state");

    /* GQI healthy tick: same wakeup + empty-ring branches. */
    gve b = bring_up(0, 1);
    gve_tx_queue btx = &b->tx[0];
    gve_rx_queue brx = &b->rx[0];
    btx->running = false; btx->stuck = false; btx->head = 0;
    b->event_counters[btx->event_counter_idx] = htobe32(0);
    brx->first_interrupt = true;
    brx->empty_rx_queue = 3;
    u64 ber0 = brx->rx_stats.empty_rx_ring, bwd0 = b->dev_stats.wd_expired;
    b->next_monitored_tx_qid = 0;
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    CHECK(b->dev_stats.wd_expired == bwd0, "GQI healthy watchdog: no reset");
    CHECK(brx->rx_stats.empty_rx_ring == ber0 + 1, "GQI watchdog empty-ring kick");

    /* GQI stuck-TX over threshold -> reset. */
    gve c = bring_up(0, 1);
    gve_tx_queue ctx = &c->tx[0];
    ctx->tail = 0; ctx->head = GVE_TX_STUCK_THRESHOLD + 2;
    for (u32 i = 0; i < ctx->head; i++)
        ctx->tx_timestamps[i & ctx->mask] = old;
    u64 cwd0 = c->dev_stats.wd_expired;
    c->next_monitored_tx_qid = 0;
    apply((timer_handler)&c->watchdog_task, (u64)0, (u64)1);
    CHECK(c->dev_stats.wd_expired == cwd0 + 1, "GQI stuck-TX threshold -> reset");

    /* DQO miss-reinject timeout: a MISS that never got a REINJECT within
     * the deadline frees the held pbuf and resets. */
    gve d = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue dtx = &d->tx_dqo[0];
    /* A real packet whose MISS the device really posted (an earlier revision
     * stamped a tag nothing had ever sent, which no completion path could
     * have produced). */
    struct pbuf *dp = make_pkt(100);
    u16 dtag = send_pkt(dtx, d, dp);
    the_dev.tx_compl = dtx->compl;
    the_dev.tx_compl_mask = dtx->mask;
    the_dev.tx_compl_tail = dtx->compl_head;
    the_dev.tx_compl_gen = dtx->expected_gen;
    dqo_dev_complete_pkt(&the_dev, dtag, GVE_DQO_COMPL_TYPE_MISS);
    run_cleanup(dtx);
    CHECK(dtx->miss_times[dtag] != 0 && dtx->pending[dtag] == dp,
          "the MISS was recorded against the in-flight packet");
    dtx->miss_times[dtag] = old;
    u64 dwd0 = d->dev_stats.wd_expired;
    d->next_monitored_tx_qid = 0;
    apply((timer_handler)&d->watchdog_task, (u64)0, (u64)1);
    CHECK(d->dev_stats.wd_expired == dwd0 + 1, "DQO miss timeout -> reset");
    CHECK(dtx->miss_times[dtag] == 0 && dtx->seg_counts[dtag] == 0,
          "the reset left no miss state behind");
    CHECK(dp->ref == 1,
          "the reset released the driver's reference on the missed packet "
          "(ref %d)", (int)dp->ref);
    pbuf_free(dp);

    /* DQO no-interrupt: ticking past GVE_MAX_NO_INTERRUPT_ITERATIONS with a
     * non-empty CQ and no first_interrupt triggers a reset (and recovers). */
    gve e = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_rx_dqo_queue erx = &e->rx_dqo[0];
    for (int t = 0; t <= GVE_MAX_NO_INTERRUPT_ITERATIONS; t++) {
        erx->first_interrupt = false;
        u32 slot = erx->compl_head & erx->mask;
        erx->compl_ring[slot].pkt_len_gen = erx->expected_gen ? GVE_DQO_RX_GEN : 0;
        e->next_monitored_tx_qid = 0;
        apply((timer_handler)&e->watchdog_task, (u64)0, (u64)1);
    }
    CHECK(e->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "DQO no-interrupt watchdog reset and recovered");

    /* GQI no-interrupt: event counter past tail, no first_interrupt. */
    gve f = bring_up(0, 1);
    gve_rx_queue frx = &f->rx[0];
    for (int t = 0; t <= GVE_MAX_NO_INTERRUPT_ITERATIONS; t++) {
        frx->first_interrupt = false;
        f->event_counters[frx->event_counter_idx] = htobe32(frx->tail + 1);
        f->next_monitored_tx_qid = 0;
        apply((timer_handler)&f->watchdog_task, (u64)0, (u64)1);
    }
    CHECK(f->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "GQI no-interrupt watchdog reset and recovered");

    total_processors = saved_tp;
}

/* Scenario 37: DQO TX completions whose tag is not in flight — the
 * alternate-miss, MISS and REINJECT encodings each count a bad tag and are
 * skipped without a reset (the trust-line fix; the PKT-stale encoding is
 * covered by scenario_tx_stale_tag). */
static void scenario_tx_stale_types(void)
{
    rprintf("scenario_tx_stale_types\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    u64 reset_before = (adapter->flags >> GVE_FLAG_RESETTING) & 1;
    u16 free_tag = 200;                /* nothing was ever sent on this tag */

    dqo_dev_complete_pkt(&the_dev, free_tag | GVE_DQO_ALT_MISS_COMPL_BIT,
                         GVE_DQO_COMPL_TYPE_PKT);     /* alt-miss, stale */
    dqo_dev_complete_pkt(&the_dev, free_tag, GVE_DQO_COMPL_TYPE_MISS);
    dqo_dev_complete_pkt(&the_dev, free_tag, GVE_DQO_COMPL_TYPE_REINJECT);
    run_cleanup(tx);

    CHECK(tx->tx_stats.bad_compl_tag == 3, "three stale-type tags counted");
    CHECK(tx->compl_head == 3, "ring cursor advanced past all three");
    CHECK(((adapter->flags >> GVE_FLAG_RESETTING) & 1) == reset_before,
          "no reset for stale alt-miss/miss/reinject completions");
}

/* Scenario 38: more than GVE_TX_DOORBELL_BATCH packets drained in one pass
 * cross the mid-batch doorbell write (then the tail doorbell), for both DQO
 * and GQI. */
static void scenario_tx_doorbell_batch(void)
{
    rprintf("scenario_tx_doorbell_batch\n");
    const int N = GVE_TX_DOORBELL_BATCH + 1;   /* 65: forces a mid-batch ring */

    /* DQO-RDA. */
    {
        gve adapter = make_adapter();
        gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
        make_tx_dqo(adapter, tx, 256);
        int live_before = pbufs_live;
        struct pbuf *pkts[N];
        for (int i = 0; i < N; i++) {
            pkts[i] = make_pkt(64);
            pbuf_ref(pkts[i]);              /* the ref linkoutput would take */
            enqueue(tx->br, pkts[i]);
        }
        apply((thunk)&tx->enqueue_task);   /* one drain of all N packets */
        CHECK(tx->tx_stats.doorbells >= 2, "DQO drain rang a mid-batch + tail doorbell");
        CHECK(tx->tx_stats.cnt == (u64)N, "DQO drained all %d packets", N);
        for (u16 t = 0; t <= tx->mask; t++)
            if (tx->seg_counts[t])
                dqo_dev_complete_pkt(&the_dev, t, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        for (int i = 0; i < N; i++)
            pbuf_free(pkts[i]);
        CHECK(pbufs_live == live_before, "DQO batch: no pbuf leak");
    }

    /* GQI-RDA. */
    {
        gve adapter = make_adapter_gqi(true);
        gve_tx_queue tx = &adapter->tx[0];
        make_tx_gqi(adapter, tx, 256);
        gve_setup_linkoutput(adapter, &adapter->ndev.n);
        int live_before = pbufs_live;
        struct pbuf *pkts[N];
        for (int i = 0; i < N; i++) {
            pkts[i] = make_pkt(64);
            pbuf_ref(pkts[i]);
            enqueue(tx->br, pkts[i]);
        }
        apply((thunk)&tx->enqueue_task);
        CHECK(tx->tx_stats.doorbells >= 2, "GQI drain rang a mid-batch + tail doorbell");
        CHECK(tx->tx_stats.cnt == (u64)N, "GQI drained all %d packets", N);
        gqi_dev_tx_complete_all(adapter, tx);
        run_tx_gqi_cleanup(tx);
        for (int i = 0; i < N; i++)
            pbuf_free(pkts[i]);
        CHECK(pbufs_live == live_before, "GQI batch: no pbuf leak");
    }
}

/* Scenario 39: linkoutput on a full software TX queue returns ERR_MEM and
 * drops the reference it took (lwIP keeps owning the pbuf), for both DQO
 * and GQI. */
static void scenario_tx_enqueue_full(void)
{
    rprintf("scenario_tx_enqueue_full\n");

    /* DQO. */
    {
        gve adapter = make_adapter();
        gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
        make_tx_dqo(adapter, tx, 256);
        int live_before = pbufs_live;
        while (enqueue(tx->br, (void *)tx)) ;   /* fill to capacity */
        struct pbuf *p = make_pkt(100);
        err_t r = gve_linkoutput_dqo(&adapter->ndev.n, p);
        CHECK(r == ERR_MEM, "DQO linkoutput on a full queue returns ERR_MEM");
        CHECK(p->ref == 1, "DQO linkoutput dropped its own ref on failure");
        pbuf_free(p);
        CHECK(pbufs_live == live_before, "DQO enqueue-full: no pbuf leak");
    }

    /* GQI. */
    {
        gve adapter = make_adapter_gqi(true);
        gve_tx_queue tx = &adapter->tx[0];
        make_tx_gqi(adapter, tx, 256);
        gve_setup_linkoutput(adapter, &adapter->ndev.n);
        int live_before = pbufs_live;
        while (enqueue(tx->br, (void *)tx)) ;
        struct pbuf *p = make_pkt(100);
        err_t r = adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
        CHECK(r == ERR_MEM, "GQI linkoutput on a full queue returns ERR_MEM");
        CHECK(p->ref == 1, "GQI linkoutput dropped its own ref on failure");
        pbuf_free(p);
        CHECK(pbufs_live == live_before, "GQI enqueue-full: no pbuf leak");
    }
}

/* Scenario 40: DQO-RDA RX edge cases — a completion for an unposted buffer
 * (bad_req_id), an error on the second fragment of a started chain (frees
 * the partial chain), a zero-length packet (freed at EOP), and a packet the
 * stack rejects (driver frees it). */
static void scenario_rx_dqo_edge(void)
{
    rprintf("scenario_rx_dqo_edge\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);
    int delivered_before = rx_delivered;
    gve_rx_dqo_fill(rx);

    /* spurious completion: drop the posted pbuf so the slot looks unposted. */
    u16 bid = rx->buf_ring[rx_buf_cursor[rx->idx] & rx->mask].buf_id;
    struct pbuf *lost = rx->pbufs[bid];
    rx->pbufs[bid] = NULL;
    pbuf_free(lost);
    dqo_dev_rx_complete(rx, 100, true, false);
    run_rx_service(rx);
    CHECK(rx->rx_stats.bad_req_id == 1, "unposted buffer counted bad_req_id");

    /* good fragment then an error fragment: the partial chain is freed. */
    dqo_dev_rx_complete(rx, 1400, false, false);   /* frag 1: ctx_head set */
    dqo_dev_rx_complete(rx, 600,  true,  true);    /* frag 2: error at EOP */
    run_rx_service(rx);
    CHECK(rx->ctx_head == NULL, "errored chain tail freed the partial packet");
    CHECK(rx->rx_stats.rx_dropped >= 1, "errored chain counted dropped");

    /* zero-length packet: delivered path frees it (tot_len == 0). */
    int dropped_at = rx_delivered;
    dqo_dev_rx_complete(rx, 0, true, false);
    run_rx_service(rx);
    CHECK(rx_delivered == dropped_at, "zero-length packet not handed to input");

    /* a packet the stack rejects: the driver frees it. */
    int live_before = pbufs_live;
    g_input_err = 1;
    dqo_dev_rx_complete(rx, 120, true, false);
    run_rx_service(rx);
    g_input_err = 0;
    CHECK(rx_delivered == dropped_at + 1, "rejected packet still reached input once");
    CHECK(pbufs_live <= live_before, "driver freed the rejected packet");

    free_rx_dqo(rx);
}

/* Scenario 41: GQI RX edge cases — an error on a started chain (frees the
 * partial), a runt buffer (length <= pad) dropped, a multi-buffer packet
 * whose continuation allocation fails, and a packet the stack rejects. */
static void scenario_rx_gqi_edge(void)
{
    rprintf("scenario_rx_gqi_edge\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);

    /* good first fragment then an error continuation: partial chain freed. */
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);     /* frag 1 -> ctx_head */
    gqi_dev_rx_complete(rx, 600,  GVE_RXF_ERR);          /* frag 2: error EOP */
    apply((thunk)&rx->service);
    CHECK(rx->ctx_head == NULL, "GQI errored continuation freed the partial");

    /* runt buffer: length <= pad is dropped. */
    u64 dropped0 = rx->rx_stats.rx_dropped;
    gqi_dev_rx_complete(rx, 0, 0);                       /* len = pad only */
    apply((thunk)&rx->service);
    CHECK(rx->rx_stats.rx_dropped > dropped0, "runt buffer (<= pad) dropped");

    /* multi-buffer packet whose continuation pbuf_alloc fails. */
    u64 dropped1 = rx->rx_stats.rx_dropped;
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);     /* frag 1 */
    gqi_dev_rx_complete(rx, 600,  0);                    /* frag 2 (final) */
    pbuf_alloc_fail_after = 1;          /* frag 1 copy ok, frag 2 fails */
    apply((thunk)&rx->service);
    pbuf_alloc_fail_after = -1;
    CHECK(rx->rx_stats.rx_dropped > dropped1, "chain dropped on continuation alloc fail");
    CHECK(rx->ctx_head == NULL, "no partial chain left after alloc fail");

    /* a packet the stack rejects: the driver frees it. */
    int delivered_at = rx_delivered;
    g_input_err = 1;
    gqi_dev_rx_complete(rx, 120, 0);
    apply((thunk)&rx->service);
    g_input_err = 0;
    CHECK(rx_delivered == delivered_at + 1, "rejected GQI packet reached input once");
}

/* Scenario 42: DQO-QPL RX drop paths — an error fragment recycles its slot
 * and arms drop-to-EOP (whose subsequent buffers take the QPL recycle
 * branch), and a continuation whose copy-out allocation fails frees the
 * partial chain. */
static void scenario_rx_dqo_qpl_edge(void)
{
    rprintf("scenario_rx_dqo_qpl_edge\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo_mode(adapter, rx, 256, true);    /* DQO-QPL */
    int delivered_before = rx_delivered;
    gve_rx_dqo_fill(rx);

    /* error fragment (!EOP) drops and arms drop_pkt; the following buffer
     * takes the QPL drop-recycle branch; EOP clears the drop. */
    dqo_dev_rx_complete(rx, 1400, false, true);    /* frag 1: error, !EOP */
    dqo_dev_rx_complete(rx, 600,  true,  false);   /* frag 2: recycled, EOP */
    run_rx_service(rx);
    CHECK(rx->drop_pkt == false, "QPL drop-to-EOP cleared at end of packet");
    CHECK(rx->rx_stats.rx_dropped >= 1, "QPL error fragment counted dropped");

    /* good fragment then a continuation whose copy-out alloc fails. */
    u64 dropped1 = rx->rx_stats.rx_dropped;
    dqo_dev_rx_complete(rx, 1400, false, false);   /* frag 1: copied, ctx_head */
    dqo_dev_rx_complete(rx, 600,  true,  false);   /* frag 2: copy will fail */
    pbuf_alloc_fail_after = 1;          /* frag 1 copy ok, frag 2 fails */
    run_rx_service(rx);
    pbuf_alloc_fail_after = -1;
    CHECK(rx->rx_stats.rx_dropped > dropped1, "QPL continuation alloc fail dropped");
    CHECK(rx->ctx_head == NULL, "QPL partial chain freed on alloc fail");

    free_rx_dqo(rx);
}

/* Scenario 43: sweep the allocation-failure point across every queue-create
 * cascade.  Each step fails one allocation deeper than the last (on a fresh
 * adapter), so the create functions' err_after_* cleanup labels are unwound
 * from progressively deeper points until the rings come up.  Covers the
 * TX/RX create-and-destroy error paths for all four queue formats, including
 * the QPL page-list and slot-list allocations. */
static void sweep_setup_fail(u16 opt)
{
    int saved_tp = total_processors;
    boolean reached_success = false;
    for (int k = 0; k < 48 && !reached_success; k++) {
        gve a = bring_up_to_cfg(opt, 1);
        a->contiguous = fail_heap();
        a->general = fail_heap();
        g_alloc_fail_after = k;
        boolean ok = gve_setup_queues(a);
        g_alloc_fail_after = -1;
        a->contiguous = contig_heap(); a->general = gh;
        if (ok)
            reached_success = true;    /* every cascade depth exercised */
        else
            CHECK(!(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
                  "setup-queues failure leaves DEVICE_RUNNING clear (k=%d)", k);
    }
    CHECK(reached_success, "setup-queues sweep reaches a working ring (opt 0x%x)", opt);
    total_processors = saved_tp;
}

static void scenario_setup_fail_sweep(void)
{
    rprintf("scenario_setup_fail_sweep\n");
    sweep_setup_fail(GVE_DEV_OPT_ID_DQO_RDA);
    sweep_setup_fail(GVE_DEV_OPT_ID_DQO_QPL);
    sweep_setup_fail(GVE_DEV_OPT_ID_GQI_RDA);
    sweep_setup_fail(0);                       /* GQI-QPL */
}

/* Full bring-up (probe + setup) advertising an explicit set of device
 * options (so RSS-capable adapters can be built). */
static gve bring_up_opts(const u16 *opts, int n, int ncpu)
{
    g_desc_nopts = n;
    for (int i = 0; i < n; i++)
        g_desc_opts[i] = opts[i];
    g_max_tx = g_max_rx = 8;
    g_msix = 64; g_msix_avail = 64; g_msix_setup_fail_after = -1;
    msix_state_reset();
    total_processors = ncpu;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    gve adapter = g_life_netif->state;
    apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    return adapter;
}

/* Scenario 44: admin-queue command-failure paths — describe failing at
 * probe (the adapter is torn down and no netif added), the ptype-map and
 * RSS commands failing during setup, and cfg/ptype/RSS failing during a
 * reset. */
static void scenario_cmd_failures(void)
{
    rprintf("scenario_cmd_failures\n");
    int saved_tp = total_processors;
    const u16 dqo_rss[] = { GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_RSS_CONFIG };

    /* describe fails -> gve_init returns false -> probe deallocates. */
    g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_adminq_fail_op = GVE_ADMINQ_DESCRIBE_DEVICE;
    g_adminq_pfn_last = 0;
    g_adminq_pfn_writes = 0;
    g_dead_bar = NULL;
    g_dead_bar_access = 0;
    g_rec_nfrees = 0;
    g_contig_override = record_heap();      /* observe the DMA heap's frees */
    init_gve((kernel_heaps)0);
    boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    g_contig_override = NULL;
    g_adminq_fail_op = 0;
    CHECK(!pr, "probe fails when DESCRIBE_DEVICE is rejected");
    CHECK(g_life_netif == 0, "no netif added on describe failure");
    /* The page the device was told to use as its admin queue must not go
     * back to the heap while the device still has its address: the PFN
     * register has to be released (written 0) first, or the device may keep
     * reading and completing commands into freed memory. */
    CHECK(g_adminq_pfn_writes >= 1, "the admin queue address was programmed");
    CHECK(!(was_freed(g_adminq) && g_adminq_pfn_last != 0),
          "admin queue page freed while the device still holds its address "
          "(ADMINQ_PFN last written 0x%x)", g_adminq_pfn_last);
    /* The call site in gve_init err1: the page is released (PFN 0) and
     * freed, and the register BAR is not touched after it is unmapped. */
    CHECK(g_adminq_pfn_last == 0,
          "the admin queue was not released on the describe failure path "
          "(ADMINQ_PFN last written 0x%x)", g_adminq_pfn_last);
    CHECK(was_freed(g_adminq),
          "the admin queue page leaked on the describe failure path");
    CHECK(g_dead_bar_access == 0,
          "register access after the BAR was unmapped (%d)",
          g_dead_bar_access);

    /* Stuck device: ADMINQ_PFN never reads 0, so the page must be kept. */
    g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_adminq_fail_op = GVE_ADMINQ_DESCRIBE_DEVICE;
    g_adminq_pfn_last = 0;
    g_pfn_zero_pending = false;
    g_pfn_hold = -1;
    g_dead_bar = NULL;
    g_dead_bar_access = 0;
    g_rec_nfrees = 0;
    g_contig_override = record_heap();
    init_gve((kernel_heaps)0);
    pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    g_contig_override = NULL;
    g_adminq_fail_op = 0;
    g_pfn_hold = 0;
    g_pfn_zero_pending = false;
    CHECK(!pr, "probe fails when DESCRIBE_DEVICE is rejected (stuck device)");
    CHECK(g_adminq != NULL && !was_freed(g_adminq),
          "the admin queue page was freed although the device never "
          "released it");
    CHECK(g_dead_bar_access == 0,
          "register access after the BAR was unmapped, stuck device (%d)",
          g_dead_bar_access);
    g_adminq_pfn_last = 0;

    /* setup: ptype-map fails (DQO requires it before queues). */
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_adminq_fail_op = GVE_ADMINQ_GET_PTYPE_MAP;
    CHECK(!apply((netif_dev_setup)&a->ndev.setup, (tuple)0),
          "setup fails when GET_PTYPE_MAP is rejected");
    g_adminq_fail_op = 0;

    /* setup: RSS fails — best-effort, setup still succeeds. */
    g_desc_nopts = 2; g_desc_opts[0] = dqo_rss[0]; g_desc_opts[1] = dqo_rss[1];
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    gve b = g_life_netif->state;
    CHECK(b->rss_supported, "RSS option advertised -> rss_supported");
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_RSS;
    CHECK(apply((netif_dev_setup)&b->ndev.setup, (tuple)0),
          "setup still succeeds when RSS config is rejected (best-effort)");
    g_adminq_fail_op = 0;

    /* reset: cfg-resources fails. */
    gve c = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    gve_trigger_reset(c);
    g_adminq_fail_op = 0;
    CHECK(!(c->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "reset with cfg failure leaves the adapter down");

    /* reset: ptype-map fails. */
    gve d = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_adminq_fail_op = GVE_ADMINQ_GET_PTYPE_MAP;
    gve_trigger_reset(d);
    g_adminq_fail_op = 0;
    CHECK(!(d->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "reset with ptype failure leaves the adapter down");

    /* reset: RSS fails — best-effort, reset completes. */
    gve e = bring_up_opts(dqo_rss, 2, 1);
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_RSS;
    gve_trigger_reset(e);
    g_adminq_fail_op = 0;
    CHECK(e->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "reset completes despite RSS config failure");

    total_processors = saved_tp;
}

/* Scenario 45: an admin-queue command that the device never answers times
 * out, marks the queue dead, and makes later commands fast-fail. */
static void scenario_adminq_timeout(void)
{
    rprintf("scenario_adminq_timeout\n");
    int saved_tp = total_processors;

    g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_evt_cnt = 0; g_dev_cons = 0;                     /* fresh device: counter starts at 0 so
                                        * the unanswered command stays behind */
    g_adminq_no_answer = 1;            /* device stops replying */
    init_gve((kernel_heaps)0);
    boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    g_adminq_no_answer = 0;
    CHECK(!pr, "probe fails when the device never answers the admin queue");

    total_processors = saved_tp;
}

/* Scenario 45b: watchdog deadline-scan edges that are NOT a timeout — a DQO
 * miss recorded recently (still within GVE_TX_WATCHDOG_MS) is skipped, not
 * reset; and the GQI stuck scan skips zero (seg-descriptor / already-retired)
 * timestamp slots while a recent packet stamp is below the deadline. */
static void scenario_watchdog_deadline_edges(void)
{
    rprintf("scenario_watchdog_deadline_edges\n");
    int saved_tp = total_processors;
    timestamp recent = now(CLOCK_ID_MONOTONIC);

    /* DQO: a fresh miss within the deadline must not trip a reset. */
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue atx = &a->tx_dqo[0];
    atx->seg_counts[3] = 2;            /* tag 3 in flight */
    atx->miss_times[3] = recent;       /* missed just now (not expired) */
    a->rx_dqo[0].first_interrupt = true;
    a->next_monitored_tx_qid = 0;
    u64 wd0 = a->dev_stats.wd_expired;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->dev_stats.wd_expired == wd0, "DQO recent miss: no reset");
    CHECK(atx->miss_times[3] == recent, "DQO recent miss still pending");

    /* GQI: in-flight packet with a recent pkt stamp and zero seg-slot stamps;
     * the scan skips the zero slots and finds nothing stuck. */
    gve b = bring_up(0, 1);
    gve_tx_queue btx = &b->tx[0];
    btx->tail = 0; btx->head = 3;
    btx->tx_timestamps[0] = recent;    /* packet slot, recent */
    btx->tx_timestamps[1] = 0;         /* seg slot -> skipped */
    btx->tx_timestamps[2] = 0;         /* seg slot -> skipped */
    b->rx[0].first_interrupt = true;
    b->next_monitored_tx_qid = 0;
    u64 bwd0 = b->dev_stats.wd_expired;
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    CHECK(b->dev_stats.wd_expired == bwd0, "GQI recent stamp + seg slots: no reset");
    CHECK(!btx->stuck, "GQI queue not marked stuck");

    total_processors = saved_tp;
}

/* Scenario 46: GQI-QPL multi-segment TX writes the per-segment seg
 * descriptors, and a copy that crosses the QPL byte-FIFO end wraps to the
 * front. */
static void scenario_gqi_qpl_multiseg(void)
{
    rprintf("scenario_gqi_qpl_multiseg\n");
    gve adapter = make_adapter_gqi(false);     /* GQI-QPL */
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    int live_before = pbufs_live;

    /* Push the byte FIFO close to the end so the next copy wraps. */
    tx->qpl_head = tx->qpl_size - 128;
    struct pbuf *p = make_chain(3, 200);       /* 600 bytes, 3 segments */
    err_t e = adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "GQI-QPL multi-seg linkoutput ok");
    CHECK(tx->head == 3, "pkt + 2 seg descriptors written, got %d", tx->head);
    CHECK(tx->qpl_head < tx->qpl_size, "QPL head wrapped and stayed in range");

    gqi_dev_tx_complete_all(adapter, tx);
    run_tx_gqi_cleanup(tx);
    CHECK(tx->tail == tx->head, "all segments retired");
    pbuf_free(p);
    CHECK(pbufs_live == live_before, "no leak across the QPL multi-seg wrap");
}

/* Scenario 47b: GQI RX non-zero-copy fallback.  When a QPL page's pbuf is
 * still held by lwIP, gve_rx_fill posts the buffer at the page's half-way
 * offset instead of recycling the page; gve_rx_service then detects the
 * offset mismatch (qpl_offset != qpl_index * PAGESIZE) and COPIES the payload
 * into a fresh pbuf rather than zero-copying the wrong slot.  The in-order
 * device model cannot make the natural fill->recycle path land a half-page
 * buffer at a reachable ring slot, so this drives the service branch directly
 * with a half-page-offset completion and checks the copied bytes are right. */
static void scenario_gqi_rx_copy_fallback(void)
{
    rprintf("scenario_gqi_rx_copy_fallback\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);

    /* Plant a known payload at the half-way point of QPL page 0 (after the
     * 2-byte pad), and post that buffer's address at ring slot 0. */
    const u16 len = 200;
    u8 *src = (u8 *)h_rx_page(rx, 0) + PAGESIZE / 2 + GVE_RX_PADDING;
    for (u16 i = 0; i < len; i++) src[i] = (u8)(i * 3 + 5);

    rx->qpl_head = 0;
    rx->qpl_available = 0;                 /* qpl_index = 0 */
    rx->tail = 0;
    rx->data[0] = htobe64((rx->rda ? physical_from_virtual(h_rx_page(rx, 0)) : 0) +
                          PAGESIZE / 2);   /* != 0*PAGESIZE */
    rx->desc[0].len = htobe16(len + GVE_RX_PADDING);
    rx->desc[0].flags_seq = 0;             /* single-buffer packet */
    adapter->event_counters[rx->event_counter_idx] = htobe32(1);

    u64 copy0 = rx->rx_stats.rx_copy;
    int delivered0 = rx_delivered;
    g_input_hold = 1; g_last_input = NULL;
    apply((thunk)&rx->service);
    g_input_hold = 0;

    CHECK(rx->rx_stats.rx_copy == copy0 + 1, "fallback took the copy path");
    CHECK(rx_delivered == delivered0 + 1, "the copied packet was delivered");
    CHECK(g_last_input && g_last_input->tot_len == len,
          "copied packet has the right length");
    boolean match = g_last_input != NULL;
    for (u16 i = 0; match && i < len; i++)
        if (((u8 *)g_last_input->payload)[i] != (u8)(i * 3 + 5)) match = false;
    CHECK(match, "copied payload matches the half-page source bytes");
    if (g_last_input) pbuf_free(g_last_input);
}

/* Scenario 47: GQI RX — a runt buffer in the middle of a started chain
 * frees the partial, and a multi-buffer packet the stack rejects is freed
 * by the driver. */
static void scenario_gqi_rx_midchain(void)
{
    rprintf("scenario_gqi_rx_midchain\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);

    /* good first fragment then a runt continuation (length <= pad). */
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);   /* frag 1 -> ctx_head */
    gqi_dev_rx_complete(rx, 0,    GVE_RXF_PKT_CONT);   /* runt continuation */
    gqi_dev_rx_complete(rx, 600,  0);                  /* EOP of the chain */
    apply((thunk)&rx->service);
    CHECK(rx->ctx_head == NULL, "runt continuation freed the partial chain");

    /* a multi-buffer packet the stack rejects: the driver frees the chain. */
    int delivered_at = rx_delivered;
    g_input_err = 1;
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);
    gqi_dev_rx_complete(rx, 600,  0);
    apply((thunk)&rx->service);
    g_input_err = 0;
    CHECK(rx_delivered == delivered_at + 1, "rejected GQI chain reached input once");
}

/* Scenario 48: more DQO RX branches — a QPL error on a started chain frees
 * the partial, and processing a full ring's worth of completions flips the
 * expected generation bit at the wrap. */
static void scenario_dqo_rx_more(void)
{
    rprintf("scenario_dqo_rx_more\n");

    /* QPL: good fragment then an error fragment (ctx_head was set). */
    {
        gve adapter = make_adapter();
        gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
        make_rx_dqo_mode(adapter, rx, 256, true);   /* DQO-QPL */
        gve_rx_dqo_fill(rx);
        dqo_dev_rx_complete(rx, 1400, false, false);  /* frag 1: copied */
        dqo_dev_rx_complete(rx, 600,  false, true);   /* frag 2: error */
        dqo_dev_rx_complete(rx, 1,    true,  false);  /* EOP, recycled */
        run_rx_service(rx);
        CHECK(rx->ctx_head == NULL, "QPL error on a started chain freed the partial");
        free_rx_dqo(rx);
    }

    /* RDA: a small ring processed past a full wrap flips expected_gen. */
    {
        gve adapter = make_adapter();
        gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
        make_rx_dqo(adapter, rx, 8);                 /* tiny ring -> quick wrap */
        u8 gen0 = rx->expected_gen;
        boolean flipped = false;
        for (int i = 0; i < 16; i++) {
            gve_rx_dqo_fill(rx);
            dqo_dev_rx_complete(rx, 100, true, false);
            run_rx_service(rx);
            if (rx->expected_gen != gen0)
                flipped = true;
        }
        CHECK(flipped, "expected_gen flipped at the RX completion-ring wrap");
        free_rx_dqo(rx);
    }
}

/* Scenario 49: queue teardown frees held resources — an undrained software
 * TX queue, in-flight pending pbufs, a partial RX chain and a still-held RX
 * pbuf — for GQI-RDA, GQI-QPL and DQO-RDA. */
static void scenario_teardown_held(void)
{
    rprintf("scenario_teardown_held\n");
    int saved_tp = total_processors;

    /* GQI-RDA. */
    {
        const u16 opts[] = { GVE_DEV_OPT_ID_GQI_RDA };
        gve adapter = bring_up_opts(opts, 1, 1);
        gve_tx_queue tx = &adapter->tx[0];
        gve_rx_queue rx = &adapter->rx[0];
        struct pbuf *q = make_pkt(64); pbuf_ref(q);
        enqueue(tx->br, q);                          /* undrained -> freed */
        struct pbuf *p = make_pkt(100);
        adapter->ndev.n.linkoutput(&adapter->ndev.n, p);  /* q then p are sent */
        /* Both packets really are in the hardware ring now (the earlier
         * revision of this scenario sent nothing at all and still passed). */
        CHECK(tx->pending[0] == q && tx->pending[1] == p,
              "q and p are in flight before teardown");
        rx->ctx_head = make_pkt(200);                /* partial chain */
        rx->pbufs[0].ref++;                          /* still-held warning */
        gve_teardown_queues(adapter);
        /* the software ring outlives the queue, drained */
        CHECK(tx->br != NULL && queue_empty(tx->br) && tx->q_res == NULL,
              "GQI-RDA TX torn down");
        CHECK(rx->q_res == NULL, "GQI-RDA RX torn down");
        CHECK(q->ref == 1 && p->ref == 1,
              "teardown released the driver's reference on every in-flight "
              "packet (q %d, p %d)", (int)q->ref, (int)p->ref);
        pbuf_free(q);
        pbuf_free(p);
    }

    /* GQI-QPL: the non-raw teardown unregisters the page lists. */
    {
        gve adapter = bring_up(0, 1);                /* GQI-QPL */
        gve_rx_queue rx = &adapter->rx[0];
        rx->ctx_head = make_pkt(200);
        gve_teardown_queues(adapter);
        CHECK(adapter->tx[0].qpl_base == NULL, "GQI-QPL TX QPL released");
        CHECK(rx->qpl_chunks == NULL, "GQI-QPL RX QPL released");
    }

    /* DQO-RDA: pending pbufs and a partial RX chain freed at teardown. */
    {
        gve adapter = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
        gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
        gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
        struct pbuf *q = make_pkt(64); pbuf_ref(q);
        enqueue(tx->br, q);
        struct pbuf *p = make_pkt(100);
        u16 ptag = send_pkt(tx, adapter, p);         /* leaves pending[tag] */
        CHECK(tx->pending[ptag] == p, "p is in flight before teardown");
        gve_rx_dqo_fill(rx);                         /* post RX pbufs */
        rx->ctx_head = make_pkt(200);
        gve_teardown_queues(adapter);
        /* the software ring outlives the queue, drained */
        CHECK(tx->br != NULL && queue_empty(tx->br) && tx->q_res == NULL,
              "DQO-RDA TX torn down");
        CHECK(rx->q_res == NULL && rx->pbufs == NULL, "DQO-RDA RX torn down");
        CHECK(q->ref == 1 && p->ref == 1,
              "teardown released the driver's reference on every in-flight "
              "packet (q %d, p %d)", (int)q->ref, (int)p->ref);
        pbuf_free(q);
        pbuf_free(p);
    }

    total_processors = saved_tp;
}

/* Scenario 73: the stack still owns a delivered zero-copy RX pbuf when the
 * queues are torn down (reset under load, e.g. live migration, with a socket
 * buffer not yet drained).
 *
 * GQI hands lwIP a POOL-EMBEDDED struct pbuf (&rx->pbufs[i]) whose payload
 * points into the driver's QPL.  Teardown must therefore not deallocate
 * either while a reference is outstanding.  ENA's equivalent
 * (ena_free_rx_resources, ena.c:485-501) frees only posted-not-delivered
 * pbufs — individual lwIP-heap allocations — and deallocates an array of
 * POINTERS, so a delivered pbuf can never dangle there; DQO-RDA is the same
 * model.  GQI is the one place with no such precedent (the original driver
 * had no reset path at all), which is why this needs its own assertion.
 *
 * The observer is the recording heap: gh is an mcache, so the dangling
 * pointer is invisible to ASan; what is observable is whether teardown freed
 * the range the stack still points into. */
static void scenario_rx_teardown_stack_ref(void)
{
    rprintf("scenario_rx_teardown_stack_ref\n");
    int saved_tp = total_processors;

    gve adapter = bring_up(0, 1);              /* GQI-QPL */
    gve_rx_queue rx = &adapter->rx[0];

    /* Exactly what gve_rx_service's zero-copy path publishes to the stack:
     * the pool pbuf, payload into the QPL, one extra reference. */
    struct pbuf *held = &rx->pbufs[0];
    void *held_payload = (u8 *)h_rx_page(rx, 0) + GVE_RX_PADDING;
    held->payload = held_payload;
    held->len = held->tot_len = 100;
    pbuf_ref(held);                            /* lwIP owns it now */

    g_rec_nfrees = 0;
    adapter->general = record_heap();
    adapter->contiguous = record_heap();
    gve_teardown_queues(adapter);
    adapter->general = gh; adapter->contiguous = contig_heap();

    /* held / held_payload must NOT be dereferenced after this point if the
     * driver did free them — that is the defect, so only the recorded ranges
     * are consulted. */
    CHECK(!was_freed(held),
          "teardown freed the pbuf struct the stack still holds (ref %d)",
          (int)held->ref);
    CHECK(!was_freed(held_payload),
          "teardown freed the QPL payload the stack still points into");

    total_processors = saved_tp;
}

/* Scenario 74: a watchdog tick that times out a DQO miss must not release
 * the packet itself.
 *
 * pending[]/miss_times[] are owned by tx->ring_mtx: gve_tx_dqo_retire touches
 * them only under that lock, and so does teardown (gve_adminq.c:880-882).
 * The watchdog holds no lock and runs as a BH on any CPU's runloop, so a
 * REINJECT retiring the same tag concurrently would free the same pbuf twice.
 * ENA's watchdog is strictly read-only over buffers for exactly this reason:
 * check_missing_comp_in_tx_queue (ena.c:1164-1218) counts missed_tx, sets
 * print_once and calls ena_trigger_reset — it frees nothing, and lets the
 * reset path reclaim.
 *
 * Deferring the BH is what makes this observable: the reset the watchdog
 * schedules would otherwise run inline and tear the queue down, erasing the
 * state to inspect. */
static void scenario_watchdog_no_free(void)
{
    rprintf("scenario_watchdog_no_free\n");
    int saved_tp = total_processors;

    gve adapter = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];

    struct pbuf *p = make_pkt(64);
    adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    u16 tag = 0;
    while (tag <= tx->mask && !tx->seg_counts[tag])
        tag++;
    CHECK(tag <= tx->mask, "packet is in flight under some tag");
    CHECK(tx->pending[tag] == p, "pending[%d] holds the packet", tag);
    int live_before = pbufs_live;
    u8 ref_before = p->ref;

    /* A miss recorded long enough ago to be past GVE_TX_WATCHDOG_MS. */
    tx->miss_times[tag] = now(CLOCK_ID_MONOTONIC) -
                          milliseconds(GVE_TX_WATCHDOG_MS + 1000);

    g_defer_bh = 1;
    g_deferred_bh_count = 0;
    adapter->next_monitored_tx_qid = 0;
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    g_defer_bh = 0;

    CHECK(g_deferred_bh_count > 0, "the timed-out miss scheduled a reset");
    CHECK(tx->pending[tag] == p,
          "watchdog released pending[%d] outside ring_mtx (racing a "
          "concurrent REINJECT retire); ENA's watchdog frees nothing", tag);
    CHECK(p->ref == ref_before,
          "watchdog dropped a pbuf reference (%d -> %d)",
          (int)ref_before, (int)p->ref);
    CHECK(pbufs_live == live_before, "watchdog tick freed no pbuf");

    /* Teardown is the owner that must reclaim it, under the lock. */
    gve_teardown_queues(adapter);
    CHECK(p->ref == ref_before - 1,
          "teardown released the driver's reference (%d -> %d)",
          (int)ref_before, (int)p->ref);
    pbuf_free(p);                              /* the stack's own reference */

    total_processors = saved_tp;
}

/* count the buffers in a pbuf chain */
static int pbuf_chain_len(struct pbuf *p)
{
    int n = 0;
    for (; p != NULL; p = p->next) n++;
    return n;
}

/* Scenario 50: a frame the device splits across several fixed-size
 * (GVE_DQO_BUF_SIZE = 2 KB) RX buffers is reassembled into one pbuf chain of
 * the right total length and buffer count — for DQO-RDA, DQO-QPL and GQI.
 * The earlier chain scenarios used arbitrary 2-buffer splits; this one uses
 * full buffer-sized fragments and a long chain, the realistic shape for a
 * jumbo frame over 2 KB buffers. */
static void scenario_rx_fixed_buffer_split(void)
{
    rprintf("scenario_rx_fixed_buffer_split\n");
    /* four full 2 KB buffers + an 808-byte tail = 8 KB + 808 = a 8.99 KB frame */
    const u16 full = GVE_DQO_BUF_SIZE;     /* 2048 */
    const u16 tail = 808;
    const u32 expect = (u32)full * 4 + tail;

    /* DQO-RDA. */
    {
        gve adapter = make_adapter();
        gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
        make_rx_dqo(adapter, rx, 256);
        gve_rx_dqo_fill(rx);
        g_input_hold = 1; g_last_input = NULL;
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, tail, true,  false);
        run_rx_service(rx);
        g_input_hold = 0;
        CHECK(g_last_input_totlen == expect,
              "DQO-RDA 5-buffer split reassembled to %u, got %u",
              expect, g_last_input_totlen);
        CHECK(pbuf_chain_len(g_last_input) == 5, "DQO-RDA chain has 5 buffers");
        if (g_last_input) pbuf_free(g_last_input);
        free_rx_dqo(rx);
    }

    /* DQO-QPL (copy-out path). */
    {
        gve adapter = make_adapter();
        gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
        make_rx_dqo_mode(adapter, rx, 256, true);
        gve_rx_dqo_fill(rx);
        g_input_hold = 1; g_last_input = NULL;
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, full, false, false);
        dqo_dev_rx_complete(rx, tail, true,  false);
        run_rx_service(rx);
        g_input_hold = 0;
        CHECK(g_last_input_totlen == expect,
              "DQO-QPL 5-buffer split reassembled to %u, got %u",
              expect, g_last_input_totlen);
        CHECK(pbuf_chain_len(g_last_input) == 5, "DQO-QPL chain has 5 buffers");
        if (g_last_input) pbuf_free(g_last_input);
        free_rx_dqo(rx);
    }

    /* GQI: the device strips a 2-byte pad on the first buffer only, so the
     * first fragment carries (buffer - pad) data and continuations a full
     * buffer.  Feed the per-buffer data lengths the device delivers. */
    {
        gve adapter = make_adapter_gqi(true);
        gve_rx_queue rx = &adapter->rx[0];
        make_rx_gqi(adapter, rx, 64);
        u16 first = full - GVE_RX_PADDING;     /* 2046 of data on buffer 1 */
        g_input_hold = 1; g_last_input = NULL;
        gqi_dev_rx_complete(rx, first, GVE_RXF_PKT_CONT);
        gqi_dev_rx_complete(rx, full,  GVE_RXF_PKT_CONT);
        gqi_dev_rx_complete(rx, full,  GVE_RXF_PKT_CONT);
        gqi_dev_rx_complete(rx, tail,  0);
        apply((thunk)&rx->service);
        g_input_hold = 0;
        u32 gqi_expect = (u32)first + full + full + tail;
        CHECK(g_last_input_totlen == gqi_expect,
              "GQI 4-buffer split reassembled to %u, got %u",
              gqi_expect, g_last_input_totlen);
        CHECK(pbuf_chain_len(g_last_input) == 4, "GQI chain has 4 buffers");
        if (g_last_input) pbuf_free(g_last_input);
    }
}

/* Scenario 51: DQO-QPL TX rejects a single segment larger than one fixed
 * bounce slot (GVE_DQO_BUF_SIZE), since a buffer may not cross a registered
 * QPL page.  Such a segment is dropped (not re-queued forever) and the
 * queue stays usable.  (The RDA too-many-segments drop is scenario_tx_drop_
 * oversize; this is the QPL fixed-slot constraint.) */
static void scenario_tx_qpl_oversize(void)
{
    rprintf("scenario_tx_qpl_oversize\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo_mode(adapter, tx, 256, true);      /* DQO-QPL */
    int live_before = pbufs_live;
    int free0 = (int)(tx->tags_ntc - tx->tags_ntu);
    u32 slots0 = tx->qpl_free_slots;

    struct pbuf *p = make_pkt(GVE_DQO_BUF_SIZE + 1000);   /* 3 KB > 2 KB slot */
    err_t e = gve_linkoutput_dqo(&adapter->ndev.n, p);
    CHECK(e == ERR_OK, "QPL oversize linkoutput accepts then drops, returns OK");
    CHECK(tx->head == 0, "no descriptors written for the oversize segment");
    CHECK((int)(tx->tags_ntc - tx->tags_ntu) == free0, "no tag consumed");
    CHECK(tx->qpl_free_slots == slots0, "no bounce slot taken");
    CHECK(tx->running == true, "queue not wedged by the oversize drop");
    CHECK(p->ref == 1, "driver released its ref on the dropped segment");

    /* the queue still works: a normal packet goes through afterwards. */
    struct pbuf *q = make_pkt(128);
    u16 tag = send_pkt(tx, adapter, q);
    CHECK(tx->head == 2, "a normal packet sends after the oversize drop");
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);

    pbuf_free(p);
    pbuf_free(q);
    CHECK(pbufs_live == live_before, "no leak across oversize drop + normal send");
}

/* Scenario 53: ring-size backoff does not permanently shrink the rings.
 * A setup under sustained allocation failure backs off to the minimum and
 * gives up (leaving the working sizes small); the next clean setup restores
 * them to the device-reported canonical sizes (the ENA set_io_rings_size
 * alignment — earlier the working sizes were mutated in place and never
 * restored, so rings only ever shrank across resets). */
static void scenario_ring_size_restore(void)
{
    rprintf("scenario_ring_size_restore\n");
    int saved_tp = total_processors;

    gve a = bring_up_to_cfg(GVE_DEV_OPT_ID_DQO_RDA, 1);
    u32 tx_dev = a->tx_desc_cnt_dev, rx_dev = a->rx_desc_cnt_dev;

    a->contiguous = fail_heap(); a->general = fail_heap();
    g_alloc_fail_after = 2;            /* fail early -> backoff to give-up */
    CHECK(!gve_setup_queues(a), "setup gives up under sustained alloc failure");
    CHECK(a->tx_desc_cnt < tx_dev, "working TX ring shrank during backoff (%u < %u)",
          a->tx_desc_cnt, tx_dev);
    g_alloc_fail_after = -1;
    a->contiguous = contig_heap(); a->general = gh;

    CHECK(gve_setup_queues(a), "the next clean setup succeeds");
    CHECK(a->tx_desc_cnt == tx_dev, "TX ring restored to canonical %u, got %u",
          tx_dev, a->tx_desc_cnt);
    CHECK(a->rx_desc_cnt == rx_dev, "RX ring restored to canonical %u, got %u",
          rx_dev, a->rx_desc_cnt);

    total_processors = saved_tp;
}

static void reset_knobs_clear(void);
static void reset_logged(gve a);

/* Scenario 53b: GQI with the device's real ring sizes (1024 descriptors, a
 * 1024-page RX page list = 4 MiB, a 512-page TX list) against a contiguous
 * heap that serves no request above 2 MiB.  The RX pages must come in blocks
 * the heap serves, so the setup keeps the device's ring sizes at the first
 * attempt (no halving, one CREATE_RX_QUEUE), for QPL and RDA.  The datapath
 * then works across the chunk boundary (page 512 is the first page of the
 * second block): payloads land where the device was told to put them, and
 * a reset rebuilds the same queues without leaking a block. */
static void scenario_gqi_qpl_big_rings(void)
{
    rprintf("scenario_gqi_qpl_big_rings\n");
    int saved_tp = total_processors;
    for (int rda = 0; rda < 2; rda++) {
        sstring fmt = rda ? ss("GQI-RDA") : ss("GQI-QPL");
        g_desc_tx_entries = g_desc_rx_entries = 1024;
        g_desc_tx_pages = 512;
        g_desc_rx_pages = 1024;
        g_contig_rejects = 0;
        zero(g_op_count, sizeof(g_op_count));
        gve a = bring_up(rda ? GVE_DEV_OPT_ID_GQI_RDA : 0, 1);
        desc_model_reset();
        if (!CHECK_RUNNING(a))
            continue;
        CHECK(a->tx_desc_cnt == 1024 && a->rx_desc_cnt == 1024,
              "%s: rings at the device values (TX %u RX %u)", fmt,
              (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt);
        CHECK(a->rx_data_slot_cnt == 1024 && a->tx_pages_per_qpl == 512,
              "%s: page counts at the device values (RX %u TX %u)", fmt,
              (u32)a->rx_data_slot_cnt, (u32)a->tx_pages_per_qpl);
        CHECK(g_contig_rejects == 0, "%s: the driver asked the contiguous heap "
              "for a block above 2 MiB %u times", fmt, (u32)g_contig_rejects);
        CHECK(g_op_count[GVE_ADMINQ_CREATE_TX_QUEUE] == 1 &&
              g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE] == 1,
              "%s: one attempt (CREATE_TX %u, CREATE_RX %u)", fmt,
              g_op_count[GVE_ADMINQ_CREATE_TX_QUEUE],
              g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE]);
        if (!rda)
            CHECK(g_qpl_pages[(a->num_queues + 0) & 63] == 1024,
                  "%s: the RX page list registered 1024 pages (%u)", fmt,
                  g_qpl_pages[(a->num_queues + 0) & 63]);

        for (int round = 0; round < 2; round++) {
            gve_rx_queue rx = &a->rx[0];
            if (rx->qpl_count != 1024) {
                CHECK(false, "%s: RX queue has %u pages, want 1024", fmt,
                      rx->qpl_count);
                break;
            }
            gqi_rx_cursor = 0;
            gqi_dev_in_packet = false;
            int delivered0 = rx_delivered, bad = 0, n = 600;
            for (int i = 0; i < n; i++) {
                gqi_dev_rx_complete(rx, 100, 0);
                g_input_hold = 1; g_last_input = NULL;
                apply((thunk)&rx->service);
                g_input_hold = 0;
                struct pbuf *p = g_last_input;
                if (!p || p->tot_len != 100 ||
                    p->payload != (u8 *)h_rx_page(rx, i) + GVE_RX_PADDING)
                    bad++;
                else
                    for (u16 k = 0; k < 100; k++)
                        if (((u8 *)p->payload)[k] != (u8)(k + 1)) {
                            bad++;
                            break;
                        }
                if (p)
                    pbuf_free(p);
            }
            CHECK(rx_delivered == delivered0 + n, "%s round %d: %d of %d packets "
                  "delivered", fmt, round, rx_delivered - delivered0, n);
            CHECK(bad == 0, "%s round %d: %d of %d packets not at the zero-copy "
                  "address of their page (pages 512 and up are in the second "
                  "block)", fmt, round, bad, n);
            if (round)
                break;
            /* a reset rebuilds the same queues at the same sizes */
            u64 live = g_contig_live;
            zero(g_op_count, sizeof(g_op_count));
            reset_logged(a);
            CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                  "%s: the device accepted the reset", fmt);
            CHECK(a->tx_desc_cnt == 1024 && a->rx_desc_cnt == 1024,
                  "%s: rings at the device values after the reset (TX %u RX %u)",
                  fmt, (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt);
            CHECK(g_contig_rejects == 0, "%s: the reset asked for a block above "
                  "2 MiB", fmt);
            CHECK(g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE] == 1,
                  "%s: the reset made one attempt (CREATE_RX %u)", fmt,
                  g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE]);
            CHECK(g_contig_live == live, "%s: the reset left %d blocks of the "
                  "contiguous heap behind", fmt, (int)(g_contig_live - live));
        }
    }
    total_processors = saved_tp;
}

/* Scenario 53c: a device that refuses a setup command with a status (seen on
 * GCP: INVALID_ARGUMENT for CREATE_TX_QUEUE and CREATE_RX_QUEUE of forced
 * GQI-RDA, REGISTER_PAGE_LIST) is not short of memory: smaller rings would be
 * refused the same way.  The setup makes exactly one attempt, keeps the ring
 * sizes, fails, and gives every block back.  A later setup that fails on an
 * allocation still retries with halved rings (the device-error mark does not
 * outlive the attempt that set it). */
static void scenario_setup_dev_status_error(void)
{
    rprintf("scenario_setup_dev_status_error\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,            GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0,                          GVE_ADMINQ_CREATE_RX_QUEUE },
        { 0,                          GVE_ADMINQ_REGISTER_PAGE_LIST },
        { GVE_DEV_OPT_ID_GQI_RDA,     GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_GQI_RDA,     GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_RDA,     GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_RDA,     GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_QPL,     GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_QPL,     GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_QPL,     GVE_ADMINQ_REGISTER_PAGE_LIST },
    };
    /* both statuses the device used on real hardware: INVALID_ARGUMENT
     * (-9, 0xfffffff7) and FAILED_PRECONDITION (-11, 0xfffffff5) */
    static const s32 statuses[] = {
        GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT,
        GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION,
    };
    int saved_tp = total_processors;
    for (unsigned si = 0; si < sizeof(statuses) / sizeof(statuses[0]); si++)
    for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        unsigned c = si * 100 + k;
        qpl_model_reset();
        gve a = bring_up_to_cfg(cases[k].opt, 1);
        u16 tx_dev = a->tx_desc_cnt_dev, rx_dev = a->rx_desc_cnt_dev;
        u64 live = g_contig_live;
        g_status_op = cases[k].op;
        g_status_val = statuses[si];
        g_status_hits = 0;
        CHECK(!gve_setup_queues(a), "case %u: setup fails", c);
        g_status_op = 0;
        CHECK(g_status_hits == 1, "case %u: the refused command was sent %u "
              "times, want 1 (no retry with smaller rings)", c, g_status_hits);
        CHECK(a->tx_desc_cnt == tx_dev && a->rx_desc_cnt == rx_dev,
              "case %u: ring sizes untouched (TX %u RX %u, device %u %u)", c,
              (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt, (u32)tx_dev, (u32)rx_dev);
        CHECK(g_contig_live == live, "case %u: %d blocks of the contiguous heap "
              "left behind", c, (int)(g_contig_live - live));
        CHECK(g_reg_pages == 0, "case %u: %d pages are still registered with "
              "the device after the failed setup", c, (int)g_reg_pages);
        CHECK(a->adminq_running, "case %u: the admin queue is still usable", c);

        /* the next setup: one allocation fails, the retry with halved rings
         * succeeds */
        a->contiguous = fail_heap();
        g_alloc_fail_once = 1;
        CHECK(gve_setup_queues(a), "case %u: a later setup retries after an "
              "allocation failure", c);
        CHECK(a->tx_desc_cnt == tx_dev / 2, "case %u: and halves the rings "
              "(TX %u, device %u)", c, (u32)a->tx_desc_cnt, (u32)tx_dev);
        g_alloc_fail_once = 0;
        a->contiguous = contig_heap();
    }
    reset_knobs_clear();
    total_processors = saved_tp;
}

/* Scenario 54: RSS uses a fresh random Toeplitz key on each configure (anti
 * hash-flooding) and declares the Toeplitz algorithm and the TCP/UDP v4/v6
 * hash types Google's driver uses. */
static void scenario_rss_key_fresh(void)
{
    rprintf("scenario_rss_key_fresh\n");
    const u16 opts[] = { GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_RSS_CONFIG };
    gve a = bring_up_opts(opts, 2, 1);
    CHECK(a->rss_supported, "RSS supported");

    u8 key1[40];
    CHECK(gve_configure_rss(a), "first configure_rss ok");
    CHECK(g_rss_key_size == GVE_RSS_KEY_SIZE, "40-byte key");
    CHECK(g_rss_hash_alg == GVE_RSS_HASH_ALG_TOEPLITZ, "Toeplitz algorithm");
    CHECK(g_rss_hash_types == GVE_RSS_HASH_TYPES, "TCP/UDP v4+v6 hash types");
    runtime_memcpy(key1, g_rss_key, sizeof(key1));

    CHECK(gve_configure_rss(a), "second configure_rss ok");
    boolean differs = false;
    for (int i = 0; i < GVE_RSS_KEY_SIZE; i++)
        if (g_rss_key[i] != key1[i]) differs = true;
    CHECK(differs, "a fresh random key is generated on each configure");

    boolean nonzero = false;
    for (int i = 0; i < GVE_RSS_KEY_SIZE; i++)
        if (g_rss_key[i]) nonzero = true;
    CHECK(nonzero, "the key is not all-zero");
}

/* Scenario 55: no TX checksum offload — the driver leaves the descriptor
 * checksum fields zero and lets lwIP compute checksums in software (the
 * ENA-aligned model; guards against re-introducing the reverted L4 offload).
 * Verified on both GQI and DQO descriptors after a send. */
static void scenario_no_csum_offload(void)
{
    rprintf("scenario_no_csum_offload\n");

    /* GQI: pkt descriptor csum offsets stay zero. */
    {
        gve adapter = make_adapter_gqi(true);
        gve_tx_queue tx = &adapter->tx[0];
        make_tx_gqi(adapter, tx, 256);
        gve_setup_linkoutput(adapter, &adapter->ndev.n);
        struct pbuf *p = make_pkt(100);
        adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
        struct gve_tx_pkt_desc *d = &tx->desc[0].pkt;
        CHECK(d->l4_csum_offset == 0 && d->l4_hdr_offset == 0,
              "GQI pkt descriptor carries no checksum offload");
        gqi_dev_tx_complete_all(adapter, tx);
        run_tx_gqi_cleanup(tx);
        pbuf_free(p);
    }

    /* DQO: the packet descriptor has no checksum-enable bits set (dtype only). */
    {
        gve adapter = make_adapter();
        gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
        make_tx_dqo(adapter, tx, 256);
        struct pbuf *p = make_pkt(100);
        u16 tag = send_pkt(tx, adapter, p);
        struct gve_tx_pkt_desc_dqo *d = &tx->desc[1];   /* pkt desc (after ctx) */
        CHECK((d->dtype_flags & 0x1f) == GVE_DQO_TX_DTYPE_PKT,
              "DQO packet descriptor dtype is PKT");
        /* the only extra bit allowed is end_of_packet; no checksum bits. */
        CHECK((d->dtype_flags & ~GVE_DQO_TX_EOP) == GVE_DQO_TX_DTYPE_PKT,
              "DQO packet descriptor sets no flags beyond dtype + EOP");
        /* the context descriptor (where Google carries csum/TSO metadata) is
         * all-zero except its dtype, and the TSO bit (cmd_dtype bit 5) clear. */
        struct gve_tx_ctx_desc_dqo *ctx = (struct gve_tx_ctx_desc_dqo *)&tx->desc[0];
        CHECK(ctx->cmd_dtype == GVE_DQO_TX_DTYPE_CTX,
              "context descriptor carries only its dtype (no TSO/csum bit)");
        boolean flex_zero = true;
        for (int i = 0; i < 8; i++) if (ctx->flex_hi[i]) flex_zero = false;
        for (int i = 0; i < 4; i++) if (ctx->flex_lo[i]) flex_zero = false;
        CHECK(flex_zero, "context descriptor metadata flex fields are zero");
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        pbuf_free(p);
    }
}

/* Scenario 56: DQO report_event — the driver sets the REPORT bit sparsely
 * (at least GVE_TX_MIN_RE_INTERVAL descriptors apart, per Google), not on
 * every packet, and advances last_re_idx. */
/* Scenario 56b: a descriptor (type 0x4) completion — which the device emits
 * in response to the report_event bit we set — is skipped gracefully.  The
 * port deliberately drives TX ring space from PKT completions and ignores
 * DESC completions (unlike Linux, which advances hw_tx_head from them), so
 * the cleanup must step over a DESC completion without mis-parsing it as a
 * packet tag, without counting a bad tag, and without retiring anything. */
static void scenario_dqo_desc_completion(void)
{
    rprintf("scenario_dqo_desc_completion\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    struct pbuf *p = make_pkt(100);
    u16 tag = send_pkt(tx, adapter, p);          /* one real packet outstanding */
    u64 reset_before = (adapter->flags >> GVE_FLAG_RESETTING) & 1;

    /* The device emits a descriptor completion (type DESC) for the
     * report_event we requested; its tag field carries a desc index, not a
     * packet tag. */
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_DESC);
    run_cleanup(tx);
    CHECK(tx->compl_head == 1, "DESC completion skipped (cursor advanced)");
    CHECK(tx->tx_stats.bad_compl_tag == 0, "DESC completion is not a bad tag");
    CHECK(tx->seg_counts[tag] != 0, "the real packet was not retired by the DESC compl");
    CHECK(((adapter->flags >> GVE_FLAG_RESETTING) & 1) == reset_before,
          "no reset scheduled for a DESC completion");

    /* the packet's own PKT completion still retires it normally. */
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    CHECK(tx->seg_counts[tag] == 0, "PKT completion retires the packet after the DESC");
    pbuf_free(p);
}

static void scenario_dqo_report_event(void)
{
    rprintf("scenario_dqo_report_event\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    const int N = 40;                  /* 40 pkts * 2 descs = 80 descriptors */
    struct pbuf *pkts[N];
    u16 tags[N];
    for (int i = 0; i < N; i++) {
        pkts[i] = make_pkt(64);
        tags[i] = send_pkt(tx, adapter, pkts[i]);
    }

    int reports = 0, last = -1, min_gap = 1 << 30;
    for (u32 s = 0; s < tx->head; s++) {
        if (tx->desc[s].dtype_flags & GVE_DQO_TX_REPORT) {
            if (last >= 0 && (int)s - last < min_gap) min_gap = (int)s - last;
            last = (int)s;
            reports++;
        }
    }
    CHECK(reports >= 1 && reports < N,
          "REPORT bit set sparsely (%d reports over %d packets)", reports, N);
    CHECK(min_gap >= GVE_TX_MIN_RE_INTERVAL,
          "reports at least %d descriptors apart (min gap %d)",
          GVE_TX_MIN_RE_INTERVAL, min_gap == (1 << 30) ? -1 : min_gap);
    CHECK(tx->last_re_idx != 0, "last_re_idx advanced");

    for (int i = 0; i < N; i++) {
        dqo_dev_complete_pkt(&the_dev, tags[i], GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        pbuf_free(pkts[i]);
    }
}

/* Scenario 57: DQO descriptor stream layout — every packet is one mandatory
 * general context descriptor (dtype 0x4) followed by its packet
 * descriptor(s), and the same completion tag is stamped on every packet
 * descriptor of the packet (matches the official Google driver). */
static void scenario_dqo_desc_layout(void)
{
    rprintf("scenario_dqo_desc_layout\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);

    /* single-segment packet: ctx desc then one pkt desc. */
    struct pbuf *p = make_pkt(100);
    u16 tag = send_pkt(tx, adapter, p);
    struct gve_tx_ctx_desc_dqo *ctx = (struct gve_tx_ctx_desc_dqo *)&tx->desc[0];
    CHECK((ctx->cmd_dtype & 0x1f) == GVE_DQO_TX_DTYPE_CTX,
          "packet starts with a general context descriptor (dtype 0x4)");
    CHECK((tx->desc[1].dtype_flags & 0x1f) == GVE_DQO_TX_DTYPE_PKT,
          "the context descriptor is followed by a packet descriptor");
    CHECK(tx->desc[1].compl_tag == tag, "packet descriptor carries the compl tag");
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    pbuf_free(p);

    /* multi-segment packet: ctx desc then one pkt desc per segment, all with
     * the same tag. */
    u32 h0 = tx->head;
    struct pbuf *c = make_chain(3, 200);
    u16 tag2 = send_pkt(tx, adapter, c);
    struct gve_tx_ctx_desc_dqo *ctx2 =
        (struct gve_tx_ctx_desc_dqo *)&tx->desc[h0 & tx->mask];
    CHECK((ctx2->cmd_dtype & 0x1f) == GVE_DQO_TX_DTYPE_CTX,
          "multi-seg packet also starts with a context descriptor");
    boolean all_tag = true;
    for (u32 s = h0 + 1; s < tx->head; s++)
        if (tx->desc[s & tx->mask].compl_tag != tag2) all_tag = false;
    CHECK(all_tag, "every segment's packet descriptor carries the same tag");
    CHECK(tx->head - h0 == 4, "ctx + 3 segment descriptors written");
    dqo_dev_complete_pkt(&the_dev, tag2, GVE_DQO_COMPL_TYPE_PKT);
    run_cleanup(tx);
    pbuf_free(c);
}

/* Scenario 58: TX doorbell value format differs by protocol — GQI rings a
 * free-running big-endian producer index, DQO rings a masked little-endian
 * ring index (Google: iowrite32be for GQI, iowrite32 of the masked tail for
 * DQO). */
static void scenario_doorbell_format(void)
{
    rprintf("scenario_doorbell_format\n");

    /* GQI: big-endian free-running head. */
    {
        gve adapter = make_adapter_gqi(true);
        gve_tx_queue tx = &adapter->tx[0];
        make_tx_gqi(adapter, tx, 256);
        gve_setup_linkoutput(adapter, &adapter->ndev.n);
        the_dev.last_tx_doorbell = 0;
        struct pbuf *p = make_pkt(100);
        adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
        CHECK(be32toh(the_dev.last_tx_doorbell) == tx->head,
              "GQI doorbell is the big-endian head (%u)", tx->head);
        CHECK(the_dev.last_tx_doorbell != tx->head,
              "GQI doorbell is byte-swapped (not native LE)");
        gqi_dev_tx_complete_all(adapter, tx);
        run_tx_gqi_cleanup(tx);
        pbuf_free(p);
    }

    /* DQO: little-endian masked ring index. */
    {
        gve adapter = make_adapter();
        gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
        make_tx_dqo(adapter, tx, 256);
        the_dev.last_tx_doorbell = 0xffffffff;
        struct pbuf *p = make_pkt(100);
        u16 tag = send_pkt(tx, adapter, p);
        CHECK(the_dev.last_tx_doorbell == (tx->head & tx->mask),
              "DQO doorbell is the masked LE ring index (%u)", tx->head & tx->mask);
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        run_cleanup(tx);
        pbuf_free(p);
    }
}

/* Scenario 59: GQI RX fill is u32-wrap-safe — with head/tail near the 32-bit
 * wrap, the `head - tail < cnt` predicate keeps posting buffers (the old
 * `head < tail + cnt` form overflowed and deadlocked RX after 2^32 posted
 * buffers per queue). */
static void scenario_rx_fill_wrap(void)
{
    rprintf("scenario_rx_fill_wrap\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);

    /* Drive head/tail right up to the u32 wrap with a fully available QPL. */
    u32 base = 0xfffffff0;
    rx->head = rx->tail = base;
    rx->qpl_head = 0;
    rx->qpl_available = rx->qpl_count;
    gve_rx_fill(rx);

    u32 posted = rx->head - base;      /* wrap-safe subtraction */
    CHECK(posted == adapter->rx_desc_cnt,
          "fill posted a full ring across the wrap (%u of %u)",
          posted, adapter->rx_desc_cnt);
    CHECK(rx->head < base, "head wrapped past 2^32 (now %u)", rx->head);
    CHECK(rx->head - rx->tail == adapter->rx_desc_cnt,
          "head-tail predicate stays correct across the wrap");
}

/* ------------------------------------------------------------------ */
/* Concurrency scenarios (GVE_HARNESS_SMP, run under ThreadSanitizer).   */
/* With the real atomic spinlocks from shim/lock.h, these drive the      */
/* driver's lock-protected state from multiple threads so TSan can       */
/* confirm ring_mtx / service_lock actually serialise it.                */
/* ------------------------------------------------------------------ */
#ifdef GVE_HARNESS_SMP
#define CONC_NPROD    4
#define CONC_PERPROD  300

static gve          g_conc_adapter;
static struct pbuf *g_conc_tx_pkts[CONC_NPROD][CONC_PERPROD];

static void *conc_tx_producer(void *arg)
{
    long id = (long)arg;
    for (int i = 0; i < CONC_PERPROD; i++)
        gve_linkoutput_dqo(&g_conc_adapter->ndev.n, g_conc_tx_pkts[id][i]);
    return NULL;
}

/* Scenario C1: many producer threads transmit on one DQO-RDA queue at
 * once.  Each linkoutput enqueues on the lock-free br, then drains under
 * ring_mtx; the drain's accesses to head / desc_tail / the tag pool / the
 * descriptor ring must be serialised by ring_mtx.  TSan reports a race if
 * any of that escapes the lock. */
static void scenario_conc_tx(void)
{
    rprintf("scenario_conc_tx\n");
    gve adapter = make_adapter();              /* DQO-RDA */
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 4096);            /* holds all descs, no backpressure */
    adapter->num_queues = 1;
    g_conc_adapter = adapter;

    int total = CONC_NPROD * CONC_PERPROD;
    int live_before = pbufs_live;
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            g_conc_tx_pkts[t][i] = make_pkt(64);

    pthread_t th[CONC_NPROD];
    for (long t = 0; t < CONC_NPROD; t++)
        pthread_create(&th[t], NULL, conc_tx_producer, (void *)t);
    for (int t = 0; t < CONC_NPROD; t++)
        pthread_join(th[t], NULL);

    /* All packets were accepted and turned into ctx+pkt descriptor pairs;
     * the tag pool advanced by exactly one tag per packet (no double-take,
     * no lost slot — the invariant ring_mtx protects). */
    CHECK(tx->head == (u32)(total * 2), "all %d packets written (head=%u)",
          total, tx->head);
    CHECK((u32)(tx->tags_ntu - 0) == (u32)total, "one tag taken per packet (%u)",
          tx->tags_ntu);

    /* Drain the completions and free everything.  Cleanup is budgeted
     * (GVE_TX_CLEAN_BUDGET per call), so retire in a loop until the ring
     * is empty. */
    for (u16 t = 0; t <= tx->mask; t++)
        if (tx->seg_counts[t])
            dqo_dev_complete_pkt(&the_dev, t, GVE_DQO_COMPL_TYPE_PKT);
    for (int guard = 0; tx->compl_head < (u32)total && guard < total + 16; guard++)
        run_cleanup(tx);
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            pbuf_free(g_conc_tx_pkts[t][i]);
    CHECK(pbufs_live == live_before, "no pbuf leak across concurrent TX");
}

static gve_rx_dqo_queue g_conc_rx;
static void *conc_rx_service(void *arg)
{
    (void)arg;
    for (int i = 0; i < 50; i++)
        apply((thunk)&g_conc_rx->service);
    return NULL;
}

/* Scenario C2: two threads run the RX service concurrently while a batch of
 * completions is pending.  service_lock must serialise the body so the two
 * runs do not both consume the same completion or corrupt compl_head /
 * ctx_head / the free-id pool — the dual-source double-run the design
 * guards against.  Each packet must be delivered exactly once. */
static void scenario_conc_rx(void)
{
    rprintf("scenario_conc_rx\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 256);
    adapter->num_queues = 1;
    g_conc_rx = rx;

    int delivered_before = rx_delivered;
    const int N = 200;
    gve_rx_dqo_fill(rx);
    for (int i = 0; i < N; i++)
        dqo_dev_rx_complete(rx, 100, true, false);

    pthread_t a, b;
    pthread_create(&a, NULL, conc_rx_service, NULL);
    pthread_create(&b, NULL, conc_rx_service, NULL);
    pthread_join(a, NULL);
    pthread_join(b, NULL);

    CHECK(rx_delivered == delivered_before + N,
          "every completion delivered exactly once (%d of %d)",
          rx_delivered - delivered_before, N);
    CHECK(rx->compl_head == (u32)N, "compl_head consumed all completions (%u)",
          rx->compl_head);
    CHECK(rx->ctx_head == NULL, "no partial chain left after concurrent service");
    free_rx_dqo(rx);
}

/* Scenario C3: per-queue concurrency — each thread runs on its own CPU and
 * transmits on its own TX queue.  The queues' ring_mtx state is independent,
 * so this confirms there is no false sharing or cross-queue corruption when
 * several queues are driven at once (and TSan sees no race). */
static gve g_conc_mq_adapter;
static void *conc_mq_producer(void *arg)
{
    long id = (long)arg;
    set_cpu((u32)id);                          /* this thread is CPU id */
    for (int i = 0; i < CONC_PERPROD; i++)
        gve_linkoutput_dqo(&g_conc_mq_adapter->ndev.n, g_conc_tx_pkts[id][i]);
    return NULL;
}
static void scenario_conc_multiqueue(void)
{
    rprintf("scenario_conc_multiqueue\n");
    gve adapter = make_adapter();
    adapter->num_queues = CONC_NPROD;
    for (int q = 0; q < CONC_NPROD; q++)
        make_tx_dqo(adapter, &adapter->tx_dqo[q], 4096);
    g_conc_mq_adapter = adapter;
    int live_before = pbufs_live;
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            g_conc_tx_pkts[t][i] = make_pkt(64);

    pthread_t th[CONC_NPROD];
    for (long t = 0; t < CONC_NPROD; t++)
        pthread_create(&th[t], NULL, conc_mq_producer, (void *)t);
    for (int t = 0; t < CONC_NPROD; t++)
        pthread_join(th[t], NULL);

    for (int q = 0; q < CONC_NPROD; q++)
        CHECK(adapter->tx_dqo[q].head == (u32)(CONC_PERPROD * 2),
              "queue %d got exactly its %d packets (head=%u)",
              q, CONC_PERPROD, adapter->tx_dqo[q].head);

    for (int q = 0; q < CONC_NPROD; q++) {
        gve_tx_dqo_queue tx = &adapter->tx_dqo[q];
        /* Point the device model at this queue's completion ring BEFORE
         * writing its completions. */
        the_dev.tx_compl = tx->compl;
        the_dev.tx_compl_mask = tx->mask;
        the_dev.tx_compl_tail = tx->compl_head;
        the_dev.tx_compl_gen = tx->expected_gen;
        for (u16 t = 0; t <= tx->mask; t++)
            if (tx->seg_counts[t])
                dqo_dev_complete_pkt(&the_dev, t, GVE_DQO_COMPL_TYPE_PKT);
        for (int g = 0; tx->compl_head < (u32)CONC_PERPROD && g < CONC_PERPROD + 16; g++)
            run_cleanup(tx);
    }
    set_cpu(0);
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            pbuf_free(g_conc_tx_pkts[t][i]);
    CHECK(pbufs_live == live_before, "no leak across concurrent multi-queue TX");
}

/* Scenario C4: reset single-flight — many threads request a reset at once;
 * the RESETTING flag (atomic_test_and_set) admits exactly one, so there is no
 * double teardown, and the adapter comes back DEVICE_RUNNING.  (The harness
 * runs async_apply_bh synchronously, so this exercises the single-flight CAS
 * and the global_lock, not the datapath-vs-teardown window — that window is a
 * documented accepted risk with ENA precedent and is not contendable here.) */
static gve g_conc_reset_adapter;
static void *conc_reset_trigger(void *arg)
{
    (void)arg;
    gve_trigger_reset(g_conc_reset_adapter);
    return NULL;
}
static void scenario_conc_reset(void)
{
    rprintf("scenario_conc_reset\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_conc_reset_adapter = a;
    u64 wd0 = a->dev_stats.wd_expired;

    pthread_t th[CONC_NPROD];
    for (int t = 0; t < CONC_NPROD; t++)
        pthread_create(&th[t], NULL, conc_reset_trigger, NULL);
    for (int t = 0; t < CONC_NPROD; t++)
        pthread_join(th[t], NULL);

    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "adapter is DEVICE_RUNNING after concurrent reset requests");
    CHECK(!(a->flags & (1ULL << GVE_FLAG_RESETTING)),
          "RESETTING cleared (single-flight reset completed)");
    (void)wd0;
}
/* Scenario C5: a reset must not tear down an RX queue whose service is still
 * running on another CPU.
 *
 * The RX service holds rx->service_lock for its whole run, and a run can be
 * long (it calls into the stack for every packet).  The reset's teardown
 * clears NETIF_FLAG_UP — which a run already past its UP check does not see —
 * and then frees the completion ring, buffer ring and pbuf table under it.
 * The TX side takes ring_mtx for exactly this reason (gve_destroy_tx_queue*);
 * the RX destroy takes nothing.
 *
 * Thread A runs the DQO RX service with the stack (g_input_hook) blocking for
 * 100 ms on the first packet; thread B starts the reset once A is inside it.
 * Observer: the recording heap stamps every range the teardown frees with
 * "is the service still inside the stack" (g_rec_tag); the completion ring
 * must be freed only after A has left. */
int  trap_call(void (*fn)(void *), void *arg);
void sleep_ms(int ms);

static gve g_cr_adapter;
static gve_rx_dqo_queue g_cr_rx;
static int g_cr_first;          /* the hook fires once */
static int g_cr_in_input;       /* set once A is blocked inside the stack */

static void cr_input_hook(struct pbuf *p)
{
    (void)p;
    if (!__atomic_exchange_n(&g_cr_first, 0, __ATOMIC_SEQ_CST))
        return;
    __atomic_store_n(&g_rec_tag, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_cr_in_input, 1, __ATOMIC_SEQ_CST);
    sleep_ms(100);
    __atomic_store_n(&g_rec_tag, 0, __ATOMIC_SEQ_CST);
}

static void *cr_service_thread(void *arg)
{
    (void)arg;
    apply((thunk)&g_cr_rx->service);
    return NULL;
}

static void *cr_reset_thread(void *arg)
{
    (void)arg;
    /* bounded: if A never gets into the stack the checks below report it */
    for (int i = 0; i < 5000 &&
             !__atomic_load_n(&g_cr_in_input, __ATOMIC_SEQ_CST); i++)
        sleep_ms(1);
    gve_trigger_reset(g_cr_adapter);       /* runs the teardown inline */
    return NULL;
}

static void scenario_conc_reset_rx(void)
{
    rprintf("scenario_conc_reset_rx\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    g_cr_adapter = a;
    g_cr_rx = rx;

    /* one packet waiting in the completion ring of the freshly built queue */
    rx_buf_cursor[0] = rx_compl_cursor[0] = 0;
    rx_compl_gen[0] = 1;
    dqo_dev_rx_complete(rx, 100, true, false);
    void *ring = rx->compl_ring;
    int delivered_before = rx_delivered;

    g_rec_nfrees = 0;
    g_rec_tag = 0;
    g_cr_in_input = 0;
    g_cr_first = 1;
    a->contiguous = record_heap();
    g_input_hook = cr_input_hook;

    pthread_t ta, tb;
    pthread_create(&ta, NULL, cr_service_thread, NULL);
    pthread_create(&tb, NULL, cr_reset_thread, NULL);
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);

    g_input_hook = NULL;
    a->contiguous = contig_heap();

    CHECK(rx_delivered == delivered_before + 1,
          "the packet was delivered once (%d)", rx_delivered - delivered_before);
    boolean found = false;
    int tag = -1;
    for (int i = 0; i < g_rec_nfrees; i++)
        if (g_rec_frees[i].addr == u64_from_pointer(ring)) {
            found = true;
            tag = g_rec_frees[i].tag;
            break;
        }
    CHECK(g_cr_in_input, "the service reached the stack before the reset");
    CHECK(found, "the reset freed the old completion ring");
    CHECK(found && tag == 0,
          "completion ring freed while the RX service was still running "
          "inside the stack on another CPU");
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "adapter is DEVICE_RUNNING after the reset");
}

/* Scenario C6: the GQI counterpart of C5.  gve_destroy_rx_queue (GQI) must
 * also exclude a running RX service before it frees the descriptor and data
 * rings; the DQO destroy takes the same lock but is a different function. */
static gve_rx_queue g_cr_rx_gqi;
static int g_cr_gqi_done;       /* the service thread returned */
static void *cr_service_thread_gqi(void *arg)
{
    (void)arg;
    apply((thunk)&g_cr_rx_gqi->service);
    __atomic_store_n(&g_cr_gqi_done, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

static void scenario_conc_reset_rx_gqi(void)
{
    rprintf("scenario_conc_reset_rx_gqi\n");
    gve a = bring_up(0, 1);                      /* GQI-QPL */
    gve_rx_queue rx = &a->rx[0];
    g_cr_adapter = a;
    g_cr_rx_gqi = rx;

    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    gqi_dev_rx_complete(rx, 100, 0);
    void *ring = rx->desc;
    int delivered_before = rx_delivered;

    g_rec_nfrees = 0;
    g_rec_tag = 0;
    g_cr_in_input = 0;
    g_cr_first = 1;
    a->contiguous = record_heap();
    g_input_hook = cr_input_hook;

    g_cr_gqi_done = 0;
    pthread_t ta, tb;
    pthread_create(&ta, NULL, cr_service_thread_gqi, NULL);
    pthread_create(&tb, NULL, cr_reset_thread, NULL);
    pthread_join(tb, NULL);
    /* Bounded wait for the service: one that kept running over rings the
     * reset freed can spin forever (it reads garbage descriptors and
     * re-queues itself), and a hung join would end the whole run without a
     * verdict.  A thread that does not return is reported and abandoned. */
    for (int i = 0; i < 100 &&
             !__atomic_load_n(&g_cr_gqi_done, __ATOMIC_SEQ_CST); i++)
        sleep_ms(100);
    boolean returned = __atomic_load_n(&g_cr_gqi_done, __ATOMIC_SEQ_CST);
    if (returned)
        pthread_join(ta, NULL);
    else
        pthread_detach(ta);
    CHECK(returned,
          "the GQI RX service did not return after the reset freed its rings");

    g_input_hook = NULL;
    a->contiguous = contig_heap();

    CHECK(rx_delivered == delivered_before + 1,
          "the packet was delivered once (%d)", rx_delivered - delivered_before);
    boolean found = false;
    int tag = -1;
    for (int i = 0; i < g_rec_nfrees; i++)
        if (g_rec_frees[i].addr == u64_from_pointer(ring)) {
            found = true;
            tag = g_rec_frees[i].tag;
            break;
        }
    CHECK(g_cr_in_input, "the GQI service reached the stack before the reset");
    CHECK(found, "the reset freed the old GQI descriptor ring");
    CHECK(found && tag == 0,
          "GQI descriptor ring freed while the RX service was still running "
          "inside the stack on another CPU");
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "adapter is DEVICE_RUNNING after the reset");
}

/* Scenario C7: a link event must not race the reset's atomic clear of
 * NETIF_FLAG_UP.  netif_set_link_up/down update netif->flags with a plain
 * read-modify-write, so the link task must not run while the reset holds
 * global_lock.  An event that meets the lock is not dropped: the holder's
 * unlock runs the task again.  Observer: with global_lock held by a "reset"
 * the task changes nothing and queues nothing; the holder's unlock queues
 * it; the queued run applies what the device reports. */
static void scenario_link_task_vs_reset(void)
{
    rprintf("scenario_link_task_vs_reset\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct netif *nif = &a->ndev.n;
    nif->flags &= ~NETIF_FLAG_LINK_UP;

    sched_reset();
    g_defer_bh = 1;
    spin_lock(&a->global_lock);
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->link_task);
    CHECK(!(nif->flags & NETIF_FLAG_LINK_UP),
          "link task touched netif->flags while the reset holds global_lock");
    CHECK(g_deferred_n == 0, "the task queued nothing while it could not run "
          "(%d)", g_deferred_n);
    nif->flags |= NETIF_FLAG_LINK_UP;
    g_dev_status = 0;
    apply((thunk)&a->link_task);
    CHECK(nif->flags & NETIF_FLAG_LINK_UP,
          "link task touched netif->flags while the reset holds global_lock "
          "(link down event)");
    gve_global_unlock(a);
    CHECK(g_deferred_n == 1,
          "the unlock after a link event queued the task once (%d)",
          g_deferred_n);
    g_defer_bh = 0;
    drain_deferred();
    CHECK(!(nif->flags & NETIF_FLAG_LINK_UP),
          "the queued run applied the device's last report (link down)");

    /* An unlock with no event in between queues nothing. */
    sched_reset();
    g_defer_bh = 1;
    spin_lock(&a->global_lock);
    gve_global_unlock(a);
    CHECK(g_deferred_n == 0, "unlock without a link event queued the task");
    g_defer_bh = 0;
    sched_reset();

    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->link_task);
    CHECK(nif->flags & NETIF_FLAG_LINK_UP, "link-up applied with the lock free");
    g_dev_status = 0;
    apply((thunk)&a->link_task);
    CHECK(!(nif->flags & NETIF_FLAG_LINK_UP),
          "link-down applied with the lock free");
    CHECK(nif->flags & NETIF_FLAG_UP, "the datapath fence is untouched");
}

/* Scenario C8: a down/up flap serviced on two CPUs.  The first task is inside
 * its critical section and has read "down" when the device reports "up" and
 * the second task runs: it finds the lock taken.  The final link state must
 * follow the device's last report. */
static void flap_hook(void)
{
    gve a = (gve)g_life_netif->state;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;     /* device is up again */
    apply((thunk)&a->link_task);                      /* CPU 2: lock is taken */
}

static void scenario_link_flap_not_lost(void)
{
    rprintf("scenario_link_flap_not_lost\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct netif *nif = &a->ndev.n;
    nif->flags |= NETIF_FLAG_LINK_UP;
    g_dev_status = 0;                       /* the device went down */
    sched_reset();
    g_defer_bh = 1;
    g_status_read_hook = flap_hook;
    apply((thunk)&a->link_task);            /* CPU 1: reads "down", then ... */
    g_status_read_hook = NULL;
    g_defer_bh = 0;
    drain_deferred();
    CHECK(nif->flags & NETIF_FLAG_LINK_UP,
          "link-up event that met the link-down task's lock was lost: link "
          "left down while the device reports up");
    sched_reset();
    g_dev_status = 0;
}

/* Scenario C9: a link event that arrives between the reset's status read and
 * its unlock must not be lost either (the reset holds global_lock for its
 * whole run, so the task cannot run and the reset has already read). */
static void reset_window_hook(void)
{
    gve a = (gve)g_life_netif->state;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->link_task);
}

static void scenario_link_event_in_reset_window(void)
{
    rprintf("scenario_link_event_in_reset_window\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct netif *nif = &a->ndev.n;
    g_dev_status = 0;                       /* link down when the reset reads */
    nif->flags &= ~NETIF_FLAG_LINK_UP;
    sched_reset();
    g_defer_bh = 1;
    g_status_read_hook = reset_window_hook;
    gve_trigger_reset(a);                   /* queued, deferred */
    drain_deferred();                       /* runs the reset, then the task */
    g_status_read_hook = NULL;
    g_defer_bh = 0;
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "adapter is DEVICE_RUNNING after the reset");
    CHECK(nif->flags & NETIF_FLAG_LINK_UP,
          "link-up event that arrived after the reset's status read was lost: "
          "link left down while the device reports up");
    sched_reset();
    g_dev_status = 0;
}

/* Scenario C10: a link event that arrives while gve_setup does its own
 * link update (DEVICE_RUNNING is already set, so link tasks and resets can
 * run in parallel) must not be overwritten by setup's stale status read.
 * The hook plays the other CPU: the device goes up right after setup read
 * "down", and the link task runs. */
static void setup_window_hook(void)
{
    gve a = (gve)g_life_netif->state;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->link_task);
}

/* Only in the GVE_HARNESS_SMP block: the plain spinlocks of the other builds
 * never contend, so only the tsan job catches a revert of this fix. */
static void scenario_setup_link_event(void)
{
    rprintf("scenario_setup_link_event\n");
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct netif *nif = &a->ndev.n;
    g_dev_status = 0;
    nif->flags &= ~NETIF_FLAG_LINK_UP;
    sched_reset();
    g_defer_bh = 1;
    g_status_read_hook = setup_window_hook;
    boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
    g_status_read_hook = NULL;
    g_defer_bh = 0;
    CHECK(ok, "setup completed");
    drain_deferred();
    CHECK(nif->flags & NETIF_FLAG_LINK_UP,
          "link-up event during setup's link update was lost: link left down "
          "while the device reports up");
    sched_reset();
    g_dev_status = 0;
}

/* Scenario 117 (SMP build): the end of setup arms the interrupts while it
 * still holds global_lock.  DEVICE_RUNNING is set by then, so a reset can
 * start on another CPU as soon as the lock is free and it frees what the
 * turnup reads.  Observer: the interrupt-throttle writes of the turnup see
 * the lock taken. */
static gve g_tu_a;
static u32 g_tu_total, g_tu_unlocked;
static void tu_db_hook(u64 offset, u32 val)
{
    u32 itr = GVE_DQO_ITR_ENABLE | ((GVE_DQO_RX_IRQ_THROTTLE_US / 2) <<
                                    GVE_DQO_ITR_INTERVAL_SHIFT);
    if (val != itr)
        return;
    g_tu_total++;
    if (!__atomic_load_n(&g_tu_a->global_lock.w, __ATOMIC_RELAXED))
        g_tu_unlocked++;
}
static void scenario_setup_turnup_locked(void)
{
    rprintf("scenario_setup_turnup_locked\n");
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 2);
    g_tu_a = a;
    g_tu_total = g_tu_unlocked = 0;
    g_db_hook = tu_db_hook;
    boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
    g_db_hook = NULL;
    CHECK(ok, "setup completed");
    CHECK(g_tu_total == a->num_queues, "the turnup armed %u of %u RX queues",
          g_tu_total, a->num_queues);
    CHECK(g_tu_unlocked == 0, "%u interrupt arming writes ran without "
          "global_lock: a reset on another CPU could free what they read",
          g_tu_unlocked);
}

/* Scenario 118 (SMP build): a watchdog tick that finds global_lock taken (a
 * reset or a link update) does nothing: a reset on another CPU frees the
 * rings and counters the tick reads.  Observer: the tick consumes
 * first_interrupt of the RX queue; under the lock it must not. */
static void scenario_watchdog_skips_when_locked(void)
{
    rprintf("scenario_watchdog_skips_when_locked\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    a->rx_dqo[0].first_interrupt = true;
    spin_lock(&a->global_lock);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->rx_dqo[0].first_interrupt, "a tick that met global_lock held "
          "ran its checks");
    spin_unlock(&a->global_lock);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(!a->rx_dqo[0].first_interrupt, "the next tick ran its checks");
    CHECK(!__atomic_load_n(&a->global_lock.w, __ATOMIC_RELAXED),
          "the tick left global_lock taken");
}

/* Scenario 119 (SMP build): the queue create functions do not initialise the
 * queue locks.  A reset rebuilds the queues while a late sender or a stale
 * service pass can hold or wait on the lock; initialising a taken lock lets
 * two holders in.  Observer: the init functions leave a taken lock taken. */
static void scenario_queue_locks_kept(void)
{
    rprintf("scenario_queue_locks_kept\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    spin_lock(&a->tx_dqo[0].ring_mtx);
    spin_lock(&a->rx_dqo[0].service_lock);
    gve_tx_init_dqo(&a->tx_dqo[0]);
    gve_rx_dqo_init(&a->rx_dqo[0]);
    CHECK(__atomic_load_n(&a->tx_dqo[0].ring_mtx.w, __ATOMIC_RELAXED),
          "DQO: the TX create re-initialised a taken ring_mtx");
    CHECK(__atomic_load_n(&a->rx_dqo[0].service_lock.w, __ATOMIC_RELAXED),
          "DQO: the RX create re-initialised a taken service_lock");
    spin_unlock(&a->tx_dqo[0].ring_mtx);
    spin_unlock(&a->rx_dqo[0].service_lock);

    gve b = bring_up(GVE_DEV_OPT_ID_GQI_RDA, 1);
    spin_lock(&b->tx[0].ring_mtx);
    spin_lock(&b->rx[0].service_lock);
    gve_tx_init_gqi(&b->tx[0]);
    gve_rx_init(&b->rx[0]);
    CHECK(__atomic_load_n(&b->tx[0].ring_mtx.w, __ATOMIC_RELAXED),
          "GQI: the TX create re-initialised a taken ring_mtx");
    CHECK(__atomic_load_n(&b->rx[0].service_lock.w, __ATOMIC_RELAXED),
          "GQI: the RX create re-initialised a taken service_lock");
    spin_unlock(&b->tx[0].ring_mtx);
    spin_unlock(&b->rx[0].service_lock);
}

#endif /* GVE_HARNESS_SMP */

#ifndef GVE_HARNESS_SMP
/* Scenario 66a: a send on another CPU passed gve_netif_up() just before the
 * reset (here: this CPU) cleared NETIF_FLAG_UP and destroyed the TX queues
 * (nanos lwIP has no big lock).  The hook runs the reset's teardown in that
 * window, then the send continues on the queue it picked.  The software ring
 * outlives the queue, so the send must not touch freed memory: the packet is
 * accepted into the ring, waits there while the reset runs, and is sent by
 * the first drain after the reset; nothing leaks. */
static gve g_r5_adapter;
static void r5_teardown_hook(void)
{
    gve a = g_r5_adapter;
    atomic_test_and_set_bit(&a->flags, GVE_FLAG_ONGOING_RESET);
    gve_netif_set_up(&a->ndev.n, false);
    gve_teardown_queues(a);
}

/* the rest of the reset, after its teardown */
static void r5_finish_reset(gve a)
{
    gve_free_device_resources(a);
    CHECK(gve_cfg_device_resources(a), "reset: device resources again");
    if (a->dqo)
        CHECK(gve_get_ptype_map_dqo(a), "reset: ptype map again");
    CHECK(gve_setup_queues(a), "reset: queues again");
    atomic_test_and_set_bit(&a->flags, GVE_FLAG_DEVICE_RUNNING);
    gve_netif_set_up(&a->ndev.n, true);
    atomic_clear_bit(&a->flags, GVE_FLAG_ONGOING_RESET);
}

static void scenario_linkoutput_vs_teardown(void)
{
    rprintf("scenario_linkoutput_vs_teardown\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    g_r5_adapter = a;
    struct pbuf *p = make_pkt(64);
    queue br = tx->br;
    CHECK(br != NULL, "queue has its software ring before the send");
    g_cpu_hook = r5_teardown_hook;
    err_t e = gve_linkoutput_dqo(&a->ndev.n, p);
    g_cpu_hook = NULL;
    CHECK(e == ERR_OK, "the racing send was accepted (%d)", e);
    CHECK(tx->br == br && !queue_empty(tx->br),
          "the packet waits in the surviving software ring");
    r5_finish_reset(a);
    CHECK(tx->br == br, "the ring survived the reset (same ring, no second "
          "allocation)");
    apply((thunk)&tx->enqueue_task);
    CHECK(tx->tx_stats.cnt == 1 && queue_empty(tx->br),
          "the first drain after the reset sent the packet (%d sent)",
          (int)tx->tx_stats.cnt);
    CHECK(p->ref == 2, "the sent packet is held by the lwIP caller and the "
          "queue (ref %d)", (int)p->ref);
    gve_teardown_queues(a);
    CHECK(p->ref == 1, "teardown released the queue's reference, none is "
          "stuck in the software ring (ref %d)", (int)p->ref);
    pbuf_free(p);
}

/* r7: a send that lands while the real reset still has ONGOING_RESET set
 * (here: at the reset's own DEVICE_STATUS read, after the queues are back
 * and NETIF_FLAG_UP is restored).  No later send happens on the queue.  The
 * packet must still leave once the reset is over. */
static struct pbuf *g_r7_p;
static void r7_send_hook(void)
{
    gve a = (gve)g_life_netif->state;
    err_t e = a->ndev.n.linkoutput(&a->ndev.n, g_r7_p);
    CHECK(e == ERR_OK, "r7: send in the reset window accepted (%d)", e);
}

static void r7_variant(u16 opt)
{
    gve a = bring_up(opt, 1);
    gve_setup_linkoutput(a, &a->ndev.n);
    queue br = a->dqo ? a->tx_dqo[0].br : a->tx[0].br;
    g_r7_p = make_pkt(64);
    sched_reset();
    g_status_read_hook = r7_send_hook;
    gve_trigger_reset(a);           /* BH runs synchronously */
    g_status_read_hook = NULL;
    drain_deferred();
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING), "r7: reset done");
    CHECK(queue_empty(br),
          "r7 (opt %d): packet sent during the reset window is still in the "
          "software ring after the reset with no later send: stuck",
          (int)opt);
    gve_teardown_queues(a);
    pbuf_free(g_r7_p);
}

static void scenario_r7_send_in_reset_window(void)
{
    rprintf("scenario_r7_send_in_reset_window\n");
    r7_variant(GVE_DEV_OPT_ID_DQO_RDA);
    r7_variant(GVE_DEV_OPT_ID_GQI_RDA);
}

static void scenario_linkoutput_vs_teardown_gqi(void)
{
    rprintf("scenario_linkoutput_vs_teardown_gqi\n");
    gve a = bring_up(GVE_DEV_OPT_ID_GQI_RDA, 1);
    gve_setup_linkoutput(a, &a->ndev.n);
    gve_tx_queue tx = &a->tx[0];
    g_r5_adapter = a;
    struct pbuf *p = make_pkt(64);
    queue br = tx->br;
    CHECK(br != NULL, "queue has its software ring before the send");
    g_cpu_hook = r5_teardown_hook;
    err_t e = a->ndev.n.linkoutput(&a->ndev.n, p);
    g_cpu_hook = NULL;
    CHECK(e == ERR_OK, "the racing send was accepted (%d)", e);
    CHECK(tx->br == br && !queue_empty(tx->br),
          "the packet waits in the surviving software ring");
    r5_finish_reset(a);
    gve_setup_linkoutput(a, &a->ndev.n);
    CHECK(tx->br == br, "the ring survived the reset (same ring, no second "
          "allocation)");
    apply((thunk)&tx->enqueue_task);
    CHECK(tx->tx_stats.cnt == 1 && queue_empty(tx->br),
          "the first drain after the reset sent the packet (%d sent)",
          (int)tx->tx_stats.cnt);
    CHECK(p->ref == 2, "the sent packet is held by the lwIP caller and the "
          "queue (ref %d)", (int)p->ref);
    gve_teardown_queues(a);
    CHECK(p->ref == 1, "teardown released the queue's reference, none is "
          "stuck in the software ring (ref %d)", (int)p->ref);
    pbuf_free(p);
}
#endif

/* Scenario 65: ring-size sweep — every supported descriptor-ring size
 * (64 = GVE_MIN_RING_SIZE, 256, 1024, 4096) works for TX and RX in all four
 * queue formats: a packet round-trips and the queue tears down with no leak. */
static void scenario_ring_sizes(void)
{
    rprintf("scenario_ring_sizes\n");
    u16 sizes[] = { 64, 256, 1024, 4096 };
    for (unsigned s = 0; s < sizeof(sizes)/sizeof(sizes[0]); s++) {
        u16 n = sizes[s];

        /* DQO-RDA and DQO-QPL TX + RX. */
        for (int qpl = 0; qpl <= 1; qpl++) {
            gve adapter = make_adapter();
            gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
            gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
            int live = pbufs_live;
            make_tx_dqo_mode(adapter, tx, n, qpl);
            struct pbuf *p = make_pkt(100);
            u16 tag = send_pkt(tx, adapter, p);
            CHECK(tx->head >= 2, "DQO%s TX size %u: descriptors written",
                  qpl ? ss("-QPL") : ss("-RDA"), n);
            dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
            run_cleanup(tx);
            pbuf_free(p);

            make_rx_dqo_mode(adapter, rx, n, qpl);
            gve_rx_dqo_fill(rx);
            int d = rx_delivered;
            dqo_dev_rx_complete(rx, 100, true, false);
            run_rx_service(rx);
            CHECK(rx_delivered == d + 1, "DQO%s RX size %u: packet delivered",
                  qpl ? ss("-QPL") : ss("-RDA"), n);
            free_rx_dqo(rx);
            CHECK(pbufs_live == live, "DQO%s size %u: no leak",
                  qpl ? ss("-QPL") : ss("-RDA"), n);
        }

        /* GQI-RDA and GQI-QPL TX + RX. */
        for (int rda = 0; rda <= 1; rda++) {
            gve adapter = make_adapter_gqi(rda);
            gve_tx_queue tx = &adapter->tx[0];
            gve_rx_queue rx = &adapter->rx[0];
            int live = pbufs_live;
            make_tx_gqi(adapter, tx, n);
            gve_setup_linkoutput(adapter, &adapter->ndev.n);
            struct pbuf *p = make_pkt(100);
            adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
            CHECK(tx->head >= 1, "GQI-%s TX size %u: descriptor written",
                  rda ? ss("RDA") : ss("QPL"), n);
            gqi_dev_tx_complete_all(adapter, tx);
            run_tx_gqi_cleanup(tx);
            pbuf_free(p);

            make_rx_gqi(adapter, rx, n);
            int d = rx_delivered;
            gqi_dev_rx_complete(rx, 100, 0);
            apply((thunk)&rx->service);
            CHECK(rx_delivered == d + 1, "GQI-%s RX size %u: packet delivered",
                  rda ? ss("RDA") : ss("QPL"), n);
            CHECK(pbufs_live == live, "GQI-%s size %u: no leak (TX path)",
                  rda ? ss("RDA") : ss("QPL"), n);
        }
    }
}

/* Scenario 66: allocation accounting — the TX-RDA hot path makes ZERO heap
 * allocations per packet (it maps the pbuf's physical address; it does not
 * copy or allocate).  A regression that added a per-packet alloc would be
 * caught here.  RX-RDA in contrast allocates exactly one pbuf per posted
 * buffer (the receive buffer). */
static void scenario_alloc_accounting(void)
{
    rprintf("scenario_alloc_accounting\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 4096);
    adapter->general = count_heap();        /* count driver allocations */
    adapter->contiguous = count_heap();

    const int N = 1000;
    struct pbuf *pkts[1000];
    for (int i = 0; i < N; i++)
        pkts[i] = make_pkt(64);             /* pre-allocated (not the hot path) */

    u64 ha0 = g_heap_allocs, pa0 = pbuf_alloc_calls;
    for (int i = 0; i < N; i++)
        send_pkt(tx, adapter, pkts[i]);     /* the hot path */
    CHECK(g_heap_allocs == ha0, "TX-RDA send made no driver heap allocations");
    CHECK(pbuf_alloc_calls == pa0, "TX-RDA send allocated no pbufs");

    adapter->general = gh; adapter->contiguous = contig_heap();
    for (u16 t = 0; t <= tx->mask; t++)
        if (tx->seg_counts[t])
            dqo_dev_complete_pkt(&the_dev, t, GVE_DQO_COMPL_TYPE_PKT);
    while (tx->compl_head < (u32)N)
        run_cleanup(tx);
    for (int i = 0; i < N; i++)
        pbuf_free(pkts[i]);
}

/* Scenario 60: RX multiqueue — four RX queues each consume their own
 * completions independently (own compl_head / buffer pool) and deliver
 * packets tagged with their own per-queue napi_id. */
static void scenario_rx_multiqueue(void)
{
    rprintf("scenario_rx_multiqueue\n");
    gve adapter = make_adapter();
    adapter->num_queues = 4;
    for (int q = 0; q < 4; q++)
        make_rx_dqo(adapter, &adapter->rx_dqo[q], 256);
    int delivered_before = rx_delivered;
    int live_before = pbufs_live;
    int counts[4] = { 5, 12, 3, 20 };

    for (int q = 0; q < 4; q++) {
        gve_rx_dqo_queue rx = &adapter->rx_dqo[q];
        gve_rx_dqo_fill(rx);
        for (int i = 0; i < counts[q]; i++)
            dqo_dev_rx_complete(rx, 100, true, false);
    }
    int total = 0;
    for (int q = 0; q < 4; q++) {
        g_last_input_napi = 0xffff;
        run_rx_service(&adapter->rx_dqo[q]);
        CHECK(adapter->rx_dqo[q].compl_head == (u32)counts[q],
              "queue %d consumed exactly its %d completions (%u)",
              q, counts[q], adapter->rx_dqo[q].compl_head);
        CHECK(g_last_input_napi == (u16)(q + 1),
              "queue %d packets tagged napi_id %d (got %d)",
              q, q + 1, g_last_input_napi);
        total += counts[q];
    }
    CHECK(rx_delivered == delivered_before + total,
          "every queue delivered its packets (%d total)", total);
    for (int q = 0; q < 4; q++)
        free_rx_dqo(&adapter->rx_dqo[q]);
    CHECK(pbufs_live == live_before, "no leak across the RX queues");
}

/* Scenario 61: RX cleaning budget — one service call retires a bounded
 * number of completions (two sweeps of GVE_CLEAN_BUDGET x GVE_RX_BUDGET
 * around the IRQ re-arm), and a second call finishes the rest, so a single
 * run cannot monopolise the runloop CPU. */
static void scenario_rx_budget(void)
{
    rprintf("scenario_rx_budget\n");
    gve adapter = make_adapter();
    gve_rx_dqo_queue rx = &adapter->rx_dqo[0];
    make_rx_dqo(adapter, rx, 2048);
    gve_rx_dqo_fill(rx);
    const int per_call = 2 * GVE_CLEAN_BUDGET * GVE_RX_BUDGET;   /* 1024 */
    const int N = per_call + 100;
    for (int i = 0; i < N; i++)
        dqo_dev_rx_complete(rx, 100, true, false);

    /* Defer everything the service schedules: a driver that re-queues itself
     * must not recurse into the run that queued it, and the log then shows
     * exactly what it asked for. */
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    run_rx_service(rx);
    g_defer_bh = 0;
    g_defer_async = 0;
    CHECK(rx->compl_head == (u32)per_call,
          "one service call bounded to %d completions (got %u)",
          per_call, rx->compl_head);
    /* The run ended with its budget spent and completions still in the ring:
     * the interrupt was re-armed before the last pass, so the device will not
     * fire again for work that was already there.  The service has to queue
     * itself, otherwise the remainder waits for unrelated traffic or the
     * watchdog (a stall the old version of this scenario encoded by calling
     * the service a second time by hand). */
    CHECK(sched_log_has((thunk)&rx->service),
          "budget exhausted with %d completions left but the service did "
          "not re-schedule itself", N - (int)rx->compl_head);
    /* the re-scheduled run (or, for a driver that did not queue one, a
     * manual one) finishes the rest */
    drain_deferred();
    if (rx->compl_head != (u32)N)
        run_rx_service(rx);
    CHECK(rx->compl_head == (u32)N, "the next run drains the rest (%u)",
          rx->compl_head);

    /* A run that finishes inside its budget must NOT queue itself. */
    for (int i = 0; i < 10; i++)
        dqo_dev_rx_complete(rx, 100, true, false);
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    run_rx_service(rx);
    g_defer_bh = 0;
    g_defer_async = 0;
    CHECK(rx->compl_head == (u32)N + 10, "short backlog fully drained (%u)",
          rx->compl_head);
    CHECK(!sched_log_has((thunk)&rx->service),
          "service re-scheduled itself with nothing left to do");
    drain_deferred();
    free_rx_dqo(rx);
}

/* Scenario 62: TX cleaning budget — one cleanup retires at most
 * GVE_TX_CLEAN_BUDGET completions; the rest wait for the next call. */
static void scenario_tx_cleanup_budget(void)
{
    rprintf("scenario_tx_cleanup_budget\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 1024);
    int live_before = pbufs_live;
    const int N = 200;
    struct pbuf *pkts[200];
    u16 tags[200];
    for (int i = 0; i < N; i++) {
        pkts[i] = make_pkt(64);
        tags[i] = send_pkt(tx, adapter, pkts[i]);
    }
    for (int i = 0; i < N; i++)
        dqo_dev_complete_pkt(&the_dev, tags[i], GVE_DQO_COMPL_TYPE_PKT);

    run_cleanup(tx);
    CHECK(tx->compl_head == (u32)GVE_TX_CLEAN_BUDGET,
          "one cleanup bounded to %d completions (got %u)",
          GVE_TX_CLEAN_BUDGET, tx->compl_head);
    while (tx->compl_head < (u32)N)
        run_cleanup(tx);
    CHECK(tx->compl_head == (u32)N, "subsequent cleanups retire the rest");
    for (int i = 0; i < N; i++)
        pbuf_free(pkts[i]);
    CHECK(pbufs_live == live_before, "no leak across the budgeted cleanup");
}

/* Scenario 63: watchdog queue rotation — with 8 queues and
 * GVE_TX_MONITORED_QUEUES=4 checked per tick, the cursor advances by 4 each
 * tick and wraps after two ticks (a full sweep), so all queues are monitored
 * over ceil(N/4) ticks without checking them all every tick. */
static void scenario_watchdog_rotation(void)
{
    rprintf("scenario_watchdog_rotation\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 8);
    CHECK(a->num_queues == 8, "8 queues for the rotation test (got %d)",
          a->num_queues);
    for (u32 q = 0; q < a->num_queues; q++)
        a->rx_dqo[q].first_interrupt = true;     /* avoid the no-interrupt reset */
    a->next_monitored_tx_qid = 0;
    u64 wd0 = a->dev_stats.wd_expired;

    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->next_monitored_tx_qid == GVE_TX_MONITORED_QUEUES,
          "tick 1 advanced the cursor to %d (got %d)",
          GVE_TX_MONITORED_QUEUES, a->next_monitored_tx_qid);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->next_monitored_tx_qid == 0,
          "tick 2 wrapped the cursor back to 0 (got %d)",
          a->next_monitored_tx_qid);
    CHECK(a->dev_stats.wd_expired == wd0, "healthy queues: no reset during rotation");
    total_processors = saved_tp;
}

/* Scenario 64: per-queue MSI-X layout — bring-up installs one mgmt IRQ at
 * slot 2N and one RX IRQ per queue at slots N..2N-1 (the TX notify slots
 * 0..N-1 are allocated but have no handler — TX completion is polled). */
static void scenario_msix_layout(void)
{
    rprintf("scenario_msix_layout\n");
    int saved_tp = total_processors;
    g_msix_nslots = 0;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 4);
    u32 nq = a->num_queues;
    CHECK(nq == 4, "4 queues (got %d)", nq);
    CHECK(g_msix_nslots == (int)(nq + 1),
          "nq+1 MSI-X handlers installed (mgmt + one per RX queue), got %d",
          g_msix_nslots);
    CHECK(g_msix_slots[0] == (int)(2 * nq),
          "management IRQ at slot 2N=%d (got %d)", 2 * nq, g_msix_slots[0]);
    boolean rx_ok = true;
    for (u32 i = 0; i < nq; i++) {
        boolean found = false;
        for (int j = 1; j < g_msix_nslots; j++)
            if (g_msix_slots[j] == (int)(nq + i))
                found = true;
        if (!found)
            rx_ok = false;
    }
    CHECK(rx_ok, "each RX queue i has an MSI-X handler at slot N+i");
    total_processors = saved_tp;
}

/* Scenario 75: the GQI RX completion ring and the data ring are both indexed
 * with rx->mask (= rx_desc_cnt - 1).  A device that reports fewer data slots
 * (rx_pages_per_qpl) than ring entries (rx_queue_entries) would have the
 * driver index rx->data out of bounds, so the ring size must be clamped to
 * the slot count at describe time.  The observer is the negotiated size and
 * the mask the queue is actually built with. */
static void scenario_gqi_slot_clamp(void)
{
    rprintf("scenario_gqi_slot_clamp\n");
    int saved_tp = total_processors;

    g_desc_rx_entries = 256;
    g_desc_rx_pages = 128;
    gve a = bring_up(0, 1);                    /* GQI-QPL */
    desc_model_reset();

    CHECK(!a->dqo && !a->raw_addressing, "GQI-QPL adapter");
    CHECK(a->rx_data_slot_cnt == 128, "device slot count is 128 (got %d)",
          a->rx_data_slot_cnt);
    CHECK(a->rx_desc_cnt == 128,
          "rx_desc_cnt (%d) must be clamped to the 128 data slots the device "
          "reported, or rx->data is indexed out of bounds", a->rx_desc_cnt);
    CHECK(a->rx[0].mask == 127,
          "RX ring mask is %d, ring would address past the 128-entry data ring",
          a->rx[0].mask);

    total_processors = saved_tp;
}

/* Bring up DQO-QPL (descriptor reporting NO TX pages) and send one packet;
 * report whether the queue accepted it. */
static boolean dqo_qpl_send_one(gve a, struct pbuf **kept)
{
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    struct pbuf *p = make_pkt(100);
    *kept = p;
    a->ndev.n.linkoutput(&a->ndev.n, p);
    return tx->tx_stats.cnt == 1;
}

/* Scenario 76: DQO-QPL sizing.  The TX bounce region must hold at least one
 * slot per descriptor-ring tag even when the descriptor reports
 * tx_pages_per_qpl == 0 (DQO devices carry their QPL sizing in the DQO_QPL
 * option, not in the GQI descriptor field), otherwise no packet can ever be
 * sent; and the total number of registered pages must respect
 * max_registered_pages (the device refuses registrations beyond it, and the
 * driver is expected to size its page lists to fit instead of finding out by
 * failing).  Observers: the queue's qpl_num_slots, the TX packet counter, and
 * the device model's record of the highest page total the driver ever asked
 * for (counted even when the request is refused). */
static void scenario_dqo_qpl_sizing(void)
{
    rprintf("scenario_dqo_qpl_sizing\n");
    int saved_tp = total_processors;

    /* (a) descriptor reports no TX pages. */
    qpl_model_reset();
    g_desc_tx_pages = 0;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 1);
    desc_model_reset();
    CHECK(a->dqo && a->dqo_qpl, "negotiated DQO-QPL");
    if (CHECK_RUNNING(a)) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        int live_before = pbufs_live;
        CHECK(tx->qpl_num_slots >= a->tx_desc_cnt,
              "TX QPL has %d bounce slots for %d descriptors; with "
              "tx_pages_per_qpl == 0 the driver must size it itself",
              (int)tx->qpl_num_slots, (int)a->tx_desc_cnt);
        struct pbuf *p;
        boolean sent = dqo_qpl_send_one(a, &p);
        CHECK(sent, "packet accepted by the DQO-QPL TX queue (cnt %d, "
              "queue_stop %d)", (int)tx->tx_stats.cnt,
              (int)tx->tx_stats.queue_stop);
        gve_teardown_queues(a);     /* releases anything the driver kept */
        pbuf_free(p);
        CHECK(pbufs_live == live_before, "no pbuf leak (a)");
    }

    /* (b) the device caps the registered pages below what the queue pair
     * needs (2 KB buffers: 128 pages of TX bounce + 128 pages of RX). */
    qpl_model_reset();
    g_desc_tx_pages = 0;
    g_desc_max_reg_pages = 100;
    gve b = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 1);
    desc_model_reset();
    CHECK(g_reg_pages_peak <= 100,
          "driver asked the device to register %d pages in total, over the "
          "device's max_registered_pages of 100", (int)g_reg_pages_peak);
    if (CHECK_RUNNING(b)) {
        gve_tx_dqo_queue tx = &b->tx_dqo[0];
        int live_before = pbufs_live;
        struct pbuf *p;
        boolean sent = dqo_qpl_send_one(b, &p);
        CHECK(sent, "packet accepted when the page limit shrinks the QPLs "
              "(cnt %d)", (int)tx->tx_stats.cnt);
        gve_teardown_queues(b);
        pbuf_free(p);
        CHECK(pbufs_live == live_before, "no pbuf leak (b)");
    }
    qpl_model_reset();

    /* (c) asymmetric rings must shrink independently: TX already at its
     * minimum must not prevent RX from fitting the registered-page limit. */
    g_desc_tx_entries = GVE_MIN_RING_SIZE;
    g_desc_rx_entries = 256;
    g_desc_max_reg_pages = 100;
    gve c = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 1);
    desc_model_reset();
    CHECK(g_reg_pages_peak <= 100, "asymmetric rings exceeded the page limit");
    /* only the ring that has to shrink does: TX stays at its minimum, RX is
     * halved once (32 + 64 pages fit 100) */
    CHECK(c->tx_desc_cnt == GVE_MIN_RING_SIZE && c->rx_desc_cnt == 128,
          "asymmetric rings: TX %d (want %d), RX %d (want 128)",
          (int)c->tx_desc_cnt, GVE_MIN_RING_SIZE, (int)c->rx_desc_cnt);
    if (CHECK_RUNNING(c))
        gve_teardown_queues(c);
    qpl_model_reset();

    /* (d) a device unable to fit even one minimum-size pair must fail
     * before registering any pages, rather than submitting an excess QPL. */
    g_desc_max_reg_pages = GVE_MIN_RING_SIZE - 1;
    gve d = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 1);
    desc_model_reset();
    CHECK(!(d->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "setup accepted a page budget below one minimum queue pair");
    CHECK(g_reg_pages_peak == 0, "impossible budget attempted page registration");
    qpl_model_reset();

    /* (e) page budgets are 64-bit: capping queue count must precede any
     * narrowing conversion, even when the quotient is larger than u32. */
    g_desc_max_reg_pages = ((u64)1 << 32) * GVE_MIN_RING_SIZE;
    gve e = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 4);
    desc_model_reset();
    CHECK(e->num_queues == 4, "large page budget truncated the queue count");
    if (CHECK_RUNNING(e))
        gve_teardown_queues(e);
    qpl_model_reset();

    /* (f) a budget that holds two minimum-size pairs but not four: with four
     * CPUs available the driver must create two queue pairs rather than four
     * rings too small to exist. */
    u32 min_pair = 2 * ((GVE_MIN_RING_SIZE * GVE_DQO_BUF_SIZE + PAGESIZE - 1) /
                        PAGESIZE);       /* TX + RX pages at minimum size */
    g_desc_max_reg_pages = 2 * min_pair + 10;
    gve f = bring_up(GVE_DEV_OPT_ID_DQO_QPL, 4);
    desc_model_reset();
    CHECK(f->num_queues == 2,
          "page budget of two minimum pairs gave %d queues", (int)f->num_queues);
    CHECK(g_reg_pages_peak <= 2 * min_pair + 10,
          "driver asked the device to register %d pages in total, over the "
          "budget of %d", (int)g_reg_pages_peak, (int)(2 * min_pair + 10));
    if (CHECK_RUNNING(f))
        gve_teardown_queues(f);
    qpl_model_reset();

    total_processors = saved_tp;
}

/* Scenario 77: the number of DQO TX packets in flight is bounded by the
 * completion ring.  Every packet produces one PKT completion and, every
 * GVE_TX_MIN_RE_INTERVAL descriptors, a descriptor-report completion too, so
 * the device can have at most (complq - complq / GVE_TX_MIN_RE_INTERVAL) / 2
 * completions outstanding before the ring wraps onto unread entries (Linux
 * gve_tx_dqo.c sizes num_pending_packets this way).  The driver's only bound
 * today is descriptor-ring space, which admits more packets than that.
 * Observer: the tag pool, i.e. how many packets are in flight at the moment
 * the queue stops accepting. */
static void scenario_dqo_pending_cap(void)
{
    rprintf("scenario_dqo_pending_cap\n");
    gve adapter = make_adapter();
    gve_tx_dqo_queue tx = &adapter->tx_dqo[0];
    make_tx_dqo(adapter, tx, 256);
    int live_before = pbufs_live;

    struct pbuf *kept[300];
    int sent = 0;
    while (tx->running && sent < 300) {
        /* Two descriptors per packet: 126 of them would still fit the
         * 256-entry descriptor ring, so only the in-flight cap can stop the
         * queue below the bound of 124. */
        struct pbuf *p = make_pkt(64);
        kept[sent++] = p;
        gve_linkoutput_dqo(&adapter->ndev.n, p);
    }
    CHECK(!tx->running, "queue stopped under backpressure (sent %d)", sent);
    CHECK((tx->mask + 1) - (tx->head - tx->desc_tail) >=
              2 + GVE_TX_DQO_MIN_DESC_GAP,
          "the queue stopped for the in-flight cap, not for descriptor "
          "space (%d descriptors free)",
          (int)((tx->mask + 1) - (tx->head - tx->desc_tail)));

    u32 complq = (u32)tx->mask + 1;
    u32 inflight = complq - (u32)(tx->tags_ntc - tx->tags_ntu);
    u32 bound = (complq - complq / GVE_TX_MIN_RE_INTERVAL) / 2;
    CHECK(inflight <= bound,
          "%d packets in flight on a %d-entry completion ring, bound is %d",
          (int)inflight, (int)complq, (int)bound);

    /* balance the pbufs: retire everything, let the held packet through, and
     * retire that too */
    drain_tx_dqo_all(tx);
    apply((thunk)&tx->enqueue_task);
    drain_tx_dqo_all(tx);
    for (int i = 0; i < sent; i++)
        pbuf_free(kept[i]);
    CHECK(pbufs_live == live_before, "no leak (pending cap)");
}

/* Scenario 78: an idle GQI TX queue whose completions the device has already
 * posted must not be declared stuck.
 *
 * TX completion is polled: the event counter is only read by the next
 * transmit (or a wakeup kick).  A burst that ends without a further transmit
 * leaves every descriptor completed but un-retired, with its submit stamp
 * still set — and once GVE_TX_WATCHDOG_MS has passed the watchdog counts
 * those stamps as missing completions and resets the adapter, though nothing
 * is wrong with the device.  The watchdog only kicks queues that are stopped;
 * a running queue with in-flight work needs the same kick before its stamps
 * are judged (ENA's watchdog is likewise fed by its TX-IRQ cleanup).
 *
 * Observers: wd_expired, tx->tail, and deferred cleanup scheduling.  The
 * cleanup budget is GVE_TX_CLEAN_BUDGET descriptors per run, so draining all
 * 200 takes two runs. */
static void scenario_tx_idle_no_false_reset_gqi(void)
{
    rprintf("scenario_tx_idle_no_false_reset_gqi\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);                    /* GQI-QPL, one queue */
    gve_tx_queue tx = &a->tx[0];
    const int N = 200;
    struct pbuf *pk[200];
    int live_before = pbufs_live;

    for (int i = 0; i < N; i++) {
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    CHECK(tx->head == (u32)N && tx->tail == 0,
          "burst of %d packets in flight (head %d tail %d)", N,
          (int)tx->head, (int)tx->tail);

    /* The device completes everything; no further transmit follows. */
    gqi_dev_tx_complete_all(a, tx);

    /* ... and the stamps are older than the watchdog deadline. */
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (u32 s = tx->tail; s != tx->head; s++)
        if (tx->tx_timestamps[s & tx->mask])
            tx->tx_timestamps[s & tx->mask] = old;

    u64 wd0 = a->dev_stats.wd_expired;
    sched_reset();
    g_deferred_n = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;

    CHECK(a->dev_stats.wd_expired == wd0,
          "idle queue with %d completed-but-unretired packets counted as "
          "stuck (wd_expired %d -> %d)", N, (int)wd0,
          (int)a->dev_stats.wd_expired);
    CHECK(g_deferred_n == 1,
          "watchdog schedules one cleanup for the queue (got %d)",
          g_deferred_n);
    CHECK(tx->tail == 0,
          "async cleanup ran inline despite being deferred (tail %d)",
          (int)tx->tail);

    drain_deferred();
    CHECK(tx->tail > 0,
          "the deferred cleanup made progress (tail still %d)",
          (int)tx->tail);

    /* a second tick finishes what the first run's budget left */
    a->next_monitored_tx_qid = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;
    CHECK(a->dev_stats.wd_expired == wd0, "second tick: still no reset");
    CHECK(g_deferred_n == 1, "second tick schedules the remaining cleanup");
    drain_deferred();
    CHECK(tx->tail == tx->head,
          "all completions retired after the second tick (tail %d head %d)",
          (int)tx->tail, (int)tx->head);

    for (int i = 0; i < N; i++)
        pbuf_free(pk[i]);
    CHECK(pbufs_live == live_before, "no leak (idle gqi)");
    total_processors = saved_tp;
}

/* Scenario 79: a DQO packet whose MISS completion was recorded and whose
 * REINJECT the device has since posted, with no transmit afterwards to read
 * it, must not be reported as a MISS that was never reinjected.
 *
 * The REINJECT is only consumed by the next cleanup, which runs from a
 * transmit; on an idle queue the recorded miss_times[] stamp ages while the
 * completion sits unread in the ring.  The watchdog must defer that judgement
 * until its async cleanup runs.
 * Observers: wd_expired and tag state before and after the async cleanup.
 * The REINJECT only clears state when it is actually consumed. */
static void scenario_tx_idle_miss_reinject_dqo(void)
{
    rprintf("scenario_tx_idle_miss_reinject_dqo\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    int live_before = pbufs_live;

    struct pbuf *p = make_pkt(100);
    u16 tag = send_pkt(tx, a, p);
    CHECK(tx->seg_counts[tag] == 2, "packet in flight under tag %d", tag);

    /* The device MISSes the packet and a cleanup records it ... */
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_MISS);
    run_cleanup(tx);
    CHECK(tx->miss_times[tag] != 0, "miss recorded for tag %d", tag);

    /* ... then posts the REINJECT.  No transmit follows, so nothing reads it. */
    dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_REINJECT);
    tx->miss_times[tag] = now(CLOCK_ID_MONOTONIC) -
                          milliseconds(GVE_TX_WATCHDOG_MS + 1000);

    u64 wd0 = a->dev_stats.wd_expired;
    sched_reset();
    g_deferred_n = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;

    CHECK(a->dev_stats.wd_expired == wd0,
          "miss whose REINJECT is already in the ring counted as never "
          "reinjected (wd_expired %d -> %d)", (int)wd0,
          (int)a->dev_stats.wd_expired);
    CHECK(g_deferred_bh_count == 0, "watchdog scheduled a reset (%d)",
          g_deferred_bh_count);
    CHECK(tx->miss_times[tag] != 0 && tx->seg_counts[tag] != 0,
          "deferred cleanup has not consumed REINJECT yet");
    CHECK(g_deferred_n == 1,
          "watchdog schedules one DQO cleanup (got %d)", g_deferred_n);

    drain_deferred();
    CHECK(tx->miss_times[tag] == 0,
          "deferred cleanup consumed REINJECT and cleared miss timestamp");
    CHECK(tx->seg_counts[tag] == 0,
          "deferred cleanup retired the reinjected tag");
    pbuf_free(p);
    CHECK(pbufs_live == live_before, "no leak (idle dqo miss)");
    total_processors = saved_tp;
}

/* Scenario 81: a DQO queue stopped for lack of descriptor space must still
 * get async cleanup when the device has posted completions.  The queue is
 * stopped with a packet waiting in br and fewer than GVE_TX_RESUME_THRESH
 * descriptors free (so the generic wakeup pass does not kick it); the
 * watchdog must schedule the cleanup, must not count the posted completions
 * as missing, and the cleanup must wake the queue and submit that packet
 * without a manual drain.  Three-descriptor packets stop the 256-entry ring
 * for space before the in-flight cap (124) is reached. */
static void scenario_watchdog_stopped_dqo(void)
{
    rprintf("scenario_watchdog_stopped_dqo\n");
    int saved_tp = total_processors;
    total_processors = 1;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    struct pbuf *kept[300];
    int sent = 0;
    int live_before = pbufs_live;

    while (tx->running && sent < 300) {
        struct pbuf *p = make_chain(2, 64);
        kept[sent++] = p;
        a->ndev.n.linkoutput(&a->ndev.n, p);
    }
    CHECK(!tx->running, "DQO queue stopped under backpressure (%d packets)", sent);
    CHECK(!queue_empty(tx->br), "stopped DQO queue retains software work");
    CHECK((tx->mask + 1) - (tx->head - tx->desc_tail) <
              GVE_TX_RESUME_THRESH,
          "stopped queue is below the resume threshold");

    /* The device completes all posted packets while the queue is stopped. */
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;
    u32 cursor = tx->desc_tail;
    u32 inflight = 0;
    while (cursor != tx->head) {
        u16 tag = tx->desc[(cursor + 1) & tx->mask].compl_tag;
        CHECK(tx->seg_counts[tag] != 0, "posted packet tag %d is in flight", tag);
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        cursor += tx->seg_counts[tag];
        inflight++;
    }
    CHECK(inflight > 32 && inflight < GVE_TX_CLEAN_BUDGET,
          "test filled a meaningful number of outstanding packets (%d)",
          (int)inflight);
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (u32 tag = 0; tag <= tx->mask; tag++)
        if (tx->tx_timestamps[tag])
            tx->tx_timestamps[tag] = old;

    u32 head_before = tx->head;
    u64 wd0 = a->dev_stats.wd_expired;
    u64 miss0 = tx->tx_stats.missing_tx_comp;
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;

    CHECK(a->dev_stats.wd_expired == wd0,
          "posted completions on a stopped queue are not counted missing");
    CHECK(tx->tx_stats.missing_tx_comp == miss0,
          "posted completions were judged against their submit stamps "
          "(%d counted)", (int)(tx->tx_stats.missing_tx_comp - miss0));
    CHECK(g_deferred_bh_count == 0, "pending completions did not schedule reset");
    CHECK(g_deferred_n == 1,
          "stopped in-flight queue schedules one cleanup (got %d)", g_deferred_n);
    CHECK(tx->head == head_before && !tx->running,
          "deferred cleanup has not run inline");

    drain_deferred();
    CHECK(tx->compl_head == inflight,
          "async cleanup consumed posted completions (%d of %d)",
          (int)tx->compl_head, (int)inflight);
    CHECK(tx->running && tx->head > head_before && queue_empty(tx->br),
          "async cleanup woke the stopped queue and submitted its queued packet");

    /* Retire the packet submitted by the wakeup through another watchdog
     * cleanup, keeping the regression independent of manual cleanup calls. */
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;
    cursor = tx->desc_tail;
    while (cursor != tx->head) {
        u16 tag = tx->desc[(cursor + 1) & tx->mask].compl_tag;
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        cursor += tx->seg_counts[tag];
    }
    g_deferred_n = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;
    CHECK(g_deferred_n == 1, "second watchdog tick schedules cleanup");
    drain_deferred();
    CHECK(tx->head == tx->desc_tail,
          "second watchdog cleanup retires the wakeup packet");

    for (int i = 0; i < sent; i++)
        pbuf_free(kept[i]);
    CHECK(pbufs_live == live_before, "no pbuf leak (stopped DQO watchdog)");
    sched_reset();
    total_processors = saved_tp;
}

/* Scenario 80: the watchdog must not touch device resources after it has
 * triggered a reset.
 *
 * gve_trigger_reset() sets RESETTING and queues the reset, which runs on any
 * CPU's runloop and starts by freeing the event counters.  The rotated loop
 * re-checks the reset flags at the top of every iteration, but the iteration
 * that raised the trigger is followed by the loop exit (here the rotation
 * budget breaks the loop right after the trigger), not by a re-check — and
 * the wakeup pass that follows reads adapter->event_counters[] for every
 * stopped TX queue.  If the reset has already freed them, that is a NULL
 * dereference.
 *
 * Observers: g_bh_hook models the reset starting on another CPU the moment it
 * is scheduled (event_counters becomes NULL), and trap_call() turns a
 * dereference into a failed check instead of a crash. */
int trap_call(void (*fn)(void *), void *arg);

static gve g_m2_adapter;
static u32 *g_m2_saved_counters;
static void m2_bh_hook(thunk t)
{
    if (t == (thunk)&g_m2_adapter->reset_handler && !g_m2_saved_counters) {
        g_m2_saved_counters = g_m2_adapter->event_counters;
        g_m2_adapter->event_counters = NULL;
    }
}
static void m2_tick(void *arg)
{
    gve a = arg;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
}

static void scenario_watchdog_gqi_trigger_then_wakeup(void)
{
    rprintf("scenario_watchdog_gqi_trigger_then_wakeup\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, GVE_TX_MONITORED_QUEUES);    /* GQI-QPL, 4 queues */
    CHECK(a->num_queues == GVE_TX_MONITORED_QUEUES,
          "%d queues, so one tick visits all of them and the rotation budget "
          "ends the loop", (int)a->num_queues);
    u32 nq = a->num_queues;
    u32 last = nq - 1;

    /* every TX queue is stopped with its ring empty: the wakeup pass would
     * read the event counter to decide whether to kick it */
    for (u32 i = 0; i < nq; i++) {
        a->tx[i].running = false;
        a->tx[i].stuck = false;
        a->rx[i].first_interrupt = true;       /* no RX-miss accounting */
    }
    /* the last monitored queue has a completion in its RX ring whose
     * interrupt never came, on the tick that crosses the limit */
    gve_rx_queue rx = &a->rx[last];
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = GVE_MAX_NO_INTERRUPT_ITERATIONS;
    a->event_counters[rx->event_counter_idx] = htobe32(rx->tail + 1);

    g_m2_adapter = a;
    g_m2_saved_counters = NULL;
    sched_reset();
    g_defer_bh = 1;
    g_bh_hook = m2_bh_hook;
    a->next_monitored_tx_qid = 0;
    int faulted = trap_call(m2_tick, a);
    g_bh_hook = NULL;
    g_defer_bh = 0;

    CHECK(g_deferred_bh_count == 1 && g_m2_saved_counters != NULL,
          "the RX no-interrupt limit scheduled the reset (%d scheduled)",
          g_deferred_bh_count);
    CHECK(!faulted,
          "watchdog dereferenced adapter->event_counters after triggering a "
          "reset that frees it");

    /* put the counters back so nothing downstream sees the model's NULL */
    if (g_m2_saved_counters)
        a->event_counters = g_m2_saved_counters;
    g_m2_saved_counters = NULL;
    total_processors = saved_tp;
}

/* Scenario 81: a packet the drain dequeued but could not write must not lose
 * its reference when the ring cannot take it back.
 *
 * The drain dequeues a packet, finds no room in the hardware ring and
 * enqueues it again — but the software ring (br) is a shared multi-producer
 * queue: other CPUs keep calling linkoutput, so by the time the drain
 * re-queues, the slot it just freed may be gone and enqueue() returns false.
 * The return value is ignored, so the packet (and the reference linkoutput
 * took for the queue) is simply lost.
 * Observer: g_dequeue_hook refills the ring between the dequeue and the
 * re-queue, and the pbuf count shows whether the reference was released. */
void (*g_dequeue_hook)(queue q);
static struct pbuf *g_g1_filler;
static void g1_fill_hook(queue q)
{
    g_dequeue_hook = NULL;                 /* one shot */
    for (;;) {                             /* other CPUs fill the ring */
        pbuf_ref(g_g1_filler);
        if (!enqueue(q, g_g1_filler)) {
            pbuf_free(g_g1_filler);
            break;
        }
    }
}

static void g1_variant(u16 opt, boolean dqo, sstring what)
{
    int saved_tp = total_processors;
    /* Baseline before bring_up: an RDA RX ring posts one pbuf per slot, and
     * the teardown below frees them, so counting after bring_up would
     * expect them to still be live. */
    int live_before = pbufs_live;
    gve a = bring_up(opt, 1);
    g_g1_filler = make_pkt(8);
    struct pbuf *p = make_pkt(64);

    u32 saved;
    if (dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        saved = tx->tags_ntu;
        tx->tags_ntu = tx->tags_ntc;       /* no free completion tag */
        g_dequeue_hook = g1_fill_hook;
        a->ndev.n.linkoutput(&a->ndev.n, p);
        g_dequeue_hook = NULL;
        CHECK(!tx->running && tx->tx_stats.cnt == 0,
              "%s: the write failed and the queue stopped", what);
        CHECK(tx->tx_stats.tx_dropped == 1,
              "%s: the packet the ring could not take back is counted in "
              "tx_dropped (%d)", what, (int)tx->tx_stats.tx_dropped);
        tx->tags_ntu = saved;
    } else {
        gve_tx_queue tx = &a->tx[0];
        saved = tx->head;
        tx->head = tx->tail + a->tx_desc_cnt;   /* hardware ring full */
        g_dequeue_hook = g1_fill_hook;
        a->ndev.n.linkoutput(&a->ndev.n, p);
        g_dequeue_hook = NULL;
        CHECK(!tx->running && tx->tx_stats.cnt == 0,
              "%s: the write failed and the queue stopped", what);
        CHECK(tx->tx_stats.tx_dropped == 1,
              "%s: the packet the ring could not take back is counted in "
              "tx_dropped (%d)", what, (int)tx->tx_stats.tx_dropped);
        tx->head = saved;
    }

    gve_teardown_queues(a);                /* frees the refilled ring */
    pbuf_free(p);                          /* the stack's own reference */
    pbuf_free(g_g1_filler);
    CHECK(pbufs_live == live_before,
          "%s: pbuf leaked when the re-queue after a failed write found the "
          "ring full (%d live, expected %d)", what, pbufs_live, live_before);
    total_processors = saved_tp;
}

static void scenario_tx_requeue_full(void)
{
    rprintf("scenario_tx_requeue_full\n");
    g1_variant(GVE_DEV_OPT_ID_DQO_RDA, true, ss("DQO-RDA"));
    g1_variant(GVE_DEV_OPT_ID_GQI_RDA, false, ss("GQI-RDA"));
}

/* One watchdog tick with everything it schedules deferred, so the scenario
 * sees the state the tick leaves behind before any cleanup or reset runs. */
static void wd_tick_deferred(gve a)
{
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;
}

/* Scenario 82: a DQO MISS that is never reinjected must be detected while
 * ordinary traffic keeps a fresh completion visible at the consumer head at
 * every watchdog tick.  Judging only when no completion is visible never
 * judges at all on a busy queue. */
static void scenario_dqo_miss_under_traffic(void)
{
    rprintf("scenario_dqo_miss_under_traffic\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    struct pbuf *p0 = make_pkt(100);
    u16 tag0 = send_pkt(tx, a, p0);
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;
    dqo_dev_complete_pkt(&the_dev, tag0, GVE_DQO_COMPL_TYPE_MISS);
    run_cleanup(tx);
    CHECK(tx->miss_times[tag0] != 0, "miss recorded for tag %d", tag0);
    tx->miss_times[tag0] = now(CLOCK_ID_MONOTONIC) -
                           milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    u64 wd0 = a->dev_stats.wd_expired;
    int detected = 0;
    for (int tick = 0; tick < 5 && !detected; tick++) {
        struct pbuf *p = make_pkt(64);
        u16 tag = send_pkt(tx, a, p);
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        wd_tick_deferred(a);
        if (a->dev_stats.wd_expired != wd0)
            detected = tick + 1;
        else
            drain_deferred();
        pbuf_free(p);
    }
    CHECK(detected == 1,
          "MISS not reinjected for over %d ms detected at tick %d (want 1) "
          "while traffic keeps a completion visible", GVE_TX_WATCHDOG_MS,
          detected);
    sched_reset();
    pbuf_free(p0);
    total_processors = saved_tp;
}

/* Scenario 83: the same for a packet whose PKT completion never arrives: a
 * burst of packets older than the deadline, nothing posted for them, and one
 * fresh completion visible at every tick.  The visible completion belongs to
 * a fresh tag, so it explains none of the aged stamps. */
static void scenario_dqo_lost_completion_under_traffic(void)
{
    rprintf("scenario_dqo_lost_completion_under_traffic\n");
    int saved_tp = total_processors;
    g_desc_tx_entries = 512;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    desc_model_reset();
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    CHECK(tx->mask == 511, "512-entry TX ring (mask %d)", (int)tx->mask);
    enum { N = GVE_TX_STUCK_THRESHOLD + 12 };
    struct pbuf *lost[N];
    for (int i = 0; i < N; i++) {
        lost[i] = make_pkt(64);
        send_pkt(tx, a, lost[i]);
    }
    CHECK(tx->head == (u32)(2 * N), "%d packets in flight (head %d)", N,
          (int)tx->head);
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (u32 t = 0; t <= tx->mask; t++)
        if (tx->tx_timestamps[t])
            tx->tx_timestamps[t] = old;
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = tx->compl_head;
    the_dev.tx_compl_gen = tx->expected_gen;

    u64 wd0 = a->dev_stats.wd_expired;
    int detected = 0;
    for (int tick = 0; tick < 5 && !detected; tick++) {
        struct pbuf *p = make_pkt(64);
        u16 tag = send_pkt(tx, a, p);
        dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
        wd_tick_deferred(a);
        if (a->dev_stats.wd_expired != wd0)
            detected = tick + 1;
        else
            drain_deferred();
        pbuf_free(p);
    }
    CHECK(detected == 1,
          "%d packets without a completion for over %d ms detected at tick "
          "%d (want 1) while a fresh completion is visible", N,
          GVE_TX_WATCHDOG_MS, detected);
    sched_reset();
    for (int i = 0; i < N; i++)
        pbuf_free(lost[i]);
    total_processors = saved_tp;
}

/* Scenarios 83a-c: the watchdog's view of the TX completion ring and the RX
 * completion ring when the consumer head is not in the first lap: heads at or
 * past one ring size, and visible entries that cross the wrap (where the
 * generation bit flips).  The generation the watchdog expects must follow
 * the head's lap, and must flip at the wrap inside the scan.
 *
 * wd_tx_ring_at puts the completion ring where it stands `start` completions
 * into the queue's life: every slot behind the head holds this pass's entry
 * (this pass's generation), every slot ahead of it the previous pass's
 * (the opposite generation, carrying a tag nothing has in flight, which
 * reads as a retire if the generation is judged wrongly). */
static void wd_tx_ring_at(gve_tx_dqo_queue tx, u32 start, u16 stale_tag)
{
    u32 size = (u32)tx->mask + 1;
    u8 egen = 1 ^ ((start / size) & 1);
    for (u32 p = 0; p < size; p++) {
        u8 g = p < (start & tx->mask) ? egen : (u8)!egen;
        tx->compl[p].completion_tag = stale_tag;
        tx->compl[p].id_type_gen =
            (u16)((GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
                  (g ? GVE_DQO_COMPL_GEN_BIT : 0));
    }
    tx->compl_head = start;
    tx->expected_gen = egen;
    the_dev.tx_compl = tx->compl;
    the_dev.tx_compl_mask = tx->mask;
    the_dev.tx_compl_tail = start;
    the_dev.tx_compl_gen = egen;
}

/* N packets aged past the deadline; the device has posted `ncompl`
 * completions starting at ring position `start`: for the i-th aged tag, or
 * all for tag `dup` when dup >= 0.  `reset` says whether the watchdog must
 * judge the queue stuck. */
static void wd_tx_wrap_variant(sstring what, u32 start, u32 ncompl, int dup,
                               boolean reset, boolean torn)
{
    g_desc_tx_entries = 512;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    desc_model_reset();
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    enum { N = GVE_TX_STUCK_THRESHOLD + 12 };
    struct pbuf *lost[N];
    u16 tags[N];
    for (int i = 0; i < N; i++) {
        lost[i] = make_pkt(64);
        tags[i] = send_pkt(tx, a, lost[i]);
    }
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (u32 t = 0; t <= tx->mask; t++)
        if (tx->tx_timestamps[t])
            tx->tx_timestamps[t] = old;
    wd_tx_ring_at(tx, start, tx->mask);       /* tag 511: not in flight */
    for (u32 i = 0; i < ncompl; i++)
        dqo_dev_complete_pkt(&the_dev, dup >= 0 ? (u16)dup : tags[i],
                             GVE_DQO_COMPL_TYPE_PKT);
    /* torn pair: a cleanup on another CPU wrapped compl_head after the
     * watchdog read expected_gen (or the reverse), so the two disagree.  The
     * watchdog must follow the one compl_head snapshot. */
    if (torn)
        tx->expected_gen ^= 1;
    u64 wd0 = a->dev_stats.wd_expired;
    wd_tick_deferred(a);
    CHECK((a->dev_stats.wd_expired != wd0) == reset,
          "%s: head %u (lap %u), %u completions posted for %d aged packets: "
          "wd_expired %d -> %d, reset %s", what, start, start / 512, ncompl, N,
          (int)wd0, (int)a->dev_stats.wd_expired,
          reset ? ss("expected") : ss("not expected"));
    sched_reset();
    for (int i = 0; i < N; i++)
        pbuf_free(lost[i]);
}

static void scenario_dqo_wd_wrap_tx(void)
{
    rprintf("scenario_dqo_wd_wrap_tx\n");
    int saved_tp = total_processors;
    enum { N = GVE_TX_STUCK_THRESHOLD + 12 };
    /* every aged packet's completion is visible: nothing is missing, however
     * the head and the wrap fall */
    wd_tx_wrap_variant(ss("lap 0, straddling the wrap"), 512 - 5, N, -1, false, false);
    wd_tx_wrap_variant(ss("lap 1, no wrap"), 512 + 30, N, -1, false, false);
    wd_tx_wrap_variant(ss("lap 1, straddling the wrap"), 2 * 512 - 5, N, -1,
                       false, false);
    wd_tx_wrap_variant(ss("lap 2, no wrap"), 2 * 512 + 30, N, -1, false, false);
    wd_tx_wrap_variant(ss("lap 2, straddling the wrap"), 3 * 512 - 5, N, -1,
                       false, false);
    /* too few visible completions: the rest are missing, in every lap */
    wd_tx_wrap_variant(ss("lap 0, unexplained"), 512 - 5, 5, -1, true, false);
    wd_tx_wrap_variant(ss("lap 1, unexplained"), 512 + 30, 5, -1, true, false);
    wd_tx_wrap_variant(ss("lap 2, unexplained"), 2 * 512 + 30, 5, -1, true, false);
    /* a stale expected_gen next to a head in lap 1 or 2 */
    wd_tx_wrap_variant(ss("lap 1, stale expected_gen"), 512 + 30, N, -1, false,
                       true);
    wd_tx_wrap_variant(ss("lap 2, stale expected_gen"), 2 * 512 + 30, N, -1,
                       false, true);
    wd_tx_wrap_variant(ss("lap 1, stale expected_gen, unexplained"), 512 + 30,
                       5, -1, true, true);
    total_processors = saved_tp;
}

/* The same aged packets with a stream of completions that all name ONE tag
 * (duplicates, as a misbehaving device or a stale replay would post): they
 * explain one packet, not as many as there are entries.  The other aged
 * packets are stuck and must be detected. */
static void scenario_dqo_wd_duplicate_completions(void)
{
    rprintf("scenario_dqo_wd_duplicate_completions\n");
    int saved_tp = total_processors;
    enum { N = GVE_TX_STUCK_THRESHOLD + 12 };
    wd_tx_wrap_variant(ss("duplicates, lap 0"), 40, N, 3, true, false);
    wd_tx_wrap_variant(ss("duplicates, straddling the wrap"), 512 - 5, N, 3,
                       true, false);
    total_processors = saved_tp;
}

/* RX: the CQ-empty guard of the no-interrupt check.  With a completion
 * visible at the head (generation of the head's lap) the queue is not empty
 * and the missed-interrupt counter runs to a reset; with every slot holding
 * the previous pass's entry it is empty and nothing happens, in any lap. */
static void wd_rx_variant(sstring what, u32 lap, u32 off, boolean visible,
                          boolean torn)
{
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    u32 size = (u32)rx->mask + 1;
    u32 start = lap * size + off;
    u8 egen = 1 ^ ((start / size) & 1);
    for (u32 p = 0; p < size; p++) {
        u8 g = p < (start & rx->mask) ? egen : (u8)!egen;
        rx->compl_ring[p].pkt_len_gen = g ? GVE_DQO_RX_GEN : 0;
    }
    if (visible)
        rx->compl_ring[start & rx->mask].pkt_len_gen =
            egen ? GVE_DQO_RX_GEN : 0;
    rx->compl_head = start;
    rx->expected_gen = torn ? (u8)!egen : egen;   /* torn: stale next to head */
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = GVE_MAX_NO_INTERRUPT_ITERATIONS;
    wd_tick_deferred(a);
    CHECK((g_deferred_bh_count == 1) == visible,
          "%s: head %u (lap %u), completion %s: reset scheduled %d times",
          what, start, lap, visible ? ss("visible") : ss("absent"),
          g_deferred_bh_count);
    sched_reset();
}

static void scenario_dqo_wd_wrap_rx(void)
{
    rprintf("scenario_dqo_wd_wrap_rx\n");
    int saved_tp = total_processors;
    for (u32 lap = 0; lap < 4; lap++) {
        wd_rx_variant(ss("head inside the lap"), lap, 7, true, false);
        wd_rx_variant(ss("head inside the lap"), lap, 7, false, false);
        wd_rx_variant(ss("head on the last slot"), lap, 255, true, false);
        wd_rx_variant(ss("head on the last slot"), lap, 255, false, false);
        wd_rx_variant(ss("stale expected_gen"), lap, 7, true, true);
        wd_rx_variant(ss("stale expected_gen"), lap, 7, false, true);
    }
    total_processors = saved_tp;
}

/* Scenario 84: a stopped GQI queue whose device completed some descriptors
 * and then stalled.  The watchdog must schedule the cleanup (a stopped queue
 * is not a running one), must judge only the descriptors past the device's
 * counter, and must therefore reset when more than the threshold are stale
 * and not when the stale count is below it, however many are completed. */
static void gqi_stopped_variant(sstring what, u32 stale, boolean reset)
{
    gve a = bring_up(GVE_DEV_OPT_ID_GQI_RDA, 1);
    gve_tx_queue tx = &a->tx[0];
    struct pbuf *kept[400];
    int sent = 0;
    while (tx->running && sent < 400) {
        struct pbuf *p = make_pkt(64);
        kept[sent++] = p;
        a->ndev.n.linkoutput(&a->ndev.n, p);
    }
    u32 inflight = tx->head - tx->tail;
    CHECK(!tx->running && inflight > 2 * GVE_TX_STUCK_THRESHOLD - 20,
          "%s: GQI queue stopped with %d in flight (%d sent)", what,
          (int)inflight, sent);
    u32 done = inflight > stale ? inflight - stale : 1;
    a->event_counters[tx->event_counter_idx] = htobe32(tx->tail + done);
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    for (u32 sl = tx->tail; sl != tx->head; sl++)
        if (tx->tx_timestamps[sl & tx->mask])
            tx->tx_timestamps[sl & tx->mask] = old;
    u64 wd0 = a->dev_stats.wd_expired;
    wd_tick_deferred(a);
    CHECK(sched_log_has((thunk)&tx->enqueue_task),
          "%s: the stopped queue with %d unread completions was not kicked",
          what, (int)done);
    CHECK((a->dev_stats.wd_expired != wd0) == reset,
          "%s: %d completed and %d stale descriptors: wd_expired %d -> %d, "
          "reset %s", what, (int)done, (int)(inflight - done), (int)wd0,
          (int)a->dev_stats.wd_expired, reset ? ss("expected") : ss("not expected"));
    sched_reset();
    for (int i = 0; i < sent; i++)
        pbuf_free(kept[i]);
}

static void scenario_gqi_stopped_partial(void)
{
    rprintf("scenario_gqi_stopped_partial\n");
    int saved_tp = total_processors;
    gqi_stopped_variant(ss("one completion"), 1000, true);
    gqi_stopped_variant(ss("stale above threshold"),
                        GVE_TX_STUCK_THRESHOLD + 22, true);
    gqi_stopped_variant(ss("stale below threshold"),
                        GVE_TX_STUCK_THRESHOLD - 20, false);
    total_processors = saved_tp;
}

/* Scenario 85: the watchdog must not touch the queues after its rotated loop
 * triggered a reset on the last iteration (the loop leaves through the
 * rotation budget, not through its top-of-loop re-check).  Every queue is
 * stopped with room and an empty-ring counter set, which the passes after
 * the loop would turn into one kick per queue; the only thing scheduled may
 * be the reset itself. */
static void scenario_watchdog_dqo_trigger_then_passes(void)
{
    rprintf("scenario_watchdog_dqo_trigger_then_passes\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, GVE_TX_MONITORED_QUEUES);
    CHECK(a->num_queues == GVE_TX_MONITORED_QUEUES,
          "%d queues, so one tick visits all of them and the rotation budget "
          "ends the loop", (int)a->num_queues);
    u32 nq = a->num_queues;
    for (u32 i = 0; i < nq; i++) {
        a->tx_dqo[i].running = false;
        a->tx_dqo[i].stuck = false;
        a->rx_dqo[i].first_interrupt = true;
        a->rx_dqo[i].empty_rx_queue = 3;
    }
    gve_rx_dqo_queue rx = &a->rx_dqo[nq - 1];
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = GVE_MAX_NO_INTERRUPT_ITERATIONS;
    rx->compl_ring[rx->compl_head & rx->mask].pkt_len_gen |= GVE_DQO_RX_GEN;

    wd_tick_deferred(a);
    CHECK(g_deferred_bh_count == 1,
          "the RX no-interrupt limit scheduled the reset (%d scheduled)",
          g_deferred_bh_count);
    CHECK(g_deferred_n == 1,
          "nothing but the reset was scheduled after the reset trigger "
          "(%d thunks)", g_deferred_n);
    sched_reset();
    total_processors = saved_tp;
}

/* Scenario 86: GQI RX budget — the same bound and the same self-queueing as
 * the DQO scenario above (two sweeps of GVE_CLEAN_BUDGET x GVE_RX_BUDGET
 * around the interrupt ack), for the GQI service. */
static void scenario_rx_budget_gqi(void)
{
    rprintf("scenario_rx_budget_gqi\n");
    gve adapter = make_adapter_gqi(true);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 2048);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    const int per_call = 2 * GVE_CLEAN_BUDGET * GVE_RX_BUDGET;
    const int N = per_call + 100;
    int delivered_before = rx_delivered;
    for (int i = 0; i < N; i++)
        gqi_dev_rx_complete(rx, 100, 0);

    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    apply((thunk)&rx->service);
    g_defer_bh = 0;
    g_defer_async = 0;
    CHECK(rx->tail == (u32)per_call,
          "one GQI service call bounded to %d completions (got %u)",
          per_call, rx->tail);
    CHECK(rx_delivered == delivered_before + per_call,
          "the bounded call delivered %d packets", per_call);
    CHECK(sched_log_has((thunk)&rx->service),
          "budget exhausted with %d completions left but the GQI service "
          "did not re-schedule itself", N - (int)rx->tail);
    drain_deferred();
    if (rx->tail != (u32)N)
        apply((thunk)&rx->service);
    CHECK(rx->tail == (u32)N, "the next run drains the rest (%u)", rx->tail);

    for (int i = 0; i < 10; i++)
        gqi_dev_rx_complete(rx, 100, 0);
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    apply((thunk)&rx->service);
    g_defer_bh = 0;
    g_defer_async = 0;
    CHECK(rx->tail == (u32)N + 10, "short backlog fully drained (%u)", rx->tail);
    CHECK(!sched_log_has((thunk)&rx->service),
          "GQI service re-scheduled itself with nothing left to do");
    drain_deferred();
    sched_reset();
}

/* Scenario 87: the device descriptor page is handed to the device zeroed.
 * The device fills only as much as it supports; the option walk must not
 * read what the heap held before.  The page is poisoned with a stream of
 * DQO-RDA options and the device claims three options it never wrote with a
 * length covering the whole page, so an unzeroed page reads as DQO-RDA. */
static void scenario_describe_zeroed(void)
{
    rprintf("scenario_describe_zeroed\n");
    int saved_tp = total_processors;
    g_poison_nth = 3;       /* adminq page, driver info, device descriptor */
    g_poison_seen = 0;
    g_poisoned_addr = 0;
    g_desc_addr = 0;
    g_desc_claim_opts = 3;
    g_desc_total_length = PAGESIZE;
    g_desc_no_zero = 1;
    g_contig_override = poison_heap();
    gve a = bring_up(0, 1);
    g_contig_override = NULL;
    g_poison_nth = 0;
    desc_model_reset();
    CHECK(g_desc_addr != 0 && g_desc_addr == g_poisoned_addr,
          "the poisoned page is the descriptor page (poisoned %d, described %d)",
          g_poisoned_addr != 0, g_desc_addr != 0);
    CHECK(!a->dqo && !a->dqo_qpl,
          "options the device never wrote were read from the page the driver "
          "handed over (dqo %d)", (int)a->dqo);
    if (CHECK_RUNNING(a))
        gve_teardown_queues(a);
    total_processors = saved_tp;
}

/* Scenario 88: gve_adminq_release.  A device whose ADMINQ_PFN never reads
 * back 0 after the write of 0 keeps its page: the page is not freed, the
 * wait is bounded (500 polls of 20 ms) and the adapter is marked dead.  A
 * device that lets go after a few polls gets the page freed exactly once. */
static void scenario_adminq_release_stuck(void)
{
    rprintf("scenario_adminq_release_stuck\n");
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *page = a->adminq;
    CHECK(g_adminq_pfn_last != 0, "the admin queue is registered");
    g_pfn_hold = -1;
    g_pfn_zero_pending = false;
    g_pfn_reads = 0;
    g_delays = 0;
    g_rec_nfrees = 0;
    a->contiguous = record_heap();
    boolean r = gve_adminq_release(a);
    g_pfn_hold = 0;
    CHECK(!r, "release reports failure when the register never reads 0");
    CHECK(!was_freed(page),
          "the admin queue page was freed while ADMINQ_PFN never read 0");
    CHECK(g_pfn_reads == 500 && g_delays == 500,
          "the wait is 500 polls of 20 ms (reads %d, delays %d)",
          g_pfn_reads, g_delays);
    CHECK((a->flags & (1ULL << GVE_FLAG_RESETTING)) &&
          (a->flags & (1ULL << GVE_FLAG_ONGOING_RESET)) &&
          !(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "the adapter is marked dead (flags 0x%x)", (u32)a->flags);
    CHECK(!a->adminq_running, "no further admin commands are accepted");
    g_pfn_zero_pending = false;
}

static void scenario_adminq_release_delayed(void)
{
    rprintf("scenario_adminq_release_delayed\n");
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *page = a->adminq;
    g_pfn_hold = 3;                  /* reads the old value 3 times */
    g_pfn_zero_pending = false;
    g_pfn_reads = 0;
    g_delays = 0;
    g_rec_nfrees = 0;
    a->contiguous = record_heap();
    boolean r = gve_adminq_release(a);
    g_pfn_hold = 0;
    CHECK(r, "release succeeds once the register reads 0");
    CHECK(g_adminq_pfn_last == 0, "ADMINQ_PFN reads 0");
    int n = 0;
    for (int i = 0; i < g_rec_nfrees; i++)
        if (g_rec_frees[i].addr == (u64)(unsigned long)page)
            n++;
    CHECK(n == 1, "the admin queue page was freed exactly once (%d)", n);
    CHECK(g_pfn_reads == 4 && g_delays == 3,
          "it waited for the acknowledgement (reads %d, delays %d)",
          g_pfn_reads, g_delays);
    CHECK(!(a->flags & (1ULL << GVE_FLAG_RESETTING)),
          "a released adapter is not marked dead");
    CHECK(a->adminq == NULL && !a->adminq_running,
          "the released adapter holds no admin queue (adminq %p, running %d)",
          a->adminq, (int)a->adminq_running);
}

/* ---- Reset and the admin queue (R7): the reset follows ENA and Linux and
 * does not reuse admin queue state: tear down with the old queue, release
 * it (PFN 0, wait for read-back 0, free), register a fresh page, then
 * configure again. */
static int ev_first(int type, boolean nonzero, int from)
{
    for (int i = from < 0 ? 0 : from; i < g_nev; i++)
        if (g_ev[i].type == type &&
            (type != EV_PFN_W || (g_ev[i].val != 0) == nonzero))
            return i;
    return -1;
}
static int ev_count_range(int type, int from, int to)
{
    int n = 0;
    for (int i = from < 0 ? 0 : from; i < g_nev && (to < 0 || i < to); i++)
        if (g_ev[i].type == type)
            n++;
    return n;
}
static int ev_frees_of(void *page)
{
    int n = 0;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_FREE && g_ev[i].val == u64_from_pointer(page))
            n++;
    return n;
}
static void reset_knobs_clear(void)
{
    g_ev_on = false;
    g_rec_nofree = false;
    g_pfn_hold = 0;
    g_pfn_hold_on_reg = 0;
    g_pfn_zero_pending = false;
    g_adminq_fail_op = 0;
    g_status_op = 0;
    g_status_skip = 0;
    g_alloc_fail_after = -1;
    g_answer_after = 0;
    g_late_db_valid = false;
}
static void reset_logged(gve a)
{
    g_nev = 0;
    g_ev_on = true;
    gve_trigger_reset(a);
    g_ev_on = false;
}
static boolean gve_dead(gve a)
{
    return (a->flags & (1ULL << GVE_FLAG_RESETTING)) &&
           (a->flags & (1ULL << GVE_FLAG_ONGOING_RESET)) &&
           !(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING));
}

/* Scenario 89: a successful reset releases the old admin queue and
 * registers a new one, in order. */
static void scenario_reset_adminq_fresh(void)
{
    rprintf("scenario_reset_adminq_fresh\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *old = a->adminq;
    u32 nq = a->num_queues;
    a->contiguous = record_heap();
    g_rec_nofree = true;
    g_pfn_hold = 2;                  /* the device acknowledges late */
    reset_logged(a);
    reset_knobs_clear();

    int iz = ev_first(EV_PFN_W, false, 0);
    CHECK(iz >= 0, "the reset wrote PFN 0");
    int iack = ev_first(EV_PFN_ACK, false, iz);
    CHECK(iack > iz, "the PFN read back 0 after the write of 0");
    int nfree = ev_frees_of(old);
    CHECK(nfree == 1, "the old admin queue page was freed exactly once (%d)",
          nfree);
    int ifree = -1;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_FREE && g_ev[i].val == u64_from_pointer(old))
            ifree = i;
    CHECK(ifree > iack, "the old page was freed only after the read-back 0");
    int inw = ev_first(EV_PFN_W, true, iz);
    CHECK(inw > iack && inw > ifree,
          "a nonzero PFN was registered after the release");
    CHECK(ev_count_range(EV_DB, 0, iz) > 0,
          "the teardown used the old admin queue");
    CHECK(iz >= 0 && inw >= 0 && ev_count_range(EV_DB, iz, inw) == 0,
          "no admin command between the release and the new registration");
    int idb = ev_first(EV_DB, false, inw);
    CHECK(idb > inw && g_ev[idb].val == 1,
          "the new admin queue starts at command 1 (head reset)");
    CHECK(ev_count_range(EV_DB, inw, -1) >= 4,
          "the new queues were configured through the new admin queue");
    CHECK(a->adminq != NULL && a->adminq != old && a->adminq_running,
          "the adapter holds a new admin queue");
    CHECK(g_adminq == a->adminq && g_adminq_pfn_last != 0,
          "the device was given the new page");
    CHECK(ev_frees_of(a->adminq) == 0, "the new page is not freed");
    CHECK(a->num_queues == nq && a->tx_dqo[0].compl != NULL,
          "queues exist again with the same count");
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "DEVICE_RUNNING set after the reset");
    CHECK(!(a->flags & ((1ULL << GVE_FLAG_RESETTING) |
                        (1ULL << GVE_FLAG_ONGOING_RESET))),
          "the reset flags are clear");
    total_processors = saved_tp;
}

/* Scenario 90: the device never lets go of the old admin queue during a
 * reset: the page is kept, the adapter is dead, and no admin command is
 * issued after the stuck release. */
static void scenario_reset_adminq_release_stuck(void)
{
    rprintf("scenario_reset_adminq_release_stuck\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *old = a->adminq;
    a->contiguous = record_heap();
    g_rec_nofree = true;
    g_pfn_hold = -1;
    reset_logged(a);
    reset_knobs_clear();

    int iz = ev_first(EV_PFN_W, false, 0);
    CHECK(iz >= 0, "the reset wrote PFN 0");
    CHECK(ev_frees_of(old) == 0, "the old page was not freed");
    CHECK(ev_first(EV_PFN_ACK, false, 0) < 0, "the device never acknowledged");
    CHECK(iz >= 0 && ev_count_range(EV_DB, iz, -1) == 0,
          "no admin command after the stuck release (%d)",
          ev_count_range(EV_DB, iz, -1));
    CHECK(ev_first(EV_PFN_W, true, iz) < 0, "no new page was registered");
    CHECK(a->adminq == old, "the old page is still the adapter's (leaked)");
    CHECK(gve_dead(a) && !a->adminq_running, "the adapter is dead (flags 0x%x)",
          (u32)a->flags);
    CHECK(iz >= 0 && ev_count_range(EV_FREE, iz, -1) == 0,
          "nothing was freed after the PFN-0 write that was not acknowledged "
          "(%d)", ev_count_range(EV_FREE, iz, -1));
    CHECK(!a->dma_defer && !a->dma_deferred,
          "the failed-reset exit left deferral state behind (defer %d)",
          (int)a->dma_defer);

    total_processors = saved_tp;
}

/* Scenario 95: a reset that finds the adapter dead (an earlier reset failed
 * and left RESETTING and ONGOING_RESET set, with the admin queue leaked or
 * released) must not issue a command, register a page, free memory or touch
 * the queues. */
static void scenario_reset_on_dead_adapter(void)
{
    rprintf("scenario_reset_on_dead_adapter\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *page = a->adminq;
    a->contiguous = record_heap();
    g_rec_nofree = true;
    atomic_test_and_set_bit(&a->flags, GVE_FLAG_RESETTING);
    atomic_test_and_set_bit(&a->flags, GVE_FLAG_ONGOING_RESET);
    atomic_clear_bit(&a->flags, GVE_FLAG_DEVICE_RUNNING);
    g_nev = 0;
    g_ev_on = true;
    apply((thunk)&a->reset_handler);
    g_ev_on = false;
    int nev = g_nev;
    reset_knobs_clear();
    CHECK(nev == 0, "a reset on a dead adapter touched the device or the "
          "heap (%d events)", nev);
    CHECK(gve_dead(a) && a->adminq == page && a->tx_dqo[0].compl != NULL,
          "the dead adapter is unchanged by the reset");
    CHECK(!a->dma_defer && !a->dma_deferred,
          "the dead-adapter exit left deferral state behind");
    total_processors = saved_tp;
}

/* Scenario 91: failures after the release: the adapter is dead, the new
 * admin queue is released again and freed exactly once (or leaked when the
 * device does not acknowledge), the old one is freed exactly once, and no
 * page is freed twice. */
static void scenario_reset_adminq_failures(void)
{
    rprintf("scenario_reset_adminq_failures\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
        GVE_ADMINQ_GET_PTYPE_MAP,
        GVE_ADMINQ_CREATE_TX_QUEUE,
    };
    for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        /* acknowledged release of the new page, then a deliberate leak */
        for (int stuck = 0; stuck < 2; stuck++) {
            gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
            struct gve_adminq_command *old = a->adminq;
            a->contiguous = record_heap();
            g_rec_nofree = true;
            g_adminq_fail_op = ops[k];
            g_pfn_hold_on_reg = stuck ? -1 : 0;
            reset_logged(a);
            struct gve_adminq_command *nw = g_adminq;   /* the new page */
            int iz = ev_first(EV_PFN_W, false, 0);
            int inw = ev_first(EV_PFN_W, true, iz);
            int nz = ev_count_range(EV_PFN_W, iz < 0 ? 0 : iz, -1);
            reset_knobs_clear();
            CHECK(gve_dead(a), "op %u stuck %d: the adapter is dead", ops[k],
                  stuck);
            CHECK(inw > iz && iz >= 0,
                  "op %u stuck %d: the new queue was registered", ops[k],
                  stuck);
            CHECK(ev_frees_of(old) == 1,
                  "op %u stuck %d: the old page was freed once (%d)", ops[k],
                  stuck, ev_frees_of(old));
            if (!stuck) {
                CHECK(a->adminq == NULL && g_adminq_pfn_last == 0 &&
                      nz == 3,
                      "op %u: the new queue was released (adminq %p, pfn "
                      "0x%x, writes %d)", ops[k], a->adminq, g_adminq_pfn_last,
                      nz);
                CHECK(nw != old && ev_frees_of(nw) == 1,
                      "op %u: the new admin queue page was freed exactly "
                      "once (%d)", ops[k], ev_frees_of(nw));
            } else {
                CHECK(nw != NULL && nw != old && ev_frees_of(nw) == 0,
                      "op %u: the unacknowledged new page is leaked, not "
                      "freed", ops[k]);
                CHECK(!a->adminq_running, "op %u: no more admin commands",
                      ops[k]);
            }
            /* no admin command after the final release */
            int ilast = -1;
            for (int i = 0; i < g_nev; i++)
                if (g_ev[i].type == EV_PFN_W && g_ev[i].val == 0)
                    ilast = i;
            CHECK(ev_count_range(EV_DB, ilast, -1) == 0,
                  "op %u stuck %d: no admin command after the last release",
                  ops[k], stuck);
        }
    }

    /* The new admin queue page cannot be allocated: only that allocation
     * fails (armed by the old queue's acknowledged release). */
    gve b = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    struct gve_adminq_command *oldb = b->adminq;
    b->contiguous = record_heap();
    g_rec_nofree = true;
    g_fail_page_after_ack = true;
    g_pfn_hold = 1;                  /* so the acknowledgement is observed */
    reset_logged(b);
    g_fail_page_after_ack = false;
    g_rec_fail_page = false;
    reset_knobs_clear();
    CHECK(gve_dead(b), "alloc failure: the adapter is dead");
    CHECK(b->adminq == NULL && !b->adminq_running && g_adminq_pfn_last == 0,
          "alloc failure: the old page was released, nothing registered");
    CHECK(ev_frees_of(oldb) == 1,
          "alloc failure: the old page was freed exactly once (%d)",
          ev_frees_of(oldb));
    CHECK(ev_first(EV_PFN_W, true, 0) < 0, "alloc failure: no PFN registered");
    CHECK(ev_count_range(EV_DB, ev_first(EV_PFN_W, false, 0), -1) == 0,
          "alloc failure: no admin command after the release");
    total_processors = saved_tp;
}

/* Bring an adapter up with the recording DMA heap installed from the start,
 * so every block the driver gets is on the allocation log. */
static gve bring_up_rec(u16 opt, int ncpu)
{
    g_rec_nofree = true;
    g_rec_nfrees = 0;
    g_rec_nallocs = 0;
    g_nev = 0;
    g_contig_override = record_heap();
    gve a = bring_up(opt, ncpu);
    g_contig_override = NULL;
    a->contiguous = record_heap();
    CHECK(!a->dma_defer && !a->dma_deferred,
          "bring-up left deferral state behind (defer %d)", (int)a->dma_defer);
    return a;
}

/* After a reset in which a stall was logged: every block the driver held
 * when the device stalled (allocated, not yet freed) belongs to a device that
 * may still use it.  It must not be freed before the PFN-0 write is
 * acknowledged; once acknowledged it is freed exactly once, with its
 * original size, after the acknowledgement; if the device never lets go it is
 * never freed.  Blocks freed before the stall (command buffers whose command
 * finished) are not constrained.  No block is ever freed twice. */
static void check_deferred_blocks(gve a, int fmt, u32 op, int stuck)
{
    boolean acked = !stuck;
    int stall = ev_first(EV_STALL, false, 0);
    int ack = -1;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_PFN_ACK)
            ack = i;
    CHECK(stall >= 0, "fmt %d op %u stuck %d: the device stalled", fmt, op, stuck);
    CHECK(!acked || ack > stall, "fmt %d op %u stuck %d: the last release was acknowledged "
          "after the stall", fmt, op, stuck);
    int nlive = 0, bad = 0;
    for (int i = 0; i < g_rec_nallocs; i++) {
        /* only what the driver held when the device stalled */
        if (g_rec_allocs[i].ev > stall)
            continue;
        u64 addr = g_rec_allocs[i].addr;
        bytes len = g_rec_allocs[i].len;
        int nf = 0, first = -1;
        for (int j = 0; j < g_rec_nfrees; j++) {
            if (g_rec_frees[j].addr != addr)
                continue;
            if (g_rec_frees[j].len != len) {
                bad++;
                continue;
            }
            nf++;
            if (nf == 1)
                first = g_rec_frees[j].ev;
        }
        if (nf > 1) {
            bad++;
            continue;
        }
        if (nf == 1 && first <= stall)
            continue;                    /* finished before the stall */
        nlive++;
        if (acked ? (nf != 1 || first < ack) : nf != 0)
            bad++;
    }
    int garbage = 0;
    for (int j = 0; j < g_rec_nfrees; j++)
        if (g_rec_frees[j].addr >> 32 == 0x41414141 ||
            g_rec_frees[j].addr == u64_from_pointer(g_decoy))
            garbage++;
    CHECK(garbage == 0, "fmt %d op %u stuck %d: an address read from device-written memory was "
          "freed (%d)", fmt, op, stuck, garbage);
    if (a)    /* NULL: the probe freed the adapter */
        CHECK(!a->dma_defer && !a->dma_deferred,
              "fmt %d op %u stuck %d: deferral state left behind (defer %d, "
              "list %p)", fmt, op, stuck, (int)a->dma_defer, a->dma_deferred);
    CHECK(nlive > 0, "fmt %d op %u stuck %d: blocks were held at the stall", fmt, op, stuck);
    CHECK(bad == 0, "fmt %d op %u stuck %d: %d blocks were freed early, twice, with another "
          "size, or not after the acknowledgement (acked %d)", fmt, op, stuck, bad,
          (int)acked);
}

static const u16 g_reset_formats[] = {
    0, GVE_DEV_OPT_ID_GQI_RDA, GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_DQO_QPL
};

/* Scenario 92: an admin command times out during the reset teardown: the
 * device may still use the rings, page lists and counters, and scribbles
 * over them until the PFN-0 write is acknowledged.  Nothing may be freed
 * before the acknowledgement, everything is freed exactly once after it
 * (a stuck release leaks it), for every queue format. */
static void scenario_reset_destroy_timeout(void)
{
    rprintf("scenario_reset_destroy_timeout\n");
    int saved_tp = total_processors;
    for (unsigned f = 0; f < sizeof(g_reset_formats) / sizeof(g_reset_formats[0]); f++) {
        for (int stuck = 0; stuck < 2; stuck++) {
            gve a = bring_up_rec(g_reset_formats[f], 1);
            g_adminq_noanswer_op = GVE_ADMINQ_DESTROY_RX_QUEUE;
            g_pfn_hold = stuck ? -1 : 1;
            g_pfn0_stomp = true;
            reset_logged(a);
            g_pfn0_stomp = false;
            reset_knobs_clear();
            g_adminq_noanswer_op = 0;
            check_deferred_blocks(a, (int)f, GVE_ADMINQ_DESTROY_RX_QUEUE, stuck);
            if (stuck)
                CHECK(gve_dead(a), "format %u: the adapter is dead", f);
            else
                CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                      "format %u: the adapter works after the reset", f);
        }
    }
    total_processors = saved_tp;
}

/* The interrupt doorbell count sent to the device is the number of notify
 * blocks (2 per queue pair), not counting the management block.  The fake
 * device rejects a count above its vectors minus one.  Cases: msix = 2*nq+1
 * as on GCP gVNIC (5 vectors for 2 pairs), and nq below what the vectors
 * allow (5 vectors, one CPU: 2 doorbells, not 4), for DQO and GQI-QPL.  The
 * count is checked at setup and after a reset. */
static void scenario_cfg_irq_db_count(void)
{
    rprintf("scenario_cfg_irq_db_count\n");
    static const struct { u16 opt; int msix, ncpu, nq; } cases[] = {
        { GVE_DEV_OPT_ID_DQO_RDA, 3, 8, 1 },
        { GVE_DEV_OPT_ID_DQO_RDA, 5, 8, 2 },
        { GVE_DEV_OPT_ID_DQO_RDA, 5, 1, 1 },
        { 0 /* GQI-QPL */,        5, 8, 2 },
    };
    int saved_tp = total_processors;
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        int nq = cases[c].nq;
        g_desc_nopts = cases[c].opt ? 1 : 0;
        g_desc_opts[0] = cases[c].opt;
        g_max_tx = g_max_rx = 8;
        g_msix = cases[c].msix; g_msix_avail = cases[c].msix;
        g_msix_setup_fail_after = -1;
        msix_state_reset();
        total_processors = cases[c].ncpu;
        g_adminq = NULL; g_probe = 0; g_life_netif = 0;
        g_cfg_count = 0; g_cfg_irq_dbs = 0;
        init_gve((kernel_heaps)0);
        apply(g_probe, (pci_dev)pointer_from_u64(0x42));
        gve a = g_life_netif->state;
        apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        CHECK((int)a->num_queues == nq, "case %u: queue pairs (%d)", c,
              (int)a->num_queues);
        CHECK(g_cfg_count >= 1 && g_cfg_irq_dbs == (u32)(2 * nq),
              "case %u: setup sent %d interrupt doorbells, want %d", c,
              (int)g_cfg_irq_dbs, 2 * nq);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
              "case %u: the device accepted the setup", c);
        int before = g_cfg_count;
        g_cfg_irq_dbs = 0;
        reset_logged(a);
        CHECK(g_cfg_count > before && g_cfg_irq_dbs == (u32)(2 * nq),
              "case %u: reset sent %d interrupt doorbells, want %d", c,
              (int)g_cfg_irq_dbs, 2 * nq);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
              "case %u: the device accepted the reset", c);
    }
    g_msix = 64; g_msix_avail = 64;
    total_processors = saved_tp;
}

/* Scenario 92b: an admin command times out while the reset rebuilds the
 * queues: what the device was given since the new registration is kept until
 * the second release of the admin queue, for every format and for each of the
 * commands (ptype map: DQO only). */
static void scenario_reset_rebuild_timeout(void)
{
    rprintf("scenario_reset_rebuild_timeout\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_CREATE_RX_QUEUE, GVE_ADMINQ_CREATE_TX_QUEUE,
        GVE_ADMINQ_GET_PTYPE_MAP, GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
    };
    for (unsigned f = 0; f < sizeof(g_reset_formats) / sizeof(g_reset_formats[0]); f++) {
        for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
            if (ops[k] == GVE_ADMINQ_GET_PTYPE_MAP &&
                g_reset_formats[f] != GVE_DEV_OPT_ID_DQO_RDA &&
                g_reset_formats[f] != GVE_DEV_OPT_ID_DQO_QPL)
                continue;
            for (int stuck = 0; stuck < 2; stuck++) {
                gve a = bring_up_rec(g_reset_formats[f], 1);
                g_adminq_noanswer_op = ops[k];
                g_pfn_hold = 1;
                g_pfn_hold_on_reg = stuck ? -1 : 1;
                g_pfn0_stomp = true;
                reset_logged(a);
                g_pfn0_stomp = false;
                reset_knobs_clear();
                g_adminq_noanswer_op = 0;
                CHECK(gve_dead(a), "format %u op %u stuck %d: the adapter is "
                      "dead", f, ops[k], stuck);
                int iz = ev_first(EV_PFN_W, false, 0);
                int inw = ev_first(EV_PFN_W, true, iz);
                int iz2 = ev_first(EV_PFN_W, false, inw);
                CHECK(iz >= 0 && inw > iz && iz2 > inw,
                      "format %u op %u: release, registration, second "
                      "release (%d %d %d)", f, ops[k], iz, inw, iz2);
                int st = ev_first(EV_STALL, false, 0);
                CHECK(st > inw && st < iz2, "format %u op %u: the stall is in "
                      "the rebuild", f, ops[k]);
                check_deferred_blocks(a, (int)f, ops[k], stuck);
                int retried = 0;
                for (int i = 0; i < g_rec_nallocs; i++)
                    if (g_rec_allocs[i].ev > st)
                        retried++;
                CHECK(retried == 0, "format %u op %u stuck %d: %d allocations "
                      "after the stall (the queue setup retried on a dead "
                      "admin queue)", f, ops[k], stuck, retried);
            }
        }
    }
    total_processors = saved_tp;
}

/* Bring an adapter up through probe and setup with the recording heap, the
 * event log and the device scribbling on, with the given RSS-capable option
 * set (bring_up_opts). */
static gve bring_up_opts_rec(const u16 *opts, int n, int ncpu)
{
    g_rec_nofree = true;
    g_rec_nfrees = 0;
    g_rec_nallocs = 0;
    g_nev = 0;
    g_contig_override = record_heap();
    gve a = bring_up_opts(opts, n, ncpu);
    g_contig_override = NULL;
    a->contiguous = record_heap();
    CHECK(!a->dma_defer && !a->dma_deferred,
          "bring-up left deferral state behind (defer %d)", (int)a->dma_defer);
    return a;
}

/* Scenario 96: CONFIGURE_RSS times out while a reset rebuilds the queues
 * (best-effort at init, but a timeout leaves the admin queue dead): the
 * reset fails, the key page and the queues stay with the device until the
 * second release of the admin queue, and the adapter is not reported up. */
static void scenario_reset_rss_timeout(void)
{
    rprintf("scenario_reset_rss_timeout\n");
    int saved_tp = total_processors;
    static const u16 first[] = { GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_DQO_QPL };
    for (int f = 0; f < 2; f++) {
        for (int stuck = 0; stuck < 2; stuck++) {
            const u16 opts[] = { first[f], GVE_DEV_OPT_ID_RSS_CONFIG };
            gve a = bring_up_opts_rec(opts, 2, 1);
            CHECK(a->rss_supported, "RSS supported");
            g_adminq_noanswer_op = GVE_ADMINQ_CONFIGURE_RSS;
            g_pfn_hold = 1;
            g_pfn_hold_on_reg = stuck ? -1 : 1;
            g_pfn0_stomp = true;
            reset_logged(a);
            g_pfn0_stomp = false;
            reset_knobs_clear();
            g_adminq_noanswer_op = 0;
            CHECK(gve_dead(a), "fmt %d stuck %d: a reset whose RSS command "
                  "timed out leaves the adapter dead", f, stuck);
            int st = ev_first(EV_STALL, false, 0);
            CHECK(st >= 0 && g_nev < EV_MAX, "fmt %d: the device stalled on "
                  "CONFIGURE_RSS (%d, %d events)", f, st, g_nev);
            check_deferred_blocks(a, f, GVE_ADMINQ_CONFIGURE_RSS, stuck);
        }
    }
    total_processors = saved_tp;
}

/* Scenario 97: packets the device may still use are not freed when the
 * destroy command timed out and the device never lets go: posted RX buffers
 * (DQO-RDA) and TX packets in flight (GQI-RDA, DQO-RDA).  A healthy reset
 * does free the driver's reference (the control). */
/* the number of pbuf_free calls on p in the event log, and the index of the
 * first one (-1 if none) */
static int ev_pbuf_frees(struct pbuf *p, int *first)
{
    int n = 0;
    *first = -1;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_PBUF_FREE && g_ev[i].val == u64_from_pointer(p)) {
            if (!n)
                *first = i;
            n++;
        }
    return n;
}

static void scenario_reset_rx_pbufs_leak(void)
{
    rprintf("scenario_reset_rx_pbufs_leak\n");
    int saved_tp = total_processors;
    /* 0: healthy control, 1: destroy timed out and the device never lets
     * go, 2: destroy timed out and the release is acknowledged */
    for (int mode = 0; mode < 3; mode++) {
        gve a = bring_up_rec(GVE_DEV_OPT_ID_DQO_RDA, 1);
        gve_rx_dqo_queue rx = &a->rx_dqo[0];
        struct pbuf *posted_p[512];
        int posted = 0;
        for (u32 i = 0; i < rx->num_bufs && posted < 512; i++)
            if (rx->pbufs[i])
                posted_p[posted++] = rx->pbufs[i];
        int live = pbufs_live;
        if (mode) {
            g_adminq_noanswer_op = GVE_ADMINQ_DESTROY_RX_QUEUE;
            g_pfn_hold = mode == 1 ? -1 : 1;
        }
        reset_logged(a);
        int ack = ev_first(EV_PFN_ACK, false, 0);
        CHECK(g_nev < EV_MAX, "the event log did not overflow (%d)", g_nev);
        reset_knobs_clear();
        g_adminq_noanswer_op = 0;
        CHECK(posted > 0, "RX buffers were posted (%d)", posted);
        if (mode == 1) {
            CHECK(gve_dead(a), "the adapter is dead");
            CHECK(pbufs_live >= live, "%d RX buffers posted to a device that "
                  "never let go were freed", live - pbufs_live);
        } else if (mode == 2) {
            int bad = 0, f;
            for (int i = 0; i < posted; i++)
                if (ev_pbuf_frees(posted_p[i], &f) != 1 || f < ack)
                    bad++;
            CHECK(ack >= 0 && bad == 0, "%d of %d posted RX buffers were not "
                  "freed exactly once after the acknowledgement", bad, posted);
        } else {
            /* control: a healthy reset frees the old buffers before it
             * writes PFN 0, not at the release (and posts as many new ones) */
            int f0, iz = ev_first(EV_PFN_W, false, 0);
            CHECK(posted > 0 && ev_pbuf_frees(posted_p[0], &f0) == 1 &&
                  iz >= 0 && f0 >= 0 && f0 < iz,
                  "a healthy reset frees the posted buffers before the PFN-0 "
                  "write (first free %d, PFN write %d)", f0, iz);
            CHECK(pbufs_live == live, "a healthy reset left %d RX buffers "
                  "behind (live %d, before %d)", pbufs_live - live,
                  pbufs_live, live);
        }
        CHECK(!a->dma_defer && !a->dma_deferred, "deferral state clean");
    }
    total_processors = saved_tp;
}

static void scenario_reset_tx_pbufs_leak(void)
{
    rprintf("scenario_reset_tx_pbufs_leak\n");
    int saved_tp = total_processors;
    static const u16 fm[] = { GVE_DEV_OPT_ID_GQI_RDA, GVE_DEV_OPT_ID_DQO_RDA };
    for (int f = 0; f < 2; f++) {
        for (int mode = 0; mode < 3; mode++) {
            gve a = bring_up_rec(fm[f], 1);
            struct pbuf *p = make_pkt(100);
            a->ndev.n.linkoutput(&a->ndev.n, p);
            CHECK(p->ref == 2, "fmt %d: the driver holds a reference to the "
                  "packet in flight (%d)", f, p->ref);
            if (mode) {
                g_adminq_noanswer_op = GVE_ADMINQ_DESTROY_TX_QUEUE;
                g_pfn_hold = mode == 1 ? -1 : 1;
            }
            reset_logged(a);
            int ack = ev_first(EV_PFN_ACK, false, 0);
            int first;
            int nfree = ev_pbuf_frees(p, &first);
            CHECK(g_nev < EV_MAX, "the event log did not overflow (%d)", g_nev);
            reset_knobs_clear();
            g_adminq_noanswer_op = 0;
            if (mode == 1)
                CHECK(p->ref == 2 && gve_dead(a), "fmt %d: a packet the "
                      "device may still read was freed (ref %d)", f, p->ref);
            else if (mode == 2)
                CHECK(p->ref == 1 && nfree == 1 && ack >= 0 && first > ack,
                      "fmt %d: the packet was not freed exactly once after "
                      "the acknowledgement (ref %d, frees %d, first %d, ack "
                      "%d)", f, p->ref, nfree, first, ack);
            else
                CHECK(p->ref == 1 && nfree == 1 && first >= 0 &&
                      first < ev_first(EV_PFN_W, false, 0),
                      "fmt %d: a healthy reset releases the driver's "
                      "reference before the PFN-0 write (ref %d, frees %d, "
                      "first %d)", f, p->ref, nfree, first);
        }
    }
    total_processors = saved_tp;
}

/* a general heap that counts, and fails the Nth allocation */
static int g_cf_allocs, g_cf_frees, g_cf_fail_nth, g_cf_seen;
static u64 cfheap_alloc(struct heap *h, bytes b)
{
    if (g_cf_fail_nth && ++g_cf_seen == g_cf_fail_nth)
        return INVALID_PHYSICAL;
    g_cf_allocs++;
    return gh->alloc(gh, b);
}
static void cfheap_dealloc(struct heap *h, u64 a, bytes b)
{
    g_cf_frees++;
    gh->dealloc(gh, a, b);
}
static struct heap g_cfheap;

/* Scenario 101: gve_dma_defer_pbufs when the array or the node cannot be
 * allocated: the pbufs are leaked (not freed, even after an acknowledged
 * release) and the array is given back when the node fails; the control
 * defers them and the release frees them once. */
static void scenario_defer_pbufs_alloc_fail(void)
{
    rprintf("scenario_defer_pbufs_alloc_fail\n");
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    heap saved = a->general;
    g_cfheap.alloc = cfheap_alloc;
    g_cfheap.dealloc = cfheap_dealloc;
    g_cfheap.pagesize = gh->pagesize;
    for (int fail = 0; fail < 3; fail++) {   /* 0: none, 1: array, 2: node */
        int base = pbufs_live;
        struct pbuf *arr[4] = { make_pkt(64), NULL, make_pkt(64), make_pkt(64) };
        a->general = &g_cfheap;
        g_cf_allocs = g_cf_frees = g_cf_seen = 0;
        g_cf_fail_nth = fail;
        gve_dma_defer_pbufs(a, arr, 4);
        gve_dma_deferred_done(a, true);      /* an acknowledged release */
        g_cf_fail_nth = 0;
        a->general = saved;
        CHECK(g_cf_allocs == g_cf_frees, "fail %d: the heap balance is %d "
              "allocations against %d frees", fail, g_cf_allocs, g_cf_frees);
        CHECK(!a->dma_deferred, "fail %d: the list is empty", fail);
        if (fail == 0) {
            CHECK(pbufs_live == base, "control: the release freed the "
                  "deferred pbufs (%d live, expected %d)", pbufs_live, base);
        } else {
            CHECK(pbufs_live == base + 3 && arr[0]->ref == 1 &&
                  arr[2]->ref == 1 && arr[3]->ref == 1,
                  "fail %d: the pbufs were leaked, not freed (%d live)",
                  fail, pbufs_live - base);
            pbuf_free(arr[0]);
            pbuf_free(arr[2]);
            pbuf_free(arr[3]);
        }
    }
}

/* Scenario 100: the admin command wait budget is about 10 s: a command the
 * device answers after more than the old 0.3 s (64 polls) but within the
 * budget succeeds; one answered later than the budget times out after
 * exactly GVE_ADMINQ_MAX_POLLS delays. */
static void scenario_adminq_wait_budget(void)
{
    rprintf("scenario_adminq_wait_budget\n");
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_delays = 0;
    g_answer_after = 100;
    boolean ok = gve_verify_driver_compatibility(a);
    int used = g_delays;
    reset_knobs_clear();
    CHECK(ok && a->adminq_running, "a command answered after 100 polls "
          "(about 0.5 s) succeeds (ok %d, delays %d)", (int)ok, used);
    g_delays = 0;
    g_answer_after = 3000;
    ok = gve_verify_driver_compatibility(a);
    used = g_delays;
    reset_knobs_clear();
    CHECK(!ok && !a->adminq_running, "a command answered after 3000 polls "
          "times out");
    CHECK(used == 2000, "the wait is 2000 polls (%d delays)", used);
}

/* Scenario 98: a command times out during the first bring-up (gve_setup):
 * the memory the device was given is kept until the admin queue is released,
 * which a failed setup now does; everything is freed once after the
 * acknowledgement, or never if the device does not let go. */
static void scenario_setup_timeout(void)
{
    rprintf("scenario_setup_timeout\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_CREATE_RX_QUEUE, GVE_ADMINQ_CREATE_TX_QUEUE,
        GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
    };
    for (unsigned f = 0; f < sizeof(g_reset_formats) / sizeof(g_reset_formats[0]); f++) {
        for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
            for (int stuck = 0; stuck < 2; stuck++) {
                g_adminq_noanswer_op = ops[k];
                g_pfn_hold = stuck ? -1 : 1;
                g_pfn0_stomp = true;
                g_ev_on = true;
                gve a = bring_up_rec(g_reset_formats[f], 1);
                g_ev_on = false;
                g_pfn0_stomp = false;
                reset_knobs_clear();
                g_adminq_noanswer_op = 0;
                CHECK(!(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
                      "fmt %u op %u: setup failed", f, ops[k]);
                check_deferred_blocks(a, (int)f, ops[k], stuck);
            }
        }
    }
    /* CONFIGURE_RSS timing out in setup fails it too */
    for (int stuck = 0; stuck < 2; stuck++) {
        const u16 opts[] = { GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_RSS_CONFIG };
        g_adminq_noanswer_op = GVE_ADMINQ_CONFIGURE_RSS;
        g_pfn_hold = stuck ? -1 : 1;
        g_pfn0_stomp = true;
        g_ev_on = true;
        gve a = bring_up_opts_rec(opts, 2, 1);
        g_ev_on = false;
        g_pfn0_stomp = false;
        reset_knobs_clear();
        g_adminq_noanswer_op = 0;
        CHECK(!(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
              "stuck %d: setup fails when CONFIGURE_RSS times out", stuck);
        check_deferred_blocks(a, 9, GVE_ADMINQ_CONFIGURE_RSS, stuck);
    }
    total_processors = saved_tp;
}


/* Scenario 99: a command times out during probe (gve_init): the descriptor
 * or driver_info page the device was given is freed only after the PFN-0
 * read-back, and never when the device does not let go. */
static void scenario_probe_timeout(void)
{
    rprintf("scenario_probe_timeout\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_DESCRIBE_DEVICE, GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY,
    };
    for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        for (int stuck = 0; stuck < 2; stuck++) {
            g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
            g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
            g_msix_setup_fail_after = -1; total_processors = 1;
            g_adminq = NULL; g_probe = 0; g_life_netif = 0;
            g_dead_bar = NULL;
            g_rec_nofree = true;
            g_rec_nfrees = 0;
            g_rec_nallocs = 0;
            g_nev = 0;
            g_ev_on = true;
            g_adminq_noanswer_op = ops[k];
            g_pfn_hold = stuck ? -1 : 1;
            g_pfn0_stomp = true;
            g_contig_override = record_heap();
            init_gve((kernel_heaps)0);
            boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
            g_contig_override = NULL;
            g_ev_on = false;
            g_pfn0_stomp = false;
            reset_knobs_clear();
            g_adminq_noanswer_op = 0;
            CHECK(!pr, "op %u stuck %d: probe fails when the command times "
                  "out", ops[k], stuck);
            /* the probe freed the adapter: no adapter to look at */
            check_deferred_blocks(NULL, 8, ops[k], stuck);
        }
    }
    total_processors = saved_tp;
}

/* Scenario 93: a reset request the device raises while the reset runs is not
 * lost: the status is read again once RESETTING is clear and another reset
 * runs.  A device that keeps the bit set gets a bounded number of resets. */
static void reset_hook_clear(void)
{
    g_dev_status &= ~GVE_DEVICE_STATUS_RESET;
}
static void reset_hook_raise(void)
{
    /* the link status read of the reset has been taken: a request arrives */
    g_dev_status |= GVE_DEVICE_STATUS_RESET;
    g_status_read_hook = reset_hook_clear;   /* the device drops the bit
                                               * after the next status read
                                               * (the recheck) returned it */
}
static void scenario_reset_status_recheck(void)
{
    rprintf("scenario_reset_status_recheck\n");
    int saved_tp = total_processors;
    g_dev_status = 0;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    a->contiguous = record_heap();
    g_rec_nofree = true;
    g_status_read_hook = reset_hook_raise;
    reset_logged(a);
    g_status_read_hook = NULL;
    int resets = 0;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_PFN_W && g_ev[i].val == 0)
            resets++;
    reset_knobs_clear();
    g_dev_status = 0;
    CHECK(resets == 2, "a request raised during the reset caused one more "
          "reset (%d resets)", resets);
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING), "the adapter runs");
    CHECK(a->reset_recheck == 0, "the chain count was cleared");

    /* a device that keeps the bit set */
    gve b = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    b->contiguous = record_heap();
    g_rec_nofree = true;
    g_dev_status = GVE_DEVICE_STATUS_RESET;
    reset_logged(b);
    resets = 0;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_PFN_W && g_ev[i].val == 0)
            resets++;
    reset_knobs_clear();
    g_dev_status = 0;
    /* the reset itself and three chained ones, then the driver gives up */
    CHECK(resets == 4, "a stuck RESET bit gave %d resets, expected 4", resets);
    CHECK(b->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "the adapter is left running");
    total_processors = saved_tp;
}

/* Scenario 94: gve_init when the admin queue page cannot be allocated: the
 * probe fails, nothing is registered and the unmapped BAR is not touched. */
static void scenario_probe_adminq_alloc_fail(void)
{
    rprintf("scenario_probe_adminq_alloc_fail\n");
    int saved_tp = total_processors;
    g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_adminq_pfn_last = 0;
    g_adminq_pfn_writes = 0;
    g_dead_bar = NULL;
    g_dead_bar_access = 0;
    g_contig_override = record_heap();
    g_rec_fail_page = true;
    init_gve((kernel_heaps)0);
    boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    g_contig_override = NULL;
    g_rec_fail_page = false;
    CHECK(!pr, "probe fails when the admin queue page cannot be allocated");
    CHECK(g_life_netif == 0, "no netif added");
    CHECK(g_adminq_pfn_writes == 0, "no PFN was written (%d)",
          g_adminq_pfn_writes);
    CHECK(g_dead_bar != NULL, "the register BAR was unmapped");
    CHECK(g_dead_bar_access == 0,
          "register access after the BAR was unmapped (%d)",
          g_dead_bar_access);
    total_processors = saved_tp;
}

/* ------------------------------------------------------------------ */
/* Coverage scenarios: refusal statuses, release delay, format x queue  */
/* count matrix, pbuf deferral per format, unknown status bits          */
/* ------------------------------------------------------------------ */

/* The two statuses the device used on real hardware to refuse a command:
 * INVALID_ARGUMENT (-9, 0xfffffff7) and FAILED_PRECONDITION (-11,
 * 0xfffffff5). */
static const s32 g_refusals[] = {
    GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT,
    GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION,
};
#define N_REFUSALS ((unsigned)(sizeof(g_refusals) / sizeof(g_refusals[0])))
#define N_FORMATS  ((unsigned)(sizeof(g_reset_formats) / sizeof(g_reset_formats[0])))

/* Scenario 102: every heap the harness uses for device memory serves no
 * single request above 2 MiB, like the contiguous heap of the real kernel
 * (measured on GCP).  The mutation N55 (one 4 MiB block again) relies on it:
 * if the model accepted the request, that mutant would not fail. */
static void scenario_contig_heap_limit(void)
{
    rprintf("scenario_contig_heap_limit\n");
    heap hs[4] = { contig_heap(), fail_heap(), count_heap(), record_heap() };
    for (int i = 0; i < 4; i++) {
        heap h = hs[i];
        g_contig_rejects = 0;
        u64 a = h->alloc(h, HARNESS_CONTIG_MAX + PAGESIZE);
        CHECK(a == INVALID_PHYSICAL, "heap %d served %d bytes in one request "
              "(the limit is %d)", i, (int)(HARNESS_CONTIG_MAX + PAGESIZE),
              (int)HARNESS_CONTIG_MAX);
        CHECK(g_contig_rejects == 1, "heap %d counted %d refusals, want 1", i,
              (int)g_contig_rejects);
    }
    /* 2 MiB itself is served, and the refusal count does not move */
    heap h = contig_heap();
    g_contig_rejects = 0;
    u64 live = g_contig_live;
    u64 b = h->alloc(h, HARNESS_CONTIG_MAX);
    CHECK(b != INVALID_PHYSICAL && g_contig_rejects == 0,
          "a request of exactly 2 MiB is served");
    if (b != INVALID_PHYSICAL)
        h->dealloc(h, b, HARNESS_CONTIG_MAX);
    CHECK(g_contig_live == live, "the 2 MiB block was given back");
}

/* Scenario 103: a setup command that TIMED OUT is not a status error.  The
 * wait clears adminq_running; gve_setup_cmd must then not record the command
 * as refused (setup_dev_err), which would turn a dead admin queue into the
 * "device refused it" message.  Observer: setup_dev_err, which the driver
 * keeps for the caller of gve_setup_queues. */
static void scenario_setup_cmd_timeout(void)
{
    rprintf("scenario_setup_cmd_timeout\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_REGISTER_PAGE_LIST },
        { 0,                      GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0,                      GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_GQI_RDA, GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_GQI_RDA, GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_RDA, GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_RDA, GVE_ADMINQ_CREATE_RX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_REGISTER_PAGE_LIST },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_CREATE_TX_QUEUE },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_CREATE_RX_QUEUE },
    };
    int saved_tp = total_processors;
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        gve a = bring_up_to_cfg(cases[c].opt, 1);
        g_adminq_noanswer_op = cases[c].op;
        boolean ok = gve_setup_queues(a);
        g_adminq_noanswer_op = 0;
        reset_knobs_clear();
        CHECK(!ok, "case %u: setup fails when the command times out", c);
        CHECK(!a->adminq_running, "case %u: the admin queue is dead", c);
        CHECK(!a->setup_dev_err, "case %u: a command that timed out was "
              "recorded as refused by the device", c);
    }
    total_processors = saved_tp;
}

/* Scenario 112: teardown order.  The real device (GCE n4 and c3, DQO-QPL)
 * refuses UNREGISTER_PAGE_LIST of page list 0 while any queue exists, and
 * then DECONFIGURE_DEVICE_RESOURCES while a list is registered (the device
 * model enforces both).  Every format, 2 and 4 queue pairs: a reset and a
 * failed setup (the last RX queue refused) must destroy every queue first,
 * then unregister the page lists, and every UNREGISTER_PAGE_LIST and
 * DECONFIGURE_DEVICE_RESOURCES must pass. */
static int opseq_last(u32 a, u32 b)
{
    int last = -1;
    for (u32 i = 0; i < g_opseq_n; i++)
        if (g_opseq[i].op == a || g_opseq[i].op == b)
            last = (int)i;
    return last;
}
static int opseq_first_unreg(u32 only_id, boolean any_id)
{
    for (u32 i = 0; i < g_opseq_n; i++)
        if (g_opseq[i].op == GVE_ADMINQ_UNREGISTER_PAGE_LIST &&
            (any_id || g_opseq[i].arg == only_id))
            return (int)i;
    return -1;
}
static void opseq_check_statuses(sstring fmt, int nq, sstring what)
{
    u32 bad = 0, unreg = 0, deconf = 0;
    for (u32 i = 0; i < g_opseq_n; i++) {
        u32 op = g_opseq[i].op;
        if (op == GVE_ADMINQ_UNREGISTER_PAGE_LIST)
            unreg++;
        if (op == GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES)
            deconf++;
        if ((op == GVE_ADMINQ_UNREGISTER_PAGE_LIST ||
             op == GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES) &&
            g_opseq[i].status != GVE_ADMINQ_COMMAND_PASSED) {
            bad++;
            rprintf("  %s nq %d %s: opcode %u (id %u) answered 0x%x\n", fmt, nq,
                    what, op, g_opseq[i].arg, (u32)g_opseq[i].status);
        }
    }
    CHECK(bad == 0, "%s nq %d %s: %u teardown commands refused by the device "
          "(%u unregisters, %u deconfigures)", fmt, nq, what, bad, unreg,
          deconf);
}
static void scenario_teardown_order(void)
{
    rprintf("scenario_teardown_order\n");
    int saved_tp = total_processors;
    static const int nqs[] = { 2, 4 };
    for (unsigned f = 0; f < N_FORMATS; f++) {
        sstring fmt = f == 0 ? ss("GQI-QPL") : f == 1 ? ss("GQI-RDA") :
                      f == 2 ? ss("DQO-RDA") : ss("DQO-QPL");
        boolean qpl = (f == 0 || f == 3);
        for (unsigned i = 0; i < 2; i++) {
            int nq = nqs[i];

            /* a normal reset */
            qpl_model_reset();
            gve a = bring_up(g_reset_formats[f], nq);
            if (!CHECK_RUNNING(a))
                continue;
            CHECK((int)a->num_queues == nq, "%s: %d queue pairs, got %d", fmt,
                  nq, (int)a->num_queues);
            opseq_start();
            gve_trigger_reset(a);
            opseq_stop();
            CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                  "%s nq %d: the reset completed", fmt, nq);
            opseq_check_statuses(fmt, nq, ss("reset"));
            int lastd = opseq_last(GVE_ADMINQ_DESTROY_TX_QUEUE,
                                   GVE_ADMINQ_DESTROY_RX_QUEUE);
            int firstu = opseq_first_unreg(0, true);
            int unreg0 = opseq_first_unreg(0, false);
            CHECK(lastd >= 0, "%s nq %d: the reset destroyed the queues", fmt,
                  nq);
            if (qpl)
                CHECK(unreg0 >= 0 && firstu > lastd, "%s nq %d: the first "
                      "UNREGISTER_PAGE_LIST is at %d, the last queue "
                      "destroy at %d: queues must all go first", fmt, nq,
                      firstu, lastd);
            else
                CHECK(firstu < 0, "%s nq %d: a format without page lists "
                      "unregistered one", fmt, nq);
            gve_teardown_queues(a);
            gve_free_device_resources(a);
            gve_adminq_release(a);

            /* a setup that fails: the last RX queue is refused */
            qpl_model_reset();
            gve b = bring_up_to_cfg(g_reset_formats[f], nq);
            nq = (int)b->num_queues;
            g_status_op = GVE_ADMINQ_CREATE_RX_QUEUE;
            g_status_skip = nq - 1;
            g_status_val = GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT;
            g_status_hits = 0;
            opseq_start();
            boolean ok = gve_setup_queues(b);
            opseq_stop();
            reset_knobs_clear();
            CHECK(!ok && g_status_hits == 1, "%s nq %d: the setup fails after "
                  "the refusal (ok %d, hits %u)", fmt, nq, (int)ok,
                  g_status_hits);
            opseq_check_statuses(fmt, nq, ss("rollback"));
            lastd = opseq_last(GVE_ADMINQ_DESTROY_TX_QUEUE,
                               GVE_ADMINQ_DESTROY_RX_QUEUE);
            unreg0 = opseq_first_unreg(0, false);
            CHECK(lastd >= 0, "%s nq %d: the rollback destroyed the queues",
                  fmt, nq);
            if (qpl)
                CHECK(unreg0 > lastd, "%s nq %d: list 0 unregistered at %d, "
                      "the last queue destroy at %d", fmt, nq, unreg0, lastd);
            CHECK(g_reg_pages == 0, "%s nq %d: %d pages still registered after "
                  "the rollback", fmt, nq, (int)g_reg_pages);
            CHECK(!dev_any_queue(), "%s nq %d: a queue is left on the device",
                  fmt, nq);
            gve_free_device_resources(b);
            gve_adminq_release(b);
        }
    }
    total_processors = saved_tp;
}

/* Scenario 113: CONFIGURE_RSS refused by c4 (INVALID_ARGUMENT for a table
 * naming more than two queues).  The driver retries once with the key only
 * (lut size 0).  Not after a timeout.  With 2 queues the table is accepted
 * and one command is sent. */
static gve rss_adapter(u32 nq)
{
    gve adapter = make_adapter_common();
    adapter->contiguous = contig_heap();
    adapter->num_queues = nq;
    adapter->rss_supported = true;
    adapter->adminq = allocate(gh, PAGESIZE);
    zero(adapter->adminq, PAGESIZE);
    adapter->adminq_mask = PAGESIZE / sizeof(struct gve_adminq_command) - 1;
    adapter->adminq_head = 0;
    adapter->adminq_running = true;
    adapter->reg_bar.vaddr = pointer_from_u64(0x1000);
    g_reg_bar = &adapter->reg_bar;
    g_adminq = adapter->adminq;
    g_adminq_mask = adapter->adminq_mask;
    g_evt_cnt = 0; g_dev_cons = 0;
    g_rss_lut_size = 0xffff;
    g_rss_key_size = 0;
    return adapter;
}
static void scenario_rss_c4_fallback(void)
{
    rprintf("scenario_rss_c4_fallback\n");
    g_dev_rss_c4 = true;

    /* 4 queues: the table is refused, the key alone passes */
    u64 live = g_contig_live;
    gve a = rss_adapter(4);
    boolean ok = gve_configure_rss(a);
    CHECK(ok, "4 queues: RSS is configured through the second command");
    CHECK(a->adminq_head == 2, "4 queues: %u CONFIGURE_RSS commands, want 2",
          a->adminq_head);
    CHECK(g_rss_lut_size == 0 && g_rss_key_size == GVE_RSS_KEY_SIZE,
          "4 queues: the second command has the key (%u) and no table (%u)",
          (u32)g_rss_key_size, (u32)g_rss_lut_size);
    CHECK(a->adminq_running, "4 queues: the admin queue is alive");
    CHECK(a->rss_fallback_logged, "4 queues: the fallback was reported");
    CHECK(g_contig_live == live, "4 queues: %d blocks left behind",
          (int)(g_contig_live - live));

    /* 4 queues, the device also refuses the key alone: still one retry */
    live = g_contig_live;
    a = rss_adapter(4);
    g_status_op = GVE_ADMINQ_CONFIGURE_RSS;
    g_status_val = GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT;
    g_status_hits = 0;
    ok = gve_configure_rss(a);
    reset_knobs_clear();
    CHECK(!ok && g_status_hits == 2 && a->adminq_head == 2,
          "4 queues, both refused: failure reported after exactly two "
          "commands (ok %d, hits %u, sent %u)", (int)ok, g_status_hits,
          a->adminq_head);
    CHECK(a->adminq_running, "both refused: the admin queue is alive");
    CHECK(!a->rss_fallback_logged, "both refused: a failure is not reported "
          "as the quiet fallback");
    CHECK(g_contig_live == live, "both refused: %d blocks left behind",
          (int)(g_contig_live - live));

    /* 4 queues, a status that is not INVALID_ARGUMENT: no retry */
    a = rss_adapter(4);
    g_status_op = GVE_ADMINQ_CONFIGURE_RSS;
    g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
    g_status_hits = 0;
    ok = gve_configure_rss(a);
    reset_knobs_clear();
    CHECK(!ok && a->adminq_head == 1, "other status: one command (ok %d, "
          "sent %u)", (int)ok, a->adminq_head);

    /* 2 queues, the device refuses the table: it names queues 0 and 1 only,
     * the key alone would not change it, so no retry */
    a = rss_adapter(2);
    g_status_op = GVE_ADMINQ_CONFIGURE_RSS;
    g_status_val = GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT;
    g_status_hits = 0;
    ok = gve_configure_rss(a);
    reset_knobs_clear();
    CHECK(!ok && a->adminq_head == 1, "2 queues refused: one command, no "
          "retry (ok %d, sent %u)", (int)ok, a->adminq_head);

    /* 4 queues, the first command times out: one command, no retry */
    live = g_contig_live;
    a = rss_adapter(4);
    g_adminq_no_answer = 1;
    ok = gve_configure_rss(a);
    g_adminq_no_answer = 0;
    CHECK(!ok && a->adminq_head == 1, "timeout: one command and no retry "
          "(ok %d, sent %u)", (int)ok, a->adminq_head);
    CHECK(!a->adminq_running, "timeout: the admin queue is dead");
    CHECK(g_contig_live == live, "timeout: %d blocks left behind",
          (int)(g_contig_live - live));

    /* 2 queues: entries 0 and 1 only, the device takes the table */
    a = rss_adapter(2);
    ok = gve_configure_rss(a);
    CHECK(ok && a->adminq_head == 1 && g_rss_lut_size == GVE_RSS_INDIR_SIZE,
          "2 queues: one command with the full table (ok %d, sent %u, lut "
          "%u)", (int)ok, a->adminq_head, (u32)g_rss_lut_size);

    /* the whole bring-up on 4 queues ends with the key only */
    qpl_model_reset();
    zero(g_op_count, sizeof(g_op_count));
    const u16 opts[] = { GVE_DEV_OPT_ID_DQO_RDA, GVE_DEV_OPT_ID_RSS_CONFIG };
    u64 live0 = g_contig_live;
    gve b = bring_up_opts(opts, 2, 4);
    if (CHECK_RUNNING(b)) {
        CHECK(b->num_queues == 4 && b->rss_supported, "bring-up: 4 queues");
        CHECK(g_op_count[GVE_ADMINQ_CONFIGURE_RSS] == 2 &&
              g_rss_lut_size == 0 && g_rss_key_size == GVE_RSS_KEY_SIZE,
              "bring-up: RSS configured by the second command (%u commands, "
              "lut %u, key %u)", g_op_count[GVE_ADMINQ_CONFIGURE_RSS],
              (u32)g_rss_lut_size, (u32)g_rss_key_size);
        gve_teardown_queues(b);
        gve_free_device_resources(b);
        gve_adminq_release(b);
        CHECK(g_contig_live == live0, "bring-up: %d blocks left behind",
              (int)(g_contig_live - live0));
    }
    g_dev_rss_c4 = false;
}

/* Scenario 114: a late link task after a failed setup.  The management
 * interrupt is live during setup, so a link task can run after the setup
 * failed and took the netif down for good.  It must change nothing: marking
 * the link up would let a send reach the rings the failed setup freed. */
static void scenario_failed_setup_link_task(void)
{
    rprintf("scenario_failed_setup_link_task\n");
    static const u16 fmts[] = { 0, GVE_DEV_OPT_ID_DQO_RDA };
    for (unsigned f = 0; f < 2; f++) {
        gve a = bring_up_probe_only(fmts[f], 1);
        struct netif *nif = &a->ndev.n;
        g_dev_status = 0;
        nif->flags &= ~NETIF_FLAG_LINK_UP;
        g_status_op = GVE_ADMINQ_CREATE_RX_QUEUE;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT;
        g_status_hits = 0;
        boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        reset_knobs_clear();
        CHECK(!ok, "fmt %u: the setup failed", f);
        CHECK(!(nif->flags & NETIF_FLAG_UP), "fmt %u: the netif is down after "
              "the failed setup", f);
        g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
        apply((thunk)&a->link_task);
        g_dev_status = 0;
        CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "fmt %u: a link task that "
              "ran after the failed setup marked the link up", f);
    }
}

/* Scenario 115: a page list the device refuses to unregister (a status on a
 * live admin queue) is still registered, so the device may still use its
 * pages: they are leaked, never freed.  Reset teardown and the rollback of a
 * failed setup (the page lists of the destroyed queues and the one of the
 * queue whose create failed), GQI-QPL and DQO-QPL, 2 queue pairs.  The
 * leaked blocks are the page lists: DQO-QPL has one per queue and
 * direction. */
static void scenario_unregister_refused_leak(void)
{
    rprintf("scenario_unregister_refused_leak\n");
    static const u16 fmts[] = { 0, GVE_DEV_OPT_ID_DQO_QPL };
    for (unsigned f = 0; f < 2; f++) {
        sstring fmt = f == 0 ? ss("GQI-QPL") : ss("DQO-QPL");
        /* teardown */
        qpl_model_reset();
        u64 live0 = g_contig_live;
        gve a = bring_up(fmts[f], 2);
        if (!CHECK_RUNNING(a))
            continue;
        u32 nq = a->num_queues;
        g_status_op = GVE_ADMINQ_UNREGISTER_PAGE_LIST;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
        g_status_hits = 0;
        gve_teardown_queues(a);
        reset_knobs_clear();
        CHECK(g_status_hits >= nq, "%s: the unregisters were refused (%u)",
              fmt, g_status_hits);
        gve_free_device_resources(a);
        gve_adminq_release(a);
        u64 leaked = g_contig_live - live0;
        if (f == 1)
            CHECK(leaked == 2 * nq, "%s teardown: %d blocks leaked, want %u "
                  "(one per page list)", fmt, (int)leaked, 2 * nq);
        else
            CHECK(leaked >= nq, "%s teardown: %d blocks leaked, want at "
                  "least %u", fmt, (int)leaked, nq);

        /* rollback of a failed setup: every RX create is refused */
        qpl_model_reset();
        live0 = g_contig_live;
        gve b = bring_up_to_cfg(fmts[f], 2);
        nq = b->num_queues;
        g_adminq_fail_op = GVE_ADMINQ_CREATE_RX_QUEUE;
        g_status_op = GVE_ADMINQ_UNREGISTER_PAGE_LIST;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
        g_status_hits = 0;
        boolean ok = gve_setup_queues(b);
        reset_knobs_clear();
        CHECK(!ok, "%s: the setup failed", fmt);
        CHECK(g_status_hits >= nq + 1, "%s rollback: the unregisters were "
              "refused (%u)", fmt, g_status_hits);
        gve_free_device_resources(b);
        gve_adminq_release(b);
        leaked = g_contig_live - live0;
        if (f == 1)
            CHECK(leaked == nq + 1, "%s rollback: %d blocks leaked, want %u "
                  "(the TX lists and the failed RX list)", fmt, (int)leaked,
                  nq + 1);
        else
            CHECK(leaked >= nq + 1, "%s rollback: %d blocks leaked, want at "
                  "least %u", fmt, (int)leaked, nq + 1);
    }
}

/* Scenario 116: GQI-QPL with a small max_registered_pages.  The queue count
 * and the ring sizes follow the budget, as for DQO-QPL: the device is never
 * asked for more pages than it allows (a REGISTER_PAGE_LIST refused for the
 * budget is a status error, which setup does not retry). */
static void scenario_gqi_qpl_budget(void)
{
    rprintf("scenario_gqi_qpl_budget\n");
    static const struct { u64 budget; int cpus; u32 nq; u16 ring; } cases[] = {
        { 200, 1, 1, 128 },     /* 32 + 128 pages at half-size rings */
        { 100, 4, 1, 64 },      /* minimum pair is 16 + 64: one queue only */
    };
    int saved_tp = total_processors;
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        qpl_model_reset();
        g_desc_max_reg_pages = cases[c].budget;
        gve a = bring_up(0, cases[c].cpus);
        desc_model_reset();
        if (!CHECK_RUNNING(a))
            continue;
        CHECK(a->num_queues == cases[c].nq, "case %u: %u queue pairs, want %u",
              c, a->num_queues, cases[c].nq);
        CHECK(a->tx_desc_cnt == cases[c].ring &&
              a->rx_desc_cnt == cases[c].ring, "case %u: rings TX %u RX %u, "
              "want %u", c, (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt,
              (u32)cases[c].ring);
        CHECK(g_reg_pages_peak <= cases[c].budget, "case %u: %d pages asked "
              "for, the device allows %d", c, (int)g_reg_pages_peak,
              (int)cases[c].budget);
    }
    total_processors = saved_tp;
}

/* Scenario 108 (N108): GQI RX interrupt taken in the reset rebuild, after the
 * queue exists and before NETIF_FLAG_UP is set.  The service returns at once
 * (netif down), reads nothing and acknowledges nothing; the device raises no
 * further interrupt for the queue until it is acknowledged, so the
 * completion would wait for the watchdog's reset 5 s later.  Observed on
 * n2d-standard-4 (GQI-QPL): "no interrupt after 3 watchdog ticks" 5 s after a
 * forced reset.  The fake device posts the completion and raises the
 * interrupt when the driver rings the RX doorbell of the new queue (the
 * buffers are posted), and raises none again until the interrupt is
 * acknowledged.  The turnup at the end of the reset must run the service. */
static gve g_wi_a;
static int g_wi_state;           /* 0 off, 1 waiting for the RX doorbell, 2 done */
static boolean g_wi_armed;       /* the device may raise an interrupt */
static int g_wi_irqs, g_wi_acks;
static boolean g_wi_up_at_irq;
static void wi_db_hook(u64 offset, u32 val)
{
    gve a = g_wi_a;
    gve_rx_queue rx = &a->rx[0];
    if (val == GVE_IRQ_ACK) {
        if (offset == (u64)be32toh(*rx->irq_db_index) * sizeof(u32)) {
            g_wi_acks++;
            g_wi_armed = true;
        }
        return;
    }
    if (g_wi_state != 1 || offset != (u64)rx->db_idx * sizeof(u32))
        return;
    g_wi_state = 2;
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    gqi_dev_rx_complete(rx, 100, 0);
    if (g_wi_armed) {
        g_wi_armed = false;
        g_wi_irqs++;
        g_wi_up_at_irq = !!(a->ndev.n.flags & NETIF_FLAG_UP);
        apply((thunk)&rx->irq_handler);
    }
}
static void scenario_gqi_irq_before_netif_up(void)
{
    rprintf("scenario_gqi_irq_before_netif_up\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);                 /* GQI-QPL, 1 queue */
    if (!CHECK_RUNNING(a))
        return;
    int delivered_before = rx_delivered;
    g_wi_a = a;
    g_wi_state = 1;
    g_wi_armed = true;
    g_wi_irqs = g_wi_acks = 0;
    g_wi_up_at_irq = true;
    g_db_hook = wi_db_hook;
    gve_trigger_reset(a);                   /* runs the whole reset inline */
    g_db_hook = NULL;
    g_wi_state = 0;
    gve_rx_queue rx = &a->rx[0];

    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "adapter is DEVICE_RUNNING after the reset");
    CHECK(g_wi_irqs == 1 && !g_wi_up_at_irq,
          "the interrupt came in the window (%d interrupts, netif up: %d)",
          g_wi_irqs, g_wi_up_at_irq);
    CHECK(rx->tail == 1 && rx_delivered == delivered_before + 1,
          "the completion published in the window was never read (tail %u, "
          "%d packets delivered)", rx->tail, rx_delivered - delivered_before);
    CHECK(g_wi_acks >= 1 && g_wi_armed,
          "the interrupt of queue 0 was never acknowledged: the device "
          "raises no further interrupt for it");

    /* The watchdog counts a completion waiting without an interrupt and
     * schedules a reset after GVE_MAX_NO_INTERRUPT_ITERATIONS ticks (the
     * first tick only consumes first_interrupt). */
    sched_reset();
    g_defer_bh = 1;
    for (int t = 0; t < GVE_MAX_NO_INTERRUPT_ITERATIONS + 3; t++) {
        a->next_monitored_tx_qid = 0;
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    }
    g_defer_bh = 0;
    CHECK(g_deferred_bh_count == 0 &&
          !(a->flags & (1ULL << GVE_FLAG_RESETTING)),
          "the watchdog scheduled a reset for a queue whose completion "
          "was waiting for an interrupt that never comes (%d scheduled)",
          g_deferred_bh_count);
    atomic_clear_bit(&a->flags, GVE_FLAG_RESETTING);
    sched_reset();
    total_processors = saved_tp;
}

/* Scenario 109 (N109): DQO-RDA RX queue whose device ring has run empty while
 * every pbuf allocation fails.  One service run reads the completions and
 * calls the fill before and after the interrupt re-arm; both post nothing, so
 * empty_rx_queue ends at 2.  The device holds no buffer, sends no completion
 * and raises no interrupt, so only the watchdog can restart the refill: its
 * kick must fire at that count.  A healthy queue (ring refilled, a fill that
 * finds the ring full) must not count and must not be kicked. */
static void dqo_rx_drain_device(gve_rx_dqo_queue rx)
{
    rx_buf_cursor[rx->idx] = rx_compl_cursor[rx->idx] = 0;
    rx_compl_gen[rx->idx] = 1;
}
static void scenario_dqo_rx_alloc_fail_stall(void)
{
    rprintf("scenario_dqo_rx_alloc_fail_stall\n");
    int saved_tp = total_processors;

    /* stalled queue: the device consumes every posted buffer, then the
     * service runs with all allocations failing */
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    if (!CHECK_RUNNING(a))
        return;
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    dqo_rx_drain_device(rx);
    u32 posted0 = rx->buf_head - rx->compl_head;
    CHECK(posted0 > 0 && posted0 <= rx->mask, "the queue holds buffers (%u)",
          posted0);
    int delivered0 = rx_delivered;
    u32 head0 = rx->buf_head;
    u64 partial0 = rx->rx_stats.refil_partial;
    pbuf_alloc_fail_after = 0;               /* every allocation fails */
    /* A run with more than GVE_RX_BUDGET completions fills once per budget
     * slice and would push the count past 2 by itself.  Drain the ring in
     * runs of fewer completions each; the last run, which takes the ring to
     * empty, starts from a clear count: one slice, two passes, two fills. */
    for (u32 left = posted0; left > 0; ) {
        u32 n = left < GVE_RX_BUDGET - 1 ? left : GVE_RX_BUDGET - 1;
        for (u32 i = 0; i < n; i++)
            dqo_dev_rx_complete(rx, 100, true, false);
        left -= n;
        if (left == 0)
            rx->empty_rx_queue = 0;
        run_rx_service(rx);
    }
    pbuf_alloc_fail_after = -1;
    CHECK(rx->empty_rx_queue > 0 && rx->empty_rx_queue <= 2,
          "the last run left the count at the stalled value (%d)",
          rx->empty_rx_queue);
    CHECK(rx_delivered == delivered0 + (int)posted0,
          "the service delivered the completions (%d)",
          rx_delivered - delivered0);
    CHECK(rx->buf_head == head0 && rx->buf_head == rx->compl_head,
          "nothing could be posted: the device ring is empty (%u posted)",
          rx->buf_head - head0);
    CHECK(rx->rx_stats.refil_partial > partial0, "the failed refill is counted");

    /* no interrupt can come: the watchdog tick must queue the service */
    u64 er0 = rx->rx_stats.empty_rx_ring, wd0 = a->dev_stats.wd_expired;
    sched_reset();
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    CHECK(a->dev_stats.wd_expired == wd0, "no reset");
    CHECK(sched_log_has((thunk)&rx->service) && rx->rx_stats.empty_rx_ring == er0 + 1,
          "the watchdog did not queue the service of a queue the failed "
          "refill left empty (count %d)", rx->empty_rx_queue);
    drain_deferred();                         /* allocations work again */
    CHECK(rx->buf_head != head0 && rx->buf_head != rx->compl_head,
          "the buffers were posted once allocation works (%u)",
          rx->buf_head - head0);
    CHECK(rx->empty_rx_queue == 0, "the count is cleared by the posting");

    /* healthy queue: the device consumed 3 buffers, the refill posts 3, a
     * further run finds the ring full; the tick must not kick */
    gve b = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    gve_rx_dqo_queue brx = &b->rx_dqo[0];
    dqo_rx_drain_device(brx);
    for (int i = 0; i < 3; i++)
        dqo_dev_rx_complete(brx, 100, true, false);
    run_rx_service(brx);
    run_rx_service(brx);
    CHECK(brx->empty_rx_queue == 0, "healthy queue does not count (%d)",
          brx->empty_rx_queue);
    u64 ber0 = brx->rx_stats.empty_rx_ring;
    sched_reset();
    g_defer_async = 1;
    b->next_monitored_tx_qid = 0;
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    CHECK(!sched_log_has((thunk)&brx->service) &&
          brx->rx_stats.empty_rx_ring == ber0,
          "the watchdog kicked a healthy queue");
    drain_deferred();
    total_processors = saved_tp;
}

/* The device consumes every posted buffer of a DQO-RDA queue and the
 * service runs, in slices of fewer than GVE_RX_BUDGET completions, with every
 * allocation failing (pbuf_alloc_fail_after stays 0 on return).  Nothing sets
 * the count by hand: it is what the real runs leave.  Returns the number of
 * completions delivered. */
static u32 dqo_rx_drain_alloc_failing(gve_rx_dqo_queue rx)
{
    dqo_rx_drain_device(rx);
    u32 posted = rx->buf_head - rx->compl_head;
    pbuf_alloc_fail_after = 0;
    for (u32 left = posted; left > 0; ) {
        u32 n = left < GVE_RX_BUDGET - 1 ? left : GVE_RX_BUDGET - 1;
        for (u32 i = 0; i < n; i++)
            dqo_dev_rx_complete(rx, 100, true, false);
        left -= n;
        run_rx_service(rx);
    }
    return posted;
}

/* Scenario 110 (N109): the steady state of a queue whose refill keeps
 * failing.  The drain above leaves the count at whatever the service runs
 * counted (2 per run).  The watchdog kick that follows is itself a service
 * run: with allocations still failing it posts nothing and leaves the count at
 * exactly 2.  With the kick at a count above 2 that state is never kicked
 * again and the queue stays empty until a reset. */
static void scenario_dqo_rx_stall_steady(void)
{
    rprintf("scenario_dqo_rx_stall_steady\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    if (!CHECK_RUNNING(a))
        return;
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    u32 posted0 = dqo_rx_drain_alloc_failing(rx);
    CHECK(posted0 > 0 && rx->buf_head == rx->compl_head,
          "the device ring is empty (%u delivered)", posted0);
    CHECK(rx->empty_rx_queue >= 2,
          "the failed runs counted at least 2 (%d)", rx->empty_rx_queue);

    u64 er0 = rx->rx_stats.empty_rx_ring, wd0 = a->dev_stats.wd_expired;
    wd_tick_deferred(a);
    CHECK(sched_log_has((thunk)&rx->service) &&
          rx->rx_stats.empty_rx_ring == er0 + 1,
          "first tick: the service was not queued (count %d)",
          rx->empty_rx_queue);
    drain_deferred();       /* the kicked run: allocations still fail */
    CHECK(rx->empty_rx_queue == 2,
          "the kicked run, with allocations failing, leaves a count of 2 (%d)",
          rx->empty_rx_queue);
    CHECK(rx->buf_head == rx->compl_head, "still nothing posted");

    wd_tick_deferred(a);
    CHECK(sched_log_has((thunk)&rx->service) &&
          rx->rx_stats.empty_rx_ring == er0 + 2,
          "second tick: the service of a queue left at a count of 2 was not "
          "queued (count %d, kicks %d)", rx->empty_rx_queue,
          (int)(rx->rx_stats.empty_rx_ring - er0));
    CHECK(a->dev_stats.wd_expired == wd0, "no reset");
    pbuf_alloc_fail_after = -1;
    drain_deferred();       /* allocations work again */
    CHECK(rx->buf_head != rx->compl_head && rx->empty_rx_queue == 0,
          "the queue is refilled once allocation works (%u posted, count %d)",
          rx->buf_head - rx->compl_head, rx->empty_rx_queue);
    sched_reset();
    total_processors = saved_tp;
}

/* Scenario 111 (N109): allocations keep failing over several watchdog ticks.
 * Each tick must queue exactly one service run per queue (each run makes two
 * allocation attempts), none may reset the adapter, and the first tick after
 * allocation works again must refill the queue and stop the kicks. */
static void scenario_dqo_rx_stall_sustained(void)
{
    rprintf("scenario_dqo_rx_stall_sustained\n");
    int saved_tp = total_processors;
    gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    if (!CHECK_RUNNING(a))
        return;
    gve_rx_dqo_queue rx = &a->rx_dqo[0];
    dqo_rx_drain_alloc_failing(rx);
    u64 er0 = rx->rx_stats.empty_rx_ring, wd0 = a->dev_stats.wd_expired;
    const int ticks = 5;
    for (int t = 0; t < ticks; t++) {
        u64 calls0 = pbuf_alloc_calls;
        wd_tick_deferred(a);
        CHECK(sched_log_has((thunk)&rx->service) &&
              rx->rx_stats.empty_rx_ring == er0 + t + 1,
              "tick %d: no kick (count %d, %d kicks)", t + 1,
              rx->empty_rx_queue, (int)(rx->rx_stats.empty_rx_ring - er0));
        int queued = 0;
        for (int i = 0; i < g_deferred_n; i++)
            if (g_deferred_list[i] == (thunk)&rx->service)
                queued++;
        CHECK(queued == 1, "tick %d: the service was queued %d times, "
              "expected once", t + 1, queued);
        drain_deferred();
        CHECK(pbuf_alloc_calls - calls0 == 2,
              "tick %d: the kicked run made %d allocation attempts, "
              "expected 2", t + 1, (int)(pbuf_alloc_calls - calls0));
        CHECK(rx->empty_rx_queue == 2, "tick %d: count %d, expected 2",
              t + 1, rx->empty_rx_queue);
    }
    CHECK(a->dev_stats.wd_expired == wd0 &&
          !(a->flags & (1ULL << GVE_FLAG_RESETTING)),
          "sustained allocation failure scheduled a reset");
    CHECK(rx->buf_head == rx->compl_head, "nothing posted while failing");

    /* recovery: allocation works, the next kick refills the queue */
    pbuf_alloc_fail_after = -1;
    wd_tick_deferred(a);
    CHECK(sched_log_has((thunk)&rx->service) &&
          rx->rx_stats.empty_rx_ring == er0 + ticks + 1,
          "the tick after recovery did not kick");
    drain_deferred();
    CHECK(rx->buf_head != rx->compl_head && rx->empty_rx_queue == 0,
          "the queue is refilled after recovery (%u posted, count %d)",
          rx->buf_head - rx->compl_head, rx->empty_rx_queue);
    wd_tick_deferred(a);
    CHECK(!sched_log_has((thunk)&rx->service) &&
          rx->rx_stats.empty_rx_ring == er0 + ticks + 1,
          "the watchdog kept kicking a refilled queue");
    drain_deferred();
    total_processors = saved_tp;
}

/* PROBE (not a test, never fails): can a GQI ring stall the way the DQO ring
 * did?  gve_rx_fill counts an empty fill only while head != tail, so a ring
 * that drains completely and cannot be refilled would never be counted and
 * the watchdog would never kick it.  The probe lets the device consume every
 * posted buffer, runs the real service and the real watchdog, and prints what
 * is left.  It asserts nothing: a stall prints PROBE-RESULT STALL. */
static void probe_gqi_full_drain(u16 opt, int fmt)
{
    gve a = bring_up(opt, 1);
    if (!CHECK_RUNNING(a))
        return;
    gve_rx_queue rx = &a->rx[0];
    u32 posted = rx->head - rx->tail;
    gqi_rx_cursor = rx->tail;
    gqi_dev_in_packet = false;
    for (u32 i = 0; i < posted; i++)
        gqi_dev_rx_complete(rx, 100, 0);
    sched_reset();
    g_defer_bh = 1;
    g_defer_async = 1;
    apply((thunk)&rx->service);
    g_defer_bh = 0;
    g_defer_async = 0;
    drain_deferred();
    rprintf("PROBE gqi fmt %d: posted %u, after drain tail %u head-tail %u, "
            "available %u, count %d\n", fmt, posted, rx->tail,
            rx->head - rx->tail, rx->qpl_available, rx->empty_rx_queue);
    boolean ring_empty = rx->head == rx->tail;
    for (int t = 0; t < 4; t++) {
        wd_tick_deferred(a);
        rprintf("PROBE gqi fmt %d: tick %d kick %d bh %d\n", fmt, t + 1,
                (int)sched_log_has((thunk)&rx->service),
                (int)g_deferred_bh_count);
        drain_deferred();
    }
    rprintf("PROBE-RESULT gqi fmt %d: %s\n", fmt,
            ring_empty ? ss("STALL (ring empty after the run)") :
                         ss("no stall (ring refilled by the service itself)"));
}
static void scenario_probe_gqi_full_drain(void)
{
    rprintf("scenario_probe_gqi_full_drain\n");
    int saved_tp = total_processors;
    probe_gqi_full_drain(0, 0);                    /* GQI-QPL */
    probe_gqi_full_drain(GVE_DEV_OPT_ID_GQI_RDA, 1);   /* GQI-RDA */
    total_processors = saved_tp;
}

/* index in the event log of the first free of the block p (-1: none) */
static int ev_first_free(void *p)
{
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_FREE && g_ev[i].val == u64_from_pointer(p))
            return i;
    return -1;
}

/* Scenario 104: the device refuses a command of the reset teardown with a
 * status (FAILED_PRECONDITION on UNREGISTER_PAGE_LIST and on
 * DECONFIGURE_DEVICE_RESOURCES is what real hardware answered for DQO-QPL, and
 * the reset still completed).  A refusal is an answer, not a timeout: the
 * teardown goes on with the next command, the blocks are freed at once (not
 * deferred), the reset completes, nothing leaks, the admin queue works and
 * the rings keep their size.  Two queue pairs, every format. */
static void scenario_reset_refused_teardown(void)
{
    rprintf("scenario_reset_refused_teardown\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_UNREGISTER_PAGE_LIST },
        { 0,                      GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES },
        { GVE_DEV_OPT_ID_GQI_RDA, GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES },
        { GVE_DEV_OPT_ID_DQO_RDA, GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_UNREGISTER_PAGE_LIST },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES },
    };
    int saved_tp = total_processors;
    for (unsigned si = 0; si < N_REFUSALS; si++) {
        for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
            unsigned c = si * 100 + k;
            /* outcome */
            qpl_model_reset();
            gve a = bring_up(cases[k].opt, 2);
            u32 nq = a->num_queues;
            CHECK(nq == 2, "case %u: two queue pairs (%u)", c, nq);
            u16 tx_cnt = a->tx_desc_cnt, rx_cnt = a->rx_desc_cnt;
            u64 live = g_contig_live, regs = g_reg_pages;
            zero(g_op_count, sizeof(g_op_count));
            g_status_op = cases[k].op;
            g_status_val = g_refusals[si];
            g_status_hits = 0;
            gve_trigger_reset(a);
            g_status_op = 0;
            CHECK(g_status_hits >= 1, "case %u: the refused command was sent",
                  c);
            CHECK((a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)) &&
                  !(a->flags & ((1ULL << GVE_FLAG_RESETTING) |
                                (1ULL << GVE_FLAG_ONGOING_RESET))),
                  "case %u: the reset completed (flags 0x%x)", c,
                  (u32)a->flags);
            CHECK(a->adminq_running && a->adminq != NULL,
                  "case %u: the admin queue is usable", c);
            CHECK(a->tx_desc_cnt == tx_cnt && a->rx_desc_cnt == rx_cnt,
                  "case %u: the rings kept their size (TX %u RX %u, before "
                  "%u %u)", c, (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt,
                  (u32)tx_cnt, (u32)rx_cnt);
            CHECK(g_op_count[GVE_ADMINQ_CREATE_TX_QUEUE] == nq &&
                  g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE] == nq,
                  "case %u: one attempt per queue (CREATE_TX %u, CREATE_RX "
                  "%u)", c, g_op_count[GVE_ADMINQ_CREATE_TX_QUEUE],
                  g_op_count[GVE_ADMINQ_CREATE_RX_QUEUE]);
            CHECK(g_op_count[GVE_ADMINQ_DESTROY_TX_QUEUE] == nq &&
                  g_op_count[GVE_ADMINQ_DESTROY_RX_QUEUE] == nq &&
                  g_op_count[GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES] == 1,
                  "case %u: the teardown went on after the refusal (DESTROY_TX "
                  "%u, DESTROY_RX %u, DECONFIGURE %u)", c,
                  g_op_count[GVE_ADMINQ_DESTROY_TX_QUEUE],
                  g_op_count[GVE_ADMINQ_DESTROY_RX_QUEUE],
                  g_op_count[GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES]);
            /* a refused UNREGISTER_PAGE_LIST leaves the page list registered:
             * its pages are leaked on purpose, never given back */
            if (cases[k].op == GVE_ADMINQ_UNREGISTER_PAGE_LIST)
                CHECK(g_contig_live > live, "case %u: the pages of a page "
                      "list the device refused to unregister were freed", c);
            else
                CHECK(g_contig_live == live, "case %u: %d blocks of the "
                      "contiguous heap left behind", c,
                      (int)(g_contig_live - live));
            CHECK(g_reg_pages == regs, "case %u: %d pages registered after the "
                  "reset, %d before", c, (int)g_reg_pages, (int)regs);
            CHECK(!a->dma_defer && !a->dma_deferred,
                  "case %u: deferral state left behind", c);

            /* order: the blocks the teardown freed were freed at once, before
             * the release of the admin queue, not kept for it */
            gve b = bring_up_rec(cases[k].opt, 1);
            void *ec = b->event_counters, *irq = b->irq_db_indices;
            void *desc = b->dqo ? (void *)b->tx_dqo[0].desc :
                                  (void *)b->tx[0].desc;
            g_status_op = cases[k].op;
            g_status_val = g_refusals[si];
            reset_logged(b);
            g_status_op = 0;
            int iz = ev_first(EV_PFN_W, false, 0);
            reset_knobs_clear();
            CHECK(iz >= 0, "case %u: the reset released the admin queue", c);
            int fe = ev_first_free(ec), fi = ev_first_free(irq),
                fd = ev_first_free(desc);
            CHECK(fe >= 0 && fe < iz && fi >= 0 && fi < iz && fd >= 0 &&
                  fd < iz, "case %u: the device resources and the TX ring were "
                  "freed at index %d %d %d, the release is at %d: a refusal "
                  "was treated as a dead admin queue", c, fe, fi, fd, iz);
            CHECK(b->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                  "case %u: the reset with the record heap completed", c);
        }
    }
    total_processors = saved_tp;
}

/* Probe up to a refusal of the command op with the given status and a
 * PFN read-back that holds the old value for `hold` reads.  Returns whether
 * the probe succeeded; *leak is the number of contiguous blocks it left. */
static boolean probe_refused(u32 op, s32 status, int hold, u64 *leak)
{
    g_desc_nopts = 1; g_desc_opts[0] = GVE_DEV_OPT_ID_DQO_RDA;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_dead_bar = NULL; g_dead_bar_access = 0;
    u64 live0 = g_contig_live;
    g_status_op = op;
    g_status_val = status;
    g_status_hits = 0;
    g_pfn_hold = hold;
    g_delays = 0;
    g_delay_units = 0;
    init_gve((kernel_heaps)0);
    boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    reset_knobs_clear();
    *leak = g_contig_live - live0;
    return pr;
}

/* Scenario 105: refusals before the queues exist.  DESCRIBE_DEVICE refused:
 * the probe fails cleanly (admin queue released, nothing left).
 * VERIFY_DRIVER_COMPATIBILITY refused: best effort, the probe and a reset go
 * on.  CONFIGURE_DEVICE_RESOURCES refused: the setup and the reset each fail
 * cleanly, once (no retry), and give the admin queue back. */
static void scenario_refused_probe_configure(void)
{
    rprintf("scenario_refused_probe_configure\n");
    int saved_tp = total_processors;
    for (unsigned si = 0; si < N_REFUSALS; si++) {
        u64 leak;
        boolean pr = probe_refused(GVE_ADMINQ_DESCRIBE_DEVICE, g_refusals[si],
                                   0, &leak);
        CHECK(!pr, "status %d: the probe fails when DESCRIBE_DEVICE is "
              "refused", (int)g_refusals[si]);
        CHECK(g_status_hits == 1, "status %d: DESCRIBE_DEVICE sent %u times",
              (int)g_refusals[si], g_status_hits);
        CHECK(g_life_netif == 0, "status %d: no netif was added",
              (int)g_refusals[si]);
        CHECK(g_adminq_pfn_last == 0, "status %d: the admin queue was released",
              (int)g_refusals[si]);
        CHECK(leak == 0, "status %d: %d blocks of the contiguous heap left "
              "behind", (int)g_refusals[si], (int)leak);
        CHECK(g_dead_bar != NULL && g_dead_bar_access == 0,
              "status %d: the register BAR was unmapped and not used after",
              (int)g_refusals[si]);

        pr = probe_refused(GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY,
                           g_refusals[si], 0, &leak);
        CHECK(pr && g_status_hits == 1, "status %d: the probe goes on when "
              "VERIFY_DRIVER_COMPATIBILITY is refused (hits %u)",
              (int)g_refusals[si], g_status_hits);

        for (unsigned f = 0; f < N_FORMATS; f++) {
            /* setup */
            u64 live0 = g_contig_live;
            gve a = bring_up_probe_only(g_reset_formats[f], 1);
            g_status_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
            g_status_val = g_refusals[si];
            g_status_hits = 0;
            boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
            reset_knobs_clear();
            CHECK(!ok && g_status_hits == 1, "fmt %u status %d: the setup "
                  "fails once when CONFIGURE_DEVICE_RESOURCES is refused "
                  "(ok %d, hits %u)", f, (int)g_refusals[si], (int)ok,
                  g_status_hits);
            CHECK(!(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
                  "fmt %u: the failed setup is not running", f);
            CHECK(a->adminq == NULL && g_adminq_pfn_last == 0,
                  "fmt %u status %d: the failed setup released the admin "
                  "queue", f, (int)g_refusals[si]);
            CHECK(!g_msix_enabled, "fmt %u: MSI-X left enabled", f);
            CHECK(g_contig_live == live0, "fmt %u status %d: %d blocks of the "
                  "contiguous heap left behind by the setup", f,
                  (int)g_refusals[si], (int)(g_contig_live - live0));

            /* reset */
            live0 = g_contig_live;
            gve b = bring_up(g_reset_formats[f], 1);
            g_status_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
            g_status_val = g_refusals[si];
            g_status_hits = 0;
            gve_trigger_reset(b);
            reset_knobs_clear();
            CHECK(gve_dead(b) && g_status_hits == 1, "fmt %u status %d: the "
                  "reset fails once when CONFIGURE_DEVICE_RESOURCES is "
                  "refused (hits %u)", f, (int)g_refusals[si], g_status_hits);
            CHECK(b->adminq == NULL && g_adminq_pfn_last == 0,
                  "fmt %u: the failed reset released the new admin queue", f);
            CHECK(!b->dma_defer && !b->dma_deferred,
                  "fmt %u: deferral state left behind", f);
            CHECK(g_contig_live == live0, "fmt %u status %d: %d blocks of the "
                  "contiguous heap left behind by the reset", f,
                  (int)g_refusals[si], (int)(g_contig_live - live0));

            /* a refused VERIFY_DRIVER_COMPATIBILITY does not fail the reset */
            gve c = bring_up(g_reset_formats[f], 1);
            g_status_op = GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY;
            g_status_val = g_refusals[si];
            g_status_hits = 0;
            gve_trigger_reset(c);
            reset_knobs_clear();
            CHECK(g_status_hits == 1 &&
                  (c->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
                  "fmt %u status %d: the reset goes on when "
                  "VERIFY_DRIVER_COMPATIBILITY is refused", f,
                  (int)g_refusals[si]);
        }
    }
    total_processors = saved_tp;
}

/* Scenario 106: a refusal after a page list was registered: the list is
 * unregistered again (the device keeps no page of a queue that does not
 * exist), one attempt, the rings keep their size, nothing leaks. */
static void scenario_setup_refused_after_register(void)
{
    rprintf("scenario_setup_refused_after_register\n");
    static const struct { u16 opt; u32 op; u32 skip; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_CREATE_TX_QUEUE,     0 },
        { 0,                      GVE_ADMINQ_REGISTER_PAGE_LIST,  1 },
        { 0,                      GVE_ADMINQ_CREATE_RX_QUEUE,     0 },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_CREATE_TX_QUEUE,     0 },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_REGISTER_PAGE_LIST,  1 },
        { GVE_DEV_OPT_ID_DQO_QPL, GVE_ADMINQ_CREATE_RX_QUEUE,     0 },
    };
    int saved_tp = total_processors;
    for (unsigned si = 0; si < N_REFUSALS; si++) {
        for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
            unsigned c = si * 100 + k;
            qpl_model_reset();
            gve a = bring_up_to_cfg(cases[k].opt, 1);
            u16 tx_dev = a->tx_desc_cnt_dev, rx_dev = a->rx_desc_cnt_dev;
            u64 live = g_contig_live;
            zero(g_op_count, sizeof(g_op_count));
            g_status_op = cases[k].op;
            g_status_skip = cases[k].skip;
            g_status_val = g_refusals[si];
            g_status_hits = 0;
            boolean ok = gve_setup_queues(a);
            g_status_op = 0;
            g_status_skip = 0;
            CHECK(!ok && g_status_hits == 1, "case %u: setup fails after one "
                  "refusal (ok %d, hits %u)", c, (int)ok, g_status_hits);
            CHECK(g_reg_pages == 0, "case %u: %d pages are still registered "
                  "with the device", c, (int)g_reg_pages);
            u32 refused_reg = cases[k].op == GVE_ADMINQ_REGISTER_PAGE_LIST;
            CHECK(g_op_count[GVE_ADMINQ_UNREGISTER_PAGE_LIST] ==
                  g_op_count[GVE_ADMINQ_REGISTER_PAGE_LIST] - refused_reg,
                  "case %u: %u lists registered, %u unregistered", c,
                  g_op_count[GVE_ADMINQ_REGISTER_PAGE_LIST] - refused_reg,
                  g_op_count[GVE_ADMINQ_UNREGISTER_PAGE_LIST]);
            CHECK(a->tx_desc_cnt == tx_dev && a->rx_desc_cnt == rx_dev,
                  "case %u: ring sizes untouched (TX %u RX %u)", c,
                  (u32)a->tx_desc_cnt, (u32)a->rx_desc_cnt);
            CHECK(g_contig_live == live, "case %u: %d blocks of the "
                  "contiguous heap left behind", c, (int)(g_contig_live - live));
            CHECK(a->adminq_running, "case %u: the admin queue is usable", c);
        }
    }
    reset_knobs_clear();
    total_processors = saved_tp;
}

/* Scenario 107: the admin queue release is not instant on real hardware: the
 * PFN register kept its value for 7 polls (about 120 ms) before it read 0.
 * The wait of 500 polls of 20 ms must cover it everywhere the driver releases:
 * a reset (every format), the failed probe (gve_init), the failed setup
 * (gve_setup).  A device that never lets go gets the whole wait (10 s). */
static void scenario_adminq_release_slow(void)
{
    rprintf("scenario_adminq_release_slow\n");
    int saved_tp = total_processors;
    for (unsigned f = 0; f < N_FORMATS; f++) {
        gve a = bring_up(g_reset_formats[f], 1);
        g_pfn_hold = 7;
        g_delays = 0;
        g_delay_units = 0;
        gve_trigger_reset(a);
        reset_knobs_clear();
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
              "fmt %u: the reset completed when the PFN read back the old "
              "value 7 times", f);
        CHECK(g_delays == 7, "fmt %u: the reset waited %d polls, want 7", f,
              g_delays);
        CHECK(g_delay_units >= milliseconds(120),
              "fmt %u: the wait covers 120 ms (%d ms)", f,
              (int)(g_delay_units / milliseconds(1)));
    }

    /* the device never lets go: the whole wait, then a dead adapter */
    gve s = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
    g_pfn_hold = -1;
    g_delays = 0;
    g_delay_units = 0;
    gve_trigger_reset(s);
    reset_knobs_clear();
    CHECK(gve_dead(s), "a release the device never acknowledges leaves the "
          "adapter dead");
    CHECK(g_delays == 500, "the stuck release waited %d polls, want 500",
          g_delays);
    CHECK(g_delay_units >= milliseconds(10000), "the stuck release waited "
          "%d ms, want at least 10000", (int)(g_delay_units / milliseconds(1)));

    /* the failed probe */
    u64 leak;
    boolean pr = probe_refused(GVE_ADMINQ_DESCRIBE_DEVICE,
                               GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT, 7,
                               &leak);
    CHECK(!pr && g_adminq_pfn_last == 0 && leak == 0,
          "the failed probe released the admin queue after 7 held reads "
          "(probe %d, pfn 0x%x, %d blocks left)", (int)pr, g_adminq_pfn_last,
          (int)leak);
    CHECK(g_delays == 7 && g_delay_units >= milliseconds(120),
          "the failed probe waited %d polls, %d ms", g_delays,
          (int)(g_delay_units / milliseconds(1)));

    /* the failed setup */
    gve b = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    u64 live0 = g_contig_live - 1;      /* the admin queue page */
    g_status_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
    g_pfn_hold = 7;
    g_delays = 0;
    g_delay_units = 0;
    boolean ok = apply((netif_dev_setup)&b->ndev.setup, (tuple)0);
    reset_knobs_clear();
    CHECK(!ok && b->adminq == NULL && g_adminq_pfn_last == 0 &&
          g_contig_live == live0, "the failed setup released the admin queue "
          "after 7 held reads (ok %d, pfn 0x%x)", (int)ok, g_adminq_pfn_last);
    CHECK(g_delays == 7 && g_delay_units >= milliseconds(120),
          "the failed setup waited %d polls, %d ms", g_delays,
          (int)(g_delay_units / milliseconds(1)));
    total_processors = saved_tp;
}

/* ---- format x queue-count matrix ---- */

/* bring_up with a chosen number of MSI-X vectors */
static gve bring_up_msix(u16 opt, int ncpu, int msix)
{
    g_desc_nopts = opt ? 1 : 0;
    g_desc_opts[0] = opt;
    g_max_tx = g_max_rx = 8;
    g_msix = msix; g_msix_avail = msix; g_msix_setup_fail_after = -1;
    msix_state_reset();
    total_processors = ncpu;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    g_cfg_count = 0; g_cfg_irq_dbs = 0;
    init_gve((kernel_heaps)0);
    apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    gve adapter = g_life_netif->state;
    apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    return adapter;
}

/* One packet each way through every queue pair of a freshly built adapter
 * (the rings start at 0, so the device-side cursors do too). */
static void matrix_traffic(gve a, sstring what, int round)
{
    for (u32 q = 0; q < a->num_queues; q++) {
        /* TX: the CPU number picks the queue */
        u64 cnt0 = a->dqo ? a->tx_dqo[q].tx_stats.cnt : a->tx[q].tx_stats.cnt;
        struct pbuf *p = make_pkt(100);
        set_cpu(q);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        set_cpu(0);
        u64 cnt1 = a->dqo ? a->tx_dqo[q].tx_stats.cnt : a->tx[q].tx_stats.cnt;
        CHECK(cnt1 == cnt0 + 1, "%s round %d queue %u: the TX packet was "
              "accepted (count %d -> %d)", what, round, q, (int)cnt0,
              (int)cnt1);
        if (a->dqo) {
            gve_tx_dqo_queue tx = &a->tx_dqo[q];
            u16 tag = tx->desc[(tx->head - 1) & tx->mask].compl_tag;
            the_dev.tx_compl = tx->compl;
            the_dev.tx_compl_mask = tx->mask;
            the_dev.tx_compl_tail = tx->compl_head;
            the_dev.tx_compl_gen = tx->expected_gen;
            dqo_dev_complete_pkt(&the_dev, tag, GVE_DQO_COMPL_TYPE_PKT);
            run_cleanup(tx);
        } else {
            gqi_dev_tx_complete_all(a, &a->tx[q]);
            run_tx_gqi_cleanup(&a->tx[q]);
        }
        CHECK(p->ref == 1, "%s round %d queue %u: the driver gave its "
              "reference back after the completion (%d)", what, round, q,
              p->ref);
        pbuf_free(p);

        /* RX */
        int d0 = rx_delivered;
        if (a->dqo) {
            gve_rx_dqo_queue rx = &a->rx_dqo[q];
            rx_buf_cursor[q] = rx_compl_cursor[q] = 0;
            rx_compl_gen[q] = 1;
            dqo_dev_rx_complete(rx, 100, true, false);
            run_rx_service(rx);
        } else {
            gve_rx_queue rx = &a->rx[q];
            gqi_rx_cursor = 0;
            gqi_dev_in_packet = false;
            gqi_dev_rx_complete(rx, 100, 0);
            apply((thunk)&rx->service);
        }
        CHECK(rx_delivered == d0 + 1, "%s round %d queue %u: the RX packet "
              "was delivered", what, round, q);
    }
}

/* Scenario 108: every queue format with 1, 2 and 4 queue pairs, with the
 * MSI-X vectors of a GCP VM (2*nq + 1: 3, 5, 9): setup, traffic in both
 * directions on every pair, a forced reset, traffic again, then the whole
 * teardown with nothing left behind (contiguous blocks, pbufs).  The device
 * is asked for exactly 2*nq interrupt doorbells, at setup and after the
 * reset.  Last, DQO-QPL with 2048-entry rings: its page lists are single
 * blocks, so on the 2 MiB contiguous heap the rings are halved to 1024. */
static void scenario_format_queue_matrix(void)
{
    rprintf("scenario_format_queue_matrix\n");
    static const int nqs[] = { 1, 2, 4 };
    int saved_tp = total_processors;
    for (unsigned f = 0; f < N_FORMATS; f++) {
        sstring fmt = f == 0 ? ss("GQI-QPL") : f == 1 ? ss("GQI-RDA") :
                      f == 2 ? ss("DQO-RDA") : ss("DQO-QPL");
        for (unsigned i = 0; i < 2 * sizeof(nqs) / sizeof(nqs[0]); i++) {
            int nq = nqs[i % 3];
            /* the vectors of a VM with exactly 2*nq + 1, and of a larger one
             * (9) that offers more than the queues use */
            int msix = i < 3 ? 2 * nq + 1 : 9;
            if (i >= 3 && msix == 2 * nq + 1)
                continue;
            u64 live0 = g_contig_live;
            int pbufs0 = pbufs_live;
            gve a = bring_up_msix(g_reset_formats[f], nq, msix);
            if (!CHECK_RUNNING(a))
                continue;
            CHECK((int)a->num_queues == nq, "%s: %d queue pairs, got %d", fmt,
                  nq, (int)a->num_queues);
            CHECK(g_cfg_count >= 1 && g_cfg_irq_dbs == (u32)(2 * nq),
                  "%s nq %d: setup sent %d interrupt doorbells, want %d", fmt,
                  nq, (int)g_cfg_irq_dbs, 2 * nq);
            matrix_traffic(a, fmt, 0);

            g_cfg_irq_dbs = 0;
            gve_trigger_reset(a);
            CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                  "%s nq %d: the reset completed", fmt, nq);
            CHECK((int)a->num_queues == nq, "%s nq %d: %d queue pairs after "
                  "the reset", fmt, nq, (int)a->num_queues);
            CHECK(g_cfg_irq_dbs == (u32)(2 * nq), "%s nq %d: the reset sent %d "
                  "interrupt doorbells, want %d", fmt, nq, (int)g_cfg_irq_dbs,
                  2 * nq);
            matrix_traffic(a, fmt, 1);

            /* everything back: queues, device resources, admin queue */
            gve_teardown_queues(a);
            gve_free_device_resources(a);
            boolean rel = gve_adminq_release(a);
            CHECK(rel, "%s nq %d: the admin queue was released", fmt, nq);
            CHECK(g_contig_live == live0, "%s nq %d: %d blocks of the "
                  "contiguous heap left behind", fmt, nq,
                  (int)(g_contig_live - live0));
            CHECK(pbufs_live == pbufs0, "%s nq %d: %d pbufs left behind", fmt,
                  nq, pbufs_live - pbufs0);
        }
    }

    /* DQO-QPL, 2048 entries: one 4 MiB block per page list does not exist on
     * a contiguous heap that serves 2 MiB at most, so the setup halves the
     * rings (the GQI RX list is chunked, the DQO lists are not). */
    g_desc_tx_entries = g_desc_rx_entries = 2048;
    g_contig_rejects = 0;
    gve big = bring_up_msix(GVE_DEV_OPT_ID_DQO_QPL, 1, 3);
    desc_model_reset();
    if (CHECK_RUNNING(big)) {
        CHECK(g_contig_rejects >= 1, "DQO-QPL 2048: the driver asked for a "
              "block above 2 MiB and was refused (%d)", (int)g_contig_rejects);
        CHECK(big->tx_desc_cnt == 1024 && big->rx_desc_cnt == 1024,
              "DQO-QPL 2048: the rings were halved once, to the 2 MiB block "
              "(TX %u RX %u)", (u32)big->tx_desc_cnt, (u32)big->rx_desc_cnt);
        gve_teardown_queues(big);
    }
    total_processors = saved_tp;
}

/* Scenario 109: a timed-out destroy with packets outstanding, two queue pairs,
 * every format.  Packets in flight on both TX queues and (DQO-RDA) the posted
 * RX buffers belong to the device until the admin queue is released: not
 * freed when the device never lets go, freed exactly once after the
 * acknowledgement, freed before the release by a healthy reset.  The GQI RX
 * queue has no pbuf to defer (its pbufs are pool entries over the page list,
 * whose chunks go through the same deferral list: see
 * scenario_reset_destroy_timeout).  Every deferred block of every ring is
 * checked as in that scenario. */
static void scenario_reset_pbufs_formats(void)
{
    rprintf("scenario_reset_pbufs_formats\n");
    int saved_tp = total_processors;
    for (unsigned f = 0; f < N_FORMATS; f++) {
        for (int mode = 0; mode < 3; mode++) {   /* healthy, stuck, acked */
            gve a = bring_up_rec(g_reset_formats[f], 2);
            u32 nq = a->num_queues;
            CHECK(nq == 2, "fmt %u: two queue pairs (%u)", f, nq);
            struct pbuf *p[2] = { NULL, NULL };
            int rb[2] = { 0, 0 };
            for (u32 q = 0; q < nq && q < 2; q++) {
                p[q] = make_pkt(100);
                set_cpu(q);
                a->ndev.n.linkoutput(&a->ndev.n, p[q]);
                set_cpu(0);
                rb[q] = p[q]->ref;
            }
            static struct pbuf *posted[1024];
            int nposted = 0;
            if (a->dqo)
                for (u32 q = 0; q < nq; q++)
                    for (u32 i = 0; i < a->rx_dqo[q].num_bufs && nposted < 1024;
                         i++)
                        if (a->rx_dqo[q].pbufs[i])
                            posted[nposted++] = a->rx_dqo[q].pbufs[i];
            int live = pbufs_live;
            if (mode) {
                g_adminq_noanswer_op = GVE_ADMINQ_DESTROY_RX_QUEUE;
                g_pfn_hold = mode == 1 ? -1 : 1;
                g_pfn0_stomp = true;
            }
            reset_logged(a);
            g_pfn0_stomp = false;
            int ack = ev_first(EV_PFN_ACK, false, 0);
            int iz = ev_first(EV_PFN_W, false, 0);
            CHECK(g_nev < EV_MAX, "the event log did not overflow (%d)", g_nev);
            reset_knobs_clear();
            g_adminq_noanswer_op = 0;
            for (u32 q = 0; q < nq; q++) {
                int first;
                int nfree = ev_pbuf_frees(p[q], &first);
                if (mode == 1)
                    CHECK(p[q]->ref == rb[q] && nfree == 0, "fmt %u queue %u: "
                          "a packet the device may still read was freed (ref "
                          "%d, was %d)", f, q, p[q]->ref, rb[q]);
                else if (mode == 2)
                    CHECK(p[q]->ref == 1 && nfree == rb[q] - 1 &&
                          (rb[q] == 1 || (ack >= 0 && first > ack)),
                          "fmt %u queue %u: the packet was not freed exactly "
                          "once after the acknowledgement (ref %d, was %d, "
                          "frees %d, first %d, ack %d)", f, q, p[q]->ref,
                          rb[q], nfree, first, ack);
                else
                    CHECK(p[q]->ref == 1 && nfree == rb[q] - 1 &&
                          (rb[q] == 1 || (first >= 0 && first < iz)),
                          "fmt %u queue %u: a healthy reset gives the "
                          "driver's reference back before the PFN-0 write "
                          "(ref %d, was %d, frees %d, first %d)", f, q,
                          p[q]->ref, rb[q], nfree, first);
            }
            if (a->dqo && f == 2) {
                CHECK(nposted > 0, "fmt %u: RX buffers were posted (%d)", f,
                      nposted);
                int bad = 0, fr;
                for (int i = 0; i < nposted; i++) {
                    int n = ev_pbuf_frees(posted[i], &fr);
                    if (mode == 1 ? n != 0 :
                        mode == 2 ? (n != 1 || fr < ack) :
                                    (n != 1 || fr < 0 || fr > iz))
                        bad++;
                }
                CHECK(bad == 0, "fmt %u mode %d: %d of %d posted RX buffers "
                      "were not handled as the release requires", f, mode,
                      bad, nposted);
            }
            if (mode == 1)
                CHECK(gve_dead(a) && pbufs_live >= live, "fmt %u: dead adapter, "
                      "no packet freed (live %d, before %d)", f, pbufs_live,
                      live);
            else
                CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                      "fmt %u mode %d: the reset completed", f, mode);
            if (mode)
                check_deferred_blocks(a, (int)f, GVE_ADMINQ_DESTROY_RX_QUEUE,
                                      mode == 1);
            CHECK(!a->dma_defer && !a->dma_deferred, "deferral state clean");
            if (mode != 1)
                for (u32 q = 0; q < nq; q++)
                    pbuf_free(p[q]);
        }
    }
    total_processors = saved_tp;
}

/* Scenario 110: DEVICE_STATUS carries bits the driver does not know (0x4 was
 * read on real hardware at runtime).  They are ignored everywhere the status
 * is read: the management interrupt (no reset, no link change), the link
 * task, the status read at the end of a reset (no chained reset), setup (no
 * reset).  The known bits keep working next to them. */
static int pfn_zero_writes(void)
{
    int n = 0;
    for (int i = 0; i < g_nev; i++)
        if (g_ev[i].type == EV_PFN_W && g_ev[i].val == 0)
            n++;
    return n;
}

static void scenario_status_unknown_bits(void)
{
    rprintf("scenario_status_unknown_bits\n");
    int saved_tp = total_processors;
    const u32 known = GVE_DEVICE_STATUS_RESET | GVE_DEVICE_STATUS_LINK_STATUS;
    const u32 vals[] = {
        0x4, 0x1, 0x8, 0x80000000u, htobe32(1u << 0), htobe32(1u << 3),
        htobe32(1u << 31), ~known,
    };
    for (unsigned i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        u32 v = vals[i];
        if (v & known)
            continue;
        /* setup with the bits in the register */
        g_dev_status = v;
        g_nev = 0;
        g_ev_on = true;
        gve a = bring_up(GVE_DEV_OPT_ID_DQO_RDA, 1);
        g_ev_on = false;
        struct netif *nif = &a->ndev.n;
        CHECK(pfn_zero_writes() == 0, "value 0x%x: setup reset the device "
              "for a bit it does not know", v);
        CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "value 0x%x: setup took the "
              "link up for a bit it does not know", v);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING), "value 0x%x: "
              "running", v);

        /* management interrupt */
        g_nev = 0;
        g_ev_on = true;
        apply((thunk)&a->mgmt_irq_handler);
        g_ev_on = false;
        CHECK(pfn_zero_writes() == 0, "value 0x%x: the management interrupt "
              "reset the device", v);
        CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "value 0x%x: link up from "
              "an unknown bit", v);
        g_dev_status = v | GVE_DEVICE_STATUS_LINK_STATUS;
        apply((thunk)&a->mgmt_irq_handler);
        CHECK(nif->flags & NETIF_FLAG_LINK_UP, "value 0x%x: the link bit "
              "next to unknown bits brings the link up", v);
        g_dev_status = v;
        apply((thunk)&a->mgmt_irq_handler);
        CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "value 0x%x: the link goes "
              "down with the link bit clear", v);

        /* the status read of a reset */
        g_dev_status = v;
        g_nev = 0;
        g_ev_on = true;
        gve_trigger_reset(a);
        g_ev_on = false;
        CHECK(pfn_zero_writes() == 1, "value 0x%x: %d resets, want 1 (an "
              "unknown bit asked for another)", v, pfn_zero_writes());
        CHECK(a->reset_recheck == 0, "value 0x%x: recheck count %d", v,
              (int)a->reset_recheck);
        CHECK(!(nif->flags & NETIF_FLAG_LINK_UP), "value 0x%x: the reset "
              "took the link up for a bit it does not know", v);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING), "value 0x%x: "
              "running after the reset", v);
    }
    g_dev_status = 0;
    total_processors = saved_tp;
}

static boolean same_scenario(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

int main(int argc, char **argv)
{
    /* The one list of scenarios: a full run executes all of them in order,
     * and "gve_harness <name>" runs exactly one (the mutation check relies on
     * that to ask whether a named scenario catches a given bug). */
#define S(f) { #f, f }
    static const struct {
        const char *name;
        void (*run)(void);
    } scenarios[] = {
        S(scenario_tx_inorder),
        S(scenario_tx_miss_reinject),
        S(scenario_rx_inorder),
        S(scenario_rx_chain),
        S(scenario_rx_drop_eop),
        S(scenario_tx_wrap),
        S(scenario_tx_drop_oversize),
        S(scenario_rx_alloc_fail),
        S(scenario_tx_qpl),
        S(scenario_tx_alt_miss),
        S(scenario_tx_stale_tag),
        S(scenario_tx_fuzz),
        S(scenario_gqi_tx_rda),
        S(scenario_gqi_tx_qpl),
        S(scenario_gqi_rx),
        S(scenario_gqi_rx_chain),
        S(scenario_gqi_rx_qpl),
        S(scenario_dqo_rx_qpl),
        S(scenario_negotiate_formats),
        S(scenario_negotiate_queue_count),
        S(scenario_dqo_tx_multiseg),
        S(scenario_gqi_tx_multiseg),
        S(scenario_dqo_tx_backpressure),
        S(scenario_lifecycle),
        S(scenario_lifecycle_gqi_qpl),
        S(scenario_multiqueue_dispatch),
        S(scenario_multiqueue_rss),
        S(scenario_gqi_rx_errors),
        S(scenario_gqi_qpl_wrap),
        S(scenario_gqi_tx_backpressure),
        S(scenario_main_irqs),
        S(scenario_gqi_watchdog),
        S(scenario_watchdog_detect),
        S(scenario_setup_alloc_fail),
        S(scenario_setup_failpaths),
        S(scenario_watchdog_branches),
        S(scenario_tx_stale_types),
        S(scenario_tx_doorbell_batch),
        S(scenario_tx_enqueue_full),
        S(scenario_rx_dqo_edge),
        S(scenario_rx_gqi_edge),
        S(scenario_rx_dqo_qpl_edge),
        S(scenario_setup_fail_sweep),
        S(scenario_cmd_failures),
        S(scenario_adminq_timeout),
        S(scenario_watchdog_deadline_edges),
        S(scenario_gqi_qpl_multiseg),
        S(scenario_gqi_rx_copy_fallback),
        S(scenario_gqi_rx_midchain),
        S(scenario_dqo_rx_more),
        S(scenario_teardown_held),
        S(scenario_rx_fixed_buffer_split),
        S(scenario_tx_qpl_oversize),
        S(scenario_ring_size_restore),
        S(scenario_gqi_qpl_big_rings),
        S(scenario_setup_dev_status_error),
        S(scenario_rss_key_fresh),
        S(scenario_no_csum_offload),
        S(scenario_dqo_desc_completion),
        S(scenario_dqo_report_event),
        S(scenario_dqo_desc_layout),
        S(scenario_doorbell_format),
        S(scenario_rx_fill_wrap),
        S(scenario_ring_sizes),
        S(scenario_alloc_accounting),
        S(scenario_rx_multiqueue),
        S(scenario_rx_budget),
        S(scenario_tx_cleanup_budget),
        S(scenario_watchdog_rotation),
        S(scenario_msix_layout),
        S(scenario_rx_teardown_stack_ref),
        S(scenario_watchdog_no_free),
        S(scenario_gqi_slot_clamp),
        S(scenario_dqo_qpl_sizing),
        S(scenario_dqo_pending_cap),
        S(scenario_tx_idle_no_false_reset_gqi),
        S(scenario_tx_idle_miss_reinject_dqo),
        S(scenario_watchdog_gqi_trigger_then_wakeup),
        S(scenario_tx_requeue_full),
        S(scenario_dqo_miss_under_traffic),
        S(scenario_dqo_lost_completion_under_traffic),
        S(scenario_dqo_wd_wrap_tx),
        S(scenario_dqo_wd_duplicate_completions),
        S(scenario_dqo_wd_wrap_rx),
#ifndef GVE_HARNESS_SMP
        S(scenario_linkoutput_vs_teardown),
        S(scenario_linkoutput_vs_teardown_gqi),
        S(scenario_r7_send_in_reset_window),
#endif
        S(scenario_gqi_stopped_partial),
        S(scenario_watchdog_dqo_trigger_then_passes),
        S(scenario_rx_budget_gqi),
        S(scenario_describe_zeroed),
        S(scenario_adminq_release_stuck),
        S(scenario_adminq_release_delayed),
        S(scenario_reset_adminq_fresh),
        S(scenario_reset_adminq_release_stuck),
        S(scenario_reset_adminq_failures),
        S(scenario_reset_on_dead_adapter),
        S(scenario_reset_destroy_timeout),
        S(scenario_cfg_irq_db_count),
        S(scenario_reset_rebuild_timeout),
        S(scenario_reset_rss_timeout),
        S(scenario_reset_rx_pbufs_leak),
        S(scenario_reset_tx_pbufs_leak),
        S(scenario_setup_timeout),
        S(scenario_probe_timeout),
        S(scenario_adminq_wait_budget),
        S(scenario_defer_pbufs_alloc_fail),
        S(scenario_reset_status_recheck),
        S(scenario_probe_adminq_alloc_fail),
        S(scenario_watchdog_stopped_dqo),
        S(scenario_contig_heap_limit),
        S(scenario_setup_cmd_timeout),
        S(scenario_reset_refused_teardown),
        S(scenario_refused_probe_configure),
        S(scenario_setup_refused_after_register),
        S(scenario_adminq_release_slow),
        S(scenario_format_queue_matrix),
        S(scenario_reset_pbufs_formats),
        S(scenario_status_unknown_bits),
        S(scenario_teardown_order),
        S(scenario_rss_c4_fallback),
        S(scenario_failed_setup_link_task),
        S(scenario_unregister_refused_leak),
        S(scenario_gqi_qpl_budget),
        S(scenario_gqi_irq_before_netif_up),
        S(scenario_dqo_rx_alloc_fail_stall),
        S(scenario_dqo_rx_stall_steady),
        S(scenario_dqo_rx_stall_sustained),
        S(scenario_probe_gqi_full_drain),
#ifdef GVE_HARNESS_SMP
        S(scenario_conc_tx),
        S(scenario_conc_rx),
        S(scenario_conc_multiqueue),
        S(scenario_conc_reset),
        S(scenario_conc_reset_rx),
        S(scenario_conc_reset_rx_gqi),
        S(scenario_link_task_vs_reset),
        S(scenario_link_flap_not_lost),
        S(scenario_link_event_in_reset_window),
        S(scenario_setup_link_event),
        S(scenario_setup_turnup_locked),
        S(scenario_watchdog_skips_when_locked),
        S(scenario_queue_locks_kept),
#endif
    };
#undef S
    const u32 nscenarios = sizeof(scenarios) / sizeof(scenarios[0]);

    if (argc > 2) {
        rprintf("usage: %s [scenario_name]\n",
                sstring_from_cstring(argv[0], 256));
        return 2;
    }
    gh = init_process_runtime();
    kernel_timers = allocate_timerqueue(gh, 0, ss("harness"));
    failures = checks = 0;

    if (argc == 2) {
        boolean found = false;
        for (u32 i = 0; i < nscenarios; i++) {
            if (same_scenario(argv[1], scenarios[i].name)) {
                scenarios[i].run();
                found = true;
                break;
            }
        }
        if (!found) {
            rprintf("unknown scenario: %s\n",
                    sstring_from_cstring(argv[1], 256));
            return 2;
        }
    } else {
        for (u32 i = 0; i < nscenarios; i++)
            scenarios[i].run();
    }

    rprintf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
