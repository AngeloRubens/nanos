/* gve host harness: compiles the driver against shim headers and nanos
 * runtime APIs, models the device and drives the driver through scripted
 * sequences with invariant checks.  Built by test/gve/Makefile. */

#include "gve_priv.h"

/* Descriptor sizes and field offsets, as literals from the public gVNIC
 * headers: a check independent of both the driver and the device model. */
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


#undef OFF

/* ------------------------------------------------------------------ */
/* Test harness state and assertions                                    */
/* ------------------------------------------------------------------ */

static heap gh;                 /* global process heap */
static int  failures;
static int  checks;

/* Concurrency build: a mutex serialises pbuf alloc/free and refcounts, as lwIP
 * and the locked heap do, so TSan flags only the driver. */
#ifdef GVE_HARNESS_SMP
#include <pthread.h>
static pthread_mutex_t g_heap_mtx = PTHREAD_MUTEX_INITIALIZER;
#define HEAP_LOCK()   pthread_mutex_lock(&g_heap_mtx)
#define HEAP_UNLOCK() pthread_mutex_unlock(&g_heap_mtx)
#else
#define HEAP_LOCK()   ((void)0)
#define HEAP_UNLOCK() ((void)0)
#endif

/* runtime_memcpy reads whole words, past a short __func__ literal: format the
 * name from a padded copy. */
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

/* True if bring-up finished (DEVICE_RUNNING); otherwise records a failure. */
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

/* The contiguous heap serves no request above 2 MiB (measured on GCP).
 * g_contig_rejects counts refusals. */
#define HARNESS_CONTIG_MAX  (2u << 20)
static u64 g_contig_rejects;
static boolean contig_too_big(bytes b)
{
    if (b <= HARNESS_CONTIG_MAX)
        return false;
    __atomic_fetch_add(&g_contig_rejects, 1, __ATOMIC_SEQ_CST);
    return true;
}

/* Default contiguous heap: size limit and a count of live blocks. */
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

/* Failing heap: INVALID after a set number of allocations. */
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

/* Counting heap: tallies alloc and free. */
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

/* Recording heap: logs freed ranges, as ASan cannot see a use-after-free on
 * this heap.  With g_ev_on, the event log also records PFN writes, release
 * acknowledgements, doorbells and page frees in order. */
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
/* g_rec_nofree: log a free but keep the memory, so a double free is harmless
 * and addresses are never reused. */
static boolean g_rec_nofree;
static boolean g_rec_fail_page;   /* the next page-sized allocation fails */

#define REC_MAX_FREES 1024
/* tag: g_rec_tag at free time.  ev: event log index at free time (-1: log off). */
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

/* Poisoning heap: fills the g_poison_nth page allocation (0 = off) with bytes
 * that read as RSS_CONFIG device options. */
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
            m[i + 1] = GVE_DEV_OPT_ID_RSS_CONFIG;
        }
        /* the same option: no required feature, 8 data bytes */
        for (bytes i = sizeof(struct gve_device_descriptor); i + 16 <= b;
             i += 16) {
            zero(m + i, 16);
            m[i + 1] = GVE_DEV_OPT_ID_RSS_CONFIG;
            m[i + 3] = 8;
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

/* Scheduled thunks run synchronously and are logged; slots are claimed
 * atomically for the concurrency scenarios. */
/* An option the driver does not implement. */
#define H_OPT_GQI_RDA 0x2
#define H_OPT_DQO_QPL 0x7
#define H_OPT_DQO_RDA 0x4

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

/* g_defer_async defers runqueue work too, to observe a self-reschedule. */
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
/* Resets requested for the watched adapter. */
static thunk g_reset_watch;
static u64 g_resets;
static u64 watch_resets(thunk reset_handler)
{
    g_reset_watch = reset_handler;
    g_resets = 0;
    return 0;
}
static int deferred_count(thunk t)
{
    int n = 0;
    for (int i = 0; i < g_deferred_n; i++)
        if (g_deferred_list[i] == t)
            n++;
    return n;
}

/* g_defer_bh records bottom halves instead of running them, to see the state at
 * the moment they are scheduled.  g_bh_hook runs first and models another CPU. */
static int g_defer_bh;
static thunk g_deferred_bh;
static int g_deferred_bh_count;
static void (*g_bh_hook)(thunk t);
void async_apply_bh(thunk t)
{
    sched_log(t);
    if (t == g_reset_watch)
        __atomic_fetch_add(&g_resets, 1, __ATOMIC_RELAXED);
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

/* As in lwIP: the count is atomic and no lock is held across buffers, and
 * pbuf_free reads next before it hands a custom pbuf back to its owner. */
void pbuf_ref(struct pbuf *p)
{
    __atomic_add_fetch(&p->ref, 1, __ATOMIC_SEQ_CST);
}

u8 pbuf_free(struct pbuf *p)
{
    u8 freed = 0;
    ev_log(EV_PBUF_FREE, u64_from_pointer(p));
    while (p) {
        if (!__atomic_load_n(&p->ref, __ATOMIC_RELAXED)) {
            CHECK(false, "pbuf_free of a pbuf without references");
            break;
        }
        if (__atomic_sub_fetch(&p->ref, 1, __ATOMIC_SEQ_CST))
            break;             /* still referenced: stop */
        struct pbuf *next = p->next;
        if (p->flags & PBUF_FLAG_IS_CUSTOM) {
            ((struct pbuf_custom *)p)->custom_free_function(p);
        } else {
            HEAP_LOCK();
            if (p->payload)
                deallocate(gh, p->payload, p->len ? p->len : 1);
            deallocate(gh, p, sizeof(*p));
            pbufs_live--;
            HEAP_UNLOCK();
        }
        freed++;
        p = next;              /* chain: free the rest too */
    }
    return freed;
}

struct pbuf *pbuf_alloced_custom(int layer, u16 length, int type,
                                 struct pbuf_custom *p, void *payload_mem,
                                 u16 payload_mem_len)
{
    if (length > payload_mem_len)
        return NULL;
    p->pbuf.next = NULL;
    p->pbuf.payload = payload_mem;
    p->pbuf.len = p->pbuf.tot_len = length;
    p->pbuf.type_internal = type;
    p->pbuf.flags = PBUF_FLAG_IS_CUSTOM;
    p->pbuf.ref = 1;
    p->pbuf.if_idx = NETIF_NO_INDEX;
    return &p->pbuf;
}

u16 pbuf_clen(const struct pbuf *p)
{
    u16 n = 0;
    for (; p; p = p->next)
        n++;
    return n;
}

struct pbuf *pbuf_clone(int layer, int type, struct pbuf *p)
{
    struct pbuf *q = pbuf_alloc(layer, p->tot_len, type);
    if (q)
        for (u32 off = 0; p; off += p->len, p = p->next)
            runtime_memcpy((u8 *)q->payload + off, p->payload, p->len);
    return q;
}

/* As in lwIP: every pbuf of the head chain adds the length of the tail. */
void pbuf_cat(struct pbuf *head, struct pbuf *tail)
{
    struct pbuf *p;
    for (p = head; p->next; p = p->next)
        p->tot_len = (u16)(p->tot_len + tail->tot_len);
    CHECK(p->tot_len == p->len, "pbuf_cat: tot_len %d of the last pbuf is not "
          "its len %d", p->tot_len, p->len);
    p->tot_len = (u16)(p->tot_len + tail->tot_len);
    p->next = tail;
}

err_t pbuf_take(struct pbuf *buf, const void *dataptr, u16 len)
{
    runtime_memcpy(buf->payload, dataptr, len);
    return ERR_OK;
}

/* ------------------------------------------------------------------ */
/* netif glue                                                           */
/* ------------------------------------------------------------------ */

/* Link state is a separate flag from NETIF_FLAG_UP, as in lwIP: the driver uses
 * NETIF_FLAG_UP to stop its datapath. */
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
/* the device's own consumer index: the next command slot it will read */
static u32  g_dev_cons;
/* opcode the device never answers (0 = none): it stalls on that command */
static u32  g_adminq_noanswer_op;
/* a stall was logged since the last registration */
static boolean g_stalled;
/* a PFN-0 write: the device scribbles over every block it may still own */
static boolean g_pfn0_stomp;
/* arm: after the next PFN-0 acknowledgement the record heap fails one
 * page-sized allocation */
static boolean g_fail_page_after_ack;
static u32  g_max_tx = 8, g_max_rx = 8;
static u16  g_desc_opts[8];           /* device options to advertise */
static int  g_desc_nopts;
static u32  g_adminq_fail_op;          /* opcode to fail (0 = none) */
static void (*g_adminq_db_hook)(u32 d);
/* g_status_op: the device answers g_status_val to that opcode without carrying
 * it out (g_status_hits counts).  g_op_count: commands per opcode. */
static u32  g_status_op;
static s32  g_status_val;
static u32  g_status_hits;
/* matching commands that pass before the refusal starts (0 = the first one) */
static u32  g_status_skip;
static u32  g_op_count[64];
/* Real device rules: g_dev_strict_teardown refuses unregister of page list 0
 * while queues exist, and deconfigure while lists are registered; g_dev_rss_c4
 * refuses RSS tables naming more than two queues. */
/* Interrupt model.  Notify block doorbells are at index H_IRQ_DB and up, apart
 * from the ring doorbells.  A TX interrupt is raised only while the driver has
 * it armed: one that a masked block would have raised is lost. */
#define H_IRQ_DB  16
#define H_NIRQ    (2 * GVE_MAX_IO_QUEUES + 1)
static boolean g_irq_armed[H_NIRQ];
static u32 g_irq_writes[H_NIRQ];
static thunk g_msix_handlers[H_NIRQ];
/* Run before an arming or masking write takes effect. */
static void (*g_irq_arm_hook)(u32 n);
static void (*g_irq_mask_hook)(u32 n);
void (*g_rb_hook)(void);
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
/* A write of 0 to ADMINQ_PFN is acknowledged after g_pfn_hold reads of the old
 * value; negative: never. */
static int  g_pfn_hold;
static boolean g_pfn_zero_pending;
/* !=0: set g_pfn_hold to this when a nonzero PFN is written (the next release
 * of that page) */
static int  g_pfn_hold_on_reg;
static struct pci_bar *g_dead_bar;    /* a BAR passed to pci_bar_deinit */
static int  g_dead_bar_access;        /* register accesses after that unmap */
static int  g_pfn_reads;

/* Describe extensions, off by default; reset with desc_model_reset(). */
static int  g_desc_tx_entries = -1;   /* >=0: override tx_queue_entries */
static int  g_desc_rx_entries = -1;   /* >=0: override rx_queue_entries */
static int  g_desc_tx_pages = -1;     /* >=0: override tx_pages_per_qpl */
static int  g_desc_rx_pages = -1;     /* >=0: override rx_pages_per_qpl */
static int  g_desc_total_length = -1;
static int  g_desc_first_option_length = -1;
static int  g_desc_claim_opts = -1;   /* >=0: num_device_options as reported */
/* 1: leave the descriptor page as the driver handed it over */
static int  g_desc_no_zero;
static u64  g_desc_addr;              /* page of the last DESCRIBE_DEVICE */
static u64  g_desc_max_reg_pages;     /* 0 = reported as 0 / no device limit */
static u8   g_desc_opt_len[8];        /* payload bytes following option i */
static u8   g_desc_opt_data[8][16];   /* payload of option i */
static u32  g_desc_opt_mask;          /* required_features_mask of every option */
static int  g_desc_opt_len_adj;       /* added to the default data length */
/* Data bytes a device sends with an option, from the Linux layouts. */
static u8 desc_opt_len(u16 id)
{
    switch (id) {
    case 0x2:                       /* GQI-RDA */
        return 4;
    case 0x4:                       /* DQO-RDA */
    case 0x7:                       /* DQO-QPL */
    case 0xe:                       /* RSS */
        return 8;
    default:
        return 0;
    }
}
static void desc_model_reset(void)
{
    g_desc_opt_mask = 0;
    g_desc_opt_len_adj = 0;
    g_desc_tx_entries = g_desc_rx_entries = -1;
    g_desc_tx_pages = g_desc_rx_pages = -1;
    g_desc_max_reg_pages = 0;
    g_desc_total_length = g_desc_first_option_length = -1;
    g_desc_claim_opts = -1;
    g_desc_no_zero = 0;
    zero(g_desc_opt_len, sizeof(g_desc_opt_len));
    zero(g_desc_opt_data, sizeof(g_desc_opt_data));
}

/* Page-list accounting: pages per list and the highest total requested.  A
 * non-zero g_desc_max_reg_pages rejects registrations beyond it. */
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

/* Process one admin command and mark it passed. */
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
            u8 len = g_desc_opt_len[i] ? g_desc_opt_len[i] :
                     desc_opt_len(g_desc_opts[i]) + g_desc_opt_len_adj;
            opt->option_id = htobe16(g_desc_opts[i]);
            opt->option_length = htobe16(len);
            opt->required_features_mask = htobe32(g_desc_opt_mask);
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
        /* The device accepts only the notify blocks: the MSI-X vectors minus the
         * management one (measured on GCP). */
        u32 n = be32toh(cmd->cfg_dev_resources.num_irq_dbs);
        g_cfg_irq_dbs = n;
        g_cfg_count++;
        if (g_msix > 1 && n > (u32)(g_msix - 1)) {
            cmd->status = htobe32(GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT);
            return;
        }
        struct gve_irq_db *db = pointer_from_u64(
            be64toh(cmd->cfg_dev_resources.irq_db_addr));
        for (u32 i = 0; i < n && i < H_NIRQ; i++) {
            db[i].index = htobe32(H_IRQ_DB + i);
            g_irq_armed[i] = false;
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
/* MSI-X enable state: a failed setup must leave it disabled. */
static boolean g_msix_enabled;
int  pci_enable_msix(pci_dev dev) { g_msix_enabled = true; return g_msix_avail; }
static int g_msix_setup_fail_after = -1;  /* >=0: fail that many calls in */
static int g_msix_slots[2 * GVE_MAX_IO_QUEUES + 1];  /* slots requested */
static int g_msix_nslots;
/* Per-slot MSI-X state: on nanos, tearing down a slot never set up halts the
 * kernel. */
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
    if (s >= 0 && s < H_NIRQ)
        g_msix_handlers[s] = h;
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
        /* The PFN is lossy on a 64-bit host: recover the adapter from its reg_bar; the
         * PFN write handler picks up the page. */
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

/* One-shot hook run after a DEVICE_STATUS read, before the reader acts on it. */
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

/* The device writes into every block the driver has not freed. */
static boolean rec_block_freed(u64 addr, bytes len)
{
    for (int j = 0; j < g_rec_nfrees; j++)
        if (g_rec_frees[j].addr == addr && g_rec_frees[j].len == len)
            return true;
    return false;
}
/* What it writes: a pointer to a decoy node, so a driver keeping a list in
 * those bytes would free the decoy. */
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

/* The device consumes slots up to the doorbell value; an empty slot or an
 * unanswered opcode stalls it. */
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
            if (g_adminq_db_hook)
                g_adminq_db_hook(d);
            /* A silent device does not advance the event counter. */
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
                    /* new admin queue: no queues or page lists left */
                    zero(g_qpl_pages, sizeof(g_qpl_pages));
                    g_reg_pages = 0;
                    dev_queues_reset();
                    g_pfn_zero_pending = false;
                    /* A new admin queue restarts the event counter; the
                     * page is found through the adapter. */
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
    u64 irq = offset / sizeof(u32) - H_IRQ_DB;
    if (offset >= H_IRQ_DB * sizeof(u32) && irq < H_NIRQ) {
        /* GQI ACK|EVENT or a DQO ITR word with the enable bit. */
        boolean arm = val == (GVE_IRQ_ACK | GVE_IRQ_EVENT) || (val & 1);
        if (arm && g_irq_arm_hook)
            g_irq_arm_hook(irq);
        if (val == GVE_IRQ_MASK && g_irq_mask_hook)
            g_irq_mask_hook(irq);
        __atomic_store_n(&g_irq_armed[irq], arm, __ATOMIC_RELAXED);
        __atomic_fetch_add(&g_irq_writes[irq], 1, __ATOMIC_RELAXED);
        if (g_db_hook)
            g_db_hook(offset, val);
        return;
    }
    if (g_db_hook)
        g_db_hook(offset, val);
    /* Doorbell BAR — telemetry only.  Atomic so concurrent service/drain
     * threads in the TSan harness don't race on this harness-side field
     * (it is not driver state). */
}

/* ------------------------------------------------------------------ */
static gve make_adapter_common(void)
{
    gve adapter = allocate_zero(gh, sizeof(struct gve));
    adapter->general = gh;
    adapter->num_queues = 1;
    adapter->flags = 1ULL << GVE_FLAG_DEVICE_RUNNING;
    adapter->ndev.n.flags = NETIF_FLAG_UP;
    adapter->ndev.n.input = harness_input;
    adapter->ndev.n.num = 0;
    adapter->ndev.n.state = adapter;   /* netif_add does this in the driver */
    adapter->num_event_counters = 16;
    adapter->event_counters = allocate_zero(gh, 16 * sizeof(u32));
    return adapter;
}

static gve make_adapter_gqi(void)
{
    gve adapter = make_adapter_common();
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

/* ------------------------------------------------------------------ */
/* RX device model + queue setup                                        */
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

/* deterministic xorshift PRNG for the fuzzer */
static u64 rng_state = 0x123456789abcdef0ull;
static u64 rng(void) {
    u64 x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return rng_state = x;
}

/* ------------------------------------------------------------------ */
/* GQI datapath (gve_datapath.c, separate TU): event-counter completion */
/* ------------------------------------------------------------------ */

static void make_tx_gqi(gve adapter, gve_tx_queue tx, u16 desc_cnt)
{
    adapter->tx_desc_cnt = desc_cnt;   /* the GQI space check uses this */
    tx->desc = allocate_zero(gh, desc_cnt * sizeof(*tx->desc));
    tx->tx_timestamps = allocate_zero(gh, desc_cnt * sizeof(*tx->tx_timestamps));
    tx->br = allocate_queue(gh, GVE_BUF_RING_SIZE);
    adapter->tx_pages_per_qpl = 64;
    u32 qsize = adapter->tx_pages_per_qpl * PAGESIZE;
    tx->qpl_base = allocate(gh, qsize);
    tx->qpl_allocated = allocate_zero(gh, desc_cnt * sizeof(*tx->qpl_allocated));
    tx->qpl_head = 0;
    tx->qpl_used = 0;
    tx->qpl_size = qsize;
    tx->mask = desc_cnt - 1;
    tx->head = tx->tail = 0;
    tx->adapter = adapter;
    tx->stuck = false;
    tx->running = true;
    tx->event_counter_idx = 0;
    tx->db_idx = 0;
    tx->irq_db_idx = H_IRQ_DB;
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

/* Scenario 14: GQI-QPL TX, single packet, payload copied into the QPL
 * byte FIFO, qpl_used released on completion. */
static void scenario_gqi_tx_qpl(void)
{
    rprintf("scenario_gqi_tx_qpl\n");
    gve adapter = make_adapter_gqi();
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

/* RX pages come in 2 MiB chunks; the harness computes addresses on its own, so
 * a wrong driver translation shows. */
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
/* A data ring entry is a page list offset. */
static u8 *h_dev_va(gve_rx_queue rx, u64 entry)
{
    return (u8 *)h_rx_page(rx, entry / PAGESIZE) + entry % PAGESIZE;
}

/* The pbuf of RX buffer i. */
#define H_RXPB(rx, i) \
    ((struct pbuf *)((u8 *)(rx)->pbufs + (bytes)(i) * sizeof(*(rx)->pbufs)))

static void make_rx_gqi(gve adapter, gve_rx_queue rx, u16 n)
{
    adapter->rx_desc_cnt = n;
    adapter->rx_data_slot_cnt = n;
    u16 num_pages = n;

    rx->qpl_count = num_pages;
    rx->qpl_chunks = allocate(gh, h_rx_nchunks(rx) * sizeof(void *));
    for (u32 c = 0; c < h_rx_nchunks(rx); c++)
        rx->qpl_chunks[c] = allocate(gh, h_rx_chunk_bytes(rx, c));
    rx->qpl_available = rx->qpl_count = num_pages;
    struct gve_rx_pool *pool = gve_rx_pool_alloc(adapter, num_pages);
    pool->chunks = rx->qpl_chunks;
    rx->pbufs = pool->bufs;
    rx->desc  = allocate_zero(gh, n * sizeof(*rx->desc));
    rx->data  = allocate_zero(gh, n * sizeof(*rx->data));
    static u32 irq_db; irq_db = 0;
    rx->irq_db_index = &irq_db;

    rx->mask = n - 1;
    rx->head = rx->tail = 0;
    rx->qpl_head = 0;
    rx->adapter = adapter;
    rx->event_counter_idx = 1;
    rx->db_idx = 0;
    rx->idx = 0;
    rx->ctx_head = NULL;
    rx->drop_pkt = false;
    rx->first_interrupt = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue = 0;
    gve_rx_init(rx);
    gve_rx_fill(rx);
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
}

/* GQI device: write data and descriptor and advance the event counter.  Only
 * the first buffer of a packet is padded. */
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

/* Scenario 15: GQI RX single-buffer packet (zero-copy fast path). */
static void scenario_gqi_rx(void)
{
    rprintf("scenario_gqi_rx\n");
    gve adapter = make_adapter_gqi();
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    gve_setup_linkoutput(adapter, &adapter->ndev.n); /* sets net_if->num path */
    int delivered_before = rx_delivered;

    CHECK(rx->head == 64, "fill posted all buffers, got %d", rx->head);
    u32 pool0_ref = H_RXPB(rx, 0)->ref;

    gqi_dev_rx_complete(rx, 100, 0);    /* normal single-buffer packet */
    apply((thunk)&rx->service);

    CHECK(rx_delivered == delivered_before + 1, "one packet delivered");
    CHECK(rx->tail == 1, "tail advanced past the completion");
    CHECK(H_RXPB(rx, 0)->ref == pool0_ref,
          "zero-copy pool pbuf recycled (ref back to %d)", pool0_ref);
}

/* Scenario 16: GQI RX multi-buffer chain delivered once at the final
 * (non-CONT) buffer. */
static void scenario_gqi_rx_chain(void)
{
    rprintf("scenario_gqi_rx_chain\n");
    gve adapter = make_adapter_gqi();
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
    gve adapter = make_adapter_gqi();
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    int delivered_before = rx_delivered;

    gqi_dev_rx_complete(rx, 120, 0);
    apply((thunk)&rx->service);
    CHECK(rx_delivered == delivered_before + 1, "gqi-qpl rx delivered");
    CHECK(rx->tail == 1, "completion consumed");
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

static gve bring_up(u16 opt, int ncpu);

/* Scenario 19: format negotiation and the GQI-QPL fallback. */
static void scenario_negotiate_formats(void)
{
    rprintf("scenario_negotiate_formats\n");

    /* No options at all. */
    gve a = negotiate(NULL, 0);
    CHECK(!a->rss_supported, "no RSS option -> rss_supported false");

    u16 o_rss[] = { GVE_DEV_OPT_ID_RSS_CONFIG };
    a = negotiate(o_rss, 1);
    CHECK(a->rss_supported, "RSS_CONFIG option -> rss_supported");

    /* Options for formats the driver does not implement are skipped. */
    u16 o_other[] = { H_OPT_GQI_RDA, H_OPT_DQO_RDA, H_OPT_DQO_QPL,
                      GVE_DEV_OPT_ID_RSS_CONFIG };
    a = negotiate(o_other, 4);
    CHECK(a->rss_supported, "RSS option found behind unsupported options");
    int saved_tp = total_processors;
    a = bring_up(H_OPT_GQI_RDA, 1);
    CHECK(a->tx[0].qpl_base != NULL,
          "unsupported offers only -> the queues use registered page lists");
    gve_teardown_queues(a);
    total_processors = saved_tp;

    /* A payload that looks like an RSS option header must not be parsed. */
    u16 o_payload[] = { H_OPT_GQI_RDA, H_OPT_DQO_RDA };
    zero(g_desc_opt_data, sizeof(g_desc_opt_data));
    g_desc_opt_len[0] = 8;
    g_desc_opt_data[0][0] = 0x00;           /* option_id 0x000e (RSS) */
    g_desc_opt_data[0][1] = GVE_DEV_OPT_ID_RSS_CONFIG;
    g_desc_opt_len[1] = 4;
    g_desc_opt_data[1][0] = 0xff;
    a = negotiate(o_payload, 2);
    desc_model_reset();
    CHECK(!a->rss_supported, "an option payload was parsed as an option");

    /* A partial header and an option whose payload extends past total_length
     * must be ignored. */
    g_desc_total_length = sizeof(struct gve_device_descriptor) +
                          sizeof(struct gve_device_option) - 1;
    a = negotiate(o_rss, 1);
    CHECK(!a->rss_supported, "truncated option header must be ignored");
    desc_model_reset();
    g_desc_first_option_length = 16;
    a = negotiate(o_rss, 1);
    CHECK(!a->rss_supported, "payload beyond descriptor end must be ignored");
    desc_model_reset();

    /* Even a larger advertised total_length cannot extend the actual DMA
     * allocation: this option's payload would cross the page boundary. */
    g_desc_total_length = 65535;
    g_desc_first_option_length = PAGESIZE;
    a = negotiate(o_rss, 1);
    CHECK(!a->rss_supported, "option beyond the DMA page must be ignored");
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

/* ------------------------------------------------------------------ */
/* Full lifecycle: init_gve -> probe -> setup -> watchdog -> reset      */
/* ------------------------------------------------------------------ */

/* Scenario 24: full bring-up, watchdog and reset through the driver's own
 * closures. */
static void scenario_lifecycle(void)
{
    rprintf("scenario_lifecycle\n");

    /* device presents no option, 8 max queues, plenty of MSI-X */
    g_desc_nopts = 0;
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
    /* net.c applies the setup closure once the config tuple is available */
    boolean up = apply((netif_dev_setup)&adapter->ndev.setup, (tuple)0);
    CHECK(up, "setup completed (queues, interrupts, RSS, watchdog)");
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1, "DEVICE_RUNNING set");
    CHECK(adapter->num_queues == 2, "queue count capped by cpus (2), got %d",
          adapter->num_queues);

    /* a healthy tick must NOT reset */
    u64 wd0 = watch_resets((thunk)&adapter->reset_handler);
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == wd0, "healthy watchdog tick: no reset");

    /* packets that never complete: the watchdog must reset the adapter */
    gve_tx_queue tx = &adapter->tx[0];
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);
    tx->head = GVE_TX_STUCK_THRESHOLD + 1;
    for (u32 i = 0; i < tx->head; i++)
        tx->tx_timestamps[i] = old;
    u64 wd_before = watch_resets((thunk)&adapter->reset_handler);

    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);

    CHECK(g_resets == wd_before + 1,
          "watchdog detected the stuck queue and counted a reset");
    CHECK((adapter->flags >> GVE_FLAG_DEVICE_RUNNING) & 1,
          "adapter is RUNNING again after the reset recreated the queues");
    CHECK(!adapter->tx[0].stuck, "recreated queue is not stuck");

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

/* Scenario 27: the RSS table is round-robin over the RX queues. */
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
    gve adapter = make_adapter_gqi();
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
    CHECK(g_last_input_totlen == 120,
          "the delivered packet is the clean one (%d bytes)",
          (int)g_last_input_totlen);
    CHECK(!rx->drop_pkt, "drop state cleared at EOP");
}

/* Scenario 30: GQI-QPL TX byte-FIFO wrap (qpl_head wraps around qpl_size). */
static void scenario_gqi_qpl_wrap(void)
{
    rprintf("scenario_gqi_qpl_wrap\n");
    gve adapter = make_adapter_gqi();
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
    gve adapter = make_adapter_gqi();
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
    kept[n] = make_pkt(64);
    adapter->ndev.n.linkoutput(&adapter->ndev.n, kept[n++]);
    CHECK(tx->head == (u32)(n - 1),
          "the held packet wrote no descriptor (head %d, %d sent)",
          (int)tx->head, n);

    gqi_dev_tx_complete_all(adapter, tx);       /* complete what's posted */
    u32 head_held = tx->head;
    apply((thunk)&tx->enqueue_task);            /* wakeup + drain held pkt */
    CHECK(tx->running, "GQI queue resumed");
    CHECK(tx->head == head_held + 1, "the held packet was written");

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
    gve adapter = bring_up(0, 2);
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
    adapter->rx[0].first_interrupt = false;
    apply((thunk)&adapter->rx[0].irq_handler);
    CHECK(adapter->rx[0].first_interrupt, "RX IRQ set first_interrupt");

    total_processors = saved_tp;
}

/* Scenario 33: the GQI watchdog branch (a healthy tick on a GQI adapter). */
static void scenario_gqi_watchdog(void)
{
    rprintf("scenario_gqi_watchdog\n");
    int saved_tp = total_processors;
    gve adapter = bring_up(0, 1);          /* GQI-QPL fallback, 1 queue */
    u64 wd0 = watch_resets((thunk)&adapter->reset_handler);
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == wd0, "healthy GQI watchdog: no reset");

    /* Same tick with a recent packet in flight: it must be left alone. */
    gve_tx_queue gtx = &adapter->tx[0];
    int live_before = pbufs_live;
    struct pbuf *gp = make_pkt(64);
    adapter->ndev.n.linkoutput(&adapter->ndev.n, gp);
    CHECK(gtx->head == 1 && gtx->tx_timestamps[0] != 0,
          "a packet is in flight with a submit stamp");
    adapter->next_monitored_tx_qid = 0;
    apply((timer_handler)&adapter->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == wd0 && !gtx->stuck,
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

/* Scenario 35: create-queue error paths and ring-size backoff. */
static void scenario_setup_alloc_fail(void)
{
    rprintf("scenario_setup_alloc_fail\n");
    int saved_tp = total_processors;

    gve a = bring_up_to_cfg(0, 2);
    a->contiguous = fail_heap();
    a->general = fail_heap();
    g_alloc_fail_after = 6;            /* fail mid first-queue create */
    CHECK(!gve_setup_queues(a), "setup fails (early alloc failure)");
    g_alloc_fail_after = 20;           /* create one queue, fail the next */
    CHECK(!gve_setup_queues(a), "setup fails (inter-queue failure)");
    g_alloc_fail_after = -1;
    a->contiguous = contig_heap(); a->general = gh;

    gve b = bring_up_to_cfg(0, 1);     /* GQI-QPL fallback */
    b->contiguous = fail_heap();
    b->general = fail_heap();
    g_alloc_fail_after = 4;
    CHECK(!gve_setup_queues(b), "GQI-QPL setup fails under alloc failure");
    g_alloc_fail_after = -1;
    b->contiguous = contig_heap(); b->general = gh;

    /* A reset whose queue re-creation fails leaves the adapter dead. */
    gve c = bring_up(0, 1);
    c->contiguous = fail_heap();
    c->general = fail_heap();
    g_alloc_fail_after = 8;            /* cfg passes, setup_queues fails */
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

/* Scenario 35b: gve_setup failure paths, and success with a reset requested
 * during bring-up. */
static void scenario_setup_failpaths(void)
{
    rprintf("scenario_setup_failpaths\n");
    int saved_tp = total_processors;
    u32 saved_status = g_dev_status;

    /* cfg fails: the device rejects CONFIGURE_DEVICE_RESOURCES (covers the
     * cfg cleanup path that deallocates both arrays). */
    gve a = bring_up_probe_only(0, 1);
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    CHECK(!apply((netif_dev_setup)&a->ndev.setup, (tuple)0),
          "setup fails when the device rejects cfg-resources");
    g_adminq_fail_op = 0;

    /* too few MSI-X vectors. */
    gve b = bring_up_probe_only(0, 1);
    g_msix_avail = 2;                  /* need 2*nq+1 = 3 */
    CHECK(!apply((netif_dev_setup)&b->ndev.setup, (tuple)0),
          "setup fails with too few MSI-X vectors");
    g_msix_avail = 64;
    CHECK(!g_msix_enabled,
          "MSI-X still enabled after setup gave up for lack of vectors");

    /* mgmt MSI-X setup fails (first pci_setup_msix call). */
    gve c = bring_up_probe_only(0, 1);
    g_msix_setup_fail_after = 0;
    CHECK(!apply((netif_dev_setup)&c->ndev.setup, (tuple)0),
          "setup fails when mgmt MSI-X setup fails");
    g_msix_setup_fail_after = -1;

    /* mgmt MSI-X failure must not tear down anything: nothing was set up. */
    CHECK(g_msix_unbalanced_teardown == 0,
          "mgmt MSI-X failure tore down %d slot(s) never configured",
          g_msix_unbalanced_teardown);
    CHECK(!g_msix_enabled, "MSI-X still enabled after a mgmt setup failure");

    /* RX MSI-X setup fails (mgmt and TX slot ok -> teardown of both). */
    gve d = bring_up_probe_only(0, 1);
    g_msix_setup_fail_after = 2;
    CHECK(!apply((netif_dev_setup)&d->ndev.setup, (tuple)0),
          "setup fails when RX MSI-X setup fails");
    for (u32 i = 0; i < 3; i++)
        CHECK(!g_msix_configured[i], "MSI-X slot %d left configured", i);
    g_msix_setup_fail_after = -1;

    /* The error path must tear down only the MSI-X slots it configured. */
    CHECK(g_msix_unbalanced_teardown == 0,
          "RX MSI-X failure tore down %d slot(s) that were never configured",
          g_msix_unbalanced_teardown);
    CHECK(!g_msix_enabled, "MSI-X still enabled after an RX setup failure");

    /* a failed setup frees the software TX rings it created (nothing can
     * send yet); the RX create fails after every TX queue exists. */
    gve r = bring_up_probe_only(0, 1);
    g_adminq_fail_op = GVE_ADMINQ_CREATE_RX_QUEUE;
    CHECK(!apply((netif_dev_setup)&r->ndev.setup, (tuple)0),
          "setup fails when RX queue creation is rejected");
    g_adminq_fail_op = 0;
    CHECK(r->tx[0].br == NULL,
          "the failed setup left a software TX ring behind");
    /* the netif was UP from netif_add: a send after the failed setup must
     * return before it touches the (freed) ring. */
    CHECK(!gve_netif_up(&r->ndev.n), "the failed setup left NETIF_FLAG_UP set");
    gve_setup_linkoutput(r, &r->ndev.n);
    struct pbuf *rp = make_pkt(64);
    r->ndev.n.linkoutput(&r->ndev.n, rp);
    pbuf_free(rp);

    /* queue setup fails after interrupts are up -> err_intr deinit path. */
    gve e = bring_up_probe_only(0, 1);
    e->contiguous = fail_heap(); e->general = fail_heap();
    g_alloc_fail_after = 13;           /* bitmap+cfg pass, queues fail */
    CHECK(!apply((netif_dev_setup)&e->ndev.setup, (tuple)0),
          "setup fails at queue creation (deinit interrupts path)");
    g_alloc_fail_after = -1; e->contiguous = contig_heap(); e->general = gh;

    /* success tail: link up and a device-requested reset during setup. */
    gve f = bring_up_probe_only(0, 1);
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS | GVE_DEVICE_STATUS_RESET;
    boolean ok = apply((netif_dev_setup)&f->ndev.setup, (tuple)0);
    g_dev_status = saved_status;
    CHECK(ok, "setup succeeds with link up + device-requested reset");
    CHECK(f->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "device-requested-reset-during-setup recovered");

    total_processors = saved_tp;
}

/* Scenario 36: watchdog kicks, GQI stuck-TX and no-interrupt resets,
 * miss timeout. */
static void scenario_watchdog_branches(void)
{
    rprintf("scenario_watchdog_branches\n");
    int saved_tp = total_processors;
    timestamp old = now(CLOCK_ID_MONOTONIC) -
                    milliseconds(GVE_TX_WATCHDOG_MS + 1000);

    /* GQI healthy tick: same wakeup + empty-ring branches. */
    gve b = bring_up(0, 1);
    gve_tx_queue btx = &b->tx[0];
    gve_rx_queue brx = &b->rx[0];
    btx->running = false; btx->stuck = false; btx->head = 0;
    b->event_counters[btx->event_counter_idx] = htobe32(0);
    brx->first_interrupt = true;
    brx->empty_rx_queue = 3;
    sched_reset();
    u64 bwd0 = watch_resets((thunk)&b->reset_handler);
    b->next_monitored_tx_qid = 0;
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == bwd0, "GQI healthy watchdog: no reset");
    CHECK(sched_log_has((thunk)&brx->service), "GQI watchdog empty-ring kick");

    /* GQI stuck-TX over threshold -> reset. */
    gve c = bring_up(0, 1);
    gve_tx_queue ctx = &c->tx[0];
    ctx->tail = 0; ctx->head = GVE_TX_STUCK_THRESHOLD + 2;
    for (u32 i = 0; i < ctx->head; i++)
        ctx->tx_timestamps[i & ctx->mask] = old;
    u64 cwd0 = watch_resets((thunk)&c->reset_handler);
    c->next_monitored_tx_qid = 0;
    apply((timer_handler)&c->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == cwd0 + 1, "GQI stuck-TX threshold -> reset");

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

static u64 g_count_offset;
static int g_count_writes;
static void count_db_hook(u64 offset, u32 val)
{
    if (offset == g_count_offset)
        g_count_writes++;
}
static void count_doorbells(u32 db_idx)
{
    g_count_offset = db_idx * sizeof(u32);
    g_count_writes = 0;
    g_db_hook = count_db_hook;
}

/* Scenario 38: more than GVE_TX_DOORBELL_BATCH packets in one drain. */
static void scenario_tx_doorbell_batch(void)
{
    rprintf("scenario_tx_doorbell_batch\n");
    const int N = GVE_TX_DOORBELL_BATCH + 1;   /* 65: forces a mid-batch ring */

    /* GQI. */
    {
        gve adapter = make_adapter_gqi();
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
        count_doorbells(tx->db_idx);
        apply((thunk)&tx->enqueue_task);
        g_db_hook = NULL;
        CHECK(g_count_writes >= 2, "GQI drain rang a mid-batch + tail doorbell");
        CHECK(tx->head == (u32)(N) && queue_empty(tx->br),
              "GQI drained all %d packets", N);
        gqi_dev_tx_complete_all(adapter, tx);
        run_tx_gqi_cleanup(tx);
        for (int i = 0; i < N; i++)
            pbuf_free(pkts[i]);
        CHECK(pbufs_live == live_before, "GQI batch: no pbuf leak");
    }
}

/* Scenario 39: a full software queue gives ERR_MEM and drops the reference. */
static void scenario_tx_enqueue_full(void)
{
    rprintf("scenario_tx_enqueue_full\n");

    /* GQI. */
    {
        gve adapter = make_adapter_gqi();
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

/* Scenario 41: GQI RX error inside a chain, runt, failed continuation
 * allocation, stack rejection. */
static void scenario_rx_gqi_edge(void)
{
    rprintf("scenario_rx_gqi_edge\n");
    gve adapter = make_adapter_gqi();
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);

    /* good first fragment then an error continuation: partial chain freed. */
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);     /* frag 1 -> ctx_head */
    gqi_dev_rx_complete(rx, 600,  GVE_RXF_ERR);          /* frag 2: error EOP */
    apply((thunk)&rx->service);
    CHECK(rx->ctx_head == NULL, "GQI errored continuation freed the partial");

    /* runt buffer: length <= pad is dropped. */
    int delivered0 = rx_delivered;
    gqi_dev_rx_complete(rx, 0, 0);                       /* len = pad only */
    apply((thunk)&rx->service);
    CHECK(rx_delivered == delivered0, "runt buffer (<= pad) dropped");

    /* multi-buffer packet whose continuation pbuf_alloc fails. */
    int delivered1 = rx_delivered;
    gqi_dev_rx_complete(rx, 1400, GVE_RXF_PKT_CONT);     /* frag 1 */
    gqi_dev_rx_complete(rx, 600,  0);                    /* frag 2 (final) */
    pbuf_alloc_fail_after = 1;          /* frag 1 copy ok, frag 2 fails */
    apply((thunk)&rx->service);
    pbuf_alloc_fail_after = -1;
    CHECK(rx_delivered == delivered1, "chain dropped on continuation alloc fail");
    CHECK(rx->ctx_head == NULL, "no partial chain left after alloc fail");

    /* a packet the stack rejects: the driver frees it. */
    int delivered_at = rx_delivered;
    g_input_err = 1;
    gqi_dev_rx_complete(rx, 120, 0);
    apply((thunk)&rx->service);
    g_input_err = 0;
    CHECK(rx_delivered == delivered_at + 1, "rejected GQI packet reached input once");
}

/* Scenario 43: move the allocation failure one step deeper each time, through
 * every queue-create error path of the four formats. */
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

/* Scenario 44: admin command failures at probe, setup and reset. */
static void scenario_cmd_failures(void)
{
    rprintf("scenario_cmd_failures\n");
    int saved_tp = total_processors;
    const u16 rss[] = { GVE_DEV_OPT_ID_RSS_CONFIG };

    /* describe fails -> gve_init returns false -> probe deallocates. */
    g_desc_nopts = 0;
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
    /* The admin queue page must not be freed before the PFN register is released. */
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
    g_desc_nopts = 0;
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

    /* setup: RSS fails — best-effort, setup still succeeds. */
    g_desc_nopts = 1; g_desc_opts[0] = rss[0];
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
    gve c = bring_up(0, 1);
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    gve_trigger_reset(c);
    g_adminq_fail_op = 0;
    CHECK(!(c->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)),
          "reset with cfg failure leaves the adapter down");

    /* reset: RSS fails — best-effort, reset completes. */
    gve e = bring_up_opts(rss, 1, 1);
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

    g_desc_nopts = 0;
    g_max_tx = g_max_rx = 8; g_msix = 64; g_msix_avail = 64;
    g_msix_setup_fail_after = -1; total_processors = 1;
    g_adminq = NULL; g_probe = 0; g_life_netif = 0;
    /* fresh device: counter starts at 0 so the unanswered command stays behind */
    g_evt_cnt = 0; g_dev_cons = 0;
    g_adminq_no_answer = 1;            /* device stops replying */
    init_gve((kernel_heaps)0);
    boolean pr = apply(g_probe, (pci_dev)pointer_from_u64(0x42));
    g_adminq_no_answer = 0;
    CHECK(!pr, "probe fails when the device never answers the admin queue");

    total_processors = saved_tp;
}

/* Scenario 45b: a recent miss and empty GQI timestamp slots are no timeout. */
static void scenario_watchdog_deadline_edges(void)
{
    rprintf("scenario_watchdog_deadline_edges\n");
    int saved_tp = total_processors;
    timestamp recent = now(CLOCK_ID_MONOTONIC);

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
    u64 bwd0 = watch_resets((thunk)&b->reset_handler);
    apply((timer_handler)&b->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == bwd0, "GQI recent stamp + seg slots: no reset");
    CHECK(!btx->stuck, "GQI queue not marked stuck");

    total_processors = saved_tp;
}

/* A packet or miss stamped after the watchdog read the time is not expired.
 * The stamps are set ahead of the clock to stand for that race. */
static void scenario_watchdog_newer_stamps(void)
{
    rprintf("scenario_watchdog_newer_stamps\n");
    int saved_tp = total_processors;
    timestamp ahead = now(CLOCK_ID_MONOTONIC) + seconds(60);

    gve c = bring_up(0, 1);
    gve_tx_queue ctx = &c->tx[0];
    ctx->tail = 0;
    ctx->head = GVE_TX_STUCK_THRESHOLD + 1;
    for (u32 i = 0; i < ctx->head; i++)
        ctx->tx_timestamps[i] = ahead;
    c->rx[0].first_interrupt = true;
    c->next_monitored_tx_qid = 0;
    u64 wd0 = watch_resets((thunk)&c->reset_handler);
    apply((timer_handler)&c->watchdog_task, (u64)0, (u64)1);
    CHECK(g_resets == wd0, "GQI newer packet stamps: no reset");

    total_processors = saved_tp;
}

/* Scenario 46: GQI-QPL multi-segment TX and byte-FIFO wrap. */
static void scenario_gqi_qpl_multiseg(void)
{
    rprintf("scenario_gqi_qpl_multiseg\n");
    gve adapter = make_adapter_gqi();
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

/* Scenario 47b: GQI RX copy path for a buffer in the second half of a page,
 * driven directly since the in-order model cannot produce it. */
static void scenario_gqi_rx_copy_fallback(void)
{
    rprintf("scenario_gqi_rx_copy_fallback\n");
    gve adapter = make_adapter_gqi();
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
    rx->data[0] = htobe64(PAGESIZE / 2);   /* != 0*PAGESIZE */
    rx->desc[0].len = htobe16(len + GVE_RX_PADDING);
    rx->desc[0].flags_seq = 0;             /* single-buffer packet */
    adapter->event_counters[rx->event_counter_idx] = htobe32(1);

    int delivered0 = rx_delivered;
    g_input_hold = 1; g_last_input = NULL;
    apply((thunk)&rx->service);
    g_input_hold = 0;

    CHECK(g_last_input && (g_last_input < H_RXPB(rx, 0) ||
                           g_last_input >= H_RXPB(rx, rx->qpl_count)),
          "fallback took the copy path");
    CHECK(rx_delivered == delivered0 + 1, "the copied packet was delivered");
    CHECK(g_last_input && g_last_input->tot_len == len,
          "copied packet has the right length");
    boolean match = g_last_input != NULL;
    for (u16 i = 0; match && i < len; i++)
        if (((u8 *)g_last_input->payload)[i] != (u8)(i * 3 + 5)) match = false;
    CHECK(match, "copied payload matches the half-page source bytes");
    if (g_last_input) pbuf_free(g_last_input);
}

/* Scenario 47: GQI RX runt inside a chain and a rejected multi-buffer packet. */
static void scenario_gqi_rx_midchain(void)
{
    rprintf("scenario_gqi_rx_midchain\n");
    gve adapter = make_adapter_gqi();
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

/* Scenario 49: teardown frees queued and pending packets and partial chains. */
static void scenario_teardown_held(void)
{
    rprintf("scenario_teardown_held\n");
    int saved_tp = total_processors;

    /* GQI-QPL: the non-raw teardown unregisters the page lists. */
    {
        gve adapter = bring_up(0, 1);                /* GQI-QPL */
        gve_rx_queue rx = &adapter->rx[0];
        rx->ctx_head = make_pkt(200);
        gve_teardown_queues(adapter);
        CHECK(adapter->tx[0].qpl_base == NULL, "GQI-QPL TX QPL released");
        CHECK(rx->qpl_chunks == NULL, "GQI-QPL RX QPL released");
    }

    total_processors = saved_tp;
}

/* Scenario 73: a delivered zero-copy GQI pbuf is still held at teardown; its
 * pool and pages must not be freed (checked with the recording heap). */
static void scenario_rx_teardown_stack_ref(void)
{
    rprintf("scenario_rx_teardown_stack_ref\n");
    int saved_tp = total_processors;

    gve adapter = bring_up(0, 1);              /* GQI-QPL */
    gve_rx_queue rx = &adapter->rx[0];

    /* Exactly what gve_rx_service's zero-copy path publishes to the stack:
     * the pool pbuf, payload into the QPL, one extra reference. */
    struct pbuf *held = H_RXPB(rx, 0);
    void *held_payload = (u8 *)h_rx_page(rx, 0) + GVE_RX_PADDING;
    held->payload = held_payload;
    held->len = held->tot_len = 100;
    pbuf_ref(held);                            /* lwIP owns it now */

    g_rec_nfrees = 0;
    adapter->general = record_heap();
    adapter->contiguous = record_heap();
    gve_teardown_queues(adapter);
    adapter->general = gh; adapter->contiguous = contig_heap();

    /* Do not dereference held or held_payload past this point. */
    CHECK(!was_freed(held),
          "teardown freed the pbuf struct the stack still holds (ref %d)",
          (int)held->ref);
    CHECK(!was_freed(held_payload),
          "teardown freed the QPL payload the stack still points into");

    total_processors = saved_tp;
}

/* count the buffers in a pbuf chain */
static int pbuf_chain_len(struct pbuf *p)
{
    int n = 0;
    for (; p != NULL; p = p->next) n++;
    return n;
}

/* Scenario 53: a ring-size backoff does not shrink later setups. */
static void scenario_ring_size_restore(void)
{
    rprintf("scenario_ring_size_restore\n");
    int saved_tp = total_processors;

    gve a = bring_up_to_cfg(0, 1);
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

/* Scenario 53b: real GCP GQI ring sizes on a 2 MiB contiguous heap: chunked RX
 * pages, no halving, traffic across the chunk boundary, clean reset. */
static void scenario_gqi_qpl_big_rings(void)
{
    rprintf("scenario_gqi_qpl_big_rings\n");
    int saved_tp = total_processors;
    sstring fmt = ss("GQI-QPL");
    g_desc_tx_entries = g_desc_rx_entries = 1024;
    g_desc_tx_pages = 512;
    g_desc_rx_pages = 1024;
    g_contig_rejects = 0;
    zero(g_op_count, sizeof(g_op_count));
    gve a = bring_up(0, 1);
    desc_model_reset();
    if (!CHECK_RUNNING(a)) {
        total_processors = saved_tp;
        return;
    }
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
    total_processors = saved_tp;
}

/* Scenario 53c: a setup command refused by the device is tried once, with no
 * smaller rings and no leak. */
static void scenario_setup_dev_status_error(void)
{
    rprintf("scenario_setup_dev_status_error\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,            GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0,                          GVE_ADMINQ_CREATE_RX_QUEUE },
        { 0,                          GVE_ADMINQ_REGISTER_PAGE_LIST },
        { 0,     GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0,     GVE_ADMINQ_CREATE_RX_QUEUE },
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

/* Scenario 54: fresh Toeplitz key on each RSS configuration, TCP/UDP v4/v6. */
static void scenario_rss_key_fresh(void)
{
    rprintf("scenario_rss_key_fresh\n");
    const u16 opts[] = { GVE_DEV_OPT_ID_RSS_CONFIG };
    gve a = bring_up_opts(opts, 1, 1);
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

/* Scenario 59: GQI RX fill across the u32 wrap. */
static void scenario_rx_fill_wrap(void)
{
    rprintf("scenario_rx_fill_wrap\n");
    gve adapter = make_adapter_gqi();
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

/* Concurrency scenarios (ThreadSanitizer build, real spinlocks). */
#ifdef GVE_HARNESS_SMP
#define CONC_NPROD    4
#define CONC_PERPROD  300

static gve          g_conc_adapter;
static struct pbuf *g_conc_tx_pkts[CONC_NPROD][CONC_PERPROD];

static void *conc_tx_producer(void *arg)
{
    long id = (long)arg;
    for (int i = 0; i < CONC_PERPROD; i++)
        g_conc_adapter->ndev.n.linkoutput(&g_conc_adapter->ndev.n, g_conc_tx_pkts[id][i]);
    return NULL;
}

/* Scenario C1: several producers on one queue (ring_mtx). */
static void scenario_conc_tx(void)
{
    rprintf("scenario_conc_tx\n");
    gve adapter = make_adapter_gqi();
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 4096);            /* holds all descs */
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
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

    CHECK(tx->head == (u32)total, "all %d packets written (head=%u)",
          total, tx->head);

    /* Cleanup is budgeted: loop until the ring is empty. */
    gqi_dev_tx_complete_all(adapter, tx);
    for (int guard = 0; tx->tail < (u32)total && guard < total + 16; guard++)
        run_tx_gqi_cleanup(tx);
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            pbuf_free(g_conc_tx_pkts[t][i]);
    CHECK(pbufs_live == live_before, "no pbuf leak across concurrent TX");
}

static gve_rx_queue g_conc_rx;
static void *conc_rx_service(void *arg)
{
    (void)arg;
    for (int i = 0; i < 50; i++)
        apply((thunk)&g_conc_rx->service);
    return NULL;
}

/* Scenario C2: two concurrent RX service runs deliver each packet once. */
static void scenario_conc_rx(void)
{
    rprintf("scenario_conc_rx\n");
    gve adapter = make_adapter_gqi();
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 256);
    adapter->num_queues = 1;
    g_conc_rx = rx;

    int delivered_before = rx_delivered;
    const int N = 200;
    for (int i = 0; i < N; i++)
        gqi_dev_rx_complete(rx, 100, 0);

    pthread_t a, b;
    pthread_create(&a, NULL, conc_rx_service, NULL);
    pthread_create(&b, NULL, conc_rx_service, NULL);
    pthread_join(a, NULL);
    pthread_join(b, NULL);

    CHECK(rx_delivered == delivered_before + N,
          "every completion delivered exactly once (%d of %d)",
          rx_delivered - delivered_before, N);
    CHECK(rx->tail == (u32)N, "tail consumed all completions (%u)", rx->tail);
    CHECK(rx->ctx_head == NULL, "no partial chain left after concurrent service");
}

/* Scenario C3: each thread transmits on its own queue. */
static gve g_conc_mq_adapter;
static void *conc_mq_producer(void *arg)
{
    long id = (long)arg;
    set_cpu((u32)id);                          /* this thread is CPU id */
    for (int i = 0; i < CONC_PERPROD; i++)
        g_conc_mq_adapter->ndev.n.linkoutput(&g_conc_mq_adapter->ndev.n, g_conc_tx_pkts[id][i]);
    return NULL;
}
static void scenario_conc_multiqueue(void)
{
    rprintf("scenario_conc_multiqueue\n");
    gve adapter = make_adapter_gqi();
    adapter->num_queues = CONC_NPROD;
    for (int q = 0; q < CONC_NPROD; q++) {
        make_tx_gqi(adapter, &adapter->tx[q], 4096);
        adapter->tx[q].event_counter_idx = 2 + q;
    }
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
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

    for (int q = 0; q < CONC_NPROD; q++) {
        gve_tx_queue tx = &adapter->tx[q];
        CHECK(tx->head == (u32)CONC_PERPROD,
              "queue %d got exactly its %d packets (head=%u)",
              q, CONC_PERPROD, tx->head);
        gqi_dev_tx_complete_all(adapter, tx);
        for (int g = 0; tx->tail < (u32)CONC_PERPROD && g < CONC_PERPROD + 16; g++)
            run_tx_gqi_cleanup(tx);
    }
    set_cpu(0);
    for (int t = 0; t < CONC_NPROD; t++)
        for (int i = 0; i < CONC_PERPROD; i++)
            pbuf_free(g_conc_tx_pkts[t][i]);
    CHECK(pbufs_live == live_before, "no leak across concurrent multi-queue TX");
}

/* Scenario C4: many reset requests give one reset. */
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
    gve a = bring_up(0, 1);
    g_conc_reset_adapter = a;
    u64 wd0 = watch_resets((thunk)&a->reset_handler);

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
/* Scenario C5: reset must not free RX rings while the service runs on another
 * CPU (it is held inside the stack while the reset starts). */
int  trap_call(void (*fn)(void *), void *arg);
void sleep_ms(int ms);

static gve g_cr_adapter;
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

/* Scenario C6: the same for GQI. */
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
    /* Wait for the service with a bound: a broken one can spin forever. */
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

/* Scenario C7: the link task must not run while a reset holds global_lock; the
 * holder's unlock runs it again. */
static void scenario_link_task_vs_reset(void)
{
    rprintf("scenario_link_task_vs_reset\n");
    gve a = bring_up(0, 1);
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

/* Scenario C8: down/up flap on two CPUs; the last report wins. */
static void flap_hook(void)
{
    gve a = (gve)g_life_netif->state;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;     /* device is up again */
    apply((thunk)&a->link_task);                      /* CPU 2: lock is taken */
}

static void scenario_link_flap_not_lost(void)
{
    rprintf("scenario_link_flap_not_lost\n");
    gve a = bring_up(0, 1);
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

/* Scenario C9: a link event between the reset's status read and unlock. */
static void reset_window_hook(void)
{
    gve a = (gve)g_life_netif->state;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->link_task);
}

static void scenario_link_event_in_reset_window(void)
{
    rprintf("scenario_link_event_in_reset_window\n");
    gve a = bring_up(0, 1);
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

/* Scenario C10: a link event during gve_setup's own link update. */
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
    gve a = bring_up_probe_only(0, 1);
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

/* Scenario 117: setup arms the interrupts while holding global_lock. */
static gve g_tu_a;
static u32 g_tu_total, g_tu_unlocked;
static void tu_db_hook(u64 offset, u32 val)
{
    if (val != GVE_IRQ_MASK)
        return;
    g_tu_total++;
    if (!__atomic_load_n(&g_tu_a->global_lock.w, __ATOMIC_RELAXED))
        g_tu_unlocked++;
}
static void scenario_setup_turnup_locked(void)
{
    rprintf("scenario_setup_turnup_locked\n");
    gve a = bring_up_probe_only(0, 2);
    g_tu_a = a;
    g_tu_total = g_tu_unlocked = 0;
    g_db_hook = tu_db_hook;
    boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
    g_db_hook = NULL;
    CHECK(ok, "setup completed");
    CHECK(g_tu_total == a->num_queues, "the turnup masked %u of %u TX queues",
          g_tu_total, a->num_queues);
    CHECK(g_tu_unlocked == 0, "%u interrupt arming writes ran without "
          "global_lock: a reset on another CPU could free what they read",
          g_tu_unlocked);
}

/* Scenario 118: a watchdog tick does nothing while global_lock is taken. */
static void scenario_watchdog_skips_when_locked(void)
{
    rprintf("scenario_watchdog_skips_when_locked\n");
    gve a = bring_up(0, 1);
    a->rx[0].first_interrupt = true;
    spin_lock(&a->global_lock);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->rx[0].first_interrupt, "a tick that met global_lock held "
          "ran its checks");
    spin_unlock(&a->global_lock);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(!a->rx[0].first_interrupt, "the next tick ran its checks");
    CHECK(!__atomic_load_n(&a->global_lock.w, __ATOMIC_RELAXED),
          "the tick left global_lock taken");
}

/* Scenario 119: queue creation must not re-initialise the queue locks. */
static void scenario_queue_locks_kept(void)
{
    rprintf("scenario_queue_locks_kept\n");
    gve b = bring_up(0, 1);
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
/* Scenario 66a: a send that passed the UP check before a reset tore the queues
 * down is kept in the software ring and sent after the reset. */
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
    CHECK(gve_setup_queues(a), "reset: queues again");
    atomic_test_and_set_bit(&a->flags, GVE_FLAG_DEVICE_RUNNING);
    gve_netif_set_up(&a->ndev.n, true);
    atomic_clear_bit(&a->flags, GVE_FLAG_ONGOING_RESET);
}

/* A send while ONGOING_RESET is still set must leave after the reset. */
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
    queue br = a->tx[0].br;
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
    r7_variant(0);
}

static void scenario_linkoutput_vs_teardown_gqi(void)
{
    rprintf("scenario_linkoutput_vs_teardown_gqi\n");
    gve a = bring_up(0, 1);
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
    CHECK(tx->head != 0 && queue_empty(tx->br),
          "the first drain after the reset sent the packet (head %d)",
          (int)tx->head);
    CHECK(p->ref == 1, "the sent packet was copied and the queue gave its "
          "reference back (ref %d)", (int)p->ref);
    gve_teardown_queues(a);
    CHECK(p->ref == 1, "teardown released the queue's reference, none is "
          "stuck in the software ring (ref %d)", (int)p->ref);
    pbuf_free(p);
}
#endif

/* Scenario 65: ring sizes 64 to 4096 in all four formats. */
static void scenario_ring_sizes(void)
{
    rprintf("scenario_ring_sizes\n");
    u16 sizes[] = { 64, 256, 1024, 4096 };
    for (unsigned s = 0; s < sizeof(sizes)/sizeof(sizes[0]); s++) {
        u16 n = sizes[s];

        /* GQI TX + RX. */
        {
            gve adapter = make_adapter_gqi();
            gve_tx_queue tx = &adapter->tx[0];
            gve_rx_queue rx = &adapter->rx[0];
            int live = pbufs_live;
            make_tx_gqi(adapter, tx, n);
            gve_setup_linkoutput(adapter, &adapter->ndev.n);
            struct pbuf *p = make_pkt(100);
            adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
            CHECK(tx->head >= 1, "GQI TX size %u: descriptor written", n);
            gqi_dev_tx_complete_all(adapter, tx);
            run_tx_gqi_cleanup(tx);
            pbuf_free(p);

            make_rx_gqi(adapter, rx, n);
            int d = rx_delivered;
            gqi_dev_rx_complete(rx, 100, 0);
            apply((thunk)&rx->service);
            CHECK(rx_delivered == d + 1, "GQI RX size %u: packet delivered", n);
            CHECK(pbufs_live == live, "GQI size %u: no leak (TX path)", n);
        }
    }
}

/* Scenario 63: the watchdog checks GVE_TX_MONITORED_QUEUES queues per tick. */
static void scenario_watchdog_rotation(void)
{
    rprintf("scenario_watchdog_rotation\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 8);
    CHECK(a->num_queues == 8, "8 queues for the rotation test (got %d)",
          a->num_queues);
    for (u32 q = 0; q < a->num_queues; q++)
        a->rx[q].first_interrupt = true;     /* avoid the no-interrupt reset */
    a->next_monitored_tx_qid = 0;
    u64 wd0 = watch_resets((thunk)&a->reset_handler);

    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->next_monitored_tx_qid == GVE_TX_MONITORED_QUEUES,
          "tick 1 advanced the cursor to %d (got %d)",
          GVE_TX_MONITORED_QUEUES, a->next_monitored_tx_qid);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(a->next_monitored_tx_qid == 0,
          "tick 2 wrapped the cursor back to 0 (got %d)",
          a->next_monitored_tx_qid);
    CHECK(g_resets == wd0, "healthy queues: no reset during rotation");
    total_processors = saved_tp;
}

/* Scenario 64: TX at slots 0..N-1, RX at N..2N-1, management at 2N.  Each TX
 * handler runs its own queue's drain. */
static void scenario_msix_layout(void)
{
    rprintf("scenario_msix_layout\n");
    int saved_tp = total_processors;
    g_msix_nslots = 0;
    gve a = bring_up(0, 4);
    u32 nq = a->num_queues;
    CHECK(nq == 4, "4 queues (got %d)", nq);
    CHECK(g_msix_nslots == (int)(2 * nq + 1),
          "2nq+1 MSI-X handlers installed, got %d", g_msix_nslots);
    CHECK(g_msix_slots[0] == (int)(2 * nq),
          "management IRQ at slot 2N=%d (got %d)", 2 * nq, g_msix_slots[0]);
    boolean all = true;
    for (u32 i = 0; i < 2 * nq; i++) {
        boolean found = false;
        for (int j = 1; j < g_msix_nslots; j++)
            if (g_msix_slots[j] == (int)i)
                found = true;
        if (!found)
            all = false;
    }
    CHECK(all, "each TX and RX queue has an MSI-X handler at its slot");
    for (u32 i = 0; i < nq; i++) {
        g_defer_bh = 1;
        sched_reset();
        apply(g_msix_handlers[i]);
        g_defer_bh = 0;
        CHECK(deferred_count((thunk)&a->tx[i].enqueue_task) == 1,
              "the handler of slot %d does not run TX queue %d", i, i);
        sched_reset();
    }
    total_processors = saved_tp;
}

/* Scenario 75: the GQI RX ring is clamped to the data slot count. */
static void scenario_gqi_slot_clamp(void)
{
    rprintf("scenario_gqi_slot_clamp\n");
    int saved_tp = total_processors;

    g_desc_rx_entries = 256;
    g_desc_rx_pages = 128;
    gve a = bring_up(0, 1);                    /* GQI-QPL */
    desc_model_reset();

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

/* Scenario 78: completed but unread GQI completions on an idle queue must not
 * count as stuck; the watchdog runs the cleanup. */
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

    u64 wd0 = watch_resets((thunk)&a->reset_handler);
    sched_reset();
    g_deferred_n = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    a->next_monitored_tx_qid = 0;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;

    CHECK(g_resets == wd0,
          "idle queue with %d completed-but-unretired packets counted as "
          "stuck (reset requests %d -> %d)", N, (int)wd0,
          (int)g_resets);
    CHECK(g_deferred_n == 1,
          "watchdog schedules one cleanup for the queue (got %d)",
          g_deferred_n);
    CHECK(tx->tail == 0,
          "async cleanup ran inline despite being deferred (tail %d)",
          (int)tx->tail);

    drain_deferred();
    CHECK(tx->tail == tx->head, "the deferred cleanup retired everything "
          "(tail %d head %d)", (int)tx->tail, (int)tx->head);

    /* a second tick finds an idle queue */
    a->next_monitored_tx_qid = 0;
    g_defer_bh = 1;
    g_defer_async = 1;
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    g_defer_async = 0;
    g_defer_bh = 0;
    CHECK(g_resets == wd0, "second tick: still no reset");
    CHECK(g_deferred_n == 0, "second tick: nothing to schedule");

    for (int i = 0; i < N; i++)
        pbuf_free(pk[i]);
    CHECK(pbufs_live == live_before, "no leak (idle gqi)");
    total_processors = saved_tp;
}

/* Scenario 80: after triggering a reset the watchdog must not read what the
 * reset frees (g_bh_hook plays the reset, trap_call() catches the fault). */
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

void (*g_dequeue_hook)(queue q);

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

/* Scenario 84: a stopped GQI queue: only descriptors past the device counter
 * are judged. */
static void gqi_stopped_variant(sstring what, u32 stale, boolean reset)
{
    gve a = bring_up(0, 1);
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
    u64 wd0 = watch_resets((thunk)&a->reset_handler);
    wd_tick_deferred(a);
    CHECK(sched_log_has((thunk)&tx->enqueue_task),
          "%s: the stopped queue with %d unread completions was not kicked",
          what, (int)done);
    CHECK((g_resets != wd0) == reset,
          "%s: %d completed and %d stale descriptors: reset requests %d -> %d, "
          "reset %s", what, (int)done, (int)(inflight - done), (int)wd0,
          (int)g_resets, reset ? ss("expected") : ss("not expected"));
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

/* Scenario 86: RX budget and self-queueing for GQI. */
static void scenario_rx_budget_gqi(void)
{
    rprintf("scenario_rx_budget_gqi\n");
    gve adapter = make_adapter_gqi();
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

/* Scenario 87: the descriptor page is zeroed before the device fills it. */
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
    CHECK(!a->rss_supported,
          "options the device never wrote were read from the page the driver "
          "handed over");
    if (CHECK_RUNNING(a))
        gve_teardown_queues(a);
    total_processors = saved_tp;
}

/* Scenario 88: release waits 500 x 20 ms; a page never released is kept. */
static void scenario_adminq_release_stuck(void)
{
    rprintf("scenario_adminq_release_stuck\n");
    gve a = bring_up_probe_only(0, 1);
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
    gve a = bring_up_probe_only(0, 1);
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

/* ---- Reset and admin queue: tear down, release (PFN 0, read back 0), register
 * a fresh page, configure again. */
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
    gve a = bring_up(0, 1);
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
    CHECK(a->num_queues == nq && a->tx[0].desc != NULL,
          "queues exist again with the same count");
    CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
          "DEVICE_RUNNING set after the reset");
    CHECK(!(a->flags & ((1ULL << GVE_FLAG_RESETTING) |
                        (1ULL << GVE_FLAG_ONGOING_RESET))),
          "the reset flags are clear");
    total_processors = saved_tp;
}

/* Scenario 90: a stuck release during reset: no further admin command. */
static void scenario_reset_adminq_release_stuck(void)
{
    rprintf("scenario_reset_adminq_release_stuck\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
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

/* Scenario 95: a reset on a dead adapter touches nothing. */
static void scenario_reset_on_dead_adapter(void)
{
    rprintf("scenario_reset_on_dead_adapter\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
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
    CHECK(gve_dead(a) && a->adminq == page && a->tx[0].desc != NULL,
          "the dead adapter is unchanged by the reset");
    CHECK(!a->dma_defer && !a->dma_deferred,
          "the dead-adapter exit left deferral state behind");
    total_processors = saved_tp;
}

/* Scenario 91: failures after the release free each admin queue page once. */
static void scenario_reset_adminq_failures(void)
{
    rprintf("scenario_reset_adminq_failures\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
        GVE_ADMINQ_CREATE_TX_QUEUE,
    };
    for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        /* acknowledged release of the new page, then a deliberate leak */
        for (int stuck = 0; stuck < 2; stuck++) {
            gve a = bring_up(0, 1);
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
    gve b = bring_up(0, 1);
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

/* After a stall: blocks held by the driver are freed only after the PFN-0
 * acknowledgement, exactly once, or never if it does not come. */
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
    0
};

/* Scenario 92: admin timeout during reset teardown, all formats. */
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

/* num_irq_dbs is the number of notify blocks, at setup and after a reset. */
static void scenario_cfg_irq_db_count(void)
{
    rprintf("scenario_cfg_irq_db_count\n");
    static const struct { u16 opt; int msix, ncpu, nq; } cases[] = {
        { 0, 3, 8, 1 },
        { 0, 5, 8, 2 },
        { 0, 5, 1, 1 },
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

/* Scenario 92b: admin timeout during the rebuild, all formats and commands. */
static void scenario_reset_rebuild_timeout(void)
{
    rprintf("scenario_reset_rebuild_timeout\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_CREATE_RX_QUEUE, GVE_ADMINQ_CREATE_TX_QUEUE,
        GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
    };
    for (unsigned f = 0; f < sizeof(g_reset_formats) / sizeof(g_reset_formats[0]); f++) {
        for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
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

/* Probe and setup with the recording heap, event log and scribbling device. */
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

/* Scenario 96: RSS timeout during reset fails the reset. */
static void scenario_reset_rss_timeout(void)
{
    rprintf("scenario_reset_rss_timeout\n");
    int saved_tp = total_processors;
    for (int stuck = 0; stuck < 2; stuck++) {
        const u16 opts[] = { 0, GVE_DEV_OPT_ID_RSS_CONFIG };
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
        CHECK(gve_dead(a), "stuck %d: a reset whose RSS command "
              "timed out leaves the adapter dead", stuck);
        int st = ev_first(EV_STALL, false, 0);
        CHECK(st >= 0 && g_nev < EV_MAX, "the device stalled on "
              "CONFIGURE_RSS (%d, %d events)", st, g_nev);
        check_deferred_blocks(a, 0, GVE_ADMINQ_CONFIGURE_RSS, stuck);
    }
    total_processors = saved_tp;
}

/* Scenario 97: packets the device may still use are not freed after a timed-out
 * destroy.  Returns the pbuf_free count for p and the first event index. */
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

/* Scenario 101: pbuf deferral allocation failures leak, and free the array. */
static void scenario_defer_pbufs_alloc_fail(void)
{
    rprintf("scenario_defer_pbufs_alloc_fail\n");
    gve a = bring_up(0, 1);
    heap saved = a->general;
    g_cfheap.alloc = cfheap_alloc;
    g_cfheap.dealloc = cfheap_dealloc;
    g_cfheap.pagesize = gh->pagesize;
    /* a dead admin queue: freeing is deferred */
    a->dma_defer = true;
    a->adminq_running = false;
    for (int fail = 0; fail < 4; fail++) {   /* 0: none, else the nth node */
        int base = pbufs_live;
        struct pbuf *arr[4] = { make_pkt(64), NULL, make_pkt(64), make_pkt(64) };
        struct pbuf *kept = fail == 0 ? NULL : arr[fail == 1 ? 0 : fail];
        a->general = &g_cfheap;
        g_cf_allocs = g_cf_frees = g_cf_seen = 0;
        g_cf_fail_nth = fail;
        gve_free_pbufs(a, arr, 4);
        gve_dma_deferred_done(a, true);      /* an acknowledged release */
        g_cf_fail_nth = 0;
        a->general = saved;
        CHECK(g_cf_allocs == g_cf_frees, "fail %d: the heap balance is %d "
              "allocations against %d frees", fail, g_cf_allocs, g_cf_frees);
        CHECK(!a->dma_deferred, "fail %d: the list is empty", fail);
        CHECK(pbufs_live == base + (kept ? 1 : 0),
              "fail %d: only the unrecorded pbuf is left (%d live)", fail,
              pbufs_live - base);
        if (kept) {
            CHECK(kept->ref == 1, "fail %d: that pbuf was leaked, not freed",
                  fail);
            pbuf_free(kept);
        }
    }

    /* recorded while the admin queue is dead, freed once at the release */
    struct pbuf *p = make_pkt(64);
    pbuf_ref(p);
    a->dma_defer = true;
    a->adminq_running = false;
    gve_free_pbufs(a, &p, 1);
    CHECK(p->ref == 2, "a pbuf was freed while deferring (%d)", p->ref);
    gve_dma_deferred_done(a, true);
    CHECK(p->ref == 1, "not freed once at the release (%d)", p->ref);
    /* a live admin queue: freed at once */
    a->adminq_running = true;
    pbuf_ref(p);
    gve_free_pbufs(a, &p, 1);
    CHECK(p->ref == 1 && !a->dma_deferred, "deferred by a healthy path (%d)",
          p->ref);
    a->dma_defer = false;
    pbuf_free(p);
}

/* Scenario 100: the admin command wait budget is about 10 s. */
static void scenario_adminq_wait_budget(void)
{
    rprintf("scenario_adminq_wait_budget\n");
    gve a = bring_up_probe_only(0, 1);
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

/* Scenario 98: admin timeout during gve_setup. */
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
        const u16 opts[] = { GVE_DEV_OPT_ID_RSS_CONFIG, 0 };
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


/* Scenario 99: admin timeout during probe. */
static void scenario_probe_timeout(void)
{
    rprintf("scenario_probe_timeout\n");
    int saved_tp = total_processors;
    static const u32 ops[] = {
        GVE_ADMINQ_DESCRIBE_DEVICE, GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY,
    };
    for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
        for (int stuck = 0; stuck < 2; stuck++) {
            g_desc_nopts = 0;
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

/* Scenario 93: a reset requested during a reset runs after it, a bounded number
 * of times. */
static void reset_hook_clear(void)
{
    g_dev_status &= ~GVE_DEVICE_STATUS_RESET;
}
static void reset_hook_raise(void)
{
    /* the link status read of the reset has been taken: a request arrives */
    g_dev_status |= GVE_DEVICE_STATUS_RESET;
    /* the device drops the bit after the next status read (the recheck) returned it */
    g_status_read_hook = reset_hook_clear;
}
static void scenario_reset_status_recheck(void)
{
    rprintf("scenario_reset_status_recheck\n");
    int saved_tp = total_processors;
    g_dev_status = 0;
    gve a = bring_up(0, 1);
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
    gve b = bring_up(0, 1);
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
    g_desc_nopts = 0;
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

/* Scenario 102: the model heaps refuse more than 2 MiB (mutant N55 needs it). */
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

/* Scenario 103: a timed-out setup command does not set setup_dev_err. */
static void scenario_setup_cmd_timeout(void)
{
    rprintf("scenario_setup_cmd_timeout\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_REGISTER_PAGE_LIST },
        { 0,                      GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0,                      GVE_ADMINQ_CREATE_RX_QUEUE },
        { 0, GVE_ADMINQ_CREATE_TX_QUEUE },
        { 0, GVE_ADMINQ_CREATE_RX_QUEUE },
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

/* Scenario 112: all queues are destroyed before page lists are unregistered, in
 * reset and failed setup, every format. */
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
        sstring fmt = ss("GQI-QPL");
        boolean qpl = (f == 0);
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
            firstu = opseq_first_unreg(0, true);
            CHECK(lastd >= 0, "%s nq %d: the rollback destroyed the queues",
                  fmt, nq);
            if (qpl)
                CHECK(firstu > lastd, "%s nq %d: the first "
                      "UNREGISTER_PAGE_LIST is at %d, the last queue destroy "
                      "at %d: queues must all go first", fmt, nq, firstu,
                      lastd);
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

/* Scenario 113: RSS table refused (c4): one retry with the key only, not after
 * a timeout. */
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
    const u16 opts[] = { GVE_DEV_OPT_ID_RSS_CONFIG, 0 };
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

/* Scenario 114: a late link task after a failed setup changes nothing. */
static void scenario_failed_setup_link_task(void)
{
    rprintf("scenario_failed_setup_link_task\n");
    static const u16 fmts[] = { 0 };
    for (unsigned f = 0; f < 1; f++) {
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

/* Scenario 115: page lists the device refuses to unregister are leaked. */
static void scenario_unregister_refused_leak(void)
{
    rprintf("scenario_unregister_refused_leak\n");
    static const u16 fmts[] = { 0 };
    for (unsigned f = 0; f < 1; f++) {
        sstring fmt = ss("GQI-QPL");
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
        CHECK(leaked >= nq + 1, "%s rollback: %d blocks leaked, want at "
              "least %u", fmt, (int)leaked, nq + 1);
    }
}

/* Scenario 116: GQI-QPL queue count and rings follow max_registered_pages. */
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

/* Scenario 108 (N108): a GQI RX interrupt before NETIF_FLAG_UP during a reset
 * is not acked; turnup must run the service. */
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

    /* The first tick only consumes first_interrupt. */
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

/* PROBE, asserts nothing: prints whether a GQI ring drained while allocations
 * fail can stall. */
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

/* Scenario 104: teardown commands refused during a reset are not timeouts: the
 * reset completes and nothing leaks. */
static void scenario_reset_refused_teardown(void)
{
    rprintf("scenario_reset_refused_teardown\n");
    static const struct { u16 opt; u32 op; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_UNREGISTER_PAGE_LIST },
        { 0,                      GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES },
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
            void *desc = b->tx[0].desc;
            g_status_op = cases[k].op;
            g_status_val = g_refusals[si];
            reset_logged(b);
            g_status_op = 0;
            int iz = ev_first(EV_PFN_W, false, 0);
            reset_knobs_clear();
            CHECK(iz >= 0, "case %u: the reset released the admin queue", c);
            int fe = ev_first_free(ec), fi = ev_first_free(irq),
                fd = ev_first_free(desc);
            /* DECONFIGURE is refused in every case (an unregister refusal
             * leads to it): the TX ring goes before the release, what the
             * device resources hold only after it */
            CHECK(fd >= 0 && fd < iz, "case %u: the TX ring was freed at index "
                  "%d, the release is at %d", c, fd, iz);
            CHECK(fe > iz && fi > iz, "case %u: the device resources were "
                  "freed at index %d %d, the release is at %d", c, fe, fi, iz);
            CHECK(b->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
                  "case %u: the reset with the record heap completed", c);
        }
    }
    total_processors = saved_tp;
}

/* Probe with op refused; returns success and counts leaked blocks. */
static boolean probe_refused(u32 op, s32 status, int hold, u64 *leak)
{
    g_desc_nopts = 0;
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

/* Scenario 105: refusals before the queues exist. */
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

/* Scenario 106: a refusal after a page list was registered unregisters it. */
static void scenario_setup_refused_after_register(void)
{
    rprintf("scenario_setup_refused_after_register\n");
    static const struct { u16 opt; u32 op; u32 skip; } cases[] = {
        { 0 /* GQI-QPL */,        GVE_ADMINQ_CREATE_TX_QUEUE,     0 },
        { 0,                      GVE_ADMINQ_REGISTER_PAGE_LIST,  1 },
        { 0,                      GVE_ADMINQ_CREATE_RX_QUEUE,     0 },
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

/* Scenario 107: a slow release is waited for on every release path. */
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
    gve s = bring_up(0, 1);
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
    gve b = bring_up_probe_only(0, 1);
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
        u32 head0 = a->tx[q].head;
        struct pbuf *p = make_pkt(100);
        set_cpu(q);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        set_cpu(0);
        u32 head1 = a->tx[q].head;
        CHECK(head1 == head0 + 1, "%s round %d queue %u: the TX "
              "packet was accepted (head %d -> %d)", what, round, q,
              (int)head0, (int)head1);
        gqi_dev_tx_complete_all(a, &a->tx[q]);
        run_tx_gqi_cleanup(&a->tx[q]);
        CHECK(p->ref == 1, "%s round %d queue %u: the driver gave its "
              "reference back after the completion (%d)", what, round, q,
              p->ref);
        pbuf_free(p);

        /* RX */
        int d0 = rx_delivered;
        gve_rx_queue rx = &a->rx[q];
        gqi_rx_cursor = 0;
        gqi_dev_in_packet = false;
        gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
        CHECK(rx_delivered == d0 + 1, "%s round %d queue %u: the RX packet "
              "was delivered", what, round, q);
    }
}

/* Scenario 108: all formats with 1, 2 and 4 queue pairs: setup, traffic,
 * reset, traffic, teardown with nothing left. */
static void scenario_format_queue_matrix(void)
{
    rprintf("scenario_format_queue_matrix\n");
    static const int nqs[] = { 1, 2, 4 };
    int saved_tp = total_processors;
    for (unsigned f = 0; f < N_FORMATS; f++) {
        sstring fmt = ss("GQI-QPL");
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

    total_processors = saved_tp;
}

/* Scenario 109: timed-out destroy with packets outstanding, every format. */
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

/* Scenario 110: unknown DEVICE_STATUS bits (0x4 seen on hardware) are ignored. */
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
        gve a = bring_up(0, 1);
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

/* The stack chains pbufs behind an in-place one (tcp_receive does that when a
 * hole is filled) and frees only the head. */
static struct pbuf *g_chain_got[4];
static int g_chain_n, g_chain_stale;
static void chain_input_hook(struct pbuf *p)
{
    if (p->next)
        g_chain_stale++;
    if (g_chain_n < 4)
        g_chain_got[g_chain_n++] = p;
}

static void scenario_rx_chain_reuse(void)
{
    rprintf("scenario_rx_chain_reuse\n");
    for (int ram_tail = 0; ram_tail < 2; ram_tail++) {
        gve a = make_adapter_gqi();
        gve_rx_queue rx = &a->rx[0];
        make_rx_gqi(a, rx, 64);
        int live0 = pbufs_live;
        g_chain_n = g_chain_stale = 0;
        g_input_hook = chain_input_hook;
        g_input_hold = 1;
        gqi_dev_rx_complete(rx, 100, 0);
        if (!ram_tail)
            gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
        g_input_hold = 0;
        CHECK(g_chain_n == 2 - ram_tail, "packets delivered (%d)", g_chain_n);
        struct pbuf *head = g_chain_got[0];
        struct pbuf *tail = ram_tail ? make_pkt(100) : g_chain_got[1];
        CHECK(head == H_RXPB(rx, 0), "the head is in place");
        pbuf_cat(head, tail);
        pbuf_free(head);
        for (int i = 0; i < 3 * 64; i++) {
            gqi_dev_rx_complete(rx, 100, 0);
            apply((thunk)&rx->service);
        }
        g_input_hook = NULL;
        CHECK(g_chain_stale == 0, "ram_tail %d: %d packets delivered with the "
              "chain of an earlier packet attached", ram_tail, g_chain_stale);
        if (ram_tail)
            CHECK(pbufs_live == live0, "the chained pbuf was never freed "
                  "(%d live, %d before)", pbufs_live, live0);
        else
            CHECK(H_RXPB(rx, 1)->ref == 1, "the chained pool pbuf never came "
                  "back (ref %d)", (int)H_RXPB(rx, 1)->ref);
    }
}

/* Chains still there at teardown: the head has a higher index than the pool
 * pbuf behind it, which has a chain of its own. */
static void scenario_rx_chain_teardown(void)
{
    rprintf("scenario_rx_chain_teardown\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    gve_rx_queue rx = &a->rx[0];
    void *pool = rx->pbufs;
    int live0 = pbufs_live;
    g_chain_n = 0;
    g_input_hook = chain_input_hook;
    g_input_hold = 1;
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    for (int i = 0; i < 4; i++)
        gqi_dev_rx_complete(rx, 100, 0);
    apply((thunk)&rx->service);
    g_input_hold = 0;
    g_input_hook = NULL;
    CHECK(g_chain_n == 4, "packets delivered (%d)", g_chain_n);
    pbuf_cat(g_chain_got[1], make_pkt(100));
    pbuf_cat(g_chain_got[2], g_chain_got[1]);
    pbuf_cat(g_chain_got[3], g_chain_got[2]);
    pbuf_free(g_chain_got[0]);
    pbuf_free(g_chain_got[3]);
    g_rec_nfrees = 0;
    a->general = record_heap();
    gve_teardown_queues(a);
    a->general = gh;
    CHECK(was_freed(pool), "the pool of a queue whose buffers are all released "
          "was leaked");
    CHECK(pbufs_live == live0, "a chained pbuf was never freed (%d live, %d "
          "before)", pbufs_live, live0);
    total_processors = saved_tp;
}

/* An RX service queued by queue 0's interrupt runs on another CPU while setup
 * retries with smaller rings. */
static int g_retry_phase, g_retry_fault;
static void retry_service(void *arg)
{
    apply((thunk)&((gve_rx_queue)arg)->service);
}
static u64 retry_alloc(struct heap *h, bytes b)
{
    gve a = g_life_netif ? g_life_netif->state : NULL;
    if (a && g_retry_phase == 0 && a->num_queues == 2 && a->rx[0].desc &&
        a->rx[0].head != 0) {
        g_retry_phase = 1;
        a->event_counters[a->rx[0].event_counter_idx] = htobe32(1);
        g_defer_bh = 1;
        apply((thunk)&a->rx[0].irq_handler);
        g_defer_bh = 0;
        if (deferred_count((thunk)&a->rx[0].service) == 1)
            g_retry_phase = 2;
        return INVALID_PHYSICAL;
    }
    if (g_retry_phase == 2 && !a->rx[0].desc) {
        g_retry_phase = 3;
        g_retry_fault = trap_call(retry_service, &a->rx[0]);
        if (g_retry_fault)      /* the trap left the lock taken */
            spin_lock_init(&a->rx[0].service_lock);
        a->event_counters[a->rx[0].event_counter_idx] = 0;
    }
    return gh->alloc(gh, b);
}
static void retry_dealloc(struct heap *h, u64 x, bytes b) { gh->dealloc(gh, x, b); }

static void scenario_setup_retry_service(void)
{
    rprintf("scenario_setup_retry_service\n");
    int saved_tp = total_processors;
    static struct heap hp;
    hp.alloc = retry_alloc;
    hp.dealloc = retry_dealloc;
    hp.pagesize = gh->pagesize;
    g_retry_phase = g_retry_fault = 0;
    sched_reset();
    g_contig_override = &hp;
    gve a = bring_up(0, 2);
    g_contig_override = NULL;
    CHECK(g_retry_phase == 3, "the interrupt came on a live queue 0 and the "
          "service ran during the retry (phase %d)", g_retry_phase);
    CHECK(!g_retry_fault, "the RX service dereferenced a queue that the setup "
          "rollback had freed");
    CHECK_RUNNING(a);
    sched_reset();
    total_processors = saved_tp;
}

/* The netif can be up while the adapter has no queues: the RX service must
 * not look at them. */
static void scenario_service_needs_queues(void)
{
    rprintf("scenario_service_needs_queues\n");
    gve a = make_adapter_gqi();
    gve_rx_queue rx = &a->rx[0];
    make_rx_gqi(a, rx, 64);
    gqi_dev_rx_complete(rx, 100, 0);
    a->flags = 0;
    apply((thunk)&rx->service);
    CHECK(rx->tail == 0, "GQI: the service ran on an adapter that is not "
          "running");
    a->flags = 1ULL << GVE_FLAG_DEVICE_RUNNING;
    apply((thunk)&rx->service);
    CHECK(rx->tail == 1, "GQI: the service runs once the adapter does");
}

/* The device refuses to destroy a queue in a reset: its rings must not be
 * given back before the admin queue release. */
static void scenario_destroy_refused(void)
{
    rprintf("scenario_destroy_refused\n");
    int saved_tp = total_processors;
    static const u32 ops[] = { GVE_ADMINQ_DESTROY_RX_QUEUE,
                               GVE_ADMINQ_DESTROY_TX_QUEUE };
    for (int k = 0; k < 2; k++) {
        gve a = bring_up_rec(0, 1);
        void *ring = k ? (void *)a->tx[0].desc : (void *)a->rx[0].desc;
        g_status_op = ops[k];
        g_status_val = g_refusals[1];
        g_status_hits = 0;
        g_pfn_hold = 1;
        reset_logged(a);
        int hits = g_status_hits;
        reset_knobs_clear();
        CHECK(hits >= 1, "op %u: the destroy was refused", ops[k]);
        int fr = -1;
        for (int i = 0; i < g_nev; i++)
            if (g_ev[i].type == EV_FREE && g_ev[i].val == u64_from_pointer(ring))
                fr = i;
        int ack = ev_first(EV_PFN_ACK, true, 0);
        CHECK(ack >= 0, "op %u: the release was acknowledged", ops[k]);
        CHECK(fr < 0 || fr > ack, "op %u: the ring of a queue the device "
              "refused to destroy was freed at event %d, the release was "
              "acknowledged at %d", ops[k], fr, ack);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
              "op %u: the reset rebuilt the adapter", ops[k]);
    }
    total_processors = saved_tp;
}

/* The descriptors of a chained packet, segments of different lengths. */
static void scenario_gqi_seg_desc(void)
{
    rprintf("scenario_gqi_seg_desc\n");
    gve a = make_adapter_gqi();
    gve_tx_queue tx = &a->tx[0];
    make_tx_gqi(a, tx, 256);
    gve_setup_linkoutput(a, &a->ndev.n);
    static const u16 len[] = { 200, 150, 100 };
    struct pbuf *p = 0, **link = &p;
    for (int i = 0; i < 3; i++) {
        struct pbuf *q = make_pkt(len[i]);
        for (int k = 0; k < len[i]; k++)
            ((u8 *)q->payload)[k] = (u8)(i + k);
        *link = q;
        link = &q->next;
    }
    p->tot_len = 450;
    a->ndev.n.linkoutput(&a->ndev.n, p);
    CHECK(tx->desc[0].pkt.type_flags == GVE_TXD_STD, "packet descriptor type");
    CHECK(tx->desc[0].pkt.desc_cnt == 3, "descriptor count %d",
          tx->desc[0].pkt.desc_cnt);
    CHECK(be16toh(tx->desc[0].pkt.len) == 450, "packet length %d",
          be16toh(tx->desc[0].pkt.len));
    u32 off = 0;
    for (int i = 0; i < 3; i++) {
        u64 got = be64toh(i ? tx->desc[i].seg.seg_addr : tx->desc[i].pkt.seg_addr);
        u16 slen = be16toh(i ? tx->desc[i].seg.seg_len : tx->desc[i].pkt.seg_len);
        CHECK(got == off, "segment %d at offset %d, want %d", i, (int)got, off);
        CHECK(slen == len[i], "segment %d length %d", i, slen);
        CHECK(!i || tx->desc[i].seg.type_flags == GVE_TXD_SEG,
              "segment %d type", i);
        int bad = 0;
        for (int k = 0; k < len[i]; k++)
            bad += ((u8 *)tx->qpl_base)[off + k] != (u8)(i + k);
        CHECK(bad == 0, "segment %d: %d bytes not copied", i, bad);
        off += pad(len[i], GVE_TX_PAD);
    }
    gqi_dev_tx_complete_all(a, tx);
    run_tx_gqi_cleanup(tx);
    pbuf_free(p);
}

/* A cleanup that runs out of budget queues another run. */
static void scenario_tx_cleanup_continues(void)
{
    rprintf("scenario_tx_cleanup_continues\n");
    gve a = make_adapter_gqi();
    gve_tx_queue tx = &a->tx[0];
    make_tx_gqi(a, tx, 256);
    gve_setup_linkoutput(a, &a->ndev.n);
    static struct pbuf *pk[200];
    for (int i = 0; i < 200; i++) {
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    gqi_dev_tx_complete_all(a, tx);
    sched_reset();
    g_defer_async = 1;
    apply((thunk)&tx->enqueue_task);
    CHECK(tx->tail == GVE_TX_CLEAN_BUDGET, "one run retires %d (%d)",
          GVE_TX_CLEAN_BUDGET, (int)tx->tail);
    CHECK(deferred_count((thunk)&tx->enqueue_task) == 1,
          "a run with completions left queues another");
    drain_deferred();
    CHECK(tx->tail == tx->head, "all retired (%d of %d)", (int)tx->tail,
          (int)tx->head);
    for (int i = 0; i < 200; i++) {
        g_defer_async = 0;
        pbuf_free(pk[i]);
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    /* the same when the cleanup runs inline in linkoutput */
    gqi_dev_tx_complete_all(a, tx);
    sched_reset();
    g_defer_async = 1;
    struct pbuf *p = make_pkt(64);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    CHECK(deferred_count((thunk)&tx->enqueue_task) == 1,
          "an inline cleanup with completions left queues a run");
    drain_deferred();
    g_defer_async = 0;
    CHECK(tx->tail == 400, "the queued run retired the rest (%d)",
          (int)tx->tail);
    gqi_dev_tx_complete_all(a, tx);
    run_tx_gqi_cleanup(tx);
    for (int i = 0; i < 200; i++)
        pbuf_free(pk[i]);
    pbuf_free(p);
}

/* A burst larger than the ring, then no more sends: with a device that
 * completes at once, one watchdog tick drains the software ring. */
static gve_tx_queue g_backlog_tx;
static void backlog_db_hook(u64 offset, u32 val)
{
    gqi_dev_tx_complete_all(g_backlog_tx->adapter, g_backlog_tx);
}
static void scenario_tx_backlog_drains(void)
{
    rprintf("scenario_tx_backlog_drains\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    gve_tx_queue tx = &a->tx[0];
    enum { N = 1000 };
    static struct pbuf *pk[N];
    for (int i = 0; i < N; i++) {
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    CHECK(!queue_empty(tx->br), "the burst overflowed the ring");
    g_backlog_tx = tx;
    g_db_hook = backlog_db_hook;
    gqi_dev_tx_complete_all(a, tx);
    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    CHECK(queue_empty(tx->br), "%d packets still in the software ring",
          (int)queue_length(tx->br));
    g_db_hook = NULL;
    while (!queue_empty(tx->br) || tx->tail != tx->head) {
        gqi_dev_tx_complete_all(a, tx);
        run_tx_gqi_cleanup(tx);
    }
    for (int i = 0; i < N; i++)
        pbuf_free(pk[i]);
    total_processors = saved_tp;
}

/* A failed reset reports the link down. */
static void scenario_failed_reset_link_down(void)
{
    rprintf("scenario_failed_reset_link_down\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    struct netif *nif = &a->ndev.n;
    g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    apply((thunk)&a->mgmt_irq_handler);
    CHECK(nif->flags & NETIF_FLAG_LINK_UP, "the link is up");
    g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
    gve_trigger_reset(a);
    g_adminq_fail_op = 0;
    g_dev_status = 0;
    CHECK(!(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)), "the reset failed");
    CHECK(!(nif->flags & NETIF_FLAG_LINK_UP),
          "the link is still reported up after a failed reset");
    total_processors = saved_tp;
}

/* Device options with a required feature or too short are not used; longer
 * ones are. */
static boolean option_used(gve a, u16 id)
{
    switch (id) {
    default:
        return a->rss_supported;
    }
}
static void scenario_option_checks(void)
{
    rprintf("scenario_option_checks\n");
    static const u16 ids[] = { GVE_DEV_OPT_ID_RSS_CONFIG };
    static const struct { u32 mask; int adj; boolean used; } v[] = {
        { 0, 0, true }, { 1, 0, false }, { 0, -1, false }, { 0, 4, true },
    };
    for (int i = 0; i < (int)(sizeof(ids) / sizeof(ids[0])); i++) {
        u16 id = ids[i];
        for (int k = 0; k < 4; k++) {
            desc_model_reset();
            g_desc_opt_mask = v[k].mask;
            g_desc_opt_len_adj = desc_opt_len(id) ? v[k].adj : 0;
            if (v[k].adj < 0 && !desc_opt_len(id))
                continue;
            gve a = negotiate(&id, 1);
            CHECK(option_used(a, id) == v[k].used,
                  "option 0x%x, mask %u, length %d: used %d", id, v[k].mask,
                  desc_opt_len(id) + v[k].adj, option_used(a, id));
        }
    }
    desc_model_reset();
}

static u32 g_bell;
static void bell_hook(u64 offset, u32 val) { g_bell = val; }

/* GQI doorbells are big-endian free-running counts. */
static void scenario_doorbell_format(void)
{
    rprintf("scenario_doorbell_format\n");
    gve adapter = make_adapter_gqi();
    gve_tx_queue tx = &adapter->tx[0];
    make_tx_gqi(adapter, tx, 256);
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    g_db_hook = bell_hook;
    tx->irq_armed = true;   /* only the ring doorbell is written */
    struct pbuf *p = make_pkt(100);
    adapter->ndev.n.linkoutput(&adapter->ndev.n, p);
    CHECK(tx->head == 1 && g_bell == htobe32(1), "TX doorbell 0x%x", g_bell);
    gqi_dev_tx_complete_all(adapter, tx);
    run_tx_gqi_cleanup(tx);
    pbuf_free(p);
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    g_db_hook = NULL;
    CHECK(rx->head == 64 && g_bell == htobe32(64), "RX doorbell 0x%x", g_bell);
}

/* TX descriptor checksum fields stay zero (no offload). */
static void scenario_no_csum_offload(void)
{
    rprintf("scenario_no_csum_offload\n");
    gve adapter = make_adapter_gqi();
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

/* A frame split over several buffers is reassembled with the right length:
 * only the first buffer is padded. */
static void scenario_rx_fixed_buffer_split(void)
{
    rprintf("scenario_rx_fixed_buffer_split\n");
    const u16 full = PAGESIZE / 2;
    const u16 tail = 808;
    const u32 expect = (u32)(full - GVE_RX_PADDING) + 2 * full + tail;
    gve adapter = make_adapter_gqi();
    gve_rx_queue rx = &adapter->rx[0];
    make_rx_gqi(adapter, rx, 64);
    g_input_hold = 1; g_last_input = NULL;
    gqi_dev_rx_complete(rx, full - GVE_RX_PADDING, GVE_RXF_PKT_CONT);
    gqi_dev_rx_complete(rx, full, GVE_RXF_PKT_CONT);
    gqi_dev_rx_complete(rx, full, GVE_RXF_PKT_CONT);
    gqi_dev_rx_complete(rx, tail, 0);
    apply((thunk)&rx->service);
    g_input_hold = 0;
    CHECK(g_last_input_totlen == expect, "split reassembled to %u, got %u",
          expect, g_last_input_totlen);
    CHECK(pbuf_chain_len(g_last_input) == 4, "chain has 4 buffers");
    if (g_last_input) pbuf_free(g_last_input);
}

/* ---- TX completion interrupt ----
 * The device works after the doorbell, never inside it: it completes what it
 * holds when the test says so, and interrupts only if armed. */

static void h_complete(gve a, u32 q)
{
        gqi_dev_tx_complete_all(a, &a->tx[q]);
}
static queue h_br(gve a)
{
    return a->tx[0].br;
}
static thunk h_enqueue_task(gve a)
{
    return (thunk)&a->tx[0].enqueue_task;
}
static boolean h_tx_irq(gve a)
{
    if (!g_irq_armed[0])
        return false;
    apply(g_msix_handlers[0]);
    return true;
}

#define H_TXN 1000
static struct pbuf *g_txp[H_TXN];
static void h_send(gve a)
{
    for (int i = 0; i < H_TXN; i++) {
        g_txp[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, g_txp[i]);
    }
}
static gve h_tx_bring_up(u16 opt)
{
    gve a = bring_up(opt, 1);
    g_irq_writes[0] = 0;
    return a;
}
/* Retire what is left and drop the test's references. */
static void h_tx_finish(gve a)
{
    for (int i = 0; i < 20; i++) {
        h_complete(a, 0);
        apply(h_enqueue_task(a));
    }
    for (int i = 0; i < H_TXN; i++)
        pbuf_free(g_txp[i]);
}
/* Completions and interrupts until the software ring is empty.  Returns the
 * number of interrupts. */
static int h_irq_loop(gve a, int f)
{
    int irqs = 0;
    for (int i = 0; i < 100 && !queue_empty(h_br(a)); i++) {
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        h_complete(a, 0);
        if (h_tx_irq(a)) {
            irqs++;
            CHECK(!g_irq_armed[0], "format %d: the interrupt stays unmasked "
                  "after it fired", f);
        }
        drain_deferred();
        g_defer_bh = g_defer_async = 0;
    }
    return irqs;
}

/* More packets than the ring holds, then silence: completion interrupts alone
 * send the rest. */
static void scenario_tx_irq_drains(void)
{
    rprintf("scenario_tx_irq_drains\n");
    static const u16 fmts[] = { 0 };
    int saved_tp = total_processors;
    for (int f = 0; f < (int)(sizeof(fmts) / sizeof(fmts[0])); f++) {
        gve a = h_tx_bring_up(fmts[f]);
        int live0 = pbufs_live;
        struct pbuf *one = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, one);
        h_complete(a, 0);
        apply(h_enqueue_task(a));
        CHECK(g_irq_writes[0] == 0 && g_irq_armed[0], "format %d: %u interrupt "
              "writes for one packet", f, g_irq_writes[0]);
        h_send(a);
        CHECK(!queue_empty(h_br(a)), "format %d: the ring overflowed", f);
        CHECK(g_irq_armed[0], "format %d: not armed with packets waiting", f);
        int irqs = h_irq_loop(a, f);
        CHECK(queue_empty(h_br(a)), "format %d: %d packets wait after %d "
              "interrupts", f, (int)queue_length(h_br(a)), irqs);
        CHECK(irqs > 0 && g_irq_armed[0], "format %d: %d interrupts, armed "
              "%d", f, irqs, g_irq_armed[0]);
        h_tx_finish(a);
        pbuf_free(one);
        CHECK(pbufs_live == live0, "format %d: pbufs leaked (%d)", f,
              pbufs_live - live0);
    }
    total_processors = saved_tp;
}

/* Every time, the device completes just before the arming takes effect, so no
 * interrupt follows. */
static gve g_race_a;
static void h_race_hook(u32 n)
{
    if (n == 0)
        h_complete(g_race_a, 0);
}
static void scenario_tx_irq_race(void)
{
    rprintf("scenario_tx_irq_race\n");
    static const u16 fmts[] = { 0 };
    int saved_tp = total_processors;
    for (int f = 0; f < (int)(sizeof(fmts) / sizeof(fmts[0])); f++) {
        gve a = h_tx_bring_up(fmts[f]);
        h_send(a);
        CHECK(!queue_empty(h_br(a)) && g_irq_armed[0],
              "format %d: packets waiting and armed", f);
        g_race_a = a;
        g_irq_arm_hook = h_race_hook;
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        h_complete(a, 0);
        CHECK(h_tx_irq(a), "format %d: first interrupt", f);
        drain_deferred();
        g_defer_bh = g_defer_async = 0;
        g_irq_arm_hook = 0;
        CHECK(queue_empty(h_br(a)), "format %d: %d packets wait: a completion "
              "that came before the arming was missed", f,
              (int)queue_length(h_br(a)));
        h_tx_finish(a);
    }
    total_processors = saved_tp;
}

/* A sender on another CPU fills the ring between the link update of setup and
 * the turnup's mask write. */
static gve g_tm_a;
static boolean g_tm_sent;
static void h_tm_hook(u32 n)
{
    if (n == 0 && !g_tm_sent) {
        g_tm_sent = true;
        h_send(g_tm_a);
    }
}
static void scenario_tx_irq_turnup_mask(void)
{
    rprintf("scenario_tx_irq_turnup_mask\n");
    int saved_tp = total_processors;
    gve a = bring_up_probe_only(0, 1);
    g_tm_a = a;
    g_tm_sent = false;
    g_irq_mask_hook = h_tm_hook;
    boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
    g_irq_mask_hook = 0;
    CHECK(ok && g_tm_sent, "setup masked the TX interrupt");
    CHECK(!queue_empty(h_br(a)), "the ring overflowed during the turnup");
    h_irq_loop(a, 0);
    CHECK(queue_empty(h_br(a)), "%d packets wait: the turnup mask undid the "
          "arming", (int)queue_length(h_br(a)));
    h_tx_finish(a);
    total_processors = saved_tp;
}

/* A flag the stack sets on an in-place pbuf (0x20 is PBUF_FLAG_TCP_FIN) must
 * not come back with a later packet. */
static int g_flagged;
static void h_flags_input(struct pbuf *p)
{
    if (p->flags & 0x20)
        g_flagged++;
}
static void scenario_rx_stale_flags(void)
{
    rprintf("scenario_rx_stale_flags\n");
    gve a = make_adapter_gqi();
    gve_rx_queue rx = &a->rx[0];
    make_rx_gqi(a, rx, 64);
    g_input_hold = 1;
    gqi_dev_rx_complete(rx, 100, 0);
    apply((thunk)&rx->service);
    g_input_hold = 0;
    CHECK(g_last_input == H_RXPB(rx, 0), "delivered in place");
    g_last_input->flags |= 0x20;
    pbuf_free(g_last_input);
    g_flagged = 0;
    g_input_hook = h_flags_input;
    for (int i = 0; i < 3 * 64; i++) {
        gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
    }
    g_input_hook = 0;
    CHECK(g_flagged == 0, "%d of 192 packets were delivered with the flag of "
          "an earlier packet", g_flagged);
}

/* The device requests a reset right after setup has set DEVICE_RUNNING, and
 * that reset fails (mode 2). */
static int g_sf_mode, g_sf_ran;
void __real_register_timer(timerqueue tq, timer t, clock_id id,
                           timestamp val, boolean absolute,
                           timestamp interval, timer_handler n);
void __wrap_register_timer(timerqueue tq, timer t, clock_id id,
                           timestamp val, boolean absolute,
                           timestamp interval, timer_handler n)
{
    if (g_sf_mode) {
        gve a = g_life_netif->state;
        g_sf_ran = 1;
        g_dev_status = GVE_DEVICE_STATUS_RESET;
        if (g_sf_mode == 2)
            g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
        apply((thunk)&a->mgmt_irq_handler);
        g_adminq_fail_op = 0;
        g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    }
    __real_register_timer(tq, t, id, val, absolute, interval, n);
}
static void h_sf_bring_up(void *arg) { bring_up(0, 1); }
static void scenario_setup_failed_reset(void)
{
    rprintf("scenario_setup_failed_reset\n");
    int saved_tp = total_processors;
    for (int mode = 1; mode < 3; mode++) {
        g_sf_mode = mode;
        g_sf_ran = 0;
        int fault = trap_call(h_sf_bring_up, 0);
        g_sf_mode = 0;
        g_dev_status = 0;
        gve a = g_life_netif->state;
        CHECK(g_sf_ran, "mode %d: the reset ran inside setup", mode);
        CHECK(!fault, "mode %d: setup dereferenced what the failed reset had "
              "freed", mode);
        if (fault)
            spin_lock_init(&a->global_lock);
        else if (mode == 1)
            CHECK(!gve_dead(a), "control: the reset worked");
        else
            CHECK(gve_dead(a) && !(a->ndev.n.flags & NETIF_FLAG_LINK_UP),
                  "mode 2: dead %d, link flag 0x%x", gve_dead(a),
                  a->ndev.n.flags & NETIF_FLAG_LINK_UP);
        reset_knobs_clear();
    }
    total_processors = saved_tp;
}

/* The formats of this tree. */
static const u16 o_fmts[] = { 0,
#ifdef GVE_DEV_OPT_ID_GQI_RDA
    GVE_DEV_OPT_ID_GQI_RDA,
#endif
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    GVE_DEV_OPT_ID_DQO_RDA,
#endif
#ifdef GVE_DEV_OPT_ID_DQO_QPL
    GVE_DEV_OPT_ID_DQO_QPL,
#endif
};
#define O_NFMT ((int)(sizeof(o_fmts) / sizeof(o_fmts[0])))

/* A device that sends one packet at a time.  Each packet carries its sequence
 * number; o_late counts those that leave behind a later one. */
static u32 o_fetch, o_cq, o_next, o_top;
static int o_sent, o_late;

static void o_wire(u32 seq)
{
    if (seq < o_top)
        o_late++;
    else
        o_top = seq + 1;
    o_sent++;
}

static void o_step(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        u32 size = tx->mask + 1;
        while (o_fetch != tx->head) {
            struct gve_tx_pkt_desc_dqo *d = &tx->desc[o_fetch++ & tx->mask];
            if ((d->dtype_flags & 0x1f) != GVE_DQO_TX_DTYPE_PKT)
                continue;
            o_wire(*(u32 *)pointer_from_u64(d->buf_addr));
            while (!(d->dtype_flags & GVE_DQO_TX_EOP))
                d = &tx->desc[o_fetch++ & tx->mask];
            u32 n = o_cq++;
            struct gve_tx_compl_desc_dqo *c = &tx->compl[n & tx->mask];
            c->completion_tag = d->compl_tag;
            c->id_type_gen =
                (GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
                (((n / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT);
            return;
        }
        return;
    }
#endif
    gve_tx_queue tx = &a->tx[0];
    if (o_fetch == tx->head)
        return;
    struct gve_tx_pkt_desc *d = &tx->desc[o_fetch & tx->mask].pkt;
    o_fetch += d->desc_cnt;
    u8 *data = (u8 *)tx->qpl_base + be64toh(d->seg_addr);
#ifdef GVE_DEV_OPT_ID_GQI_RDA
    if (a->raw_addressing)
        data = pointer_from_u64(be64toh(d->seg_addr));
#endif
    o_wire(*(u32 *)data);
    a->event_counters[tx->event_counter_idx] = htobe32(o_fetch);
}

static void o_send(gve a)
{
    struct pbuf *p = make_pkt(64);
    *(u32 *)p->payload = o_next++;
    a->ndev.n.linkoutput(&a->ndev.n, p);
    pbuf_free(p);
}

/* One flow on one queue with a full ring, as a burst and then with one send per
 * completion: the device gets the packets in the order they were sent. */
static void scenario_tx_order(void)
{
    rprintf("scenario_tx_order\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        for (int steady = 0; steady < 2; steady++) {
            gve a = h_tx_bring_up(o_fmts[f]);
            o_fetch = o_cq = o_next = o_top = 0;
            o_sent = o_late = 0;
            for (int i = 0; i < 1000; i++)
                o_send(a);
            CHECK(!queue_empty(h_br(a)), "format %d: the ring overflowed", f);
            for (int i = 0; i < 6000 && o_sent < (int)o_next; i++) {
                o_step(a);
                h_tx_irq(a);
                if (steady && i < 4000)
                    o_send(a);
            }
            CHECK(o_sent == (int)o_next, "format %d: %d of %d sent", f, o_sent,
                  (int)o_next);
            CHECK(o_late == 0, "format %d: %d packets left behind a later one",
                  f, o_late);
        }
    }
    total_processors = saved_tp;
}

/* A packet of nseg segments of len bytes each, carrying a sequence number. */
static struct pbuf *o_pkt(int nseg, u16 len)
{
    struct pbuf *p = make_pkt(len);
    *(u32 *)p->payload = o_next++;
    for (int i = 1; i < nseg; i++)
        pbuf_cat(p, make_pkt(len));
    return p;
}

/* The descriptor ring, the page list and the bounce slots are never
 * overcommitted. */
static boolean o_within(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
#ifdef GVE_DEV_OPT_ID_DQO_QPL
        if (tx->qpl_num_slots && tx->qpl_free_slots > tx->qpl_num_slots)
            return false;
#endif
        return tx->head - tx->desc_tail + GVE_TX_DQO_MIN_DESC_GAP <=
                   (u32)tx->mask + 1;
    }
#endif
    gve_tx_queue tx = &a->tx[0];
    return tx->head - tx->tail <= a->tx_desc_cnt &&
           (!tx->qpl_size || tx->qpl_used <= tx->qpl_size);
}
static u32 o_head(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return a->tx_dqo[0].head;
#endif
    return a->tx[0].head;
}
static boolean o_running(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return a->tx_dqo[0].running;
#endif
    return a->tx[0].running;
}
static boolean o_gqi_qpl(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return false;
#endif
#ifdef GVE_DEV_OPT_ID_GQI_RDA
    if (a->raw_addressing)
        return false;
#endif
    return true;
}

/* A burst of the largest packets.  With small ones the descriptors run out
 * first, with long ones (and a small page list or few slots) the copy space. */
static void scenario_tx_worst_case(void)
{
    rprintf("scenario_tx_worst_case\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        for (int big = 0; big < 3; big++) {
            if (big == 2 && f)
                continue;   /* only GQI-QPL registers so little */
            gve a = h_tx_bring_up(o_fmts[f]);
            o_fetch = o_cq = o_next = o_top = 0;
            o_sent = o_late = 0;
            if (big == 2)          /* shorter than the worst case */
                a->tx[0].qpl_size = 16 * 1024;
            if (big == 1 && o_gqi_qpl(a))
                a->tx[0].qpl_size = 64 * 1024;
#ifdef GVE_DEV_OPT_ID_DQO_QPL
            if (big == 1 && a->dqo && a->dqo_qpl)
                a->tx_dqo[0].qpl_num_slots = a->tx_dqo[0].qpl_free_slots = 25;
#endif
            boolean within = true;
            for (int i = 0; i < 300 && within; i++) {
                struct pbuf *p = o_pkt(10, big == 1 ? 921 : 64);
                a->ndev.n.linkoutput(&a->ndev.n, p);
                pbuf_free(p);
                within = o_within(a);
            }
            for (int i = 0; i < 2000 && o_sent < 300 && within; i++) {
                o_step(a);
                h_tx_irq(a);
                within = o_within(a);
            }
            CHECK(within, "format %d big %d: a ring is overcommitted", f, big);
            CHECK(o_sent == 300 && !o_late, "format %d big %d: %d of 300 sent,"
                  " %d out of order", f, big, o_sent, o_late);
        }
    }
    total_processors = saved_tp;
}

/* A chain with too many segments is copied; a packet that is too long is
 * dropped, and the queue goes on. */
static boolean o_dqo(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    return a->dqo;
#else
    return false;
#endif
}

static void scenario_tx_too_large(void)
{
    rprintf("scenario_tx_too_large\n");
    int saved_tp = total_processors;
    struct pbuf *p = o_pkt(GVE_TX_MAX_DATA_DESCS + 1, 64);
    int off = 0;
    for (struct pbuf *q = p; q; off += q->len, q = q->next)
        runtime_memset(q->payload, 1 + off / 64, q->len);
    struct pbuf *c = gve_tx_hold(p);
    CHECK(c != p && !c->next && c->len == p->tot_len && p->ref == 1,
          "a long chain is copied into one pbuf");
    off = 0;
    for (struct pbuf *q = p; q && c != p; off += q->len, q = q->next)
        CHECK(!runtime_memcmp((u8 *)c->payload + off, q->payload, q->len),
              "bytes at %d", off);
    pbuf_free(c);
    pbuf_free(p);
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        u32 one = o_dqo(a) ? 2 : 1;   /* DQO adds a context descriptor */
        int live = pbufs_live;
        p = o_pkt(GVE_TX_MAX_DATA_DESCS + 1, 64);
        u32 head = o_head(a);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        CHECK(o_head(a) - head == one && p->ref == 1, "format %d: a long chain "
              "used %d descriptors (ref %d)", f, o_head(a) - head, p->ref);
        o_fetch = o_cq = 0;
        o_step(a);              /* the device completes the copy */
        apply(h_enqueue_task(a));
        pbuf_alloc_fail_after = 0;
        head = o_head(a);
        err_t e = a->ndev.n.linkoutput(&a->ndev.n, p);
        pbuf_alloc_fail_after = -1;
        CHECK(e == ERR_MEM && o_head(a) == head && queue_empty(h_br(a)) &&
              p->ref == 1, "format %d: no memory for the copy (%d)", f, e);
        pbuf_free(p);
        CHECK(pbufs_live == live, "format %d: the copy is freed (%d)", f,
              pbufs_live - live);
        if (o_gqi_qpl(a)) {
            p = o_pkt(2, 10000);
            head = o_head(a);
            a->ndev.n.linkoutput(&a->ndev.n, p);
            CHECK(o_head(a) == head && queue_empty(h_br(a)) && p->ref == 1,
                  "format %d: too long, not dropped (ref %d)", f, p->ref);
            pbuf_free(p);
        }
        head = o_head(a);
        o_send(a);
        CHECK(o_head(a) != head, "format %d: the next packet is sent", f);
    }
    total_processors = saved_tp;
}

/* The queue stops after the write that leaves no room for a worst-case packet,
 * and the next packet stays in the software ring until there is. */
static int o_dequeues;
static void o_count_dequeue(queue q)
{
    o_dequeues++;
}
static void scenario_tx_stop_after_write(void)
{
    rprintf("scenario_tx_stop_after_write\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        for (int i = 0; i < 2000 && o_running(a); i++)
            o_send(a);
        CHECK(!o_running(a) && queue_empty(h_br(a)), "format %d: stopped with "
              "%d waiting", f, (int)queue_length(h_br(a)));
        CHECK(g_irq_writes[0] == 0, "format %d: %u arming writes by sends on "
              "an armed queue", f, g_irq_writes[0]);
        struct pbuf *p = make_pkt(64);
        u32 head = o_head(a);
        o_dequeues = 0;
        g_dequeue_hook = o_count_dequeue;
        a->ndev.n.linkoutput(&a->ndev.n, p);
        apply(h_enqueue_task(a));
        g_dequeue_hook = NULL;
        CHECK(!o_dequeues && o_head(a) == head && p->ref == 2 &&
              (int)queue_length(h_br(a)) == 1,
              "format %d: taken %d times with no room", f, o_dequeues);
        gve_teardown_queues(a);
        CHECK(p->ref == 1, "format %d: freed by the teardown", f);
        pbuf_free(p);
    }
    total_processors = saved_tp;
}

/* GQI-QPL with a short page list: what may not fit is dropped. */
static void scenario_tx_short_qpl(void)
{
    rprintf("scenario_tx_short_qpl\n");
    int saved_tp = total_processors;
    gve a = h_tx_bring_up(0);
    gve_tx_queue tx = &a->tx[0];
    tx->qpl_size = 8192;
    u16 limit = 8192 / 2 - GVE_TX_MAX_DATA_DESCS * GVE_TX_PAD;
    struct pbuf *p = make_pkt(limit + 1);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    CHECK(tx->head == 0 && tx->running && queue_empty(tx->br) && p->ref == 1,
          "a packet that may not fit is dropped (head %u)", tx->head);
    pbuf_free(p);
    p = make_pkt(limit);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    CHECK(tx->head == 1, "a packet at the limit is sent");
    pbuf_free(p);
    total_processors = saved_tp;
}

/* A queue resumes only when a largest packet fits, wherever the ring wraps:
 * every packet is intact when the device reads it. */
static void scenario_tx_qpl_wrap_room(void)
{
    rprintf("scenario_tx_qpl_wrap_room\n");
    int saved_tp = total_processors;
    gve a = h_tx_bring_up(0);
    gve_tx_queue tx = &a->tx[0];
    CHECK(tx->qpl_size >= 32 * 1024, "page list of the model");
    tx->qpl_size = 32 * 1024;
    static const u16 len[] = { 704, 9216, 9216, 4480, 9216 };
    for (int i = 0; i < 5; i++) {
        struct pbuf *p = make_pkt(len[i]);
        runtime_memset(p->payload, 'a' + i, len[i]);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        pbuf_free(p);
    }
    u32 fetch = 0;
    for (int i = 0; i < 5 && fetch != tx->head; i++) {
        struct gve_tx_pkt_desc *d = &tx->desc[fetch & tx->mask].pkt;
        u8 *data = (u8 *)tx->qpl_base + be64toh(d->seg_addr);
        int bad = 0;
        for (int j = 0; j < len[i]; j++)
            bad += data[j] != 'a' + i;
        CHECK(be16toh(d->len) == len[i] && !bad,
              "packet %d: %d bytes overwritten in flight", i, bad);
        fetch += d->desc_cnt;
        a->event_counters[tx->event_counter_idx] = htobe32(fetch);
        apply(h_enqueue_task(a));
    }
    CHECK(fetch == 5, "%u of 5 packets sent", fetch);
    total_processors = saved_tp;
}

/* A packet dropped as too long does not stop the queue: with others waiting
 * behind it and nothing in flight, no completion would restart it. */
static void scenario_tx_too_long_waiting(void)
{
    rprintf("scenario_tx_too_long_waiting\n");
    int saved_tp = total_processors;
    gve a = h_tx_bring_up(0);
    o_fetch = o_cq = o_next = o_top = 0;
    o_sent = o_late = 0;
    for (int i = 0; i < 1000 && o_running(a); i++) {
        struct pbuf *p = o_pkt(1, GVE_TX_MAX_PKT_LEN);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        pbuf_free(p);
    }
    struct pbuf *p = o_pkt(2, 10000);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    pbuf_free(p);
    o_send(a);
    u32 head = o_head(a);
    CHECK(queue_length(h_br(a)) == 2, "two packets wait");
    while (o_fetch != a->tx[0].head)
        o_step(a);              /* all complete before the drain runs */
    apply(h_enqueue_task(a));
    CHECK(o_head(a) == head + 1 && queue_empty(h_br(a)),
          "the packet behind the dropped one is sent (%d waiting)",
          (int)queue_length(h_br(a)));
    total_processors = saved_tp;
}

/* Sends to a stopped queue do not arm an armed interrupt again. */
static boolean o_inflight(gve a)
{
    return a->tx[0].head != a->tx[0].tail;
}

/* The interrupt stays enabled: a completion is cleaned with no further send
 * and no watchdog tick, also one that comes before the arming, and the queue
 * is armed again afterwards, with nothing waiting. */
static void o_arm_hook(u32 n)
{
    if (n == 0)
        o_step(g_race_a);
}

static void scenario_tx_irq_always(void)
{
    rprintf("scenario_tx_irq_always\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        CHECK(g_irq_armed[0], "format %d: not armed after the turnup", f);
        struct pbuf *p = make_pkt(64), *q = make_pkt(64);
        o_fetch = o_cq = 0;
        a->ndev.n.linkoutput(&a->ndev.n, p);
        a->ndev.n.linkoutput(&a->ndev.n, q);
        o_step(a);                  /* p only */
        g_race_a = a;
        g_irq_arm_hook = o_arm_hook;    /* q completes at the next arming */
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        boolean irq = h_tx_irq(a);
        drain_deferred();
        g_defer_bh = g_defer_async = 0;
        g_irq_arm_hook = 0;
        CHECK(irq && p->ref == 1 && q->ref == 1, "format %d: completed, still "
              "held (interrupt %d, refs %d %d)", f, irq, p->ref, q->ref);
        CHECK(!o_inflight(a), "format %d: a completion that came before the "
              "arming was missed", f);
        CHECK(g_irq_armed[0], "format %d: not armed again", f);
        pbuf_free(p);
        pbuf_free(q);
    }
    total_processors = saved_tp;
}

/* A packet sent during a setup that then fails leaves a drain queued: it must
 * not run on the freed queues. */
static void setup_fail_arm_hook(u32 n)
{
    if (n != 0)
        return;
    g_irq_arm_hook = 0;
    o_step(g_life_netif->state);    /* completes at the arming */
}

/* The device goes silent at the RSS command, and a packet is sent. */
static void setup_fail_send_hook(u32 d)
{
    gve a = g_life_netif->state;
    if (be32toh(a->adminq[(d - 1) & a->adminq_mask].opcode) !=
            GVE_ADMINQ_CONFIGURE_RSS)
        return;
    g_adminq_db_hook = 0;
    g_adminq_no_answer = 1;
    o_fetch = o_cq = 0;
    g_irq_arm_hook = setup_fail_arm_hook;
    struct pbuf *p = make_pkt(64);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    pbuf_free(p);
}

static void scenario_tx_setup_fail_drain(void)
{
    rprintf("scenario_tx_setup_fail_drain\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = bring_up_probe_only(o_fmts[f], 1);
        a->rss_supported = true;
        g_adminq_db_hook = setup_fail_send_hook;
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        g_adminq_no_answer = 0;
        g_irq_arm_hook = 0;
        CHECK(!ok && !g_adminq_db_hook, "format %d: setup %d", f, ok);
        g_adminq_db_hook = 0;
        CHECK(deferred_count(h_enqueue_task(a)) > 0, "format %d: no drain "
              "queued", f);
        drain_deferred();
        g_defer_bh = g_defer_async = 0;
        sched_reset();
    }
    total_processors = saved_tp;
}

static void scenario_tx_irq_once(void)
{
    rprintf("scenario_tx_irq_once\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        h_send(a);
        CHECK(!queue_empty(h_br(a)) && g_irq_armed[0], "format %d: stopped and armed", f);
        CHECK(g_irq_writes[0] == 0, "format %d: %d interrupt doorbell writes "
              "by sends on an armed queue", f, (int)g_irq_writes[0]);
        h_complete(a, 0);
        h_tx_irq(a);    /* GQI: the mask and the arming */
        CHECK(g_irq_writes[0] == (o_dqo(a) ? 1 : 2), "format %d: %d writes for "
              "one interrupt", f, (int)g_irq_writes[0]);
        h_irq_loop(a, f);
        CHECK(queue_empty(h_br(a)), "format %d: %d packets wait", f,
              (int)queue_length(h_br(a)));
        h_tx_finish(a);
    }
    total_processors = saved_tp;
}

/* After a lost TX interrupt the watchdog tick lets the queue arm again. */
static void scenario_tx_irq_lost(void)
{
    rprintf("scenario_tx_irq_lost\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        h_send(a);
        CHECK(g_irq_armed[0], "format %d: armed", f);
        g_irq_armed[0] = false;         /* the device loses it */
        h_complete(a, 0);
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
        CHECK(!queue_empty(h_br(a)) && g_irq_armed[0], "format %d: not armed again", f);
        h_irq_loop(a, f);
        CHECK(queue_empty(h_br(a)), "format %d: %d packets wait", f,
              (int)queue_length(h_br(a)));
        h_tx_finish(a);
    }
    total_processors = saved_tp;
}

/* A completion that came before the arming: the interrupt is masked again. */
static void scenario_tx_irq_recheck_masks(void)
{
    rprintf("scenario_tx_irq_recheck_masks\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        gve a = h_tx_bring_up(o_fmts[f]);
        o_next = 0;
        g_race_a = a;
        o_send(a);
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        CHECK(h_tx_irq(a), "format %d: interrupt", f);
        g_irq_writes[0] = 0;
        g_irq_arm_hook = h_race_hook;
        o_send(a);              /* arms, and the device completes just then */
        g_irq_arm_hook = 0;
        CHECK(g_irq_writes[0] == 2 && !g_irq_armed[0], "format %d: %d writes, "
              "armed %d", f, (int)g_irq_writes[0], g_irq_armed[0]);
        drain_deferred();
        g_defer_bh = g_defer_async = 0;
        for (int i = 0; i < 20; i++) {
            h_complete(a, 0);
            apply(h_enqueue_task(a));
        }
    }
    total_processors = saved_tp;
}

/* TX interrupts that nobody armed: before the queues exist, during a setup
 * that fails, and on a dead adapter. */
static gve u_a;
static int u_phase, u_fault;
static void u_apply(void *t) { apply((thunk)t); }
static void u_raise(int slot)         /* 0: TX, 1: RX */
{
    g_defer_bh = 1;
    sched_reset();
    u_fault |= trap_call(u_apply, g_msix_handlers[slot]);
    g_defer_bh = 0;
}
static boolean u_tx_exists(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return a->tx_dqo[0].adapter != NULL;
#endif
    return a->tx[0].adapter != NULL;
}
static u64 u_alloc(struct heap *h, bytes b)
{
    if (g_msix_handlers[0] &&
        (u_phase == 1 || (u_phase == 3 && u_tx_exists(u_a)))) {
        u_phase++;
        for (int slot = 0; slot < 2; slot++) {
            u_raise(slot);
            CHECK(g_deferred_n == 0, "phase %d slot %d: %d tasks queued by an "
                  "unasked interrupt", u_phase, slot, g_deferred_n);
        }
        sched_reset();
    }
    return gh->alloc(gh, b);
}
static void u_dealloc(struct heap *h, u64 a, bytes b)
{
    gh->dealloc(gh, a, b);
}
static struct heap u_heap;
static void scenario_tx_irq_unasked(void)
{
    rprintf("scenario_tx_irq_unasked\n");
    int saved_tp = total_processors;
    for (int f = 0; f < O_NFMT; f++) {
        /* before the queues (1), then with TX queue 0 only (3) */
        for (int phase = 1; phase <= 3; phase += 2) {
            gve a = u_a = bring_up_probe_only(o_fmts[f], 1);
            u_heap.alloc = u_alloc;
            u_heap.dealloc = u_dealloc;
            u_heap.pagesize = gh->pagesize;
            a->contiguous = &u_heap;
            g_msix_handlers[0] = g_msix_handlers[1] = 0;
            u_phase = phase;
            u_fault = 0;
            g_adminq_fail_op = GVE_ADMINQ_CREATE_RX_QUEUE;
            boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
            g_adminq_fail_op = 0;
            CHECK(!ok && u_phase == phase + 1, "format %d: setup %d, phase %d",
                  f, ok, u_phase);
            CHECK(!u_fault, "format %d: an interrupt in phase %d crashes", f,
                  u_phase);
            u_phase = 0;
        }
        gve a = h_tx_bring_up(o_fmts[f]);
        g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
        gve_trigger_reset(a);
        g_adminq_fail_op = 0;
        u_fault = 0;
        u_raise(0);
        CHECK(!gve_running(a) && !u_fault && g_deferred_n == 0,
              "format %d: dead adapter: fault %d, %d tasks queued", f, u_fault,
              g_deferred_n);
        sched_reset();
        reset_knobs_clear();
    }
    total_processors = saved_tp;
}

#ifdef GVE_DEV_OPT_ID_DQO_RDA
/* DQO TX: the turnup sets the interval, later armings keep it. */
static u32 itr_val;
static void itr_hook(u64 offset, u32 val)
{
    if (offset == H_IRQ_DB * sizeof(u32))
        itr_val = val;
}
static void scenario_tx_itr_dqo(void)
{
    rprintf("scenario_tx_itr_dqo\n");
    int saved_tp = total_processors;
    gve a = bring_up_probe_only(GVE_DEV_OPT_ID_DQO_RDA, 1);
    itr_val = 0;
    g_db_hook = itr_hook;
    CHECK(apply((netif_dev_setup)&a->ndev.setup, (tuple)0), "setup");
    CHECK(itr_val == (1 | (25 << 5)), "turnup wrote 0x%x", itr_val);
    g_dev_fetch[0] = g_dev_cq[0] = 0;
    CHECK(h_tx_irq(a), "armed by the turnup");
    h_send(a);
    CHECK(itr_val == (1 | (3 << 3)), "arming wrote 0x%x", itr_val);
    g_db_hook = 0;
    h_irq_loop(a, 0);
    CHECK(queue_empty(h_br(a)), "%d packets wait",
          (int)queue_length(h_br(a)));
    h_tx_finish(a);
    total_processors = saved_tp;
}
#endif

/* RX pool lifetime.  The buffers are taken from input(), as the stack gets
 * them, and the frees of the driver's heaps are recorded. */
static const u16 h_pool_opts[] = { 0 };
#define H_POOL_OPTS (sizeof(h_pool_opts) / sizeof(h_pool_opts[0]))
#define H_MAX_HELD  200
static struct pbuf *g_held[H_MAX_HELD];
static int g_nheld;

static void h_hold_input(struct pbuf *p)
{
    if (g_nheld < H_MAX_HELD)
        g_held[g_nheld++] = p;
}

/* Deliver n packets on a new queue 0 and keep their buffers. */
static void h_hold(gve a, int n)
{
    g_nheld = 0;
    g_input_hook = h_hold_input;
    g_input_hold = 1;
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    for (int i = 0; i < n; i++)
        gqi_dev_rx_complete(&a->rx[0], 100, 0);
    apply((thunk)&a->rx[0].service);
    g_input_hold = 0;
    g_input_hook = NULL;
    CHECK(g_nheld == n, "%d packets delivered, want %d", g_nheld, n);
}

/* Recorded frees of the block holding p. */
static int h_nfreed(void *p)
{
    u64 a = u64_from_pointer(p);
    int n = 0;
    for (int i = 0; i < g_rec_nfrees; i++)
        if (a >= g_rec_frees[i].addr &&
            a < g_rec_frees[i].addr + g_rec_frees[i].len)
            n++;
    return n;
}

static boolean h_intact(struct pbuf *p)
{
    for (u16 i = 0; i < p->len; i++)
        if (((u8 *)p->payload)[i] != (u8)(i + 1))
            return false;
    return true;
}

static void h_record(gve a)
{
    g_rec_nofree = true;
    g_rec_nfrees = 0;
    a->general = record_heap();
    a->contiguous = record_heap();
}

static void h_record_end(gve a)
{
    a->general = gh;
    a->contiguous = contig_heap();
    g_rec_nofree = false;
}

/* A buffer held across the teardown keeps the pool; releasing it frees the
 * pool and its pages once. */
static void scenario_rx_pool_held(void)
{
    rprintf("scenario_rx_pool_held\n");
    int saved_tp = total_processors;
    for (unsigned f = 0; f < H_POOL_OPTS; f++) {
        gve a = bring_up(h_pool_opts[f], 1);
        h_record(a);
        h_hold(a, 1);
        struct pbuf *p = g_held[0];
        void *pages = a->rx[0].qpl_chunks[0];
        gve_teardown_queues(a);
        CHECK(!h_nfreed(p) && !h_nfreed(pages),
              "the pool was freed while the stack holds a buffer");
        CHECK(h_intact(p), "the held data changed");
        pbuf_free(p);
        CHECK(h_nfreed(p) == 1, "pool freed %d times", h_nfreed(p));
        CHECK(h_nfreed(pages) == 1, "pages freed %d times", h_nfreed(pages));
        h_record_end(a);
    }
    total_processors = saved_tp;
}

/* Several held buffers, released in different orders. */
static void scenario_rx_pool_orders(void)
{
    rprintf("scenario_rx_pool_orders\n");
    static const u8 orders[][4] = {
        { 0, 1, 2, 3 }, { 3, 2, 1, 0 }, { 2, 0, 3, 1 },
    };
    int saved_tp = total_processors;
    for (unsigned o = 0; o < sizeof(orders) / sizeof(orders[0]); o++) {
        gve a = bring_up(0, 1);
        h_record(a);
        h_hold(a, 4);
        void *pages = a->rx[0].qpl_chunks[0];
        gve_teardown_queues(a);
        for (int i = 0; i < 4; i++) {
            CHECK(!h_nfreed(g_held[0]) && !h_nfreed(pages),
                  "order %u: freed with %d buffers still held", o, 4 - i);
            pbuf_free(g_held[orders[o][i]]);
        }
        CHECK(h_nfreed(g_held[0]) == 1 && h_nfreed(pages) == 1,
              "order %u: pool freed %d times, pages %d", o,
              h_nfreed(g_held[0]), h_nfreed(pages));
        h_record_end(a);
    }
    total_processors = saved_tp;
}

/* Pool buffers chained to each other and to a heap pbuf, as TCP and IP
 * reassembly do; the stack holds only the head. */
static void scenario_rx_pool_chain(void)
{
    rprintf("scenario_rx_pool_chain\n");
    static const u8 orders[][4] = { { 0, 1, 2, 3 }, { 3, 2, 1, 0 } };
    int saved_tp = total_processors;
    for (unsigned o = 0; o < 2; o++) {
        gve a = bring_up(0, 1);
        h_record(a);
        int live0 = pbufs_live;
        h_hold(a, 4);
        struct pbuf *head = g_held[orders[o][0]];
        for (int i = 1; i < 4; i++)
            pbuf_cat(head, g_held[orders[o][i]]);
        pbuf_cat(head, make_pkt(100));
        void *pages = a->rx[0].qpl_chunks[0];
        gve_teardown_queues(a);
        CHECK(!h_nfreed(head) && !h_nfreed(pages),
              "order %u: freed while the stack holds the chain", o);
        pbuf_free(head);
        CHECK(h_nfreed(head) == 1 && h_nfreed(pages) == 1,
              "order %u: pool freed %d times, pages %d", o, h_nfreed(head),
              h_nfreed(pages));
        CHECK(pbufs_live == live0, "order %u: the heap pbuf was not freed", o);
        h_record_end(a);
    }
    total_processors = saved_tp;
}

/* The device refuses to unregister the page list: the pages are never freed,
 * the buffers are freed with the last reference. */
static void scenario_rx_pool_unregister_refused(void)
{
    rprintf("scenario_rx_pool_unregister_refused\n");
    int saved_tp = total_processors;
    for (int held = 0; held < 2; held++) {
        gve a = bring_up(0, 1);
        h_record(a);
        h_hold(a, 1);
        struct pbuf *p = g_held[0];
        void *pages = a->rx[0].qpl_chunks[0];
        void *list = a->rx[0].qpl_chunks;
        if (!held)
            pbuf_free(p);
        g_status_op = GVE_ADMINQ_UNREGISTER_PAGE_LIST;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
        gve_teardown_queues(a);
        reset_knobs_clear();
        g_rec_nofree = true;
        if (held) {
            CHECK(!h_nfreed(p), "the pool was freed under the stack");
            pbuf_free(p);
        }
        CHECK(h_nfreed(p) == 1, "held %d: pool freed %d times", held,
              h_nfreed(p));
        CHECK(!h_nfreed(pages), "held %d: registered pages freed", held);
        CHECK(h_nfreed(list) == 1, "held %d: chunk array freed %d times",
              held, h_nfreed(list));
        h_record_end(a);
    }
    total_processors = saved_tp;
}

/* A reset on a dead admin queue: the pages wait for the release of the admin
 * queue and for the stack, and are leaked if the release fails. */
static void scenario_rx_pool_dead_adminq(void)
{
    rprintf("scenario_rx_pool_dead_adminq\n");
    int saved_tp = total_processors;
    for (int stuck = 0; stuck < 2; stuck++) {
        gve a = bring_up(0, 1);
        h_record(a);
        h_hold(a, 1);
        struct pbuf *p = g_held[0];
        void *pages = a->rx[0].qpl_chunks[0];
        void *list = a->rx[0].qpl_chunks;
        g_adminq_noanswer_op = GVE_ADMINQ_DESTROY_RX_QUEUE;
        g_pfn_hold = stuck ? -1 : 1;
        reset_logged(a);
        reset_knobs_clear();
        g_adminq_noanswer_op = 0;
        g_rec_nofree = true;
        CHECK(!h_nfreed(p) && !h_nfreed(pages),
              "stuck %d: freed while the stack holds a buffer", stuck);
        pbuf_free(p);
        CHECK(h_nfreed(p) == 1, "stuck %d: pool freed %d times", stuck,
              h_nfreed(p));
        CHECK(h_nfreed(pages) == !stuck, "stuck %d: pages freed %d times",
              stuck, h_nfreed(pages));
        CHECK(h_nfreed(list) == 1, "stuck %d: chunk array freed %d times",
              stuck, h_nfreed(list));
        h_record_end(a);
    }
    total_processors = saved_tp;
}

/* A page list that cannot be allocated: the pool allocated for it is freed. */
static void scenario_rx_pool_no_pages(void)
{
    rprintf("scenario_rx_pool_no_pages\n");
    int saved_tp = total_processors;
    int seen = 0;
    for (int n = 0; n < 24; n++) {
        gve a = bring_up_to_cfg(0, 1);     /* GQI-QPL */
        bytes size = sizeof(struct gve_rx_pool) +
            a->rx_data_slot_cnt * sizeof(struct gve_rx_buf);
        g_rec_nallocs = g_rec_nfrees = 0;
        a->general = record_heap();
        a->contiguous = fail_heap();
        g_alloc_fail_after = n;
        gve_setup_queues(a);
        g_alloc_fail_after = -1;
        a->contiguous = contig_heap();
        for (u32 i = 0; i < g_rec_nallocs; i++) {
            if (g_rec_allocs[i].len != size)
                continue;
            void *pool = pointer_from_u64(g_rec_allocs[i].addr);
            /* a pool of a queue that came up is still in use */
            if (a->rx[0].pbufs && a->rx[0].pbufs->pool == pool)
                continue;
            seen++;
            CHECK(h_nfreed(pool) >= 1, "allocation %d failing: the RX pool "
                  "was leaked", n);
        }
        a->general = gh;
    }
    CHECK(seen, "no failure came after a pool was allocated");
    total_processors = saved_tp;
}

/* A second reset while the pool of the first is still held. */
static void scenario_rx_pool_two_resets(void)
{
    rprintf("scenario_rx_pool_two_resets\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    h_record(a);
    struct pbuf *p[2];
    void *pages[2];
    for (int i = 0; i < 2; i++) {
        h_hold(a, 1);
        p[i] = g_held[0];
        pages[i] = a->rx[0].qpl_chunks[0];
        gve_trigger_reset(a);
        CHECK(a->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING),
              "reset %d completed", i);
    }
    CHECK(!h_nfreed(p[0]) && !h_nfreed(pages[0]) && !h_nfreed(p[1]) &&
          !h_nfreed(pages[1]), "a held pool was freed");
    pbuf_free(p[1]);
    CHECK(h_nfreed(p[1]) == 1 && h_nfreed(pages[1]) == 1,
          "second pool freed %d times, pages %d", h_nfreed(p[1]),
          h_nfreed(pages[1]));
    CHECK(!h_nfreed(p[0]) && !h_nfreed(pages[0]) && h_intact(p[0]),
          "the first pool was touched");
    pbuf_free(p[0]);
    CHECK(h_nfreed(p[0]) == 1 && h_nfreed(pages[0]) == 1,
          "first pool freed %d times, pages %d", h_nfreed(p[0]),
          h_nfreed(pages[0]));
    h_record_end(a);
    total_processors = saved_tp;
}

#ifdef GVE_HARNESS_SMP
static pthread_barrier_t g_rel_barrier;

/* Release every other held buffer. */
static void *h_release_thread(void *arg)
{
    pthread_barrier_wait(&g_rel_barrier);
    for (int i = (long)arg; i < g_nheld; i += 2)
        pbuf_free(g_held[i]);
    return NULL;
}

/* The last references go on two other CPUs, during the teardown or after
 * it. */
static void scenario_conc_rx_pool(void)
{
    rprintf("scenario_conc_rx_pool\n");
    int saved_tp = total_processors;
    for (int run = 0; run < 8; run++) {
        gve a = bring_up(0, 1);
        h_record(a);
        h_hold(a, H_MAX_HELD);
        void *pages = a->rx[0].qpl_chunks[0];
        pthread_t t[2];
        pthread_barrier_init(&g_rel_barrier, NULL, 3);
        for (long i = 0; i < 2; i++)
            pthread_create(&t[i], NULL, h_release_thread, (void *)i);
        if (run & 1)
            gve_teardown_queues(a);
        pthread_barrier_wait(&g_rel_barrier);
        if (!(run & 1))
            gve_teardown_queues(a);
        for (int i = 0; i < 2; i++)
            pthread_join(t[i], NULL);
        pthread_barrier_destroy(&g_rel_barrier);
        CHECK(h_nfreed(g_held[0]) == 1 && h_nfreed(pages) == 1,
              "run %d: pool freed %d times, pages %d", run,
              h_nfreed(g_held[0]), h_nfreed(pages));
        h_record_end(a);
    }
    total_processors = saved_tp;
}
#endif

int main(int argc, char **argv)
{
    /* All scenarios; "gve_harness <name>" runs one (used by mutate-check.sh). */
#define S(f) { #f, f }
    static const struct {
        const char *name;
        void (*run)(void);
    } scenarios[] = {
        S(scenario_gqi_tx_qpl),
        S(scenario_gqi_rx),
        S(scenario_gqi_rx_chain),
        S(scenario_gqi_rx_qpl),
        S(scenario_negotiate_formats),
        S(scenario_negotiate_queue_count),
        S(scenario_lifecycle),
        S(scenario_lifecycle_gqi_qpl),
        S(scenario_multiqueue_rss),
        S(scenario_gqi_rx_errors),
        S(scenario_gqi_qpl_wrap),
        S(scenario_gqi_tx_backpressure),
        S(scenario_main_irqs),
        S(scenario_gqi_watchdog),
        S(scenario_setup_alloc_fail),
        S(scenario_setup_failpaths),
        S(scenario_watchdog_branches),
        S(scenario_tx_doorbell_batch),
        S(scenario_tx_enqueue_full),
        S(scenario_rx_gqi_edge),
        S(scenario_setup_fail_sweep),
        S(scenario_cmd_failures),
        S(scenario_adminq_timeout),
        S(scenario_watchdog_deadline_edges),
        S(scenario_gqi_qpl_multiseg),
        S(scenario_gqi_rx_copy_fallback),
        S(scenario_gqi_rx_midchain),
        S(scenario_teardown_held),
        S(scenario_ring_size_restore),
        S(scenario_gqi_qpl_big_rings),
        S(scenario_setup_dev_status_error),
        S(scenario_rss_key_fresh),
        S(scenario_rx_fill_wrap),
        S(scenario_ring_sizes),
        S(scenario_watchdog_rotation),
        S(scenario_msix_layout),
        S(scenario_tx_irq_drains),
        S(scenario_tx_irq_race),
        S(scenario_tx_irq_turnup_mask),
        S(scenario_tx_order),
        S(scenario_tx_irq_always),
        S(scenario_tx_setup_fail_drain),
        S(scenario_tx_short_qpl),
        S(scenario_tx_qpl_wrap_room),
        S(scenario_tx_too_long_waiting),
        S(scenario_tx_worst_case),
        S(scenario_tx_too_large),
        S(scenario_tx_stop_after_write),
        S(scenario_tx_irq_once),
        S(scenario_tx_irq_lost),
        S(scenario_tx_irq_recheck_masks),
        S(scenario_tx_irq_unasked),
        S(scenario_rx_stale_flags),
        S(scenario_rx_pool_held),
        S(scenario_rx_pool_orders),
        S(scenario_rx_pool_chain),
        S(scenario_rx_pool_unregister_refused),
        S(scenario_rx_pool_no_pages),
        S(scenario_rx_pool_dead_adminq),
        S(scenario_rx_pool_two_resets),
        S(scenario_setup_failed_reset),
        S(scenario_rx_teardown_stack_ref),
        S(scenario_gqi_slot_clamp),
        S(scenario_tx_idle_no_false_reset_gqi),
        S(scenario_watchdog_gqi_trigger_then_wakeup),
#ifndef GVE_HARNESS_SMP
        S(scenario_linkoutput_vs_teardown_gqi),
        S(scenario_r7_send_in_reset_window),
#endif
        S(scenario_gqi_stopped_partial),
        S(scenario_watchdog_newer_stamps),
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
        S(scenario_setup_timeout),
        S(scenario_probe_timeout),
        S(scenario_adminq_wait_budget),
        S(scenario_defer_pbufs_alloc_fail),
        S(scenario_reset_status_recheck),
        S(scenario_probe_adminq_alloc_fail),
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
        S(scenario_probe_gqi_full_drain),
        S(scenario_rx_chain_reuse),
        S(scenario_rx_chain_teardown),
        S(scenario_setup_retry_service),
        S(scenario_service_needs_queues),
        S(scenario_destroy_refused),
        S(scenario_gqi_seg_desc),
        S(scenario_tx_cleanup_continues),
        S(scenario_tx_backlog_drains),
        S(scenario_failed_reset_link_down),
        S(scenario_option_checks),
        S(scenario_doorbell_format),
        S(scenario_no_csum_offload),
        S(scenario_rx_fixed_buffer_split),
#ifdef GVE_HARNESS_SMP
        S(scenario_conc_tx),
        S(scenario_conc_rx),
        S(scenario_conc_rx_pool),
        S(scenario_conc_multiqueue),
        S(scenario_conc_reset),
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
