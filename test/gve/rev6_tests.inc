/* Review tests: the RX pool against the real pbuf.c, on a heap that gives every
 * block back to libc, with a device that writes to every page it was given until
 * the driver took it back. */
extern int posix_memalign(void **p, unsigned long align, unsigned long size);
struct pbuf *pbuf_dechain(struct pbuf *p);
void pbuf_realloc(struct pbuf *p, u16 size);
struct pbuf *pbuf_free_header(struct pbuf *q, u16 size);
void pbuf_split_64k(struct pbuf *p, struct pbuf **rest);

/* ---- guard heap ---- */
#define G6_MAX 4096
static struct { u64 a; bytes len; u64 serial; } g6[G6_MAX];
static u64 g6_serial;
static u32 g6_top;
static long g6_blocks, g6_bytes;
static int g6_fail_after = -1;
static boolean g6_fail_once;
static boolean g6_foreign;
static int g6_bad;
#define g6_err(what, a, b) do {                                         \
    if (__atomic_fetch_add(&g6_bad, 1, __ATOMIC_SEQ_CST) < 10)          \
        rprintf("  guard heap: " what ", address 0x%lx size %ld\n",     \
                (u64)(a), (u64)(b));                                    \
} while (0)
static u64 g6_alloc(struct heap *h, bytes b)
{
    void *p = 0;
    if (contig_too_big(b))
        return INVALID_PHYSICAL;
    HEAP_LOCK();
    if (g6_fail_after == 0) {
        if (g6_fail_once)
            g6_fail_after = -1;
        HEAP_UNLOCK();
        return INVALID_PHYSICAL;
    }
    if (g6_fail_after > 0)
        g6_fail_after--;
    posix_memalign(&p, b >= PAGESIZE ? PAGESIZE : 64, b);
    for (bytes i = 0; i < b; i++)
        ((u8 *)p)[i] = 0xa5;
    u32 i;
    for (i = 0; i < G6_MAX && g6[i].a; i++);
    if (i == G6_MAX) {
        g6_err("table full", 0, 0);
        HEAP_UNLOCK();
        return INVALID_PHYSICAL;
    }
    g6[i].a = u64_from_pointer(p);
    g6[i].len = b;
    g6[i].serial = ++g6_serial;
    if (i >= g6_top)
        g6_top = i + 1;
    g6_blocks++;
    g6_bytes += b;
    HEAP_UNLOCK();
    return u64_from_pointer(p);
}
static int g6_find(u64 a)       /* block holding a, or -1; locked */
{
    for (u32 i = 0; i < g6_top; i++)
        if (g6[i].a && a >= g6[i].a && a < g6[i].a + g6[i].len)
            return i;
    return -1;
}
static void g6_dealloc(struct heap *h, u64 a, bytes b)
{
    HEAP_LOCK();
    int i = g6_find(a);
    if (i < 0) {
        if (g6_foreign)
            gh->dealloc(gh, a, b);
        else
            g6_err("free of a block that is not allocated", a, b);
        HEAP_UNLOCK();
        return;
    }
    if (g6[i].a != a || g6[i].len != b)
        g6_err("free with the wrong address or size", a, b);
    g6[i].a = 0;
    g6_blocks--;
    g6_bytes -= b;
    for (bytes k = 0; k < b; k++)
        ((volatile u8 *)pointer_from_u64(a))[k] = 0xdd;
    HEAP_UNLOCK();
    free(pointer_from_u64(a));
}
static struct heap g6h;
static heap guard_heap(void)
{
    g6h.alloc = g6_alloc;
    g6h.dealloc = g6_dealloc;
    g6h.pagesize = gh->pagesize;
    return &g6h;
}

/* ---- device access to the pages it was given ---- */
#define T6_LISTS 48             /* page lists, then raw queues from 32 on */
static struct { boolean live; u32 n; u64 pages[1024]; } t6[T6_LISTS];
static u64 t6_touches;
static int t6_leak_blocks;      /* blocks a refused unregister leaks */
static u32 t6_recover;          /* the device answers again on a new queue */
static void t6_touch(void)
{
    for (int l = 0; l < T6_LISTS; l++) {
        if (!t6[l].live)
            continue;
        u64 lo = 0, hi = 0;
        for (u32 i = 0; i < t6[l].n; i++) {
            u64 a = t6[l].pages[i];
            if (a < lo || a >= hi) {
                HEAP_LOCK();
                int b = g6_find(a);
                if (b >= 0) {
                    lo = g6[b].a;
                    hi = lo + g6[b].len;
                }
                HEAP_UNLOCK();
                if (b < 0) {
                    g6_err("the device writes to a page that was freed", a, l);
                    t6[l].live = false;
                    break;
                }
            }
            ((volatile u8 *)pointer_from_u64(a))[PAGESIZE - 1] = 0xee;
            t6_touches++;
        }
    }
}
static void t6_db(u32 d)
{
    gve a = g_life_netif->state;
    t6_touch();
    struct gve_adminq_command *cmd = &a->adminq[(d - 1) & a->adminq_mask];
    u32 op = be32toh(cmd->opcode);
    if (op == GVE_ADMINQ_REGISTER_PAGE_LIST) {
        u32 id = be32toh(cmd->register_page_list.page_list_id);
        u32 n = be32toh(cmd->register_page_list.num_pages);
        u64 *list = pointer_from_u64(
            be64toh(cmd->register_page_list.page_address_list_addr));
        CHECK(id < 32 && n <= 1024, "page list %d of %d pages", id, n);
        for (u32 i = 0; i < n; i++)
            t6[id].pages[i] = be64toh(list[i]);
        t6[id].n = n;
        t6[id].live = true;
    }
#ifdef REV6_SLIM
    if (op == GVE_ADMINQ_CREATE_RX_QUEUE && a->raw_addressing && !a->dqo) {
        u32 q = be32toh(cmd->create_rx_queue.queue_id);
        gve_rx_queue rx = &a->rx[q];
        for (u32 i = 0; i < rx->qpl_count; i++)
            t6[32 + q].pages[i] = u64_from_pointer(h_rx_page(rx, i));
        t6[32 + q].n = rx->qpl_count;
        t6[32 + q].live = true;
    }
#endif
}
static void t6_done(struct gve_adminq_command *cmd)
{
    u32 op = be32toh(cmd->opcode);
    boolean ok = be32toh(cmd->status) == GVE_ADMINQ_COMMAND_PASSED;
    gve a = g_life_netif->state;
    u32 v;
    switch (op) {
    case GVE_ADMINQ_REGISTER_PAGE_LIST:
        if (!ok)
            t6[be32toh(cmd->register_page_list.page_list_id)].live = false;
        break;
    case GVE_ADMINQ_UNREGISTER_PAGE_LIST:
        v = be32toh(cmd->unregister_page_list.page_list_id);
        if (ok)
            t6[v].live = false;
        else
            t6_leak_blocks += v < a->num_queues ? 1 : 2;
        break;
    case GVE_ADMINQ_CREATE_RX_QUEUE:
        if (!ok)
            t6[32 + be32toh(cmd->create_rx_queue.queue_id)].live = false;
        break;
    case GVE_ADMINQ_DESTROY_RX_QUEUE:
        if (ok)
            t6[32 + be32toh(cmd->destroy_rx_queue.queue_id)].live = false;
        break;
    }
}
static void t6_ack(void)
{
    for (int l = 0; l < T6_LISTS; l++)
        t6[l].live = false;
    if (t6_recover) {
        g_adminq_noanswer_op = 0;
        g_status_op = 0;
    }
}

/* ---- the stack ---- */
static u32 r6_state;
static u32 r6(u32 n)
{
    r6_state ^= r6_state << 13;
    r6_state ^= r6_state >> 17;
    r6_state ^= r6_state << 5;
    return r6_state % n;
}
#define HELD6 4000
static struct pbuf *held6[HELD6];
static int nheld6, drop6;
static void hold6(struct pbuf *p)
{
    if (nheld6 < HELD6)
        held6[nheld6++] = p;
    else
        drop6++;
}
/* Every buffer holds consecutive byte values. */
static boolean intact6(struct pbuf *p)
{
    for (; p; p = p->next)
        for (u32 i = 1; i < p->len; i++)
            if (((u8 *)p->payload)[i] != (u8)(((u8 *)p->payload)[0] + i))
                return false;
    return true;
}
static int corrupt6;
static void release6(int i)
{
    struct pbuf *p = held6[i];
    held6[i] = held6[--nheld6];
    if (!intact6(p))
        corrupt6++;
    pbuf_free(p);
}
static void deliver6(gve a, int n)
{
    gve_rx_queue rx = &a->rx[0];
    g_input_hook = hold6;
    g_input_hold = 1;
    for (int i = 0; i < n && nheld6 < 396; i++) {
        if (rx->head - gqi_rx_cursor < 4)
            break;
        u32 k = r6(20);
        if (k == 0) {
            gqi_dev_rx_complete(rx, 100, GVE_RXF_ERR);
        } else if (k < 4) {
            gqi_dev_rx_complete(rx, 1 + r6(1500), GVE_RXF_PKT_CONT);
            if (r6(2))
                gqi_dev_rx_complete(rx, 1 + r6(1500), GVE_RXF_PKT_CONT);
            gqi_dev_rx_complete(rx, 1 + r6(1500), 0);
        } else {
            gqi_dev_rx_complete(rx, 1 + r6(1500), 0);
        }
        if (r6(3) == 0)
            apply((thunk)&rx->service);
    }
    apply((thunk)&rx->service);
    g_input_hold = 0;
    g_input_hook = NULL;
}
static void chain6(void)
{
    if (nheld6 < 2)
        return;
    int i = r6(nheld6);
    struct pbuf *p = held6[i];
    switch (r6(6)) {
    case 0:
    case 1:
    case 2: {                   /* reassembly: take another packet behind p */
        int j = r6(nheld6);
        if (j == i || p->tot_len + held6[j]->tot_len > 60000)
            return;
        pbuf_cat(p, held6[j]);
        held6[j] = held6[--nheld6];
        break;
    }
    case 3:                     /* trim the tail */
        if (p->tot_len > 1)
            pbuf_realloc(p, 1 + r6(p->tot_len - 1));
        break;
    case 4:                     /* consume the head */
        p = pbuf_free_header(p, r6(p->tot_len));
        held6[i] = p;
        break;
    case 5:                     /* keep the tail apart */
        if (p->next && nheld6 < HELD6) {
            struct pbuf *q = p->next;
            pbuf_ref(q);
            pbuf_dechain(p);
            held6[nheld6++] = q;
        }
        break;
    }
}

static u64 pools6[256];         /* serials of the pools seen */
static int npools6;
static void pool_note6(gve a)
{
    for (u32 q = 0; q < a->num_queues; q++) {
        if (!a->rx[q].pbufs || npools6 == 256)
            continue;
        int b = g6_find(u64_from_pointer(a->rx[q].pbufs));
        if (b >= 0)
            pools6[npools6++] = g6[b].serial;
    }
}
static int pools_live6(void)
{
    int n = 0;
    for (u32 i = 0; i < g6_top; i++)
        for (int k = 0; g6[i].a && k < npools6; k++)
            if (g6[i].serial == pools6[k]) {
                n++;
                break;
            }
    return n;
}

static long base_blocks6, base_bytes6;
static gve start6(u16 opt, int ncpu)
{
    reset_knobs_clear();
    g_adminq_noanswer_op = 0;
    g_dev_status = 0;
    /* drop what the adapter of the previous run still owns */
    for (u32 i = 0; i < g6_top; i++)
        if (g6[i].a) {
            free(pointer_from_u64(g6[i].a));
            g6[i].a = 0;
        }
    g6_top = 0;
    g6_blocks = g6_bytes = 0;
    drop6 = 0;
    g6_fail_once = false;
    desc_model_reset();
    qpl_model_reset();
    sched_reset();
    gve a = bring_up(opt, ncpu);
    a->general = a->contiguous = guard_heap();
    zero(t6, sizeof(t6));
    t6_leak_blocks = 0;
    t6_recover = 0;
    g6_foreign = true;
    gve_trigger_reset(a);       /* everything now comes from the guard heap */
    g6_foreign = false;
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    g_adminq_db_hook = t6_db;
    g_t6_done = t6_done;
    g_t6_ack = t6_ack;
    g_t6_read = t6_touch;
    gve_trigger_reset(a);
    CHECK(!gve_dead(a), "adapter up");
    base_blocks6 = g6_blocks;
    base_bytes6 = g6_bytes;
    npools6 = 0;
    nheld6 = corrupt6 = g6_bad = 0;
    return a;
}
static void hooks_off6(void)
{
    g_adminq_db_hook = 0;
    g_t6_done = 0;
    g_t6_ack = 0;
    g_t6_read = 0;
}
/* The stack lets go of everything: no pool may be left but the live ones, and
 * after a clean reset the heaps are where they started. */
static void finish6(gve a, u32 id)
{
    while (nheld6)
        release6(r6(nheld6));
    t6_touch();
    CHECK(!drop6, "run %d: test table full", id);
    CHECK(!corrupt6, "run %d: %d held packets changed", id, corrupt6);
    boolean dead = gve_dead(a);
    if (!dead) {
        g6_fail_after = -1;
        reset_knobs_clear();
        g_adminq_noanswer_op = 0;
        gve_trigger_reset(a);
        CHECK(!gve_dead(a), "run %d: last reset failed", id);
        CHECK(g6_blocks == base_blocks6 + t6_leak_blocks &&
              (t6_leak_blocks || g6_bytes == base_bytes6),
              "run %d: %ld blocks %ld bytes, want %ld (+%d) and %ld", id,
              g6_blocks, g6_bytes, base_blocks6, t6_leak_blocks, base_bytes6);
    }
    int l = pools_live6();
    CHECK(!l, "run %d: %d pools never freed (dead %d)", id, l, dead);
    CHECK(!g6_bad, "run %d: %d heap errors", id, g6_bad);
    hooks_off6();
}

static const u32 ops6[] = {
    GVE_ADMINQ_DESTROY_RX_QUEUE, GVE_ADMINQ_DESTROY_TX_QUEUE,
    GVE_ADMINQ_UNREGISTER_PAGE_LIST, GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES,
    GVE_ADMINQ_REGISTER_PAGE_LIST, GVE_ADMINQ_CREATE_RX_QUEUE,
    GVE_ADMINQ_CREATE_TX_QUEUE, GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
};
static u32 n6_resets, n6_dead, n6_fault[6], n6_held_over;
static void reset6(gve a)
{
    u32 fault = r6(10);
    g6_fail_after = -1;
    g_pfn_hold = r6(3);
    t6_recover = r6(4) != 0;
    switch (fault) {
    case 0: case 1:             /* a command is never answered */
        g_adminq_noanswer_op = ops6[r6(8)];
        if (r6(5) == 0) {       /* and the device never lets go */
            g_pfn_hold = -1;
            n6_fault[5]++;
        }
        n6_fault[0]++;
        break;
    case 2:                     /* unregister refused, from the nth on */
        g_status_op = GVE_ADMINQ_UNREGISTER_PAGE_LIST;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION;
        g_status_skip = r6(4);
        t6_recover = 1;
        n6_fault[1]++;
        break;
    case 3: case 4:             /* out of memory for a while, or for good */
        g6_fail_after = r6(70);
        g6_fail_once = r6(2);
        n6_fault[2]++;
        break;
    case 5:                     /* any command refused */
        g_status_op = ops6[r6(8)];
        if (g_status_op == GVE_ADMINQ_UNREGISTER_PAGE_LIST)
            g_status_op = GVE_ADMINQ_DESTROY_RX_QUEUE;
        g_status_val = GVE_ADMINQ_COMMAND_ERROR_ABORTED;
        g_status_skip = r6(2);
        n6_fault[3]++;
        break;
    case 6:                     /* the device never lets go */
        if (r6(4) == 0) {
            g_pfn_hold = -1;
            n6_fault[4]++;
        }
        break;
    default:
        break;
    }
    if (nheld6)
        n6_held_over++;
    gve_trigger_reset(a);
    n6_resets++;
    g6_fail_after = -1;
    g_adminq_noanswer_op = 0;
    if (!gve_dead(a))
        reset_knobs_clear();
    else
        n6_dead++;
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
}

static void scenario_rev6_fuzz(void)
{
    for (unsigned f = 0; f < H_POOL_OPTS; f++) {
        n6_resets = n6_dead = n6_held_over = 0;
        zero(n6_fault, sizeof(n6_fault));
        u64 del0 = rx_delivered;
        int fail0 = failures;
        for (u32 seed = 1; seed <= REV6_SEEDS && failures < fail0 + 5; seed++) {
            r6_state = seed * 2654435761u | 1;
            gve a = start6(h_pool_opts[f], 1 + r6(3));
            int live0 = pbufs_live;
            for (int step = 0; step < 80 && !gve_dead(a); step++) {
                u32 k = r6(20);
                if (k < 9) {
                    deliver6(a, r6(40));
                } else if (k < 13) {
                    for (int n = r6(60); n > 0 && nheld6; n--)
                        release6(r6(nheld6));
                } else if (k < 18) {
                    for (int n = r6(10); n > 0; n--)
                        chain6();
                } else {
                    pool_note6(a);
                    reset6(a);
                }
            }
            finish6(a, seed);
            CHECK(pbufs_live == live0, "run %d: %d pbufs leaked", seed,
                  pbufs_live - live0);
        }
        rprintf("format %d: %ld packets, %d resets (%d with held buffers, %d "
                "fatal; silent %d, unregister refused %d, no memory %d, refused "
                "%d, stuck %d, silent and stuck %d), %ld page writes\n", f, rx_delivered - del0,
                n6_resets, n6_held_over, n6_dead, n6_fault[0], n6_fault[1],
                n6_fault[2], n6_fault[3], n6_fault[4], n6_fault[5],
                t6_touches);
    }
}

/* Every allocation of a reset fails in turn, with a buffer of the old pool
 * held. */
static void scenario_rev6_oom_sweep(void)
{
    for (unsigned f = 0; f < 2 * H_POOL_OPTS; f++) {
        boolean once = f & 1;
        u32 deaths = 0;
        long left = 0;
        for (int k = 0; k < 120; k++) {
            r6_state = k + 1;
            gve a = start6(h_pool_opts[f / 2], 2);
            deliver6(a, 10);
            pool_note6(a);
            g6_fail_after = k;
            g6_fail_once = once;
            gve_trigger_reset(a);
            g6_fail_after = -1;
            gqi_rx_cursor = 0;
            gqi_dev_in_packet = false;
            finish6(a, 1000 + k);
            if (gve_dead(a)) {
                deaths++;
                if (g6_blocks > left)
                    left = g6_blocks;
            }
        }
        rprintf("format %d %s: 120 failures, %d fatal, at most %ld blocks left "
                "then (%ld with queues)\n", f / 2, once ? ss("once") :
                ss("for good"), deaths, left, base_blocks6);
        CHECK(left < 6, "a failed setup left %ld blocks", left);
    }
}

#ifdef GVE_HARNESS_SMP
#define MB6 64
static struct pbuf *mb6[MB6];
static int stop6, bad6, freed6;
static void *releaser6(void *arg)
{
    u32 i = (u32)(long)arg * 7;
    while (!__atomic_load_n(&stop6, __ATOMIC_ACQUIRE)) {
        struct pbuf *p = __atomic_exchange_n(&mb6[i++ % MB6], 0, __ATOMIC_ACQ_REL);
        if (!p)
            continue;
        if (!intact6(p))
            __atomic_fetch_add(&bad6, 1, __ATOMIC_SEQ_CST);
        pbuf_free(p);
        __atomic_fetch_add(&freed6, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
}
/* Three CPUs release buffers and chains while a fourth receives and resets. */
static void scenario_rev6_conc(void)
{
    for (unsigned f = 0; f < H_POOL_OPTS; f++) {
        r6_state = 77 + f;
        gve a = start6(h_pool_opts[f], 1);
        int live0 = pbufs_live;
        stop6 = bad6 = freed6 = 0;
        pthread_t t[3];
        for (long i = 0; i < 3; i++)
            pthread_create(&t[i], 0, releaser6, (void *)i);
        for (int it = 0; it < REV6_ITERS; it++) {
            deliver6(a, 1 + r6(24));
            for (int n = r6(6); n > 0; n--)
                chain6();
            for (int s = 0; s < MB6 && nheld6; s++) {
                struct pbuf *none = 0;
                if (__atomic_compare_exchange_n(&mb6[r6(MB6)], &none,
                        held6[nheld6 - 1], false, __ATOMIC_ACQ_REL,
                        __ATOMIC_RELAXED))
                    nheld6--;
            }
            if (r6(3) == 0) {
                if (npools6 < 200)
                    pool_note6(a);
                gve_trigger_reset(a);
                gqi_rx_cursor = 0;
                gqi_dev_in_packet = false;
            }
            while (nheld6 > 200)
                release6(0);
        }
        __atomic_store_n(&stop6, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < 3; i++)
            pthread_join(t[i], 0);
        for (int s = 0; s < MB6; s++)
            if (mb6[s]) {
                pbuf_free(mb6[s]);
                mb6[s] = 0;
            }
        finish6(a, 2000);
        CHECK(!bad6 && pbufs_live == live0, "format %d: %d packets changed, %d "
              "pbufs leaked", f, bad6, pbufs_live - live0);
        rprintf("format %d: %d released by other CPUs\n", f, freed6);
    }
}
#endif

static boolean rev6_run(const char *n)
{
    rev6_layout_check();
    if (same_scenario(n, "rev6_fuzz"))
        scenario_rev6_fuzz();
    else if (same_scenario(n, "rev6_oom"))
        scenario_rev6_oom_sweep();
#ifdef GVE_HARNESS_SMP
    else if (same_scenario(n, "rev6_conc"))
        scenario_rev6_conc();
#endif
    else
        return false;
    CHECK(!g_lwip_asserts, "%d lwIP assertions", g_lwip_asserts);
    return true;
}
