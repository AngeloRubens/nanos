/* Review round 4 tests (check branch only).  Included by harness.c before
 * main.  Uses only the h_ helpers, so that it also builds on the r2c trees. */

static const u16 r4_fmts[] = { 0,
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
#define R4_NFMT ((int)(sizeof(r4_fmts) / sizeof(r4_fmts[0])))

static boolean r4_dqo(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    return a->dqo;
#else
    return false;
#endif
}
static boolean r4_dqo_qpl(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_QPL
    return a->dqo && a->dqo_qpl;
#else
    return false;
#endif
}
static boolean r4_rda(gve a)
{
#ifdef GVE_DEV_OPT_ID_GQI_RDA
    if (a->raw_addressing)
        return true;
#endif
    return r4_dqo(a) && !r4_dqo_qpl(a);
}

static u32 r4_seed;
static u32 r4_rnd(u32 n)
{
    r4_seed = r4_seed * 1103515245 + 12345;
    return ((r4_seed >> 16) & 0x7fff) % n;
}

/* ---- a page list shorter than one packet ---- */

static u8 r4_area[64 * 1024] __attribute__((aligned(4096)));

static gve r4_small_qpl(int pages)
{
    desc_model_reset();
    g_desc_tx_pages = pages;
    gve a = bring_up(0, 1);
    desc_model_reset();
    gve_tx_queue tx = &a->tx[0];
    CHECK(tx->qpl_size == pages * PAGESIZE, "page list of %d bytes",
          tx->qpl_size);
    /* Same size, but with room behind it, so that a write past the end does
     * not break the test's heap. */
    runtime_memset(r4_area, 0xee, sizeof(r4_area));
    tx->qpl_base = r4_area;
    return a;
}

/* 2 pages: a 9000 byte packet (jumbo MTU) does not fit at all. */
static void scenario_rev4_qpl_overflow(void)
{
    rprintf("scenario_rev4_qpl_overflow\n");
    int saved_tp = total_processors;
    gve a = r4_small_qpl(2);
    gve_tx_queue tx = &a->tx[0];
    struct pbuf *p = make_pkt(8910);
    runtime_memset(p->payload, 0x11, p->len);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    int past = 0;
    for (u32 i = tx->qpl_size; i < sizeof(r4_area); i++)
        past += r4_area[i] != 0xee;
    rprintf("  head %d, waiting %d, running %d\n", tx->head,
            (int)queue_length(tx->br), tx->running);
    CHECK(past == 0, "%d bytes written past the end of the page list", past);
    total_processors = saved_tp;
}

/* 4 pages: the second segment wraps onto the first of the same packet. */
static void scenario_rev4_qpl_overlap(void)
{
    rprintf("scenario_rev4_qpl_overlap\n");
    int saved_tp = total_processors;
    gve a = r4_small_qpl(4);
    gve_tx_queue tx = &a->tx[0];
    for (int i = 0; i < 8; i++) {
        struct pbuf *q = make_pkt(i ? 1024 : 512);
        a->ndev.n.linkoutput(&a->ndev.n, q);
        pbuf_free(q);
        h_complete(a, 0);
        apply(h_enqueue_task(a));
    }
    CHECK(tx->qpl_head == 7680 && tx->qpl_used == 0, "at %d, %d used",
          tx->qpl_head, tx->qpl_used);
    u32 slot = tx->head;
    struct pbuf *p = make_pkt(14);
    runtime_memset(p->payload, 0x22, 14);
    struct pbuf *d = make_pkt(8896);
    runtime_memset(d->payload, 0x33, d->len);
    pbuf_cat(p, d);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    rprintf("  %d descriptors, waiting %d, running %d\n", tx->head - slot,
            (int)queue_length(tx->br), tx->running);
    if (tx->head != slot) {
        u8 *hdr = r4_area +
            be64toh(tx->desc[slot & tx->mask].pkt.seg_addr);
        int bad = 0;
        for (int i = 0; i < 14; i++)
            bad += hdr[i] != 0x22;
        CHECK(bad == 0, "%d of the 14 header bytes were overwritten by the "
              "payload of the same packet", bad);
    }
    total_processors = saved_tp;
}

/* ---- DQO-QPL: a long chain whose copy is larger than a bounce slot ---- */
#ifdef GVE_DEV_OPT_ID_DQO_QPL
static void scenario_rev4_dqo_qpl_long_chain(void)
{
    rprintf("scenario_rev4_dqo_qpl_long_chain\n");
    int saved_tp = total_processors;
    gve a = h_tx_bring_up(GVE_DEV_OPT_ID_DQO_QPL);
    gve_tx_dqo_queue tx = &a->tx_dqo[0];
    for (int n = 10; n <= 11; n++) {
        u32 head = tx->head;
        struct pbuf *p = make_chain(n, 300);
        err_t e = a->ndev.n.linkoutput(&a->ndev.n, p);
        rprintf("  %d segments of 300: result %d, %d descriptors\n", n, e,
                tx->head - head);
        CHECK(tx->head != head, "%d segments of 300 bytes: accepted (%d) and "
              "silently dropped", n, e);
        pbuf_free(p);
    }
    total_processors = saved_tp;
}
#endif

/* ---- a device that stops completing, on a full ring ---- */
static void scenario_rev4_hang_detected(void)
{
    rprintf("scenario_rev4_hang_detected\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = h_tx_bring_up(r4_fmts[f]);
        for (int i = 0; i < 1000; i++) {
            struct pbuf *p = make_pkt(64);
            a->ndev.n.linkoutput(&a->ndev.n, p);
            pbuf_free(p);
        }
        timestamp *ts = a->tx[0].tx_timestamps;
#ifdef GVE_DEV_OPT_ID_DQO_RDA
        if (a->dqo)
            ts = a->tx_dqo[0].tx_timestamps;
#endif
        int n = 0;
        for (int i = 0; i < 256; i++)
            if (ts[i]) {
                ts[i] = 1;
                n++;
            }
        g_defer_bh = g_defer_async = 1;
        watch_resets((thunk)&a->reset_handler);
        for (int i = 0; i < 20; i++) {
            sched_reset();
            apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
        }
        g_defer_bh = g_defer_async = 0;
        rprintf("  format %d: %d packets expired, %d resets\n", f, n,
                (int)g_resets);
        CHECK(g_resets > 0, "format %d: full 256 ring, all %d packets expired,"
              " 20 ticks, no reset", f, n);
    }
    total_processors = saved_tp;
}

/* ---- an acknowledged-by-device packet keeps the stack's pbuf busy ---- */
static void scenario_rev4_completed_ref(void)
{
    rprintf("scenario_rev4_completed_ref\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = h_tx_bring_up(r4_fmts[f]);
        struct pbuf *p = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        h_complete(a, 0);
        boolean irq = h_tx_irq(a);
        int before = p->ref;
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
        rprintf("  format %d: completed, interrupt %d, ref %d; after a "
                "watchdog tick ref %d\n", f, irq, before, p->ref);
        CHECK(before == 1, "format %d: the packet is sent and completed, the "
              "driver still holds it", f);
    }
    total_processors = saved_tp;
}

/* ---- random interleavings ----
 * Sends, completions, late interrupts, completions just before an arming and
 * postponed tasks, in random order, on small and large rings.  The device sees
 * only what a doorbell announced.  Then silence: completions and interrupts
 * alone, no watchdog, must send the rest, in order and with the right bytes. */
#define R4_MAXSEQ 20000
static u16 r4_len[R4_MAXSEQ];
static u32 r4_db, r4_fetch, r4_cq, r4_top, r4_sent, r4_next;
static int r4_late, r4_bad, r4_irq_pend, r4_irqs;
static boolean r4_race;
static gve r4_a;

static void r4_doorbell(u64 offset, u32 val)
{
    if (offset != 0)
        return;
    if (r4_dqo(r4_a)) {
#ifdef GVE_DEV_OPT_ID_DQO_RDA
        gve_tx_dqo_queue tx = &r4_a->tx_dqo[0];
        r4_db += (val - r4_db) & tx->mask;
#endif
    } else {
        r4_db = be32toh(val);
    }
}

static u32 r4_got, r4_seq;
static void r4_bytes(const u8 *d, u32 len)
{
    for (u32 i = 0; i < len; i++, r4_got++) {
        if (r4_got < 4)
            r4_seq |= (u32)d[i] << (8 * r4_got);
        else if (d[i] != (u8)(r4_seq * 7 + r4_got))
            r4_bad++;
    }
}
static void r4_packet_end(void)
{
    if (r4_seq >= r4_next || r4_got != r4_len[r4_seq])
        r4_bad++;
    else if (r4_seq < r4_top)
        r4_late++;
    else
        r4_top = r4_seq + 1;
    r4_sent++;
}

/* Complete one packet; an interrupt is latched if it was armed. */
static boolean r4_step(void)
{
    gve a = r4_a;
    if (r4_fetch == r4_db)
        return false;
    r4_got = r4_seq = 0;
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        u32 size = tx->mask + 1;
        struct gve_tx_pkt_desc_dqo *d;
        if ((tx->desc[r4_fetch++ & tx->mask].dtype_flags & 0x1f) !=
                GVE_DQO_TX_DTYPE_CTX)
            r4_bad++;
        do {
            d = &tx->desc[r4_fetch++ & tx->mask];
            r4_bytes(pointer_from_u64(d->buf_addr), d->buf_size);
        } while (!(d->dtype_flags & GVE_DQO_TX_EOP) && r4_fetch != r4_db);
        u32 n = r4_cq++;
        struct gve_tx_compl_desc_dqo *c = &tx->compl[n & tx->mask];
        c->completion_tag = d->compl_tag;
        c->id_type_gen =
            (GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
            (((n / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT);
    } else
#endif
    {
        gve_tx_queue tx = &a->tx[0];
        int n = tx->desc[r4_fetch & tx->mask].pkt.desc_cnt;
        for (int i = 0; i < n; i++) {
            /* same place in both descriptor layouts for seg_addr */
            u32 slot = r4_fetch++ & tx->mask;
            u32 len = be16toh(i ? tx->desc[slot].seg.seg_len :
                              tx->desc[slot].pkt.seg_len);
            u64 addr = be64toh(tx->desc[slot].seg.seg_addr);
            r4_bytes(r4_rda(a) ? pointer_from_u64(addr) :
                     (u8 *)tx->qpl_base + addr, len);
        }
        a->event_counters[tx->event_counter_idx] = htobe32(r4_fetch);
    }
    r4_packet_end();
    if (g_irq_armed[0]) {
        r4_irq_pend = 1;
        if (r4_dqo(a))
            g_irq_armed[0] = false;
    }
    return true;
}

static void r4_arm_hook(u32 n)
{
    if (n == 0 && r4_race && r4_rnd(3) == 0) {
        boolean armed = g_irq_armed[0];
        g_irq_armed[0] = false;         /* not armed yet: no interrupt */
        r4_step();
        g_irq_armed[0] = armed;
    }
}

static void r4_send(boolean big)
{
    u32 seq = r4_next++;
    int nseg = 1 + r4_rnd(12);
    if (r4_rnd(2))
        nseg = 1;
    u32 max = nseg > 10 ? 150 : 900;
    if (nseg == 1)
        max = (big && !r4_dqo_qpl(r4_a)) ? 9000 : 1500;
    struct pbuf *p = 0;
    u32 off = 0;
    for (int i = 0; i < nseg; i++) {
        u16 len = 4 + r4_rnd(max - 4);
#ifdef __SANITIZE_ADDRESS__
        /* runtime_memcpy reads whole words: past an odd end, harmlessly. */
        len = pad(len, 8);
#endif
        struct pbuf *q = make_pkt(len);
        for (u32 k = 0; k < len; k++, off++)
            ((u8 *)q->payload)[k] = off < 4 ? (u8)(seq >> (8 * off)) :
                                    (u8)(seq * 7 + off);
        if (p)
            pbuf_cat(p, q);
        else
            p = q;
    }
    r4_len[seq] = off;
    if (r4_a->ndev.n.linkoutput(&r4_a->ndev.n, p) != ERR_OK)
        r4_bad++;
    pbuf_free(p);
}

static void r4_run_task(void)
{
    if (!g_deferred_n)
        return;
    thunk t = g_deferred_list[0];
    g_deferred_n--;
    for (int i = 0; i < g_deferred_n; i++)
        g_deferred_list[i] = g_deferred_list[i + 1];
    boolean reset = t == (thunk)&r4_a->reset_handler;
    if (reset)
        r4_race = false;    /* no completions of the old rings */
    apply(t);
    if (reset) {
        r4_race = true;
        r4_db = r4_fetch = r4_cq = 0;
        r4_a->event_counters[0] = 0;
    }
}
static boolean r4_irq(void)
{
    if (!r4_irq_pend)
        return false;
    r4_irq_pend = 0;
    r4_irqs++;
    apply(g_msix_handlers[0]);
    return true;
}

static void r4_fuzz(boolean resets)
{
    int saved_tp = total_processors;
    static const int pages[] = { 5, 8, 16, 64 };
    for (int f = 0; f < R4_NFMT; f++) {
        int stalls = 0, first = -1;
        u32 total = 0, irqs = 0, waited = 0, writes = 0;
        for (int s = 0; s < 120; s++) {
            r4_seed = 7919 * s + 13;
            desc_model_reset();
            g_desc_tx_entries = (s & 1) ? 64 : 256;
            g_desc_tx_pages = pages[(s >> 1) & 3];
            gve a = r4_a = bring_up(r4_fmts[f], 1);
            desc_model_reset();
            r4_db = r4_fetch = r4_cq = r4_top = r4_sent = r4_next = 0;
            r4_late = r4_bad = r4_irqs = 0;
            r4_irq_pend = 0;
            r4_race = true;
            g_irq_writes[0] = 0;
            int live0 = pbufs_live;
            g_db_hook = r4_doorbell;
            g_irq_arm_hook = r4_arm_hook;
            g_defer_bh = g_defer_async = 1;
            sched_reset();
            int send_bias = 2 + r4_rnd(5);
            for (int i = 0; i < 4000; i++) {
                if (g_deferred_n > 40)
                    r4_run_task();
                u32 r = r4_rnd(10);
                if (r < (u32)send_bias) {
                    if (queue_length(h_br(a)) < 1000)
                        r4_send(((s >> 1) & 3) == 3);
                } else if (r < 8) {
                    r4_step();
                } else if (r == 8) {
                    r4_irq();
                } else {
                    r4_run_task();
                }
                if (resets && r4_rnd(1000) == 0)
                    gve_trigger_reset(a);
            }
            waited += queue_length(h_br(a));
            /* silence */
            boolean progress = true;
            while (progress) {
                progress = false;
                while (r4_step())
                    progress = true;
                if (r4_irq())
                    progress = true;
                while (g_deferred_n) {
                    r4_run_task();
                    progress = progress || r4_fetch != r4_db;
                }
            }
            g_defer_bh = g_defer_async = 0;
            boolean ok = queue_empty(h_br(a)) && !r4_late && !r4_bad &&
                         (resets || r4_sent == r4_next);
            if (!ok) {
                stalls++;
                if (first < 0) {
                    first = s;
                    rprintf("  format %d seed %d: %d of %d sent, %d waiting, "
                            "%d late, %d bad, device armed %d, running %d\n",
                            f, s, r4_sent, r4_next,
                            (int)queue_length(h_br(a)), r4_late, r4_bad,
                            g_irq_armed[0],
#ifdef GVE_DEV_OPT_ID_DQO_RDA
                            a->dqo ? a->tx_dqo[0].running :
#endif
                            a->tx[0].running);
                }
            } else {
                for (int i = 0; i < 20; i++)
                    apply(h_enqueue_task(a));
                CHECK(pbufs_live == live0 || resets, "format %d seed %d: %d "
                      "pbufs leaked", f, s, pbufs_live - live0);
            }
            total += r4_sent;
            irqs += r4_irqs;
            writes += g_irq_writes[0];
            g_db_hook = 0;
            g_irq_arm_hook = 0;
            sched_reset();
        }
        rprintf("  format %d: %d packets, %d waiting at the start of the "
                "silence, %d interrupts, %d interrupt doorbell writes\n", f,
                total, waited, irqs, writes);
        CHECK(!stalls, "format %d: %d of 120 seeds failed, first %d", f,
              stalls, first);
    }
    total_processors = saved_tp;
}
static void scenario_rev4_fuzz(void)
{
    rprintf("scenario_rev4_fuzz\n");
    r4_fuzz(false);
}
static void scenario_rev4_fuzz_reset(void)
{
    rprintf("scenario_rev4_fuzz_reset\n");
    r4_fuzz(true);
}

#ifdef GVE_HARNESS_SMP
/* Threads: 3 senders, a device, a separate late interrupt, a watchdog that
 * ticks all the time (R4_WD).  Order per sender, all sent, no false reset. */
#ifndef R4_ROUNDS
#define R4_ROUNDS 1500
#endif
#define R4_NS 3
#define R4_PER 250
static gve r4s_a;
static u32 r4s_db;
static int r4s_stop, r4s_round, r4s_done, r4s_pend, r4s_ticks;
static u32 r4s_seen[R4_NS];
static int r4s_late, r4s_total;
static void r4s_doorbell(u64 offset, u32 val)
{
    if (offset == 0)
        __atomic_store_n(&r4s_db, val, __ATOMIC_RELEASE);
}
static void *r4s_sender(void *arg)
{
    u32 id = (u32)u64_from_pointer(arg), n = 0;
    set_cpu(0);
    for (int r = 1; r <= R4_ROUNDS; r++) {
        while (__atomic_load_n(&r4s_round, __ATOMIC_ACQUIRE) < r)
            kern_pause();
        for (int i = 0; i < R4_PER; i++) {
            struct pbuf *p = make_pkt(64);
            *(u32 *)p->payload = (id << 28) | n++;
            r4s_a->ndev.n.linkoutput(&r4s_a->ndev.n, p);
            pbuf_free(p);
        }
        __atomic_fetch_add(&r4s_done, 1, __ATOMIC_RELEASE);
    }
    return 0;
}
static void r4s_wire(u32 v)
{
    u32 id = v >> 28, n = v & 0xfffffff;
    if (id >= R4_NS || n != r4s_seen[id])
        r4s_late++;
    if (id < R4_NS)
        r4s_seen[id] = n + 1;
    __atomic_fetch_add(&r4s_total, 1, __ATOMIC_RELEASE);
}
static void *r4s_device(void *arg)
{
    set_cpu(0);
    u32 fetch = 0, cq = 0, rnd = 1;
    while (!__atomic_load_n(&r4s_stop, __ATOMIC_ACQUIRE)) {
        u32 db = __atomic_load_n(&r4s_db, __ATOMIC_ACQUIRE);
        rnd = rnd * 1103515245 + 12345;
        u32 max = 1 + ((rnd >> 16) & 63);
#ifdef GVE_DEV_OPT_ID_DQO_RDA
        if (r4s_a->dqo) {
            gve_tx_dqo_queue tx = &r4s_a->tx_dqo[0];
            u32 size = tx->mask + 1;
            for (; (fetch & tx->mask) != db && max; fetch++) {
                struct gve_tx_pkt_desc_dqo *d = &tx->desc[fetch & tx->mask];
                if ((d->dtype_flags & 0x1f) != GVE_DQO_TX_DTYPE_PKT)
                    continue;
                r4s_wire(*(u32 *)pointer_from_u64(d->buf_addr));
                struct gve_tx_compl_desc_dqo *c = &tx->compl[cq & tx->mask];
                c->completion_tag = d->compl_tag;
                __atomic_store_n(&c->id_type_gen,
                    (GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
                    (((cq / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT),
                    __ATOMIC_RELEASE);
                cq++;
                max--;
            }
        } else
#endif
        {
            gve_tx_queue tx = &r4s_a->tx[0];
            for (; fetch != be32toh(db) && max; fetch++, max--) {
                u64 addr = be64toh(tx->desc[fetch & tx->mask].pkt.seg_addr);
                r4s_wire(*(u32 *)(r4_rda(r4s_a) ? pointer_from_u64(addr) :
                                  (u8 *)tx->qpl_base + addr));
            }
            __atomic_store_n(
                &r4s_a->event_counters[tx->event_counter_idx],
                htobe32(fetch), __ATOMIC_RELEASE);
        }
        memory_barrier();
        if (__atomic_exchange_n(&g_irq_armed[0], false, __ATOMIC_SEQ_CST))
            __atomic_store_n(&r4s_pend, 1, __ATOMIC_SEQ_CST);
        for (volatile u32 k = 0; k < ((rnd >> 8) & 255); k++)
            ;
    }
    return 0;
}
static void *r4s_irq(void *arg)
{
    set_cpu(0);
    u32 rnd = 99;
    while (!__atomic_load_n(&r4s_stop, __ATOMIC_ACQUIRE)) {
        if (__atomic_exchange_n(&r4s_pend, 0, __ATOMIC_SEQ_CST)) {
            rnd = rnd * 1103515245 + 12345;
            for (volatile u32 k = 0; k < ((rnd >> 16) & 1023); k++)
                ;
            apply(g_msix_handlers[0]);
        } else {
            kern_pause();
        }
    }
    return 0;
}
static void *r4s_watchdog(void *arg)
{
    set_cpu(0);
    while (!__atomic_load_n(&r4s_stop, __ATOMIC_ACQUIRE)) {
        apply((timer_handler)&r4s_a->watchdog_task, (u64)0, (u64)1);
        r4s_ticks++;
        for (volatile u32 k = 0; k < 20000; k++)
            ;
    }
    return 0;
}
static void r4_stress(boolean wd)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = r4s_a = bring_up(r4_fmts[f], 1);
        watch_resets((thunk)&a->reset_handler);
        r4s_db = 0;
        r4s_stop = r4s_round = r4s_done = r4s_pend = r4s_ticks = 0;
        r4s_late = r4s_total = 0;
        zero(r4s_seen, sizeof(r4s_seen));
        g_db_hook = r4s_doorbell;
        pthread_t d, q, w, s[R4_NS];
        pthread_create(&d, 0, r4s_device, 0);
        pthread_create(&q, 0, r4s_irq, 0);
        if (wd)
            pthread_create(&w, 0, r4s_watchdog, 0);
        for (u64 i = 0; i < R4_NS; i++)
            pthread_create(&s[i], 0, r4s_sender, pointer_from_u64(i));
        int lost = 0;
        for (int r = 1; r <= R4_ROUNDS && !lost; r++) {
            __atomic_store_n(&r4s_round, r, __ATOMIC_RELEASE);
            timestamp t0 = now(CLOCK_ID_MONOTONIC);
            while (__atomic_load_n(&r4s_total, __ATOMIC_ACQUIRE) <
                       r * R4_NS * R4_PER) {
                kern_pause();
                if (now(CLOCK_ID_MONOTONIC) - t0 > seconds(10)) {
                    rprintf("  format %d burst %d: %d of %d sent, %d waiting, "
                            "armed %d\n", f, r, r4s_total, r * R4_NS * R4_PER,
                            (int)queue_length(h_br(a)), g_irq_armed[0]);
                    lost++;
                    break;
                }
            }
        }
        __atomic_store_n(&r4s_round, R4_ROUNDS, __ATOMIC_RELEASE);
        for (int i = 0; i < R4_NS; i++)
            pthread_join(s[i], 0);
        __atomic_store_n(&r4s_stop, 1, __ATOMIC_RELEASE);
        pthread_join(d, 0);
        pthread_join(q, 0);
        if (wd)
            pthread_join(w, 0);
        g_db_hook = 0;
        rprintf("  format %d: %d sent, %d out of order, %d ticks, %d resets\n",
                f, r4s_total, r4s_late, r4s_ticks, (int)g_resets);
        CHECK(!lost, "format %d: a burst waited 10 s", f);
        CHECK(!r4s_late, "format %d: %d out of order", f, r4s_late);
        CHECK(!g_resets, "format %d: %d false resets", f, (int)g_resets);
    }
    total_processors = saved_tp;
}
static void scenario_rev4_stress(void)
{
    rprintf("scenario_rev4_stress\n");
    r4_stress(false);
}
static void scenario_rev4_stress_wd(void)
{
    rprintf("scenario_rev4_stress_wd\n");
    r4_stress(true);
}
#endif
