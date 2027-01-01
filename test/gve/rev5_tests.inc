/* Review round 5 tests (check branch only).  Included by harness.c after
 * rev4_tests.inc, whose device and packet helpers they use. */

static u32 r5_inflight(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return __atomic_load_n(&a->tx_dqo[0].head, __ATOMIC_ACQUIRE) -
               __atomic_load_n(&a->tx_dqo[0].desc_tail, __ATOMIC_ACQUIRE);
#endif
    return __atomic_load_n(&a->tx[0].head, __ATOMIC_ACQUIRE) -
           __atomic_load_n(&a->tx[0].tail, __ATOMIC_ACQUIRE);
}
static boolean r5_flag(gve a)
{
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (a->dqo)
        return a->tx_dqo[0].irq_armed;
#endif
    return a->tx[0].irq_armed;
}

/* ---- random interleavings, strict device ----
 * As the round 4 fuzz, and: DQO misses, reinjections and descriptor
 * completions, packets up to 9216 bytes in every format, watchdog ticks at
 * random.  The device raises an interrupt only for a completion written while
 * armed: nothing is remembered from a masked time.  After the silence, with no
 * further send and no tick, every packet is released, every tag and slot is
 * back, and driver and device agree that the interrupt is armed. */
static u16 r5_miss[4096];
static u32 r5_nmiss, r5_overflow, r5_misses, r5_maxq;

static void r5_latch(void)
{
    if (g_irq_armed[0]) {
        r4_irq_pend = 1;
        if (r4_dqo(r4_a))
            g_irq_armed[0] = false;
    }
}
#ifdef GVE_DEV_OPT_ID_DQO_RDA
static void r5_post(u8 type, u16 tag)
{
    gve_tx_dqo_queue tx = &r4_a->tx_dqo[0];
    u32 size = tx->mask + 1, n = r4_cq++;
    if (n - tx->compl_head >= size)
        r5_overflow++;
    struct gve_tx_compl_desc_dqo *c = &tx->compl[n & tx->mask];
    c->completion_tag = tag;
    c->id_type_gen = (type << GVE_DQO_COMPL_TYPE_SHIFT) |
        (((n / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT);
}
static boolean r5_reinject(void)
{
    if (!r5_nmiss)
        return false;
    u32 i = r4_rnd(r5_nmiss);
    u16 tag = r5_miss[i];
    r5_miss[i] = r5_miss[--r5_nmiss];
    r5_post(GVE_DQO_COMPL_TYPE_REINJECT, tag);
    r5_latch();
    return true;
}
#else
static boolean r5_reinject(void) { return false; }
#endif
static boolean r5_step(void)
{
    if (!r4_dqo(r4_a))
        return r4_step();
#ifdef GVE_DEV_OPT_ID_DQO_RDA
    if (r4_fetch == r4_db)
        return false;
    gve_tx_dqo_queue tx = &r4_a->tx_dqo[0];
    struct gve_tx_pkt_desc_dqo *d;
    boolean report = false;
    r4_got = r4_seq = 0;
    if ((tx->desc[r4_fetch++ & tx->mask].dtype_flags & 0x1f) !=
            GVE_DQO_TX_DTYPE_CTX)
        r4_bad++;
    do {
        d = &tx->desc[r4_fetch++ & tx->mask];
        r4_bytes(pointer_from_u64(d->buf_addr), d->buf_size);
        report = report || (d->dtype_flags & GVE_DQO_TX_REPORT);
    } while (!(d->dtype_flags & GVE_DQO_TX_EOP) && r4_fetch != r4_db);
    u16 tag = d->compl_tag;
    r4_packet_end();
    if (r4_rnd(8) == 0) {
        r5_misses++;
        if (r4_rnd(2))
            r5_post(GVE_DQO_COMPL_TYPE_MISS, tag);
        else
            r5_post(GVE_DQO_COMPL_TYPE_PKT, tag | GVE_DQO_ALT_MISS_COMPL_BIT);
        r5_miss[r5_nmiss++] = tag;
    } else {
        r5_post(GVE_DQO_COMPL_TYPE_PKT, tag);
    }
    if (report)
        r5_post(4, r4_fetch & tx->mask);
    r5_latch();
#endif
    return true;
}
static void r5_arm_hook(u32 n)
{
    if (n == 0 && r4_race && r4_rnd(3) == 0) {
        boolean armed = g_irq_armed[0];
        g_irq_armed[0] = false;
        if (r4_rnd(4) || !r5_reinject())
            r5_step();
        g_irq_armed[0] = armed;
    }
}
static void r5_send(void)
{
    u32 seq = r4_next++;
    u32 total = 4 + (r4_rnd(4) ? r4_rnd(1500) : r4_rnd(9213));
    int nseg = r4_rnd(2) ? 1 : 1 + r4_rnd(14);
    struct pbuf *p = 0;
#ifdef __SANITIZE_ADDRESS__
    /* runtime_memcpy reads whole words: past an odd end, harmlessly. */
    total = MIN(pad(total, 8), 9216);
#endif
    for (u32 off = 0; off < total; nseg--) {
        u32 len = total - off;
        if (nseg > 1)
            len = MIN(len, pad(1 + r4_rnd(2 * len / nseg + 1), 8));
        struct pbuf *q = make_pkt(len);
        for (u32 k = 0; k < len; k++, off++)
            ((u8 *)q->payload)[k] = off < 4 ? (u8)(seq >> (8 * off)) :
                                    (u8)(seq * 7 + off);
        if (p)
            pbuf_cat(p, q);
        else
            p = q;
    }
    r4_len[seq] = total;
    if (r4_a->ndev.n.linkoutput(&r4_a->ndev.n, p) != ERR_OK)
        r4_bad++;
    pbuf_free(p);
}
static void r5_task(void)
{
    boolean reset = g_deferred_n &&
        g_deferred_list[0] == (thunk)&r4_a->reset_handler;
    if (reset) {
        r5_nmiss = 0;
        r4_irq_pend = r4_rnd(2) ? r4_irq_pend : 0;
    }
    r4_run_task();
}
static void r5_fuzz(boolean resets)
{
    int saved_tp = total_processors;
    static const int pages[] = { 5, 8, 16, 64 };
    for (int f = 0; f < R4_NFMT; f++) {
        int failed = 0;
        u32 total = 0, irqs = 0, waited = 0, writes = 0, held = 0;
        r5_overflow = r5_misses = r5_maxq = 0;
        for (int s = 0; s < 200; s++) {
            r4_seed = 104729 * s + 17;
            desc_model_reset();
            g_desc_tx_entries = (s % 3 == 0) ? 64 : (s % 3 == 1) ? 128 : 256;
            g_desc_tx_pages = pages[(s >> 1) & 3];
            gve a = r4_a = bring_up(r4_fmts[f], 1);
            desc_model_reset();
            r4_db = r4_fetch = r4_cq = r4_top = r4_sent = r4_next = 0;
            r4_late = r4_bad = r4_irqs = r4_irq_pend = 0;
            r5_nmiss = 0;
            r4_race = true;
            g_irq_writes[0] = 0;
            watch_resets((thunk)&a->reset_handler);
            int live0 = pbufs_live;
            g_db_hook = r4_doorbell;
            g_irq_arm_hook = r5_arm_hook;
            g_defer_bh = g_defer_async = 1;
            sched_reset();
            u32 bias = 2 + r4_rnd(5);
            for (int i = 0; i < 4000; i++) {
                while (g_deferred_n > 40)
                    r5_task();
                u32 r = r4_rnd(12);
                if (r < bias) {
                    if (queue_length(h_br(a)) < 1000)
                        r5_send();
                } else if (r < 8) {
                    r5_step();
                } else if (r == 8) {
                    r5_reinject();
                } else if (r == 9) {
                    r4_irq();
                } else {
                    r5_task();
                }
                if (g_deferred_n > r5_maxq)
                    r5_maxq = g_deferred_n;
                if (r4_rnd(300) == 0)
                    apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
                if (resets && r4_rnd(700) == 0)
                    gve_trigger_reset(a);
            }
            waited += queue_length(h_br(a));
            boolean progress = true;
            while (progress) {
                progress = false;
                while (r5_step())
                    progress = true;
                while (r5_reinject())
                    progress = true;
                if (r4_irq())
                    progress = true;
                while (g_deferred_n) {
                    r5_task();
                    progress = true;
                }
            }
            u32 left = r5_inflight(a);
            int pool = 0;
#ifdef GVE_DEV_OPT_ID_DQO_RDA
            if (a->dqo) {
                gve_tx_dqo_queue tx = &a->tx_dqo[0];
                pool = (int)(tx->mask + 1 - (tx->tags_ntc - tx->tags_ntu));
#ifdef GVE_DEV_OPT_ID_DQO_QPL
                if (a->dqo_qpl)
                    pool += tx->qpl_num_slots - tx->qpl_free_slots;
#endif
            } else
#endif
            if (!r4_rda(a))
                pool = a->tx[0].qpl_used;
            held += left != 0;
            boolean ok = queue_empty(h_br(a)) && !r4_late && !r4_bad && !left &&
                !pool && pbufs_live == live0 && g_irq_armed[0] &&
                (resets || (r4_sent == r4_next && !g_resets));
            if (!ok && !failed++)
                rprintf("  format %d seed %d: %d of %d sent, %d waiting, "
                        "%d late, %d bad, %d in flight, %d of the pools "
                        "missing, %d pbufs, flag %d, device armed %d, "
                        "%d resets\n", f, s, r4_sent, r4_next,
                        (int)queue_length(h_br(a)), r4_late, r4_bad, left,
                        pool, pbufs_live - live0, r5_flag(a), g_irq_armed[0],
                        (int)g_resets);
            g_defer_bh = g_defer_async = 0;
            total += r4_sent;
            irqs += r4_irqs;
            writes += g_irq_writes[0];
            g_db_hook = 0;
            g_irq_arm_hook = 0;
            sched_reset();
        }
        rprintf("  format %d: %d packets, %d waiting at the start of the "
                "silence, %d misses, %d interrupts, %d interrupt writes, "
                "%d ring overflows, at most %d tasks queued\n", f, total,
                waited, r5_misses, irqs, writes, r5_overflow, r5_maxq);
        CHECK(!failed, "format %d: %d of 200 seeds failed (%d with completed "
              "packets held)", f, failed, held);
        CHECK(!r5_overflow, "format %d: completion ring overflow", f);
    }
    total_processors = saved_tp;
}
static void scenario_rev5_fuzz(void) { r5_fuzz(false); }
static void scenario_rev5_fuzz_reset(void) { r5_fuzz(true); }

/* ---- interrupts nobody asked for do not feed themselves ---- */
static void scenario_rev5_spurious(void)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = h_tx_bring_up(r4_fmts[f]);
        g_irq_writes[0] = 0;
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        int most = 0;
        for (int i = 0; i < 1000; i++) {
            g_irq_armed[0] = false;
            apply(g_msix_handlers[0]);
            if (g_deferred_n > most)
                most = g_deferred_n;
            drain_deferred();
        }
        g_defer_bh = g_defer_async = 0;
        rprintf("  format %d: 1000 interrupts, %d writes, at most %d tasks\n",
                f, g_irq_writes[0], most);
        CHECK(most == 1 && g_irq_writes[0] <= 2000 && g_irq_armed[0],
              "format %d: writes %d, tasks %d, armed %d", f, g_irq_writes[0],
              most, g_irq_armed[0]);
    }
    total_processors = saved_tp;
}

/* ---- the first packet after a reset ---- */
static void scenario_rev5_after_reset(void)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = h_tx_bring_up(r4_fmts[f]);
        gve_trigger_reset(a);
        o_fetch = o_cq = 0;
        rprintf("  format %d: after the reset flag %d, device %d\n", f,
                r5_flag(a), g_irq_armed[0]);
        struct pbuf *p = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        o_step(a);
        h_tx_irq(a);
        CHECK(p->ref == 1 && !r5_inflight(a), "format %d: completed and not "
              "released, ref %d", f, p->ref);
        pbuf_free(p);
    }
    total_processors = saved_tp;
}

/* ---- turnup against a drain on another CPU ----
 * Two packets go out after DEVICE_RUNNING is set and before the turnup.  The
 * first completes and interrupts; its drain runs between the flag store and the
 * doorbell of the turnup; the second completes while the device is masked. */
static struct pbuf *r5_p[2];
static void r5_tu_arm(u32 n)
{
    if (n != 0)
        return;
    gve a = g_life_netif->state;
    g_irq_arm_hook = 0;
    if (r4_dqo(a))      /* in GQI the drain itself does this write */
        drain_deferred();
    o_step(a);
}
static void r5_tu_status(void)
{
    gve a = g_life_netif->state;
    o_fetch = o_cq = 0;
    for (int i = 0; i < 2; i++) {
        r5_p[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, r5_p[i]);
    }
    o_step(a);
    h_tx_irq(a);
    g_irq_arm_hook = r5_tu_arm;
}
static void scenario_rev5_turnup(void)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = bring_up_probe_only(r4_fmts[f], 1);
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        g_status_read_hook = r5_tu_status;
        boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        drain_deferred();
        g_irq_arm_hook = 0;
        g_defer_bh = g_defer_async = 0;
        CHECK(ok, "format %d: setup", f);
        CHECK(o_cq == 2 || !r4_dqo(a), "format %d: both completed", f);
        CHECK(!r5_inflight(a), "format %d: %d descriptors completed before the "
              "turnup's arming stay uncleaned (flag %d, device %d)", f,
              r5_inflight(a), r5_flag(a), g_irq_armed[0]);
    }
    total_processors = saved_tp;
}

/* ---- a setup that fails after a packet was sent ---- */
static void r5_sf_arm(u32 n)
{
    if (n != 0)
        return;
    g_irq_arm_hook = 0;
    o_step(g_life_netif->state);
}
static void r5_sf_cmd(u32 d)
{
    gve a = g_life_netif->state;
    if (be32toh(a->adminq[(d - 1) & a->adminq_mask].opcode) !=
            GVE_ADMINQ_CONFIGURE_RSS)
        return;
    g_r5_cmd_hook = 0;
    o_fetch = o_cq = 0;
    g_irq_arm_hook = r5_sf_arm;
    struct pbuf *p = make_pkt(64);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    pbuf_free(p);
}
static void r5_sf_drain(void *arg) { drain_deferred(); }
static void scenario_rev5_setup_fail(void)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = bring_up_probe_only(r4_fmts[f], 1);
        a->rss_supported = true;
        g_adminq_noanswer_op = GVE_ADMINQ_CONFIGURE_RSS;
        g_defer_bh = g_defer_async = 1;
        sched_reset();
        g_r5_cmd_hook = r5_sf_cmd;
        boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        g_irq_arm_hook = 0;
        g_adminq_noanswer_op = 0;
        int n = deferred_count(h_enqueue_task(a));
        int fault = trap_call(r5_sf_drain, 0);
        g_defer_bh = g_defer_async = 0;
        sched_reset();
        rprintf("  format %d: setup %d, hook ran %d, %d drains queued\n", f, ok,
                !g_r5_cmd_hook, n);
        g_r5_cmd_hook = 0;
        CHECK(!ok, "format %d: setup was to fail", f);
        CHECK(!fault, "format %d: a drain queued before the failure touched "
              "the freed queue", f);
    }
    total_processors = saved_tp;
}

/* ---- a hung device, packets of several segments ---- */
static void scenario_rev5_hang(void)
{
    int saved_tp = total_processors;
    static const int rings[] = { 64, 128, 256, 512, 1024 };
    static const int segs[] = { 1, 2, 3, 4, 10 };
    for (int f = 0; f < R4_NFMT; f++)
        for (int r = 0; r < 5; r++)
            for (int k = 0; k < 5; k++) {
                desc_model_reset();
                g_desc_tx_entries = rings[r];
                g_desc_tx_pages = 512;
                gve a = h_tx_bring_up(r4_fmts[f]);
                desc_model_reset();
                for (int i = 0; i < 1100; i++) {
                    struct pbuf *p = make_chain(segs[k], 64);
                    a->ndev.n.linkoutput(&a->ndev.n, p);
                    pbuf_free(p);
                }
                timestamp *ts = a->tx[0].tx_timestamps;
#ifdef GVE_DEV_OPT_ID_DQO_RDA
                if (a->dqo)
                    ts = a->tx_dqo[0].tx_timestamps;
#endif
                int n = 0;
                for (int i = 0; i < rings[r]; i++)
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
                sched_reset();
                rprintf("  format %d ring %d, %d segments: %d expired, %s\n",
                        f, rings[r], segs[k], n,
                        g_resets ? ss("reset") : ss("NO RESET"));
                CHECK(g_resets, "format %d ring %d, %d segments: full, hung, "
                      "no reset", f, rings[r], segs[k]);
            }
    total_processors = saved_tp;
}

#ifdef GVE_HARNESS_SMP
/* The round 4 stress with a strict device: it interrupts only for what it
 * completed while armed.  Each burst must be sent and cleaned. */
static void *r5s_device(void *arg)
{
    set_cpu(0);
    u32 fetch = 0, cq = 0, rnd = 1;
    while (!__atomic_load_n(&r4s_stop, __ATOMIC_ACQUIRE)) {
        u32 db = __atomic_load_n(&r4s_db, __ATOMIC_ACQUIRE);
        rnd = rnd * 1103515245 + 12345;
        u32 max = 1 + ((rnd >> 16) & 63);
        u32 before = fetch;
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
        if (fetch != before &&
            __atomic_exchange_n(&g_irq_armed[0], false, __ATOMIC_SEQ_CST)) {
            __atomic_store_n(&r4s_pend, 1, __ATOMIC_SEQ_CST);
            r5_misses++;
        }
        for (volatile u32 k = 0; k < ((rnd >> 8) & 255); k++)
            ;
    }
    return 0;
}
static void scenario_rev5_stress(void)
{
    int saved_tp = total_processors;
    for (int f = 0; f < R4_NFMT; f++) {
        gve a = r4s_a = bring_up(r4_fmts[f], 1);
        watch_resets((thunk)&a->reset_handler);
        r4s_db = 0;
        r4s_stop = r4s_round = r4s_done = r4s_pend = 0;
        r4s_late = r4s_total = 0;
        r5_misses = 0;
        zero(r4s_seen, sizeof(r4s_seen));
        g_db_hook = r4s_doorbell;
        g_irq_writes[0] = 0;
        pthread_t d, q, s[R4_NS];
        pthread_create(&d, 0, r5s_device, 0);
        pthread_create(&q, 0, r4s_irq, 0);
        for (u64 i = 0; i < R4_NS; i++)
            pthread_create(&s[i], 0, r4s_sender, pointer_from_u64(i));
        int lost = 0;
        for (int r = 1; r <= R4_ROUNDS && !lost; r++) {
            __atomic_store_n(&r4s_round, r, __ATOMIC_RELEASE);
            timestamp t0 = now(CLOCK_ID_MONOTONIC);
            while (__atomic_load_n(&r4s_total, __ATOMIC_ACQUIRE) <
                       r * R4_NS * R4_PER || r5_inflight(a)) {
                kern_pause();
                if (now(CLOCK_ID_MONOTONIC) - t0 > seconds(10)) {
                    rprintf("  format %d burst %d: %d of %d sent, %d waiting, "
                            "%d in flight, flag %d, device armed %d\n", f, r,
                            r4s_total, r * R4_NS * R4_PER,
                            (int)queue_length(h_br(a)), r5_inflight(a),
                            r5_flag(a), g_irq_armed[0]);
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
        g_db_hook = 0;
        rprintf("  format %d: %d sent, %d out of order, %d interrupts, %d "
                "interrupt writes\n", f, r4s_total, r4s_late, r5_misses,
                g_irq_writes[0]);
        CHECK(!lost, "format %d: a burst was not sent and cleaned in 10 s", f);
        CHECK(!r4s_late, "format %d: %d out of order", f, r4s_late);
    }
    total_processors = saved_tp;
}
#endif

static boolean rev5_run(const char *name)
{
#define S(f) { #f, f }
    static const struct {
        const char *name;
        void (*run)(void);
    } t[] = {
        S(scenario_rev5_fuzz), S(scenario_rev5_fuzz_reset),
        S(scenario_rev5_spurious), S(scenario_rev5_after_reset),
        S(scenario_rev5_turnup), S(scenario_rev5_setup_fail),
        S(scenario_rev5_hang),
#ifdef GVE_HARNESS_SMP
        S(scenario_rev5_stress),
#endif
    };
#undef S
    for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (same_scenario(name, t[i].name)) {
            t[i].run();
            return true;
        }
    return false;
}
