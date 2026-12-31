/* Review round 3 tests (check branch only).  Included by harness.c before
 * main. */

#ifdef GVE_DEV_OPT_ID_DQO_RDA
#define R3_DQO
#endif
static const u16 r3_fmts[] = { 0,
#ifdef R3_DQO
    GVE_DEV_OPT_ID_DQO_RDA,
#endif
#ifdef GVE_DEV_OPT_ID_DQO_QPL
    GVE_DEV_OPT_ID_DQO_QPL,
#endif
};
#define R3_NFMT ((int)(sizeof(r3_fmts) / sizeof(r3_fmts[0])))

/* A device that completes one packet at a time and interrupts if armed. */
static u32 r3_fetch, r3_cq;
static u32 r3_seq_max;          /* highest sequence number sent, plus one */
static int r3_sent, r3_late, r3_late3, r3_irqs;
static u8 r3_gone[8192];

static void r3_wire(u32 seq)
{
    /* later packets that left before this one: 3 or more make a TCP receiver
     * send 3 duplicate ACKs */
    int ahead = 0;
    for (u32 s = seq + 1; s < r3_seq_max && ahead < 3; s++)
        ahead += r3_gone[s];
    r3_late += ahead > 0;
    r3_late3 += ahead >= 3;
    r3_gone[seq] = 1;
    if (seq + 1 > r3_seq_max)
        r3_seq_max = seq + 1;
    r3_sent++;
}

static boolean r3_step(gve a)
{
#ifdef R3_DQO
    if (a->dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        u32 size = tx->mask + 1;
        while (r3_fetch != tx->head) {
            struct gve_tx_pkt_desc_dqo *d = &tx->desc[r3_fetch++ & tx->mask];
            if ((d->dtype_flags & 0x1f) != GVE_DQO_TX_DTYPE_PKT)
                continue;
            r3_wire(*(u32 *)pointer_from_u64(d->buf_addr));
            u32 n = r3_cq++;
            struct gve_tx_compl_desc_dqo *c = &tx->compl[n & tx->mask];
            c->completion_tag = d->compl_tag;
            c->id_type_gen =
                (GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
                (((n / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT);
            return true;
        }
        return false;
    }
#endif
    gve_tx_queue tx = &a->tx[0];
    if (r3_fetch == tx->head)
        return false;
    struct gve_tx_pkt_desc *d = &tx->desc[r3_fetch++ & tx->mask].pkt;
    r3_wire(*(u32 *)((u8 *)tx->qpl_base + be64toh(d->seg_addr)));
    a->event_counters[tx->event_counter_idx] = htobe32(r3_fetch);
    return true;
}

static void r3_irq(gve a)
{
    if (g_irq_armed[0]) {
        g_irq_armed[0] = false;
        r3_irqs++;
        apply(g_msix_handlers[0]);
    }
}

static gve r3_bring_up(u16 opt)
{
    gve a = bring_up(opt, 1);
    r3_fetch = r3_cq = r3_seq_max = 0;
    r3_sent = r3_late = r3_late3 = r3_irqs = 0;
    zero(r3_gone, sizeof(r3_gone));
    g_irq_writes[0] = 0;
    return a;
}

static u32 r3_next;
static void r3_send(gve a)
{
    struct pbuf *p = make_pkt(64);
    *(u32 *)p->payload = r3_next++;
    a->ndev.n.linkoutput(&a->ndev.n, p);
    pbuf_free(p);
}

/* A burst larger than the ring: the device must get the packets in the order
 * the stack sent them (one flow, one CPU). */
static void scenario_rev3_order_burst(void)
{
    rprintf("scenario_rev3_order_burst\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3_bring_up(r3_fmts[f]);
        r3_next = 0;
        for (int i = 0; i < 1000; i++)
            r3_send(a);
        u32 w = g_irq_writes[0];
        while (r3_step(a))
            r3_irq(a);
        rprintf("  format %d: %d sent, %d behind a later one, %d behind 3 or "
                "more; %d interrupts; irq doorbell writes: %d during the 1000 "
                "sends, %d in all\n", f, r3_sent, r3_late, r3_late3, r3_irqs,
                w, g_irq_writes[0]);
        CHECK(r3_sent == 1000, "format %d: %d of 1000 sent", f, r3_sent);
        CHECK(r3_late == 0, "format %d: %d packets left behind a later one, %d "
              "behind 3 or more", f, r3_late, r3_late3);
    }
    total_processors = saved_tp;
}

/* Steady load: the ring full plus 32 packets, then one send per completion. */
static void scenario_rev3_order_steady(void)
{
    rprintf("scenario_rev3_order_steady\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3_bring_up(r3_fmts[f]);
        r3_next = 0;
        while (queue_length(h_br(a)) < 32)
            r3_send(a);
        for (int i = 0; i < 4000; i++) {
            r3_step(a);
            r3_irq(a);
            r3_send(a);
        }
        while (r3_step(a))
            r3_irq(a);
        rprintf("  format %d: %d sent, %d behind a later one, %d behind 3 or "
                "more, %d interrupts, %d irq doorbell writes\n", f, r3_sent,
                r3_late, r3_late3, r3_irqs, g_irq_writes[0]);
        CHECK(r3_sent == (int)r3_next, "format %d: %d of %d sent", f, r3_sent,
              r3_next);
        CHECK(r3_late == 0, "format %d: %d packets left behind a later one, %d "
              "behind 3 or more", f, r3_late, r3_late3);
    }
    total_processors = saved_tp;
}

/* The round 2 scenario.  irq 0: as it was, the device never interrupts.
 * irq 1: it interrupts when armed. */
static void r3_ack_restart(int irq)
{
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    gve_tx_queue tx = &a->tx[0];
    for (int i = 0; i < 1000; i++) {
        struct pbuf *p = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, p);
        pbuf_free(p);
    }
    int q0 = (int)queue_length(tx->br);
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    int acks = 0;
    for (; acks < 20 && !queue_empty(tx->br); acks++) {
        gqi_dev_tx_complete_all(a, tx);
        if (irq)
            r3_irq(a);
        gqi_dev_rx_complete(&a->rx[0], 60, 0);
        apply((thunk)&a->rx[0].service);
    }
    rprintf("  software ring %d before, %d after %d received packets\n", q0,
            (int)queue_length(tx->br), acks);
    CHECK(queue_empty(tx->br), "%d packets wait", (int)queue_length(tx->br));
    int ticks = 0;
    for (; ticks < 100 && !queue_empty(tx->br); ticks++) {
        gqi_dev_tx_complete_all(a, tx);
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    }
    rprintf("  watchdog ticks (1 s each) to drain: %d\n", ticks);
    total_processors = saved_tp;
}
static void scenario_rev3_ack_restart_no_irq(void)
{
    rprintf("scenario_rev3_ack_restart_no_irq\n");
    r3_ack_restart(0);
}
static void scenario_rev3_ack_restart_irq(void)
{
    rprintf("scenario_rev3_ack_restart_irq\n");
    r3_ack_restart(1);
}

/* The device raises TX interrupts nobody asked for. */
static gve r3_a;
static int r3_phase, r3_fault;
static void r3_apply(void *t) { apply((thunk)t); }
static u64 r3hp_alloc(struct heap *h, bytes b)
{
    if (r3_phase == 1 && g_msix_handlers[0]) {
        /* The handler is installed, the queue does not exist yet. */
        r3_phase = 2;
        r3_fault = trap_call(r3_apply, g_msix_handlers[0]);
    } else if (r3_phase == 3 && g_msix_handlers[0] &&
#ifdef R3_DQO
               (r3_a->dqo ? !!r3_a->tx_dqo[0].adapter : !!r3_a->tx[0].adapter)
#else
               r3_a->tx[0].adapter
#endif
               ) {
        /* TX queue 0 exists, the RX queues do not: queue the drain. */
        r3_phase = 4;
        g_defer_bh = 1;
        sched_reset();
        r3_fault = trap_call(r3_apply, g_msix_handlers[0]);
        g_defer_bh = 0;
    }
    return gh->alloc(gh, b);
}
static void r3hp_dealloc(struct heap *h, u64 a, bytes b)
{
    gh->dealloc(gh, a, b);
}
static struct heap r3_heap;
static gve r3_probe(u16 opt, int phase)
{
    gve a = r3_a = bring_up_probe_only(opt, 1);
    r3_heap.alloc = r3hp_alloc;
    r3_heap.dealloc = r3hp_dealloc;
    r3_heap.pagesize = gh->pagesize;
    a->contiguous = &r3_heap;
    g_msix_handlers[0] = 0;
    r3_phase = phase;
    r3_fault = 0;
    return a;
}
static void scenario_rev3_spurious_before_queue(void)
{
    rprintf("scenario_rev3_spurious_before_queue\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3_probe(r3_fmts[f], 1);
        apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        CHECK(r3_phase == 2, "format %d: the interrupt was raised", f);
        CHECK(!r3_fault, "format %d: a TX interrupt before the queue exists "
              "crashes", f);
        r3_phase = 0;
    }
    total_processors = saved_tp;
}
static void scenario_rev3_spurious_failed_setup(void)
{
    rprintf("scenario_rev3_spurious_failed_setup\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3_probe(r3_fmts[f], 3);
        g_adminq_fail_op = GVE_ADMINQ_CREATE_RX_QUEUE;
        boolean ok = apply((netif_dev_setup)&a->ndev.setup, (tuple)0);
        g_adminq_fail_op = 0;
        CHECK(!ok && r3_phase == 4 && g_deferred_n == 1 && !r3_fault,
              "format %d: setup failed (%d) with the drain queued (%d, %d)", f,
              ok, r3_phase, g_deferred_n);
        thunk t = g_deferred_list[0];
        sched_reset();
        CHECK(t && !trap_call(r3_apply, t), "format %d: the drain queued by a "
              "TX interrupt ran after the failed setup and crashed", f);
        r3_phase = 0;
    }
    total_processors = saved_tp;
}

/* Controls: an interrupt on an idle queue, on a dead adapter, and the state
 * after a reset with packets waiting. */
static void scenario_rev3_irq_reset(void)
{
    rprintf("scenario_rev3_irq_reset\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3_bring_up(r3_fmts[f]);
        CHECK(!trap_call(r3_apply, g_msix_handlers[0]), "format %d: spurious "
              "interrupt on an idle queue", f);
        r3_next = 0;
        for (int i = 0; i < 600; i++)
            r3_send(a);
        CHECK(g_irq_armed[0], "format %d: armed", f);
        gve_trigger_reset(a);
        CHECK(gve_running(a) && queue_empty(h_br(a)), "format %d: reset", f);
        r3_fetch = r3_cq = 0;
        /* late interrupt of the old queue */
        CHECK(!trap_call(r3_apply, g_msix_handlers[0]), "format %d: late "
              "interrupt after the reset", f);
        a->event_counters[0] = 0;
        r3_next = 0;
        r3_sent = 0;
        for (int i = 0; i < 1000; i++)
            r3_send(a);
        while (r3_step(a))
            r3_irq(a);
        CHECK(r3_sent == 1000, "format %d: %d of 1000 sent after the reset", f,
              r3_sent);
        for (int i = 0; i < 600; i++)
            r3_send(a);
        g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
        gve_trigger_reset(a);
        g_adminq_fail_op = 0;
        CHECK(gve_dead(a), "format %d: dead", f);
        CHECK(!trap_call(r3_apply, g_msix_handlers[0]), "format %d: interrupt "
              "on a dead adapter", f);
        reset_knobs_clear();
    }
    total_processors = saved_tp;
}

#ifdef GVE_HARNESS_SMP
/* Lost wakeup under real concurrency: bursts larger than the ring from 3
 * senders, a device thread that completes all it has and interrupts if armed,
 * no watchdog.  After each burst the software ring must empty by itself.
 * Without ThreadSanitizer. */
#define R3_NS 3
#define R3_PER 250
#define R3_ROUNDS 3000
static gve r3s_a;
static u32 r3s_db;
static int r3s_stop;
static void r3s_doorbell(u64 offset, u32 val)
{
    if (offset == 0)
        __atomic_store_n(&r3s_db, val, __ATOMIC_RELEASE);
}
static int r3s_round, r3s_sent;
static void *r3s_sender(void *arg)
{
    set_cpu(0);
    for (int r = 1; r <= R3_ROUNDS; r++) {
        while (__atomic_load_n(&r3s_round, __ATOMIC_ACQUIRE) < r)
            kern_pause();
        for (int i = 0; i < R3_PER; i++) {
            struct pbuf *p = make_pkt(64);
            r3s_a->ndev.n.linkoutput(&r3s_a->ndev.n, p);
            pbuf_free(p);
        }
        __atomic_fetch_add(&r3s_sent, 1, __ATOMIC_RELEASE);
    }
    return 0;
}
static void *r3s_device(void *arg)
{
    set_cpu(0);
    u32 fetch = 0, cq = 0, rnd = 1;
    while (!__atomic_load_n(&r3s_stop, __ATOMIC_ACQUIRE)) {
        u32 db = __atomic_load_n(&r3s_db, __ATOMIC_ACQUIRE);
#ifdef R3_DQO
        if (r3s_a->dqo) {
            gve_tx_dqo_queue tx = &r3s_a->tx_dqo[0];
            u32 size = tx->mask + 1;
            for (; (fetch & tx->mask) != db; fetch++) {
                struct gve_tx_pkt_desc_dqo *d = &tx->desc[fetch & tx->mask];
                if ((d->dtype_flags & 0x1f) != GVE_DQO_TX_DTYPE_PKT)
                    continue;
                struct gve_tx_compl_desc_dqo *c = &tx->compl[cq & tx->mask];
                c->completion_tag = d->compl_tag;
                __atomic_store_n(&c->id_type_gen,
                    (GVE_DQO_COMPL_TYPE_PKT << GVE_DQO_COMPL_TYPE_SHIFT) |
                    (((cq / size) & 1) ? 0 : GVE_DQO_COMPL_GEN_BIT),
                    __ATOMIC_RELEASE);
                cq++;
            }
        } else
#endif
        {
            fetch = be32toh(db);
            __atomic_store_n(&r3s_a->event_counters[r3s_a->tx[0].event_counter_idx],
                             htobe32(fetch), __ATOMIC_RELEASE);
        }
        memory_barrier();
        if (__atomic_exchange_n(&g_irq_armed[0], false, __ATOMIC_SEQ_CST))
            apply(g_msix_handlers[0]);
        rnd = rnd * 1103515245 + 12345;
        for (volatile u32 k = 0; k < ((rnd >> 16) & 255); k++)
            ;
    }
    return 0;
}
static void r3s_state(sstring what, gve a, int f, int r)
{
    boolean running;
    u32 pend;
    u64 locked;
#ifdef R3_DQO
    if (a->dqo) {
        gve_tx_dqo_queue tx = &a->tx_dqo[0];
        running = tx->running;
        locked = tx->ring_mtx.w;
        pend = !!(tx->compl[tx->compl_head & tx->mask].id_type_gen &
                  GVE_DQO_COMPL_GEN_BIT) == tx->expected_gen;
    } else
#endif
    {
        gve_tx_queue tx = &a->tx[0];
        running = tx->running;
        locked = tx->ring_mtx.w;
        pend = be32toh(a->event_counters[tx->event_counter_idx]) - tx->tail;
    }
    rprintf("  %s format %d burst %d: %d waiting, running %d, completions "
           "pending %d, armed %d, locked %d\n", what, f, r,
           (int)queue_length(h_br(a)), running, pend, g_irq_armed[0],
           (int)locked);
}
static void scenario_rev3_stress(void)
{
    rprintf("scenario_rev3_stress\n");
    int saved_tp = total_processors;
    for (int f = 0; f < R3_NFMT; f++) {
        gve a = r3s_a = bring_up(r3_fmts[f], 1);
        r3s_db = 0;
        r3s_stop = r3s_round = r3s_sent = 0;
        g_irq_writes[0] = 0;
        g_db_hook = r3s_doorbell;
        pthread_t d, s[R3_NS];
        pthread_create(&d, 0, r3s_device, 0);
        for (int i = 0; i < R3_NS; i++)
            pthread_create(&s[i], 0, r3s_sender, 0);
        int lost = 0, slow = 0;
        for (int r = 1; r <= R3_ROUNDS; r++) {
            __atomic_store_n(&r3s_round, r, __ATOMIC_RELEASE);
            while (__atomic_load_n(&r3s_sent, __ATOMIC_ACQUIRE) < r * R3_NS)
                kern_pause();
            /* Same spinning wait as the first version.  At 100 ms print the
             * state, then see whether the ring empties by itself. */
            timestamp t0 = now(CLOCK_ID_MONOTONIC);
            timestamp limit = lost < 5 ? seconds(3) : 0;
            boolean shown = false;
            while (!queue_empty(h_br(a)) &&
                   now(CLOCK_ID_MONOTONIC) - t0 < limit) {
                kern_pause();
                if (!shown && now(CLOCK_ID_MONOTONIC) - t0 > milliseconds(100)) {
                    shown = true;
                    slow++;
                    r3s_state(ss("SLOW"), a, f, r);
                }
            }
            if (shown)
                rprintf("  SLOW format %d burst %d: %s after %d ms\n", f, r,
                        queue_empty(h_br(a)) ? ss("recovered") : ss("stuck"),
                        (int)((now(CLOCK_ID_MONOTONIC) - t0) /
                              milliseconds(1)));
            if (!queue_empty(h_br(a)) && lost >= 5) {
                while (!queue_empty(h_br(a)))
                    apply(h_enqueue_task(a));
                continue;
            }
            if (!queue_empty(h_br(a))) {
                lost++;
                r3s_state(ss("LOST"), a, f, r);
                while (!queue_empty(h_br(a)))
                    apply(h_enqueue_task(a));
            }
        }
        for (int i = 0; i < R3_NS; i++)
            pthread_join(s[i], 0);
        __atomic_store_n(&r3s_stop, 1, __ATOMIC_RELEASE);
        pthread_join(d, 0);
        g_db_hook = 0;
        rprintf("  format %d: %d bursts of %d, %d irq doorbell writes, %d "
                "bursts over 100 ms, %d lost (at most 5 counted)\n", f,
                R3_ROUNDS, R3_NS * R3_PER, g_irq_writes[0], slow, lost);
        CHECK(lost == 0, "format %d: lost wakeup: %d bursts waited 3 s until "
              "the test ran the drain", f, lost);
    }
    total_processors = saved_tp;
}
#endif
