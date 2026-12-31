/* Review round 1 tests.  Included by harness.c before main. */

/* a: the stack chains a second packet behind an in-place one (tcp_receive does
 * that when a hole is filled) and frees the head once. */
static struct pbuf *rv_got[2];
static int rv_n, rv_stale;
static void rv_input_hook(struct pbuf *p)
{
    if (p->next)
        rv_stale++;
    if (rv_n < 2)
        rv_got[rv_n++] = p;
}

static void scenario_rev_rx_chain(void)
{
    rprintf("scenario_rev_rx_chain\n");
    /* control: the same with two allocated pbufs */
    int live0 = pbufs_live;
    struct pbuf *c1 = make_pkt(100), *c2 = make_pkt(100);
    pbuf_cat(c1, c2);
    pbuf_free(c1);
    CHECK(pbufs_live == live0, "control: freeing the head freed the chain");

    for (int ram_tail = 0; ram_tail < 2; ram_tail++) {
        gve a = make_adapter_gqi();
        gve_rx_queue rx = &a->rx[0];
        make_rx_gqi(a, rx, 64);
        live0 = pbufs_live;
        rv_n = rv_stale = 0;
        g_input_hook = rv_input_hook;
        g_input_hold = 1;
        gqi_dev_rx_complete(rx, 100, 0);
        if (!ram_tail)
            gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
        g_input_hold = 0;
        CHECK(rv_n == 2 - ram_tail, "packets delivered (%d)", rv_n);
        struct pbuf *head = rv_got[0];
        struct pbuf *tail = ram_tail ? make_pkt(100) : rv_got[1];
        CHECK(head == &rx->pbufs[0], "the head is in place");
        pbuf_cat(head, tail);
        pbuf_free(head);
        for (int i = 0; i < 3 * 64; i++) {
            gqi_dev_rx_complete(rx, 100, 0);
            apply((thunk)&rx->service);
        }
        g_input_hook = NULL;
        CHECK(rv_stale == 0, "ram_tail %d: %d packets delivered with the "
              "chain of an earlier packet attached", ram_tail, rv_stale);
        if (ram_tail)
            CHECK(pbufs_live == live0, "the chained pbuf was never freed "
                  "(%d live, %d before)", pbufs_live, live0);
        else
            CHECK(rx->pbufs[1].ref == 1, "the chained pool pbuf never came "
                  "back (ref %d)", (int)rx->pbufs[1].ref);
    }
}

/* b: an RX service queued by queue 0's interrupt runs on another CPU while
 * setup retries with smaller rings. */
static int rvb_phase, rvb_fault;
static void rvb_service(void *arg) { apply((thunk)&((gve_rx_queue)arg)->service); }
static u64 rvb_alloc(struct heap *h, bytes b)
{
    gve a = g_life_netif ? g_life_netif->state : NULL;
    if (a && rvb_phase == 0 && a->num_queues == 2 && a->rx[0].desc &&
        a->rx[0].head != 0) {
        rvb_phase = 1;
        a->event_counters[a->rx[0].event_counter_idx] = htobe32(1);
        g_defer_bh = 1;
        apply((thunk)&a->rx[0].irq_handler);
        g_defer_bh = 0;
        if (deferred_count((thunk)&a->rx[0].service) == 1)
            rvb_phase = 2;
        return INVALID_PHYSICAL;
    }
    if (rvb_phase == 2 && !a->rx[0].desc) {
        rvb_phase = 3;
        rvb_fault = trap_call(rvb_service, &a->rx[0]);
        a->event_counters[a->rx[0].event_counter_idx] = 0;
    }
    return gh->alloc(gh, b);
}
static void rvb_dealloc(struct heap *h, u64 x, bytes b) { gh->dealloc(gh, x, b); }

static void scenario_rev_setup_retry_service(void)
{
    rprintf("scenario_rev_setup_retry_service\n");
    int saved_tp = total_processors;
    static struct heap hp;
    hp.alloc = rvb_alloc;
    hp.dealloc = rvb_dealloc;
    hp.pagesize = gh->pagesize;
    rvb_phase = rvb_fault = 0;
    sched_reset();
    g_contig_override = &hp;
    gve a = bring_up(0, 2);
    g_contig_override = NULL;
    CHECK(rvb_phase == 3, "the interrupt came on a live queue 0 and the "
          "service ran during the retry (phase %d)", rvb_phase);
    CHECK(!rvb_fault, "the RX service dereferenced a queue that the setup "
          "rollback had freed");
    CHECK_RUNNING(a);
    sched_reset();
    total_processors = saved_tp;
}

/* c: the device refuses to destroy a queue in a reset: its rings must not be
 * given back before the admin queue release. */
static void scenario_rev_destroy_refused(void)
{
    rprintf("scenario_rev_destroy_refused\n");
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
    }
    total_processors = saved_tp;
}

/* d: a burst larger than the ring, then no more sends; the device completes
 * everything at once. */
static void scenario_rev_tx_residue(void)
{
    rprintf("scenario_rev_tx_residue\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    gve_tx_queue tx = &a->tx[0];
    enum { N = 1000 };
    static struct pbuf *pk[N];
    for (int i = 0; i < N; i++) {
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    int q0 = (int)queue_length(tx->br), ticks = 0;
    rprintf("  ring %d, %d packets, %d left in the software ring\n",
            (int)a->tx_desc_cnt, N, q0);
    CHECK(q0 > 0, "the burst overflowed the ring");
    /* a received packet, as an ACK would be, does not restart the queue */
    gqi_dev_tx_complete_all(a, tx);
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    gqi_dev_rx_complete(&a->rx[0], 60, 0);
    apply((thunk)&a->rx[0].service);
    rprintf("  after a received packet: %d left\n", (int)queue_length(tx->br));
    while (!queue_empty(tx->br) && ticks < 100) {
        gqi_dev_tx_complete_all(a, tx);
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
        ticks++;
        rprintf("  watchdog tick %d: %d left\n", ticks,
                (int)queue_length(tx->br));
    }
    CHECK(ticks <= 1, "with an idle ring the software ring took %d watchdog "
          "ticks (seconds) to drain", ticks);
    total_processors = saved_tp;
}

/* Coverage probe (passes today): contents of GQI segment descriptors. */
static void scenario_rev_gqi_seg_desc(void)
{
    rprintf("scenario_rev_gqi_seg_desc\n");
    gve a = make_adapter_gqi();
    gve_tx_queue tx = &a->tx[0];
    make_tx_gqi(a, tx, 256);
    gve_setup_linkoutput(a, &a->ndev.n);
    struct pbuf *p = make_chain(3, 200);
    a->ndev.n.linkoutput(&a->ndev.n, p);
    CHECK(tx->desc[0].pkt.desc_cnt == 3, "descriptor count %d",
          tx->desc[0].pkt.desc_cnt);
    u32 off = 0;
    for (int i = 0; i < 3; i++) {
        u64 got = be64toh(i ? tx->desc[i].seg.seg_addr : tx->desc[i].pkt.seg_addr);
        CHECK(got == off, "segment %d at offset %d, want %d", i, (int)got, off);
        CHECK(!i || (tx->desc[i].seg.type_flags == GVE_TXD_SEG &&
              be16toh(tx->desc[i].seg.seg_len) == 200), "segment %d type/len", i);
        off += pad(200, GVE_TX_PAD);
    }
}
