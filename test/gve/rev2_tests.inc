/* Review round 2 tests (check branch only).  Included by harness.c before
 * main. */

/* a: the device refuses DECONFIGURE_DEVICE_RESOURCES in a reset: what it writes
 * to must not be given back before the admin queue release. */
static void scenario_rev2_deconfigure_refused(void)
{
    rprintf("scenario_rev2_deconfigure_refused\n");
    int saved_tp = total_processors;
    gve a = bring_up_rec(0, 1);
    void *mem[] = { a->event_counters, a->irq_db_indices };
    g_status_op = GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES;
    g_status_val = g_refusals[1];
    g_status_hits = 0;
    g_pfn_hold = 1;
    reset_logged(a);
    int hits = g_status_hits;
    reset_knobs_clear();
    CHECK(hits >= 1, "the deconfigure was refused");
    int ack = ev_first(EV_PFN_ACK, true, 0);
    CHECK(ack >= 0, "the release was acknowledged");
    for (int k = 0; k < 2; k++) {
        int fr = -1;
        for (int i = 0; i < g_nev; i++)
            if (fr < 0 && g_ev[i].type == EV_FREE &&
                g_ev[i].val == u64_from_pointer(mem[k]))
                fr = i;
        CHECK(fr < 0 || fr > ack, "block %d (0: event counters, 1: irq "
              "doorbell indices) was freed at event %d, the release was "
              "acknowledged at %d", k, fr, ack);
    }
    total_processors = saved_tp;
}

/* b: the stack drops the head of a chain while the queue destroy waits for
 * it.  g_rb_hook runs at every read_barrier() of the driver. */
static struct pbuf *r2_got[3], *r2_release;
static int r2_n, r2_rb;
static void r2_input(struct pbuf *p)
{
    if (r2_n < 3)
        r2_got[r2_n++] = p;
}
static void r2_barrier(void)
{
    /* The first pass over the 256 buffers takes under 300 barriers, the wait
     * for one held buffer 1000. */
    if (++r2_rb == 300 && r2_release) {
        struct pbuf *p = r2_release;
        r2_release = 0;
        pbuf_free(p);
    }
}
static void scenario_rev2_late_release(void)
{
    rprintf("scenario_rev2_late_release\n");
    int saved_tp = total_processors;
    for (int pool_tail = 0; pool_tail < 2; pool_tail++) {
        gve a = bring_up(0, 1);
        gve_rx_queue rx = &a->rx[0];
        void *pool = rx->pbufs;
        int live0 = pbufs_live;
        CHECK(rx->qpl_count == 256, "pool of 256 (%d)", rx->qpl_count);
        r2_n = 0;
        g_input_hook = r2_input;
        g_input_hold = 1;
        gqi_rx_cursor = 0;
        gqi_dev_in_packet = false;
        for (int i = 0; i < 1 + pool_tail; i++)
            gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
        g_input_hold = 0;
        g_input_hook = NULL;
        CHECK(r2_n == 1 + pool_tail, "delivered (%d)", r2_n);
        pbuf_cat(r2_got[0], pool_tail ? r2_got[1] : make_pkt(100));
        r2_release = r2_got[0];
        r2_rb = 0;
        g_rec_nfrees = 0;
        a->general = record_heap();
        g_rb_hook = r2_barrier;
        gve_teardown_queues(a);
        g_rb_hook = NULL;
        a->general = gh;
        CHECK(!r2_release, "the head was released during the teardown");
        CHECK(was_freed(pool), "pool_tail %d: the stack holds nothing, but "
              "the pool was leaked", pool_tail);
        CHECK(pbufs_live == live0, "pool_tail %d: a chained pbuf was never "
              "freed (%d live, %d before)", pool_tail, pbufs_live, live0);
    }
    total_processors = saved_tp;
}

/* c: a flag the stack sets on an in-place pbuf (0x20 is PBUF_FLAG_TCP_FIN) must
 * not come back with a later packet. */
static int r2_flagged;
static void r2_flags_input(struct pbuf *p)
{
    if (p->flags & 0x20)
        r2_flagged++;
}
static void scenario_rev2_stale_flags(void)
{
    rprintf("scenario_rev2_stale_flags\n");
    gve a = make_adapter_gqi();
    gve_rx_queue rx = &a->rx[0];
    make_rx_gqi(a, rx, 64);
    g_input_hold = 1;
    gqi_dev_rx_complete(rx, 100, 0);
    apply((thunk)&rx->service);
    g_input_hold = 0;
    CHECK(g_last_input == &rx->pbufs[0], "delivered in place");
    g_last_input->flags |= 0x20;
    pbuf_free(g_last_input);
    r2_flagged = 0;
    g_input_hook = r2_flags_input;
    for (int i = 0; i < 3 * 64; i++) {
        gqi_dev_rx_complete(rx, 100, 0);
        apply((thunk)&rx->service);
    }
    g_input_hook = NULL;
    CHECK(r2_flagged == 0, "%d of 192 packets were delivered with the FIN "
          "flag of an earlier packet", r2_flagged);
}

/* d: the device requests a reset right after setup has set DEVICE_RUNNING, and
 * that reset fails.  --wrap=register_timer is the window. */
static int r2_setup_mode, r2_setup_ran;
void __real_register_timer(timerqueue tq, timer t, clock_id id,
                           timestamp val, boolean absolute,
                           timestamp interval, timer_handler n);
void __wrap_register_timer(timerqueue tq, timer t, clock_id id,
                           timestamp val, boolean absolute,
                           timestamp interval, timer_handler n)
{
    if (r2_setup_mode) {
        gve a = g_life_netif->state;
        r2_setup_ran = 1;
        g_dev_status = GVE_DEVICE_STATUS_RESET;
        if (r2_setup_mode == 2)
            g_adminq_fail_op = GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES;
        apply((thunk)&a->mgmt_irq_handler);
        g_adminq_fail_op = 0;
        g_dev_status = GVE_DEVICE_STATUS_LINK_STATUS;
    }
    __real_register_timer(tq, t, id, val, absolute, interval, n);
}
static void r2_bring_up(void *arg) { *(gve *)arg = bring_up(0, 1); }
static void scenario_rev2_setup_failed_reset(void)
{
    rprintf("scenario_rev2_setup_failed_reset\n");
    int saved_tp = total_processors;
    for (int mode = 1; mode < 3; mode++) {
        gve a = 0;
        r2_setup_mode = mode;
        r2_setup_ran = 0;
        int fault = trap_call(r2_bring_up, &a);
        r2_setup_mode = 0;
        g_dev_status = 0;
        a = g_life_netif->state;
        CHECK(r2_setup_ran, "mode %d: the reset ran inside setup", mode);
        CHECK(!fault, "mode %d: setup dereferenced what the failed reset had "
              "freed", mode);
        if (mode == 1)
            CHECK(!gve_dead(a), "control: the reset worked");
        else
            CHECK(gve_dead(a) && !(a->ndev.n.flags & NETIF_FLAG_LINK_UP),
                  "mode 2: dead %d, link flag 0x%x", gve_dead(a),
                  a->ndev.n.flags & NETIF_FLAG_LINK_UP);
        reset_knobs_clear();
    }
    total_processors = saved_tp;
}

/* e: a stopped queue, its ring completely done, packets in the software ring:
 * a received packet (an ACK) does not restart it. */
static void scenario_rev2_tx_ack_restart(void)
{
    rprintf("scenario_rev2_tx_ack_restart\n");
    int saved_tp = total_processors;
    gve a = bring_up(0, 1);
    gve_tx_queue tx = &a->tx[0];
    enum { N = 1000 };
    static struct pbuf *pk[N];
    for (int i = 0; i < N; i++) {
        pk[i] = make_pkt(64);
        a->ndev.n.linkoutput(&a->ndev.n, pk[i]);
    }
    int q0 = (int)queue_length(tx->br);
    gqi_rx_cursor = 0;
    gqi_dev_in_packet = false;
    int acks = 0;
    for (; acks < 20 && !queue_empty(tx->br); acks++) {
        gqi_dev_tx_complete_all(a, tx);
        gqi_dev_rx_complete(&a->rx[0], 60, 0);
        apply((thunk)&a->rx[0].service);
    }
    rprintf("  ring %d, software ring %d before, %d after %d received "
            "packets\n", (int)a->tx_desc_cnt, q0, (int)queue_length(tx->br),
            acks);
    CHECK(queue_empty(tx->br), "%d packets wait for the watchdog although the "
          "ring is idle and %d packets were received",
          (int)queue_length(tx->br), acks);
    int ticks = 0;
    for (; ticks < 100 && !queue_empty(tx->br); ticks++) {
        gqi_dev_tx_complete_all(a, tx);
        apply((timer_handler)&a->watchdog_task, (u64)0, (u64)1);
    }
    rprintf("  watchdog ticks (1 s each) to drain: %d\n", ticks);
    total_processors = saved_tp;
}

