/* gVNIC driver: PCI probe, device lifecycle, interrupts. */

#include "gve_priv.h"

/* Every holder of global_lock that a link event can meet leaves through
 * here: the flag is checked after the unlock, so no event is left without a
 * runner. */
void gve_global_unlock(gve adapter)
{
    spin_unlock(&adapter->global_lock);
    /* Pairs with the barrier in gve_link_task: each side stores one word and
     * reads the other (store buffering), or the event can be lost. */
    memory_barrier();
    if (atomic_test_and_clear_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY))
        async_apply_bh((thunk)&adapter->link_task);
}

/*
 * netif_set_link_up/down rewrite netif->flags non-atomically and must not
 * overlap the reset clearing NETIF_FLAG_UP, hence global_lock.  If the lock is
 * taken, set LINK_DIRTY and try again: the holder runs this task again after
 * its unlock (gve_global_unlock).
 */
closure_func_basic(thunk, void, gve_link_task)
{
    gve adapter = struct_from_closure(gve, link_task);
    gve_debug("link task");
    if (!spin_try(&adapter->global_lock)) {
        atomic_set_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY);
        memory_barrier();   /* flag store before the lock re-read (see above) */
        if (!spin_try(&adapter->global_lock))
            return;
    }
    atomic_clear_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY);
    /* The status read (device memory) must not be ordered before the flag
     * clear (arm64). */
    memory_barrier();
    /* After a failed setup a late task must not mark the link up: the rings are
     * gone.  Setup and reset read the link themselves. */
    if ((adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)) &&
        !(adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET))) {
        u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
        if (status & GVE_DEVICE_STATUS_LINK_STATUS)
            netif_set_link_up(&adapter->ndev.n);
        else
            netif_set_link_down(&adapter->ndev.n);
    }
    gve_global_unlock(adapter);
}

closure_func_basic(thunk, void, gve_mgmt_irq)
{
    gve adapter = struct_from_field(closure_self(), gve, mgmt_irq_handler);
    adapter->hw_mgmt_irq++;
    u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
    gve_debug("mgmt irq, status 0x%x", status);
    if (status & GVE_DEVICE_STATUS_RESET) {
        /* Ignored unless the adapter is running: a reset must not race the
         * queue creation of setup, and a failed adapter stays down. */
        if (adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)) {
            msg_err("GVE: device requested reset");
            gve_trigger_reset(adapter);
        }
        return;
    }
    async_apply_bh((thunk)&adapter->link_task);
}

/* TX interrupts stay enabled, as in Linux gve: a handler masks (the DQO device
 * masks by itself) and the drain it queues cleans and arms again. */
closure_func_basic(thunk, void, gve_tx_irq)
{
    gve_tx_queue tx = struct_from_field(closure_self(),
                                        gve_tx_queue, irq_handler);
    if (tx->adapter)
        tx->adapter->hwq[tx - tx->adapter->tx].tx_irq++;
    /* An interrupt nobody asked for may find no queue. */
    if (!tx->adapter || !gve_running(tx->adapter))
        return;
    gve_tx_irq_mask_gqi(tx);
    async_apply_bh((thunk)&tx->enqueue_task);
}

closure_func_basic(thunk, void, gve_tx_dqo_irq)
{
    gve_tx_dqo_queue tx = struct_from_field(closure_self(),
                                            gve_tx_dqo_queue, irq_handler);
    if (tx->adapter)
        tx->adapter->hwq[tx - tx->adapter->tx_dqo].tx_irq++;
    if (!tx->adapter || !gve_running(tx->adapter))
        return;
    __atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);
    async_apply_bh((thunk)&tx->enqueue_task);
}

closure_func_basic(thunk, void, gve_rx_irq)
{
    gve_debug("GQI RX irq");
    gve_rx_queue rx = struct_from_field(closure_self(),
                                        gve_rx_queue, irq_handler);
    if (rx->adapter)
        rx->adapter->hwq[rx->idx].rx_irq++;
    if (!rx->adapter)
        return;
    rx->first_interrupt = true;
    async_apply_bh((thunk)&rx->service);
}

closure_func_basic(thunk, void, gve_rx_dqo_irq)
{
    gve_debug("DQO RX irq");
    gve_rx_dqo_queue rx = struct_from_field(closure_self(),
                                            gve_rx_dqo_queue, irq_handler);
    if (rx->adapter)
        rx->adapter->hwq[rx->idx].rx_irq++;
    if (!rx->adapter)
        return;
    rx->first_interrupt = true;
    async_apply_bh((thunk)&rx->service);
}

/*
 * Arm the queue interrupts once the netif is up (end of setup and of reset),
 * never at queue creation: an earlier interrupt would be serviced and lost.
 * Each RX service is then run once for completions that arrived before.
 * GQI TX interrupts are masked here (before that the device's default holds)
 * and armed by the drain queued below.  DQO TX ones get their interval here,
 * which arms them once, as in Linux; later armings keep the interval.
 */
static void gve_turnup_irqs(gve adapter)
{
    if (!adapter->dqo) {
        for (u32 i = 0; i < adapter->num_queues; i++)
            gve_tx_irq_mask_gqi(&adapter->tx[i]);
        /* GQI RX is live from queue creation.  An interrupt taken before the
         * netif was up was not acked, and no further one would follow. */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            async_apply((thunk)&adapter->rx[i].service);
            /* The mask above may have undone an arming. */
            async_apply((thunk)&adapter->tx[i].enqueue_task);
        }
        return;
    }
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_rx_dqo_queue rx = &adapter->rx_dqo[i];
        pci_bar_write_4(&adapter->db_bar,
                        be32toh(*rx->irq_db_index) * sizeof(u32),
                        GVE_DQO_ITR_ENABLE |
                        ((GVE_DQO_RX_IRQ_THROTTLE_US / 2) <<
                         GVE_DQO_ITR_INTERVAL_SHIFT));
        memory_barrier();
        async_apply((thunk)&rx->service);

        gve_tx_dqo_queue tx = &adapter->tx_dqo[i];
        __atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);
        write_barrier();
        pci_bar_write_4(&adapter->db_bar, tx->irq_db_idx * sizeof(u32),
                        GVE_DQO_ITR_ENABLE |
                        ((GVE_DQO_TX_IRQ_THROTTLE_US / 2) <<
                         GVE_DQO_ITR_INTERVAL_SHIFT));
        /* As in Linux: clean what completed before the doorbell. */
        memory_barrier();
        async_apply((thunk)&tx->enqueue_task);
    }
}

/*
 * Tear down queues and device resources, release the admin queue and rebuild
 * on a fresh one; no admin queue state survives.  Queue counts, ring sizes and
 * MSI-X vectors are kept.  On failure the adapter stays dead.
 * An unresponsive device can keep global_lock held for about 40 s here.
 */
closure_func_basic(thunk, void, gve_reset)
{
    gve adapter = struct_from_field(closure_self(), gve, reset_handler);
    struct netif *net_if = &adapter->ndev.n;
    rprintf("GVE: starting adapter reset\n");

    spin_lock(&adapter->global_lock);
    /* ONGOING_RESET already set: an earlier reset failed.  No command may be
     * issued and no queue created; leave the flags as they are. */
    boolean dead = atomic_test_and_set_bit(&adapter->flags,
                                           GVE_FLAG_ONGOING_RESET);
    atomic_clear_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);

    /* Makes the RX/TX paths on other CPUs stop before touching ring memory;
     * stays clear if the reset fails. */
    gve_netif_set_up(net_if, false);
    if (dead || !adapter->adminq) {
        msg_err("GVE: reset: the adapter is dead, no admin queue to use");
        goto done;
    }
    adapter->adminq_running = true;

    /* Until the admin queue is released, memory given to the device cannot be
     * freed if a command times out (see gve_dma_free). */
    adapter->dma_defer = true;
    gve_teardown_queues(adapter);
    gve_free_device_resources(adapter);

    /* Without the release no admin command may follow, and deferred memory is
     * leaked. */
    boolean released = gve_adminq_release(adapter);
    gve_dma_deferred_done(adapter, released);
    if (!released) {
        msg_err("GVE: reset: the device did not release the admin queue");
        goto done;
    }
    if (!gve_adminq_setup(adapter)) {
        msg_err("GVE: reset: failed to allocate the admin queue");
        goto done;
    }
    if (!gve_verify_driver_compatibility(adapter))
        gve_debug("driver compatibility verification not accepted, continuing");

    if (!gve_cfg_device_resources(adapter)) {
        msg_err("GVE: reset: failed to reconfigure device resources");
        goto err_release;
    }
    if (adapter->dqo && !gve_get_ptype_map_dqo(adapter)) {
        msg_err("GVE: reset: failed to get DQO ptype map");
        gve_free_device_resources(adapter);
        goto err_release;
    }
    if (!gve_setup_queues(adapter)) {
        msg_err("GVE: reset: failed to recreate queues");
        gve_free_device_resources(adapter);
        goto err_release;
    }
    /* RSS needs the queues.  A failure is tolerated unless the command timed
     * out, which leaves the admin queue dead. */
    if (!gve_configure_rss(adapter)) {
        if (!adapter->adminq_running) {
            msg_err("GVE: reset: RSS configuration timed out");
            gve_teardown_queues(adapter);
            gve_free_device_resources(adapter);
            goto err_release;
        }
        msg_err("GVE: reset: RSS configuration failed, using device default");
    }

    /* Every deferral implies a dead admin queue, which took a failure exit
     * above. */
    adapter->dma_defer = false;
    atomic_set_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);
    gve_netif_set_up(net_if, true);
    gve_turnup_irqs(adapter);
    adapter->hw_resets++;
    rprintf("GVE: adapter reset complete\n");
    boolean reset_again = false;
    u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
    /* Not through the link task, which skips while ONGOING_RESET is set.
     * Later events are caught by gve_global_unlock. */
    if (status & GVE_DEVICE_STATUS_LINK_STATUS)
        netif_set_link_up(net_if);
    else
        netif_set_link_down(net_if);
    atomic_clear_bit(&adapter->flags, GVE_FLAG_ONGOING_RESET);
    atomic_clear_bit(&adapter->flags, GVE_FLAG_RESETTING);
    /* Drains that ran during the reset returned early: kick every queue that
     * holds packets.  The barrier pairs with the one in the sender's spin_try
     * (store buffering between ring and flags). */
    memory_barrier();
    for (u32 i = 0; i < adapter->num_queues; i++) {
        if (adapter->dqo) {
            if (!queue_empty(adapter->tx_dqo[i].br))
                async_apply((thunk)&adapter->tx_dqo[i].enqueue_task);
        } else if (!queue_empty(adapter->tx[i].br)) {
            async_apply((thunk)&adapter->tx[i].enqueue_task);
        }
    }
    /* A reset request raised during this reset was ignored by the mgmt
     * interrupt: read the status again, now that RESETTING is clear.  Trigger
     * after the unlock, at most GVE_RESET_RECHECK_MAX times in a row. */
    if (pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS) &
        GVE_DEVICE_STATUS_RESET) {
        if (adapter->reset_recheck < GVE_RESET_RECHECK_MAX) {
            adapter->reset_recheck++;
            reset_again = true;
        } else {
            msg_err("GVE: device still requests a reset after %d resets, "
                    "giving up", GVE_RESET_RECHECK_MAX);
        }
    } else {
        adapter->reset_recheck = 0;
    }
    gve_global_unlock(adapter);
    if (reset_again) {
        msg_err("GVE: device requested a reset during the reset");
        gve_trigger_reset(adapter);
    }
    return;

  err_release:
    /* The new admin queue was registered: release it too. */
    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));
  done:
    adapter->dma_defer = false;
    netif_set_link_down(net_if);
    /* RESETTING and ONGOING_RESET stay set, so that nothing touches the freed
     * resources until the image restarts; the task does nothing while
     * ONGOING_RESET is set. */
    gve_global_unlock(adapter);
}

/* For words written by other CPUs and read without a lock: a single load the
 * compiler cannot split or repeat. */
static inline u32 gve_load32(const u32 *p)
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline boolean gve_tag_seen(const u64 *seen, u32 t)
{
    return !!(seen[t >> 6] & (1ull << (t & 63)));
}

/*
 * Mark in seen (one bit per tag, zeroed by the caller) the tags retired by
 * completions that are posted but not yet cleaned.  Lock-free: the generation
 * is derived from the one snapshot of compl_head, as two reads could pair a
 * wrapped head with the old generation.
 */
static void gve_tx_dqo_visible_retires(gve_tx_dqo_queue tx, u32 mask,
                                       u64 *seen)
{
    u32 size = mask + 1;
    u32 h = gve_load32(&tx->compl_head);
    u8 gen = 1 ^ ((h / size) & 1);   /* initial pass is generation 1 */
    for (u32 i = 0; i < size; i++, h++) {
        struct gve_tx_compl_desc_dqo *c = &tx->compl[h & mask];
        u16 itg = c->id_type_gen;
        if ((u8)!!(itg & GVE_DQO_COMPL_GEN_BIT) != gen)
            break;
        read_barrier();
        u8 type = (u8)((itg >> GVE_DQO_COMPL_TYPE_SHIFT) & 0x7);
        u16 ctag = c->completion_tag;
        if ((type == GVE_DQO_COMPL_TYPE_PKT &&
             !(ctag & GVE_DQO_ALT_MISS_COMPL_BIT)) ||
            type == GVE_DQO_COMPL_TYPE_REINJECT) {
            u16 t = ctag & mask;
            seen[t >> 6] |= 1ull << (t & 63);
        }
        if (!((h + 1) & mask))
            gen ^= 1;
    }
}

_Static_assert(GVE_MAX_IO_QUEUES <= 32,
               "the watchdog's per-tick kicked bitmask is 32 bits wide");

static boolean gve_reset_started(gve adapter)
{
    read_barrier();
    return (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                              (1ULL << GVE_FLAG_ONGOING_RESET))) != 0;
}

/* The datapath can stamp after the tick read now_ts: such a stamp is new, not
 * expired (the unsigned difference would wrap). */
static boolean gve_stamp_expired(timestamp ts, timestamp now_ts,
                                 timestamp deadline)
{
    return (ts < now_ts) && (now_ts - ts > deadline);
}

/* Judge the packets in flight on a queue; returns true if it is stuck. */
static boolean gve_watchdog_dqo_tx(gve adapter, gve_tx_dqo_queue tx, u32 ri,
                                   timestamp now_ts, timestamp deadline)
{
    boolean stuck = false;
    /* The ring must be scanned before the stamps are read: cleanup clears a
     * stamp before it advances compl_head, so a concurrent retire cannot then
     * look like a lost packet. */
    u32 mask = tx->mask;     /* read once */
    u32 nwords = (mask + 64) >> 6;
    u64 *seen = adapter->wd_seen;   /* allocated in gve_setup */
    /* The bitmap was sized for the largest ring. */
    assert(seen && nwords <= adapter->wd_seen_words);
    zero(seen, nwords * sizeof(u64));
    gve_tx_dqo_visible_retires(tx, mask, seen);
    read_barrier();
    u32 missed_tx = 0;
    /* One stamp per tag. */
    for (u32 s = 0; s <= mask; s++) {
        timestamp ts = tx->tx_timestamps[s];
        if (!ts)
            continue;  /* tag not in flight */
        if (gve_stamp_expired(ts, now_ts, deadline) && !gve_tag_seen(seen, s))
            missed_tx++;
    }
    /* A small ring never has that many in flight. */
    u32 threshold = MIN(GVE_TX_STUCK_THRESHOLD,
                        gve_tx_dqo_max_inflight(mask) / 2);
    if (missed_tx > threshold) {
        msg_err("GVE: DQO TX queue %d: %u stuck completions "
                "(threshold %u), scheduling reset",
                ri, missed_tx, threshold);
        tx->stuck = true;
        stuck = true;
    }
    /* A MISS without REINJECT leaks its tag and slots: only a reset reclaims
     * them. */
    for (u32 mi = 0; mi <= mask; mi++) {
        timestamp miss = __atomic_load_n(&tx->miss_times[mi], __ATOMIC_RELAXED);
        if (!miss || !gve_stamp_expired(miss, now_ts, deadline))
            continue;
        /* Retirement already posted. */
        if (gve_tag_seen(seen, mi))
            continue;
        msg_err("GVE: DQO TX queue %d tag %u: miss not "
                "reinjected after %d ms, scheduling reset",
                ri, mi, GVE_TX_WATCHDOG_MS);
        /* Do NOT release the packet or clear the tag state here: both belong
         * to tx->ring_mtx, which is not held, and a concurrent REINJECT would
         * free the pbuf twice.  The reset teardown reclaims it. */
        tx->stuck = true;
        stuck = true;
        break;
    }
    return stuck;
}

/* Returns true if this check claimed a reset (completions but no interrupt). */
static boolean gve_watchdog_dqo_rx(gve adapter, gve_rx_dqo_queue rx, u32 ri)
{
    if (rx->first_interrupt) {
        rx->first_interrupt = false;
        rx->no_interrupt_event_cnt = 0;
        return false;
    }
    /* Only if the completion ring is not empty. */
    u32 rh = gve_load32(&rx->compl_head);
    u32 slot = rh & rx->mask;
    u8 gen = !!(rx->compl_ring[slot].pkt_len_gen & GVE_DQO_RX_GEN);
    u8 egen = 1 ^ ((rh / ((u32)rx->mask + 1)) & 1);
    if (gen != egen)    /* CQ empty */
        return false;
    if (++rx->no_interrupt_event_cnt <= GVE_MAX_NO_INTERRUPT_ITERATIONS)
        return false;
    msg_err("GVE: DQO RX queue %d: no interrupt after %d watchdog ticks, "
            "scheduling reset", ri, GVE_MAX_NO_INTERRUPT_ITERATIONS);
    return !atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_RESETTING);
}

/* Clean the queues with work in flight and retry failed RX refills. */
static void gve_watchdog_dqo_kick(gve adapter, u32 kicked)
{
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_tx_dqo_queue tx = &adapter->tx_dqo[i];
        if (!tx->stuck && !(kicked & (1u << i)) &&
            gve_load32(&tx->head) != gve_load32(&tx->desc_tail))
            async_apply((thunk)&tx->enqueue_task);
    }
    /* A ring with no buffers gets no interrupt: retry a failed refill.  One
     * service run calls the fill twice, and a healthy queue never counts, so
     * any non-zero value means failure. */
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_rx_dqo_queue rx = &adapter->rx_dqo[i];
        if (rx->empty_rx_queue > 0) {
            rx->empty_rx_queue = 0;
            async_apply((thunk)&rx->service);
        }
    }
}

/* Called with global_lock held.  Returns false if a reset started, which ends
 * the tick. */
static boolean gve_watchdog_scan_dqo(gve adapter, timestamp now_ts,
                                     timestamp deadline, boolean *fire,
                                     boolean *any_stuck)
{
    u32 rot_budget = GVE_TX_MONITORED_QUEUES;
    u32 ri;
    u32 kicked = 0;  /* queues already kicked this tick (<= 16 queues) */
    for (ri = adapter->next_monitored_tx_qid; ri < adapter->num_queues; ri++) {
        /* A reset may have been requested, by this scan or by the mgmt
         * interrupt: stop, it rebuilds the queues. */
        if (gve_reset_started(adapter))
            return false;

        gve_tx_dqo_queue tx = &adapter->tx_dqo[ri];
        /* TX completions are polled: any queue with work in flight needs a
         * cleanup, running or not. */
        if (!tx->stuck &&
            gve_load32(&tx->head) != gve_load32(&tx->desc_tail)) {
            kicked |= 1u << ri;
            async_apply((thunk)&tx->enqueue_task);
        }
        /* The cleanup runs after this tick: a posted completion is not
         * missing. */
        if (!tx->stuck)
            *any_stuck |= gve_watchdog_dqo_tx(adapter, tx, ri, now_ts,
                                              deadline);
        *fire |= gve_watchdog_dqo_rx(adapter, &adapter->rx_dqo[ri], ri);
        if (--rot_budget == 0) { ri++; break; }
    }
    adapter->next_monitored_tx_qid = ri % adapter->num_queues;

    /* The last iteration may have requested a reset: do not kick the queues.
     * Re-check before touching any of it. */
    if (gve_reset_started(adapter))
        return false;

    gve_watchdog_dqo_kick(adapter, kicked);
    return true;
}

/* Judge descriptors [device_tail, head); returns true if the queue is stuck. */
static boolean gve_watchdog_gqi_tx(gve_tx_queue tx, u32 ri, u32 tail,
                                   u32 device_tail, u32 head,
                                   timestamp now_ts, timestamp deadline)
{
    u32 done = device_tail - tail;
    u32 total = head - tail;
    /* A counter outside [tail, head] clamps to all completed: a bad counter
     * never causes a reset. */
    if (done > total)
        done = total;
    u32 missed_tx = 0;
    for (u32 s = tail + done; s != head; s++) {
        timestamp ts = tx->tx_timestamps[s & tx->mask];
        if (!ts)
            continue;  /* seg descriptor or already retired */
        if (gve_stamp_expired(ts, now_ts, deadline))
            missed_tx++;
    }
    if (missed_tx <= GVE_TX_STUCK_THRESHOLD)
        return false;
    msg_err("GVE: TX queue %d: %u stuck completions (threshold %u), "
            "scheduling reset", ri, missed_tx, GVE_TX_STUCK_THRESHOLD);
    tx->stuck = true;
    return true;
}

/* GQI counterpart of gve_watchdog_dqo_rx. */
static boolean gve_watchdog_gqi_rx(gve adapter, gve_rx_queue rx, u32 ri)
{
    if (rx->first_interrupt) {
        rx->first_interrupt = false;
        rx->no_interrupt_event_cnt = 0;
        return false;
    }
    /* Only if there are unprocessed completions. */
    u32 hw_tail = be32toh(
        gve_load32(&adapter->event_counters[rx->event_counter_idx]));
    if (hw_tail == rx->tail)    /* CQ empty */
        return false;
    if (++rx->no_interrupt_event_cnt <= GVE_MAX_NO_INTERRUPT_ITERATIONS)
        return false;
    msg_err("GVE: RX queue %d: no interrupt after %d watchdog ticks, "
            "scheduling reset", ri, GVE_MAX_NO_INTERRUPT_ITERATIONS);
    return !atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_RESETTING);
}

static void gve_watchdog_gqi_kick(gve adapter, u32 kicked)
{
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_tx_queue tx = &adapter->tx[i];
        if (!tx->stuck && !(kicked & (1u << i)) &&
            gve_load32(&tx->head) != gve_load32(&tx->tail))
            async_apply((thunk)&tx->enqueue_task);
    }
    for (u32 i = 0; i < adapter->num_queues; i++) {
        gve_rx_queue rx = &adapter->rx[i];
        if (rx->empty_rx_queue > 2) {
            rx->empty_rx_queue = 0;
            async_apply((thunk)&rx->service);
        }
    }
}

/* Called with global_lock held.  Returns false if a reset started, which ends
 * the tick. */
static boolean gve_watchdog_scan_gqi(gve adapter, timestamp now_ts,
                                     timestamp deadline, boolean *fire,
                                     boolean *any_stuck)
{
    u32 rot_budget = GVE_TX_MONITORED_QUEUES;
    u32 ri;
    u32 kicked = 0;  /* queues already kicked this tick (<= 16 queues) */
    for (ri = adapter->next_monitored_tx_qid; ri < adapter->num_queues; ri++) {
        if (gve_reset_started(adapter))
            return false;

        gve_tx_queue tx = &adapter->tx[ri];
        /* Read tail, then the device counter, then head: both only move
         * forward, so device_tail - tail never exceeds head - tail. */
        u32 tail = gve_load32(&tx->tail);
        read_barrier();
        u32 device_tail = be32toh(
            gve_load32(&adapter->event_counters[tx->event_counter_idx]));
        read_barrier();
        u32 head = gve_load32(&tx->head);
        /* A queue with work in flight needs a cleanup, running or not. */
        if (!tx->stuck && head != tail) {
            kicked |= 1u << ri;
            async_apply((thunk)&tx->enqueue_task);
        }
        /* The cleanup is only queued: judge only descriptors past the device
         * counter. */
        if (!tx->stuck)
            *any_stuck |= gve_watchdog_gqi_tx(tx, ri, tail, device_tail, head,
                                              now_ts, deadline);
        *fire |= gve_watchdog_gqi_rx(adapter, &adapter->rx[ri], ri);
        if (--rot_budget == 0) { ri++; break; }
    }
    adapter->next_monitored_tx_qid = ri % adapter->num_queues;

    /* As in the DQO scan: the loop may have triggered a reset. */
    if (gve_reset_started(adapter))
        return false;

    gve_watchdog_gqi_kick(adapter, kicked);
    return true;
}

/* Called with global_lock held and the adapter running, so no reset frees what
 * is read here.  Returns true if the caller must queue the reset handler (which
 * takes the lock) after unlocking. */
static boolean gve_watchdog_scan(gve adapter)
{
    boolean fire = false;
    timestamp deadline = milliseconds(GVE_TX_WATCHDOG_MS);
    timestamp now_ts   = now(CLOCK_ID_MONOTONIC);
    boolean   any_stuck = false;

    /* A TX interrupt may have been lost: let the drains arm again. */
    for (u32 i = 0; i < adapter->num_queues; i++) {
        boolean *armed = adapter->dqo ? &adapter->tx_dqo[i].irq_armed :
                                          &adapter->tx[i].irq_armed;
        __atomic_store_n(armed, false, __ATOMIC_RELAXED);
    }

    boolean complete = adapter->dqo ?
        gve_watchdog_scan_dqo(adapter, now_ts, deadline, &fire, &any_stuck) :
        gve_watchdog_scan_gqi(adapter, now_ts, deadline, &fire, &any_stuck);
    if (complete && any_stuck)
        fire |= !atomic_test_and_set_bit(&adapter->flags,
                                         GVE_FLAG_RESETTING);
    return fire;
}

closure_func_basic(timer_handler, void, gve_watchdog_task,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;

    gve adapter = struct_from_closure(gve, watchdog_task);
    read_barrier();
    if (!(adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)))
        return;
    if (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                          (1ULL << GVE_FLAG_ONGOING_RESET)))
        return;

    /* Skip this tick if a reset or a link update holds the lock. */
    if (!spin_try(&adapter->global_lock))
        return;
    boolean fire = false;
    if ((adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)) &&
        !(adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                            (1ULL << GVE_FLAG_ONGOING_RESET))))
        fire = gve_watchdog_scan(adapter);
    gve_global_unlock(adapter);
    if (fire)
        async_apply_bh((thunk)&adapter->reset_handler);
}

static boolean gve_init_interrupts(gve adapter)
{
    u32 nq     = adapter->num_queues;
    int needed = (int)(2 * nq + 1);

    int msix_avail = pci_enable_msix(adapter->pdev);
    if (msix_avail < needed) {
        msg_err("GVE: need %d MSI-X vectors, only %d available",
                needed, msix_avail);
        pci_disable_msix(adapter->pdev);
        return false;
    }

    if (pci_setup_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq),
                       init_closure_func(&adapter->mgmt_irq_handler,
                                         thunk, gve_mgmt_irq),
                       ss("gve_mgmt")) == INVALID_PHYSICAL)
        goto error;

    u32 i = 0;
    for (; i < 2 * nq; i++) {       /* TX slots, then RX */
        u32 q = i % nq;
        boolean tx = i < nq;
        thunk irq_fn;
        if (adapter->dqo)
            irq_fn = tx ?
                init_closure_func(&adapter->tx_dqo[q].irq_handler,
                                  thunk, gve_tx_dqo_irq) :
                init_closure_func(&adapter->rx_dqo[q].irq_handler,
                                  thunk, gve_rx_dqo_irq);
        else
            irq_fn = tx ?
                init_closure_func(&adapter->tx[q].irq_handler,
                                  thunk, gve_tx_irq) :
                init_closure_func(&adapter->rx[q].irq_handler,
                                  thunk, gve_rx_irq);
        if (pci_setup_msix(adapter->pdev, i, irq_fn,
                           tx ? ss("gve_tx") : ss("gve_rx")) ==
                INVALID_PHYSICAL)
            goto err_teardown;
    }
    return true;

  err_teardown:
    /* Only the configured slots: tearing down an untouched one unregisters
     * vector 0, which halts the kernel. */
    for (u32 j = 0; j < i; j++)
        pci_teardown_msix(adapter->pdev, j);
    pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq));
  error:
    pci_disable_msix(adapter->pdev);
    return false;
}

static void gve_deinit_interrupts(gve adapter)
{
    u32 nq = adapter->num_queues;
    for (u32 i = 0; i < 2 * nq; i++)
        pci_teardown_msix(adapter->pdev, i);
    pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq));
    pci_disable_msix(adapter->pdev);
}

/* Probe-time bring-up.  What depends on the manifest (not readable before the
 * filesystem is mounted) is left to gve_setup. */
static boolean gve_init(gve adapter)
{
    pci_bar_init(adapter->pdev, &adapter->reg_bar, GVE_REGISTER_BAR,
                 0, -1);
    pci_bar_init(adapter->pdev, &adapter->db_bar, GVE_DOORBELL_BAR,
                 0, -1);
    pci_enable_io_and_memory(adapter->pdev);

    init_closure_func(&adapter->link_task, thunk, gve_link_task);
    init_closure_func(&adapter->reset_handler, thunk, gve_reset);
    adapter->flags = 0;
    spin_lock_init(&adapter->global_lock);
    /* Queue locks are initialised only here: a reset rebuilds the queues while
     * a late sender or service pass may still hold them. */
    for (u32 i = 0; i < GVE_MAX_IO_QUEUES; i++) {
        spin_lock_init(&adapter->tx[i].ring_mtx);
        spin_lock_init(&adapter->rx[i].service_lock);
        spin_lock_init(&adapter->tx_dqo[i].ring_mtx);
        spin_lock_init(&adapter->rx_dqo[i].service_lock);
    }
    if (!gve_adminq_setup(adapter)) {
        pci_bar_deinit(&adapter->db_bar);
        pci_bar_deinit(&adapter->reg_bar);
        return false;
    }
    /* Buffers of a command that times out stay with the device until the admin
     * queue is released. */
    adapter->dma_defer = true;

    /* Best-effort: older devices reject this command. */
    if (!gve_verify_driver_compatibility(adapter))
        gve_debug("driver compatibility verification not accepted, continuing");

    if (!gve_describe_device(adapter)) {
        msg_err("GVE: failed to describe device");
        goto err1;
    }
    adapter->dma_defer = false;
    return true;

  err1:
    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));
    adapter->dma_defer = false;
    pci_bar_deinit(&adapter->db_bar);
    pci_bar_deinit(&adapter->reg_bar);
    return false;
}

/* A failed setup clears NETIF_FLAG_UP under global_lock, so that a concurrent
 * link update cannot overwrite the clear. */
static void gve_setup_netif_down(gve adapter)
{
    spin_lock(&adapter->global_lock);
    gve_netif_set_up(&adapter->ndev.n, false);
    gve_global_unlock(adapter);
}

/* test only: counters every 10 s, and forced resets when the root tuple has
 * gve_debug_reset_after (seconds); _count and _interval as named. */
closure_func_basic(timer_handler, void, gve_hw_stats_task,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    gve adapter = struct_from_closure(gve, hw_stats_task);
    if (!spin_try(&adapter->global_lock))
        return;
    u64 ms = msec_from_timestamp(uptime());
    rprintf("GVE-HW: [%ld ms] G flags=0x%lx mgmtirq=%ld resets=%ld q=%d dqo=%d qpl=%d\n",
            ms, adapter->flags, adapter->hw_mgmt_irq, adapter->hw_resets,
            adapter->num_queues, adapter->dqo, adapter->dqo_qpl);
    {
        heap ph = (heap)heap_physical(get_kernel_heaps());
        u64 pa = __atomic_load_n(&adapter->hw_pool_alloc, __ATOMIC_RELAXED);
        u64 pf = __atomic_load_n(&adapter->hw_pool_free, __ATOMIC_RELAXED);
        rprintf("GVE-HW: [%ld ms] M phys_total=%ld phys_used=%ld phys_free=%ld "
                "pool_alloc=%ld pool_freed=%ld pool_live=%ld pool_pages=%ld\n", ms,
                heap_total(ph), heap_allocated(ph), heap_total(ph) - heap_allocated(ph),
                pa, pf, pa - pf,
                __atomic_load_n(&adapter->hw_pool_pages, __ATOMIC_RELAXED));
    }
    for (u32 i = 0; i < adapter->num_queues &&
             (adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)); i++) {
        struct gve_hwq *h = &adapter->hwq[i];
        u32 inflight, armed, running, stuck, brne;
        if (adapter->dqo) {
            gve_tx_dqo_queue t = &adapter->tx_dqo[i];
            inflight = t->head - t->desc_tail; armed = t->irq_armed;
            running = t->running; stuck = t->stuck;
            brne = t->br && !queue_empty(t->br);
        } else
        {
            gve_tx_queue t = &adapter->tx[i];
            inflight = t->head - t->tail; armed = t->irq_armed;
            running = t->running; stuck = t->stuck;
            brne = t->br && !queue_empty(t->br);
        }
        rprintf("GVE-HW: [%ld ms] q%d tx=%ld txB=%ld txirq=%ld arm=%ld race=%ld stop=%ld "
                "rx=%ld rxB=%ld rxirq=%ld\n", ms, i, h->tx_pkts, h->tx_bytes,
                h->tx_irq, h->tx_arm, h->tx_race, h->tx_stop, h->rx_pkts,
                h->rx_bytes, h->rx_irq);
        rprintf("GVE-HW: [%ld ms] s%d enqfail=%ld drop=%ld miss=%ld altmiss=%ld reinj=%ld "
                "badtag=%ld inflight=%d armed=%d run=%d stuck=%d br=%d\n", ms, i,
                h->tx_enqfail, h->tx_drop, h->miss, h->altmiss, h->reinject,
                h->badtag, inflight, armed, running, stuck, brne);
    }
    gve_global_unlock(adapter);
}

closure_func_basic(timer_handler, void, gve_hw_reset_task,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    gve adapter = struct_from_closure(gve, hw_reset_task);
    if (!adapter->hw_reset_left)
        return;
    u64 n = adapter->hw_reset_total - adapter->hw_reset_left + 1;
    adapter->hw_reset_left--;
    rprintf("GVE-HW: [%ld ms] debug reset %ld of %ld firing\n",
            msec_from_timestamp(uptime()), n, adapter->hw_reset_total);
    gve_trigger_reset(adapter);
}

static void gve_hw_arm(gve adapter)
{
    if (adapter->hw_armed)
        return;
    adapter->hw_armed = true;
    init_timer(&adapter->hw_stats_timer);
    register_timer(kernel_timers, &adapter->hw_stats_timer,
                   CLOCK_ID_MONOTONIC, seconds(10), false, seconds(10),
                   init_closure_func(&adapter->hw_stats_task, timer_handler,
                                     gve_hw_stats_task));
    tuple root = get_root_tuple();
    u64 after = 0, count = 1, interval = 30;
    if (!root || !get_u64(root, sym_this("gve_debug_reset_after"), &after) ||
        after == 0)
        return;
    get_u64(root, sym_this("gve_debug_reset_count"), &count);
    get_u64(root, sym_this("gve_debug_reset_interval"), &interval);
    if (count == 0 || interval == 0)
        return;
    adapter->hw_reset_left = adapter->hw_reset_total = count;
    rprintf("GVE-HW: [%ld ms] debug reset armed: first after %ld s, count %ld, "
            "interval %ld s\n", msec_from_timestamp(uptime()), after, count,
            interval);
    init_timer(&adapter->hw_reset_timer);
    register_timer(kernel_timers, &adapter->hw_reset_timer,
                   CLOCK_ID_MONOTONIC, seconds(after), false,
                   seconds(interval),
                   init_closure_func(&adapter->hw_reset_task, timer_handler,
                                     gve_hw_reset_task));
}

closure_func_basic(netif_dev_setup, boolean, gve_setup,
                   tuple config)
{
    gve adapter = struct_from_closure(gve, ndev.setup);
    struct netif *net_if = &adapter->ndev.n;

    adapter->num_queues = gve_calc_num_queues(adapter, config);
    rprintf("GVE: using %d TX/RX queue pair(s)\n", adapter->num_queues);

    /* A failed setup is final: every failure path releases the admin queue,
     * then frees the deferred memory. */
    adapter->dma_defer = true;

    /* Scratch bitmap for the watchdog, which must not allocate; rings only
     * shrink from this size. */
    adapter->wd_seen_words = MAX(((u32)adapter->tx_desc_cnt_dev + 63) >> 6, 1);
    adapter->wd_seen = allocate(adapter->general,
                                adapter->wd_seen_words * sizeof(u64));
    if (adapter->wd_seen == INVALID_ADDRESS) {
        msg_err("GVE: failed to allocate the watchdog bitmap");
        adapter->wd_seen = NULL;
        adapter->wd_seen_words = 0;
        goto err_adminq;
    }
    zero(adapter->wd_seen, adapter->wd_seen_words * sizeof(u64));

    if (!gve_cfg_device_resources(adapter)) {
        msg_err("GVE: failed to configure device resources");
        goto err_seen;
    }
    if (adapter->dqo && !gve_get_ptype_map_dqo(adapter)) {
        msg_err("GVE: failed to get DQO ptype map");
        goto err_res;
    }
    if (!gve_init_interrupts(adapter)) {
        msg_err("GVE: failed to initialize interrupts");
        goto err_res;
    }
    if (!gve_setup_queues(adapter)) {
        msg_err("GVE: failed to set up TX/RX queues");
        /* linkoutput must return before touching a ring. */
        gve_setup_netif_down(adapter);
        gve_free_tx_rings(adapter);
        goto err_intr;
    }
    /* RSS needs the RX queues.  Best-effort: on failure the device default
     * steering remains. */
    if (!gve_configure_rss(adapter)) {
        if (!adapter->adminq_running) {
            /* The admin queue is dead. */
            msg_err("GVE: RSS configuration timed out");
            gve_setup_netif_down(adapter);
            gve_teardown_queues(adapter);
            gve_free_tx_rings(adapter);
            goto err_intr;
        }
        msg_err("GVE: RSS configuration failed, using device default");
    }
    /* No deferral can be pending here: it implies a dead admin queue, which
     * took a failure exit above. */
    adapter->dma_defer = false;
    atomic_set_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);

    timestamp watchdog_interval = milliseconds(GVE_WATCHDOG_INTERVAL_MS);
    init_timer(&adapter->watchdog_timer);
    register_timer(kernel_timers, &adapter->watchdog_timer,
                   CLOCK_ID_MONOTONIC, watchdog_interval, false,
                   watchdog_interval,
                   init_closure_func(&adapter->watchdog_task,
                                     timer_handler, gve_watchdog_task));

    /* DEVICE_RUNNING is set, so a reset or a link event can run in parallel:
     * update the link and arm the interrupts under global_lock (turnup reads
     * what a reset frees). */
    spin_lock(&adapter->global_lock);
    u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
    /* A reset may have run since DEVICE_RUNNING was set, and failed. */
    if (gve_running(adapter)) {
        if (status & GVE_DEVICE_STATUS_LINK_STATUS)
            netif_set_link_up(net_if);
        else
            netif_set_link_down(net_if);
        gve_turnup_irqs(adapter);
    }
    gve_global_unlock(adapter);
    if (status & GVE_DEVICE_STATUS_RESET) {
        msg_err("GVE: device requested reset during setup");
        gve_trigger_reset(adapter);
    }
    gve_hw_arm(adapter);
    return true;

  err_intr:
    gve_deinit_interrupts(adapter);
  err_res:
    gve_free_device_resources(adapter);
  err_seen:
    deallocate(adapter->general, adapter->wd_seen,
               adapter->wd_seen_words * sizeof(u64));
    adapter->wd_seen = NULL;
    adapter->wd_seen_words = 0;
  err_adminq:
    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));
    adapter->dma_defer = false;
    return false;
}

static err_t gve_if_init(struct netif *netif)
{
    gve adapter = netif->state;
    netif->name[0] = 'e';
    netif->name[1] = 'n';
    netif->mtu     = adapter->mtu;
    netif->flags   = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP |
                     NETIF_FLAG_UP;
    gve_setup_linkoutput(adapter, netif);
    netif->hwaddr_len = ETH_HWADDR_LEN;

    /* All checksums are computed by lwIP: no hardware offload. */

    return ERR_OK;
}

closure_function(2, 1, boolean, gve_probe,
        heap, general, heap, contiguous,
        pci_dev d)
{
    if ((pci_get_vendor(d) != PCI_VENDOR_ID_GOOGLE) ||
            (pci_get_device(d) != PCI_DEV_ID_GVNIC))
        return false;
    gve_debug("probing device");
    heap h = bound(general);
    /* Zeroed: several fields are only conditionally assigned. */
    gve adapter = allocate_zero(h, sizeof(struct gve));
    if (adapter == INVALID_ADDRESS)
        return false;
    adapter->general   = h;
    adapter->contiguous = bound(contiguous);
    adapter->pdev      = d;
    if (gve_init(adapter)) {
        gve_debug("registering network interface");
        netif_dev_init(&adapter->ndev);
        init_closure_func(&adapter->ndev.setup, netif_dev_setup, gve_setup);
        netif_add(&adapter->ndev.n, 0, 0, 0, adapter,
                  gve_if_init, ethernet_input);
        return true;
    }
    deallocate(h, adapter, sizeof(struct gve));
    return false;
}

void init_gve(kernel_heaps kh)
{
    heap h = heap_locked(kh);
    pci_probe probe = closure(h, gve_probe, h,
                              (heap)heap_linear_backed(kh));
    assert(probe != INVALID_ADDRESS);
    register_pci_driver(probe, 0);
}
