/* gve_main.c — gVNIC driver: PCI probe, device lifecycle, interrupts
 *
 * Google Virtual Ethernet (gVNIC) driver — multi-queue port.
 *
 * Improvements vs src/drivers/gve.c:
 *   1. Integer overflow fix: "head < tx->qpl_head" wrap replaced with
 *      qpl_used accounting (bytes in-flight).
 *   2. GVE_TX_PAD = DEFAULT_CACHELINE_SIZE (symbolic, not hardcoded 64).
 *   3. TX completion watchdog with deferred reset (GVE_TX_WATCHDOG_MS).
 *   4. Multi-queue: up to GVE_MAX_IO_QUEUES TX/RX pairs.
 *   5. GVE_REG_MAX_TX/RX_QUEUES actually read and used.
 *   6. GQI-RDA format negotiation (no QPL bounce copy).
 *   7. DQO format (Andromeda 2.x): generation-bit completion polling,
 *      separate TX-completion and RX-buffer/completion rings; both DQO-RDA
 *      (direct addressing) and DQO-QPL (registered bounce pages).
 *   8. Multi-buffer RX packet reassembly (pbuf_cat to end-of-packet).
 *   9. Device-requested reset (DEVICE_STATUS bit 1, e.g. live migration).
 *  10. RSS configuration (random Toeplitz key + round-robin indirection
 *      table) when the device offers the RSS_CONFIG option.
 *
 * Checksums are computed in software by lwIP (no HW offload), same model
 * as the ENA driver: gVNIC offloads only L4, not the IPv4 header checksum.
 *
 * Nanos-specific simplifications vs Linux driver:
 *   - No DMA map/unmap (single address space, identity mapped).
 *   - No NAPI, no page pool; RSS is a static key and table set at init.
 *   - No scatter-gather DMA: pbuf payload is always physically contiguous.
 *   - TSO not implemented (lwIP always segments TCP at MSS).
 */

#include "gve_priv.h"

/* hwtest: name of the queue format chosen in gve_describe_device */
/* ------------------------------------------------------------------ */
/* Link status                                                          */
/* ------------------------------------------------------------------ */

/* Release global_lock and run the link task again if a link event met the
 * lock held (see gve_link_task).  Every holder of global_lock that can
 * outlast a link event (the reset, the link task itself) leaves through
 * here: the dirty flag is checked AFTER the unlock, so an event that set it
 * while the lock was held is never left without a runner. */
void gve_global_unlock(gve adapter)
{
    spin_unlock(&adapter->global_lock);
    /* Store-buffering with the contender in gve_link_task: this side stores
     * the lock word and then reads the flag, the other stores the flag and
     * then reads the lock word.  Without a full barrier on both sides each
     * can read the other's old value (seen on arm64: the lock release is a
     * store with only a store barrier before it, the flag access is a
     * relaxed atomic), and the event is lost. */
    memory_barrier();
    if (atomic_test_and_clear_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY))
        async_apply_bh((thunk)&adapter->link_task);
}

/*
 * gve_link_task — level-triggered link handling.  The mgmt interrupt only
 * schedules this task; the task reads GVE_REG_DEVICE_STATUS itself, so the
 * link follows the device's last report however many events were merged.
 *
 * netif_set_link_up/down update netif->flags with a plain read-modify-write,
 * which on another CPU can overwrite the reset handler's atomic clear of
 * NETIF_FLAG_UP, so the update runs under global_lock (held by the reset for
 * its whole run).  The lock is also taken by other instances of this task,
 * so a task that finds it taken must not simply give up: the holder may have
 * read the status before this event.  It sets GVE_FLAG_LINK_DIRTY and tries
 * once more (the holder may have released between the first try and the
 * flag); if the lock is still taken the holder is guaranteed to check the
 * flag after its unlock (gve_global_unlock) and run the task again.
 */
closure_func_basic(thunk, void, gve_link_task)
{
    gve adapter = struct_from_closure(gve, link_task);
    gve_debug("link task");
    if (!spin_try(&adapter->global_lock)) {
        atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY);
        memory_barrier();   /* flag store before the lock re-read (see above) */
        if (!spin_try(&adapter->global_lock))
            return;
    }
    /* Everything flagged so far is covered by the status read below. */
    atomic_clear_bit(&adapter->flags, GVE_FLAG_LINK_DIRTY);
    /* The status register is device memory: its load is not ordered after the
     * flag's read-modify-write by the architecture (arm64), so a consumed flag
     * could pair with a status read taken too early. */
    memory_barrier();
    /* Only a running adapter: after a failed setup the netif is down for good
     * and a late task must not mark the link up (a send would then reach the
     * rings that setup freed).  Setup and reset read the link themselves
     * once they set DEVICE_RUNNING. */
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
    u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
    gve_debug("mgmt irq, status 0x%x", status);
    if (status & GVE_DEVICE_STATUS_RESET) {
        /* Device-requested reset (e.g. live migration); mirrors the official
         * driver's gve_handle_status.  Link state is re-read after reset.
         * Ignored until the adapter is fully initialized: a reset task
         * racing gve_init's queue creation would tear down half-created
         * queues (and after a failed reset the adapter stays down). */
        if (adapter->flags & (1ULL << GVE_FLAG_DEVICE_RUNNING)) {
            msg_err("GVE: device requested reset");
            gve_trigger_reset(adapter);
        }
        return;
    }
    async_apply_bh((thunk)&adapter->link_task);
}

/* ------------------------------------------------------------------ */
/* RX IRQ dispatch (thin trampolines → service closures in datapath)  */
/* ------------------------------------------------------------------ */

closure_func_basic(thunk, void, gve_rx_irq)
{
    gve_debug("GQI RX irq");
    gve_rx_queue rx = struct_from_field(closure_self(),
                                        gve_rx_queue, irq_handler);
    rx->first_interrupt = true;
    async_apply_bh((thunk)&rx->service);
    /* interrupts remain masked until ack in gve_rx_service */
}

closure_func_basic(thunk, void, gve_rx_dqo_irq)
{
    gve_debug("DQO RX irq");
    gve_rx_dqo_queue rx = struct_from_field(closure_self(),
                                            gve_rx_dqo_queue, irq_handler);
    rx->first_interrupt = true;
    async_apply_bh((thunk)&rx->service);
    /* interrupt stays disarmed until the ITR re-arm in gve_rx_dqo_service */
}

/*
 * gve_turnup_irqs — bring the per-queue interrupt state up, with the netif
 * up and all queues created.
 *
 * The analogue of Linux gve_turnup.  DQO: write the ITR doorbell (enable +
 * 2 us granularity throttling interval) for every RX queue, then kick the
 * service once per queue to pick up any completions that arrived before
 * arming (Linux does the same with a one-off napi_schedule after a memory
 * barrier).  GQI: mask the TX notify blocks on the device side — TX
 * completion is event-counter driven and their MSI-X table entries are
 * never configured (the original driver pointed TX at the configured mgmt
 * vector; the official driver configures every block), then kick the RX
 * service once per queue for what arrived while the netif was still down.
 *
 * Called at the end of probe and at the end of a successful reset — never
 * at queue creation: a DQO interrupt taken before the netif is up would be
 * serviced on a secondary CPU and lost, and no proven driver reads the
 * device-populated irq_db_indices earlier than turnup.
 */
static void gve_turnup_irqs(gve adapter)
{
    if (!adapter->dqo) {
        for (u32 i = 0; i < adapter->num_queues; i++)
            pci_bar_write_4(&adapter->db_bar,
                            be32toh(adapter->irq_db_indices[
                                GVE_IRQ_DB_TX(adapter->num_queues, i)].index) *
                            sizeof(u32), GVE_IRQ_MASK);
        /* GQI RX: the queue is live from its creation, but NETIF_FLAG_UP is
         * only set later in a reset rebuild.  An interrupt taken in between
         * makes gve_rx_service return without reading the completions and
         * without acknowledging the interrupt, and the device raises no
         * further one for that queue (only the watchdog, 5 s later, resets
         * the adapter).  The netif is up here: run the service once per
         * queue; it reads what is there and acknowledges the interrupt.
         * The same run as the DQO case below; it does nothing when there is
         * nothing to read. */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            /* Passive diagnostic (hardware window study): completions
             * already published when the netif goes up.  Reads only. */
            gve_rx_queue rxq = &adapter->rx[i];
            u32 hw = be32toh(
                adapter->event_counters[rxq->event_counter_idx]);
            rprintf("GVE-NW: [%ld ms] turnup queue %d hw_tail %d tail %d "
                    "pending %d\n",
                    msec_from_timestamp(uptime()), (int)i, (int)hw,
                    (int)rxq->tail, (int)(hw != rxq->tail));
            async_apply((thunk)&adapter->rx[i].service);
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
        /* Called from probe or from the reset BH, never from interrupt
         * context: runqueue. */
        async_apply((thunk)&rx->service);
    }
}

/* ------------------------------------------------------------------ */
/* TX completion watchdog and deferred reset                            */
/* ------------------------------------------------------------------ */

/*
 * gve_reset — deferred reset handler, runs in bottom-half context.
 *
 * Follows the pattern of the ENA driver (ena_destroy_device and
 * ena_restore_device) and of Linux: device admin queue state is not reused
 * across a reset.  In order:
 *  1. tear down all queues and device resources, which needs the admin
 *     queue (ENA runs ena_down first for the same reason);
 *  2. release the admin queue (PFN 0, wait for the read-back 0, free the
 *     page); if the device does not let go, the page is leaked on purpose
 *     and no admin command is issued afterwards;
 *  3. allocate and register a fresh admin queue (gve_adminq_setup, the same
 *     helper as gve_init), identify the driver again, then configure the
 *     device resources, the ptype map, the queues and RSS.
 * Kept, not re-created: the queue counts, the ring sizes and the MSI-X
 * vectors with their handlers.  ENA (and Linux) re-create the interrupts
 * across a reset because the MSI-X vector count may change; FreeBSD's gve
 * (gve_handle_reset and gve_restore) keeps its MSI-X vectors and does not
 * run describe-device again, and that is the precedent followed here: the
 * device descriptor and the vector count are fixed for the adapter's life,
 * so the result of describe-device is still valid.
 * Timing: a timed-out admin command (about 10 s) and a release that is not
 * acknowledged (about 10 s) wait in kernel_delay with global_lock held in a
 * bottom half, for each of the two admin queues of a reset: about 40 s in
 * the worst case.  Accepted: it only happens when the device is already
 * unresponsive and the adapter ends up dead.
 * If any step after the release fails, the adapter stays dead (the new
 * admin queue is released again, and leaked if the device does not
 * acknowledge) until the image is restarted.
 */
closure_func_basic(thunk, void, gve_reset)
{
    gve adapter = struct_from_field(closure_self(), gve, reset_handler);
    struct netif *net_if = &adapter->ndev.n;
    rprintf("GVE: starting adapter reset\n");
    timestamp hw_t0 = uptime();
    rprintf("GVE-HW: [%ld ms] reset start: pci revid 0x%x, queue format "
            "(dqo %d, dqo_qpl %d, raw_addressing %d)\n",
            msec_from_timestamp(hw_t0), pci_get_revid(adapter->pdev),
            adapter->dqo, adapter->dqo_qpl,
            adapter->raw_addressing);

    spin_lock(&adapter->global_lock);
    /* ONGOING_RESET is already set on entry only if an earlier reset failed
     * and left the adapter dead (RESETTING serialises real resets, so two
     * never overlap).  Such an adapter either has no admin queue (released)
     * or holds a leaked one that the device never let go of: in both cases
     * no command may be issued and no queue created.  Treat it as a failed
     * reset and leave the flags as they are. */
    boolean dead = atomic_test_and_set_bit(&adapter->flags,
                                           GVE_FLAG_ONGOING_RESET);
    atomic_clear_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);

    /* Clear NETIF_FLAG_UP so that concurrent gve_rx_service / gve_tx_start_xmit
     * BHs on other CPUs exit before touching ring memory.  The flag is restored
     * in the success path below; on failure the adapter is left down. */
    gve_netif_set_up(net_if, false);
    if (dead || !adapter->adminq) {
        msg_err("GVE: reset: the adapter is dead, no admin queue to use");
        goto done;
    }
    adapter->adminq_running = true;

    /* If an admin command times out, the device may still use the rings,
     * page lists and counters it was given: until the admin queue is
     * released, gve_dma_free records such memory instead of freeing it
     * (dma_defer stays set to the last release of this reset, the rebuild
     * included) and gve_dma_deferred_done frees it afterwards, or leaks it if
     * the device never lets go. */
    adapter->dma_defer = true;
    gve_teardown_queues(adapter);
    gve_free_device_resources(adapter);

    /* The old admin queue is no longer needed: give it back.  On failure the
     * page is leaked and no admin command may follow.  What was deferred so
     * far belongs to the old queue and is released with it. */
    rprintf("GVE-HW: [%ld ms] reset: DEVICE_STATUS before release 0x%x\n",
            msec_from_timestamp(uptime()),
            be32toh(pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS)));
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
    rprintf("GVE-HW: [%ld ms] reset: ADMINQ_EVT_CNT right after new "
            "registration: %d\n", msec_from_timestamp(uptime()),
            be32toh(pci_bar_read_4(&adapter->reg_bar,
                                   GVE_REG_ADMINQ_EVT_CNT)));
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
    /* Re-apply RSS after the queues exist (fresh random key); best-effort
     * as at init, unless the command timed out: the admin queue is then dead
     * with the queues the device was given still on it, which is a failed
     * reset like any other (the key page is on the deferred list). */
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
     * above, so nothing is pending here. */
    adapter->dma_defer = false;
    atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);
    gve_netif_set_up(net_if, true);
    gve_turnup_irqs(adapter);
    rprintf("GVE: adapter reset complete\n");
    rprintf("GVE-HW: [%ld ms] reset: DEVICE_STATUS after rebuild 0x%x\n",
            msec_from_timestamp(uptime()),
            be32toh(pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS)));
    rprintf("GVE-HW: [%ld ms] reset SUMMARY: SUCCESS, total %ld ms\n",
            msec_from_timestamp(uptime()),
            msec_from_timestamp(uptime() - hw_t0));
    boolean reset_again = false;
    {
        u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
        /* Direct calls, as in probe: routing through the link task raced
         * its ONGOING_RESET guard (still set at this point, so a task
         * running on another CPU before the clear below would skip the
         * update).  Events after this read are caught by gve_global_unlock. */
        if (status & GVE_DEVICE_STATUS_LINK_STATUS)
            netif_set_link_up(net_if);
        else
            netif_set_link_down(net_if);
    }
    atomic_clear_bit(&adapter->flags, GVE_FLAG_ONGOING_RESET);
    atomic_clear_bit(&adapter->flags, GVE_FLAG_RESETTING);
    /* A sender that enqueued while ONGOING_RESET was set found its drain
     * returning early and nobody else will run it: kick every queue that
     * holds packets.  The barrier pairs with the full barrier in the
     * sender's spin_try (store buffering: the sender stores into the ring and
     * reads the flag, we store the flag and read the ring). */
    memory_barrier();
    for (u32 i = 0; i < adapter->num_queues; i++) {
        if (adapter->dqo) {
            if (!queue_empty(adapter->tx_dqo[i].br))
                async_apply((thunk)&adapter->tx_dqo[i].enqueue_task);
        } else if (!queue_empty(adapter->tx[i].br)) {
            async_apply((thunk)&adapter->tx[i].enqueue_task);
        }
    }
    /* A reset request the device raised while this reset ran was ignored by
     * the mgmt interrupt (DEVICE_RUNNING was clear, then RESETTING was still
     * set) and the status bit is all that is left of it: read it again now
     * that RESETTING is clear (a later request triggers normally) and reset
     * again if it is set.  Linux re-reads the status only when a later
     * service task run is queued; this does it unconditionally.  Read and
     * counted under global_lock; the reset itself is triggered after the
     * unlock.  Bounded: a device that keeps the bit set gets
     * GVE_RESET_RECHECK_MAX chained resets, then the adapter stays up and
     * the condition is reported; the count starts again after a reset that
     * ends with the bit clear. */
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
    /* A link event that arrived after the status read above met this lock
     * and left the work to the unlock. */
    gve_global_unlock(adapter);
    if (reset_again) {
        msg_err("GVE: device requested a reset during the reset");
        gve_trigger_reset(adapter);
    }
    return;

  err_release:
    /* Failure after the new admin queue was registered: take it back the
     * safe way (leaked if the device does not acknowledge).  This is the
     * second release that may wait up to 10 s under global_lock (see the
     * header comment).  Everything deferred during the rebuild belongs to
     * this queue and goes with its release. */
    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));
  done:
    rprintf("GVE-HW: [%ld ms] reset: DEVICE_STATUS at failure 0x%x\n",
            msec_from_timestamp(uptime()),
            be32toh(pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS)));
    rprintf("GVE-HW: [%ld ms] reset SUMMARY: FAILURE, total %ld ms\n",
            msec_from_timestamp(uptime()),
            msec_from_timestamp(uptime() - hw_t0));
    adapter->dma_defer = false;
    /* Failure: leave RESETTING and ONGOING_RESET set so the watchdog, the
     * RX service interrupt re-arm and further reset triggers all stay
     * inhibited — device resources are freed at this point and the adapter
     * is dead until the image is restarted.  The unlock re-queues the link
     * task if an event met the lock; the task does nothing while
     * ONGOING_RESET is set. */
    gve_global_unlock(adapter);
}

/* The watchdog reads ring and queue words that another CPU writes, without
 * a lock: one load each, never split, merged or re-read by the compiler. */
static inline u32 gve_load32(const u32 *p)
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

static inline boolean gve_tag_seen(const u64 *seen, u32 t)
{
    return !!(seen[t >> 6] & (1ull << (t & 63)));
}

/*
 * gve_tx_dqo_visible_retires — mark in `seen` (one bit per tag, zeroed by
 * the caller) every tag that a TX completion the device has already posted,
 * but cleanup has not read yet, would retire (PKT without the alt-miss bit,
 * or REINJECT).
 *
 * The watchdog must not call a packet lost while its completion is sitting
 * in the ring, but it must not stop judging either just because SOME
 * completion is visible: under steady traffic one always is.  So it asks
 * about the exact tags.  One O(ring size) pass; a tag with several visible
 * completions is one bit, so duplicates cannot explain more than one tag.
 *
 * Lock-free (the watchdog holds no ring lock).  expected_gen flips exactly
 * when compl_head wraps, so it is derived from the one snapshot of
 * compl_head rather than read next to it: two separate reads can pair a
 * wrapped head with the generation of the previous pass.  The ring mask is
 * likewise read once by the caller (a reset can change the ring size).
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

/* One watchdog pass, called with global_lock held and the adapter running:
 * a reset (which takes the lock for its whole run) cannot free what the
 * pass reads.  A reset the pass wants is only marked (RESETTING set, so the
 * checks below see it) and returned: the caller queues it after the unlock,
 * since the reset handler takes the lock itself. */
static boolean gve_watchdog_scan(gve adapter)
{
    boolean fire = false;
    timestamp deadline = milliseconds(GVE_TX_WATCHDOG_MS);
    timestamp now_ts   = now(CLOCK_ID_MONOTONIC);
    boolean   any_stuck = false;

    if (adapter->dqo) {
        /* Rotated loop: TX stuck detection + RX interrupt-miss, GVE_TX_MONITORED_QUEUES
         * per tick (ENA check_missing_comp_in_tx_queue + check_for_rx_interrupt_queue).
         * Full round-trip = ceil(num_queues / GVE_TX_MONITORED_QUEUES) ticks. */
        u32 rot_budget = GVE_TX_MONITORED_QUEUES;
        u32 ri;
        u32 kicked = 0;  /* queues already kicked this tick (<= 16 queues) */
        for (ri = adapter->next_monitored_tx_qid;
             ri < adapter->num_queues; ri++) {
            /* Re-check reset flags each iteration (same as the GQI loop):
             * tx_timestamps/miss_times/compl_ring are freed during teardown
             * after ONGOING_RESET is set. */
            read_barrier();
            if (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                                  (1ULL << GVE_FLAG_ONGOING_RESET)))
                return fire;

            gve_tx_dqo_queue tx = &adapter->tx_dqo[ri];
            /* TX completion is polled: a queue with work in flight but no
             * further transmit never reads its completions, whether it is
             * running or stopped.  Schedule the cleanup. */
            if (!tx->stuck && tx->head != tx->desc_tail) {
                kicked |= 1u << ri;
                async_apply((thunk)&tx->enqueue_task);
            }
            /* The cleanup only runs after this tick, so a completion the
             * device already posted is not "missing".  Exclude exactly the
             * tags whose completion is visible in the ring; every other
             * aged stamp is judged now, whatever else is in the ring. */
            if (!tx->stuck) {
                /* Which tags have a retire waiting in the ring.  Taken
                 * BEFORE the stamps are read: a cleanup on another CPU
                 * clears a tag's stamp when it retires it, before it
                 * advances compl_head past the completion, so a tag retired
                 * after this pass is no longer stamped when the stamps are
                 * read.  (Counting the stamps first and the ring second
                 * calls a tag lost that a concurrent cleanup retires between
                 * the two steps.)  The bitmap is one per adapter, allocated
                 * in gve_setup (no allocation in the timer handler); the
                 * queues are visited one at a time. */
                u32 mask = tx->mask;     /* read once */
                u32 nwords = (mask + 64) >> 6;
                u64 *seen = adapter->wd_seen;   /* allocated in gve_setup */
                /* gve_setup sized the bitmap for the largest ring and no ring
                 * grows: anything else is a driver bug, not a reason to stop
                 * judging this queue. */
                assert(seen && nwords <= adapter->wd_seen_words);
                {
                    zero(seen, nwords * sizeof(u64));
                    gve_tx_dqo_visible_retires(tx, mask, seen);
                    read_barrier();
                    u32 missed_tx = 0;
                    /* tx_timestamps is per-tag (one stamp per packet, set at
                     * submit and cleared on retire): scan the whole tag space. */
                    for (u32 s = 0; s <= mask; s++) {
                        timestamp ts = tx->tx_timestamps[s];
                        if (!ts)
                            continue;  /* tag not in flight */
                        if (now_ts - ts > deadline && !gve_tag_seen(seen, s))
                            missed_tx++;
                    }
                    tx->tx_stats.missing_tx_comp += missed_tx;
                    if (missed_tx > GVE_TX_STUCK_THRESHOLD) {
                        msg_err("GVE: DQO TX queue %d: %u stuck completions "
                                "(threshold %u), scheduling reset",
                                ri, missed_tx, GVE_TX_STUCK_THRESHOLD);
                        tx->stuck = true;
                        any_stuck = true;
                    }
                    /* Miss-reinject timeout: DQO MISS completions that never
                     * get a matching REINJECT within GVE_TX_WATCHDOG_MS indicate
                     * a device stall.  Checked here (watchdog) not in the hot
                     * path (same split as ENA check_missing_comp_in_tx_queue);
                     * the full miss_times scan costs at most mask+1 reads per
                     * monitored queue per tick.
                     * The reset is deliberate where the official driver only
                     * frees the packet: it can do so because its 60s tag-reclaim
                     * machinery prevents tag reuse afterwards.  Without that
                     * machinery, not resetting would leak the tag and its
                     * descriptor-ring slots permanently — the reset IS our
                     * reclaim path. */
                    for (u32 mi = 0; mi <= mask; mi++) {
                        if (!tx->miss_times[mi])
                            continue;
                        if (now_ts - tx->miss_times[mi] <= deadline)
                            continue;
                        /* Its REINJECT (or PKT) is already in the ring and only
                         * waits for the cleanup scheduled above. */
                        if (gve_tag_seen(seen, mi))
                            continue;
                        msg_err("GVE: DQO TX queue %d tag %u: miss not "
                                "reinjected after %d ms, scheduling reset",
                                ri, mi, GVE_TX_WATCHDOG_MS);
                        /* Do NOT release the packet or clear the tag state here:
                         * pending[] and miss_times[] are owned by tx->ring_mtx
                         * (gve_tx_dqo_retire and gve_destroy_tx_queue_dqo both
                         * mutate them under it) and the watchdog holds no lock,
                         * so a REINJECT retiring the same tag on another CPU
                         * would free the same pbuf twice.  The reset scheduled
                         * below reclaims it in the teardown, under the lock.
                         * ENA's watchdog is read-only over buffers for the same
                         * reason (check_missing_comp_in_tx_queue only counts and
                         * triggers the reset). */
                        tx->stuck = true;
                        any_stuck = true;
                        break;
                    }
                }
            }
            gve_rx_dqo_queue rx = &adapter->rx_dqo[ri];
            if (rx->first_interrupt) {
                rx->first_interrupt = false;
                rx->no_interrupt_event_cnt = 0;
            } else {
                /* CQ-empty guard (mirrors ena_com_cq_empty): if gen bit does
                 * not match expected, no pending completion — no miss possible. */
                u32 rh = gve_load32(&rx->compl_head);
                u32 slot = rh & rx->mask;
                u8 gen = !!(rx->compl_ring[slot].pkt_len_gen & GVE_DQO_RX_GEN);
                /* expected_gen follows compl_head's wraps: derive it from
                 * the one snapshot (see gve_tx_dqo_visible_retires). */
                u8 egen = 1 ^ ((rh / ((u32)rx->mask + 1)) & 1);
                if (gen == egen) {  /* CQ not empty */
                    if (++rx->no_interrupt_event_cnt >
                            GVE_MAX_NO_INTERRUPT_ITERATIONS) {
                        msg_err("GVE: DQO RX queue %d: no interrupt after %d "
                                "watchdog ticks, scheduling reset", ri,
                                GVE_MAX_NO_INTERRUPT_ITERATIONS);
                        fire |= !atomic_test_and_set_bit(&adapter->flags,
                                         GVE_FLAG_RESETTING);
                    }
                }
            }
            if (--rot_budget == 0) { ri++; break; }
        }
        adapter->next_monitored_tx_qid = ri % adapter->num_queues;

        /* The rotated loop may have triggered a reset itself (RX
         * no-interrupt) on its last iteration, which exits through the
         * rotation budget rather than a top-of-loop re-check; the reset runs
         * on another CPU and frees what the passes below read (event
         * counters, ring arrays).  Re-check before touching any of it. */
        read_barrier();
        if (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                              (1ULL << GVE_FLAG_ONGOING_RESET)))
            return fire;

        /* Wakeup: stopped DQO TX queues with pending packets that have not
         * been restarted by new incoming traffic. All queues every tick.
         * Watchdog runs as a BH, not in interrupt context, so these kicks
         * go on the runqueue (as in the ENA watchdog). */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            gve_tx_dqo_queue tx = &adapter->tx_dqo[i];
            if (tx->stuck || (kicked & (1u << i)))
                continue;
            if (tx->running) {
                /* in-flight work needs its completions read (see above) */
                if (tx->head != tx->desc_tail)
                    async_apply((thunk)&tx->enqueue_task);
                continue;
            }
            u32 free = (tx->mask + 1) - (tx->head - tx->desc_tail);
            if (free >= GVE_TX_RESUME_THRESH)
                async_apply((thunk)&tx->enqueue_task);
        }
        /* Empty-ring detection: if fill posted nothing for several ticks,
         * the device has no buffers and will send no interrupts — deadlock.
         * Force a service run to attempt refill. All queues every tick. */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            gve_rx_dqo_queue rx = &adapter->rx_dqo[i];
            if (rx->empty_rx_queue > 2) {
                rx->rx_stats.empty_rx_ring++;
                rx->empty_rx_queue = 0;
                async_apply((thunk)&rx->service);
            }
        }
    } else {
        /* Rotated loop: TX stuck detection + RX interrupt-miss for GQI,
         * GVE_TX_MONITORED_QUEUES per tick (same ENA pattern as DQO path).
         * Re-check reset flags each iteration: event_counters and q_res are
         * freed during teardown after ONGOING_RESET is set. */
        u32 rot_budget = GVE_TX_MONITORED_QUEUES;
        u32 ri;
        u32 kicked = 0;  /* queues already kicked this tick (<= 16 queues) */
        for (ri = adapter->next_monitored_tx_qid;
             ri < adapter->num_queues; ri++) {
            read_barrier();
            if (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                                  (1ULL << GVE_FLAG_ONGOING_RESET)))
                return fire;

            gve_tx_queue tx = &adapter->tx[ri];
            /* Snapshot in this order: tail first, then the device counter,
             * then head.  Both only move forward, so device_tail - tail_0
             * never exceeds head_1 - tail_0.  The loads are single, plain-
             * sized accesses the compiler may not reorder or re-read (the
             * writers run on other CPUs), and read_barrier orders them for
             * the CPU as well. */
            u32 tail = gve_load32(&tx->tail);
            read_barrier();
            u32 device_tail = be32toh(
                gve_load32(&adapter->event_counters[tx->event_counter_idx]));
            read_barrier();
            u32 head = gve_load32(&tx->head);
            /* Polled TX completion: a queue with work in flight needs its
             * completions read, whether it is running or stopped (a stopped
             * queue whose device completed some descriptors and then
             * stalled would otherwise never be cleaned). */
            if (!tx->stuck && head != tail) {
                kicked |= 1u << ri;
                async_apply((thunk)&tx->enqueue_task);
            }
            /* async_apply only queues the cleanup on Nanos.  Descriptors
             * below the device's counter are completed, just not retired
             * yet: judge only the ones past it. */
            if (!tx->stuck) {
                u32 done = device_tail - tail;
                u32 total = head - tail;
                /* Two different faults land here and look alike after the
                 * u32 subtraction: a counter beyond head (done > total) and
                 * a counter behind tail (the difference wraps to a huge
                 * value).  Both clamp to "everything completed", so a bad
                 * counter judges nothing and never causes a reset. */
                if (done > total)
                    done = total;
                u32 missed_tx = 0;
                for (u32 s = tail + done; s != head; s++) {
                    timestamp ts = tx->tx_timestamps[s & tx->mask];
                    if (!ts)
                        continue;  /* seg descriptor or already retired */
                    if (now_ts - ts > deadline) {
                        tx->tx_stats.missing_tx_comp++;
                        missed_tx++;
                    }
                }
                if (missed_tx > GVE_TX_STUCK_THRESHOLD) {
                    msg_err("GVE: TX queue %d: %u stuck completions "
                            "(threshold %u), scheduling reset",
                            ri, missed_tx, GVE_TX_STUCK_THRESHOLD);
                    tx->stuck = true;
                    any_stuck = true;
                }
            }
            gve_rx_queue rx = &adapter->rx[ri];
            if (rx->first_interrupt) {
                rx->first_interrupt = false;
                rx->no_interrupt_event_cnt = 0;
            } else {
                /* CQ-empty guard: if the event counter has not advanced past
                 * rx->tail, the device has no pending completions — no miss. */
                u32 hw_tail = be32toh(
                    gve_load32(&adapter->event_counters[rx->event_counter_idx]));
                if (hw_tail != rx->tail) {  /* CQ not empty */
                    if (++rx->no_interrupt_event_cnt >
                            GVE_MAX_NO_INTERRUPT_ITERATIONS) {
                        msg_err("GVE: RX queue %d: no interrupt after %d "
                                "watchdog ticks, scheduling reset", ri,
                                GVE_MAX_NO_INTERRUPT_ITERATIONS);
                        fire |= !atomic_test_and_set_bit(&adapter->flags,
                                         GVE_FLAG_RESETTING);
                    }
                }
            }
            if (--rot_budget == 0) { ri++; break; }
        }
        adapter->next_monitored_tx_qid = ri % adapter->num_queues;

        /* The rotated loop may have triggered a reset itself (RX
         * no-interrupt) on its last iteration, which exits through the
         * rotation budget rather than a top-of-loop re-check; the reset runs
         * on another CPU and frees what the passes below read (event
         * counters, ring arrays).  Re-check before touching any of it. */
        read_barrier();
        if (adapter->flags & ((1ULL << GVE_FLAG_RESETTING) |
                              (1ULL << GVE_FLAG_ONGOING_RESET)))
            return fire;

        /* Wakeup: stopped GQI TX queues with pending packets. All queues
         * every tick.  Runqueue, not bhqueue: see the DQO loop above. */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            gve_tx_queue tx = &adapter->tx[i];
            if (tx->stuck || (kicked & (1u << i)))
                continue;
            if (tx->running) {
                if (tx->head != tx->tail)
                    async_apply((thunk)&tx->enqueue_task);
                continue;
            }
            u32 hw_tail = be32toh(
                adapter->event_counters[tx->event_counter_idx]);
            u32 free = adapter->tx_desc_cnt - (tx->head - hw_tail);
            if (free >= GVE_TX_RESUME_THRESH)
                async_apply((thunk)&tx->enqueue_task);
        }
        /* Empty-ring detection. All queues every tick. */
        for (u32 i = 0; i < adapter->num_queues; i++) {
            gve_rx_queue rx = &adapter->rx[i];
            if (rx->empty_rx_queue > 2) {
                rx->rx_stats.empty_rx_ring++;
                rx->empty_rx_queue = 0;
                async_apply((thunk)&rx->service);
            }
        }
    }

    if (any_stuck) {
        adapter->dev_stats.wd_expired++;
        fire |= !atomic_test_and_set_bit(&adapter->flags,
                                         GVE_FLAG_RESETTING);
    }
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

    /* A reset or a link update holds global_lock: skip this tick, the next
     * one looks again.  The flags are read again under the lock. */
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

/* ------------------------------------------------------------------ */
/* Interrupt setup / teardown                                          */
/* ------------------------------------------------------------------ */

static boolean gve_init_interrupts(gve adapter)
{
    u32 nq     = adapter->num_queues;
    /* TX ntfy slots (0..nq-1) are allocated but have no IRQ handler:
     * TX completion is event-counter driven, not interrupt driven.
     * RX slots (nq..2nq-1) and mgmt slot (2nq) have handlers. */
    int needed = (int)(2 * nq + 1);

    int msix_avail = pci_enable_msix(adapter->pdev);
    if (msix_avail < needed) {
        msg_err("GVE: need %d MSI-X vectors, only %d available",
                needed, msix_avail);
        pci_disable_msix(adapter->pdev);
        return false;
    }

    /* Management IRQ at index GVE_IRQ_DB_MGMT(nq) */
    if (pci_setup_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq),
                       init_closure_func(&adapter->mgmt_irq_handler,
                                         thunk, gve_mgmt_irq),
                       ss("gve_mgmt")) == INVALID_PHYSICAL)
        goto error;

    /* RX IRQs at index GVE_IRQ_DB_RX(nq, i) — dispatch to DQO or GQI */
    u32 i = 0;
    for (; i < nq; i++) {
        thunk irq_fn;
        if (adapter->dqo)
            irq_fn = init_closure_func(&adapter->rx_dqo[i].irq_handler,
                                       thunk, gve_rx_dqo_irq);
        else
            irq_fn = init_closure_func(&adapter->rx[i].irq_handler,
                                       thunk, gve_rx_irq);
        if (pci_setup_msix(adapter->pdev, GVE_IRQ_DB_RX(nq, i),
                           irq_fn, ss("gve_rx")) == INVALID_PHYSICAL)
            goto err_teardown_rx;
    }
    return true;

  err_teardown_rx:
    /* Only the slots actually configured: pci_teardown_msix on an untouched
     * MSI-X table entry reads vector 0 out of it and unregister_interrupt(0)
     * halts the kernel, turning a recoverable vector shortage into a panic.
     * ENA does not tear down at all on a partial failure (ena_request_io_irq
     * returns and the caller skips ena_free_io_irq). */
    for (u32 j = 0; j < i; j++)
        pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_RX(nq, j));
    pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq));
  error:
    pci_disable_msix(adapter->pdev);
    return false;
}

static void gve_deinit_interrupts(gve adapter)
{
    u32 nq = adapter->num_queues;
    for (u32 i = 0; i < nq; i++)
        pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_RX(nq, i));
    pci_teardown_msix(adapter->pdev, GVE_IRQ_DB_MGMT(nq));
    pci_disable_msix(adapter->pdev);
}

/* ------------------------------------------------------------------ */
/* Adapter init                                                         */
/* ------------------------------------------------------------------ */

/*
 * gve_init — probe-time device bring-up that needs no manifest config:
 * admin queue + DESCRIBE_DEVICE (which yields the MAC, MTU, queue format
 * and device queue maximums).  Queue-count selection and everything that
 * depends on it are deferred to gve_setup, because the io-queues manifest
 * option is only readable once the filesystem (and the root tuple) is up —
 * which is after probe.
 */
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
    /* The queue locks are initialised once, here, not by the queue create
     * functions: a reset rebuilds the queues while a late sender or a stale
     * service pass may still hold or wait on them, and re-initialising a lock
     * that is taken would let two holders in. */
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
    /* Worst case of probe: a timed-out command and an unacknowledged
     * release, about 20 s in a bottom half.  A command that times out
     * during probe leaves its buffers with the
     * device until the admin queue is released (err1 below). */
    adapter->dma_defer = true;

    /* Identify the driver to the device before describe (best-effort: older
     * devices that do not support this command simply return an error). */
    if (!gve_verify_driver_compatibility(adapter))
        gve_debug("driver compatibility verification not accepted, continuing");

    if (!gve_describe_device(adapter)) {
        msg_err("GVE: failed to describe device");
        goto err1;
    }
    adapter->dma_defer = false;
    rprintf("GVE-HW: [%ld ms] gve_init: pci revid 0x%x, queue format "
            "(dqo %d, dqo_qpl %d, raw_addressing %d), DEVICE_STATUS 0x%x\n",
            msec_from_timestamp(uptime()), pci_get_revid(adapter->pdev),
            adapter->dqo, adapter->dqo_qpl,
            adapter->raw_addressing,
            be32toh(pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS)));
    return true;

  err1:
    /* Probe failure is terminal.  Release the admin queue page the way the
     * Linux driver does: PFN 0, wait for the device to read back 0, then
     * free it.  If the device never lets go the page is kept (it may still
     * DMA into it) and the adapter is marked dead; the adapter struct is
     * freed by the caller regardless.  The register BAR must be mapped. */
    gve_dma_deferred_done(adapter, gve_adminq_release(adapter));
    adapter->dma_defer = false;
    pci_bar_deinit(&adapter->db_bar);
    pci_bar_deinit(&adapter->reg_bar);
    return false;
}

/*
 * hwtest only: scheduled reset hook.  Root tuple keys (all decimal seconds or
 * counts, off unless gve_debug_reset_after is set and > 0):
 *   gve_debug_reset_after     seconds from setup to the first reset
 *   gve_debug_reset_count     number of resets (default 1)
 *   gve_debug_reset_interval  seconds between resets (default 30)
 */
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
    boolean busy = (adapter->flags & (1ULL << GVE_FLAG_RESETTING)) != 0;
    rprintf("GVE-HW: [%ld ms] debug reset %ld of %ld firing (reset already "
            "in progress: %d)\n", msec_from_timestamp(uptime()), n,
            adapter->hw_reset_total, busy);
    gve_trigger_reset(adapter);
}

/* hwtest only: every 10 s while the debug reset hook is active, the packet
 * counters summed over the queues (they are not cleared by a reset). */
closure_func_basic(timer_handler, void, gve_hw_stat_task,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    gve adapter = struct_from_closure(gve, hw_stat_task);
    u64 rxp = 0, rxb = 0, txp = 0, txb = 0;
    for (u32 i = 0; i < adapter->num_queues && i < GVE_MAX_IO_QUEUES; i++) {
        if (adapter->dqo) {
            rxp += adapter->rx_dqo[i].rx_stats.cnt;
            rxb += adapter->rx_dqo[i].rx_stats.bytes;
            txp += adapter->tx_dqo[i].tx_stats.cnt;
            txb += adapter->tx_dqo[i].tx_stats.bytes;
        } else {
            rxp += adapter->rx[i].rx_stats.cnt;
            rxb += adapter->rx[i].rx_stats.bytes;
            txp += adapter->tx[i].tx_stats.cnt;
            txb += adapter->tx[i].tx_stats.bytes;
        }
    }
    for (u32 i = 0; i < adapter->num_queues && i < GVE_MAX_IO_QUEUES; i++) {
        u64 qp = adapter->dqo ? adapter->rx_dqo[i].rx_stats.cnt :
                 adapter->rx[i].rx_stats.cnt;
        u64 qb = adapter->dqo ? adapter->rx_dqo[i].rx_stats.bytes :
                 adapter->rx[i].rx_stats.bytes;
        u64 tp = adapter->dqo ? adapter->tx_dqo[i].tx_stats.cnt :
                 adapter->tx[i].tx_stats.cnt;
        u64 tb = adapter->dqo ? adapter->tx_dqo[i].tx_stats.bytes :
                 adapter->tx[i].tx_stats.bytes;
        rprintf("GVE-HW: [%ld ms] rxq %d: pkts %ld bytes %ld\n",
                msec_from_timestamp(uptime()), i, qp, qb);
        rprintf("GVE-HW: [%ld ms] txq %d: pkts %ld bytes %ld\n",
                msec_from_timestamp(uptime()), i, tp, tb);
    }
    kernel_heaps kh = get_kernel_heaps();
    rprintf("GVE-HW: [%ld ms] mem: general %ld/%ld physical %ld/%ld "
            "virtual_huge %ld virtual_page %ld (allocated/total bytes)\n",
            msec_from_timestamp(uptime()),
            heap_allocated(heap_general(kh)), heap_total(heap_general(kh)),
            heap_allocated((heap)heap_physical(kh)),
            heap_total((heap)heap_physical(kh)),
            heap_allocated((heap)heap_virtual_huge(kh)),
            heap_allocated((heap)heap_virtual_page(kh)));
    rprintf("GVE-HW: [%ld ms] stats: rx_pkts %ld rx_bytes %ld tx_pkts %ld "
            "tx_bytes %ld resets_left %ld flags 0x%lx\n",
            msec_from_timestamp(uptime()), rxp, rxb, txp, txb,
            adapter->hw_reset_left, (u64)adapter->flags);
}

static void gve_hw_reset_arm(gve adapter)
{
    tuple root = get_root_tuple();
    u64 after = 0, count = 1, interval = 30;
    if (!root || !get_u64(root, sym_this("gve_debug_reset_after"), &after) ||
        after == 0)
        return;
    get_u64(root, sym_this("gve_debug_reset_count"), &count);
    get_u64(root, sym_this("gve_debug_reset_interval"), &interval);
    if (count == 0)
        return;
    if (interval == 0)
        interval = 1;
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
    init_timer(&adapter->hw_stat_timer);
    register_timer(kernel_timers, &adapter->hw_stat_timer,
                   CLOCK_ID_MONOTONIC, seconds(10), false, seconds(10),
                   init_closure_func(&adapter->hw_stat_task, timer_handler,
                                     gve_hw_stat_task));
}

/*
 * gve_setup — netif_dev setup callback, applied by net.c once the
 * per-interface config tuple is available (after the filesystem is
 * mounted).  This is where the io-queues manifest option can finally be
 * read, so queue-count selection and the rest of device bring-up live here
 * rather than at probe time.  Mirrors virtio_net_setup.
 */
/* Failed setup: take NETIF_FLAG_UP away under global_lock, so that no link
 * update (a plain read-modify-write of netif->flags on another CPU) can
 * overwrite the clear.  A link task that runs later finds DEVICE_RUNNING
 * clear and changes nothing. */
static void gve_setup_netif_down(gve adapter)
{
    spin_lock(&adapter->global_lock);
    gve_netif_set_up(&adapter->ndev.n, false);
    gve_global_unlock(adapter);
}

closure_func_basic(netif_dev_setup, boolean, gve_setup,
                   tuple config)
{
    gve adapter = struct_from_closure(gve, ndev.setup);
    struct netif *net_if = &adapter->ndev.n;

    gve_hw_force_format(adapter);
    adapter->num_queues = gve_calc_num_queues(adapter, config);
    rprintf("GVE: using %d TX/RX queue pair(s)\n", adapter->num_queues);

    /* Worst case of setup: a timed-out command and an unacknowledged
     * release, about 20 s.  A command that times out here leaves the memory
     * it names with the device: gve_dma_free keeps it until the admin queue
     * is released.  A
     * failed setup is final (nothing retries it), so every failure path ends
     * by releasing the admin queue (err_adminq) and then frees what was
     * deferred. */
    adapter->dma_defer = true;

    /* The watchdog's one-bit-per-tag scratch bitmap, sized for the largest
     * ring the device offers (a ring-size backoff only makes rings smaller)
     * and kept for the adapter's lifetime: the timer handler must not
     * allocate. */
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
    /* DQO requires the driver to fetch the packet-type map before queues. */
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
        /* gve_if_init set NETIF_FLAG_UP at netif_add, so clear it before the
         * rings go: linkoutput then returns before touching a ring (see
         * gve_free_tx_rings). */
        gve_setup_netif_down(adapter);
        gve_free_tx_rings(adapter);
        goto err_intr;
    }
    /* RSS references RX queue ids in the indirection table, so it can only
     * be configured once the queues exist (the official driver issues
     * CONFIGURE_RSS via ethtool, always with the interface up).
     * Best-effort: on failure RX steering stays on the device default. */
    if (!gve_configure_rss(adapter)) {
        if (!adapter->adminq_running) {
            /* Timed out: the admin queue is dead with the queues still on
             * it, a failed setup like any other. */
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
    atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);

    /* Start TX completion watchdog (fires every GVE_WATCHDOG_INTERVAL_MS). */
    timestamp watchdog_interval = milliseconds(GVE_WATCHDOG_INTERVAL_MS);
    init_timer(&adapter->watchdog_timer);
    register_timer(kernel_timers, &adapter->watchdog_timer,
                   CLOCK_ID_MONOTONIC, watchdog_interval, false,
                   watchdog_interval,
                   init_closure_func(&adapter->watchdog_task,
                                     timer_handler, gve_watchdog_task));

    /* Queues and interrupts are up: bring the link up and arm RX IRQs.
     * Any reset the device requested during bring-up is caught here too
     * (the mgmt IRQ ignores it until DEVICE_RUNNING). */
    /* DEVICE_RUNNING is already set, so a reset or a link event can run in
     * parallel: the netif_set_link_* read-modify-write must not overlap the
     * reset's atomic clear of NETIF_FLAG_UP, and an event that arrives while
     * this holds the lock is re-run by gve_global_unlock. */
    spin_lock(&adapter->global_lock);
    u32 status = pci_bar_read_4(&adapter->reg_bar, GVE_REG_DEVICE_STATUS);
    if (status & GVE_DEVICE_STATUS_LINK_STATUS)
        netif_set_link_up(net_if);
    else
        netif_set_link_down(net_if);
    /* Under the lock, as the reset does: DEVICE_RUNNING is set, so a reset
     * raised by the device can start on another CPU as soon as the lock is
     * free, and it frees what turnup reads (irq_db_indices, the rings). */
    gve_turnup_irqs(adapter);
    gve_global_unlock(adapter);
    if (status & GVE_DEVICE_STATUS_RESET) {
        msg_err("GVE: device requested reset during setup");
        gve_trigger_reset(adapter);
    }
    gve_hw_reset_arm(adapter);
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

/* ------------------------------------------------------------------ */
/* lwIP netif init callback                                             */
/* ------------------------------------------------------------------ */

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

    /* Checksums (IP/TCP/UDP) are generated and verified in software by
     * lwIP: gVNIC offloads only L4, never the IPv4 header checksum, so
     * the safe model is full software checksumming, same as the ENA driver. */

    return ERR_OK;
}

/* ------------------------------------------------------------------ */
/* PCI probe                                                            */
/* ------------------------------------------------------------------ */

closure_function(2, 1, boolean, gve_probe,
        heap, general, heap, contiguous,
        pci_dev d)
{
    if ((pci_get_vendor(d) != PCI_VENDOR_ID_GOOGLE) ||
            (pci_get_device(d) != PCI_DEV_ID_GVNIC))
        return false;
    gve_debug("probing device");
    heap h = bound(general);
    /* allocate_zero: several adapter fields are only conditionally assigned
     * (format booleans in gve_describe_device, rss_supported, watchdog
     * cursor, dev_stats) and rely on a zeroed start. */
    gve adapter = allocate_zero(h, sizeof(struct gve));
    if (adapter == INVALID_ADDRESS)
        return false;
    adapter->general   = h;
    adapter->contiguous = bound(contiguous);
    adapter->pdev      = d;
    if (gve_init(adapter)) {
        gve_debug("registering network interface");
        netif_dev_init(&adapter->ndev);
        /* The rest of bring-up (queue count from the io-queues manifest,
         * queues, interrupts, RSS, link) runs in gve_setup, applied by
         * net.c once the per-interface config tuple is available. */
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
