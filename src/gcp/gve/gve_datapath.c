/* gve_datapath.c — gVNIC GQI TX and RX hot path
 *
 * TX: QPL mode copies packet payload into registered bounce pages;
 *     RDA mode passes physical_from_virtual(pbuf->payload) directly to
 *     the device — no memcpy per packet.
 *     Checksums are computed in software by lwIP (no HW offload), same
 *     model as the ENA driver.
 * RX: QPL mode uses a pre-registered page pool; RDA mode uses directly
 *     allocated buffers with physical addresses.  Both keep the pages in
 *     chunks (gve_rx_page); the data ring holds an offset into the page
 *     list in QPL mode and the physical address of the buffer in RDA mode.
 * DQO: handled separately in gve_dqo.c.
 */

#include "gve_priv.h"

/* ------------------------------------------------------------------ */
/* TX path                                                              */
/* ------------------------------------------------------------------ */

/* gve_tx_cleanup_rda / _qpl: retire completed TX descriptors.
 * Split by format so there is no raw_addressing branch in the hot path.
 * In RDA mode every retired slot has a non-NULL pending pbuf (set
 * unconditionally in gve_tx_write_rda before tx->head++), so the
 * if (pending) guard is safe to remove. */
static void gve_tx_cleanup_rda(gve_tx_queue tx)
{
    u32 tail = be32toh(tx->adapter->event_counters[tx->event_counter_idx]);
    int budget = GVE_TX_CLEAN_BUDGET;
    for (; tx->tail != tail && budget > 0; tx->tail++, budget--) {
        u32 slot = tx->tail & tx->mask;
        tx->tx_timestamps[slot] = 0;
        pbuf_free(tx->pending[slot]);
        tx->pending[slot] = NULL;
    }
}

static void gve_tx_cleanup_qpl(gve_tx_queue tx)
{
    u32 tail = be32toh(tx->adapter->event_counters[tx->event_counter_idx]);
    gve_debug("TX tail %d -> %d, QPL used %d", tx->tail, tail,
              tx->qpl_used);
    int budget = GVE_TX_CLEAN_BUDGET;
    for (; tx->tail != tail && budget > 0; tx->tail++, budget--) {
        u32 slot = tx->tail & tx->mask;
        tx->tx_timestamps[slot] = 0;
        tx->qpl_used -= tx->qpl_allocated[slot];
    }
}

/*
 * gve_tx_qpl_cpy: copy one pbuf segment into the TX QPL ring.
 *
 * *allocated receives the number of QPL bytes consumed (including
 * cacheline-alignment padding).
 */
static void gve_tx_qpl_cpy(gve_tx_queue tx, struct pbuf *p,
                            u32 *offset, u32 *allocated)
{
    u32 padded_len = pad(p->len, GVE_TX_PAD);
    *allocated = padded_len;

    /* Wrap-aware: check whether we need to split across the ring end. */
    u32 remain = tx->qpl_size - tx->qpl_head;
    if (padded_len > remain) {
        /* Not enough contiguous space at tail; waste the tail fragment
         * and restart from offset 0. */
        *allocated += remain;
        tx->qpl_head = 0;
    }
    *offset = tx->qpl_head;
    runtime_memcpy(tx->qpl_base + *offset, p->payload, p->len);
    tx->qpl_head += padded_len;
    if (tx->qpl_head == tx->qpl_size)
        tx->qpl_head = 0;
}

/*
 * gve_tx_write_qpl — copy one pbuf chain into the QPL ring and post
 * descriptors.  Must be called with tx->ring_mtx held.
 * p->ref has already been bumped by the br-enqueue caller.
 * Returns true on success; false if descriptor or QPL space exhausted.
 */
static boolean gve_tx_write_qpl(gve_tx_queue tx, struct pbuf *p)
{
    gve adapter = tx->adapter;
    int  seg_count  = 0;
    u32  qpl_needed = 0;
    for (struct pbuf *q = p; q != NULL; q = q->next) {
        u32 padded   = pad(q->len, GVE_TX_PAD);
        u32 sim_head = (tx->qpl_head + qpl_needed) % tx->qpl_size;
        u32 remain   = tx->qpl_size - sim_head;
        qpl_needed  += (padded > remain) ? padded + remain : padded;
        seg_count++;
    }
    if ((tx->head - tx->tail + seg_count > adapter->tx_desc_cnt) ||
            (tx->qpl_used + qpl_needed > tx->qpl_size))
        return false;

    u32 slot = tx->head & tx->mask;
    struct gve_tx_pkt_desc *pkt = &tx->desc[slot].pkt;
    pkt->type_flags     = GVE_TXD_STD;
    pkt->l4_csum_offset = 0;
    pkt->l4_hdr_offset  = 0;
    /* One watchdog stamp per packet, on the pkt-descriptor slot; seg slots
     * stay 0 (cleared on retire) and the watchdog skips them. */
    tx->tx_timestamps[slot] = now(CLOCK_ID_MONOTONIC);

    u32 offset;
    gve_tx_qpl_cpy(tx, p, &offset, &tx->qpl_allocated[slot]);
    tx->qpl_used += tx->qpl_allocated[slot];
    tx->head++;

    pkt->desc_cnt = seg_count;
    pkt->len      = htobe16(p->tot_len);
    pkt->seg_len  = htobe16(p->len);
    pkt->seg_addr = htobe64(offset);

    for (struct pbuf *q = p->next; q != NULL; q = q->next) {
        u32 seg_slot = tx->head & tx->mask;
        u32 seg_off;
        gve_tx_qpl_cpy(tx, q, &seg_off, &tx->qpl_allocated[seg_slot]);
        tx->qpl_used += tx->qpl_allocated[seg_slot];
        struct gve_tx_seg_desc *seg = &tx->desc[seg_slot].seg;
        seg->type_flags = GVE_TXD_SEG;
        seg->seg_len    = htobe16(q->len);
        seg->seg_addr   = htobe64(seg_off);
        tx->head++;
    }
    return true;
}

/*
 * gve_tx_write_rda — post one pbuf chain as GQI-RDA descriptors.
 * Must be called with tx->ring_mtx held.
 * p->ref has already been bumped by the br-enqueue caller; that ref
 * transfers to pending[head_slot].  Each segment (p->next, ...) gets an
 * additional pbuf_ref for its own pending slot.
 * Returns true on success; false if descriptor space exhausted.
 */
static boolean gve_tx_write_rda(gve_tx_queue tx, struct pbuf *p)
{
    gve adapter = tx->adapter;
    int seg_count = 0;
    for (struct pbuf *q = p; q; q = q->next)
        seg_count++;
    if (tx->head - tx->tail + seg_count > adapter->tx_desc_cnt)
        return false;

    u32 pkt_slot = tx->head & tx->mask;
    struct gve_tx_pkt_desc *pkt = &tx->desc[pkt_slot].pkt;
    tx->pending[pkt_slot]    = p;  /* uses the ref from br-enqueue */
    /* One watchdog stamp per packet (seg slots stay 0, watchdog skips). */
    tx->tx_timestamps[pkt_slot] = now(CLOCK_ID_MONOTONIC);
    tx->head++;

    pkt->type_flags     = GVE_TXD_STD;
    pkt->l4_csum_offset = 0;
    pkt->l4_hdr_offset  = 0;
    pkt->desc_cnt       = seg_count;
    pkt->len            = htobe16(p->tot_len);
    pkt->seg_len        = htobe16(p->len);
    pkt->seg_addr       = htobe64(physical_from_virtual(p->payload));

    for (struct pbuf *q = p->next; q != NULL; q = q->next) {
        pbuf_ref(q);  /* each segment slot owns an independent ref */
        u32 seg_slot = tx->head & tx->mask;
        tx->pending[seg_slot]       = q;
        struct gve_tx_seg_desc *seg = &tx->desc[seg_slot].seg;
        seg->type_flags = GVE_TXD_SEG;
        seg->seg_len    = htobe16(q->len);
        seg->seg_addr   = htobe64(physical_from_virtual(q->payload));
        tx->head++;
    }
    return true;
}

/*
 * gve_tx_drain_gqi — drain the GQI software TX queue into the HW ring.
 * Must be called with tx->ring_mtx held (same ownership model as ENA).
 */
static void gve_tx_drain_gqi(gve_tx_queue tx)
{
    gve adapter = tx->adapter;
    boolean qpl = !adapter->raw_addressing;

    if (adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET))
        return;

    if (qpl)
        gve_tx_cleanup_qpl(tx);
    else
        gve_tx_cleanup_rda(tx);

    if (!tx->running) {
        u32 free = adapter->tx_desc_cnt - (tx->head - tx->tail);
        if (free < GVE_TX_RESUME_THRESH)
            return;
        tx->running = true;
        tx->tx_stats.queue_wakeup++;
        memory_barrier();
    }

    u32 pkts = 0;
    struct pbuf *p;
    while ((p = dequeue(tx->br)) != INVALID_ADDRESS) {
        u16_t tot_len = p->tot_len;
        boolean sent  = qpl ? gve_tx_write_qpl(tx, p)
                            : gve_tx_write_rda(tx, p);
        if (!sent) {
            /* Put the packet back for the next drain.  The ring is a shared
             * multi-producer queue: other CPUs may have taken the slot we
             * just freed, and then the queue's reference is ours to drop. */
            if (!enqueue(tx->br, p)) {
                pbuf_free(p);
                tx->tx_stats.tx_dropped++;
            }
            tx->running = false;
            tx->tx_stats.queue_stop++;
            memory_barrier();
            break;
        }
        if (qpl)
            pbuf_free(p);

        tx->tx_stats.cnt++;
        tx->tx_stats.bytes += tot_len;

        if (++pkts >= GVE_TX_DOORBELL_BATCH) {
            write_barrier();
            pci_bar_write_4(&adapter->db_bar,
                            tx->db_idx * sizeof(u32),
                            htobe32(tx->head));
            tx->tx_stats.doorbells++;
            pkts = 0;
        }
    }
    if (pkts > 0) {
        write_barrier();
        pci_bar_write_4(&adapter->db_bar,
                        tx->db_idx * sizeof(u32),
                        htobe32(tx->head));
        tx->tx_stats.doorbells++;
    }
}

closure_func_basic(thunk, void, gve_tx_enqueue_gqi)
{
    gve_tx_queue tx = struct_from_field(closure_self(),
                                        gve_tx_queue, enqueue_task);
    spin_lock(&tx->ring_mtx);
    gve_tx_drain_gqi(tx);
    spin_unlock(&tx->ring_mtx);
}

/* gve_linkoutput_gqi — GQI linkoutput (handles both QPL and RDA formats).
 * Fast path: if the software ring was empty and the lock is free, drain
 * inline without scheduling a BH (same pattern as ENA ena_linkoutput).
 * Slow path: enqueue and schedule the enqueue_task BH. */
static err_t gve_linkoutput_gqi(struct netif *netif, struct pbuf *p)
{
    gve adapter = netif->state;
    if (!gve_netif_up(netif))
        return ERR_IF;
    u32 qidx = current_cpu()->id % adapter->num_queues;
    gve_tx_queue tx = &adapter->tx[qidx];
    if (tx->stuck)
        return ERR_IF;
    boolean is_empty = queue_empty(tx->br);
    /* Take the queue's pbuf reference BEFORE publishing it: a concurrent
     * drain on another CPU may dequeue and (QPL mode) free it right after
     * the bounce copy.  (ENA enqueues first, but its consumer frees only at
     * TX completion, so it cannot race the producer's ref.) */
    pbuf_ref(p);
    if (!enqueue(tx->br, p)) {
        pbuf_free(p);   /* drop our ref; lwIP still owns p */
        return ERR_MEM;
    }
    if (is_empty && spin_try(&tx->ring_mtx)) {
        gve_tx_drain_gqi(tx);
        spin_unlock(&tx->ring_mtx);
    } else {
        /* Not interrupt context: use the runqueue (as ENA does), keeping
         * the bhqueue for interrupt-deferred work. */
        async_apply((thunk)&tx->enqueue_task);
    }
    return ERR_OK;
}

/* gve_setup_linkoutput — called once at netif init to wire the correct
 * TX function directly into netif->linkoutput, eliminating the per-packet
 * format dispatch that existed in the old gve_linkoutput() wrapper. */
void gve_setup_linkoutput(gve adapter, struct netif *netif)
{
    if (adapter->dqo)
        netif->linkoutput = gve_linkoutput_dqo;
    else
        netif->linkoutput = gve_linkoutput_gqi;  /* handles both QPL and RDA */
}

/* ------------------------------------------------------------------ */
/* RX path                                                              */
/* ------------------------------------------------------------------ */

void gve_rx_fill(gve_rx_queue rx)
{
    gve adapter = rx->adapter;
    int slot_count;
    gve_debug("RX fill: head %d, tail %d, avail %d",
              rx->head, rx->tail, rx->qpl_available);
    /* head/tail are free-running u32 counters: compare via subtraction so
     * the predicate stays correct across the u32 wrap (the original
     * "head < tail + cnt" form deadlocked RX after 2^32 posted buffers,
     * same overflow class as the TX qpl_head bug fixed in this port). */
    for (slot_count = 0;
         (rx->head - rx->tail < adapter->rx_desc_cnt) && rx->qpl_available;
         rx->head++, slot_count++, rx->qpl_available--) {
        u64 half = 0;
        if (rx->pbufs[rx->qpl_head].ref > 1) {
            /* Buffer still held by lwIP: we cannot hand the full page
             * back to the device for a new packet.  If the ring is
             * getting thin (< 1/4 of descriptors free) stop filling
             * rather than risk stalling with no available slots.
             * Otherwise post the second half of the page as a fallback
             * buffer; gve_rx_service will detect the offset mismatch
             * (qpl_offset != qpl_index * PAGESIZE) and copy the packet
             * instead of zero-copying the pbuf. */
            if (rx->tail + adapter->rx_desc_cnt - rx->head <
                    (rx->mask + 1) / 4)
                break;
            half = PAGESIZE / 2;
        }
        rx->data[rx->head & rx->mask] = htobe64(rx->rda ?
            physical_from_virtual(gve_rx_page(rx, rx->qpl_head)) + half :
            (u64)rx->qpl_head * PAGESIZE + half);
        if (++rx->qpl_head == rx->qpl_count)
            rx->qpl_head = 0;
    }
    gve_debug("filled %d slots", slot_count);
    if (slot_count) {
        write_barrier();
        pci_bar_write_4(&adapter->db_bar,
                        rx->db_idx * sizeof(u32),
                        htobe32(rx->head));
        rx->empty_rx_queue = 0;
    } else if (rx->head != rx->tail) {
        /* Fill posted nothing but ring has active completions: device may be
         * running low on buffers.  Watchdog uses this to detect the deadlock
         * where device sends no IRQ and driver posts no buffers. */
        rx->empty_rx_queue++;
    }
}

closure_func_basic(thunk, void, gve_rx_service)
{
    gve_rx_queue rx = struct_from_field(closure_self(),
                                        gve_rx_queue, service);
    gve adapter = rx->adapter;
    struct netif *net_if = &adapter->ndev.n;
    /* Serialize concurrent runs (IRQ handler + watchdog kicks may enqueue
     * two instances picked up by different CPUs). */
    spin_lock(&rx->service_lock);
    if (!gve_netif_up(net_if)) {
        /* Passive diagnostic (hardware window study): the GQI RX service
         * was entered while the netif was down.  Reads only. */
        rprintf("GVE-NW: [%ld ms] rx service entered with netif down, "
                "queue %d hw_tail %d tail %d\n",
                msec_from_timestamp(uptime()), (int)rx->idx,
                (int)be32toh(adapter->event_counters[rx->event_counter_idx]),
                (int)rx->tail);
        goto out;
    }
    boolean irq_acked = false;
  begin:
    if (!gve_netif_up(net_if))
        goto out;
    gve_debug("GQI RX service tail %d", rx->tail);
    boolean exhausted = true;   /* cleared when a pass catches up */

    for (int iter = 0; iter < GVE_CLEAN_BUDGET; iter++) {
        int budget = GVE_RX_BUDGET;
        u32 tail = be32toh(adapter->event_counters[rx->event_counter_idx]);
        /* Do not read the device-written descriptors until the event
         * counter announcing them has been read (the official GQI driver
         * has the equivalent dma_rmb after its seqno check; same class as
         * the DQO generation-bit barriers).  The TX cleanups need no
         * barrier: past the counter they only touch driver-written state. */
        read_barrier();
        for (; rx->tail != tail && budget > 0;
             rx->qpl_available++, rx->tail++, budget--) {
            struct gve_rx_desc *desc = &rx->desc[rx->tail & rx->mask];
            u16 length = be16toh(desc->len);
            /* PKT_CONT marks a non-final buffer of a multi-buffer packet. */
            boolean cont = !!(desc->flags_seq & GVE_RXF_PKT_CONT);
            if (rx->drop_pkt) {
                /* Discarding the remaining fragments of a packet dropped
                 * mid-chain (official driver: ctx->drop_pkt, gve_rx.c). */
                if (!cont)
                    rx->drop_pkt = false;
                continue;
            }
            if (desc->flags_seq & GVE_RXF_ERR) {
                rx->rx_stats.rx_dropped++;
                rx->drop_pkt = cont;        /* skip the rest of this packet */
                if (rx->ctx_head) {         /* discard the partial packet */
                    pbuf_free(rx->ctx_head);
                    rx->ctx_head = NULL;
                }
                continue;
            }
            /* GQI prepends a 2-byte IP-alignment pad on the FIRST buffer of a
             * packet only (Google gve_rx.c: pad = is_first_frag ? GVE_RX_PAD
             * : 0). */
            boolean first = (rx->ctx_head == NULL);
            u16 pad = first ? GVE_RX_PADDING : 0;
            if (length <= pad) {
                rx->rx_stats.rx_dropped++;
                rx->drop_pkt = cont;
                if (rx->ctx_head) {
                    pbuf_free(rx->ctx_head);
                    rx->ctx_head = NULL;
                }
                continue;
            }
            /* qpl_head is stable during this loop (fill runs after).
             * qpl_available counts buffers returned so far this service
             * call, so qpl_head + qpl_available is the QPL page index
             * for the current completion. */
            u32 qpl_index = rx->qpl_head + rx->qpl_available;
            if (qpl_index >= rx->qpl_count)
                qpl_index -= rx->qpl_count;
            /* The buffer is in page qpl_index (the ring is used in order);
             * qpl_offset is its offset in the page list: the data ring entry
             * in QPL mode, the distance from that page in RDA mode. */
            u64 data_addr = be64toh(rx->data[rx->tail & rx->mask]);
            u64 qpl_offset = rx->rda ?
                (u64)qpl_index * PAGESIZE + (data_addr -
                    physical_from_virtual(gve_rx_page(rx, qpl_index))) :
                data_addr;
            void *payload = (u8 *)gve_rx_page(rx, qpl_offset / PAGESIZE) +
                            qpl_offset % PAGESIZE + pad;
            u16 frag_len = length - pad;

            if (first && !cont) {
                /* Single-buffer packet: keep the zero-copy fast path. */
                struct pbuf *p;
                if (qpl_offset == (u64)qpl_index * PAGESIZE) {
                    p = &rx->pbufs[qpl_index];
                    p->payload = payload;
                    p->len = p->tot_len = frag_len;
                    pbuf_ref(p);
                } else {
                    p = pbuf_alloc(PBUF_RAW, frag_len, PBUF_RAM);
                    if (!p) {
                        rx->rx_stats.rx_dropped++;
                        continue;
                    }
                    pbuf_take(p, payload, frag_len);
                    rx->rx_stats.rx_copy++;
                }
                p->napi_id = net_get_napi_id(net_if->num, rx->idx);
                err_t err = net_if->input(p, net_if);
                if (err != ERR_OK)
                    pbuf_free(p);
                rx->rx_stats.cnt++;
                rx->rx_stats.bytes += frag_len;
            } else {
                /* Multi-buffer packet: copy this fragment and chain it (same
                 * pbuf_cat accumulation as ena_rx_mbuf).  Zero-copy is not
                 * used here because the QPL pbufs are single-buffer slots. */
                struct pbuf *p = pbuf_alloc(PBUF_RAW, frag_len, PBUF_RAM);
                if (!p) {
                    rx->rx_stats.rx_dropped++;
                    rx->drop_pkt = cont;
                    if (rx->ctx_head) {
                        pbuf_free(rx->ctx_head);
                        rx->ctx_head = NULL;
                    }
                    continue;
                }
                pbuf_take(p, payload, frag_len);
                rx->rx_stats.rx_copy++;
                if (first)
                    rx->ctx_head = p;
                else
                    pbuf_cat(rx->ctx_head, p);
                if (!cont) {               /* end of packet: deliver chain */
                    struct pbuf *pkt = rx->ctx_head;
                    rx->ctx_head = NULL;
                    u16 tot = pkt->tot_len;
                    pkt->napi_id = net_get_napi_id(net_if->num, rx->idx);
                    err_t err = net_if->input(pkt, net_if);
                    if (err != ERR_OK)
                        pbuf_free(pkt);
                    rx->rx_stats.cnt++;
                    rx->rx_stats.bytes += tot;
                }
            }
        }
        if (rx->head - rx->tail <= (rx->mask + 1) / 2)
            gve_rx_fill(rx);
        if (rx->tail == tail) {
            exhausted = false;
            break;  /* caught up before budget — no more work */
        }
    }
    if (!irq_acked) {
        pci_bar_write_4(&adapter->db_bar,
                        be32toh(*rx->irq_db_index) * sizeof(u32),
                        GVE_IRQ_ACK);
        irq_acked = true;
        memory_barrier();
        goto begin;
    }
    /* The last pass ran out of budget with completions still pending: the
     * interrupt was re-armed before that pass, so the device will not fire
     * again for work that was already there.  Queue another run (bhqueue,
     * as the IRQ handler does) instead of waiting for unrelated traffic or
     * the watchdog. */
    if (exhausted)
        async_apply_bh((thunk)&rx->service);
  out:
    spin_unlock(&rx->service_lock);
}

/* gve_rx_init: called from gve_adminq.c after the queue is allocated. */
void gve_rx_init(gve_rx_queue rx)
{
    init_closure_func(&rx->service, thunk, gve_rx_service);
}

/* gve_tx_init_gqi: called from gve_adminq.c after a GQI TX queue is
 * allocated.  Initialises the enqueue_task closure; the ring spinlock is set
 * up once, in gve_init. */
void gve_tx_init_gqi(gve_tx_queue tx)
{
    init_closure_func(&tx->enqueue_task, thunk, gve_tx_enqueue_gqi);
}
