/*
 * gVNIC GQI TX and RX paths.  TX: QPL mode copies into registered pages, RDA
 * mode maps the pbufs.  RX: single-buffer packets are normally delivered in
 * place, in both modes.
 */

#include "gve_priv.h"

/* No read_barrier after the event counter: only driver-written state is read.
 * In RDA mode every slot before head has a pending pbuf.
 * Both cleanups return true if completions are left after the budget. */
static boolean gve_tx_cleanup_rda(gve_tx_queue tx)
{
    u32 tail = be32toh(tx->adapter->event_counters[tx->event_counter_idx]);
    int budget = GVE_TX_CLEAN_BUDGET;
    for (; tx->tail != tail && budget > 0; tx->tail++, budget--) {
        u32 slot = tx->tail & tx->mask;
        tx->tx_timestamps[slot] = 0;
        pbuf_free(tx->pending[slot]);
        tx->pending[slot] = NULL;
    }
    return tx->tail != tail;
}

static boolean gve_tx_cleanup_qpl(gve_tx_queue tx)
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
    return tx->tail != tail;
}

/* *allocated: QPL bytes consumed, padding and wasted ring end included. */
static void gve_tx_qpl_cpy(gve_tx_queue tx, struct pbuf *p,
                            u32 *offset, u32 *allocated)
{
    u32 padded_len = pad(p->len, GVE_TX_PAD);
    *allocated = padded_len;

    u32 remain = tx->qpl_size - tx->qpl_head;
    if (padded_len > remain) {
        /* Segments are not split: skip the end of the ring. */
        *allocated += remain;
        tx->qpl_head = 0;
    }
    *offset = tx->qpl_head;
    runtime_memcpy(tx->qpl_base + *offset, p->payload, p->len);
    tx->qpl_head += padded_len;
    if (tx->qpl_head == tx->qpl_size)
        tx->qpl_head = 0;
}

/* Post one pbuf chain, with ring_mtx held.  Returns false if descriptors or
 * QPL space are exhausted. */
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
    /* One watchdog stamp per packet; segment slots stay 0. */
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

/* Post one pbuf chain, with ring_mtx held.  The caller's reference goes to the
 * first pending slot, each further segment takes its own.  Returns false if
 * the ring is full. */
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

/* Ask for an interrupt on the next completion.  Returns true if one arrived
 * before the interrupt was armed. */
static boolean gve_tx_irq_arm_gqi(gve_tx_queue tx)
{
    if (!__atomic_load_n(&tx->irq_armed, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);
        write_barrier();
        pci_bar_write_4(&tx->adapter->db_bar, tx->irq_db_idx * sizeof(u32),
                        GVE_IRQ_ACK | GVE_IRQ_EVENT);
    }
    memory_barrier();
    if (be32toh(tx->adapter->event_counters[tx->event_counter_idx]) ==
            tx->tail)
        return false;
    gve_tx_irq_mask_gqi(tx);
    return true;
}

/* Called with ring_mtx held.  Returns true if the caller, after unlocking,
 * must queue the enqueue task for the completions left. */
static boolean gve_tx_drain_gqi(gve_tx_queue tx)
{
    gve adapter = tx->adapter;
    boolean qpl = !adapter->raw_addressing;

    if (adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET))
        return false;

    boolean more = qpl ? gve_tx_cleanup_qpl(tx) : gve_tx_cleanup_rda(tx);

    if (!tx->running) {
        u32 free = adapter->tx_desc_cnt - (tx->head - tx->tail);
        if (free >= GVE_TX_RESUME_THRESH) {
            tx->running = true;
            memory_barrier();
        }
    }

    u32 pkts = 0;
    struct pbuf *p;
    while (tx->running && (p = dequeue(tx->br)) != INVALID_ADDRESS) {
        boolean sent  = qpl ? gve_tx_write_qpl(tx, p)
                            : gve_tx_write_rda(tx, p);
        if (!sent) {
            /* Re-queue.  Other producers may have filled the ring: then the
             * queue's reference is dropped here. */
            if (!enqueue(tx->br, p))
                pbuf_free(p);
            tx->running = false;
            memory_barrier();
            break;
        }
        if (qpl)
            pbuf_free(p);

        if (++pkts >= GVE_TX_DOORBELL_BATCH) {
            write_barrier();
            pci_bar_write_4(&adapter->db_bar,
                            tx->db_idx * sizeof(u32),
                            htobe32(tx->head));
            pkts = 0;
        }
    }
    if (pkts > 0) {
        write_barrier();
        pci_bar_write_4(&adapter->db_bar,
                        tx->db_idx * sizeof(u32),
                        htobe32(tx->head));
    }
    /* A stopped queue has packets waiting for completions. */
    if (!tx->running && !more)
        more = gve_tx_irq_arm_gqi(tx);
    return more;
}

closure_func_basic(thunk, void, gve_tx_enqueue_gqi)
{
    gve_tx_queue tx = struct_from_field(closure_self(),
                                        gve_tx_queue, enqueue_task);
    spin_lock(&tx->ring_mtx);
    boolean more = gve_tx_drain_gqi(tx);
    spin_unlock(&tx->ring_mtx);
    if (more)
        async_apply((thunk)&tx->enqueue_task);
}

/* Drain inline if the software ring was empty and the lock is free, otherwise
 * from the enqueue task. */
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
    /* Take the reference before publishing p: a drain on another CPU may free
     * it right after the dequeue (QPL copy). */
    pbuf_ref(p);
    if (!enqueue(tx->br, p)) {
        pbuf_free(p);   /* drop our ref; lwIP still owns p */
        return ERR_MEM;
    }
    if (is_empty && spin_try(&tx->ring_mtx)) {
        boolean more = gve_tx_drain_gqi(tx);
        spin_unlock(&tx->ring_mtx);
        if (more)
            async_apply((thunk)&tx->enqueue_task);
    } else {
        /* Not interrupt context: runqueue, not bhqueue. */
        async_apply((thunk)&tx->enqueue_task);
    }
    return ERR_OK;
}

void gve_setup_linkoutput(gve adapter, struct netif *netif)
{
    if (adapter->dqo)
        netif->linkoutput = gve_linkoutput_dqo;
    else
        netif->linkoutput = gve_linkoutput_gqi;  /* handles both QPL and RDA */
}

void gve_rx_fill(gve_rx_queue rx)
{
    gve adapter = rx->adapter;
    int slot_count;
    gve_debug("RX fill: head %d, tail %d, avail %d",
              rx->head, rx->tail, rx->qpl_available);
    /* Free-running counters: compare by subtraction (u32 wrap). */
    for (slot_count = 0;
         (rx->head - rx->tail < adapter->rx_desc_cnt) && rx->qpl_available;
         rx->head++, slot_count++, rx->qpl_available--) {
        u64 half = 0;
        if (rx->pbufs[rx->qpl_head].ref > 1) {
            /* lwIP still holds the first half: post the second one, whose
             * data gve_rx_service copies.  Stop if under 1/4 of the ring is
             * left. */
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
        /* Nothing posted although the ring had room: watched by the
         * watchdog. */
        rx->empty_rx_queue++;
    }
}

/* Drop the packet being assembled; more: further buffers of it follow. */
static void gve_rx_drop_pkt(gve_rx_queue rx, boolean more)
{
    rx->drop_pkt = more;
    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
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
    /* The netif flag is not enough: it is set from probe on, while setup
     * destroys and recreates queues when it retries with smaller rings. */
    if (!gve_running(adapter) || !gve_netif_up(net_if))
        goto out;
    boolean irq_acked = false;
  begin:
    if (!gve_netif_up(net_if))
        goto out;
    gve_debug("GQI RX service tail %d", rx->tail);
    boolean exhausted = true;   /* cleared when a pass catches up */

    for (int iter = 0; iter < GVE_CLEAN_BUDGET; iter++) {
        int budget = GVE_RX_BUDGET;
        u32 tail = be32toh(adapter->event_counters[rx->event_counter_idx]);
        /* Read the descriptors only after the event counter that announces
         * them. */
        read_barrier();
        for (; rx->tail != tail && budget > 0;
             rx->qpl_available++, rx->tail++, budget--) {
            struct gve_rx_desc *desc = &rx->desc[rx->tail & rx->mask];
            u16 length = be16toh(desc->len);
            /* Not the last buffer of the packet. */
            boolean cont = !!(desc->flags_seq & GVE_RXF_PKT_CONT);
            if (rx->drop_pkt) {
                /* Skip the rest of a dropped packet. */
                if (!cont)
                    rx->drop_pkt = false;
                continue;
            }
            if (desc->flags_seq & GVE_RXF_ERR) {
                gve_rx_drop_pkt(rx, cont);
                continue;
            }
            /* Only the first buffer of a packet is padded. */
            boolean first = (rx->ctx_head == NULL);
            u16 pad = first ? GVE_RX_PADDING : 0;
            if (length <= pad) {
                gve_rx_drop_pkt(rx, cont);
                continue;
            }
            /* qpl_head is stable in this loop (fill runs after): the buffers
             * come back in posting order. */
            u32 qpl_index = rx->qpl_head + rx->qpl_available;
            if (qpl_index >= rx->qpl_count)
                qpl_index -= rx->qpl_count;
            /* qpl_offset: the buffer's offset in the page list. */
            u64 data_addr = be64toh(rx->data[rx->tail & rx->mask]);
            u64 qpl_offset = rx->rda ?
                (u64)qpl_index * PAGESIZE + (data_addr -
                    physical_from_virtual(gve_rx_page(rx, qpl_index))) :
                data_addr;
            void *payload = (u8 *)gve_rx_page(rx, qpl_offset / PAGESIZE) +
                            qpl_offset % PAGESIZE + pad;
            u16 frag_len = length - pad;

            if (first && !cont) {
                struct pbuf *p;
                if (qpl_offset == (u64)qpl_index * PAGESIZE) {
                    p = &rx->pbufs[qpl_index];
                    gve_rx_unchain(p);
                    p->flags = 0;   /* set by the stack */
                    p->payload = payload;
                    p->len = p->tot_len = frag_len;
                    pbuf_ref(p);
                } else {
                    p = pbuf_alloc(PBUF_RAW, frag_len, PBUF_RAM);
                    if (!p)
                        continue;
                    pbuf_take(p, payload, frag_len);
                }
                p->napi_id = net_get_napi_id(net_if->num, rx->idx);
                err_t err = net_if->input(p, net_if);
                if (err != ERR_OK)
                    pbuf_free(p);
            } else {
                /* Multi-buffer packet: copy and chain (pool pbufs hold one
                 * buffer). */
                struct pbuf *p = pbuf_alloc(PBUF_RAW, frag_len, PBUF_RAM);
                if (!p) {
                    gve_rx_drop_pkt(rx, cont);
                    continue;
                }
                pbuf_take(p, payload, frag_len);
                if (first)
                    rx->ctx_head = p;
                else
                    pbuf_cat(rx->ctx_head, p);
                if (!cont) {               /* end of packet: deliver chain */
                    struct pbuf *pkt = rx->ctx_head;
                    rx->ctx_head = NULL;
                    pkt->napi_id = net_get_napi_id(net_if->num, rx->idx);
                    err_t err = net_if->input(pkt, net_if);
                    if (err != ERR_OK)
                        pbuf_free(pkt);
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
    /* Out of budget after the re-arm: no further interrupt comes for the
     * pending work, so queue another run. */
    if (exhausted)
        async_apply_bh((thunk)&rx->service);
  out:
    spin_unlock(&rx->service_lock);
}

void gve_rx_init(gve_rx_queue rx)
{
    init_closure_func(&rx->service, thunk, gve_rx_service);
}

void gve_tx_init_gqi(gve_tx_queue tx)
{
    init_closure_func(&tx->enqueue_task, thunk, gve_tx_enqueue_gqi);
}
