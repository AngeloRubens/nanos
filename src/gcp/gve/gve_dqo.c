/*
 * gVNIC DQO TX and RX paths.  Descriptors and doorbells are little-endian,
 * doorbells carry masked ring indices and completions are found by their
 * generation bit.  DQO-QPL bounce-copies payloads through registered pages.
 */

#include "gve_priv.h"

/* Release what a packet holds and return its tag to the free pool. */
static void gve_tx_dqo_retire(gve_tx_dqo_queue tx, u16_t tag)
{
    tx->desc_tail += tx->seg_counts[tag];
    tx->seg_counts[tag] = 0;
    tx->tx_timestamps[tag] = 0;
    if (tx->adapter->dqo_qpl) {
        for (u8 k = 0; k < tx->tag_qpl_n[tag]; k++) {
            tx->qpl_slot_list[tx->qpl_slot_tail] = tx->tag_qpl_slots[tag][k];
            if (++tx->qpl_slot_tail == tx->qpl_num_slots)
                tx->qpl_slot_tail = 0;
            tx->qpl_free_slots++;
        }
        tx->tag_qpl_n[tag] = 0;
    }
    if (tx->pending[tag]) {
        pbuf_free(tx->pending[tag]);
        tx->pending[tag] = NULL;
    }
    /* No ghost miss for the watchdog. */
    tx->miss_times[tag] = 0;
    tx->free_tags[tx->tags_ntc & tx->mask] = tag;
    tx->tags_ntc++;
}

/* Returns true if the budget ran out. */
static boolean gve_tx_dqo_cleanup(gve_tx_dqo_queue tx)
{
    int budget = GVE_TX_CLEAN_BUDGET;
    for (; budget > 0; budget--) {
        u32 slot = tx->compl_head & tx->mask;
        struct gve_tx_compl_desc_dqo *c = &tx->compl[slot];

        u16_t itg = c->id_type_gen;
        u8    gen = !!(itg & GVE_DQO_COMPL_GEN_BIT);  /* bit 15 */
        if (gen != tx->expected_gen)
            break;

        /* Read the rest of the completion only after the generation bit. */
        read_barrier();

        u8 type = (u8)((itg >> GVE_DQO_COMPL_TYPE_SHIFT) & 0x7);  /* bits[13:11] */
        u16_t tag = c->completion_tag & tx->mask;
        /* A miss may be reported as a PKT completion. */
        if (type == GVE_DQO_COMPL_TYPE_MISS ||
            (type == GVE_DQO_COMPL_TYPE_PKT &&
             (c->completion_tag & GVE_DQO_ALT_MISS_COMPL_BIT))) {
            /* Record a miss only for an in-flight tag. */
            if (tx->seg_counts[tag] && !tx->miss_times[tag])
                tx->miss_times[tag] = now(CLOCK_ID_MONOTONIC);
        } else if (type == GVE_DQO_COMPL_TYPE_PKT ||
                   type == GVE_DQO_COMPL_TYPE_REINJECT) {
            /* Stale or duplicate: a really lost completion is caught by the
             * watchdog. */
            if (tx->seg_counts[tag])
                gve_tx_dqo_retire(tx, tag);  /* also clears pending-miss state */
            else
                msg_err("GVE: DQO TX invalid completion tag %u", tag);
        }

        /* Release: the lock-free watchdog reads compl_head before the stamps
         * that the retire above cleared. */
        u32 next_head = tx->compl_head + 1;
        __atomic_store_n(&tx->compl_head, next_head, __ATOMIC_RELEASE);
        if (!(next_head & tx->mask))
            tx->expected_gen ^= 1;
    }
    return budget == 0;
}

/*
 * Post one pbuf chain.  Called with ring_mtx held, room for it and a reference
 * on p, which this function consumes.
 */
static void gve_tx_write_dqo(gve_tx_dqo_queue tx, struct pbuf *p)
{
    boolean qpl = tx->adapter->dqo_qpl;

    /* QPL: no room is reserved for a longer packet: drop. */
    if (qpl && p->tot_len > GVE_TX_MAX_PKT_LEN) {
        pbuf_free(p);
        return;
    }

    u16_t tag = tx->free_tags[tx->tags_ntu & tx->mask];
    tx->tags_ntu++;

    u32 first = tx->head;
    struct gve_tx_ctx_desc_dqo *ctx =
        (struct gve_tx_ctx_desc_dqo *)&tx->desc[tx->head & tx->mask];
    zero(ctx, sizeof(*ctx));
    ctx->cmd_dtype = GVE_DQO_TX_DTYPE_CTX;
    tx->head++;

    /* RDA: a descriptor per pbuf.  QPL: the packet is copied into as many
     * bounce slots as it needs, whatever its pbufs, as Linux does. */
    struct pbuf *q = p;
    u16 copied = 0;
    boolean eop;
    do {
        u32 slot = tx->head & tx->mask;
        struct gve_tx_pkt_desc_dqo *desc = &tx->desc[slot];
        u16 len;

        if (qpl) {
            /* Slots are recorded per tag and returned on retire. */
            u16 sid = tx->qpl_slot_list[tx->qpl_slot_head];
            if (++tx->qpl_slot_head == tx->qpl_num_slots)
                tx->qpl_slot_head = 0;
            tx->qpl_free_slots--;
            tx->tag_qpl_slots[tag][tx->tag_qpl_n[tag]++] = sid;
            u64 offset = (u64)sid * GVE_DQO_BUF_SIZE;
            len = pbuf_copy_partial(p, (u8 *)tx->qpl_base + offset,
                                    GVE_DQO_BUF_SIZE, copied);
            copied += len;
            eop = copied == p->tot_len;
            desc->buf_addr = tx->qpl_base_phys + offset;
        } else {
            desc->buf_addr = physical_from_virtual(q->payload);
            len = q->len;
            q = q->next;
            eop = !q;
        }
        desc->dtype_flags = GVE_DQO_TX_DTYPE_PKT;
        desc->reserved0   = 0;
        desc->reserved1   = 0;
        desc->compl_tag   = tag;
        desc->buf_size    = len;

        if (eop)
            desc->dtype_flags |= GVE_DQO_TX_EOP;

        tx->head++;
    } while (!eop);

    /* Keep DESC completions sparse. */
    u32 last_desc_idx = (tx->head - 1) & tx->mask;
    if (((last_desc_idx - tx->last_re_idx) & tx->mask) >= GVE_TX_MIN_RE_INTERVAL) {
        ((struct gve_tx_pkt_desc_dqo *)&tx->desc[last_desc_idx])->dtype_flags
            |= GVE_DQO_TX_REPORT;
        tx->last_re_idx = last_desc_idx;
    }

    /* QPL: the payload was copied, nothing stays pending. */
    if (qpl) {
        tx->pending[tag] = NULL;
        pbuf_free(p);          /* payload copied into the QPL; pbuf done */
    } else {
        tx->pending[tag] = p;                /* ref from br-enqueue */
    }
    tx->seg_counts[tag]    = (u16_t)(tx->head - first);
    tx->tx_timestamps[tag] = now(CLOCK_ID_MONOTONIC);
}

/* Room for one context and GVE_TX_MAX_DATA_DESCS data descriptors, keeping
 * GVE_TX_DQO_MIN_DESC_GAP slots free, and a completion tag. */
static boolean gve_tx_room_dqo(gve_tx_dqo_queue tx)
{
    u32 complq = (u32)tx->mask + 1;
    if (tx->head - tx->desc_tail + 1 + GVE_TX_MAX_DATA_DESCS +
            GVE_TX_DQO_MIN_DESC_GAP > complq)
        return false;

    u32 inflight = complq - (u32)(tx->tags_ntc - tx->tags_ntu);
    if (inflight >= gve_tx_dqo_max_inflight(tx->mask))
        return false;
    return !tx->adapter->dqo_qpl ||
           tx->qpl_free_slots >= GVE_TX_MAX_DATA_DESCS;
}

/* B uses a stronger resume watermark while preserving A's stop point. */
static boolean gve_tx_wake_dqo(gve_tx_dqo_queue tx)
{
#if GVE_TX_VARIANT == 1
    u32 complq = (u32)tx->mask + 1;
    u32 desc_used = tx->head - tx->desc_tail;
    u32 desc_need = MIN(2 * (1 + GVE_TX_MAX_DATA_DESCS) +
                        GVE_TX_DQO_MIN_DESC_GAP, complq);
    u32 inflight = complq - (u32)(tx->tags_ntc - tx->tags_ntu);
    u32 limit = gve_tx_dqo_max_inflight(tx->mask);
    if (desc_used + desc_need > complq)
        return false;
    if (inflight + MIN(2u, limit) > limit)
        return false;
    return !tx->adapter->dqo_qpl ||
           tx->qpl_free_slots >= MIN(2 * GVE_TX_MAX_DATA_DESCS,
                                     tx->qpl_num_slots);
#else
    return gve_tx_room_dqo(tx);
#endif
}

/* Arm the interrupt if a handler has masked it.  Returns true if a completion
 * arrived before it was armed. */
static boolean gve_tx_irq_arm_dqo(gve_tx_dqo_queue tx)
{
    u32 db = tx->irq_db_idx * sizeof(u32);
    /* Armed: the device raises it for what it completes from now on, and a
     * send has no doorbell to write. */
    if (__atomic_load_n(&tx->irq_armed, __ATOMIC_ACQUIRE))
        return false;
    __atomic_store_n(&tx->irq_armed, true, __ATOMIC_RELAXED);
    write_barrier();
    pci_bar_write_4(&tx->adapter->db_bar, db,
                    GVE_DQO_ITR_ENABLE | GVE_DQO_ITR_NO_UPDATE);
    memory_barrier();
    u16 itg = tx->compl[tx->compl_head & tx->mask].id_type_gen;
    if (!!(itg & GVE_DQO_COMPL_GEN_BIT) != tx->expected_gen)
        return false;
    /* Mask again (Linux does this only for GQI). */
    pci_bar_write_4(&tx->adapter->db_bar, db, GVE_DQO_ITR_NO_UPDATE);
    memory_barrier();
    __atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);
    return true;
}

/* Called with ring_mtx held.  Returns true if the caller, after unlocking,
 * must queue the enqueue task for the completions left. */
static boolean gve_tx_drain_dqo_first(gve_tx_dqo_queue tx, struct pbuf *first)
{
    gve adapter = tx->adapter;

    /* A direct sender already checked reset under this same lock. */
    if (!first && (adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET)))
        return false;

    boolean more = gve_tx_dqo_cleanup(tx);

    if (!tx->running && gve_tx_wake_dqo(tx)) {
        tx->running = true;
        memory_barrier();
        gve_meter_wake(&tx->metrics);
    }

    u32 pkts = 0;
    while (tx->running) {
        struct pbuf *p = first ? first : dequeue(tx->br);
        first = 0;
        if (p == INVALID_ADDRESS)
            break;
        gve_tx_write_dqo(tx, p);
        if (!gve_tx_room_dqo(tx)) {
            tx->running = false;
            memory_barrier();
            gve_meter_stop(&tx->metrics);
        }

        if (++pkts >= GVE_TX_DOORBELL_BATCH) {
            write_barrier();
            /* Masked index, little-endian. */
            pci_bar_write_4(&adapter->db_bar,
                            tx->db_idx * sizeof(u32),
                            tx->head & tx->mask);
            pkts = 0;
        }
    }
    if (pkts > 0) {
        write_barrier();
        pci_bar_write_4(&adapter->db_bar,
                        tx->db_idx * sizeof(u32),
                        tx->head & tx->mask);
    }
    /* As in Linux gve, the interrupt stays enabled, whether or not packets
     * wait: after a handler, the drain cleans and arms it again. */
    if (!more)
        more = gve_tx_irq_arm_dqo(tx);
    return more;
}

static boolean gve_tx_drain_dqo(gve_tx_dqo_queue tx)
{
    return gve_tx_drain_dqo_first(tx, 0);
}

closure_func_basic(thunk, void, gve_tx_enqueue_dqo)
{
    gve_tx_dqo_queue tx = struct_from_field(closure_self(),
                                            gve_tx_dqo_queue, enqueue_task);
    spin_lock(&tx->ring_mtx);
    boolean more = gve_running(tx->adapter) && gve_tx_drain_dqo(tx);
    spin_unlock(&tx->ring_mtx);
    if (more)
        async_apply((thunk)&tx->enqueue_task);
}

err_t gve_linkoutput_dqo(struct netif *netif, struct pbuf *p)
{
    gve adapter = netif->state;
    if (!gve_netif_up(netif))
        return ERR_IF;
    u32 qidx = current_cpu()->id % adapter->num_queues;
    gve_tx_dqo_queue tx = &adapter->tx_dqo[qidx];
    if (tx->stuck)
        return ERR_IF;
    boolean is_empty = queue_empty(tx->br);
    /* Take the reference before publishing p: a drain on another CPU may free
     * it right after the dequeue (QPL copy). */
    p = gve_tx_hold(p);
    if (!p)
        return ERR_MEM;
#if GVE_TX_VARIANT == 3
    if (is_empty && gve_meter_try(&tx->metrics, &tx->ring_mtx)) {
        /* The second empty check orders this send before later publications.
         * Use the normal drain for completion, stop, doorbell and rearm. */
        if (tx->running && gve_tx_room_dqo(tx) &&
            !(adapter->flags & (1ULL << GVE_FLAG_ONGOING_RESET)) &&
            queue_empty(tx->br)) {
            gve_meter_direct(&tx->metrics);
            boolean more = gve_tx_drain_dqo_first(tx, p);
            spin_unlock(&tx->ring_mtx);
            if (more)
                async_apply((thunk)&tx->enqueue_task);
            return ERR_OK;
        }
        spin_unlock(&tx->ring_mtx);
    }
#endif
    if (!enqueue(tx->br, p)) {
        pbuf_free(p);   /* drop ours; lwIP still owns its own */
        gve_meter_fail(&tx->metrics);
        return ERR_MEM;
    }
    gve_meter_depth(&tx->metrics, tx->br);
    if (is_empty && gve_meter_try(&tx->metrics, &tx->ring_mtx)) {
        boolean more = gve_tx_drain_dqo(tx);
        spin_unlock(&tx->ring_mtx);
        if (more)
            async_apply((thunk)&tx->enqueue_task);
    } else {
        /* Not interrupt context: runqueue, not bhqueue. */
        async_apply((thunk)&tx->enqueue_task);
    }
    return ERR_OK;
}

/* Post free buffers to the device, ringing the doorbell in batches of
 * GVE_RX_BUF_THRESH_DQO. */
void gve_rx_dqo_fill(gve_rx_dqo_queue rx)
{
    gve adapter = rx->adapter;
    u32 posted = 0;

    while (((rx->buf_head + 1) & rx->mask) !=
           (rx->compl_head & rx->mask)) {
        if (rx->next_to_clean == rx->next_to_use)
            break;

        u16 buf_id = rx->free_ids[rx->next_to_use & rx->mask];
        u64 buf_addr;
        if (adapter->dqo_qpl) {
            buf_addr = rx->qpl_base_phys + (u64)buf_id * GVE_DQO_BUF_SIZE;
        } else {
            struct pbuf *pb = pbuf_alloc(PBUF_RAW, GVE_DQO_BUF_SIZE, PBUF_RAM);
            if (!pb)
                break;
            rx->pbufs[buf_id] = pb;
            buf_addr = physical_from_virtual(pb->payload);
        }
        rx->next_to_use++;

        struct gve_rx_buf_desc_dqo *bd = &rx->buf_ring[rx->buf_head & rx->mask];
        bd->buf_id          = buf_id;
        bd->reserved0       = 0;
        bd->reserved1       = 0;
        bd->buf_addr        = buf_addr;
        bd->header_buf_addr = 0;
        bd->reserved2       = 0;

        rx->buf_head++;
        posted++;

        /* The device requires doorbells at least 8 slots apart. */
        if (!(rx->buf_head & (GVE_RX_BUF_THRESH_DQO - 1))) {
            write_barrier();
            pci_bar_write_4(&adapter->db_bar,
                            rx->db_idx * sizeof(u32),
                            rx->buf_head & rx->mask);
            rx->db_head = rx->buf_head;
        }
    }

    /* A device without buffers sends no completions: flush a partial batch
     * when it runs low, even below the doorbell spacing. */
    if (rx->buf_head != rx->db_head &&
        rx->db_head - rx->compl_head < GVE_RX_BUF_THRESH_DQO) {
        write_barrier();
        pci_bar_write_4(&adapter->db_bar,
                        rx->db_idx * sizeof(u32),
                        rx->buf_head & rx->mask);
        rx->db_head = rx->buf_head;
    }

    if (posted) {
        rx->empty_rx_queue = 0;
    } else if (((rx->buf_head + 1) & rx->mask) !=
               (rx->compl_head & rx->mask)) {
        rx->empty_rx_queue++;
    }
}

/* Drop the packet being assembled; more: further buffers of it follow. */
static void gve_rx_dqo_drop_pkt(gve_rx_dqo_queue rx, boolean more)
{
    rx->drop_pkt = more;
    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }
}

closure_func_basic(thunk, void, gve_rx_dqo_service)
{
    gve_rx_dqo_queue rx = struct_from_field(closure_self(),
                                            gve_rx_dqo_queue, service);
    gve adapter = rx->adapter;
    struct netif *net_if = &adapter->ndev.n;
    /* Runs queued by IRQ, watchdog and turnup may overlap on two CPUs. */
    spin_lock(&rx->service_lock);
    if (!gve_running(adapter) || !gve_netif_up(net_if))
        /* No queues yet or being torn down: do not re-arm. */
        goto out;
    boolean irq_acked = false;
  begin:
    if (!gve_netif_up(net_if))
        goto out;
    gve_debug("DQO RX service compl_head %d", rx->compl_head);
    boolean exhausted = true;   /* cleared when a pass finds the ring empty */

    for (int iter = 0; iter < GVE_CLEAN_BUDGET; iter++) {
        boolean no_more = false;
        int budget = GVE_RX_BUDGET;
        for (; budget > 0; budget--) {
            u32 slot = rx->compl_head & rx->mask;
            struct gve_rx_compl_desc_dqo *c = &rx->compl_ring[slot];
            u8 gen = !!(c->pkt_len_gen & GVE_DQO_RX_GEN);
            if (gen != rx->expected_gen) {
                no_more = true;
                break;
            }

            /* Read the rest only after the generation bit. */
            read_barrier();

            u16_t buf_id   = c->buf_id & rx->mask;
            boolean eop    = !!(c->status0 & GVE_DQO_RX_EOP);
            boolean rx_err = !!(c->err_flags & GVE_DQO_RX_ERR);
            /* No alignment pad in DQO. */
            u16_t pkt_len  = c->pkt_len_gen & GVE_DQO_RX_PKT_LEN_MASK;
            struct pbuf *inp;

            if (rx->drop_pkt) {
                /* Recycle the rest of a dropped packet. */
                if (adapter->dqo_qpl) {
                    rx->free_ids[rx->next_to_clean & rx->mask] = buf_id;
                    rx->next_to_clean++;
                } else {
                    inp = rx->pbufs[buf_id];
                    if (inp) {
                        rx->pbufs[buf_id] = NULL;
                        rx->free_ids[rx->next_to_clean & rx->mask] = buf_id;
                        rx->next_to_clean++;
                        pbuf_free(inp);
                    }
                }
                if (eop)
                    rx->drop_pkt = false;
                goto advance;
            }

            if (adapter->dqo_qpl) {
                rx->free_ids[rx->next_to_clean & rx->mask] = buf_id;
                rx->next_to_clean++;
                if (rx_err || pkt_len == 0) {
                    gve_rx_dqo_drop_pkt(rx, !eop);
                    goto advance;
                }
                inp = pbuf_alloc(PBUF_RAW, pkt_len, PBUF_RAM);
                if (!inp) {
                    gve_rx_dqo_drop_pkt(rx, !eop);
                    goto advance;
                }
                pbuf_take(inp,
                          (u8 *)rx->qpl_base + (u64)buf_id * GVE_DQO_BUF_SIZE,
                          pkt_len);
            } else {
                inp = rx->pbufs[buf_id];
                /* Spurious completion: no buffer posted. */
                if (!inp)
                    goto advance;
                /* Release the slot and the ID before net_if->input(). */
                rx->pbufs[buf_id] = NULL;
                rx->free_ids[rx->next_to_clean & rx->mask] = buf_id;
                rx->next_to_clean++;
                if (rx_err) {
                    gve_debug("DQO RX: rx_error 0x%x, dropping", c->err_flags);
                    pbuf_free(inp);
                    gve_rx_dqo_drop_pkt(rx, !eop);
                    goto advance;
                }
                inp->len = inp->tot_len = pkt_len;
            }

            if (rx->ctx_head == NULL)
                rx->ctx_head = inp;
            else
                pbuf_cat(rx->ctx_head, inp);

            if (eop) {
                struct pbuf *pkt = rx->ctx_head;
                rx->ctx_head = NULL;
                if (pkt->tot_len == 0) {
                    pbuf_free(pkt);
                } else {
                    pkt->napi_id = net_get_napi_id(net_if->num, rx->idx);
                    err_t err = net_if->input(pkt, net_if);
                    if (err != ERR_OK)
                        pbuf_free(pkt);
                }
            }

          advance:
            rx->compl_head++;
            if (!(rx->compl_head & rx->mask))
                rx->expected_gen ^= 1;
        }
        gve_rx_dqo_fill(rx);
        if (no_more) {
            exhausted = false;
            break;
        }
    }

    if (!irq_acked) {
        /* Re-arm, keeping the throttling interval, then look again for what
         * arrived before. */
        pci_bar_write_4(&adapter->db_bar,
                        be32toh(*rx->irq_db_index) * sizeof(u32),
                        GVE_DQO_ITR_ENABLE | GVE_DQO_ITR_NO_UPDATE);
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

void gve_rx_dqo_init(gve_rx_dqo_queue rx)
{
    init_closure_func(&rx->service, thunk, gve_rx_dqo_service);
}

void gve_tx_init_dqo(gve_tx_dqo_queue tx)
{
    init_closure_func(&tx->enqueue_task, thunk, gve_tx_enqueue_dqo);
}
