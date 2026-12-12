/* gve_adminq.c — gVNIC admin queue, QPL management, queue create/destroy
 *
 * Covers:
 *   - Admin queue command submission and polling
 *   - Device describe / configure device resources
 *   - QPL (Queue Page List) register / unregister
 *   - TX and RX queue create / destroy
 *   - Queue count negotiation (device caps, MSI-X, CPU, manifest)
 *   - RSS configuration (Toeplitz key + indirection table)
 */

#include "gve_priv.h"

/* ------------------------------------------------------------------ */
/* Admin queue helpers                                                  */
/* ------------------------------------------------------------------ */

static boolean gve_adminq_wait(gve adapter, u32 cmd_index)
{
    u32 delay_us = 0;
    int retries = 0;
    do {
        if (delay_us)
            kernel_delay(microseconds(delay_us));
        u32 tail = be32toh(pci_bar_read_4(&adapter->reg_bar,
                                          GVE_REG_ADMINQ_EVT_CNT));
        if (((s32)(tail - cmd_index)) >= 0)
            return true;
        delay_us = delay_us < GVE_ADMINQ_MIN_POLL_US ?
                   GVE_ADMINQ_MIN_POLL_US :
                   MIN(delay_us * 2, GVE_ADMINQ_MAX_POLL_US);
    } while (retries++ < GVE_ADMINQ_MAX_POLLS);
    msg_err("GVE: admin queue command timed out, marking dead");
    adapter->adminq_running = false;
    return false;
}

/*
 * gve_adminq_setup — allocate a fresh admin queue page, reset the command
 * head and register the page with the device (write the PFN).  Shared by
 * gve_init and gve_reset.  The register BAR must be mapped.  Returns false
 * (adapter->adminq NULL, nothing registered) if the page cannot be
 * allocated.
 */
boolean gve_adminq_setup(gve adapter)
{
    adapter->adminq = allocate(adapter->contiguous, PAGESIZE);
    if (adapter->adminq == INVALID_ADDRESS) {
        adapter->adminq = NULL;
        adapter->adminq_running = false;
        return false;
    }
    zero(adapter->adminq, PAGESIZE);
    adapter->adminq_head = 0;
    adapter->adminq_mask =
        PAGESIZE / sizeof(struct gve_adminq_command) - 1;
    pci_bar_write_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN,
                    htobe32(physical_from_virtual(adapter->adminq)
                            >> PAGELOG));
    rprintf("GVE-HW: [%ld ms] adminq_setup: PFN written 0x%lx (phys 0x%lx)\n",
            msec_from_timestamp(uptime()),
            (u64)(physical_from_virtual(adapter->adminq) >> PAGELOG),
            (u64)physical_from_virtual(adapter->adminq));
    adapter->adminq_running = true;
    return true;
}

/* Release wait: 500 polls of 20 ms, as in the Linux driver. */
#define GVE_ADMINQ_RELEASE_POLLS    500
#define GVE_ADMINQ_RELEASE_POLL_MS  20

/*
 * gve_adminq_release — take the admin queue page back from the device.
 *
 * Writes 0 to ADMINQ_PFN and waits until the register reads back 0, which
 * is the device's acknowledgement that it no longer uses the page; only then
 * is the page freed (the Linux gve_adminq_release does the same).  Returns
 * true when the page was released and freed.  Called by gve_reset
 * (before it registers a fresh page), by the failure paths of a reset, by
 * the probe failure path (gve_init err1) and by the failure paths of
 * gve_setup.  No admin command may be issued once it has been called.
 *
 * The describe descriptor page and the driver_info page are freed right
 * after their command returns when it completed.  If it timed out, they are
 * deferred like the rings (gve_dma_free, dma_defer set by gve_init, gve_setup
 * and gve_reset) and freed by gve_dma_deferred_done after this release
 * is acknowledged, or leaked if it is not.
 *
 * Linux and FreeBSD wait for the same acknowledgement without a time limit
 * (Linux only warns once, after GVE_MAX_ADMINQ_RELEASE_CHECK polls, and
 * keeps waiting).  nanos bounds the wait (500 polls of 20 ms) because it
 * runs in a bottom half: if the register never reads 0 the page is
 * deliberately NOT freed: the device may still DMA into it, and memory the
 * device can write must not be handed to anyone else.  The leak is one page
 * in an adapter that is marked
 * dead (the same state a failed reset leaves: RESETTING and ONGOING_RESET
 * set, DEVICE_RUNNING clear, no admin commands accepted).  The register BAR
 * must still be mapped.
 */
boolean gve_adminq_release(gve adapter)
{
    timestamp hw_t0 = uptime();
    pci_bar_write_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN, 0);
    for (int i = 0; i < GVE_ADMINQ_RELEASE_POLLS; i++) {
        u32 pfn = pci_bar_read_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN);
        if (be32toh(pfn) == 0) {
            rprintf("GVE-HW: [%ld ms] adminq_release: PFN read back 0 after "
                    "%d poll(s), %ld us\n", msec_from_timestamp(uptime()),
                    i + 1, usec_from_timestamp(uptime() - hw_t0));
            deallocate(adapter->contiguous, adapter->adminq, PAGESIZE);
            adapter->adminq = NULL;
            adapter->adminq_running = false;
            return true;
        }
        kernel_delay(milliseconds(GVE_ADMINQ_RELEASE_POLL_MS));
    }
    rprintf("GVE-HW: [%ld ms] adminq_release: TIMEOUT after %d polls, %ld us, "
            "PFN reg 0x%x\n", msec_from_timestamp(uptime()),
            GVE_ADMINQ_RELEASE_POLLS, usec_from_timestamp(uptime() - hw_t0),
            be32toh(pci_bar_read_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN)));
    msg_err("GVE: admin queue release timed out, leaking the page, "
            "marking dead");
    adapter->adminq_running = false;
    atomic_clear_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);
    atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_RESETTING);
    atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_ONGOING_RESET);
    return false;
}

static struct gve_adminq_command *gve_adminq_new_cmd(gve adapter)
{
    struct gve_adminq_command *cmd =
        &adapter->adminq[adapter->adminq_head & adapter->adminq_mask];
    zero(cmd, sizeof(*cmd));
    return cmd;
}

/* hwtest only: log a failing allocation or admin command with the queue
 * (or page list) index and the requested size in bytes. */
#define GVE_HW_ALLOC_FAIL(site, idx, sz) \
    rprintf("GVE-HW: alloc fail: " site " size %ld q %d\n", \
            (u64)(sz), (u32)(idx))

static u32 gve_adminq_issue_cmd(gve adapter)
{
    write_barrier();
    pci_bar_write_4(&adapter->reg_bar, GVE_REG_ADMINQ_DOORBELL,
                    htobe32(++adapter->adminq_head));
    return adapter->adminq_head;
}

static boolean gve_adminq_execute_cmd(gve adapter,
                                      struct gve_adminq_command *cmd)
{
    if (!adapter->adminq_running)
        return false;
    u32 hw_op = be32toh(cmd->opcode);
    u32 hw_id = be32toh(cmd->register_page_list.page_list_id);
    u32 hw_id2 = (hw_op == GVE_ADMINQ_CREATE_TX_QUEUE) ?
        be32toh(cmd->create_tx_queue.queue_page_list_id) :
        (hw_op == GVE_ADMINQ_CREATE_RX_QUEUE) ?
        be32toh(cmd->create_rx_queue.queue_page_list_id) : 0;
    u32 hw_np = (hw_op == GVE_ADMINQ_REGISTER_PAGE_LIST) ?
        be32toh(cmd->register_page_list.num_pages) : 0;
    timestamp hw_t0 = uptime();
    u32 index = gve_adminq_issue_cmd(adapter);
    if (!gve_adminq_wait(adapter, index))
        return false;
    read_barrier();
    u32 status = be32toh(cmd->status);
    gve_debug("cmd %d, status %d", be32toh(cmd->opcode), status);
    if (hw_op >= 3 && hw_op <= 8)
        rprintf("GVE-HW: q-cmd opcode %d id %d id2 %d npages %d status 0x%x "
                "us %ld\n", hw_op, hw_id, hw_id2, hw_np, status,
                usec_from_timestamp(uptime() - hw_t0));
    rprintf("GVE-HW: admin cmd opcode %d status 0x%x\n", be32toh(cmd->opcode), status);
    if (status != GVE_ADMINQ_COMMAND_PASSED)
        rprintf("GVE-HW: admin cmd FAILED opcode %d status 0x%x\n",
                be32toh(cmd->opcode), status);
    return (status == GVE_ADMINQ_COMMAND_PASSED);
}

/*
 * gve_verify_driver_compatibility — advertise the driver to the device.
 *
 * Newer gVNIC devices expect the driver to identify itself and declare its
 * capabilities before describe-device.  We declare only the queue formats we
 * implement (GQI-QPL/RDA, DQO-RDA/QPL), so the device never offers one we
 * cannot handle.  Best-effort: older devices that do not support this command return
 * an error and we proceed regardless (the original single-queue driver never
 * sent it).  Mirrors the official Google driver.
 */
boolean gve_verify_driver_compatibility(gve adapter)
{
    struct gve_driver_info *info = allocate(adapter->contiguous, PAGESIZE);
    if (info == INVALID_ADDRESS)
        return false;
    zero(info, sizeof(*info));
    info->os_type = 1;      /* Linux-compatible protocol */
    info->driver_capability_flags[0] = htobe64(GVE_DRIVER_CAPABILITY_FLAGS1);
    runtime_memcpy(info->os_version_str1, "nanos", 5);

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY);
    cmd->verify_driver_compat.driver_info_len  = htobe64(sizeof(*info));
    cmd->verify_driver_compat.driver_info_addr =
        htobe64(physical_from_virtual(info));
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    /* Freed right after the command, a timeout included, as Linux does (see
     * gve_adminq_release). */
    gve_dma_free(adapter, info, PAGESIZE);
    return success;
}

/* ------------------------------------------------------------------ */
/* Device describe / configure                                          */
/* ------------------------------------------------------------------ */

/* DQO-QPL page needs, derived from the ring sizes: one GVE_DQO_BUF_SIZE slot
 * per TX descriptor, one buffer per RX ring entry. */
static u16 gve_dqo_tx_qpl_pages(u32 tx_desc_cnt)
{
    return (u16)((tx_desc_cnt * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG);
}

static u32 gve_dqo_rx_qpl_pages(u32 rx_desc_cnt)
{
    return (rx_desc_cnt * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG;
}

/* Pages one DQO-QPL queue pair registers at the given ring sizes. */
static u32 gve_dqo_pair_pages(u32 tx_desc_cnt, u32 rx_desc_cnt)
{
    return gve_dqo_tx_qpl_pages(tx_desc_cnt) + gve_dqo_rx_qpl_pages(rx_desc_cnt);
}

/*
 * gve_dqo_qpl_fit — size the DQO-QPL page lists to the device limit.
 * The device refuses registrations beyond max_registered_pages (0 = no
 * limit reported), shared by every queue's TX and RX page lists.  Halve the
 * working ring sizes (which the page counts follow) until one queue pair's
 * share fits, rather than finding out by a failed REGISTER_PAGE_LIST.
 */
static boolean gve_dqo_qpl_fit(gve adapter)
{
    if (!adapter->dqo_qpl)
        return true;
    if (adapter->max_registered_pages) {
        u64 budget = adapter->max_registered_pages / adapter->num_queues;
        while (gve_dqo_pair_pages(adapter->tx_desc_cnt, adapter->rx_desc_cnt) >
               budget) {
            if (adapter->tx_desc_cnt <= GVE_MIN_RING_SIZE &&
                adapter->rx_desc_cnt <= GVE_MIN_RING_SIZE) {
                msg_err("GVE: registered-page limit cannot fit minimum DQO rings");
                return false;
            }
            if (adapter->tx_desc_cnt > GVE_MIN_RING_SIZE)
                adapter->tx_desc_cnt /= 2;
            if (adapter->rx_desc_cnt > GVE_MIN_RING_SIZE)
                adapter->rx_desc_cnt /= 2;
        }
    }
    adapter->tx_pages_per_qpl = gve_dqo_tx_qpl_pages(adapter->tx_desc_cnt);
    return true;
}

boolean gve_describe_device(gve adapter)
{
    /* Zeroed: the device fills only as much as it supports, and the option
     * walk below must not read heap garbage past that. */
    struct gve_device_descriptor *desc =
        allocate_zero(adapter->contiguous, PAGESIZE);
    if (desc == INVALID_ADDRESS)
        return false;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DESCRIBE_DEVICE);
    cmd->describe_device.device_descriptor_addr =
        htobe64(physical_from_virtual(desc));
    cmd->describe_device.device_descriptor_version = htobe32(1);
    cmd->describe_device.available_length = htobe32(PAGESIZE);
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    if (success) {
        u8 *mac = adapter->ndev.n.hwaddr;
        runtime_memcpy(mac, desc->mac, sizeof(desc->mac));
        adapter->max_registered_pages = be64toh(desc->max_registered_pages);
        adapter->mtu               = be16toh(desc->mtu);
        adapter->num_event_counters = be16toh(desc->counters);
        adapter->tx_desc_cnt       = be16toh(desc->tx_queue_entries);
        adapter->rx_desc_cnt       = be16toh(desc->rx_queue_entries);
        adapter->tx_pages_per_qpl  = be16toh(desc->tx_pages_per_qpl);
        adapter->rx_data_slot_cnt  = be16toh(desc->rx_pages_per_qpl);

        /* Stash the device-reported sizes as canonical; gve_setup_queues
         * restores the working sizes to these on every (re)setup attempt. */
        adapter->tx_desc_cnt_dev      = adapter->tx_desc_cnt;
        adapter->rx_desc_cnt_dev      = adapter->rx_desc_cnt;
        adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
        adapter->rx_data_slot_cnt_dev = adapter->rx_data_slot_cnt;

        /* Walk device option list, collecting which formats the device
         * offers, then pick the best by priority (order-independent):
         * DQO-RDA > DQO-QPL > GQI-RDA > GQI-QPL. */
        boolean opt_dqo_rda = false, opt_dqo_qpl = false, opt_gqi_rda = false;
        u16 num_opts   = be16toh(desc->num_device_options);
        adapter->hw_opt_mask = 0;
        adapter->hw_tx_pages_desc = adapter->tx_pages_per_qpl;
        adapter->hw_rx_desc_orig = adapter->rx_desc_cnt;
        rprintf("GVE-HW: descriptor lists %d device option(s), total_length "
                "%d\n", num_opts, be16toh(desc->total_length));
        /* The device-reported length is untrusted for bounds purposes: the
         * descriptor lives in a single page, so never walk past it. */
        u16 total_len  = MIN(be16toh(desc->total_length), (u16)PAGESIZE);
        u8 *desc_end   = (u8 *)desc + total_len;
        struct gve_device_option *opt =
            (struct gve_device_option *)(desc + 1);
        for (u16 i = 0; i < num_opts; i++) {
            if ((u8 *)(opt + 1) > desc_end)
                break;
            u16 id  = be16toh(opt->option_id);
            u16 len = be16toh(opt->option_length);
            /* the option's payload must lie inside the descriptor too */
            if ((u8 *)(opt + 1) + len > desc_end)
                break;
            rprintf("GVE-HW: device option id 0x%x length %d required_mask 0x%x "
                    "payload", id, len, be32toh(opt->required_features_mask));
            for (u16 b = 0; b < len && b < 16; b++)
                rprintf(" %02x", ((u8 *)(opt + 1))[b]);
            rprintf("\n");
            if (id == GVE_DEV_OPT_ID_RSS_CONFIG && len >= 8) {
                u8 *pl = (u8 *)(opt + 1);
                adapter->hw_rss_mask = be32toh(*(u32 *)pl);
                adapter->hw_rss_key_size = be16toh(*(u16 *)(pl + 4));
                adapter->hw_rss_lut_size = be16toh(*(u16 *)(pl + 6));
            }
            if (id < 32)
                adapter->hw_opt_mask |= 1u << id;
            if (id == GVE_DEV_OPT_ID_DQO_RDA)
                opt_dqo_rda = true;
            else if (id == GVE_DEV_OPT_ID_DQO_QPL)
                opt_dqo_qpl = true;
            else if (id == GVE_DEV_OPT_ID_GQI_RDA ||
                     id == GVE_DEV_OPT_ID_GQI_RAW_ADDRESSING)
                opt_gqi_rda = true;
            else if (id == GVE_DEV_OPT_ID_RSS_CONFIG)
                adapter->rss_supported = true;
            opt = (struct gve_device_option *)((u8 *)(opt + 1) + len);
        }
        if (opt_dqo_rda) {
            adapter->dqo = true;
        } else if (opt_dqo_qpl) {
            adapter->dqo = true;
            adapter->dqo_qpl = true;
        } else if (opt_gqi_rda) {
            adapter->raw_addressing = true;
        }   /* else: GQI-QPL fallback (all flags false) */
        rprintf("GVE-HW: default format chosen by priority (dqo %d, dqo_qpl %d, "
                "raw_addressing %d)\n", adapter->dqo, adapter->dqo_qpl,
                adapter->raw_addressing);

        /* DQO-QPL does not use the GQI tx_pages_per_qpl descriptor
         * field (which may be 0 there): reserve one
         * GVE_DQO_BUF_SIZE bounce slot per TX descriptor.  RX pages are
         * derived from the ring in gve_create_rx_queue_dqo. */
        if (adapter->dqo_qpl) {
            adapter->tx_pages_per_qpl = gve_dqo_tx_qpl_pages(adapter->tx_desc_cnt);
            adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
        }

        /* GQI: the RX descriptor ring and the data ring share one mask
         * (rx_desc_cnt - 1), so the ring can never be larger than the number
         * of data slots the device provides; DQO rings are sized by
         * rx_queue_entries alone. */
        if (!adapter->dqo && adapter->rx_data_slot_cnt &&
            adapter->rx_desc_cnt > adapter->rx_data_slot_cnt) {
            adapter->rx_desc_cnt     = adapter->rx_data_slot_cnt;
            adapter->rx_desc_cnt_dev = adapter->rx_desc_cnt;
        }

        sstring fmt =
            adapter->dqo ? (adapter->dqo_qpl ? ss("DQO-QPL") : ss("DQO-RDA")) :
            adapter->raw_addressing ? ss("GQI-RDA") : ss("GQI-QPL");
        rprintf("GVE: MAC %02x:%02x:%02x:%02x:%02x:%02x MTU %d "
                "TX-desc %d RX-desc %d format %s\n",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                adapter->mtu, adapter->tx_desc_cnt, adapter->rx_desc_cnt, fmt);
    }
    /* Freed right after the command, a timeout included, as Linux does (see
     * gve_adminq_release). */
    gve_dma_free(adapter, desc, PAGESIZE);
    return success;
}

boolean gve_cfg_device_resources(gve adapter)
{
    u32 nq = adapter->num_queues;
    u32 nirq = GVE_IRQ_DB_COUNT(nq);

    /* Zero both arrays: the device populates them, but the driver reads
     * event counters on the first TX/RX cleanup and irq doorbell indices
     * when arming DQO interrupts — start from 0 rather than heap garbage
     * (Linux gets this implicitly from dma_alloc_coherent). */
    u64 evt_cnt_size = MAX(adapter->num_event_counters * sizeof(u32),
                           PAGESIZE);
    adapter->event_counters = allocate_zero(adapter->contiguous, evt_cnt_size);
    if (adapter->event_counters == INVALID_ADDRESS)
        return false;

    u64 irq_db_size = sizeof(struct gve_irq_db) * nirq;
    adapter->irq_db_indices = allocate_zero(adapter->contiguous, irq_db_size);
    if (adapter->irq_db_indices == INVALID_ADDRESS)
        goto err_evt;

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES);
    cmd->cfg_dev_resources.counter_array =
        htobe64(physical_from_virtual(adapter->event_counters));
    cmd->cfg_dev_resources.irq_db_addr =
        htobe64(physical_from_virtual(adapter->irq_db_indices));
    cmd->cfg_dev_resources.num_counters =
        htobe32(adapter->num_event_counters);
    /* Only the notify blocks are counted (2*nq: TX then RX), not the
     * management block that follows them in the array: the device rejects
     * the command with INVALID_ARGUMENT when the management block is
     * included (seen on GCP gVNIC with 5 MSI-X vectors).  Linux passes
     * num_ntfy_blks the same way.  The array is still sized for the
     * management entry (nirq) and freed with that size. */
    cmd->cfg_dev_resources.num_irq_dbs   = htobe32(GVE_IRQ_DB_MGMT(nq));
    cmd->cfg_dev_resources.irq_db_stride =
        htobe32(sizeof(*adapter->irq_db_indices));
    cmd->cfg_dev_resources.ntfy_blk_msix_base_idx = htobe32(0);
    cmd->cfg_dev_resources.queue_format =
        adapter->dqo ? (adapter->dqo_qpl ? GVE_DQO_QPL_FORMAT : GVE_DQO_RDA_FORMAT) :
        adapter->raw_addressing ? GVE_GQI_RDA_FORMAT : GVE_GQI_QPL_FORMAT;

    rprintf("GVE-HW: cfg_dev_resources: counters %d irq_dbs %d stride %d msix_base 0 format %d nq %d\n",
            adapter->num_event_counters, nirq, (int)sizeof(*adapter->irq_db_indices),
            (int)be32toh(cmd->cfg_dev_resources.queue_format), nq);
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    if (success)
        return true;

    gve_dma_free(adapter, adapter->irq_db_indices, irq_db_size);
    adapter->irq_db_indices = NULL;
  err_evt:
    gve_dma_free(adapter, adapter->event_counters, evt_cnt_size);
    adapter->event_counters = NULL;
    return false;
}

/*
 * gve_dma_free — free memory the device was given (queue resources, rings,
 * page lists, command buffers, the interrupt doorbell array and the event
 * counters).
 *
 * Normally an immediate free.  Deferral needs both dma_defer and a dead
 * admin queue (an admin command timed out): dma_defer is set from the start
 * of a reset to its last release of the admin queue (rebuild phase
 * included), and for the whole of gve_setup and gve_init, so that every
 * failure path there releases the admin queue before it frees.  Then the
 * device may still be reading or writing this memory, and nothing but
 * the release of the admin queue (PFN 0, acknowledged) stops it: the block
 * is then recorded on a list and gve_dma_deferred_done frees it after that
 * release, or leaks it if the device never lets go.  (Linux frees the rings
 * only after the device has been reset, for the same reason.)
 *
 * The list is out of band: one node per block, allocated from the general
 * heap.  The block itself is never written to (the device may be writing
 * there) and a leaked block is never read.  If no node can be allocated the
 * block is leaked.
 *
 * Packet buffers (pbufs) the device may still read or write (posted RX
 * buffers of DQO-RDA, TX packets in flight) are deferred too, by
 * gve_dma_defer_pbufs: one node per ring, which holds a copy of the ring's
 * non-NULL pbuf pointers (a node per pbuf would be up to 32768 nodes for 16
 * queue pairs of 1024 descriptors).  After an acknowledged release each is
 * pbuf_free'd exactly once; if the device never lets go, or no node or
 * array can be allocated, the pbufs are leaked.
 */
struct gve_dma_deferred {
    struct gve_dma_deferred *next;
    void *p;            /* the block, or an array of struct pbuf pointers */
    bytes size;         /* bytes of the block, or number of pbufs */
    boolean pbufs;
};

void gve_dma_free(gve adapter, void *p, bytes size)
{
    if (gve_dma_deferring(adapter)) {
        struct gve_dma_deferred *n =
            allocate(adapter->general, sizeof(*n));
        if (n != INVALID_ADDRESS) {
            n->p = p;
            n->size = size;
            n->pbufs = false;
            n->next = adapter->dma_deferred;
            adapter->dma_deferred = n;
        }
        return;
    }
    deallocate(adapter->contiguous, p, size);
}

/* Defer the non-NULL pbufs of one ring (see gve_dma_free): one node holding
 * a copy of the pointers; if the array or the node cannot be allocated the
 * pbufs are leaked. */
void gve_dma_defer_pbufs(gve adapter, struct pbuf **pbufs, u32 n)
{
    u32 cnt = 0;
    for (u32 i = 0; i < n; i++)
        if (pbufs[i])
            cnt++;
    if (!cnt)
        return;
    struct pbuf **arr = allocate(adapter->general, cnt * sizeof(*arr));
    if (arr == INVALID_ADDRESS)
        return;                          /* leak */
    struct gve_dma_deferred *node = allocate(adapter->general, sizeof(*node));
    if (node == INVALID_ADDRESS) {
        deallocate(adapter->general, arr, cnt * sizeof(*arr));
        return;                          /* leak */
    }
    u32 k = 0;
    for (u32 i = 0; i < n; i++)
        if (pbufs[i])
            arr[k++] = pbufs[i];
    node->p = arr;
    node->size = cnt;
    node->pbufs = true;
    node->next = adapter->dma_deferred;
    adapter->dma_deferred = node;
}

static void gve_pbuf_node_done(gve adapter, struct gve_dma_deferred *n,
                               boolean released)
{
    struct pbuf **arr = n->p;
    if (released)
        for (bytes i = 0; i < n->size; i++)
            pbuf_free(arr[i]);
    deallocate(adapter->general, arr, n->size * sizeof(*arr));
}

/* Free the recorded blocks after the admin queue was released (released is
 * true), or leak them (the device never let go).  The pbufs on the list
 * (the arrays of gve_dma_defer_pbufs) are pbuf_free'd once when released and
 * leaked otherwise.  The nodes and the pbuf arrays, which are ours alone, are
 * walked and freed in both cases. */
void gve_dma_deferred_done(gve adapter, boolean released)
{
    struct gve_dma_deferred *n = adapter->dma_deferred;
    adapter->dma_deferred = NULL;
    while (n) {
        struct gve_dma_deferred *next = n->next;
        if (n->pbufs)
            gve_pbuf_node_done(adapter, n, released);
        else if (released)
            deallocate(adapter->contiguous, n->p, n->size);
        deallocate(adapter->general, n, sizeof(*n));
        n = next;
    }
}

void gve_free_device_resources(gve adapter)
{
    u32 nq = adapter->num_queues;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES);
    gve_adminq_execute_cmd(adapter, cmd);
    gve_dma_free(adapter, adapter->irq_db_indices,
               sizeof(struct gve_irq_db) * GVE_IRQ_DB_COUNT(nq));
    adapter->irq_db_indices = NULL;
    gve_dma_free(adapter, adapter->event_counters,
               MAX(adapter->num_event_counters * sizeof(u32), PAGESIZE));
    adapter->event_counters = NULL;
}

/*
 * gve_get_ptype_map_dqo — fetch the packet-type map (DQO only).
 *
 * The device requires the driver to issue GET_PTYPE_MAP for DQO queue
 * formats (the official Google driver does this at init and aborts on
 * failure).  We compute checksums in software and do not consume the map,
 * so we issue the command only to satisfy the device and discard the
 * result.
 */
boolean gve_get_ptype_map_dqo(gve adapter)
{
    void *ptype_map = allocate(adapter->contiguous, PAGESIZE);
    if (ptype_map == INVALID_ADDRESS)
        return false;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_GET_PTYPE_MAP);
    cmd->get_ptype_map.ptype_map_len  = htobe64(GVE_PTYPE_MAP_SIZE);
    cmd->get_ptype_map.ptype_map_addr =
        htobe64(physical_from_virtual(ptype_map));
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    gve_dma_free(adapter, ptype_map, PAGESIZE);
    return success;
}

/*
 * gve_configure_rss — program the RSS Toeplitz key and indirection table.
 *
 * The key is random per boot (defends against hash-flooding: with the
 * device-default key the flow->queue mapping may be predictable); the LUT
 * spreads flows round-robin over the RX queues.  Static configuration, set
 * at init and re-applied on reset; there is no runtime consumer that would
 * rewrite it (no ethtool on nanos).  Best-effort: when the device does not
 * offer the RSS_CONFIG option this is a no-op and RX steering stays on the
 * (undocumented) device default, the pre-RSS behavior.
 */
boolean gve_configure_rss(gve adapter)
{
    if (!adapter->rss_supported)
        return true;

    /* hwtest: variant cycle (root tuple gve_debug_rss_cycle) */
    u64 cyc = 0;
    tuple root = get_root_tuple();
    if (root)
        get_u64(root, sym_this("gve_debug_rss_cycle"), &cyc);
    u32 var = cyc ? (adapter->hw_rss_seq % 9) : 0;
    adapter->hw_rss_seq++;
    u16 ksz = GVE_RSS_KEY_SIZE, lsz = GVE_RSS_INDIR_SIZE;
    u16 types = GVE_RSS_HASH_TYPES;
    boolean sep = false, nokey = false, nolut = false;
    u32 lutmode = 0;
    u8 alg = GVE_RSS_HASH_ALG_TOEPLITZ;
    switch (var) {
    case 1: lutmode = 11; break;   /* all 2 */
    case 2: lutmode = 12; break;   /* all 3 */
    case 3: lutmode = 13; break;   /* i % 3 */
    case 4: lutmode = 14; break;   /* all 1 */
    case 5: nolut = true; break;
    case 6: lutmode = 16; break;   /* 3 - i % 4 */
    case 7: lutmode = 17; break;   /* 2 + i % 2 */
    case 8: lutmode = 18; break;   /* first 4 entries 0..3, rest 0 */
    }
    if (ksz > 512 || lsz > 512 || !ksz || !lsz) {
        ksz = GVE_RSS_KEY_SIZE;
        lsz = GVE_RSS_INDIR_SIZE;
    }

    /* One page holds the key followed by the be32 LUT (sep: own pages). */
    u8 *key = allocate_zero(adapter->contiguous, 2 * PAGESIZE);
    if (key == INVALID_ADDRESS)
        return false;
    u32 *lut = sep ? (u32 *)(key + PAGESIZE) : (u32 *)(key + ksz);

    for (int i = 0; i < ksz; i += sizeof(u64)) {
        u64 r = random_u64();
        runtime_memcpy(key + i, &r, MIN(sizeof(r), (u64)(ksz - i)));
    }
    for (int i = 0; i < lsz; i++)
        lut[i] = htobe32(lutmode == 0 ? i % adapter->num_queues :
                         lutmode == 11 ? 2 : lutmode == 12 ? 3 :
                         lutmode == 13 ? i % 3 : lutmode == 14 ? 1 :
                         lutmode == 16 ? 3 - i % 4 : lutmode == 17 ? 2 + i % 2 :
                         i < 4 ? i : 0);

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CONFIGURE_RSS);
    cmd->configure_rss.hash_types    = htobe16(types);
    cmd->configure_rss.hash_alg      = alg;
    cmd->configure_rss.hash_key_size = htobe16(nokey ? 0 : ksz);
    cmd->configure_rss.hash_lut_size = htobe16(nolut ? 0 : lsz);
    cmd->configure_rss.hash_key_addr = htobe64(nokey ? 0 : physical_from_virtual(key));
    cmd->configure_rss.hash_lut_addr = htobe64(nolut ? 0 : physical_from_virtual(lut));
    rprintf("GVE-HW: rss: variant %d seq %d sent key %d lut %d types 0x%x alg %d "
            "key_pa 0x%lx lut_pa 0x%lx (device option: mask 0x%x key %d lut %d, "
            "nq %d)\n", var, adapter->hw_rss_seq - 1,
            (int)be16toh(cmd->configure_rss.hash_key_size),
            (int)be16toh(cmd->configure_rss.hash_lut_size), (u32)types,
            GVE_RSS_HASH_ALG_TOEPLITZ, be64toh(cmd->configure_rss.hash_key_addr),
            be64toh(cmd->configure_rss.hash_lut_addr), adapter->hw_rss_mask,
            adapter->hw_rss_key_size, adapter->hw_rss_lut_size,
            adapter->num_queues);
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    rprintf("GVE-HW: rss: variant %d result %d\n", var, success);
    gve_dma_free(adapter, key, 2 * PAGESIZE);
    return success;
}

/* ------------------------------------------------------------------ */
/* QPL management                                                       */
/* ------------------------------------------------------------------ */

/* Run one command of the queue setup (REGISTER_PAGE_LIST, CREATE_TX_QUEUE,
 * CREATE_RX_QUEUE).  A device that answers with an error status is not short
 * of memory here: smaller rings would be refused the same way, so the
 * refusal is logged with its opcode and status and recorded in setup_dev_err
 * for gve_setup_queues, which then does not retry.  A command that timed out
 * (adminq_running cleared by the wait) or was never sent is not recorded. */
static boolean gve_setup_cmd(gve adapter, struct gve_adminq_command *cmd)
{
    if (gve_adminq_execute_cmd(adapter, cmd))
        return true;
    if (adapter->adminq_running) {
        adapter->setup_dev_err = true;
        msg_err("GVE: queue setup: admin command %u refused by the device, "
                "status 0x%x", be32toh(cmd->opcode), be32toh(cmd->status));
    }
    return false;
}

/* Register a page list with the device.  The pages are the num_pages pages
 * from base, or, when chunks is given, the pages of a chunked list (see
 * gve_qpl_chunks_alloc).  The list of addresses is a temporary block. */
static boolean gve_register_qpl(gve adapter, u32 num_pages, u32 id,
                                void *base, void **chunks)
{
    u64 *page_list = allocate(adapter->contiguous,
                              num_pages * sizeof(*page_list));
    if (page_list == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_register_qpl page_list", id,
                          num_pages * sizeof(*page_list));
        return false;
    }
    for (u32 page = 0; page < num_pages; page++) {
        void *va = chunks ?
            (u8 *)chunks[page / GVE_QPL_CHUNK_PAGES] +
                (u64)(page % GVE_QPL_CHUNK_PAGES) * PAGESIZE :
            (u8 *)base + (u64)page * PAGESIZE;
        page_list[page] = htobe64(physical_from_virtual(va));
    }
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_REGISTER_PAGE_LIST);
    cmd->register_page_list.page_list_id           = htobe32(id);
    cmd->register_page_list.num_pages               = htobe32(num_pages);
    cmd->register_page_list.page_address_list_addr =
        htobe64(physical_from_virtual(page_list));
    cmd->register_page_list.page_size               = htobe64(PAGESIZE);
    boolean success = gve_setup_cmd(adapter, cmd);
    gve_dma_free(adapter, page_list,
               num_pages * sizeof(*page_list));
    return success;
}

/* One physically and virtually contiguous block: the TX bounce area (copied
 * into at any offset) and the DQO page lists (addressed by one base address)
 * need that, and stay within what the contiguous heap serves. */
static void *gve_create_qpl(gve adapter, u16 num_pages, u32 id)
{
    void *qpl_base = allocate(adapter->contiguous,
                              num_pages * PAGESIZE);
    if (qpl_base == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_qpl qpl_base", id, num_pages * PAGESIZE);
        return qpl_base;
    }
    if (gve_register_qpl(adapter, num_pages, id, qpl_base, NULL))
        return qpl_base;
    GVE_HW_ALLOC_FAIL("gve_create_qpl register_page_list", id,
                      num_pages * PAGESIZE);
    gve_dma_free(adapter, qpl_base, num_pages * PAGESIZE);
    return INVALID_ADDRESS;
}

/* Chunked page memory for the GQI RX pages, no block above
 * GVE_QPL_CHUNK_BYTES (see there).  Each chunk is physically contiguous, so
 * the pages of a chunk are at consecutive physical addresses; the page list
 * the device receives is an array of addresses and does not care about the
 * order of the chunks.  The chunk array is a driver structure, from the
 * general heap; it is not given to the device. */
static u32 gve_qpl_nchunks(u32 num_pages)
{
    return (num_pages + GVE_QPL_CHUNK_PAGES - 1) / GVE_QPL_CHUNK_PAGES;
}

static bytes gve_qpl_chunk_bytes(u32 num_pages, u32 chunk)
{
    return (bytes)MIN(num_pages - chunk * GVE_QPL_CHUNK_PAGES,
                      (u32)GVE_QPL_CHUNK_PAGES) * PAGESIZE;
}

static void **gve_qpl_chunks_alloc(gve adapter, u32 num_pages)
{
    u32 n = gve_qpl_nchunks(num_pages);
    void **chunks = allocate(adapter->general, n * sizeof(*chunks));
    if (chunks == INVALID_ADDRESS)
        return chunks;
    for (u32 c = 0; c < n; c++) {
        chunks[c] = allocate(adapter->contiguous,
                             gve_qpl_chunk_bytes(num_pages, c));
        if (chunks[c] == INVALID_ADDRESS) {
            rprintf("GVE-HW: alloc fail: rx chunk size %ld chunk %d of %d\n",
                    (u64)gve_qpl_chunk_bytes(num_pages, c), c, n);
            /* never given to the device: freed at once */
            while (c--)
                deallocate(adapter->contiguous, chunks[c],
                           gve_qpl_chunk_bytes(num_pages, c));
            deallocate(adapter->general, chunks, n * sizeof(*chunks));
            return INVALID_ADDRESS;
        }
    }
    return chunks;
}

/* Free the chunks (after the device was given them: deferred like any block
 * the device may still use, see gve_dma_free) and the chunk array. */
static void gve_qpl_chunks_free(gve adapter, void **chunks, u32 num_pages)
{
    u32 n = gve_qpl_nchunks(num_pages);
    for (u32 c = 0; c < n; c++)
        gve_dma_free(adapter, chunks[c], gve_qpl_chunk_bytes(num_pages, c));
    deallocate(adapter->general, chunks, n * sizeof(*chunks));
}

static void **gve_create_qpl_chunked(gve adapter, u32 num_pages, u32 id)
{
    void **chunks = gve_qpl_chunks_alloc(adapter, num_pages);
    if (chunks == INVALID_ADDRESS)
        return chunks;
    if (gve_register_qpl(adapter, num_pages, id, NULL, chunks))
        return chunks;
    gve_qpl_chunks_free(adapter, chunks, num_pages);
    return INVALID_ADDRESS;
}

/* Revoke the device's access to a page list without releasing the pages.
 * Split out of gve_destroy_qpl because the RX teardown must always
 * unregister, but may have to keep the memory (see gve_destroy_rx_queue). */
static void gve_unregister_qpl(gve adapter, u32 id)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_UNREGISTER_PAGE_LIST);
    cmd->unregister_page_list.page_list_id = htobe32(id);
    gve_adminq_execute_cmd(adapter, cmd);
}

static void gve_destroy_qpl(gve adapter, void *qpl_base,
                             u16 num_pages, u32 id)
{
    /* hwtest: teardown variants 1 and 4 defer the unregisters until all
     * queues are destroyed (Linux order) */
    if ((adapter->hw_td_variant == 1 || adapter->hw_td_variant == 4 ||
         (adapter->hw_td_variant == 6 && adapter->hw_td_defer)) &&
        adapter->hw_def_n < 16) {
        u32 n = adapter->hw_def_n++;
        adapter->hw_def_id[n] = id;
        adapter->hw_def_base[n] = qpl_base;
        adapter->hw_def_size[n] = (u64)num_pages * PAGESIZE;
        return;
    }
    if (adapter->hw_td_variant == 2)
        kernel_delay(milliseconds(30));
    gve_unregister_qpl(adapter, id);
    gve_dma_free(adapter, qpl_base, num_pages * PAGESIZE);
}

static void gve_hw_flush_unregisters(gve adapter)
{
    /* ascending id order */
    for (u32 i = 1; i < adapter->hw_def_n; i++)
        for (u32 j = i; j > 0 && adapter->hw_def_id[j - 1] > adapter->hw_def_id[j]; j--) {
            u32 ti = adapter->hw_def_id[j]; adapter->hw_def_id[j] = adapter->hw_def_id[j - 1]; adapter->hw_def_id[j - 1] = ti;
            void *tb = adapter->hw_def_base[j]; adapter->hw_def_base[j] = adapter->hw_def_base[j - 1]; adapter->hw_def_base[j - 1] = tb;
            u64 ts = adapter->hw_def_size[j]; adapter->hw_def_size[j] = adapter->hw_def_size[j - 1]; adapter->hw_def_size[j - 1] = ts;
        }
    for (u32 i = 0; i < adapter->hw_def_n; i++) {
        gve_unregister_qpl(adapter, adapter->hw_def_id[i]);
        gve_dma_free(adapter, adapter->hw_def_base[i], adapter->hw_def_size[i]);
    }
    adapter->hw_def_n = 0;
}

/* ------------------------------------------------------------------ */
/* Queue create / destroy                                               */
/* ------------------------------------------------------------------ */

/*
 * QPL ID assignment (QPL mode only):
 *   TX queue i  -> QPL id = i
 *   RX queue i  -> QPL id = num_queues + i
 *
 * ntfy_id (= IRQ DB slot index) follows GVE_IRQ_DB_TX/RX macros:
 *   TX ntfy_id = i
 *   RX ntfy_id = num_queues + i
 */

static boolean gve_create_tx_queue(gve adapter, gve_tx_queue tx,
                                    u32 index)
{
    boolean rda = adapter->raw_addressing;

    if (rda) {
        tx->qpl_base = NULL;
        tx->pending  = allocate(adapter->general,
                                adapter->tx_desc_cnt * sizeof(*tx->pending));
        if (tx->pending == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue tx->pending", index, adapter->tx_desc_cnt * sizeof(*tx->pending));
            return false;
        }
        zero(tx->pending, adapter->tx_desc_cnt * sizeof(*tx->pending));
    } else {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl,
                                      index);
        if (tx->qpl_base == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue tx->qpl_base", index, adapter->tx_pages_per_qpl * PAGESIZE);
            return false;
        }
        tx->qpl_allocated = allocate(adapter->general,
                                     adapter->tx_desc_cnt *
                                     sizeof(*tx->qpl_allocated));
        if (tx->qpl_allocated == INVALID_ADDRESS) {
            gve_destroy_qpl(adapter, tx->qpl_base,
                            adapter->tx_pages_per_qpl, index);
            return false;
        }
    }

    tx->desc = allocate(adapter->contiguous,
                        adapter->tx_desc_cnt * sizeof(*tx->desc));
    if (tx->desc == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue tx->desc", index, adapter->tx_desc_cnt * sizeof(*tx->desc));
        goto err_after_mode_alloc;
    }

    tx->q_res = allocate(adapter->contiguous, sizeof(*tx->q_res));
    if (tx->q_res == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue tx->q_res", index, sizeof(*tx->q_res));
        goto err_after_desc;
    }

    tx->tx_timestamps = allocate(adapter->general,
                                  adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
    if (tx->tx_timestamps == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue tx->tx_timestamps", index, adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
        goto err_after_q_res;
    }
    zero(tx->tx_timestamps, adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));

    /* The software ring outlives the queue: see gve_destroy_tx_queue.  Freed
     * only by gve_free_tx_rings (failed gve_setup); after a failed reset it
     * is kept, a bounded leak in a dead adapter. */
    if (!tx->br) {
        queue br = allocate_queue(adapter->general, GVE_BUF_RING_SIZE);
        if (br == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue br", index, adapter->tx_desc_cnt * sizeof(*br));
            goto err_after_timestamps;
        }
        tx->br = br;
    }

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_TX_QUEUE);
    cmd->create_tx_queue.queue_id             = htobe32(index);
    cmd->create_tx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(tx->q_res));
    cmd->create_tx_queue.tx_ring_addr         =
        htobe64(physical_from_virtual(tx->desc));
    cmd->create_tx_queue.queue_page_list_id   =
        htobe32(rda ? GVE_RAW_ADDRESSING_QPL_ID : index);
    cmd->create_tx_queue.ntfy_id              =
        htobe32(GVE_IRQ_DB_TX(adapter->num_queues, index));
    cmd->create_tx_queue.tx_ring_size         =
        htobe16(adapter->tx_desc_cnt);

    if (!gve_setup_cmd(adapter, cmd)) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue admin cmd", index, 0);
        goto err_after_br;
    }

    tx->mask            = adapter->tx_desc_cnt - 1;
    tx->head = tx->tail = 0;
    if (!rda) {
        tx->qpl_head = 0;
        tx->qpl_used = 0;
        tx->qpl_size = adapter->tx_pages_per_qpl * PAGESIZE;
    }
    tx->adapter           = adapter;
    tx->stuck             = false;
    tx->running           = true;
    tx->event_counter_idx = be32toh(tx->q_res->counter_index);
    tx->db_idx            = be32toh(tx->q_res->db_index);
    zero(&tx->tx_stats, sizeof(tx->tx_stats));
    /* The TX notify block is masked at turnup (gve_turnup_irqs), with the
     * rest of the interrupt-state bring-up: no TX events can exist before
     * the netif is up, so nothing is lost by masking late. */
    gve_tx_init_gqi(tx);
    return true;

  err_after_br:
  err_after_timestamps:
    deallocate(adapter->general, tx->tx_timestamps,
               adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
  err_after_q_res:
    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
  err_after_desc:
    gve_dma_free(adapter, tx->desc,
               adapter->tx_desc_cnt * sizeof(*tx->desc));
  err_after_mode_alloc:
    if (rda) {
        deallocate(adapter->general, tx->pending,
                   adapter->tx_desc_cnt * sizeof(*tx->pending));
    } else {
        deallocate(adapter->general, tx->qpl_allocated,
                   adapter->tx_desc_cnt * sizeof(*tx->qpl_allocated));
        gve_destroy_qpl(adapter, tx->qpl_base,
                        adapter->tx_pages_per_qpl, index);
    }
    return false;
}

static void gve_destroy_tx_queue(gve adapter, gve_tx_queue tx,
                                  u32 index)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DESTROY_TX_QUEUE);
    cmd->destroy_tx_queue.queue_id = htobe32(index);
    gve_adminq_execute_cmd(adapter, cmd);

    /* Hold ring_mtx to exclude any in-progress gve_tx_start_xmit_gqi BH
     * running on another CPU.  NETIF_FLAG_UP has been cleared by gve_reset
     * before we reach here, so no new xmit BH will enqueue after this
     * point; any already running will complete and release the lock. */
    spin_lock(&tx->ring_mtx);

    /* Drain software TX queue: free any pbufs not yet sent. */
    struct pbuf *p;
    while ((p = dequeue(tx->br)) != INVALID_ADDRESS)
        pbuf_free(p);
    /* tx->br stays allocated (and non-NULL) for the adapter's lifetime:
     * lwIP has no big lock, so a sender on another CPU that passed
     * gve_netif_up() just before the reset can still enqueue on it.  Its
     * packet waits in the ring (the drain returns while ONGOING_RESET is
     * set) and gve_reset kicks every queue with a non-empty ring once it has
     * cleared ONGOING_RESET, so it is sent even if no further send follows.
     * The ring is created once, by the first queue create; gve_setup frees
     * it on a failed setup (gve_free_tx_rings), where no sender can reach it.
     * After a failed reset it stays, with whatever it holds: a bounded leak
     * (at most GVE_BUF_RING_SIZE pbufs per queue) in a dead adapter. */

    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
    tx->q_res = NULL;
    deallocate(adapter->general, tx->tx_timestamps,
               adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
    tx->tx_timestamps = NULL;
    gve_dma_free(adapter, tx->desc,
               adapter->tx_desc_cnt * sizeof(*tx->desc));
    tx->desc = NULL;
    if (adapter->raw_addressing) {
        /* If the device may still read the packets (dead admin queue during
         * a reset or setup), they are deferred until the release (see
         * gve_dma_free). */
        if (gve_dma_deferring(adapter))
            gve_dma_defer_pbufs(adapter, tx->pending, tx->mask + 1);
        else
            for (u32 i = 0; i <= tx->mask; i++)
                if (tx->pending[i])
                    pbuf_free(tx->pending[i]);
        deallocate(adapter->general, tx->pending,
                   adapter->tx_desc_cnt * sizeof(*tx->pending));
        tx->pending = NULL;
    } else {
        deallocate(adapter->general, tx->qpl_allocated,
                   adapter->tx_desc_cnt * sizeof(*tx->qpl_allocated));
        tx->qpl_allocated = NULL;
        gve_destroy_qpl(adapter, tx->qpl_base,
                        adapter->tx_pages_per_qpl, index);
        tx->qpl_base = NULL;
    }

    spin_unlock(&tx->ring_mtx);
}

static boolean gve_create_rx_queue(gve adapter, gve_rx_queue rx,
                                    u32 index)
{
    boolean rda = adapter->raw_addressing;
    u16 num_pages = adapter->rx_data_slot_cnt;
    u32 nq = adapter->num_queues;
    u32 qpl_id;

    if (rda) {
        rx->qpl_chunks = gve_qpl_chunks_alloc(adapter, num_pages);
        qpl_id = GVE_RAW_ADDRESSING_QPL_ID;
    } else {
        qpl_id = nq + index;
        rx->qpl_chunks = gve_create_qpl_chunked(adapter, num_pages, qpl_id);
    }
    if (rx->qpl_chunks == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue rx->qpl_chunks", index,
                          num_pages * PAGESIZE);
        rx->qpl_chunks = NULL;
        return false;
    }
    rx->rda = rda;

    rx->qpl_available = rx->qpl_count = num_pages;

    rx->pbufs = allocate(adapter->general,
                         rx->qpl_count * sizeof(*rx->pbufs));
    if (rx->pbufs == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue rx->pbufs", index, rx->qpl_count * sizeof(*rx->pbufs));
        goto err_after_qpl;
    }

    rx->desc = allocate(adapter->contiguous,
                        adapter->rx_desc_cnt * sizeof(*rx->desc));
    if (rx->desc == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue rx->desc", index, adapter->rx_desc_cnt * sizeof(*rx->desc));
        goto err_after_pbufs;
    }

    /* The completion-descriptor ring (rx->desc, rx_desc_cnt entries) and the
     * data ring (rx->data, rx_data_slot_cnt entries) are both indexed with
     * rx->mask (= rx_desc_cnt - 1) in the hot path.  This relies on the
     * GQI invariant rx_queue_entries == rx_pages_per_qpl: GVE reports equal
     * values for both, so the single mask is valid for both rings.  If a
     * device ever reported rx_data_slot_cnt < rx_desc_cnt, rx->data would be
     * indexed out of bounds. */
    rx->data = allocate(adapter->contiguous,
                        adapter->rx_data_slot_cnt * sizeof(*rx->data));
    if (rx->data == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue rx->data", index, adapter->rx_data_slot_cnt * sizeof(*rx->data));
        goto err_after_desc;
    }

    rx->q_res = allocate(adapter->contiguous, sizeof(*rx->q_res));
    if (rx->q_res == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue rx->q_res", index, sizeof(*rx->q_res));
        goto err_after_data;
    }

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_RX_QUEUE);
    cmd->create_rx_queue.queue_id =
        cmd->create_rx_queue.index = htobe32(index);
    cmd->create_rx_queue.ntfy_id  = htobe32(GVE_IRQ_DB_RX(nq, index));
    cmd->create_rx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(rx->q_res));
    cmd->create_rx_queue.rx_desc_ring_addr =
        htobe64(physical_from_virtual(rx->desc));
    cmd->create_rx_queue.rx_data_ring_addr =
        htobe64(physical_from_virtual(rx->data));
    cmd->create_rx_queue.queue_page_list_id  = htobe32(qpl_id);
    cmd->create_rx_queue.rx_ring_size        = htobe16(adapter->rx_desc_cnt);
    cmd->create_rx_queue.packet_buffer_size  = htobe16(PAGESIZE / 2);
    /* rx_buff_ring_size stays 0 for GQI: both the HW-proven original driver
     * and the official driver set it only for DQO queues. */

    if (!gve_setup_cmd(adapter, cmd)) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue admin cmd", index, 0);
        goto err_after_q_res;
    }

    rx->mask = adapter->rx_desc_cnt - 1;
    rx->head = rx->tail = 0;
    rx->qpl_head = 0;
    for (u32 i = 0; i < rx->qpl_count; i++) {
        struct pbuf *pb = &rx->pbufs[i];
        pb->next          = NULL;
        pb->type_internal = PBUF_REF;
        pb->flags         = 0;
        pb->ref           = 1;
        pb->if_idx        = NETIF_NO_INDEX;
    }
    rx->irq_db_index =
        &adapter->irq_db_indices[GVE_IRQ_DB_RX(nq, index)].index;
    rx->adapter = adapter;
    zero(&rx->rx_stats, sizeof(rx->rx_stats));

    /* Init closures and fill initial RX buffers (gve_datapath.c). */
    gve_rx_init(rx);
    rx->first_interrupt        = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue         = 0;
    rx->event_counter_idx      = be32toh(rx->q_res->counter_index);
    rx->db_idx                 = be32toh(rx->q_res->db_index);
    rx->idx                    = index;
    rx->ctx_head               = NULL;
    rx->drop_pkt               = false;
    gve_rx_fill(rx);
    return true;

  err_after_q_res:
    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
  err_after_data:
    gve_dma_free(adapter, rx->data,
               adapter->rx_data_slot_cnt * sizeof(*rx->data));
  err_after_desc:
    gve_dma_free(adapter, rx->desc,
               adapter->rx_desc_cnt * sizeof(*rx->desc));
  err_after_pbufs:
    deallocate(adapter->general, rx->pbufs,
               rx->qpl_count * sizeof(*rx->pbufs));
  err_after_qpl:
    if (!rda)
        gve_unregister_qpl(adapter, qpl_id);
    gve_qpl_chunks_free(adapter, rx->qpl_chunks, num_pages);
    rx->qpl_chunks = NULL;
    return false;
}

static void gve_destroy_rx_queue(gve adapter, gve_rx_queue rx,
                                  u32 index)
{
    u32 nq = adapter->num_queues;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DESTROY_RX_QUEUE);
    cmd->destroy_rx_queue.queue_id = htobe32(index);
    gve_adminq_execute_cmd(adapter, cmd);

    /* Deliberate: service_lock is held from here to the end of the destroy,
     * and the QPL unregister admin commands below poll with
     * kernel_delay.  Linux does this under the sleepable rtnl mutex; here it
     * is a spinlock held across the polling.  A concurrent RX service pass
     * on another CPU spins on this lock for the whole duration: normally a
     * few ms per command, about 10 s for the first command that times out
     * (the rest then fail at once), and that CPU's bottom-half queue is
     * blocked meanwhile.  Accepted because this only happens in reset and
     * teardown. */
    /* Exclude an RX service pass before freeing any ring or buffer memory. */
    spin_lock(&rx->service_lock);

    /* Free a partially-assembled multi-buffer packet, if any. */
    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    /* Wait for any in-flight RX pbufs held by lwIP to be released.
     * NETIF_FLAG_UP was cleared by gve_reset before this point; any
     * gve_rx_service BH that passed the UP check will complete its
     * current pass and exit on the next check.  Bound the wait: lwIP
     * may hold refs in a TCP receive buffer, but reset is more important
     * than a clean drain. */
    boolean held = false;
    for (u32 i = 0; i < rx->qpl_count; i++) {
        struct pbuf *pb = &rx->pbufs[i];
        for (int retries = 1000; pb->ref > 1 && retries > 0; retries--)
            read_barrier();
        if (pb->ref > 1)
            held = true;
    }

    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
    rx->q_res = NULL;
    gve_dma_free(adapter, rx->data,
               adapter->rx_data_slot_cnt * sizeof(*rx->data));
    rx->data = NULL;
    gve_dma_free(adapter, rx->desc,
               adapter->rx_desc_cnt * sizeof(*rx->desc));
    rx->desc = NULL;
    if (held) {
        /* The stack still owns at least one delivered zero-copy pbuf: the
         * pbuf struct itself lives in rx->pbufs and its payload in the QPL,
         * so releasing either would leave lwIP a dangling pointer (it will
         * still call pbuf_free on it).  Revoke the device's access and leak
         * both instead — bounded, one pool + page list per reset, and resets
         * are rare.  ENA never meets this case because its RX pbufs are
         * individual lwIP-heap allocations and its teardown frees only an
         * array of pointers (ena_free_rx_resources); the original
         * single-queue driver had no reset path at all. */
        msg_err("GVE: RX teardown: queue %d still has buffers held by the "
                "stack; leaking its pbuf pool and page list", index);
        if (!adapter->raw_addressing)
            gve_unregister_qpl(adapter, nq + index);
    } else {
        deallocate(adapter->general, rx->pbufs,
                   rx->qpl_count * sizeof(*rx->pbufs));
        if (!adapter->raw_addressing)
            gve_unregister_qpl(adapter, nq + index);
        gve_qpl_chunks_free(adapter, rx->qpl_chunks,
                            adapter->rx_data_slot_cnt);
    }
    rx->pbufs = NULL;
    rx->qpl_chunks = NULL;
    spin_unlock(&rx->service_lock);
}

/* ------------------------------------------------------------------ */
/* DQO queue create / destroy                                           */
/* ------------------------------------------------------------------ */

static boolean gve_create_tx_queue_dqo(gve adapter,
                                        gve_tx_dqo_queue tx, u32 index)
{
    u16 desc_cnt  = adapter->tx_desc_cnt;

    tx->desc = allocate(adapter->contiguous,
                        desc_cnt * sizeof(*tx->desc));
    if (tx->desc == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->desc", index, desc_cnt * sizeof(*tx->desc));
        return false;
    }

    tx->compl = allocate(adapter->contiguous,
                         desc_cnt * sizeof(*tx->compl));
    if (tx->compl == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->compl", index, desc_cnt * sizeof(*tx->compl));
        goto err_compl;
    }
    zero(tx->compl, desc_cnt * sizeof(*tx->compl));

    tx->pending = allocate(adapter->general,
                           desc_cnt * sizeof(*tx->pending));
    if (tx->pending == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->pending", index, desc_cnt * sizeof(*tx->pending));
        goto err_pending;
    }
    zero(tx->pending, desc_cnt * sizeof(*tx->pending));

    tx->seg_counts = allocate(adapter->general,
                              desc_cnt * sizeof(*tx->seg_counts));
    if (tx->seg_counts == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->seg_counts", index, desc_cnt * sizeof(*tx->seg_counts));
        goto err_seg_counts;
    }
    zero(tx->seg_counts, desc_cnt * sizeof(*tx->seg_counts));

    tx->miss_times = allocate(adapter->general,
                              desc_cnt * sizeof(*tx->miss_times));
    if (tx->miss_times == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->miss_times", index, desc_cnt * sizeof(*tx->miss_times));
        goto err_miss;
    }
    zero(tx->miss_times, desc_cnt * sizeof(*tx->miss_times));

    tx->q_res = allocate(adapter->contiguous, sizeof(*tx->q_res));
    if (tx->q_res == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->q_res", index, sizeof(*tx->q_res));
        goto err_q_res;
    }

    tx->tx_timestamps = allocate(adapter->general,
                                  desc_cnt * sizeof(*tx->tx_timestamps));
    if (tx->tx_timestamps == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->tx_timestamps", index, desc_cnt * sizeof(*tx->tx_timestamps));
        goto err_after_q_res;
    }
    zero(tx->tx_timestamps, desc_cnt * sizeof(*tx->tx_timestamps));

    /* The software ring outlives the queue: see gve_destroy_tx_queue_dqo.
     * Freed only by gve_free_tx_rings (failed gve_setup); after a failed
     * reset it is kept, a bounded leak in a dead adapter. */
    if (!tx->br) {
        queue br = allocate_queue(adapter->general, GVE_BUF_RING_SIZE);
        if (br == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo br", index, desc_cnt * sizeof(*br));
            goto err_timestamps;
        }
        tx->br = br;
    }

    tx->free_tags = allocate(adapter->general,
                             desc_cnt * sizeof(*tx->free_tags));
    if (tx->free_tags == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->free_tags", index, desc_cnt * sizeof(*tx->free_tags));
        goto err_br;
    }

    /* DQO-QPL: bounce buffers from a registered QPL (the device addresses
     * them by physical address, same as RDA, but requires the pages to be
     * registered).  Managed as a free-list of GVE_DQO_BUF_SIZE slots. */
    if (adapter->dqo_qpl) {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl, index);
        if (tx->qpl_base == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->qpl_base", index, adapter->tx_pages_per_qpl * PAGESIZE);
            goto err_free_tags;
        }
        tx->qpl_num_slots = (u32)adapter->tx_pages_per_qpl *
                            (PAGESIZE / GVE_DQO_BUF_SIZE);
        tx->qpl_slot_list = allocate(adapter->general,
                                     tx->qpl_num_slots *
                                     sizeof(*tx->qpl_slot_list));
        if (tx->qpl_slot_list == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->qpl_slot_list", index, tx->qpl_num_slots * sizeof(*tx->qpl_slot_list));
            goto err_qpl;
        }
        tx->tag_qpl_slots = allocate(adapter->general,
                                     desc_cnt * sizeof(*tx->tag_qpl_slots));
        if (tx->tag_qpl_slots == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->tag_qpl_slots", index, desc_cnt * sizeof(*tx->tag_qpl_slots));
            goto err_slot_list;
        }
        tx->tag_qpl_n = allocate(adapter->general,
                                 desc_cnt * sizeof(*tx->tag_qpl_n));
        if (tx->tag_qpl_n == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo tx->tag_qpl_n", index, desc_cnt * sizeof(*tx->tag_qpl_n));
            goto err_tag_slots;
        }
        zero(tx->tag_qpl_n, desc_cnt * sizeof(*tx->tag_qpl_n));
    }

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_TX_QUEUE);
    cmd->create_tx_queue.queue_id             = htobe32(index);
    cmd->create_tx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(tx->q_res));
    cmd->create_tx_queue.tx_ring_addr         =
        htobe64(physical_from_virtual(tx->desc));
    cmd->create_tx_queue.queue_page_list_id   =
        htobe32(adapter->dqo_qpl ? index : GVE_RAW_ADDRESSING_QPL_ID);
    cmd->create_tx_queue.ntfy_id              =
        htobe32(GVE_IRQ_DB_TX(adapter->num_queues, index));
    cmd->create_tx_queue.tx_ring_size         = htobe16(desc_cnt);
    cmd->create_tx_queue.tx_comp_ring_addr    =
        htobe64(physical_from_virtual(tx->compl));
    cmd->create_tx_queue.tx_comp_ring_size    = htobe16(desc_cnt);

    if (!gve_setup_cmd(adapter, cmd)) {
        GVE_HW_ALLOC_FAIL("gve_create_tx_queue_dqo admin cmd", index, 0);
        goto err_cmd;
    }

    tx->mask             = desc_cnt - 1;
    tx->head             = 0;
    tx->desc_tail        = 0;
    tx->compl_head       = 0;
    tx->expected_gen     = 1;  /* device writes gen=1 on first pass */
    tx->adapter          = adapter;
    tx->stuck            = false;
    tx->running          = true;
    tx->last_re_idx      = 0;
    tx->db_idx           = be32toh(tx->q_res->db_index);
    for (u16 i = 0; i < desc_cnt; i++)
        tx->free_tags[i] = i;
    tx->tags_ntu = 0;
    tx->tags_ntc = desc_cnt;   /* tag pool starts full */
    if (adapter->dqo_qpl) {
        tx->qpl_base_phys = physical_from_virtual(tx->qpl_base);
        for (u32 i = 0; i < tx->qpl_num_slots; i++)
            tx->qpl_slot_list[i] = (u16)i;
        tx->qpl_slot_head  = 0;
        tx->qpl_slot_tail  = 0;
        tx->qpl_free_slots = tx->qpl_num_slots;
    }
    zero(&tx->tx_stats, sizeof(tx->tx_stats));
    gve_tx_init_dqo(tx);
    return true;

  err_cmd:
    if (adapter->dqo_qpl)
        deallocate(adapter->general, tx->tag_qpl_n,
                   desc_cnt * sizeof(*tx->tag_qpl_n));
  err_tag_slots:
    if (adapter->dqo_qpl)
        deallocate(adapter->general, tx->tag_qpl_slots,
                   desc_cnt * sizeof(*tx->tag_qpl_slots));
  err_slot_list:
    if (adapter->dqo_qpl)
        deallocate(adapter->general, tx->qpl_slot_list,
                   tx->qpl_num_slots * sizeof(*tx->qpl_slot_list));
  err_qpl:
    if (adapter->dqo_qpl)
        gve_destroy_qpl(adapter, tx->qpl_base,
                        adapter->tx_pages_per_qpl, index);
  err_free_tags:
    deallocate(adapter->general, tx->free_tags,
               desc_cnt * sizeof(*tx->free_tags));
  err_br:
  err_timestamps:
    deallocate(adapter->general, tx->tx_timestamps,
               desc_cnt * sizeof(*tx->tx_timestamps));
  err_after_q_res:
    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
  err_q_res:
    deallocate(adapter->general, tx->miss_times,
               desc_cnt * sizeof(*tx->miss_times));
  err_miss:
    deallocate(adapter->general, tx->seg_counts,
               desc_cnt * sizeof(*tx->seg_counts));
  err_seg_counts:
    deallocate(adapter->general, tx->pending,
               desc_cnt * sizeof(*tx->pending));
  err_pending:
    gve_dma_free(adapter, tx->compl,
               desc_cnt * sizeof(*tx->compl));
  err_compl:
    gve_dma_free(adapter, tx->desc,
               desc_cnt * sizeof(*tx->desc));
    return false;
}

static void gve_destroy_tx_queue_dqo(gve adapter,
                                      gve_tx_dqo_queue tx, u32 index)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DESTROY_TX_QUEUE);
    cmd->destroy_tx_queue.queue_id = htobe32(index);
    gve_adminq_execute_cmd(adapter, cmd);

    /* Hold ring_mtx to exclude any in-progress gve_tx_start_xmit_dqo BH. */
    spin_lock(&tx->ring_mtx);

    /* Drain software TX queue: free any pbufs not yet sent. */
    struct pbuf *p;
    while ((p = dequeue(tx->br)) != INVALID_ADDRESS)
        pbuf_free(p);
    /* tx->br stays allocated (and non-NULL) for the adapter's lifetime:
     * lwIP has no big lock, so a sender on another CPU that passed
     * gve_netif_up() just before the reset can still enqueue on it.  Its
     * packet waits in the ring (the drain returns while ONGOING_RESET is
     * set) and gve_reset kicks every queue with a non-empty ring once it has
     * cleared ONGOING_RESET, so it is sent even if no further send follows.
     * The ring is created once, by the first queue create; gve_setup frees
     * it on a failed setup (gve_free_tx_rings), where no sender can reach it.
     * After a failed reset it stays, with whatever it holds: a bounded leak
     * (at most GVE_BUF_RING_SIZE pbufs per queue) in a dead adapter. */

    u16 desc_cnt = adapter->tx_desc_cnt;
    /* Free any in-flight pbufs (deferred until the release if the device
     * may still read them: see gve_dma_free).  The guard is not limited to
     * RDA: QPL formats keep copies and have no pending pbuf to defer. */
    if (gve_dma_deferring(adapter))
        gve_dma_defer_pbufs(adapter, tx->pending, tx->mask + 1);
    else
        for (u32 i = 0; i <= tx->mask; i++)
            if (tx->pending[i])
                pbuf_free(tx->pending[i]);
    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
    tx->q_res = NULL;
    deallocate(adapter->general,    tx->tx_timestamps,
               desc_cnt * sizeof(*tx->tx_timestamps));
    tx->tx_timestamps = NULL;
    deallocate(adapter->general,    tx->miss_times,
               desc_cnt * sizeof(*tx->miss_times));
    tx->miss_times = NULL;
    deallocate(adapter->general,    tx->seg_counts,
               desc_cnt * sizeof(*tx->seg_counts));
    tx->seg_counts = NULL;
    deallocate(adapter->general,    tx->pending,
               desc_cnt * sizeof(*tx->pending));
    tx->pending = NULL;
    gve_dma_free(adapter, tx->compl,
               desc_cnt * sizeof(*tx->compl));
    tx->compl = NULL;
    gve_dma_free(adapter, tx->desc,
               desc_cnt * sizeof(*tx->desc));
    tx->desc = NULL;
    deallocate(adapter->general, tx->free_tags,
               desc_cnt * sizeof(*tx->free_tags));
    tx->free_tags = NULL;
    if (adapter->dqo_qpl) {
        deallocate(adapter->general, tx->tag_qpl_n,
                   desc_cnt * sizeof(*tx->tag_qpl_n));
        tx->tag_qpl_n = NULL;
        deallocate(adapter->general, tx->tag_qpl_slots,
                   desc_cnt * sizeof(*tx->tag_qpl_slots));
        tx->tag_qpl_slots = NULL;
        deallocate(adapter->general, tx->qpl_slot_list,
                   tx->qpl_num_slots * sizeof(*tx->qpl_slot_list));
        tx->qpl_slot_list = NULL;
        gve_destroy_qpl(adapter, tx->qpl_base,
                        adapter->tx_pages_per_qpl, index);
        tx->qpl_base = NULL;
    }

    spin_unlock(&tx->ring_mtx);
}

static boolean gve_create_rx_queue_dqo(gve adapter,
                                        gve_rx_dqo_queue rx, u32 index)
{
    /* DQO ring sizes come from rx_queue_entries (rx_desc_cnt), matching the
     * official driver: rx_pages_per_qpl is a GQI-QPL descriptor field and may
     * be 0 on DQO devices.  Buffer ring and completion ring share this size
     * (Google sets rx_ring_size and rx_buff_ring_size both to rx_desc_cnt). */
    u32 num_bufs  = adapter->rx_desc_cnt;
    u32 nq        = adapter->num_queues;
    /* DQO-QPL: contiguous registered region of num_bufs buffers, GVE_DQO_BUF_SIZE
     * each (buf_id i lives at qpl_base + i*GVE_DQO_BUF_SIZE). */
    u32 qpl_pages = gve_dqo_rx_qpl_pages(num_bufs);

    rx->pbufs = allocate(adapter->general,
                         num_bufs * sizeof(*rx->pbufs));
    if (rx->pbufs == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->pbufs", index, num_bufs * sizeof(*rx->pbufs));
        return false;
    }
    zero(rx->pbufs, num_bufs * sizeof(*rx->pbufs));

    rx->free_ids = allocate(adapter->general,
                            num_bufs * sizeof(*rx->free_ids));
    if (rx->free_ids == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->free_ids", index, num_bufs * sizeof(*rx->free_ids));
        goto err_free_ids;
    }
    for (u32 i = 0; i < num_bufs; i++)
        rx->free_ids[i] = (u16)i;

    rx->buf_ring = allocate(adapter->contiguous,
                            num_bufs * sizeof(*rx->buf_ring));
    if (rx->buf_ring == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->buf_ring", index, num_bufs * sizeof(*rx->buf_ring));
        goto err_buf_ring;
    }
    zero(rx->buf_ring, num_bufs * sizeof(*rx->buf_ring));

    rx->compl_ring = allocate(adapter->contiguous,
                              num_bufs * sizeof(*rx->compl_ring));
    if (rx->compl_ring == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->compl_ring", index, num_bufs * sizeof(*rx->compl_ring));
        goto err_compl_ring;
    }
    zero(rx->compl_ring, num_bufs * sizeof(*rx->compl_ring));

    rx->q_res = allocate(adapter->contiguous, sizeof(*rx->q_res));
    if (rx->q_res == INVALID_ADDRESS) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->q_res", index, sizeof(*rx->q_res));
        goto err_q_res;
    }

    if (adapter->dqo_qpl) {
        rx->qpl_base = gve_create_qpl(adapter, qpl_pages, nq + index);
        if (rx->qpl_base == INVALID_ADDRESS) {
            GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo rx->qpl_base", index, qpl_pages * PAGESIZE);
            goto err_qpl;
        }
        rx->qpl_base_phys = physical_from_virtual(rx->qpl_base);
    }

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_RX_QUEUE);
    cmd->create_rx_queue.queue_id =
        cmd->create_rx_queue.index = htobe32(index);
    cmd->create_rx_queue.ntfy_id  = htobe32(GVE_IRQ_DB_RX(nq, index));
    cmd->create_rx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(rx->q_res));
    cmd->create_rx_queue.rx_desc_ring_addr =   /* completion ring */
        htobe64(physical_from_virtual(rx->compl_ring));
    cmd->create_rx_queue.rx_data_ring_addr =   /* buffer ring */
        htobe64(physical_from_virtual(rx->buf_ring));
    cmd->create_rx_queue.queue_page_list_id  =
        htobe32(adapter->dqo_qpl ? (nq + index) : GVE_RAW_ADDRESSING_QPL_ID);
    cmd->create_rx_queue.rx_ring_size        = htobe16(num_bufs);
    cmd->create_rx_queue.packet_buffer_size  = htobe16(GVE_DQO_BUF_SIZE);
    cmd->create_rx_queue.rx_buff_ring_size   = htobe16(num_bufs);

    if (!gve_setup_cmd(adapter, cmd)) {
        GVE_HW_ALLOC_FAIL("gve_create_rx_queue_dqo admin cmd", index, 0);
        goto err_cmd;
    }

    rx->mask          = num_bufs - 1;
    rx->num_bufs      = num_bufs;
    rx->buf_head      = 0;
    rx->compl_head    = 0;
    rx->expected_gen  = 1;
    rx->next_to_use   = 0;
    rx->next_to_clean = num_bufs;  /* free list starts full: all IDs available */
    rx->adapter       = adapter;
    rx->irq_db_index  =
        &adapter->irq_db_indices[GVE_IRQ_DB_RX(nq, index)].index;
    rx->db_idx        = be32toh(rx->q_res->db_index);
    zero(&rx->rx_stats, sizeof(rx->rx_stats));

    /* Init service closure and fill initial buffers (gve_dqo.c). */
    gve_rx_dqo_init(rx);
    rx->first_interrupt        = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue         = 0;
    rx->idx                    = index;
    rx->ctx_head               = NULL;
    rx->drop_pkt               = false;
    rx->db_head                = 0;
    gve_rx_dqo_fill(rx);
    /* The RX interrupt is NOT armed here: arming happens at turnup
     * (gve_turnup_irqs), once the netif is up — secondary CPUs run their
     * runloops before PCI probe on nanos, so an interrupt taken before the
     * netif is up would be serviced (and lost) immediately. */
    return true;

  err_cmd:
    if (adapter->dqo_qpl)
        gve_destroy_qpl(adapter, rx->qpl_base, qpl_pages, nq + index);
  err_qpl:
    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
  err_q_res:
    gve_dma_free(adapter, rx->compl_ring,
               num_bufs * sizeof(*rx->compl_ring));
  err_compl_ring:
    gve_dma_free(adapter, rx->buf_ring,
               num_bufs * sizeof(*rx->buf_ring));
  err_buf_ring:
    deallocate(adapter->general, rx->free_ids,
               num_bufs * sizeof(*rx->free_ids));
  err_free_ids:
    deallocate(adapter->general, rx->pbufs,
               num_bufs * sizeof(*rx->pbufs));
    return false;
}

static void gve_destroy_rx_queue_dqo(gve adapter,
                                      gve_rx_dqo_queue rx, u32 index)
{
    u32 num_bufs = rx->num_bufs;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DESTROY_RX_QUEUE);
    cmd->destroy_rx_queue.queue_id = htobe32(index);
    gve_adminq_execute_cmd(adapter, cmd);

    /* Deliberate: service_lock is held from here to the end of the destroy,
     * and the QPL unregister admin commands below poll with
     * kernel_delay.  Linux does this under the sleepable rtnl mutex; here it
     * is a spinlock held across the polling.  A concurrent RX service pass
     * on another CPU spins on this lock for the whole duration: normally a
     * few ms per command, about 10 s for the first command that times out
     * (the rest then fail at once), and that CPU's bottom-half queue is
     * blocked meanwhile.  Accepted because this only happens in reset and
     * teardown. */
    /* Exclude an RX service pass before freeing any ring or buffer memory. */
    spin_lock(&rx->service_lock);

    /* Free a partially-assembled multi-buffer packet, if any. */
    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    /* Free any pbufs still posted to the device.  NETIF_FLAG_UP was
     * cleared before teardown so no new completions arrive; each slot
     * is either NULL (already completed and returned) or holds the only
     * reference to the pbuf (the device's reference is gone).  Not when the
     * destroy command timed out during a reset or setup: the device may still
     * write into the buffers (DQO-RDA pbufs are the receive buffers), so they
     * are deferred until the admin queue is released (see gve_dma_free). */
    if (gve_dma_deferring(adapter))
        gve_dma_defer_pbufs(adapter, rx->pbufs, num_bufs);
    else
        for (u32 i = 0; i < num_bufs; i++)
            if (rx->pbufs[i])
                pbuf_free(rx->pbufs[i]);

    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
    rx->q_res = NULL;
    gve_dma_free(adapter, rx->compl_ring,
               num_bufs * sizeof(*rx->compl_ring));
    rx->compl_ring = NULL;
    gve_dma_free(adapter, rx->buf_ring,
               num_bufs * sizeof(*rx->buf_ring));
    rx->buf_ring = NULL;
    deallocate(adapter->general,    rx->free_ids,
               num_bufs * sizeof(*rx->free_ids));
    rx->free_ids = NULL;
    deallocate(adapter->general,    rx->pbufs,
               num_bufs * sizeof(*rx->pbufs));
    rx->pbufs = NULL;
    if (adapter->dqo_qpl) {
        u32 qpl_pages = gve_dqo_rx_qpl_pages(num_bufs);
        gve_destroy_qpl(adapter, rx->qpl_base, qpl_pages,
                        adapter->num_queues + index);
        rx->qpl_base = NULL;
    }
    spin_unlock(&rx->service_lock);
}

/* ------------------------------------------------------------------ */
/* Queue count negotiation and setup                                    */
/* ------------------------------------------------------------------ */

/*
 * gve_calc_num_queues: determine how many TX/RX queue pairs to create.
 *
 * Priority (lowest wins):
 *   1. GVE_MAX_IO_QUEUES compile-time cap
 *   2. Device-reported max TX / RX queues (register BAR)
 *   3. Available MSI-X vectors (2 per queue + 1 mgmt)
 *   4. CPU count
 *   5. "io-queues" manifest option
 */
/*
 * hwtest only: root tuple gve_debug_format = gqi_qpl | gqi_rda | dqo_qpl |
 * dqo_rda.  Applied from gve_setup (the root tuple is not readable at probe)
 * before any queue is sized.  Never forces a format the device did not
 * advertise; GQI-QPL is allowed when advertised or when the device advertised
 * none of the four format options.
 */
void gve_hw_force_format(gve adapter)
{
    tuple root = get_root_tuple();
    string v = root ? get_string(root, sym_this("gve_debug_format")) : 0;
    if (!v)
        return;
    buffer b = (buffer)v;
    boolean dqo = false, qpl = false, raw = false, ok = false;
    u32 m = adapter->hw_opt_mask;
    boolean any_fmt = (m & ((1u << GVE_DEV_OPT_ID_GQI_RAW_ADDRESSING) |
                            (1u << GVE_DEV_OPT_ID_GQI_RDA) |
                            (1u << GVE_DEV_OPT_ID_GQI_QPL) |
                            (1u << GVE_DEV_OPT_ID_DQO_RDA) |
                            (1u << GVE_DEV_OPT_ID_DQO_QPL))) != 0;
    if (!buffer_strcmp(b, "dqo_rda")) {
        dqo = true;
        ok = (m & (1u << GVE_DEV_OPT_ID_DQO_RDA)) != 0;
    } else if (!buffer_strcmp(b, "dqo_qpl")) {
        dqo = qpl = true;
        ok = (m & (1u << GVE_DEV_OPT_ID_DQO_QPL)) != 0;
    } else if (!buffer_strcmp(b, "gqi_rda")) {
        raw = true;
        ok = (m & ((1u << GVE_DEV_OPT_ID_GQI_RDA) |
                   (1u << GVE_DEV_OPT_ID_GQI_RAW_ADDRESSING))) != 0;
    } else if (!buffer_strcmp(b, "gqi_qpl")) {
        ok = (m & (1u << GVE_DEV_OPT_ID_GQI_QPL)) || !any_fmt;
    } else {
        rprintf("GVE-HW: gve_debug_format value not recognised, ignored\n");
        return;
    }
    u64 unoffered = 0;
    boolean force_unoffered = get_u64(root, sym_this("gve_debug_force_unoffered"),
                                      &unoffered) && unoffered == 1;
    if (!ok && force_unoffered) {
        rprintf("GVE-HW: gve_debug_format: forced UNOFFERED format "
                "(option mask 0x%x)\n", m);
        ok = true;
    }
    if (!ok) {
        rprintf("GVE-HW: gve_debug_format: format not offered by this device "
                "(option mask 0x%x), keeping the default\n", m);
        return;
    }
    adapter->dqo = dqo;
    adapter->dqo_qpl = qpl;
    adapter->raw_addressing = raw;
    adapter->tx_pages_per_qpl = qpl ?
        gve_dqo_tx_qpl_pages(adapter->tx_desc_cnt) : adapter->hw_tx_pages_desc;
    adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
    adapter->rx_desc_cnt = adapter->hw_rx_desc_orig;
    if (!dqo && adapter->rx_data_slot_cnt &&
        adapter->rx_desc_cnt > adapter->rx_data_slot_cnt)
        adapter->rx_desc_cnt = adapter->rx_data_slot_cnt;
    adapter->rx_desc_cnt_dev = adapter->rx_desc_cnt;
    if (!dqo) {
        /* A DQO device may report 0 for the GQI-only page counts. */
        if (!adapter->tx_pages_per_qpl && !raw) {
            adapter->tx_pages_per_qpl = adapter->tx_desc_cnt;
            adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
        }
        if (!adapter->rx_data_slot_cnt) {
            adapter->rx_data_slot_cnt = adapter->rx_desc_cnt;
            adapter->rx_data_slot_cnt_dev = adapter->rx_data_slot_cnt;
        }
    }
    /* gve_if_init wired netif->linkoutput for the probe-time format. */
    gve_setup_linkoutput(adapter, &adapter->ndev.n);
    rprintf("GVE-HW: gve_debug_format: forced format (dqo %d, dqo_qpl %d, "
            "raw_addressing %d, rx_desc %d, tx_pages_per_qpl %d)\n",
            dqo, qpl, raw, adapter->rx_desc_cnt, adapter->tx_pages_per_qpl);
}

u32 gve_calc_num_queues(gve adapter, tuple config)
{
    u32 dev_max_tx = be32toh(pci_bar_read_4(&adapter->reg_bar,
                                             GVE_REG_MAX_TX_QUEUES));
    u32 dev_max_rx = be32toh(pci_bar_read_4(&adapter->reg_bar,
                                             GVE_REG_MAX_RX_QUEUES));
    u32 dev_max = MIN(dev_max_tx, dev_max_rx);
    if (dev_max == 0)
        dev_max = 1;    /* legacy firmware that reports 0 = single queue */

    u32 nq = MIN(GVE_MAX_IO_QUEUES, dev_max);

    /* MSI-X constraint: need 2*nq + 1 vectors. */
    int msix_avail = pci_get_msix_count(adapter->pdev);
    if (msix_avail > 1)
        nq = MIN(nq, (u32)((msix_avail - 1) / 2));

    /* DQO-QPL: every queue pair registers TX+RX pages out of the device's
     * max_registered_pages; fewer queues if even minimum-size rings of that
     * many pairs would not fit. */
    if (adapter->dqo_qpl && adapter->max_registered_pages) {
        u32 min_pair = gve_dqo_pair_pages(GVE_MIN_RING_SIZE, GVE_MIN_RING_SIZE);
        nq = (u32)MIN((u64)nq, MAX(adapter->max_registered_pages / min_pair, 1));
    }

    /* CPU constraint. */
    nq = MIN(nq, (u32)total_processors);

    /* Manifest override. */
    u64 manifest_val = 0;
    if (config && get_u64(config, sym_this("io-queues"), &manifest_val)
            && manifest_val > 0)
        nq = MIN(nq, (u32)manifest_val);

    u64 hw_cap = 0;
    tuple hw_root = get_root_tuple();
    if (hw_root && get_u64(hw_root, sym_this("gve_debug_queues"), &hw_cap) &&
        hw_cap > 0)
        nq = MIN(nq, (u32)hw_cap);

    if (nq == 0)
        nq = 1;

    rprintf("GVE-HW: queue pairs: using %d (device max tx %d rx %d, msix %d, "
            "cpus %d, gve_debug_queues cap %ld)\n", nq, dev_max_tx, dev_max_rx,
            pci_get_msix_count(adapter->pdev), (u32)total_processors, hw_cap);
    return nq;
}

static boolean gve_try_setup_queues(gve adapter)
{
    u32 nq = adapter->num_queues;
    u32 i;

    adapter->setup_dev_err = false;
    if (adapter->dqo) {
        for (i = 0; i < nq; i++) {
            if (!gve_create_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i)) {
                rprintf("GVE-HW: alloc fail: gve_try_setup_queues tx dqo q %d "
                        "tx_desc %d\n", i, adapter->tx_desc_cnt);
                goto err_tx_dqo;
            }
        }
        for (i = 0; i < nq; i++) {
            if (!gve_create_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i)) {
                rprintf("GVE-HW: alloc fail: gve_try_setup_queues rx dqo q %d "
                        "rx_desc %d\n", i, adapter->rx_desc_cnt);
                goto err_rx_dqo;
            }
        }
        return true;

      err_rx_dqo:
        for (u32 j = 0; j < i; j++)
            gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[j], j);
        i = nq;
      err_tx_dqo:
        for (u32 j = 0; j < i; j++)
            gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[j], j);
        return false;
    }

    for (i = 0; i < nq; i++) {
        if (!gve_create_tx_queue(adapter, &adapter->tx[i], i)) {
            rprintf("GVE-HW: alloc fail: gve_try_setup_queues tx gqi q %d "
                    "tx_desc %d\n", i, adapter->tx_desc_cnt);
            goto err_tx;
        }
    }
    for (i = 0; i < nq; i++) {
        if (!gve_create_rx_queue(adapter, &adapter->rx[i], i)) {
            rprintf("GVE-HW: alloc fail: gve_try_setup_queues rx gqi q %d "
                    "rx_desc %d\n", i, adapter->rx_desc_cnt);
            goto err_rx;
        }
    }
    return true;

  err_rx:
    for (u32 j = 0; j < i; j++)
        gve_destroy_rx_queue(adapter, &adapter->rx[j], j);
    i = nq;
  err_tx:
    for (u32 j = 0; j < i; j++)
        gve_destroy_tx_queue(adapter, &adapter->tx[j], j);
    return false;
}

/*
 * gve_setup_queues — create all TX/RX queue pairs with ring-size backoff.
 *
 * If contiguous memory allocation fails, halve tx_desc_cnt / rx_desc_cnt
 * (and the QPL page counts for GQI-QPL mode) and retry until we reach
 * GVE_MIN_RING_SIZE.  This matches the ENA driver pattern and avoids
 * probe failure under memory pressure at boot or after reset.
 *
 * The working sizes are reset to the device-reported (canonical) values
 * first, so that a backoff from an earlier setup (e.g. before a reset)
 * does not leave the rings permanently small once memory is available
 * again.  Mirrors ENA set_io_rings_size (ena.c:1042).
 */
boolean gve_setup_queues(gve adapter)
{
    adapter->tx_desc_cnt      = adapter->tx_desc_cnt_dev;
    adapter->rx_desc_cnt      = adapter->rx_desc_cnt_dev;
    adapter->tx_pages_per_qpl = adapter->tx_pages_per_qpl_dev;
    adapter->rx_data_slot_cnt = adapter->rx_data_slot_cnt_dev;
    rprintf("GVE-HW: contiguous heap free %ld total %ld; setup with tx_desc %d "
            "rx_desc %d queues %d\n", heap_free(adapter->contiguous),
            heap_total(adapter->contiguous), adapter->tx_desc_cnt,
            adapter->rx_desc_cnt, adapter->num_queues);
    if (!gve_dqo_qpl_fit(adapter))
        return false;

    for (;;) {
        if (gve_try_setup_queues(adapter)) {
            rprintf("GVE-HW: queues up: tx_desc %d rx_desc %d\n",
                    adapter->tx_desc_cnt, adapter->rx_desc_cnt);
            return true;
        }

        /* A device that refused a command with a status is not short of
         * memory either (gve_setup_cmd logged it): the same command would be
         * refused with smaller rings, and each retry builds and tears down
         * every queue again. */
        if (adapter->setup_dev_err)
            return false;

        /* A timed-out admin command is not a memory shortage: a smaller
         * ring would not help and every further command fails at once. */
        if (!adapter->adminq_running) {
            msg_err("GVE: queue setup failed on a dead admin queue");
            return false;
        }

        if (adapter->tx_desc_cnt <= GVE_MIN_RING_SIZE ||
            adapter->rx_desc_cnt <= GVE_MIN_RING_SIZE) {
            msg_err("GVE: queue alloc failed at minimum ring size "
                    "(TX %u RX %u slots); giving up",
                    adapter->tx_desc_cnt, adapter->rx_desc_cnt);
            return false;
        }

        adapter->tx_desc_cnt      /= 2;
        adapter->rx_desc_cnt      /= 2;
        adapter->tx_pages_per_qpl /= 2;
        adapter->rx_data_slot_cnt /= 2;
        if (!gve_dqo_qpl_fit(adapter))   /* DQO-QPL pages follow the rings */
            return false;
        rprintf("GVE-HW: contiguous heap free %ld total %ld at retry\n",
                heap_free(adapter->contiguous),
                heap_total(adapter->contiguous));
        rprintf("GVE: ring alloc failed, retrying with "
                "TX %u / RX %u slots\n",
                adapter->tx_desc_cnt, adapter->rx_desc_cnt);
    }
}

/* Free the software TX rings.  Only for a failed gve_setup, which clears
 * NETIF_FLAG_UP first (gve_if_init sets it at netif_add, before net.c calls
 * setup), so gve_linkoutput_* returns before touching a ring.  Before that
 * point lwIP does not send either: NETIF_FLAG_LINK_UP is never set by a
 * failed setup, and routing, ND6 and DHCP check it.  NOT for a failed reset,
 * where the netif is live and a sender can still be between its UP check and
 * its enqueue. */
void gve_free_tx_rings(gve adapter)
{
    for (u32 i = 0; i < adapter->num_queues; i++) {
        queue *brp = adapter->dqo ? &adapter->tx_dqo[i].br : &adapter->tx[i].br;
        if (!*brp)
            continue;
        struct pbuf *p;
        while ((p = dequeue(*brp)) != INVALID_ADDRESS)
            pbuf_free(p);
        deallocate_queue(*brp);
        *brp = NULL;
    }
}

void gve_teardown_queues(gve adapter)
{
    u32 nq = adapter->num_queues;
    if (adapter->dqo) {
        u64 cyc = 0;
        tuple root = get_root_tuple();
        if (root)
            get_u64(root, sym_this("gve_debug_td_cycle"), &cyc);
        adapter->hw_td_variant = cyc ? (adapter->hw_td_seq % 7) : 0;
        adapter->hw_td_seq++;
        rprintf("GVE-HW: teardown variant %d (0 rx-then-tx interleaved, 1 tx,rx "
                "destroy then unregister all, 2 as 0 with 30 ms delay, 3 tx "
                "then rx interleaved, 4 rx,tx destroy then unregister all)\n",
                adapter->hw_td_variant);
        adapter->hw_def_n = 0;
        if (adapter->hw_td_variant == 5) {
            for (u32 i = nq; i-- > 0; )
                gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
            for (u32 i = 0; i < nq; i++)
                gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
        } else if (adapter->hw_td_variant == 6) {
            adapter->hw_td_defer = true;
            for (u32 i = 0; i < nq; i++)
                gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
            adapter->hw_td_defer = false;
            gve_hw_flush_unregisters(adapter);
            for (u32 i = 0; i < nq; i++)
                gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
        } else if (adapter->hw_td_variant == 1 || adapter->hw_td_variant == 3) {
            for (u32 i = 0; i < nq; i++)
                gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
            for (u32 i = 0; i < nq; i++)
                gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
        } else {
            for (u32 i = 0; i < nq; i++)
                gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
            for (u32 i = 0; i < nq; i++)
                gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
        }
        gve_hw_flush_unregisters(adapter);
        adapter->hw_td_variant = 0;
    } else {
        for (u32 i = 0; i < nq; i++)
            gve_destroy_rx_queue(adapter, &adapter->rx[i], i);
        for (u32 i = 0; i < nq; i++)
            gve_destroy_tx_queue(adapter, &adapter->tx[i], i);
    }
}
