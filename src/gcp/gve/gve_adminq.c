/* gVNIC admin queue, page lists, queue creation and destruction. */

#include "gve_priv.h"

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

/* Register a fresh admin queue page.  On failure adapter->adminq is NULL and
 * nothing is registered. */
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
    adapter->adminq_running = true;
    return true;
}

#define GVE_ADMINQ_RELEASE_POLLS    500
#define GVE_ADMINQ_RELEASE_POLL_MS  20

/*
 * Write 0 to ADMINQ_PFN and free the page once the register reads back 0, the
 * device's acknowledgement.  The wait is bounded (this runs in a bottom half):
 * on timeout the page is leaked, since the device may still write it, and the
 * adapter is marked dead.  No admin command may follow.  The register BAR must
 * be mapped.
 */
boolean gve_adminq_release(gve adapter)
{
    pci_bar_write_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN, 0);
    for (int i = 0; i < GVE_ADMINQ_RELEASE_POLLS; i++) {
        u32 pfn = pci_bar_read_4(&adapter->reg_bar, GVE_REG_ADMINQ_PFN);
        if (be32toh(pfn) == 0) {
            deallocate(adapter->contiguous, adapter->adminq, PAGESIZE);
            adapter->adminq = NULL;
            adapter->adminq_running = false;
            return true;
        }
        kernel_delay(milliseconds(GVE_ADMINQ_RELEASE_POLL_MS));
    }
    msg_err("GVE: admin queue release timed out, leaking the page, "
            "marking dead");
    adapter->adminq_running = false;
    atomic_clear_bit(&adapter->flags, GVE_FLAG_DEVICE_RUNNING);
    atomic_set_bit(&adapter->flags, GVE_FLAG_RESETTING);
    atomic_set_bit(&adapter->flags, GVE_FLAG_ONGOING_RESET);
    return false;
}

static struct gve_adminq_command *gve_adminq_new_cmd(gve adapter)
{
    struct gve_adminq_command *cmd =
        &adapter->adminq[adapter->adminq_head & adapter->adminq_mask];
    zero(cmd, sizeof(*cmd));
    return cmd;
}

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
    u32 index = gve_adminq_issue_cmd(adapter);
    if (!gve_adminq_wait(adapter, index))
        return false;
    read_barrier();
    u32 status = be32toh(cmd->status);
    gve_debug("cmd %d, status %d", be32toh(cmd->opcode), status);
    return (status == GVE_ADMINQ_COMMAND_PASSED);
}

/* Declare the implemented queue formats.  Best-effort: older devices reject
 * the command. */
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
    gve_dma_free(adapter, info, PAGESIZE);
    return success;
}

/* One GVE_DQO_BUF_SIZE slot per TX descriptor, one buffer per RX ring
 * entry. */
static u16 gve_dqo_tx_qpl_pages(u32 tx_desc_cnt)
{
    return (u16)((tx_desc_cnt * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG);
}

static u32 gve_dqo_rx_qpl_pages(u32 rx_desc_cnt)
{
    return (rx_desc_cnt * GVE_DQO_BUF_SIZE + PAGESIZE - 1) >> PAGELOG;
}

static u32 gve_dqo_pair_pages(u32 tx_desc_cnt, u32 rx_desc_cnt)
{
    return gve_dqo_tx_qpl_pages(tx_desc_cnt) + gve_dqo_rx_qpl_pages(rx_desc_cnt);
}

/* Pages one GQI-QPL queue pair registers. */
static u32 gve_gqi_pair_pages(gve adapter)
{
    return (u32)adapter->tx_pages_per_qpl + adapter->rx_data_slot_cnt;
}

/* The same at the smallest rings the backoff reaches. */
static u32 gve_gqi_min_pair_pages(gve adapter)
{
    u32 txc = adapter->tx_desc_cnt_dev, rxc = adapter->rx_desc_cnt_dev;
    u32 txp = adapter->tx_pages_per_qpl_dev, rxp = adapter->rx_data_slot_cnt_dev;
    while (txc > GVE_MIN_RING_SIZE && rxc > GVE_MIN_RING_SIZE) {
        txc /= 2; rxc /= 2; txp /= 2; rxp /= 2;
    }
    return txp + rxp;
}

/* Halve the working rings until one queue pair's share of
 * max_registered_pages fits (0 = no limit). */
static boolean gve_fit_page_budget(gve adapter)
{
    if (!adapter->dqo && !adapter->raw_addressing) {
        if (!adapter->max_registered_pages)
            return true;
        u64 budget = adapter->max_registered_pages / adapter->num_queues;
        while (gve_gqi_pair_pages(adapter) > budget) {
            if (adapter->tx_desc_cnt <= GVE_MIN_RING_SIZE ||
                adapter->rx_desc_cnt <= GVE_MIN_RING_SIZE) {
                msg_err("GVE: registered-page limit cannot fit minimum GQI "
                        "rings");
                return false;
            }
            adapter->tx_desc_cnt      /= 2;
            adapter->rx_desc_cnt      /= 2;
            adapter->tx_pages_per_qpl /= 2;
            adapter->rx_data_slot_cnt /= 2;
        }
        return true;
    }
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
    /* Zeroed: the device fills only as much as it supports. */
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

        adapter->tx_desc_cnt_dev      = adapter->tx_desc_cnt;
        adapter->rx_desc_cnt_dev      = adapter->rx_desc_cnt;
        adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
        adapter->rx_data_slot_cnt_dev = adapter->rx_data_slot_cnt;

        /* Format priority: DQO-RDA > DQO-QPL > GQI-RDA > GQI-QPL. */
        boolean opt_dqo_rda = false, opt_dqo_qpl = false, opt_gqi_rda = false;
        u16 num_opts   = be16toh(desc->num_device_options);
        /* Never walk past the descriptor page. */
        u16 total_len  = MIN(be16toh(desc->total_length), (u16)PAGESIZE);
        u8 *desc_end   = (u8 *)desc + total_len;
        struct gve_device_option *opt =
            (struct gve_device_option *)(desc + 1);
        for (u16 i = 0; i < num_opts; i++) {
            if ((u8 *)(opt + 1) > desc_end)
                break;
            u16 id  = be16toh(opt->option_id);
            u16 len = be16toh(opt->option_length);
            if ((u8 *)(opt + 1) + len > desc_end)
                break;
            /* An option that requires a feature, or is shorter than its
             * layout, is not used, as in Linux.  Unlike Linux, one that runs
             * past the descriptor only ends the walk. */
            boolean usable = !opt->required_features_mask;
            if (id == GVE_DEV_OPT_ID_DQO_RDA)
                opt_dqo_rda |= usable && (len >= GVE_DEV_OPT_LEN_DQO_RDA);
            else if (id == GVE_DEV_OPT_ID_DQO_QPL)
                opt_dqo_qpl |= usable && (len >= GVE_DEV_OPT_LEN_DQO_QPL);
            else if (id == GVE_DEV_OPT_ID_GQI_RDA)
                opt_gqi_rda |= usable && (len >= GVE_DEV_OPT_LEN_GQI_RDA);
            else if (id == GVE_DEV_OPT_ID_GQI_RAW_ADDRESSING)
                opt_gqi_rda |= usable;      /* no data */
            else if (id == GVE_DEV_OPT_ID_RSS_CONFIG)
                adapter->rss_supported |=
                    usable && (len >= GVE_DEV_OPT_LEN_RSS_CONFIG);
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

        /* tx_pages_per_qpl may be 0 here: one slot per TX descriptor. */
        if (adapter->dqo_qpl) {
            adapter->tx_pages_per_qpl = gve_dqo_tx_qpl_pages(adapter->tx_desc_cnt);
            adapter->tx_pages_per_qpl_dev = adapter->tx_pages_per_qpl;
        }

        /* GQI: descriptor and data ring share one mask, so the ring cannot
         * exceed the number of data slots. */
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
    gve_dma_free(adapter, desc, PAGESIZE);
    return success;
}

boolean gve_cfg_device_resources(gve adapter)
{
    u32 nq = adapter->num_queues;
    u32 nirq = GVE_IRQ_DB_COUNT(nq);

    /* Zeroed: the driver may read both arrays before the device has written
     * them. */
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
    /* Only the notify blocks: the device rejects the command if the
     * management block is counted.  The array is still sized for it. */
    cmd->cfg_dev_resources.num_irq_dbs   = htobe32(GVE_IRQ_DB_MGMT(nq));
    cmd->cfg_dev_resources.irq_db_stride =
        htobe32(sizeof(*adapter->irq_db_indices));
    cmd->cfg_dev_resources.ntfy_blk_msix_base_idx = htobe32(0);
    cmd->cfg_dev_resources.queue_format =
        adapter->dqo ? (adapter->dqo_qpl ? GVE_DQO_QPL_FORMAT : GVE_DQO_RDA_FORMAT) :
        adapter->raw_addressing ? GVE_GQI_RDA_FORMAT : GVE_GQI_QPL_FORMAT;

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

#define GVE_DEFERRED_POOL   ((bytes)-1)

static void gve_rx_pool_put(struct gve_rx_pool *pool);

/*
 * If an admin command has timed out while dma_defer is set (probe, setup,
 * reset), the device may still use what it was given until the admin queue is
 * released: record it for gve_dma_deferred_done.  It is never written; if no
 * list node can be allocated it is leaked.
 */
struct gve_dma_deferred {
    struct gve_dma_deferred *next;
    void *p;
    bytes size;         /* 0: p is a pbuf; GVE_DEFERRED_POOL: an RX pool */
};

static void gve_dma_defer(gve adapter, void *p, bytes size)
{
    struct gve_dma_deferred *n = allocate(adapter->general, sizeof(*n));
    if (n == INVALID_ADDRESS)
        return;                          /* leak */
    n->p = p;
    n->size = size;
    n->next = adapter->dma_deferred;
    adapter->dma_deferred = n;
}

/* Free memory the device was given; p may be NULL. */
void gve_dma_free(gve adapter, void *p, bytes size)
{
    if (!p)
        return;
    if (gve_dma_deferring(adapter))
        gve_dma_defer(adapter, p, size);
    else
        deallocate(adapter->contiguous, p, size);
}

/* Drop the driver's references on the pbufs of a ring. */
void gve_free_pbufs(gve adapter, struct pbuf **pbufs, u32 n)
{
    for (u32 i = 0; i < n; i++) {
        if (!pbufs[i])
            continue;
        if (gve_dma_deferring(adapter))
            gve_dma_defer(adapter, pbufs[i], 0);
        else
            pbuf_free(pbufs[i]);
    }
}

/* After the admin queue release: free what was deferred, or leak it if the
 * device did not let go. */
void gve_dma_deferred_done(gve adapter, boolean released)
{
    struct gve_dma_deferred *n = adapter->dma_deferred;
    adapter->dma_deferred = NULL;
    while (n) {
        struct gve_dma_deferred *next = n->next;
        if (n->size == GVE_DEFERRED_POOL) {
            struct gve_rx_pool *pool = n->p;
            if (!released)
                pool->keep_pages = true;
            gve_rx_pool_put(pool);
        } else if (released) {
            if (n->size)
                deallocate(adapter->contiguous, n->p, n->size);
            else
                pbuf_free(n->p);
        }
        deallocate(adapter->general, n, sizeof(*n));
        n = next;
    }
}

void gve_free_device_resources(gve adapter)
{
    u32 nq = adapter->num_queues;
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES);
    if (!gve_adminq_execute_cmd(adapter, cmd) && adapter->adminq_running) {
        /* As for a refused destroy. */
        msg_err("GVE: deconfigure refused by the device, status 0x%x",
                be32toh(cmd->status));
        adapter->adminq_running = false;
    }
    gve_dma_free(adapter, adapter->irq_db_indices,
               sizeof(struct gve_irq_db) * GVE_IRQ_DB_COUNT(nq));
    adapter->irq_db_indices = NULL;
    gve_dma_free(adapter, adapter->event_counters,
               MAX(adapter->num_event_counters * sizeof(u32), PAGESIZE));
    adapter->event_counters = NULL;
}

/* The device requires GET_PTYPE_MAP before DQO queues are created; the map is
 * not used. */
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

/* Random Toeplitz key (against hash flooding) and a round-robin indirection
 * table.  No-op without the RSS_CONFIG option. */
boolean gve_configure_rss(gve adapter)
{
    if (!adapter->rss_supported)
        return true;

    u8 *key = allocate(adapter->contiguous, PAGESIZE);
    if (key == INVALID_ADDRESS)
        return false;
    u32 *lut = (u32 *)(key + GVE_RSS_KEY_SIZE);

    for (int i = 0; i < GVE_RSS_KEY_SIZE; i += sizeof(u64)) {
        u64 r = random_u64();
        runtime_memcpy(key + i, &r, sizeof(r));
    }
    for (int i = 0; i < GVE_RSS_INDIR_SIZE; i++)
        lut[i] = htobe32(i % adapter->num_queues);

    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CONFIGURE_RSS);
    cmd->configure_rss.hash_types    = htobe16(GVE_RSS_HASH_TYPES);
    cmd->configure_rss.hash_alg      = GVE_RSS_HASH_ALG_TOEPLITZ;
    cmd->configure_rss.hash_key_size = htobe16(GVE_RSS_KEY_SIZE);
    cmd->configure_rss.hash_lut_size = htobe16(GVE_RSS_INDIR_SIZE);
    cmd->configure_rss.hash_key_addr = htobe64(physical_from_virtual(key));
    cmd->configure_rss.hash_lut_addr = htobe64(physical_from_virtual(lut));
    boolean success = gve_adminq_execute_cmd(adapter, cmd);
    /* Some devices reject a table naming more than two RX queues (seen on GCE
     * c4): retry with the key only.  Not after a timeout. */
    if (!success && adapter->adminq_running && adapter->num_queues > 2 &&
        be32toh(cmd->status) == (u32)GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT) {
        u32 first = be32toh(cmd->status);
        cmd = gve_adminq_new_cmd(adapter);
        cmd->opcode = htobe32(GVE_ADMINQ_CONFIGURE_RSS);
        cmd->configure_rss.hash_types    = htobe16(GVE_RSS_HASH_TYPES);
        cmd->configure_rss.hash_alg      = GVE_RSS_HASH_ALG_TOEPLITZ;
        cmd->configure_rss.hash_key_size = htobe16(GVE_RSS_KEY_SIZE);
        cmd->configure_rss.hash_key_addr = htobe64(physical_from_virtual(key));
        success = gve_adminq_execute_cmd(adapter, cmd);
        if (success) {
            if (!adapter->rss_fallback_logged) {
                adapter->rss_fallback_logged = true;
                rprintf("GVE: CONFIGURE_RSS (opcode %u) with the indirection "
                        "table was refused by the device, status 0x%x; the "
                        "key alone was accepted, the indirection table "
                        "is the device default\n",
                        (u32)GVE_ADMINQ_CONFIGURE_RSS, first,
                        be32toh(cmd->status));
            }
        } else {
            msg_err("GVE: CONFIGURE_RSS (opcode %u) with the indirection "
                    "table was refused by the device, status 0x%x; retried "
                    "with the key only: status 0x%x, nothing configured",
                    (u32)GVE_ADMINQ_CONFIGURE_RSS, first, be32toh(cmd->status));
        }
    }
    gve_dma_free(adapter, key, PAGESIZE);
    return success;
}

/* A queue setup command.  An error status from the device sets setup_dev_err
 * (smaller rings would be refused too); a timeout does not. */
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

/* The pages start at base, or are those of the chunked list chunks. */
static boolean gve_register_qpl(gve adapter, u32 num_pages, u32 id,
                                void *base, void **chunks)
{
    u64 *page_list = allocate(adapter->contiguous,
                              num_pages * sizeof(*page_list));
    if (page_list == INVALID_ADDRESS)
        return false;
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

/* NULL on failure, so that the release functions can skip the pointer. */
static void *gve_alloc(heap h, bytes size)
{
    void *p = allocate(h, size);
    if (p == INVALID_ADDRESS)
        return NULL;
    zero(p, size);
    return p;
}

/* Free driver-only memory; p may be NULL. */
static void gve_free(gve adapter, void *p, bytes size)
{
    if (p)
        deallocate(adapter->general, p, size);
}

/* One contiguous block, for page lists that are addressed at arbitrary
 * offsets or by one base address. */
static void *gve_create_qpl(gve adapter, u16 num_pages, u32 id)
{
    void *qpl_base = gve_alloc(adapter->contiguous, num_pages * PAGESIZE);
    if (!qpl_base || gve_register_qpl(adapter, num_pages, id, qpl_base, NULL))
        return qpl_base;
    gve_dma_free(adapter, qpl_base, num_pages * PAGESIZE);
    return NULL;
}

/* GQI RX pages, in contiguous chunks of at most GVE_QPL_CHUNK_BYTES.  The
 * chunk array is not given to the device. */
static u32 gve_qpl_nchunks(u32 num_pages)
{
    return (num_pages + GVE_QPL_CHUNK_PAGES - 1) / GVE_QPL_CHUNK_PAGES;
}

static bytes gve_qpl_chunk_bytes(u32 num_pages, u32 chunk)
{
    return (bytes)MIN(num_pages - chunk * GVE_QPL_CHUNK_PAGES,
                      (u32)GVE_QPL_CHUNK_PAGES) * PAGESIZE;
}

/* defer: the device was given the list and may still use it (see
 * gve_dma_free). */
static void gve_qpl_chunks_free(gve adapter, void **chunks, u32 num_pages,
                                boolean defer)
{
    u32 n = gve_qpl_nchunks(num_pages);
    for (u32 c = 0; c < n; c++) {
        bytes size = gve_qpl_chunk_bytes(num_pages, c);
        if (defer)
            gve_dma_free(adapter, chunks[c], size);
        else
            deallocate(adapter->contiguous, chunks[c], size);
    }
    deallocate(adapter->general, chunks, n * sizeof(*chunks));
}

static void **gve_qpl_chunks_alloc(gve adapter, u32 num_pages)
{
    u32 n = gve_qpl_nchunks(num_pages);
    void **chunks = gve_alloc(adapter->general, n * sizeof(*chunks));
    if (!chunks)
        return NULL;
    for (u32 c = 0; c < n; c++) {
        chunks[c] = gve_alloc(adapter->contiguous,
                              gve_qpl_chunk_bytes(num_pages, c));
        if (!chunks[c]) {
            gve_qpl_chunks_free(adapter, chunks, num_pages, true);
            return NULL;
        }
    }
    return chunks;
}

static void **gve_create_qpl_chunked(gve adapter, u32 num_pages, u32 id)
{
    void **chunks = gve_qpl_chunks_alloc(adapter, num_pages);
    if (!chunks || gve_register_qpl(adapter, num_pages, id, NULL, chunks))
        return chunks;
    gve_qpl_chunks_free(adapter, chunks, num_pages, true);
    return NULL;
}

static bytes gve_rx_pool_size(u32 count)
{
    return sizeof(struct gve_rx_pool) + count * sizeof(struct gve_rx_buf);
}

static void gve_rx_pool_put(struct gve_rx_pool *pool)
{
    if (__atomic_sub_fetch(&pool->refs, 1, __ATOMIC_ACQ_REL))
        return;
    gve adapter = pool->adapter;
    if (pool->keep_pages)
        /* The device was not given the chunk array. */
        gve_free(adapter, pool->chunks,
                 gve_qpl_nchunks(pool->count) * sizeof(*pool->chunks));
    else
        gve_qpl_chunks_free(adapter, pool->chunks, pool->count, false);
    deallocate(adapter->general, pool, gve_rx_pool_size(pool->count));
}

/* lwIP freed the last reference to a buffer: this runs on any CPU, possibly
 * with service_lock held, so it must take no driver lock. */
static void gve_rx_buf_free(struct pbuf *p)
{
    gve_rx_pool_put(((struct gve_rx_buf *)p)->pool);
}

/* A pool with the driver's reference on each of count buffers. */
struct gve_rx_pool *gve_rx_pool_alloc(gve adapter, u32 count)
{
    struct gve_rx_pool *pool = gve_alloc(adapter->general,
                                         gve_rx_pool_size(count));
    if (!pool)
        return NULL;
    pool->adapter = adapter;
    pool->refs = count + 1;
    pool->count = count;
    for (u32 i = 0; i < count; i++) {
        struct gve_rx_buf *b = &pool->bufs[i];
        b->pool = pool;
        b->p.custom_free_function = gve_rx_buf_free;
        pbuf_alloced_custom(PBUF_RAW, 0, PBUF_REF, &b->p, NULL, 0);
    }
    return pool;
}

/* Returns whether the pages may be given to gve_dma_free, which defers them if
 * the admin queue is dead.  They may not if the device refused to unregister
 * the list on a live admin queue: it may still use them. */
static boolean gve_unregister_qpl(gve adapter, u32 id)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_UNREGISTER_PAGE_LIST);
    cmd->unregister_page_list.page_list_id = htobe32(id);
    if (gve_adminq_execute_cmd(adapter, cmd) || !adapter->adminq_running)
        return true;
    msg_err("GVE: page list %u: unregister refused by the device, status "
            "0x%x; leaking its pages", id, be32toh(cmd->status));
    return false;
}

/* The device may refuse to unregister a page list while any queue exists (seen
 * on GCE n4): queues only record their list, and gve_qpl_unregister_all runs
 * after the last queue is destroyed. */
static void gve_qpl_unregister_later(gve adapter, u32 id, void *base,
                                     u64 bytes, struct gve_rx_pool *pool)
{
    adapter->qpl_unreg[id].pending = true;
    adapter->qpl_unreg[id].base = base;
    adapter->qpl_unreg[id].bytes = bytes;
    adapter->qpl_unreg[id].pool = pool;
}

/* The device is done with the pool's pages, unless the admin queue is dead. */
static void gve_rx_pool_unmapped(gve adapter, struct gve_rx_pool *pool)
{
    if (gve_dma_deferring(adapter))
        gve_dma_defer(adapter, pool, GVE_DEFERRED_POOL);
    else
        gve_rx_pool_put(pool);
}

static void gve_qpl_unregister_all(gve adapter)
{
    /* Ascending id order, as validated on hardware. */
    for (u32 id = 0; id < 2 * GVE_MAX_IO_QUEUES; id++) {
        if (!adapter->qpl_unreg[id].pending)
            continue;
        adapter->qpl_unreg[id].pending = false;
        struct gve_rx_pool *pool = adapter->qpl_unreg[id].pool;
        if (!gve_unregister_qpl(adapter, id)) {
            /* Still registered: its pages are leaked. */
            if (pool) {
                pool->keep_pages = true;
                gve_rx_pool_put(pool);
            }
            continue;
        }
        gve_dma_free(adapter, adapter->qpl_unreg[id].base,
                     adapter->qpl_unreg[id].bytes);
        if (pool)
            gve_rx_pool_unmapped(adapter, pool);
    }
}

/* The software TX ring outlives the queue: lwIP has no big lock, so a sender
 * that passed gve_netif_up() before a reset may still enqueue (the reset kicks
 * the ring when done).  Only a failed setup frees it (gve_free_tx_rings). */
static boolean gve_alloc_br(gve adapter, queue *br)
{
    if (*br)
        return true;
    queue q = allocate_queue(adapter->general, GVE_BUF_RING_SIZE);
    if (q == INVALID_ADDRESS)
        return false;
    *br = q;
    return true;
}

static void gve_drop_br(queue br)
{
    struct pbuf *p;
    while ((p = dequeue(br)) != INVALID_ADDRESS)
        pbuf_free(p);
}

static struct gve_adminq_command *gve_create_tx_cmd(gve adapter, u32 index,
    struct gve_queue_resources *q_res, void *ring, u32 qpl_id)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_TX_QUEUE);
    cmd->create_tx_queue.queue_id             = htobe32(index);
    cmd->create_tx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(q_res));
    cmd->create_tx_queue.tx_ring_addr         =
        htobe64(physical_from_virtual(ring));
    cmd->create_tx_queue.queue_page_list_id   = htobe32(qpl_id);
    cmd->create_tx_queue.ntfy_id              =
        htobe32(GVE_IRQ_DB_TX(adapter->num_queues, index));
    cmd->create_tx_queue.tx_ring_size         = htobe16(adapter->tx_desc_cnt);
    return cmd;
}

static struct gve_adminq_command *gve_create_rx_cmd(gve adapter, u32 index,
    struct gve_queue_resources *q_res, void *desc_ring, void *data_ring,
    u32 qpl_id, u16 buf_size)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(GVE_ADMINQ_CREATE_RX_QUEUE);
    cmd->create_rx_queue.queue_id =
        cmd->create_rx_queue.index = htobe32(index);
    cmd->create_rx_queue.ntfy_id  =
        htobe32(GVE_IRQ_DB_RX(adapter->num_queues, index));
    cmd->create_rx_queue.queue_resources_addr =
        htobe64(physical_from_virtual(q_res));
    cmd->create_rx_queue.rx_desc_ring_addr =
        htobe64(physical_from_virtual(desc_ring));
    cmd->create_rx_queue.rx_data_ring_addr =
        htobe64(physical_from_virtual(data_ring));
    cmd->create_rx_queue.queue_page_list_id  = htobe32(qpl_id);
    cmd->create_rx_queue.rx_ring_size        = htobe16(adapter->rx_desc_cnt);
    cmd->create_rx_queue.packet_buffer_size  = htobe16(buf_size);
    return cmd;
}

static void gve_destroy_queue_cmd(gve adapter, u32 opcode, u32 index)
{
    struct gve_adminq_command *cmd = gve_adminq_new_cmd(adapter);
    cmd->opcode = htobe32(opcode);
    cmd->destroy_tx_queue.queue_id = htobe32(index);   /* same layout for RX */
    if (!gve_adminq_execute_cmd(adapter, cmd) && adapter->adminq_running) {
        /* The device may still use the queue: as after a timeout, keep its
         * memory until the admin queue is released. */
        msg_err("GVE: queue %u: destroy refused by the device, status 0x%x",
                index, be32toh(cmd->status));
        adapter->adminq_running = false;
    }
}

/* The release functions free whatever a queue holds, whether it was created
 * or its creation failed midway.  QPL ids: TX queue i uses i, RX queue i uses
 * num_queues + i. */

static void gve_release_tx_queue(gve adapter, gve_tx_queue tx, u32 index)
{
    u32 desc_cnt = adapter->tx_desc_cnt;
    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
    tx->q_res = NULL;
    gve_free(adapter, tx->tx_timestamps,
             desc_cnt * sizeof(*tx->tx_timestamps));
    tx->tx_timestamps = NULL;
    gve_dma_free(adapter, tx->desc, desc_cnt * sizeof(*tx->desc));
    tx->desc = NULL;
    gve_free(adapter, tx->pending, desc_cnt * sizeof(*tx->pending));
    tx->pending = NULL;
    gve_free(adapter, tx->qpl_allocated,
             desc_cnt * sizeof(*tx->qpl_allocated));
    tx->qpl_allocated = NULL;
    if (tx->qpl_base) {
        gve_qpl_unregister_later(adapter, index, tx->qpl_base,
                                 (u64)adapter->tx_pages_per_qpl * PAGESIZE,
                                 NULL);
        tx->qpl_base = NULL;
    }
}

static boolean gve_create_tx_queue(gve adapter, gve_tx_queue tx,
                                    u32 index)
{
    boolean rda = adapter->raw_addressing;
    u32 desc_cnt = adapter->tx_desc_cnt;

    if (rda) {
        tx->pending = gve_alloc(adapter->general,
                                desc_cnt * sizeof(*tx->pending));
    } else {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl,
                                      index);
        if (!tx->qpl_base)
            return false;
        tx->qpl_allocated = gve_alloc(adapter->general,
                                      desc_cnt * sizeof(*tx->qpl_allocated));
    }
    tx->desc = gve_alloc(adapter->contiguous, desc_cnt * sizeof(*tx->desc));
    tx->q_res = gve_alloc(adapter->contiguous, sizeof(*tx->q_res));
    tx->tx_timestamps = gve_alloc(adapter->general,
                                  desc_cnt * sizeof(*tx->tx_timestamps));
    if ((rda ? !tx->pending : !tx->qpl_allocated) || !tx->desc || !tx->q_res ||
        !tx->tx_timestamps || !gve_alloc_br(adapter, &tx->br))
        goto fail;
    if (!gve_setup_cmd(adapter, gve_create_tx_cmd(adapter, index, tx->q_res,
            tx->desc, rda ? GVE_RAW_ADDRESSING_QPL_ID : index)))
        goto fail;

    tx->mask            = desc_cnt - 1;
    tx->head = tx->tail = 0;
    if (!rda) {
        tx->qpl_head = 0;
        tx->qpl_used = 0;
        tx->qpl_size = adapter->tx_pages_per_qpl * PAGESIZE;
    }
    tx->adapter           = adapter;
    tx->stuck             = false;
    tx->running           = true;
    tx->irq_armed         = false;
    tx->event_counter_idx = be32toh(tx->q_res->counter_index);
    tx->db_idx            = be32toh(tx->q_res->db_index);
    tx->irq_db_idx        = be32toh(adapter->irq_db_indices[
        GVE_IRQ_DB_TX(adapter->num_queues, index)].index);
    gve_tx_init_gqi(tx);
    return true;

  fail:
    gve_release_tx_queue(adapter, tx, index);
    return false;
}

static void gve_destroy_tx_queue(gve adapter, gve_tx_queue tx,
                                  u32 index)
{
    gve_destroy_queue_cmd(adapter, GVE_ADMINQ_DESTROY_TX_QUEUE, index);

    /* Exclude a drain running on another CPU. */
    spin_lock(&tx->ring_mtx);
    gve_drop_br(tx->br);
    if (tx->pending)
        gve_free_pbufs(adapter, tx->pending, tx->mask + 1);
    gve_release_tx_queue(adapter, tx, index);
    spin_unlock(&tx->ring_mtx);
}

static void gve_release_rx_queue(gve adapter, gve_rx_queue rx, u32 index)
{
    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
    rx->q_res = NULL;
    gve_dma_free(adapter, rx->data,
                 adapter->rx_data_slot_cnt * sizeof(*rx->data));
    rx->data = NULL;
    gve_dma_free(adapter, rx->desc,
                 adapter->rx_desc_cnt * sizeof(*rx->desc));
    rx->desc = NULL;
    if (rx->pbufs) {
        struct gve_rx_pool *pool = rx->pbufs->pool;
        /* Drop the driver's references.  A freed buffer releases its chain,
         * which may include other buffers, in any order. */
        for (u32 i = 0; i < rx->qpl_count; i++)
            pbuf_free(gve_rx_pbuf(rx, i));
        /* One reference is the device's, the others are buffers still held. */
        u32 held = __atomic_load_n(&pool->refs, __ATOMIC_RELAXED) - 1;
        if (held)
            rprintf("GVE: RX queue %u: %u buffers still held, their memory is "
                    "freed when they are released\n", index, held);
        if (adapter->raw_addressing)
            gve_rx_pool_unmapped(adapter, pool);
        else
            gve_qpl_unregister_later(adapter, adapter->num_queues + index,
                                     NULL, 0, pool);
        rx->pbufs = NULL;
        rx->qpl_chunks = NULL;
    }
}

static boolean gve_create_rx_queue(gve adapter, gve_rx_queue rx,
                                    u32 index)
{
    boolean rda = adapter->raw_addressing;
    u16 num_pages = adapter->rx_data_slot_cnt;
    u32 nq = adapter->num_queues;
    u32 qpl_id = rda ? GVE_RAW_ADDRESSING_QPL_ID : nq + index;

    struct gve_rx_pool *pool = gve_rx_pool_alloc(adapter, num_pages);
    if (!pool)
        return false;
    pool->chunks = rda ? gve_qpl_chunks_alloc(adapter, num_pages) :
                   gve_create_qpl_chunked(adapter, num_pages, qpl_id);
    if (!pool->chunks) {
        deallocate(adapter->general, pool, gve_rx_pool_size(num_pages));
        return false;
    }
    rx->pbufs = pool->bufs;
    rx->qpl_chunks = pool->chunks;
    rx->rda = rda;
    rx->qpl_available = rx->qpl_count = num_pages;

    rx->desc = gve_alloc(adapter->contiguous,
                         adapter->rx_desc_cnt * sizeof(*rx->desc));
    /* desc and data rings are both indexed with rx->mask: gve_describe_device
     * clamps rx_desc_cnt to the data slot count. */
    rx->data = gve_alloc(adapter->contiguous,
                         adapter->rx_data_slot_cnt * sizeof(*rx->data));
    rx->q_res = gve_alloc(adapter->contiguous, sizeof(*rx->q_res));
    if (!rx->desc || !rx->data || !rx->q_res)
        goto fail;
    /* rx_buff_ring_size stays 0 for GQI. */
    if (!gve_setup_cmd(adapter, gve_create_rx_cmd(adapter, index, rx->q_res,
            rx->desc, rx->data, qpl_id, PAGESIZE / 2)))
        goto fail;

    rx->mask = adapter->rx_desc_cnt - 1;
    rx->head = rx->tail = 0;
    rx->qpl_head = 0;
    rx->irq_db_index =
        &adapter->irq_db_indices[GVE_IRQ_DB_RX(nq, index)].index;

    gve_rx_init(rx);
    write_barrier();    /* the RX handler takes this as ready */
    rx->adapter = adapter;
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

  fail:
    gve_release_rx_queue(adapter, rx, index);
    return false;
}

static void gve_destroy_rx_queue(gve adapter, gve_rx_queue rx,
                                  u32 index)
{
    gve_destroy_queue_cmd(adapter, GVE_ADMINQ_DESTROY_RX_QUEUE, index);

    /* No admin command runs under service_lock: the page list is only recorded
     * here (gve_qpl_unregister_all). */
    spin_lock(&rx->service_lock);

    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    gve_release_rx_queue(adapter, rx, index);
    spin_unlock(&rx->service_lock);
}

static void gve_release_tx_queue_dqo(gve adapter, gve_tx_dqo_queue tx,
                                     u32 index)
{
    u32 desc_cnt = adapter->tx_desc_cnt;
    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
    tx->q_res = NULL;
    gve_free(adapter, tx->tx_timestamps,
             desc_cnt * sizeof(*tx->tx_timestamps));
    tx->tx_timestamps = NULL;
    gve_free(adapter, tx->miss_times, desc_cnt * sizeof(*tx->miss_times));
    tx->miss_times = NULL;
    gve_free(adapter, tx->seg_counts, desc_cnt * sizeof(*tx->seg_counts));
    tx->seg_counts = NULL;
    gve_free(adapter, tx->pending, desc_cnt * sizeof(*tx->pending));
    tx->pending = NULL;
    gve_dma_free(adapter, tx->compl, desc_cnt * sizeof(*tx->compl));
    tx->compl = NULL;
    gve_dma_free(adapter, tx->desc, desc_cnt * sizeof(*tx->desc));
    tx->desc = NULL;
    gve_free(adapter, tx->free_tags, desc_cnt * sizeof(*tx->free_tags));
    tx->free_tags = NULL;
    gve_free(adapter, tx->tag_qpl_n, desc_cnt * sizeof(*tx->tag_qpl_n));
    tx->tag_qpl_n = NULL;
    gve_free(adapter, tx->tag_qpl_slots,
             desc_cnt * sizeof(*tx->tag_qpl_slots));
    tx->tag_qpl_slots = NULL;
    gve_free(adapter, tx->qpl_slot_list,
             tx->qpl_num_slots * sizeof(*tx->qpl_slot_list));
    tx->qpl_slot_list = NULL;
    if (tx->qpl_base) {
        gve_qpl_unregister_later(adapter, index, tx->qpl_base,
                                 (u64)adapter->tx_pages_per_qpl * PAGESIZE,
                                 NULL);
        tx->qpl_base = NULL;
    }
}

static boolean gve_create_tx_queue_dqo(gve adapter,
                                        gve_tx_dqo_queue tx, u32 index)
{
    u16 desc_cnt  = adapter->tx_desc_cnt;

    tx->desc = gve_alloc(adapter->contiguous, desc_cnt * sizeof(*tx->desc));
    tx->compl = gve_alloc(adapter->contiguous, desc_cnt * sizeof(*tx->compl));
    tx->pending = gve_alloc(adapter->general,
                            desc_cnt * sizeof(*tx->pending));
    tx->seg_counts = gve_alloc(adapter->general,
                               desc_cnt * sizeof(*tx->seg_counts));
    tx->miss_times = gve_alloc(adapter->general,
                               desc_cnt * sizeof(*tx->miss_times));
    tx->q_res = gve_alloc(adapter->contiguous, sizeof(*tx->q_res));
    tx->tx_timestamps = gve_alloc(adapter->general,
                                  desc_cnt * sizeof(*tx->tx_timestamps));
    tx->free_tags = gve_alloc(adapter->general,
                              desc_cnt * sizeof(*tx->free_tags));
    if (!tx->desc || !tx->compl || !tx->pending || !tx->seg_counts ||
        !tx->miss_times || !tx->q_res || !tx->tx_timestamps ||
        !tx->free_tags || !gve_alloc_br(adapter, &tx->br))
        goto fail;

    /* DQO-QPL: registered bounce slots, managed as a free list. */
    if (adapter->dqo_qpl) {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl, index);
        if (!tx->qpl_base)
            goto fail;
        tx->qpl_num_slots = (u32)adapter->tx_pages_per_qpl *
                            (PAGESIZE / GVE_DQO_BUF_SIZE);
        tx->qpl_slot_list = gve_alloc(adapter->general,
                                      tx->qpl_num_slots *
                                      sizeof(*tx->qpl_slot_list));
        tx->tag_qpl_slots = gve_alloc(adapter->general,
                                      desc_cnt * sizeof(*tx->tag_qpl_slots));
        tx->tag_qpl_n = gve_alloc(adapter->general,
                                  desc_cnt * sizeof(*tx->tag_qpl_n));
        if (!tx->qpl_slot_list || !tx->tag_qpl_slots || !tx->tag_qpl_n)
            goto fail;
    }

    struct gve_adminq_command *cmd = gve_create_tx_cmd(adapter, index,
        tx->q_res, tx->desc,
        adapter->dqo_qpl ? index : GVE_RAW_ADDRESSING_QPL_ID);
    cmd->create_tx_queue.tx_comp_ring_addr    =
        htobe64(physical_from_virtual(tx->compl));
    cmd->create_tx_queue.tx_comp_ring_size    = htobe16(desc_cnt);

    if (!gve_setup_cmd(adapter, cmd))
        goto fail;

    tx->mask             = desc_cnt - 1;
    tx->head             = 0;
    tx->desc_tail        = 0;
    tx->compl_head       = 0;
    tx->expected_gen     = 1;  /* device writes gen=1 on first pass */
    tx->adapter          = adapter;
    tx->stuck            = false;
    tx->running          = true;
    tx->irq_armed        = false;
    tx->last_re_idx      = 0;
    tx->db_idx           = be32toh(tx->q_res->db_index);
    tx->irq_db_idx       = be32toh(adapter->irq_db_indices[
        GVE_IRQ_DB_TX(adapter->num_queues, index)].index);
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
    gve_tx_init_dqo(tx);
    return true;

  fail:
    gve_release_tx_queue_dqo(adapter, tx, index);
    return false;
}

static void gve_destroy_tx_queue_dqo(gve adapter,
                                      gve_tx_dqo_queue tx, u32 index)
{
    gve_destroy_queue_cmd(adapter, GVE_ADMINQ_DESTROY_TX_QUEUE, index);

    /* Exclude a drain running on another CPU. */
    spin_lock(&tx->ring_mtx);
    gve_drop_br(tx->br);
    /* In-flight pbufs (QPL formats have none). */
    gve_free_pbufs(adapter, tx->pending, tx->mask + 1);
    gve_release_tx_queue_dqo(adapter, tx, index);
    spin_unlock(&tx->ring_mtx);
}

static void gve_release_rx_queue_dqo(gve adapter, gve_rx_dqo_queue rx,
                                     u32 index)
{
    u32 num_bufs = rx->num_bufs;
    gve_dma_free(adapter, rx->q_res, sizeof(*rx->q_res));
    rx->q_res = NULL;
    gve_dma_free(adapter, rx->compl_ring,
                 num_bufs * sizeof(*rx->compl_ring));
    rx->compl_ring = NULL;
    gve_dma_free(adapter, rx->buf_ring, num_bufs * sizeof(*rx->buf_ring));
    rx->buf_ring = NULL;
    gve_free(adapter, rx->free_ids, num_bufs * sizeof(*rx->free_ids));
    rx->free_ids = NULL;
    gve_free(adapter, rx->pbufs, num_bufs * sizeof(*rx->pbufs));
    rx->pbufs = NULL;
    if (rx->qpl_base) {
        gve_qpl_unregister_later(adapter, adapter->num_queues + index,
                                 rx->qpl_base,
                                 (u64)gve_dqo_rx_qpl_pages(num_bufs) * PAGESIZE,
                                 NULL);
        rx->qpl_base = NULL;
    }
}

static boolean gve_create_rx_queue_dqo(gve adapter,
                                        gve_rx_dqo_queue rx, u32 index)
{
    /* Both rings are sized by rx_desc_cnt: rx_pages_per_qpl may be 0 on DQO
     * devices. */
    u32 num_bufs  = adapter->rx_desc_cnt;
    u32 nq        = adapter->num_queues;

    rx->num_bufs = num_bufs;
    rx->pbufs = gve_alloc(adapter->general, num_bufs * sizeof(*rx->pbufs));
    rx->free_ids = gve_alloc(adapter->general,
                             num_bufs * sizeof(*rx->free_ids));
    rx->buf_ring = gve_alloc(adapter->contiguous,
                             num_bufs * sizeof(*rx->buf_ring));
    rx->compl_ring = gve_alloc(adapter->contiguous,
                               num_bufs * sizeof(*rx->compl_ring));
    rx->q_res = gve_alloc(adapter->contiguous, sizeof(*rx->q_res));
    if (!rx->pbufs || !rx->free_ids || !rx->buf_ring || !rx->compl_ring ||
        !rx->q_res)
        goto fail;
    for (u32 i = 0; i < num_bufs; i++)
        rx->free_ids[i] = (u16)i;

    if (adapter->dqo_qpl) {
        rx->qpl_base = gve_create_qpl(adapter, gve_dqo_rx_qpl_pages(num_bufs),
                                      nq + index);
        if (!rx->qpl_base)
            goto fail;
        rx->qpl_base_phys = physical_from_virtual(rx->qpl_base);
    }

    /* The descriptor ring is the completion ring, the data ring the buffer
     * ring. */
    struct gve_adminq_command *cmd = gve_create_rx_cmd(adapter, index,
        rx->q_res, rx->compl_ring, rx->buf_ring,
        adapter->dqo_qpl ? (nq + index) : GVE_RAW_ADDRESSING_QPL_ID,
        GVE_DQO_BUF_SIZE);
    cmd->create_rx_queue.rx_buff_ring_size   = htobe16(num_bufs);

    if (!gve_setup_cmd(adapter, cmd))
        goto fail;

    rx->mask          = num_bufs - 1;
    rx->buf_head      = 0;
    rx->compl_head    = 0;
    rx->expected_gen  = 1;
    rx->next_to_use   = 0;
    rx->next_to_clean = num_bufs;  /* free list starts full: all IDs available */
    rx->irq_db_index  =
        &adapter->irq_db_indices[GVE_IRQ_DB_RX(nq, index)].index;
    rx->db_idx        = be32toh(rx->q_res->db_index);

    gve_rx_dqo_init(rx);
    write_barrier();    /* the RX handler takes this as ready */
    rx->adapter = adapter;
    rx->first_interrupt        = false;
    rx->no_interrupt_event_cnt = 0;
    rx->empty_rx_queue         = 0;
    rx->idx                    = index;
    rx->ctx_head               = NULL;
    rx->drop_pkt               = false;
    rx->db_head                = 0;
    gve_rx_dqo_fill(rx);
    /* The RX interrupt is armed at turnup (gve_turnup_irqs), not here. */
    return true;

  fail:
    gve_release_rx_queue_dqo(adapter, rx, index);
    return false;
}

static void gve_destroy_rx_queue_dqo(gve adapter,
                                      gve_rx_dqo_queue rx, u32 index)
{
    gve_destroy_queue_cmd(adapter, GVE_ADMINQ_DESTROY_RX_QUEUE, index);

    /* No admin command runs under service_lock: the page list is only recorded
     * here (gve_qpl_unregister_all). */
    spin_lock(&rx->service_lock);

    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    /* Posted RX buffers. */
    gve_free_pbufs(adapter, rx->pbufs, rx->num_bufs);
    gve_release_rx_queue_dqo(adapter, rx, index);
    spin_unlock(&rx->service_lock);
}

/* The device, MSI-X, registered-page, CPU and io-queues limits. */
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

    int msix_avail = pci_get_msix_count(adapter->pdev);
    if (msix_avail > 1)
        nq = MIN(nq, (u32)((msix_avail - 1) / 2));

    /* Fewer queues if minimum-size DQO-QPL rings would not fit the limit. */
    if (adapter->dqo_qpl && adapter->max_registered_pages) {
        u32 min_pair = gve_dqo_pair_pages(GVE_MIN_RING_SIZE, GVE_MIN_RING_SIZE);
        nq = (u32)MIN((u64)nq, MAX(adapter->max_registered_pages / min_pair, 1));
    }
    if (!adapter->dqo && !adapter->raw_addressing &&
        adapter->max_registered_pages) {
        u32 min_pair = MAX(gve_gqi_min_pair_pages(adapter), 1);
        u64 fits = MAX(adapter->max_registered_pages / min_pair, 1);
        nq = (u32)MIN((u64)nq, fits);
    }

    nq = MIN(nq, (u32)total_processors);

    u64 manifest_val = 0;
    if (config && get_u64(config, sym_this("io-queues"), &manifest_val)
            && manifest_val > 0)
        nq = MIN(nq, (u32)manifest_val);

    if (nq == 0)
        nq = 1;

    return nq;
}

/* Destroy the first ntx TX and nrx RX queues, then their page lists. */
static void gve_destroy_queues(gve adapter, u32 ntx, u32 nrx)
{
    for (u32 i = 0; i < nrx; i++) {
        if (adapter->dqo)
            gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
        else
            gve_destroy_rx_queue(adapter, &adapter->rx[i], i);
    }
    for (u32 i = 0; i < ntx; i++) {
        if (adapter->dqo)
            gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
        else
            gve_destroy_tx_queue(adapter, &adapter->tx[i], i);
    }
    gve_qpl_unregister_all(adapter);
}

static boolean gve_try_setup_queues(gve adapter)
{
    u32 nq = adapter->num_queues;
    u32 ntx, nrx = 0;

    adapter->setup_dev_err = false;
    for (ntx = 0; ntx < nq; ntx++) {
        if (!(adapter->dqo ?
              gve_create_tx_queue_dqo(adapter, &adapter->tx_dqo[ntx], ntx) :
              gve_create_tx_queue(adapter, &adapter->tx[ntx], ntx)))
            goto err;
    }
    for (; nrx < nq; nrx++) {
        if (!(adapter->dqo ?
              gve_create_rx_queue_dqo(adapter, &adapter->rx_dqo[nrx], nrx) :
              gve_create_rx_queue(adapter, &adapter->rx[nrx], nrx)))
            goto err;
    }
    return true;

  err:
    gve_destroy_queues(adapter, ntx, nrx);
    return false;
}

/* Halve the rings down to GVE_MIN_RING_SIZE while allocation fails.  Each call
 * starts again from the device-reported sizes. */
boolean gve_setup_queues(gve adapter)
{
    adapter->tx_desc_cnt      = adapter->tx_desc_cnt_dev;
    adapter->rx_desc_cnt      = adapter->rx_desc_cnt_dev;
    adapter->tx_pages_per_qpl = adapter->tx_pages_per_qpl_dev;
    adapter->rx_data_slot_cnt = adapter->rx_data_slot_cnt_dev;
    if (!gve_fit_page_budget(adapter))
        return false;

    for (;;) {
        if (gve_try_setup_queues(adapter))
            return true;

        /* A refusal by the device would repeat with smaller rings. */
        if (adapter->setup_dev_err)
            return false;

        /* Nor would smaller rings help a dead admin queue. */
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
        if (!gve_fit_page_budget(adapter))   /* DQO-QPL pages follow the rings */
            return false;
        rprintf("GVE: ring alloc failed, retrying with "
                "TX %u / RX %u slots\n",
                adapter->tx_desc_cnt, adapter->rx_desc_cnt);
    }
}

/* Only for a failed setup, after NETIF_FLAG_UP was cleared under global_lock:
 * no sender can reach the rings.  Not for a failed reset, where one may still
 * be about to enqueue. */
void gve_free_tx_rings(gve adapter)
{
    for (u32 i = 0; i < adapter->num_queues; i++) {
        queue *brp = adapter->dqo ? &adapter->tx_dqo[i].br : &adapter->tx[i].br;
        if (!*brp)
            continue;
        gve_drop_br(*brp);
        deallocate_queue(*brp);
        *brp = NULL;
    }
}

void gve_teardown_queues(gve adapter)
{
    gve_destroy_queues(adapter, adapter->num_queues, adapter->num_queues);
}
