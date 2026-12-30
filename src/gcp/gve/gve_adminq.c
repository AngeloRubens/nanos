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
static boolean gve_dqo_qpl_fit(gve adapter)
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

/*
 * Free memory the device was given.  If an admin command has timed out while
 * dma_defer is set (probe, setup, reset), the device may still use the memory
 * until the admin queue is released: record the block for
 * gve_dma_deferred_done.  The block is never written; if no list node can be
 * allocated it is leaked.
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

/* Defer the pbufs of one ring: one node holding a copy of the pointers.  They
 * are leaked if that cannot be allocated. */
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

/* After the admin queue release: free the deferred blocks and pbufs, or leak
 * them if the device did not let go. */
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

/* One contiguous block, for page lists that are addressed at arbitrary
 * offsets or by one base address. */
static void *gve_create_qpl(gve adapter, u16 num_pages, u32 id)
{
    void *qpl_base = allocate(adapter->contiguous,
                              num_pages * PAGESIZE);
    if (qpl_base == INVALID_ADDRESS)
        return qpl_base;
    if (gve_register_qpl(adapter, num_pages, id, qpl_base, NULL))
        return qpl_base;
    gve_dma_free(adapter, qpl_base, num_pages * PAGESIZE);
    return INVALID_ADDRESS;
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
            while (c--)
                deallocate(adapter->contiguous, chunks[c],
                           gve_qpl_chunk_bytes(num_pages, c));
            deallocate(adapter->general, chunks, n * sizeof(*chunks));
            return INVALID_ADDRESS;
        }
    }
    return chunks;
}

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

static void gve_destroy_qpl(gve adapter, void *qpl_base,
                             u16 num_pages, u32 id)
{
    if (gve_unregister_qpl(adapter, id))
        gve_dma_free(adapter, qpl_base, num_pages * PAGESIZE);
}

/* The device may refuse to unregister a page list while any queue exists (seen
 * on GCE n4): destroy functions only record their list, and
 * gve_qpl_unregister_all runs after the last queue is destroyed. */
static void gve_qpl_unregister_later(gve adapter, u32 id, void *base,
                                     u64 bytes, void **chunks, u32 num_pages)
{
    u32 n = adapter->qpl_unreg_n;
    if (n >= sizeof(adapter->qpl_unreg) / sizeof(adapter->qpl_unreg[0])) {
        /* Cannot happen: at most two page lists per queue. */
        if (!gve_unregister_qpl(adapter, id))
            return;
        if (base)
            gve_dma_free(adapter, base, bytes);
        if (chunks)
            gve_qpl_chunks_free(adapter, chunks, num_pages);
        return;
    }
    adapter->qpl_unreg[n].id = id;
    adapter->qpl_unreg[n].base = base;
    adapter->qpl_unreg[n].bytes = bytes;
    adapter->qpl_unreg[n].chunks = chunks;
    adapter->qpl_unreg[n].num_pages = num_pages;
    adapter->qpl_unreg_n = n + 1;
}

static void gve_destroy_qpl_later(gve adapter, void *qpl_base,
                                  u32 num_pages, u32 id)
{
    gve_qpl_unregister_later(adapter, id, qpl_base,
                             (u64)num_pages * PAGESIZE, NULL, 0);
}

static void gve_qpl_unregister_all(gve adapter)
{
    u32 n = adapter->qpl_unreg_n;
    adapter->qpl_unreg_n = 0;
    /* Ascending id order, as validated on hardware. */
    for (u32 i = 1; i < n; i++) {
        for (u32 j = i; j > 0 &&
                 adapter->qpl_unreg[j - 1].id > adapter->qpl_unreg[j].id; j--) {
            typeof(adapter->qpl_unreg[0]) t = adapter->qpl_unreg[j];
            adapter->qpl_unreg[j] = adapter->qpl_unreg[j - 1];
            adapter->qpl_unreg[j - 1] = t;
        }
    }
    for (u32 i = 0; i < n; i++) {
        if (!gve_unregister_qpl(adapter, adapter->qpl_unreg[i].id))
            continue;   /* still registered: its pages are leaked */
        if (adapter->qpl_unreg[i].base)
            gve_dma_free(adapter, adapter->qpl_unreg[i].base,
                         adapter->qpl_unreg[i].bytes);
        if (adapter->qpl_unreg[i].chunks)
            gve_qpl_chunks_free(adapter, adapter->qpl_unreg[i].chunks,
                                adapter->qpl_unreg[i].num_pages);
    }
}

/* QPL ids: TX queue i uses i, RX queue i uses num_queues + i. */

static boolean gve_create_tx_queue(gve adapter, gve_tx_queue tx,
                                    u32 index)
{
    boolean rda = adapter->raw_addressing;

    if (rda) {
        tx->qpl_base = NULL;
        tx->pending  = allocate(adapter->general,
                                adapter->tx_desc_cnt * sizeof(*tx->pending));
        if (tx->pending == INVALID_ADDRESS)
            return false;
        zero(tx->pending, adapter->tx_desc_cnt * sizeof(*tx->pending));
    } else {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl,
                                      index);
        if (tx->qpl_base == INVALID_ADDRESS)
            return false;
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
    if (tx->desc == INVALID_ADDRESS)
        goto err_after_mode_alloc;

    tx->q_res = allocate(adapter->contiguous, sizeof(*tx->q_res));
    if (tx->q_res == INVALID_ADDRESS)
        goto err_after_desc;

    tx->tx_timestamps = allocate(adapter->general,
                                  adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
    if (tx->tx_timestamps == INVALID_ADDRESS)
        goto err_after_q_res;
    zero(tx->tx_timestamps, adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));

    /* The software ring outlives the queue: see gve_destroy_tx_queue. */
    if (!tx->br) {
        queue br = allocate_queue(adapter->general, GVE_BUF_RING_SIZE);
        if (br == INVALID_ADDRESS)
            goto err_after_timestamps;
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

    if (!gve_setup_cmd(adapter, cmd))
        goto err_after_timestamps;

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
    gve_tx_init_gqi(tx);
    return true;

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

    /* Exclude a drain running on another CPU. */
    spin_lock(&tx->ring_mtx);

    struct pbuf *p;
    while ((p = dequeue(tx->br)) != INVALID_ADDRESS)
        pbuf_free(p);
    /* tx->br stays allocated: lwIP has no big lock, so a sender that passed
     * gve_netif_up() before a reset may still enqueue (the reset kicks the
     * ring when done).  Only a failed setup frees it (gve_free_tx_rings). */

    gve_dma_free(adapter, tx->q_res, sizeof(*tx->q_res));
    tx->q_res = NULL;
    deallocate(adapter->general, tx->tx_timestamps,
               adapter->tx_desc_cnt * sizeof(*tx->tx_timestamps));
    tx->tx_timestamps = NULL;
    gve_dma_free(adapter, tx->desc,
               adapter->tx_desc_cnt * sizeof(*tx->desc));
    tx->desc = NULL;
    if (adapter->raw_addressing) {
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
        gve_destroy_qpl_later(adapter, tx->qpl_base,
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
        rx->qpl_chunks = NULL;
        return false;
    }
    rx->rda = rda;

    rx->qpl_available = rx->qpl_count = num_pages;

    rx->pbufs = allocate(adapter->general,
                         rx->qpl_count * sizeof(*rx->pbufs));
    if (rx->pbufs == INVALID_ADDRESS)
        goto err_after_qpl;

    rx->desc = allocate(adapter->contiguous,
                        adapter->rx_desc_cnt * sizeof(*rx->desc));
    if (rx->desc == INVALID_ADDRESS)
        goto err_after_pbufs;

    /* desc and data rings are both indexed with rx->mask: gve_describe_device
     * clamps rx_desc_cnt to the data slot count. */
    rx->data = allocate(adapter->contiguous,
                        adapter->rx_data_slot_cnt * sizeof(*rx->data));
    if (rx->data == INVALID_ADDRESS)
        goto err_after_desc;

    rx->q_res = allocate(adapter->contiguous, sizeof(*rx->q_res));
    if (rx->q_res == INVALID_ADDRESS)
        goto err_after_data;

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
    /* rx_buff_ring_size stays 0 for GQI. */

    if (!gve_setup_cmd(adapter, cmd))
        goto err_after_q_res;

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
    if (rda || gve_unregister_qpl(adapter, qpl_id))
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

    /* No admin command runs under service_lock: the page list is only recorded
     * here (gve_qpl_unregister_all). */
    spin_lock(&rx->service_lock);

    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    /* Bounded wait for delivered pbufs: lwIP may keep them in a receive
     * buffer. */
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
        /* The pbuf structs are in rx->pbufs and their data in the page list:
         * freeing either would leave the stack a dangling pointer.
         * Leak both. */
        msg_err("GVE: RX teardown: queue %d still has buffers held by the "
                "stack; leaking its pbuf pool and page list", index);
        if (!adapter->raw_addressing)
            gve_qpl_unregister_later(adapter, nq + index, NULL, 0, NULL, 0);
    } else {
        deallocate(adapter->general, rx->pbufs,
                   rx->qpl_count * sizeof(*rx->pbufs));
        if (!adapter->raw_addressing)
            gve_qpl_unregister_later(adapter, nq + index, NULL, 0,
                                     rx->qpl_chunks,
                                     adapter->rx_data_slot_cnt);
        else
            gve_qpl_chunks_free(adapter, rx->qpl_chunks,
                                adapter->rx_data_slot_cnt);
    }
    rx->pbufs = NULL;
    rx->qpl_chunks = NULL;
    spin_unlock(&rx->service_lock);
}

static boolean gve_create_tx_queue_dqo(gve adapter,
                                        gve_tx_dqo_queue tx, u32 index)
{
    u16 desc_cnt  = adapter->tx_desc_cnt;

    tx->desc = allocate(adapter->contiguous,
                        desc_cnt * sizeof(*tx->desc));
    if (tx->desc == INVALID_ADDRESS)
        return false;

    tx->compl = allocate(adapter->contiguous,
                         desc_cnt * sizeof(*tx->compl));
    if (tx->compl == INVALID_ADDRESS)
        goto err_compl;
    zero(tx->compl, desc_cnt * sizeof(*tx->compl));

    tx->pending = allocate(adapter->general,
                           desc_cnt * sizeof(*tx->pending));
    if (tx->pending == INVALID_ADDRESS)
        goto err_pending;
    zero(tx->pending, desc_cnt * sizeof(*tx->pending));

    tx->seg_counts = allocate(adapter->general,
                              desc_cnt * sizeof(*tx->seg_counts));
    if (tx->seg_counts == INVALID_ADDRESS)
        goto err_seg_counts;
    zero(tx->seg_counts, desc_cnt * sizeof(*tx->seg_counts));

    tx->miss_times = allocate(adapter->general,
                              desc_cnt * sizeof(*tx->miss_times));
    if (tx->miss_times == INVALID_ADDRESS)
        goto err_miss;
    zero(tx->miss_times, desc_cnt * sizeof(*tx->miss_times));

    tx->q_res = allocate(adapter->contiguous, sizeof(*tx->q_res));
    if (tx->q_res == INVALID_ADDRESS)
        goto err_q_res;

    tx->tx_timestamps = allocate(adapter->general,
                                  desc_cnt * sizeof(*tx->tx_timestamps));
    if (tx->tx_timestamps == INVALID_ADDRESS)
        goto err_after_q_res;
    zero(tx->tx_timestamps, desc_cnt * sizeof(*tx->tx_timestamps));

    /* The software ring outlives the queue: see gve_destroy_tx_queue_dqo. */
    if (!tx->br) {
        queue br = allocate_queue(adapter->general, GVE_BUF_RING_SIZE);
        if (br == INVALID_ADDRESS)
            goto err_timestamps;
        tx->br = br;
    }

    tx->free_tags = allocate(adapter->general,
                             desc_cnt * sizeof(*tx->free_tags));
    if (tx->free_tags == INVALID_ADDRESS)
        goto err_timestamps;

    /* DQO-QPL: registered bounce slots, managed as a free list. */
    if (adapter->dqo_qpl) {
        tx->qpl_base = gve_create_qpl(adapter, adapter->tx_pages_per_qpl, index);
        if (tx->qpl_base == INVALID_ADDRESS)
            goto err_free_tags;
        tx->qpl_num_slots = (u32)adapter->tx_pages_per_qpl *
                            (PAGESIZE / GVE_DQO_BUF_SIZE);
        tx->qpl_slot_list = allocate(adapter->general,
                                     tx->qpl_num_slots *
                                     sizeof(*tx->qpl_slot_list));
        if (tx->qpl_slot_list == INVALID_ADDRESS)
            goto err_qpl;
        tx->tag_qpl_slots = allocate(adapter->general,
                                     desc_cnt * sizeof(*tx->tag_qpl_slots));
        if (tx->tag_qpl_slots == INVALID_ADDRESS)
            goto err_slot_list;
        tx->tag_qpl_n = allocate(adapter->general,
                                 desc_cnt * sizeof(*tx->tag_qpl_n));
        if (tx->tag_qpl_n == INVALID_ADDRESS)
            goto err_tag_slots;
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

    if (!gve_setup_cmd(adapter, cmd))
        goto err_cmd;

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

    /* Exclude a drain running on another CPU. */
    spin_lock(&tx->ring_mtx);

    struct pbuf *p;
    while ((p = dequeue(tx->br)) != INVALID_ADDRESS)
        pbuf_free(p);
    /* tx->br stays allocated: lwIP has no big lock, so a sender that passed
     * gve_netif_up() before a reset may still enqueue (the reset kicks the
     * ring when done).  Only a failed setup frees it (gve_free_tx_rings). */

    u16 desc_cnt = adapter->tx_desc_cnt;
    /* In-flight pbufs, deferred if the device may still read them (QPL formats
     * have none). */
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
        gve_destroy_qpl_later(adapter, tx->qpl_base,
                              adapter->tx_pages_per_qpl, index);
        tx->qpl_base = NULL;
    }

    spin_unlock(&tx->ring_mtx);
}

static boolean gve_create_rx_queue_dqo(gve adapter,
                                        gve_rx_dqo_queue rx, u32 index)
{
    /* Both rings are sized by rx_desc_cnt: rx_pages_per_qpl may be 0 on DQO
     * devices. */
    u32 num_bufs  = adapter->rx_desc_cnt;
    u32 nq        = adapter->num_queues;
    u32 qpl_pages = gve_dqo_rx_qpl_pages(num_bufs);

    rx->pbufs = allocate(adapter->general,
                         num_bufs * sizeof(*rx->pbufs));
    if (rx->pbufs == INVALID_ADDRESS)
        return false;
    zero(rx->pbufs, num_bufs * sizeof(*rx->pbufs));

    rx->free_ids = allocate(adapter->general,
                            num_bufs * sizeof(*rx->free_ids));
    if (rx->free_ids == INVALID_ADDRESS)
        goto err_free_ids;
    for (u32 i = 0; i < num_bufs; i++)
        rx->free_ids[i] = (u16)i;

    rx->buf_ring = allocate(adapter->contiguous,
                            num_bufs * sizeof(*rx->buf_ring));
    if (rx->buf_ring == INVALID_ADDRESS)
        goto err_buf_ring;
    zero(rx->buf_ring, num_bufs * sizeof(*rx->buf_ring));

    rx->compl_ring = allocate(adapter->contiguous,
                              num_bufs * sizeof(*rx->compl_ring));
    if (rx->compl_ring == INVALID_ADDRESS)
        goto err_compl_ring;
    zero(rx->compl_ring, num_bufs * sizeof(*rx->compl_ring));

    rx->q_res = allocate(adapter->contiguous, sizeof(*rx->q_res));
    if (rx->q_res == INVALID_ADDRESS)
        goto err_q_res;

    if (adapter->dqo_qpl) {
        rx->qpl_base = gve_create_qpl(adapter, qpl_pages, nq + index);
        if (rx->qpl_base == INVALID_ADDRESS)
            goto err_qpl;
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

    if (!gve_setup_cmd(adapter, cmd))
        goto err_cmd;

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

    gve_rx_dqo_init(rx);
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

    /* No admin command runs under service_lock: the page list is only recorded
     * here (gve_qpl_unregister_all). */
    spin_lock(&rx->service_lock);

    if (rx->ctx_head) {
        pbuf_free(rx->ctx_head);
        rx->ctx_head = NULL;
    }

    /* Posted RX buffers.  Deferred if the destroy command timed out: the
     * device may still write them. */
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
        gve_destroy_qpl_later(adapter, rx->qpl_base, qpl_pages,
                              adapter->num_queues + index);
        rx->qpl_base = NULL;
    }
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

static boolean gve_try_setup_queues(gve adapter)
{
    u32 nq = adapter->num_queues;
    u32 i;

    adapter->setup_dev_err = false;
    if (adapter->dqo) {
        for (i = 0; i < nq; i++) {
            if (!gve_create_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i))
                goto err_tx_dqo;
        }
        for (i = 0; i < nq; i++) {
            if (!gve_create_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i))
                goto err_rx_dqo;
        }
        return true;

      err_rx_dqo:
        for (u32 j = 0; j < i; j++)
            gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[j], j);
        i = nq;
      err_tx_dqo:
        for (u32 j = 0; j < i; j++)
            gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[j], j);
        gve_qpl_unregister_all(adapter);
        return false;
    }

    for (i = 0; i < nq; i++) {
        if (!gve_create_tx_queue(adapter, &adapter->tx[i], i))
            goto err_tx;
    }
    for (i = 0; i < nq; i++) {
        if (!gve_create_rx_queue(adapter, &adapter->rx[i], i))
            goto err_rx;
    }
    return true;

  err_rx:
    for (u32 j = 0; j < i; j++)
        gve_destroy_rx_queue(adapter, &adapter->rx[j], j);
    i = nq;
  err_tx:
    for (u32 j = 0; j < i; j++)
        gve_destroy_tx_queue(adapter, &adapter->tx[j], j);
    gve_qpl_unregister_all(adapter);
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
    if (!gve_dqo_qpl_fit(adapter))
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
        if (!gve_dqo_qpl_fit(adapter))   /* DQO-QPL pages follow the rings */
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
        for (u32 i = 0; i < nq; i++)
            gve_destroy_rx_queue_dqo(adapter, &adapter->rx_dqo[i], i);
        for (u32 i = 0; i < nq; i++)
            gve_destroy_tx_queue_dqo(adapter, &adapter->tx_dqo[i], i);
        gve_qpl_unregister_all(adapter);
    } else {
        for (u32 i = 0; i < nq; i++)
            gve_destroy_rx_queue(adapter, &adapter->rx[i], i);
        for (u32 i = 0; i < nq; i++)
            gve_destroy_tx_queue(adapter, &adapter->tx[i], i);
        gve_qpl_unregister_all(adapter);
    }
}
