/* Private types and declarations of the gVNIC driver. */

#include <kernel.h>
#include <lwip.h>
#include <net/net.h>
#include <netif/ethernet.h>
#include <pci.h>

#include "gve.h"

//#define GVE_DEBUG
#ifdef GVE_DEBUG
#define gve_debug(x, ...) do { rprintf("GVE: " x "\n", ##__VA_ARGS__); } while (0)
#else
#define gve_debug(x, ...)
#endif

#define PCI_VENDOR_ID_GOOGLE    0x1ae0
#define PCI_DEV_ID_GVNIC        0x0042

#define GVE_REGISTER_BAR    0
#define GVE_DOORBELL_BAR    2

#define GVE_REG_DEVICE_STATUS   0x00
#define GVE_REG_MAX_TX_QUEUES   0x08
#define GVE_REG_MAX_RX_QUEUES   0x0C
#define GVE_REG_ADMINQ_PFN      0x10
#define GVE_REG_ADMINQ_DOORBELL 0x14
#define GVE_REG_ADMINQ_EVT_CNT  0x18

#define GVE_DEVICE_STATUS_RESET         htobe32(U32_FROM_BIT(1))
#define GVE_DEVICE_STATUS_LINK_STATUS   htobe32(U32_FROM_BIT(2))

/* Each pair uses 2 MSI-X vectors, plus one management vector. */
#define GVE_MAX_IO_QUEUES   16

/* TX completion deadline. */
#define GVE_TX_WATCHDOG_MS          5000

#define GVE_WATCHDOG_INTERVAL_MS    1000

/* Watchdog ticks with RX work and no interrupt before a reset. */
#define GVE_MAX_NO_INTERRUPT_ITERATIONS  3

/* Timed-out TX packets that trigger a reset. */
#define GVE_TX_STUCK_THRESHOLD          128

/* QPL copy padding.  Some arm64 CPUs have 128-byte cachelines. */
#define GVE_TX_PAD  DEFAULT_CACHELINE_SIZE

/* RX completions per pass, and passes per service run. */
#define GVE_RX_BUDGET    64
#define GVE_CLEAN_BUDGET  8

/* QPL id that selects direct physical addresses (DQO-RDA). */
#define GVE_RAW_ADDRESSING_QPL_ID   0xFFFFFFFFu

#define GVE_DEV_OPT_ID_DQO_RDA             0x4
#define GVE_DEV_OPT_ID_DQO_QPL             0x7
#define GVE_DEV_OPT_ID_RSS_CONFIG          0xe

/* Data bytes of the options used; a newer device may send more. */
#define GVE_DEV_OPT_LEN_RSS_CONFIG   8
#define GVE_DEV_OPT_LEN_DQO_RDA      8
#define GVE_DEV_OPT_LEN_DQO_QPL      8

/* Admin queue polling uses exponential backoff. */
#define GVE_ADMINQ_MIN_POLL_US  100
#define GVE_ADMINQ_MAX_POLL_US  5000
/* About 10 s in total. */
#define GVE_ADMINQ_MAX_POLLS    2000

enum gve_adminq_opcode {
    GVE_ADMINQ_DESCRIBE_DEVICE = 1,
    GVE_ADMINQ_CONFIGURE_DEVICE_RESOURCES,
    GVE_ADMINQ_REGISTER_PAGE_LIST,
    GVE_ADMINQ_UNREGISTER_PAGE_LIST,
    GVE_ADMINQ_CREATE_TX_QUEUE,
    GVE_ADMINQ_CREATE_RX_QUEUE,
    GVE_ADMINQ_DESTROY_TX_QUEUE,
    GVE_ADMINQ_DESTROY_RX_QUEUE,
    GVE_ADMINQ_DECONFIGURE_DEVICE_RESOURCES,
    GVE_ADMINQ_CONFIGURE_RSS = 10,
    GVE_ADMINQ_SET_DRIVER_PARAMETER = 11,
    GVE_ADMINQ_REPORT_STATS,
    GVE_ADMINQ_REPORT_LINK_SPEED,
    GVE_ADMINQ_GET_PTYPE_MAP,
    GVE_ADMINQ_VERIFY_DRIVER_COMPATIBILITY = 15,
};

/* Only the queue formats implemented, so the device offers no other. */
#define GVE_CAP1_GQI_QPL    (1ull << 0)
#define GVE_CAP1_DQO_QPL    (1ull << 2)
#define GVE_CAP1_DQO_RDA    (1ull << 3)
#define GVE_DRIVER_CAPABILITY_FLAGS1 \
    (GVE_CAP1_GQI_QPL | GVE_CAP1_DQO_QPL | GVE_CAP1_DQO_RDA)

#define GVE_VERSION_STR_LEN 128

struct gve_driver_info {
    u8  os_type;        /* 1 = Linux-compatible protocol */
    u8  driver_major;
    u8  driver_minor;
    u8  driver_sub;
    u32 os_version_major;
    u32 os_version_minor;
    u32 os_version_sub;
    u64 driver_capability_flags[4];
    u8  os_version_str1[GVE_VERSION_STR_LEN];
    u8  os_version_str2[GVE_VERSION_STR_LEN];
} __attribute__((packed));

struct gve_adminq_verify_driver_compatibility {
    u64 driver_info_len;
    u64 driver_info_addr;
} __attribute__((packed));

enum gve_adminq_status {
    GVE_ADMINQ_COMMAND_UNSET = 0,
    GVE_ADMINQ_COMMAND_PASSED,
    GVE_ADMINQ_COMMAND_ERROR_ABORTED = -16,
    GVE_ADMINQ_COMMAND_ERROR_ALREADY_EXISTS,
    GVE_ADMINQ_COMMAND_ERROR_CANCELLED,
    GVE_ADMINQ_COMMAND_ERROR_DATALOSS,
    GVE_ADMINQ_COMMAND_ERROR_DEADLINE_EXCEEDED,
    GVE_ADMINQ_COMMAND_ERROR_FAILED_PRECONDITION,
    GVE_ADMINQ_COMMAND_ERROR_INTERNAL_ERROR,
    GVE_ADMINQ_COMMAND_ERROR_INVALID_ARGUMENT,
    GVE_ADMINQ_COMMAND_ERROR_NOT_FOUND,
    GVE_ADMINQ_COMMAND_ERROR_OUT_OF_RANGE,
    GVE_ADMINQ_COMMAND_ERROR_PERMISSION_DENIED,
    GVE_ADMINQ_COMMAND_ERROR_UNAUTHENTICATED,
    GVE_ADMINQ_COMMAND_ERROR_RESOURCE_EXHAUSTED,
    GVE_ADMINQ_COMMAND_ERROR_UNAVAILABLE,
    GVE_ADMINQ_COMMAND_ERROR_UNIMPLEMENTED,
    GVE_ADMINQ_COMMAND_ERROR_UNKNOWN_ERROR,
};

struct gve_device_descriptor {
    u64 max_registered_pages;
    u16 reserved1;
    u16 tx_queue_entries;
    u16 rx_queue_entries;
    u16 default_num_queues;
    u16 mtu;
    u16 counters;
    u16 tx_pages_per_qpl;
    u16 rx_pages_per_qpl;
    u8  mac[ETH_HWADDR_LEN];
    u16 num_device_options;
    u16 total_length;
    u8  reserved2[6];
} __attribute__((packed));

/* option_length bytes of data follow each option header. */
struct gve_device_option {
    u16 option_id;
    u16 option_length;
    u32 required_features_mask;
} __attribute__((packed));

struct gve_adminq_describe_device {
    u64 device_descriptor_addr;
    u32 device_descriptor_version;
    u32 available_length;
} __attribute__((packed));

enum gve_queue_format {
    GVE_QUEUE_FORMAT_UNSPECIFIED = 0,
    GVE_GQI_RDA_FORMAT,
    GVE_GQI_QPL_FORMAT,
    GVE_DQO_RDA_FORMAT,
    GVE_DQO_QPL_FORMAT,
};

struct gve_adminq_configure_device_resources {
    u64 counter_array;
    u64 irq_db_addr;
    u32 num_counters;
    u32 num_irq_dbs;
    u32 irq_db_stride;
    u32 ntfy_blk_msix_base_idx;
    u8  queue_format;   /* enum gve_queue_format */
} __attribute__((packed));

struct gve_adminq_register_page_list {
    u32 page_list_id;
    u32 num_pages;
    u64 page_address_list_addr;
    u64 page_size;
} __attribute__((packed));

struct gve_adminq_unregister_page_list {
    u32 page_list_id;
} __attribute__((packed));

struct gve_adminq_create_tx_queue {
    u32 queue_id;
    u32 reserved;
    u64 queue_resources_addr;
    u64 tx_ring_addr;
    u32 queue_page_list_id;
    u32 ntfy_id;
    u64 tx_comp_ring_addr;
    u16 tx_ring_size;
    u16 tx_comp_ring_size;
    u8  padding[4];
} __attribute__((packed));

struct gve_adminq_create_rx_queue {
    u32 queue_id;
    u32 index;
    u32 reserved;
    u32 ntfy_id;
    u64 queue_resources_addr;
    u64 rx_desc_ring_addr;
    u64 rx_data_ring_addr;
    u32 queue_page_list_id;
    u16 rx_ring_size;
    u16 packet_buffer_size;
    u16 rx_buff_ring_size;
    u8  enable_rsc;
    u8  padding[5];
} __attribute__((packed));

struct gve_adminq_destroy_tx_queue {
    u32 queue_id;
} __attribute__((packed));

struct gve_adminq_destroy_rx_queue {
    u32 queue_id;
} __attribute__((packed));

struct gve_adminq_get_ptype_map {
    u64 ptype_map_len;
    u64 ptype_map_addr;
} __attribute__((packed));

/* RSS: flows go to lut[toeplitz(4-tuple, key) % lut_size]; be32 entries. */
#define GVE_RSS_KEY_SIZE    40
#define GVE_RSS_INDIR_SIZE  128

#define GVE_RSS_HASH_TCPV4  (1 << 1)
#define GVE_RSS_HASH_TCPV6  (1 << 4)
#define GVE_RSS_HASH_UDPV4  (1 << 6)
#define GVE_RSS_HASH_UDPV6  (1 << 7)
#define GVE_RSS_HASH_TYPES  (GVE_RSS_HASH_TCPV4 | GVE_RSS_HASH_UDPV4 | \
                             GVE_RSS_HASH_TCPV6 | GVE_RSS_HASH_UDPV6)

#define GVE_RSS_HASH_ALG_TOEPLITZ   1   /* ETH_RSS_HASH_TOP */

struct gve_adminq_configure_rss {
    u16 hash_types;
    u8  hash_alg;
    u8  reserved;
    u16 hash_key_size;
    u16 hash_lut_size;
    u64 hash_key_addr;
    u64 hash_lut_addr;
} __attribute__((packed));

#define GVE_NUM_PTYPES      1024
#define GVE_PTYPE_MAP_SIZE  (GVE_NUM_PTYPES * 2)

struct gve_adminq_command {
    u32 opcode;
    u32 status;
    union {
        struct gve_adminq_describe_device           describe_device;
        struct gve_adminq_configure_device_resources cfg_dev_resources;
        struct gve_adminq_register_page_list        register_page_list;
        struct gve_adminq_unregister_page_list      unregister_page_list;
        struct gve_adminq_create_tx_queue           create_tx_queue;
        struct gve_adminq_create_rx_queue           create_rx_queue;
        struct gve_adminq_destroy_tx_queue          destroy_tx_queue;
        struct gve_adminq_destroy_rx_queue          destroy_rx_queue;
        struct gve_adminq_get_ptype_map             get_ptype_map;
        struct gve_adminq_configure_rss             configure_rss;
        struct gve_adminq_verify_driver_compatibility verify_driver_compat;
        u8 padding[56];     /* struct size = 64 bytes */
    };
} __attribute__((packed));

/* GQI IRQ doorbell bits.  GQI RX is acked with ACK alone, TX is armed with
 * ACK and EVENT. */
#define GVE_IRQ_ACK     htobe32(U32_FROM_BIT(31))
#define GVE_IRQ_MASK    htobe32(U32_FROM_BIT(30))
#define GVE_IRQ_EVENT   htobe32(U32_FROM_BIT(29))

/*
 * The DQO IRQ doorbell takes a little-endian ITR word, not the bits above:
 * bit 0 enables, bits [4:3] = 3 keep the throttling interval, bits [16:5]
 * set it in 2 us units.
 */
#define GVE_DQO_ITR_ENABLE          (1u << 0)
#define GVE_DQO_ITR_NO_UPDATE       (3u << 3)
#define GVE_DQO_ITR_INTERVAL_SHIFT  5
#define GVE_DQO_RX_IRQ_THROTTLE_US  20
#define GVE_DQO_TX_IRQ_THROTTLE_US  50

/* IRQ doorbells: TX queues first, then RX queues, then management (which is
 * not reported to the device). */
#define GVE_IRQ_DB_TX(n, q)     ((q))
#define GVE_IRQ_DB_RX(n, q)     ((n) + (q))
#define GVE_IRQ_DB_MGMT(n)      (2 * (n))
#define GVE_IRQ_DB_COUNT(n)     (2 * (n) + 1)

struct gve_irq_db {
    u32 index;
} __attribute__((aligned(64)));   /* device expects 64-byte alignment */

struct gve_queue_resources {
    u32 db_index;
    u32 counter_index;
    u8  reserved[56];
} __attribute__((packed));

#define GVE_TXD_STD 0x00
#define GVE_TXD_SEG 0x20

/* dtype_flags: dtype[4:0], end_of_packet[5], checksum offload[6],
 * report_event[7]. */
struct gve_tx_pkt_desc_dqo {
    u64 buf_addr;
    u8  dtype_flags;
    u8  reserved0;
    u16 reserved1;
    u16 compl_tag;  /* echoed back in TX completion */
    u16 buf_size;   /* bits[13:0]=bytes */
} __attribute__((packed));

#define GVE_DQO_TX_DTYPE_PKT    0x0cu
#define GVE_DQO_TX_EOP          0x20u   /* end_of_packet */
#define GVE_DQO_TX_REPORT       0x80u   /* report_event: request a DESC completion */

/* General context descriptor: the device requires one ahead of the packet
 * descriptors of every packet.  Only cmd_dtype is set. */
struct gve_tx_ctx_desc_dqo {
    u8  flex_hi[8];     /* bytes 0-7: metadata flex (zero) */
    u8  cmd_dtype;      /* byte 8: dtype[4:0] | tso[5] */
    u8  reserved0;      /* byte 9 */
    u16 reserved1;      /* bytes 10-11 */
    u8  flex_lo[4];     /* bytes 12-15: metadata flex (zero) */
} __attribute__((packed));

#define GVE_DQO_TX_DTYPE_CTX    0x04u   /* general context descriptor dtype */

/* Minimum descriptor distance between two report_event requests. */
#define GVE_TX_MIN_RE_INTERVAL  32

/* Each packet yields a PKT completion, plus sparse DESC ones: bounding the
 * packets in flight keeps the completion ring from overflowing. */
static inline u32 gve_tx_dqo_max_inflight(u32 mask)
{
    return (mask + 1 - (mask + 1) / GVE_TX_MIN_RE_INTERVAL) / 2;
}

/* Free slots kept between head and tail, so that the device never fetches from
 * the cacheline being written. */
#define GVE_TX_DQO_MIN_DESC_GAP 4

/* The device requires RX buffer doorbells at least 8 slots apart. */
#define GVE_RX_BUF_THRESH_DQO   32

/* id_type_gen: id[10:0], type[13:11], generation[15]. */
struct gve_tx_compl_desc_dqo {
    u16 id_type_gen;      /* bytes 0-1: id | type | reserved | generation */
    u16 completion_tag;   /* bytes 2-3: compl_tag echoed from TX descriptor */
    u32 reserved;
} __attribute__((packed));

/* A miss may also be reported as this bit in completion_tag. */
#define GVE_DQO_ALT_MISS_COMPL_BIT  0x8000u  /* bit 15 of completion_tag */

#define GVE_DQO_COMPL_GEN_BIT       0x8000u  /* bit 15 of id_type_gen */
#define GVE_DQO_COMPL_TYPE_SHIFT    11       /* type field in bits[13:11] */
#define GVE_DQO_COMPL_TYPE_PKT      0x2u     /* normal packet completion */
#define GVE_DQO_COMPL_TYPE_MISS     0x1u     /* miss path: device buffered packet */
#define GVE_DQO_COMPL_TYPE_REINJECT 0x3u     /* reinjection: buffered packet delivered */

/* header_buf_addr stays 0: no header split. */
struct gve_rx_buf_desc_dqo {
    u16 buf_id;           /* returned in RX completion to identify buffer */
    u16 reserved0;
    u32 reserved1;
    u64 buf_addr;         /* physical address of the receive buffer */
    u64 header_buf_addr;  /* 0 = no separate header buffer */
    u64 reserved2;
} __attribute__((packed));

struct gve_rx_compl_desc_dqo {
    u8   reserved0;       /* byte  0 */
    u8   err_flags;       /* byte  1: bit[2]=rx_error */
    u16  reserved1;       /* bytes 2-3 */
    u16  pkt_len_gen;     /* bytes 4-5: packet_len[13:0] | generation[14] */
    u16  reserved2;       /* bytes 6-7 */
    u8   status0;         /* byte  8: descriptor_done[0] | end_of_packet[1] */
    u8   reserved3[3];    /* bytes 9-11 */
    u16  buf_id;          /* bytes 12-13 */
    u8   reserved4[18];   /* bytes 14-31 */
} __attribute__((packed));

#define GVE_DQO_RX_GEN          0x4000u  /* generation bit in pkt_len_gen */
#define GVE_DQO_RX_PKT_LEN_MASK 0x3FFFu  /* packet_len field in pkt_len_gen */
#define GVE_DQO_RX_ERR          0x04u    /* rx_error bit in err_flags */
#define GVE_DQO_RX_EOP          0x02u    /* end_of_packet bit in status0 */

/* RX buffer and QPL TX slot size: two per page, so that no buffer crosses a
 * registered page.  Larger frames span several RX buffers. */
#define GVE_DQO_BUF_SIZE    (PAGESIZE / 2)

struct gve_tx_pkt_desc {
    u8  type_flags;
    u8  l4_csum_offset;
    u8  l4_hdr_offset;
    u8  desc_cnt;
    u16 len;
    u16 seg_len;
    u64 seg_addr;
} __attribute__((packed));

struct gve_tx_seg_desc {
    u8  type_flags;
    u8  l3_offset;
    u16 reserved;
    u16 mss;
    u16 seg_len;
    u64 seg_addr;
} __attribute__((packed));

#define GVE_RXF_ERR         htobe16(1 << 11)
#define GVE_RXF_PKT_CONT    htobe16(1 << 13)

/* The device pads the first buffer to align the IP header. */
#define GVE_RX_PADDING  2

struct gve_rx_desc {
    u8  padding[48];
    u32 rss_hash;
    u16 mss;
    u16 reserved;
    u8  hdr_len;
    u8  hdr_off;
    u16 csum;
    u16 len;
    u16 flags_seq;
} __attribute__((packed));

#define GVE_BUF_RING_SIZE       4096   /* software TX queue depth */
/* A queue stops when a worst-case packet might not fit, so that a packet
 * taken from the software queue is always written.  Longer ones are dropped,
 * and so is what may not fit a short GQI page list.
 * The QPL ring can also lose up to one packet at its end. */
#define GVE_TX_MAX_DATA_DESCS   10
#define GVE_TX_MAX_PKT_LEN      9216
#define GVE_TX_MAX_QPL_BYTES    \
    (2 * (GVE_TX_MAX_PKT_LEN + GVE_TX_MAX_DATA_DESCS * GVE_TX_PAD))
#define GVE_TX_DOORBELL_BATCH   64     /* max packets per doorbell write */

/* Completions retired per GQI or DQO cleanup call. */
#define GVE_TX_CLEAN_BUDGET     128

/* Queue pairs whose TX/RX progress is checked per watchdog tick. */
#define GVE_TX_MONITORED_QUEUES 4

/* Ring-size backoff floor.  Ring sizes are powers of two. */
#define GVE_MIN_RING_SIZE       64

/* Bits of adapter->flags. */
#define GVE_FLAG_RESETTING      0      /* reset has been scheduled */
#define GVE_FLAG_ONGOING_RESET  1      /* reset is actively running */
#define GVE_FLAG_DEVICE_RUNNING 2      /* queues allocated and device operational */
#define GVE_FLAG_LINK_DIRTY     3      /* a link event met a held global_lock */

typedef struct gve_tx_queue {
    u32 head, tail;

    /* Bytes of the QPL ring owned by the device (qpl_used <= qpl_size). */
    u32 qpl_head;       /* next byte to write in the QPL ring */
    u32 qpl_used;       /* bytes currently owned by device */
    u32 qpl_size;       /* total QPL ring size in bytes */

    struct gve *adapter;
    u16  mask;
    void *qpl_base;

    union {
        struct gve_tx_pkt_desc pkt;
        struct gve_tx_seg_desc seg;
    } *desc;

    u32 *qpl_allocated;     /* bytes allocated per descriptor slot */
    struct gve_queue_resources *q_res;

    /* Submit time per packet, on its first descriptor slot; 0 on the others
     * and on retired slots. */
    timestamp *tx_timestamps;
    boolean    stuck;
    u32        event_counter_idx;  /* cached from q_res->counter_index at create */
    u32        db_idx;             /* cached from q_res->db_index at create */
    u32        irq_db_idx;         /* notify block doorbell */

    /* Software TX queue. */
    queue            br;          /* software queue absorbs burst when HW ring full */
    boolean          running;     /* false = HW ring full, drain paused */
    struct spinlock  ring_mtx;
    closure_struct(thunk, enqueue_task);
    closure_struct(thunk, irq_handler);
    boolean          irq_armed;
} *gve_tx_queue;

/* GQI RX buffer; its data is in the page list. */
struct gve_rx_buf {
    struct pbuf_custom p;
    struct gve_rx_pool *pool;
};

/* The buffers and page list of a GQI RX queue.  They outlive the queue while
 * the stack holds a buffer. */
struct gve_rx_pool {
    struct gve *adapter;
    /* One per buffer not yet freed, and one while the device may use the
     * pages. */
    u32 refs;
    boolean keep_pages;     /* the device did not let go of them */
    void **chunks;
    u32 count;
    struct gve_rx_buf bufs[];
};

typedef struct gve_rx_queue {
    u32 head, tail;
    u32 qpl_head, qpl_available;
    struct gve *adapter;
    u16  mask;
    /* Buffer pages in GVE_QPL_CHUNK_BYTES blocks: use gve_rx_page(), pages of
     * different chunks are not contiguous. */
    void **qpl_chunks;
    u32  qpl_count;
    struct gve_rx_desc       *desc;
    u64                      *data;
    struct gve_rx_buf        *pbufs;     /* pool->bufs */
    u32                      *irq_db_index;
    closure_struct(thunk, irq_handler);
    closure_struct(thunk, service);
    struct gve_queue_resources *q_res;

    boolean first_interrupt;      /* set to true on first IRQ arrival */
    u16   no_interrupt_event_cnt; /* increments if completions arrive but no IRQ */
    int   empty_rx_queue;         /* fills that posted nothing, since the last post or kick */
    u32   event_counter_idx;      /* cached from q_res->counter_index at create */
    u32   db_idx;                 /* cached from q_res->db_index at create */
    u16   idx;                    /* RX queue index, for SO_INCOMING_NAPI_ID */
    struct pbuf *ctx_head;        /* in-progress multi-buffer packet (NULL = none) */
    boolean drop_pkt;             /* discard fragments until end of packet */
    /* Service runs are queued from the IRQ handler, the watchdog and turnup,
     * and may run on different CPUs at once. */
    struct spinlock service_lock;
} *gve_rx_queue;

/* The contiguous heap does not serve requests above 2 MiB.  GQI RX page lists
 * can be larger and need no contiguity across pages, so they are chunked; the
 * other page lists are addressed at any offset and stay single blocks. */
#define GVE_QPL_CHUNK_BYTES     (2u << 20)
#define GVE_QPL_CHUNK_PAGES     (GVE_QPL_CHUNK_BYTES / PAGESIZE)

static inline void *gve_rx_page(gve_rx_queue rx, u32 idx)
{
    return (u8 *)rx->qpl_chunks[idx / GVE_QPL_CHUNK_PAGES] +
           (u64)(idx % GVE_QPL_CHUNK_PAGES) * PAGESIZE;
}

/*
 * A packet takes one context descriptor and one packet descriptor per segment;
 * its completion frees that many slots (the device fetches in order).  Its tag
 * comes from the free_tags pool, not from a ring slot: a missed packet keeps
 * tag and QPL slots until REINJECT, so tags never collide.
 */
typedef struct gve_tx_dqo_queue {
    u32  head;               /* next descriptor slot to write */
    u32  desc_tail;          /* descriptor slots retired (freed) */
    u32  compl_head;         /* next completion ring entry to read */
    u8   expected_gen;       /* expected generation bit (0 or 1) */

    struct gve *adapter;
    u16  mask;               /* desc_cnt - 1 */

    struct gve_tx_pkt_desc_dqo  *desc;
    struct gve_tx_compl_desc_dqo *compl;

    /* Free tags: tags_ntc - tags_ntu of them. */
    u16 *free_tags;           /* circular list of free completion tags */
    u32  tags_ntu;            /* take cursor (next_to_use) */
    u32  tags_ntc;            /* return cursor (next_to_clean) */

    /* Indexed by completion tag. */
    struct pbuf **pending;     /* in-flight pbuf (RDA); NULL in QPL */
    u16         *seg_counts;   /* total descs (ctx+pkt); 0 = tag not in flight */
    timestamp   *miss_times;   /* set on MISS, cleared on retire */
    timestamp   *tx_timestamps; /* per-packet submit time (watchdog) */
    struct gve_queue_resources  *q_res;
    boolean    stuck;

    /* DQO-QPL: free list of bounce slots, so that the slots of a missed packet
     * are not reused while it is outstanding. */
    void *qpl_base;
    u64   qpl_base_phys;
    u16  *qpl_slot_list;      /* circular list of free bounce-slot indices */
    u32   qpl_slot_head;      /* take cursor */
    u32   qpl_slot_tail;      /* return cursor */
    u32   qpl_free_slots;     /* count of free slots */
    u32   qpl_num_slots;
    u16 (*tag_qpl_slots)[GVE_TX_MAX_DATA_DESCS];  /* slots taken, per tag */
    u8   *tag_qpl_n;          /* number of slots taken, per tag */

    u32              last_re_idx;  /* desc idx of last report_event (DESC compl spacing) */

    queue            br;
    boolean          running;
    u32              db_idx;   /* cached from q_res->db_index at create */
    u32              irq_db_idx;
    struct spinlock  ring_mtx;
    closure_struct(thunk, enqueue_task);
    closure_struct(thunk, irq_handler);
    boolean          irq_armed;
} *gve_tx_dqo_queue;

typedef struct gve_rx_dqo_queue {
    u32  buf_head;           /* next buf_ring slot to post */
    u32  compl_head;         /* next compl_ring entry to consume */
    u8   expected_gen;       /* expected generation bit */

    struct gve *adapter;
    u16  mask;               /* num_bufs - 1 */
    u32  num_bufs;

    struct gve_rx_buf_desc_dqo   *buf_ring;
    struct gve_rx_compl_desc_dqo *compl_ring;
    struct pbuf                 **pbufs;     /* per-slot pbuf pointer (NULL when free) */
    u16                          *free_ids;  /* circular free-buffer-id list */
    u32                           next_to_use;   /* free_ids take cursor (post path) */
    u32                           next_to_clean; /* free_ids put cursor (completion path) */

    u32  db_head;            /* buf_head value last written to the doorbell */

    u32 *irq_db_index;
    closure_struct(thunk, irq_handler);
    closure_struct(thunk, service);
    struct gve_queue_resources *q_res;
    u32                          db_idx;  /* cached from q_res->db_index at create */

    boolean first_interrupt;
    u16   no_interrupt_event_cnt;
    int   empty_rx_queue;
    u16   idx;                    /* RX queue index, for SO_INCOMING_NAPI_ID */
    struct pbuf *ctx_head;        /* in-progress multi-buffer packet (NULL = none) */
    boolean drop_pkt;             /* discard buffers until end of packet */
    /* Serializes service runs (IRQ handler, watchdog and turnup kicks). */
    struct spinlock service_lock;

    /* DQO-QPL: buf_id i is at qpl_base + i * GVE_DQO_BUF_SIZE. */
    void *qpl_base;
    u64   qpl_base_phys;
} *gve_rx_dqo_queue;

/* test only: counters, never reset by an adapter reset */
struct gve_hwq {
    u64 tx_pkts, tx_bytes, tx_irq, tx_arm, tx_race, tx_stop, tx_enqfail,
        tx_drop, rx_pkts, rx_bytes, rx_irq, miss, altmiss, reinject, badtag;
} __attribute__((aligned(128)));

typedef struct gve {
    struct netif_dev ndev;
    heap general, contiguous;
    pci_dev pdev;
    struct pci_bar reg_bar;
    struct pci_bar db_bar;
    struct gve_adminq_command *adminq;
    u32    adminq_head;
    u32    adminq_mask;
    boolean adminq_running;   /* cleared on timeout; reset before any admin cmds */
    boolean dma_defer;        /* see gve_dma_free */
    void   *dma_deferred;     /* list of such blocks */
    u8     reset_recheck;     /* chained resets, up to GVE_RESET_RECHECK_MAX */
    u16    tx_desc_cnt, rx_desc_cnt;
    u16    tx_pages_per_qpl, rx_data_slot_cnt;
    /* The device refused a queue setup command: smaller rings cannot help. */
    boolean setup_dev_err;
    u64    max_registered_pages;   /* device limit across all page lists; 0 = none */

    /* Device-reported ring sizes.  Every setup starts from them, so that a
     * backoff under memory pressure is not permanent. */
    u16    tx_desc_cnt_dev, rx_desc_cnt_dev;
    u16    tx_pages_per_qpl_dev, rx_data_slot_cnt_dev;
    u16    num_event_counters;
    u32   *event_counters;
    struct gve_irq_db *irq_db_indices;
    u32    num_queues;
    boolean dqo;             /* DQO format (Andromeda 2.x) overrides GQI */
    boolean dqo_qpl;         /* DQO-QPL (bounce pages) when true; DQO-RDA when false */
    boolean rss_supported;   /* device offered the RSS_CONFIG option */
    boolean rss_fallback_logged; /* the key-only RSS fallback was reported */

    struct gve_tx_queue tx[GVE_MAX_IO_QUEUES];
    struct gve_rx_queue rx[GVE_MAX_IO_QUEUES];

    struct gve_tx_dqo_queue tx_dqo[GVE_MAX_IO_QUEUES];
    struct gve_rx_dqo_queue rx_dqo[GVE_MAX_IO_QUEUES];

    closure_struct(thunk, mgmt_irq_handler);
    closure_struct(thunk, link_task);
    closure_struct(thunk, reset_handler);
    u64 flags;                    /* GVE_FLAG_* bits, accessed atomically */
    struct spinlock global_lock;  /* held during full reset sequence */
    struct timer watchdog_timer;
    closure_struct(timer_handler, watchdog_task);
    /* Page lists to unregister once every queue is destroyed, indexed by id.
     * base/bytes: a contiguous block; pool: a GQI RX pool. */
    struct {
        boolean pending;
        void *base;
        u64 bytes;
        struct gve_rx_pool *pool;
    } qpl_unreg[2 * GVE_MAX_IO_QUEUES];
    u32 next_monitored_tx_qid;   /* rotation cursor for watchdog TX/RX checks */
    u64 *wd_seen;                /* watchdog scratch bitmap, one bit per TX tag */
    u32 wd_seen_words;
    u16 mtu;
    struct gve_hwq hwq[GVE_MAX_IO_QUEUES];
    u64 hw_mgmt_irq, hw_resets;
    struct timer hw_reset_timer, hw_stats_timer;
    closure_struct(timer_handler, hw_reset_task);
    closure_struct(timer_handler, hw_stats_task);
    u64 hw_reset_left, hw_reset_total;
    boolean hw_armed;
    u64 hw_pool_alloc, hw_pool_free, hw_pool_pages;
} *gve;

/* NETIF_FLAG_UP changes while the RX/TX paths read it without a lock: access
 * it atomically. */
static inline boolean gve_netif_up(struct netif *n)
{
    return !!(__atomic_load_n(&n->flags, __ATOMIC_RELAXED) & NETIF_FLAG_UP);
}

/* Set once every queue exists, cleared before a reset destroys them. */
static inline boolean gve_running(gve adapter)
{
    return !!(__atomic_load_n(&adapter->flags, __ATOMIC_ACQUIRE) &
              (1ULL << GVE_FLAG_DEVICE_RUNNING));
}

static inline struct pbuf *gve_rx_pbuf(gve_rx_queue rx, u32 idx)
{
    return &rx->pbufs[idx].p.pbuf;
}

/* The pbuf to queue, with a reference of our own.  A chain with too many
 * segments for one packet is copied into one pbuf, as Linux linearizes. */
static inline struct pbuf *gve_tx_hold(struct pbuf *p)
{
    if (pbuf_clen(p) > GVE_TX_MAX_DATA_DESCS)
        return pbuf_clone(PBUF_RAW, PBUF_RAM, p);
    pbuf_ref(p);
    return p;
}

/* The flag is cleared after the mask: whoever still reads it set runs before
 * the drain that follows the handler. */
static inline void gve_tx_irq_mask_gqi(gve_tx_queue tx)
{
    pci_bar_write_4(&tx->adapter->db_bar, tx->irq_db_idx * sizeof(u32),
                    GVE_IRQ_MASK);
    memory_barrier();
    __atomic_store_n(&tx->irq_armed, false, __ATOMIC_RELEASE);
}

static inline void gve_netif_set_up(struct netif *n, boolean up)
{
    if (up)
        __atomic_fetch_or(&n->flags, NETIF_FLAG_UP, __ATOMIC_SEQ_CST);
    else
        __atomic_fetch_and(&n->flags, (typeof(n->flags))~NETIF_FLAG_UP,
                           __ATOMIC_SEQ_CST);
}

/* The stack may chain pbufs behind an in-place one (TCP reassembly), then
 * frees only the head, on which the driver keeps a reference: release the chain
 * here.  p->ref must be 1. */
static inline boolean gve_rx_unchain(struct pbuf *p)
{
    read_barrier();     /* p->next was written before the reference went */
    struct pbuf *q = p->next;
    if (!q)
        return false;
    p->next = NULL;
    pbuf_free(q);
    return true;
}

/* Reachable from the mgmt interrupt handler, hence async_apply_bh. */
static inline void gve_trigger_reset(gve adapter)
{
    if (!atomic_test_and_set_bit(&adapter->flags, GVE_FLAG_RESETTING))
        async_apply_bh((thunk)&adapter->reset_handler);
}

void    gve_global_unlock(gve adapter);
void    gve_free_tx_rings(gve adapter);

/* Bound on chained resets for a device that keeps the RESET status bit set.
 * Past it, every later mgmt interrupt still resets (and skips the link task:
 * the end of a reset reads the link). */
#define GVE_RESET_RECHECK_MAX   3
/* The device may still use memory it was given: deferral is on and the
 * admin queue is dead (a command timed out). */
static inline boolean gve_dma_deferring(gve adapter)
{
    return adapter->dma_defer && !adapter->adminq_running;
}
void    gve_dma_free(gve adapter, void *p, bytes size);
void    gve_free_pbufs(gve adapter, struct pbuf **pbufs, u32 n);
void    gve_dma_deferred_done(gve adapter, boolean released);
boolean gve_adminq_setup(gve adapter);
boolean gve_adminq_release(gve adapter);
boolean gve_verify_driver_compatibility(gve adapter);
boolean gve_describe_device(gve adapter);
boolean gve_cfg_device_resources(gve adapter);
void    gve_free_device_resources(gve adapter);
boolean gve_get_ptype_map_dqo(gve adapter);
boolean gve_configure_rss(gve adapter);
u32     gve_calc_num_queues(gve adapter, tuple config);
boolean gve_setup_queues(gve adapter);
void    gve_teardown_queues(gve adapter);

void  gve_setup_linkoutput(gve adapter, struct netif *netif);
void  gve_rx_fill(gve_rx_queue rx);
void  gve_rx_init(gve_rx_queue rx);
struct gve_rx_pool *gve_rx_pool_alloc(gve adapter, u32 count);
void  gve_tx_init_gqi(gve_tx_queue tx);

err_t gve_linkoutput_dqo(struct netif *netif, struct pbuf *p);
void  gve_rx_dqo_fill(gve_rx_dqo_queue rx);
void  gve_rx_dqo_init(gve_rx_dqo_queue rx);
void  gve_tx_init_dqo(gve_tx_dqo_queue tx);
