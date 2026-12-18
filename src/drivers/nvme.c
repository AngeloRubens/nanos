#include <kernel.h>
#include <pci.h>
#include <storage.h>

#include "nvme.h"

#define NVME_REG_BAR    0

#define NVME_CAP    0x0
#define NVME_CAP_DSTRD(cap) (((cap) >> 32) & 0xF)
#define NVME_CAP_MQES(cap) (((cap) & 0xFFFF) + 1)

#define NVME_VS 0x8
#define NVME_VS_MJR(vs) ((vs) >> 16)
#define NVME_VS_MNR(vs) (((vs) >> 8) & 0xFF)
#define NVME_VS_TER(vs) ((vs) & 0xFF)
#define NVME_VER(mjr, mnr, ter) (((mjr) << 16) | ((mnr) << 8) | (ter))

#define NVME_CC     0x14
#define NVME_CC_IOCQES(es)  ((es) << 20)
#define NVME_CC_IOSQES(es)  ((es) << 16)
#define NVME_CC_EN          0x01

#define NVME_CSTS   0x1C
#define NVME_CSTS_RDY   0x01

#define NVME_AQA    0x24
#define NVME_AQA_ACQS(s)    (((s) - 1) << 16)
#define NVME_AQA_ASQS(s)    (((s) - 1) << 0)

#define NVME_ASQ    0x28
#define NVME_ACQ    0x30

#define NVME_AQ_IDX     0   /* admin queue index */
#define NVME_AQ_MSIX    0   /* admin queue MSI-X slot */

#define NVME_IOQ_IDX    1   /* I/O queue index and identifier */
#define NVME_IOQ_MSIX   1   /* I/O queue MSI-X slot */

/* command Dword 0 */
#define NVME_CID(id)    ((id) << 16)
#define NVME_CMD_PRP    (0 << 14)
#define NVME_SGL_B      (1 << 14)
#define NVME_SGL_S      (2 << 14)

/* Completion Dword 2 */
#define NVME_SQ_ID(dw2)     (((dw2) >> 16) & 0xFFFF)
#define NVME_SQ_HEAD(dw2)   ((dw2) & 0xFFFF)

/* Completion Dword 3 */
#define NVME_STATUS_CODE(dw3)   (((dw3) >> 17) & 0xFF)
#define NVME_PHASE_TAG(dw3)     (((dw3) >> 16) & 0x1)
#define NVME_CMD_ID(dw3)        ((dw3) & 0xFFFF)
#define NVME_SC_OK  0

/* Admin command set opcodes */
#define NVME_OPC_DEL_IOSQ   0x00
#define NVME_OPC_CRE_IOSQ   0x01
#define NVME_OPC_GET_LP     0x02
#define NVME_OPC_DEL_IOCQ   0x04
#define NVME_OPC_CRE_IOCQ   0x05
#define NVME_OPC_IDENTIFY   0x06
#define NVME_OPC_ABORT      0x08
#define NVME_OPC_SET_FEAT   0x09
#define NVME_OPC_GET_FEAT   0x0A
#define NVME_OPC_AE_REQ     0x0C
#define NVME_OPC_NS_MGMT    0x0D
#define NVME_OPC_FW_COMMIT  0x10
#define NVME_OPC_FW_DWNLD   0x11
#define NVME_OPC_D_SELFTEST 0x14
#define NVME_OPC_NS_ATTACH  0x15
#define NVME_OPC_KEEP_ALIVE 0x18
#define NVME_OPC_DIR_SEND   0x19
#define NVME_OPC_DIR_RECV   0x1A
#define NVME_OPC_VIRT_MGMT  0x1C
#define NVME_OPC_MI_SEND    0x1D
#define NVME_OPC_MI_RECV    0x1E
#define NVME_OPC_DBL_CFG    0x7C

/* Identify command */
#define CNS_IDENTIFY_NAMESPACE  0
#define CNS_IDENTIFY_CONTROLLER 1
#define CNS_ACTIVE_NAMESPACES   2
#define CNS_NAMESPACE_ID_DESC   3
#define CNS_NVM_SET_LIST        4
#define NVME_IDENTIFY_RESP_SIZE 4096

/* NVM command set opcodes */
#define NVME_OPC_FLUSH      0x00
#define NVME_OPC_WRITE      0x01
#define NVME_OPC_READ       0x02
#define NVME_OPC_WRITE_UNC  0x04
#define NVME_OPC_COMPARE    0x05
#define NVME_OPC_WRITE_Z    0x08
#define NVME_OPC_DS_MGMT    0x09
#define NVME_OPC_VERIFY     0x0C
#define NVME_OPC_RSV_REG    0x0D
#define NVME_OPC_RSV_REP    0x0E
#define NVME_OPC_RSV_ACQ    0x11
#define NVME_OPC_RSV_REL    0x15

#define NVME_ASQ_ORDER  1
#define NVME_ACQ_ORDER  1

#define NVME_CID_MAX    0xFFFE

#define AMZN_NVME_VID   0x1D0F
#define AMZN_BDEV_SIZE  32

//#define NVME_DEBUG
#ifdef NVME_DEBUG
#define nvme_debug(x, ...) do {rprintf("NVMe: " x "\n", ##__VA_ARGS__);} while(0)
#else
#define nvme_debug(x, ...)
#endif

struct nvme_sgl {
/* Scatter-gather list: can be a Data Block Descriptor, Bit Bucket Descriptor,
 * Segment Descriptor, Last Segment Descriptor, Keyed Data Block Descriptor, or
 * Transport Data Block Descriptor. */
    u64 addr;
    u32 len;
    u8 reserved[3];
    u8 id;
} __attribute__((packed));

struct nvme_sqe {   /* submission queue entry */
    u32 cdw0;
    u32 nsid;
    u64 reserved;
    u64 mptr;
    union {
        struct {
            u64 prp1;
            u64 prp2;
        };
        struct nvme_sgl sgl1;
    } dptr;
    u32 cdw10;
    u32 cdw11;
    u32 cdw12;
    u32 cdw13;
    u32 cdw14;
    u32 cdw15;
} __attribute__((packed));

struct nvme_cqe {   /* completion queue entry */
    u32 dw0;
    u32 dw1;
    u32 dw2;
    u32 dw3;
} __attribute__((packed));

typedef struct nvme_sq {
    struct nvme_sqe *ring;
    int order;
    int head, tail;
} *nvme_sq;

typedef struct nvme_cq {
    struct nvme_cqe *ring;
    int order;
    int head;
    boolean phase;
} *nvme_cq;

closure_type(nvme_ac_handler, void, struct nvme_cqe *cqe);

declare_closure_struct(3, 3, void, nvme_io,
                       struct nvme *, n, u32, namespace, boolean, write,
                       void *buf, range blocks, status_handler sh);

typedef struct nvme {
    heap general, contiguous;
    pci_dev d;
    struct pci_bar bar;
    u32 vs; /* controller version */
    int dstrd;  /* doorbell stride */
    struct nvme_sq asq; /* admin submission queue */
    struct nvme_cq acq; /* admin completion queue */
    closure_struct(thunk, admin_irq);
    nvme_ac_handler ac_handler; /* admin completion handler */
    int ioq_order;     /* I/O queue size */
    struct nvme_sq iosq;    /* I/O submission queue */
    struct nvme_cq iocq;    /* I/O completion queue */
    int attach_id;
    closure_struct(thunk, io_irq);
    struct list pending_reqs, free_reqs, done_reqs;
    vector cmds;
    struct list free_cmds;
    closure_struct(thunk, bh_service);
    closure_struct(nvme_io, r);
    closure_struct(nvme_io, w);
    closure_struct(storage_simple_req_handler, req_handler);
    struct spinlock lock;
} *nvme;

typedef struct nvme_ioreq {
    struct list l;
    u32 namespace;
    boolean write;
    void *buf;
    range blocks;
    u64 pending_cmds;
    status_handler sh;
    int sc;
} *nvme_ioreq;

typedef struct nvme_iocmd {
    struct list l;
    u16 id;
    nvme_ioreq req;
} *nvme_iocmd;

static boolean nvme_init_sq(nvme n, nvme_sq sq, int order)
{
    sq->ring = allocate(n->contiguous, U64_FROM_BIT(order) * sizeof(struct nvme_sqe));
    if (sq->ring == INVALID_ADDRESS)
        return false;
    sq->order = order;
    sq->head = sq->tail = 0;
    return true;
}

static void nvme_deinit_sq(nvme n, nvme_sq sq)
{
    deallocate(n->contiguous, sq->ring, U64_FROM_BIT(sq->order) * sizeof(struct nvme_sqe));
}

static boolean nvme_init_cq(nvme n, nvme_cq cq, int order)
{
    u64 num_entries = U64_FROM_BIT(order);
    cq->ring = allocate(n->contiguous, num_entries * sizeof(struct nvme_cqe));
    if (cq->ring == INVALID_ADDRESS)
        return false;
    for (int i = 0; i < num_entries; i++)
        cq->ring[i].dw3 = 0;    /* initialize phase tag to 0 */
    cq->order = order;
    cq->head = 0;
    cq->phase = 0;
    return true;
}

static void nvme_deinit_cq(nvme n, nvme_cq cq)
{
    deallocate(n->contiguous, cq->ring, U64_FROM_BIT(cq->order) * sizeof(struct nvme_cqe));
}

static struct nvme_sqe *nvme_get_sqe(nvme_sq q)
{
    if (((q->tail + 1) & MASK(q->order)) == q->head) {
        nvme_debug("submission queue full (head %d, tail %d, order %d)",
            q->head, q->tail, q->order);
        return 0;
    }
    struct nvme_sqe *sqe = q->ring + q->tail;
    q->tail = (q->tail + 1) & MASK(q->order);
    return sqe;
}

static inline void nvme_sq_doorbell(nvme n, int q_idx, nvme_sq q)
{
    /* Submission queue tail doorbell register offset */
    u64 sqtdbl = 0x1000 + 2 * q_idx * n->dstrd;

    write_barrier();
    pci_bar_write_4(&n->bar, sqtdbl, q->tail);
}

static struct nvme_cqe *nvme_get_cqe(nvme_cq q)
{
    struct nvme_cqe *cqe = q->ring + q->head;
    if (NVME_PHASE_TAG(cqe->dw3) == q->phase) {
        nvme_debug("completion queue empty (head %d, order %d, phase %d)",
            q->head, q->order, q->phase);
        return 0;
    }
    if (++q->head == U64_FROM_BIT(q->order)) {
        q->head = 0;
        q->phase = !q->phase;
    }
    return cqe;
}

static inline void nvme_cq_doorbell(nvme n, int q_idx, nvme_cq q)
{
    /* Completion queue head doorbell register offset */
    u64 cqhdbl = 0x1000 + (2 * q_idx + 1) * n->dstrd;

    pci_bar_write_4(&n->bar, cqhdbl, q->head);
}

static nvme_ioreq nvme_get_ioreq(nvme n)
{
    nvme_ioreq req;
    spin_lock(&n->lock);
    list l = list_get_next(&n->free_reqs);
    if (l) {
        list_delete(l);
        req = struct_from_list(l, nvme_ioreq, l);
    } else {
        nvme_debug("new request allocation");
        req = allocate(n->general, sizeof(*req));
    }
    spin_unlock(&n->lock);
    return req;
}

/* Called with the lock held. */
static nvme_iocmd nvme_get_iocmd(nvme n, boolean allocate)
{
    list l = list_get_next(&n->free_cmds);
    if (l) {
        list_delete(l);
        return struct_from_list(l, nvme_iocmd, l);
    } else if (allocate && (vector_length(n->cmds) <= NVME_CID_MAX)) {
        nvme_debug("new command allocation");
        nvme_iocmd cmd = allocate(n->general, sizeof(*cmd));
        if (cmd == INVALID_ADDRESS) {
            nvme_debug("command allocation failed");
            return cmd;
        }
        cmd->id = vector_length(n->cmds);
        vector_push(n->cmds, cmd);
        return cmd;
    } else {
        nvme_debug("no available commands");
        return INVALID_ADDRESS;
    }
}

/* Called with the lock held. */
static void nvme_service_pending(nvme n, boolean allocate)
{
    boolean new_reqs = false;
    list l;
    while ((l = list_get_next(&n->pending_reqs))) {
        nvme_iocmd cmd = nvme_get_iocmd(n, allocate);
        if (cmd == INVALID_ADDRESS)
            break;
        struct nvme_sqe *sqe = nvme_get_sqe(&n->iosq);
        if (!sqe) {
            list_insert_before(list_begin(&n->free_cmds), &cmd->l);
            break;
        }
        new_reqs = true;
        nvme_ioreq req = struct_from_list(l, nvme_ioreq, l);
        sqe->cdw0 = NVME_CID(cmd->id) | NVME_CMD_PRP |
                (req->write ? NVME_OPC_WRITE : NVME_OPC_READ);
        sqe->nsid = req->namespace;
        u64 buf_start = physical_from_virtual(req->buf);
        u64 nlb = range_span(req->blocks);
        u64 buf_end = buf_start + nlb * SECTOR_SIZE;
        sqe->dptr.prp1 = buf_start;
        if (buf_end > (buf_start & ~PAGEMASK) + PAGESIZE) {
            sqe->dptr.prp2 = (buf_start & ~PAGEMASK) + PAGESIZE;
            if (buf_end > sqe->dptr.prp2 + PAGESIZE) {
                nlb = (sqe->dptr.prp2 + PAGESIZE - buf_start) / SECTOR_SIZE;
                req->buf += nlb * SECTOR_SIZE;
            }
        }
        if (nlb == range_span(req->blocks))
            list_delete(l);
        nvme_debug("request sectors [0x%x, 0x%x), cmd ID 0x%0x",
                   req->blocks.start, req->blocks.start + nlb, cmd->id);
        sqe->cdw10 = req->blocks.start;
        sqe->cdw12 = nlb - 1;
        cmd->req = req;
        req->pending_cmds++;
        req->blocks.start += nlb;
        new_reqs = true;
    }
    if (new_reqs)
        nvme_sq_doorbell(n, NVME_IOQ_IDX, &n->iosq);
}

define_closure_function(3, 3, void, nvme_io,
                        nvme, n, u32, namespace, boolean, write,
                        void *buf, range blocks, status_handler sh)
{
    nvme n = bound(n);
    u32 namespace = bound(namespace);
    boolean write = bound(write);
    nvme_debug("[%d] %c %R", namespace, write ? 'w' : 'r', blocks);
    nvme_ioreq req = nvme_get_ioreq(n);
    if (req == INVALID_ADDRESS) {
        apply(sh, timm("result", "request allocation failed"));
        return;
    }
    req->namespace = namespace;
    req->write = write;
    req->buf = buf;
    req->blocks = blocks;
    req->pending_cmds = 0;
    req->sh = sh;
    req->sc = NVME_SC_OK;
    u64 irqflags = spin_lock_irq(&n->lock);
    list_push_back(&n->pending_reqs, &req->l);
    nvme_service_pending(n, true);
    spin_unlock_irq(&n->lock, irqflags);
}

closure_func_basic(thunk, void, nvme_io_irq)
{
    nvme_debug("%s", func_ss);
    nvme n = struct_from_closure(nvme, io_irq);
    spin_lock(&n->lock);
    boolean done_empty = list_empty(&n->done_reqs);
    struct nvme_cqe *cqe;
    while ((cqe = nvme_get_cqe(&n->iocq))) {
        n->iosq.head = NVME_SQ_HEAD(cqe->dw2);
        nvme_iocmd cmd = vector_get(n->cmds, NVME_CMD_ID(cqe->dw3));
        nvme_debug("  cmd ID 0x%0x complete", cmd->id);
        nvme_ioreq req = cmd->req;
        list_insert_before(list_begin(&n->free_cmds), &cmd->l);
        int sc = NVME_STATUS_CODE(cqe->dw3);
        u64 remaining = range_span(req->blocks);
        if ((sc != NVME_SC_OK) && (remaining != 0))
            list_delete(&req->l);   /* remove from pending list */
        if (sc != NVME_SC_OK)
            req->sc = sc;
        boolean req_complete = !(--req->pending_cmds) && (!remaining || (sc != NVME_SC_OK));
        if (req_complete)
            list_push_back(&n->done_reqs, &req->l);
    }
    nvme_cq_doorbell(n, NVME_IOQ_IDX, &n->iocq);
    nvme_service_pending(n, false);
    if (done_empty && !list_empty(&n->done_reqs))
        async_apply_bh((thunk)&n->bh_service);
    spin_unlock(&n->lock);
}

closure_func_basic(thunk, void, nvme_bh_service)
{
    nvme_debug("%s", func_ss);
    nvme n = struct_from_closure(nvme, bh_service);
    list l;
    u64 irqflags = spin_lock_irq(&n->lock);
    while ((l = list_get_next(&n->done_reqs))) {
        list_delete(l);
        spin_unlock_irq(&n->lock, irqflags);
        nvme_ioreq req = struct_from_list(l, nvme_ioreq, l);
        apply(req->sh, (req->sc == NVME_SC_OK) ? STATUS_OK :
                timm("result", "NVMe status code 0x%x", req->sc));
        irqflags = spin_lock_irq(&n->lock);
        list_insert_before(list_begin(&n->free_reqs), l);
    }
    nvme_service_pending(n, true);
    spin_unlock_irq(&n->lock, irqflags);
}

closure_function(4, 0, void, nvme_ns_attach,
                 nvme, n, u32, ns_id, u64, disk_size, storage_attach, a)
{
    nvme n = bound(n);
    u32 ns_id = bound(ns_id);
    u64 disk_size = bound(disk_size);
    apply(bound(a),
          storage_init_req_handler(&n->req_handler, init_closure(&n->r, nvme_io, n, ns_id, false),
                                   init_closure(&n->w, nvme_io, n, ns_id, true)),
          disk_size, n->attach_id);
    closure_finish();
}

static void nvme_ns_resp_parse(nvme n, u32 ns_id, void *ns_resp,
                               struct nvme_cqe *cqe, storage_attach a)
{
    nvme_debug("identify namespace response (cmd ID %d)", NVME_CMD_ID(cqe->dw3));
    int sc = NVME_STATUS_CODE(cqe->dw3);
    if (sc != NVME_SC_OK) {
        msg_err("NVMe: failed to identify namespace: status code 0x%x", sc);
        for (int i = 0; i < U64_FROM_BIT(n->asq.order); i++) {
            struct nvme_sqe *sqe = &n->asq.ring[i];
            msg_err("\tsqe %x %x %x %x %x %x %x %x %x %x %x %x",
                    sqe->cdw0, sqe->nsid, sqe->reserved, sqe->mptr, sqe->dptr.prp1, sqe->dptr.prp2,
                    sqe->cdw10, sqe->cdw11, sqe->cdw12, sqe->cdw13, sqe->cdw14, sqe->cdw15);
        }
        for (int i = 0; i < U64_FROM_BIT(n->acq.order); i++) {
            struct nvme_cqe *cqe = &n->acq.ring[i];
            msg_err("\tcqe %x %x %x %x", cqe->dw0, cqe->dw1, cqe->dw2, cqe->dw3);
        }
        return;
    }
    u64 nsze = *(u64 *)ns_resp;                 /* namespace size */
    if (nsze == 0)
        return;
    int flbas = *(u8 *)(ns_resp + 26) & 0xF;    /* formatted LBA size */
    u32 lbaf = *(u32 *)(ns_resp + 128 + flbas); /* LBA format */
    int lbads = 1 << ((lbaf >> 16) & 0xFF);     /* LBA data size */
    if (lbads != SECTOR_SIZE) {
        msg_err("%s: unsupported sector size %ld", func_ss, lbads);
        return;
    }
    u64 disk_size = nsze * lbads;
    thunk ns_attach = closure(n->general, nvme_ns_attach, n, ns_id, disk_size, a);
    if (ns_attach == INVALID_ADDRESS)
        msg_err("%s: failed to allocate NS attach closure", func_ss);
    else
        async_apply_bh(ns_attach);
}

static void nvme_ns_query(nvme n, u32 ns_id, void *ns_resp)
{
    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    assert(cmd);
    zero(cmd, sizeof(*cmd));
    int cid = n->asq.tail;
    nvme_debug("identifying namespace %d, cmd ID %d", ns_id, cid);
    cmd->cdw0 = NVME_CID(cid) | NVME_CMD_PRP | NVME_OPC_IDENTIFY;
    cmd->dptr.prp1 = physical_from_virtual(ns_resp);
    cmd->nsid = ns_id;
    cmd->cdw10 = CNS_IDENTIFY_NAMESPACE;
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
}

static void nvme_ns_query_next(nvme n, u32 ns_id, u32 nn, void *ns_resp)
{
    if (ns_id <= nn) {
        nvme_ns_query(n, ns_id, ns_resp);
    } else {
        deallocate(n->contiguous, ns_resp, NVME_IDENTIFY_RESP_SIZE);
        deallocate_closure(n->ac_handler);
    }
}

closure_function(5, 1, void, nvme_ns_query_resp,
                 nvme, n, u32, ns_id, u32, nn, void *, ns_resp, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    void *ns_resp = bound(ns_resp);
    nvme_ns_resp_parse(n, bound(ns_id), ns_resp, cqe, bound(a));
    nvme_ns_query_next(n, ++bound(ns_id), bound(nn), ns_resp);
}

static void nvme_ns_query_next_active(nvme n, u32 *ns_list, int index, void *ns_resp)
{
    u32 ns_id = ns_list[index];
    if (ns_id != 0) {
        nvme_ns_query(n, ns_id, ns_resp);
    } else {
        nvme_debug("no more active namespaces");
        deallocate(n->contiguous, ns_list, NVME_IDENTIFY_RESP_SIZE);
        deallocate(n->contiguous, ns_resp, NVME_IDENTIFY_RESP_SIZE);
        deallocate_closure(n->ac_handler);
    }
}

closure_function(5, 1, void, nvme_ns_query_resp_active,
                 nvme, n, u32 *, ns_list, int, index, void *, ns_resp, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    u32 *ns_list = bound(ns_list);
    void *ns_resp = bound(ns_resp);
    nvme_ns_resp_parse(n, ns_list[bound(index)], ns_resp, cqe, bound(a));
    nvme_ns_query_next_active(n, ns_list, ++bound(index), ns_resp);
}

closure_function(3, 1, void, nvme_identify_controller_resp,
                 nvme, n, void *, resp, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    void *resp = bound(resp);
    int sc = NVME_STATUS_CODE(cqe->dw3);
    if (sc != NVME_SC_OK) {
        msg_err("NVMe: failed to identify controller: status code 0x%x", sc);
        goto error;
    }
    u16 vid = *(u16 *)resp; /* PCI Vendor ID */
    u32 nn = *(u32 *)(resp + 516);  /* number of namespaces */
    nvme_debug("controller (vendor ID 0x%x) reports %d namespace(s)", vid, nn);
    if (vid == AMZN_NVME_VID) {
        /* Retrieve block device name in vendor-specific field.
         * Expected name format (after trimming whitespace): '/dev/sd[a-z]' */
        char *bdev = resp + 3072;
        sstring bdev_ss = sstring_from_cstring(bdev, AMZN_BDEV_SIZE);
        nvme_debug("AWS block device '%s'", bdev_ss);
        bytes len = bdev_ss.len;
        while (len > 0) {
            char dev_id = bdev[len - 1];
            if (dev_id == ' ') {
                len--;
            } else {
                if ((dev_id >= 'a') && (dev_id <= 'z'))
                    n->attach_id = dev_id - 'a';
                break;
            }
        }
    }
    n->ac_handler = closure(n->general, nvme_ns_query_resp, n, 1, nn, resp, bound(a));
    if (n->ac_handler != INVALID_ADDRESS) {
        nvme_ns_query_next(n, 1, nn, resp);
        goto done;
    } else {
        msg_err("%s: failed to allocate completion handler", func_ss);
    }
  error:
    deallocate(n->contiguous, resp, NVME_IDENTIFY_RESP_SIZE);
  done:
    closure_finish();
}

static boolean nvme_identify_controller(nvme n, storage_attach a)
{
    void *resp = allocate(n->contiguous, NVME_IDENTIFY_RESP_SIZE);
    if (resp == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate response", func_ss);
        return false;
    }
    n->ac_handler = closure(n->general, nvme_identify_controller_resp, n, resp, a);
    if (n->ac_handler == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate completion handler", func_ss);
        deallocate(n->contiguous, resp, NVME_IDENTIFY_RESP_SIZE);
        return false;
    }
    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    assert(cmd);
    zero(cmd, sizeof(*cmd));
    cmd->cdw0 = NVME_CID(n->asq.tail) | NVME_CMD_PRP | NVME_OPC_IDENTIFY;
    cmd->dptr.prp1 = physical_from_virtual(resp);
    cmd->cdw10 = CNS_IDENTIFY_CONTROLLER;
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
    return true;
}

closure_function(3, 1, void, nvme_get_active_namespaces_resp,
                 nvme, n, void *, resp, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    void *resp = bound(resp);
    int sc = NVME_STATUS_CODE(cqe->dw3);
    if (sc != NVME_SC_OK) {
        msg_err("NVMe: failed to get active namespaces: status code 0x%x", sc);
        goto error;
    }
    void *ns_resp = allocate(n->contiguous, NVME_IDENTIFY_RESP_SIZE);
    if (ns_resp == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate namespace data response", func_ss);
        goto error;
    }
    n->ac_handler = closure(n->general, nvme_ns_query_resp_active, n, resp, 0, ns_resp, bound(a));
    if (n->ac_handler != INVALID_ADDRESS) {
        nvme_ns_query_next_active(n, resp, 0, ns_resp);
        goto done;
    } else {
        msg_err("%s: failed to allocate completion handler", func_ss);
        deallocate(n->contiguous, ns_resp, NVME_IDENTIFY_RESP_SIZE);
    }
  error:
    deallocate(n->contiguous, resp, NVME_IDENTIFY_RESP_SIZE);
  done:
    closure_finish();
}

static boolean nvme_get_active_namespaces(nvme n, u32 start_id, storage_attach a)
{
    void *resp = allocate(n->contiguous, NVME_IDENTIFY_RESP_SIZE);
    if (resp == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate response", func_ss);
        return false;
    }
    n->ac_handler = closure(n->general, nvme_get_active_namespaces_resp, n, resp, a);
    if (n->ac_handler == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate completion handler", func_ss);
        deallocate(n->contiguous, resp, NVME_IDENTIFY_RESP_SIZE);
        return false;
    }
    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    assert(cmd);
    zero(cmd, sizeof(*cmd));
    cmd->cdw0 = NVME_CID(n->asq.tail) | NVME_CMD_PRP | NVME_OPC_IDENTIFY;
    cmd->nsid = start_id;
    cmd->dptr.prp1 = physical_from_virtual(resp);
    cmd->cdw10 = CNS_ACTIVE_NAMESPACES;
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
    return true;
}

closure_function(2, 1, void, nvme_create_iosq_resp,
                 nvme, n, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    storage_attach a = bound(a);
    int sc = NVME_STATUS_CODE(cqe->dw3);
    if (sc == NVME_SC_OK) {
        nvme_debug("I/O SQ created");
        if (n->vs >= NVME_VER(1, 1, 0))
            nvme_get_active_namespaces(n, 0, a);
        else
            nvme_identify_controller(n, a);
    } else {
        msg_err("NVMe: failed to create I/O SQ: status code 0x%x", sc);
    }
    closure_finish();
}

static boolean nvme_create_iosq(nvme n, storage_attach a)
{
    if (!nvme_init_sq(n, &n->iosq, n->ioq_order)) {
        msg_err("NVMe: failed to initialize I/O SQ");
        return false;
    }
    n->ac_handler = closure(n->general, nvme_create_iosq_resp, n, a);
    if (n->ac_handler == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate completion handler", func_ss);
        nvme_deinit_sq(n, &n->iosq);
        return false;
    }

    /* Zero out all submission queue entries, so that when submitting an entry
     * only used fields need to be set. This relies on the fact that all I/O
     * commands use the same set of fields. */
    zero(n->iosq.ring, U64_FROM_BIT(n->iosq.order) * sizeof(struct nvme_sqe));

    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    assert(cmd);
    zero(cmd, sizeof(*cmd));
    cmd->cdw0 = NVME_CID(n->asq.tail) | NVME_CMD_PRP | NVME_OPC_CRE_IOSQ;
    cmd->dptr.prp1 = physical_from_virtual(n->iosq.ring);
    cmd->cdw10 = (MASK(n->ioq_order) << 16) | NVME_IOQ_IDX; /* queue size and queue ID */
    cmd->cdw11 = (NVME_IOQ_IDX << 16) | 0x01;  /* completion queue ID, physically contiguous */
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
    return true;
}

closure_function(2, 1, void, nvme_create_iocq_resp,
                 nvme, n, storage_attach, a,
                 struct nvme_cqe *cqe)
{
    nvme n = bound(n);
    int sc = NVME_STATUS_CODE(cqe->dw3);
    if (sc == NVME_SC_OK) {
        nvme_debug("I/O CQ created");
        nvme_create_iosq(n, bound(a));
    } else {
        msg_err("NVMe: failed to create I/O CQ: status code 0x%x", sc);
    }
    closure_finish();
}

static boolean nvme_create_iocq(nvme n, storage_attach a)
{
    if (!nvme_init_cq(n, &n->iocq, n->ioq_order)) {
        msg_err("NVMe: failed to initialize I/O CQ");
        return false;
    }
    n->ac_handler = closure(n->general, nvme_create_iocq_resp, n, a);
    if (n->ac_handler == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate completion handler", func_ss);
        nvme_deinit_cq(n, &n->iocq);
        return false;
    }
    u64 nvq_ivec = pci_setup_msix(n->d, NVME_IOQ_MSIX, init_closure_func(&n->io_irq, thunk, nvme_io_irq),
                                  ss("nvme I/O"));
    rprintf("NVQ: I/O queue MSI-X slot %d vector %ld, queue order %d\n", NVME_IOQ_MSIX, nvq_ivec,
            n->ioq_order);
    if (nvq_ivec == INVALID_PHYSICAL) {
        msg_err("%s: failed to allocate MSI-X vector", func_ss);
        return false;
    }
    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    assert(cmd);
    zero(cmd, sizeof(*cmd));
    cmd->cdw0 = NVME_CID(n->asq.tail) | NVME_CMD_PRP | NVME_OPC_CRE_IOCQ;
    cmd->dptr.prp1 = physical_from_virtual(n->iocq.ring);
    cmd->cdw10 = (MASK(n->ioq_order) << 16) | NVME_IOQ_IDX; /* queue size and queue ID */
    cmd->cdw11 = (NVME_IOQ_MSIX << 16) | 0x03;  /* interrupts enabled, physically contiguous */
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
    return true;
}

closure_func_basic(thunk, void, nvme_admin_irq)
{
    nvme n = struct_from_closure(nvme, admin_irq);
    nvme_debug("%s (%F)", func_ss, n->ac_handler);
    nvme_cq acq = &n->acq;
    struct nvme_cqe *cqe = nvme_get_cqe(acq);
    if (cqe) {
        n->asq.head = NVME_SQ_HEAD(cqe->dw2);
        apply(n->ac_handler, cqe);
        nvme_cq_doorbell(n, NVME_AQ_IDX, acq);
    }
}

/* ---- passive diagnostics (nq-identify): log only, no change of behaviour ---- */

static void nvq_str(sstring label, u8 *p, int len)
{
    char b[65];
    if (len > 64)
        len = 64;
    for (int i = 0; i < len; i++)
        b[i] = (p[i] >= 0x20 && p[i] < 0x7f) ? p[i] : ' ';
    while (len > 0 && b[len - 1] == ' ')
        len--;
    b[len] = 0;
    rprintf("NVQ: %s '%s'\n", label, sstring_from_cstring(b, len));
}

static void nvq_hex(sstring label, u8 *p, int off, int len)
{
    /* print nonzero 16-byte rows only */
    for (int r = off; r < off + len; r += 16) {
        boolean nz = false;
        for (int i = 0; i < 16; i++)
            if (p[r + i])
                nz = true;
        if (!nz)
            continue;
        rprintf("NVQ: %s +%04x: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                label, r, p[r], p[r+1], p[r+2], p[r+3], p[r+4], p[r+5], p[r+6], p[r+7],
                p[r+8], p[r+9], p[r+10], p[r+11], p[r+12], p[r+13], p[r+14], p[r+15]);
    }
}

/* Synchronous (polled) admin command; the admin queue is idle at this point
 * and the vectors are not yet set up. Returns false on timeout. */
static boolean nvq_admin(nvme n, u32 opc, u32 nsid, u32 cdw10, u32 cdw11, void *buf,
                         struct nvme_cqe *out)
{
    struct nvme_sqe *cmd = nvme_get_sqe(&n->asq);
    if (!cmd)
        return false;
    zero(cmd, sizeof(*cmd));
    cmd->cdw0 = NVME_CID(n->asq.tail) | NVME_CMD_PRP | opc;
    cmd->nsid = nsid;
    if (buf)
        cmd->dptr.prp1 = physical_from_virtual(buf);
    cmd->cdw10 = cdw10;
    cmd->cdw11 = cdw11;
    nvme_sq_doorbell(n, NVME_AQ_IDX, &n->asq);
    for (int i = 0; i < 2000; i++) {
        struct nvme_cqe *cqe = nvme_get_cqe(&n->acq);
        if (cqe) {
            n->asq.head = NVME_SQ_HEAD(cqe->dw2);
            *out = *cqe;
            nvme_cq_doorbell(n, NVME_AQ_IDX, &n->acq);
            return true;
        }
        kernel_delay(milliseconds(1));
    }
    return false;
}

static void nvq_getfeat(nvme n, u32 fid, u32 cdw11, sstring name)
{
    struct nvme_cqe c;
    if (!nvq_admin(n, NVME_OPC_GET_FEAT, 0, fid, cdw11, 0, &c)) {
        rprintf("NVQ: getfeat 0x%02x %s: timeout\n", fid, name);
        return;
    }
    rprintf("NVQ: getfeat 0x%02x %s (cdw11 0x%x): status 0x%x dw0 0x%08x\n", fid, name, cdw11,
            NVME_STATUS_CODE(c.dw3), c.dw0);
}

static void nvq_identify(nvme n)
{
    u8 *b = allocate(n->contiguous, NVME_IDENTIFY_RESP_SIZE);
    if (b == INVALID_ADDRESS) {
        rprintf("NVQ: identify buffer allocation failed\n");
        return;
    }
    struct nvme_cqe c;
    zero(b, NVME_IDENTIFY_RESP_SIZE);
    if (!nvq_admin(n, NVME_OPC_IDENTIFY, 0, CNS_IDENTIFY_CONTROLLER, 0, b, &c)) {
        rprintf("NVQ: identify controller: timeout\n");
        return;     /* buffer intentionally not freed: the device may still write it */
    }
    rprintf("NVQ: identify controller status 0x%x\n", NVME_STATUS_CODE(c.dw3));
    rprintf("NVQ: ctrl VID 0x%04x SSVID 0x%04x MDTS %d CNTLID 0x%04x VER 0x%08x RAB %d IEEE %02x%02x%02x CMIC 0x%x\n",
            *(u16 *)b, *(u16 *)(b + 2), b[77], *(u16 *)(b + 78), *(u32 *)(b + 80), b[72],
            b[73], b[74], b[75], b[76]);
    nvq_str(ss("SN"), b + 4, 20);
    nvq_str(ss("MN"), b + 24, 40);
    nvq_str(ss("FR"), b + 64, 8);
    rprintf("NVQ: ctrl OAES 0x%08x CTRATT 0x%08x RTD3R %d RTD3E %d\n", *(u32 *)(b + 92),
            *(u32 *)(b + 96), *(u32 *)(b + 84), *(u32 *)(b + 88));
    u16 oacs = *(u16 *)(b + 256);
    rprintf("NVQ: ctrl OACS 0x%04x (security %d format %d fw %d ns-mgmt %d selftest %d directives %d nvme-mi %d virt-mgmt %d doorbell-cfg %d)\n",
            oacs, oacs & 1, (oacs >> 1) & 1, (oacs >> 2) & 1, (oacs >> 3) & 1, (oacs >> 4) & 1,
            (oacs >> 5) & 1, (oacs >> 6) & 1, (oacs >> 7) & 1, (oacs >> 8) & 1);
    rprintf("NVQ: ctrl ACL %d AERL %d FRMW 0x%x LPA 0x%x ELPE %d NPSS %d AVSCC 0x%x APSTA 0x%x WCTEMP %d CCTEMP %d\n",
            b[258], b[259], b[260], b[261], b[262], b[263], b[264], b[265],
            *(u16 *)(b + 266), *(u16 *)(b + 268));
    rprintf("NVQ: ctrl HMPRE %d HMMIN %d KAS %d SANICAP 0x%x\n", *(u32 *)(b + 272),
            *(u32 *)(b + 276), *(u16 *)(b + 320), *(u32 *)(b + 328));
    rprintf("NVQ: ctrl SQES 0x%02x (min %d max %d) CQES 0x%02x (min %d max %d) MAXCMD %d NN %d\n",
            b[512], b[512] & 0xf, b[512] >> 4, b[513], b[513] & 0xf, b[513] >> 4,
            *(u16 *)(b + 514), *(u32 *)(b + 516));
    u16 oncs = *(u16 *)(b + 520);
    rprintf("NVQ: ctrl ONCS 0x%04x (compare %d write-unc %d dsm %d write-zeroes %d setfeat-save %d resv %d timestamp %d verify %d)\n",
            oncs, oncs & 1, (oncs >> 1) & 1, (oncs >> 2) & 1, (oncs >> 3) & 1, (oncs >> 4) & 1,
            (oncs >> 5) & 1, (oncs >> 6) & 1, (oncs >> 7) & 1);
    rprintf("NVQ: ctrl FUSES 0x%04x FNA 0x%x VWC 0x%x AWUN %d AWUPF %d NVSCC 0x%x NWPC 0x%x ACWU %d SGLS 0x%08x MNAN %d\n",
            *(u16 *)(b + 522), b[524], b[525], *(u16 *)(b + 526), *(u16 *)(b + 528), b[530],
            b[531], *(u16 *)(b + 532), *(u32 *)(b + 536), *(u32 *)(b + 540));
    nvq_str(ss("SUBNQN"), b + 768, 64);
    nvq_hex(ss("ctrl-raw-0"), b, 0, 256);
    nvq_hex(ss("ctrl-raw-1"), b, 256, 512);
    nvq_hex(ss("ctrl-raw-2"), b, 768, 2304);   /* SUBNQN, power states, reserved */
    nvq_hex(ss("ctrl-vendor-specific"), b, 3072, 1024);

    zero(b, NVME_IDENTIFY_RESP_SIZE);
    if (!nvq_admin(n, NVME_OPC_IDENTIFY, 1, CNS_IDENTIFY_NAMESPACE, 0, b, &c)) {
        rprintf("NVQ: identify namespace: timeout\n");
        return;
    }
    rprintf("NVQ: identify namespace 1 status 0x%x\n", NVME_STATUS_CODE(c.dw3));
    rprintf("NVQ: ns NSZE %ld NCAP %ld NUSE %ld NSFEAT 0x%x NLBAF %d FLBAS 0x%x MC 0x%x DPC 0x%x DPS 0x%x NMIC 0x%x RESCAP 0x%x\n",
            *(u64 *)b, *(u64 *)(b + 8), *(u64 *)(b + 16), b[24], b[25], b[26], b[27], b[28],
            b[29], b[30], b[31]);
    rprintf("NVQ: ns FPI 0x%x DLFEAT 0x%x NAWUN %d NAWUPF %d NACWU %d NABSN %d NABO %d NABSPF %d NOIOB %d\n",
            b[32], b[33], *(u16 *)(b + 34), *(u16 *)(b + 36), *(u16 *)(b + 38),
            *(u16 *)(b + 40), *(u16 *)(b + 42), *(u16 *)(b + 44), *(u16 *)(b + 46));
    for (int i = 0; i <= b[25] && i < 16; i++) {
        u32 lbaf = *(u32 *)(b + 128 + 4 * i);
        rprintf("NVQ: ns LBAF%d MS %d LBADS %d RP %d\n", i, lbaf & 0xffff, (lbaf >> 16) & 0xff,
                (lbaf >> 24) & 3);
    }
    nvq_hex(ss("ns-raw"), b, 0, 4096);
    deallocate(n->contiguous, b, NVME_IDENTIFY_RESP_SIZE);
}

static void nvq_pci(pci_dev d)
{
    rprintf("NVQ: PCI vendor 0x%04x device 0x%04x revision 0x%02x subsys-vendor 0x%04x subsys-device 0x%04x class 0x%02x subclass 0x%02x progif 0x%02x hdrtype 0x%02x\n",
            pci_get_vendor(d), pci_get_device(d), pci_get_revid(d), pci_get_subsystem_vendor(d),
            pci_get_subdevice(d), pci_get_class(d), pci_get_subclass(d), pci_get_prog_if(d),
            pci_get_hdrtype(d));
    rprintf("NVQ: PCI command 0x%04x status 0x%04x bar0 0x%08x intline 0x%02x intpin 0x%02x\n",
            pci_cfgread(d, PCIR_COMMAND, 2), pci_cfgread(d, 0x06, 2), pci_cfgread(d, 0x10, 4),
            pci_cfgread(d, 0x3c, 1), pci_cfgread(d, 0x3d, 1));
    u32 cp = pci_cfgread(d, 0x34, 1);
    for (int i = 0; cp >= 0x40 && i < 24; i++) {
        u32 id = pci_cfgread(d, cp, 1);
        u32 next = pci_cfgread(d, cp + 1, 1);
        rprintf("NVQ: PCI cap id 0x%02x at 0x%02x dw0 0x%08x dw1 0x%08x dw2 0x%08x\n", id, cp,
                pci_cfgread(d, cp, 4), pci_cfgread(d, cp + 4, 4), pci_cfgread(d, cp + 8, 4));
        cp = next;
    }
    rprintf("NVQ: MSI-X table size %d\n", pci_get_msix_count(d));
}

static void nvq_regs(nvme n)
{
    u64 cap = pci_bar_read_8(&n->bar, NVME_CAP);
    u32 vs = pci_bar_read_4(&n->bar, NVME_VS);
    rprintf("NVQ: CAP 0x%016lx MQES %d CQR %d AMS %d TO %d (x500ms) DSTRD %d NSSRS %d CSS 0x%x BPS %d MPSMIN %d (%d bytes) MPSMAX %d (%d bytes) PMRS %d CMBS %d\n",
            cap, (int)((cap & 0xffff) + 1), (int)((cap >> 16) & 1), (int)((cap >> 17) & 3),
            (int)((cap >> 24) & 0xff), (int)((cap >> 32) & 0xf), (int)((cap >> 36) & 1),
            (int)((cap >> 37) & 0xff), (int)((cap >> 45) & 1), (int)((cap >> 48) & 0xf),
            4096 << ((cap >> 48) & 0xf), (int)((cap >> 52) & 0xf), 4096 << ((cap >> 52) & 0xf),
            (int)((cap >> 56) & 1), (int)((cap >> 57) & 1));
    rprintf("NVQ: VS 0x%08x (%d.%d.%d) INTMS 0x%08x CC 0x%08x CSTS 0x%08x AQA 0x%08x NSSR 0x%08x CMBLOC 0x%08x CMBSZ 0x%08x\n",
            vs, NVME_VS_MJR(vs), NVME_VS_MNR(vs), NVME_VS_TER(vs), pci_bar_read_4(&n->bar, 0xc),
            pci_bar_read_4(&n->bar, NVME_CC), pci_bar_read_4(&n->bar, NVME_CSTS),
            pci_bar_read_4(&n->bar, NVME_AQA), pci_bar_read_4(&n->bar, 0x20),
            pci_bar_read_4(&n->bar, 0x38), pci_bar_read_4(&n->bar, 0x3c));
}

static void nvq_diag(nvme n)
{
    nvq_regs(n);
    nvq_identify(n);
    nvq_getfeat(n, 0x01, 0, ss("Arbitration"));
    nvq_getfeat(n, 0x02, 0, ss("Power Management"));
    nvq_getfeat(n, 0x06, 0, ss("Volatile Write Cache"));
    nvq_getfeat(n, 0x07, 0, ss("Number of Queues"));
    nvq_getfeat(n, 0x08, 0, ss("Interrupt Coalescing"));
    nvq_getfeat(n, 0x09, 0, ss("Interrupt Vector Config vec0"));
    nvq_getfeat(n, 0x09, 1, ss("Interrupt Vector Config vec1"));
    nvq_getfeat(n, 0x0b, 0, ss("Async Event Config"));
    nvq_getfeat(n, 0x0f, 0, ss("Keep Alive Timer"));
    rprintf("NVQ: diag done\n");
}

closure_function(3, 1, boolean, nvme_probe,
                 heap, general, storage_attach, a, heap, contiguous,
                 pci_dev d)
{
    if ((pci_get_class(d) != PCIC_STORAGE) || (pci_get_subclass(d) != PCIS_STORAGE_NVM) ||
            (pci_get_prog_if(d) != PCIPI_STORAGE_NVME))
        return false;
    nvq_pci(d);
    heap general = bound(general);
    nvme n = allocate(general, sizeof(*n));
    if (n == INVALID_ADDRESS)
        return false;
    n->general = general;
    n->contiguous = bound(contiguous);
    if (!nvme_init_sq(n, &n->asq, NVME_ASQ_ORDER))
        goto free_nvme;
    if (!nvme_init_cq(n, &n->acq, NVME_ACQ_ORDER))
        goto deinit_asq;
    pci_bar_init(d, &n->bar, NVME_REG_BAR, 0, -1);
    pci_enable_io_and_memory(d);

    /* reset controller */
    pci_bar_write_4(&n->bar, NVME_CC, 0);
    int retries = 0;
    while (1) {
        if (!(pci_bar_read_4(&n->bar, NVME_CSTS) & NVME_CSTS_RDY))
            break;
        if (retries++ <= 8) {
            kernel_delay(milliseconds(1 << retries));
        } else {
            msg_err("%s: failed to reset controller", func_ss);
            goto deinit_acq;
        }
    }

    n->vs = pci_bar_read_4(&n->bar, NVME_VS);
    u64 cap = pci_bar_read_8(&n->bar, NVME_CAP);
    n->dstrd = 4 << NVME_CAP_DSTRD(cap);
    int mqes = NVME_CAP_MQES(cap);
    n->ioq_order = find_order(mqes);
    if (mqes != U64_FROM_BIT(n->ioq_order))
        n->ioq_order--;
    nvme_debug("new controller (version %d.%d.%d), MQES %d, I/O queue order %d",
               NVME_VS_MJR(n->vs), NVME_VS_MNR(n->vs), NVME_VS_TER(n->vs), mqes, n->ioq_order);
    n->cmds = allocate_vector(general, NVME_CID_MAX + 1);
    if (n->cmds == INVALID_ADDRESS) {
        msg_err("%s: failed to allocate request vector", func_ss);
        goto deinit_acq;
    }
    pci_bar_write_4(&n->bar, NVME_AQA, NVME_AQA_ACQS(U64_FROM_BIT(NVME_ACQ_ORDER)) |
                    NVME_AQA_ASQS(U64_FROM_BIT(NVME_ASQ_ORDER)));
    pci_bar_write_8(&n->bar, NVME_ASQ, physical_from_virtual(n->asq.ring));
    pci_bar_write_8(&n->bar, NVME_ACQ, physical_from_virtual(n->acq.ring));
    pci_bar_write_4(&n->bar, NVME_CC, NVME_CC_IOCQES(find_order(sizeof(struct nvme_cqe)))
                    | NVME_CC_IOSQES(find_order(sizeof(struct nvme_sqe))) | NVME_CC_EN);
    retries = 0;
    while (1) {
        if (pci_bar_read_4(&n->bar, NVME_CSTS) & NVME_CSTS_RDY)
            break;
        if (retries++ <= 8) {
            kernel_delay(milliseconds(1 << retries));
        } else {
            msg_err("%s: failed to enable controller", func_ss);
            goto free_cmds;
        }
    }
    n->d = d;
    nvq_diag(n);
    int nvq_ents = pci_enable_msix(d);
    u64 nvq_avec = pci_setup_msix(d, NVME_AQ_MSIX, init_closure_func(&n->admin_irq, thunk, nvme_admin_irq),
                                  ss("nvme admin"));
    rprintf("NVQ: MSI-X enabled entries %d, admin slot %d vector %ld, ioq depth order %d dstrd %d\n",
            nvq_ents, NVME_AQ_MSIX, nvq_avec, n->ioq_order, n->dstrd);
    if (nvq_avec == INVALID_PHYSICAL) {
        msg_err("%s: failed to allocate MSI-X vector", func_ss);
        goto free_cmds;
    }
    n->attach_id = -1;
    list_init(&n->pending_reqs);
    list_init(&n->free_reqs);
    list_init(&n->done_reqs);
    list_init(&n->free_cmds);
    spin_lock_init(&n->lock);
    init_closure_func(&n->bh_service, thunk, nvme_bh_service);
    if (nvme_create_iocq(n, bound(a))) {
        d->driver_data = n;
        return true;
    }
  free_cmds:
    deallocate_vector(n->cmds);
  deinit_acq:
    nvme_deinit_cq(n, &n->acq);
  deinit_asq:
    nvme_deinit_sq(n, &n->asq);
  free_nvme:
    deallocate(general, n, sizeof(*n));
    return false;
}

closure_function(2, 0, void, nvme_detach_complete,
                 nvme, n, thunk, completion)
{
    nvme_debug("detach complete");
    nvme n = bound(n);
    pci_teardown_msix(n->d, NVME_IOQ_MSIX);
    nvme_deinit_cq(n, &n->iocq);
    pci_teardown_msix(n->d, NVME_AQ_MSIX);
    pci_disable_msix(n->d);
    deallocate_vector(n->cmds);
    pci_bar_deinit(&n->bar);
    nvme_deinit_cq(n, &n->acq);
    nvme_deinit_sq(n, &n->asq);
    deallocate(n->general, n, sizeof(*n));
    apply(bound(completion));
    closure_finish();
}

closure_func_basic(pci_remove, void, nvme_remove,
                   void *driver_data, thunk completion)
{
    nvme_debug("removing");
    nvme n = driver_data;
    thunk nvme_complete = closure(n->general, nvme_detach_complete, n, completion);
    if (nvme_complete != INVALID_ADDRESS)
        storage_detach((storage_req_handler)&n->req_handler, nvme_complete);
    else
        msg_err("%s: failed to allocate completion closure", func_ss);
}

void init_nvme(kernel_heaps kh, storage_attach a)
{
    heap h = heap_locked(kh);
    register_pci_driver(closure(h, nvme_probe, h, a, (heap)heap_linear_backed(kh)),
                        closure_func(h, pci_remove, nvme_remove));
}
