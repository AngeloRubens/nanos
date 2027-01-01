#include <errno.h>
#include <unix_internal.h>
#include <pagecache.h>
#include <fs.h>
#include <storage.h>
#include <net_utils.h>

#include "oci.h"
#include "oci_auth.h"
#include "oci_sign.h"
#include "ocifs_util.h"

#define OCIFS_HOST_FMT      "objectstorage.%s.oraclecloud.com"
#define OCIFS_HOST_MAX      128
#define OCIFS_MAX_OBJECTS   1024
#define OCIFS_DIR_TTL       seconds(5)
#define OCIFS_PUT_MAX       (50ull * GB)
/* A response body larger than this may not fit in the largest contiguous heap allocation. */
#define OCIFS_GET_MAX       (512 * KB)
#define OCIFS_RETRY_MAX     3
#define OCIFS_RETRY_START   seconds(1)
#define OCIFS_TYPE_OCTET    ss("application/octet-stream")
#define OCIFS_TYPE_JSON     ss("application/json")
#define OCIFS_CODE_WORDS    16
/* Response code of a request that failed before it was sent: it is not retried. */
#define OCIFS_CODE_LOCAL    (-1)

static struct {
    heap h;
    struct heap bh;     /* for object contents, which can exceed the largest allocation of h */
    sstring region;
    char host_buf[OCIFS_HOST_MAX];
    sstring host;
    char ns_buf[OCIFS_NS_MAX];
    sstring ns;
    boolean readonly;
    u64 max_objects;
    value buckets;
    tuple ns_req;
    timestamp ns_delay;
    u64 logged[OCIFS_CODE_WORDS];
    u64 last_ino;
    struct timer timer;
    closure_struct(timer_handler, timer_th);
    closure_struct(value_handler, ns_vh);
} ocifs;

typedef struct ocifs_volume {
    struct filesystem fs;
    sstring bucket;
    closure_struct(fs_init_handler, fs_init);
    struct list objs;
    u64 count;
} *ocifs_volume;

/* The key is prepended with a leading slash, to make it easier to build the request target. */
typedef struct ocifs_object {
    struct list l;
    tuple md;
    inode ino;
    sstring key;
    boolean stale;
    boolean listed;
    boolean partial;    /* an entry of the directory may be missing from the cache */
    boolean truncated;  /* the directory cannot be listed in full from the cache */
    timestamp listed_at;
    unsigned int pins;
    struct ocifs_file *f;
} *ocifs_object;

typedef struct ocifs_file {
    struct fsfile f;
    ocifs_object obj;
    closure_struct(pagecache_node_reserve, reserve);
    closure_struct(thunk, free);
    struct list writes;
    thunk drained;
    u64 size;           /* of the object on the server */
    struct spinlock lock;
} *ocifs_file;

struct ocifs_resp {
    int code;
    boolean retried, has_len, has_mtime;
    u64 len;
    timestamp mtime;
    buffer body;
};

typedef struct ocifs_io {
    sg_list sg;
    range q;
    fsfile f;
    buffer target;
    tuple req;
    struct list l;
    buffer data;
    buffer base;    /* content of the object being partially overwritten */
    status_handler completion;
    closure_struct(value_handler, vh);
    int tries;
    boolean local;
    u64 len;            /* size of the object after a successful write */
    struct timer retry;
    closure_struct(timer_handler, retry_th);
    closure_struct(thunk, start);
} *ocifs_io;

static status ocifs_status(int err)
{
    return timm_append(timm("result", "fserror"), "fsstatus", "%d", err);
}

static void ocifs_mem_free(u64 v, bytes len, bytes mapped)
{
    if (mapped)
        unmap_and_free_phys(v, mapped);
    deallocate_u64((heap)heap_virtual_page(get_kernel_heaps()), v, len);
}

/* The physical pages backing a large buffer need not be contiguous. */
static u64 ocifs_mem_alloc(heap h, bytes len)
{
    if (len <= OCIFS_GET_MAX)
        return allocate_u64(ocifs.h, len);
    kernel_heaps kh = get_kernel_heaps();
    len = pad(len, PAGESIZE);
    u64 v = allocate_u64((heap)heap_virtual_page(kh), len);
    if (v == INVALID_PHYSICAL)
        return v;
    bytes chunk = PAGESIZE_2M;
    for (bytes mapped = 0; mapped < len; ) {
        /* A size that is a power of 2 leaves no unused pages in the physical allocation. */
        while (chunk > len - mapped)
            chunk >>= 1;
        u64 p = allocate_u64((heap)heap_physical(kh), chunk);
        if (p != INVALID_PHYSICAL) {
            /* small pages: QEMU TCG leaves stale translations when a block mapping is removed */
            map(v + mapped, p, chunk, pageflags_minpage(pageflags_writable(pageflags_memory())));
            mapped += chunk;
        } else if (chunk > PAGESIZE) {
            chunk >>= 1;
        } else {
            ocifs_mem_free(v, len, mapped);
            return INVALID_PHYSICAL;
        }
    }
    return v;
}

static void ocifs_mem_dealloc(heap h, u64 a, bytes len)
{
    if (len <= OCIFS_GET_MAX) {
        deallocate_u64(ocifs.h, a, len);
        return;
    }
    len = pad(len, PAGESIZE);
    ocifs_mem_free(a, len, len);
}

static boolean ocifs_append(buffer b, sstring s)
{
    return buffer_write(b, s.ptr, s.len);
}

static sstring ocifs_name_of(sstring key)
{
    return isstring(key.ptr + 1, key.len - 1);
}

static boolean ocifs_target_begin(buffer b, ocifs_volume vol)
{
    return ocifs_append(b, ss("/n/")) && ocifs_append(b, ocifs.ns) &&
           ocifs_append(b, ss("/b/")) && ocifs_append(b, vol->bucket);
}

static boolean ocifs_object_target(buffer b, ocifs_volume vol, sstring key)
{
    return ocifs_target_begin(b, vol) && ocifs_append(b, ss("/o/")) &&
           ocifs_uri_encode(b, ocifs_name_of(key), true);
}

static bytes ocifs_target_size(ocifs_volume vol, bytes len)
{
    return 128 + ocifs.ns.len + vol->bucket.len + 3 * len;
}

static void ocifs_req_free(tuple req)
{
    buffer rb = get(req, sym(range));
    if (rb)
        deallocate_buffer(rb);
    buffer match = get(req, sym_this("if-none-match"));
    if (match)
        deallocate_buffer(match);
    oci_auth_req_free(req);
}

closure_function(2, 2, boolean, ocifs_find_header,
                 sstring, name, buffer *, pv,
                 value k, value v)
{
    if (!is_symbol(k) || buffer_compare_with_sstring_ci(symbol_string(k), bound(name)))
        return true;
    *bound(pv) = v;
    return false;
}

/* Header names are case-insensitive, and are stored as sent by the server. */
static buffer ocifs_header(value resp, sstring name)
{
    buffer v = 0;
    iterate(resp, stack_closure(ocifs_find_header, name, &v));
    return v;
}

static void ocifs_resp_store(struct ocifs_resp *r, value resp)
{
    r->code = oci_http_code(resp);
    if (!resp)
        return;
    buffer cl = ocifs_header(resp, ss("Content-Length"));
    if (cl && ocifs_length_parse(cl, &r->len))
        r->has_len = true;
    buffer lm = ocifs_header(resp, ss("Last-Modified"));
    if (lm && ocifs_last_modified_parse(lm, &r->mtime))
        r->has_mtime = true;
    buffer content = get(resp, sym(content));
    if (content) {
        r->body = clone_buffer(ocifs.h, content);
        if (r->body == INVALID_ADDRESS)
            r->body = 0;
    }
}

static void ocifs_resp_free(struct ocifs_resp *r)
{
    if (r->body)
        deallocate_buffer(r->body);
}

closure_function(2, 1, void, ocifs_call_resp,
                 struct ocifs_resp *, r, context, ctx,
                 value resp)
{
    ocifs_resp_store(bound(r), resp);
    context_schedule_return(bound(ctx));
}

/* Consumes body and hv but not req, and sets local (if not null) when req fails to sign. */
static status ocifs_send(sstring target, http_method method, sstring type, tuple req,
                         buffer body, symbol hn, buffer hv, value_handler vh, boolean *local)
{
    sstring m = http_request_methods[method];
    status s = oci_auth_sign(req, m, ocifs.host, target, body, type);
    if (local)
        *local = !is_ok(s);
    if (is_ok(s)) {
        /* This header is not signed, so it is added after the signature. */
        if (hv)
            set(req, hn, hv);
        struct net_http_req_params params;
        params.host = ocifs.host;
        params.query = target;
        params.req = req;
        params.body = body;
        params.resp_handler = vh;
        params.method = method;
        params.port = 443;
        params.tls = true;
        s = net_http_req(&params);
    } else if (hv) {
        deallocate_buffer(hv);
    }
    if (!is_ok(s) && body)
        deallocate_buffer(body);
    return s;
}

/* POST is not idempotent, so it is never retried; code 0 is a connection failure. */
static boolean ocifs_retryable(http_method method, int code)
{
    return method != HTTP_REQUEST_METHOD_POST && (code == 0 || code == 429 || code >= 500);
}

closure_function(1, 2, void, ocifs_backoff_wake,
                 context, ctx,
                 u64 expiry, u64 overruns)
{
    context_schedule_return(bound(ctx));
}

static void ocifs_backoff(timestamp delay)
{
    context ctx = current_context();
    struct timer t;
    init_timer(&t);
    context_pre_suspend(ctx);
    register_timer(kernel_timers, &t, CLOCK_ID_MONOTONIC, delay, false, 0,
                   stack_closure(ocifs_backoff_wake, ctx));
    context_suspend();
}

/* Consumes body; an exclusive request fails if the object exists. */
static void ocifs_call_once(sstring target, http_method method, sstring type, buffer body,
                            boolean exclusive, struct ocifs_resp *r)
{
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        msg_err("ocifs: cannot allocate request");
        if (body)
            deallocate_buffer(body);
        r->code = OCIFS_CODE_LOCAL;
        return;
    }
    buffer match = 0;
    if (exclusive) {
        match = allocate_buffer(ocifs.h, 1);
        if (match == INVALID_ADDRESS) {
            msg_err("ocifs: cannot allocate request");
            deallocate_value(req);
            if (body)
                deallocate_buffer(body);
            r->code = OCIFS_CODE_LOCAL;
            return;
        }
        buffer_write_byte(match, '*');
    }
    context ctx = current_context();
    value_handler vh = stack_closure(ocifs_call_resp, r, ctx);
    boolean local = false;
    context_pre_suspend(ctx);
    status s = ocifs_send(target, method, type, req, body, sym_this("if-none-match"), match, vh,
                          &local);
    if (!is_ok(s)) {
        msg_err("ocifs: request error: %v", s);
        timm_dealloc(s);
        apply(vh, 0);
    }
    context_suspend();
    if (local)
        r->code = OCIFS_CODE_LOCAL;
    ocifs_req_free(req);
}

/* Each attempt sends a copy of body, as sending consumes it. */
static void ocifs_call(sstring target, http_method method, sstring type, buffer body,
                       boolean exclusive, struct ocifs_resp *r)
{
    timestamp delay = OCIFS_RETRY_START;
    for (int tries = 0; ; tries++) {
        buffer b = body ? clone_buffer(ocifs.h, body) : 0;
        if (body && b == INVALID_ADDRESS) {
            msg_err("ocifs: cannot allocate request body");
            break;
        }
        ocifs_call_once(target, method, type, b, exclusive, r);
        if (tries == OCIFS_RETRY_MAX || !ocifs_retryable(method, r->code))
            break;
        /* A 429 is not processed by the server, a connection failure or 5xx may be. */
        boolean sent = r->retried || r->code == 0 || r->code >= 500;
        ocifs_resp_free(r);
        *r = (struct ocifs_resp){ .retried = sent };
        ocifs_backoff(delay);
        delay *= 2;
    }
    if (body)
        deallocate_buffer(body);
}

/* Each status code is logged once. */
static void ocifs_log_rejected(int code)
{
    if (code < 0 || code >= 64 * OCIFS_CODE_WORDS)
        return;
    if (!atomic_test_and_set_bit(&ocifs.logged[code / 64], code % 64))
        msg_err("ocifs: request failed with status %d", code);
}

static int ocifs_check(int code, int missing)
{
    if (code >= 200 && code < 300)
        return 0;
    ocifs_log_rejected(code);
    if (code == 401)
        oci_auth_refresh();
    return (code == 404) ? missing : -EIO;
}

static void ocifs_obj_delete(ocifs_volume vol, ocifs_object obj)
{
    list_delete(&obj->l);
    vol->count--;
    heap h = vol->fs.h;
    sstring_deallocate(h, obj->key);
    if (obj->md)
        fs_cleanup_dir_entry(obj->md);
    if (obj->f) {
        /* An open file outlives the object: reads fail with ENOENT, writes are discarded. */
        obj->f->obj = 0;
        obj->f->f.md = 0;
        fsfile_release(&obj->f->f);
    }
    deallocate(h, obj, sizeof(*obj));
}

static boolean ocifs_obj_open(ocifs_object obj)
{
    return obj->f && obj->f->f.refcount.c != 1;
}

/* Dirty pages are not written back by a release, so such an object is not evicted. */
static boolean ocifs_obj_dirty(ocifs_object obj)
{
    return obj->f && obj->f->f.cache_node && pagecache_node_is_dirty(obj->f->f.cache_node);
}

static ocifs_object ocifs_obj_find(ocifs_volume vol, tuple md)
{
    list_foreach(&vol->objs, e) {
        ocifs_object obj = struct_from_list(e, ocifs_object, l);
        if (obj->md == md)
            return obj;
    }
    return 0;
}

/* True if the directory is open, or is the working directory. */
static boolean ocifs_dir_in_use(ocifs_volume vol, ocifs_object obj)
{
    thread t = current;
    if (!t)
        return false;
    process p = t->p;
    /* The lock may already be held by chdir, which can cause an eviction. */
    if (!spin_try(&p->lock))
        return true;
    boolean used = (p->cwd_fs == &vol->fs) && (p->cwd == obj->ino);
    file f;
    vector_foreach(p->files, f) {
        if (f && (f->f.type == FDESC_TYPE_DIRECTORY) && (f->fs == &vol->fs) && (f->n == obj->ino))
            used = true;
    }
    spin_unlock(&p->lock);
    return used;
}

static boolean ocifs_evict(ocifs_volume vol)
{
    list_foreach_reverse(&vol->objs, e) {
        ocifs_object obj = struct_from_list(e, ocifs_object, l);
        if (obj->pins || obj->md == vol->fs.root)
            continue;
        if (is_dir(obj->md) ? tuple_count(children(obj->md)) || ocifs_dir_in_use(vol, obj) :
                              ocifs_obj_open(obj) || ocifs_obj_dirty(obj))
            continue;
        ocifs_object parent = ocifs_obj_find(vol, get(obj->md, sym(..)));
        if (parent) {
            parent->partial = true;
            /* A stale entry has not been found by the listing in progress, if any. */
            if (!obj->stale)
                parent->truncated = true;
        }
        fs_notify_release(obj->md, false);
        ocifs_obj_delete(vol, obj);
        return true;
    }
    return false;
}

static ocifs_object ocifs_obj_new_from_md(ocifs_volume vol, bytes key_len, tuple md)
{
    heap h = vol->fs.h;
    if (vol->count >= ocifs.max_objects && !ocifs_evict(vol)) {
        msg_err("ocifs: object cache is full, max_objects is %ld", ocifs.max_objects);
        return 0;
    }
    ocifs_object obj = allocate(h, sizeof(*obj));
    if (obj == INVALID_ADDRESS)
        return 0;
    if (!sstring_allocate(h, key_len, &obj->key)) {
        deallocate(h, obj, sizeof(*obj));
        return 0;
    }
    obj->md = md;
    /* Inode numbers are never reused, unlike the addresses of the metadata tuples. */
    obj->ino = fetch_and_add(&ocifs.last_ino, 1) + 1;
    set(md, sym(ino), value_from_u64(obj->ino));
    obj->f = 0;
    obj->stale = false;
    obj->listed = false;
    obj->partial = false;
    obj->truncated = false;
    obj->listed_at = 0;
    obj->pins = 0;
    list_push(&vol->objs, &obj->l);
    vol->count++;
    return obj;
}

static ocifs_object ocifs_obj_new(ocifs_volume vol, bytes key_len, tuple parent, boolean directory)
{
    tuple md = allocate_tuple();
    if (md == INVALID_ADDRESS)
        return 0;
    if (directory) {
        tuple c = allocate_tuple();
        if (c == INVALID_ADDRESS)
            goto err_dealloc_md;
        set(md, sym(children), c);
    }
    ocifs_object obj = ocifs_obj_new_from_md(vol, key_len, md);
    if (!obj)
        goto err_dealloc_md;
    set(md, sym(..), parent);
    return obj;
  err_dealloc_md:
    destruct_value(md, true);
    return 0;
}

static ocifs_object ocifs_obj_touch(ocifs_volume vol, ocifs_object obj)
{
    if (&obj->l != list_begin(&vol->objs)) {
        list_delete(&obj->l);
        list_push(&vol->objs, &obj->l);
    }
    return obj;
}

static ocifs_object ocifs_obj_get(ocifs_volume vol, tuple md)
{
    ocifs_object obj = ocifs_obj_find(vol, md);
    return obj ? ocifs_obj_touch(vol, obj) : 0;
}

static s64 ocifs_get_blocks(fsfile f)
{
    u64 len = fsfile_get_length(f);
    return pad(len, SECTOR_SIZE) >> SECTOR_OFFSET;
}

closure_func_basic(pagecache_node_reserve, status, ocifs_f_reserve,
                   range q)
{
    ocifs_file fsf = struct_from_closure(ocifs_file, reserve);
    fsfile f = &fsf->f;
    if (f->length < q.end)
        f->length = q.end;
    return STATUS_OK;
}

static void ocifs_file_delete(ocifs_volume vol, ocifs_file fsf)
{
    pagecache_deallocate_node(fsf->f.cache_node);
    deallocate(vol->fs.h, fsf, sizeof(*fsf));
}

closure_func_basic(status_handler, void, ocifs_f_sync_complete,
                   status s)
{
    if (!is_ok(s)) {
        msg_err("ocifs: failed to sync page cache node: %v", s);
        timm_dealloc(s);
    }
    fsfile f = struct_from_closure(fsfile, sync_complete);
    ocifs_volume vol = (ocifs_volume)(f->fs);
    ocifs_file_delete(vol, (ocifs_file)f);
}

closure_func_basic(thunk, void, ocifs_f_free)
{
    ocifs_file fsf = struct_from_closure(ocifs_file, free);
    fsfile f = &fsf->f;
    pagecache_purge_node(f->cache_node, init_closure_func(&f->sync_complete, status_handler,
                                                          ocifs_f_sync_complete));
}

static ocifs_file ocifs_file_new(ocifs_volume vol, ocifs_object obj)
{
    heap h = vol->fs.h;
    ocifs_file fsf = allocate(h, sizeof(*fsf));
    if (fsf == INVALID_ADDRESS)
        return 0;
    int ret = fsfile_init(&vol->fs, &fsf->f, obj->md,
                          init_closure_func(&fsf->reserve, pagecache_node_reserve,
                                            ocifs_f_reserve),
                          init_closure_func(&fsf->free, thunk, ocifs_f_free));
    if (ret < 0) {
        deallocate(h, fsf, sizeof(*fsf));
        return 0;
    }
    obj->f = fsf;
    fsf->obj = obj;
    list_init(&fsf->writes);
    fsf->drained = 0;
    fsf->size = 0;
    spin_lock_init(&fsf->lock);
    fsf->f.get_blocks = ocifs_get_blocks;
    return fsf;
}

static ocifs_io ocifs_io_new(ocifs_volume vol, sstring key)
{
    heap h = ocifs.h;
    ocifs_io io = allocate(h, sizeof(*io));
    if (io == INVALID_ADDRESS)
        return 0;
    buffer target = allocate_buffer(h, ocifs_target_size(vol, key.len));
    tuple req = allocate_tuple();
    if (target == INVALID_ADDRESS)
        target = 0;
    if (req == INVALID_ADDRESS)
        req = 0;
    if (!target || !req || !ocifs_object_target(target, vol, key)) {
        if (target)
            deallocate_buffer(target);
        if (req)
            deallocate_value(req);
        deallocate(h, io, sizeof(*io));
        return 0;
    }
    io->target = target;
    io->req = req;
    io->data = 0;
    io->base = 0;
    return io;
}

static void ocifs_io_free(ocifs_io io)
{
    deallocate_buffer(io->target);
    if (io->req)
        ocifs_req_free(io->req);
    if (io->data)
        deallocate_buffer(io->data);
    if (io->base)
        deallocate_buffer(io->base);
    deallocate(ocifs.h, io, sizeof(*io));
}

static boolean ocifs_req_renew(ocifs_io io)
{
    ocifs_req_free(io->req);
    io->req = allocate_tuple();
    if (io->req != INVALID_ADDRESS)
        return true;
    io->req = 0;
    msg_err("ocifs: cannot allocate request");
    return false;
}

/* Retries a data request of io after a delay, by invoking the timer handler of io. */
static boolean ocifs_io_retry(ocifs_io io, http_method method, int code)
{
    if (io->local || !ocifs_retryable(method, code) || io->tries == OCIFS_RETRY_MAX ||
        !ocifs_req_renew(io))
        return false;
    timestamp delay = OCIFS_RETRY_START * (1ull << io->tries);
    io->tries++;
    register_timer(kernel_timers, &io->retry, CLOCK_ID_MONOTONIC, delay, false, 0,
                   (timer_handler)&io->retry_th);
    return true;
}

/* A response shorter than the object allows is truncated. */
static boolean ocifs_body_complete(ocifs_io io, u64 start, u64 max, bytes len)
{
    u64 size = ((ocifs_file)io->f)->size;
    return start >= size || len >= MIN(max, size - start);
}

static status ocifs_read_result(ocifs_io io, value resp, bytes *count)
{
    int code = oci_http_code(resp);
    *count = 0;
    /* The range starts past the end of an object that has been truncated in the meantime. */
    if (code == 416 && io->q.start >= ((ocifs_file)io->f)->size)
        return STATUS_OK;
    int ret = ocifs_check(code, -EIO);
    if (ret < 0)
        return ocifs_status(ret);
    buffer body = get(resp, sym(content));
    bytes len = body ? buffer_length(body) : 0;
    buffer cl = ocifs_header(resp, ss("Content-Length"));
    u64 clen = 0;
    u64 max = MIN(range_span(io->q), OCIFS_GET_MAX);
    if (len > max || (io->q.start && code != 206) ||
        (cl && (!ocifs_length_parse(cl, &clen) || clen != len)) ||
        !ocifs_body_complete(io, io->q.start, max, len))
        return ocifs_status(-EIO);
    if (len)
        sg_copy_from_buf(buffer_ref(body, 0), io->sg, len);
    *count = len;
    return STATUS_OK;
}

/* Requests up to OCIFS_GET_MAX bytes from io->q.start; io->req is not consumed. */
static status ocifs_read_send(ocifs_io io, value_handler vh)
{
    buffer rb = allocate_buffer(ocifs.h, 48);
    if (rb == INVALID_ADDRESS) {
        io->local = true;
        return ocifs_status(-ENOMEM);
    }
    bprintf(rb, "bytes=%ld-%ld", io->q.start, MIN(io->q.end, io->q.start + OCIFS_GET_MAX) - 1);
    return ocifs_send(buffer_to_sstring(io->target), HTTP_REQUEST_METHOD_GET, sstring_null(),
                      io->req, 0, sym(range), rb, vh, &io->local);
}

static void ocifs_read_done(ocifs_io io, status s)
{
    fsfile f = io->f;
    async_apply_1(io->completion, s);
    ocifs_io_free(io);
    fsfile_release(f);
}

closure_func_basic(value_handler, void, ocifs_read_vh,
                   value resp)
{
    ocifs_io io = struct_from_closure(ocifs_io, vh);
    if (ocifs_io_retry(io, HTTP_REQUEST_METHOD_GET, oci_http_code(resp)))
        return;
    bytes len;
    status s = ocifs_read_result(io, resp, &len);
    if (is_ok(s) && len == OCIFS_GET_MAX && range_span(io->q) > OCIFS_GET_MAX &&
        io->q.start + OCIFS_GET_MAX < ((ocifs_file)io->f)->size) {
        io->q.start += OCIFS_GET_MAX;
        io->tries = 0;
        if (ocifs_req_renew(io)) {
            s = ocifs_read_send(io, (value_handler)&io->vh);
            if (is_ok(s))
                return;
            msg_err("ocifs: read request error: %v", s);
            timm_dealloc(s);
        }
        s = ocifs_status(-EIO);
    } else if (is_ok(s)) {
        sg_zero_fill(io->sg, range_span(io->q) - len);
    }
    ocifs_read_done(io, s);
}

closure_func_basic(timer_handler, void, ocifs_read_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns == timer_disabled)
        return;
    ocifs_io io = struct_from_closure(ocifs_io, retry_th);
    status s = ocifs_read_send(io, init_closure_func(&io->vh, value_handler, ocifs_read_vh));
    if (!is_ok(s)) {
        msg_err("ocifs: read request error: %v", s);
        timm_dealloc(s);
        ocifs_read_done(io, ocifs_status(-EIO));
    }
}

static void ocifs_fsf_read(fsfile f, sg_list sg, range q, status_handler completion)
{
    if (range_empty(q)) {
        async_apply_status_handler(completion, STATUS_OK);
        return;
    }
    filesystem_lock(f->fs);
    ocifs_object obj = ((ocifs_file)f)->obj;
    /* Nothing is stored on the server past the end of the object. */
    boolean hole = obj && q.start >= ((ocifs_file)f)->size;
    ocifs_io io = (obj && !hole) ? ocifs_io_new((ocifs_volume)f->fs, obj->key) : 0;
    if (io)
        fsfile_reserve(f);
    filesystem_unlock(f->fs);
    if (!obj) {
        async_apply_1(completion, ocifs_status(-ENOENT));
        return;
    }
    if (hole) {
        sg_zero_fill(sg, range_span(q));
        async_apply_status_handler(completion, STATUS_OK);
        return;
    }
    if (!io) {
        async_apply_1(completion, ocifs_status(-ENOMEM));
        return;
    }
    io->f = f;
    io->sg = sg;
    io->q = q;
    io->completion = completion;
    io->tries = 0;
    init_timer(&io->retry);
    init_closure_func(&io->retry_th, timer_handler, ocifs_read_timer);
    value_handler vh = init_closure_func(&io->vh, value_handler, ocifs_read_vh);
    status s = ocifs_read_send(io, vh);
    if (!is_ok(s)) {
        msg_err("ocifs: read request error: %v", s);
        timm_dealloc(s);
        apply(vh, 0);
    }
}

/* Writes of a file are serialized, as each one replaces the whole object. */
static void ocifs_write_done(ocifs_io io, int err)
{
    ocifs_file fsf = (ocifs_file)io->f;
    thunk drained = 0;
    spin_lock(&fsf->lock);
    list_delete(&io->l);
    ocifs_io next = list_empty(&fsf->writes) ? 0 :
                    struct_from_list(list_begin(&fsf->writes), ocifs_io, l);
    if (!next) {
        drained = fsf->drained;
        fsf->drained = 0;
    }
    spin_unlock(&fsf->lock);
    async_apply_1(io->completion, err < 0 ? ocifs_status(err) : STATUS_OK);
    ocifs_io_free(io);
    /* The next write is not started from here, as it may complete at once. */
    if (next)
        async_apply((thunk)&next->start);
    if (drained)
        apply(drained);
    fsfile_release(&fsf->f);
}

closure_function(1, 0, void, ocifs_drain_wake,
                 context, ctx)
{
    context_schedule_return(bound(ctx));
}

/* Called with the filesystem locked, which prevents further writes from being queued; if held is
 * not null, the writes not yet started are moved to it instead of being waited for. */
static void ocifs_drain(ocifs_file fsf, struct list *held)
{
    context ctx = current_context();
    spin_lock(&fsf->lock);
    if (!list_empty(&fsf->writes)) {
        if (held) {
            list l = list_begin(&fsf->writes);
            while (l->next != list_end(&fsf->writes)) {
                list next = l->next;
                list_delete(next);
                list_push_back(held, next);
            }
        }
        fsf->drained = stack_closure(ocifs_drain_wake, ctx);
        context_pre_suspend(ctx);
        spin_unlock(&fsf->lock);
        context_suspend();
        return;
    }
    spin_unlock(&fsf->lock);
}

/* The held writes are discarded if the object they would modify has been replaced, and queued again
 * otherwise. */
static void ocifs_drain_end(ocifs_file fsf, struct list *held, boolean discard)
{
    if (list_empty(held))
        return;
    if (discard) {
        list_foreach(held, l) {
            ocifs_io io = struct_from_list(l, ocifs_io, l);
            list_delete(l);
            async_apply_1(io->completion, STATUS_OK);
            ocifs_io_free(io);
            fsfile_release(&fsf->f);
        }
        return;
    }
    ocifs_io first = struct_from_list(list_begin(held), ocifs_io, l);
    spin_lock(&fsf->lock);
    list_foreach(held, l) {
        list_delete(l);
        list_push_back(&fsf->writes, l);
    }
    spin_unlock(&fsf->lock);
    async_apply((thunk)&first->start);
}

static void ocifs_write_put(ocifs_io io);

closure_func_basic(timer_handler, void, ocifs_put_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        ocifs_write_put(struct_from_closure(ocifs_io, retry_th));
}

closure_func_basic(value_handler, void, ocifs_write_vh,
                   value resp)
{
    ocifs_io io = struct_from_closure(ocifs_io, vh);
    int code = oci_http_code(resp);
    if (io->data && ocifs_io_retry(io, HTTP_REQUEST_METHOD_PUT, code))
        return;
    int ret = ocifs_check(code, -EIO);
    if (ret == 0) {
        ((ocifs_file)io->f)->size = io->len;
        if (io->q.end > fsfile_get_length(io->f))
            fsfile_set_length(io->f, io->q.end);
    }
    ocifs_write_done(io, ret);
}

static void ocifs_write_put(ocifs_io io)
{
    io->len = buffer_length(io->data);
    /* Sending consumes the body, so a copy is sent for the request to be retried. */
    buffer body = (io->tries < OCIFS_RETRY_MAX) ? clone_buffer(&ocifs.bh, io->data) :
                                                  INVALID_ADDRESS;
    if (body == INVALID_ADDRESS) {
        body = io->data;
        io->data = 0;
    }
    init_closure_func(&io->retry_th, timer_handler, ocifs_put_timer);
    value_handler vh = init_closure_func(&io->vh, value_handler, ocifs_write_vh);
    status s = ocifs_send(buffer_to_sstring(io->target), HTTP_REQUEST_METHOD_PUT, OCIFS_TYPE_OCTET,
                          io->req, body, 0, 0, vh, &io->local);
    if (!is_ok(s)) {
        msg_err("ocifs: write request error: %v", s);
        timm_dealloc(s);
        apply(vh, 0);
    }
}

/* Replaces io->data with the content of the object updated with it. */
static int ocifs_write_merge(ocifs_io io)
{
    bytes len = MAX(buffer_length(io->base), io->q.end);
    buffer b = allocate_buffer(&ocifs.bh, len);
    if (b == INVALID_ADDRESS || !ocifs_overlay(b, io->base, io->data, io->q.start)) {
        if (b != INVALID_ADDRESS)
            deallocate_buffer(b);
        msg_err("ocifs: cannot allocate %ld bytes for write", len);
        return -ENOMEM;
    }
    deallocate_buffer(io->data);
    io->data = b;
    deallocate_buffer(io->base);
    io->base = 0;
    io->tries = 0;
    return 0;
}

static void ocifs_write_get(ocifs_io io);

closure_func_basic(value_handler, void, ocifs_write_get_vh,
                   value resp)
{
    ocifs_io io = struct_from_closure(ocifs_io, vh);
    int code = oci_http_code(resp);
    bytes off = buffer_length(io->base);
    bytes len = 0;
    int ret = 0;
    /* A range that starts at the end of the object is not satisfiable. */
    if (code != 416 || off < ((ocifs_file)io->f)->size) {
        ret = ocifs_check(code, -EIO);
        if (ret == 0) {
            buffer body = get(resp, sym(content));
            len = body ? buffer_length(body) : 0;
            buffer cl = ocifs_header(resp, ss("Content-Length"));
            u64 clen = 0;
            /* A server that ignores the range returns the whole object. */
            if (len > OCIFS_GET_MAX || (off && code != 206) ||
                (cl && (!ocifs_length_parse(cl, &clen) || clen != len)) ||
                !ocifs_body_complete(io, off, OCIFS_GET_MAX, len)) {
                ret = -EIO;
            } else if (len && !buffer_write(io->base, buffer_ref(body, 0), len)) {
                msg_err("ocifs: cannot allocate %ld bytes for write", off + len);
                ret = -ENOMEM;
            }
        }
    }
    if (ret == 0 && !ocifs_req_renew(io))
        ret = -ENOMEM;
    if (ret == 0 && code == 206 && len == OCIFS_GET_MAX) {
        ocifs_write_get(io);
        return;
    }
    if (ret == 0)
        ret = ocifs_write_merge(io);
    if (ret == 0)
        ocifs_write_put(io);
    else
        ocifs_write_done(io, ret);
}

/* Appends to io->base up to OCIFS_GET_MAX bytes of the object. */
static void ocifs_write_get(ocifs_io io)
{
    value_handler vh = init_closure_func(&io->vh, value_handler, ocifs_write_get_vh);
    buffer rb = allocate_buffer(ocifs.h, 48);
    if (rb == INVALID_ADDRESS) {
        msg_err("ocifs: cannot allocate request");
        ocifs_write_done(io, -ENOMEM);
        return;
    }
    bytes off = buffer_length(io->base);
    bprintf(rb, "bytes=%ld-%ld", off, off + OCIFS_GET_MAX - 1);
    status s = ocifs_send(buffer_to_sstring(io->target), HTTP_REQUEST_METHOD_GET, sstring_null(),
                          io->req, 0, sym(range), rb, vh, 0);
    if (!is_ok(s)) {
        msg_err("ocifs: write request error: %v", s);
        timm_dealloc(s);
        apply(vh, 0);
    }
}

static void ocifs_write_start(ocifs_io io)
{
    /* The data of a file deleted while the write was queued is discarded. */
    if (!((ocifs_file)io->f)->obj) {
        ocifs_write_done(io, 0);
        return;
    }
    /* A PUT replaces the whole object, so the rest of it is read first. */
    if (io->q.start == 0 && io->q.end >= fsfile_get_length(io->f)) {
        ocifs_write_put(io);
        return;
    }
    bytes len = MAX(fsfile_get_length(io->f), 1);
    io->base = allocate_buffer(&ocifs.bh, len);
    if (io->base == INVALID_ADDRESS) {
        io->base = 0;
        msg_err("ocifs: cannot allocate %ld bytes for write", len);
        ocifs_write_done(io, -ENOMEM);
        return;
    }
    ocifs_write_get(io);
}

closure_func_basic(thunk, void, ocifs_write_next)
{
    ocifs_write_start(struct_from_closure(ocifs_io, start));
}

static void ocifs_fsf_write(fsfile f, sg_list sg, range q, status_handler completion)
{
    if (!sg) {
        async_apply_1(completion, ocifs_status(-EOPNOTSUPP));
        return;
    }
    if (q.end > OCIFS_PUT_MAX) {
        async_apply_1(completion, ocifs_status(-EFBIG));
        return;
    }
    bytes len = range_span(q);
    filesystem_lock(f->fs);
    ocifs_object obj = ((ocifs_file)f)->obj;
    ocifs_io io = obj ? ocifs_io_new((ocifs_volume)f->fs, obj->key) : 0;
    if (io) {
        io->data = allocate_buffer(&ocifs.bh, MAX(len, 1));
        if (io->data == INVALID_ADDRESS) {
            io->data = 0;
            ocifs_io_free(io);
            io = 0;
        }
    }
    if (!io) {
        filesystem_unlock(f->fs);
        /* A deleted file has no object to write to. */
        if (obj)
            msg_err("ocifs: cannot allocate %ld bytes for write", len);
        async_apply_1(completion, obj ? ocifs_status(-ENOMEM) : STATUS_OK);
        return;
    }
    fsfile_reserve(f);
    sg_copy_to_buf(buffer_ref(io->data, 0), sg, len);
    buffer_produce(io->data, len);
    io->f = f;
    io->q = q;
    io->completion = completion;
    io->tries = 0;
    init_timer(&io->retry);
    init_closure_func(&io->start, thunk, ocifs_write_next);
    /* The write is queued with the filesystem locked, so that it cannot be overtaken by a
     * change of the name of the object. */
    ocifs_file fsf = (ocifs_file)f;
    spin_lock(&fsf->lock);
    boolean idle = list_empty(&fsf->writes);
    list_push_back(&fsf->writes, &io->l);
    spin_unlock(&fsf->lock);
    filesystem_unlock(f->fs);
    if (idle)
        ocifs_write_start(io);
}

static int ocifs_head(ocifs_volume vol, sstring key, u64 *len, timestamp *mtime)
{
    buffer target = little_stack_buffer(ocifs_target_size(vol, key.len));
    if (!ocifs_object_target(target, vol, key))
        return -EIO;
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_HEAD, sstring_null(), 0, false, &r);
    int ret = ocifs_check(r.code, -ENOENT);
    if (ret == 0) {
        if (r.has_len) {
            *len = r.len;
            *mtime = r.has_mtime ? r.mtime : 0;
        } else {
            ret = -EIO;
        }
    }
    ocifs_resp_free(&r);
    return ret;
}

static int ocifs_delete_key(ocifs_volume vol, sstring key)
{
    buffer target = little_stack_buffer(ocifs_target_size(vol, key.len));
    if (!ocifs_object_target(target, vol, key))
        return -EIO;
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_DELETE, sstring_null(), 0, false, &r);
    /* A retried DELETE may find the object already deleted by the first attempt. */
    int ret = ocifs_check(r.code, r.retried ? 0 : -ENOENT);
    ocifs_resp_free(&r);
    return ret;
}

static int ocifs_put_empty(ocifs_volume vol, sstring key, boolean exclusive)
{
    buffer body = allocate_buffer(ocifs.h, 1);
    if (body == INVALID_ADDRESS)
        return -ENOMEM;
    buffer target = little_stack_buffer(ocifs_target_size(vol, key.len));
    if (!ocifs_object_target(target, vol, key)) {
        deallocate_buffer(body);
        return -EIO;
    }
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_PUT, OCIFS_TYPE_OCTET, body,
               exclusive, &r);
    int ret;
    /* A retried PUT may find the object already created by the first attempt. */
    if (exclusive && r.code == 412)
        ret = r.retried ? 0 : -EEXIST;
    else
        ret = ocifs_check(r.code, -EIO);
    ocifs_resp_free(&r);
    return ret;
}

static int ocifs_rename_key(ocifs_volume vol, sstring src, sstring dst)
{
    buffer body = allocate_buffer(ocifs.h, 64 + 6 * (src.len + dst.len));
    if (body == INVALID_ADDRESS)
        return -ENOMEM;
    buffer target = little_stack_buffer(ocifs_target_size(vol, 0));
    if (!ocifs_target_begin(target, vol) || !ocifs_append(target, ss("/actions/renameObject")) ||
        !ocifs_rename_body(body, src, dst)) {
        deallocate_buffer(body);
        return -EIO;
    }
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_POST, OCIFS_TYPE_JSON, body, false, &r);
    int ret = ocifs_check(r.code, -EIO);
    ocifs_resp_free(&r);
    return ret;
}

static void ocifs_obj_drop(ocifs_volume vol, ocifs_object obj);

closure_function(1, 2, boolean, ocifs_drop_child,
                 ocifs_volume, vol,
                 value k, value v)
{
    ocifs_object obj = ocifs_obj_get(bound(vol), v);
    if (obj)
        ocifs_obj_drop(bound(vol), obj);
    return true;
}

/* Open objects and non-empty directories are only marked stale, for a later listing to drop. */
static void ocifs_obj_drop(ocifs_volume vol, ocifs_object obj)
{
    if (ocifs_obj_open(obj)) {
        obj->stale = true;
        return;
    }
    if (is_dir(obj->md)) {
        iterate(children(obj->md), stack_closure(ocifs_drop_child, vol));
        if (tuple_count(children(obj->md))) {
            obj->stale = true;
            return;
        }
    }
    /* Dirty pages of an object deleted remotely are discarded on purpose. */
    fs_notify_release(obj->md, false);
    ocifs_obj_delete(vol, obj);
}

closure_function(1, 2, boolean, ocifs_dir_set_stale,
                 ocifs_volume, vol,
                 value k, value v)
{
    ocifs_object obj = ocifs_obj_get(bound(vol), v);
    if (obj)
        obj->stale = true;
    return true;
}

closure_function(1, 2, boolean, ocifs_dir_del_stale,
                 ocifs_volume, vol,
                 value k, value v)
{
    ocifs_object obj = ocifs_obj_get(bound(vol), v);
    if (obj && obj->stale && !obj->pins)
        ocifs_obj_drop(bound(vol), obj);
    return true;
}

static boolean ocifs_readdir_entry(ocifs_volume vol, ocifs_object dir, string name,
                                   boolean dir_entry)
{
    bytes prefix_len = dir->key.len - 1;
    bytes name_len = buffer_length(name);
    if (name_len <= prefix_len)
        return true;
    bytes base_len = name_len - prefix_len - (dir_entry ? 1 : 0);
    if (!base_len)
        return true;
    sstring base = isstring(buffer_ref(name, prefix_len), base_len);
    symbol base_s = sym_sstring(base);
    tuple c = children(dir->md);
    tuple md = get(c, base_s);
    ocifs_object obj = md ? ocifs_obj_get(vol, md) : 0;
    if (obj) {
        /* An object hides a prefix of the same name, as they cannot both be in the directory. */
        if (is_dir(md) == dir_entry || !obj->stale) {
            obj->stale = false;
            return true;
        }
        ocifs_obj_drop(vol, obj);
        if (get(c, base_s))
            return true;
    }
    obj = ocifs_obj_new(vol, 1 + name_len, dir->md, dir_entry);
    if (!obj) {
        msg_err("ocifs: readdir allocation failure");
        dir->truncated = true;
        return false;
    }
    obj->key.ptr[0] = '/';
    runtime_memcpy(obj->key.ptr + 1, buffer_ref(name, 0), name_len);
    set(c, base_s, obj->md);
    return true;
}

static boolean ocifs_list_names(ocifs_volume vol, ocifs_object dir, tuple list, symbol key,
                                boolean dirs)
{
    vector arr = get(list, key);
    if (!arr)
        return true;
    if (!is_vector(arr))
        return false;
    value e;
    vector_foreach(arr, e) {
        string n = ocifs_list_entry_name(e, dirs);
        if (!n || !ocifs_readdir_entry(vol, dir, n, dirs))
            return false;
    }
    return true;
}

static int ocifs_list_store(ocifs_volume vol, ocifs_object dir, buffer body, buffer *next)
{
    if (!body)
        return -EIO;
    tuple list = ocifs_list_parse(ocifs.h, body);
    if (!list)
        return -EIO;
    int ret = -EIO;
    if (ocifs_list_names(vol, dir, list, sym(objects), false) &&
        ocifs_list_names(vol, dir, list, sym(prefixes), true)) {
        ret = 0;
        string n = ocifs_list_next(list);
        if (n && buffer_length(n)) {
            *next = clone_buffer(ocifs.h, n);
            if (*next == INVALID_ADDRESS) {
                *next = 0;
                ret = -ENOMEM;
            }
        }
    }
    destruct_value(list, true);
    return ret;
}

static int ocifs_list_page(ocifs_volume vol, ocifs_object dir, buffer start, buffer *next)
{
    sstring prefix = ocifs_name_of(dir->key);
    sstring token = start ? buffer_to_sstring(start) : sstring_null();
    buffer target = little_stack_buffer(ocifs_target_size(vol, prefix.len + token.len));
    if (!ocifs_target_begin(target, vol) || !ocifs_append(target, ss("/o")) ||
        !ocifs_list_query(target, prefix, token))
        return -EIO;
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_GET, sstring_null(), 0, false, &r);
    int ret = ocifs_check(r.code, -EIO);
    if (ret == 0)
        ret = ocifs_list_store(vol, dir, r.body, next);
    ocifs_resp_free(&r);
    return ret;
}

static int ocifs_readdir(ocifs_volume vol, ocifs_object dir)
{
    tuple c = children(dir->md);
    iterate(c, stack_closure(ocifs_dir_set_stale, vol));
    dir->partial = false;
    boolean truncated = dir->truncated;
    dir->truncated = false;
    dir->pins++;
    buffer start = 0;
    int ret;
    do {
        buffer next = 0;
        ret = ocifs_list_page(vol, dir, start, &next);
        if (start)
            deallocate_buffer(start);
        start = next;
    } while (ret == 0 && start);
    dir->pins--;
    if (ret < 0) {
        dir->partial = true;
        dir->truncated |= truncated;
        return ret;
    }
    iterate(c, stack_closure(ocifs_dir_del_stale, vol));
    dir->listed = true;
    dir->listed_at = kern_now(CLOCK_ID_MONOTONIC);
    return 0;
}

static boolean ocifs_dir_expired(ocifs_object dir)
{
    return !dir->listed || kern_now(CLOCK_ID_MONOTONIC) - dir->listed_at >= OCIFS_DIR_TTL;
}

/* Returns 1 if there are objects with the given prefix, 0 if there are none. */
static int ocifs_prefix_probe(ocifs_volume vol, sstring prefix)
{
    buffer target = little_stack_buffer(ocifs_target_size(vol, prefix.len));
    if (!ocifs_target_begin(target, vol) || !ocifs_append(target, ss("/o")) ||
        !ocifs_list_query(target, prefix, sstring_null()))
        return -EIO;
    struct ocifs_resp r = { 0 };
    ocifs_call(buffer_to_sstring(target), HTTP_REQUEST_METHOD_GET, sstring_null(), 0, false, &r);
    int ret = ocifs_check(r.code, -EIO);
    if (ret == 0) {
        tuple list = r.body ? ocifs_list_parse(ocifs.h, r.body) : 0;
        if (list) {
            vector objects = get(list, sym(objects));
            vector prefixes = get(list, sym(prefixes));
            ret = (objects && is_vector(objects) && vector_length(objects)) ||
                  (prefixes && is_vector(prefixes) && vector_length(prefixes));
            destruct_value(list, true);
        } else {
            ret = -EIO;
        }
    }
    ocifs_resp_free(&r);
    return ret;
}

/* A listing restarted from the beginning is read again from the server. */
static int ocifs_check_dir(filesystem fs, tuple md, u64 offset)
{
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object obj = ocifs_obj_get(vol, md);
    if (!obj || !obj->truncated)
        return 0;
    int ret = offset ? 0 : ocifs_readdir(vol, obj);
    return (ret == 0 && obj->truncated) ? -ENOMEM : ret;
}

/* Looks up on the server an entry that may be missing from the cache of the directory. */
static tuple ocifs_fetch(ocifs_volume vol, ocifs_object dir, string name)
{
    heap h = vol->fs.h;
    bytes name_len = buffer_length(name);
    bytes key_len = dir->key.len + name_len + 1;
    sstring key;
    if (!sstring_allocate(h, key_len, &key))
        return 0;
    runtime_memcpy(key.ptr, dir->key.ptr, dir->key.len);
    runtime_memcpy(key.ptr + dir->key.len, buffer_ref(name, 0), name_len);
    key.ptr[key_len - 1] = '/';
    tuple md = 0;
    dir->pins++;
    u64 len;
    timestamp mtime;
    int ret = ocifs_head(vol, isstring(key.ptr, key_len - 1), &len, &mtime);
    boolean directory = false;
    if (ret == -ENOENT)
        directory = ocifs_prefix_probe(vol, ocifs_name_of(key)) == 1;
    if (ret == 0 || directory) {
        bytes obj_len = key_len - (directory ? 0 : 1);
        ocifs_object obj = ocifs_obj_new(vol, obj_len, dir->md, directory);
        if (obj) {
            runtime_memcpy(obj->key.ptr, key.ptr, obj_len);
            md = obj->md;
            set(children(dir->md), intern(name), md);
        }
    }
    dir->pins--;
    sstring_deallocate(h, key);
    return md;
}

/* A lookup cannot return an error code, so server errors are reported as ENOENT. */
static tuple ocifs_lookup(filesystem fs, tuple parent, string name)
{
    ocifs_volume vol = (ocifs_volume)fs;
    tuple md;
    if (!buffer_strcmp(name, "."))
        md = parent;
    else if (!buffer_strcmp(name, ".."))
        md = get(parent, sym(..));
    else
        md = get(children(parent), intern(name));
    ocifs_object obj;
    if (!md) {
        obj = ocifs_obj_get(vol, parent);
        if (!obj || !obj->partial || !(md = ocifs_fetch(vol, obj, name)))
            return 0;
    }
    if (!(obj = ocifs_obj_get(vol, md)))
        return 0;
    /* A directory whose listing cannot be refreshed is used as it was last seen. */
    if (is_dir(md) && ocifs_dir_expired(obj) && ocifs_readdir(vol, obj) < 0 && !obj->listed)
        return 0;
    return md;
}

/* filesystem_set_mtime() fails on a read-only mount. */
static void ocifs_set_mtime(tuple md, timestamp mtime)
{
    value v = value_from_u64(mtime);
    if (v == INVALID_ADDRESS)
        return;
    value old = get(md, sym(mtime));
    set(md, sym(mtime), v);
    if (old)
        deallocate_value(old);
}

static int ocifs_get_fsfile(filesystem fs, tuple md, fsfile *f)
{
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object obj = ocifs_obj_get(vol, md);
    if (!obj)
        return -ENOENT;
    if (!obj->f) {
        u64 len = 0;
        timestamp mtime = 0;
        obj->pins++;
        int ret = ocifs_head(vol, obj->key, &len, &mtime);
        obj->pins--;
        if (ret < 0)
            return ret;
        if (!obj->f) {
            ocifs_file fsf = ocifs_file_new(vol, obj);
            if (!fsf)
                return -ENOMEM;
            fsf->size = len;
            fsfile_set_length(&fsf->f, len);
            ocifs_set_mtime(md, mtime);
        }
    }
    fsfile_reserve(&obj->f->f);
    *f = &obj->f->f;
    return 0;
}

static inode ocifs_get_inode(filesystem fs, tuple md)
{
    u64 ino;
    return get_u64(md, sym(ino), &ino) ? ino : 0;
}

static tuple ocifs_get_meta(filesystem fs, inode n)
{
    ocifs_volume vol = (ocifs_volume)fs;
    list_foreach(&vol->objs, e) {
        ocifs_object obj = struct_from_list(e, ocifs_object, l);
        if (obj->ino == n)
            return ocifs_obj_touch(vol, obj)->md;
    }
    return 0;
}

static int ocifs_create(filesystem fs, tuple parent, string name, tuple md, fsfile *f)
{
    if (!name || is_symlink(md) || is_socket(md))
        return -EOPNOTSUPP;
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object parent_obj = ocifs_obj_get(vol, parent);
    if (!parent_obj)
        return -ENOENT;
    boolean dir = is_dir(md);
    bytes key_len = parent_obj->key.len + buffer_length(name) + (dir ? 1 : 0);
    parent_obj->pins++;
    ocifs_object obj = ocifs_obj_new_from_md(vol, key_len, md);
    if (!obj) {
        parent_obj->pins--;
        return -ENOMEM;
    }
    /* Needed to remove the entry from the directory when the object is evicted or dropped. */
    set(md, sym(..), parent);
    runtime_memcpy(obj->key.ptr, parent_obj->key.ptr, parent_obj->key.len);
    runtime_memcpy(obj->key.ptr + parent_obj->key.len, buffer_ref(name, 0), buffer_length(name));
    if (dir)
        obj->key.ptr[key_len - 1] = '/';
    obj->pins++;
    int ret = ocifs_put_empty(vol, obj->key, true);
    obj->pins--;
    parent_obj->pins--;
    /* The directory is out of date if the object exists on the server. */
    if (ret == -EEXIST)
        parent_obj->listed = false;
    if (ret == 0 && !dir) {
        ocifs_file fsf = ocifs_file_new(vol, obj);
        if (!fsf)
            ret = -ENOMEM;
        else if (f) {
            fsfile_reserve(&fsf->f);
            *f = &fsf->f;
        }
    }
    if (ret < 0) {
        set(md, sym(..), 0);
        obj->md = 0;
        ocifs_obj_delete(vol, obj);
    }
    return ret;
}

static int ocifs_unlink(filesystem fs, tuple parent, string name, tuple md, boolean *destruct_md)
{
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object obj = ocifs_obj_get(vol, md);
    if (!obj)
        return -ENOENT;
    obj->pins++;
    struct list held;
    list_init(&held);
    ocifs_file fsf = obj->f;
    if (fsf)
        ocifs_drain(fsf, &held);
    int ret = ocifs_delete_key(vol, obj->key);
    obj->pins--;
    if (fsf)
        ocifs_drain_end(fsf, &held, ret == 0);
    if (ret < 0)
        return ret;
    obj->md = 0;
    ocifs_obj_delete(vol, obj);
    if (destruct_md)
        *destruct_md = true;
    return 0;
}

static int ocifs_rename(filesystem fs, tuple old_parent, string old_name, tuple old_md,
                        tuple new_parent, string new_name, tuple new_md, boolean exchange,
                        boolean *destruct_md)
{
    if (exchange || is_dir(old_md))
        return -EOPNOTSUPP;
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object old_obj = ocifs_obj_get(vol, old_md);
    if (!old_obj)
        return -ENOENT;
    ocifs_object parent_obj = ocifs_obj_get(vol, new_parent);
    if (!parent_obj)
        return -ENOENT;
    bytes key_len = parent_obj->key.len + buffer_length(new_name);
    sstring new_key;
    if (!sstring_allocate(vol->fs.h, key_len, &new_key))
        return -ENOMEM;
    runtime_memcpy(new_key.ptr, parent_obj->key.ptr, parent_obj->key.len);
    runtime_memcpy(new_key.ptr + parent_obj->key.len, buffer_ref(new_name, 0),
                   buffer_length(new_name));
    ocifs_object new_obj = new_md ? ocifs_obj_get(vol, new_md) : 0;
    if (new_obj == old_obj)
        new_obj = 0;
    old_obj->pins++;
    if (new_obj)
        new_obj->pins++;
    /* A write in progress would recreate the object under its previous name. */
    if (old_obj->f)
        ocifs_drain(old_obj->f, 0);
    struct list held;
    list_init(&held);
    ocifs_file new_fsf = new_obj ? new_obj->f : 0;
    if (new_fsf)
        ocifs_drain(new_fsf, &held);
    int ret = ocifs_rename_key(vol, ocifs_name_of(old_obj->key), ocifs_name_of(new_key));
    old_obj->pins--;
    if (new_obj)
        new_obj->pins--;
    if (new_fsf)
        ocifs_drain_end(new_fsf, &held, ret == 0);
    if (ret < 0) {
        sstring_deallocate(vol->fs.h, new_key);
        return ret;
    }
    sstring_deallocate(vol->fs.h, old_obj->key);
    old_obj->key = new_key;
    if (new_obj) {
        new_obj->md = 0;
        ocifs_obj_delete(vol, new_obj);
    }
    set(old_md, sym(..), new_parent);
    if (new_md && destruct_md)
        *destruct_md = true;
    return 0;
}

static u64 ocifs_get_freeblocks(filesystem fs)
{
    return fs_totalblocks(fs);
}

static void ocifs_destroy_fs(filesystem fs)
{
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_object root = ocifs_obj_get(vol, fs->root);
    if (root)
        ocifs_obj_drop(vol, root);
    filesystem_deinit(fs);
}

static int ocifs_truncate(filesystem fs, fsfile f, u64 len)
{
    if (len > 0)
        return -EOPNOTSUPP;
    ocifs_volume vol = (ocifs_volume)fs;
    ocifs_file fsf = (ocifs_file)f;
    if (!fsf->obj)
        return -ENOENT;
    struct list held;
    list_init(&held);
    ocifs_drain(fsf, &held);
    int ret = ocifs_put_empty(vol, fsf->obj->key, false);
    ocifs_drain_end(fsf, &held, ret == 0);
    if (ret == 0) {
        fsf->size = 0;
        fsfile_set_length(f, 0);
    }
    return ret;
}

closure_function(1, 1, void, ocifs_cache_sync_complete,
                 status_handler, completion,
                 status s)
{
    async_apply_status_handler(bound(completion), s);
    closure_finish();
}

static status_handler ocifs_get_sync_handler(filesystem fs, fsfile fsf, boolean datasync,
                                             status_handler completion)
{
    return closure(fs->h, ocifs_cache_sync_complete, completion);
}

closure_func_basic(fs_init_handler, void, ocifs_fs_init,
                   boolean readonly, filesystem_complete complete)
{
    ocifs_volume vol = struct_from_closure(ocifs_volume, fs_init);
    filesystem fs = &vol->fs;
    status s = filesystem_init(fs, ocifs.h, 1024ull * GB, 1, readonly || ocifs.readonly);
    if (!is_ok(s)) {
        apply(complete, INVALID_ADDRESS, s);
        return;
    }
    tuple root_md = allocate_tuple();
    if (root_md == INVALID_ADDRESS)
        goto err_fs_deinit;
    tuple c = allocate_tuple();
    if (c == INVALID_ADDRESS)
        goto err_root_dealloc;
    ocifs_object root = ocifs_obj_new_from_md(vol, 1, root_md);
    if (!root)
        goto err_c_dealloc;
    set(root_md, sym_this("children"), c);
    set(root_md, sym_this(".."), root_md);
    root->key.ptr[0] = '/';
    fs->root = root_md;
    fs->lookup = ocifs_lookup;
    fs->create = ocifs_create;
    fs->unlink = ocifs_unlink;
    fs->rename = ocifs_rename;
    fs->truncate = ocifs_truncate;
    fs->get_fsfile = ocifs_get_fsfile;
    fs->get_inode = ocifs_get_inode;
    fs->file_read = ocifs_fsf_read;
    fs->file_write = ocifs_fsf_write;
    fs->get_meta = ocifs_get_meta;
    fs->readdir = ocifs_check_dir;
    fs->get_sync_handler = ocifs_get_sync_handler;
    fs->get_freeblocks = ocifs_get_freeblocks;
    fs->destroy_fs = ocifs_destroy_fs;
    apply(complete, fs, STATUS_OK);
    return;
  err_c_dealloc:
    deallocate_value(c);
  err_root_dealloc:
    deallocate_value(root_md);
  err_fs_deinit:
    filesystem_deinit(fs);
    apply(complete, INVALID_ADDRESS, timm_oom);
}

/* nth is the number of preceding entries for the same bucket. */
static boolean ocifs_volume_create(heap h, value spec, u64 nth)
{
    string bucket = get_string(spec, sym_this("name"));
    if (!bucket) {
        msg_err("ocifs: missing or invalid bucket name");
        return false;
    }
    char label[VOLUME_LABEL_MAX_LEN];
    if (!ocifs_label(label, sizeof(label), bucket, nth)) {
        msg_err("ocifs: bucket name '%b' too long", bucket);
        return false;
    }
    string mount_path = get_string(spec, sym(mount));
    if (mount_path) {
        if (!storage_add_mountpoint(sym_sstring(sstring_from_cstring(label, sizeof(label))),
                                    mount_path)) {
            msg_err("ocifs: failed to add mount point for bucket %b at %b", bucket, mount_path);
            return false;
        }
    }
    ocifs_volume vol = allocate(h, sizeof(*vol));
    if (vol == INVALID_ADDRESS) {
        msg_err("ocifs: cannot allocate volume");
        return false;
    }
    vol->bucket = buffer_to_sstring(bucket);
    list_init(&vol->objs);
    vol->count = 0;
    u8 uuid[UUID_LEN] = { 0 };
    if (!volume_add(uuid, label, vol,
                    init_closure_func(&vol->fs_init, fs_init_handler, ocifs_fs_init), -1)) {
        msg_err("ocifs: cannot add volume for bucket %b", bucket);
        deallocate(h, vol, sizeof(*vol));
        return false;
    }
    return true;
}

static void ocifs_mount(void)
{
    value spec;
    for (int i = 0; (spec = get(ocifs.buckets, integer_key(i))); i++) {
        string bucket = get_string(spec, sym_this("name"));
        u64 nth = 0;
        for (int j = 0; bucket && j < i; j++) {
            string other = get_string(get(ocifs.buckets, integer_key(j)), sym_this("name"));
            if (other && buffer_compare(bucket, other))
                nth++;
        }
        ocifs_volume_create(ocifs.h, spec, nth);
    }
}

static void ocifs_ns_get(void);

closure_func_basic(timer_handler, void, ocifs_ns_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        ocifs_ns_get();
}

static void ocifs_ns_retry(void)
{
    /* There is no attempt limit, as buckets cannot be mounted without the namespace. */
    register_timer(kernel_timers, &ocifs.timer, CLOCK_ID_MONOTONIC, ocifs.ns_delay, false, 0,
                   (timer_handler)&ocifs.timer_th);
    ocifs.ns_delay = ocifs_ns_backoff(ocifs.ns_delay);
}

static void ocifs_ns_log_error(int code, buffer body)
{
    tuple obj = 0;
    /* error responses may not be JSON */
    if (body && buffer_length(body) && *(char *)buffer_ref(body, 0) == '{')
        obj = oci_json_parse(ocifs.h, body);
    string err = (obj && is_tuple(obj)) ? get_string(obj, sym_this("code")) : 0;
    if (err && oci_err_code_valid(err))
        msg_err("ocifs: failed to get the object storage namespace (status %d %b)", code, err);
    else
        msg_err("ocifs: failed to get the object storage namespace (status %d)", code);
    if (obj)
        destruct_value(obj, true);
}

closure_func_basic(value_handler, void, ocifs_ns_vh,
                   value resp)
{
    ocifs_req_free(ocifs.ns_req);
    ocifs.ns_req = 0;
    buffer body = resp ? get(resp, sym(content)) : 0;
    sstring ns;
    int code = oci_http_code(resp);
    if (ocifs_check(code, -EIO) == 0 && body &&
        ocifs_namespace_parse(body, &ns)) {
        runtime_memcpy(ocifs.ns_buf, ns.ptr, ns.len);
        ocifs.ns = isstring(ocifs.ns_buf, ns.len);
        ocifs_mount();
        return;
    }
    ocifs_ns_log_error(code, body);
    ocifs_ns_retry();
}

static void ocifs_ns_get(void)
{
    if (ocifs.ns.len) {
        ocifs_mount();
        return;
    }
    ocifs.ns_req = allocate_tuple();
    if (ocifs.ns_req == INVALID_ADDRESS) {
        ocifs.ns_req = 0;
        ocifs_ns_retry();
        return;
    }
    value_handler vh = init_closure_func(&ocifs.ns_vh, value_handler, ocifs_ns_vh);
    status s = ocifs_send(ss("/n"), HTTP_REQUEST_METHOD_GET, sstring_null(), ocifs.ns_req, 0, 0, 0,
                          vh, 0);
    if (!is_ok(s)) {
        msg_err("ocifs: namespace request error: %v", s);
        timm_dealloc(s);
        apply(vh, 0);
    }
}

static boolean ocifs_host_set(void)
{
    sstring region = ocifs.region.len ? ocifs.region : oci_canonical_region_get();
    if (!region.len) {
        msg_err("ocifs: region is not known");
        return false;
    }
    int n = rsnprintf(ocifs.host_buf, sizeof(ocifs.host_buf), OCIFS_HOST_FMT, region);
    if (n <= 0 || (bytes)n >= sizeof(ocifs.host_buf)) {
        msg_err("ocifs: region name too long");
        return false;
    }
    ocifs.host = isstring(ocifs.host_buf, n);
    return true;
}

void oci_klib_ready(void)
{
    if (!ocifs.buckets || !ocifs_host_set())
        return;
    ocifs_ns_get();
}

int init(status_handler complete)
{
    tuple config = get(get_root_tuple(), sym_this("ocifs"));
    if (!config)
        return KLIB_INIT_OK;
    ocifs.h = heap_locked(get_kernel_heaps());
    ocifs.bh.alloc = ocifs_mem_alloc;
    ocifs.bh.dealloc = ocifs_mem_dealloc;
    ocifs.bh.pagesize = PAGESIZE;
    string region = get_string(config, sym_this("region"));
    if (region)
        ocifs.region = buffer_to_sstring(region);
    string ns = get_string(config, sym_this("namespace"));
    if (ns) {
        sstring s = buffer_to_sstring(ns);
        if (!ocifs_ns_valid(s)) {
            msg_err("ocifs: invalid namespace");
            return KLIB_INIT_FAILED;
        }
        runtime_memcpy(ocifs.ns_buf, s.ptr, s.len);
        ocifs.ns = isstring(ocifs.ns_buf, s.len);
    }
    ocifs.readonly = get(config, sym_this("readonly")) != 0;
    ocifs.max_objects = OCIFS_MAX_OBJECTS;
    get_u64(config, sym_this("max_objects"), &ocifs.max_objects);
    if (!ocifs.max_objects) {
        msg_err("ocifs: invalid max_objects");
        return KLIB_INIT_FAILED;
    }
    value buckets = get(config, sym_this("buckets"));
    if (!is_composite(buckets)) {
        msg_err("ocifs: invalid configuration");
        return KLIB_INIT_FAILED;
    }
    ocifs.buckets = buckets;
    ocifs.ns_delay = OCIFS_NS_RETRY_START;
    init_timer(&ocifs.timer);
    init_closure_func(&ocifs.timer_th, timer_handler, ocifs_ns_timer);
    oci_platform_start();
    return KLIB_INIT_OK;
}
