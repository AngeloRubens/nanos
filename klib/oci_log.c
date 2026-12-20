#include <kernel.h>
#include <drivers/console.h>
#include <net_utils.h>

#include "oci.h"
#include "oci_auth.h"
#include "oci_log_body.h"

#define OCI_LOG_HOST_FMT        "ingestion.logging.%s.oci.oraclecloud.com"
#define OCI_LOG_PATH_FMT        "/20200831/logs/%s/actions/push"
#define OCI_LOG_HOST_MAX        128
#define OCI_LOG_PATH_MAX        512
#define OCI_LOG_DEF_INTERVAL    10
#define OCI_LOG_MIN_INTERVAL    1
#define OCI_LOG_DEF_BUFFER      (256 * KB)
#define OCI_LOG_MIN_BUFFER      (16 * KB)
#define OCI_LOG_BODY_SIZE       (512 * KB)
#define OCI_LOG_BATCH_MAX       512
#define OCI_LOG_BACKOFF_CAP     seconds(600)
#define OCI_LOG_DEF_TYPE        "nanos"
#define OCI_LOG_DROP_TEXT       " log messages dropped"
#define OCI_LOG_DIGITS_MAX      20
#define OCI_LOG_DROP_MAX        (OCI_LOG_DIGITS_MAX + sizeof(OCI_LOG_DROP_TEXT))
#define OCI_LOG_CODE_WORDS      16

struct oci_log_rec {
    struct oci_log_rec *next;
    u64 ms;
    u8 uuid[UUID_LEN];
    boolean named;
    bytes len;
    char msg[0];
};

static struct oci_log {
    heap h;
    sstring log_id;
    sstring source;
    sstring type;
    boolean enabled, started, busy;
    timestamp interval, backoff, next;
    bytes max, queued, count, inflight;
    u64 dropped;
    struct oci_log_rec *head, *tail;
    tuple req;
    struct oci_log_entry batch[OCI_LOG_BATCH_MAX];
    char host[OCI_LOG_HOST_MAX];
    char path[OCI_LOG_PATH_MAX];
    u64 logged[OCI_LOG_CODE_WORDS];
    struct console_driver driver;
    struct timer timer, kick;
    closure_struct(timer_handler, timer_th);
    closure_struct(timer_handler, kick_th);
    closure_struct(value_handler, vh);
    struct spinlock lock;
} oci_log;

static bytes oci_log_rec_size(bytes len)
{
    return sizeof(struct oci_log_rec) + len;
}

/* Caller holds oci_log.lock. Never frees or sends, so it is safe from the write path. */
static boolean oci_log_push(u64 ms, sstring msg)
{
    bytes size = oci_log_rec_size(msg.len);
    if (oci_log.queued + size > oci_log.max)
        return false;
    struct oci_log_rec *r = allocate(oci_log.h, size);
    if (r == INVALID_ADDRESS)
        return false;
    r->next = 0;
    r->ms = ms;
    r->named = false;
    r->len = msg.len;
    runtime_memcpy(r->msg, msg.ptr, msg.len);
    if (oci_log.tail)
        oci_log.tail->next = r;
    else
        oci_log.head = r;
    oci_log.tail = r;
    oci_log.count++;
    oci_log.queued += size;
    return true;
}

/* Caller holds oci_log.lock. */
static void oci_log_pop(bytes n)
{
    for (bytes i = 0; i < n; i++) {
        struct oci_log_rec *r = oci_log.head;
        bytes size = oci_log_rec_size(r->len);
        oci_log.head = r->next;
        oci_log.queued -= size;
        oci_log.count--;
        deallocate(oci_log.h, r, size);
    }
    if (!oci_log.head)
        oci_log.tail = 0;
}

/* Caller holds oci_log.lock. Emits one entry for the messages dropped since the last one. */
static void oci_log_report(void)
{
    if (!oci_log.dropped)
        return;
    char num[OCI_LOG_DIGITS_MAX], msg[OCI_LOG_DROP_MAX];
    bytes n = sizeof(num), len;
    u64 v = oci_log.dropped;
    do {
        num[--n] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    len = sizeof(num) - n;
    runtime_memcpy(msg, num + n, len);
    runtime_memcpy(msg + len, OCI_LOG_DROP_TEXT, sizeof(OCI_LOG_DROP_TEXT) - 1);
    len += sizeof(OCI_LOG_DROP_TEXT) - 1;
    if (oci_log_push(msec_from_timestamp(kern_now(CLOCK_ID_REALTIME)), isstring(msg, len)))
        oci_log.dropped = 0;
}

/* Caller holds oci_log.lock. */
static void oci_log_line(u64 ms, char *s, bytes len)
{
    if (!oci_log_push(ms, isstring(s, MIN(len, OCI_LOG_RECORD_MAX))))
        oci_log.dropped++;
}

/* Caller holds oci_log.lock. Early flush once the queue is over half of its byte cap. */
static void oci_log_kick(void)
{
    if (!oci_log.started || oci_log.busy || oci_log.queued * 2 <= oci_log.max ||
        timer_is_active(&oci_log.kick))
        return;
    register_timer(kernel_timers, &oci_log.kick, CLOCK_ID_MONOTONIC, 0, false, 0,
                   (timer_handler)&oci_log.kick_th);
}

static void oci_log_write(void *d, const char *s, bytes count)
{
    if (count == 0)
        return;
    u64 ms = msec_from_timestamp(kern_now(CLOCK_ID_REALTIME));
    bytes start = 0;
    spin_lock(&oci_log.lock);
    for (bytes i = 0; i <= count; i++) {
        if (i == count || s[i] == '\n') {
            if (i > start)
                oci_log_line(ms, (char *)s + start, i - start);
            start = i + 1;
        }
    }
    oci_log_kick();
    spin_unlock(&oci_log.lock);
}

static timestamp oci_log_backoff_next(void)
{
    timestamp cap = MAX(OCI_LOG_BACKOFF_CAP, oci_log.interval);
    oci_log.backoff = MIN(oci_log.backoff * 2, cap);
    return oci_log.backoff;
}

/* A result that does not fit is reported as a null string. */
static sstring oci_log_host(void)
{
    sstring region = oci_canonical_region_get();
    int n = rsnprintf(oci_log.host, sizeof(oci_log.host), OCI_LOG_HOST_FMT, region);
    return (n > 0 && (bytes)n < sizeof(oci_log.host)) ? isstring(oci_log.host, n) : sstring_null();
}

static sstring oci_log_path(void)
{
    int n = rsnprintf(oci_log.path, sizeof(oci_log.path), OCI_LOG_PATH_FMT, oci_log.log_id);
    return (n > 0 && (bytes)n < sizeof(oci_log.path)) ? isstring(oci_log.path, n) : sstring_null();
}

/* Random ids are drawn outside the lock (the RNG may sleep). A record keeps its id across
 * retries, so a resent batch carries the same entry ids. Only the flush path frees records
 * and it is serialized by oci_log.busy, so the walk below needs no lock beyond the snapshot. */
static void oci_log_ids(void)
{
    spin_lock(&oci_log.lock);
    struct oci_log_rec *r = oci_log.head;
    bytes n = MIN(oci_log.count, OCI_LOG_BATCH_MAX);
    spin_unlock(&oci_log.lock);
    for (bytes i = 0; r && i < n; i++) {
        if (!r->named) {
            random_buffer(alloca_wrap_buffer(r->uuid, UUID_LEN));
            r->named = true;
        }
        r = r->next;
    }
}

/* Returns the number of entries in the body. Those entries stay queued until the response. */
static bytes oci_log_build(buffer body)
{
    struct oci_log_target t;
    bytes count = 0, sent = 0, len = 0;
    spin_lock(&oci_log.lock);
    t.source = sstring_is_empty(oci_log.source) ? oci_hostname_get() : oci_log.source;
    t.type = oci_log.type;
    for (struct oci_log_rec *r = oci_log.head; r && r->named && count < OCI_LOG_BATCH_MAX;
         r = r->next, count++) {
        struct oci_log_entry *e = oci_log.batch + count;
        e->ms = r->ms;
        runtime_memcpy(e->uuid, r->uuid, UUID_LEN);
        e->data = isstring(r->msg, r->len);
    }
    sent = oci_log_body_build(buffer_ref(body, 0), buffer_space(body), &t, oci_log.batch,
                              count, &len);
    oci_log.inflight = sent;
    spin_unlock(&oci_log.lock);
    buffer_produce(body, len);
    return sent;
}

static status oci_log_post(void)
{
    sstring host = oci_log_host();
    sstring path = oci_log_path();
    if (sstring_is_null(host) || sstring_is_null(path))
        return timm("result", "OCI logging: region or log_id too long");
    buffer body = allocate_buffer(oci_log.h, OCI_LOG_BODY_SIZE);
    if (body == INVALID_ADDRESS)
        return timm("result", "failed to allocate logging body");
    oci_log_ids();
    if (!oci_log_build(body)) {
        deallocate_buffer(body);
        return timm("result", "failed to build logging body");
    }
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        deallocate_buffer(body);
        return timm("result", "failed to allocate logging request");
    }
    status s = oci_auth_sign(req, ss("POST"), host, path, body, ss("application/json"));
    if (is_ok(s)) {
        spin_lock(&oci_log.lock);
        oci_log.req = req;
        spin_unlock(&oci_log.lock);
        s = oci_http_post(host, path, req, body, (value_handler)&oci_log.vh);
    }
    if (is_ok(s))
        return s;
    spin_lock(&oci_log.lock);
    oci_log.req = 0;
    spin_unlock(&oci_log.lock);
    oci_auth_req_free(req);
    deallocate_buffer(body);
    return s;
}

static void oci_log_log_rejected(int code)
{
    u64 bit = 1ull << (code % 64);
    if (oci_log.logged[code / 64] & bit)
        return;
    oci_log.logged[code / 64] |= bit;
    msg_err("OCI logging: request rejected with status %d", code);
}

static void oci_log_tick(void);

static void oci_log_result(int code)
{
    timestamp delay = oci_log.interval;
    boolean more = false, rejected = false;
    spin_lock(&oci_log.lock);
    if (code == 200) {
        oci_log_pop(oci_log.inflight);
        oci_log.backoff = oci_log.interval;
        more = oci_log.count > 0;
        delay = 0;
    } else if (code == 0 || code == 429 || code >= 500) {
        delay = oci_log_backoff_next();
    } else if (code != 401) {
        oci_log.dropped += oci_log.inflight;
        oci_log_pop(oci_log.inflight);
        rejected = true;
    }
    oci_log.inflight = 0;
    oci_log.busy = false;
    oci_log.next = kern_now(CLOCK_ID_MONOTONIC) + delay;
    spin_unlock(&oci_log.lock);
    if (code == 401)
        oci_auth_refresh();
    if (rejected)
        oci_log_log_rejected(code);
    if (more)
        oci_log_tick();
}

static void oci_log_send_next(void)
{
    status s = oci_log_post();
    if (is_ok(s))
        return;
    msg_err("%s: %v, retrying", func_ss, s);
    timm_dealloc(s);
    oci_log_result(0);
}

static void oci_log_tick(void)
{
    if (!oci_auth_ready())
        return;
    boolean idle = false;
    spin_lock(&oci_log.lock);
    oci_log_report();
    if (!oci_log.busy && oci_log.count && kern_now(CLOCK_ID_MONOTONIC) >= oci_log.next) {
        oci_log.busy = true;
        idle = true;
    }
    spin_unlock(&oci_log.lock);
    if (idle)
        oci_log_send_next();
}

closure_func_basic(value_handler, void, oci_log_vh,
                   value v)
{
    spin_lock(&oci_log.lock);
    tuple req = oci_log.req;
    oci_log.req = 0;
    spin_unlock(&oci_log.lock);
    oci_auth_req_free(req);
    oci_log_result(oci_http_code(v));
}

closure_func_basic(timer_handler, void, oci_log_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        oci_log_tick();
}

boolean oci_log_init(void)
{
    tuple root = get_root_tuple();
    if (!root)
        return true;
    tuple oci_config = get_tuple(root, sym(oci));
    if (!oci_config)
        return true;
    tuple logging = get_tuple(oci_config, sym(logging));
    if (!logging)
        return true;
    buffer log_id = get_string(logging, sym(log_id));
    if (!log_id) {
        msg_err("OCI: logging requires log_id, logging disabled");
        return true;
    }
    u64 interval = OCI_LOG_DEF_INTERVAL;
    if (get_u64(logging, sym(interval), &interval) && interval < OCI_LOG_MIN_INTERVAL) {
        msg_err("OCI: invalid logging interval (minimum allowed value %d seconds)",
                OCI_LOG_MIN_INTERVAL);
        return false;
    }
    u64 max = OCI_LOG_DEF_BUFFER;
    if (get_u64(logging, sym(max_buffer), &max) && max < OCI_LOG_MIN_BUFFER) {
        msg_err("OCI: invalid logging max_buffer (minimum allowed value %d bytes)",
                OCI_LOG_MIN_BUFFER);
        return false;
    }
    oci_log.h = heap_locked(get_kernel_heaps());
    oci_log.log_id = buffer_to_sstring(log_id);
    buffer source = get_string(logging, sym(source));
    if (source)
        oci_log.source = buffer_to_sstring(source);
    buffer type = get_string(logging, sym(type));
    oci_log.type = type ? buffer_to_sstring(type) : ss(OCI_LOG_DEF_TYPE);
    oci_log.interval = seconds(interval);
    oci_log.backoff = oci_log.interval;
    oci_log.max = max;
    spin_lock_init(&oci_log.lock);
    init_timer(&oci_log.timer);
    init_timer(&oci_log.kick);
    init_closure_func(&oci_log.timer_th, timer_handler, oci_log_timer);
    init_closure_func(&oci_log.kick_th, timer_handler, oci_log_timer);
    init_closure_func(&oci_log.vh, value_handler, oci_log_vh);
    oci_log.driver.write = oci_log_write;
    oci_log.driver.name = ss("oci");
    oci_log.driver.disabled = false;
    attach_console_driver(&oci_log.driver);
    oci_log.enabled = true;
    return true;
}

void oci_log_start(void)
{
    if (!oci_log.enabled)
        return;
    spin_lock(&oci_log.lock);
    oci_log.started = true;
    spin_unlock(&oci_log.lock);
    register_timer(kernel_timers, &oci_log.timer, CLOCK_ID_MONOTONIC, oci_log.interval, false,
                   oci_log.interval, (timer_handler)&oci_log.timer_th);
}
