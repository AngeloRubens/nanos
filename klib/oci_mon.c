#include <kernel.h>
#include <lwip.h>
#include <net_utils.h>
#include <pagecache.h>
#include <storage.h>
#include <fs.h>

#include "oci.h"
#include "oci_auth.h"
#include "oci_mon_body.h"

#define OCI_MON_NAMESPACE       "nanos"
#define OCI_MON_PATH            ss("/20180401/metrics")
#define OCI_MON_HOST_FMT        "telemetry-ingestion.%s.oraclecloud.com"
#define OCI_MON_HOST_MAX        128
#define OCI_MON_MIN_INTERVAL    60
#define OCI_MON_BACKOFF_CAP     seconds(600)
#define OCI_MON_BODY_SIZE       (32 * KB)
#define OCI_MON_DEV_MAX         64
#define OCI_MON_MEM_STREAMS     7
#define OCI_MON_DISK_STREAMS    3
#define OCI_MON_DISKS_MAX \
    ((OCI_MON_STREAMS_MAX - OCI_MON_MEM_STREAMS) / OCI_MON_DISK_STREAMS)
#define OCI_MON_CODE_WORDS      16

static struct oci_mon {
    heap h;
    boolean enabled, disk, disk_readonly;
    sstring ns, compartment;
    timestamp interval, backoff;
    u64 logged[OCI_MON_CODE_WORDS];
    char host[OCI_MON_HOST_MAX];
    struct oci_mon_stream streams[OCI_MON_STREAMS_MAX];
    char devices[OCI_MON_DISKS_MAX][OCI_MON_DEV_MAX];
    bytes count, sent, inflight, disks;
    tuple req;
    struct timer timer;
    closure_struct(timer_handler, timer_th);
    closure_struct(value_handler, vh);
} oci_mon;

static void oci_mon_schedule(timestamp delay)
{
    register_timer(kernel_timers, &oci_mon.timer, CLOCK_ID_MONOTONIC, delay, false, 0,
                   (timer_handler)&oci_mon.timer_th);
}

static timestamp oci_mon_backoff_next(void)
{
    timestamp cap = MAX(OCI_MON_BACKOFF_CAP, oci_mon.interval);
    oci_mon.backoff = MIN(oci_mon.backoff * 2, cap);
    return oci_mon.backoff;
}

static void oci_mon_stream_set(struct oci_mon_stream *s, sstring name, sstring unit,
                               sstring device, u64 value)
{
    s->name = name;
    s->unit = unit;
    s->device = device;
    s->value = value;
}

static void oci_mon_collect_mem(void)
{
    heap phys = (heap)heap_physical(get_kernel_heaps());
    u64 total = heap_total(phys);
    u64 free = total - heap_allocated(phys);
    u64 cached = pagecache_get_occupancy();
    u64 available = free + cached;
    u64 used = total - available;
    struct oci_mon_stream *s = oci_mon.streams;
    sstring none = sstring_empty();
    oci_mon_stream_set(s, ss("mem_available"), ss("bytes"), none, available);
    oci_mon_stream_set(s + 1, ss("mem_available_percent"), ss("percent"), none,
                       available * 100 / total);
    oci_mon_stream_set(s + 2, ss("mem_cached"), ss("bytes"), none, cached);
    oci_mon_stream_set(s + 3, ss("mem_free"), ss("bytes"), none, free);
    oci_mon_stream_set(s + 4, ss("mem_total"), ss("bytes"), none, total);
    oci_mon_stream_set(s + 5, ss("mem_used"), ss("bytes"), none, used);
    oci_mon_stream_set(s + 6, ss("mem_used_percent"), ss("percent"), none, used * 100 / total);
}

static sstring oci_mon_device_name(char *dest, sstring label, u8 *uuid)
{
    bytes len;
    if (!sstring_is_empty(label)) {
        len = MIN(label.len, OCI_MON_DEV_MAX);
        runtime_memcpy(dest, label.ptr, len);
    } else {
        buffer b = little_stack_buffer(2 * UUID_LEN + 4);
        print_uuid(b, uuid);
        len = MIN(buffer_length(b), OCI_MON_DEV_MAX);
        runtime_memcpy(dest, buffer_ref(b, 0), len);
    }
    return isstring(dest, len);
}

closure_func_basic(volume_handler, void, oci_mon_disk_vh,
                   u8 *uuid, sstring label, filesystem fs, u64 mount_dir)
{
    if (oci_mon.disks == OCI_MON_DISKS_MAX)
        return;
    if (filesystem_is_readonly(fs) && !oci_mon.disk_readonly)
        return;
    u64 total = fs_totalblocks(fs);
    if (!total)
        return;
    u64 block = fs_blocksize(fs);
    u64 free = fs_freeblocks(fs);
    u64 used = total - free;
    sstring device = oci_mon_device_name(oci_mon.devices[oci_mon.disks], label, uuid);
    struct oci_mon_stream *s = oci_mon.streams + OCI_MON_MEM_STREAMS +
                               OCI_MON_DISK_STREAMS * oci_mon.disks;
    oci_mon_stream_set(s, ss("disk_bytes_used"), ss("bytes"), device, used * block);
    oci_mon_stream_set(s + 1, ss("disk_bytes_free"), ss("bytes"), device, free * block);
    oci_mon_stream_set(s + 2, ss("disk_percent_used"), ss("percent"), device, used * 100 / total);
    oci_mon.disks++;
}

static void oci_mon_collect(void)
{
    oci_mon_collect_mem();
    oci_mon.disks = 0;
    if (oci_mon.disk)
        storage_iterate(stack_closure_func(volume_handler, oci_mon_disk_vh));
    oci_mon.count = OCI_MON_MEM_STREAMS + OCI_MON_DISK_STREAMS * oci_mon.disks;
    oci_mon.sent = 0;
}

static sstring oci_mon_host(void)
{
    sstring region = oci_canonical_region_get();
    return isstring(oci_mon.host, rsnprintf(oci_mon.host, sizeof(oci_mon.host),
                                            OCI_MON_HOST_FMT, region));
}

static void oci_mon_buf_free(buffer b)
{
    if (b)
        deallocate_buffer(b);
}

/* oci_auth_sign() hands over the buffers it allocates for the headers. */
static void oci_mon_req_free(tuple req)
{
    oci_mon_buf_free(get(req, sym_this("Date")));
    oci_mon_buf_free(get(req, sym_this("Authorization")));
    oci_mon_buf_free(get(req, sym_this("x-content-sha256")));
    oci_mon_buf_free(get(req, sym_this("Content-Length")));
    oci_mon_buf_free(get(req, sym_this("Content-Type")));
    deallocate_value(req);
}

static status oci_mon_post(tuple req, sstring host, buffer body)
{
    struct net_http_req_params params;
    params.host = host;
    params.query = OCI_MON_PATH;
    params.req = req;
    params.body = body;
    params.resp_handler = (value_handler)&oci_mon.vh;
    params.method = HTTP_REQUEST_METHOD_POST;
    params.port = 443;
    params.tls = true;
    return net_http_req(&params);
}

static status oci_mon_send(void)
{
    buffer body = allocate_buffer(oci_mon.h, OCI_MON_BODY_SIZE);
    if (body == INVALID_ADDRESS)
        return timm("result", "failed to allocate metrics body");
    struct oci_mon_target t = {
        .ns = oci_mon.ns,
        .compartment = oci_mon.compartment,
        .resource_id = oci_instance_id_get(),
        .hostname = oci_hostname_get(),
        .secs = kern_now(CLOCK_ID_REALTIME) / seconds(1),
    };
    bytes len = 0;
    bytes n = oci_mon_body_build(buffer_ref(body, 0), buffer_space(body), &t,
                                 oci_mon.streams + oci_mon.sent, oci_mon.count - oci_mon.sent,
                                 &len);
    if (!n) {
        deallocate_buffer(body);
        return timm("result", "failed to build metrics body");
    }
    buffer_produce(body, len);
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        deallocate_buffer(body);
        return timm("result", "failed to allocate metrics request");
    }
    sstring host = oci_mon_host();
    status s = oci_auth_sign(req, ss("POST"), host, OCI_MON_PATH, body,
                             ss("application/json"));
    if (is_ok(s))
        s = oci_mon_post(req, host, body);
    if (!is_ok(s)) {
        oci_mon_req_free(req);
        deallocate_buffer(body);
        return s;
    }
    oci_mon.req = req;
    oci_mon.inflight = n;
    return STATUS_OK;
}

static void oci_mon_send_next(void)
{
    status s = oci_mon_send();
    if (is_ok(s))
        return;
    msg_err("%s: %v, retrying", func_ss, s);
    timm_dealloc(s);
    oci_mon_schedule(oci_mon_backoff_next());
}

static void oci_mon_tick(void)
{
    if (oci_mon.req)
        return;
    if (!oci_auth_ready()) {
        oci_mon_schedule(oci_mon.interval);
        return;
    }
    oci_mon_collect();
    oci_mon_send_next();
}

static int oci_mon_code(buffer b)
{
    if (!b || buffer_length(b) != 3)
        return 0;
    int code = 0;
    for (bytes i = 0; i < 3; i++) {
        char c = *(char *)buffer_ref(b, i);
        if (c < '0' || c > '9')
            return 0;
        code = code * 10 + (c - '0');
    }
    return code;
}

static int oci_mon_status(value v)
{
    if (!v)
        return 0;
    value start_line = get(v, sym(start_line));
    return oci_mon_code(start_line ? get(start_line, integer_key(1)) : 0);
}

static void oci_mon_log_rejected(int code)
{
    u64 bit = 1ull << (code % 64);
    if (oci_mon.logged[code / 64] & bit)
        return;
    oci_mon.logged[code / 64] |= bit;
    msg_err("OCI monitoring: metrics request rejected with status %d", code);
}

static void oci_mon_result(int code)
{
    timestamp delay = oci_mon.interval;
    if (code == 200) {
        oci_mon.sent += oci_mon.inflight;
        oci_mon.backoff = oci_mon.interval;
        if (oci_mon.sent < oci_mon.count) {
            oci_mon_send_next();
            return;
        }
    } else if (code == 401) {
        oci_auth_refresh();
    } else if (code == 0 || code == 429 || code >= 500) {
        delay = oci_mon_backoff_next();
    } else {
        oci_mon_log_rejected(code);
    }
    oci_mon_schedule(delay);
}

closure_func_basic(value_handler, void, oci_mon_vh,
                   value v)
{
    tuple req = oci_mon.req;
    oci_mon.req = 0;
    oci_mon_req_free(req);
    oci_mon_result(oci_mon_status(v));
}

closure_func_basic(timer_handler, void, oci_mon_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        oci_mon_tick();
}

boolean oci_mon_init(void)
{
    tuple root = get_root_tuple();
    if (!root)
        return true;
    tuple oci_config = get_tuple(root, sym(oci));
    if (!oci_config)
        return true;
    tuple mon = get_tuple(oci_config, sym(monitoring));
    if (!mon)
        return true;
    u64 interval = OCI_MON_MIN_INTERVAL;
    if (get_u64(mon, sym(interval), &interval) && interval < OCI_MON_MIN_INTERVAL) {
        msg_err("OCI: invalid monitoring interval (minimum allowed value %d seconds)",
                OCI_MON_MIN_INTERVAL);
        return false;
    }
    oci_mon.h = heap_locked(get_kernel_heaps());
    buffer ns = get_string(mon, sym(namespace));
    oci_mon.ns = ns ? buffer_to_sstring(ns) : ss(OCI_MON_NAMESPACE);
    buffer compartment = get_string(mon, sym(compartment));
    if (compartment)
        oci_mon.compartment = buffer_to_sstring(compartment);
    oci_mon.disk = get(mon, sym(disk)) != 0;
    oci_mon.disk_readonly = get(mon, sym(disk_include_readonly)) != 0;
    oci_mon.interval = seconds(interval);
    oci_mon.backoff = oci_mon.interval;
    oci_mon.enabled = true;
    init_timer(&oci_mon.timer);
    init_closure_func(&oci_mon.timer_th, timer_handler, oci_mon_timer);
    init_closure_func(&oci_mon.vh, value_handler, oci_mon_vh);
    return true;
}

void oci_mon_start(void)
{
    if (!oci_mon.enabled)
        return;
    if (!oci_mon.compartment.len)
        oci_mon.compartment = oci_compartment_id_get();
    oci_mon_schedule(seconds(1));
}
