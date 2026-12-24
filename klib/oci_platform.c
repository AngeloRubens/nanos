#include <kernel.h>
#include <drivers/dmi.h>
#include <lwip.h>
#include <net_utils.h>

#include "oci.h"
#include "oci_auth.h"

#ifdef OCI_DEBUG
#define oci_debug(fmt, ...)   tprintf(sym(oci), 0, ss(fmt "\n"), ##__VA_ARGS__)
#else
#define oci_debug(fmt, ...)
#endif

#define OCI_CHASSIS         "OracleCloud.com"

#define OCI_MD_SERVER_ADDR  IPADDR4_INIT_BYTES(169, 254, 169, 254)
#define OCI_MD_SERVER_NAME  ss("169.254.169.254")
#define OCI_MD_QUERY        ss("/opc/v2/instance/")
#define OCI_MD_AUTH         "Bearer Oracle"

#define OCI_RETRY_CAP       seconds(3600)
#define OCI_RETRY_SLOW      seconds(60)
#define OCI_HTTP_FAST_RETRIES   3

typedef struct oci_md_req {
    status_handler complete;
    tuple req;
    closure_struct(value_handler, vh);
} *oci_md_req;

static struct oci {
    heap h;
    struct buffer auth_hdr;
    struct oci_md md;
    boolean loaded;
    int http_retries;
    timestamp backoff;
    struct timer retry_timer;
    closure_struct(timer_handler, retry_th);
    closure_struct(status_handler, setup_complete);
    struct spinlock lock;
} oci;

static boolean oci_route_available(void)
{
    ip_addr_t md_server = OCI_MD_SERVER_ADDR;
    struct netif *n = ip_route(&ip_addr_any, &md_server);
    if (n) {
        netif_unref(n);
        return true;
    }
    return false;
}

static boolean oci_status_retryable(buffer code)
{
    if (!buffer_strcmp(code, "404") || !buffer_strcmp(code, "429"))
        return true;
    return buffer_length(code) == 3 && *(char *)buffer_ref(code, 0) == '5';
}

static status oci_md_store(buffer content)
{
    if (!content) {
        oci_debug("metadata parse failed");
        return timm("result", "instance metadata response has no content");
    }
    struct oci_md *md = allocate(oci.h, sizeof(*md));
    if (md == INVALID_ADDRESS)
        return timm("result", "failed to allocate instance metadata");
    if (!oci_instance_md_parse(oci.h, content, md)) {
        oci_debug("metadata parse failed");
        deallocate(oci.h, md, sizeof(*md));
        return timm("result", "failed to parse instance metadata");
    }
    boolean stored = false;
    spin_lock(&oci.lock);
    if (!oci.loaded) {
        oci.md = *md;
        oci.loaded = true;
        stored = true;
    }
    spin_unlock(&oci.lock);
    deallocate(oci.h, md, sizeof(*md));
    oci_debug("metadata parse accepted");
    if (stored)
        msg_info("OCI instance metadata loaded, region %s",
                 isstring(oci.md.region.data, oci.md.region.len));
    return STATUS_OK;
}

static status oci_md_response(value v)
{
    if (!v)
        return timm("result", "no response from instance metadata server");
    value start_line = get(v, sym(start_line));
    buffer status_code = start_line ? get(start_line, integer_key(1)) : 0;
    if (!status_code) {
        oci_debug("metadata HTTP status invalid");
        return timm("result", "malformed instance metadata response");
    }
    if (buffer_length(status_code) == 3 &&
        ((*(char *)buffer_ref(status_code, 0) < '0') || (*(char *)buffer_ref(status_code, 0) > '9') ||
         (*(char *)buffer_ref(status_code, 1) < '0') || (*(char *)buffer_ref(status_code, 1) > '9') ||
         (*(char *)buffer_ref(status_code, 2) < '0') || (*(char *)buffer_ref(status_code, 2) > '9')))
        oci_debug("metadata HTTP status invalid");
    else if (buffer_length(status_code) == 3)
        oci_debug("metadata HTTP status %s", buffer_to_sstring(status_code));
    else
        oci_debug("metadata HTTP status invalid");
    if (!buffer_strcmp(status_code, "200"))
        return oci_md_store(get(v, sym_this("content")));
    status s = timm("result", "instance metadata server returned an unexpected status");
    if (oci_status_retryable(status_code))
        s = timm_append(s, "retry", "true");
    return s;
}

closure_func_basic(value_handler, void, oci_md_vh,
                   value v)
{
    oci_md_req req_data = struct_from_closure(oci_md_req, vh);
    deallocate_value(req_data->req);
    status s = oci_md_response(v);
    apply(req_data->complete, s);
    deallocate(oci.h, req_data, sizeof(*req_data));
}

static void oci_md_request(status_handler complete)
{
    struct net_http_req_params req_params;
    oci_md_req req_data = allocate(oci.h, sizeof(*req_data));
    if (req_data == INVALID_ADDRESS)
        goto error;
    tuple req = allocate_tuple();
    if (req == INVALID_ADDRESS) {
        deallocate(oci.h, req_data, sizeof(*req_data));
        goto error;
    }
    set(req, sym_this("Authorization"), &oci.auth_hdr);
    req_params.host = OCI_MD_SERVER_NAME;
    req_params.port = 80;
    req_params.tls = false;
    req_params.method = HTTP_REQUEST_METHOD_GET;
    req_params.query = OCI_MD_QUERY;
    req_params.req = req;
    req_params.body = 0;
    req_params.resp_handler = init_closure_func(&req_data->vh, value_handler, oci_md_vh);
    req_data->complete = complete;
    req_data->req = req;
    oci_debug("requesting instance metadata");
    status s = net_http_req(&req_params);
    if (is_ok(s))
        return;
    deallocate_value(req);
    deallocate(oci.h, req_data, sizeof(*req_data));
    apply(complete, s);
    return;
  error:
    apply(complete, timm("result", "failed to allocate instance metadata request"));
}

void oci_instance_md_get(status_handler complete)
{
    if (oci.loaded) {
        apply(complete, STATUS_OK);
        return;
    }
    if (!oci.h) {
        apply(complete, timm("result", "OCI platform not detected"));
        return;
    }
    oci_md_request(complete);
}

static void oci_setup_start(void)
{
    status_handler complete = (status_handler)&oci.setup_complete;
    if (!oci_route_available()) {
        apply(complete, timm("result", "no route to instance metadata server"));
        return;
    }
    oci_md_request(complete);
}

closure_func_basic(status_handler, void, oci_setup_done,
                   status s)
{
    if (is_ok(s)) {
        oci.http_retries = 0;
        oci.backoff = seconds(1);
        oci_debug("starting OCI authentication");
        oci_auth_start();
        return;
    }
    timestamp delay = oci.backoff;
    if (get_string(s, sym(retry)) && ++oci.http_retries > OCI_HTTP_FAST_RETRIES)
        oci.backoff = OCI_RETRY_SLOW;
    else
        oci.backoff = MIN(oci.backoff * 2, OCI_RETRY_CAP);
    if (delay > seconds(2))
        msg_err("%s: %v, retrying", func_ss, s);
    timm_dealloc(s);
    register_timer(kernel_timers, &oci.retry_timer, CLOCK_ID_MONOTONIC, delay, false, 0,
                   (timer_handler)&oci.retry_th);
}

closure_func_basic(timer_handler, void, oci_retry,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        oci_setup_start();
}

static boolean oci_platform_detect(void)
{
    sstring chassis_asset_tag = dmi_get_string(DMI_CHASSIS_ASSET_TAG);
    if (sstring_is_null(chassis_asset_tag))
        return false;
    return !runtime_strcmp(chassis_asset_tag, ss(OCI_CHASSIS));
}

static boolean oci_configured(void)
{
    tuple root = get_root_tuple();
    if (!root)
        return false;
    return get_tuple(root, sym(oci)) || get_tuple(root, sym_this("ocifs"));
}

boolean oci_platform_start(void)
{
    /* Explicit configuration permits an IMDS probe when DMI is unavailable. */
    if (!oci_platform_detect() && !oci_configured())
        return false;
    oci.h = heap_locked(get_kernel_heaps());
    spin_lock_init(&oci.lock);
    buffer_init_from_string(&oci.auth_hdr, OCI_MD_AUTH);
    init_timer(&oci.retry_timer);
    init_closure_func(&oci.retry_th, timer_handler, oci_retry);
    init_closure_func(&oci.setup_complete, status_handler, oci_setup_done);
    oci.backoff = seconds(1);
    oci_setup_start();
    return true;
}

static sstring oci_str_get(struct oci_str *s)
{
    return isstring(s->data, s->len);
}

boolean oci_metadata_available(void)
{
    return oci.loaded;
}

sstring oci_region_get(void)
{
    return oci_str_get(&oci.md.region);
}

sstring oci_canonical_region_get(void)
{
    return oci_str_get(&oci.md.canonical_region);
}

sstring oci_compartment_id_get(void)
{
    return oci_str_get(&oci.md.compartment_id);
}

sstring oci_instance_id_get(void)
{
    return oci_str_get(&oci.md.id);
}

sstring oci_availability_domain_get(void)
{
    return oci_str_get(&oci.md.availability_domain);
}

sstring oci_hostname_get(void)
{
    return oci_str_get(&oci.md.hostname);
}

static int oci_code_parse(buffer b)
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

int oci_http_code(value v)
{
    if (!v)
        return 0;
    value start_line = get(v, sym(start_line));
    return oci_code_parse(start_line ? get(start_line, integer_key(1)) : 0);
}

status oci_http_post(sstring host, sstring path, tuple req, buffer body, value_handler vh)
{
    struct net_http_req_params params;
    params.host = host;
    params.query = path;
    params.req = req;
    params.body = body;
    params.resp_handler = vh;
    params.method = HTTP_REQUEST_METHOD_POST;
    params.port = 443;
    params.tls = true;
    return net_http_req(&params);
}
