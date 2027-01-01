#include <kernel.h>
#include <lwip.h>
#include <net_utils.h>

#include "oci.h"
#include "oci_auth.h"

#ifdef OCI_DEBUG
#define oci_debug(fmt, ...)   tprintf(sym(oci), 0, ss(fmt "\n"), ##__VA_ARGS__)
#else
#define oci_debug(fmt, ...)
#endif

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
    int http_retries;
    timestamp backoff;
    struct timer retry_timer;
    closure_struct(timer_handler, retry_th);
    closure_struct(status_handler, setup_complete);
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
    if (!content)
        return timm("result", "instance metadata response has no content");
    if (!oci_instance_md_parse(oci.h, content, &oci.md))
        return timm("result", "failed to parse instance metadata");
    /* requests cannot be sent without the region */
    if (!oci.md.canonical_region.len)
        return timm_append(timm("result", "instance metadata has no canonicalRegionName"),
                           "retry", "true");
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
    if (!status_code)
        return timm("result", "malformed instance metadata response");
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

static void oci_setup_start(void)
{
    status_handler complete = (status_handler)&oci.setup_complete;
    if (!oci_route_available()) {
        /* the network may not be configured yet */
        status s = timm("result", "no route to instance metadata server");
        apply(complete, timm_append(s, "retry", "true"));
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

void oci_platform_start(void)
{
    oci.h = heap_locked(get_kernel_heaps());
    buffer_init_from_string(&oci.auth_hdr, OCI_MD_AUTH);
    init_timer(&oci.retry_timer);
    init_closure_func(&oci.retry_th, timer_handler, oci_retry);
    init_closure_func(&oci.setup_complete, status_handler, oci_setup_done);
    oci.backoff = seconds(1);
    oci_setup_start();
}

static sstring oci_str_get(struct oci_str *s)
{
    return isstring(s->data, s->len);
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

status oci_http_req(http_method method, sstring host, sstring path, tuple req, buffer body,
                    value_handler vh)
{
    struct net_http_req_params params;
    params.host = host;
    params.query = path;
    params.req = req;
    params.body = body;
    params.resp_handler = vh;
    params.method = method;
    params.port = 443;
    params.tls = true;
    return net_http_req(&params);
}

/* Returns true the first time it is called for a status code. */
boolean oci_code_first(u64 *logged, int code)
{
    return !atomic_test_and_set_bit(&logged[code / 64], code % 64);
}

/* A result that does not fit is reported as a null string. */
sstring oci_format(char *dest, bytes size, sstring fmt, sstring arg)
{
    int n = rsnprintf_sstring(dest, size, fmt, arg);
    return (n > 0 && (bytes)n < size) ? isstring(dest, n) : sstring_null();
}
