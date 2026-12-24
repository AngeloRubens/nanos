#include <kernel.h>
#include <lwip.h>
#include <net_utils.h>

#define _RUNTIME_H_ /* guard against double inclusion of runtime.h */
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>

#include "oci.h"
#include "oci_auth.h"
#include "oci_sign.h"
#include "oci_sign_crypto.h"

#define OCI_AUTH_MD_SERVER_NAME ss("169.254.169.254")
#define OCI_AUTH_MD_AUTH        "Bearer Oracle"
#define OCI_AUTH_KEY_BITS       2048
#define OCI_AUTH_EXPIRY_MARGIN  300
#define OCI_AUTH_MIN_REFRESH    60
#define OCI_AUTH_MAX_REFRESH    3600
#define OCI_AUTH_RETRY_START    seconds(1)
#define OCI_AUTH_RETRY_CAP      seconds(300)
#define OCI_AUTH_FIRST_CAP      seconds(60)
#define OCI_AUTH_PEM_COUNT      3
#define OCI_AUTH_STEP_FEDERATE  OCI_AUTH_PEM_COUNT
#define OCI_AUTH_TENANT_TAG     ss("opc-tenant:")
#define OCI_AUTH_IDENTITY_TAG   ss("opc-identity:")

typedef struct oci_auth_req {
    int step;
    buffer pem[OCI_AUTH_PEM_COUNT];
    buffer tenancy;
    buffer key_id;
    buffer pub;
    buffer body;
    buffer digest;
    buffer date;
    buffer auth;
    buffer host;
    buffer token;
    u64 exp;
    tuple req;
    mbedtls_pk_context key;
    mbedtls_pk_context session;
    closure_struct(value_handler, vh);
} *oci_auth_req;

static struct oci_auth {
    heap h;
    buffer token;
    u64 exp;
    buffer tenancy;
    mbedtls_pk_context session;
    mbedtls_pk_context spare;   /* session key of a failed attempt */
    mbedtls_entropy_context entropy;
    mbedtls_entropy_context refresh_entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ctr_drbg_context refresh_drbg;
    oci_auth_req refresh;
    u64 last;
    timestamp backoff;
    struct timer timer;
    closure_struct(timer_handler, timer_th);
    struct spinlock lock;
} oci_auth;

static struct buffer oci_auth_md_hdr;
static struct buffer oci_auth_json_type;

static u64 oci_auth_now(void)
{
    return kern_now(CLOCK_ID_REALTIME) / seconds(1);
}

static boolean oci_auth_valid(void)
{
    return oci_auth.token && oci_auth_now() < oci_auth.exp;
}

static buffer oci_auth_alloc(heap h, bytes n)
{
    buffer b = allocate_buffer(h, n);
    return (b == INVALID_ADDRESS) ? 0 : b;
}

static sstring oci_auth_str(buffer b)
{
    return isstring(buffer_ref(b, 0), buffer_length(b));
}

static void oci_auth_zero(buffer b)
{
    if (b)
        zero(buffer_ref(b, 0), buffer_length(b));
}

static void oci_auth_buf_free(buffer b)
{
    if (!b)
        return;
    oci_auth_zero(b);
    deallocate_buffer(b);
}

static buffer oci_auth_copy(heap h, buffer src)
{
    bytes len = buffer_length(src);
    buffer b = oci_auth_alloc(h, len + 1);
    if (!b)
        return 0;
    buffer_write(b, buffer_ref(src, 0), len);
    buffer_write_byte(b, 0);
    return b;
}

static buffer oci_auth_pem_body(heap h, buffer pem)
{
    buffer b = oci_auth_alloc(h, buffer_length(pem));
    if (!b)
        return 0;
    u8 *p = buffer_ref(pem, 0);
    bytes len = buffer_length(pem);
    for (bytes i = 0; i < len;) {
        if (len - i >= 5 && !runtime_memcmp(p + i, "-----", 5)) {
            while (i < len && p[i] != '\n')
                i++;
            continue;
        }
        if (p[i] != '\n' && p[i] != '\r' && p[i] != 0)
            buffer_write_byte(b, p[i]);
        i++;
    }
    return b;
}

static status oci_auth_http_error(value v, int http_code)
{
    buffer content = get(v, sym_this("content"));
    tuple obj = 0;
    /* error responses may not be JSON */
    if (content && buffer_length(content) && *(char *)buffer_ref(content, 0) == '{')
        obj = oci_json_parse(oci_auth.h, content);
    string code = (obj && is_tuple(obj)) ? get_string(obj, sym_this("code")) : 0;
    status s;
    if (code && oci_err_code_valid(code))
        s = timm("result", "OCI auth: endpoint returned an unexpected status (%d %b)",
                 http_code, code);
    else
        s = timm("result", "OCI auth: endpoint returned an unexpected status (%d)", http_code);
    if (obj)
        destruct_value(obj, true);
    return s;
}

static sstring oci_auth_imds_path(int step)
{
    if (step == 0)
        return ss("/opc/v2/identity/cert.pem");
    if (step == 1)
        return ss("/opc/v2/identity/key.pem");
    return ss("/opc/v2/identity/intermediate.pem");
}

static boolean oci_auth_has_tag(mbedtls_asn1_buf *val, sstring tag)
{
    return val->len > tag.len && !runtime_memcmp(val->p, tag.ptr, tag.len);
}

static buffer oci_auth_tenancy_get(heap h, mbedtls_x509_crt *crt)
{
    for (mbedtls_asn1_named_data *n = &crt->subject; n; n = n->next) {
        sstring tag = OCI_AUTH_TENANT_TAG;
        if (!oci_auth_has_tag(&n->val, tag)) {
            tag = OCI_AUTH_IDENTITY_TAG;
            if (!oci_auth_has_tag(&n->val, tag))
                continue;
        }
        buffer t = oci_auth_alloc(h, n->val.len - tag.len);
        if (t)
            buffer_write(t, n->val.p + tag.len, n->val.len - tag.len);
        return t;
    }
    return 0;
}

static boolean oci_auth_fingerprint(mbedtls_x509_crt *crt, buffer fp)
{
    u8 hash[32];
    if (mbedtls_sha256_ret(crt->raw.p, crt->raw.len, hash, 0))
        return false;
    for (int i = 0; i < sizeof(hash); i++)
        bprintf(fp, "%s%02x", i ? ss(":") : ss(""), hash[i]);
    return true;
}

static boolean oci_auth_tenancy_same(buffer t)
{
    return buffer_length(t) == buffer_length(oci_auth.tenancy) &&
           !runtime_memcmp(buffer_ref(t, 0), buffer_ref(oci_auth.tenancy, 0), buffer_length(t));
}

static status oci_auth_leaf(oci_auth_req r)
{
    heap h = oci_auth.h;
    status s = STATUS_OK;
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    buffer fp = oci_auth_alloc(h, 96);
    int ret = mbedtls_x509_crt_parse(&crt, buffer_ref(r->pem[0], 0), buffer_length(r->pem[0]));
    if (ret) {
        s = timm("result", "OCI auth: failed to parse leaf certificate (%d)", ret);
        goto done;
    }
    r->tenancy = oci_auth_tenancy_get(h, &crt);
    if (!r->tenancy || !fp || !oci_auth_fingerprint(&crt, fp)) {
        s = timm("result", "OCI auth: no tenancy in leaf certificate");
        goto done;
    }
    if (oci_auth.tenancy && !oci_auth_tenancy_same(r->tenancy)) {
        s = timm("result", "OCI auth: tenancy in leaf certificate changed");
        goto done;
    }
    r->key_id = oci_auth_alloc(h, buffer_length(r->tenancy) + 128);
    if (!r->key_id) {
        s = timm("result", "OCI auth: out of memory");
        goto done;
    }
    bprintf(r->key_id, "%b/fed-x509-sha256/%b", r->tenancy, fp);
    ret = mbedtls_pk_parse_key(&r->key, buffer_ref(r->pem[1], 0), buffer_length(r->pem[1]),
                               0, 0);
    if (ret)
        s = timm("result", "OCI auth: failed to parse instance key (%d)", ret);
  done:
    mbedtls_x509_crt_free(&crt);
    oci_auth_buf_free(fp);
    return s;
}

static status oci_auth_session(oci_auth_req r)
{
    u8 der[512];
    /* Only the pending refresh uses the spare key, so no lock is needed. */
    if (mbedtls_pk_get_type(&oci_auth.spare) != MBEDTLS_PK_NONE) {
        r->session = oci_auth.spare;
        mbedtls_pk_init(&oci_auth.spare);
    } else if (mbedtls_pk_setup(&r->session, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) ||
               mbedtls_rsa_gen_key(mbedtls_pk_rsa(r->session), mbedtls_ctr_drbg_random,
                                   &oci_auth.refresh_drbg, OCI_AUTH_KEY_BITS, 65537)) {
        return timm("result", "OCI auth: failed to generate session key");
    }
    int len = mbedtls_pk_write_pubkey_der(&r->session, der, sizeof(der));
    if (len <= 0)
        return timm("result", "OCI auth: failed to encode session public key");
    r->pub = oci_auth_alloc(oci_auth.h, len * 2);
    if (!r->pub)
        return timm("result", "OCI auth: out of memory");
    oci_sign_base64(r->pub, der + sizeof(der) - len, len);
    return STATUS_OK;
}

static status oci_auth_body(oci_auth_req r)
{
    heap h = oci_auth.h;
    buffer cert = oci_auth_pem_body(h, r->pem[0]);
    buffer inter = oci_auth_pem_body(h, r->pem[2]);
    r->body = oci_auth_alloc(h, 4096);
    if (!cert || !inter || !r->body || !r->pub) {
        oci_auth_buf_free(cert);
        oci_auth_buf_free(inter);
        return timm("result", "OCI auth: out of memory");
    }
    bprintf(r->body, "{\"certificate\": \"%b\", \"publicKey\": \"%b\", "
            "\"intermediateCertificates\": [\"%b\"], \"fingerprintAlgorithm\": \"SHA256\"}",
            cert, r->pub, inter);
    oci_auth_buf_free(cert);
    oci_auth_buf_free(inter);
    r->digest = oci_auth_alloc(h, 64);
    if (!r->digest || !oci_sign_digest(r->digest, r->body))
        return timm("result", "OCI auth: out of memory");
    return STATUS_OK;
}

static status oci_auth_sign_federation(oci_auth_req r)
{
    heap h = oci_auth.h;
    status s = STATUS_OK;
    buffer msg = oci_auth_alloc(h, 512);
    buffer hdrs = oci_auth_alloc(h, 128);
    buffer sig = oci_auth_alloc(h, 1024);
    buffer clen = oci_auth_alloc(h, 16);
    r->date = oci_auth_alloc(h, 32);
    r->auth = oci_auth_alloc(h, 2048);
    if (!msg || !hdrs || !sig || !clen || !r->date || !r->auth) {
        s = timm("result", "OCI auth: out of memory");
        goto done;
    }
    oci_sign_date(r->date, oci_auth_now());
    bprintf(clen, "%d", (int)buffer_length(r->body));
    struct oci_sign_req sr = {
        .method = ss("POST"),
        .target = ss("/v1/x509"),
        .host = sstring_null(),
        .date = oci_auth_str(r->date),
        .digest = oci_auth_str(r->digest),
        .content_type = ss("application/json"),
        .content_length = oci_auth_str(clen),
    };
    if (!oci_sign_string(msg, &sr) || !oci_sign_headers(hdrs, &sr) ||
        !oci_sign_rsa(sig, &r->key, msg, mbedtls_ctr_drbg_random, &oci_auth.refresh_drbg) ||
        !oci_sign_authorization(r->auth, r->key_id, hdrs, sig))
        s = timm("result", "OCI auth: failed to sign federation request");
  done:
    oci_auth_buf_free(msg);
    oci_auth_buf_free(hdrs);
    oci_auth_buf_free(sig);
    oci_auth_buf_free(clen);
    return s;
}

static void oci_auth_vh(struct _closure_value_handler *__self, value v);
static value_handler _fill_oci_auth_vh(u64 ctx, struct _closure_value_handler *p, bytes s);

static status oci_auth_send(oci_auth_req r)
{
    struct net_http_req_params params;
    sstring region = oci_canonical_region_get();
    if (!region.len)
        return timm("result", "OCI auth: canonical region is not known");
    r->host = oci_auth_alloc(oci_auth.h, 128);
    r->req = allocate_tuple();
    if (!r->host || r->req == INVALID_ADDRESS) {
        if (r->req != INVALID_ADDRESS)
            deallocate_value(r->req);
        r->req = 0;
        return timm("result", "OCI auth: out of memory");
    }
    bprintf(r->host, "auth.%s.oraclecloud.com", region);
    set(r->req, sym_this("Date"), r->date);
    set(r->req, sym_this("Authorization"), r->auth);
    set(r->req, sym_this("Content-Type"), &oci_auth_json_type);
    set(r->req, sym_this("x-content-sha256"), r->digest);
    /* On success net_http_req() owns the body, which the response handler may free at once. */
    buffer body = r->body;
    r->body = 0;
    params.host = oci_auth_str(r->host);
    params.port = 443;
    params.tls = true;
    params.query = ss("/v1/x509");
    params.method = HTTP_REQUEST_METHOD_POST;
    params.req = r->req;
    params.body = body;
    params.resp_handler = init_closure_func(&r->vh, value_handler, oci_auth_vh);
    status s = net_http_req(&params);
    if (is_ok(s))
        return s;
    r->body = body;
    deallocate_value(r->req);
    r->req = 0;
    return s;
}

static status oci_auth_federate(oci_auth_req r)
{
    status s = oci_auth_leaf(r);
    if (is_ok(s))
        s = oci_auth_session(r);
    if (is_ok(s))
        s = oci_auth_body(r);
    if (is_ok(s))
        s = oci_auth_sign_federation(r);
    if (is_ok(s))
        s = oci_auth_send(r);
    return s;
}

static status oci_auth_imds(oci_auth_req r)
{
    struct net_http_req_params params;
    r->req = allocate_tuple();
    if (r->req == INVALID_ADDRESS) {
        r->req = 0;
        return timm("result", "OCI auth: out of memory");
    }
    set(r->req, sym_this("Authorization"), &oci_auth_md_hdr);
    params.host = OCI_AUTH_MD_SERVER_NAME;
    params.port = 80;
    params.tls = false;
    params.query = oci_auth_imds_path(r->step);
    params.method = HTTP_REQUEST_METHOD_GET;
    params.req = r->req;
    params.body = 0;
    params.resp_handler = init_closure_func(&r->vh, value_handler, oci_auth_vh);
    status s = net_http_req(&params);
    if (!is_ok(s)) {
        deallocate_value(r->req);
        r->req = 0;
    }
    return s;
}

static status oci_auth_advance(oci_auth_req r)
{
    if (r->step < OCI_AUTH_PEM_COUNT)
        return oci_auth_imds(r);
    return oci_auth_federate(r);
}

/* Caller has released oci_auth.refresh. */
static void oci_auth_refresh_free(oci_auth_req r)
{
    for (int i = 0; i < OCI_AUTH_PEM_COUNT; i++)
        oci_auth_buf_free(r->pem[i]);
    oci_auth_buf_free(r->tenancy);
    oci_auth_buf_free(r->key_id);
    oci_auth_buf_free(r->pub);
    oci_auth_buf_free(r->body);
    oci_auth_buf_free(r->digest);
    oci_auth_buf_free(r->date);
    oci_auth_buf_free(r->auth);
    oci_auth_buf_free(r->host);
    oci_auth_buf_free(r->token);
    mbedtls_pk_free(&r->key);
    mbedtls_pk_free(&r->session);
    deallocate(oci_auth.h, r, sizeof(*r));
}

/*
 * Caller holds oci_auth.lock. remove_timer() calls the handler with timer_disabled,
 * which takes no lock.
 */
static void oci_auth_arm(timestamp delay)
{
    remove_timer(kernel_timers, &oci_auth.timer, 0);
    register_timer(kernel_timers, &oci_auth.timer, CLOCK_ID_MONOTONIC, delay, false, 0,
                   (timer_handler)&oci_auth.timer_th);
}

/* Caller holds oci_auth.lock. */
static timestamp oci_auth_backoff_next(void)
{
    timestamp delay = oci_auth.backoff;
    /* Nothing works until the first token is obtained, so retry sooner. */
    oci_auth.backoff = MIN(oci_auth.backoff * 2,
                           oci_auth.token ? OCI_AUTH_RETRY_CAP : OCI_AUTH_FIRST_CAP);
    return delay;
}

static void oci_auth_schedule(timestamp delay)
{
    spin_lock(&oci_auth.lock);
    oci_auth_arm(delay);
    spin_unlock(&oci_auth.lock);
}

static void oci_auth_retry(status s)
{
    spin_lock(&oci_auth.lock);
    timestamp delay = oci_auth_backoff_next();
    spin_unlock(&oci_auth.lock);
    if (delay > seconds(2))
        msg_err("%s: %v, retrying", func_ss, s);
    timm_dealloc(s);
    oci_auth_schedule(delay);
}

/* Releases the refresh and arms the retry in one critical section, so no timer is lost. */
static void oci_auth_fail(oci_auth_req r, status s)
{
    spin_lock(&oci_auth.lock);
    timestamp delay = oci_auth_backoff_next();
    /* r->pub is set only once the session key is complete. */
    if (r->pub) {
        oci_auth.spare = r->session;
        mbedtls_pk_init(&r->session);
    }
    oci_auth.refresh = 0;
    oci_auth_arm(delay);
    spin_unlock(&oci_auth.lock);
    if (delay > seconds(2))
        msg_err("%s: %v, retrying", func_ss, s);
    timm_dealloc(s);
    oci_auth_refresh_free(r);
}

static void oci_auth_commit(oci_auth_req r)
{
    boolean first = !oci_auth.token;
    buffer old_token;
    spin_lock(&oci_auth.lock);
    old_token = oci_auth.token;
    oci_auth.token = r->token;
    oci_auth.exp = r->exp;
    oci_auth.last = oci_auth_now();
    oci_auth.backoff = OCI_AUTH_RETRY_START;
    r->token = 0;
    if (!oci_auth.tenancy) {
        oci_auth.tenancy = r->tenancy;
        r->tenancy = 0;
    }
    mbedtls_pk_free(&oci_auth.session);
    oci_auth.session = r->session;
    mbedtls_pk_init(&r->session);
    s64 delay = (s64)oci_auth.exp - (s64)oci_auth_now() - OCI_AUTH_EXPIRY_MARGIN;
    delay = MIN(MAX(delay, OCI_AUTH_MIN_REFRESH), OCI_AUTH_MAX_REFRESH);
    oci_auth.refresh = 0;
    oci_auth_arm(seconds(delay));
    spin_unlock(&oci_auth.lock);
    oci_auth_buf_free(old_token);
    oci_auth_refresh_free(r);
    if (first) {
        msg_info("OCI instance principal authentication ready");
        oci_klib_ready();
    }
}

static status oci_auth_token_store(oci_auth_req r, value v)
{
    heap h = oci_auth.h;
    buffer content = get(v, sym_this("content"));
    if (!content)
        return timm("result", "OCI auth: empty federation response");
    tuple obj = oci_json_parse(h, content);
    oci_auth_zero(content);
    if (!obj)
        return timm("result", "OCI auth: failed to parse federation response");
    /* parser only yields objects; kept as a guard */
    string t = is_tuple(obj) ? get_string(obj, sym_this("token")) : 0;
    status s = STATUS_OK;
    if (!t || !oci_jwt_exp(h, oci_auth_str(t), &r->exp)) {
        s = timm("result", "OCI auth: no valid token in federation response");
    } else {
        r->token = clone_buffer(h, t);
        if (r->token == INVALID_ADDRESS) {
            r->token = 0;
            s = timm("result", "OCI auth: out of memory");
        }
    }
    if (t)
        oci_auth_zero(t);
    destruct_value(obj, true);
    return s;
}

static status oci_auth_pem_store(oci_auth_req r, value v)
{
    buffer content = get(v, sym_this("content"));
    if (!content)
        return timm("result", "OCI auth: empty identity response");
    r->pem[r->step] = oci_auth_copy(oci_auth.h, content);
    oci_auth_zero(content);
    if (!r->pem[r->step])
        return timm("result", "OCI auth: out of memory");
    r->step++;
    return STATUS_OK;
}

closure_func_basic(value_handler, void, oci_auth_vh,
                   value v)
{
    oci_auth_req r = struct_from_closure(oci_auth_req, vh);
    if (r->req) {
        deallocate_value(r->req);
        r->req = 0;
    }
    boolean federated = r->step == OCI_AUTH_STEP_FEDERATE;
    int http_code = oci_http_code(v);
    status s;
    if (!v)
        s = timm("result", "OCI auth: no response from endpoint");
    else if (http_code != 200)
        s = oci_auth_http_error(v, http_code);
    else
        s = federated ? oci_auth_token_store(r, v) : oci_auth_pem_store(r, v);
    if (!is_ok(s)) {
        oci_auth_fail(r, s);
        return;
    }
    if (federated) {
        oci_auth_commit(r);
        return;
    }
    s = oci_auth_advance(r);
    if (!is_ok(s))
        oci_auth_fail(r, s);
}

static void oci_auth_refresh_start(void)
{
    if (!oci_auth.h)
        return;
    oci_auth_req r = allocate(oci_auth.h, sizeof(*r));
    if (r == INVALID_ADDRESS) {
        oci_auth_retry(timm("result", "OCI auth: out of memory"));
        return;
    }
    zero(r, sizeof(*r));
    mbedtls_pk_init(&r->key);
    mbedtls_pk_init(&r->session);
    init_closure_func(&r->vh, value_handler, oci_auth_vh);
    spin_lock(&oci_auth.lock);
    boolean busy = oci_auth.refresh != 0;
    if (!busy) {
        oci_auth.refresh = r;
        oci_auth.last = oci_auth_now();
        remove_timer(kernel_timers, &oci_auth.timer, 0);
    }
    spin_unlock(&oci_auth.lock);
    if (busy) {
        deallocate(oci_auth.h, r, sizeof(*r));
        return;
    }
    status s = oci_auth_advance(r);
    if (!is_ok(s))
        oci_auth_fail(r, s);
}

closure_func_basic(timer_handler, void, oci_auth_timer,
                   u64 expiry, u64 overruns)
{
    if (overruns != timer_disabled)
        oci_auth_refresh_start();
}

boolean oci_auth_ready(void)
{
    spin_lock(&oci_auth.lock);
    boolean ready = oci_auth_valid();
    spin_unlock(&oci_auth.lock);
    return ready;
}

void oci_auth_start(void)
{
    if (oci_auth.h)
        return;
    heap h = heap_locked(get_kernel_heaps());
    spin_lock_init(&oci_auth.lock);
    mbedtls_entropy_init(&oci_auth.entropy);
    mbedtls_entropy_init(&oci_auth.refresh_entropy);
    mbedtls_ctr_drbg_init(&oci_auth.drbg);
    mbedtls_ctr_drbg_init(&oci_auth.refresh_drbg);
    mbedtls_pk_init(&oci_auth.session);
    mbedtls_pk_init(&oci_auth.spare);
    /* Each DRBG has its own entropy context: they are used under different locks. */
    if (mbedtls_ctr_drbg_seed(&oci_auth.drbg, mbedtls_entropy_func, &oci_auth.entropy, 0, 0) ||
        mbedtls_ctr_drbg_seed(&oci_auth.refresh_drbg, mbedtls_entropy_func,
                              &oci_auth.refresh_entropy, 0, 0)) {
        msg_err("%s: cannot seed random source", func_ss);
        return;
    }
    oci_auth.h = h;
    buffer_init_from_string(&oci_auth_md_hdr, OCI_AUTH_MD_AUTH);
    buffer_init_from_string(&oci_auth_json_type, "application/json");
    init_timer(&oci_auth.timer);
    init_closure_func(&oci_auth.timer_th, timer_handler, oci_auth_timer);
    oci_auth.backoff = OCI_AUTH_RETRY_START;
    oci_auth_refresh_start();
}

/* Called on 401 responses. Ignored within OCI_AUTH_MIN_REFRESH of the last commit or start. */
void oci_auth_refresh(void)
{
    spin_lock(&oci_auth.lock);
    boolean recent = oci_auth.last && oci_auth_now() - oci_auth.last < OCI_AUTH_MIN_REFRESH;
    spin_unlock(&oci_auth.lock);
    if (!recent)
        oci_auth_refresh_start();
}

static buffer oci_auth_sign_value(heap h, struct oci_sign_req *sr)
{
    buffer msg = oci_auth_alloc(h, 512);
    buffer hdrs = oci_auth_alloc(h, 128);
    buffer sig = oci_auth_alloc(h, 1024);
    buffer kid = 0;
    buffer auth = 0;
    if (!msg || !hdrs || !sig || !oci_sign_string(msg, sr) || !oci_sign_headers(hdrs, sr))
        goto done;
    spin_lock(&oci_auth.lock);
    if (oci_auth_valid()) {
        kid = oci_auth_alloc(h, buffer_length(oci_auth.token) + 8);
        if (kid)
            bprintf(kid, "ST$%b", oci_auth.token);
        auth = oci_auth_alloc(h, 2048);
        if (!kid || !auth || !oci_sign_rsa(sig, &oci_auth.session, msg, mbedtls_ctr_drbg_random,
                                           &oci_auth.drbg) ||
            !oci_sign_authorization(auth, kid, hdrs, sig)) {
            oci_auth_buf_free(auth);
            auth = 0;
        }
    }
    spin_unlock(&oci_auth.lock);
  done:
    oci_auth_buf_free(msg);
    oci_auth_buf_free(hdrs);
    oci_auth_buf_free(sig);
    oci_auth_buf_free(kid);
    return auth;
}

status oci_auth_sign(tuple req, sstring method, sstring host, sstring path, buffer body,
                     sstring content_type)
{
    heap h = oci_auth.h;
    if (!h)
        return timm("result", "OCI authentication not started");
    buffer date = oci_auth_alloc(h, 32);
    if (!date)
        return timm("result", "OCI auth: out of memory");
    oci_sign_date(date, oci_auth_now());
    struct oci_sign_req sr = {
        .method = method,
        .target = path,
        .host = host,
        .date = oci_auth_str(date),
        .digest = sstring_null(),
        .content_type = content_type,
        .content_length = sstring_null(),
    };
    buffer digest = 0, clen = 0, ctype = 0;
    if (body) {
        digest = oci_auth_alloc(h, 64);
        clen = oci_auth_alloc(h, 16);
        ctype = oci_auth_alloc(h, content_type.len);
        if (!digest || !clen || !ctype || !oci_sign_digest(digest, body))
            goto error;
        buffer_write(ctype, content_type.ptr, content_type.len);
        bprintf(clen, "%d", (int)buffer_length(body));
        sr.digest = oci_auth_str(digest);
        sr.content_length = oci_auth_str(clen);
    }
    buffer auth = oci_auth_sign_value(h, &sr);
    /* http_request() sets Content-Length itself, so the tuple never holds clen. */
    oci_auth_buf_free(clen);
    clen = 0;
    if (!auth)
        goto error;
    oci_sign_req_set(req, date, auth, digest, ctype);
    return STATUS_OK;
  error:
    oci_auth_buf_free(date);
    oci_auth_buf_free(digest);
    oci_auth_buf_free(clen);
    oci_auth_buf_free(ctype);
    return timm("result", "OCI auth: failed to sign request");
}

void oci_auth_req_free(tuple req)
{
    oci_sign_req_free(req);
}
