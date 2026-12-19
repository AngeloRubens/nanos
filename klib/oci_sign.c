#include <runtime.h>

#include "oci_sign.h"

static const char oci_sign_b64_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char oci_sign_wday[] = "SunMonTueWedThuFriSat";
static const char oci_sign_mon[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

static boolean oci_sign_put(buffer dest, sstring s)
{
    return buffer_write(dest, s.ptr, s.len);
}

static boolean oci_sign_put_buf(buffer dest, buffer b)
{
    return buffer_write(dest, buffer_ref(b, 0), buffer_length(b));
}

static boolean oci_sign_method(buffer dest, sstring m)
{
    for (bytes i = 0; i < m.len; i++) {
        char c = m.ptr[i];
        if (!buffer_write_byte(dest, (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c))
            return false;
    }
    return true;
}

boolean oci_sign_date(buffer dest, u64 secs)
{
    u64 days = secs / 86400;
    u64 rem = secs % 86400;
    u64 z = days + 719468;
    u64 era = z / 146097;
    u64 doe = z - era * 146097;
    u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    u64 mp = (5 * doy + 2) / 153;
    u64 d = doy - (153 * mp + 2) / 5 + 1;
    u64 m = mp < 10 ? mp + 3 : mp - 9;
    u64 y = yoe + era * 400 + (m <= 2);
    bprintf(dest, "%s, %02d %s %d %02d:%02d:%02d GMT",
            isstring((char *)oci_sign_wday + 3 * ((days + 4) % 7), 3), (int)d,
            isstring((char *)oci_sign_mon + 3 * (m - 1), 3), (int)y,
            (int)(rem / 3600), (int)(rem % 3600 / 60), (int)(rem % 60));
    return true;
}

boolean oci_sign_base64(buffer dest, const void *src, bytes len)
{
    const u8 *p = src;
    for (bytes i = 0; i < len; i += 3) {
        bytes n = MIN(len - i, 3);
        u32 val = p[i] << 16;
        if (n > 1)
            val |= p[i + 1] << 8;
        if (n > 2)
            val |= p[i + 2];
        for (int j = 0; j < 4; j++) {
            char c = '=';
            if (j <= n)
                c = oci_sign_b64_chars[(val >> (18 - 6 * j)) & 0x3f];
            if (!buffer_write_byte(dest, c))
                return false;
        }
    }
    return true;
}

boolean oci_sign_headers(buffer dest, struct oci_sign_req *req)
{
    if (!oci_sign_put(dest, ss("date (request-target)")))
        return false;
    if (!sstring_is_null(req->host) && !oci_sign_put(dest, ss(" host")))
        return false;
    if (sstring_is_null(req->digest))
        return true;
    return oci_sign_put(dest, ss(" content-length content-type x-content-sha256"));
}

boolean oci_sign_string(buffer dest, struct oci_sign_req *req)
{
    if (!oci_sign_put(dest, ss("date: ")) || !oci_sign_put(dest, req->date) ||
        !oci_sign_put(dest, ss("\n(request-target): ")) ||
        !oci_sign_method(dest, req->method) || !buffer_write_byte(dest, ' ') ||
        !oci_sign_put(dest, req->target))
        return false;
    if (!sstring_is_null(req->host) &&
        (!oci_sign_put(dest, ss("\nhost: ")) || !oci_sign_put(dest, req->host)))
        return false;
    if (sstring_is_null(req->digest))
        return true;
    return oci_sign_put(dest, ss("\ncontent-length: ")) &&
           oci_sign_put(dest, req->content_length) &&
           oci_sign_put(dest, ss("\ncontent-type: ")) &&
           oci_sign_put(dest, req->content_type) &&
           oci_sign_put(dest, ss("\nx-content-sha256: ")) &&
           oci_sign_put(dest, req->digest);
}

boolean oci_sign_authorization(buffer dest, buffer key_id, buffer headers, buffer sig)
{
    return oci_sign_put(dest, ss("Signature version=\"1\",keyId=\"")) &&
           oci_sign_put_buf(dest, key_id) &&
           oci_sign_put(dest, ss("\",algorithm=\"rsa-sha256\",headers=\"")) &&
           oci_sign_put_buf(dest, headers) &&
           oci_sign_put(dest, ss("\",signature=\"")) &&
           oci_sign_put_buf(dest, sig) &&
           buffer_write_byte(dest, '"');
}

closure_function(1, 1, void, oci_json_parsed,
                 tuple *, result,
                 void *v)
{
    *bound(result) = v;
}

closure_func_basic(parse_error, void, oci_json_parse_err,
                   string data)
{
    msg_err("%s: failed to parse JSON: %b", func_ss, data);
}

tuple oci_json_parse(heap h, buffer content)
{
    tuple obj = 0;
    parser p = json_parser(h, stack_closure(oci_json_parsed, &obj),
                           stack_closure_func(parse_error, oci_json_parse_err));
    if (p == INVALID_ADDRESS)
        return 0;
    p = parser_feed(p, content);
    p = apply(p, CHARACTER_INVALID);
    json_parser_free(p);
    return obj;
}

static int oci_sign_b64_val(char c)
{
    for (int i = 0; i < 64; i++) {
        if (oci_sign_b64_chars[i] == c)
            return i;
    }
    return -1;
}

static boolean oci_sign_base64_decode(u8 *out, bytes cap, bytes *len, const u8 *src, bytes n)
{
    bytes o = 0;
    if (n % 4)
        return false;
    for (bytes i = 0; i < n; i += 4) {
        int v[4];
        int pad = 0;
        for (int j = 0; j < 4; j++) {
            char c = src[i + j];
            if (c == '=' && i + 4 == n && j >= 2) {
                pad++;
                v[j] = 0;
            } else if (pad || (v[j] = oci_sign_b64_val(c)) < 0) {
                return false;
            }
        }
        if (o + 3 - pad > cap)
            return false;
        out[o++] = (v[0] << 2) | (v[1] >> 4);
        if (pad < 2)
            out[o++] = (v[1] << 4) | (v[2] >> 2);
        if (!pad)
            out[o++] = (v[2] << 6) | v[3];
    }
    *len = o;
    return true;
}

static u8 *oci_jwt_decode(heap h, sstring jwt, bytes *cap, bytes *len)
{
    bytes dot1 = jwt.len, dot2 = jwt.len;
    for (bytes i = 0; i < jwt.len; i++) {
        if (jwt.ptr[i] != '.')
            continue;
        if (dot1 == jwt.len) {
            dot1 = i;
        } else {
            dot2 = i;
            break;
        }
    }
    if (dot2 == jwt.len || dot1 + 1 >= dot2)
        return 0;
    bytes n = dot2 - dot1 - 1;
    buffer b = allocate_buffer(h, n + 4);
    if (b == INVALID_ADDRESS)
        return 0;
    for (bytes i = 0; i < n; i++) {
        char c = jwt.ptr[dot1 + 1 + i];
        if (c == '-')
            c = '+';
        else if (c == '_')
            c = '/';
        buffer_write_byte(b, c);
    }
    while (buffer_length(b) % 4)
        buffer_write_byte(b, '=');
    *cap = buffer_length(b) / 4 * 3;
    u8 *out = allocate(h, *cap);
    boolean ok = out != INVALID_ADDRESS &&
                 oci_sign_base64_decode(out, *cap, len, buffer_ref(b, 0), buffer_length(b));
    deallocate_buffer(b);
    if (ok)
        return out;
    if (out != INVALID_ADDRESS)
        deallocate(h, out, *cap);
    return 0;
}

boolean oci_jwt_exp(heap h, sstring jwt, u64 *exp)
{
    bytes cap = 0;
    bytes len = 0;
    u8 *json = oci_jwt_decode(h, jwt, &cap, &len);
    if (!json)
        return false;
    buffer b = alloca_wrap_buffer(json, len);
    tuple obj = oci_json_parse(h, b);
    boolean ok = obj && get_u64(obj, sym_this("exp"), exp);
    if (obj)
        destruct_value(obj, true);
    deallocate(h, json, cap);
    return ok;
}
