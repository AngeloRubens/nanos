#include <runtime.h>

#include "oci_sign.h"

#define OCI_ERR_CODE_MAX    64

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

/* Converts days since the epoch to a proleptic Gregorian date. */
void oci_civil_date(u64 days, u64 *year, u64 *month, u64 *day)
{
    u64 z = days + 719468;
    u64 era = z / 146097;
    u64 doe = z - era * 146097;
    u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    u64 mp = (5 * doy + 2) / 153;
    *day = doy - (153 * mp + 2) / 5 + 1;
    *month = mp < 10 ? mp + 3 : mp - 9;
    *year = yoe + era * 400 + (*month <= 2);
}

boolean oci_sign_date(buffer dest, u64 secs)
{
    u64 days = secs / 86400;
    u64 rem = secs % 86400;
    u64 y, m, d;
    oci_civil_date(days, &y, &m, &d);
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
    if (*bound(result))
        destruct_value(*bound(result), true);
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

/* Short and alphanumeric only, so that no secret can reach the log. */
boolean oci_err_code_valid(string code)
{
    bytes len = buffer_length(code);
    if (!len || len > OCI_ERR_CODE_MAX)
        return false;
    for (bytes i = 0; i < len; i++) {
        char c = *(char *)buffer_ref(code, i);
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
            return false;
    }
    return true;
}

/* Returns the code of an error response, if any; obj is to be destructed by the caller. */
string oci_err_parse(heap h, buffer body, tuple *obj)
{
    /* error responses may not be JSON */
    *obj = (body && buffer_length(body) && *(char *)buffer_ref(body, 0) == '{') ?
           oci_json_parse(h, body) : 0;
    string code = (*obj && is_tuple(*obj)) ? get_string(*obj, sym_this("code")) : 0;
    return (code && oci_err_code_valid(code)) ? code : 0;
}

static int oci_sign_b64_val(char c)
{
    if (c == '-')
        c = '+';
    else if (c == '_')
        c = '/';
    for (int i = 0; i < 64; i++) {
        if (oci_sign_b64_chars[i] == c)
            return i;
    }
    return -1;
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
    const char *p = jwt.ptr + dot1 + 1;
    bytes n = dot2 - dot1 - 1;
    while (n && p[n - 1] == '=')
        n--;
    *cap = n * 3 / 4 + 3;
    u8 *out = allocate(h, *cap);
    if (out == INVALID_ADDRESS)
        return 0;
    u32 acc = 0;
    int bits = 0;
    bytes o = 0;
    for (bytes i = 0; i < n; i++) {
        int v = oci_sign_b64_val(p[i]);
        if (v < 0) {
            deallocate(h, out, *cap);
            return 0;
        }
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (acc >> bits) & 0xff;
        }
    }
    *len = o;
    return out;
}

static boolean oci_jwt_space(u8 c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bytes oci_jwt_skip_space(const u8 *json, bytes len, bytes i)
{
    while (i < len && oci_jwt_space(json[i]))
        i++;
    return i;
}

/* Returns the index of the closing quote, or len. */
static bytes oci_jwt_str_end(const u8 *json, bytes len, bytes i)
{
    for (i++; i < len && json[i] != '"'; i++) {
        if (json[i] == '\\')
            i++;
    }
    return i;
}

/* Reads the unsigned integer at i; fractions and exponents are rejected. */
static boolean oci_jwt_num(const u8 *json, bytes len, bytes i, u64 *val)
{
    u64 v = 0;
    bytes digits = 0;
    for (; i < len && json[i] >= '0' && json[i] <= '9'; i++) {
        u64 d = json[i] - '0';
        if (++digits > 19 || v > ((u64)-1 - d) / 10)
            return false;
        v = v * 10 + d;
    }
    if (!digits || (i < len && (json[i] == '.' || json[i] == 'e' || json[i] == 'E')))
        return false;
    *val = v;
    return true;
}

/* Matches only a key of the top level object. */
boolean oci_json_u64(const u8 *json, bytes len, sstring name, u64 *val)
{
    int depth = 0;
    u8 prev = 0;
    for (bytes i = 0; i < len; i++) {
        u8 c = json[i];
        if (oci_jwt_space(c))
            continue;
        if (c == '"') {
            bytes end = oci_jwt_str_end(json, len, i);
            if (depth == 1 && (prev == '{' || prev == ',') && end - i - 1 == name.len &&
                !runtime_memcmp(json + i + 1, name.ptr, name.len)) {
                bytes j = oci_jwt_skip_space(json, len, end + 1);
                if (j >= len || json[j] != ':')
                    return false;
                return oci_jwt_num(json, len, oci_jwt_skip_space(json, len, j + 1), val);
            }
            i = end;
        } else if (c == '{' || c == '[') {
            depth++;
        } else if (c == '}' || c == ']') {
            depth--;
        }
        prev = c;
    }
    return false;
}

static void oci_sign_buf_free(buffer b)
{
    if (!b)
        return;
    zero(buffer_ref(b, 0), buffer_length(b));
    deallocate_buffer(b);
}

/* The buffers are freed by oci_sign_req_free(). */
void oci_sign_req_set(tuple req, buffer date, buffer auth, buffer digest, buffer ctype)
{
    set(req, sym_this("Date"), date);
    set(req, sym_this("Authorization"), auth);
    if (digest) {
        set(req, sym_this("x-content-sha256"), digest);
        set(req, sym_this("Content-Type"), ctype);
    }
}

void oci_sign_req_free(tuple req)
{
    oci_sign_buf_free(get(req, sym_this("Date")));
    oci_sign_buf_free(get(req, sym_this("Authorization")));
    oci_sign_buf_free(get(req, sym_this("x-content-sha256")));
    oci_sign_buf_free(get(req, sym_this("Content-Type")));
    deallocate_value(req);
}

boolean oci_jwt_exp(heap h, sstring jwt, u64 *exp)
{
    bytes cap = 0;
    bytes len = 0;
    u8 *json = oci_jwt_decode(h, jwt, &cap, &len);
    if (!json)
        return false;
    boolean ok = oci_json_u64(json, len, ss("exp"), exp);
    deallocate(h, json, cap);
    return ok;
}
