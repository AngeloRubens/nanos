#include <runtime.h>

#include "ocifs_util.h"

/* A page of long names must fit in one contiguous heap allocation. */
#define OCIFS_LIST_QUERY_FIXED  "&delimiter=/&limit=250&fields=name"

static const char ocifs_hex[] = "0123456789ABCDEF";
static const char ocifs_months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

static boolean ocifs_put(buffer dest, sstring s)
{
    return buffer_write(dest, s.ptr, s.len);
}

static boolean ocifs_unreserved(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-' || c == '.' || c == '~';
}

static boolean ocifs_pct(buffer dest, u8 c)
{
    return buffer_write_byte(dest, '%') && buffer_write_byte(dest, ocifs_hex[c >> 4]) &&
           buffer_write_byte(dest, ocifs_hex[c & 0xf]);
}

/* True if the segment starting at i is "." or "..". */
static boolean ocifs_dot_segment(sstring src, bytes i)
{
    bytes end = i;
    while (end < src.len && src.ptr[end] != '/')
        end++;
    if (end == i || end - i > 2)
        return false;
    for (bytes j = i; j < end; j++) {
        if (src.ptr[j] != '.')
            return false;
    }
    return true;
}

boolean ocifs_ns_valid(sstring ns)
{
    if (!ns.len || ns.len > OCIFS_NS_MAX)
        return false;
    for (bytes i = 0; i < ns.len; i++) {
        char c = ns.ptr[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-'))
            return false;
    }
    return true;
}

boolean ocifs_uri_encode(buffer dest, sstring src, boolean slash)
{
    boolean dots = false;
    for (bytes i = 0; i < src.len; i++) {
        char c = src.ptr[i];
        if (slash && (i == 0 || src.ptr[i - 1] == '/'))
            dots = ocifs_dot_segment(src, i);
        if (slash && c == '/') {
            if (!buffer_write_byte(dest, c))
                return false;
        } else if (ocifs_unreserved(c) && !(dots && c == '.')) {
            if (!buffer_write_byte(dest, c))
                return false;
        } else if (!ocifs_pct(dest, c)) {
            return false;
        }
    }
    return true;
}

boolean ocifs_list_query(buffer dest, sstring prefix, sstring start)
{
    if (!ocifs_put(dest, ss("?prefix=")) || !ocifs_uri_encode(dest, prefix, false) ||
        !ocifs_put(dest, ss(OCIFS_LIST_QUERY_FIXED)))
        return false;
    if (!start.len)
        return true;
    return ocifs_put(dest, ss("&start=")) && ocifs_uri_encode(dest, start, false);
}

static boolean ocifs_json_put(buffer dest, sstring s)
{
    for (bytes i = 0; i < s.len; i++) {
        u8 c = s.ptr[i];
        if (c == '"' || c == '\\') {
            if (!buffer_write_byte(dest, '\\') || !buffer_write_byte(dest, c))
                return false;
        } else if (c < 0x20) {
            if (!ocifs_put(dest, ss("\\u00")) || !buffer_write_byte(dest, ocifs_hex[c >> 4]) ||
                !buffer_write_byte(dest, ocifs_hex[c & 0xf]))
                return false;
        } else if (!buffer_write_byte(dest, c)) {
            return false;
        }
    }
    return true;
}

boolean ocifs_rename_body(buffer dest, sstring src, sstring dst)
{
    return ocifs_put(dest, ss("{\"sourceName\": \"")) && ocifs_json_put(dest, src) &&
           ocifs_put(dest, ss("\", \"newName\": \"")) && ocifs_json_put(dest, dst) &&
           ocifs_put(dest, ss("\"}"));
}

/* The label of the nth further mount of a bucket is suffixed, as labels identify volumes. */
boolean ocifs_label(char *dest, bytes size, buffer bucket, u64 nth)
{
    int n = nth ? rsnprintf(dest, size, "oci:%b:%ld", bucket, nth + 1) :
                  rsnprintf(dest, size, "oci:%b", bucket);
    return n > 0 && (bytes)n < size;
}

timestamp ocifs_ns_backoff(timestamp delay)
{
    return MIN(delay * 2, OCIFS_NS_RETRY_CAP);
}

/* Fills the empty dest with base, which may be null, overwritten with data at offset. */
boolean ocifs_overlay(buffer dest, buffer base, buffer data, u64 offset)
{
    bytes base_len = base ? buffer_length(base) : 0;
    bytes data_len = buffer_length(data);
    bytes len = MAX(base_len, offset + data_len);
    if (!buffer_extend(dest, len))
        return false;
    u8 *p = buffer_ref(dest, 0);
    if (base_len)
        runtime_memcpy(p, buffer_ref(base, 0), base_len);
    if (offset > base_len)
        zero(p + base_len, offset - base_len);
    runtime_memcpy(p + offset, buffer_ref(data, 0), data_len);
    buffer_produce(dest, len);
    return true;
}

static boolean ocifs_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

boolean ocifs_namespace_parse(buffer body, sstring *ns)
{
    char *p = buffer_ref(body, 0);
    bytes len = buffer_length(body);
    bytes start = 0;
    while (start < len && ocifs_space(p[start]))
        start++;
    while (len > start && ocifs_space(p[len - 1]))
        len--;
    if (len - start < 2 || p[start] != '"' || p[len - 1] != '"')
        return false;
    sstring v = isstring(p + start + 1, len - start - 2);
    if (!ocifs_ns_valid(v))
        return false;
    *ns = v;
    return true;
}

static boolean ocifs_num(char *p, bytes n, u64 *v)
{
    *v = 0;
    for (bytes i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9')
            return false;
        *v = *v * 10 + (p[i] - '0');
    }
    return true;
}

boolean ocifs_length_parse(buffer b, u64 *len)
{
    bytes n = buffer_length(b);
    return n > 0 && n <= 19 && ocifs_num(buffer_ref(b, 0), n, len);
}

static boolean ocifs_leap(u64 y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static u64 ocifs_month_days(u64 m, u64 year)
{
    static const u8 days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return (m == 1 && ocifs_leap(year)) ? 29 : days[m];
}

boolean ocifs_last_modified_parse(buffer b, timestamp *ts)
{
    /* RFC 1123 example: Sat, 25 Jul 2026 09:15:30 GMT */
    if (buffer_length(b) != 29)
        return false;
    char *p = buffer_ref(b, 0);
    u64 day = 0, year = 0, hour = 0, min = 0, sec = 0, month = 0;
    if (!ocifs_num(p + 5, 2, &day) || !ocifs_num(p + 12, 4, &year) ||
        !ocifs_num(p + 17, 2, &hour) || !ocifs_num(p + 20, 2, &min) ||
        !ocifs_num(p + 23, 2, &sec))
        return false;
    while (month < 12 && runtime_memcmp(p + 8, ocifs_months + 3 * month, 3))
        month++;
    if (month == 12 || year < 1970 || day < 1 || day > ocifs_month_days(month, year) ||
        hour > 23 || min > 59 || sec > 60)
        return false;
    u64 days = 0;
    for (u64 y = 1970; y < year; y++)
        days += ocifs_leap(y) ? 366 : 365;
    for (u64 m = 0; m < month; m++)
        days += ocifs_month_days(m, year);
    days += day - 1;
    *ts = seconds(days * 86400 + hour * 3600 + min * 60 + sec);
    return true;
}

closure_function(1, 1, void, ocifs_list_parsed,
                 tuple *, result,
                 void *v)
{
    if (*bound(result))
        destruct_value(*bound(result), true);
    *bound(result) = v;
}

closure_func_basic(parse_error, void, ocifs_list_parse_err,
                   string data)
{
    msg_err("%s: failed to parse list response: %b", func_ss, data);
}

tuple ocifs_list_parse(heap h, buffer body)
{
    tuple list = 0;
    parser p = json_parser(h, stack_closure(ocifs_list_parsed, &list),
                           stack_closure_func(parse_error, ocifs_list_parse_err));
    if (p == INVALID_ADDRESS)
        return 0;
    p = parser_feed(p, body);
    p = apply(p, CHARACTER_INVALID);
    json_parser_free(p);
    /* parser only yields objects; kept as a guard */
    if (list && !is_tuple(list)) {
        destruct_value(list, true);
        return 0;
    }
    return list;
}

string ocifs_list_next(tuple list)
{
    return get_string(list, sym(nextStartWith));
}

/* The name of an entry of a listing: a prefix is a string, an object is a tuple. */
string ocifs_list_entry_name(value e, boolean dirs)
{
    if (dirs)
        return is_string(e) ? (string)e : 0;
    return is_tuple(e) ? get_string(e, sym(name)) : 0;
}
