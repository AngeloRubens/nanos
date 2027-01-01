#include <runtime.h>
#include <string.h>

#include "../test_utils.h"
#include "../../klib/oci_sign.h"
#include "../../klib/ocifs_util.h"

#define ocifs_test_assert(expr) do {                                        \
    if (!(expr)) {                                                          \
        msg_err("ocifs_util_test: line %d", __LINE__);   \
        return false;                                                       \
    }                                                                       \
} while (0)

#define OCIFS_TEST_BUF  4096

static boolean ocifs_test_str(buffer b, const char *s)
{
    return buffer_length(b) == strlen(s) && !memcmp(buffer_ref(b, 0), s, strlen(s));
}

static boolean ocifs_test_enc(heap h, sstring src, boolean slash, const char *expect)
{
    char out[OCIFS_TEST_BUF];
    struct buffer b;
    init_buffer(&b, sizeof(out), true, 0, out);
    return ocifs_uri_encode(&b, src, slash) && ocifs_test_str(&b, expect);
}

static boolean ocifs_encode_test(heap h)
{
    ocifs_test_assert(ocifs_test_enc(h, ss("a b"), true, "a%20b"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a+b%c"), true, "a%2Bb%25c"));
    ocifs_test_assert(ocifs_test_enc(h, ss("\xc3\xa9t\xe2\x82\xac"), true,
                                     "%C3%A9t%E2%82%AC"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a-z_A.9~"), true, "a-z_A.9~"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a?b#c&d=e\n"), true, "a%3Fb%23c%26d%3De%0A"));
    return true;
}

static boolean ocifs_slash_test(heap h)
{
    ocifs_test_assert(ocifs_test_enc(h, ss("dir/sub/obj.txt"), true, "dir/sub/obj.txt"));
    ocifs_test_assert(ocifs_test_enc(h, ss("dir/sub/obj.txt"), false,
                                     "dir%2Fsub%2Fobj.txt"));
    ocifs_test_assert(ocifs_test_enc(h, ss("dir/"), true, "dir/"));
    return true;
}

static boolean ocifs_dot_test(heap h)
{
    ocifs_test_assert(ocifs_test_enc(h, ss("."), true, "%2E"));
    ocifs_test_assert(ocifs_test_enc(h, ss(".."), true, "%2E%2E"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a/../b"), true, "a/%2E%2E/b"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a/./b"), true, "a/%2E/b"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a/."), true, "a/%2E"));
    ocifs_test_assert(ocifs_test_enc(h, ss("..."), true, "..."));
    ocifs_test_assert(ocifs_test_enc(h, ss(".a"), true, ".a"));
    ocifs_test_assert(ocifs_test_enc(h, ss("a/..b/c"), true, "a/..b/c"));
    ocifs_test_assert(ocifs_test_enc(h, ss("."), false, "."));
    return true;
}

static boolean ocifs_overflow_test(heap h)
{
    static char src[2000];
    char out[OCIFS_TEST_BUF];
    struct buffer b;
    memset(src, '%', sizeof(src));
    init_buffer(&b, sizeof(out), true, 0, out);
    ocifs_test_assert(!ocifs_uri_encode(&b, isstring(src, sizeof(src)), true));
    return true;
}

static boolean ocifs_test_query(heap h, sstring prefix, sstring start, const char *expect)
{
    char out[OCIFS_TEST_BUF];
    struct buffer b;
    init_buffer(&b, sizeof(out), true, 0, out);
    return ocifs_list_query(&b, prefix, start) && ocifs_test_str(&b, expect);
}

static boolean ocifs_query_test(heap h)
{
    ocifs_test_assert(ocifs_test_query(h, ss("dir/a b/"), sstring_null(),
                                       "?prefix=dir%2Fa%20b%2F&delimiter=/&limit=250"
                                       "&fields=name"));
    ocifs_test_assert(ocifs_test_query(h, sstring_empty(), ss("x+y/z"),
                                       "?prefix=&delimiter=/&limit=250&fields=name"
                                       "&start=x%2By%2Fz"));
    return true;
}

static boolean ocifs_test_rename(heap h, sstring src, sstring dst, const char *expect)
{
    char out[OCIFS_TEST_BUF];
    struct buffer b;
    init_buffer(&b, sizeof(out), true, 0, out);
    return ocifs_rename_body(&b, src, dst) && ocifs_test_str(&b, expect);
}

static boolean ocifs_rename_test(heap h)
{
    ocifs_test_assert(ocifs_test_rename(h, ss("a\"b"), ss("c\\d"),
                                        "{\"sourceName\": \"a\\\"b\", "
                                        "\"newName\": \"c\\\\d\"}"));
    ocifs_test_assert(ocifs_test_rename(h, ss("x\ny"), ss("plain/name"),
                                        "{\"sourceName\": \"x\\u000Ay\", "
                                        "\"newName\": \"plain/name\"}"));
    ocifs_test_assert(ocifs_test_rename(h, ss("\x10"), ss("\x1f"),
                                        "{\"sourceName\": \"\\u0010\", "
                                        "\"newName\": \"\\u001F\"}"));
    return true;
}

static boolean ocifs_test_ns(heap h, char *body, bytes len, sstring *ns)
{
    struct buffer b;
    init_buffer(&b, len, true, 0, body);
    b.end = len;
    return ocifs_namespace_parse(&b, ns);
}

static boolean ocifs_namespace_test(heap h)
{
    char ok1[] = "\"abc123\"\n";
    char ok2[] = " \"my_ns-2\" ";
    char bad_quotes[] = "abc";
    char empty[] = "\"\"";
    char bad_char[] = "\"a/b\"";
    char escaped[] = "\"a\\\"b\"";
    char long_ns[OCIFS_NS_MAX + 3];
    sstring ns;
    ocifs_test_assert(ocifs_test_ns(h, ok1, sizeof(ok1) - 1, &ns));
    ocifs_test_assert(ns.len == 6 && !memcmp(ns.ptr, "abc123", 6));
    ocifs_test_assert(ocifs_test_ns(h, ok2, sizeof(ok2) - 1, &ns));
    ocifs_test_assert(ns.len == 7 && !memcmp(ns.ptr, "my_ns-2", 7));
    ocifs_test_assert(!ocifs_test_ns(h, bad_quotes, sizeof(bad_quotes) - 1, &ns));
    ocifs_test_assert(!ocifs_test_ns(h, empty, sizeof(empty) - 1, &ns));
    ocifs_test_assert(!ocifs_test_ns(h, bad_char, sizeof(bad_char) - 1, &ns));
    ocifs_test_assert(!ocifs_test_ns(h, escaped, sizeof(escaped) - 1, &ns));
    long_ns[0] = '"';
    memset(long_ns + 1, 'a', OCIFS_NS_MAX + 1);
    long_ns[OCIFS_NS_MAX + 2] = '"';
    ocifs_test_assert(!ocifs_test_ns(h, long_ns, sizeof(long_ns), &ns));
    return true;
}

static boolean ocifs_test_len(heap h, char *s, bytes len, u64 *v)
{
    struct buffer b;
    init_buffer(&b, len, true, 0, s);
    b.end = len;
    return ocifs_length_parse(&b, v);
}

static boolean ocifs_length_test(heap h)
{
    char num[] = "1234";
    char bad[] = "12x";
    char huge[] = "99999999999999999999";
    u64 v = 0;
    ocifs_test_assert(ocifs_test_len(h, num, sizeof(num) - 1, &v) && v == 1234);
    ocifs_test_assert(!ocifs_test_len(h, bad, sizeof(bad) - 1, &v));
    ocifs_test_assert(!ocifs_test_len(h, huge, sizeof(huge) - 1, &v));
    ocifs_test_assert(!ocifs_test_len(h, num, 0, &v));
    return true;
}

static boolean ocifs_test_lm(heap h, char *s, bytes len, timestamp *ts)
{
    struct buffer b;
    init_buffer(&b, len, true, 0, s);
    b.end = len;
    return ocifs_last_modified_parse(&b, ts);
}

static boolean ocifs_last_modified_test(heap h)
{
    char rfc[] = "Sat, 25 Jul 2026 09:15:30 GMT";
    char epoch[] = "Thu, 01 Jan 1970 00:00:00 GMT";
    char leap[] = "Tue, 29 Feb 2000 23:59:59 GMT";
    char bad_month[] = "Sat, 25 Foo 2026 09:15:30 GMT";
    char bad_digit[] = "Sat, 2x Jul 2026 09:15:30 GMT";
    char short_s[] = "Sat, 25 Jul 2026 09:15:3 GMT";
    timestamp ts = 0;
    ocifs_test_assert(ocifs_test_lm(h, rfc, sizeof(rfc) - 1, &ts));
    ocifs_test_assert(ts == seconds(1784970930));
    ocifs_test_assert(ocifs_test_lm(h, epoch, sizeof(epoch) - 1, &ts));
    ocifs_test_assert(ts == 0);
    ocifs_test_assert(ocifs_test_lm(h, leap, sizeof(leap) - 1, &ts));
    ocifs_test_assert(ts == seconds(951868799));
    /* 2100 is not a leap year. */
    char century[] = "Mon, 01 Mar 2100 00:00:00 GMT";
    ocifs_test_assert(ocifs_test_lm(h, century, sizeof(century) - 1, &ts));
    ocifs_test_assert(ts == seconds(4107542400ull));
    ocifs_test_assert(!ocifs_test_lm(h, bad_month, sizeof(bad_month) - 1, &ts));
    ocifs_test_assert(!ocifs_test_lm(h, bad_digit, sizeof(bad_digit) - 1, &ts));
    ocifs_test_assert(!ocifs_test_lm(h, short_s, sizeof(short_s) - 1, &ts));
    return true;
}

/* A day that does not exist in its month is rejected. */
static boolean ocifs_last_modified_day_test(heap h)
{
    char feb31[] = "Tue, 31 Feb 2026 09:15:30 GMT";
    char feb29[] = "Sun, 29 Feb 2026 09:15:30 GMT";
    timestamp ts = 0;
    ocifs_test_assert(!ocifs_test_lm(h, feb31, sizeof(feb31) - 1, &ts));
    ocifs_test_assert(!ocifs_test_lm(h, feb29, sizeof(feb29) - 1, &ts));
    return true;
}

static boolean ocifs_label_test(heap h)
{
    char label[16];
    buffer bucket = alloca_wrap_cstring("bkt");
    ocifs_test_assert(ocifs_label(label, sizeof(label), bucket, 0) &&
                      !runtime_strcmp(sstring_from_cstring(label, sizeof(label)), ss("oci:bkt")));
    ocifs_test_assert(ocifs_label(label, sizeof(label), bucket, 1) &&
                      !runtime_strcmp(sstring_from_cstring(label, sizeof(label)), ss("oci:bkt:2")));
    ocifs_test_assert(ocifs_label(label, 8, bucket, 0));
    ocifs_test_assert(!ocifs_label(label, 8, bucket, 1));
    return true;
}

static boolean ocifs_ns_backoff_test(heap h)
{
    static const u64 secs[] = {20, 40, 80, 160, 300, 300};
    timestamp delay = OCIFS_NS_RETRY_START;
    ocifs_test_assert(delay == seconds(10));
    for (int i = 0; i < sizeof(secs) / sizeof(secs[0]); i++) {
        delay = ocifs_ns_backoff(delay);
        ocifs_test_assert(delay == seconds(secs[i]));
    }
    return true;
}

static boolean ocifs_overlay_check(heap h, char *base, char *data, u64 offset, const char *want,
                                   bytes len)
{
    buffer dest = allocate_buffer(h, 64);
    runtime_memset(buffer_ref(dest, 0), 'z', 64);
    buffer b = base ? alloca_wrap_buffer(base, strlen(base)) : 0;
    buffer d = alloca_wrap_buffer(data, strlen(data));
    boolean ok = ocifs_overlay(dest, b, d, offset) && buffer_length(dest) == len &&
                 !runtime_memcmp(buffer_ref(dest, 0), want, len);
    deallocate_buffer(dest);
    return ok;
}

static boolean ocifs_overlay_test(heap h)
{
    ocifs_test_assert(ocifs_overlay_check(h, 0, "new", 0, "new", 3));
    ocifs_test_assert(ocifs_overlay_check(h, "abcdef", "XY", 0, "XYcdef", 6));
    ocifs_test_assert(ocifs_overlay_check(h, "abcdef", "XY", 2, "abXYef", 6));
    ocifs_test_assert(ocifs_overlay_check(h, "abc", "XY", 3, "abcXY", 5));
    ocifs_test_assert(ocifs_overlay_check(h, "a", "XY", 3, "a\0\0XY", 5));
    return true;
}

static tuple ocifs_test_list(heap h, char *json, bytes len)
{
    struct buffer b;
    init_buffer(&b, len, true, 0, json);
    b.end = len;
    return oci_json_parse(h, &b);
}

static boolean ocifs_list_test(heap h)
{
    char json[] = "{\"objects\": [{\"name\": \"a/b\"}, {\"name\": \"a/c\"}], "
                  "\"prefixes\": [\"a/d/\"], \"nextStartWith\": \"a/d/\"}";
    tuple list = ocifs_test_list(h, json, sizeof(json) - 1);
    ocifs_test_assert(list);
    vector objs = get(list, sym(objects));
    ocifs_test_assert(objs && is_vector(objs) && vector_length(objs) == 2);
    string n1 = get_string(vector_get(objs, 1), sym(name));
    ocifs_test_assert(n1 && ocifs_test_str(n1, "a/c"));
    vector prefixes = get(list, sym(prefixes));
    ocifs_test_assert(prefixes && is_vector(prefixes) && vector_length(prefixes) == 1);
    string p0 = vector_get(prefixes, 0);
    ocifs_test_assert(p0 && ocifs_test_str(p0, "a/d/"));
    string next = ocifs_list_next(list);
    ocifs_test_assert(next && ocifs_test_str(next, "a/d/"));
    destruct_value(list, true);
    return true;
}

static boolean ocifs_list_last_page_test(heap h)
{
    char json[] = "{\"objects\": [{\"name\": \"x\"}], \"prefixes\": []}";
    tuple list = ocifs_test_list(h, json, sizeof(json) - 1);
    ocifs_test_assert(list);
    ocifs_test_assert(!ocifs_list_next(list));
    vector prefixes = get(list, sym(prefixes));
    ocifs_test_assert(prefixes && is_vector(prefixes) && !vector_length(prefixes));
    destruct_value(list, true);
    return true;
}

static boolean ocifs_list_escape_test(heap h)
{
    char json[] = "{\"objects\": [{\"name\": \"say \\\"hi\\\".txt\"}, "
                  "{\"name\": \"a\\\\b\"}], \"prefixes\": []}";
    tuple list = ocifs_test_list(h, json, sizeof(json) - 1);
    ocifs_test_assert(list);
    vector objs = get(list, sym(objects));
    ocifs_test_assert(objs && is_vector(objs));
    string n0 = get_string(vector_get(objs, 0), sym(name));
    ocifs_test_assert(n0 && ocifs_test_str(n0, "say \"hi\".txt"));
    string n1 = get_string(vector_get(objs, 1), sym(name));
    ocifs_test_assert(n1 && ocifs_test_str(n1, "a\\b"));
    destruct_value(list, true);
    return true;
}

static boolean ocifs_list_malformed_test(heap h)
{
    char truncated[] = "{\"objects\": [{\"name\": \"x\"";
    char bad_sep[] = "{\"objects\" [], \"prefixes\": []}";
    ocifs_test_assert(!ocifs_test_list(h, truncated, sizeof(truncated) - 1));
    ocifs_test_assert(!ocifs_test_list(h, bad_sep, sizeof(bad_sep) - 1));
    return true;
}

/* Entries that are not of the expected type are refused. */
static boolean ocifs_list_shape_test(heap h)
{
    char names[] = "{\"objects\": [\"x\"], \"prefixes\": [{\"name\": \"y\"}]}";
    tuple list = ocifs_test_list(h, names, sizeof(names) - 1);
    ocifs_test_assert(list);
    vector objs = get(list, sym(objects));
    ocifs_test_assert(objs && vector_length(objs) == 1);
    ocifs_test_assert(!ocifs_list_entry_name(vector_get(objs, 0), false));
    string n = ocifs_list_entry_name(vector_get(objs, 0), true);
    ocifs_test_assert(n && ocifs_test_str(n, "x"));
    vector prefixes = get(list, sym(prefixes));
    ocifs_test_assert(prefixes && !ocifs_list_entry_name(vector_get(prefixes, 0), true));
    destruct_value(list, true);
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    ocifs_list_shape_test,
    ocifs_encode_test,
    ocifs_slash_test,
    ocifs_dot_test,
    ocifs_overflow_test,
    ocifs_query_test,
    ocifs_rename_test,
    ocifs_namespace_test,
    ocifs_length_test,
    ocifs_last_modified_test,
    ocifs_last_modified_day_test,
    ocifs_ns_backoff_test,
    ocifs_label_test,
    ocifs_list_test,
    ocifs_list_last_page_test,
    ocifs_list_escape_test,
    ocifs_list_malformed_test,
    ocifs_overlay_test,
    NULL
};

int main(int argc, char **argv)
{
    heap h = init_process_runtime();

    boolean failure = false;

    for (int i = 0; TESTS[i]; ++i) {
        failure |= !TESTS[i](h);
    }

    if (failure) {
        msg_err("OCI Object Storage filesystem util test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
