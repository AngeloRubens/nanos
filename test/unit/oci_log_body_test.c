#include <runtime.h>
#include <string.h>

#include "../test_utils.h"
#include "../../klib/oci_log_body.h"

#define log_test_assert(expr) do {                                      \
    if (!(expr)) {                                                      \
        msg_err("oci_log_body_test: line %d", __LINE__); \
        return false;                                                   \
    }                                                                   \
} while (0)

#define OCI_LOG_TEST_SIZE       32768
#define OCI_LOG_TEST_MS1        1797674400123ull
#define OCI_LOG_TEST_MS2        1797674400456ull
#define OCI_LOG_TEST_SOURCE     "example-host"
#define OCI_LOG_TEST_TYPE       "nanos"
#define OCI_LOG_TEST_TIME1      "2026-12-19T10:00:00.123Z"
#define OCI_LOG_TEST_TIME2      "2026-12-19T10:00:00.456Z"
#define OCI_LOG_TEST_ID1        "01234567-89ab-4def-bedc-ba9876543210"
#define OCI_LOG_TEST_ID2        "11111111-1111-4111-9111-111111111111"
#define OCI_LOG_TEST_HEAD       "{\"specversion\":\"1.0\",\"logEntryBatches\":[{\"entries\":["
#define OCI_LOG_TEST_TAIL       "],\"source\":\"" OCI_LOG_TEST_SOURCE "\"," \
    "\"type\":\"" OCI_LOG_TEST_TYPE "\",\"defaultlogentrytime\":\"" OCI_LOG_TEST_TIME1 "\"}]}"
#define OCI_LOG_TEST_ONE_ENTRY  "{\"data\":\"hello\",\"id\":\"" OCI_LOG_TEST_ID1 "\"," \
    "\"time\":\"" OCI_LOG_TEST_TIME1 "\"}"
#define OCI_LOG_TEST_TWO_ENTRY  "{\"data\":\"two\",\"id\":\"" OCI_LOG_TEST_ID2 "\"," \
    "\"time\":\"" OCI_LOG_TEST_TIME2 "\"}"

static u8 oci_log_test_uuid1[UUID_LEN] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

static u8 oci_log_test_uuid2[UUID_LEN] = {
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
};

static char oci_log_test_big[10016];

static boolean oci_log_test_eq(char *s, bytes len, sstring want)
{
    return len == want.len && !memcmp(s, want.ptr, len);
}

static boolean oci_log_time_test(heap h)
{
    char out[OCI_LOG_TIME_LEN + 1];
    bytes n = oci_log_time(out, sizeof(out), OCI_LOG_TEST_MS1);
    log_test_assert(oci_log_test_eq(out, n, ss(OCI_LOG_TEST_TIME1)));
    n = oci_log_time(out, sizeof(out), 1);
    log_test_assert(oci_log_test_eq(out, n, ss("1970-01-01T00:00:00.001Z")));
    n = oci_log_time(out, OCI_LOG_TIME_LEN - 1, OCI_LOG_TEST_MS1);
    log_test_assert(n == 0);
    return true;
}

static boolean oci_log_uuid_test(heap h)
{
    char out[OCI_LOG_UUID_LEN + 1];
    bytes n = oci_log_uuid(out, sizeof(out), oci_log_test_uuid1);
    log_test_assert(oci_log_test_eq(out, n, ss(OCI_LOG_TEST_ID1)));
    log_test_assert(out[14] == '4');
    log_test_assert(out[19] == 'b');
    u8 low[UUID_LEN] = { 0 };
    n = oci_log_uuid(out, sizeof(out), low);
    log_test_assert(oci_log_test_eq(out, n, ss("00000000-0000-4000-8000-000000000000")));
    n = oci_log_uuid(out, OCI_LOG_UUID_LEN - 1, low);
    log_test_assert(n == 0);
    return true;
}

static boolean oci_log_truncate_test(heap h)
{
    memset(oci_log_test_big, 'x', sizeof(oci_log_test_big));
    log_test_assert(oci_log_truncate(isstring(oci_log_test_big, 10001)) == 10000);
    log_test_assert(oci_log_truncate(isstring(oci_log_test_big, 10000)) == 10000);
    log_test_assert(oci_log_truncate(isstring(oci_log_test_big, 5)) == 5);
    memset(oci_log_test_big, 'x', 9999);
    oci_log_test_big[9999] = 0xc3;
    oci_log_test_big[10000] = 0xa9;
    oci_log_test_big[10001] = 0xc3;
    oci_log_test_big[10002] = 0xa9;
    log_test_assert(oci_log_truncate(isstring(oci_log_test_big, 10003)) == 10001);
    return true;
}

/* The byte cap of a record must not split a 2-byte character at the code point limit. */
static boolean oci_log_record_utf8_test(heap h)
{
    log_test_assert(OCI_LOG_RECORD_MAX >= 4 * OCI_LOG_TEXT_MAX);
    memset(oci_log_test_big, 'x', 9999);
    oci_log_test_big[9999] = 0xc3;
    oci_log_test_big[10000] = 0xa9;
    bytes n = oci_log_truncate(isstring(oci_log_test_big, MIN(10001, OCI_LOG_RECORD_MAX)));
    log_test_assert(n == 10001);
    return true;
}

static boolean oci_log_escape_test(heap h)
{
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e = {
        .ms = OCI_LOG_TEST_MS1,
        .data = ss("a\"b\\c\x01\tend"),
    };
    runtime_memcpy(e.uuid, oci_log_test_uuid1, UUID_LEN);
    bytes len = 0;
    bytes n = oci_log_body_build(out, sizeof(out), &t, &e, 1, &len);
    sstring want = ss(OCI_LOG_TEST_HEAD "{\"data\":\"a\\\"b\\\\c\\u0001\\u0009end\"," \
                      "\"id\":\"" OCI_LOG_TEST_ID1 "\",\"time\":\"" OCI_LOG_TEST_TIME1 "\"}"
                      OCI_LOG_TEST_TAIL);
    log_test_assert(n == 1);
    log_test_assert(oci_log_test_eq(out, len, want));
    return true;
}

/* Bytes that are not valid UTF-8 are replaced, one U+FFFD each. */
static boolean oci_log_invalid_utf8_test(heap h)
{
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e = {
        .ms = OCI_LOG_TEST_MS1,
        /* valid; lone continuation; overlong; surrogate; above U+10FFFF; cut at the end */
        .data = ss("\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80|\x80|\xc0\xaf|\xed\xa0\x80|"
                   "\xf4\x90\x80\x80|\xe2\x82"),
    };
    runtime_memcpy(e.uuid, oci_log_test_uuid1, UUID_LEN);
    bytes len = 0;
    bytes n = oci_log_body_build(out, sizeof(out), &t, &e, 1, &len);
#define BAD "\xef\xbf\xbd"
    sstring want = ss(OCI_LOG_TEST_HEAD "{\"data\":\""
                      "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80|" BAD "|" BAD BAD "|" BAD BAD BAD "|"
                      BAD BAD BAD BAD "|" BAD BAD "\",\"id\":\"" OCI_LOG_TEST_ID1 "\",\"time\":\""
                      OCI_LOG_TEST_TIME1 "\"}" OCI_LOG_TEST_TAIL);
#undef BAD
    log_test_assert(n == 1);
    log_test_assert(oci_log_test_eq(out, len, want));
    memset(oci_log_test_big, 0x80, sizeof(oci_log_test_big));
    log_test_assert(oci_log_truncate(isstring(oci_log_test_big, 10001)) == 10000);

    /* A sequence cut at the end of a message must not be completed with the bytes after it. */
    e.data = isstring("\xe2\x82\xac", 2);
    n = oci_log_body_build(out, sizeof(out), &t, &e, 1, &len);
    log_test_assert(n == 1);
    log_test_assert(oci_log_test_eq(out, len, ss(OCI_LOG_TEST_HEAD "{\"data\":\""
        "\xef\xbf\xbd\xef\xbf\xbd\",\"id\":\"" OCI_LOG_TEST_ID1 "\",\"time\":\""
        OCI_LOG_TEST_TIME1 "\"}" OCI_LOG_TEST_TAIL)));
    return true;
}

static boolean oci_log_truncate_body_test(heap h)
{
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e = {
        .ms = OCI_LOG_TEST_MS1,
        .data = isstring(oci_log_test_big, 10001),
    };
    runtime_memcpy(e.uuid, oci_log_test_uuid1, UUID_LEN);
    memset(oci_log_test_big, 'x', sizeof(oci_log_test_big));
    bytes len = 0;
    bytes n = oci_log_body_build(out, sizeof(out), &t, &e, 1, &len);
    bytes at = strlen(OCI_LOG_TEST_HEAD) + 9;
    log_test_assert(n == 1);
    log_test_assert(out[at + 9999] == 'x');
    log_test_assert(!memcmp(out + at + 10000, "\",\"id\"", 6));
    return true;
}

static boolean oci_log_single_test(heap h)
{
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e = {
        .ms = OCI_LOG_TEST_MS1,
        .data = ss("hello"),
    };
    runtime_memcpy(e.uuid, oci_log_test_uuid1, UUID_LEN);
    bytes len = 0;
    bytes n = oci_log_body_build(out, sizeof(out), &t, &e, 1, &len);
    sstring want = ss(OCI_LOG_TEST_HEAD OCI_LOG_TEST_ONE_ENTRY OCI_LOG_TEST_TAIL);
    log_test_assert(n == 1);
    log_test_assert(oci_log_test_eq(out, len, want));
    return true;
}

static boolean oci_log_two_test(heap h)
{
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e[2] = {
        { .ms = OCI_LOG_TEST_MS1, .data = ss("hello") },
        { .ms = OCI_LOG_TEST_MS2, .data = ss("two") },
    };
    runtime_memcpy(e[0].uuid, oci_log_test_uuid1, UUID_LEN);
    runtime_memcpy(e[1].uuid, oci_log_test_uuid2, UUID_LEN);
    bytes len = 0;
    bytes n = oci_log_body_build(out, sizeof(out), &t, e, 2, &len);
    sstring want = ss(OCI_LOG_TEST_HEAD OCI_LOG_TEST_ONE_ENTRY "," OCI_LOG_TEST_TWO_ENTRY
                      OCI_LOG_TEST_TAIL);
    log_test_assert(n == 2);
    log_test_assert(oci_log_test_eq(out, len, want));
    return true;
}

static boolean oci_log_split_test(heap h)
{
    char full[OCI_LOG_TEST_SIZE];
    char out[OCI_LOG_TEST_SIZE];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e[2] = {
        { .ms = OCI_LOG_TEST_MS1, .data = ss("hello") },
        { .ms = OCI_LOG_TEST_MS2, .data = ss("two") },
    };
    runtime_memcpy(e[0].uuid, oci_log_test_uuid1, UUID_LEN);
    runtime_memcpy(e[1].uuid, oci_log_test_uuid2, UUID_LEN);
    bytes first_len = 0;
    bytes n = oci_log_body_build(full, sizeof(full), &t, e, 1, &first_len);
    log_test_assert(n == 1);
    bytes len = 0;
    n = oci_log_body_build(out, first_len, &t, e, 2, &len);
    log_test_assert(n == 1);
    log_test_assert(len == first_len);
    log_test_assert(!memcmp(out, full, len));
    n = oci_log_body_build(out, sizeof(out), &t, e + 1, 1, &len);
    sstring want = ss(OCI_LOG_TEST_HEAD OCI_LOG_TEST_TWO_ENTRY
                      "],\"source\":\"" OCI_LOG_TEST_SOURCE "\",\"type\":\"" OCI_LOG_TEST_TYPE
                      "\",\"defaultlogentrytime\":\"" OCI_LOG_TEST_TIME2 "\"}]}");
    log_test_assert(n == 1);
    log_test_assert(oci_log_test_eq(out, len, want));
    return true;
}

static boolean oci_log_small_buffer_test(heap h)
{
    char out[4096];
    struct oci_log_target t = { ss(OCI_LOG_TEST_SOURCE), ss(OCI_LOG_TEST_TYPE) };
    struct oci_log_entry e = {
        .ms = OCI_LOG_TEST_MS1,
        .data = ss("hello"),
    };
    runtime_memcpy(e.uuid, oci_log_test_uuid1, UUID_LEN);
    bytes full = strlen(OCI_LOG_TEST_HEAD OCI_LOG_TEST_ONE_ENTRY OCI_LOG_TEST_TAIL);
    memset(out, 0x5a, sizeof(out));
    bytes len = 99;
    bytes n = oci_log_body_build(out, full - 1, &t, &e, 1, &len);
    log_test_assert(n == 0);
    log_test_assert(len == 0);
    for (bytes i = full - 1; i < sizeof(out); i++)
        log_test_assert(out[i] == 0x5a);
    n = oci_log_body_build(out, full, &t, &e, 1, &len);
    log_test_assert(n == 1);
    log_test_assert(len == full);
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    oci_log_time_test,
    oci_log_uuid_test,
    oci_log_truncate_test,
    oci_log_record_utf8_test,
    oci_log_escape_test,
    oci_log_invalid_utf8_test,
    oci_log_truncate_body_test,
    oci_log_single_test,
    oci_log_two_test,
    oci_log_split_test,
    oci_log_small_buffer_test,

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
        msg_err("OCI logging body test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
