#include <runtime.h>
#include <string.h>

#include "../test_utils.h"
#include "../../klib/oci_mon_body.h"

#define mon_test_assert(expr) do {                                      \
    if (!(expr)) {                                                      \
        msg_err("%s: %s -- failed at line %d", func_ss, #expr, __LINE__); \
        return false;                                                   \
    }                                                                   \
} while (0)

#define OCI_MON_TEST_SECS       1797674400ull
#define OCI_MON_TEST_NS         "nanos"
#define OCI_MON_TEST_COMPARTMENT "ocid1.compartment.oc1..example"
#define OCI_MON_TEST_RESOURCE   "ocid1.instance.oc1..example"
#define OCI_MON_TEST_HOST       "example-host"
#define OCI_MON_TEST_HEAD       "{\"metricData\":["
#define OCI_MON_TEST_TAIL       "],\"batchAtomicity\":\"NON_ATOMIC\"}"
#define OCI_MON_TEST_DIMS       "\"dimensions\":{\"resourceId\":\"" OCI_MON_TEST_RESOURCE "\"," \
    "\"hostname\":\"" OCI_MON_TEST_HOST "\""
#define OCI_MON_TEST_POINT      "\"datapoints\":[{\"timestamp\":\"2026-12-19T10:00:00Z\"," \
    "\"value\":"

#define OCI_MON_TEST_ONE \
    "{\"namespace\":\"" OCI_MON_TEST_NS "\"," \
    "\"compartmentId\":\"" OCI_MON_TEST_COMPARTMENT "\"," \
    "\"name\":\"mem_total\"," OCI_MON_TEST_DIMS "}," \
    "\"metadata\":{\"unit\":\"bytes\"}," OCI_MON_TEST_POINT "123,\"count\":1}]}"

#define OCI_MON_TEST_TWO_SECOND \
    "{\"namespace\":\"" OCI_MON_TEST_NS "\"," \
    "\"compartmentId\":\"" OCI_MON_TEST_COMPARTMENT "\"," \
    "\"name\":\"disk_percent_used\"," OCI_MON_TEST_DIMS ",\"device\":\"sda1\"}," \
    "\"metadata\":{\"unit\":\"percent\"}," OCI_MON_TEST_POINT "42,\"count\":1}]}"

#define OCI_MON_TEST_ESCAPED \
    "{\"namespace\":\"" OCI_MON_TEST_NS "\"," \
    "\"compartmentId\":\"" OCI_MON_TEST_COMPARTMENT "\"," \
    "\"name\":\"a\\\"b\\\\c\\u0001\"," \
    "\"dimensions\":{\"resourceId\":\"" OCI_MON_TEST_RESOURCE "\"," \
    "\"hostname\":\"ex\\\"ample\\u000a\"," \
    "\"device\":\"\\u001f\\\\\"}," \
    "\"metadata\":{\"unit\":\"bytes\"}," OCI_MON_TEST_POINT "7,\"count\":1}]}"

static struct oci_mon_target mon_target(void)
{
    struct oci_mon_target t = {
        .ns = ss(OCI_MON_TEST_NS),
        .compartment = ss(OCI_MON_TEST_COMPARTMENT),
        .resource_id = ss(OCI_MON_TEST_RESOURCE),
        .hostname = ss(OCI_MON_TEST_HOST),
        .secs = OCI_MON_TEST_SECS,
    };
    return t;
}

static boolean mon_test_eq(char *b, bytes len, const char *expected)
{
    bytes n = strlen(expected);
    return len == n && !runtime_memcmp(b, expected, n);
}

static boolean oci_mon_time_test(heap h)
{
    char buf[64];
    bytes len = oci_mon_time_iso(buf, sizeof(buf), OCI_MON_TEST_SECS);
    mon_test_assert(mon_test_eq(buf, len, "2026-12-19T10:00:00Z"));
    len = oci_mon_time_iso(buf, sizeof(buf), 0);
    mon_test_assert(mon_test_eq(buf, len, "1970-01-01T00:00:00Z"));
    len = oci_mon_time_iso(buf, OCI_MON_TIME_LEN - 1, OCI_MON_TEST_SECS);
    mon_test_assert(len == 0);
    return true;
}

static boolean oci_mon_single_test(heap h)
{
    static char out[4096];
    struct oci_mon_target t = mon_target();
    struct oci_mon_stream s[1] = {
        { .name = ss("mem_total"), .unit = ss("bytes"), .value = 123 },
    };
    bytes len = 0;
    bytes n = oci_mon_body_build(out, sizeof(out), &t, s, 1, &len);
    mon_test_assert(n == 1);
    mon_test_assert(mon_test_eq(out, len, OCI_MON_TEST_HEAD OCI_MON_TEST_ONE OCI_MON_TEST_TAIL));
    return true;
}

static boolean oci_mon_two_test(heap h)
{
    static char out[4096];
    struct oci_mon_target t = mon_target();
    struct oci_mon_stream s[2] = {
        { .name = ss("mem_total"), .unit = ss("bytes"), .value = 123 },
        { .name = ss("disk_percent_used"), .unit = ss("percent"), .device = ss("sda1"),
          .value = 42 },
    };
    bytes len = 0;
    bytes n = oci_mon_body_build(out, sizeof(out), &t, s, 2, &len);
    mon_test_assert(n == 2);
    mon_test_assert(mon_test_eq(out, len, OCI_MON_TEST_HEAD OCI_MON_TEST_ONE "," \
                                OCI_MON_TEST_TWO_SECOND OCI_MON_TEST_TAIL));
    return true;
}

static boolean oci_mon_escape_test(heap h)
{
    static char out[4096];
    struct oci_mon_target t = mon_target();
    t.hostname = ss("ex\"ample\n");
    struct oci_mon_stream s[1] = {
        { .name = ss("a\"b\\c\x01"), .unit = ss("bytes"), .device = ss("\x1f\\"), .value = 7 },
    };
    bytes len = 0;
    bytes n = oci_mon_body_build(out, sizeof(out), &t, s, 1, &len);
    mon_test_assert(n == 1);
    mon_test_assert(mon_test_eq(out, len,
                                OCI_MON_TEST_HEAD OCI_MON_TEST_ESCAPED OCI_MON_TEST_TAIL));
    return true;
}

static boolean oci_mon_split_test(heap h)
{
    static char out[32 * KB];
    static struct oci_mon_stream s[OCI_MON_STREAMS_MAX + 1];
    struct oci_mon_target t = mon_target();
    for (int i = 0; i < OCI_MON_STREAMS_MAX + 1; i++) {
        s[i].name = ss("mem_total");
        s[i].unit = ss("bytes");
        s[i].value = i;
    }
    bytes len = 0;
    bytes n = oci_mon_body_build(out, sizeof(out), &t, s, OCI_MON_STREAMS_MAX + 1, &len);
    mon_test_assert(n == OCI_MON_STREAMS_MAX);
    mon_test_assert(len > 0 && len <= sizeof(out));
    bytes rest = oci_mon_body_build(out, sizeof(out), &t, s + n, 1, &len);
    mon_test_assert(rest == 1);
    return true;
}

static boolean oci_mon_small_buffer_test(heap h)
{
    static char out[1024];
    struct oci_mon_target t = mon_target();
    struct oci_mon_stream s[1] = {
        { .name = ss("mem_total"), .unit = ss("bytes"), .value = 123 },
    };
    bytes len = 99;
    bytes full = strlen(OCI_MON_TEST_HEAD OCI_MON_TEST_ONE OCI_MON_TEST_TAIL);
    memset(out, 0x5a, sizeof(out));
    bytes n = oci_mon_body_build(out, full - 1, &t, s, 1, &len);
    mon_test_assert(n == 0);
    mon_test_assert(len == 0);
    for (bytes i = full - 1; i < sizeof(out); i++)
        mon_test_assert(out[i] == 0x5a);
    n = oci_mon_body_build(out, full, &t, s, 1, &len);
    mon_test_assert(n == 1);
    mon_test_assert(len == full);
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    oci_mon_time_test,
    oci_mon_single_test,
    oci_mon_two_test,
    oci_mon_escape_test,
    oci_mon_split_test,
    oci_mon_small_buffer_test,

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
        msg_err("OCI monitoring body test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
