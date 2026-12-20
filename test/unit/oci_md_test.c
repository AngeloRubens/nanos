#include <runtime.h>
#include <string.h>

#include "../test_utils.h"
#include "../../klib/oci.h"

#define md_test_assert(expr) do {                                       \
    if (!(expr)) {                                                      \
        msg_err("%s: %s -- failed at line %d", func_ss, #expr, __LINE__); \
        return false;                                                   \
    }                                                                   \
} while (0)

#define OCI_MD_JSON_FULL \
    "{\"availabilityDomain\": \"Uocm:PHX-AD-1\", " \
    "\"canonicalRegionName\": \"us-phoenix-1\", " \
    "\"compartmentId\": \"ocid1.compartment.oc1..example\", " \
    "\"displayName\": \"example-instance\", " \
    "\"hostname\": \"example-host\", " \
    "\"id\": \"ocid1.instance.oc1..example\", " \
    "\"region\": \"phx\"}"

#define OCI_MD_JSON_UNKNOWN_KEYS \
    "{\"availabilityDomain\": \"Uocm:PHX-AD-1\", " \
    "\"canonicalRegionName\": \"us-phoenix-1\", " \
    "\"compartmentId\": \"ocid1.compartment.oc1..example\", " \
    "\"displayName\": \"example-instance\", " \
    "\"hostname\": \"example-host\", " \
    "\"id\": \"ocid1.instance.oc1..example\", " \
    "\"region\": \"phx\", " \
    "\"regionInfo\": {\"realmKey\": \"oc1\", \"realmDomainComponent\": \"oraclecloud.com\", " \
    "\"regionKey\": \"PHX\", \"regionIdentifier\": \"us-phoenix-1\"}, " \
    "\"shape\": \"VM.Standard.E4.Flex\", " \
    "\"metadata\": {\"ssh_authorized_keys\": \"ssh-ed25519 AAAAexample\"}, " \
    "\"unknownFlag\": true, " \
    "\"unknownCount\": 3, " \
    "\"unknownNull\": null, " \
    "\"unknownList\": [1, {\"a\": \"b\"}]}"

static boolean oci_str_equals(struct oci_str *s, const char *expected)
{
    return s->len == strlen(expected) && memcmp(s->data, expected, s->len) == 0;
}

static boolean oci_md_parse_buf(heap h, char *json, bytes len, struct oci_md *md)
{
    buffer b = alloca_wrap_buffer(json, len);
    return oci_instance_md_parse(h, b, md);
}

static void oci_md_build_region_json(char *json, bytes size, bytes region_len)
{
    char region[OCI_FIELD_MAX + 2];
    memset(region, 'a', region_len);
    region[region_len] = 0;
    snprintf(json, size, "{\"id\": \"ocid1.instance.oc1..example\", \"region\": \"%s\"}",
             region);
}

static boolean oci_md_full_test(heap h)
{
    struct oci_md md;
    char json[] = OCI_MD_JSON_FULL;
    md_test_assert(oci_md_parse_buf(h, json, sizeof(json) - 1, &md));
    md_test_assert(oci_str_equals(&md.region, "phx"));
    md_test_assert(oci_str_equals(&md.canonical_region, "us-phoenix-1"));
    md_test_assert(oci_str_equals(&md.compartment_id, "ocid1.compartment.oc1..example"));
    md_test_assert(oci_str_equals(&md.id, "ocid1.instance.oc1..example"));
    md_test_assert(oci_str_equals(&md.availability_domain, "Uocm:PHX-AD-1"));
    md_test_assert(oci_str_equals(&md.hostname, "example-host"));
    return true;
}

static boolean oci_md_missing_id_test(heap h)
{
    struct oci_md md;
    char json[] = "{\"region\": \"phx\", \"hostname\": \"example-host\"}";
    md_test_assert(!oci_md_parse_buf(h, json, sizeof(json) - 1, &md));
    return true;
}

static boolean oci_md_long_field_test(heap h)
{
    struct oci_md md;
    char json[OCI_FIELD_MAX + 128];

    oci_md_build_region_json(json, sizeof(json), OCI_FIELD_MAX);
    md_test_assert(oci_md_parse_buf(h, json, strlen(json), &md));
    md_test_assert(md.region.len == OCI_FIELD_MAX);

    oci_md_build_region_json(json, sizeof(json), OCI_FIELD_MAX + 1);
    md_test_assert(!oci_md_parse_buf(h, json, strlen(json), &md));
    return true;
}

static boolean oci_md_malformed_json_test(heap h)
{
    struct oci_md md;
    char truncated[] = "{\"id\": \"ocid1.instance.oc1..example\"";
    char bad_separator[] = "{\"id\" \"ocid1.instance.oc1..example\"}";
    md_test_assert(!oci_md_parse_buf(h, truncated, sizeof(truncated) - 1, &md));
    md_test_assert(!oci_md_parse_buf(h, bad_separator, sizeof(bad_separator) - 1, &md));
    return true;
}

static boolean oci_md_unknown_keys_test(heap h)
{
    struct oci_md md;
    char json[] = OCI_MD_JSON_UNKNOWN_KEYS;
    md_test_assert(oci_md_parse_buf(h, json, sizeof(json) - 1, &md));
    md_test_assert(oci_str_equals(&md.region, "phx"));
    md_test_assert(oci_str_equals(&md.canonical_region, "us-phoenix-1"));
    md_test_assert(oci_str_equals(&md.compartment_id, "ocid1.compartment.oc1..example"));
    md_test_assert(oci_str_equals(&md.id, "ocid1.instance.oc1..example"));
    md_test_assert(oci_str_equals(&md.availability_domain, "Uocm:PHX-AD-1"));
    md_test_assert(oci_str_equals(&md.hostname, "example-host"));
    return true;
}

static boolean oci_md_shape_test(heap h)
{
    struct oci_md md;
    char arr[] = "[]";
    char str[] = "\"x\"";
    md_test_assert(!oci_md_parse_buf(h, arr, sizeof(arr) - 1, &md));
    md_test_assert(!oci_md_parse_buf(h, str, sizeof(str) - 1, &md));
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    oci_md_full_test,
    oci_md_shape_test,
    oci_md_missing_id_test,
    oci_md_long_field_test,
    oci_md_malformed_json_test,
    oci_md_unknown_keys_test,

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
        msg_err("OCI metadata test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
