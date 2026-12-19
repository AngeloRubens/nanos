#include <runtime.h>
#include <string.h>

#define _RUNTIME_H_ /* guard against double inclusion of runtime.h */

#include "../test_utils.h"
#include "../../klib/oci_sign.h"

#define sign_test_assert(expr) do {                                    \
    if (!(expr)) {                                                     \
        msg_err("%s: %s -- failed at line %d", func_ss, #expr, __LINE__); \
        return false;                                                   \
    }                                                                  \
} while (0)

#define OCI_SIGN_TEST_KEY_ID "ocid1.tenancy.oc1..examplesigntest/ocid1.user.oc" \
    "1..examplesigntest/AA:BB:CC:DD:EE:FF:00:11:22:33" \
    ":44:55:66:77:88:99"
#define OCI_SIGN_TEST_DATE "Sat, 19 Dec 2026 10:00:00 GMT"
#define OCI_SIGN_TEST_DATE_SECS 1797674400ull
#define OCI_SIGN_TEST_HOST "example.oraclecloud.com"
#define OCI_SIGN_TEST_TARGET "/20160918/instances?limit=1"
#define OCI_SIGN_TEST_BODY "{\"compartmentId\": \"ocid1.compartment.oc1..examplesigntest\"}"
#define OCI_SIGN_TEST_BODY_CHANGED "{\"compartmentId\": \"ocid1.compartment.oc1..exa" \
    "mplesignchanged\"}"
#define OCI_SIGN_TEST_JWT "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE" \
    "3OTgwMDAwMDAsImlhdCI6MTc5Nzk5NjQwMH0.c2ln"
#define OCI_SIGN_TEST_JWT_EXP 1798000000ull

#define OCI_SIGN_TEST_GET_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): get /20160918/instances?limit=1\nhost: ex" \
    "ample.oraclecloud.com"
#define OCI_SIGN_TEST_POST_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): post /20160918/instances?limit=1\nhost: e" \
    "xample.oraclecloud.com\ncontent-length: 59\ncont" \
    "ent-type: application/json\nx-content-sha256: b5" \
    "90gCgae9Dw1J8k+Yi6wTTP5sShUV7ZS9aAyFoj5vs="
#define OCI_SIGN_TEST_POST_CHANGED_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): post /20160918/instances?limit=1\nhost: e" \
    "xample.oraclecloud.com\ncontent-length: 62\ncont" \
    "ent-type: application/json\nx-content-sha256: y0" \
    "OFEYHGam4WjrZAEZBRcxXBawS8sv0Xaeu0Ib7pIa8="
#define OCI_SIGN_TEST_DIGEST "b590gCgae9Dw1J8k+Yi6wTTP5sShUV7ZS9aAyFoj5vs="
#define OCI_SIGN_TEST_DIGEST_CHANGED "y0OFEYHGam4WjrZAEZBRcxXBawS8sv0Xaeu0Ib7pIa8="
#define OCI_SIGN_TEST_GET_SIG "nHqvolHzySIF+nQbFRWjcXCK6pfNsMJxywMOzqNL2TdmtypS" \
    "5996wRjpSd6e3Fv5+mwipNAbZMaPNnBWd22gLlUkeWFIwNNd" \
    "EWs6B6uTLGrO721kd4EIDFuVQm6MfhjF1jWLqTHqMo0rCTNi" \
    "SAk/PYlV9t6cSRG/CRh+9fxjArxdq+DAJMs5rqWPmhuDKkkT" \
    "JLNnc9k8Fw4zZAgRBmRXqscbVhmZZo7WRU5PBUxK9r3q1ybM" \
    "kFxt5SHQtay7gkB4SHMT75qbF3rn0ljsjjVYvjSgdWOpKsSY" \
    "4PPn+COdM+7/xRY6QeAOMAq1qgIcc5wfMyEN/oum6wg37siX" \
    "zVNqlA=="
#define OCI_SIGN_TEST_POST_SIG "gswnUGlZcraww9yYPMtXm/N942Y+kJz1bvx1xgPb3rfyJURv" \
    "fTvrJk0CvrukM9Z8QVWThs3jWVykbNkpnHaYdwm4CJNIrP59" \
    "nT8y9t3SXEnTKK4clgEs/ktfLlK+oxDB76S1wdghWqsfcX3E" \
    "KY25CymcvJso8fHKj0++dKc7xo4f9ZREzZV7F4+SWBvpXX2y" \
    "qVi60jqAscJYeZV7V2GuzJMe6aZdclhFUSvJz59Q66O6Povd" \
    "Obijrgm+Bu3BGFHG+qEJm9YHa/JqIvgjiDqcKvOzqg8mHnmh" \
    "IKpy131A0wloYeX6BmvYv78qfTASeY7rikFOGjUvC6ze7BJW" \
    "8OpQ7g=="
#define OCI_SIGN_TEST_POST_CHANGED_SIG "jmLMYhWgyYRlAw0XIlmAqAY6Kbyy7sepVrisubX78gOTC1QH" \
    "wyaFqc7x1mTCF7JJa0yrkqEplcO5lm1UciScS/UfzleFzi9r" \
    "gnJzUbi9+LSzWJqKk4CzzX3yLZgrxr/L36U4Tr4rcDFNN9GP" \
    "FDJH0M8yOZtZ50DGt77enbObVFlfkBZKNybc/LOJm+oKFeea" \
    "FZ22tX0GEllEIywaW1XERu0V20Ctt9FRfALce3QJ8OZbMcuJ" \
    "AZDLH1vObxoiW9MtVbNZE9/ZQ4PMpFzK33UhDS6yI5C3eTeb" \
    "eDKhGMT6eaEVS8TKArUmNjxoPihPAABmvmHxi35nQebmx4AM" \
    "XtsUIQ=="

#define OCI_SIGN_TEST_AUTH_PREFIX "Signature version=\"1\",keyId=\"" OCI_SIGN_TEST_KEY_ID \
    "\",algorithm=\"rsa-sha256\",headers=\""
#define OCI_SIGN_TEST_GET_HEADERS "date (request-target) host"
#define OCI_SIGN_TEST_POST_HEADERS "date (request-target) host content-length conten" \
    "t-type x-content-sha256"
#define OCI_SIGN_TEST_GET_AUTH OCI_SIGN_TEST_AUTH_PREFIX OCI_SIGN_TEST_GET_HEADERS \
    "\",signature=\"" OCI_SIGN_TEST_GET_SIG "\""
#define OCI_SIGN_TEST_POST_AUTH OCI_SIGN_TEST_AUTH_PREFIX OCI_SIGN_TEST_POST_HEADERS \
    "\",signature=\"" OCI_SIGN_TEST_POST_SIG "\""

static const char oci_sign_test_key[] =
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEoQIBAAKCAQEA7OnzS6LSA+bP48qn8hH7j9PR1MyKXuaueqsyEpxXalX+pjEB\n"
    "ieGNRYTxNoH7vzdexwjRyBTQ9HVSWIFZe4A0S21FE25Zv0fuzj8YukusR4GQYyzf\n"
    "BwtVfMSm0bIUJBpGoEIWFelnkIYtKeKoCSklAS2NBHdQLFmyyQ//Z0HBjauU+zto\n"
    "nCx2xqjuyzuQ6wy6bilhbBUtgbNTgVUWDrzYFFl8+Aoi2KvLRTfZR0qOHjpjRNQ3\n"
    "rpLkgIiTXbRq9eIi0caBeEJee9f4QfXVyD84hWdjD6HVw1CDIODfpfcASQ6WUq9u\n"
    "lKJQBjSNXNz73bDtQFal7WznIJheUU/wOUXsVQIDAQABAoH/FqOG2dSdiNTflvMX\n"
    "NczqZ7Lax0bEY/fWl/6w/mIhmX415Xw7H+0dJcUhWp2MbC/QHFrJniDQ4FJorTJZ\n"
    "vjXSo4hzdOficrVxuOTc25smsKUUbizNSQm0hR/5tHheFYbfCXFaL6rgeD+ceYVZ\n"
    "1SdzcANzxthKk1qpmcXfWvBkKvEslFSFoS1hvJPuQj8q3Q8NB6h39qxHbwfEbomW\n"
    "2B0cgQdOiha6MdWbGZPSHf1dasBPiHIV3/nyp4AbLxDA0+yisXezY7jh2+Z0Wbc9\n"
    "MFlYX/nmW1z4BVZS3apP6OSUFhDA6z0i1MBqifh3wgmRDI1Arr24viLwHqSVzwfn\n"
    "sDWBAoGBAPYNZCYHEoOYsM3chmOrOY7ROaxNCoKhhP5O/SuVcrtYroV0O7nJoWsG\n"
    "wlJnOy+bSvfptmXL3iktaK34Aez6QsNm+TqUgbuvnUhmr5BSNCjkFOgLedMpQ2l8\n"
    "UIPvNHveMw4bpGM2MzK6pqq/sMXPh+if/XQrZVIyoV31hyBrj1tBAoGBAPZ9+j6L\n"
    "2IXQA7/O0Bxl9ck1AiIdwQG9vieqBMCwuNhy42cCeghMBUsIaS3Tgkg7kS3bPn5+\n"
    "pMHnJFcpw23aLQfy7ZZKGzMZTz4wswWJ25zjJJVf+ZRihkwJEFYVgrBu+Lou+72z\n"
    "tyMrNpueqzy1hWaO+Omkgel0lFk781dL13AVAoGAbq/zf4/q6jxEPTeZVTjvuamx\n"
    "kitOMRnMJEMQbQzcAh+Q0wRI4fksnmL6A+vgmjf377K5lO2zUT7WOny5EQw8AH9Q\n"
    "WuP3wKDt1mYrUHdKc6K3LPQMp8uGQevkpJV1PMvml9AjkWYOfiGtXF7DfRkxAJsI\n"
    "f7wN5n5UTVpooVMBuIECgYAporHoarrSL4bSmV5xzY8sw3VuydPWNXSvQnq3CaLP\n"
    "fOiId9ShHiYuvGb3xKhXByjItCXkPAQcdKygxH8sSRQeKZyULERX50iJWrSClPyx\n"
    "jXSafrGrrNC+ezF1OQDwSG5fFJyVOIwQtrXsp2qJQKgd4LyOyqjfBEAiqou6DSeA\n"
    "2QKBgQCeBfy92GQYHzkCMZaX+dsyFFTnnxP6ORg1yXl78c2WtimuwcBc+XV5OWiR\n"
    "2bai9xDvjFa0Fimss4fDy2zyCFNPUGi2fxk3st7Da14gB41z7GD2VRTQbDu64GIP\n"
    "jNeBe0UCh8CDPyNmlJoL9UE5o67K4SkcVx6owqer33Y60MCp8A==\n"
    "-----END RSA PRIVATE KEY-----\n";

static boolean oci_sign_test_eq(buffer b, const char *expected)
{
    bytes n = strlen(expected);
    return buffer_length(b) == n && !memcmp(buffer_ref(b, 0), expected, n);
}

static boolean oci_sign_test_key_load(mbedtls_pk_context *pk)
{
    mbedtls_pk_init(pk);
    return mbedtls_pk_parse_key(pk, (const unsigned char *)oci_sign_test_key,
                                sizeof(oci_sign_test_key), 0, 0) == 0;
}

static boolean oci_sign_test_sig(mbedtls_pk_context *pk, buffer msg, buffer sig)
{
    return oci_sign_rsa(sig, pk, msg, 0, 0);
}

static boolean oci_sign_date_test(heap h)
{
    buffer b = allocate_buffer(h, 64);
    sign_test_assert(oci_sign_date(b, OCI_SIGN_TEST_DATE_SECS));
    sign_test_assert(oci_sign_test_eq(b, OCI_SIGN_TEST_DATE));
    return true;
}

static boolean oci_sign_get_string_test(heap h)
{
    buffer msg = allocate_buffer(h, 256), hdrs = allocate_buffer(h, 128);
    struct oci_sign_req req = {
        .method = ss("GET"),
        .target = ss(OCI_SIGN_TEST_TARGET),
        .host = ss(OCI_SIGN_TEST_HOST),
        .date = ss(OCI_SIGN_TEST_DATE),
        .digest = sstring_null(),
        .content_type = sstring_null(),
        .content_length = sstring_null(),
    };
    sign_test_assert(oci_sign_string(msg, &req));
    sign_test_assert(oci_sign_test_eq(msg, OCI_SIGN_TEST_GET_STRING));
    sign_test_assert(oci_sign_headers(hdrs, &req));
    sign_test_assert(oci_sign_test_eq(hdrs, OCI_SIGN_TEST_GET_HEADERS));
    return true;
}

static boolean oci_sign_digest_test(heap h)
{
    buffer body = allocate_buffer(h, 128), changed = allocate_buffer(h, 128);
    buffer digest = allocate_buffer(h, 64), digest2 = allocate_buffer(h, 64);
    buffer_write(body, OCI_SIGN_TEST_BODY, strlen(OCI_SIGN_TEST_BODY));
    buffer_write(changed, OCI_SIGN_TEST_BODY_CHANGED, strlen(OCI_SIGN_TEST_BODY_CHANGED));
    sign_test_assert(oci_sign_digest(digest, body));
    sign_test_assert(oci_sign_test_eq(digest, OCI_SIGN_TEST_DIGEST));
    sign_test_assert(oci_sign_digest(digest2, changed));
    sign_test_assert(oci_sign_test_eq(digest2, OCI_SIGN_TEST_DIGEST_CHANGED));
    return true;
}

static boolean oci_sign_post_string_test(heap h)
{
    buffer msg = allocate_buffer(h, 512), hdrs = allocate_buffer(h, 128);
    struct oci_sign_req req = {
        .method = ss("POST"),
        .target = ss(OCI_SIGN_TEST_TARGET),
        .host = ss(OCI_SIGN_TEST_HOST),
        .date = ss(OCI_SIGN_TEST_DATE),
        .digest = ss(OCI_SIGN_TEST_DIGEST),
        .content_type = ss("application/json"),
        .content_length = ss("59"),
    };
    sign_test_assert(oci_sign_string(msg, &req));
    sign_test_assert(oci_sign_test_eq(msg, OCI_SIGN_TEST_POST_STRING));
    sign_test_assert(oci_sign_headers(hdrs, &req));
    sign_test_assert(oci_sign_test_eq(hdrs, OCI_SIGN_TEST_POST_HEADERS));
    return true;
}

static boolean oci_sign_get_sig_test(heap h)
{
    mbedtls_pk_context pk;
    sign_test_assert(oci_sign_test_key_load(&pk));
    buffer msg = allocate_buffer(h, 256), sig = allocate_buffer(h, 1024);
    buffer hdrs = allocate_buffer(h, 128), auth = allocate_buffer(h, 2048);
    buffer kid = allocate_buffer(h, 256);
    buffer_write(msg, OCI_SIGN_TEST_GET_STRING, strlen(OCI_SIGN_TEST_GET_STRING));
    buffer_write(kid, OCI_SIGN_TEST_KEY_ID, strlen(OCI_SIGN_TEST_KEY_ID));
    buffer_write(hdrs, OCI_SIGN_TEST_GET_HEADERS, strlen(OCI_SIGN_TEST_GET_HEADERS));
    sign_test_assert(oci_sign_test_sig(&pk, msg, sig));
    sign_test_assert(oci_sign_test_eq(sig, OCI_SIGN_TEST_GET_SIG));
    sign_test_assert(oci_sign_authorization(auth, kid, hdrs, sig));
    sign_test_assert(oci_sign_test_eq(auth, OCI_SIGN_TEST_GET_AUTH));
    mbedtls_pk_free(&pk);
    return true;
}

static boolean oci_sign_post_sig_test(heap h)
{
    mbedtls_pk_context pk;
    sign_test_assert(oci_sign_test_key_load(&pk));
    buffer msg = allocate_buffer(h, 512), sig = allocate_buffer(h, 1024);
    buffer changed = allocate_buffer(h, 512), sig2 = allocate_buffer(h, 1024);
    buffer_write(msg, OCI_SIGN_TEST_POST_STRING, strlen(OCI_SIGN_TEST_POST_STRING));
    buffer_write(changed, OCI_SIGN_TEST_POST_CHANGED_STRING,
                 strlen(OCI_SIGN_TEST_POST_CHANGED_STRING));
    sign_test_assert(oci_sign_test_sig(&pk, msg, sig));
    sign_test_assert(oci_sign_test_eq(sig, OCI_SIGN_TEST_POST_SIG));
    buffer hdrs = allocate_buffer(h, 128), auth = allocate_buffer(h, 2048);
    buffer kid = allocate_buffer(h, 256);
    buffer_write(kid, OCI_SIGN_TEST_KEY_ID, strlen(OCI_SIGN_TEST_KEY_ID));
    buffer_write(hdrs, OCI_SIGN_TEST_POST_HEADERS, strlen(OCI_SIGN_TEST_POST_HEADERS));
    sign_test_assert(oci_sign_authorization(auth, kid, hdrs, sig));
    sign_test_assert(oci_sign_test_eq(auth, OCI_SIGN_TEST_POST_AUTH));
    sign_test_assert(oci_sign_test_sig(&pk, changed, sig2));
    sign_test_assert(oci_sign_test_eq(sig2, OCI_SIGN_TEST_POST_CHANGED_SIG));
    sign_test_assert(!oci_sign_test_eq(sig, OCI_SIGN_TEST_POST_CHANGED_SIG));
    mbedtls_pk_free(&pk);
    return true;
}

static boolean oci_jwt_exp_test(heap h)
{
    u64 exp = 0;
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT), &exp));
    sign_test_assert(exp == OCI_SIGN_TEST_JWT_EXP);
    sign_test_assert(!oci_jwt_exp(h, ss("no-dots"), &exp));
    sign_test_assert(!oci_jwt_exp(h, ss("one.dot"), &exp));
    return true;
}

static char oci_sign_test_pool[1 << 20];
static bytes oci_sign_test_used;

void *mbedtls_calloc(size_t n, size_t s)
{
    bytes size = (n * s + 15) & ~15ull;
    if (size > sizeof(oci_sign_test_pool) - oci_sign_test_used)
        return 0;
    void *p = oci_sign_test_pool + oci_sign_test_used;
    oci_sign_test_used += size;
    runtime_memset(p, 0, size);
    return p;
}

void mbedtls_free(void *p)
{
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    oci_sign_date_test,
    oci_sign_get_string_test,
    oci_sign_digest_test,
    oci_sign_post_string_test,
    oci_sign_get_sig_test,
    oci_sign_post_sig_test,
    oci_jwt_exp_test,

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
        msg_err("OCI signing test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
