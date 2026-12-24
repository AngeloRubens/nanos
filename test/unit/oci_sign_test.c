#include <runtime.h>
#include <string.h>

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
#define OCI_SIGN_TEST_DIGEST_CHANGED "y0OFEYHGam4WjrZAEZBRcxXBawS8sv0Xaeu0Ib7pIa8="
#define OCI_SIGN_TEST_POST_CHANGED_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): post /20160918/instances?limit=1\nhost: e" \
    "xample.oraclecloud.com\ncontent-length: 62\ncont" \
    "ent-type: application/json\nx-content-sha256: y0" \
    "OFEYHGam4WjrZAEZBRcxXBawS8sv0Xaeu0Ib7pIa8="
#define OCI_SIGN_TEST_JWT "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE" \
    "3OTgwMDAwMDAsImlhdCI6MTc5Nzk5NjQwMH0.c2ln"
#define OCI_SIGN_TEST_JWT_EXP 1798000000ull
#define OCI_SIGN_TEST_JWT_SUB_EXP "e30.eyJzdWIiOiJleHAiLCJleHAiOjE3OTgwMDAwMDB9.c2ln"
#define OCI_SIGN_TEST_JWT_BIG_EXP "e30.eyJleHAiOjE4NDQ2NzQ0MDczNzA5NTUxNjE2fQ.c2ln"
#define OCI_SIGN_TEST_JWT_STR_EXP "e30.eyJleHAiOiIxNzk4MDAwMDAwIn0.c2ln"
#define OCI_SIGN_TEST_JWT_SUB_ONLY "e30.eyJzdWIiOiJleHAifQ.c2ln"
#define OCI_SIGN_TEST_JWT_PRETTY "e30.ew0KCSJleHAiIDogMTc5ODAwMDAwMA0KfQ.c2ln"
#define OCI_SIGN_TEST_JWT_NESTED "e30.eyJ4Ijp7ImV4cCI6MX0sImV4cCI6Mn0.c2ln"
#define OCI_SIGN_TEST_JWT_FRAC "e30.eyJleHAiOjE3OTgwMDAwMDAuNX0.c2ln"
#define OCI_SIGN_TEST_JWT_EXPO "e30.eyJleHAiOjEuNzk4ZTl9.c2ln"
#define OCI_SIGN_TEST_JWT_EXPE "e30.eyJleHAiOjE3OThlNn0.c2ln"
#define OCI_SIGN_TEST_JWT_ESC_SUB "e30.eyJzdWIiOiJhXCIsXCJleHBcIjoxIiwiZXhwIjoyfQ.c2ln"
#define OCI_SIGN_TEST_JWT_ARR_EXP "e30.eyJhIjpbeyJleHAiOjF9XSwiZXhwIjoyfQ.c2ln"

#define OCI_SIGN_TEST_GET_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): get /20160918/instances?limit=1\nhost: ex" \
    "ample.oraclecloud.com"
#define OCI_SIGN_TEST_POST_STRING "date: Sat, 19 Dec 2026 10:00:00 GMT\n(request-ta" \
    "rget): post /20160918/instances?limit=1\nhost: e" \
    "xample.oraclecloud.com\ncontent-length: 59\ncont" \
    "ent-type: application/json\nx-content-sha256: b5" \
    "90gCgae9Dw1J8k+Yi6wTTP5sShUV7ZS9aAyFoj5vs="
#define OCI_SIGN_TEST_DIGEST "b590gCgae9Dw1J8k+Yi6wTTP5sShUV7ZS9aAyFoj5vs="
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

#define OCI_SIGN_TEST_AUTH_PREFIX "Signature version=\"1\",keyId=\"" OCI_SIGN_TEST_KEY_ID \
    "\",algorithm=\"rsa-sha256\",headers=\""
#define OCI_SIGN_TEST_GET_HEADERS "date (request-target) host"
#define OCI_SIGN_TEST_POST_HEADERS "date (request-target) host content-length conten" \
    "t-type x-content-sha256"
#define OCI_SIGN_TEST_GET_AUTH OCI_SIGN_TEST_AUTH_PREFIX OCI_SIGN_TEST_GET_HEADERS \
    "\",signature=\"" OCI_SIGN_TEST_GET_SIG "\""
#define OCI_SIGN_TEST_POST_AUTH OCI_SIGN_TEST_AUTH_PREFIX OCI_SIGN_TEST_POST_HEADERS \
    "\",signature=\"" OCI_SIGN_TEST_POST_SIG "\""

static boolean oci_sign_test_eq(buffer b, const char *expected)
{
    bytes n = strlen(expected);
    return buffer_length(b) == n && !memcmp(buffer_ref(b, 0), expected, n);
}

static boolean oci_sign_date_test(heap h)
{
    buffer b = allocate_buffer(h, 4096);
    sign_test_assert(oci_sign_date(b, OCI_SIGN_TEST_DATE_SECS));
    sign_test_assert(oci_sign_test_eq(b, OCI_SIGN_TEST_DATE));
    return true;
}

static boolean oci_sign_get_string_test(heap h)
{
    buffer msg = allocate_buffer(h, 4096), hdrs = allocate_buffer(h, 4096);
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

static boolean oci_sign_post_string_test(heap h)
{
    buffer msg = allocate_buffer(h, 4096), hdrs = allocate_buffer(h, 4096);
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

static boolean oci_sign_auth_test_check(heap h, const char *headers, const char *sig_b64,
                                        const char *expected)
{
    buffer auth = allocate_buffer(h, 4096), kid = allocate_buffer(h, 4096);
    buffer hdrs = allocate_buffer(h, 4096), sig = allocate_buffer(h, 4096);
    buffer_write(kid, OCI_SIGN_TEST_KEY_ID, strlen(OCI_SIGN_TEST_KEY_ID));
    buffer_write(hdrs, headers, strlen(headers));
    buffer_write(sig, sig_b64, strlen(sig_b64));
    sign_test_assert(oci_sign_authorization(auth, kid, hdrs, sig));
    sign_test_assert(oci_sign_test_eq(auth, expected));
    return true;
}

static boolean oci_sign_get_auth_test(heap h)
{
    return oci_sign_auth_test_check(h, OCI_SIGN_TEST_GET_HEADERS, OCI_SIGN_TEST_GET_SIG,
                                    OCI_SIGN_TEST_GET_AUTH);
}

static boolean oci_sign_post_auth_test(heap h)
{
    return oci_sign_auth_test_check(h, OCI_SIGN_TEST_POST_HEADERS, OCI_SIGN_TEST_POST_SIG,
                                    OCI_SIGN_TEST_POST_AUTH);
}

/* oci_sign_string() formats the digest and the content-length of a POST from the supplied
 * values. The digests are fixed vectors (sha256 of each body, base64), which are not computed
 * here: oci_sign_digest() needs the mbedtls build. */
static boolean oci_sign_body_test(heap h)
{
    struct { char *body; char *digest; const char *string; } cases[] = {
        { OCI_SIGN_TEST_BODY, OCI_SIGN_TEST_DIGEST, OCI_SIGN_TEST_POST_STRING },
        { OCI_SIGN_TEST_BODY_CHANGED, OCI_SIGN_TEST_DIGEST_CHANGED,
          OCI_SIGN_TEST_POST_CHANGED_STRING },
    };
    for (int i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        buffer msg = allocate_buffer(h, 4096), clen = allocate_buffer(h, 4096);
        bprintf(clen, "%d", (int)strlen(cases[i].body));
        struct oci_sign_req req = {
            .method = ss("POST"),
            .target = ss(OCI_SIGN_TEST_TARGET),
            .host = ss(OCI_SIGN_TEST_HOST),
            .date = ss(OCI_SIGN_TEST_DATE),
            .digest = isstring(cases[i].digest, strlen(cases[i].digest)),
            .content_type = ss("application/json"),
            .content_length = isstring(buffer_ref(clen, 0), buffer_length(clen)),
        };
        sign_test_assert(oci_sign_string(msg, &req));
        sign_test_assert(oci_sign_test_eq(msg, cases[i].string));
    }
    return true;
}

/* The signing string and the headers of a POST, from fixed inputs. The signature is a fixed
 * vector: oci_sign_rsa() needs the mbedtls build. */
static boolean oci_sign_post_chain_test(heap h)
{
    buffer msg = allocate_buffer(h, 4096), hdrs = allocate_buffer(h, 4096);
    buffer kid = allocate_buffer(h, 4096), sig = allocate_buffer(h, 4096);
    buffer auth = allocate_buffer(h, 4096), clen = allocate_buffer(h, 4096);
    bprintf(clen, "%d", (int)strlen(OCI_SIGN_TEST_BODY));
    sign_test_assert(oci_sign_test_eq(clen, "59"));
    struct oci_sign_req req = {
        .method = ss("POST"),
        .target = ss(OCI_SIGN_TEST_TARGET),
        .host = ss(OCI_SIGN_TEST_HOST),
        .date = ss(OCI_SIGN_TEST_DATE),
        .digest = ss(OCI_SIGN_TEST_DIGEST),
        .content_type = ss("application/json"),
        .content_length = isstring(buffer_ref(clen, 0), buffer_length(clen)),
    };
    sign_test_assert(oci_sign_string(msg, &req));
    sign_test_assert(oci_sign_headers(hdrs, &req));
    sign_test_assert(oci_sign_test_eq(msg, OCI_SIGN_TEST_POST_STRING));
    sign_test_assert(oci_sign_test_eq(hdrs, OCI_SIGN_TEST_POST_HEADERS));
    buffer_write(kid, OCI_SIGN_TEST_KEY_ID, strlen(OCI_SIGN_TEST_KEY_ID));
    buffer_write(sig, OCI_SIGN_TEST_POST_SIG, strlen(OCI_SIGN_TEST_POST_SIG));
    sign_test_assert(oci_sign_authorization(auth, kid, hdrs, sig));
    sign_test_assert(oci_sign_test_eq(auth, OCI_SIGN_TEST_POST_AUTH));
    return true;
}

static boolean oci_sign_base64_test(heap h)
{
    static const struct { const char *in; const char *out; } vectors[] = {
        { "", "" }, { "f", "Zg==" }, { "fo", "Zm8=" }, { "foo", "Zm9v" },
        { "foob", "Zm9vYg==" }, { "fooba", "Zm9vYmE=" }, { "foobar", "Zm9vYmFy" },
    };
    for (int i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        buffer b = allocate_buffer(h, 4096);
        sign_test_assert(oci_sign_base64(b, vectors[i].in, strlen(vectors[i].in)));
        sign_test_assert(oci_sign_test_eq(b, vectors[i].out));
    }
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

static boolean oci_jwt_exp_claim_test(heap h)
{
    u64 exp = 0;
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_SUB_EXP), &exp));
    sign_test_assert(exp == OCI_SIGN_TEST_JWT_EXP);
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_BIG_EXP), &exp));
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_STR_EXP), &exp));
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_SUB_ONLY), &exp));
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_PRETTY), &exp));
    sign_test_assert(exp == OCI_SIGN_TEST_JWT_EXP);
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_NESTED), &exp));
    sign_test_assert(exp == 2);
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_FRAC), &exp));
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_EXPO), &exp));
    sign_test_assert(!oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_EXPE), &exp));
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_ESC_SUB), &exp));
    sign_test_assert(exp == 2);
    sign_test_assert(oci_jwt_exp(h, ss(OCI_SIGN_TEST_JWT_ARR_EXP), &exp));
    sign_test_assert(exp == 2);
    return true;
}

static boolean oci_err_code_test(heap h)
{
    static const struct { const char *code; boolean valid; } vectors[] = {
        { "NotAuthenticated", true },
        { "a", true },
        { "Code429", true },
        { "0123456789012345678901234567890123456789012345678901234567890123", true },
        { "01234567890123456789012345678901234567890123456789012345678901234", false },
        { "", false },
        { "ocid1.tenancy.oc1..example", false },
        { "-----BEGIN", false },
        { "eyJ4.eyJ4.c2ln", false },
        { "Not Authenticated", false },
        { "Code\n", false },
    };
    for (int i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        buffer b = allocate_buffer(h, 128);
        buffer_write(b, vectors[i].code, strlen(vectors[i].code));
        sign_test_assert(oci_err_code_valid(b) == vectors[i].valid);
    }
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    oci_sign_date_test,
    oci_sign_get_string_test,
    oci_sign_post_string_test,
    oci_sign_get_auth_test,
    oci_sign_post_auth_test,
    oci_sign_body_test,
    oci_sign_post_chain_test,
    oci_sign_base64_test,
    oci_jwt_exp_test,
    oci_jwt_exp_claim_test,
    oci_err_code_test,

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
