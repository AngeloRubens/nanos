#include <runtime.h>
#include <string.h>
#include <http.h>

#include "../test_utils.h"
#include "../../klib/oci_sign.h"

#define auth_test_assert(expr) do {                                     \
    if (!(expr)) {                                                      \
        msg_err("%s: %s -- failed at line %d", func_ss, #expr, __LINE__); \
        return false;                                                   \
    }                                                                   \
} while (0)

#define AUTH_TEST_BODY "{\"compartmentId\": \"ocid1.compartment.oc1..examplesigntest\"}"
#define AUTH_TEST_DIGEST "b590gCgae9Dw1J8k+Yi6wTTP5sShUV7ZS9aAyFoj5vs="
#define AUTH_TEST_TARGET "/20160918/instances?limit=1"
#define AUTH_TEST_HOST "example.oraclecloud.com"
#define AUTH_TEST_DATE "Sat, 19 Dec 2026 10:00:00 GMT"

closure_function(1, 1, status, auth_test_sink,
                 buffer, out,
                 buffer b)
{
    buffer_write(bound(out), buffer_ref(b, 0), buffer_length(b));
    return STATUS_OK;
}

static tuple auth_test_req(heap h)
{
    tuple req = allocate_tuple();
    buffer url = allocate_buffer(h, 64);
    buffer_write(url, AUTH_TEST_TARGET, strlen(AUTH_TEST_TARGET));
    set(req, sym(url), url);
    return req;
}

static boolean auth_test_has(buffer b, const char *s)
{
    bytes n = strlen(s);
    for (bytes i = 0; i + n <= buffer_length(b); i++) {
        if (!memcmp(buffer_ref(b, i), s, n))
            return true;
    }
    return false;
}

/* Sets the headers the way oci_auth_sign() does: no Content-Length, which http_request()
 * writes itself. The tuple's Content-Length after the request is not a buffer we own. */
static boolean auth_test_post(heap h)
{
    buffer body = allocate_buffer(h, 4096);
    buffer_write(body, AUTH_TEST_BODY, strlen(AUTH_TEST_BODY));
    buffer clen = allocate_buffer(h, 4096);
    buffer sink = allocate_buffer(h, 4096);
    buffer msg = allocate_buffer(h, 4096);
    buffer date = allocate_buffer(h, 4096);
    buffer digest = allocate_buffer(h, 4096);
    buffer ctype = allocate_buffer(h, 4096);
    buffer_write(date, AUTH_TEST_DATE, strlen(AUTH_TEST_DATE));
    buffer_write(digest, AUTH_TEST_DIGEST, strlen(AUTH_TEST_DIGEST));
    buffer_write(ctype, "application/json", 16);
    bprintf(clen, "%d", (int)buffer_length(body));
    struct oci_sign_req sr = {
        .method = ss("POST"),
        .target = ss(AUTH_TEST_TARGET),
        .host = ss(AUTH_TEST_HOST),
        .date = isstring(buffer_ref(date, 0), buffer_length(date)),
        .digest = isstring(buffer_ref(digest, 0), buffer_length(digest)),
        .content_type = ss("application/json"),
        .content_length = isstring(buffer_ref(clen, 0), buffer_length(clen)),
    };
    auth_test_assert(oci_sign_string(msg, &sr));
    auth_test_assert(auth_test_has(msg, "\ncontent-length: 59\n"));

    tuple req = auth_test_req(h);
    set(req, sym_this("Date"), date);
    set(req, sym_this("x-content-sha256"), digest);
    set(req, sym_this("Content-Type"), ctype);
    buffer_handler out = closure(h, auth_test_sink, sink);
    auth_test_assert(is_ok(http_request(h, out, HTTP_REQUEST_METHOD_POST, req, body)));
    auth_test_assert(auth_test_has(sink, "Content-Length: 59\r\n"));
    auth_test_assert(get(req, sym_this("Date")) == date);
    auth_test_assert(get(req, sym(Content-Length)) != clen);
    deallocate_buffer(clen);
    return true;
}

/* http_request() replaces any Content-Length the caller set, so a heap buffer set by the
 * caller is not what the tuple holds afterwards. */
static boolean auth_test_overwrite(heap h)
{
    buffer body = allocate_buffer(h, 4096);
    buffer_write(body, AUTH_TEST_BODY, strlen(AUTH_TEST_BODY));
    buffer clen = allocate_buffer(h, 4096);
    buffer sink = allocate_buffer(h, 4096);
    bprintf(clen, "%d", (int)buffer_length(body));
    tuple req = auth_test_req(h);
    set(req, sym(Content-Length), clen);
    buffer_handler out = closure(h, auth_test_sink, sink);
    auth_test_assert(is_ok(http_request(h, out, HTTP_REQUEST_METHOD_POST, req, body)));
    auth_test_assert(get(req, sym(Content-Length)) != clen);
    auth_test_assert(auth_test_has(sink, "Content-Length: 59\r\n"));
    deallocate_buffer(clen);
    return true;
}

/* Without a body the signing string has no content-length, and http_request sends 0. */
static boolean auth_test_get(heap h)
{
    buffer sink = allocate_buffer(h, 4096);
    buffer msg = allocate_buffer(h, 4096);
    struct oci_sign_req sr = {
        .method = ss("GET"),
        .target = ss(AUTH_TEST_TARGET),
        .host = ss(AUTH_TEST_HOST),
        .date = ss(AUTH_TEST_DATE),
        .digest = sstring_null(),
        .content_type = sstring_null(),
        .content_length = sstring_null(),
    };
    auth_test_assert(oci_sign_string(msg, &sr));
    auth_test_assert(!auth_test_has(msg, "content-length"));
    tuple req = auth_test_req(h);
    buffer_handler out = closure(h, auth_test_sink, sink);
    auth_test_assert(is_ok(http_request(h, out, HTTP_REQUEST_METHOD_GET, req, 0)));
    auth_test_assert(auth_test_has(sink, "Content-Length: 0\r\n"));
    return true;
}

typedef boolean (*test_func)(heap h);

test_func TESTS[] = {
    auth_test_post,
    auth_test_overwrite,
    auth_test_get,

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
        msg_err("OCI auth test failed");
        exit(EXIT_FAILURE);
    }
    exit(EXIT_SUCCESS);
}
