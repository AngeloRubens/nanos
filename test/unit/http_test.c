#include <runtime.h>
#include <http.h>
#include <stdlib.h>

closure_function(1, 1, void, parsed,
                 buffer, body,
                 value v)
{
    buffer content = get(v, sym(content));
    if (content)
        buffer_write(bound(body), buffer_ref(content, 0), buffer_length(content));
}

static boolean parse(heap h, sstring msg)
{
    buffer body = allocate_buffer(h, 16);
    buffer_handler parser = allocate_http_parser(h, false, closure(h, parsed, body));
    status s = apply(parser, alloca_wrap_sstring(msg));
    return is_ok(s) && !buffer_strcmp(body, "abc");
}

int main(int argc, char **argv)
{
    heap h = init_process_runtime();
    sstring msgs[] = {
        ss_static_init("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"),
        ss_static_init("HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc"),
        ss_static_init("HTTP/1.1 200 OK\r\nContent-Length:3\r\n\r\nabc"),
        ss_static_init("HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
        ss_static_init("HTTP/1.1 200 OK\r\nTransfer-Encoding:chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
    };
    for (int i = 0; i < _countof(msgs); i++) {
        if (!parse(h, msgs[i])) {
            msg_err("%s: message %d failed", func_ss, i);
            exit(EXIT_FAILURE);
        }
    }
    exit(EXIT_SUCCESS);
}
