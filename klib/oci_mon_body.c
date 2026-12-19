#include <runtime.h>

#include "oci_mon_body.h"

#define OCI_MON_TAIL    "],\"batchAtomicity\":\"NON_ATOMIC\"}"

struct oci_mon_out {
    char *p;
    bytes size;
    bytes len;
    boolean ok;
};

static const char oci_mon_hex[] = "0123456789abcdef";

static void oci_mon_put(struct oci_mon_out *o, sstring s)
{
    if (!o->ok || o->size - o->len < s.len) {
        o->ok = false;
        return;
    }
    runtime_memcpy(o->p + o->len, s.ptr, s.len);
    o->len += s.len;
}

static void oci_mon_putc(struct oci_mon_out *o, char c)
{
    oci_mon_put(o, isstring(&c, 1));
}

static void oci_mon_put_num(struct oci_mon_out *o, u64 v, int width)
{
    char tmp[20];
    char *p = tmp + sizeof(tmp);
    int n = 0;
    do {
        *--p = (char)('0' + v % 10);
        v /= 10;
        n++;
    } while (v);
    for (; n < width; n++)
        *--p = '0';
    oci_mon_put(o, isstring(p, tmp + sizeof(tmp) - p));
}

static void oci_mon_put_str(struct oci_mon_out *o, sstring s)
{
    oci_mon_putc(o, '"');
    for (bytes i = 0; i < s.len; i++) {
        u8 c = s.ptr[i];
        if (c == '"' || c == '\\') {
            oci_mon_putc(o, '\\');
            oci_mon_putc(o, c);
        } else if (c < 0x20) {
            oci_mon_put(o, ss("\\u00"));
            oci_mon_putc(o, oci_mon_hex[c >> 4]);
            oci_mon_putc(o, oci_mon_hex[c & 0xf]);
        } else {
            oci_mon_putc(o, c);
        }
    }
    oci_mon_putc(o, '"');
}

static void oci_mon_put_stream(struct oci_mon_out *o, struct oci_mon_target *t,
                               struct oci_mon_stream *s, sstring time)
{
    oci_mon_put(o, ss("{\"namespace\":"));
    oci_mon_put_str(o, t->ns);
    oci_mon_put(o, ss(",\"compartmentId\":"));
    oci_mon_put_str(o, t->compartment);
    oci_mon_put(o, ss(",\"name\":"));
    oci_mon_put_str(o, s->name);
    oci_mon_put(o, ss(",\"dimensions\":{\"resourceId\":"));
    oci_mon_put_str(o, t->resource_id);
    oci_mon_put(o, ss(",\"hostname\":"));
    oci_mon_put_str(o, t->hostname);
    if (s->device.len) {
        oci_mon_put(o, ss(",\"device\":"));
        oci_mon_put_str(o, s->device);
    }
    oci_mon_put(o, ss("},\"metadata\":{\"unit\":"));
    oci_mon_put_str(o, s->unit);
    oci_mon_put(o, ss("},\"datapoints\":[{\"timestamp\":"));
    oci_mon_put_str(o, time);
    oci_mon_put(o, ss(",\"value\":"));
    oci_mon_put_num(o, s->value, 0);
    oci_mon_put(o, ss(",\"count\":1}]}"));
}

/* Days since the epoch to a proleptic Gregorian date, as in oci_sign_date(). */
bytes oci_mon_time_iso(char *dest, bytes size, u64 secs)
{
    u64 days = secs / 86400;
    u64 rem = secs % 86400;
    u64 z = days + 719468;
    u64 era = z / 146097;
    u64 doe = z - era * 146097;
    u64 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    u64 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    u64 mp = (5 * doy + 2) / 153;
    u64 d = doy - (153 * mp + 2) / 5 + 1;
    u64 m = mp < 10 ? mp + 3 : mp - 9;
    u64 y = yoe + era * 400 + (m <= 2);
    struct oci_mon_out o = { dest, size, 0, true };
    oci_mon_put_num(&o, y, 4);
    oci_mon_putc(&o, '-');
    oci_mon_put_num(&o, m, 2);
    oci_mon_putc(&o, '-');
    oci_mon_put_num(&o, d, 2);
    oci_mon_putc(&o, 'T');
    oci_mon_put_num(&o, rem / 3600, 2);
    oci_mon_putc(&o, ':');
    oci_mon_put_num(&o, rem % 3600 / 60, 2);
    oci_mon_putc(&o, ':');
    oci_mon_put_num(&o, rem % 60, 2);
    oci_mon_putc(&o, 'Z');
    return o.ok ? o.len : 0;
}

/* Returns the number of streams written, 0 if none fit. Streams that do not fit are left for
 * the caller, which sends them in another body. */
bytes oci_mon_body_build(char *dest, bytes size, struct oci_mon_target *t,
                         struct oci_mon_stream *s, bytes count, bytes *len)
{
    char time[OCI_MON_TIME_LEN];
    sstring tail = ss(OCI_MON_TAIL);
    bytes time_len = oci_mon_time_iso(time, sizeof(time), t->secs);
    bytes max = MIN(count, OCI_MON_STREAMS_MAX);
    bytes n;
    struct oci_mon_out o = { dest, 0, 0, true };
    *len = 0;
    if (!time_len || size < tail.len)
        return 0;
    o.size = size - tail.len;
    oci_mon_put(&o, ss("{\"metricData\":["));
    for (n = 0; n < max; n++) {
        bytes mark = o.len;
        if (n)
            oci_mon_putc(&o, ',');
        oci_mon_put_stream(&o, t, &s[n], isstring(time, time_len));
        if (!o.ok) {
            o.len = mark;
            o.ok = true;
            break;
        }
    }
    if (!n)
        return 0;
    o.size = size;
    oci_mon_put(&o, tail);
    if (!o.ok)
        return 0;
    *len = o.len;
    return n;
}
