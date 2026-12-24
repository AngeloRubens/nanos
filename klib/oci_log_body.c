#include <runtime.h>

#include "oci_log_body.h"
#include "oci_mon_body.h"

#define OCI_LOG_HEAD    "{\"specversion\":\"1.0\",\"logEntryBatches\":[{\"entries\":["
/* U+FFFD, written in place of each byte that is not part of valid UTF-8 */
#define OCI_LOG_INVALID "\xef\xbf\xbd"

struct oci_log_out {
    char *p;
    bytes size;
    bytes len;
    boolean ok;
};

static const char oci_log_hex[] = "0123456789abcdef";

/* A NULL p only counts the bytes, so the caller can size the tail before writing it. */
static void oci_log_put(struct oci_log_out *o, sstring s)
{
    if (!o->ok || o->size - o->len < s.len) {
        o->ok = false;
        return;
    }
    if (o->p)
        runtime_memcpy(o->p + o->len, s.ptr, s.len);
    o->len += s.len;
}

static void oci_log_putc(struct oci_log_out *o, char c)
{
    oci_log_put(o, isstring(&c, 1));
}

static void oci_log_put_num(struct oci_log_out *o, u64 v, int width)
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
    oci_log_put(o, isstring(p, tmp + sizeof(tmp) - p));
}

/* Returns the length of the UTF-8 sequence at p, 0 if it is not valid. */
static bytes oci_log_utf8_len(const u8 *p, bytes len)
{
    u8 c = p[0];
    u8 min = 0x80, max = 0xbf;  /* bounds of the second byte */
    bytes n;
    if (c < 0x80)
        return 1;
    if (c >= 0xc2 && c <= 0xdf) {
        n = 2;
    } else if (c >= 0xe0 && c <= 0xef) {
        n = 3;
        if (c == 0xe0)
            min = 0xa0;
        else if (c == 0xed)
            max = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        n = 4;
        if (c == 0xf0)
            min = 0x90;
        else if (c == 0xf4)
            max = 0x8f;
    } else {
        return 0;
    }
    if (len < n || p[1] < min || p[1] > max)
        return 0;
    for (bytes i = 2; i < n; i++)
        if ((p[i] & 0xc0) != 0x80)
            return 0;
    return n;
}

/* Keeps at most OCI_LOG_TEXT_MAX code points, never cutting a UTF-8 sequence. An invalid byte
 * counts as one code point. */
bytes oci_log_truncate(sstring s)
{
    bytes i = 0;
    for (bytes chars = 0; i < s.len && chars < OCI_LOG_TEXT_MAX; chars++) {
        bytes n = oci_log_utf8_len((const u8 *)s.ptr + i, s.len - i);
        i += n ? n : 1;
    }
    return i;
}

static void oci_log_put_str(struct oci_log_out *o, sstring s)
{
    oci_log_putc(o, '"');
    for (bytes i = 0; i < s.len; i++) {
        u8 c = s.ptr[i];
        if (c == '"' || c == '\\') {
            oci_log_putc(o, '\\');
            oci_log_putc(o, c);
        } else if (c < 0x20) {
            oci_log_put(o, ss("\\u00"));
            oci_log_putc(o, oci_log_hex[c >> 4]);
            oci_log_putc(o, oci_log_hex[c & 0xf]);
        } else if (c < 0x80) {
            oci_log_putc(o, c);
        } else {
            bytes n = oci_log_utf8_len((const u8 *)s.ptr + i, s.len - i);
            if (!n) {
                oci_log_put(o, ss(OCI_LOG_INVALID));
                continue;
            }
            oci_log_put(o, isstring(s.ptr + i, n));
            i += n - 1;
        }
    }
    oci_log_putc(o, '"');
}

bytes oci_log_time(char *dest, bytes size, u64 ms)
{
    char sec[OCI_MON_TIME_LEN];
    bytes n = oci_mon_time_iso(sec, sizeof(sec), ms / 1000);
    struct oci_log_out o = { dest, size, 0, true };
    if (!n)
        return 0;
    oci_log_put(&o, isstring(sec, n - 1));
    oci_log_putc(&o, '.');
    oci_log_put_num(&o, ms % 1000, 3);
    oci_log_putc(&o, 'Z');
    return o.ok ? o.len : 0;
}

bytes oci_log_uuid(char *dest, bytes size, u8 *uuid)
{
    u8 b[UUID_LEN];
    struct oci_log_out o = { dest, size, 0, true };
    runtime_memcpy(b, uuid, UUID_LEN);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    for (int i = 0; i < UUID_LEN; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            oci_log_putc(&o, '-');
        oci_log_putc(&o, oci_log_hex[b[i] >> 4]);
        oci_log_putc(&o, oci_log_hex[b[i] & 0xf]);
    }
    return o.ok ? o.len : 0;
}

static void oci_log_put_entry(struct oci_log_out *o, struct oci_log_entry *e)
{
    char id[OCI_LOG_UUID_LEN];
    char time[OCI_LOG_TIME_LEN];
    bytes id_len = oci_log_uuid(id, sizeof(id), e->uuid);
    bytes time_len = oci_log_time(time, sizeof(time), e->ms);
    if (!id_len || !time_len) {
        o->ok = false;
        return;
    }
    oci_log_put(o, ss("{\"data\":"));
    oci_log_put_str(o, isstring(e->data.ptr, oci_log_truncate(e->data)));
    oci_log_put(o, ss(",\"id\":"));
    oci_log_put_str(o, isstring(id, id_len));
    oci_log_put(o, ss(",\"time\":"));
    oci_log_put_str(o, isstring(time, time_len));
    oci_log_putc(o, '}');
}

static void oci_log_put_tail(struct oci_log_out *o, struct oci_log_target *t, u64 ms)
{
    char time[OCI_LOG_TIME_LEN];
    bytes time_len = oci_log_time(time, sizeof(time), ms);
    if (!time_len) {
        o->ok = false;
        return;
    }
    oci_log_put(o, ss("],\"source\":"));
    oci_log_put_str(o, t->source);
    oci_log_put(o, ss(",\"type\":"));
    oci_log_put_str(o, t->type);
    oci_log_put(o, ss(",\"defaultlogentrytime\":"));
    oci_log_put_str(o, isstring(time, time_len));
    oci_log_put(o, ss("}]}"));
}

/* Returns the number of entries written, 0 if the first one does not fit. Entries that do not
 * fit are left for the caller, which sends them in another body. */
bytes oci_log_body_build(char *dest, bytes size, struct oci_log_target *t,
                         struct oci_log_entry *e, bytes count, bytes *len)
{
    struct oci_log_out tail = { 0, ~0ull, 0, true };
    bytes n;
    *len = 0;
    if (!count)
        return 0;
    oci_log_put_tail(&tail, t, e[0].ms);
    if (!tail.ok || tail.len > size)
        return 0;
    struct oci_log_out o = { dest, size - tail.len, 0, true };
    oci_log_put(&o, ss(OCI_LOG_HEAD));
    for (n = 0; n < count; n++) {
        bytes mark = o.len;
        if (n)
            oci_log_putc(&o, ',');
        oci_log_put_entry(&o, &e[n]);
        if (!o.ok) {
            o.len = mark;
            o.ok = true;
            break;
        }
    }
    if (!n)
        return 0;
    o.size = size;
    oci_log_put_tail(&o, t, e[0].ms);
    if (!o.ok)
        return 0;
    *len = o.len;
    return n;
}
