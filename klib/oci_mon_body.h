#ifndef OCI_MON_BODY_H_
#define OCI_MON_BODY_H_

#define OCI_MON_STREAMS_MAX     50
#define OCI_MON_TIME_LEN        20

struct oci_mon_target {
    sstring ns;
    sstring compartment;
    sstring resource_id;
    sstring hostname;
    u64 secs;
};

struct oci_mon_stream {
    sstring name;
    sstring unit;
    sstring device;
    u64 value;
};

/* JSON output into a bounded buffer */
struct oci_out {
    char *p;
    bytes size;
    bytes len;
    boolean ok;
};

void oci_put(struct oci_out *o, sstring s);
void oci_putc(struct oci_out *o, char c);
void oci_put_num(struct oci_out *o, u64 v, int width);
bytes oci_mon_time_iso(char *dest, bytes size, u64 secs);
bytes oci_mon_body_build(char *dest, bytes size, struct oci_mon_target *t,
                         struct oci_mon_stream *s, bytes count, bytes *len);

#endif
