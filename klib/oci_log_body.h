#ifndef OCI_LOG_BODY_H_
#define OCI_LOG_BODY_H_

#define OCI_LOG_TEXT_MAX        10000
#define OCI_LOG_RECORD_MAX      (4 * OCI_LOG_TEXT_MAX)
#define OCI_LOG_TIME_LEN        24
#define OCI_LOG_UUID_LEN        36

struct oci_log_entry {
    u64 ms;
    u8 uuid[UUID_LEN];
    sstring data;
};

struct oci_log_target {
    sstring source;
    sstring type;
};

bytes oci_log_truncate(sstring s);
bytes oci_log_time(char *dest, bytes size, u64 ms);
bytes oci_log_uuid(char *dest, bytes size, u8 *uuid);
bytes oci_log_body_build(char *dest, bytes size, struct oci_log_target *t,
                         struct oci_log_entry *e, bytes count, bytes *len);

#endif
