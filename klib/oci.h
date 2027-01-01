#ifndef OCI_H_
#define OCI_H_

#include <http.h>

#define OCI_FIELD_MAX   256
#define OCI_CODE_WORDS  16

struct oci_str {
    char data[OCI_FIELD_MAX];
    bytes len;
};

struct oci_md {
    struct oci_str region;
    struct oci_str canonical_region;
    struct oci_str compartment_id;
    struct oci_str id;
    struct oci_str availability_domain;
    struct oci_str hostname;
};

boolean oci_instance_md_parse(heap h, buffer content, struct oci_md *md);

void oci_platform_start(void);
void oci_klib_ready(void);

int oci_http_code(value v);
status oci_http_req(http_method method, sstring host, sstring path, tuple req, buffer body,
                    value_handler vh);
boolean oci_code_first(u64 *logged, int code);
sstring oci_format(char *dest, bytes size, sstring fmt, sstring arg);

sstring oci_canonical_region_get(void);
sstring oci_compartment_id_get(void);
sstring oci_instance_id_get(void);
sstring oci_hostname_get(void);

boolean oci_mon_init(tuple config);
void oci_mon_start(void);

boolean oci_log_init(tuple config);
void oci_log_start(void);

#endif
