#ifndef OCI_H_
#define OCI_H_

#define OCI_FIELD_MAX   256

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

boolean oci_platform_start(symbol config);
void oci_klib_ready(void);

int oci_http_code(value v);
status oci_http_post(sstring host, sstring path, tuple req, buffer body, value_handler vh);

boolean oci_metadata_available(void);
void oci_instance_md_get(status_handler complete);

sstring oci_region_get(void);
sstring oci_canonical_region_get(void);
sstring oci_compartment_id_get(void);
sstring oci_instance_id_get(void);
sstring oci_availability_domain_get(void);
sstring oci_hostname_get(void);

boolean oci_mon_init(void);
void oci_mon_start(void);

boolean oci_log_init(void);
void oci_log_start(void);

#endif
