#ifndef OCI_SIGN_H_
#define OCI_SIGN_H_

#include <mbedtls/pk.h>

struct oci_sign_req {
    sstring method;
    sstring target;
    sstring host;
    sstring date;
    sstring digest;
    sstring content_type;
    sstring content_length;
};

boolean oci_sign_date(buffer dest, u64 secs);
boolean oci_sign_base64(buffer dest, const void *src, bytes len);
boolean oci_sign_digest(buffer dest, buffer body);
boolean oci_sign_headers(buffer dest, struct oci_sign_req *req);
boolean oci_sign_string(buffer dest, struct oci_sign_req *req);
boolean oci_sign_rsa(buffer dest, mbedtls_pk_context *pk, buffer msg,
                     int (*f_rng)(void *, unsigned char *, size_t), void *p_rng);
boolean oci_sign_authorization(buffer dest, buffer key_id, buffer headers, buffer sig);
boolean oci_jwt_exp(heap h, sstring jwt, u64 *exp);
tuple oci_json_parse(heap h, buffer content);

#endif
