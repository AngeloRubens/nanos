#ifndef OCI_SIGN_CRYPTO_H_
#define OCI_SIGN_CRYPTO_H_

#include <mbedtls/pk.h>

boolean oci_sign_digest(buffer dest, buffer body);
boolean oci_sign_rsa(buffer dest, mbedtls_pk_context *pk, buffer msg,
                     int (*f_rng)(void *, unsigned char *, size_t), void *p_rng);

#endif
