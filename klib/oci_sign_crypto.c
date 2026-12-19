#include <runtime.h>

#define _RUNTIME_H_ /* guard against double inclusion of runtime.h */
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>

#include "oci_sign.h"
#include "oci_sign_crypto.h"

boolean oci_sign_digest(buffer dest, buffer body)
{
    u8 hash[32];
    const u8 *p = body ? buffer_ref(body, 0) : 0;
    bytes len = body ? buffer_length(body) : 0;
    if (mbedtls_sha256_ret(p, len, hash, 0))
        return false;
    return oci_sign_base64(dest, hash, sizeof(hash));
}

boolean oci_sign_rsa(buffer dest, mbedtls_pk_context *pk, buffer msg,
                     int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    u8 hash[32];
    u8 sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    if (mbedtls_sha256_ret(buffer_ref(msg, 0), buffer_length(msg), hash, 0))
        return false;
    if (mbedtls_pk_sign(pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, &sig_len, f_rng, p_rng))
        return false;
    return oci_sign_base64(dest, sig, sig_len);
}
