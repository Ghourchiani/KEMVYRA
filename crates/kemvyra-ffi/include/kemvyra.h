#ifndef KEMVYRA_H
#define KEMVYRA_H

/*
 * KEMVYRA C ABI (v1).
 *
 * Post-quantum cryptography toolkit: ML-KEM-768 (FIPS 203), ML-DSA-65
 * (FIPS 204) and authenticated .kvy envelope encryption.
 *
 * Conventions
 * -----------
 * - Every function returns `kemvyra_status`; 0 is success.
 * - Output buffers are allocated by the library and MUST be released exactly
 *   once with `kemvyra_free_buffer`. Zero-initialize output buffers before use.
 * - Input buffers are borrowed for the duration of the call and never retained.
 * - `kemvyra_last_error()` is thread-local and valid until the next call on the
 *   same thread. It is informational and never contains key material.
 * - Panics never cross this boundary; they map to KEMVYRA_ERR_INTERNAL.
 *
 * ABI stability: struct layout and enum values are frozen for v1. New enum
 * values are appended, never reused.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KEMVYRA_FFI_VERSION 1

typedef enum {
    KEMVYRA_OK = 0,
    KEMVYRA_ERR_NULL = 1,
    KEMVYRA_ERR_LENGTH = 2,
    KEMVYRA_ERR_AUTH = 3,
    KEMVYRA_ERR_FORMAT = 4,
    KEMVYRA_ERR_UNSUPPORTED = 5,
    KEMVYRA_ERR_IO = 6,
    KEMVYRA_ERR_INTERNAL = 7,
    KEMVYRA_ERR_STATE = 8,
    KEMVYRA_ERR_OVERFLOW = 9
} kemvyra_status;

typedef struct {
    uint8_t *ptr;
    size_t len;
} kemvyra_buffer;

/* Static NUL-terminated version string. Do not free. */
const char *kemvyra_version(void);

/* Thread-local NUL-terminated last error string. Do not free. */
const char *kemvyra_last_error(void);

/* ML-KEM-768 keypair; pk is 1184 bytes, sk is the 64-byte seed. */
kemvyra_status kemvyra_kem_keygen(kemvyra_buffer *pk, kemvyra_buffer *sk);

/* ML-KEM-768 encapsulation; ct is 1088 bytes, ss is 32 bytes. */
kemvyra_status kemvyra_kem_encapsulate(const kemvyra_buffer *pk,
                                       kemvyra_buffer *ct,
                                       kemvyra_buffer *ss);

/* ML-KEM-768 decapsulation; ss is 32 bytes. */
kemvyra_status kemvyra_kem_decapsulate(const kemvyra_buffer *sk,
                                       const kemvyra_buffer *ct,
                                       kemvyra_buffer *ss);

/* Encrypt plaintext to a .kvy envelope for an ML-KEM-768 public key (pqc mode). */
kemvyra_status kemvyra_encrypt(const kemvyra_buffer *plaintext,
                               const kemvyra_buffer *recipient_pk,
                               kemvyra_buffer *envelope);

/* Decrypt a pqc-mode .kvy envelope with a ML-KEM-768 secret seed. */
kemvyra_status kemvyra_decrypt(const kemvyra_buffer *envelope,
                               const kemvyra_buffer *identity_sk,
                               kemvyra_buffer *plaintext);

/* ML-DSA-65 detached signature; sk is the 32-byte seed, sig is 3309 bytes. */
kemvyra_status kemvyra_sign(const kemvyra_buffer *message,
                            const kemvyra_buffer *signing_sk,
                            kemvyra_buffer *signature);

/* ML-DSA-65 verification; public_key is 1952 bytes. */
kemvyra_status kemvyra_verify(const kemvyra_buffer *message,
                              const kemvyra_buffer *signature,
                              const kemvyra_buffer *public_key);

/* Release an output buffer. Sets ptr = NULL and len = 0. */
void kemvyra_free_buffer(kemvyra_buffer *buf);

#ifdef __cplusplus
}
#endif

#endif /* KEMVYRA_H */
