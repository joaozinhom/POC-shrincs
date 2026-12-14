#ifndef SHRINCS_P521_H
#define SHRINCS_P521_H

#include <stddef.h>
#include <stdint.h>

/*
 * Experimental NIST P-521 (secp521r1) ECDSA + SHA-512 + RFC 6979 module for
 * the POC's "SHRINCS + P-521" PSBT-like hybrid signing flow (matching the
 * SeedSigner POC and Delving Bitcoin Tripwire discussions).
 *
 * NOT PRODUCTION-READY: non-normative hybrid convention; see docs/process.md.
 */
#define P521_SCALAR_BYTES 66u
#define P521_PUBKEY_UNCOMPRESSED_BYTES 133u /* 0x04 || X(66) || Y(66) */
#define P521_SIG_BYTES 132u                 /* R(66) || S(66) big-endian */

void shrincs_sha512(const uint8_t *data, size_t len, uint8_t out[64]);

int p521_pubkey_from_priv(
    const uint8_t priv[P521_SCALAR_BYTES],
    uint8_t pub_out[P521_PUBKEY_UNCOMPRESSED_BYTES]
);

int p521_keygen_from_seed(
    const uint8_t seed[48],
    uint8_t priv_out[P521_SCALAR_BYTES],
    uint8_t pub_out[P521_PUBKEY_UNCOMPRESSED_BYTES]
);

int p521_sign(
    const uint8_t priv[P521_SCALAR_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    uint8_t sig_out[P521_SIG_BYTES]
);

/* Returns 1 if valid, 0 if invalid, < 0 on invalid arg. */
int p521_verify(
    const uint8_t pub[P521_PUBKEY_UNCOMPRESSED_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sig[P521_SIG_BYTES]
);

#endif
