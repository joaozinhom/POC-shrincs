#ifndef SHRINCS_KEF_RAW_H
#define SHRINCS_KEF_RAW_H

#include <stddef.h>
#include <stdint.h>

#include "sha256_sw.h"

/*
 * Raw arbitrary-bytes KEF v20 (AES-256-GCM, 12B IV, 4B tag, PBKDF2-HMAC-SHA256)
 * matching Krux's kef.py version 20 without BIP39 mnemonic encoding.
 *
 * On K210 RV64, pass K210Aes hardware GCM callback + K210Sha256 hash backend;
 * on host, pass kef_aes256_gcm_sw + software SHA-256 backend.
 */
#define KEF_V20_VERSION 20u
#define KEF_V20_IV_BYTES 12u
#define KEF_V20_TAG_BYTES 4u

typedef int (*kef_aes256_gcm_fn)(
    void *user_ctx,
    int decrypt,
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *input,
    size_t len,
    uint8_t *output,
    uint8_t tag16_out[16]
);

int kef_aes256_gcm_sw(
    void *user_ctx,
    int decrypt,
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *input,
    size_t len,
    uint8_t *output,
    uint8_t tag16_out[16]
);

/* Output payload = iv[12] || ciphertext[plain_len] || tag[4] */
int kef_v20_encrypt_raw(
    const shrincs_hash_backend_t *hash_backend,
    kef_aes256_gcm_fn aes_gcm,
    void *aes_ctx,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    const uint8_t iv[KEF_V20_IV_BYTES],
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *payload_out,
    size_t payload_cap,
    size_t *payload_len_out
);

/* Returns 0 on success, -1 on arg/crypto error, -2 on tag authentication failure. */
int kef_v20_decrypt_raw(
    const shrincs_hash_backend_t *hash_backend,
    kef_aes256_gcm_fn aes_gcm,
    void *aes_ctx,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *plaintext_out,
    size_t plaintext_cap,
    size_t *plaintext_len_out
);

/* Software convenience wrappers for host ctypes */
int kef_v20_sw_encrypt(
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    const uint8_t iv[KEF_V20_IV_BYTES],
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t *payload_out,
    size_t payload_cap,
    size_t *payload_len_out
);

int kef_v20_sw_decrypt(
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *plaintext_out,
    size_t plaintext_cap,
    size_t *plaintext_len_out
);

#endif
