#ifndef SHRINCS_SHA256_SW_H
#define SHRINCS_SHA256_SW_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t buffer[64];
    size_t buffer_len;
} shrincs_sha256_sw_ctx_t;

void shrincs_memzero(void *ptr, size_t len);

void shrincs_sha256_sw_init(shrincs_sha256_sw_ctx_t *ctx);
void shrincs_sha256_sw_update(shrincs_sha256_sw_ctx_t *ctx, const uint8_t *data, size_t len);
void shrincs_sha256_sw_final(shrincs_sha256_sw_ctx_t *ctx, uint8_t out[32]);

int shrincs_sha256_sw_one_shot(void *user_ctx, const uint8_t *data, size_t len, uint8_t out[32]);

typedef struct {
    const uint8_t *data;
    size_t len;
} shrincs_chunk_t;

int shrincs_sha256_sw_chunks(
    void *user_ctx,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
);

/* Pluggable SHA-256 backend: hash_one_shot is used for fixed <=646B tweaked hashes
 * (enabling K210Sha256 quick_init); hash_chunks streams variable-length messages
 * directly without allocating heap buffers. */
typedef struct {
    void *user_ctx;
    int (*hash_one_shot)(void *user_ctx, const uint8_t *data, size_t len, uint8_t out[32]);
    int (*hash_chunks)(
        void *user_ctx,
        const shrincs_chunk_t *chunks,
        size_t num_chunks,
        uint8_t out[32]
    );
} shrincs_hash_backend_t;

void shrincs_hash_backend_sw_init(shrincs_hash_backend_t *backend);

int shrincs_hmac_sha256_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t *key,
    size_t key_len,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
);

int shrincs_pbkdf2_hmac_sha256(
    const shrincs_hash_backend_t *backend,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    uint8_t *out,
    size_t out_len
);

int shrincs_hkdf_sha256(
    const shrincs_hash_backend_t *backend,
    const uint8_t *salt,
    size_t salt_len,
    const uint8_t *ikm,
    size_t ikm_len,
    const uint8_t *info,
    size_t info_len,
    uint8_t *okm,
    size_t okm_len
);

#endif
