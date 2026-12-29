#ifndef SHRINCS_CORE_H
#define SHRINCS_CORE_H

#include <stddef.h>
#include <stdint.h>

#include "primitives.h"
#include "sha256_sw.h"

/*
 * Normative SHRINCS parameters matching pinned upstream impl/shrincs.py
 * SHA-256: 37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020
 */
#define SHRINCS_N 16u
#define SHRINCS_SEED_BYTES 48u
#define SHRINCS_SECKEY_BYTES 82u
#define SHRINCS_PUBKEY_BYTES 48u
#define SHRINCS_MAX_CTX_BYTES 255u

#define SHRINCS_FXMSS_SHAPE_UNBALANCED 0u
#define SHRINCS_FXMSS_SHAPE_BALANCED 1u
#define SHRINCS_FXMSS_HEIGHT 255u
#define SHRINCS_BXMSS_MAX_DEPTH 64u
#define SHRINCS_FXMSS_INDEX_BITS 64u

#define SHRINCS_WOTS_C_CHAINS 32u
#define SHRINCS_WOTS_C_SUM 240u
#define SHRINCS_WOTS_TW_CHAINS1 32u
#define SHRINCS_WOTS_TW_CHAINS2 3u
#define SHRINCS_WOTS_TW_CHAINS 35u
#define SHRINCS_WOTS_TW_CHECKSUM_MAX 480u

#define SHRINCS_SPHX_LAYERS 5u
#define SHRINCS_SPHX_XMSS_HEIGHT 9u
#define SHRINCS_SPHX_FORS_HEIGHT 13u
#define SHRINCS_SPHX_FORS_COUNT 10u
#define SHRINCS_FORS_DIGEST_BYTES 17u
#define SHRINCS_FORS_SIG_BYTES (16u * 10u * 14u)             /* 2240 */
#define SHRINCS_XMSS_SIG_BYTES (35u * 16u + 9u * 16u)        /* 704  */
#define SHRINCS_HYPERTREE_SIG_BYTES (5u * 704u)              /* 3520 */
#define SHRINCS_SPHX_SIG_BYTES (16u + 2240u + 3520u)         /* 5776 */
#define SHRINCS_SL_SIG_BYTES (1u + 5776u)                    /* 5777 */
#define SHRINCS_SF_SIG_MIN_BYTES (1u + 16u + 1u + 2u + 512u + 16u) /* 548 */
#define SHRINCS_SF_SIG_MAX_BYTES (1u + 16u + 8u + 2u + 512u + 255u * 16u) /* 4619 */

/* Error codes */
#define SHRINCS_OK 0
#define SHRINCS_ERR_INVALID_ARG -1
#define SHRINCS_ERR_INVALID_FXMSS -2
#define SHRINCS_ERR_CTX_TOO_LONG -3
#define SHRINCS_ERR_GRIND_EXHAUSTED -4
#define SHRINCS_ERR_HASH_FAIL -5
#define SHRINCS_ERR_BUF_TOO_SMALL -6

/*
 * Optional public Merkle tree cache for the K210 POC BXMSS depth-8 profile
 * (2^(8+1) - 1 = 511 nodes * 16 bytes = 8,176 bytes). Contains NO secrets.
 * Authenticated against sf_root before use; speeds up stateful signing by ~250x
 * while producing byte-for-byte identical signatures.
 */
#define SHRINCS_BXMSS8_CACHE_NODES 511u
typedef struct {
    uint8_t valid;
    uint8_t pk_seed[16];
    uint8_t sf_root[16];
    uint8_t nodes[SHRINCS_BXMSS8_CACHE_NODES][16]; /* 1-indexed heap layout stored at [idx-1] */
} shrincs_bxmss8_cache_t;

/*
 * Optional public Merkle tree cache for the stateless SLH-DSA top XMSS tree
 * (Layer 4, height 9: 2^(9+1) - 1 = 1,023 nodes * 16 bytes = 16,368 bytes).
 * Contains NO secrets. Authenticated against sl_root before use; speeds up
 * stateless signing by ~1.20x (~17% fewer hashes) with identical signatures.
 */
#define SHRINCS_SL_TOP_CACHE_NODES 1023u
typedef struct {
    uint8_t valid;
    uint8_t pk_seed[16];
    uint8_t sl_root[16];
    uint8_t nodes[SHRINCS_SL_TOP_CACHE_NODES][16]; /* 1-indexed heap layout stored at [idx-1] */
} shrincs_sl_top_cache_t;

/* Optional progress reporting hook for long-running K210/host operations. */
typedef void (*shrincs_progress_fn)(
    void *user_ctx,
    const char *stage,
    uint32_t done,
    uint32_t total
);

void shrincs_set_progress_callback(shrincs_progress_fn fn, void *user_ctx);

int shrincs_keygen(
    const shrincs_hash_backend_t *backend,
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES],
    shrincs_bxmss8_cache_t *optional_cache,
    shrincs_sl_top_cache_t *optional_sl_cache
);

int shrincs_build_sl_top_cache(
    const shrincs_hash_backend_t *backend,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    shrincs_sl_top_cache_t *cache_out
);

int shrincs_pubkey_from_seckey(
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES]
);

int shrincs_sign(
    const shrincs_hash_backend_t *backend,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    int use_state_ctr,
    uint64_t state_ctr,
    const uint8_t *opt_rand_16,
    const shrincs_bxmss8_cache_t *optional_cache,
    const shrincs_sl_top_cache_t *optional_sl_cache,
    uint8_t *sig_out,
    size_t sig_out_cap,
    size_t *sig_len_out
);

/* Returns 1 if valid, 0 if invalid, < 0 on internal backend/arg error. */
int shrincs_verify(
    const shrincs_hash_backend_t *backend,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]
);

/*
 * EXPERIMENTAL (non-normative): Top-layer hypertree pruning keeping only the
 * leftmost path (layer 4, leaf 0) and replacing all 9 right-sibling subtrees
 * with deterministic PRF surrogates derived from sk_seed. Signatures remain
 * 100% compatible with unmodified shrincs_verify().
 */
#define SHRINCS_EXP_PRUNE_TOP1_MAX_GRIND 65536u

int shrincs_keygen_exp_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES],
    shrincs_bxmss8_cache_t *optional_cache
);

/* Returns 1 if seckey's sl_root matches pruned top-1 root, 0 if not, < 0 on error. */
int shrincs_is_exp_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES]
);

int shrincs_sign_exp_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    int use_state_ctr,
    uint64_t state_ctr,
    const uint8_t *opt_rand_16,
    const shrincs_bxmss8_cache_t *optional_cache,
    uint8_t *sig_out,
    size_t sig_out_cap,
    size_t *sig_len_out,
    uint32_t *grind_trials_out
);

/* Convenience host C entrypoints using built-in software SHA-256 (for ctypes). */
int shrincs_sw_keygen(
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES]
);

int shrincs_sw_sign(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    int use_state_ctr,
    uint64_t state_ctr,
    const uint8_t *opt_rand_16,
    uint8_t *sig_out,
    size_t sig_out_cap,
    size_t *sig_len_out
);

int shrincs_sw_verify(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]
);

#endif
