#include "shrincs.h"

#include <string.h>

static shrincs_progress_fn g_progress_cb = NULL;
static void *g_progress_ctx = NULL;

void shrincs_set_progress_callback(shrincs_progress_fn fn, void *user_ctx) {
    g_progress_cb = fn;
    g_progress_ctx = user_ctx;
}

static inline void emit_progress(const char *stage, uint32_t done, uint32_t total) {
    if (g_progress_cb != NULL) {
        g_progress_cb(g_progress_ctx, stage, done, total);
    }
}

/* ADRS type flags matching impl/shrincs.py (37fd6d8a...) */
#define ADRS_SL_WOTS_TW_HASH 0u
#define ADRS_SL_WOTS_TW_PK   1u
#define ADRS_SL_XMSS_TREE    2u
#define ADRS_SL_FORS_TREE    3u
#define ADRS_SL_FORS_ROOTS   4u
#define ADRS_SL_WOTS_TW_PRF  5u
#define ADRS_SL_FORS_PRF     6u
#define ADRS_SF_WOTS_C_HASH  16u
#define ADRS_SF_WOTS_C_PK    17u
#define ADRS_SF_FXMSS_TREE   18u
#define ADRS_SF_WOTS_C_PRF   21u
#define ADRS_SF_WOTS_C_GRIND 22u
#define ADRS_EXP_SURROGATE   0xFEu

static inline void store_be16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v >> 8);
    out[1] = (uint8_t)(v);
}

static inline void store_be64(uint8_t out[8], uint64_t v) {
    size_t i;
    for (i = 0; i < 8; i++) {
        out[i] = (uint8_t)(v >> (56u - 8u * i));
    }
}

static inline uint64_t load_be_var(const uint8_t *buf, size_t n) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        v = (v << 8) | buf[i];
    }
    return v;
}

static void store_be_var(uint8_t *out, uint64_t v, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        out[n - 1u - i] = (uint8_t)(v & 0xFFu);
        v >>= 8;
    }
}

static void base_2b(const uint8_t *x, size_t x_len, unsigned int b, uint32_t *out, size_t out_len) {
    size_t j = 0;
    unsigned int bits = 0;
    uint32_t total = 0;
    size_t i;
    for (i = 0; i < out_len; i++) {
        while (bits < b) {
            total = (total << 8) | (j < x_len ? x[j] : 0u);
            j++;
            bits += 8;
        }
        bits -= b;
        out[i] = total >> bits;
        total &= (bits == 0) ? 0u : ((1u << bits) - 1u);
    }
}

/* Fixed-size tweaked hashes: sha256(pk_seed[16] || zeros[48] || adrs[22] || payload)[:16] */
static int tweak_hash_n(
    const shrincs_hash_backend_t *backend,
    const uint8_t pk_seed[16],
    const uint8_t adrs[22],
    const uint8_t *payload,
    size_t payload_len,
    uint8_t out[16]
) {
    uint8_t buf[64 + 22 + 560];
    uint8_t digest[32];
    if (payload_len > 560u) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    memcpy(buf, pk_seed, 16);
    memset(buf + 16, 0, 48);
    memcpy(buf + 64, adrs, 22);
    memcpy(buf + 86, payload, payload_len);
    if (backend->hash_one_shot(backend->user_ctx, buf, 86u + payload_len, digest) != 0) {
        shrincs_memzero(buf + 86, payload_len);
        shrincs_memzero(digest, sizeof(digest));
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(out, digest, 16);
    shrincs_memzero(buf + 86, payload_len);
    shrincs_memzero(digest, sizeof(digest));
    return SHRINCS_OK;
}

static int hash_prf(
    const shrincs_hash_backend_t *backend,
    const uint8_t pk_seed[16],
    const uint8_t sk_seed[16],
    const uint8_t adrs[22],
    uint8_t out[16]
) {
    uint8_t buf[102];
    uint8_t digest[32];
    memcpy(buf, pk_seed, 16);
    memset(buf + 16, 0, 48);
    memcpy(buf + 64, adrs, 22);
    memcpy(buf + 86, sk_seed, 16);
    if (backend->hash_one_shot(backend->user_ctx, buf, sizeof(buf), digest) != 0) {
        shrincs_memzero(buf, sizeof(buf));
        shrincs_memzero(digest, sizeof(digest));
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(out, digest, 16);
    shrincs_memzero(buf, sizeof(buf));
    shrincs_memzero(digest, sizeof(digest));
    return SHRINCS_OK;
}

static int hash_grind(
    const shrincs_hash_backend_t *backend,
    const uint8_t pk_seed[16],
    uint8_t node_height,
    uint64_t node_index,
    const uint8_t digest32[32],
    uint16_t counter,
    uint8_t out[16]
) {
    uint8_t buf[116];
    uint8_t adrs[22];
    uint8_t digest[32];
    shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_GRIND, 0, 0, 0);
    memcpy(buf, pk_seed, 16);
    memset(buf + 16, 0, 48);
    memcpy(buf + 64, adrs, 10);
    memcpy(buf + 74, digest32, 32);
    memset(buf + 106, 0, 8);
    store_be16(buf + 114, counter);
    if (backend->hash_one_shot(backend->user_ctx, buf, sizeof(buf), digest) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(out, digest, 16);
    return SHRINCS_OK;
}

static int h_msg_sl_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t r[16],
    const uint8_t pk_seed[16],
    const uint8_t sl_root[16],
    const shrincs_chunk_t *msg_chunks,
    size_t n_msg_chunks,
    uint8_t out[32]
) {
    uint8_t inner[32];
    uint8_t outer_buf[68];
    shrincs_chunk_t chunks[8];
    size_t i;
    if (n_msg_chunks > 5) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    chunks[0].data = r;
    chunks[0].len = 16;
    chunks[1].data = pk_seed;
    chunks[1].len = 16;
    chunks[2].data = sl_root;
    chunks[2].len = 16;
    for (i = 0; i < n_msg_chunks; i++) {
        chunks[3 + i] = msg_chunks[i];
    }
    if (backend->hash_chunks(backend->user_ctx, chunks, 3 + n_msg_chunks, inner) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(outer_buf, r, 16);
    memcpy(outer_buf + 16, pk_seed, 16);
    memcpy(outer_buf + 32, inner, 32);
    memset(outer_buf + 64, 0, 4);
    if (backend->hash_one_shot(backend->user_ctx, outer_buf, sizeof(outer_buf), out) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    return SHRINCS_OK;
}

static int h_msg_sf_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t r[16],
    const uint8_t pk_seed[16],
    const uint8_t sf_root[16],
    uint8_t leaf_height,
    uint64_t leaf_index,
    const shrincs_chunk_t *msg_chunks,
    size_t n_msg_chunks,
    uint8_t out[32]
) {
    uint8_t leaf[9];
    uint8_t inner[32];
    uint8_t outer_buf[73];
    shrincs_chunk_t chunks[10];
    size_t i;
    if (n_msg_chunks > 6) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    leaf[0] = leaf_height;
    store_be64(leaf + 1, leaf_index);
    chunks[0].data = r;
    chunks[0].len = 16;
    chunks[1].data = pk_seed;
    chunks[1].len = 16;
    chunks[2].data = sf_root;
    chunks[2].len = 16;
    chunks[3].data = leaf;
    chunks[3].len = 9;
    for (i = 0; i < n_msg_chunks; i++) {
        chunks[4 + i] = msg_chunks[i];
    }
    if (backend->hash_chunks(backend->user_ctx, chunks, 4 + n_msg_chunks, inner) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(outer_buf, r, 16);
    memcpy(outer_buf + 16, pk_seed, 16);
    memcpy(outer_buf + 32, inner, 32);
    memcpy(outer_buf + 64, leaf, 9);
    if (backend->hash_one_shot(backend->user_ctx, outer_buf, sizeof(outer_buf), out) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    return SHRINCS_OK;
}

static int prf_msg_sl_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_prf[16],
    const uint8_t opt_rand[16],
    const shrincs_chunk_t *msg_chunks,
    size_t n_msg_chunks,
    uint8_t out[16]
) {
    shrincs_chunk_t chunks[8];
    uint8_t digest[32];
    size_t i;
    if (n_msg_chunks > 7) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    chunks[0].data = opt_rand;
    chunks[0].len = 16;
    for (i = 0; i < n_msg_chunks; i++) {
        chunks[1 + i] = msg_chunks[i];
    }
    if (shrincs_hmac_sha256_chunks(backend, sk_prf, 16, chunks, 1 + n_msg_chunks, digest) != 0) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(out, digest, 16);
    shrincs_memzero(digest, sizeof(digest));
    return SHRINCS_OK;
}

static int prf_msg_sf_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_prf[16],
    const uint8_t pk_seed[16],
    uint8_t leaf_height,
    uint64_t leaf_index,
    const shrincs_chunk_t *msg_chunks,
    size_t n_msg_chunks,
    uint8_t out[16]
) {
    uint8_t key64[64];
    uint8_t leaf[9];
    uint8_t digest[32];
    shrincs_chunk_t chunks[8];
    size_t i;
    if (n_msg_chunks > 6) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    memcpy(key64, sk_prf, 16);
    memset(key64 + 16, 0xFF, 48);
    leaf[0] = leaf_height;
    store_be64(leaf + 1, leaf_index);
    chunks[0].data = pk_seed;
    chunks[0].len = 16;
    chunks[1].data = leaf;
    chunks[1].len = 9;
    for (i = 0; i < n_msg_chunks; i++) {
        chunks[2 + i] = msg_chunks[i];
    }
    if (shrincs_hmac_sha256_chunks(backend, key64, 64, chunks, 2 + n_msg_chunks, digest) != 0) {
        shrincs_memzero(key64, sizeof(key64));
        return SHRINCS_ERR_HASH_FAIL;
    }
    memcpy(out, digest, 16);
    shrincs_memzero(key64, sizeof(key64));
    shrincs_memzero(digest, sizeof(digest));
    return SHRINCS_OK;
}

/* ==================== WOTS-TW (Stateless) ==================== */

static void wots_tw_message_to_indexes(const uint8_t msg[16], uint32_t indexes[SHRINCS_WOTS_TW_CHAINS]) {
    uint32_t sum = 0;
    uint32_t checksum;
    size_t i;
    base_2b(msg, 16, 4, indexes, SHRINCS_WOTS_TW_CHAINS1);
    for (i = 0; i < SHRINCS_WOTS_TW_CHAINS1; i++) {
        sum += indexes[i];
    }
    checksum = SHRINCS_WOTS_TW_CHECKSUM_MAX - sum;
    indexes[32] = (checksum >> 8) & 0xFu;
    indexes[33] = (checksum >> 4) & 0xFu;
    indexes[34] = checksum & 0xFu;
}

static int wots_tw_chain(
    const shrincs_hash_backend_t *backend,
    uint8_t node[16],
    uint32_t start,
    uint32_t stop,
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint32_t chain_idx
) {
    uint8_t adrs[22];
    uint32_t j;
    for (j = start; j < stop; j++) {
        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_WOTS_TW_HASH, kp_idx, chain_idx, j);
        if (tweak_hash_n(backend, pk_seed, adrs, node, 16, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    return SHRINCS_OK;
}

static int wots_tw_pk_gen(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint8_t pk_out[16]
) {
    uint8_t tips[SHRINCS_WOTS_TW_CHAINS * 16u];
    uint8_t adrs[22];
    uint32_t i;
    for (i = 0; i < SHRINCS_WOTS_TW_CHAINS; i++) {
        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_WOTS_TW_PRF, kp_idx, i, 0);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, tips + i * 16u) != SHRINCS_OK) {
            shrincs_memzero(tips, sizeof(tips));
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (wots_tw_chain(backend, tips + i * 16u, 0, 15, pk_seed, layer, tree_addr, kp_idx, i) != SHRINCS_OK) {
            shrincs_memzero(tips, sizeof(tips));
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_WOTS_TW_PK, kp_idx, 0, 0);
    {
        int rc = tweak_hash_n(backend, pk_seed, adrs, tips, sizeof(tips), pk_out);
        shrincs_memzero(tips, sizeof(tips));
        return rc;
    }
}

static int wots_tw_sign(
    const shrincs_hash_backend_t *backend,
    const uint8_t msg[16],
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint8_t sig_out[SHRINCS_WOTS_TW_CHAINS * 16u]
) {
    uint32_t indexes[SHRINCS_WOTS_TW_CHAINS];
    uint8_t adrs[22];
    uint32_t i;
    wots_tw_message_to_indexes(msg, indexes);
    for (i = 0; i < SHRINCS_WOTS_TW_CHAINS; i++) {
        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_WOTS_TW_PRF, kp_idx, i, 0);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, sig_out + i * 16u) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (wots_tw_chain(backend, sig_out + i * 16u, 0, indexes[i], pk_seed, layer, tree_addr, kp_idx, i) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    return SHRINCS_OK;
}

static int wots_tw_pk_from_sig(
    const shrincs_hash_backend_t *backend,
    const uint8_t sig[SHRINCS_WOTS_TW_CHAINS * 16u],
    const uint8_t msg[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint8_t pk_out[16]
) {
    uint32_t indexes[SHRINCS_WOTS_TW_CHAINS];
    uint8_t tips[SHRINCS_WOTS_TW_CHAINS * 16u];
    uint8_t adrs[22];
    uint32_t i;
    wots_tw_message_to_indexes(msg, indexes);
    for (i = 0; i < SHRINCS_WOTS_TW_CHAINS; i++) {
        memcpy(tips + i * 16u, sig + i * 16u, 16);
        if (wots_tw_chain(backend, tips + i * 16u, indexes[i], 15, pk_seed, layer, tree_addr, kp_idx, i) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_WOTS_TW_PK, kp_idx, 0, 0);
    {
        int rc = tweak_hash_n(backend, pk_seed, adrs, tips, sizeof(tips), pk_out);
        shrincs_memzero(tips, sizeof(tips));
        return rc;
    }
}

/* ==================== WOTS+C (Stateful) ==================== */

static int wots_c_map_digest(
    const shrincs_hash_backend_t *backend,
    const uint8_t pk_seed[16],
    const uint8_t msg_digest[32],
    uint8_t node_height,
    uint64_t node_index,
    uint16_t counter,
    uint32_t indexes[SHRINCS_WOTS_C_CHAINS],
    int *matched_out
) {
    uint8_t hashed[16];
    uint32_t sum = 0;
    size_t i;
    *matched_out = 0;
    if (hash_grind(backend, pk_seed, node_height, node_index, msg_digest, counter, hashed) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    base_2b(hashed, 16, 4, indexes, SHRINCS_WOTS_C_CHAINS);
    for (i = 0; i < SHRINCS_WOTS_C_CHAINS; i++) {
        sum += indexes[i];
    }
    if (sum == SHRINCS_WOTS_C_SUM) {
        *matched_out = 1;
    }
    return SHRINCS_OK;
}

static int wots_c_chain(
    const shrincs_hash_backend_t *backend,
    uint8_t node[16],
    uint32_t start,
    uint32_t stop,
    const uint8_t pk_seed[16],
    uint8_t node_height,
    uint64_t node_index,
    uint32_t chain_idx
) {
    uint8_t adrs[22];
    uint32_t j;
    for (j = start; j < stop; j++) {
        shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_HASH, 0, chain_idx, j);
        if (tweak_hash_n(backend, pk_seed, adrs, node, 16, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    return SHRINCS_OK;
}

static int wots_c_pk_gen(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t node_height,
    uint64_t node_index,
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t pk_out[16]
) {
    uint8_t tips[SHRINCS_WOTS_C_CHAINS * 16u];
    uint8_t adrs[22];
    uint32_t word1 = ((uint32_t)tree_shape << 24) | ((uint32_t)tree_depth << 16);
    uint32_t i;
    for (i = 0; i < SHRINCS_WOTS_C_CHAINS; i++) {
        shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_PRF, word1, i, 0);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, tips + i * 16u) != SHRINCS_OK) {
            shrincs_memzero(tips, sizeof(tips));
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (wots_c_chain(backend, tips + i * 16u, 0, 15, pk_seed, node_height, node_index, i) != SHRINCS_OK) {
            shrincs_memzero(tips, sizeof(tips));
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_PK, 0, 0, 0);
    {
        int rc = tweak_hash_n(backend, pk_seed, adrs, tips, sizeof(tips), pk_out);
        shrincs_memzero(tips, sizeof(tips));
        return rc;
    }
}

static int wots_c_sign(
    const shrincs_hash_backend_t *backend,
    const uint8_t msg_digest[32],
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t node_height,
    uint64_t node_index,
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t sig_out[2u + SHRINCS_WOTS_C_CHAINS * 16u]
) {
    uint32_t indexes[SHRINCS_WOTS_C_CHAINS];
    uint32_t ctr;
    int found = 0;
    uint32_t word1 = ((uint32_t)tree_shape << 24) | ((uint32_t)tree_depth << 16);
    uint8_t adrs[22];
    uint32_t i;

    for (ctr = 0; ctr < 65536u; ctr++) {
        if (wots_c_map_digest(
                backend, pk_seed, msg_digest, node_height, node_index, (uint16_t)ctr, indexes, &found
            ) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (found) {
            break;
        }
    }
    if (!found) {
        return SHRINCS_ERR_GRIND_EXHAUSTED;
    }

    store_be16(sig_out, (uint16_t)ctr);
    for (i = 0; i < SHRINCS_WOTS_C_CHAINS; i++) {
        shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_PRF, word1, i, 0);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, sig_out + 2u + i * 16u) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (wots_c_chain(
                backend, sig_out + 2u + i * 16u, 0, indexes[i], pk_seed, node_height, node_index, i
            ) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    return SHRINCS_OK;
}

static int wots_c_pk_from_sig(
    const shrincs_hash_backend_t *backend,
    const uint8_t sig[2u + SHRINCS_WOTS_C_CHAINS * 16u],
    const uint8_t msg_digest[32],
    const uint8_t pk_seed[16],
    uint8_t node_height,
    uint64_t node_index,
    uint8_t pk_out[16],
    int *valid_counter_out
) {
    uint16_t counter = (uint16_t)(((uint16_t)sig[0] << 8) | sig[1]);
    uint32_t indexes[SHRINCS_WOTS_C_CHAINS];
    uint8_t tips[SHRINCS_WOTS_C_CHAINS * 16u];
    uint8_t adrs[22];
    uint32_t i;

    *valid_counter_out = 0;
    if (wots_c_map_digest(
            backend, pk_seed, msg_digest, node_height, node_index, counter, indexes, valid_counter_out
        ) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    if (!*valid_counter_out) {
        return SHRINCS_OK;
    }

    for (i = 0; i < SHRINCS_WOTS_C_CHAINS; i++) {
        memcpy(tips + i * 16u, sig + 2u + i * 16u, 16);
        if (wots_c_chain(backend, tips + i * 16u, indexes[i], 15, pk_seed, node_height, node_index, i) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    shrincs_address_pack(adrs, node_height, node_index, ADRS_SF_WOTS_C_PK, 0, 0, 0);
    {
        int rc = tweak_hash_n(backend, pk_seed, adrs, tips, sizeof(tips), pk_out);
        shrincs_memzero(tips, sizeof(tips));
        return rc;
    }
}

/* ==================== XMSS & Hypertree (Iterative TreeHash, O(h) stack) ==================== */

static int xmss_treehash_and_auth(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    int capture_auth,
    uint32_t auth_leaf_idx,
    uint8_t root_out[16],
    uint8_t *auth_out, /* 9 * 16 bytes if capture_auth */
    shrincs_sl_top_cache_t *cache_to_fill /* non-NULL only for top layer (layer 4, tree 0) */
) {
    uint8_t stack[SHRINCS_SPHX_XMSS_HEIGHT + 1u][16];
    uint32_t heights[SHRINCS_SPHX_XMSS_HEIGHT + 1u];
    uint32_t sp = 0;
    uint32_t leaf;
    uint8_t adrs[22];
    uint8_t pair[32];
    int fill_top_cache = (cache_to_fill != NULL &&
                          layer == (uint8_t)(SHRINCS_SPHX_LAYERS - 1u) &&
                          tree_addr == 0ULL);

    for (leaf = 0; leaf < (1u << SHRINCS_SPHX_XMSS_HEIGHT); leaf++) {
        uint8_t node[16];
        uint32_t cur_h = 0;
        uint32_t cur_idx = leaf;

        if (wots_tw_pk_gen(backend, sk_seed, pk_seed, layer, tree_addr, leaf, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (fill_top_cache) {
            memcpy(cache_to_fill->nodes[511u + (size_t)leaf], node, 16);
        }
        if (capture_auth && leaf == (auth_leaf_idx ^ 1u)) {
            memcpy(auth_out, node, 16);
        }

        while (sp > 0 && heights[sp - 1u] == cur_h) {
            sp--;
            memcpy(pair, stack[sp], 16);
            memcpy(pair + 16, node, 16);
            cur_h++;
            cur_idx >>= 1;
            shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_XMSS_TREE, 0, cur_h, cur_idx);
            if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            if (fill_top_cache) {
                uint32_t d = SHRINCS_SPHX_XMSS_HEIGHT - cur_h;
                size_t heap_idx = ((size_t)1u << d) + (size_t)cur_idx;
                memcpy(cache_to_fill->nodes[heap_idx - 1u], node, 16);
            }
            if (capture_auth && cur_h < SHRINCS_SPHX_XMSS_HEIGHT &&
                cur_idx == ((auth_leaf_idx >> cur_h) ^ 1u)) {
                memcpy(auth_out + cur_h * 16u, node, 16);
            }
        }
        memcpy(stack[sp], node, 16);
        heights[sp] = cur_h;
        sp++;
        if (!capture_auth && (((leaf + 1u) & 63u) == 0u)) {
            emit_progress("SL_XMSS", leaf + 1u, 1u << SHRINCS_SPHX_XMSS_HEIGHT);
        }
    }

    memcpy(root_out, stack[0], 16);
    if (fill_top_cache) {
        memcpy(cache_to_fill->pk_seed, pk_seed, 16);
        memcpy(cache_to_fill->sl_root, root_out, 16);
        cache_to_fill->valid = 1;
    }
    return SHRINCS_OK;
}

static int xmss_pk_from_sig(
    const shrincs_hash_backend_t *backend,
    uint32_t kp_idx,
    const uint8_t sig[SHRINCS_XMSS_SIG_BYTES],
    const uint8_t msg[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint8_t root_out[16]
) {
    uint8_t node[16];
    uint8_t pair[32];
    uint8_t adrs[22];
    uint32_t k;

    if (wots_tw_pk_from_sig(backend, sig, msg, pk_seed, layer, tree_addr, kp_idx, node) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    for (k = 0; k < SHRINCS_SPHX_XMSS_HEIGHT; k++) {
        const uint8_t *sib = sig + SHRINCS_WOTS_TW_CHAINS * 16u + k * 16u;
        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_XMSS_TREE, 0, k + 1u, kp_idx >> (k + 1u));
        if ((kp_idx >> k) & 1u) {
            memcpy(pair, sib, 16);
            memcpy(pair + 16, node, 16);
        } else {
            memcpy(pair, node, 16);
            memcpy(pair + 16, sib, 16);
        }
        if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    memcpy(root_out, node, 16);
    return SHRINCS_OK;
}

static int hypertree_sign(
    const shrincs_hash_backend_t *backend,
    const uint8_t msg_in[16],
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint64_t tree_index,
    uint32_t leaf_index,
    const shrincs_sl_top_cache_t *sl_top_cache,
    uint8_t sig_out[SHRINCS_HYPERTREE_SIG_BYTES]
) {
    uint8_t cur_msg[16];
    uint8_t next_root[16];
    uint32_t j;

    memcpy(cur_msg, msg_in, 16);
    for (j = 0; j < SHRINCS_SPHX_LAYERS; j++) {
        uint8_t *layer_sig = sig_out + j * SHRINCS_XMSS_SIG_BYTES;
        if (wots_tw_sign(backend, cur_msg, sk_seed, pk_seed, (uint8_t)j, tree_index, leaf_index, layer_sig) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (j == (SHRINCS_SPHX_LAYERS - 1u) && tree_index == 0ULL && sl_top_cache != NULL) {
            uint32_t k;
            uint8_t *auth_out = layer_sig + SHRINCS_WOTS_TW_CHAINS * 16u;
            for (k = 0; k < SHRINCS_SPHX_XMSS_HEIGHT; k++) {
                uint32_t sib_idx = (leaf_index >> k) ^ 1u;
                uint32_t d = SHRINCS_SPHX_XMSS_HEIGHT - k;
                size_t heap_idx = ((size_t)1u << d) + (size_t)sib_idx;
                memcpy(auth_out + k * 16u, sl_top_cache->nodes[heap_idx - 1u], 16);
            }
            memcpy(next_root, sl_top_cache->nodes[0], 16);
        } else {
            if (xmss_treehash_and_auth(
                    backend, sk_seed, pk_seed, (uint8_t)j, tree_index, 1, leaf_index,
                    next_root, layer_sig + SHRINCS_WOTS_TW_CHAINS * 16u, NULL
                ) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
        }
        memcpy(cur_msg, next_root, 16);
        leaf_index = (uint32_t)(tree_index & ((1u << SHRINCS_SPHX_XMSS_HEIGHT) - 1u));
        tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
        emit_progress("HYPERTREE", j + 1u, SHRINCS_SPHX_LAYERS);
    }
    return SHRINCS_OK;
}

static int hypertree_verify(
    const shrincs_hash_backend_t *backend,
    const uint8_t msg_in[16],
    const uint8_t sig[SHRINCS_HYPERTREE_SIG_BYTES],
    const uint8_t pk_seed[16],
    uint64_t tree_index,
    uint32_t leaf_index,
    const uint8_t sl_root[16],
    int *valid_out
) {
    uint8_t cur_msg[16];
    uint32_t j;
    *valid_out = 0;
    memcpy(cur_msg, msg_in, 16);
    for (j = 0; j < SHRINCS_SPHX_LAYERS; j++) {
        const uint8_t *layer_sig = sig + j * SHRINCS_XMSS_SIG_BYTES;
        if (xmss_pk_from_sig(backend, leaf_index, layer_sig, cur_msg, pk_seed, (uint8_t)j, tree_index, cur_msg) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        leaf_index = (uint32_t)(tree_index & ((1u << SHRINCS_SPHX_XMSS_HEIGHT) - 1u));
        tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
    }
    *valid_out = (memcmp(cur_msg, sl_root, 16) == 0) ? 1 : 0;
    return SHRINCS_OK;
}

/* ==================== FORS (Iterative TreeHash per tree, O(13) stack) ==================== */

static int fors_sign_and_pk(
    const shrincs_hash_backend_t *backend,
    const uint8_t fors_digest[SHRINCS_FORS_DIGEST_BYTES],
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint8_t sig_out[SHRINCS_FORS_SIG_BYTES],
    uint8_t pk_out[16]
) {
    uint32_t index_set[SHRINCS_SPHX_FORS_COUNT];
    uint8_t roots[SHRINCS_SPHX_FORS_COUNT * 16u];
    uint8_t stack[SHRINCS_SPHX_FORS_HEIGHT + 1u][16];
    uint32_t heights[SHRINCS_SPHX_FORS_HEIGHT + 1u];
    uint8_t adrs[22];
    uint8_t pair[32];
    uint32_t t;

    base_2b(fors_digest, SHRINCS_FORS_DIGEST_BYTES, SHRINCS_SPHX_FORS_HEIGHT, index_set, SHRINCS_SPHX_FORS_COUNT);

    for (t = 0; t < SHRINCS_SPHX_FORS_COUNT; t++) {
        uint8_t *tree_sig = sig_out + t * 16u * (SHRINCS_SPHX_FORS_HEIGHT + 1u);
        uint32_t base_leaf = t * (1u << SHRINCS_SPHX_FORS_HEIGHT);
        uint32_t target_local = index_set[t];
        uint32_t target_global = base_leaf + target_local;
        uint32_t sp = 0;
        uint32_t local_leaf;

        /* Preimage for target leaf */
        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_PRF, kp_idx, 0, target_global);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, tree_sig) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }

        for (local_leaf = 0; local_leaf < (1u << SHRINCS_SPHX_FORS_HEIGHT); local_leaf++) {
            uint32_t global_idx = base_leaf + local_leaf;
            uint8_t preimage[16];
            uint8_t node[16];
            uint32_t cur_h = 0;
            uint32_t cur_idx = global_idx;

            shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_PRF, kp_idx, 0, global_idx);
            if (hash_prf(backend, pk_seed, sk_seed, adrs, preimage) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_TREE, kp_idx, 0, global_idx);
            if (tweak_hash_n(backend, pk_seed, adrs, preimage, 16, node) != SHRINCS_OK) {
                shrincs_memzero(preimage, sizeof(preimage));
                return SHRINCS_ERR_HASH_FAIL;
            }
            shrincs_memzero(preimage, sizeof(preimage));

            if (cur_idx == (target_global ^ 1u)) {
                memcpy(tree_sig + 16u, node, 16);
            }

            while (sp > 0 && heights[sp - 1u] == cur_h) {
                sp--;
                memcpy(pair, stack[sp], 16);
                memcpy(pair + 16, node, 16);
                cur_h++;
                cur_idx >>= 1;
                shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_TREE, kp_idx, cur_h, cur_idx);
                if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
                    return SHRINCS_ERR_HASH_FAIL;
                }
                if (cur_h < SHRINCS_SPHX_FORS_HEIGHT && cur_idx == ((target_global >> cur_h) ^ 1u)) {
                    memcpy(tree_sig + 16u * (cur_h + 1u), node, 16);
                }
            }
            memcpy(stack[sp], node, 16);
            heights[sp] = cur_h;
            sp++;
        }
        memcpy(roots + t * 16u, stack[0], 16);
        emit_progress("FORS", t + 1u, SHRINCS_SPHX_FORS_COUNT);
    }

    shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_ROOTS, kp_idx, 0, 0);
    return tweak_hash_n(backend, pk_seed, adrs, roots, sizeof(roots), pk_out);
}

static int fors_pk_from_sig(
    const shrincs_hash_backend_t *backend,
    const uint8_t sig[SHRINCS_FORS_SIG_BYTES],
    const uint8_t fors_digest[SHRINCS_FORS_DIGEST_BYTES],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t kp_idx,
    uint8_t pk_out[16]
) {
    uint32_t index_set[SHRINCS_SPHX_FORS_COUNT];
    uint8_t roots[SHRINCS_SPHX_FORS_COUNT * 16u];
    uint8_t adrs[22];
    uint8_t pair[32];
    uint32_t i, j;

    base_2b(fors_digest, SHRINCS_FORS_DIGEST_BYTES, SHRINCS_SPHX_FORS_HEIGHT, index_set, SHRINCS_SPHX_FORS_COUNT);

    for (i = 0; i < SHRINCS_SPHX_FORS_COUNT; i++) {
        const uint8_t *tree_sig = sig + i * 16u * (SHRINCS_SPHX_FORS_HEIGHT + 1u);
        uint32_t tree_idx = i * (1u << SHRINCS_SPHX_FORS_HEIGHT) + index_set[i];
        uint8_t node[16];

        shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_TREE, kp_idx, 0, tree_idx);
        if (tweak_hash_n(backend, pk_seed, adrs, tree_sig, 16, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        for (j = 0; j < SHRINCS_SPHX_FORS_HEIGHT; j++) {
            const uint8_t *sib = tree_sig + 16u * (j + 1u);
            shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_TREE, kp_idx, j + 1u, tree_idx >> (j + 1u));
            if ((tree_idx >> j) & 1u) {
                memcpy(pair, sib, 16);
                memcpy(pair + 16, node, 16);
            } else {
                memcpy(pair, node, 16);
                memcpy(pair + 16, sib, 16);
            }
            if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
        }
        memcpy(roots + i * 16u, node, 16);
    }

    shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_FORS_ROOTS, kp_idx, 0, 0);
    return tweak_hash_n(backend, pk_seed, adrs, roots, sizeof(roots), pk_out);
}

/* ==================== FXMSS (Stateful: Balanced & Unbalanced) ==================== */

static int fxmss_balanced_node_and_cache(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t tree_depth,
    uint8_t target_height,
    uint64_t target_index,
    uint8_t out[16],
    shrincs_bxmss8_cache_t *cache_to_fill /* non-NULL only for full depth-8 root */
) {
    /* Subtree rooted at (target_height, target_index) has height sub_h = target_height - (255 - tree_depth) */
    uint8_t leaf_height = (uint8_t)(SHRINCS_FXMSS_HEIGHT - tree_depth);
    uint8_t sub_h = (uint8_t)(target_height - leaf_height);
    uint64_t num_leaves;
    uint64_t start_leaf;
    uint8_t stack[65][16];
    uint8_t heights[65];
    uint32_t sp = 0;
    uint64_t i;
    uint8_t adrs[22];
    uint8_t pair[32];

    if (sub_h > 20u) {
        /* Guard against unaffordable balanced subtree computation on embedded K210 */
        return SHRINCS_ERR_INVALID_FXMSS;
    }
    num_leaves = 1ULL << sub_h;
    start_leaf = target_index << sub_h;

    for (i = 0; i < num_leaves; i++) {
        uint64_t cur_idx = start_leaf + i;
        uint8_t cur_h = leaf_height;
        uint8_t node[16];

        if (wots_c_pk_gen(
                backend, sk_seed, pk_seed, leaf_height, cur_idx,
                SHRINCS_FXMSS_SHAPE_BALANCED, tree_depth, node
            ) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (cache_to_fill != NULL && tree_depth == 8u &&
            target_height == SHRINCS_FXMSS_HEIGHT && target_index == 0ULL) {
            /* Heap index for depth 8 leaf i is 256 + i -> stored at [255 + i] */
            memcpy(cache_to_fill->nodes[255u + (size_t)cur_idx], node, 16);
        }

        while (sp > 0 && heights[sp - 1u] == cur_h) {
            sp--;
            memcpy(pair, stack[sp], 16);
            memcpy(pair + 16, node, 16);
            cur_h++;
            cur_idx >>= 1;
            shrincs_address_pack(adrs, cur_h, cur_idx, ADRS_SF_FXMSS_TREE, 0, 0, 0);
            if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            if (cache_to_fill != NULL && tree_depth == 8u &&
                target_height == SHRINCS_FXMSS_HEIGHT && target_index == 0ULL) {
                uint8_t d = (uint8_t)(SHRINCS_FXMSS_HEIGHT - cur_h);
                size_t heap_idx = ((size_t)1u << d) + (size_t)cur_idx;
                memcpy(cache_to_fill->nodes[heap_idx - 1u], node, 16);
            }
        }
        memcpy(stack[sp], node, 16);
        heights[sp] = cur_h;
        sp++;
        if (target_height == SHRINCS_FXMSS_HEIGHT && num_leaves >= 32u && (((i + 1u) & 31u) == 0u)) {
            emit_progress("SF_BXMSS8", (uint32_t)(i + 1u), (uint32_t)num_leaves);
        }
    }

    memcpy(out, stack[0], 16);
    if (cache_to_fill != NULL && tree_depth == 8u &&
        target_height == SHRINCS_FXMSS_HEIGHT && target_index == 0ULL) {
        memcpy(cache_to_fill->pk_seed, pk_seed, 16);
        memcpy(cache_to_fill->sf_root, out, 16);
        cache_to_fill->valid = 1;
    }
    return SHRINCS_OK;
}

static int fxmss_unbalanced_node(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t tree_depth,
    uint8_t target_height,
    uint64_t target_index,
    uint8_t out[16]
) {
    uint8_t cur_h;
    uint8_t left_node[16];
    uint8_t right_node[16];
    uint8_t pair[32];
    uint8_t adrs[22];
    uint8_t bottom_h = (uint8_t)(SHRINCS_FXMSS_HEIGHT - tree_depth);

    if (target_height == bottom_h || target_index == 1u) {
        return wots_c_pk_gen(
            backend, sk_seed, pk_seed, target_height, target_index,
            SHRINCS_FXMSS_SHAPE_UNBALANCED, tree_depth, out
        );
    }

    /* Spine node at (target_height, 0): compute bottom-up from (bottom_h, 0) */
    if (wots_c_pk_gen(
            backend, sk_seed, pk_seed, bottom_h, 0,
            SHRINCS_FXMSS_SHAPE_UNBALANCED, tree_depth, left_node
        ) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    for (cur_h = bottom_h; cur_h < target_height; cur_h++) {
        if (wots_c_pk_gen(
                backend, sk_seed, pk_seed, cur_h, 1,
                SHRINCS_FXMSS_SHAPE_UNBALANCED, tree_depth, right_node
            ) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        memcpy(pair, left_node, 16);
        memcpy(pair + 16, right_node, 16);
        shrincs_address_pack(adrs, (uint8_t)(cur_h + 1u), 0, ADRS_SF_FXMSS_TREE, 0, 0, 0);
        if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, left_node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }
    memcpy(out, left_node, 16);
    return SHRINCS_OK;
}

static int fxmss_pk_from_sig(
    const shrincs_hash_backend_t *backend,
    uint64_t leaf_index,
    uint8_t leaf_height,
    const uint8_t *sig,
    size_t sig_len,
    const uint8_t msg_digest[32],
    const uint8_t pk_seed[16],
    uint8_t root_out[16],
    int *valid_counter_out
) {
    uint8_t leaf_depth = (uint8_t)(SHRINCS_FXMSS_HEIGHT - leaf_height);
    uint8_t node[16];
    uint8_t pair[32];
    uint8_t adrs[22];
    uint8_t level;

    if (sig_len != 2u + SHRINCS_WOTS_C_CHAINS * 16u + (size_t)leaf_depth * 16u) {
        *valid_counter_out = 0;
        return SHRINCS_OK;
    }

    if (wots_c_pk_from_sig(
            backend, sig, msg_digest, pk_seed, leaf_height, leaf_index, node, valid_counter_out
        ) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }
    if (!*valid_counter_out) {
        return SHRINCS_OK;
    }

    for (level = 0; level < leaf_depth; level++) {
        uint64_t ancestor_idx = (level < 64u) ? (leaf_index >> level) : 0ULL;
        const uint8_t *sib = sig + 2u + SHRINCS_WOTS_C_CHAINS * 16u + (size_t)level * 16u;
        shrincs_address_pack(adrs, (uint8_t)(leaf_height + level + 1u), ancestor_idx >> 1, ADRS_SF_FXMSS_TREE, 0, 0, 0);
        if ((ancestor_idx & 1ULL) == 0ULL) {
            memcpy(pair, node, 16);
            memcpy(pair + 16, sib, 16);
        } else {
            memcpy(pair, sib, 16);
            memcpy(pair + 16, node, 16);
        }
        if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
    }

    memcpy(root_out, node, 16);
    return SHRINCS_OK;
}

/* ==================== Public SHRINCS API ==================== */

static int validate_fxmss_structure(uint8_t tree_shape, uint8_t tree_depth) {
    if (tree_shape != SHRINCS_FXMSS_SHAPE_UNBALANCED && tree_shape != SHRINCS_FXMSS_SHAPE_BALANCED) {
        return SHRINCS_ERR_INVALID_FXMSS;
    }
    if (tree_depth == 0u) {
        return SHRINCS_ERR_INVALID_FXMSS;
    }
    if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED && tree_depth > SHRINCS_BXMSS_MAX_DEPTH) {
        return SHRINCS_ERR_INVALID_FXMSS;
    }
    return SHRINCS_OK;
}

static int sf_leaf_select(
    uint8_t tree_shape,
    uint8_t tree_depth,
    int use_state_ctr,
    uint64_t state_ctr,
    uint64_t *leaf_index_out,
    uint8_t *leaf_height_out
) {
    if (!use_state_ctr) {
        return 0;
    }
    if (tree_shape == SHRINCS_FXMSS_SHAPE_UNBALANCED) {
        if (state_ctr == (uint64_t)tree_depth) {
            *leaf_index_out = 0;
            *leaf_height_out = (uint8_t)(SHRINCS_FXMSS_HEIGHT - tree_depth);
            return 1;
        } else if (state_ctr < (uint64_t)tree_depth) {
            *leaf_index_out = 1;
            *leaf_height_out = (uint8_t)(SHRINCS_FXMSS_HEIGHT - 1u - (uint8_t)state_ctr);
            return 1;
        }
    } else if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED) {
        if (tree_depth >= SHRINCS_FXMSS_INDEX_BITS || state_ctr < (1ULL << tree_depth)) {
            *leaf_index_out = state_ctr;
            *leaf_height_out = (uint8_t)(SHRINCS_FXMSS_HEIGHT - tree_depth);
            return 1;
        }
    }
    return 0;
}

int shrincs_keygen(
    const shrincs_hash_backend_t *backend,
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES],
    shrincs_bxmss8_cache_t *optional_cache,
    shrincs_sl_top_cache_t *optional_sl_cache
) {
    const uint8_t *sk_seed;
    const uint8_t *sk_prf;
    const uint8_t *pk_seed;
    uint8_t sl_root[16];
    uint8_t sf_root[16];
    int rc;

    if (backend == NULL || seed == NULL || seckey_out == NULL || pubkey_out == NULL) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    rc = validate_fxmss_structure(tree_shape, tree_depth);
    if (rc != SHRINCS_OK) {
        return rc;
    }
    if (optional_cache != NULL) {
        optional_cache->valid = 0;
    }
    if (optional_sl_cache != NULL) {
        optional_sl_cache->valid = 0;
    }

    sk_seed = seed;
    sk_prf = seed + 16;
    pk_seed = seed + 32;

    rc = xmss_treehash_and_auth(
        backend, sk_seed, pk_seed, (uint8_t)(SHRINCS_SPHX_LAYERS - 1u), 0, 0, 0,
        sl_root, NULL, optional_sl_cache
    );
    if (rc != SHRINCS_OK) {
        return rc;
    }

    if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED) {
        rc = fxmss_balanced_node_and_cache(
            backend, sk_seed, pk_seed, tree_depth, SHRINCS_FXMSS_HEIGHT, 0, sf_root, optional_cache
        );
    } else {
        rc = fxmss_unbalanced_node(
            backend, sk_seed, pk_seed, tree_depth, SHRINCS_FXMSS_HEIGHT, 0, sf_root
        );
    }
    if (rc != SHRINCS_OK) {
        return rc;
    }

    memcpy(seckey_out, sk_seed, 16);
    memcpy(seckey_out + 16, sk_prf, 16);
    memcpy(seckey_out + 32, pk_seed, 16);
    memcpy(seckey_out + 48, sl_root, 16);
    seckey_out[64] = tree_shape;
    seckey_out[65] = tree_depth;
    memcpy(seckey_out + 66, sf_root, 16);

    memcpy(pubkey_out, pk_seed, 16);
    memcpy(pubkey_out + 16, sl_root, 16);
    memcpy(pubkey_out + 32, sf_root, 16);
    return SHRINCS_OK;
}

int shrincs_build_sl_top_cache(
    const shrincs_hash_backend_t *backend,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    shrincs_sl_top_cache_t *cache_out
) {
    uint8_t computed_root[16];
    int rc;

    if (backend == NULL || seckey == NULL || cache_out == NULL) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    shrincs_memzero(cache_out, sizeof(*cache_out));

    rc = xmss_treehash_and_auth(
        backend, seckey, seckey + 32, (uint8_t)(SHRINCS_SPHX_LAYERS - 1u),
        0, 0, 0, computed_root, NULL, cache_out
    );
    if (rc != SHRINCS_OK) {
        shrincs_memzero(cache_out, sizeof(*cache_out));
        return rc;
    }
    if (memcmp(computed_root, seckey + 48, 16) != 0 ||
        memcmp(cache_out->nodes[0], seckey + 48, 16) != 0) {
        shrincs_memzero(cache_out, sizeof(*cache_out));
        return SHRINCS_ERR_INVALID_ARG;
    }
    return SHRINCS_OK;
}

int shrincs_pubkey_from_seckey(
    const uint8_t seckey[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES]
) {
    if (seckey == NULL || pubkey_out == NULL) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    memcpy(pubkey_out, seckey + 32, 32);
    memcpy(pubkey_out + 32, seckey + 66, 16);
    return SHRINCS_OK;
}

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
) {
    const uint8_t *sk_seed;
    const uint8_t *sk_prf;
    const uint8_t *pk_seed;
    const uint8_t *sl_root;
    const uint8_t *sf_root;
    uint8_t tree_shape;
    uint8_t tree_depth;
    uint64_t leaf_index = 0;
    uint8_t leaf_height = 0;
    uint8_t ctx_hdr[2];
    int rc;

    if (backend == NULL || seckey == NULL || sig_out == NULL || sig_len_out == NULL ||
        (message == NULL && message_len > 0) || (ctx == NULL && ctx_len > 0)) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    if (ctx_len > SHRINCS_MAX_CTX_BYTES) {
        return SHRINCS_ERR_CTX_TOO_LONG;
    }

    sk_seed = seckey;
    sk_prf = seckey + 16;
    pk_seed = seckey + 32;
    sl_root = seckey + 48;
    tree_shape = seckey[64];
    tree_depth = seckey[65];
    sf_root = seckey + 66;

    rc = validate_fxmss_structure(tree_shape, tree_depth);
    if (rc != SHRINCS_OK) {
        return rc;
    }

    ctx_hdr[0] = 0u;
    ctx_hdr[1] = (uint8_t)ctx_len;

    if (!sf_leaf_select(tree_shape, tree_depth, use_state_ctr, state_ctr, &leaf_index, &leaf_height)) {
        /* Stateless SLH-DSA path */
        uint8_t r[16];
        uint8_t msg_digest[32];
        uint8_t fors_pk[16];
        uint64_t tree_idx;
        uint32_t leaf_idx;
        const uint8_t *rand_ptr = (opt_rand_16 != NULL) ? opt_rand_16 : pk_seed;
        const shrincs_sl_top_cache_t *sl_cache_arg = NULL;
        shrincs_chunk_t sl_chunks[4];

        if (sig_out_cap < SHRINCS_SL_SIG_BYTES) {
            return SHRINCS_ERR_BUF_TOO_SMALL;
        }
        sl_chunks[0].data = ctx_hdr;
        sl_chunks[0].len = 2;
        sl_chunks[1].data = ctx;
        sl_chunks[1].len = ctx_len;
        sl_chunks[2].data = sf_root;
        sl_chunks[2].len = 16;
        sl_chunks[3].data = message;
        sl_chunks[3].len = message_len;

        rc = prf_msg_sl_chunks(backend, sk_prf, rand_ptr, sl_chunks, 4, r);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        rc = h_msg_sl_chunks(backend, r, pk_seed, sl_root, sl_chunks, 4, msg_digest);
        if (rc != SHRINCS_OK) {
            return rc;
        }

        tree_idx = load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES, 5) & ((1ULL << 36) - 1ULL);
        leaf_idx = (uint32_t)(load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES + 5, 2) & ((1u << 9) - 1u));

        sig_out[0] = SHRINCS_FXMSS_HEIGHT;
        memcpy(sig_out + 1, r, 16);

        rc = fors_sign_and_pk(
            backend, msg_digest, sk_seed, pk_seed, 0, tree_idx, leaf_idx,
            sig_out + 17, fors_pk
        );
        if (rc != SHRINCS_OK) {
            shrincs_memzero(sig_out, SHRINCS_SL_SIG_BYTES);
            return rc;
        }
        if (optional_sl_cache != NULL && optional_sl_cache->valid &&
            memcmp(optional_sl_cache->pk_seed, pk_seed, 16) == 0 &&
            memcmp(optional_sl_cache->sl_root, sl_root, 16) == 0 &&
            memcmp(optional_sl_cache->nodes[0], sl_root, 16) == 0) {
            sl_cache_arg = optional_sl_cache;
        }
        rc = hypertree_sign(
            backend, fors_pk, sk_seed, pk_seed, tree_idx, leaf_idx, sl_cache_arg,
            sig_out + 17 + SHRINCS_FORS_SIG_BYTES
        );
        if (rc != SHRINCS_OK) {
            shrincs_memzero(sig_out, SHRINCS_SL_SIG_BYTES);
            return rc;
        }

        *sig_len_out = SHRINCS_SL_SIG_BYTES;
        return SHRINCS_OK;
    }

    /* Stateful FXMSS path */
    {
        uint8_t leaf_depth = (uint8_t)(SHRINCS_FXMSS_HEIGHT - leaf_height);
        size_t idx_bits = (leaf_depth < SHRINCS_FXMSS_INDEX_BITS) ? leaf_depth : SHRINCS_FXMSS_INDEX_BITS;
        size_t leaf_idx_bytes = (idx_bits + 7u) / 8u;
        size_t total_len = 1u + 16u + leaf_idx_bytes + 2u + SHRINCS_WOTS_C_CHAINS * 16u + (size_t)leaf_depth * 16u;
        uint8_t r[16];
        uint8_t msg_digest[32];
        shrincs_chunk_t sf_chunks[4];
        uint8_t *fxmss_out;
        uint8_t level;
        int cache_ok = 0;

        if (sig_out_cap < total_len) {
            return SHRINCS_ERR_BUF_TOO_SMALL;
        }

        sf_chunks[0].data = ctx_hdr;
        sf_chunks[0].len = 2;
        sf_chunks[1].data = ctx;
        sf_chunks[1].len = ctx_len;
        sf_chunks[2].data = sl_root;
        sf_chunks[2].len = 16;
        sf_chunks[3].data = message;
        sf_chunks[3].len = message_len;

        rc = prf_msg_sf_chunks(backend, sk_prf, pk_seed, leaf_height, leaf_index, sf_chunks, 4, r);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        rc = h_msg_sf_chunks(backend, r, pk_seed, sf_root, leaf_height, leaf_index, sf_chunks, 4, msg_digest);
        if (rc != SHRINCS_OK) {
            return rc;
        }

        sig_out[0] = leaf_height;
        memcpy(sig_out + 1, r, 16);
        store_be_var(sig_out + 17, leaf_index, leaf_idx_bytes);
        fxmss_out = sig_out + 17u + leaf_idx_bytes;

        rc = wots_c_sign(
            backend, msg_digest, sk_seed, pk_seed, leaf_height, leaf_index,
            tree_shape, tree_depth, fxmss_out
        );
        if (rc != SHRINCS_OK) {
            shrincs_memzero(sig_out, total_len);
            return rc;
        }

        /* Authenticate optional BXMSS-8 public cache against pk_seed & sf_root */
        if (optional_cache != NULL && optional_cache->valid &&
            tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED && tree_depth == 8u &&
            memcmp(optional_cache->pk_seed, pk_seed, 16) == 0 &&
            memcmp(optional_cache->sf_root, sf_root, 16) == 0 &&
            memcmp(optional_cache->nodes[0], sf_root, 16) == 0) {
            cache_ok = 1;
        }

        for (level = 0; level < leaf_depth; level++) {
            uint64_t sib_idx = ((level < 64u) ? (leaf_index >> level) : 0ULL) ^ 1ULL;
            uint8_t sib_h = (uint8_t)(leaf_height + level);
            uint8_t *auth_slot = fxmss_out + 2u + SHRINCS_WOTS_C_CHAINS * 16u + (size_t)level * 16u;

            if (cache_ok) {
                uint8_t d = (uint8_t)(SHRINCS_FXMSS_HEIGHT - sib_h);
                size_t heap_idx = ((size_t)1u << d) + (size_t)sib_idx;
                memcpy(auth_slot, optional_cache->nodes[heap_idx - 1u], 16);
            } else if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED) {
                rc = fxmss_balanced_node_and_cache(
                    backend, sk_seed, pk_seed, tree_depth, sib_h, sib_idx, auth_slot, NULL
                );
                if (rc != SHRINCS_OK) {
                    shrincs_memzero(sig_out, total_len);
                    return rc;
                }
            } else {
                rc = fxmss_unbalanced_node(
                    backend, sk_seed, pk_seed, tree_depth, sib_h, sib_idx, auth_slot
                );
                if (rc != SHRINCS_OK) {
                    shrincs_memzero(sig_out, total_len);
                    return rc;
                }
            }
        }

        *sig_len_out = total_len;
        return SHRINCS_OK;
    }
}

int shrincs_verify(
    const shrincs_hash_backend_t *backend,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]
) {
    const uint8_t *pk_seed;
    const uint8_t *sl_root;
    const uint8_t *sf_root;
    uint8_t indicator;
    uint8_t ctx_hdr[2];
    int rc;

    if (backend == NULL || pubkey == NULL || (message == NULL && message_len > 0) ||
        (signature == NULL && signature_len > 0) || (ctx == NULL && ctx_len > 0)) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    if (ctx_len > SHRINCS_MAX_CTX_BYTES || signature_len == 0) {
        return 0;
    }

    pk_seed = pubkey;
    sl_root = pubkey + 16;
    sf_root = pubkey + 32;
    indicator = signature[0];
    ctx_hdr[0] = 0u;
    ctx_hdr[1] = (uint8_t)ctx_len;

    if (indicator == SHRINCS_FXMSS_HEIGHT) {
        uint8_t msg_digest[32];
        uint8_t fors_pk[16];
        uint64_t tree_idx;
        uint32_t leaf_idx;
        shrincs_chunk_t sl_chunks[4];
        int valid = 0;

        if (signature_len != SHRINCS_SL_SIG_BYTES) {
            return 0;
        }
        sl_chunks[0].data = ctx_hdr;
        sl_chunks[0].len = 2;
        sl_chunks[1].data = ctx;
        sl_chunks[1].len = ctx_len;
        sl_chunks[2].data = sf_root;
        sl_chunks[2].len = 16;
        sl_chunks[3].data = message;
        sl_chunks[3].len = message_len;

        rc = h_msg_sl_chunks(backend, signature + 1, pk_seed, sl_root, sl_chunks, 4, msg_digest);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        tree_idx = load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES, 5) & ((1ULL << 36) - 1ULL);
        leaf_idx = (uint32_t)(load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES + 5, 2) & ((1u << 9) - 1u));

        rc = fors_pk_from_sig(backend, signature + 17, msg_digest, pk_seed, 0, tree_idx, leaf_idx, fors_pk);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        rc = hypertree_verify(
            backend, fors_pk, signature + 17 + SHRINCS_FORS_SIG_BYTES, pk_seed,
            tree_idx, leaf_idx, sl_root, &valid
        );
        if (rc != SHRINCS_OK) {
            return rc;
        }
        return valid;
    }

    /* Stateful verification */
    {
        uint8_t leaf_height = indicator;
        uint8_t leaf_depth = (uint8_t)(SHRINCS_FXMSS_HEIGHT - leaf_height);
        size_t idx_bits = (leaf_depth < SHRINCS_FXMSS_INDEX_BITS) ? leaf_depth : SHRINCS_FXMSS_INDEX_BITS;
        size_t leaf_idx_bytes = (idx_bits + 7u) / 8u;
        size_t expected_len = 1u + 16u + leaf_idx_bytes + 2u + SHRINCS_WOTS_C_CHAINS * 16u + (size_t)leaf_depth * 16u;
        uint64_t leaf_index;
        uint8_t msg_digest[32];
        uint8_t recovered_root[16];
        shrincs_chunk_t sf_chunks[4];
        int valid_ctr = 0;

        if (signature_len < SHRINCS_SF_SIG_MIN_BYTES || signature_len > SHRINCS_SF_SIG_MAX_BYTES ||
            signature_len != expected_len) {
            return 0;
        }

        leaf_index = load_be_var(signature + 17, leaf_idx_bytes);
        if (leaf_depth < SHRINCS_FXMSS_INDEX_BITS && leaf_index >= (1ULL << leaf_depth)) {
            return 0;
        }

        sf_chunks[0].data = ctx_hdr;
        sf_chunks[0].len = 2;
        sf_chunks[1].data = ctx;
        sf_chunks[1].len = ctx_len;
        sf_chunks[2].data = sl_root;
        sf_chunks[2].len = 16;
        sf_chunks[3].data = message;
        sf_chunks[3].len = message_len;

        rc = h_msg_sf_chunks(backend, signature + 1, pk_seed, sf_root, leaf_height, leaf_index, sf_chunks, 4, msg_digest);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        rc = fxmss_pk_from_sig(
            backend, leaf_index, leaf_height,
            signature + 17u + leaf_idx_bytes, signature_len - (17u + leaf_idx_bytes),
            msg_digest, pk_seed, recovered_root, &valid_ctr
        );
        if (rc != SHRINCS_OK) {
            return rc;
        }
        if (!valid_ctr) {
            return 0;
        }
        return (memcmp(recovered_root, sf_root, 16) == 0) ? 1 : 0;
    }
}

/* ==================== Software Convenience Wrappers ==================== */

int shrincs_sw_keygen(
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES]
) {
    shrincs_hash_backend_t sw;
    shrincs_hash_backend_sw_init(&sw);
    return shrincs_keygen(&sw, seed, tree_shape, tree_depth, seckey_out, pubkey_out, NULL, NULL);
}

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
) {
    shrincs_hash_backend_t sw;
    shrincs_hash_backend_sw_init(&sw);
    return shrincs_sign(
        &sw, message, message_len, ctx, ctx_len, seckey,
        use_state_ctr, state_ctr, opt_rand_16, NULL, NULL,
        sig_out, sig_out_cap, sig_len_out
    );
}

int shrincs_sw_verify(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t pubkey[SHRINCS_PUBKEY_BYTES]
) {
    shrincs_hash_backend_t sw;
    shrincs_hash_backend_sw_init(&sw);
    return shrincs_verify(&sw, message, message_len, signature, signature_len, ctx, ctx_len, pubkey);
}

/* ==================== EXPERIMENTAL: Top-Layer Hypertree Pruning (1 Leftmost Path) ==================== */

static void pack_surrogate_adrs(
    uint8_t adrs[22],
    uint8_t layer,
    uint64_t tree_addr,
    uint32_t node_height,
    uint32_t node_index
) {
    adrs[0] = layer;
    store_be64(adrs + 1, tree_addr);
    adrs[9] = ADRS_EXP_SURROGATE;
    adrs[10] = 0u;
    adrs[11] = 0u;
    adrs[12] = 0u;
    adrs[13] = 0u;
    adrs[14] = (uint8_t)(node_height >> 24);
    adrs[15] = (uint8_t)(node_height >> 16);
    adrs[16] = (uint8_t)(node_height >> 8);
    adrs[17] = (uint8_t)(node_height);
    adrs[18] = (uint8_t)(node_index >> 24);
    adrs[19] = (uint8_t)(node_index >> 16);
    adrs[20] = (uint8_t)(node_index >> 8);
    adrs[21] = (uint8_t)(node_index);
}

static int xmss_pruned_top1_root_and_auth(
    const shrincs_hash_backend_t *backend,
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint8_t layer,
    uint64_t tree_addr,
    uint8_t root_out[16],
    uint8_t *auth_out /* 9 * 16 bytes if non-NULL */
) {
    uint8_t node[16];
    uint8_t sib[16];
    uint8_t pair[32];
    uint8_t adrs[22];
    uint32_t h;

    /* Only leaf 0 (leftmost) is a genuine WOTS-TW public key. */
    if (wots_tw_pk_gen(backend, sk_seed, pk_seed, layer, tree_addr, 0u, node) != SHRINCS_OK) {
        return SHRINCS_ERR_HASH_FAIL;
    }

    /* All 9 right-sibling subtrees on leaf 0's path are deterministic PRF surrogates. */
    for (h = 0; h < SHRINCS_SPHX_XMSS_HEIGHT; h++) {
        pack_surrogate_adrs(adrs, layer, tree_addr, h, 1u);
        if (hash_prf(backend, pk_seed, sk_seed, adrs, sib) != SHRINCS_OK) {
            return SHRINCS_ERR_HASH_FAIL;
        }
        if (auth_out != NULL) {
            memcpy(auth_out + h * 16u, sib, 16);
        }
        if (root_out != NULL) {
            memcpy(pair, node, 16);
            memcpy(pair + 16, sib, 16);
            shrincs_address_pack(adrs, layer, tree_addr, ADRS_SL_XMSS_TREE, 0u, h + 1u, 0u);
            if (tweak_hash_n(backend, pk_seed, adrs, pair, 32, node) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
        }
    }

    if (root_out != NULL) {
        memcpy(root_out, node, 16);
    }
    return SHRINCS_OK;
}

static int hypertree_sign_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t msg_in[16],
    const uint8_t sk_seed[16],
    const uint8_t pk_seed[16],
    uint64_t tree_index,
    uint32_t leaf_index,
    uint8_t sig_out[SHRINCS_HYPERTREE_SIG_BYTES]
) {
    uint8_t cur_msg[16];
    uint8_t next_root[16];
    uint32_t j;

    memcpy(cur_msg, msg_in, 16);
    for (j = 0; j < SHRINCS_SPHX_LAYERS; j++) {
        uint8_t *layer_sig = sig_out + j * SHRINCS_XMSS_SIG_BYTES;
        if (j + 1u < SHRINCS_SPHX_LAYERS) {
            if (wots_tw_sign(backend, cur_msg, sk_seed, pk_seed, (uint8_t)j, tree_index, leaf_index, layer_sig) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            if (xmss_treehash_and_auth(
                    backend, sk_seed, pk_seed, (uint8_t)j, tree_index, 1, leaf_index,
                    next_root, layer_sig + SHRINCS_WOTS_TW_CHAINS * 16u, NULL
                ) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            memcpy(cur_msg, next_root, 16);
            leaf_index = (uint32_t)(tree_index & ((1u << SHRINCS_SPHX_XMSS_HEIGHT) - 1u));
            tree_index >>= SHRINCS_SPHX_XMSS_HEIGHT;
        } else {
            uint8_t adrs[22];
            uint32_t h;
            if (tree_index != 0u || leaf_index != 0u) {
                return SHRINCS_ERR_INVALID_ARG;
            }
            if (wots_tw_sign(backend, cur_msg, sk_seed, pk_seed, (uint8_t)j, 0u, 0u, layer_sig) != SHRINCS_OK) {
                return SHRINCS_ERR_HASH_FAIL;
            }
            /* Populate auth path directly from the 9 deterministic subtree surrogates. */
            for (h = 0; h < SHRINCS_SPHX_XMSS_HEIGHT; h++) {
                pack_surrogate_adrs(adrs, (uint8_t)j, 0u, h, 1u);
                if (hash_prf(backend, pk_seed, sk_seed, adrs, layer_sig + SHRINCS_WOTS_TW_CHAINS * 16u + h * 16u) != SHRINCS_OK) {
                    return SHRINCS_ERR_HASH_FAIL;
                }
            }
        }
        emit_progress("HYPERTREE", j + 1u, SHRINCS_SPHX_LAYERS);
    }
    return SHRINCS_OK;
}

int shrincs_keygen_exp_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t seed[SHRINCS_SEED_BYTES],
    uint8_t tree_shape,
    uint8_t tree_depth,
    uint8_t seckey_out[SHRINCS_SECKEY_BYTES],
    uint8_t pubkey_out[SHRINCS_PUBKEY_BYTES],
    shrincs_bxmss8_cache_t *optional_cache
) {
    const uint8_t *sk_seed;
    const uint8_t *sk_prf;
    const uint8_t *pk_seed;
    uint8_t sl_root[16];
    uint8_t sf_root[16];
    int rc;

    if (backend == NULL || seed == NULL || seckey_out == NULL || pubkey_out == NULL) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    rc = validate_fxmss_structure(tree_shape, tree_depth);
    if (rc != SHRINCS_OK) {
        return rc;
    }
    if (optional_cache != NULL) {
        optional_cache->valid = 0;
    }

    sk_seed = seed;
    sk_prf = seed + 16;
    pk_seed = seed + 32;

    rc = xmss_pruned_top1_root_and_auth(
        backend, sk_seed, pk_seed, (uint8_t)(SHRINCS_SPHX_LAYERS - 1u), 0u, sl_root, NULL
    );
    if (rc != SHRINCS_OK) {
        return rc;
    }
    emit_progress("SL_XMSS", 1u, 1u);

    if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED) {
        rc = fxmss_balanced_node_and_cache(
            backend, sk_seed, pk_seed, tree_depth, SHRINCS_FXMSS_HEIGHT, 0, sf_root, optional_cache
        );
    } else {
        rc = fxmss_unbalanced_node(
            backend, sk_seed, pk_seed, tree_depth, SHRINCS_FXMSS_HEIGHT, 0, sf_root
        );
    }
    if (rc != SHRINCS_OK) {
        return rc;
    }

    memcpy(seckey_out, sk_seed, 16);
    memcpy(seckey_out + 16, sk_prf, 16);
    memcpy(seckey_out + 32, pk_seed, 16);
    memcpy(seckey_out + 48, sl_root, 16);
    seckey_out[64] = tree_shape;
    seckey_out[65] = tree_depth;
    memcpy(seckey_out + 66, sf_root, 16);

    memcpy(pubkey_out, pk_seed, 16);
    memcpy(pubkey_out + 16, sl_root, 16);
    memcpy(pubkey_out + 32, sf_root, 16);
    return SHRINCS_OK;
}

int shrincs_is_exp_pruned_top1(
    const shrincs_hash_backend_t *backend,
    const uint8_t seckey[SHRINCS_SECKEY_BYTES]
) {
    uint8_t computed_root[16];
    int rc;

    if (backend == NULL || seckey == NULL) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    rc = xmss_pruned_top1_root_and_auth(
        backend, seckey, seckey + 32, (uint8_t)(SHRINCS_SPHX_LAYERS - 1u),
        0u, computed_root, NULL
    );
    if (rc != SHRINCS_OK) {
        return rc;
    }
    return (memcmp(computed_root, seckey + 48, 16) == 0) ? 1 : 0;
}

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
) {
    const uint8_t *sk_seed;
    const uint8_t *sk_prf;
    const uint8_t *pk_seed;
    const uint8_t *sl_root;
    const uint8_t *sf_root;
    uint8_t tree_shape;
    uint8_t tree_depth;
    uint64_t leaf_index = 0;
    uint8_t leaf_height = 0;
    uint8_t ctx_hdr[2];
    uint8_t r_base[16];
    uint8_t r[16];
    uint8_t msg_digest[32];
    uint8_t fors_pk[16];
    uint64_t tree_idx = 0;
    uint32_t leaf_idx = 0;
    uint32_t trial;
    int found = 0;
    const uint8_t *rand_ptr;
    shrincs_chunk_t sl_chunks[4];
    int rc;

    if (grind_trials_out != NULL) {
        *grind_trials_out = 0u;
    }
    if (backend == NULL || seckey == NULL || sig_out == NULL || sig_len_out == NULL ||
        (message == NULL && message_len > 0) || (ctx == NULL && ctx_len > 0)) {
        return SHRINCS_ERR_INVALID_ARG;
    }
    if (ctx_len > SHRINCS_MAX_CTX_BYTES) {
        return SHRINCS_ERR_CTX_TOO_LONG;
    }

    tree_shape = seckey[64];
    tree_depth = seckey[65];
    rc = validate_fxmss_structure(tree_shape, tree_depth);
    if (rc != SHRINCS_OK) {
        return rc;
    }

    /* Stateful FXMSS path is unchanged by hypertree pruning. */
    if (sf_leaf_select(tree_shape, tree_depth, use_state_ctr, state_ctr, &leaf_index, &leaf_height)) {
        return shrincs_sign(
            backend, message, message_len, ctx, ctx_len, seckey,
            use_state_ctr, state_ctr, opt_rand_16, optional_cache, NULL,
            sig_out, sig_out_cap, sig_len_out
        );
    }

    if (sig_out_cap < SHRINCS_SL_SIG_BYTES) {
        return SHRINCS_ERR_BUF_TOO_SMALL;
    }

    sk_seed = seckey;
    sk_prf = seckey + 16;
    pk_seed = seckey + 32;
    sl_root = seckey + 48;
    sf_root = seckey + 66;
    rand_ptr = (opt_rand_16 != NULL) ? opt_rand_16 : pk_seed;

    ctx_hdr[0] = 0u;
    ctx_hdr[1] = (uint8_t)ctx_len;
    sl_chunks[0].data = ctx_hdr;
    sl_chunks[0].len = 2;
    sl_chunks[1].data = ctx;
    sl_chunks[1].len = ctx_len;
    sl_chunks[2].data = sf_root;
    sl_chunks[2].len = 16;
    sl_chunks[3].data = message;
    sl_chunks[3].len = message_len;

    rc = prf_msg_sl_chunks(backend, sk_prf, rand_ptr, sl_chunks, 4, r_base);
    if (rc != SHRINCS_OK) {
        return rc;
    }

    /* Grind R until top-layer (layer 4) leaf index == 0 (leftmost path). */
    for (trial = 0; trial < SHRINCS_EXP_PRUNE_TOP1_MAX_GRIND; trial++) {
        memcpy(r, r_base, 16);
        r[12] ^= (uint8_t)(trial >> 24);
        r[13] ^= (uint8_t)(trial >> 16);
        r[14] ^= (uint8_t)(trial >> 8);
        r[15] ^= (uint8_t)(trial);

        rc = h_msg_sl_chunks(backend, r, pk_seed, sl_root, sl_chunks, 4, msg_digest);
        if (rc != SHRINCS_OK) {
            return rc;
        }
        tree_idx = load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES, 5) & ((1ULL << 36) - 1ULL);
        if (((tree_idx >> 27) & 0x1FFULL) == 0ULL) {
            leaf_idx = (uint32_t)(load_be_var(msg_digest + SHRINCS_FORS_DIGEST_BYTES + 5, 2) & ((1u << 9) - 1u));
            found = 1;
            if (grind_trials_out != NULL) {
                *grind_trials_out = trial + 1u;
            }
            break;
        }
    }
    if (!found) {
        return SHRINCS_ERR_GRIND_EXHAUSTED;
    }

    sig_out[0] = SHRINCS_FXMSS_HEIGHT;
    memcpy(sig_out + 1, r, 16);

    rc = fors_sign_and_pk(
        backend, msg_digest, sk_seed, pk_seed, 0, tree_idx, leaf_idx,
        sig_out + 17, fors_pk
    );
    if (rc != SHRINCS_OK) {
        shrincs_memzero(sig_out, SHRINCS_SL_SIG_BYTES);
        return rc;
    }
    rc = hypertree_sign_pruned_top1(
        backend, fors_pk, sk_seed, pk_seed, tree_idx, leaf_idx,
        sig_out + 17 + SHRINCS_FORS_SIG_BYTES
    );
    if (rc != SHRINCS_OK) {
        shrincs_memzero(sig_out, SHRINCS_SL_SIG_BYTES);
        return rc;
    }

    *sig_len_out = SHRINCS_SL_SIG_BYTES;
    return SHRINCS_OK;
}
