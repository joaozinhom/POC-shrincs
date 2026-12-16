#include "sha256_sw.h"

#include <string.h>

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

void shrincs_memzero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    size_t i;
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4 + 0] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];

    for (i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
    shrincs_memzero(w, sizeof(w));
}

void shrincs_sha256_sw_init(shrincs_sha256_sw_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_bytes = 0;
    ctx->buffer_len = 0;
}

void shrincs_sha256_sw_update(shrincs_sha256_sw_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t offset = 0;
    if (len == 0) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;

    if (ctx->buffer_len > 0) {
        size_t take = 64 - ctx->buffer_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        offset += take;
        if (ctx->buffer_len == 64) {
            sha256_compress(ctx->state, ctx->buffer);
            ctx->buffer_len = 0;
        }
    }

    while (offset + 64 <= len) {
        sha256_compress(ctx->state, data + offset);
        offset += 64;
    }

    if (offset < len) {
        ctx->buffer_len = len - offset;
        memcpy(ctx->buffer, data + offset, ctx->buffer_len);
    }
}

void shrincs_sha256_sw_final(shrincs_sha256_sw_ctx_t *ctx, uint8_t out[32]) {
    uint64_t total_bits = ctx->total_bytes * 8u;
    size_t i;

    ctx->buffer[ctx->buffer_len++] = 0x80u;
    if (ctx->buffer_len > 56) {
        memset(ctx->buffer + ctx->buffer_len, 0, 64 - ctx->buffer_len);
        sha256_compress(ctx->state, ctx->buffer);
        ctx->buffer_len = 0;
    }
    memset(ctx->buffer + ctx->buffer_len, 0, 56 - ctx->buffer_len);
    for (i = 0; i < 8; i++) {
        ctx->buffer[56 + i] = (uint8_t)(total_bits >> (56 - i * 8));
    }
    sha256_compress(ctx->state, ctx->buffer);

    for (i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
    shrincs_memzero(ctx, sizeof(*ctx));
}

int shrincs_sha256_sw_one_shot(void *user_ctx, const uint8_t *data, size_t len, uint8_t out[32]) {
    shrincs_sha256_sw_ctx_t ctx;
    (void)user_ctx;
    if ((data == NULL && len > 0) || out == NULL) {
        return -1;
    }
    shrincs_sha256_sw_init(&ctx);
    shrincs_sha256_sw_update(&ctx, data, len);
    shrincs_sha256_sw_final(&ctx, out);
    return 0;
}

int shrincs_sha256_sw_chunks(
    void *user_ctx,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
) {
    shrincs_sha256_sw_ctx_t ctx;
    size_t i;
    (void)user_ctx;
    if (out == NULL || (chunks == NULL && num_chunks > 0)) {
        return -1;
    }
    shrincs_sha256_sw_init(&ctx);
    for (i = 0; i < num_chunks; i++) {
        if (chunks[i].len > 0) {
            if (chunks[i].data == NULL) {
                shrincs_memzero(&ctx, sizeof(ctx));
                return -1;
            }
            shrincs_sha256_sw_update(&ctx, chunks[i].data, chunks[i].len);
        }
    }
    shrincs_sha256_sw_final(&ctx, out);
    return 0;
}

void shrincs_hash_backend_sw_init(shrincs_hash_backend_t *backend) {
    backend->user_ctx = NULL;
    backend->hash_one_shot = shrincs_sha256_sw_one_shot;
    backend->hash_chunks = shrincs_sha256_sw_chunks;
}

int shrincs_hmac_sha256_chunks(
    const shrincs_hash_backend_t *backend,
    const uint8_t *key,
    size_t key_len,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
) {
    uint8_t key_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_digest[32];
    shrincs_chunk_t inner_chunks[16];
    shrincs_chunk_t outer_chunks[2];
    size_t i;
    int rc;

    if (backend == NULL || backend->hash_one_shot == NULL || backend->hash_chunks == NULL ||
        out == NULL || num_chunks > 15 || (key == NULL && key_len > 0)) {
        return -1;
    }

    memset(key_block, 0, sizeof(key_block));
    if (key_len > 64) {
        if (backend->hash_one_shot(backend->user_ctx, key, key_len, key_block) != 0) {
            shrincs_memzero(key_block, sizeof(key_block));
            return -1;
        }
    } else if (key_len > 0) {
        memcpy(key_block, key, key_len);
    }

    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(key_block[i] ^ 0x5cu);
    }

    inner_chunks[0].data = ipad;
    inner_chunks[0].len = 64;
    for (i = 0; i < num_chunks; i++) {
        inner_chunks[1 + i] = chunks[i];
    }

    rc = backend->hash_chunks(backend->user_ctx, inner_chunks, 1 + num_chunks, inner_digest);
    if (rc == 0) {
        outer_chunks[0].data = opad;
        outer_chunks[0].len = 64;
        outer_chunks[1].data = inner_digest;
        outer_chunks[1].len = 32;
        rc = backend->hash_chunks(backend->user_ctx, outer_chunks, 2, out);
    }

    shrincs_memzero(key_block, sizeof(key_block));
    shrincs_memzero(ipad, sizeof(ipad));
    shrincs_memzero(opad, sizeof(opad));
    shrincs_memzero(inner_digest, sizeof(inner_digest));
    return rc;
}

int shrincs_pbkdf2_hmac_sha256(
    const shrincs_hash_backend_t *backend,
    const uint8_t *password,
    size_t password_len,
    const uint8_t *salt,
    size_t salt_len,
    uint32_t iterations,
    uint8_t *out,
    size_t out_len
) {
    uint32_t block_idx = 1;
    size_t produced = 0;
    uint8_t u[32];
    uint8_t t[32];
    uint8_t be_idx[4];

    if (backend == NULL || iterations == 0 || out == NULL || out_len == 0) {
        return -1;
    }

    while (produced < out_len) {
        shrincs_chunk_t init_chunks[2];
        shrincs_chunk_t iter_chunk;
        uint32_t iter;
        size_t copy_len;
        size_t j;

        be_idx[0] = (uint8_t)(block_idx >> 24);
        be_idx[1] = (uint8_t)(block_idx >> 16);
        be_idx[2] = (uint8_t)(block_idx >> 8);
        be_idx[3] = (uint8_t)(block_idx);

        init_chunks[0].data = salt;
        init_chunks[0].len = salt_len;
        init_chunks[1].data = be_idx;
        init_chunks[1].len = 4;

        if (shrincs_hmac_sha256_chunks(backend, password, password_len, init_chunks, 2, u) != 0) {
            shrincs_memzero(u, sizeof(u));
            shrincs_memzero(t, sizeof(t));
            return -1;
        }
        memcpy(t, u, 32);

        iter_chunk.data = u;
        iter_chunk.len = 32;
        for (iter = 1; iter < iterations; iter++) {
            if (shrincs_hmac_sha256_chunks(backend, password, password_len, &iter_chunk, 1, u) != 0) {
                shrincs_memzero(u, sizeof(u));
                shrincs_memzero(t, sizeof(t));
                return -1;
            }
            for (j = 0; j < 32; j++) {
                t[j] ^= u[j];
            }
        }

        copy_len = out_len - produced;
        if (copy_len > 32) {
            copy_len = 32;
        }
        memcpy(out + produced, t, copy_len);
        produced += copy_len;
        block_idx++;
    }

    shrincs_memzero(u, sizeof(u));
    shrincs_memzero(t, sizeof(t));
    return 0;
}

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
) {
    uint8_t zero_salt[32];
    uint8_t prk[32];
    uint8_t prev_t[32];
    size_t produced = 0;
    uint8_t counter = 1;
    shrincs_chunk_t extract_chunk;

    if (backend == NULL || okm == NULL || okm_len == 0 || okm_len > 255u * 32u ||
        (ikm == NULL && ikm_len > 0) || (info == NULL && info_len > 0) ||
        (salt == NULL && salt_len > 0)) {
        return -1;
    }

    memset(zero_salt, 0, sizeof(zero_salt));
    if (salt == NULL || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    extract_chunk.data = ikm;
    extract_chunk.len = ikm_len;
    if (shrincs_hmac_sha256_chunks(backend, salt, salt_len, &extract_chunk, 1, prk) != 0) {
        shrincs_memzero(prk, sizeof(prk));
        return -1;
    }

    while (produced < okm_len) {
        shrincs_chunk_t expand_chunks[3];
        size_t n_chunks = 0;
        size_t copy_len;

        if (counter > 1) {
            expand_chunks[n_chunks].data = prev_t;
            expand_chunks[n_chunks].len = 32;
            n_chunks++;
        }
        if (info != NULL && info_len > 0) {
            expand_chunks[n_chunks].data = info;
            expand_chunks[n_chunks].len = info_len;
            n_chunks++;
        }
        expand_chunks[n_chunks].data = &counter;
        expand_chunks[n_chunks].len = 1;
        n_chunks++;

        if (shrincs_hmac_sha256_chunks(backend, prk, 32, expand_chunks, n_chunks, prev_t) != 0) {
            shrincs_memzero(prk, sizeof(prk));
            shrincs_memzero(prev_t, sizeof(prev_t));
            return -1;
        }

        copy_len = okm_len - produced;
        if (copy_len > 32) {
            copy_len = 32;
        }
        memcpy(okm + produced, prev_t, copy_len);
        produced += copy_len;
        counter++;
    }

    shrincs_memzero(prk, sizeof(prk));
    shrincs_memzero(prev_t, sizeof(prev_t));
    return 0;
}
