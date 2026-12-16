#include "kef_raw.h"

#include <string.h>

/* ==================== Pure C99 FIPS 197 AES-256 + SP 800-38D GCM ==================== */

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t AES_RCON[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

static inline uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0u));
}

static void aes256_key_expand(const uint8_t key[32], uint8_t rk[240]) {
    size_t i;
    uint8_t tmp[4];
    memcpy(rk, key, 32);
    for (i = 8; i < 60; i++) {
        memcpy(tmp, rk + (i - 1) * 4, 4);
        if (i % 8 == 0) {
            uint8_t t = tmp[0];
            tmp[0] = AES_SBOX[tmp[1]] ^ AES_RCON[(i / 8) - 1];
            tmp[1] = AES_SBOX[tmp[2]];
            tmp[2] = AES_SBOX[tmp[3]];
            tmp[3] = AES_SBOX[t];
        } else if (i % 8 == 4) {
            tmp[0] = AES_SBOX[tmp[0]];
            tmp[1] = AES_SBOX[tmp[1]];
            tmp[2] = AES_SBOX[tmp[2]];
            tmp[3] = AES_SBOX[tmp[3]];
        }
        rk[i * 4 + 0] = rk[(i - 8) * 4 + 0] ^ tmp[0];
        rk[i * 4 + 1] = rk[(i - 8) * 4 + 1] ^ tmp[1];
        rk[i * 4 + 2] = rk[(i - 8) * 4 + 2] ^ tmp[2];
        rk[i * 4 + 3] = rk[(i - 8) * 4 + 3] ^ tmp[3];
    }
    shrincs_memzero(tmp, sizeof(tmp));
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    size_t r, i;
    for (i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (r = 1; r <= 14; r++) {
        uint8_t t;
        for (i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
        /* ShiftRows */
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r < 14) {
            for (i = 0; i < 4; i++) {
                uint8_t *c = s + i * 4;
                uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
                uint8_t tx = a0 ^ a1 ^ a2 ^ a3;
                c[0] ^= tx ^ xtime(a0 ^ a1);
                c[1] ^= tx ^ xtime(a1 ^ a2);
                c[2] ^= tx ^ xtime(a2 ^ a3);
                c[3] ^= tx ^ xtime(a3 ^ a0);
            }
        }
        for (i = 0; i < 16; i++) s[i] ^= rk[r * 16 + i];
    }
    memcpy(out, s, 16);
    shrincs_memzero(s, sizeof(s));
}

static void ghash_mul(uint8_t x[16], const uint8_t y[16]) {
    uint8_t z[16], v[16];
    int bit, i;
    memset(z, 0, 16);
    memcpy(v, y, 16);
    for (bit = 0; bit < 128; bit++) {
        if ((x[bit / 8] >> (7 - (bit % 8))) & 1u) {
            for (i = 0; i < 16; i++) z[i] ^= v[i];
        }
        {
            uint8_t lsb = v[15] & 1u;
            for (i = 15; i > 0; i--) {
                v[i] = (uint8_t)((v[i] >> 1) | ((v[i - 1] & 1u) << 7));
            }
            v[0] >>= 1;
            if (lsb) v[0] ^= 0xE1u;
        }
    }
    memcpy(x, z, 16);
}

static void inc32(uint8_t ctr[16]) {
    uint32_t c = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
                 ((uint32_t)ctr[14] << 8) | ctr[15];
    c += 1u;
    ctr[12] = (uint8_t)(c >> 24);
    ctr[13] = (uint8_t)(c >> 16);
    ctr[14] = (uint8_t)(c >> 8);
    ctr[15] = (uint8_t)(c);
}

int kef_aes256_gcm_sw(
    void *user_ctx,
    int decrypt,
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *input,
    size_t len,
    uint8_t *output,
    uint8_t tag16_out[16]
) {
    uint8_t rk[240], h[16], j0[16], ctr[16], s[16], ks[16], len_blk[16], s0[16];
    uint64_t txt_bits = (uint64_t)len * 8u;
    size_t off, i;
    (void)user_ctx;

    if (key == NULL || iv == NULL || tag16_out == NULL ||
        (len > 0 && (input == NULL || output == NULL))) {
        return -1;
    }

    aes256_key_expand(key, rk);
    memset(h, 0, 16);
    aes256_encrypt_block(rk, h, h);

    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(ctr, j0, 16);
    inc32(ctr);

    memset(s, 0, 16);
    for (off = 0; off < len; off += 16) {
        size_t chunk = (len - off < 16) ? (len - off) : 16;
        aes256_encrypt_block(rk, ctr, ks);
        inc32(ctr);
        for (i = 0; i < chunk; i++) {
            uint8_t in_b = input[off + i];
            uint8_t out_b = (uint8_t)(in_b ^ ks[i]);
            output[off + i] = out_b;
            /* GHASH always hashes CIPHERTEXT */
            s[i] ^= decrypt ? in_b : out_b;
        }
        ghash_mul(s, h);
    }

    memset(len_blk, 0, 16);
    for (i = 0; i < 8; i++) {
        len_blk[8 + i] = (uint8_t)(txt_bits >> (56 - 8 * i));
    }
    for (i = 0; i < 16; i++) s[i] ^= len_blk[i];
    ghash_mul(s, h);

    aes256_encrypt_block(rk, j0, s0);
    for (i = 0; i < 16; i++) tag16_out[i] = (uint8_t)(s[i] ^ s0[i]);

    shrincs_memzero(rk, sizeof(rk));
    shrincs_memzero(h, sizeof(h));
    shrincs_memzero(s, sizeof(s));
    shrincs_memzero(ks, sizeof(ks));
    shrincs_memzero(s0, sizeof(s0));
    return 0;
}

/* ==================== KEF v20 Raw Encrypt / Decrypt ==================== */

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
) {
    uint8_t derived_key[32];
    uint8_t tag16[16];
    size_t needed;

    if (hash_backend == NULL || aes_gcm == NULL || iv == NULL || plaintext == NULL ||
        plaintext_len == 0 || payload_out == NULL || payload_len_out == NULL) {
        return -1;
    }
    if (plaintext_len > ((size_t)-1) - KEF_V20_IV_BYTES - KEF_V20_TAG_BYTES) {
        return -1;
    }
    needed = KEF_V20_IV_BYTES + plaintext_len + KEF_V20_TAG_BYTES;
    if (payload_cap < needed) {
        return -1;
    }

    if (shrincs_pbkdf2_hmac_sha256(
            hash_backend, password, password_len, salt, salt_len, iterations, derived_key, 32
        ) != 0) {
        shrincs_memzero(derived_key, sizeof(derived_key));
        return -1;
    }

    memcpy(payload_out, iv, KEF_V20_IV_BYTES);
    if (aes_gcm(
            aes_ctx, 0, derived_key, iv, plaintext, plaintext_len,
            payload_out + KEF_V20_IV_BYTES, tag16
        ) != 0) {
        shrincs_memzero(derived_key, sizeof(derived_key));
        return -1;
    }
    memcpy(payload_out + KEF_V20_IV_BYTES + plaintext_len, tag16, KEF_V20_TAG_BYTES);
    *payload_len_out = needed;

    shrincs_memzero(derived_key, sizeof(derived_key));
    shrincs_memzero(tag16, sizeof(tag16));
    return 0;
}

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
) {
    uint8_t derived_key[32];
    uint8_t tag16[16];
    size_t cipher_len;
    const uint8_t *iv;
    const uint8_t *ciphertext;
    const uint8_t *expected_tag;
    uint8_t diff = 0;
    size_t i;

    if (hash_backend == NULL || aes_gcm == NULL || payload == NULL ||
        plaintext_out == NULL || plaintext_len_out == NULL) {
        return -1;
    }
    if (payload_len <= KEF_V20_IV_BYTES + KEF_V20_TAG_BYTES) {
        return -1;
    }
    cipher_len = payload_len - KEF_V20_IV_BYTES - KEF_V20_TAG_BYTES;
    if (plaintext_cap < cipher_len) {
        return -1;
    }

    iv = payload;
    ciphertext = payload + KEF_V20_IV_BYTES;
    expected_tag = payload + KEF_V20_IV_BYTES + cipher_len;

    if (shrincs_pbkdf2_hmac_sha256(
            hash_backend, password, password_len, salt, salt_len, iterations, derived_key, 32
        ) != 0) {
        shrincs_memzero(derived_key, sizeof(derived_key));
        return -1;
    }

    if (aes_gcm(aes_ctx, 1, derived_key, iv, ciphertext, cipher_len, plaintext_out, tag16) != 0) {
        shrincs_memzero(derived_key, sizeof(derived_key));
        shrincs_memzero(plaintext_out, cipher_len);
        return -1;
    }

    for (i = 0; i < KEF_V20_TAG_BYTES; i++) {
        diff |= (uint8_t)(tag16[i] ^ expected_tag[i]);
    }
    shrincs_memzero(derived_key, sizeof(derived_key));
    shrincs_memzero(tag16, sizeof(tag16));

    if (diff != 0) {
        shrincs_memzero(plaintext_out, cipher_len);
        return -2;
    }
    *plaintext_len_out = cipher_len;
    return 0;
}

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
) {
    shrincs_hash_backend_t sw;
    shrincs_hash_backend_sw_init(&sw);
    return kef_v20_encrypt_raw(
        &sw, kef_aes256_gcm_sw, NULL, password, password_len, salt, salt_len,
        iterations, iv, plaintext, plaintext_len, payload_out, payload_cap, payload_len_out
    );
}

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
) {
    shrincs_hash_backend_t sw;
    shrincs_hash_backend_sw_init(&sw);
    return kef_v20_decrypt_raw(
        &sw, kef_aes256_gcm_sw, NULL, password, password_len, salt, salt_len,
        iterations, payload, payload_len, plaintext_out, plaintext_cap, plaintext_len_out
    );
}
