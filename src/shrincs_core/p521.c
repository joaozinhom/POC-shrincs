#include "p521.h"
#include "sha256_sw.h"

#include <string.h>

/* ==================== Standalone FIPS 180-4 SHA-512 ==================== */

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64u - n));
}

typedef struct {
    uint64_t state[8];
    uint64_t total_bytes;
    uint8_t buf[128];
    size_t buf_len;
} sha512_ctx_t;

static void sha512_compress(uint64_t s[8], const uint8_t blk[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    size_t i;
    for (i = 0; i < 16; i++) {
        w[i] = ((uint64_t)blk[i * 8 + 0] << 56) | ((uint64_t)blk[i * 8 + 1] << 48) |
               ((uint64_t)blk[i * 8 + 2] << 40) | ((uint64_t)blk[i * 8 + 3] << 32) |
               ((uint64_t)blk[i * 8 + 4] << 24) | ((uint64_t)blk[i * 8 + 5] << 16) |
               ((uint64_t)blk[i * 8 + 6] << 8)  | ((uint64_t)blk[i * 8 + 7]);
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s[0]; b = s[1]; c = s[2]; d = s[3];
    e = s[4]; f = s[5]; g = s[6]; h = s[7];
    for (i = 0; i < 80; i++) {
        uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + s1 + ch + SHA512_K[i] + w[i];
        uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
    s[4] += e; s[5] += f; s[6] += g; s[7] += h;
    shrincs_memzero(w, sizeof(w));
}

static void sha512_init(sha512_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->total_bytes = 0;
    ctx->buf_len = 0;
}

static void sha512_update(sha512_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t off = 0;
    if (len == 0) return;
    ctx->total_bytes += (uint64_t)len;
    if (ctx->buf_len > 0) {
        size_t take = 128 - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 128) {
            sha512_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (off + 128 <= len) {
        sha512_compress(ctx->state, data + off);
        off += 128;
    }
    if (off < len) {
        ctx->buf_len = len - off;
        memcpy(ctx->buf, data + off, ctx->buf_len);
    }
}

static void sha512_final(sha512_ctx_t *ctx, uint8_t out[64]) {
    uint64_t bits_lo = ctx->total_bytes << 3;
    uint64_t bits_hi = ctx->total_bytes >> 61;
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112) {
        memset(ctx->buf + ctx->buf_len, 0, 128 - ctx->buf_len);
        sha512_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112 - ctx->buf_len);
    for (i = 0; i < 8; i++) {
        ctx->buf[112 + i] = (uint8_t)(bits_hi >> (56 - 8 * i));
        ctx->buf[120 + i] = (uint8_t)(bits_lo >> (56 - 8 * i));
    }
    sha512_compress(ctx->state, ctx->buf);
    for (i = 0; i < 8; i++) {
        size_t b;
        for (b = 0; b < 8; b++) {
            out[i * 8 + b] = (uint8_t)(ctx->state[i] >> (56 - 8 * b));
        }
    }
    shrincs_memzero(ctx, sizeof(*ctx));
}

void shrincs_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    sha512_ctx_t ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, data, len);
    sha512_final(&ctx, out);
}

static void hmac_sha512(
    const uint8_t *key, size_t key_len,
    const uint8_t *d1, size_t l1,
    const uint8_t *d2, size_t l2,
    const uint8_t *d3, size_t l3,
    uint8_t out[64]
) {
    uint8_t kb[128], ipad[128], opad[128], inner[64];
    sha512_ctx_t ctx;
    size_t i;
    memset(kb, 0, sizeof(kb));
    if (key_len > 128) {
        shrincs_sha512(key, key_len, kb);
    } else if (key_len > 0) {
        memcpy(kb, key, key_len);
    }
    for (i = 0; i < 128; i++) {
        ipad[i] = (uint8_t)(kb[i] ^ 0x36u);
        opad[i] = (uint8_t)(kb[i] ^ 0x5cu);
    }
    sha512_init(&ctx);
    sha512_update(&ctx, ipad, 128);
    if (l1 > 0) sha512_update(&ctx, d1, l1);
    if (l2 > 0) sha512_update(&ctx, d2, l2);
    if (l3 > 0) sha512_update(&ctx, d3, l3);
    sha512_final(&ctx, inner);

    sha512_init(&ctx);
    sha512_update(&ctx, opad, 128);
    sha512_update(&ctx, inner, 64);
    sha512_final(&ctx, out);

    shrincs_memzero(kb, sizeof(kb));
    shrincs_memzero(ipad, sizeof(ipad));
    shrincs_memzero(opad, sizeof(opad));
    shrincs_memzero(inner, sizeof(inner));
}

/* ==================== 521-bit Big Integer (17 x 32-bit little-endian limbs) ==================== */

#define NLIMBS 17

typedef struct {
    uint32_t d[NLIMBS]; /* d[0] = LSB, d[16] uses bits [0..8] (9 bits -> 521 bits total) */
} u521_t;

/* NIST P-521 prime p = 2^521 - 1 */
static const u521_t P521_P = {{
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0x000001FFu
}};

/* NIST P-521 order n */
static const u521_t P521_N = {{
    0x91386409u, 0xBB6FB71Eu, 0x899C47AEu, 0x3BB5C9B8u,
    0xF709A5D0u, 0x7FCC0148u, 0xBF2F966Bu, 0x51868783u,
    0xFFFFFFFAu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0x000001FFu
}};

/* Curve constant b */
static const u521_t P521_B = {{
    0x6B503F00u, 0xEF451FD4u, 0x3D2C34F1u, 0x3573DF88u,
    0x3BB1BF07u, 0x1652C0BDu, 0xEC7E937Bu, 0x56193951u,
    0x8EF109E1u, 0xB8B48991u, 0x99B315F3u, 0xA2DA725Bu,
    0xB68540EEu, 0x929A21A0u, 0x8E1C9A1Fu, 0x953EB961u,
    0x00000051u
}};

/* Base point G = (Gx, Gy) from FIPS 186-4 / SEC 2 */
static const uint8_t P521_GX_BE[66] = {
    0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23, 0x95,
    0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b, 0x4d,
    0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff,
    0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5,
    0xbd, 0x66
};

static const uint8_t P521_GY_BE[66] = {
    0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4, 0x2c, 0x7d,
    0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd, 0x17, 0x27, 0x3e,
    0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad,
    0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1,
    0x66, 0x50
};

static int u521_is_zero(const u521_t *a) {
    int i;
    for (i = 0; i < NLIMBS; i++) {
        if (a->d[i] != 0) return 0;
    }
    return 1;
}

static int u521_cmp(const u521_t *a, const u521_t *b) {
    int i;
    for (i = NLIMBS - 1; i >= 0; i--) {
        if (a->d[i] < b->d[i]) return -1;
        if (a->d[i] > b->d[i]) return 1;
    }
    return 0;
}

static void u521_from_be(u521_t *out, const uint8_t in[66]) {
    int i;
    memset(out, 0, sizeof(*out));
    for (i = 0; i < 16; i++) {
        int off = 66 - 4 * (i + 1);
        out->d[i] = ((uint32_t)in[off + 0] << 24) |
                    ((uint32_t)in[off + 1] << 16) |
                    ((uint32_t)in[off + 2] << 8)  |
                    ((uint32_t)in[off + 3]);
    }
    out->d[16] = ((uint32_t)in[0] << 8) | (uint32_t)in[1];
}

static void u521_to_be(uint8_t out[66], const u521_t *a) {
    int i;
    out[0] = (uint8_t)((a->d[16] >> 8) & 0xFFu);
    out[1] = (uint8_t)(a->d[16] & 0xFFu);
    for (i = 0; i < 16; i++) {
        int off = 66 - 4 * (i + 1);
        out[off + 0] = (uint8_t)(a->d[i] >> 24);
        out[off + 1] = (uint8_t)(a->d[i] >> 16);
        out[off + 2] = (uint8_t)(a->d[i] >> 8);
        out[off + 3] = (uint8_t)(a->d[i]);
    }
}

static uint32_t u521_add_raw(u521_t *r, const u521_t *a, const u521_t *b) {
    uint64_t carry = 0;
    int i;
    for (i = 0; i < NLIMBS; i++) {
        carry += (uint64_t)a->d[i] + (uint64_t)b->d[i];
        r->d[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return (uint32_t)carry;
}

static uint32_t u521_sub_raw(u521_t *r, const u521_t *a, const u521_t *b) {
    int64_t borrow = 0;
    int i;
    for (i = 0; i < NLIMBS; i++) {
        int64_t diff = (int64_t)a->d[i] - (int64_t)b->d[i] - borrow;
        if (diff < 0) {
            diff += ((int64_t)1 << 32);
            borrow = 1;
        } else {
            borrow = 0;
        }
        r->d[i] = (uint32_t)diff;
    }
    return (uint32_t)borrow;
}

/* Field arithmetic mod p = 2^521 - 1 */
static void fp_reduce(u521_t *a) {
    /* Fold bits >= 521 into LSB since 2^521 == 1 (mod p) */
    uint32_t hi = a->d[16] >> 9;
    a->d[16] &= 0x1FFu;
    if (hi != 0) {
        uint64_t carry = hi;
        int i;
        for (i = 0; i < NLIMBS && carry; i++) {
            carry += a->d[i];
            a->d[i] = (uint32_t)carry;
            carry >>= 32;
        }
    }
    if (u521_cmp(a, &P521_P) >= 0) {
        u521_sub_raw(a, a, &P521_P);
    }
}

static void fp_add(u521_t *r, const u521_t *a, const u521_t *b) {
    u521_add_raw(r, a, b);
    fp_reduce(r);
}

static void fp_sub(u521_t *r, const u521_t *a, const u521_t *b) {
    if (u521_cmp(a, b) >= 0) {
        u521_sub_raw(r, a, b);
    } else {
        u521_t tmp;
        u521_sub_raw(&tmp, b, a);
        u521_sub_raw(r, &P521_P, &tmp);
    }
    fp_reduce(r);
}

static void fp_mul(u521_t *r, const u521_t *a, const u521_t *b) {
    uint32_t prod[34];
    u521_t lo, hi;
    int i, j;

    memset(prod, 0, sizeof(prod));
    for (i = 0; i < NLIMBS; i++) {
        uint64_t carry = 0;
        for (j = 0; j < NLIMBS; j++) {
            uint64_t acc = (uint64_t)a->d[i] * (uint64_t)b->d[j] + prod[i + j] + carry;
            prod[i + j] = (uint32_t)acc;
            carry = acc >> 32;
        }
        prod[i + NLIMBS] = (uint32_t)carry;
    }

    /* Split 1042-bit product at bit 521: lo = prod[0..520], hi = prod[521..1041] */
    for (i = 0; i < 16; i++) {
        lo.d[i] = prod[i];
    }
    lo.d[16] = prod[16] & 0x1FFu;

    for (i = 0; i < 16; i++) {
        hi.d[i] = (prod[16 + i] >> 9) | (prod[17 + i] << 23);
    }
    hi.d[16] = (prod[32] >> 9) | (prod[33] << 23);

    u521_add_raw(r, &lo, &hi);
    fp_reduce(r);
    fp_reduce(r);
}

static void fp_sqr(u521_t *r, const u521_t *a) {
    fp_mul(r, a, a);
}

/* Fermat inverse: a^(p-2) mod p; p-2 = 2^521 - 3 = 519 ones, 0, 1 */
static void fp_inv(u521_t *r, const u521_t *a) {
    u521_t res, base;
    int bit;
    memset(&res, 0, sizeof(res));
    res.d[0] = 1;
    base = *a;
    /* Bits 0..520 of (2^521 - 3): all 1 except bit 1 which is 0 */
    for (bit = 0; bit < 521; bit++) {
        if (bit != 1) {
            fp_mul(&res, &res, &base);
        }
        if (bit < 520) {
            fp_sqr(&base, &base);
        }
    }
    *r = res;
}

/* Scalar arithmetic mod n */
static void fn_reduce_once(u521_t *a) {
    while (u521_cmp(a, &P521_N) >= 0) {
        u521_sub_raw(a, a, &P521_N);
    }
}

static void fn_add(u521_t *r, const u521_t *a, const u521_t *b) {
    u521_add_raw(r, a, b);
    fn_reduce_once(r);
}

/* Bit-by-bit mod-n multiply: clean, tiny, zero overflow bugs */
static void fn_mul(u521_t *r, const u521_t *a, const u521_t *b) {
    u521_t acc, cur;
    int bit;
    memset(&acc, 0, sizeof(acc));
    cur = *a;
    fn_reduce_once(&cur);
    for (bit = 0; bit < 521; bit++) {
        if ((b->d[bit / 32] >> (bit % 32)) & 1u) {
            fn_add(&acc, &acc, &cur);
        }
        fn_add(&cur, &cur, &cur);
    }
    *r = acc;
}

/* Modular inverse mod n via Fermat a^(n-2) mod n */
static void fn_inv(u521_t *r, const u521_t *a) {
    u521_t exp = P521_N;
    u521_t two;
    u521_t res, base;
    int bit;

    memset(&two, 0, sizeof(two));
    two.d[0] = 2;
    u521_sub_raw(&exp, &exp, &two);

    memset(&res, 0, sizeof(res));
    res.d[0] = 1;
    base = *a;
    fn_reduce_once(&base);

    for (bit = 0; bit < 521; bit++) {
        if ((exp.d[bit / 32] >> (bit % 32)) & 1u) {
            fn_mul(&res, &res, &base);
        }
        if (bit < 520) {
            fn_mul(&base, &base, &base);
        }
    }
    *r = res;
}

/* ==================== Jacobian Point Arithmetic on P-521 ==================== */

typedef struct {
    u521_t x;
    u521_t y;
    u521_t z;
    int inf;
} jac_pt_t;

static void pt_set_inf(jac_pt_t *p) {
    memset(p, 0, sizeof(*p));
    p->inf = 1;
}

static void pt_set_gen(jac_pt_t *g) {
    u521_from_be(&g->x, P521_GX_BE);
    u521_from_be(&g->y, P521_GY_BE);
    memset(&g->z, 0, sizeof(g->z));
    g->z.d[0] = 1;
    g->inf = 0;
}

static void pt_double(jac_pt_t *r, const jac_pt_t *p) {
    u521_t s, m, t, y2, z2, t2;
    if (p->inf || u521_is_zero(&p->y)) {
        pt_set_inf(r);
        return;
    }
    /* Standard Jacobian doubling for a = -3 */
    fp_sqr(&z2, &p->z);
    fp_sub(&t, &p->x, &z2);
    fp_add(&t2, &p->x, &z2);
    fp_mul(&m, &t, &t2);
    fp_add(&t, &m, &m);
    fp_add(&m, &t, &m); /* m = 3*(x - z^2)*(x + z^2) */

    fp_sqr(&y2, &p->y);
    fp_mul(&s, &p->x, &y2);
    fp_add(&s, &s, &s);
    fp_add(&s, &s, &s); /* s = 4*x*y^2 */

    fp_sqr(&r->x, &m);
    fp_add(&t, &s, &s);
    fp_sub(&r->x, &r->x, &t); /* x' = m^2 - 2*s */

    fp_mul(&r->z, &p->y, &p->z);
    fp_add(&r->z, &r->z, &r->z); /* z' = 2*y*z */

    fp_sqr(&t, &y2);
    fp_add(&t, &t, &t);
    fp_add(&t, &t, &t);
    fp_add(&t, &t, &t); /* 8*y^4 */

    fp_sub(&t2, &s, &r->x);
    fp_mul(&r->y, &m, &t2);
    fp_sub(&r->y, &r->y, &t); /* y' = m*(s - x') - 8*y^4 */
    r->inf = 0;
}

static void pt_add(jac_pt_t *r, const jac_pt_t *p, const jac_pt_t *q) {
    u521_t z1z1, z2z2, u1, u2, s1, s2, h, hh, hhh, r_val, v, t1, t2;
    if (p->inf) {
        *r = *q;
        return;
    }
    if (q->inf) {
        *r = *p;
        return;
    }
    fp_sqr(&z1z1, &p->z);
    fp_sqr(&z2z2, &q->z);
    fp_mul(&u1, &p->x, &z2z2);
    fp_mul(&u2, &q->x, &z1z1);
    fp_mul(&t1, &q->z, &z2z2);
    fp_mul(&s1, &p->y, &t1);
    fp_mul(&t2, &p->z, &z1z1);
    fp_mul(&s2, &q->y, &t2);

    if (u521_cmp(&u1, &u2) == 0) {
        if (u521_cmp(&s1, &s2) == 0) {
            pt_double(r, p);
        } else {
            pt_set_inf(r);
        }
        return;
    }

    fp_sub(&h, &u2, &u1);
    fp_sub(&r_val, &s2, &s1);
    fp_sqr(&hh, &h);
    fp_mul(&hhh, &hh, &h);
    fp_mul(&v, &u1, &hh);

    fp_sqr(&r->x, &r_val);
    fp_sub(&r->x, &r->x, &hhh);
    fp_add(&t1, &v, &v);
    fp_sub(&r->x, &r->x, &t1);

    fp_sub(&t1, &v, &r->x);
    fp_mul(&t2, &r_val, &t1);
    fp_mul(&t1, &s1, &hhh);
    fp_sub(&r->y, &t2, &t1);

    fp_mul(&t1, &p->z, &q->z);
    fp_mul(&r->z, &t1, &h);
    r->inf = 0;
}

static void pt_mul(jac_pt_t *r, const jac_pt_t *p, const u521_t *k) {
    jac_pt_t acc, cur;
    int bit;
    pt_set_inf(&acc);
    cur = *p;
    for (bit = 0; bit < 521; bit++) {
        if ((k->d[bit / 32] >> (bit % 32)) & 1u) {
            pt_add(&acc, &acc, &cur);
        }
        if (bit < 520) {
            pt_double(&cur, &cur);
        }
    }
    *r = acc;
}

static int pt_to_affine(u521_t *x_out, u521_t *y_out, const jac_pt_t *p) {
    u521_t z_inv, z_inv2, z_inv3;
    if (p->inf) return 0;
    fp_inv(&z_inv, &p->z);
    fp_sqr(&z_inv2, &z_inv);
    fp_mul(&z_inv3, &z_inv2, &z_inv);
    fp_mul(x_out, &p->x, &z_inv2);
    fp_mul(y_out, &p->y, &z_inv3);
    return 1;
}

static int pt_on_curve(const u521_t *x, const u521_t *y) {
    u521_t lhs, x2, x3, three_x, rhs;
    if (u521_cmp(x, &P521_P) >= 0 || u521_cmp(y, &P521_P) >= 0) return 0;
    fp_sqr(&lhs, y);
    fp_sqr(&x2, x);
    fp_mul(&x3, &x2, x);
    fp_add(&three_x, x, x);
    fp_add(&three_x, &three_x, x);
    fp_sub(&rhs, &x3, &three_x);
    fp_add(&rhs, &rhs, &P521_B);
    return u521_cmp(&lhs, &rhs) == 0;
}

/* ==================== RFC 6979 (SHA-512) + Public API ==================== */

static void hash512_to_u521(u521_t *z, const uint8_t h[64]) {
    uint8_t padded[66];
    padded[0] = 0;
    padded[1] = 0;
    memcpy(padded + 2, h, 64);
    u521_from_be(z, padded);
    fn_reduce_once(z);
}

static int rfc6979_generate_k(const u521_t *priv, const u521_t *z, u521_t *k_out) {
    uint8_t v[64], key[64], priv_be[66], z_be[66], t[128], cand[66];
    uint8_t b0 = 0x00, b1 = 0x01;
    int attempt;
    int found = 0;

    u521_to_be(priv_be, priv);
    u521_to_be(z_be, z);
    memset(v, 0x01, 64);
    memset(key, 0x00, 64);

    /* K = HMAC(K, V || 0x00 || int2octets(x) || bits2octets(h1)) */
    {
        uint8_t mid[133];
        mid[0] = b0;
        memcpy(mid + 1, priv_be, 66);
        memcpy(mid + 67, z_be, 66);
        hmac_sha512(key, 64, v, 64, mid, sizeof(mid), NULL, 0, key);
        hmac_sha512(key, 64, v, 64, NULL, 0, NULL, 0, v);
        mid[0] = b1;
        hmac_sha512(key, 64, v, 64, mid, sizeof(mid), NULL, 0, key);
        hmac_sha512(key, 64, v, 64, NULL, 0, NULL, 0, v);
        shrincs_memzero(mid, sizeof(mid));
    }

    for (attempt = 0; attempt < 256; attempt++) {
        hmac_sha512(key, 64, v, 64, NULL, 0, NULL, 0, v);
        memcpy(t, v, 64);
        hmac_sha512(key, 64, v, 64, NULL, 0, NULL, 0, v);
        memcpy(t + 64, v, 64);

        /* RFC 6979 bits2int for qlen = 521: top 521 bits of 1024-bit T -> right-shift 66 bytes by 7 */
        {
            int i;
            cand[0] = (uint8_t)(t[0] >> 7);
            for (i = 1; i < 66; i++) {
                cand[i] = (uint8_t)((t[i - 1] << 1) | (t[i] >> 7));
            }
        }
        u521_from_be(k_out, cand);
        if (!u521_is_zero(k_out) && u521_cmp(k_out, &P521_N) < 0) {
            found = 1;
            break;
        }
        hmac_sha512(key, 64, v, 64, &b0, 1, NULL, 0, key);
        hmac_sha512(key, 64, v, 64, NULL, 0, NULL, 0, v);
    }

    shrincs_memzero(v, sizeof(v));
    shrincs_memzero(key, sizeof(key));
    shrincs_memzero(priv_be, sizeof(priv_be));
    shrincs_memzero(t, sizeof(t));
    shrincs_memzero(cand, sizeof(cand));
    if (!found) {
        shrincs_memzero(k_out, sizeof(*k_out));
        return -1;
    }
    return 0;
}

int p521_pubkey_from_priv(
    const uint8_t priv[P521_SCALAR_BYTES],
    uint8_t pub_out[P521_PUBKEY_UNCOMPRESSED_BYTES]
) {
    u521_t d, qx, qy;
    jac_pt_t g, q;
    if (priv == NULL || pub_out == NULL) return -1;
    u521_from_be(&d, priv);
    if (u521_is_zero(&d) || u521_cmp(&d, &P521_N) >= 0) {
        shrincs_memzero(&d, sizeof(d));
        return -1;
    }
    pt_set_gen(&g);
    pt_mul(&q, &g, &d);
    shrincs_memzero(&d, sizeof(d));
    if (!pt_to_affine(&qx, &qy, &q)) return -1;
    pub_out[0] = 0x04u;
    u521_to_be(pub_out + 1, &qx);
    u521_to_be(pub_out + 67, &qy);
    return 0;
}

int p521_keygen_from_seed(
    const uint8_t seed[48],
    uint8_t priv_out[P521_SCALAR_BYTES],
    uint8_t pub_out[P521_PUBKEY_UNCOMPRESSED_BYTES]
) {
    static const uint8_t domain[] = "krux-shrincs-p521-v1";
    uint8_t h1[64], h2[64], raw[66];
    sha512_ctx_t ctx;
    u521_t d, one;
    if (seed == NULL || priv_out == NULL || pub_out == NULL) return -1;

    sha512_init(&ctx);
    sha512_update(&ctx, domain, sizeof(domain) - 1u);
    sha512_update(&ctx, seed, 48);
    sha512_final(&ctx, h1);

    sha512_init(&ctx);
    sha512_update(&ctx, h1, 64);
    sha512_update(&ctx, domain, sizeof(domain) - 1u);
    sha512_final(&ctx, h2);

    raw[0] = h2[0] & 0x01u;
    raw[1] = h2[1];
    memcpy(raw + 2, h1, 64);
    u521_from_be(&d, raw);
    fn_reduce_once(&d);
    if (u521_is_zero(&d)) {
        memset(&one, 0, sizeof(one));
        one.d[0] = 1;
        d = one;
    }
    u521_to_be(priv_out, &d);
    shrincs_memzero(h1, sizeof(h1));
    shrincs_memzero(h2, sizeof(h2));
    shrincs_memzero(raw, sizeof(raw));
    shrincs_memzero(&d, sizeof(d));
    return p521_pubkey_from_priv(priv_out, pub_out);
}

int p521_sign(
    const uint8_t priv[P521_SCALAR_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    uint8_t sig_out[P521_SIG_BYTES]
) {
    uint8_t digest[64];
    u521_t d, z, k, r, s, k_inv, rd, num, rx, ry;
    jac_pt_t g, kg;

    if (priv == NULL || sig_out == NULL || (msg == NULL && msg_len > 0)) return -1;
    u521_from_be(&d, priv);
    if (u521_is_zero(&d) || u521_cmp(&d, &P521_N) >= 0) {
        shrincs_memzero(&d, sizeof(d));
        return -1;
    }

    shrincs_sha512(msg, msg_len, digest);
    hash512_to_u521(&z, digest);
    if (rfc6979_generate_k(&d, &z, &k) != 0) {
        shrincs_memzero(&d, sizeof(d));
        shrincs_memzero(&k, sizeof(k));
        return -1;
    }

    pt_set_gen(&g);
    pt_mul(&kg, &g, &k);
    if (!pt_to_affine(&rx, &ry, &kg)) {
        shrincs_memzero(&d, sizeof(d));
        shrincs_memzero(&k, sizeof(k));
        shrincs_memzero(&kg, sizeof(kg));
        return -1;
    }
    r = rx;
    fn_reduce_once(&r);
    if (u521_is_zero(&r)) {
        shrincs_memzero(&d, sizeof(d));
        shrincs_memzero(&k, sizeof(k));
        shrincs_memzero(&kg, sizeof(kg));
        return -1;
    }

    fn_inv(&k_inv, &k);
    fn_mul(&rd, &r, &d);
    fn_add(&num, &z, &rd);
    fn_mul(&s, &k_inv, &num);
    if (u521_is_zero(&s)) {
        shrincs_memzero(&d, sizeof(d));
        shrincs_memzero(&k, sizeof(k));
        shrincs_memzero(&k_inv, sizeof(k_inv));
        shrincs_memzero(&rd, sizeof(rd));
        shrincs_memzero(&num, sizeof(num));
        shrincs_memzero(&kg, sizeof(kg));
        return -1;
    }

    u521_to_be(sig_out, &r);
    u521_to_be(sig_out + 66, &s);

    shrincs_memzero(&d, sizeof(d));
    shrincs_memzero(&k, sizeof(k));
    shrincs_memzero(&k_inv, sizeof(k_inv));
    shrincs_memzero(&rd, sizeof(rd));
    shrincs_memzero(&num, sizeof(num));
    shrincs_memzero(&kg, sizeof(kg));
    return 0;
}

int p521_verify(
    const uint8_t pub[P521_PUBKEY_UNCOMPRESSED_BYTES],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t sig[P521_SIG_BYTES]
) {
    uint8_t digest[64];
    u521_t qx, qy, r, s, z, w, u1, u2, vx, vy;
    jac_pt_t g, q, p1, p2, sum;

    if (pub == NULL || sig == NULL || (msg == NULL && msg_len > 0)) return -1;
    if (pub[0] != 0x04u) return 0;

    u521_from_be(&qx, pub + 1);
    u521_from_be(&qy, pub + 67);
    if (!pt_on_curve(&qx, &qy)) return 0;

    u521_from_be(&r, sig);
    u521_from_be(&s, sig + 66);
    if (u521_is_zero(&r) || u521_cmp(&r, &P521_N) >= 0) return 0;
    if (u521_is_zero(&s) || u521_cmp(&s, &P521_N) >= 0) return 0;

    shrincs_sha512(msg, msg_len, digest);
    hash512_to_u521(&z, digest);

    fn_inv(&w, &s);
    fn_mul(&u1, &z, &w);
    fn_mul(&u2, &r, &w);

    pt_set_gen(&g);
    q.x = qx;
    q.y = qy;
    memset(&q.z, 0, sizeof(q.z));
    q.z.d[0] = 1;
    q.inf = 0;

    pt_mul(&p1, &g, &u1);
    pt_mul(&p2, &q, &u2);
    pt_add(&sum, &p1, &p2);
    if (!pt_to_affine(&vx, &vy, &sum)) return 0;

    fn_reduce_once(&vx);
    return (u521_cmp(&vx, &r) == 0) ? 1 : 0;
}
