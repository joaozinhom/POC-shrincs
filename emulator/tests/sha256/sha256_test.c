/* K210 SHA-256 hardware peripheral KAT + RV64 SHRINCS shrincs_f verification.
 *
 * Exercises:
 * 1. FIPS 180-4 KATs: empty "", "abc"
 * 2. Block boundary inputs: 55, 56, 64, 128 bytes (HW vs SW SHA-256)
 * 3. Consecutive hashes via sha256_quick_init (no sysctl reset, Krux PBKDF2 pattern)
 *    plus dynamic sha256_update_length streaming
 * 4. SYSCTL peri_reset (bit 26) isolation mid-hash
 * 5. Real RV64-compiled src/shrincs_core/primitives.c shrincs_f() (102-byte input)
 *    with K210 SHA-256 MMIO callback vs independent SW SHA-256, plus 16-step chain
 *    reporting exact RV64 minstret counts (emulated model counts, not K210 wall time).
 */
#include <stddef.h>
#include <stdint.h>

#include "primitives.h"

#define UARTHS_BASE         0x38000000u
#define UARTHS_TXDATA       0x00u
#define UARTHS_TXCTRL       0x08u
#define UARTHS_TXFULL       0x80000000u

#define SYSCTL_BASE         0x50440000u
#define SYSCTL_CLK_EN_CENT  0x28u
#define SYSCTL_CLK_EN_PERI  0x2Cu
#define SYSCTL_PERI_RESET   0x34u
#define SYSCTL_SHA_BIT      (1u << 26)

#define SHA256_BASE         0x502C0000u
#define SHA256_RESULT(i)    (SHA256_BASE + 4u * (i))
#define SHA256_DATA_IN1     (SHA256_BASE + 0x20u)
#define SHA256_NUM_REG      (SHA256_BASE + 0x28u)
#define SHA256_FUNC_REG_0   (SHA256_BASE + 0x2Cu)
#define SHA256_FUNC_REG_1   (SHA256_BASE + 0x34u)

#define SHA_FUNC0_EN        (1u << 0)
#define SHA_FUNC0_BIG_END   (1u << 16)
#define SHA_FUNC1_FIFO_FULL (1u << 8)

/* Minimal freestanding memcpy/memset for primitives.c */
void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) {
        d[i] = (uint8_t)c;
    }
    return dst;
}

static inline uint32_t mmio_read32(uint64_t addr)
{
    return *(volatile uint32_t *)(uintptr_t)addr;
}

static inline void mmio_write32(uint64_t addr, uint32_t val)
{
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

static inline uint64_t read_minstret(void)
{
    uint64_t v;
    __asm__ volatile ("csrr %0, minstret" : "=r"(v));
    return v;
}

static void uart_putc(char c)
{
    volatile uint32_t *tx = (volatile uint32_t *)(uintptr_t)(UARTHS_BASE + UARTHS_TXDATA);
    while (*tx & UARTHS_TXFULL) {
    }
    *tx = (uint32_t)(unsigned char)c;
}

static void uart_puts(const char *s)
{
    while (*s != '\0') {
        uart_putc(*s++);
    }
}

static void uart_put_u64(uint64_t v)
{
    char buf[24];
    int n = 0;
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (n > 0) {
        uart_putc(buf[--n]);
    }
}

static void fail_halt(const char *msg)
{
    uart_puts("FAIL: ");
    uart_puts(msg);
    uart_puts("\n");
    for (;;) {
        __asm__ volatile ("wfi");
    }
}

uint64_t wp1_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t hartid)
{
    (void)mcause;
    (void)mtval;
    (void)hartid;
    fail_halt("UNEXPECTED_TRAP");
    return mepc;
}

void hart1_main(void)
{
    for (;;) {
        __asm__ volatile ("wfi");
    }
}

/* ---- Independent pure-C FIPS 180-4 software SHA-256 reference ---- */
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
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t rotr32(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static void sw_sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) |
               ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) |
               ((uint32_t)block[4 * i + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static void sw_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint8_t buf[64];
    size_t pos = 0;

    while (pos + 64u <= len) {
        sw_sha256_compress(state, data + pos);
        pos += 64u;
    }

    size_t rem = len - pos;
    memset(buf, 0, sizeof(buf));
    if (rem > 0) {
        memcpy(buf, data + pos, rem);
    }
    buf[rem] = 0x80u;
    if (rem >= 56u) {
        sw_sha256_compress(state, buf);
        memset(buf, 0, sizeof(buf));
    }
    uint64_t bit_len = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; i++) {
        buf[56 + i] = (uint8_t)(bit_len >> (56 - 8 * i));
    }
    sw_sha256_compress(state, buf);

    for (int i = 0; i < 8; i++) {
        out[4 * i]     = (uint8_t)(state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(state[i] >> 8);
        out[4 * i + 3] = (uint8_t)(state[i]);
    }
}

/* ---- K210 SDK-compatible SHA-256 hardware driver ---- */
typedef struct {
    size_t total_len_bits;
    size_t buffer_len;
    union {
        uint32_t words[16];
        uint8_t bytes[64];
    } buffer;
} k210_sha_ctx_t;

static void sysctl_enable_and_reset_sha(void)
{
    uint32_t cent = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT);
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT, cent | (1u << 3));
    uint32_t peri = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI);
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI, peri | SYSCTL_SHA_BIT);

    uint32_t rst = mmio_read32(SYSCTL_BASE + SYSCTL_PERI_RESET);
    mmio_write32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst | SYSCTL_SHA_BIT);
    mmio_write32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst & ~SYSCTL_SHA_BIT);
}

static void k210_sha_update_length(size_t input_len)
{
    uint32_t blocks = (uint32_t)((input_len + 64u + 8u) / 64u);
    mmio_write32(SHA256_NUM_REG, blocks & 0xFFFFu);
}

static void k210_sha_init(k210_sha_ctx_t *ctx, size_t input_len)
{
    sysctl_enable_and_reset_sha();
    k210_sha_update_length(input_len);
    mmio_write32(SHA256_FUNC_REG_1, 0u); /* dma_en = 0 */
    mmio_write32(SHA256_FUNC_REG_0, SHA_FUNC0_BIG_END | SHA_FUNC0_EN);
    ctx->total_len_bits = 0;
    ctx->buffer_len = 0;
}

static void k210_sha_quick_init(k210_sha_ctx_t *ctx, size_t input_len)
{
    k210_sha_update_length(input_len);
    mmio_write32(SHA256_FUNC_REG_0, SHA_FUNC0_BIG_END | SHA_FUNC0_EN);
    ctx->total_len_bits = 0;
    ctx->buffer_len = 0;
}

static void k210_sha_update(k210_sha_ctx_t *ctx, const uint8_t *data, size_t len)
{
    while (len > 0) {
        size_t space = 64u - ctx->buffer_len;
        size_t take = len < space ? len : space;
        memcpy(&ctx->buffer.bytes[ctx->buffer_len], data, take);
        ctx->total_len_bits += take * 8u;
        ctx->buffer_len += take;
        data += take;
        len -= take;

        if (ctx->buffer_len == 64u) {
            for (int i = 0; i < 16; i++) {
                while (mmio_read32(SHA256_FUNC_REG_1) & SHA_FUNC1_FIFO_FULL) {
                }
                mmio_write32(SHA256_DATA_IN1, ctx->buffer.words[i]);
            }
            ctx->buffer_len = 0;
        }
    }
}

static void k210_sha_final(k210_sha_ctx_t *ctx, uint8_t out[32])
{
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;

    size_t pad_len = 120u - ctx->buffer_len;
    if (pad_len > 64u) {
        pad_len -= 64u;
    }

    uint64_t bit_len = (uint64_t)ctx->total_len_bits;
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) {
        len_be[i] = (uint8_t)(bit_len >> (56 - 8 * i));
    }

    k210_sha_update(ctx, pad, pad_len);
    k210_sha_update(ctx, len_be, 8u);

    while ((mmio_read32(SHA256_FUNC_REG_0) & SHA_FUNC0_EN) == 0u) {
    }

    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t w = mmio_read32(SHA256_RESULT(7u - i));
        out[4 * i]     = (uint8_t)(w & 0xFFu);
        out[4 * i + 1] = (uint8_t)((w >> 8) & 0xFFu);
        out[4 * i + 2] = (uint8_t)((w >> 16) & 0xFFu);
        out[4 * i + 3] = (uint8_t)((w >> 24) & 0xFFu);
    }
}

static void k210_sha_calculate(const uint8_t *data, size_t len, uint8_t out[32])
{
    k210_sha_ctx_t ctx;
    k210_sha_init(&ctx, len);
    k210_sha_update(&ctx, data, len);
    k210_sha_final(&ctx, out);
}

static int bytes_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static int shrincs_hw_sha_cb(void *context, const uint8_t *input, size_t input_len, uint8_t output[32])
{
    int use_quick = (context != NULL);
    k210_sha_ctx_t ctx;
    if (use_quick) {
        k210_sha_quick_init(&ctx, input_len);
    } else {
        k210_sha_init(&ctx, input_len);
    }
    k210_sha_update(&ctx, input, input_len);
    k210_sha_final(&ctx, output);
    return 0;
}

static int shrincs_sw_sha_cb(void *context, const uint8_t *input, size_t input_len, uint8_t output[32])
{
    (void)context;
    sw_sha256(input, input_len, output);
    return 0;
}

void main(void)
{
    mmio_write32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    /* 1. Empty "" KAT */
    static const uint8_t expected_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    };
    uint8_t digest[32];
    uint8_t sw_digest[32];

    k210_sha_calculate((const uint8_t *)"", 0u, digest);
    if (!bytes_equal(digest, expected_empty, 32u)) {
        fail_halt("KAT_EMPTY");
    }
    uart_puts("SHA256 KAT EMPTY OK\n");

    /* 2. "abc" KAT */
    static const uint8_t expected_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    k210_sha_calculate((const uint8_t *)"abc", 3u, digest);
    if (!bytes_equal(digest, expected_abc, 32u)) {
        fail_halt("KAT_ABC");
    }
    uart_puts("SHA256 KAT ABC OK\n");

    /* 3. Block-boundary lengths: 55, 56, 64, 128 bytes */
    static const size_t lengths[4] = { 55u, 56u, 64u, 128u };
    uint8_t buf[128];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (uint8_t)(0x31u + (i * 7u));
    }
    for (size_t k = 0; k < 4u; k++) {
        k210_sha_calculate(buf, lengths[k], digest);
        sw_sha256(buf, lengths[k], sw_digest);
        if (!bytes_equal(digest, sw_digest, 32u)) {
            fail_halt("BOUNDARY_MISMATCH");
        }
    }
    uart_puts("SHA256 BOUNDARIES OK\n");

    /* 4. Consecutive quick_init hashes (Krux PBKDF2 pattern) + dynamic length update */
    for (uint8_t iter = 0; iter < 8u; iter++) {
        uint8_t msg[96];
        for (size_t i = 0; i < sizeof(msg); i++) {
            msg[i] = (uint8_t)(iter * 19u + i);
        }
        k210_sha_ctx_t qctx;
        k210_sha_quick_init(&qctx, sizeof(msg));
        k210_sha_update(&qctx, msg, sizeof(msg));
        k210_sha_final(&qctx, digest);
        sw_sha256(msg, sizeof(msg), sw_digest);
        if (!bytes_equal(digest, sw_digest, 32u)) {
            fail_halt("QUICK_INIT_MISMATCH");
        }
    }
    /* Dynamic length update (MaixPy uhashlib_sha256_update pattern) */
    {
        k210_sha_ctx_t dctx;
        k210_sha_init(&dctx, 64u);
        k210_sha_update_length(30u);
        k210_sha_update(&dctx, buf, 30u);
        k210_sha_update_length(100u);
        k210_sha_update(&dctx, buf + 30u, 70u);
        k210_sha_final(&dctx, digest);
        sw_sha256(buf, 100u, sw_digest);
        if (!bytes_equal(digest, sw_digest, 32u)) {
            fail_halt("DYNAMIC_LEN_MISMATCH");
        }
    }
    uart_puts("SHA256 QUICK_INIT OK\n");

    /* 5. Mid-hash SYSCTL reset isolation */
    {
        k210_sha_ctx_t partial;
        k210_sha_init(&partial, 128u);
        k210_sha_update(&partial, buf, 64u); /* feed 1 of 3 blocks, abandon */

        /* Now reset via SYSCTL and hash "abc" */
        k210_sha_calculate((const uint8_t *)"abc", 3u, digest);
        if (!bytes_equal(digest, expected_abc, 32u)) {
            fail_halt("RESET_ISOLATION");
        }
    }
    uart_puts("SHA256 RESET ISOLATION OK\n");

    /* 6. Real RV64 SHRINCS shrincs_f() (102-byte input) HW vs SW + 16-step chain */
    uint8_t pk_seed[16];
    uint8_t addr[22];
    uint8_t msg_hw[16];
    uint8_t msg_sw[16];
    uint8_t out_hw[16];
    uint8_t out_sw[16];

    for (uint8_t i = 0; i < 16u; i++) {
        pk_seed[i] = i;
        msg_hw[i] = (uint8_t)(240u + i);
        msg_sw[i] = (uint8_t)(240u + i);
    }
    if (shrincs_address_pack(addr, 0u, 0x0102030405060708ull, 0u, 1u, 2u, 3u) != 0) {
        fail_halt("SHRINCS_ADDR_PACK");
    }

    if (shrincs_f(shrincs_hw_sha_cb, NULL, pk_seed, addr, msg_hw, out_hw) != 0) {
        fail_halt("SHRINCS_F_HW");
    }
    if (shrincs_f(shrincs_sw_sha_cb, NULL, pk_seed, addr, msg_sw, out_sw) != 0) {
        fail_halt("SHRINCS_F_SW");
    }
    if (!bytes_equal(out_hw, out_sw, 16u)) {
        fail_halt("SHRINCS_F_MISMATCH");
    }

    /* 16-step WOTS-like chain comparing HW quick_init vs SW instruction counts */
    int quick_flag = 1;
    uint64_t hw_start = read_minstret();
    for (uint32_t step = 0; step < 16u; step++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, step);
        if (shrincs_f(shrincs_hw_sha_cb, &quick_flag, pk_seed, addr, msg_hw, out_hw) != 0) {
            fail_halt("CHAIN_HW");
        }
        memcpy(msg_hw, out_hw, 16u);
    }
    uint64_t hw_instret = read_minstret() - hw_start;

    uint64_t sw_start = read_minstret();
    for (uint32_t step = 0; step < 16u; step++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, step);
        if (shrincs_f(shrincs_sw_sha_cb, NULL, pk_seed, addr, msg_sw, out_sw) != 0) {
            fail_halt("CHAIN_SW");
        }
        memcpy(msg_sw, out_sw, 16u);
    }
    uint64_t sw_instret = read_minstret() - sw_start;

    if (!bytes_equal(msg_hw, msg_sw, 16u)) {
        fail_halt("CHAIN_MISMATCH");
    }

    uart_puts("SHRINCS F HW_SW MATCH OK\n");
    uart_puts("METRIC_16X_SHRINCS_F_HW_MINSTRET=");
    uart_put_u64(hw_instret);
    uart_puts("\nMETRIC_16X_SHRINCS_F_SW_MINSTRET=");
    uart_put_u64(sw_instret);
    uart_puts("\nSHA256 ALL OK\n");

    for (;;) {
        __asm__ volatile ("wfi");
    }
}
