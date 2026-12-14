/* K210 WP5 reproducible SHRINCS workload benchmark (RV64 bare-metal).
 *
 * Benchmarks realistic SHRINCS SHA-256 input shapes (plan §8.3):
 *   - F_102B   (16x): 102-byte tweakable F via src/shrincs_core/primitives.c
 *   - H_118B   (16x): 118-byte tweakable H (pk_seed[16] || 0^48 || addr[22] || left[16] || right[16])
 *   - T32_598B (4x):  598-byte WOTS+C leaf compression (pk_seed[16] || 0^48 || addr[22] || 32*16)
 *   - T35_646B (4x):  646-byte WOTS-TW leaf compression (pk_seed[16] || 0^48 || addr[22] || 35*16)
 *
 * Compares 3 backends per workload and enforces exact digest equality:
 *   1. hw_init  (K210 SHA256 + SYSCTL reset per call, matching stock SDK sha256_init)
 *   2. hw_quick (K210 SHA256 without SYSCTL reset, matching Krux sha256_quick_init)
 *   3. sw_sha256 (independent pure-C FIPS 180-4 software SHA-256)
 *
 * Emits exact RV64 minstret counts (emulated model counts, NOT physical K210 wall time).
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

void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

static inline uint32_t r32(uint64_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void w32(uint64_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }

static inline uint64_t read_minstret(void)
{
    uint64_t v;
    __asm__ volatile ("csrr %0, minstret" : "=r"(v));
    return v;
}

static void uart_putc(char c)
{
    volatile uint32_t *tx = (volatile uint32_t *)(uintptr_t)(UARTHS_BASE + UARTHS_TXDATA);
    while (*tx & UARTHS_TXFULL) { }
    *tx = (uint32_t)(unsigned char)c;
}

static void uart_puts(const char *s)
{
    while (*s != '\0') uart_putc(*s++);
}

static void uart_put_u64(uint64_t v)
{
    char buf[24];
    int n = 0;
    if (v == 0) { uart_putc('0'); return; }
    while (v > 0) { buf[n++] = (char)('0' + (v % 10u)); v /= 10u; }
    while (n > 0) uart_putc(buf[--n]);
}

static void uart_put_hex(const uint8_t *b, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        uart_putc(hex[(b[i] >> 4) & 0xFu]);
        uart_putc(hex[b[i] & 0xFu]);
    }
}

static void fail_halt(const char *msg)
{
    uart_puts("FAIL: ");
    uart_puts(msg);
    uart_puts("\n");
    for (;;) __asm__ volatile ("wfi");
}

uint64_t wp1_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t hartid)
{
    (void)mcause; (void)mtval; (void)hartid;
    fail_halt("BENCH_TRAP");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

/* ---- Independent pure-C software SHA-256 ---- */
static const uint32_t K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u,
};

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sw_compress(uint32_t st[8], const uint8_t blk[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[4 * i] << 24) | ((uint32_t)blk[4 * i + 1] << 16) |
               ((uint32_t)blk[4 * i + 2] << 8) | blk[4 * i + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (rotr(e,6)^rotr(e,11)^rotr(e,25)) + ((e&f)^((~e)&g)) + K[i] + w[i];
        uint32_t t2 = (rotr(a,2)^rotr(a,13)^rotr(a,22)) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

static int sw_sha256_cb(void *ctx, const uint8_t *data, size_t len, uint8_t out[32])
{
    (void)ctx;
    uint32_t st[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    uint8_t buf[64];
    size_t pos = 0;
    while (pos + 64u <= len) { sw_compress(st, data + pos); pos += 64u; }
    size_t rem = len - pos;
    memset(buf, 0, sizeof(buf));
    if (rem > 0) memcpy(buf, data + pos, rem);
    buf[rem] = 0x80u;
    if (rem >= 56u) { sw_compress(st, buf); memset(buf, 0, sizeof(buf)); }
    uint64_t bits = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; i++) buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    sw_compress(st, buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(st[i]>>24); out[4*i+1] = (uint8_t)(st[i]>>16);
        out[4*i+2] = (uint8_t)(st[i]>>8); out[4*i+3] = (uint8_t)st[i];
    }
    return 0;
}

/* ---- K210 hardware SHA-256 driver (init vs quick_init) ---- */
static void hw_sha_run(int with_reset, const uint8_t *data, size_t len, uint8_t out[32])
{
    if (with_reset) {
        w32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT, r32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT) | (1u << 3));
        w32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI, r32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI) | SYSCTL_SHA_BIT);
        uint32_t rst = r32(SYSCTL_BASE + SYSCTL_PERI_RESET);
        w32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst | SYSCTL_SHA_BIT);
        w32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst & ~SYSCTL_SHA_BIT);
        w32(SHA256_FUNC_REG_1, 0u);
    }
    uint32_t blocks = (uint32_t)((len + 64u + 8u) / 64u);
    w32(SHA256_NUM_REG, blocks & 0xFFFFu);
    w32(SHA256_FUNC_REG_0, (1u << 16) | 1u);

    union { uint32_t w[16]; uint8_t b[64]; } blk;
    size_t pos = 0;
    while (pos + 64u <= len) {
        memcpy(blk.b, data + pos, 64u);
        for (int i = 0; i < 16; i++) {
            while (r32(SHA256_FUNC_REG_1) & (1u << 8)) { }
            w32(SHA256_DATA_IN1, blk.w[i]);
        }
        pos += 64u;
    }
    size_t rem = len - pos;
    memset(blk.b, 0, 64u);
    if (rem > 0) memcpy(blk.b, data + pos, rem);
    blk.b[rem] = 0x80u;
    if (rem >= 56u) {
        for (int i = 0; i < 16; i++) {
            while (r32(SHA256_FUNC_REG_1) & (1u << 8)) { }
            w32(SHA256_DATA_IN1, blk.w[i]);
        }
        memset(blk.b, 0, 64u);
    }
    uint64_t bits = (uint64_t)len * 8ull;
    for (int i = 0; i < 8; i++) blk.b[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    for (int i = 0; i < 16; i++) {
        while (r32(SHA256_FUNC_REG_1) & (1u << 8)) { }
        w32(SHA256_DATA_IN1, blk.w[i]);
    }
    while ((r32(SHA256_FUNC_REG_0) & 1u) == 0u) { }
    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t w = r32(SHA256_RESULT(7u - i));
        out[4*i] = (uint8_t)w; out[4*i+1] = (uint8_t)(w>>8);
        out[4*i+2] = (uint8_t)(w>>16); out[4*i+3] = (uint8_t)(w>>24);
    }
}

static int hw_sha_init_cb(void *ctx, const uint8_t *data, size_t len, uint8_t out[32])
{
    (void)ctx;
    hw_sha_run(1, data, len, out);
    return 0;
}

static int hw_sha_quick_cb(void *ctx, const uint8_t *data, size_t len, uint8_t out[32])
{
    (void)ctx;
    hw_sha_run(0, data, len, out);
    return 0;
}

static int eq_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static void emit_row(const char *name, size_t input_bytes, uint32_t iters,
                     const uint8_t *digest, size_t dlen,
                     uint64_t hw_init_i, uint64_t hw_quick_i, uint64_t sw_i)
{
    uart_puts("BENCH_ROW ");
    uart_puts(name);
    uart_puts(" ");
    uart_put_u64((uint64_t)input_bytes);
    uart_puts(" ");
    uart_put_u64((uint64_t)iters);
    uart_puts(" ");
    uart_put_hex(digest, dlen);
    uart_puts(" ");
    uart_put_u64(hw_init_i);
    uart_puts(" ");
    uart_put_u64(hw_quick_i);
    uart_puts(" ");
    uart_put_u64(sw_i);
    uart_puts("\n");
}

static void bench_f_102b(void)
{
    uint8_t pk[16], addr[22], m1[16], m2[16], m3[16], out[16];
    for (uint8_t i = 0; i < 16u; i++) { pk[i] = i; m1[i] = m2[i] = m3[i] = (uint8_t)(0xA0u + i); }

    uint64_t t0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(hw_sha_init_cb, NULL, pk, addr, m1, out) != 0) fail_halt("F_HW_INIT");
        memcpy(m1, out, 16u);
    }
    uint64_t hw_init_i = read_minstret() - t0;

    t0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(hw_sha_quick_cb, NULL, pk, addr, m2, out) != 0) fail_halt("F_HW_QUICK");
        memcpy(m2, out, 16u);
    }
    uint64_t hw_quick_i = read_minstret() - t0;

    t0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(sw_sha256_cb, NULL, pk, addr, m3, out) != 0) fail_halt("F_SW");
        memcpy(m3, out, 16u);
    }
    uint64_t sw_i = read_minstret() - t0;

    if (!eq_bytes(m1, m2, 16u) || !eq_bytes(m1, m3, 16u)) fail_halt("F_PARITY");
    emit_row("F_102B", 102u, 16u, m1, 16u, hw_init_i, hw_quick_i, sw_i);
}

static uint8_t tbuf[646];

static void bench_raw_shape(const char *name, size_t len, uint32_t iters)
{
    for (size_t i = 0; i < len; i++) tbuf[i] = (uint8_t)((i * 13u + 0x21u) & 0xFFu);
    uint8_t d1[32], d2[32], d3[32];

    uint64_t t0 = read_minstret();
    for (uint32_t i = 0; i < iters; i++) {
        tbuf[len - 1u] = (uint8_t)i;
        hw_sha_run(1, tbuf, len, d1);
    }
    uint64_t hw_init_i = read_minstret() - t0;

    t0 = read_minstret();
    for (uint32_t i = 0; i < iters; i++) {
        tbuf[len - 1u] = (uint8_t)i;
        hw_sha_run(0, tbuf, len, d2);
    }
    uint64_t hw_quick_i = read_minstret() - t0;

    t0 = read_minstret();
    for (uint32_t i = 0; i < iters; i++) {
        tbuf[len - 1u] = (uint8_t)i;
        sw_sha256_cb(NULL, tbuf, len, d3);
    }
    uint64_t sw_i = read_minstret() - t0;

    if (!eq_bytes(d1, d2, 32u) || !eq_bytes(d1, d3, 32u)) fail_halt(name);
    emit_row(name, len, iters, d1, 16u, hw_init_i, hw_quick_i, sw_i);
}

void main(void)
{
    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    bench_f_102b();
    bench_raw_shape("H_118B", 118u, 16u);
    bench_raw_shape("T32_598B", 598u, 4u);
    bench_raw_shape("T35_646B", 646u, 4u);

    uart_puts("WP5 BENCH ALL OK\n");
    for (;;) __asm__ volatile ("wfi");
}
