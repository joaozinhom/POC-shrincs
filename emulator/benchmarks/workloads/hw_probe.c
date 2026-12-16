/* K210 WP6 physical-hardware correlation probe (RV64 bare-metal).
 *
 * Designed to be run on a physical K210 ONLY when explicitly authorized by the user.
 * Measures real hardware mcycle (CSR 0xB00) alongside minstret (CSR 0xB02) on:
 *   1. Dependent ALU chain (pipeline IPC check)
 *   2. SHRINCS F_102B workload via K210 hardware SHA-256 (init & quick) vs software SHA-256
 * Output can be captured into a hardware JSON record for emulator/benchmarks/calibrate.py.
 */
#include <stddef.h>
#include <stdint.h>

#include "primitives.h"
#include "sha256_sw.h"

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

static inline uint64_t read_mcycle(void)
{
    uint64_t v;
    __asm__ volatile ("csrr %0, mcycle" : "=r"(v));
    return v;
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
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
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
    (void)mcause;
    (void)mtval;
    (void)hartid;
    fail_halt("HW_PROBE_TRAP");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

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
        out[4 * i + 0] = (uint8_t)w;
        out[4 * i + 1] = (uint8_t)(w >> 8);
        out[4 * i + 2] = (uint8_t)(w >> 16);
        out[4 * i + 3] = (uint8_t)(w >> 24);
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
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

uint64_t k210_probe_dep_chain(uint64_t iters, uint64_t *out_cycles, uint64_t *out_instret)
{
    uint64_t x = 0x123456789ABCDEF0ull;
    uint64_t c0 = read_mcycle();
    uint64_t i0 = read_minstret();
    for (uint64_t k = 0; k < iters; k++) {
        x = (x ^ (x >> 13)) + 0x9E3779B97F4A7C15ull;
    }
    *out_cycles = read_mcycle() - c0;
    *out_instret = read_minstret() - i0;
    return x;
}

int main(void)
{
    uint64_t dep_c = 0, dep_i = 0;
    uint64_t acc;
    uint8_t pk[16], addr[22], m1[16], m2[16], m3[16], out[16];
    uint64_t c0, i0;
    uint64_t hw_init_c, hw_init_i, hw_quick_c, hw_quick_i, sw_c, sw_i;

    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    acc = k210_probe_dep_chain(10000ull, &dep_c, &dep_i);
    uart_puts("HW_PROBE_DEP ");
    uart_put_u64(acc);
    uart_puts(" ");
    uart_put_u64(dep_c);
    uart_puts(" ");
    uart_put_u64(dep_i);
    uart_puts("\n");

    for (uint8_t i = 0; i < 16u; i++) {
        pk[i] = i;
        m1[i] = m2[i] = m3[i] = (uint8_t)(0xA0u + i);
    }

    c0 = read_mcycle();
    i0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(hw_sha_init_cb, NULL, pk, addr, m1, out) != 0) fail_halt("F_HW_INIT");
        memcpy(m1, out, 16u);
    }
    hw_init_c = read_mcycle() - c0;
    hw_init_i = read_minstret() - i0;

    c0 = read_mcycle();
    i0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(hw_sha_quick_cb, NULL, pk, addr, m2, out) != 0) fail_halt("F_HW_QUICK");
        memcpy(m2, out, 16u);
    }
    hw_quick_c = read_mcycle() - c0;
    hw_quick_i = read_minstret() - i0;

    c0 = read_mcycle();
    i0 = read_minstret();
    for (uint32_t s = 0; s < 16u; s++) {
        shrincs_address_pack(addr, 0u, 0ull, 0u, 0u, 0u, s);
        if (shrincs_f(shrincs_sha256_sw_one_shot, NULL, pk, addr, m3, out) != 0) fail_halt("F_SW");
        memcpy(m3, out, 16u);
    }
    sw_c = read_mcycle() - c0;
    sw_i = read_minstret() - i0;

    if (!eq_bytes(m1, m2, 16u) || !eq_bytes(m1, m3, 16u)) {
        fail_halt("F_PARITY");
    }

    uart_puts("HW_PROBE_ROW F_102B ");
    uart_put_hex(m1, 16u);
    uart_puts(" ");
    uart_put_u64(hw_init_c);
    uart_puts(" ");
    uart_put_u64(hw_quick_c);
    uart_puts(" ");
    uart_put_u64(sw_c);
    uart_puts(" ");
    uart_put_u64(hw_init_i);
    uart_puts(" ");
    uart_put_u64(hw_quick_i);
    uart_puts(" ");
    uart_put_u64(sw_i);
    uart_puts("\nWP6 HW PROBE OK\n");

    for (;;) __asm__ volatile ("wfi");
    return 0;
}
