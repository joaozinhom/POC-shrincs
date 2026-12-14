/* Kboot-compatible Stage 1 (bootloader_hi) running at SRAM 0x805E0000.
 *
 * Implements Krux Kboot boot-config scanning (main 0x4000, backup 0x5000),
 * 32-byte big-endian config entries (MAGIC_ID 0x5AA5D0C0 + ACTIVE/SHA256/SIZE flags),
 * 5-byte app header (key==0, LE32 app_size), hardware K210Sha256 verification
 * over [header || app_binary], fallback across slots/sectors, and SRAM 0x80000000 jump.
 */
#include <stddef.h>
#include <stdint.h>

#define UARTHS_BASE           0x38000000u
#define UARTHS_TXDATA         0x00u
#define UARTHS_TXCTRL         0x08u
#define UARTHS_TXFULL         0x80000000u

#define SYSCTL_BASE           0x50440000u
#define SYSCTL_CLK_EN_CENT    0x28u
#define SYSCTL_CLK_EN_PERI    0x2Cu
#define SYSCTL_PERI_RESET     0x34u
#define SYSCTL_SHA_BIT        (1u << 26)

#define SHA256_BASE           0x502C0000u
#define SHA256_RESULT(i)      (SHA256_BASE + 4u * (i))
#define SHA256_DATA_IN1       (SHA256_BASE + 0x20u)
#define SHA256_NUM_REG        (SHA256_BASE + 0x28u)
#define SHA256_FUNC_REG_0     (SHA256_BASE + 0x2Cu)
#define SHA256_FUNC_REG_1     (SHA256_BASE + 0x34u)

#define SPI3_BASE             0x54000000u

#define BOOT_CONFIG_MAIN      0x00004000u
#define BOOT_CONFIG_BACKUP    0x00005000u
#define BOOT_CONFIG_ITEMS     8u
#define MAGIC_ID              0x5AA5D0C0u
#define MAGIC_ID_MASK         0xFFFFFFF0u
#define CFG_APP_FLAG_ACTIVE   0x1u
#define CFG_APP_FLAG_SHA256   0x4u
#define CFG_APP_FLAG_SIZE     0x8u

#define MIN_APP_FLASH_ADDR    0x00010000u
#define MAX_APP_FLASH_ADDR    0x00800000u
#define MAX_APP_FLASH_SIZE    0x00080000u /* bounded for WP4 test SRAM */
#define APP_START_ADDR        0x80000000ull

static inline uint32_t r32(uint64_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void w32(uint64_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }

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

uint64_t wp1_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t hartid)
{
    (void)mcause; (void)mtval; (void)hartid;
    uart_puts("STAGE1_TRAP\n");
    for (;;) __asm__ volatile ("wfi");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

static void flash_read(uint32_t addr, uint8_t *dst, uint32_t len)
{
    while (len > 0u) {
        uint32_t chunk = len > 4096u ? 4096u : len;
        uint8_t cmd[4] = {
            0x03u,
            (uint8_t)((addr >> 16) & 0xFFu),
            (uint8_t)((addr >> 8) & 0xFFu),
            (uint8_t)(addr & 0xFFu),
        };
        w32(SPI3_BASE + 0x08u, 0u);
        w32(SPI3_BASE + 0x10u, 0u);
        w32(SPI3_BASE + 0x00u, (3u << 10) | 7u); /* EEROM, 8-bit */
        w32(SPI3_BASE + 0x04u, chunk - 1u);
        w32(SPI3_BASE + 0x08u, 1u);
        for (int i = 0; i < 4; i++) w32(SPI3_BASE + 0x60u, cmd[i]);
        w32(SPI3_BASE + 0x10u, 1u);
        for (uint32_t i = 0; i < chunk; i++) {
            while (r32(SPI3_BASE + 0x24u) == 0u) { }
            dst[i] = (uint8_t)(r32(SPI3_BASE + 0x60u) & 0xFFu);
        }
        w32(SPI3_BASE + 0x10u, 0u);
        w32(SPI3_BASE + 0x08u, 0u);
        addr += chunk;
        dst += chunk;
        len -= chunk;
    }
}

typedef struct {
    size_t total_bits;
    size_t buf_len;
    union { uint32_t w[16]; uint8_t b[64]; } buf;
} sha_ctx_t;

static void hw_sha_init(sha_ctx_t *ctx, size_t total_bytes)
{
    w32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT, r32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT) | (1u << 3));
    w32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI, r32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI) | SYSCTL_SHA_BIT);
    uint32_t rst = r32(SYSCTL_BASE + SYSCTL_PERI_RESET);
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst | SYSCTL_SHA_BIT);
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, rst & ~SYSCTL_SHA_BIT);

    uint32_t blocks = (uint32_t)((total_bytes + 64u + 8u) / 64u);
    w32(SHA256_NUM_REG, blocks & 0xFFFFu);
    w32(SHA256_FUNC_REG_1, 0u);
    w32(SHA256_FUNC_REG_0, (1u << 16) | 1u);
    ctx->total_bits = 0;
    ctx->buf_len = 0;
}

static void hw_sha_update(sha_ctx_t *ctx, const uint8_t *data, size_t len)
{
    while (len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        for (size_t i = 0; i < take; i++) ctx->buf.b[ctx->buf_len + i] = data[i];
        ctx->total_bits += take * 8u;
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            for (int i = 0; i < 16; i++) {
                while (r32(SHA256_FUNC_REG_1) & (1u << 8)) { }
                w32(SHA256_DATA_IN1, ctx->buf.w[i]);
            }
            ctx->buf_len = 0;
        }
    }
}

static void hw_sha_final(sha_ctx_t *ctx, uint8_t out[32])
{
    uint8_t pad[64];
    for (int i = 0; i < 64; i++) pad[i] = 0;
    pad[0] = 0x80u;
    size_t pad_len = 120u - ctx->buf_len;
    if (pad_len > 64u) pad_len -= 64u;
    uint8_t len_be[8];
    uint64_t bits = (uint64_t)ctx->total_bits;
    for (int i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> (56 - 8 * i));
    hw_sha_update(ctx, pad, pad_len);
    hw_sha_update(ctx, len_be, 8u);
    while ((r32(SHA256_FUNC_REG_0) & 1u) == 0u) { }
    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t w = r32(SHA256_RESULT(7u - i));
        out[4 * i]     = (uint8_t)(w & 0xFFu);
        out[4 * i + 1] = (uint8_t)((w >> 8) & 0xFFu);
        out[4 * i + 2] = (uint8_t)((w >> 16) & 0xFFu);
        out[4 * i + 3] = (uint8_t)((w >> 24) & 0xFFu);
    }
}

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint8_t chunk_buf[1024];

static int verify_and_load_entry(uint32_t flash_addr, uint32_t cfg_size, uint32_t flags, const char *name)
{
    uint8_t hdr[5];
    flash_read(flash_addr, hdr, 5u);
    if (hdr[0] != 0u) return 0;
    uint32_t sz = load_le32(&hdr[1]);
    if ((flags & CFG_APP_FLAG_SIZE) && sz != cfg_size) return 0;
    if (sz == 0u || sz > MAX_APP_FLASH_SIZE) return 0;

    if (flags & CFG_APP_FLAG_SHA256) {
        sha_ctx_t ctx;
        hw_sha_init(&ctx, (size_t)sz + 5u);
        hw_sha_update(&ctx, hdr, 5u);
        uint32_t rem = sz;
        uint32_t off = flash_addr + 5u;
        while (rem > 0u) {
            uint32_t take = rem > sizeof(chunk_buf) ? (uint32_t)sizeof(chunk_buf) : rem;
            flash_read(off, chunk_buf, take);
            hw_sha_update(&ctx, chunk_buf, take);
            off += take;
            rem -= take;
        }
        uint8_t got[32], exp[32];
        hw_sha_final(&ctx, got);
        flash_read(flash_addr + 5u + sz, exp, 32u);
        for (int i = 0; i < 32; i++) {
            if (got[i] != exp[i]) {
                uart_puts("WP4 ");
                uart_puts(name);
                uart_puts(" SHA FAIL\n");
                return 0;
            }
        }
    }

    uart_puts("WP4 VERIFIED ");
    uart_puts(name);
    uart_puts("\n");

    /* Copy verified app binary into SRAM 0x80000000 and jump */
    flash_read(flash_addr + 5u, (uint8_t *)(uintptr_t)APP_START_ADDR, sz);
    __asm__ volatile ("fence rw, rw\nfence.i\n" ::: "memory");
    void (*entry)(void) = (void (*)(void))(uintptr_t)APP_START_ADDR;
    entry();
    return 1;
}

static void scan_config_sector(uint32_t sector_addr)
{
    uint8_t cfg[BOOT_CONFIG_ITEMS * 32u];
    flash_read(sector_addr, cfg, sizeof(cfg));

    for (uint32_t i = 0; i < BOOT_CONFIG_ITEMS; i++) {
        const uint8_t *e = &cfg[i * 32u];
        uint32_t magic = load_be32(&e[0]);
        if ((magic & MAGIC_ID_MASK) != MAGIC_ID) continue;
        uint32_t flags = magic & 0xFu;
        if ((flags & CFG_APP_FLAG_ACTIVE) == 0u) continue;
        uint32_t addr = load_be32(&e[4]);
        uint32_t size = load_be32(&e[8]);
        if (addr < MIN_APP_FLASH_ADDR || addr > MAX_APP_FLASH_ADDR) continue;
        char name[16];
        for (int k = 0; k < 15; k++) name[k] = (char)e[16 + k];
        name[15] = '\0';
        if (verify_and_load_entry(addr, size, flags, name)) {
            return;
        }
    }
}

void main(void)
{
    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);
    uart_puts("WP4 STAGE1 START\n");

    scan_config_sector(BOOT_CONFIG_MAIN);
    uart_puts("WP4 FALLBACK BACKUP SECTOR\n");
    scan_config_sector(BOOT_CONFIG_BACKUP);

    uart_puts("WP4 ALL SLOTS INVALID HALT\n");
    for (;;) __asm__ volatile ("wfi");
}
