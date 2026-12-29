/*
 * K210 RV64 SHRINCS RPC Firmware running on Renode k210_amigo.repl.
 *
 * Executes the EXACT same C core (src/shrincs_core/) directly on RV64 using
 * real K210 MMIO hardware peripherals:
 *   - K210Sha256 (0x502C0000) + K210Sysctl (0x50440000) for all SHA-256 calls
 *   - K210Aes    (0x50450000) for KEF v20 AES-256-GCM encryption/decryption
 *   - K210Spi3   (0x54000000) + K210W25qxxFlash for Store-then-Sign state sector
 *
 * Binary SRAM RPC mailbox:
 *   Request  at 0x80400000 (128 KiB)
 *   Response at 0x80420000 (128 KiB)
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kef_raw.h"
#include "p521.h"
#include "primitives.h"
#include "sha256_sw.h"
#include "shrincs.h"

#define UARTHS_BASE         0x38000000u
#define UARTHS_TXDATA       0x00u
#define UARTHS_TXCTRL       0x08u
#define UARTHS_TXFULL       0x80000000u

#define SYSCTL_BASE         0x50440000u
#define SYSCTL_CLK_EN_CENT  0x28u
#define SYSCTL_CLK_EN_PERI  0x2Cu
#define SYSCTL_PERI_RESET   0x34u
#define SYSCTL_SHA_BIT      (1u << 26)
#define SYSCTL_AES_BIT      (1u << 19)

#define SHA256_BASE         0x502C0000u
#define SHA256_RESULT(i)    (SHA256_BASE + 4u * (i))
#define SHA256_DATA_IN1     (SHA256_BASE + 0x20u)
#define SHA256_NUM_REG      (SHA256_BASE + 0x28u)
#define SHA256_FUNC_REG_0   (SHA256_BASE + 0x2Cu)
#define SHA256_FUNC_REG_1   (SHA256_BASE + 0x34u)

#define AES_BASE            0x50450000u
#define AES_KEY(i)          (AES_BASE + 0x00u + 4u * (i))
#define AES_ENCRYPT_SEL     (AES_BASE + 0x10u)
#define AES_MODE_CTL        (AES_BASE + 0x14u)
#define AES_IV(i)           (AES_BASE + 0x18u + 4u * (i))
#define AES_ENDIAN          (AES_BASE + 0x28u)
#define AES_FINISH          (AES_BASE + 0x2Cu)
#define AES_DMA_SEL         (AES_BASE + 0x30u)
#define AES_GB_AAD_NUM      (AES_BASE + 0x34u)
#define AES_GB_PC_NUM       (AES_BASE + 0x3Cu)
#define AES_TEXT_DATA       (AES_BASE + 0x40u)
#define AES_DATA_IN_FLAG    (AES_BASE + 0x4Cu)
#define AES_OUT_DATA        (AES_BASE + 0x60u)
#define AES_GB_AES_EN       (AES_BASE + 0x64u)
#define AES_DATA_OUT_FLAG   (AES_BASE + 0x68u)
#define AES_GCM_OUT_TAG(i)  (AES_BASE + 0x74u + 4u * (i))
#define AES_KEY_EXT(i)      (AES_BASE + 0x84u + 4u * (i))

#define SPI3_BASE           0x54000000u
#define SPI3_SR             (SPI3_BASE + 0x28u)

/* Dedicated 4 KiB SPI NOR flash sector for Store-then-Sign state record */
#define STATE_FLASH_ADDR    0x00700000u
#define STATE_RECORD_MAGIC  0x53544631u /* "STF1" */

/* SRAM RPC Mailbox addresses */
#define RPC_REQ_ADDR        0x80400000ull
#define RPC_RESP_ADDR       0x80420000ull
#define RPC_REQ_MAGIC       0x4B525558u /* "KRUX" */
#define RPC_RESP_MAGIC      0x4B525852u /* "KRXR" */

#define OP_KEYGEN           1u
#define OP_SIGN_SHRINCS     2u
#define OP_SIGN_HYBRID_P521 3u
#define OP_VERIFY_SHRINCS   4u
#define OP_VERIFY_HYBRID    5u
#define OP_KEF_ENCRYPT      6u
#define OP_KEF_DECRYPT      7u
#define OP_DERIVE_SEED_HKDF 8u
#define OP_P521_PUBKEY      9u
#define OP_SHRINCS_PUBKEY   10u
#define OP_P521_KEYGEN      11u
#define OP_P521_SIGN        12u
#define OP_P521_VERIFY      13u
#define OP_BUILD_SL_CACHE   14u

#define KEYGEN_FLAG_PURE_SHRINCS   (1u << 0)
#define KEYGEN_FLAG_INIT_FLASH     (1u << 1)
#define KEYGEN_FLAG_EXP_PRUNE_TOP1 (1u << 2)

#define SIGN_FLAG_USE_STATE_CTR    (1u << 0)
#define SIGN_FLAG_FLASH_STORE_SIGN (1u << 1)
#define SIGN_FLAG_HAS_OPT_RAND     (1u << 2)
#define SIGN_FLAG_HAS_BXMSS8_CACHE (1u << 3)
#define SIGN_FLAG_HAS_SL_TOP_CACHE (1u << 4)
#define SIGN_FLAG_EXP_PRUNE_TOP1   (1u << 5)

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t op;
    uint32_t flags;
    uint32_t payload_len;
    uint8_t payload[1];
} rpc_req_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    int32_t status;
    uint64_t minstret_delta;
    uint32_t out_len;
    uint32_t aux0;
    uint32_t aux1;
    uint32_t aux2;
    uint32_t aux3;
    uint8_t out_data[1];
} rpc_resp_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t pubkey[48];
    uint64_t next_counter;
    uint32_t checksum;
} flash_state_record_t;

static inline uint32_t r32(uint64_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void w32(uint64_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }

static inline uint64_t rd_minstret(void) {
    uint64_t v;
    __asm__ volatile ("csrr %0, minstret" : "=r"(v));
    return v;
}

static void uart_putc(char c) {
    volatile uint32_t *tx = (volatile uint32_t *)(uintptr_t)(UARTHS_BASE + UARTHS_TXDATA);
    while (*tx & UARTHS_TXFULL) { }
    *tx = (uint32_t)(unsigned char)c;
}

static void uart_puts(const char *s) {
    while (*s != '\0') uart_putc(*s++);
}

static void uart_put_u64(uint64_t v) {
    char buf[24];
    int i = 0;
    if (v == 0) {
        uart_putc('0');
        return;
    }
    while (v > 0) {
        buf[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (i > 0) uart_putc(buf[--i]);
}

static void uart_put_i32(int32_t v) {
    if (v < 0) {
        uart_putc('-');
        uart_put_u64((uint64_t)(-(int64_t)v));
    } else {
        uart_put_u64((uint64_t)v);
    }
}

static void rpc_progress_cb(void *user_ctx, const char *stage, uint32_t done, uint32_t total) {
    (void)user_ctx;
    uart_puts("KRUX_PROG stage=");
    uart_puts(stage);
    uart_puts(" done=");
    uart_put_u64(done);
    uart_puts(" total=");
    uart_put_u64(total);
    uart_puts("\n");
}

uint64_t wp1_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t hartid) {
    (void)mtval; (void)hartid;
    uart_puts("RPC_TRAP mcause=");
    uart_put_u64(mcause);
    uart_puts(" mepc=");
    uart_put_u64(mepc);
    uart_puts("\n");
    for (;;) __asm__ volatile ("wfi");
    return mepc;
}

void hart1_main(void) {
    for (;;) __asm__ volatile ("wfi");
}

/* Freestanding memory helpers for -nostdlib RV64 build */
void *memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    size_t i;
    for (i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    size_t i;
    for (i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    size_t i;
    for (i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

/* ==================== K210 Hardware SHA-256 Driver (0x502C0000) ==================== */

static void k210_sha256_hw_enable(void) {
    w32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT, r32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT) | 0x3Fu);
    w32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI, r32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI) | SYSCTL_SHA_BIT | SYSCTL_AES_BIT);
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, r32(SYSCTL_BASE + SYSCTL_PERI_RESET) | SYSCTL_SHA_BIT);
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, r32(SYSCTL_BASE + SYSCTL_PERI_RESET) & ~SYSCTL_SHA_BIT);
}

static void k210_sha256_feed_block(const uint8_t blk[64]) {
    size_t i;
    for (i = 0; i < 16; i++) {
        uint32_t w = ((uint32_t)blk[i * 4 + 0]) |
                     ((uint32_t)blk[i * 4 + 1] << 8) |
                     ((uint32_t)blk[i * 4 + 2] << 16) |
                     ((uint32_t)blk[i * 4 + 3] << 24);
        while (r32(SHA256_FUNC_REG_1) & (1u << 8)) { }
        w32(SHA256_DATA_IN1, w);
    }
}

static int k210_sha256_chunks(
    void *user_ctx,
    const shrincs_chunk_t *chunks,
    size_t num_chunks,
    uint8_t out[32]
) {
    uint64_t total_len = 0;
    uint64_t total_blocks_u64;
    uint32_t total_blocks;
    uint8_t blk[64];
    size_t blk_len = 0;
    size_t i;
    (void)user_ctx;

    for (i = 0; i < num_chunks; i++) {
        total_len += (uint64_t)chunks[i].len;
    }
    total_blocks_u64 = (total_len + 9ull + 63ull) / 64ull;
    if (total_blocks_u64 == 0ull || total_blocks_u64 > 0xFFFFull) {
        return -1;
    }
    total_blocks = (uint32_t)total_blocks_u64;

    /* Fast K210Sha256 quick_init (matches Krux MaixPy moduhashlib_maixpy.c) */
    w32(SHA256_NUM_REG, total_blocks);
    w32(SHA256_FUNC_REG_1, 0u);             /* dma_en = 0 */
    w32(SHA256_FUNC_REG_0, (1u << 16) | 1u); /* sha_endian = 1 (bit 16), sha_en = 1 (bit 0) */

    for (i = 0; i < num_chunks; i++) {
        const uint8_t *p = chunks[i].data;
        size_t rem = chunks[i].len;
        while (rem > 0) {
            if (blk_len == 0 && rem >= 64) {
                k210_sha256_feed_block(p);
                p += 64;
                rem -= 64;
            } else {
                size_t take = 64 - blk_len;
                if (take > rem) take = rem;
                memcpy(blk + blk_len, p, take);
                blk_len += take;
                p += take;
                rem -= take;
                if (blk_len == 64) {
                    k210_sha256_feed_block(blk);
                    blk_len = 0;
                }
            }
        }
    }

    /* FIPS 180-4 padding */
    blk[blk_len++] = 0x80u;
    if (blk_len > 56) {
        memset(blk + blk_len, 0, 64 - blk_len);
        k210_sha256_feed_block(blk);
        blk_len = 0;
    }
    memset(blk + blk_len, 0, 56 - blk_len);
    {
        uint64_t total_bits = total_len * 8ull;
        for (i = 0; i < 8; i++) {
            blk[56 + i] = (uint8_t)(total_bits >> (56u - 8u * i));
        }
    }
    k210_sha256_feed_block(blk);

    while ((r32(SHA256_FUNC_REG_0) & 1u) == 0u) { }
    for (i = 0; i < 8; i++) {
        uint32_t w = r32(SHA256_RESULT(7u - i));
        /* With sha_endian=1 (bit 16), K210Sha256 already byte-swaps result words to LE */
        out[i * 4 + 0] = (uint8_t)(w & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((w >> 8) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((w >> 16) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)((w >> 24) & 0xFFu);
    }
    shrincs_memzero(blk, sizeof(blk));
    return 0;
}

static int k210_sha256_one_shot(void *user_ctx, const uint8_t *data, size_t len, uint8_t out[32]) {
    shrincs_chunk_t c;
    c.data = data;
    c.len = len;
    return k210_sha256_chunks(user_ctx, &c, 1, out);
}

/* ==================== K210 Hardware AES-256-GCM Driver (0x50450000) ==================== */

static int k210_aes256_gcm_hw(
    void *user_ctx,
    int decrypt,
    const uint8_t key[32],
    const uint8_t iv[12],
    const uint8_t *input,
    size_t len,
    uint8_t *output,
    uint8_t tag16_out[16]
) {
    size_t i, off;
    (void)user_ctx;

    /* Reset AES engine before each operation (matching kendryte-standalone-sdk aes_clk_init) */
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, r32(SYSCTL_BASE + SYSCTL_PERI_RESET) | SYSCTL_AES_BIT);
    w32(SYSCTL_BASE + SYSCTL_PERI_RESET, r32(SYSCTL_BASE + SYSCTL_PERI_RESET) & ~SYSCTL_AES_BIT);

    /* Key in SDK reverse-word order: words 0..3 -> aes_key[0..3], 4..7 -> aes_key_ext[0..3] */
    for (i = 0; i < 8; i++) {
        size_t off = 32u - 4u * i - 4u;
        uint32_t w = ((uint32_t)key[off + 0]) |
                     ((uint32_t)key[off + 1] << 8) |
                     ((uint32_t)key[off + 2] << 16) |
                     ((uint32_t)key[off + 3] << 24);
        if (i < 4) {
            w32(AES_KEY(i), w);
        } else {
            w32(AES_KEY_EXT(i - 4u), w);
        }
    }

    /* 12-byte GCM IV in reverse-word order */
    for (i = 0; i < 3; i++) {
        size_t off = 12u - 4u * i - 4u;
        uint32_t w = ((uint32_t)iv[off + 0]) |
                     ((uint32_t)iv[off + 1] << 8) |
                     ((uint32_t)iv[off + 2] << 16) |
                     ((uint32_t)iv[off + 3] << 24);
        w32(AES_IV(i), w);
    }

    w32(AES_ENCRYPT_SEL, decrypt ? 1u : 0u);
    /* cipher_mode = 2 (GCM), key_mode = 2 (AES-256) => (2 << 3) | 2 = 0x12 */
    w32(AES_MODE_CTL, (2u << 3) | 2u);
    w32(AES_ENDIAN, 1u);
    w32(AES_DMA_SEL, 0u);
    w32(AES_GB_AAD_NUM, 0xFFFFFFFFu); /* 0 AAD bytes */
    w32(AES_GB_PC_NUM, (len == 0) ? 0xFFFFFFFFu : (uint32_t)(len - 1u));
    w32(AES_GB_AES_EN, 1u);

    /* Process in <= 80-byte chunks matching K210 hardware FIFO depth (sdk aes.c:process_less_80_bytes) */
    for (off = 0; off < len; off += 80u) {
        size_t chunk_len = (len - off > 80u) ? 80u : (len - off);
        size_t chunk_words = (chunk_len + 3u) / 4u;
        for (i = 0; i < chunk_words; i++) {
            uint32_t w = 0;
            size_t b;
            for (b = 0; b < 4; b++) {
                size_t p = i * 4u + b;
                if (p < chunk_len) w |= ((uint32_t)input[off + p]) << (8u * b);
            }
            while ((r32(AES_DATA_IN_FLAG) & 1u) == 0u) { }
            w32(AES_TEXT_DATA, w);
        }
        for (i = 0; i < chunk_words; i++) {
            uint32_t ow;
            size_t b;
            while ((r32(AES_DATA_OUT_FLAG) & 1u) == 0u) { }
            ow = r32(AES_OUT_DATA);
            for (b = 0; b < 4; b++) {
                size_t p = i * 4u + b;
                if (p < chunk_len) output[off + p] = (uint8_t)((ow >> (8u * b)) & 0xFFu);
            }
        }
    }

    while ((r32(AES_FINISH) & 1u) == 0u) { }

    for (i = 0; i < 4; i++) {
        uint32_t tw = r32(AES_GCM_OUT_TAG(3u - i));
        tag16_out[i * 4 + 0] = (uint8_t)(tw >> 24);
        tag16_out[i * 4 + 1] = (uint8_t)(tw >> 16);
        tag16_out[i * 4 + 2] = (uint8_t)(tw >> 8);
        tag16_out[i * 4 + 3] = (uint8_t)(tw);
    }
    return 0;
}

/* ==================== K210 SPI3 W25Q128 Flash Driver (0x54000000) ==================== */

static void spi3_tx_only(const uint8_t *buf, uint32_t len) {
    uint32_t i;
    w32(SPI3_BASE + 0x08u, 0u);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x00u, (1u << 10) | 7u); /* TMOD=1 (TX only), 8-bit */
    w32(SPI3_BASE + 0x08u, 1u);
    if (len > 0u) {
        w32(SPI3_BASE + 0x60u, buf[0]);
        w32(SPI3_BASE + 0x10u, 1u);
    }
    for (i = 1; i < len; i++) {
        while ((r32(SPI3_SR) & 0x02u) == 0u) { } /* wait TFNF */
        w32(SPI3_BASE + 0x60u, buf[i]);
    }
    while ((r32(SPI3_SR) & 0x04u) == 0u || (r32(SPI3_SR) & 0x01u) != 0u) { } /* wait TFE & !BUSY */
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x08u, 0u);
}

static void flash_read(uint32_t addr, uint8_t *dst, uint32_t len) {
    uint8_t cmd[4] = {
        0x03u,
        (uint8_t)((addr >> 16) & 0xFFu),
        (uint8_t)((addr >> 8) & 0xFFu),
        (uint8_t)(addr & 0xFFu),
    };
    uint32_t i;
    w32(SPI3_BASE + 0x08u, 0u);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x00u, (3u << 10) | 7u); /* EEROM, 8-bit */
    w32(SPI3_BASE + 0x04u, len - 1u);
    w32(SPI3_BASE + 0x08u, 1u);
    for (i = 0; i < 4; i++) w32(SPI3_BASE + 0x60u, cmd[i]);
    w32(SPI3_BASE + 0x10u, 1u);
    for (i = 0; i < len; i++) {
        while (r32(SPI3_BASE + 0x24u) == 0u) { }
        dst[i] = (uint8_t)(r32(SPI3_BASE + 0x60u) & 0xFFu);
    }
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x08u, 0u);
}

static void flash_write_enable(void) {
    uint8_t wren = 0x06u;
    spi3_tx_only(&wren, 1);
}

static uint8_t flash_read_sr1(void) {
    uint8_t sr1;
    w32(SPI3_BASE + 0x08u, 0u);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x00u, (3u << 10) | 7u); /* EEROM, 8-bit */
    w32(SPI3_BASE + 0x04u, 0u);              /* 1 RX byte */
    w32(SPI3_BASE + 0x08u, 1u);
    w32(SPI3_BASE + 0x60u, 0x05u);           /* RDSR1 */
    w32(SPI3_BASE + 0x10u, 1u);
    while (r32(SPI3_BASE + 0x24u) == 0u) { }
    sr1 = (uint8_t)(r32(SPI3_BASE + 0x60u) & 0xFFu);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x08u, 0u);
    return sr1;
}

static void flash_wait_busy(void) {
    while ((flash_read_sr1() & 0x01u) != 0u) { }
}

static void flash_sector_erase(uint32_t addr) {
    uint8_t cmd[4] = {
        0x20u,
        (uint8_t)((addr >> 16) & 0xFFu),
        (uint8_t)((addr >> 8) & 0xFFu),
        (uint8_t)(addr & 0xFFu),
    };
    flash_write_enable();
    spi3_tx_only(cmd, 4);
    flash_wait_busy();
}

static void flash_page_program(uint32_t addr, const uint8_t *src, uint32_t len) {
    uint8_t buf[260];
    if (len > 256u) len = 256u;
    buf[0] = 0x02u;
    buf[1] = (uint8_t)((addr >> 16) & 0xFFu);
    buf[2] = (uint8_t)((addr >> 8) & 0xFFu);
    buf[3] = (uint8_t)(addr & 0xFFu);
    memcpy(buf + 4, src, len);
    flash_write_enable();
    spi3_tx_only(buf, 4u + len);
    flash_wait_busy();
}

static uint32_t state_record_checksum(const flash_state_record_t *rec) {
    const uint8_t *p = (const uint8_t *)rec;
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < offsetof(flash_state_record_t, checksum); i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int flash_state_load(const uint8_t pubkey[48], uint64_t *counter_out) {
    flash_state_record_t rec;
    flash_read(STATE_FLASH_ADDR, (uint8_t *)&rec, (uint32_t)sizeof(rec));
    if (rec.magic != STATE_RECORD_MAGIC ||
        rec.checksum != state_record_checksum(&rec) ||
        memcmp(rec.pubkey, pubkey, 48) != 0) {
        return -1;
    }
    *counter_out = rec.next_counter;
    return 0;
}

static void flash_state_commit(const uint8_t pubkey[48], uint64_t next_counter) {
    flash_state_record_t rec;
    rec.magic = STATE_RECORD_MAGIC;
    memcpy(rec.pubkey, pubkey, 48);
    rec.next_counter = next_counter;
    rec.checksum = state_record_checksum(&rec);
    flash_sector_erase(STATE_FLASH_ADDR);
    flash_page_program(STATE_FLASH_ADDR, (const uint8_t *)&rec, (uint32_t)sizeof(rec));
}

/* ==================== Static scratch (zero heap) ==================== */

static shrincs_bxmss8_cache_t g_bxmss8_cache;
static shrincs_sl_top_cache_t g_sl_top_cache;

static uint32_t load_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t load_le64(const uint8_t *p) {
    return (uint64_t)load_le32(p) | ((uint64_t)load_le32(p + 4) << 32);
}

static void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static int rpc_bounds_ok(uint32_t in_len, uint32_t fixed, uint32_t a, uint32_t b, uint32_t c) {
    uint64_t total = (uint64_t)fixed + (uint64_t)a + (uint64_t)b + (uint64_t)c;
    return total <= (uint64_t)in_len;
}

static int fxmss_counter_has_leaf(uint8_t tree_shape, uint8_t tree_depth, uint64_t ctr) {
    if (tree_depth == 0u) return 0;
    if (tree_shape == SHRINCS_FXMSS_SHAPE_UNBALANCED) {
        return ctr <= (uint64_t)tree_depth;
    }
    if (tree_shape == SHRINCS_FXMSS_SHAPE_BALANCED && tree_depth <= SHRINCS_BXMSS_MAX_DEPTH) {
        return (tree_depth >= SHRINCS_FXMSS_INDEX_BITS) ? 1 : (ctr < (1ULL << tree_depth));
    }
    return 0;
}

/* ==================== RPC Dispatch ==================== */

int main(void) {
    volatile rpc_req_t *req_v = (volatile rpc_req_t *)(uintptr_t)RPC_REQ_ADDR;
    rpc_resp_t *resp = (rpc_resp_t *)(uintptr_t)RPC_RESP_ADDR;
    const uint8_t *in = (const uint8_t *)(uintptr_t)(RPC_REQ_ADDR + 16ull);
    uint8_t *out = resp->out_data;
    shrincs_hash_backend_t hw_hash;
    uint32_t op, flags, in_len;
    uint64_t t0, t1;
    int32_t status = -1;

    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);
    k210_sha256_hw_enable();

    hw_hash.user_ctx = NULL;
    hw_hash.hash_one_shot = k210_sha256_one_shot;
    hw_hash.hash_chunks = k210_sha256_chunks;
    shrincs_set_progress_callback(rpc_progress_cb, NULL);

    resp->magic = RPC_RESP_MAGIC;
    resp->status = -1;
    resp->minstret_delta = 0;
    resp->out_len = 0;
    resp->aux0 = 0;
    resp->aux1 = 0;
    resp->aux2 = 0;
    resp->aux3 = 0;

    if (req_v->magic != RPC_REQ_MAGIC) {
        uart_puts("KRUX_RPC_DONE status=-99 minstret=0\n");
        for (;;) __asm__ volatile ("wfi");
    }

    op = req_v->op;
    flags = req_v->flags;
    in_len = req_v->payload_len;

    t0 = rd_minstret();

    if (op == OP_KEYGEN) {
        /* Input: seed[48] || shape(1) || depth(1) */
        if (in_len >= 50u) {
            const uint8_t *seed = in;
            uint8_t shape = in[48];
            uint8_t depth = in[49];
            uint8_t *sk_out = out;                  /* [0..81] 82B */
            uint8_t *pk_out = out + 82;             /* [82..129] 48B */
            uint8_t *p521_priv = out + 130;         /* [130..195] 66B */
            uint8_t *p521_pub = out + 196;          /* [196..328] 133B */
            uint8_t *fp_out = out + 329;            /* [329..360] 32B */
            uint8_t *cache_out = out + 361;         /* optional 8176B BXMSS-8 + 16368B SL top */

            memset(&g_bxmss8_cache, 0, sizeof(g_bxmss8_cache));
            memset(&g_sl_top_cache, 0, sizeof(g_sl_top_cache));
            if (flags & KEYGEN_FLAG_EXP_PRUNE_TOP1) {
                rpc_progress_cb(NULL, "SL_XMSS", 0, 1);
                status = shrincs_keygen_exp_pruned_top1(
                    &hw_hash, seed, shape, depth, sk_out, pk_out,
                    (shape == SHRINCS_FXMSS_SHAPE_BALANCED && depth == 8u) ? &g_bxmss8_cache : NULL
                );
            } else {
                rpc_progress_cb(NULL, "SL_XMSS", 0, 512);
                status = shrincs_keygen(
                    &hw_hash, seed, shape, depth, sk_out, pk_out,
                    (shape == SHRINCS_FXMSS_SHAPE_BALANCED && depth == 8u) ? &g_bxmss8_cache : NULL,
                    &g_sl_top_cache
                );
            }
            if (status == 0) {
                if (flags & KEYGEN_FLAG_PURE_SHRINCS) {
                    memset(p521_priv, 0, P521_SCALAR_BYTES);
                    memset(p521_pub, 0, P521_PUBKEY_UNCOMPRESSED_BYTES);
                } else {
                    rpc_progress_cb(NULL, "P521_KEYGEN", 0, 1);
                    status = p521_keygen_from_seed(seed, p521_priv, p521_pub);
                    rpc_progress_cb(NULL, "P521_KEYGEN", 1, 1);
                }
            }
            if (status == 0) {
                size_t extra_len = 0u;
                k210_sha256_one_shot(NULL, pk_out, 48, fp_out);
                if (!(flags & KEYGEN_FLAG_PURE_SHRINCS) || (flags & KEYGEN_FLAG_INIT_FLASH)) {
                    /* Initialize Store-then-Sign state counter = 0 on SPI3 W25Q128 flash */
                    flash_state_commit(pk_out, 0);
                    rpc_progress_cb(NULL, "FLASH_INIT", 1, 1);
                }
                if (g_bxmss8_cache.valid) {
                    memcpy(cache_out + extra_len, g_bxmss8_cache.nodes, sizeof(g_bxmss8_cache.nodes));
                    extra_len += sizeof(g_bxmss8_cache.nodes);
                    resp->aux0 = 1u; /* bxmss8 cache present */
                } else {
                    resp->aux0 = 0u;
                }
                if (g_sl_top_cache.valid) {
                    memcpy(cache_out + extra_len, g_sl_top_cache.nodes, sizeof(g_sl_top_cache.nodes));
                    extra_len += sizeof(g_sl_top_cache.nodes);
                    resp->aux1 = 1u; /* sl_top cache present */
                } else {
                    resp->aux1 = 0u;
                }
                resp->out_len = (uint32_t)(361u + extra_len);
            }
        }
    } else if (op == OP_SIGN_SHRINCS || op == OP_SIGN_HYBRID_P521) {
        /*
         * Input layout:
         *   [0..81]    seckey (82B)
         *   [82..89]   state_ctr (u64 LE)
         *   [90..105]  opt_rand (16B)
         *   [106..109] ctx_len (u32 LE)
         *   [110..113] msg_len (u32 LE)
         *   [114..179] p521_priv (66B, only used if HYBRID)
         *   [180..312] p521_pub  (133B, only used if HYBRID)
         *   [313..]    ctx[ctx_len] || msg[msg_len] || optional bxmss8_cache[8176]
         */
        if (in_len >= 313u) {
            const uint8_t *sk = in;
            uint64_t req_ctr = load_le64(in + 82);
            const uint8_t *opt_rand = (flags & SIGN_FLAG_HAS_OPT_RAND) ? (in + 90) : NULL;
            uint32_t ctx_len = load_le32(in + 106);
            uint32_t msg_len = load_le32(in + 110);
            const uint8_t *p521_priv = in + 114;
            const uint8_t *p521_pub = in + 180;
            const uint8_t *ctx_ptr = in + 313;
            const uint8_t *msg_ptr = ctx_ptr + ctx_len;
            const uint8_t *cache_ptr = msg_ptr + msg_len;
            uint8_t pk[48];
            int use_ctr = (flags & SIGN_FLAG_USE_STATE_CTR) ? 1 : 0;
            uint64_t effective_ctr = req_ctr;
            uint64_t persisted_ctr = 0;
            const shrincs_bxmss8_cache_t *cache_arg = NULL;
            const shrincs_sl_top_cache_t *sl_cache_arg = NULL;
            uint32_t sf_cache_bytes = (flags & SIGN_FLAG_HAS_BXMSS8_CACHE) ? (uint32_t)sizeof(g_bxmss8_cache.nodes) : 0u;
            uint32_t sl_cache_bytes = (flags & SIGN_FLAG_HAS_SL_TOP_CACHE) ? (uint32_t)sizeof(g_sl_top_cache.nodes) : 0u;
            uint64_t total_req = 313ull + (uint64_t)ctx_len + (uint64_t)msg_len +
                                 (uint64_t)sf_cache_bytes + (uint64_t)sl_cache_bytes;
            size_t sig_len = 0;

            if (total_req > (uint64_t)in_len) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }

            shrincs_pubkey_from_seckey(sk, pk);

            if (sf_cache_bytes > 0u) {
                g_bxmss8_cache.valid = 1;
                memcpy(g_bxmss8_cache.pk_seed, pk, 16);
                memcpy(g_bxmss8_cache.sf_root, pk + 32, 16);
                memcpy(g_bxmss8_cache.nodes, cache_ptr, sizeof(g_bxmss8_cache.nodes));
                cache_arg = &g_bxmss8_cache;
            }
            if (sl_cache_bytes > 0u) {
                g_sl_top_cache.valid = 1;
                memcpy(g_sl_top_cache.pk_seed, pk, 16);
                memcpy(g_sl_top_cache.sl_root, pk + 16, 16);
                memcpy(g_sl_top_cache.nodes, cache_ptr + sf_cache_bytes, sizeof(g_sl_top_cache.nodes));
                sl_cache_arg = &g_sl_top_cache;
            }

            /*
             * STORE-THEN-SIGN on real K210 SPI3 NOR Flash (per docs/state.md):
             * Read persisted counter from flash, increment, and COMMIT to flash
             * BEFORE invoking shrincs_sign(). Power loss burns the leaf safely.
             */
            if (use_ctr && (flags & SIGN_FLAG_FLASH_STORE_SIGN)) {
                if (flash_state_load(pk, &effective_ctr) != 0) {
                    /* No valid flash state record for this key -> force stateless-only */
                    use_ctr = 0;
                    persisted_ctr = 0xFFFFFFFFu;
                } else if (!fxmss_counter_has_leaf(sk[64], sk[65], effective_ctr)) {
                    /* Tree already exhausted: do not rewrite flash or wrap counter */
                    use_ctr = 0;
                    persisted_ctr = effective_ctr;
                } else {
                    persisted_ctr = effective_ctr + 1ull;
                    flash_state_commit(pk, persisted_ctr);
                    rpc_progress_cb(NULL, "FLASH_COMMIT", 1, 1);
                }
            }

            /* Reserve 4 bytes at out[0..3] for shrincs_sig_len */
            uint32_t grind_trials = 0u;
            rpc_progress_cb(NULL, use_ctr ? "WOTS_C" : "FORS", 0, use_ctr ? 1u : 10u);
            if (flags & SIGN_FLAG_EXP_PRUNE_TOP1) {
                status = shrincs_sign_exp_pruned_top1(
                    &hw_hash, msg_ptr, msg_len, ctx_ptr, ctx_len,
                    sk, use_ctr, effective_ctr, opt_rand, cache_arg,
                    out + 4, SHRINCS_SL_SIG_BYTES, &sig_len, &grind_trials
                );
            } else {
                status = shrincs_sign(
                    &hw_hash, msg_ptr, msg_len, ctx_ptr, ctx_len,
                    sk, use_ctr, effective_ctr, opt_rand, cache_arg, sl_cache_arg,
                    out + 4, SHRINCS_SL_SIG_BYTES, &sig_len
                );
            }
            if (status == 0) {
                if (use_ctr) {
                    rpc_progress_cb(NULL, "WOTS_C", 1, 1);
                }
                /* Mandatory local self-verify inside K210 before exporting */
                rpc_progress_cb(NULL, "SELF_VERIFY", 0, 1);
                int sv = shrincs_verify(&hw_hash, msg_ptr, msg_len, out + 4, sig_len, ctx_ptr, ctx_len, pk);
                if (sv != 1) {
                    status = -10;
                    shrincs_memzero(out, 4 + sig_len);
                } else {
                    rpc_progress_cb(NULL, "SELF_VERIFY", 1, 1);
                    store_le32(out, (uint32_t)sig_len);
                    resp->out_len = (uint32_t)(4u + sig_len);
                    resp->aux0 = (out[4] != SHRINCS_FXMSS_HEIGHT) ? 1u : 0u; /* was_stateful */
                    resp->aux1 = (resp->aux0 == 0u && (flags & SIGN_FLAG_EXP_PRUNE_TOP1))
                        ? grind_trials
                        : (uint32_t)effective_ctr;
                    resp->aux2 = (uint32_t)persisted_ctr;
                    resp->aux3 = 1u; /* self_verified */

                    if (op == OP_SIGN_HYBRID_P521) {
                        uint8_t *p521_sig_out = out + 4 + sig_len;
                        rpc_progress_cb(NULL, "P521_SIGN", 0, 1);
                        status = p521_sign(p521_priv, msg_ptr, msg_len, p521_sig_out);
                        if (status == 0) {
                            int psv = p521_verify(p521_pub, msg_ptr, msg_len, p521_sig_out);
                            if (psv != 1) {
                                status = -11;
                                shrincs_memzero(out, 4 + sig_len + P521_SIG_BYTES);
                                resp->out_len = 0;
                            } else {
                                rpc_progress_cb(NULL, "P521_SIGN", 1, 1);
                                resp->out_len = (uint32_t)(4u + sig_len + P521_SIG_BYTES);
                            }
                        } else {
                            shrincs_memzero(out, 4 + sig_len + P521_SIG_BYTES);
                            resp->out_len = 0;
                        }
                    }
                }
            }
        }
    } else if (op == OP_VERIFY_SHRINCS) {
        /* Input: pk[48] || ctx_len(4) || msg_len(4) || sig_len(4) || ctx || msg || sig */
        if (in_len >= 60u) {
            const uint8_t *pk = in;
            uint32_t ctx_len = load_le32(in + 48);
            uint32_t msg_len = load_le32(in + 52);
            uint32_t sig_len = load_le32(in + 56);
            const uint8_t *ctx_ptr = in + 60;
            const uint8_t *msg_ptr = ctx_ptr + ctx_len;
            const uint8_t *sig_ptr = msg_ptr + msg_len;
            if (!rpc_bounds_ok(in_len, 60u, ctx_len, msg_len, sig_len)) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }
            rpc_progress_cb(NULL, "VERIFY_SHRINCS", 0, 1);
            int v = shrincs_verify(&hw_hash, msg_ptr, msg_len, sig_ptr, sig_len, ctx_ptr, ctx_len, pk);
            rpc_progress_cb(NULL, "VERIFY_SHRINCS", 1, 1);
            status = (v < 0) ? v : 0;
            resp->aux0 = (v == 1) ? 1u : 0u;
        }
    } else if (op == OP_VERIFY_HYBRID) {
        /* Input: pk[48] || p521_pub[133] || ctx_len(4) || msg_len(4) || sig_len(4) || p521_sig[132] || ctx || msg || shrincs_sig */
        if (in_len >= 325u) {
            const uint8_t *pk = in;
            const uint8_t *p521_pub = in + 48;
            uint32_t ctx_len = load_le32(in + 181);
            uint32_t msg_len = load_le32(in + 185);
            uint32_t sig_len = load_le32(in + 189);
            const uint8_t *p521_sig = in + 193;
            const uint8_t *ctx_ptr = in + 325;
            const uint8_t *msg_ptr = ctx_ptr + ctx_len;
            const uint8_t *sig_ptr = msg_ptr + msg_len;
            if (!rpc_bounds_ok(in_len, 325u, ctx_len, msg_len, sig_len)) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }
            rpc_progress_cb(NULL, "VERIFY_SHRINCS", 0, 1);
            int v1 = shrincs_verify(&hw_hash, msg_ptr, msg_len, sig_ptr, sig_len, ctx_ptr, ctx_len, pk);
            rpc_progress_cb(NULL, "VERIFY_SHRINCS", 1, 1);
            rpc_progress_cb(NULL, "VERIFY_P521", 0, 1);
            int v2 = p521_verify(p521_pub, msg_ptr, msg_len, p521_sig);
            rpc_progress_cb(NULL, "VERIFY_P521", 1, 1);
            status = (v1 < 0 || v2 < 0) ? -1 : 0;
            resp->aux1 = (v1 == 1) ? 1u : 0u;
            resp->aux2 = (v2 == 1) ? 1u : 0u;
            resp->aux0 = (v1 == 1 && v2 == 1) ? 1u : 0u;
        }
    } else if (op == OP_KEF_ENCRYPT) {
        /* Input: iterations(4) || pw_len(4) || salt_len(4) || pt_len(4) || iv[12] || pw || salt || pt */
        if (in_len >= 28u) {
            uint32_t iters = load_le32(in + 0);
            uint32_t pw_len = load_le32(in + 4);
            uint32_t salt_len = load_le32(in + 8);
            uint32_t pt_len = load_le32(in + 12);
            const uint8_t *iv = in + 16;
            const uint8_t *pw = in + 28;
            const uint8_t *salt = pw + pw_len;
            const uint8_t *pt = salt + salt_len;
            size_t payload_len = 0;
            if (!rpc_bounds_ok(in_len, 28u, pw_len, salt_len, pt_len)) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }
            /* Output: fp[32] || kef_payload[12 + pt_len + 4] */
            rpc_progress_cb(NULL, "KEF_PBKDF2_AES", 0, 1);
            status = kef_v20_encrypt_raw(
                &hw_hash, k210_aes256_gcm_hw, NULL,
                pw, pw_len, salt, salt_len, iters, iv,
                pt, pt_len, out + 32, 4096, &payload_len
            );
            rpc_progress_cb(NULL, "KEF_PBKDF2_AES", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(NULL, pt, pt_len, out);
                resp->out_len = (uint32_t)(32u + payload_len);
            }
        }
    } else if (op == OP_KEF_DECRYPT) {
        /* Input: iterations(4) || pw_len(4) || salt_len(4) || pl_len(4) || pw || salt || payload */
        if (in_len >= 16u) {
            uint32_t iters = load_le32(in + 0);
            uint32_t pw_len = load_le32(in + 4);
            uint32_t salt_len = load_le32(in + 8);
            uint32_t pl_len = load_le32(in + 12);
            const uint8_t *pw = in + 16;
            const uint8_t *salt = pw + pw_len;
            const uint8_t *pl = salt + salt_len;
            size_t pt_len = 0;
            if (!rpc_bounds_ok(in_len, 16u, pw_len, salt_len, pl_len)) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }
            /* Output: fp[32] || plaintext[pt_len] */
            rpc_progress_cb(NULL, "KEF_PBKDF2_AES", 0, 1);
            status = kef_v20_decrypt_raw(
                &hw_hash, k210_aes256_gcm_hw, NULL,
                pw, pw_len, salt, salt_len, iters,
                pl, pl_len, out + 32, 4096, &pt_len
            );
            rpc_progress_cb(NULL, "KEF_PBKDF2_AES", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(NULL, out + 32, pt_len, out);
                resp->out_len = (uint32_t)(32u + pt_len);
            }
        }
    } else if (op == OP_DERIVE_SEED_HKDF) {
        /* Input: ikm_len(4) || info_len(4) || salt_len(4) || ikm || info || salt */
        if (in_len >= 12u) {
            uint32_t ikm_len = load_le32(in + 0);
            uint32_t info_len = load_le32(in + 4);
            uint32_t salt_len = load_le32(in + 8);
            const uint8_t *ikm = in + 12;
            const uint8_t *info = ikm + ikm_len;
            const uint8_t *salt = info + info_len;
            if (!rpc_bounds_ok(in_len, 12u, ikm_len, info_len, salt_len)) {
                status = SHRINCS_ERR_INVALID_ARG;
                goto rpc_done;
            }
            /* Output: seed[48] || seed_fp[32] */
            rpc_progress_cb(NULL, "HKDF", 0, 1);
            status = shrincs_hkdf_sha256(
                &hw_hash,
                (salt_len > 0) ? salt : NULL, salt_len,
                ikm, ikm_len,
                (info_len > 0) ? info : NULL, info_len,
                out, 48
            );
            rpc_progress_cb(NULL, "HKDF", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(NULL, out, 48, out + 48);
                resp->out_len = 80u;
            }
        }
    } else if (op == OP_P521_PUBKEY) {
        /* Input: p521_priv[66]; Output: p521_pub[133] || fp[32] */
        if (in_len >= P521_SCALAR_BYTES) {
            rpc_progress_cb(NULL, "P521_PUBKEY", 0, 1);
            status = p521_pubkey_from_priv(in, out);
            rpc_progress_cb(NULL, "P521_PUBKEY", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(NULL, out, P521_PUBKEY_UNCOMPRESSED_BYTES, out + P521_PUBKEY_UNCOMPRESSED_BYTES);
                resp->out_len = (uint32_t)(P521_PUBKEY_UNCOMPRESSED_BYTES + 32u);
            }
        }
    } else if (op == OP_SHRINCS_PUBKEY) {
        /* Input: seckey[82]; Output: pubkey[48] || fp[32] */
        if (in_len >= SHRINCS_SECKEY_BYTES) {
            rpc_progress_cb(NULL, "SHRINCS_PUBKEY", 0, 1);
            status = shrincs_pubkey_from_seckey(in, out);
            rpc_progress_cb(NULL, "SHRINCS_PUBKEY", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(NULL, out, SHRINCS_PUBKEY_BYTES, out + SHRINCS_PUBKEY_BYTES);
                resp->out_len = (uint32_t)(SHRINCS_PUBKEY_BYTES + 32u);
            }
        }
    } else if (op == OP_P521_KEYGEN) {
        /* Input: seed[48]; Output: p521_priv[66] || p521_pub[133] || fp[32] */
        if (in_len >= SHRINCS_SEED_BYTES) {
            rpc_progress_cb(NULL, "P521_KEYGEN", 0, 1);
            status = p521_keygen_from_seed(in, out, out + P521_SCALAR_BYTES);
            rpc_progress_cb(NULL, "P521_KEYGEN", 1, 1);
            if (status == 0) {
                k210_sha256_one_shot(
                    NULL, out + P521_SCALAR_BYTES, P521_PUBKEY_UNCOMPRESSED_BYTES,
                    out + P521_SCALAR_BYTES + P521_PUBKEY_UNCOMPRESSED_BYTES
                );
                resp->out_len = (uint32_t)(P521_SCALAR_BYTES + P521_PUBKEY_UNCOMPRESSED_BYTES + 32u);
            }
        }
    } else if (op == OP_P521_SIGN) {
        /* Input: p521_priv[66] || msg_len(4) || msg; Output: p521_sig[132] */
        if (in_len >= P521_SCALAR_BYTES + 4u) {
            uint32_t msg_len = load_le32(in + P521_SCALAR_BYTES);
            const uint8_t *msg_ptr = in + P521_SCALAR_BYTES + 4u;
            if (rpc_bounds_ok(in_len, P521_SCALAR_BYTES + 4u, msg_len, 0u, 0u)) {
                rpc_progress_cb(NULL, "P521_SIGN", 0, 1);
                status = p521_sign(in, msg_ptr, msg_len, out);
                rpc_progress_cb(NULL, "P521_SIGN", 1, 1);
                if (status == 0) {
                    resp->out_len = P521_SIG_BYTES;
                }
            }
        }
    } else if (op == OP_P521_VERIFY) {
        /* Input: p521_pub[133] || p521_sig[132] || msg_len(4) || msg */
        if (in_len >= P521_PUBKEY_UNCOMPRESSED_BYTES + P521_SIG_BYTES + 4u) {
            const uint8_t *p521_pub = in;
            const uint8_t *p521_sig = in + P521_PUBKEY_UNCOMPRESSED_BYTES;
            uint32_t msg_len = load_le32(in + P521_PUBKEY_UNCOMPRESSED_BYTES + P521_SIG_BYTES);
            const uint8_t *msg_ptr = in + P521_PUBKEY_UNCOMPRESSED_BYTES + P521_SIG_BYTES + 4u;
            if (rpc_bounds_ok(in_len, P521_PUBKEY_UNCOMPRESSED_BYTES + P521_SIG_BYTES + 4u, msg_len, 0u, 0u)) {
                rpc_progress_cb(NULL, "VERIFY_P521", 0, 1);
                int v = p521_verify(p521_pub, msg_ptr, msg_len, p521_sig);
                rpc_progress_cb(NULL, "VERIFY_P521", 1, 1);
                status = (v < 0) ? v : 0;
                resp->aux0 = (v == 1) ? 1u : 0u;
            }
        }
    } else if (op == OP_BUILD_SL_CACHE) {
        /* Input: seckey[82]; Output: sl_top_cache.nodes[16368] (aux0=1) or pruned_top1 (aux0=2) */
        if (in_len >= SHRINCS_SECKEY_BYTES) {
            memset(&g_bxmss8_cache, 0, sizeof(g_bxmss8_cache));
            memset(&g_sl_top_cache, 0, sizeof(g_sl_top_cache));
            int is_pruned = shrincs_is_exp_pruned_top1(&hw_hash, in);
            if (is_pruned == 1) {
                rpc_progress_cb(NULL, "SL_XMSS", 1, 1);
                status = 0;
                resp->out_len = 0u;
                resp->aux0 = 2u;
            } else if (is_pruned == 0) {
                rpc_progress_cb(NULL, "SL_XMSS", 0, 512);
                status = shrincs_build_sl_top_cache(&hw_hash, in, &g_sl_top_cache);
                if (status == 0 && g_sl_top_cache.valid) {
                    memcpy(out, g_sl_top_cache.nodes, sizeof(g_sl_top_cache.nodes));
                    resp->out_len = (uint32_t)sizeof(g_sl_top_cache.nodes);
                    resp->aux0 = 1u;
                }
            } else {
                status = is_pruned;
            }
        }
    }

rpc_done:
    t1 = rd_minstret();
    resp->status = status;
    resp->minstret_delta = t1 - t0;

    uart_puts("KRUX_RPC_DONE status=");
    uart_put_i32(status);
    uart_puts(" minstret=");
    uart_put_u64(resp->minstret_delta);
    uart_puts("\n");

    for (;;) {
        __asm__ volatile ("wfi");
    }
    return 0;
}
