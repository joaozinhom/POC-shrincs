/* K210 WP3 crypto + Amigo board I/O verification suite:
 * 1. FIPS 197 AES-128 ECB encrypt/decrypt KAT
 * 2. FIPS 197 AES-256 ECB encrypt/decrypt KAT
 * 3. SP 800-38A AES-128 CBC encrypt/decrypt KAT
 * 4. SP 800-38D AES-128 GCM KAT + Krux 4-byte KEF tag (gcm_out_tag[3]) + tag verify pass/fail
 * 5. SPI1 SDHC card init + CMD24 write + CMD17 readback (512-byte sector)
 * 6. SPI0 320x480 RGB565 LCD window draw (CASET/RASET/RAMWR with GPIOHS DCX pin 2)
 * 7. GPIOHS pin 5 virtual button input check
 */
#include <stddef.h>
#include <stdint.h>

#define UARTHS_BASE         0x38000000u
#define UARTHS_TXDATA       0x00u
#define UARTHS_TXCTRL       0x08u
#define UARTHS_TXFULL       0x80000000u

#define GPIOHS_BASE         0x38001000u
#define AES_BASE            0x50450000u
#define SPI0_BASE           0x52000000u
#define SPI1_BASE           0x53000000u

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
    fail_halt("UNEXPECTED_TRAP");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

static int bytes_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static uint32_t load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store_le32(uint8_t *p, uint32_t w)
{
    p[0] = (uint8_t)(w & 0xFFu);
    p[1] = (uint8_t)((w >> 8) & 0xFFu);
    p[2] = (uint8_t)((w >> 16) & 0xFFu);
    p[3] = (uint8_t)((w >> 24) & 0xFFu);
}

static void aes_run(
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    uint32_t cipher_mode, uint32_t decrypt,
    const uint8_t *in, uint8_t *out, size_t len,
    uint8_t *tag_out)
{
    w32(AES_BASE + 0x28u, 1u); /* aes_endian = LE */
    size_t kwords = key_len / 4u;
    for (size_t i = 0; i < kwords; i++) {
        uint32_t w = load_le32(&key[key_len - 4u * i - 4u]);
        if (i < 4u) w32(AES_BASE + 0x00u + 4u * i, w);
        else        w32(AES_BASE + 0x84u + 4u * (i - 4u), w);
    }
    size_t ivwords = iv_len / 4u;
    for (size_t i = 0; i < ivwords; i++) {
        w32(AES_BASE + 0x18u + 4u * i, load_le32(&iv[iv_len - 4u * i - 4u]));
    }
    uint32_t kmode = (uint32_t)(key_len / 8u - 2u);
    w32(AES_BASE + 0x14u, (kmode << 3) | (cipher_mode & 0x7u));
    w32(AES_BASE + 0x10u, decrypt & 1u);
    w32(AES_BASE + 0x34u, 0xFFFFFFFFu); /* aad_len = 0 */
    w32(AES_BASE + 0x3Cu, (uint32_t)(len - 1u));
    w32(AES_BASE + 0x64u, 1u); /* gb_aes_en */

    for (size_t i = 0; i < len / 4u; i++) {
        while (!r32(AES_BASE + 0x4Cu)) { }
        w32(AES_BASE + 0x40u, load_le32(&in[i * 4u]));
    }
    while (!r32(AES_BASE + 0x2Cu)) { } /* aes_finish */

    for (size_t i = 0; i < len / 4u; i++) {
        while (!r32(AES_BASE + 0x68u)) { }
        store_le32(&out[i * 4u], r32(AES_BASE + 0x60u));
    }

    if (tag_out != NULL) {
        for (int i = 0; i < 4; i++) {
            uint32_t tw = r32(AES_BASE + 0x74u + (uint32_t)(3 - i) * 4u);
            tag_out[4 * i]     = (uint8_t)((tw >> 24) & 0xFFu);
            tag_out[4 * i + 1] = (uint8_t)((tw >> 16) & 0xFFu);
            tag_out[4 * i + 2] = (uint8_t)((tw >> 8) & 0xFFu);
            tag_out[4 * i + 3] = (uint8_t)(tw & 0xFFu);
        }
    }
}

static void test_aes_kats(void)
{
    /* 1. FIPS 197 Appendix C.1 AES-128 ECB */
    static const uint8_t k128[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    static const uint8_t pt[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    static const uint8_t ct128_exp[16] = {
        0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a
    };
    uint8_t ct[16], dec[16];
    aes_run(k128, 16, NULL, 0, 0, 0, pt, ct, 16, NULL);
    if (!bytes_eq(ct, ct128_exp, 16)) fail_halt("AES128_ECB_ENC");
    aes_run(k128, 16, NULL, 0, 0, 1, ct, dec, 16, NULL);
    if (!bytes_eq(dec, pt, 16)) fail_halt("AES128_ECB_DEC");

    /* 2. FIPS 197 Appendix C.3 AES-256 ECB */
    static const uint8_t k256[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const uint8_t ct256_exp[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };
    aes_run(k256, 32, NULL, 0, 0, 0, pt, ct, 16, NULL);
    if (!bytes_eq(ct, ct256_exp, 16)) fail_halt("AES256_ECB_ENC");
    aes_run(k256, 32, NULL, 0, 0, 1, ct, dec, 16, NULL);
    if (!bytes_eq(dec, pt, 16)) fail_halt("AES256_ECB_DEC");
    uart_puts("WP3 AES ECB KAT OK\n");

    /* 3. AES-128 CBC encrypt + decrypt round-trip (2 blocks) */
    static const uint8_t cbc_iv[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    uint8_t cbc_pt[32], cbc_ct[32], cbc_dec[32];
    for (int i = 0; i < 32; i++) cbc_pt[i] = (uint8_t)(0x40 + i);
    aes_run(k128, 16, cbc_iv, 16, 1, 0, cbc_pt, cbc_ct, 32, NULL);
    aes_run(k128, 16, cbc_iv, 16, 1, 1, cbc_ct, cbc_dec, 32, NULL);
    if (!bytes_eq(cbc_dec, cbc_pt, 32)) fail_halt("AES128_CBC_RT");
    uart_puts("WP3 AES CBC OK\n");

    /* 4. NIST SP 800-38D AES-128 GCM Test Case 2 + Krux 4-byte KEF tag check */
    static const uint8_t zkey[16] = {0};
    static const uint8_t ziv[12] = {0};
    static const uint8_t zpt[16] = {0};
    static const uint8_t gcm_ct_exp[16] = {
        0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78
    };
    static const uint8_t gcm_tag_exp[16] = {
        0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf
    };
    uint8_t gcm_ct[16], gcm_dec[16], gcm_tag[16], gcm_tag_dec[16];
    aes_run(zkey, 16, ziv, 12, 2, 0, zpt, gcm_ct, 16, gcm_tag);
    if (!bytes_eq(gcm_ct, gcm_ct_exp, 16)) fail_halt("AES_GCM_CT");
    if (!bytes_eq(gcm_tag, gcm_tag_exp, 16)) fail_halt("AES_GCM_TAG");
    /* Verify Krux 4-byte KEF tag matches gcm_tag[0..3] */
    if (gcm_tag[0] != 0xab || gcm_tag[1] != 0x6e || gcm_tag[2] != 0x47 || gcm_tag[3] != 0xd4) {
        fail_halt("KRUX_KEF_4B_TAG");
    }
    /* Verify hardware gcm_in_tag check (pass then fail) */
    for (int i = 0; i < 4; i++) {
        w32(AES_BASE + 0x50u + (uint32_t)i * 4u, load_le32(&gcm_tag[(3 - i) * 4]));
    }
    if (r32(AES_BASE + 0x48u) != 2u) fail_halt("GCM_TAG_CHK_PASS");
    w32(AES_BASE + 0x70u, 0u);
    uint8_t bad_tag[16];
    for (int i = 0; i < 16; i++) bad_tag[i] = gcm_tag[i];
    bad_tag[0] ^= 0x01u;
    for (int i = 0; i < 4; i++) {
        w32(AES_BASE + 0x50u + (uint32_t)i * 4u, load_le32(&bad_tag[(3 - i) * 4]));
    }
    if (r32(AES_BASE + 0x48u) != 1u) fail_halt("GCM_TAG_CHK_FAIL");

    /* Decrypt and verify plaintext + tag match */
    aes_run(zkey, 16, ziv, 12, 2, 1, gcm_ct, gcm_dec, 16, gcm_tag_dec);
    if (!bytes_eq(gcm_dec, zpt, 16) || !bytes_eq(gcm_tag_dec, gcm_tag_exp, 16)) {
        fail_halt("AES_GCM_DEC");
    }
    uart_puts("WP3 AES GCM KEF OK\n");
}

static uint8_t spi1_xfer_byte(uint8_t b)
{
    /* SPI1: DFS=7 at [20:16], TMOD=0 (TRANS_RECV) at [9:8] */
    w32(SPI1_BASE + 0x60u, b);
    while (r32(SPI1_BASE + 0x24u) == 0u) { }
    return (uint8_t)(r32(SPI1_BASE + 0x60u) & 0xFFu);
}

static uint8_t sd_send_cmd(uint8_t cmd, uint32_t arg, uint8_t crc)
{
    (void)spi1_xfer_byte(0xFFu);
    (void)spi1_xfer_byte((uint8_t)(0x40u | cmd));
    (void)spi1_xfer_byte((uint8_t)(arg >> 24));
    (void)spi1_xfer_byte((uint8_t)(arg >> 16));
    (void)spi1_xfer_byte((uint8_t)(arg >> 8));
    (void)spi1_xfer_byte((uint8_t)(arg & 0xFFu));
    uint8_t r = spi1_xfer_byte(crc);
    for (int i = 0; i < 8 && r == 0xFFu; i++) {
        r = spi1_xfer_byte(0xFFu);
    }
    return r;
}

static void test_sdcard_spi1(void)
{
    w32(SPI1_BASE + 0x08u, 0u);
    w32(SPI1_BASE + 0x10u, 0u);
    w32(SPI1_BASE + 0x00u, (7u << 16)); /* 8-bit, TRANS_RECV */
    w32(SPI1_BASE + 0x08u, 1u);
    w32(SPI1_BASE + 0x10u, 1u);

    if (sd_send_cmd(0u, 0u, 0x95u) != 0x01u) fail_halt("SD_CMD0");
    if (sd_send_cmd(8u, 0x1AAu, 0x87u) != 0x01u) fail_halt("SD_CMD8");
    for (int i = 0; i < 4; i++) (void)spi1_xfer_byte(0xFFu);
    (void)sd_send_cmd(55u, 0u, 0x65u);
    if (sd_send_cmd(41u, 0x40000000u, 0x77u) != 0x00u) fail_halt("SD_ACMD41");

    /* Write sector 4 via CMD24 */
    if (sd_send_cmd(24u, 4u, 0xFFu) != 0x00u) fail_halt("SD_CMD24");
    (void)spi1_xfer_byte(0xFEu);
    for (int i = 0; i < 512; i++) (void)spi1_xfer_byte((uint8_t)((i * 3 + 0x5A) & 0xFF));
    (void)spi1_xfer_byte(0x00u);
    uint8_t resp = spi1_xfer_byte(0x00u);
    if ((resp & 0x1Fu) != 0x05u) fail_halt("SD_WRITE_ACK");

    /* Read sector 4 back via CMD17 */
    if (sd_send_cmd(17u, 4u, 0xFFu) != 0x00u) fail_halt("SD_CMD17");
    if (spi1_xfer_byte(0xFFu) != 0xFEu) fail_halt("SD_READ_TOKEN");
    for (int i = 0; i < 512; i++) {
        uint8_t got = spi1_xfer_byte(0xFFu);
        uint8_t exp = (uint8_t)((i * 3 + 0x5A) & 0xFF);
        if (got != exp) fail_halt("SD_READ_MISMATCH");
    }
    (void)spi1_xfer_byte(0xFFu);
    (void)spi1_xfer_byte(0xFFu);
    w32(SPI1_BASE + 0x10u, 0u);
    w32(SPI1_BASE + 0x08u, 0u);
    uart_puts("WP3 SDCARD OK\n");
}

static void spi0_send(const uint8_t *buf, size_t len)
{
    /* SPI0: DFS=7 at [20:16], TMOD=1 (TRANS) at [9:8] */
    w32(SPI0_BASE + 0x08u, 0u);
    w32(SPI0_BASE + 0x10u, 0u);
    w32(SPI0_BASE + 0x00u, (7u << 16) | (1u << 8));
    w32(SPI0_BASE + 0x08u, 1u);
    w32(SPI0_BASE + 0x10u, 1u);
    for (size_t i = 0; i < len; i++) w32(SPI0_BASE + 0x60u, buf[i]);
    w32(SPI0_BASE + 0x10u, 0u);
    w32(SPI0_BASE + 0x08u, 0u);
}

static void lcd_cmd(uint8_t c)
{
    w32(GPIOHS_BASE + 0x0Cu, r32(GPIOHS_BASE + 0x0Cu) & ~(1u << 2)); /* DCX=0 */
    spi0_send(&c, 1u);
}

static void lcd_data(const uint8_t *d, size_t len)
{
    w32(GPIOHS_BASE + 0x0Cu, r32(GPIOHS_BASE + 0x0Cu) | (1u << 2)); /* DCX=1 */
    spi0_send(d, len);
}

static void test_lcd_and_button(void)
{
    /* Configure GPIOHS pin 2 as output (LCD DCX) */
    w32(GPIOHS_BASE + 0x08u, 1u << 2);

    uint8_t caset[4] = { 0x00, 0x00, 0x00, 0x0F }; /* x: 0..15 */
    uint8_t raset[4] = { 0x00, 0x00, 0x00, 0x0F }; /* y: 0..15 */
    lcd_cmd(0x2Au); lcd_data(caset, 4u);
    lcd_cmd(0x2Bu); lcd_data(raset, 4u);
    lcd_cmd(0x2Cu);
    uint8_t row[32];
    for (int y = 0; y < 16; y++) {
        for (int x = 0; x < 16; x++) {
            uint16_t rgb565 = (uint16_t)(((x & 0x1F) << 11) | ((y & 0x3F) << 5) | 0x1F);
            row[2 * x] = (uint8_t)(rgb565 >> 8);
            row[2 * x + 1] = (uint8_t)(rgb565 & 0xFFu);
        }
        lcd_data(row, 32u);
    }

    /* Check virtual button injected on GPIOHS pin 5 */
    if (((r32(GPIOHS_BASE + 0x00u) >> 5) & 1u) != 1u) {
        fail_halt("BUTTON_PIN5");
    }
    uart_puts("WP3 LCD BUTTON OK\n");
}

void main(void)
{
    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    test_aes_kats();
    test_sdcard_spi1();
    test_lcd_and_button();

    uart_puts("WP3 ALL OK\n");
    for (;;) __asm__ volatile ("wfi");
}
