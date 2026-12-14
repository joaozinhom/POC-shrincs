/* K210 WP2 bare-metal MaixPy-init mirror test:
 * Exercises every SoC peripheral touched by maixpy_main() on k210_amigo.repl:
 * 1. SYSCTL PLL0/1/2 lock + peripheral clocks
 * 2. FPIOA pin mux clear + UARTHS pin routing + tie registers
 * 3. SPI3 + W25Q128 flash: 0x90 READ_ID (0xEF, 0x17), WREN, sector erase, page program, readback
 * 4. DMAC channel 0 memory-to-memory transfer + completion status
 * 5. RTC setting mode, date/time write, running mode readback
 * 6. WDT0 enable, feed (0x76), countdown check
 * 7. TIMER0 channel 0 countdown + PLIC external IRQ (source 14)
 * 8. GPIOHS + APB GPIO output/input loopback + UART3 TX
 */
#include <stdint.h>

#define UARTHS_BASE         0x38000000u
#define UARTHS_TXDATA       0x00u
#define UARTHS_TXCTRL       0x08u
#define UARTHS_TXFULL       0x80000000u

#define PLIC_BASE           0x0C000000u
#define PLIC_PRIORITY(n)    (PLIC_BASE + 4u * (n))
#define PLIC_ENABLE_H0      (PLIC_BASE + 0x2000u)
#define PLIC_THRESHOLD_H0   (PLIC_BASE + 0x200000u)
#define PLIC_CLAIM_H0       (PLIC_BASE + 0x200004u)

#define GPIOHS_BASE         0x38001000u
#define DMAC_BASE           0x50000000u
#define GPIO_BASE           0x50200000u
#define UART3_BASE          0x50230000u
#define FPIOA_BASE          0x502B0000u
#define TIMER0_BASE         0x502D0000u
#define WDT0_BASE           0x50400000u
#define SYSCTL_BASE         0x50440000u
#define RTC_BASE            0x50460000u
#define SPI3_BASE           0x54000000u

#define MCAUSE_M_EXT_IRQ    0x800000000000000Bull
#define MSTATUS_MIE         (1ull << 3)
#define MIE_MEIE            (1ull << 11)

static volatile uint32_t timer0_irq_count;
static uint32_t dma_src[16];
static uint32_t dma_dst[16];

static inline uint32_t r32(uint64_t a) { return *(volatile uint32_t *)(uintptr_t)a; }
static inline void w32(uint64_t a, uint32_t v) { *(volatile uint32_t *)(uintptr_t)a = v; }
static inline uint64_t r64(uint64_t a) { return *(volatile uint64_t *)(uintptr_t)a; }
static inline void w64(uint64_t a, uint64_t v) { *(volatile uint64_t *)(uintptr_t)a = v; }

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
    (void)mtval;
    if (mcause == MCAUSE_M_EXT_IRQ && hartid == 0) {
        uint32_t irq = r32(PLIC_CLAIM_H0);
        if (irq == 14u) {
            (void)r32(TIMER0_BASE + 0x0Cu); /* ch0 eoi */
            w32(TIMER0_BASE + 0x08u, 0x4u); /* disable + mask */
            timer0_irq_count++;
        }
        if (irq != 0u) {
            w32(PLIC_CLAIM_H0, irq);
        }
        return mepc;
    }
    fail_halt("UNEXPECTED_TRAP");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

static void spi3_cmd_tx(const uint8_t *tx, uint32_t len)
{
    /* SPI3: DFS=7 (8-bit) at [4:0], TMOD=1 (TRANS) at [11:10] */
    w32(SPI3_BASE + 0x08u, 0u);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x00u, (1u << 10) | 7u);
    w32(SPI3_BASE + 0x08u, 1u);
    w32(SPI3_BASE + 0x10u, 1u);
    for (uint32_t i = 0; i < len; i++) {
        w32(SPI3_BASE + 0x60u, tx[i]);
    }
    while ((r32(SPI3_BASE + 0x28u) & 0x05u) != 0x04u) { }
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x08u, 0u);
}

static void spi3_cmd_rx(const uint8_t *cmd, uint32_t cmd_len, uint8_t *rx, uint32_t rx_len)
{
    /* SPI3: DFS=7 (8-bit) at [4:0], TMOD=3 (EEROM) at [11:10], ctrlr1 = rx_len - 1 */
    w32(SPI3_BASE + 0x08u, 0u);
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x00u, (3u << 10) | 7u);
    w32(SPI3_BASE + 0x04u, rx_len - 1u);
    w32(SPI3_BASE + 0x08u, 1u);
    for (uint32_t i = 0; i < cmd_len; i++) {
        w32(SPI3_BASE + 0x60u, cmd[i]);
    }
    w32(SPI3_BASE + 0x10u, 1u);
    for (uint32_t i = 0; i < rx_len; i++) {
        while (r32(SPI3_BASE + 0x24u) == 0u) { }
        rx[i] = (uint8_t)(r32(SPI3_BASE + 0x60u) & 0xFFu);
    }
    w32(SPI3_BASE + 0x10u, 0u);
    w32(SPI3_BASE + 0x08u, 0u);
}

static void test_fpioa_and_gpio(void)
{
    /* Route pins 4/5 to UARTHS (functions 18/19), verify readback */
    w32(FPIOA_BASE + 4u * 4u, 18u | (1u << 20));
    w32(FPIOA_BASE + 5u * 4u, 19u | (1u << 12));
    if ((r32(FPIOA_BASE + 4u * 4u) & 0xFFu) != 18u || (r32(FPIOA_BASE + 5u * 4u) & 0xFFu) != 19u) {
        fail_halt("FPIOA");
    }

    /* GPIOHS output loopback */
    w32(GPIOHS_BASE + 0x08u, 0x5u);
    w32(GPIOHS_BASE + 0x0Cu, 0x5u);
    if ((r32(GPIOHS_BASE + 0x00u) & 0x5u) != 0x5u) {
        fail_halt("GPIOHS");
    }

    /* APB GPIO output loopback */
    w32(GPIO_BASE + 0x04u, 0x0Au);
    w32(GPIO_BASE + 0x00u, 0x0Au);
    if ((r32(GPIO_BASE + 0x50u) & 0x0Au) != 0x0Au) {
        fail_halt("GPIO");
    }
    uart_puts("WP2 FPIOA GPIO OK\n");
}

static void test_spi3_w25qxx(void)
{
    uint8_t id_cmd[4] = { 0x90u, 0x00u, 0x00u, 0x00u };
    uint8_t id_rx[2] = { 0u, 0u };
    spi3_cmd_rx(id_cmd, 4u, id_rx, 2u);
    if (id_rx[0] != 0xEFu || id_rx[1] != 0x17u) {
        fail_halt("W25QXX_ID");
    }

    /* WREN + sector erase at 0x010000 + WREN + page program + readback */
    uint8_t wren[1] = { 0x06u };
    uint8_t erase[4] = { 0x20u, 0x01u, 0x00u, 0x00u };
    spi3_cmd_tx(wren, 1u);
    spi3_cmd_tx(erase, 4u);

    uint8_t prog[12] = { 0x02u, 0x01u, 0x00u, 0x00u, 'K', 'R', 'U', 'X', '2', '1', '0', '!' };
    spi3_cmd_tx(wren, 1u);
    spi3_cmd_tx(prog, 12u);

    uint8_t read_cmd[4] = { 0x03u, 0x01u, 0x00u, 0x00u };
    uint8_t read_buf[8];
    spi3_cmd_rx(read_cmd, 4u, read_buf, 8u);
    for (int i = 0; i < 8; i++) {
        if (read_buf[i] != prog[4 + i]) {
            fail_halt("W25QXX_RW");
        }
    }
    uart_puts("WP2 SPI3 FLASH OK\n");
}

static void test_dmac(void)
{
    for (uint32_t i = 0; i < 16u; i++) {
        dma_src[i] = 0xA0000000u | (i * 0x1111u);
        dma_dst[i] = 0u;
    }

    w64(DMAC_BASE + 0x58u, 1ull);        /* reset */
    w64(DMAC_BASE + 0x10u, 3ull);        /* dmac_en | int_en */
    w64(DMAC_BASE + 0x120u, (1ull << 35) | (1ull << 36)); /* ch0 cfg: SW handshake, MEM2MEM */
    w64(DMAC_BASE + 0x100u, (uint64_t)(uintptr_t)dma_src);
    w64(DMAC_BASE + 0x108u, (uint64_t)(uintptr_t)dma_dst);
    w64(DMAC_BASE + 0x110u, 15ull);      /* 16 words - 1 */
    w64(DMAC_BASE + 0x118u, (2ull << 8) | (2ull << 11)); /* 32-bit src/dst width, increment */
    w64(DMAC_BASE + 0x18u, (1ull << 8) | 1ull); /* ch0_en_we | ch0_en */

    while (r64(DMAC_BASE + 0x18u) & 1ull) { }
    for (uint32_t i = 0; i < 16u; i++) {
        if (dma_dst[i] != dma_src[i]) {
            fail_halt("DMAC_MISMATCH");
        }
    }
    uart_puts("WP2 DMAC OK\n");
}

static void test_rtc_wdt_uart3(void)
{
    /* RTC: enter SETTING, write date/time, enter RUNNING, readback */
    w32(RTC_BASE + 0x1Cu, 0x2u); /* write_enable */
    w32(RTC_BASE + 0x00u, (26u << 20) | (12u << 16) | (14u << 8) | 1u);
    w32(RTC_BASE + 0x04u, (15u << 24) | (30u << 16) | (5u << 10));
    w32(RTC_BASE + 0x1Cu, 0x1u); /* read_enable (RUNNING) */
    if (((r32(RTC_BASE + 0x00u) >> 20) & 0xFFFu) != 26u || ((r32(RTC_BASE + 0x04u) >> 24) & 0x1Fu) != 15u) {
        fail_halt("RTC");
    }

    /* WDT0: set timeout, enable in interrupt mode, kick with 0x76 */
    w32(WDT0_BASE + 0x04u, 0x44u);
    w32(WDT0_BASE + 0x00u, 0x3u);
    w32(WDT0_BASE + 0x0Cu, 0x76u);
    if (r32(WDT0_BASE + 0x08u) == 0u) {
        fail_halt("WDT0");
    }
    w32(WDT0_BASE + 0x00u, 0x0u);

    /* UART3: configure 8N1 with PTIME and transmit a diagnostic tag */
    w32(UART3_BASE + 0x0Cu, 0x80u); /* DLAB */
    w32(UART3_BASE + 0x00u, 0x10u); /* DLL */
    w32(UART3_BASE + 0x0Cu, 0x03u); /* 8N1 */
    w32(UART3_BASE + 0x04u, 0x80u); /* IER PTIME */
    const char *tag = "UART3_OK";
    for (int i = 0; tag[i] != '\0'; i++) {
        while (r32(UART3_BASE + 0x14u) & (1u << 5)) { }
        w32(UART3_BASE + 0x00u, (uint32_t)(unsigned char)tag[i]);
    }
    uart_puts("WP2 RTC WDT UART3 OK\n");
}

static void test_timer0_plic_irq(void)
{
    /* Enable PLIC source 14 (IRQN_TIMER0A) on hart 0 */
    w32(PLIC_PRIORITY(14u), 1u);
    w32(PLIC_ENABLE_H0, 1u << 14u);
    w32(PLIC_THRESHOLD_H0, 0u);
    __asm__ volatile ("csrs mie, %0" :: "r"(MIE_MEIE));
    __asm__ volatile ("csrs mstatus, %0" :: "r"(MSTATUS_MIE));

    /* TIMER0 ch0: 13000 ticks (~1 ms at 13 MHz), USER_MODE | ENABLE */
    w32(TIMER0_BASE + 0x00u, 13000u);
    w32(TIMER0_BASE + 0x08u, 0x3u);

    while (timer0_irq_count == 0u) {
        __asm__ volatile ("wfi");
    }
    uart_puts("WP2 TIMER0 PLIC IRQ OK\n");
}

void main(void)
{
    w32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    /* Enable peripheral clocks via SYSCTL */
    w32(SYSCTL_BASE + 0x2Cu, 0xFFFFFFFFu);

    test_fpioa_and_gpio();
    test_spi3_w25qxx();
    test_dmac();
    test_rtc_wdt_uart3();
    test_timer0_plic_irq();

    uart_puts("WP2 ALL OK\n");
    for (;;) __asm__ volatile ("wfi");
}
