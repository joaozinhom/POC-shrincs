/* K210 WP1 bare-metal SoC verification suite:
 * 1. Unmapped NULL (0x0) load traps to mtvec with mtval == 0
 * 2. General SRAM (0x80000000 <-> 0x40000000) and AI SRAM (0x80600000 <-> 0x40600000) alias coherence
 * 3. Dual-hart CLINT IPI (hart 0 wakes hart 1 via msip[1])
 * 4. CLINT machine timer IRQ (mtimecmp[0] fires mcause 0x8000000000000007)
 * 5. SYSCTL (0x50440000) PLL lock, clock enable, and peripheral reset pulse
 */
#include <stdint.h>

#define UARTHS_BASE         0x38000000u
#define UARTHS_TXDATA       0x00u
#define UARTHS_TXCTRL       0x08u
#define UARTHS_TXFULL       0x80000000u

#define CLINT_BASE          0x02000000u
#define CLINT_MSIP(h)       (CLINT_BASE + 4u * (h))
#define CLINT_MTIMECMP(h)   (CLINT_BASE + 0x4000u + 8u * (h))
#define CLINT_MTIME         (CLINT_BASE + 0xBFF8u)

#define SYSCTL_BASE         0x50440000u
#define SYSCTL_GIT_ID       0x00u
#define SYSCTL_CLK_FREQ     0x04u
#define SYSCTL_PLL0         0x08u
#define SYSCTL_PLL_LOCK     0x18u
#define SYSCTL_CLK_SEL0     0x20u
#define SYSCTL_CLK_EN_CENT  0x28u
#define SYSCTL_CLK_EN_PERI  0x2Cu
#define SYSCTL_PERI_RESET   0x34u
#define SYSCTL_RESET_STATUS 0x60u

#define MCAUSE_LOAD_FAULT   5ull
#define MCAUSE_M_SOFT_IRQ   0x8000000000000003ull
#define MCAUSE_M_TIMER_IRQ  0x8000000000000007ull

#define MSTATUS_MIE         (1ull << 3)
#define MIE_MSIE            (1ull << 3)
#define MIE_MTIE            (1ull << 7)

static volatile uint32_t null_fault_count;
static volatile uint64_t null_fault_cause;
static volatile uint64_t null_fault_tval;
static volatile uint32_t timer_irq_count;
static volatile uint32_t hart1_ready;
static volatile uint32_t hart1_ipi_count;
static volatile uint32_t hart1_ack_value;
static volatile uint32_t alias_slot;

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

static void fail_halt(const char *msg)
{
    uart_puts("FAIL: ");
    uart_puts(msg);
    uart_puts("\n");
    for (;;) {
        __asm__ volatile ("wfi");
    }
}

static inline uint32_t mmio_read32(uint64_t addr)
{
    return *(volatile uint32_t *)(uintptr_t)addr;
}

static inline void mmio_write32(uint64_t addr, uint32_t val)
{
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

static inline uint64_t mmio_read64(uint64_t addr)
{
    return *(volatile uint64_t *)(uintptr_t)addr;
}

static inline void mmio_write64(uint64_t addr, uint64_t val)
{
    *(volatile uint64_t *)(uintptr_t)addr = val;
}

uint64_t wp1_trap_handler(uint64_t mcause, uint64_t mepc, uint64_t mtval, uint64_t hartid)
{
    if (mcause == MCAUSE_LOAD_FAULT) {
        null_fault_count++;
        null_fault_cause = mcause;
        null_fault_tval = mtval;
        /* Explicit 32-bit non-compressed lw instruction in probe_null_load() */
        return mepc + 4ull;
    }
    if (mcause == MCAUSE_M_TIMER_IRQ && hartid == 0) {
        mmio_write64(CLINT_MTIMECMP(0), ~0ull);
        timer_irq_count++;
        return mepc;
    }
    if (mcause == MCAUSE_M_SOFT_IRQ && hartid == 1) {
        mmio_write32(CLINT_MSIP(1), 0u);
        hart1_ipi_count++;
        hart1_ack_value = 0xC0DE1234u;
        __asm__ volatile ("fence rw, rw" ::: "memory");
        return mepc;
    }
    fail_halt("UNEXPECTED TRAP");
    return mepc;
}

__attribute__((noinline)) static uint32_t probe_null_load(uintptr_t addr)
{
    uint32_t out = 0xDEADBEEFu;
    __asm__ volatile (
        ".option push\n"
        ".option norvc\n"
        "lw %0, 0(%1)\n"
        ".option pop\n"
        : "+r"(out)
        : "r"(addr)
        : "memory"
    );
    return out;
}

void hart1_main(void)
{
    /* Enable machine software interrupts on hart 1 and sleep until hart 0 sends IPI */
    __asm__ volatile ("csrs mie, %0" :: "r"(MIE_MSIE));
    __asm__ volatile ("csrs mstatus, %0" :: "r"(MSTATUS_MIE));
    hart1_ready = 1u;
    __asm__ volatile ("fence rw, rw" ::: "memory");

    for (;;) {
        __asm__ volatile ("wfi");
    }
}

static void test_null_fault(void)
{
    (void)probe_null_load(0x0u);
    if (null_fault_count != 1u || null_fault_cause != MCAUSE_LOAD_FAULT || null_fault_tval != 0ull) {
        fail_halt("NULL_FAULT");
    }
    uart_puts("WP1 NULL FAULT OK\n");
}

static void test_sram_aliases(void)
{
    uintptr_t cached_addr = (uintptr_t)&alias_slot;
    uintptr_t uncached_addr = (cached_addr - 0x80000000u) + 0x40000000u;

    mmio_write32(cached_addr, 0xA55A1337u);
    if (mmio_read32(uncached_addr) != 0xA55A1337u) {
        fail_halt("SRAM_ALIAS_C2U");
    }
    mmio_write32(uncached_addr, 0x5AA57331u);
    if (mmio_read32(cached_addr) != 0x5AA57331u) {
        fail_halt("SRAM_ALIAS_U2C");
    }

    /* AI SRAM 2 MiB at 0x80600000 aliased at 0x40600000 */
    mmio_write32(0x80600100u, 0x11223344u);
    if (mmio_read32(0x40600100u) != 0x11223344u) {
        fail_halt("AI_SRAM_ALIAS_C2U");
    }
    mmio_write32(0x40600100u, 0x88776655u);
    if (mmio_read32(0x80600100u) != 0x88776655u) {
        fail_halt("AI_SRAM_ALIAS_U2C");
    }
    uart_puts("WP1 SRAM ALIAS OK\n");
}

static void test_dual_hart_ipi(void)
{
    while (!hart1_ready) {
    }
    mmio_write32(CLINT_MSIP(1), 1u);
    for (uint32_t tries = 0; tries < 2000000u; tries++) {
        if (hart1_ipi_count == 1u && hart1_ack_value == 0xC0DE1234u) {
            uart_puts("WP1 DUAL HART IPI OK\n");
            return;
        }
    }
    fail_halt("DUAL_HART_IPI_TIMEOUT");
}

static void test_clint_timer(void)
{
    uint64_t now = mmio_read64(CLINT_MTIME);
    mmio_write64(CLINT_MTIMECMP(0), now + 8000ull); /* ~1 ms at 8 MHz */
    __asm__ volatile ("csrs mie, %0" :: "r"(MIE_MTIE));
    __asm__ volatile ("csrs mstatus, %0" :: "r"(MSTATUS_MIE));

    while (timer_irq_count == 0u) {
        __asm__ volatile ("wfi");
    }
    __asm__ volatile ("csrc mie, %0" :: "r"(MIE_MTIE));
    uart_puts("WP1 CLINT TIMER OK\n");
}

static void test_sysctl(void)
{
    uint32_t clk_freq = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_FREQ);
    if (clk_freq == 0u) {
        fail_halt("SYSCTL_CLK_FREQ_ZERO");
    }

    /* Simulate SDK sysctl_pll_set_freq(PLL0) sequence */
    uint32_t sel0 = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_SEL0);
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_SEL0, sel0 & ~1u); /* aclk_sel = IN0 */

    /* Configure PLL0 dividers, power up, reset pulse, wait for pll_lock0 == 3, enable output */
    uint32_t pll0_cfg = (0u) | (30u << 4) | (0u << 10) | (30u << 14); /* ~403 MHz */
    mmio_write32(SYSCTL_BASE + SYSCTL_PLL0, pll0_cfg);                /* pwrd=0, out_en=0 */
    mmio_write32(SYSCTL_BASE + SYSCTL_PLL0, pll0_cfg | (1u << 21));   /* pwrd=1 */
    mmio_write32(SYSCTL_BASE + SYSCTL_PLL0, pll0_cfg | (1u << 21) | (1u << 20)); /* reset=1 */
    mmio_write32(SYSCTL_BASE + SYSCTL_PLL0, pll0_cfg | (1u << 21));   /* reset=0 */

    uint32_t lock = mmio_read32(SYSCTL_BASE + SYSCTL_PLL_LOCK);
    if ((lock & 0x3u) != 0x3u) {
        fail_halt("SYSCTL_PLL0_UNLOCKED");
    }
    mmio_write32(SYSCTL_BASE + SYSCTL_PLL0, pll0_cfg | (1u << 21) | (1u << 25)); /* out_en=1 */
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_SEL0, sel0 | 1u);                      /* aclk_sel = PLL0 */

    /* Enable APB0 central clock and SHA peripheral clock (bit 26), then pulse sha_reset (bit 26) */
    uint32_t cent = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT);
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_EN_CENT, cent | (1u << 3));
    uint32_t peri = mmio_read32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI);
    mmio_write32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI, peri | (1u << 26));
    if ((mmio_read32(SYSCTL_BASE + SYSCTL_CLK_EN_PERI) & (1u << 26)) == 0u) {
        fail_halt("SYSCTL_SHA_CLK_EN");
    }

    mmio_write32(SYSCTL_BASE + SYSCTL_PERI_RESET, (1u << 26));
    if ((mmio_read32(SYSCTL_BASE + SYSCTL_PERI_RESET) & (1u << 26)) == 0u) {
        fail_halt("SYSCTL_SHA_RESET_SET");
    }
    mmio_write32(SYSCTL_BASE + SYSCTL_PERI_RESET, 0u);
    if ((mmio_read32(SYSCTL_BASE + SYSCTL_PERI_RESET) & (1u << 26)) != 0u) {
        fail_halt("SYSCTL_SHA_RESET_CLR");
    }

    /* Check reset_status register is accessible */
    (void)mmio_read32(SYSCTL_BASE + SYSCTL_RESET_STATUS);

    uart_puts("WP1 SYSCTL OK\n");
}

void main(void)
{
    mmio_write32(UARTHS_BASE + UARTHS_TXCTRL, 1u);

    test_null_fault();
    test_sram_aliases();
    test_dual_hart_ipi();
    test_clint_timer();
    test_sysctl();

    uart_puts("WP1 ALL OK\n");
    for (;;) {
        __asm__ volatile ("wfi");
    }
}
