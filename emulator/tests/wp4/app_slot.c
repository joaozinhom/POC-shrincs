/* Minimal bare-metal application binary loaded by Kboot Stage 1 into SRAM 0x80000000. */
#include <stdint.h>

#define UARTHS_BASE   0x38000000u
#define UARTHS_TXDATA 0x00u
#define UARTHS_TXCTRL 0x08u
#define UARTHS_TXFULL 0x80000000u

#ifndef SLOT_BANNER
#define SLOT_BANNER "WP4 BOOTED SLOT_A OK\n"
#endif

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
    uart_puts("APP_TRAP\n");
    for (;;) __asm__ volatile ("wfi");
    return mepc;
}

void hart1_main(void)
{
    for (;;) __asm__ volatile ("wfi");
}

void main(void)
{
    *(volatile uint32_t *)(uintptr_t)(UARTHS_BASE + UARTHS_TXCTRL) = 1u;
    uart_puts(SLOT_BANNER);
    for (;;) __asm__ volatile ("wfi");
}
