/* K210 WP0: deterministic phase markers and a fixed computation between them.
 *
 * Output order: BSS OK, PHASE1 START, <fixed computation>, PHASE2 START,
 * K210 WP0 OK, then the hart parks in a wfi loop. The snapshot is taken
 * between the two markers, so the restored run must emit the suffix after
 * PHASE1 START.
 */
#include <stdint.h>

#define UART_BASE      0x38000000u
#define UART_TX_DATA   0x00u
#define UART_TX_CTRL   0x08u
#define UART_TX_FULL   0x80000000u

#ifndef COMPUTE_ITERS
#define COMPUTE_ITERS  30000000u
#endif

volatile uint32_t bss_canary;

static void uart_putc(char c)
{
    volatile uint32_t *tx = (volatile uint32_t *)(UART_BASE + UART_TX_DATA);

    while (*tx & UART_TX_FULL) {
        /* wait for room in the TX FIFO */
    }
    *tx = (uint32_t)(unsigned char)c;
}

__attribute__((noinline)) static void uart_puts(const char *s)
{
    while (*s != '\0') {
        uart_putc(*s);
        s++;
    }
}

static volatile uint64_t sink;

static uint64_t deterministic_compute(uint64_t iterations)
{
    uint64_t x = 0x243F6A8885A308D3ull;

    for (uint64_t i = 0; i < iterations; i++) {
        x += 0x9E3779B97F4A7C15ull;
        x ^= x >> 27;
        x *= 0xBF58476D1CE4E5B9ull;
    }
    sink = x;
    return x;
}

static const char phase1[] __attribute__((used)) = "PHASE1 START\n";
static const char phase2[] __attribute__((used)) = "PHASE2 START\n";
static const char ok[]    __attribute__((used)) = "K210 WP0 OK\n";

void main(void)
{
    *(volatile uint32_t *)(UART_BASE + UART_TX_CTRL) = 0x1u;

    if (bss_canary != 0u) {
        uart_puts("BSS FAIL\n");
        for (;;) {
            __asm__ volatile ("wfi");
        }
    }
    uart_puts("BSS OK\n");

    uart_puts(phase1);
    deterministic_compute(COMPUTE_ITERS);
    uart_puts(phase2);
    uart_puts(ok);

    for (;;) {
        __asm__ volatile ("wfi");
    }
}