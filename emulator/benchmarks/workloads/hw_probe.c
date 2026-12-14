/* K210 WP6 physical-hardware correlation probe (RV64 bare-metal).
 *
 * Designed to be run on a physical K210 ONLY when explicitly authorized by the user.
 * Measures real hardware mcycle (CSR 0xB00) alongside minstret (CSR 0xB02) on:
 *   1. Dependent vs independent ALU chains (pipeline IPC check)
 *   2. SHRINCS F_102B workload via K210 hardware SHA-256 vs software SHA-256
 * Output can be captured into a hardware JSON record for emulator/benchmarks/calibrate.py.
 */
#include <stdint.h>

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
