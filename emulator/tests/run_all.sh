#!/usr/bin/env bash
# Run all K210 emulator test suites (WP0, WP1, SHA-256 + RV64 SHRINCS, WP2, WP3, WP4, WP5/WP6).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "=== [1/7] WP0 (baseline, trap, trace, mid-op snapshot + trace diff) ==="
bash emulator/tests/run_wp0.sh

echo "=== [2/7] WP1 (k210_soc.repl, NULL fault, SRAM aliases, dual-hart IPI, CLINT timer, SYSCTL) ==="
bash emulator/tests/run_wp1.sh

echo "=== [3/7] K210 SHA-256 KATs + RV64 SHRINCS shrincs_f ==="
bash emulator/tests/run_sha256.sh

echo "=== [4/7] WP2 (FPIOA, GPIOHS, GPIO, RTC, WDT, TIMER, UART1..3, DMAC, SPI3 + W25Q128 flash) ==="
bash emulator/tests/run_wp2.sh

echo "=== [5/7] WP3 (K210 AES ECB/CBC/GCM, SPI1 SD card, SPI0 320x480 LCD on k210_amigo.repl) ==="
bash emulator/tests/run_wp3.sh

echo "=== [6/7] WP4 (Kboot A/B boot, Slot A corruption fallback to Slot B, dual-corrupt halt) ==="
bash emulator/tests/run_wp4.sh

echo "=== [7/7] WP5/WP6 (Deterministic SHRINCS RV64 benchmark manifest + WP6 uncalibrated guardrail) ==="
bash emulator/tests/run_wp5.sh

echo "ALL K210 EMULATOR SUITES PASSED"
