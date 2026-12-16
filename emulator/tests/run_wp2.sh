#!/usr/bin/env bash
# Build and run the K210 WP2 MaixPy boot-peripheral test suite under headless Renode.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

if [ -z "${RENODE:-}" ]; then
    if command -v renode >/dev/null 2>&1; then
        RENODE="$(command -v renode)"
    else
        RENODE="$HOME/.local/renode/Renode.app/Contents/MacOS/renode"
    fi
fi
if [ -z "${CROSS_PREFIX:-}" ]; then
    if command -v riscv64-none-elf-gcc >/dev/null 2>&1; then
        CROSS_PREFIX="riscv64-none-elf-"
    else
        CROSS_PREFIX="$HOME/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-"
    fi
fi
OUT=emulator/tests/out
mkdir -p "$OUT"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

echo "== build WP2 ELF =="
make -C emulator/tests/wp2 CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "WP2 build failed"
pass "built emulator/tests/build/k210_wp2.elf"

echo "== run WP2 twice on k210_amigo.repl (strict unmapped faults, serial execution) =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp2.resc < /dev/null > "$OUT/wp2_run1.txt" 2>&1 || { cat "$OUT/wp2_run1.txt" >&2; fail "WP2 run 1 failed"; }
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp2.resc < /dev/null > "$OUT/wp2_run2.txt" 2>&1 || { cat "$OUT/wp2_run2.txt" >&2; fail "WP2 run 2 failed"; }

for marker in \
    "WP2 FPIOA GPIO OK" \
    "WP2 SPI3 FLASH OK" \
    "WP2 DMAC OK" \
    "WP2 RTC WDT UART3 OK" \
    "WP2 TIMER0 PLIC IRQ OK" \
    "WP2 ALL OK" \
    "UART3_OK"; do
    grep -Fq "$marker" "$OUT/wp2_run1.txt" || { cat "$OUT/wp2_run1.txt" >&2; fail "run 1 missing marker: $marker"; }
    grep -Fq "$marker" "$OUT/wp2_run2.txt" || { cat "$OUT/wp2_run2.txt" >&2; fail "run 2 missing marker: $marker"; }
done

pass "both WP2 runs passed FPIOA, GPIO/GPIOHS, SPI3 W25Q128 flash, DMAC, RTC, WDT0, UART3, and TIMER0 PLIC IRQ"
echo "WP2 ALL CHECKS PASSED"
