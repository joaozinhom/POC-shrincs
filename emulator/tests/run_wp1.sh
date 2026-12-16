#!/usr/bin/env bash
# Build and run the K210 WP1 SoC foundation test suite under headless Renode.
# Virtual emulation only: no timing, cycle-count or hardware claims.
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

EXPECTED_OUTPUT='WP1 NULL FAULT OK
WP1 SRAM ALIAS OK
WP1 DUAL HART IPI OK
WP1 CLINT TIMER OK
WP1 SYSCTL OK
WP1 ALL OK'

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

uart_output() {
    tr -d '\r' < "$1" \
    | grep -a -v -E '^\[' \
    | grep -a -v -E '^(Renode, version|\(monitor\)|Pausing emulation\.\.\.|Renode is quitting|Macros:|Aliasses:|Variables:|There was an error)' \
    | grep -a -v -E '^[[:space:]]*$'
}

echo "== build WP1 ELF =="
make -C emulator/tests/wp1 CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "WP1 build failed"
ELF=emulator/tests/build/k210_wp1.elf
[ -f "$ELF" ] || fail "WP1 ELF missing"
pass "built $ELF"

echo "== run WP1 twice on k210_soc.repl (strict unmapped faults, serial execution) =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp1.resc < /dev/null > "$OUT/wp1_run1.txt" 2>&1 || { cat "$OUT/wp1_run1.txt" >&2; fail "Renode WP1 run 1 failed"; }
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp1.resc < /dev/null > "$OUT/wp1_run2.txt" 2>&1 || { cat "$OUT/wp1_run2.txt" >&2; fail "Renode WP1 run 2 failed"; }

uart_output "$OUT/wp1_run1.txt" > "$OUT/.wp1_out1"
uart_output "$OUT/wp1_run2.txt" > "$OUT/.wp1_out2"
printf '%s\n' "$EXPECTED_OUTPUT" > "$OUT/.wp1_expected"

diff -u "$OUT/.wp1_expected" "$OUT/.wp1_out1" > /dev/null || { diff -u "$OUT/.wp1_expected" "$OUT/.wp1_out1" >&2; cat "$OUT/wp1_run1.txt" >&2; fail "WP1 run 1 output mismatch"; }
cmp -s "$OUT/.wp1_out1" "$OUT/.wp1_out2" || fail "WP1 run 1 and run 2 differ"
pass "both WP1 runs passed all 5 SoC checks identically"

echo "WP1 ALL CHECKS PASSED"
