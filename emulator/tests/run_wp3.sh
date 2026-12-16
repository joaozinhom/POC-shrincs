#!/usr/bin/env bash
# Build and run the K210 WP3 crypto (AES ECB/CBC/GCM KEF) + Amigo board (SD, LCD, button) suite.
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

echo "== build WP3 ELF =="
make -C emulator/tests/wp3 CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "WP3 build failed"
pass "built emulator/tests/build/k210_wp3.elf"

echo "== run WP3 twice on k210_amigo.repl (strict unmapped faults, serial execution) =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp3.resc < /dev/null > "$OUT/wp3_run1.txt" 2>&1 || { cat "$OUT/wp3_run1.txt" >&2; fail "WP3 run 1 failed"; }
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp3.resc < /dev/null > "$OUT/wp3_run2.txt" 2>&1 || { cat "$OUT/wp3_run2.txt" >&2; fail "WP3 run 2 failed"; }

for marker in \
    "WP3 AES ECB KAT OK" \
    "WP3 AES CBC OK" \
    "WP3 AES GCM KEF OK" \
    "WP3 SDCARD OK" \
    "WP3 LCD BUTTON OK" \
    "WP3 ALL OK" \
    "pixels_written=256"; do
    grep -Fq "$marker" "$OUT/wp3_run1.txt" || { cat "$OUT/wp3_run1.txt" >&2; fail "run 1 missing marker: $marker"; }
    grep -Fq "$marker" "$OUT/wp3_run2.txt" || { cat "$OUT/wp3_run2.txt" >&2; fail "run 2 missing marker: $marker"; }
done

LCD1=$(grep 'pixels_written=256' "$OUT/wp3_run1.txt" | tr -d '\r' | tail -n 1)
LCD2=$(grep 'pixels_written=256' "$OUT/wp3_run2.txt" | tr -d '\r' | tail -n 1)
[ "$LCD1" = "$LCD2" ] || fail "LCD framebuffer stats differ between runs ($LCD1 vs $LCD2)"
AES_STATS=$(grep '^ops=' "$OUT/wp3_run1.txt" | tr -d '\r' | tail -n 1)

pass "both WP3 runs passed AES-128/256 ECB/CBC/GCM (KEF 4-byte tag), SDHC R/W, LCD framebuffer, and GPIOHS button"
echo "  K210Aes stats: $AES_STATS"
echo "  K210Lcd stats: $LCD1"
echo "WP3 ALL CHECKS PASSED"
