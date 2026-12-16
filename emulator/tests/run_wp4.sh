#!/usr/bin/env bash
# Build and run the K210 WP4 Kboot-format A/B SPI flash boot & corruption-fallback suite.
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

echo "== build WP4 Kboot Stage 1 + Slot A/B + SPI flash image =="
make -C emulator/tests/wp4 CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "WP4 build failed"
pass "built Stage 1 ELF and Kboot A/B flash image"

echo "== [1/3] Healthy flash -> verify Slot A via K210Sha256 and boot Slot A =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp4_boot_a.resc < /dev/null > "$OUT/wp4_boot_a.txt" 2>&1 || { cat "$OUT/wp4_boot_a.txt" >&2; fail "WP4 boot A failed"; }
grep -Fq "WP4 VERIFIED SLOT_A" "$OUT/wp4_boot_a.txt" || { cat "$OUT/wp4_boot_a.txt" >&2; fail "Slot A not verified"; }
grep -Fq "WP4 BOOTED SLOT_A OK" "$OUT/wp4_boot_a.txt" || { cat "$OUT/wp4_boot_a.txt" >&2; fail "Slot A did not boot"; }
pass "Scenario 1: Slot A verified via K210Sha256 and booted at SRAM 0x80000000"

echo "== [2/3] Corrupt Slot A -> reject Slot A, fallback and boot Slot B =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp4_fallback_b.resc < /dev/null > "$OUT/wp4_fallback_b.txt" 2>&1 || { cat "$OUT/wp4_fallback_b.txt" >&2; fail "WP4 fallback B failed"; }
grep -Fq "WP4 SLOT_A SHA FAIL" "$OUT/wp4_fallback_b.txt" || { cat "$OUT/wp4_fallback_b.txt" >&2; fail "Slot A corruption not detected"; }
grep -Fq "WP4 VERIFIED SLOT_B" "$OUT/wp4_fallback_b.txt" || { cat "$OUT/wp4_fallback_b.txt" >&2; fail "Slot B not verified"; }
grep -Fq "WP4 BOOTED SLOT_B OK" "$OUT/wp4_fallback_b.txt" || { cat "$OUT/wp4_fallback_b.txt" >&2; fail "Slot B did not boot"; }
pass "Scenario 2: Slot A corruption rejected, fallback verified and booted Slot B"

echo "== [3/3] Corrupt both Slot A and Slot B -> backup sector check and safe halt =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp4_corrupt_both.resc < /dev/null > "$OUT/wp4_corrupt_both.txt" 2>&1 || { cat "$OUT/wp4_corrupt_both.txt" >&2; fail "WP4 corrupt both failed"; }
grep -Fq "WP4 FALLBACK BACKUP SECTOR" "$OUT/wp4_corrupt_both.txt" || { cat "$OUT/wp4_corrupt_both.txt" >&2; fail "backup sector not scanned"; }
grep -Fq "WP4 ALL SLOTS INVALID HALT" "$OUT/wp4_corrupt_both.txt" || { cat "$OUT/wp4_corrupt_both.txt" >&2; fail "did not halt safely when all slots corrupt"; }
pass "Scenario 3: all corrupt slots rejected across main/backup config sectors and halted safely"

echo "WP4 ALL CHECKS PASSED"
