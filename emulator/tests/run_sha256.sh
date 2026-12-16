#!/usr/bin/env bash
# Build and run the K210 SHA-256 KAT + RV64 SHRINCS shrincs_f verification suite under headless Renode.
# Virtual emulation only: instruction and MMIO counts are model counts, NOT physical K210 wall time.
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

uart_output() {
    tr -d '\r' < "$1" \
    | grep -a -v -E '^\[' \
    | grep -a -v -E '^(Renode, version|\(monitor\)|Pausing emulation\.\.\.|Renode is quitting|Macros:|Aliasses:|Variables:|There was an error|resets=)' \
    | grep -a -v -E '^[[:space:]]*$'
}

echo "== build K210 SHA-256 + SHRINCS RV64 ELF =="
make -C emulator/tests/sha256 CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "SHA-256 build failed"
ELF=emulator/tests/build/k210_sha256.elf
[ -f "$ELF" ] || fail "SHA-256 ELF missing"
pass "built $ELF"

echo "== run SHA-256 KAT + SHRINCS shrincs_f twice (strict unmapped faults, serial execution) =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_sha256.resc < /dev/null > "$OUT/sha256_run1.txt" 2>&1 || { cat "$OUT/sha256_run1.txt" >&2; fail "Renode SHA-256 run 1 failed"; }
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_sha256.resc < /dev/null > "$OUT/sha256_run2.txt" 2>&1 || { cat "$OUT/sha256_run2.txt" >&2; fail "Renode SHA-256 run 2 failed"; }

uart_output "$OUT/sha256_run1.txt" > "$OUT/.sha_out1"
uart_output "$OUT/sha256_run2.txt" > "$OUT/.sha_out2"

for marker in \
    "SHA256 KAT EMPTY OK" \
    "SHA256 KAT ABC OK" \
    "SHA256 BOUNDARIES OK" \
    "SHA256 QUICK_INIT OK" \
    "SHA256 RESET ISOLATION OK" \
    "SHRINCS F HW_SW MATCH OK" \
    "SHA256 ALL OK"; do
    grep -Fxq "$marker" "$OUT/.sha_out1" || { cat "$OUT/sha256_run1.txt" >&2; fail "missing marker: $marker"; }
done

cmp -s "$OUT/.sha_out1" "$OUT/.sha_out2" || { diff -u "$OUT/.sha_out1" "$OUT/.sha_out2" >&2; fail "SHA-256 run 1 and run 2 differ"; }

HW_MINSTRET=$(grep '^METRIC_16X_SHRINCS_F_HW_MINSTRET=' "$OUT/.sha_out1" | cut -d= -f2)
SW_MINSTRET=$(grep '^METRIC_16X_SHRINCS_F_SW_MINSTRET=' "$OUT/.sha_out1" | cut -d= -f2)
SHA_STATS=$(grep '^resets=' "$OUT/sha256_run1.txt" | tr -d '\r' | tail -n 1)
[ -n "$HW_MINSTRET" ] && [ -n "$SW_MINSTRET" ] || fail "missing minstret metrics"
[ -n "$SHA_STATS" ] || fail "missing K210Sha256 GetStats output"

pass "both SHA-256 + SHRINCS RV64 runs passed all KATs identically"
echo "  16x shrincs_f (102-byte input) emulated RV64 minstret (HW driver): $HW_MINSTRET"
echo "  16x shrincs_f (102-byte input) emulated RV64 minstret (SW SHA256): $SW_MINSTRET"
echo "  K210Sha256 peripheral counters: $SHA_STATS"
echo "  NOTE: counts are emulated RV64 instructions / MMIO counts, NOT physical K210 wall time."

ELF_SHA=$(sha256sum "$ELF" | cut -d' ' -f1)
RENODE_VER=$("$RENODE" --version 2>&1 | head -n 1 | tr -d '\r' | sed 's/"/\\"/g')
GCC_VER=$("${CROSS_PREFIX}gcc" --version 2>&1 | head -n 1 | tr -d '\r' | sed 's/"/\\"/g')
cat > "$OUT/sha256_manifest.json" <<EOF
{
  "work_package": "WP3-SHA256-early-slice",
  "platform": "emulator/renode/platforms/k210_soc.repl",
  "renode_version": "$RENODE_VER",
  "gcc_version": "$GCC_VER",
  "serial_execution": true,
  "unhandled_access_behaviour": "ThrowException",
  "timing_note": "Emulated RV64 minstret and MMIO counts only; NOT calibrated K210 hardware cycles or wall time.",
  "artifacts": {
    "k210_sha256_elf_sha256": "$ELF_SHA"
  },
  "metrics_emulated_only": {
    "shrincs_f_16x_hw_driver_minstret": $HW_MINSTRET,
    "shrincs_f_16x_sw_sha256_minstret": $SW_MINSTRET,
    "k210_sha256_stats": "$SHA_STATS"
  }
}
EOF
pass "wrote $OUT/sha256_manifest.json"
echo "SHA256 ALL CHECKS PASSED"
