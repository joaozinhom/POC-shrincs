#!/usr/bin/env bash
# Build and run the K210 WP0 bare-metal test under headless Renode.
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
OUT=emulator/tests/out
mkdir -p "$OUT"

if [ -z "${CROSS_PREFIX:-}" ]; then
    if command -v riscv64-none-elf-gcc >/dev/null 2>&1; then
        CROSS_PREFIX="riscv64-none-elf-"
    else
        CROSS_PREFIX="$HOME/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-"
    fi
fi
OBJDUMP="${CROSS_PREFIX}objdump"

EXPECTED_OUTPUT='BSS OK
PHASE1 START
PHASE2 START
K210 WP0 OK'
EXPECTED_SUFFIX='PHASE2 START
K210 WP0 OK'

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

run_renode() {
    local script="$1"
    local log="$2"
    timeout 120 "$RENODE" --console --disable-xwt -p "$script" < /dev/null > "$log" 2>&1
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "ERROR: renode exit $rc for $script" >&2
        cat "$log" >&2
        exit "$rc"
    fi
}

uart_output() {
    tr -d '\r' < "$1" \
    | grep -a -v -E '^\[' \
    | grep -a -v -E '^(Renode, version|\(monitor\)|Pausing emulation\.\.\.|Renode is quitting|Macros:|Aliasses:|Variables:)' \
    | grep -a -v -E '^[[:space:]]*$'
}

echo "== guardrails: no sleeps, no guest TX enable in the rescue scripts =="
if grep -n 'time[.]sleep' emulator/renode/scripts/*.resc; then
    fail "wall-clock sleep found in a .resc file"
fi
if grep -n 'WriteDoubleWord 0x8 0x1' emulator/renode/scripts/*.resc; then
    fail "uart TX enable found in a .resc file"
fi
if grep -n 'time[.]sleep' "$0"; then
    fail "wall-clock sleep found in run_wp0.sh"
fi
pass "no wall-clock sleep and no guest TX enable in the .resc scripts or run_wp0.sh"

echo "== build =="
make -C emulator/tests/bare-metal CROSS_PREFIX="$CROSS_PREFIX" clean all trap-test || fail "build failed"
ELF=emulator/tests/build/k210_wp0.elf
TRAP_ELF=emulator/tests/build/trap_test.elf
[ -f "$ELF" ] || fail "ELF not built"
[ -f "$TRAP_ELF" ] || fail "trap_test ELF not built"
pass "build ok: $ELF and $TRAP_ELF"

echo "== RENODE override =="
WRAPPER="$OUT/renode_wrapper.sh"
cat > "$WRAPPER" <<EOF
#!/usr/bin/env bash
echo "WRAPPER_INVOKED: \$*" >> "$OUT/renode_override.log"
exec "$RENODE" "\$@"
EOF
chmod +x "$WRAPPER"
: > "$OUT/renode_override.log"
RENODE="$WRAPPER" run_renode emulator/renode/scripts/k210_wp0_trace.resc "$OUT/trace_override.txt"
grep -q 'k210_wp0_trace.resc' "$OUT/renode_override.log" || fail "RENODE override was not used"
[ -s "$OUT/wp0_trace.tr" ] || fail "RENODE override run produced no trace"
pass "RENODE is overridable and was used for the override run"

UART_STORE=$("$OBJDUMP" -d "$ELF" | awk '
    /<uart_puts>:/ {infn=1; next}
    infn && /^$/ {infn=0}
    infn && /^[[:space:]]*[0-9a-f]+:[[:space:]]+[0-9a-f]+[[:space:]]+(sb|sw|sd)[[:space:]]+[^,]+,0\(/ {gsub(/:/, "", $1); print toupper($1); exit}
')
[ -n "$UART_STORE" ] || fail "could not derive the UART store PC from the ELF"
pass "UART store PC derived from ELF: 0x${UART_STORE} (store to offset 0 inside uart_puts)"

echo "== baseline runs (virtual time, no sleeps) =="
run_renode emulator/renode/scripts/k210_wp0.resc "$OUT/run1.txt"
run_renode emulator/renode/scripts/k210_wp0.resc "$OUT/run2.txt"

uart_output "$OUT/run1.txt" > "$OUT/.out1"
uart_output "$OUT/run2.txt" > "$OUT/.out2"
printf '%s\n' "$EXPECTED_OUTPUT" > "$OUT/.expected"
diff -u "$OUT/.expected" "$OUT/.out1" > /dev/null || { diff -u "$OUT/.expected" "$OUT/.out1" >&2; fail "run1 output differs from the expected output"; }
diff -u "$OUT/.expected" "$OUT/.out2" > /dev/null || fail "run2 output differs from the expected output"
cmp -s "$OUT/.out1" "$OUT/.out2" || fail "run1 and run2 UART output differ"
if grep -q -E 'TRAP|BSS FAIL' "$OUT/.out1"; then fail "run1 output contains a trap or BSS failure"; fi
EXPECTED_BYTES=$(printf '%s\n' "$EXPECTED_OUTPUT" | wc -c)
[ "$(wc -c < "$OUT/.out1")" -eq "$EXPECTED_BYTES" ] || fail "run1 output byte count mismatch"
pass "both baseline runs emit exactly the expected ${EXPECTED_BYTES}-byte output and match each other"

echo "== mtvec trap handler =="
cat > "$OUT/trap_test.resc" <<'EOF'
using sysbus
mach create
machine LoadPlatformDescription @platforms/cpus/kendryte_k210.repl
sysbus LoadELF @emulator/tests/build/trap_test.elf
showAnalyzer uart RawStdoutAnalyzer
emulation RunFor "1s"
quit
EOF
run_renode "$OUT/trap_test.resc" "$OUT/trap_result.txt"
uart_output "$OUT/trap_result.txt" > "$OUT/.trap"
printf 'TRAP\n' > "$OUT/.trap_expected"
diff -u "$OUT/.trap_expected" "$OUT/.trap" > /dev/null || { diff -u "$OUT/.trap_expected" "$OUT/.trap" >&2; fail "trap handler output is not exactly TRAP"; }
pass "mtvec handler prints TRAP and halts on an illegal instruction"

echo "== execution trace for hart 0 (bounded virtual time, twice) =="
run_renode emulator/renode/scripts/k210_wp0_trace.resc "$OUT/trace_run.txt"
cp "$OUT/wp0_trace.tr" "$OUT/wp0_trace.run1.tr"
run_renode emulator/renode/scripts/k210_wp0_trace.resc "$OUT/trace_run2.txt"
cp "$OUT/wp0_trace.tr" "$OUT/wp0_trace.run2.tr"

H1=$(sha256sum "$OUT/wp0_trace.run1.tr" | cut -d' ' -f1)
H2=$(sha256sum "$OUT/wp0_trace.run2.tr" | cut -d' ' -f1)
[ "$H1" = "$H2" ] || fail "two traces differ (sha256 $H1 vs $H2)"
S1=$(wc -c < "$OUT/wp0_trace.run1.tr")
S2=$(wc -c < "$OUT/wp0_trace.run2.tr")
[ "$S1" -eq "$S2" ] || fail "trace sizes differ"
[ "$S1" -le 16000000 ] || fail "trace is too large: $S1 bytes"
grep -q "^0x${UART_STORE}:" "$OUT/wp0_trace.run1.tr" || fail "trace does not contain the derived UART store PC"
COUNT=$(grep -c "^0x${UART_STORE}:" "$OUT/wp0_trace.run1.tr")
PREFIX_BYTES=$(uart_output "$OUT/trace_run.txt" | wc -c)
[ "$COUNT" -eq "$PREFIX_BYTES" ] || fail "trace UART write count $COUNT != captured prefix bytes $PREFIX_BYTES"
grep -q 'PHASE2 START' "$OUT/trace_run.txt" && fail "trace run stopped after PHASE2, prefix is not the expected one"
printf 'BSS OK\nPHASE1 START\n' > "$OUT/.trace_prefix"
diff -u "$OUT/.trace_prefix" <(uart_output "$OUT/trace_run.txt") > /dev/null || fail "trace run prefix is not BSS OK/PHASE1 START"
pass "two hart 0 traces are byte-identical: sha256 $H1, $S1 bytes, $COUNT UART stores == $PREFIX_BYTES prefix bytes"
echo "  trace 1 sha256: $H1"
echo "  trace 2 sha256: $H2"
echo "  trace sizes:   $S1 / $S2 bytes"

echo "== snapshot Save/Load mid-operation, twice =="
run_renode emulator/renode/scripts/k210_wp0_snapshot.resc "$OUT/snapshot_result.txt"
awk '
    /Script: SNAP_SAVED/ {saw_save=1; next}
    /Script: RESTORE_1/ {mode="a"}
    /Script: PHASE_A_END/ {mode="0"}
    /Script: RESTORE_2/ {mode="b"}
    /Script: PHASE_B_END/ {mode="0"}
    /PHASE2 START/ {if (!saw_save) bad_phase2=1; else saw_phase2=1}
    /PHASE1 START/ {if (!saw_save) saw_phase1=1}
    END { exit !(saw_phase1 && !bad_phase2 && saw_phase2) }
' "$OUT/snapshot_result.txt" || fail "snapshot was not taken between the PHASE1 and PHASE2 markers"
awk '
    /Script: RESTORE_1/ {mode="a"; next}
    /Script: PHASE_A_END/ {mode="0"}
    mode=="a" && /^\[/ {next}
    mode=="a" {print}
' "$OUT/snapshot_result.txt" > "$OUT/.suffixA"
awk '
    /Script: RESTORE_2/ {mode="b"; next}
    /Script: PHASE_B_END/ {mode="0"}
    mode=="b" && /^\[/ {next}
    mode=="b" {print}
' "$OUT/snapshot_result.txt" > "$OUT/.suffixB"
cmp -s "$OUT/.suffixA" "$OUT/.suffixB" || fail "the two restored suffixes differ"
awk '{ if ($0 == "PHASE1 START") {buf=""} else {buf = buf $0 "\n"} } END {printf "%s", buf}' "$OUT/.suffixA" > "$OUT/.suffixA_tail"
printf '%s\n' "$EXPECTED_SUFFIX" > "$OUT/.suffix_expected"
diff -u "$OUT/.suffix_expected" "$OUT/.suffixA_tail" > /dev/null || { diff -u "$OUT/.suffix_expected" "$OUT/.suffixA_tail" >&2; fail "restored suffix is not the expected PHASE2/K210 WP0 OK"; }
if grep -q -E 'TRAP|BSS FAIL' "$OUT/.suffixA"; then fail "restored output contains a trap or BSS failure"; fi
[ -s "$OUT/wp0_snapshot.save" ] || fail "snapshot file missing or empty"
[ -s "$OUT/wp0_snap_trace_a.tr" ] || fail "post-restore trace A missing or empty"
[ -s "$OUT/wp0_snap_trace_b.tr" ] || fail "post-restore trace B missing or empty"
SH1=$(sha256sum "$OUT/wp0_snap_trace_a.tr" | cut -d' ' -f1)
SH2=$(sha256sum "$OUT/wp0_snap_trace_b.tr" | cut -d' ' -f1)
[ "$SH1" = "$SH2" ] || fail "post-restore trace suffixes differ ($SH1 vs $SH2)"
pass "snapshot saved between markers, restored twice, UART suffixes and post-restore trace suffixes identical (sha256 $SH1)"
echo "  suffix A:"; sed 's/^/    /' "$OUT/.suffixA"
echo "  suffix B:"; sed 's/^/    /' "$OUT/.suffixB"
echo "  remaining suffix after the last PHASE1 marker:"; sed 's/^/    /' "$OUT/.suffixA_tail"
echo "  snapshot bytes: $(wc -c < "$OUT/wp0_snapshot.save")"
echo "  post-restore trace sha256: $SH1 ($(wc -c < "$OUT/wp0_snap_trace_a.tr") bytes)"

echo "== write WP0 JSON manifest =="
ELF_SHA=$(sha256sum "$ELF" | cut -d' ' -f1)
TRAP_SHA=$(sha256sum "$TRAP_ELF" | cut -d' ' -f1)
RENODE_VER=$("$RENODE" --version 2>&1 | head -n 1 | tr -d '\r' | sed 's/"/\\"/g')
GCC_VER=$("${CROSS_PREFIX}gcc" --version 2>&1 | head -n 1 | tr -d '\r' | sed 's/"/\\"/g')
cat > "$OUT/wp0_manifest.json" <<EOF
{
  "work_package": "WP0",
  "platform": "platforms/cpus/kendryte_k210.repl",
  "renode_version": "$RENODE_VER",
  "gcc_version": "$GCC_VER",
  "serial_execution": true,
  "timing_note": "Virtual emulation only; not calibrated K210 hardware cycles or wall time.",
  "artifacts": {
    "k210_wp0_elf_sha256": "$ELF_SHA",
    "trap_test_elf_sha256": "$TRAP_SHA",
    "trace_sha256": "$H1",
    "trace_bytes": $S1,
    "snapshot_post_restore_trace_sha256": "$SH1"
  }
}
EOF
[ -s "$OUT/wp0_manifest.json" ] || fail "manifest not written"
pass "wrote $OUT/wp0_manifest.json"

echo "== full console capture: $OUT/run1.txt =="
cat "$OUT/run1.txt"

echo "== captured UART output =="
cat "$OUT/.out1"

echo "== exact Renode commands used =="
echo "  $RENODE --console --disable-xwt -p emulator/renode/scripts/k210_wp0.resc      (baseline run 1 and run 2)"
echo "  $RENODE --console --disable-xwt -p emulator/renode/scripts/k210_wp0_trace.resc  (trace run 1 and run 2, plus the RENODE override run)"
echo "  $RENODE --console --disable-xwt -p emulator/renode/scripts/k210_wp0_snapshot.resc"
echo "  $RENODE --console --disable-xwt -p $OUT/trap_test.resc"

echo "ALL CHECKS PASSED"