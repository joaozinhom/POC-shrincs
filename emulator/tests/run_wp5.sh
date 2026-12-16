#!/usr/bin/env bash
# Build and run the K210 WP5 reproducible SHRINCS RV64 benchmark harness twice and verify identical manifests.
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

echo "== build WP5 SHRINCS RV64 benchmark ELF =="
make -C emulator/benchmarks/workloads CROSS_PREFIX="$CROSS_PREFIX" clean all || fail "WP5 build failed"
ELF=emulator/tests/build/k210_wp5_bench.elf
[ -f "$ELF" ] || fail "WP5 ELF missing"
pass "built $ELF"

echo "== run WP5 benchmark twice on k210_amigo.repl =="
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp5_bench.resc < /dev/null > "$OUT/wp5_run1.txt" 2>&1 || { cat "$OUT/wp5_run1.txt" >&2; fail "WP5 run 1 failed"; }
timeout 120 "$RENODE" --console --disable-xwt -p emulator/renode/scripts/k210_wp5_bench.resc < /dev/null > "$OUT/wp5_run2.txt" 2>&1 || { cat "$OUT/wp5_run2.txt" >&2; fail "WP5 run 2 failed"; }

grep -Fq "WP5 BENCH ALL OK" "$OUT/wp5_run1.txt" || { cat "$OUT/wp5_run1.txt" >&2; fail "run 1 did not finish"; }
grep -Fq "WP5 BENCH ALL OK" "$OUT/wp5_run2.txt" || { cat "$OUT/wp5_run2.txt" >&2; fail "run 2 did not finish"; }

ELF_SHA=$(sha256sum "$ELF" | cut -d' ' -f1)
RENODE_VER=$("$RENODE" --version 2>&1 | head -n 1 | tr -d '\r')
GCC_VER=$("${CROSS_PREFIX}gcc" --version 2>&1 | head -n 1 | tr -d '\r')

python3 - "$OUT/wp5_run1.txt" "$OUT/wp5_run2.txt" "$OUT/wp5_bench_manifest.json" "$ELF_SHA" "$RENODE_VER" "$GCC_VER" <<'PY'
import json
import re
import sys
from pathlib import Path

run1_path, run2_path, out_path, elf_sha, renode_ver, gcc_ver = sys.argv[1:7]

def parse_run(path: str) -> dict:
    text = Path(path).read_text(encoding="utf-8", errors="replace").replace("\r", "")
    workloads = {}
    for line in text.splitlines():
        m = re.match(r"^BENCH_ROW (\S+) (\d+) (\d+) ([0-9a-f]+) (\d+) (\d+) (\d+)$", line.strip())
        if m:
            name, in_b, iters, digest, hw_init, hw_quick, sw = m.groups()
            workloads[name] = {
                "input_bytes": int(in_b),
                "iterations": int(iters),
                "digest_hex": digest,
                "hw_init_minstret": int(hw_init),
                "hw_quick_minstret": int(hw_quick),
                "sw_sha256_minstret": int(sw),
            }
    stats = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("resets=")]
    if sorted(workloads.keys()) != ["F_102B", "H_118B", "T32_598B", "T35_646B"]:
        raise SystemExit(f"Missing workloads in {path}: {sorted(workloads.keys())}")
    if not stats:
        raise SystemExit(f"Missing K210Sha256 stats in {path}")
    return {
        "schema_version": "1.0.0",
        "work_package": "WP5",
        "platform": "emulator/renode/platforms/k210_amigo.repl",
        "renode_version": renode_ver,
        "gcc_version": gcc_ver,
        "elf_sha256": elf_sha,
        "timing_classification": {
            "exact_within_model": [
                "rv64_minstret",
                "sha256_resets_starts_compressions_fifo_writes",
                "digest_hex_parity"
            ],
            "model_dependent": [
                "renode_virtual_time",
                "virtual_mips"
            ],
            "hardware_only": [
                "k210_wall_time_seconds",
                "k210_mcycle_pipeline_cache_stalls",
                "power_and_side_channels"
            ]
        },
        "exact_within_model": {
            "k210_sha256_stats": stats[-1],
            "workloads": workloads,
        },
        "hardware_measured": {
            "status": "not_measured",
            "note": "No physical K210 hardware run performed; run WP6 calibration with real K210 mcycle data before citing wall time."
        }
    }

m1 = parse_run(run1_path)
m2 = parse_run(run2_path)
if m1 != m2:
    raise SystemExit("WP5 determinism failure: run 1 and run 2 manifests differ!")

Path(out_path).write_text(json.dumps(m1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print("WP5 logical manifests identical across both independent runs:")
for k, v in m1["exact_within_model"]["workloads"].items():
    print(f"  {k:8s} ({v['input_bytes']}B x{v['iterations']}): hw_init={v['hw_init_minstret']} hw_quick={v['hw_quick_minstret']} sw={v['sw_sha256_minstret']} digest={v['digest_hex'][:16]}...")
print(f"  K210Sha256 stats: {m1['exact_within_model']['k210_sha256_stats']}")
PY
[ $? -eq 0 ] || fail "WP5 manifest generation or determinism check failed"

echo "== verify WP6 uncalibrated guardrail against WP5 manifest =="
python3 emulator/benchmarks/calibrate.py --emulator-manifest "$OUT/wp5_bench_manifest.json" --output "$OUT/wp6_calibration_status.json" || fail "WP6 uncalibrated check failed"

pass "WP5 benchmark harness and WP6 uncalibrated check passed"
echo "WP5 ALL CHECKS PASSED"
