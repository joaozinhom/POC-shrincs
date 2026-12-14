#!/bin/bash
# Run all K210 emulator test suites (WP0, WP1, SHA-256 + RV64 SHRINCS).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "=== [1/3] WP0 (baseline, trap, trace, mid-op snapshot + trace diff) ==="
bash emulator/tests/run_wp0.sh

echo "=== [2/3] WP1 (k210_soc.repl, NULL fault, SRAM aliases, dual-hart IPI, CLINT timer, SYSCTL) ==="
bash emulator/tests/run_wp1.sh

echo "=== [3/3] K210 SHA-256 KATs + RV64 SHRINCS shrincs_f ==="
bash emulator/tests/run_sha256.sh

echo "ALL K210 EMULATOR SUITES PASSED"
