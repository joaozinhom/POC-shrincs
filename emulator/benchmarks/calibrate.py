#!/usr/bin/env python3
"""WP6 hardware correlation and timing calibration tool for the K210 emulator.

Compares a reproducible WP5 emulator manifest (exact RV64 minstret and digest
fingerprints) against a physical K210 hardware capture (mcycle and wall time).

Strict honesty rules (docs/k210-emulator-plan.md §4.2, §9.4, §10 WP6):
- Without physical hardware data, reports status="uncalibrated_no_hardware_data"
  and timing_claim_allowed=False.
- Rejects calibration (status="rejected_mismatch", exit code 2) if ELF SHA-256
  or any workload digest differs between emulator and hardware.
- When hardware data matches, fits a linear cycles-per-minstret model and
  reports exact max and RMSE relative error bounds.
"""

import argparse
import json
import math
from pathlib import Path
from typing import Any


class CalibrationMismatchError(ValueError):
    pass


def correlate_and_calibrate(
    emulator_manifest: dict[str, Any],
    hardware_capture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    emu_elf = emulator_manifest["elf_sha256"]
    emu_workloads = emulator_manifest["exact_within_model"]["workloads"]

    if hardware_capture is None:
        return {
            "schema_version": "1.0.0",
            "status": "uncalibrated_no_hardware_data",
            "emulator_elf_sha256": emu_elf,
            "hardware_device": None,
            "timing_claim_allowed": False,
            "error_bounds": None,
            "note": (
                "No physical K210 mcycle capture supplied. Emulated minstret and MMIO "
                "counts remain exact within the model, but real K210 seconds are not measured."
            ),
        }

    hw_elf = hardware_capture.get("elf_sha256")
    if hw_elf != emu_elf:
        raise CalibrationMismatchError(
            f"ELF SHA-256 mismatch: emulator={emu_elf}, hardware={hw_elf}"
        )

    hw_workloads = hardware_capture.get("workloads", {})
    if not hw_workloads:
        raise CalibrationMismatchError(
            "Hardware capture contains no workload measurements"
        )

    samples = []
    for name, hw_entry in hw_workloads.items():
        if name not in emu_workloads:
            raise CalibrationMismatchError(
                f"Unknown workload in hardware capture: {name}"
            )
        emu_entry = emu_workloads[name]
        if hw_entry.get("digest_hex") != emu_entry.get("digest_hex"):
            raise CalibrationMismatchError(
                f"Digest mismatch for {name}: emulator={emu_entry.get('digest_hex')}, "
                f"hardware={hw_entry.get('digest_hex')}"
            )
        for backend in ("hw_init", "hw_quick", "sw_sha256"):
            m_key = f"{backend}_minstret"
            c_key = f"{backend}_mcycle"
            if m_key in emu_entry and c_key in hw_entry:
                minstret = float(emu_entry[m_key])
                mcycle = float(hw_entry[c_key])
                if minstret <= 0 or mcycle <= 0:
                    raise CalibrationMismatchError(
                        f"Non-positive counter for {name}.{backend}"
                    )
                samples.append((f"{name}.{backend}", minstret, mcycle))

    if not samples:
        raise CalibrationMismatchError(
            "No matching (minstret, mcycle) sample pairs found"
        )

    # Fit zero-intercept linear scale: predicted_mcycle = cpi * minstret
    # minimizing sum((mcycle - cpi * minstret)^2)
    num = sum(x * y for _, x, y in samples)
    den = sum(x * x for _, x, _ in samples)
    cpi = num / den

    rel_errors = []
    per_sample = {}
    for label, x, y in samples:
        pred = cpi * x
        rel_err_pct = abs(pred - y) / y * 100.0
        rel_errors.append(rel_err_pct)
        per_sample[label] = {
            "emulated_minstret": int(x),
            "measured_mcycle": int(y),
            "predicted_mcycle": round(pred, 2),
            "relative_error_pct": round(rel_err_pct, 4),
        }

    max_rel = max(rel_errors)
    rmse_rel = math.sqrt(sum(e * e for e in rel_errors) / len(rel_errors))

    return {
        "schema_version": "1.0.0",
        "status": "calibrated",
        "emulator_elf_sha256": emu_elf,
        "hardware_device": hardware_capture.get("device", "unknown-k210"),
        "cpu_freq_hz": hardware_capture.get("cpu_freq_hz"),
        "timing_claim_allowed": True,
        "model": {
            "fitted_cycles_per_minstret": round(cpi, 6),
            "sample_count": len(samples),
        },
        "error_bounds": {
            "max_relative_error_pct": round(max_rel, 4),
            "rmse_relative_error_pct": round(rmse_rel, 4),
        },
        "samples": per_sample,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WP6 K210 emulator hardware calibration"
    )
    parser.add_argument("--emulator-manifest", type=Path, required=True)
    parser.add_argument("--hardware-capture", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    emu = json.loads(args.emulator_manifest.read_text(encoding="utf-8"))
    hw = (
        json.loads(args.hardware_capture.read_text(encoding="utf-8"))
        if args.hardware_capture is not None
        else None
    )

    try:
        report = correlate_and_calibrate(emu, hw)
    except CalibrationMismatchError as exc:
        report = {
            "schema_version": "1.0.0",
            "status": "rejected_mismatch",
            "emulator_elf_sha256": emu.get("elf_sha256", ""),
            "hardware_device": hw.get("device") if isinstance(hw, dict) else None,
            "timing_claim_allowed": False,
            "error_bounds": None,
            "error": str(exc),
        }
        if args.output is not None:
            args.output.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
        print(f"error: {exc}")
        return 2

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
