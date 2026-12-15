import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CALIBRATE_SCRIPT = ROOT / "emulator/benchmarks/calibrate.py"
FLASH_BUILDER_SCRIPT = ROOT / "emulator/tests/wp4/build_flash_image.py"
MANIFEST_SCHEMA = ROOT / "emulator/benchmarks/schemas/manifest.schema.json"
CALIBRATION_SCHEMA = ROOT / "emulator/benchmarks/schemas/calibration.schema.json"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def calibrate_mod():
    return _load_module("k210_wp6_calibrate_under_test", CALIBRATE_SCRIPT)


@pytest.fixture(scope="module")
def flash_builder_mod():
    return _load_module("k210_wp4_flash_builder_under_test", FLASH_BUILDER_SCRIPT)


def _sample_manifest():
    return {
        "schema_version": "1.0.0",
        "work_package": "WP5",
        "elf_sha256": "a" * 64,
        "renode_version": "Renode v1.17.1",
        "gcc_version": "riscv-none-elf-gcc 15.2.0",
        "platform": "emulator/renode/platforms/k210_amigo.repl",
        "exact_within_model": {
            "k210_sha256_stats": "resets=40 starts=80 compressions=296 fifo_writes=4736",
            "workloads": {
                "F_102B": {
                    "input_bytes": 102,
                    "iterations": 16,
                    "hw_init_minstret": 34555,
                    "hw_quick_minstret": 34260,
                    "sw_sha256_minstret": 188611,
                    "digest_hex": "ef69b42073b6736280474d254849893b",
                },
                "H_118B": {
                    "input_bytes": 118,
                    "iterations": 16,
                    "hw_init_minstret": 18452,
                    "hw_quick_minstret": 18165,
                    "sw_sha256_minstret": 172643,
                    "digest_hex": "b9ca2de7e57348658bc85e185197b2f4",
                },
            },
        },
        "hardware_measured": {"status": "not_measured"},
    }


def test_calibration_without_hardware_forbids_timing_claims(calibrate_mod):
    manifest = _sample_manifest()
    report = calibrate_mod.correlate_and_calibrate(manifest, None)

    assert report["status"] == "uncalibrated_no_hardware_data"
    assert report["timing_claim_allowed"] is False
    assert report["error_bounds"] is None
    assert report["emulator_elf_sha256"] == manifest["elf_sha256"]


def test_calibration_exact_linear_fit_reports_zero_error(calibrate_mod):
    manifest = _sample_manifest()
    cpi = 2.5
    hardware = {
        "device": "sipeed-maix-amigo",
        "cpu_freq_hz": 400_000_000,
        "elf_sha256": manifest["elf_sha256"],
        "workloads": {
            name: {
                "digest_hex": entry["digest_hex"],
                "hw_init_mcycle": int(round(entry["hw_init_minstret"] * cpi)),
                "hw_quick_mcycle": int(round(entry["hw_quick_minstret"] * cpi)),
                "sw_sha256_mcycle": int(round(entry["sw_sha256_minstret"] * cpi)),
            }
            for name, entry in manifest["exact_within_model"]["workloads"].items()
        },
    }

    report = calibrate_mod.correlate_and_calibrate(manifest, hardware)

    assert report["status"] == "calibrated"
    assert report["timing_claim_allowed"] is True
    assert report["hardware_device"] == "sipeed-maix-amigo"
    assert report["model"]["sample_count"] == 6
    assert report["model"]["fitted_cycles_per_minstret"] == pytest.approx(cpi, rel=1e-4)
    assert report["error_bounds"]["max_relative_error_pct"] < 0.01
    assert report["error_bounds"]["rmse_relative_error_pct"] < 0.01


def test_calibration_noisy_hardware_capture_computes_positive_error_bounds(
    calibrate_mod,
):
    manifest = _sample_manifest()
    hardware = {
        "device": "sipeed-maix-dock",
        "cpu_freq_hz": 400_000_000,
        "elf_sha256": manifest["elf_sha256"],
        "workloads": {
            "F_102B": {
                "digest_hex": "ef69b42073b6736280474d254849893b",
                "hw_init_mcycle": 76000,
                "hw_quick_mcycle": 74000,
                "sw_sha256_mcycle": 395000,
            },
            "H_118B": {
                "digest_hex": "b9ca2de7e57348658bc85e185197b2f4",
                "hw_init_mcycle": 41000,
                "hw_quick_mcycle": 40000,
                "sw_sha256_mcycle": 360000,
            },
        },
    }

    report = calibrate_mod.correlate_and_calibrate(manifest, hardware)

    assert report["status"] == "calibrated"
    assert report["timing_claim_allowed"] is True
    assert 2.0 < report["model"]["fitted_cycles_per_minstret"] < 2.3
    assert report["error_bounds"]["max_relative_error_pct"] > 0.0
    assert (
        report["error_bounds"]["rmse_relative_error_pct"]
        <= report["error_bounds"]["max_relative_error_pct"]
    )


@pytest.mark.parametrize(
    "mutator,expected_msg",
    [
        (lambda hw: hw.update({"elf_sha256": "b" * 64}), "ELF SHA-256 mismatch"),
        (lambda hw: hw.update({"workloads": {}}), "no workload measurements"),
        (
            lambda hw: hw["workloads"].update({"UNKNOWN": {"digest_hex": "00"}}),
            "Unknown workload",
        ),
        (
            lambda hw: hw["workloads"]["F_102B"].update({"digest_hex": "00" * 16}),
            "Digest mismatch",
        ),
        (
            lambda hw: hw["workloads"]["F_102B"].update({"hw_init_mcycle": 0}),
            "Non-positive counter",
        ),
    ],
)
def test_calibration_rejects_mismatched_or_invalid_hardware_captures(
    calibrate_mod, mutator, expected_msg
):
    manifest = _sample_manifest()
    hardware = {
        "device": "sipeed-maix-amigo",
        "elf_sha256": manifest["elf_sha256"],
        "workloads": {
            "F_102B": {
                "digest_hex": "ef69b42073b6736280474d254849893b",
                "hw_init_mcycle": 70000,
            }
        },
    }
    mutator(hardware)

    with pytest.raises(calibrate_mod.CalibrationMismatchError, match=expected_msg):
        calibrate_mod.correlate_and_calibrate(manifest, hardware)


def test_calibrate_cli_returns_zero_uncalibrated_and_two_on_mismatch(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    hw_bad_path = tmp_path / "hw_bad.json"
    out_uncal = tmp_path / "out_uncal.json"
    out_bad = tmp_path / "out_bad.json"

    manifest = _sample_manifest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    hw_bad_path.write_text(
        json.dumps({"device": "k210", "elf_sha256": "c" * 64, "workloads": {}}),
        encoding="utf-8",
    )

    res_ok = subprocess.run(
        [
            sys.executable,
            str(CALIBRATE_SCRIPT),
            "--emulator-manifest",
            str(manifest_path),
            "--output",
            str(out_uncal),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert (
        json.loads(out_uncal.read_text(encoding="utf-8"))["status"]
        == "uncalibrated_no_hardware_data"
    )

    res_bad = subprocess.run(
        [
            sys.executable,
            str(CALIBRATE_SCRIPT),
            "--emulator-manifest",
            str(manifest_path),
            "--hardware-capture",
            str(hw_bad_path),
            "--output",
            str(out_bad),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad.returncode == 2
    bad_report = json.loads(out_bad.read_text(encoding="utf-8"))
    assert bad_report["status"] == "rejected_mismatch"
    assert bad_report["timing_claim_allowed"] is False


def test_benchmark_schemas_require_honesty_fields():
    manifest_schema = json.loads(MANIFEST_SCHEMA.read_text(encoding="utf-8"))
    calibration_schema = json.loads(CALIBRATION_SCHEMA.read_text(encoding="utf-8"))

    for key in ("elf_sha256", "exact_within_model", "hardware_measured"):
        assert key in manifest_schema["required"]
    for key in ("status", "emulator_elf_sha256", "timing_claim_allowed"):
        assert key in calibration_schema["required"]
    assert (
        "uncalibrated_no_hardware_data"
        in calibration_schema["properties"]["status"]["enum"]
    )


def test_kboot_config_entry_encoding_matches_big_endian_layout(flash_builder_mod):
    entry = flash_builder_mod.encode_config_entry(
        0x5AA5D0CD, 0x00080000, 0x00001234, "SLOT_A_LONG_NAME_TRUNCATED"
    )
    assert len(entry) == 32
    magic, address, size, reserved = struct.unpack(">IIII", entry[:16])
    assert (magic, address, size, reserved) == (0x5AA5D0CD, 0x00080000, 0x00001234, 0)
    assert entry[16:] == b"SLOT_A_LONG_NAM\x00"


def test_kboot_app_block_and_flash_image_layout(flash_builder_mod, tmp_path):
    slot_a = tmp_path / "slot_a.bin"
    slot_b = tmp_path / "slot_b.bin"
    flash_img = tmp_path / "flash.bin"

    payload_a = b"KRUX_SLOT_A_PAYLOAD" * 8
    payload_b = b"KRUX_SLOT_B_PAYLOAD" * 6
    slot_a.write_bytes(payload_a)
    slot_b.write_bytes(payload_b)

    res = subprocess.run(
        [
            sys.executable,
            str(FLASH_BUILDER_SCRIPT),
            "--slot-a",
            str(slot_a),
            "--slot-b",
            str(slot_b),
            "--output",
            str(flash_img),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr

    data = flash_img.read_bytes()
    assert len(data) % 4096 == 0
    # Unwritten flash starts erased (0xFF)
    assert data[:16] == b"\xff" * 16

    # Main config at 0x4000 has Slot A then Slot B
    main_magic_a, main_addr_a, main_size_a, _ = struct.unpack(
        ">IIII", data[0x4000:0x4010]
    )
    main_magic_b, main_addr_b, main_size_b, _ = struct.unpack(
        ">IIII", data[0x4020:0x4030]
    )
    assert (main_magic_a, main_addr_a, main_size_a) == (
        0x5AA5D0CD,
        0x00080000,
        len(payload_a),
    )
    assert (main_magic_b, main_addr_b, main_size_b) == (
        0x5AA5D0CD,
        0x00390000,
        len(payload_b),
    )

    # Backup config at 0x5000 points to Slot B
    bak_magic, bak_addr, bak_size, _ = struct.unpack(">IIII", data[0x5000:0x5010])
    assert (bak_magic, bak_addr, bak_size) == (0x5AA5D0CD, 0x00390000, len(payload_b))

    # Slot A block: 1B cipher flag + 4B LE size + payload + 32B SHA-256(header + payload)
    blk_a = data[0x00080000 : 0x00080000 + 5 + len(payload_a) + 32]
    assert blk_a[0] == 0
    assert struct.unpack("<I", blk_a[1:5])[0] == len(payload_a)
    assert blk_a[5 : 5 + len(payload_a)] == payload_a
    assert blk_a[-32:] == hashlib.sha256(blk_a[:-32]).digest()
