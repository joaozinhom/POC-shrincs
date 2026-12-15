import hashlib
import logging

import pytest

from shrincs_poc.device_bridge import (
    K210EmulatorBridge,
    OP_DERIVE_SEED_HKDF,
    OP_KEF_ENCRYPT,
    OP_KEYGEN,
    OP_SIGN_HYBRID_P521,
    OP_SIGN_SHRINCS,
    compute_stage_percent,
    configure_backend_logging,
    parse_k210_progress_line,
)
from shrincs_poc.entropy import (
    ENTROPY_GOOD,
    InsufficientEntropyError,
    capture_camera_frame_bytes,
    evaluate_frame_entropy,
    pixel_stdev_index,
    shannon_entropy_bits_per_pixel,
)


@pytest.mark.parametrize(
    "line,expected",
    [
        ("KRUX_PROG stage=SL_XMSS done=256 total=512", ("SL_XMSS", 256, 512)),
        (
            "[18:41:02.123] [INFO] uart: KRUX_PROG stage=SF_BXMSS8 done=128 total=256",
            ("SF_BXMSS8", 128, 256),
        ),
        ("KRUX_RPC_DONE status=0 minstret=1234", None),
        ("random log line", None),
    ],
)
def test_parse_k210_progress_line(line, expected):
    assert parse_k210_progress_line(line) == expected


def test_compute_stage_percent_monotonic_for_keygen_and_sign():
    keygen_pts = [
        compute_stage_percent(OP_KEYGEN, "SL_XMSS", 0, 512),
        compute_stage_percent(OP_KEYGEN, "SL_XMSS", 256, 512),
        compute_stage_percent(OP_KEYGEN, "SL_XMSS", 512, 512),
        compute_stage_percent(OP_KEYGEN, "SF_BXMSS8", 128, 256),
        compute_stage_percent(OP_KEYGEN, "SF_BXMSS8", 256, 256),
        compute_stage_percent(OP_KEYGEN, "P521_KEYGEN", 1, 1),
        compute_stage_percent(OP_KEYGEN, "FLASH_INIT", 1, 1),
    ]
    assert keygen_pts == sorted(keygen_pts)
    assert keygen_pts[0] >= 5 and keygen_pts[-1] == 100

    sl_pts = [
        compute_stage_percent(OP_SIGN_SHRINCS, "FORS", 1, 10),
        compute_stage_percent(OP_SIGN_SHRINCS, "FORS", 10, 10),
        compute_stage_percent(OP_SIGN_SHRINCS, "HYPERTREE", 1, 5),
        compute_stage_percent(OP_SIGN_SHRINCS, "HYPERTREE", 5, 5),
        compute_stage_percent(OP_SIGN_SHRINCS, "SELF_VERIFY", 1, 1),
    ]
    assert sl_pts == sorted(sl_pts)
    assert sl_pts[-1] == 100

    hyb_end = compute_stage_percent(OP_SIGN_HYBRID_P521, "P521_SIGN", 1, 1)
    assert hyb_end == 100
    assert 10 <= compute_stage_percent(OP_KEF_ENCRYPT, "KEF_PBKDF2_AES", 0, 1) <= 100
    assert compute_stage_percent(OP_DERIVE_SEED_HKDF, "HKDF", 1, 1) >= 95


def test_configure_backend_logging_sets_requested_level():
    configure_backend_logging("DEBUG")
    assert logging.getLogger("shrincs_poc").level == logging.DEBUG
    configure_backend_logging("WARNING")
    assert logging.getLogger("shrincs_poc").level == logging.WARNING
    configure_backend_logging("INFO")
    assert logging.getLogger("shrincs_poc").level == logging.INFO


def test_camera_entropy_rejects_flat_frame_and_accepts_high_entropy_frame():
    flat = b"\x00\x00" * 1200
    assert shannon_entropy_bits_per_pixel(flat) == 0.0
    assert pixel_stdev_index(flat) == 0
    with pytest.raises(InsufficientEntropyError):
        evaluate_frame_entropy(flat)

    # Rich synthetic 16-bit RGB565 frame
    rich = bytes((i * 73 + (i >> 3) * 19) & 0xFF for i in range(2400))
    res = evaluate_frame_entropy(rich, source="camera")
    assert res.shannon_bits_per_px >= 3.0
    assert res.stdev_index > 10
    assert res.level == ENTROPY_GOOD
    assert res.digest == hashlib.sha256(rich).digest()


def test_capture_camera_frame_uses_camera_snapshot_or_falls_back(mocker):
    cam = mocker.Mock()
    img = mocker.Mock()
    img.to_bytes.return_value = bytes((i * 37) & 0xFF for i in range(2400))
    cam.snapshot.return_value = img

    raw, src = capture_camera_frame_bytes(cam)
    assert src == "camera"
    assert len(raw) == 2400

    raw_fb, src_fb = capture_camera_frame_bytes(None)
    assert src_fb == "sim_sensor_csprng"
    assert len(raw_fb) == 40 * 30 * 2


def test_k210_emulator_streams_live_uart_progress_events(tmp_path):
    emu = K210EmulatorBridge(state_sector_path=tmp_path / "state.bin")
    events: list[tuple[int, str, str]] = []

    frames = [
        hashlib.sha256(b"stream-frame-1").digest(),
        hashlib.sha256(b"stream-frame-2").digest(),
    ]
    res = emu.derive_seed_hkdf(
        frames, progress_cb=lambda p, s, d: events.append((p, s, d))
    )
    assert len(res.seed) == 48
    stages = [s for _, s, _ in events]
    percents = [p for p, _, _ in events]
    assert "BOOT_K210" in stages
    assert "HKDF" in stages
    assert stages[-1] == "DONE"
    assert percents == sorted(percents)
    assert percents[-1] == 100
