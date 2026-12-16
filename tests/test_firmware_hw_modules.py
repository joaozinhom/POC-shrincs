"""Host unit tests and NixOS/MicroPython guardrails for firmware/ Phase 2."""

import ast
import hashlib
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE_DIR = ROOT / "firmware"
FIRMWARE_PY_DIR = FIRMWARE_DIR / "py"

if str(FIRMWARE_PY_DIR) not in sys.path:
    sys.path.insert(0, str(FIRMWARE_PY_DIR))

from shrincs_hw import envelope as hw_env  # noqa: E402
from shrincs_hw import storage as hw_store  # noqa: E402
from shrincs_poc import export as host_export  # noqa: E402


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def test_hw_envelope_matches_host_export_byte_for_byte_all_modes():
    pubkey = bytes(range(48))
    p521_pub = b"\x04" + bytes(i % 256 for i in range(132))
    msg = b"Krux hardware SHRINCS test payload"
    msg_sha = _sha256(msg)

    cases = [
        (
            hw_env.MODE_SHRINCS_STATEFUL,
            hw_env.PURE_SHRINCS_CTX,
            b"\xaa" * 660,
            None,
            None,
        ),
        (
            hw_env.MODE_SHRINCS_STATELESS,
            hw_env.PURE_SHRINCS_CTX,
            b"\xbb" * 5777,
            None,
            None,
        ),
        (
            hw_env.MODE_HYBRID_P521_STATEFUL,
            hw_env.HYBRID_P521_CTX,
            b"\xcc" * 660,
            p521_pub,
            b"\xdd" * 132,
        ),
        (
            hw_env.MODE_HYBRID_P521_STATELESS,
            hw_env.HYBRID_P521_CTX,
            b"\xee" * 5777,
            p521_pub,
            b"\xff" * 132,
        ),
    ]

    for mode, ctx, s_sig, p_pub, p_sig in cases:
        hw_bytes = hw_env.encode_envelope(
            mode, pubkey, ctx, msg_sha, s_sig, p521_pub=p_pub, p521_sig=p_sig
        )
        host_bytes = host_export.encode_envelope(
            host_export.SignatureEnvelope(
                mode=mode,
                pubkey=pubkey,
                p521_pub=p_pub,
                ctx=ctx,
                msg_sha256=msg_sha,
                shrincs_sig=s_sig,
                p521_sig=p_sig,
            )
        )
        assert hw_bytes == host_bytes
        decoded = hw_env.decode_envelope(hw_bytes)
        assert decoded["mode"] == mode
        assert decoded["pubkey"] == pubkey
        assert decoded["p521_pub"] == p_pub
        assert decoded["ctx"] == ctx
        assert decoded["msg_sha256"] == msg_sha
        assert decoded["shrincs_sig"] == s_sig
        assert decoded["p521_sig"] == p_sig


def test_hw_cbor_ur_bytes_roundtrip_and_review_text():
    for size in (0, 5, 23, 24, 255, 256, 660, 5777):
        payload = bytes((i * 37) & 0xFF for i in range(size))
        cbor = hw_env.encode_ur_bytes_cbor(payload)
        assert hw_env.decode_ur_bytes_cbor(cbor) == payload

    short_txt = hw_env.format_review_text(
        b"Hello K210", hw_env.PURE_SHRINCS_CTX, "SHRINCS Message", _sha256
    )
    assert "Hello K210" in short_txt
    assert "Overflow" not in short_txt

    long_txt = hw_env.format_review_text(
        b"A" * 200, hw_env.PURE_SHRINCS_CTX, "SHRINCS Message", _sha256
    )
    assert "Overflow (200B)" in long_txt
    assert "hashes only" in long_txt


def test_ab_ping_pong_store_then_sign_and_corruption_recovery(tmp_path):
    base = str(tmp_path)
    pk = b"\x11" * 48
    other_pk = b"\x22" * 48

    # Restored backup / unknown key starts strictly stateless-only
    assert hw_store.load_state(pk, _sha256, base_dir=base) is None
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (False, 0, -1)

    # Fresh keygen initializes slot 0 with generation 1, ctr 0
    slot0, gen0, ctr0 = hw_store.init_state(pk, _sha256, base_dir=base)
    assert (slot0, gen0, ctr0) == (0, 1, 0)

    # First stateful sign commits ctr=1 to slot 1 BEFORE signing leaf 0
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (True, 0, 1)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (1, 2, 1)

    # Simulate power loss corrupting slot 0 (older slot): slot 1 remains authoritative
    (tmp_path / hw_store.STATE_SLOTS[0]).write_bytes(b"\x00" * 50)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (1, 2, 1)

    # Second stateful sign commits ctr=2 to slot 0 BEFORE signing leaf 1
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (True, 1, 2)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (0, 3, 2)

    # Exhausted at max_leaves=2: must NOT rewrite flash or advance generation
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (False, 2, 2)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (0, 3, 2)

    # Simulate power loss corrupting newest slot 0 -> falls back to intact slot 1
    (tmp_path / hw_store.STATE_SLOTS[0]).write_bytes(b"corrupt")
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (1, 2, 1)

    # Different key never reuses another key's flash state
    assert hw_store.load_state(other_pk, _sha256, base_dir=base) is None
    assert hw_store.reserve_next_leaf(other_pk, 2, _sha256, base_dir=base) == (
        False,
        0,
        -1,
    )


def test_key_backup_plaintext_pack_unpack():
    sk = bytes(range(82))
    p521 = bytes(range(66))
    raw = hw_store.pack_key_backup_plaintext(sk, p521)
    assert len(raw) == 4 + 82 + 66
    assert hw_store.unpack_key_backup_plaintext(raw) == (sk, p521)

    pure_raw = hw_store.pack_key_backup_plaintext(sk, b"")
    assert len(pure_raw) == 4 + 82
    assert hw_store.unpack_key_backup_plaintext(pure_raw) == (sk, b"")

    with pytest.raises(ValueError):
        hw_store.unpack_key_backup_plaintext(b"BAD!" + sk)


def test_firmware_micropython_syntax_and_nixos_portability_guardrails():
    # Every firmware/py/*.py file must avoid f-strings (unsupported in MaixPy MicroPython)
    py_files = list(FIRMWARE_PY_DIR.rglob("*.py"))
    assert len(py_files) >= 5
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            assert not isinstance(
                node, ast.JoinedStr
            ), f"f-string found in MicroPython firmware file {py_file}"

    # Native C binding must feed WDT, guard K210 16-bit SHA-256 block cap, and wipe buffers
    mod_c = (FIRMWARE_DIR / "modshrincs/modshrincs.c").read_text(encoding="utf-8")
    assert "wdt_feed(WDT_DEVICE_0)" in mod_c
    assert "K210_SHA256_MAX_HW_BYTES" in mod_c
    assert "shrincs_memzero" in mod_c
    assert "MP_REGISTER_MODULE(MP_QSTR_shrincs" in mod_c

    # NixOS portability: no /bin/bash shebangs or hardcoded /Users/ paths in shell scripts or Makefiles
    shell_scripts = list((ROOT / "emulator/tests").glob("run_*.sh")) + [
        FIRMWARE_DIR / "build.sh"
    ]
    for sh in shell_scripts:
        text = sh.read_text(encoding="utf-8")
        assert "#!/bin/bash" not in text, f"/bin/bash breaks on NixOS in {sh}"
        assert "/Users/" not in text, f"hardcoded macOS path in {sh}"
        assert text.startswith("#!/usr/bin/env bash\n")

    for mk in (ROOT / "emulator").rglob("Makefile"):
        text = mk.read_text(encoding="utf-8")
        assert "/Users/" not in text, f"hardcoded macOS path in {mk}"
