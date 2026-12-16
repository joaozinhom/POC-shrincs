import hashlib
import os
from pathlib import Path
import sys
from types import ModuleType

import pytest

from shrincs_poc.device_bridge import (
    K210EmulatorBridge,
    NativeCBridge,
    POC_FXMSS_DEPTH,
    POC_FXMSS_SHAPE_BALANCED,
)


def _resolve_pinned_ref() -> Path:
    env_ref = os.environ.get("SHRINCS_BIP_REF")
    if env_ref:
        return Path(env_ref)
    root = Path(__file__).resolve().parents[1]
    for cand in (
        root / "vendor/shrincs-bip/impl/shrincs.py",
        root.parent / "shrincs-bip/impl/shrincs.py",
        Path.home() / "shrincs-bip/impl/shrincs.py",
    ):
        if cand.is_file():
            return cand
    return Path.home() / "shrincs-bip/impl/shrincs.py"


PINNED_REF_PATH = _resolve_pinned_ref()
PINNED_REF_SHA256 = "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"


@pytest.fixture(scope="module")
def ref_shrincs():
    if not PINNED_REF_PATH.is_file():
        pytest.skip(f"Pinned reference not present at {PINNED_REF_PATH}")
    source = PINNED_REF_PATH.read_bytes()
    assert hashlib.sha256(source).hexdigest() == PINNED_REF_SHA256
    mod = ModuleType("pinned_shrincs_ref_emu_test")
    sys.modules["pinned_shrincs_ref_emu_test"] = mod
    exec(compile(source, str(PINNED_REF_PATH), "exec"), mod.__dict__)
    return mod


def test_k210_renode_emulator_matches_native_c_and_pinned_ref_byte_for_byte(
    tmp_path, ref_shrincs
):
    state_sector = tmp_path / "k210_state_sector.bin"
    emu = K210EmulatorBridge(state_sector_path=state_sector)
    native = NativeCBridge()

    # 1. Multi-frame camera HKDF seed derivation on K210Sha256
    frames = [
        hashlib.sha256(b"frame-1-camera-entropy").digest(),
        hashlib.sha256(b"frame-2-camera-entropy").digest(),
    ]
    emu_seed = emu.derive_seed_hkdf(frames)
    nat_seed = native.derive_seed_hkdf(frames)
    assert emu_seed.seed == nat_seed.seed
    assert len(emu_seed.seed) == 48
    assert emu_seed.minstret > 0
    assert "compressions=" in emu_seed.sha256_stats

    # 2. Keygen BXMSS depth 8 on K210 RV64 (initializes flash state counter = 0)
    emu_kg = emu.keygen(emu_seed.seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH)
    nat_kg = native.keygen(emu_seed.seed, POC_FXMSS_SHAPE_BALANCED, POC_FXMSS_DEPTH)
    assert emu_kg.seckey == nat_kg.seckey
    assert emu_kg.pubkey == nat_kg.pubkey
    assert emu_kg.p521_priv == nat_kg.p521_priv
    assert emu_kg.p521_pub == nat_kg.p521_pub
    assert emu_kg.fingerprint == nat_kg.fingerprint
    assert emu_kg.bxmss8_cache is not None
    assert nat_kg.bxmss8_cache == emu_kg.bxmss8_cache
    assert emu_kg.minstret > 0

    # 2b. Pubkey derivation RPCs (SHRINCS + P-521) on K210 RV64 match host C
    emu_sh_pk = emu.derive_shrincs_pubkey(emu_kg.seckey)
    nat_sh_pk = native.derive_shrincs_pubkey(nat_kg.seckey)
    assert emu_sh_pk.pubkey == nat_sh_pk.pubkey == emu_kg.pubkey
    assert emu_sh_pk.fingerprint == nat_sh_pk.fingerprint

    emu_p5_pk = emu.derive_p521_pubkey(emu_kg.p521_priv)
    nat_p5_pk = native.derive_p521_pubkey(nat_kg.p521_priv)
    assert emu_p5_pk.pubkey == nat_p5_pk.pubkey == emu_kg.p521_pub
    assert emu_p5_pk.fingerprint == nat_p5_pk.fingerprint

    # 3. Stateful Store-then-Sign #0 and #1 on K210 SPI3 W25Q128 flash + K210Sha256
    msg = b"exact K210 RV64 circuit execution test"
    ctx = b"krux-shrincs-message-v1"
    s0 = emu.sign_shrincs(
        emu_kg.seckey,
        msg,
        ctx=ctx,
        use_stateful=True,
        use_flash_store_then_sign=True,
        bxmss8_cache=emu_kg.bxmss8_cache,
    )
    assert s0.was_stateful is True
    assert s0.self_verified is True
    assert s0.used_leaf_ctr == 0
    assert s0.new_flash_ctr == 1
    assert len(s0.shrincs_sig) == 660
    assert ref_shrincs.shrincs_verify(msg, s0.shrincs_sig, ctx, emu_kg.pubkey) is True

    # Second call reads flash counter = 1, commits 2 BEFORE signing!
    s1 = emu.sign_shrincs(
        emu_kg.seckey,
        msg,
        ctx=ctx,
        use_stateful=True,
        use_flash_store_then_sign=True,
        bxmss8_cache=emu_kg.bxmss8_cache,
    )
    assert s1.was_stateful is True
    assert s1.used_leaf_ctr == 1
    assert s1.new_flash_ctr == 2
    assert s1.shrincs_sig != s0.shrincs_sig
    assert ref_shrincs.shrincs_verify(msg, s1.shrincs_sig, ctx, emu_kg.pubkey) is True

    # Compare byte-for-byte with host native C core!
    nat_s0 = native.sign_shrincs(
        nat_kg.seckey,
        msg,
        ctx=ctx,
        use_stateful=True,
        use_flash_store_then_sign=False,
        state_ctr=0,
    )
    assert s0.shrincs_sig == nat_s0.shrincs_sig

    # 4. Verify stateful on K210 RV64
    v_ok = emu.verify_shrincs(emu_kg.pubkey, msg, s0.shrincs_sig, ctx=ctx)
    assert v_ok.valid is True
    v_bad = emu.verify_shrincs(emu_kg.pubkey, msg + b"!", s0.shrincs_sig, ctx=ctx)
    assert v_bad.valid is False

    # 4b. Stateless SLH-DSA (5,777 B) sign + verify on K210 RV64 matches pinned ref + host C
    sl_sig = emu.sign_shrincs(
        emu_kg.seckey,
        msg,
        ctx=ctx,
        use_stateful=False,
        use_flash_store_then_sign=False,
    )
    assert sl_sig.was_stateful is False
    assert sl_sig.self_verified is True
    assert len(sl_sig.shrincs_sig) == 5777
    assert sl_sig.shrincs_sig[0] == 255
    assert (
        ref_shrincs.shrincs_verify(msg, sl_sig.shrincs_sig, ctx, emu_kg.pubkey) is True
    )
    nat_sl = native.sign_shrincs(
        nat_kg.seckey,
        msg,
        ctx=ctx,
        use_stateful=False,
        use_flash_store_then_sign=False,
    )
    assert sl_sig.shrincs_sig == nat_sl.shrincs_sig
    assert (
        emu.verify_shrincs(emu_kg.pubkey, msg, sl_sig.shrincs_sig, ctx=ctx).valid
        is True
    )

    # 5. Hybrid SHRINCS + P-521 (PSBT-like) on K210 RV64 (uses leaf 2 -> commits 3)
    hyb_msg = b"PSBT-like hybrid test payload for SHRINCS + P-521"
    hyb_ctx = b"krux-shrincs-p521-psbt-v1"
    h_sig = emu.sign_hybrid_p521(
        emu_kg.seckey,
        emu_kg.p521_priv,
        emu_kg.p521_pub,
        hyb_msg,
        ctx=hyb_ctx,
        use_stateful=True,
        use_flash_store_then_sign=True,
        bxmss8_cache=emu_kg.bxmss8_cache,
    )
    assert h_sig.was_stateful is True
    assert h_sig.used_leaf_ctr == 2
    assert h_sig.new_flash_ctr == 3
    assert h_sig.p521_sig is not None and len(h_sig.p521_sig) == 132

    nat_h = native.sign_hybrid_p521(
        nat_kg.seckey,
        nat_kg.p521_priv,
        nat_kg.p521_pub,
        hyb_msg,
        ctx=hyb_ctx,
        use_stateful=True,
        use_flash_store_then_sign=False,
        state_ctr=2,
    )
    assert h_sig.shrincs_sig == nat_h.shrincs_sig
    assert h_sig.p521_sig == nat_h.p521_sig

    hv = emu.verify_hybrid_p521(
        emu_kg.pubkey,
        emu_kg.p521_pub,
        hyb_msg,
        h_sig.shrincs_sig,
        h_sig.p521_sig,
        ctx=hyb_ctx,
    )
    assert hv.valid is True and hv.shrincs_valid is True and hv.p521_valid is True

    # 6. KEF v20 encrypt/decrypt using K210Aes + K210Sha256 hardware peripherals!
    key_blob = emu_kg.seckey + emu_kg.p521_priv  # 82 + 66 = 148 bytes raw
    pw = b"krux-poc-pin"
    salt = b"shrincs-salt"
    iv = bytes(range(10, 22))
    emu_enc = emu.kef_encrypt(key_blob, pw, salt, iv, iterations=100)
    nat_enc = native.kef_encrypt(key_blob, pw, salt, iv, iterations=100)
    assert emu_enc.data == nat_enc.data
    assert emu_enc.fingerprint == nat_enc.fingerprint
    assert "ops=1" in emu_enc.aes_stats

    emu_dec = emu.kef_decrypt(emu_enc.data, pw, salt, iterations=100)
    assert emu_dec.data == key_blob
    assert emu_dec.fingerprint == emu_enc.fingerprint
    with pytest.raises(ValueError, match="tag mismatch"):
        emu.kef_decrypt(emu_enc.data, b"wrong-pin", salt, iterations=100)


def test_k210_rpc_rejects_malformed_oob_payload_and_supports_pure_shrincs_flash_init(
    tmp_path,
):
    import struct
    from shrincs_poc.device_bridge import OP_KEF_ENCRYPT, OP_SIGN_SHRINCS

    state_sector = tmp_path / "k210_sec_state.bin"
    emu = K210EmulatorBridge(state_sector_path=state_sector)

    # 1. Malformed OP_SIGN_SHRINCS with integer-overflow ctx_len must return status=-1 without trapping
    bad_sign_payload = (
        b"\x00" * 82
        + struct.pack("<Q", 0)
        + b"\x00" * 16
        + struct.pack("<II", 0xFFFFFF00, 32)
        + b"\x00" * (66 + 133)
    )
    status, _, _, _, _, _ = emu._call_rpc(
        OP_SIGN_SHRINCS, bad_sign_payload, resp_dump_bytes=256, virtual_run="00:00:01"
    )
    assert status == -1

    # 2. Malformed OP_KEF_ENCRYPT with overflowing lengths must return status=-1 without trapping
    bad_kef_payload = struct.pack("<IIII", 10, 0xFFFFFFF0, 16, 16) + b"\x00" * 12
    status, _, _, _, _, _ = emu._call_rpc(
        OP_KEF_ENCRYPT, bad_kef_payload, resp_dump_bytes=256, virtual_run="00:00:01"
    )
    assert status == -1

    # 3. Pure SHRINCS keygen with init_flash=True initializes SPI3 flash state sector
    seed = bytes(range(48))
    kg = emu.keygen_shrincs_only(
        seed, tree_shape=POC_FXMSS_SHAPE_BALANCED, tree_depth=1, init_flash=True
    )
    assert kg.p521_priv == b""
    assert len(kg.pubkey) == 48

    s0 = emu.sign_shrincs(
        kg.seckey,
        b"pure-shrincs-flash-init-msg",
        use_stateful=True,
        use_flash_store_then_sign=True,
    )
    assert s0.was_stateful is True
    assert s0.used_leaf_ctr == 0
    assert s0.new_flash_ctr == 1
    assert s0.self_verified is True
