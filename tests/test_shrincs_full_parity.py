import ctypes
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256, SHA512
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS

ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = ROOT / "src/shrincs_core"


def _resolve_pinned_ref() -> Path:
    env_ref = os.environ.get("SHRINCS_BIP_REF")
    if env_ref:
        return Path(env_ref)
    for cand in (
        ROOT / "vendor/shrincs-bip/impl/shrincs.py",
        ROOT.parent / "shrincs-bip/impl/shrincs.py",
        Path.home() / "shrincs-bip/impl/shrincs.py",
    ):
        if cand.is_file():
            return cand
    return Path.home() / "shrincs-bip/impl/shrincs.py"


PINNED_REF_PATH = _resolve_pinned_ref()
PINNED_REF_SHA256 = "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"


@pytest.fixture(scope="module")
def shrincs_lib(tmp_path_factory):
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    out = tmp_path_factory.mktemp("shrincs-full-core") / f"libshrincs_full{ext}"
    sources = [
        CORE_DIR / "primitives.c",
        CORE_DIR / "sha256_sw.c",
        CORE_DIR / "shrincs.c",
        CORE_DIR / "p521.c",
        CORE_DIR / "kef_raw.c",
    ]
    cmd = [
        "cc",
        "-std=c99",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-dynamiclib" if sys.platform == "darwin" else "-shared",
        "-I",
        str(CORE_DIR),
        *[str(s) for s in sources],
        "-o",
        str(out),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    lib = ctypes.CDLL(str(out))

    lib.shrincs_sw_keygen.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint8,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.shrincs_sw_keygen.restype = ctypes.c_int

    lib.shrincs_pubkey_from_seckey.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.shrincs_pubkey_from_seckey.restype = ctypes.c_int

    lib.shrincs_sw_sign.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.shrincs_sw_sign.restype = ctypes.c_int

    lib.shrincs_sw_verify.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.shrincs_sw_verify.restype = ctypes.c_int

    lib.p521_keygen_from_seed.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.p521_keygen_from_seed.restype = ctypes.c_int

    lib.p521_sign.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.p521_sign.restype = ctypes.c_int

    lib.p521_verify.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
    ]
    lib.p521_verify.restype = ctypes.c_int

    lib.kef_v20_sw_encrypt.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.kef_v20_sw_encrypt.restype = ctypes.c_int

    lib.kef_v20_sw_decrypt.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.kef_v20_sw_decrypt.restype = ctypes.c_int
    return lib


@pytest.fixture(scope="module")
def ref_shrincs():
    if not PINNED_REF_PATH.is_file():
        pytest.skip(f"Pinned reference not present at {PINNED_REF_PATH}")
    source = PINNED_REF_PATH.read_bytes()
    assert hashlib.sha256(source).hexdigest() == PINNED_REF_SHA256
    mod = ModuleType("pinned_shrincs_ref_test")
    sys.modules["pinned_shrincs_ref_test"] = mod
    exec(compile(source, str(PINNED_REF_PATH), "exec"), mod.__dict__)
    return mod


def _c_keygen(lib, seed: bytes, shape: int, depth: int):
    sk = ctypes.create_string_buffer(82)
    pk = ctypes.create_string_buffer(48)
    rc = lib.shrincs_sw_keygen(seed, shape, depth, sk, pk)
    return rc, sk.raw, pk.raw


def _c_sign(lib, msg: bytes, ctx: bytes, sk: bytes, state_ctr, opt_rand=None):
    sig = ctypes.create_string_buffer(5777)
    out_len = ctypes.c_size_t(0)
    use_ctr = 0 if state_ctr is None else 1
    ctr_val = 0 if state_ctr is None else int(state_ctr)
    rc = lib.shrincs_sw_sign(
        msg,
        len(msg),
        ctx,
        len(ctx),
        sk,
        use_ctr,
        ctr_val,
        opt_rand,
        sig,
        5777,
        ctypes.byref(out_len),
    )
    return rc, sig.raw[: out_len.value]


def _c_verify(lib, msg: bytes, sig: bytes, ctx: bytes, pk: bytes):
    return lib.shrincs_sw_verify(msg, len(msg), sig, len(sig), ctx, len(ctx), pk)


@pytest.mark.parametrize("shape,depth", [(1, 2), (0, 3)])
def test_c_keygen_and_stateful_sign_match_pinned_reference_byte_for_byte(
    shrincs_lib, ref_shrincs, shape, depth
):
    seed = bytes(range(48))
    ref_sk, ref_pk = ref_shrincs.shrincs_keygen(seed, bytes([shape, depth]))

    rc, c_sk, c_pk = _c_keygen(shrincs_lib, seed, shape, depth)
    assert rc == 0
    assert c_sk == ref_sk
    assert c_pk == ref_pk

    pk_extracted = ctypes.create_string_buffer(48)
    assert shrincs_lib.shrincs_pubkey_from_seckey(c_sk, pk_extracted) == 0
    assert pk_extracted.raw == ref_pk

    ctx = b"krux-shrincs-message-v1"
    msg = b"exact byte parity test between C core and pinned shrincs.py"

    for ctr in (0, 1, 2, 3):
        ref_sig = ref_shrincs.shrincs_sign(msg, ctx, ref_sk, ctr, None)
        rc, c_sig = _c_sign(shrincs_lib, msg, ctx, c_sk, ctr, None)
        assert rc == 0
        assert c_sig == ref_sig
        assert ref_shrincs.shrincs_verify(msg, c_sig, ctx, ref_pk) is True
        assert _c_verify(shrincs_lib, msg, c_sig, ctx, c_pk) == 1

    # Tampered message, context, and signature byte must fail in both
    rc, valid_sig = _c_sign(shrincs_lib, msg, ctx, c_sk, 0, None)
    assert rc == 0
    assert _c_verify(shrincs_lib, msg + b"!", valid_sig, ctx, c_pk) == 0
    assert _c_verify(shrincs_lib, msg, valid_sig, b"wrong-ctx", c_pk) == 0
    bad_sig = bytearray(valid_sig)
    bad_sig[-1] ^= 0x01
    assert _c_verify(shrincs_lib, msg, bytes(bad_sig), ctx, c_pk) == 0


def test_c_bxmss_depth8_poc_profile_stateful_660b_and_stateless_5777b_parity(
    shrincs_lib, ref_shrincs
):
    seed = hashlib.sha512(b"krux-k210-poc-bxmss8-seed").digest()[:48]
    rc, c_sk, c_pk = _c_keygen(shrincs_lib, seed, 1, 8)
    assert rc == 0

    ctx = b"krux-shrincs-message-v1"
    msg = b"hello k210 bxmss depth 8"

    # Stateful leaf 0 and last leaf 255 -> exact 660 bytes, verified by pinned reference!
    for ctr in (0, 255):
        rc, sig = _c_sign(shrincs_lib, msg, ctx, c_sk, ctr, None)
        assert rc == 0
        assert len(sig) == 660
        assert _c_verify(shrincs_lib, msg, sig, ctx, c_pk) == 1
        assert ref_shrincs.shrincs_verify(msg, sig, ctx, c_pk) is True

    # Leaf 256 (exhausted) -> automatic stateless fallback (5,777 bytes)
    rc, sl_sig = _c_sign(shrincs_lib, msg, ctx, c_sk, 256, None)
    assert rc == 0
    assert len(sl_sig) == 5777
    assert sl_sig[0] == 255
    assert _c_verify(shrincs_lib, msg, sl_sig, ctx, c_pk) == 1
    assert ref_shrincs.shrincs_verify(msg, sl_sig, ctx, c_pk) is True

    # Stateless explicit None with deterministic opt_rand=None matches leaf 256 fallback identically
    rc, sl_sig_none = _c_sign(shrincs_lib, msg, ctx, c_sk, None, None)
    assert rc == 0
    assert sl_sig_none == sl_sig

    # Hedged stateless signing (opt_rand != None) differs from deterministic and verifies in ref
    opt_rand = bytes(range(16, 32))
    rc, sl_hedged = _c_sign(shrincs_lib, msg, ctx, c_sk, None, opt_rand)
    assert rc == 0
    assert len(sl_hedged) == 5777
    assert sl_hedged != sl_sig
    assert ref_shrincs.shrincs_verify(msg, sl_hedged, ctx, c_pk) is True
    assert _c_verify(shrincs_lib, msg, sl_hedged, ctx, c_pk) == 1


def test_c_sl_top_tree_cache_matches_uncached_and_rejects_tampered_root(
    shrincs_lib, ref_shrincs
):
    class _HashBackendC(ctypes.Structure):
        _fields_ = [
            ("user_ctx", ctypes.c_void_p),
            ("hash_one_shot", ctypes.c_void_p),
            ("hash_chunks", ctypes.c_void_p),
        ]

    class _Bxmss8CacheC(ctypes.Structure):
        _fields_ = [
            ("valid", ctypes.c_uint8),
            ("pk_seed", ctypes.c_uint8 * 16),
            ("sf_root", ctypes.c_uint8 * 16),
            ("nodes", ctypes.c_uint8 * (511 * 16)),
        ]

    class _SlTopCacheC(ctypes.Structure):
        _fields_ = [
            ("valid", ctypes.c_uint8),
            ("pk_seed", ctypes.c_uint8 * 16),
            ("sl_root", ctypes.c_uint8 * 16),
            ("nodes", ctypes.c_uint8 * (1023 * 16)),
        ]

    shrincs_lib.shrincs_hash_backend_sw_init.argtypes = [ctypes.POINTER(_HashBackendC)]
    shrincs_lib.shrincs_hash_backend_sw_init.restype = None
    shrincs_lib.shrincs_keygen.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.c_uint8,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(_Bxmss8CacheC),
        ctypes.POINTER(_SlTopCacheC),
    ]
    shrincs_lib.shrincs_keygen.restype = ctypes.c_int
    shrincs_lib.shrincs_build_sl_top_cache.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.POINTER(_SlTopCacheC),
    ]
    shrincs_lib.shrincs_build_sl_top_cache.restype = ctypes.c_int
    shrincs_lib.shrincs_sign.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.POINTER(_Bxmss8CacheC),
        ctypes.POINTER(_SlTopCacheC),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    shrincs_lib.shrincs_sign.restype = ctypes.c_int

    be = _HashBackendC()
    shrincs_lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
    seed = hashlib.sha512(b"krux-sl-top-cache-test-seed").digest()[:48]
    sk = ctypes.create_string_buffer(82)
    pk = ctypes.create_string_buffer(48)
    sf_cache = _Bxmss8CacheC()
    sl_cache = _SlTopCacheC()

    rc = shrincs_lib.shrincs_keygen(
        ctypes.byref(be),
        seed,
        1,
        8,
        sk,
        pk,
        ctypes.byref(sf_cache),
        ctypes.byref(sl_cache),
    )
    assert rc == 0
    assert sf_cache.valid == 1
    assert sl_cache.valid == 1
    assert bytes(sl_cache.nodes)[:16] == pk.raw[16:32]

    # Recovery rebuild from seckey matches keygen's Layer-4 top-tree cache byte-for-byte
    rebuilt = _SlTopCacheC()
    assert (
        shrincs_lib.shrincs_build_sl_top_cache(
            ctypes.byref(be), sk.raw, ctypes.byref(rebuilt)
        )
        == 0
    )
    assert rebuilt.valid == 1
    assert bytes(rebuilt.nodes) == bytes(sl_cache.nodes)

    # Corrupted sl_root inside seckey must be rejected by build_sl_top_cache
    bad_sk = bytearray(sk.raw)
    bad_sk[48] ^= 0xFF
    bad_cache = _SlTopCacheC()
    assert (
        shrincs_lib.shrincs_build_sl_top_cache(
            ctypes.byref(be), bytes(bad_sk), ctypes.byref(bad_cache)
        )
        != 0
    )
    assert bad_cache.valid == 0

    ctx = b"krux-shrincs-message-v1"
    msg = b"stateless top-tree cache byte parity check"
    for opt_rand in (None, bytes(range(16, 32))):
        rc_u, sig_uncached = _c_sign(shrincs_lib, msg, ctx, sk.raw, None, opt_rand)
        assert rc_u == 0
        sig_buf = ctypes.create_string_buffer(5777)
        sig_len = ctypes.c_size_t(0)
        rc_c = shrincs_lib.shrincs_sign(
            ctypes.byref(be),
            msg,
            len(msg),
            ctx,
            len(ctx),
            sk.raw,
            0,
            0,
            opt_rand,
            None,
            ctypes.byref(rebuilt),
            sig_buf,
            5777,
            ctypes.byref(sig_len),
        )
        assert rc_c == 0
        assert sig_buf.raw[: sig_len.value] == sig_uncached
        assert (
            ref_shrincs.shrincs_verify(msg, sig_buf.raw[: sig_len.value], ctx, pk.raw)
            is True
        )

    # Tampered root in cache must be ignored (safe fallback to recomputation)
    tampered = _SlTopCacheC()
    ctypes.memmove(
        ctypes.byref(tampered), ctypes.byref(sl_cache), ctypes.sizeof(_SlTopCacheC)
    )
    tampered.nodes[0] ^= 0x01
    sig_buf = ctypes.create_string_buffer(5777)
    sig_len = ctypes.c_size_t(0)
    rc_fb = shrincs_lib.shrincs_sign(
        ctypes.byref(be),
        msg,
        len(msg),
        ctx,
        len(ctx),
        sk.raw,
        0,
        0,
        None,
        None,
        ctypes.byref(tampered),
        sig_buf,
        5777,
        ctypes.byref(sig_len),
    )
    assert rc_fb == 0
    assert _c_verify(shrincs_lib, msg, sig_buf.raw[: sig_len.value], ctx, pk.raw) == 1


def test_c_shrincs_rejects_depth_zero_and_oversized_context(shrincs_lib):
    seed = bytes(range(48))
    rc, _, _ = _c_keygen(shrincs_lib, seed, 1, 0)
    assert rc == -2
    rc, _, _ = _c_keygen(shrincs_lib, seed, 0, 0)
    assert rc == -2
    rc, _, _ = _c_keygen(shrincs_lib, seed, 2, 8)
    assert rc == -2

    rc, sk, _ = _c_keygen(shrincs_lib, seed, 1, 2)
    assert rc == 0
    rc, _ = _c_sign(shrincs_lib, b"hi", b"x" * 256, sk, 0, None)
    assert rc == -3


def test_p521_c_module_interoperates_both_ways_with_pycryptodome(shrincs_lib):
    seed = bytes(range(48))
    priv = ctypes.create_string_buffer(66)
    pub = ctypes.create_string_buffer(133)
    assert shrincs_lib.p521_keygen_from_seed(seed, priv, pub) == 0
    assert pub.raw[0] == 0x04

    d_int = int.from_bytes(priv.raw, "big")
    qx = int.from_bytes(pub.raw[1:67], "big")
    qy = int.from_bytes(pub.raw[67:133], "big")

    # Cross-check keypair against PyCryptodome P-521
    py_key = ECC.construct(curve="P-521", d=d_int)
    assert int(py_key.pointQ.x) == qx
    assert int(py_key.pointQ.y) == qy

    msg = b"SHRINCS + P-521 Tripwire PSBT-like test payload"
    c_sig = ctypes.create_string_buffer(132)
    assert shrincs_lib.p521_sign(priv.raw, msg, len(msg), c_sig) == 0

    # C signs -> both C and PyCryptodome verify; matches RFC 6979 deterministic output!
    assert shrincs_lib.p521_verify(pub.raw, msg, len(msg), c_sig.raw) == 1
    verifier = DSS.new(py_key.public_key(), "fips-186-3")
    verifier.verify(SHA512.new(msg), c_sig.raw)

    det_signer = DSS.new(py_key, "deterministic-rfc6979")
    py_sig = det_signer.sign(SHA512.new(msg))
    assert c_sig.raw == py_sig
    assert shrincs_lib.p521_verify(pub.raw, msg, len(msg), py_sig) == 1

    # Tampering must fail
    assert shrincs_lib.p521_verify(pub.raw, msg + b"x", len(msg) + 1, c_sig.raw) == 0
    bad_sig = bytearray(c_sig.raw)
    bad_sig[0] ^= 0x01
    assert shrincs_lib.p521_verify(pub.raw, msg, len(msg), bytes(bad_sig)) == 0


def test_kef_v20_c_module_matches_krux_pbkdf2_aes256_gcm_byte_for_byte(shrincs_lib):
    password = b"poc-test-pin-1234"
    salt = b"krux-shrincs-kef-salt"
    iterations = 1000
    iv = bytes(range(1, 13))
    plaintext = bytes(range(82))  # 82-byte SHRINCS secret key

    # Independent PyCryptodome reference matching Krux kef.py v20
    key = PBKDF2(
        password,
        salt,
        dkLen=32,
        count=iterations,
        hmac_hash_module=SHA256,
    )
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=4)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    expected_payload = iv + ct + tag

    out_buf = ctypes.create_string_buffer(256)
    out_len = ctypes.c_size_t(0)
    assert (
        shrincs_lib.kef_v20_sw_encrypt(
            password,
            len(password),
            salt,
            len(salt),
            iterations,
            iv,
            plaintext,
            len(plaintext),
            out_buf,
            256,
            ctypes.byref(out_len),
        )
        == 0
    )
    c_payload = out_buf.raw[: out_len.value]
    assert c_payload == expected_payload

    dec_buf = ctypes.create_string_buffer(256)
    dec_len = ctypes.c_size_t(0)
    assert (
        shrincs_lib.kef_v20_sw_decrypt(
            password,
            len(password),
            salt,
            len(salt),
            iterations,
            c_payload,
            len(c_payload),
            dec_buf,
            256,
            ctypes.byref(dec_len),
        )
        == 0
    )
    assert dec_buf.raw[: dec_len.value] == plaintext

    # Tampered tag and wrong password must return -2
    bad_payload = bytearray(c_payload)
    bad_payload[-1] ^= 0x80
    assert (
        shrincs_lib.kef_v20_sw_decrypt(
            password,
            len(password),
            salt,
            len(salt),
            iterations,
            bytes(bad_payload),
            len(bad_payload),
            dec_buf,
            256,
            ctypes.byref(dec_len),
        )
        == -2
    )
    assert (
        shrincs_lib.kef_v20_sw_decrypt(
            b"wrong-pin",
            9,
            salt,
            len(salt),
            iterations,
            c_payload,
            len(c_payload),
            dec_buf,
            256,
            ctypes.byref(dec_len),
        )
        == -2
    )


def test_c_pruned_top1_keygen_sign_and_detection_verify_against_upstream(
    shrincs_lib, ref_shrincs
):
    class _HashBackendC(ctypes.Structure):
        _fields_ = [
            ("user_ctx", ctypes.c_void_p),
            ("hash_one_shot", ctypes.c_void_p),
            ("hash_chunks", ctypes.c_void_p),
        ]

    shrincs_lib.shrincs_hash_backend_sw_init.argtypes = [ctypes.POINTER(_HashBackendC)]
    shrincs_lib.shrincs_hash_backend_sw_init.restype = None
    shrincs_lib.shrincs_keygen_exp_pruned_top1.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.c_uint8,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_void_p,
    ]
    shrincs_lib.shrincs_keygen_exp_pruned_top1.restype = ctypes.c_int
    shrincs_lib.shrincs_is_exp_pruned_top1.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
    ]
    shrincs_lib.shrincs_is_exp_pruned_top1.restype = ctypes.c_int
    shrincs_lib.shrincs_sign_exp_pruned_top1.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    shrincs_lib.shrincs_sign_exp_pruned_top1.restype = ctypes.c_int

    be = _HashBackendC()
    shrincs_lib.shrincs_hash_backend_sw_init(ctypes.byref(be))

    seed = hashlib.sha512(b"krux-shrincs-pruned-top1-parity").digest()[:48]
    # Standard key must NOT be detected as pruned_top1
    rc_std, std_sk, std_pk = _c_keygen(shrincs_lib, seed, 1, 8)
    assert rc_std == 0
    assert shrincs_lib.shrincs_is_exp_pruned_top1(ctypes.byref(be), std_sk) == 0

    # Pruned Top-1 keygen -> different sl_root, same sf_root, detected as pruned_top1
    pruned_sk = ctypes.create_string_buffer(82)
    pruned_pk = ctypes.create_string_buffer(48)
    rc_p = shrincs_lib.shrincs_keygen_exp_pruned_top1(
        ctypes.byref(be), seed, 1, 8, pruned_sk, pruned_pk, None
    )
    assert rc_p == 0
    assert pruned_pk.raw[:16] == std_pk[:16]  # same pk_seed
    assert pruned_pk.raw[16:32] != std_pk[16:32]  # pruned sl_root differs
    assert pruned_pk.raw[32:48] == std_pk[32:48]  # same sf_root
    assert shrincs_lib.shrincs_is_exp_pruned_top1(ctypes.byref(be), pruned_sk.raw) == 1

    # Stateless sign with prune_top1 -> verifies against unmodified C and upstream Python
    msg = b"pruned top-1 stateless verification test"
    ctx = b"krux-shrincs-message-v1"
    sig_buf = ctypes.create_string_buffer(5777)
    sig_len = ctypes.c_size_t(0)
    trials = ctypes.c_uint32(0)
    rc_sl = shrincs_lib.shrincs_sign_exp_pruned_top1(
        ctypes.byref(be),
        msg,
        len(msg),
        ctx,
        len(ctx),
        pruned_sk.raw,
        0,
        0,
        None,
        None,
        sig_buf,
        5777,
        ctypes.byref(sig_len),
        ctypes.byref(trials),
    )
    assert rc_sl == 0
    assert sig_len.value == 5777
    assert trials.value >= 1
    sl_sig = sig_buf.raw[: sig_len.value]
    assert sl_sig[0] == 255
    assert _c_verify(shrincs_lib, msg, sl_sig, ctx, pruned_pk.raw) == 1
    assert ref_shrincs.shrincs_verify(msg, sl_sig, ctx, pruned_pk.raw) is True

    # Stateful leaf 0 under pruned_top1 key -> verifies against unmodified C and upstream Python
    rc_sf = shrincs_lib.shrincs_sign_exp_pruned_top1(
        ctypes.byref(be),
        msg,
        len(msg),
        ctx,
        len(ctx),
        pruned_sk.raw,
        1,
        0,
        None,
        None,
        sig_buf,
        5777,
        ctypes.byref(sig_len),
        ctypes.byref(trials),
    )
    assert rc_sf == 0
    assert sig_len.value == 660
    sf_sig = sig_buf.raw[: sig_len.value]
    assert _c_verify(shrincs_lib, msg, sf_sig, ctx, pruned_pk.raw) == 1
    assert ref_shrincs.shrincs_verify(msg, sf_sig, ctx, pruned_pk.raw) is True


def test_c_uxmss_depth_above_64_matches_pinned_reference_without_shift_ub(
    shrincs_lib, ref_shrincs
):
    seed = hashlib.sha512(b"krux-uxmss-depth65-shift-ub").digest()[:48]
    shape, depth = 0, 65
    ref_sk, ref_pk = ref_shrincs.shrincs_keygen(seed, bytes([shape, depth]))
    rc, c_sk, c_pk = _c_keygen(shrincs_lib, seed, shape, depth)
    assert rc == 0
    assert c_sk == ref_sk
    assert c_pk == ref_pk

    ctx = b"krux-shrincs-message-v1"
    msg = b"uxmss leaf_depth 65 (level=64 shift regression)"
    # ctr=64 selects leaf_index=1 at leaf_height=190 (leaf_depth=65), hitting level=64
    ref_sig = ref_shrincs.shrincs_sign(msg, ctx, ref_sk, 64, None)
    rc, c_sig = _c_sign(shrincs_lib, msg, ctx, c_sk, 64, None)
    assert rc == 0
    assert c_sig == ref_sig
    assert ref_shrincs.shrincs_verify(msg, c_sig, ctx, ref_pk) is True
    assert _c_verify(shrincs_lib, msg, c_sig, ctx, c_pk) == 1


def test_c_hkdf_and_kef_reject_null_and_size_overflow(shrincs_lib):
    class _HashBackendC(ctypes.Structure):
        _fields_ = [
            ("user_ctx", ctypes.c_void_p),
            ("hash_one_shot", ctypes.c_void_p),
            ("hash_chunks", ctypes.c_void_p),
        ]

    shrincs_lib.shrincs_hash_backend_sw_init.argtypes = [ctypes.POINTER(_HashBackendC)]
    shrincs_lib.shrincs_hash_backend_sw_init.restype = None
    shrincs_lib.shrincs_hkdf_sha256.argtypes = [
        ctypes.POINTER(_HashBackendC),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    shrincs_lib.shrincs_hkdf_sha256.restype = ctypes.c_int
    shrincs_lib.kef_aes256_gcm_sw.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    shrincs_lib.kef_aes256_gcm_sw.restype = ctypes.c_int

    be = _HashBackendC()
    shrincs_lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
    okm = ctypes.create_string_buffer(48)
    assert (
        shrincs_lib.shrincs_hkdf_sha256(
            ctypes.byref(be), None, 0, b"ikm", 3, None, 4, okm, 48
        )
        == -1
    )
    assert (
        shrincs_lib.shrincs_hkdf_sha256(
            ctypes.byref(be), None, 4, b"ikm", 3, None, 0, okm, 48
        )
        == -1
    )
    assert (
        shrincs_lib.shrincs_hkdf_sha256(
            ctypes.byref(be), None, 0, None, 3, None, 0, okm, 48
        )
        == -1
    )

    tag = ctypes.create_string_buffer(16)
    assert (
        shrincs_lib.kef_aes256_gcm_sw(None, 0, None, bytes(12), b"abc", 3, okm, tag)
        == -1
    )

    out_len = ctypes.c_size_t(0)
    size_max = (1 << (ctypes.sizeof(ctypes.c_size_t) * 8)) - 1
    assert (
        shrincs_lib.kef_v20_sw_encrypt(
            b"pw",
            2,
            b"s",
            1,
            1,
            bytes(12),
            b"a",
            size_max,
            okm,
            48,
            ctypes.byref(out_len),
        )
        == -1
    )
