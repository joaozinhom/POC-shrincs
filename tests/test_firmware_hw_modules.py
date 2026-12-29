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

    # Second stateful sign commits ctr=2 to slot 0 BEFORE signing leaf 1
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (True, 1, 2)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (0, 3, 2)

    # Exhausted at max_leaves=2: must NOT rewrite flash or advance generation
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (False, 2, 2)
    assert hw_store.load_state(pk, _sha256, base_dir=base) == (0, 3, 2)

    # Any corrupted slot is compromised state: never fall back to the older slot
    # (that would reuse an already-signed WOTS+C leaf). Stateless-only instead.
    (tmp_path / hw_store.STATE_SLOTS[0]).write_bytes(b"corrupt")
    assert hw_store.load_state(pk, _sha256, base_dir=base) is None
    assert hw_store.reserve_next_leaf(pk, 2, _sha256, base_dir=base) == (
        False,
        0,
        -1,
    )

    # Different key never reuses another key's flash state
    assert hw_store.load_state(other_pk, _sha256, base_dir=base) is None
    assert hw_store.reserve_next_leaf(other_pk, 2, _sha256, base_dir=base) == (
        False,
        0,
        -1,
    )


def test_corrupted_older_slot_also_forces_stateless(tmp_path):
    base = str(tmp_path)
    pk = b"\x33" * 48
    hw_store.init_state(pk, _sha256, base_dir=base)
    assert hw_store.reserve_next_leaf(pk, 4, _sha256, base_dir=base) == (True, 0, 1)
    (tmp_path / hw_store.STATE_SLOTS[0]).write_bytes(b"\x00" * 50)
    assert hw_store.load_state(pk, _sha256, base_dir=base) is None

    # A freshly generated key recovers from a corrupted slot with a clean state
    hw_store.init_state(pk, _sha256, base_dir=base)
    state = hw_store.load_state(pk, _sha256, base_dir=base)
    assert state is not None and state[2] == 0


def test_write_slot_read_back_verify_blocks_signature(tmp_path, monkeypatch):
    base = str(tmp_path)
    pk = b"\x44" * 48
    hw_store.init_state(pk, _sha256, base_dir=base)

    # Simulate a flash page error: stored bytes differ from what was written.
    monkeypatch.setattr(
        hw_store,
        "_read_back",
        lambda path: b"\x00" * hw_store.STATE_RECORD_LEN,
    )
    with pytest.raises(OSError):
        hw_store.reserve_next_leaf(pk, 4, _sha256, base_dir=base)


def test_build_ceiling_matches_kboot_and_kdf_and_error_raise():
    build = (FIRMWARE_DIR / "build.sh").read_text(encoding="utf-8")
    assert "KBOOT_SLOT_MAX_BYTES=3145728" in build
    assert "0x310000" not in build

    mod_c = (FIRMWARE_DIR / "modshrincs/modshrincs.c").read_text(encoding="utf-8")
    assert "mp_raise_msg_varg" not in mod_c
    assert "nlr_raise(mp_obj_new_exception_msg_varg(" in mod_c

    assert hw_store.KEF_DEFAULT_ITERATIONS == 100000


def _hkdf(ikm, salt=b"", info=b"", out_len=48):
    import hmac

    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < out_len:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:out_len]


def test_backup_iv_uses_real_entropy_counter_and_fails_loudly(tmp_path):
    base = str(tmp_path)
    sk = bytes(range(82))
    ent = b"\xa5" * 32

    # Monotonic backup counter persists across calls
    assert hw_store.next_backup_counter(base_dir=base) == 1
    assert hw_store.next_backup_counter(base_dir=base) == 2

    iv = hw_store.derive_iv12(ent, sk, 2, 1234, _hkdf)
    assert len(iv) == 12
    assert iv == hw_store.derive_iv12(ent, sk, 2, 1234, _hkdf)
    # Every input changes the IV
    assert iv != hw_store.derive_iv12(b"\x5a" * 32, sk, 2, 1234, _hkdf)
    assert iv != hw_store.derive_iv12(ent, sk, 3, 1234, _hkdf)
    assert iv != hw_store.derive_iv12(ent, sk, 2, 1235, _hkdf)

    # No / weak entropy must raise, never fall back silently
    for bad in (None, b"", b"\x00" * 8):
        with pytest.raises(ValueError):
            hw_store.derive_iv12(bad, sk, 2, 1234, _hkdf)

    # app.py must not use os.urandom and must reject identical entropy frames
    app_src = (FIRMWARE_PY_DIR / "shrincs_hw/app.py").read_text(encoding="utf-8")
    assert "os.urandom" not in app_src
    assert "frames[0] == frames[1]" in app_src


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
    assert "g_sl_top_cache" in mod_c
    assert "MP_QSTR_build_sl_cache" in mod_c
    assert "shrincs_keygen_exp_pruned_top1" in mod_c
    assert "shrincs_sign_exp_pruned_top1" in mod_c
    assert "MP_QSTR_is_pruned_top1" in mod_c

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


def _load_hw_app(monkeypatch, fake_clock, shrincs_stub):
    import importlib
    import time as py_time
    import types

    monkeypatch.setattr(py_time, "ticks_ms", fake_clock.ticks_ms, raising=False)
    monkeypatch.setattr(py_time, "ticks_diff", fake_clock.ticks_diff, raising=False)
    monkeypatch.setattr(py_time, "ticks_us", lambda: 0, raising=False)
    monkeypatch.setattr(py_time, "sleep_ms", lambda _ms: None, raising=False)

    krux_pkg = types.ModuleType("krux")
    display_mod = types.ModuleType("krux.display")
    display_mod.FONT_HEIGHT = 16
    hashes_mod = types.ModuleType("krux.hashes")
    hashes_mod.sha256 = hashlib.sha256
    hashes_mod.sha256_hw = hashlib.sha256
    kef_mod = types.ModuleType("krux.kef")
    kef_mod.Cipher = object
    kef_mod.wrap = lambda *a, **k: b""
    kef_mod.unwrap = lambda *a, **k: (b"", 20, 100000, b"")

    pages_mod = types.ModuleType("krux.pages")

    class _FakePage:
        def __init__(self, ctx, menu=None):
            self.ctx = ctx
            self.menu = menu
            self.flashes = []

        def flash_text(self, text, *a, **k):
            self.flashes.append(("text", text))

        def flash_success(self, text, *a, **k):
            self.flashes.append(("success", text))

        def flash_error(self, text, *a, **k):
            self.flashes.append(("error", text))

        def prompt(self, text, y):
            return True

        def has_sd_card(self):
            return True

        def display_qr_codes(self, *a, **k):
            pass

    class _FakeMenu:
        next_choices = []
        created_items = []

        def __init__(self, ctx, items, **kwargs):
            self.items = items
            _FakeMenu.created_items.append(items)

        def run_loop(self):
            choice = self.next_choices.pop(0) if self.next_choices else None
            return (0, choice)

    pages_mod.Page = _FakePage
    pages_mod.Menu = _FakeMenu
    pages_mod.MENU_CONTINUE = 0
    pages_mod.MENU_EXIT = 1
    pages_mod.MENU_SHUTDOWN = 2
    pages_mod.ESC_KEY = 1
    pages_mod.LETTERS = "abc"
    pages_mod.UPPERCASE_LETTERS = "ABC"
    pages_mod.NUM_SPECIAL_1 = "123"
    pages_mod.NUM_SPECIAL_2 = "!@#"
    pages_mod.DIGITS = "0123456789"

    cap_mod = types.ModuleType("krux.pages.capture_entropy")

    class _FakeCam:
        frames = []

        def __init__(self, ctx):
            pass

        def capture(self, show_entropy_details=False):
            return self.frames.pop(0)

    cap_mod.CameraEntropy = _FakeCam

    fm_mod = types.ModuleType("krux.pages.file_manager")

    class _FakeFileManager:
        next_paths = []

        def __init__(self, ctx):
            pass

        def select_file(self, file_extension=None):
            return self.next_paths.pop(0) if self.next_paths else None

    fm_mod.FileManager = _FakeFileManager

    qr_cap_mod = types.ModuleType("krux.pages.qr_capture")
    qr_cap_mod.QRCodeCapture = object
    qr_mod = types.ModuleType("krux.qr")
    qr_mod.FORMAT_UR = 1

    sd_mod = types.ModuleType("krux.sd_card")

    class _FakeSDHandler:
        written = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def write_binary(self, name, data):
            self.written[name] = data

        def write(self, name, text):
            self.written[name] = text

    sd_mod.SDHandler = _FakeSDHandler

    themes_mod = types.ModuleType("krux.themes")
    themes_mod.theme = types.SimpleNamespace(fg_color=1, go_color=2, error_color=3)
    wdt_mod = types.ModuleType("krux.wdt")
    wdt_mod.wdt = types.SimpleNamespace(feed=lambda: None)
    uur_mod = types.ModuleType("uUR")
    uur_mod.UR = lambda kind, cbor: (kind, cbor)

    stub_modules = {
        "shrincs": shrincs_stub,
        "uUR": uur_mod,
        "krux": krux_pkg,
        "krux.display": display_mod,
        "krux.hashes": hashes_mod,
        "krux.kef": kef_mod,
        "krux.pages": pages_mod,
        "krux.pages.capture_entropy": cap_mod,
        "krux.pages.file_manager": fm_mod,
        "krux.pages.qr_capture": qr_cap_mod,
        "krux.qr": qr_mod,
        "krux.sd_card": sd_mod,
        "krux.themes": themes_mod,
        "krux.wdt": wdt_mod,
    }
    for name, mod in stub_modules.items():
        monkeypatch.setitem(sys.modules, name, mod)
    monkeypatch.delitem(sys.modules, "shrincs_hw.app", raising=False)
    app_mod = importlib.import_module("shrincs_hw.app")
    return app_mod, _FakeMenu, _FakeCam, _FakeFileManager, _FakeSDHandler


class _FakeClock:
    TICKS_MOD = 1 << 30
    TICKS_HALF = 1 << 29

    def __init__(self, start=0):
        self.now = start & (self.TICKS_MOD - 1)

    def advance(self, delta_ms):
        self.now = (self.now + delta_ms) & (self.TICKS_MOD - 1)

    def ticks_ms(self):
        return self.now

    def ticks_diff(self, end, start):
        return ((end - start + self.TICKS_HALF) % self.TICKS_MOD) - self.TICKS_HALF


class _FakeCtx:
    def __init__(self):
        self.screens = []
        self.wait_calls = 0
        self.display = self
        self.input = self

    def clear(self):
        pass

    def height(self):
        return 320

    def draw_centered_text(self, text, color=None):
        self.screens.append((text, color))

    def draw_hcentered_text(self, text, y):
        self.screens.append((text, None))

    def wait_for_button(self):
        self.wait_calls += 1
        return 0


def test_format_elapsed_ms_formatting_and_clamp(monkeypatch):
    import types

    clock = _FakeClock()
    shrincs_stub = types.SimpleNamespace(MAX_LEAVES=256)
    app_mod, *_ = _load_hw_app(monkeypatch, clock, shrincs_stub)

    assert app_mod.format_elapsed_ms(-5) == "0 ms"
    assert app_mod.format_elapsed_ms(0) == "0 ms"
    assert app_mod.format_elapsed_ms(85) == "85 ms"
    assert app_mod.format_elapsed_ms(999) == "999 ms"
    assert app_mod.format_elapsed_ms(1000) == "1.000 s"
    assert app_mod.format_elapsed_ms(4230) == "4.230 s"
    assert app_mod.format_elapsed_ms(58005) == "58.005 s"


def test_sign_flow_times_pure_shrincs_and_displays_on_screen(tmp_path, monkeypatch):
    import json
    import types

    # Start near 30-bit ticks_ms wraparound to verify ticks_diff safety.
    clock = _FakeClock(start=(1 << 30) - 50)
    pubkey = b"\x11" * 48
    seckey = b"\x22" * 82

    def fake_sign(*args):
        clock.advance(4230)
        return b"\xaa" * 660

    def fake_verify(*args):
        clock.advance(38)
        return True

    shrincs_stub = types.SimpleNamespace(
        MAX_LEAVES=256,
        sign=fake_sign,
        verify=fake_verify,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, _, _, fake_sd = _load_hw_app(monkeypatch, clock, shrincs_stub)
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))
    hw_store.init_state(pubkey, _sha256, base_dir=str(tmp_path))

    # Advance clock before signing to prove reserve_next_leaf time is excluded.
    orig_reserve = app_mod.reserve_next_leaf

    def slow_reserve(*args, **kwargs):
        clock.advance(500)
        return orig_reserve(*args, **kwargs)

    monkeypatch.setattr(app_mod, "reserve_next_leaf", slow_reserve)

    ctx = _FakeCtx()
    session = app_mod.ShrincsSession(seckey, pubkey, b"", b"", restored_backup=False)
    page = app_mod.ShrincsHomePage(ctx, session)
    monkeypatch.setattr(page, "_acquire_message", lambda: b"hello k210")

    fake_sd.written = {}
    fake_menu.next_choices = [2, 3]  # Save to SD card, then Done
    page._sign_flow(hybrid=False)

    assert ctx.wait_calls == 1
    timed_screen, timed_color = ctx.screens[-1]
    assert timed_color == 2  # theme.go_color
    assert "Signed (Stateful #0)" in timed_screen
    assert "Sign: 4.230 s" in timed_screen
    assert "Verify: 38 ms" in timed_screen
    assert "Press to continue" in timed_screen

    json_files = [k for k in fake_sd.written if k.endswith(".json")]
    assert len(json_files) == 1
    meta = json.loads(fake_sd.written[json_files[0]])
    assert meta["shrincs_sign_ms"] == 4230
    assert meta["p521_sign_ms"] == 0
    assert meta["sign_total_ms"] == 4230
    assert meta["self_verify_ms"] == 38


def test_sign_flow_times_hybrid_shrincs_and_p521_separately(tmp_path, monkeypatch):
    import json
    import types

    clock = _FakeClock(start=1000)
    pubkey = b"\x11" * 48
    seckey = b"\x22" * 82
    p521_priv = b"\x33" * 66
    p521_pub = b"\x04" + b"\x44" * 132

    def fake_sign(*args):
        clock.advance(124)
        return b"\xaa" * 660

    def fake_p521_sign(*args):
        clock.advance(1840)
        return b"\xbb" * 132

    def fake_verify(*args):
        clock.advance(40)
        return True

    def fake_p521_verify(*args):
        clock.advance(2070)
        return True

    shrincs_stub = types.SimpleNamespace(
        MAX_LEAVES=256,
        sign=fake_sign,
        p521_sign=fake_p521_sign,
        verify=fake_verify,
        p521_verify=fake_p521_verify,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, _, _, fake_sd = _load_hw_app(monkeypatch, clock, shrincs_stub)
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))
    hw_store.init_state(pubkey, _sha256, base_dir=str(tmp_path))

    ctx = _FakeCtx()
    session = app_mod.ShrincsSession(
        seckey, pubkey, p521_priv, p521_pub, restored_backup=False
    )
    page = app_mod.ShrincsHomePage(ctx, session)
    monkeypatch.setattr(page, "_acquire_message", lambda: b"hybrid payload")

    fake_sd.written = {}
    fake_menu.next_choices = [2, 3]  # Save to SD card, then Done
    page._sign_flow(hybrid=True)

    assert ctx.wait_calls == 1
    timed_screen, _ = ctx.screens[-1]
    assert "SHRINCS: 124 ms" in timed_screen
    assert "P-521: 1.840 s" in timed_screen
    assert "Total: 1.964 s" in timed_screen
    assert "Verify: 2.110 s" in timed_screen

    json_files = [k for k in fake_sd.written if k.endswith(".json")]
    meta = json.loads(fake_sd.written[json_files[0]])
    assert meta["shrincs_sign_ms"] == 124
    assert meta["p521_sign_ms"] == 1840
    assert meta["sign_total_ms"] == 1964
    assert meta["self_verify_ms"] == 2110


def test_create_key_and_verify_flow_display_elapsed_time(tmp_path, monkeypatch):
    import types

    clock = _FakeClock(start=500)
    pubkey = b"\x55" * 48
    seckey = b"\x66" * 82
    p521_priv = b"\x77" * 66
    p521_pub = b"\x04" + b"\x88" * 132

    def fake_keygen(*args):
        clock.advance(4150)
        return (seckey, pubkey, p521_priv, p521_pub, True)

    def fake_verify(*args):
        clock.advance(912)
        return True

    shrincs_stub = types.SimpleNamespace(
        SEED_BYTES=48,
        FXMSS_SHAPE_BALANCED=1,
        FXMSS_DEPTH=8,
        MAX_LEAVES=256,
        hkdf_sha256=_hkdf,
        keygen=fake_keygen,
        verify=fake_verify,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, fake_cam, fake_fm, _ = _load_hw_app(
        monkeypatch, clock, shrincs_stub
    )
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))

    # 1. Keygen displays elapsed time and waits for button
    ctx = _FakeCtx()
    fake_cam.frames = [b"\x01" * 32, b"\x02" * 32]
    fake_menu.next_choices = [1]  # Standard (2^40 SL)
    login = app_mod.ShrincsLoginPage(ctx)
    login.create_key()
    assert ctx.wait_calls == 2  # intro prompt + key ready timing screen
    keygen_screen, keygen_color = ctx.screens[-1]
    assert keygen_color == 2
    assert "Keygen: 4.150 s" in keygen_screen
    assert "Press to continue" in keygen_screen

    # 2. Verify displays elapsed time and waits for button
    msg = b"verify me"
    env_bytes = hw_env.encode_envelope(
        hw_env.MODE_SHRINCS_STATELESS,
        pubkey,
        hw_env.PURE_SHRINCS_CTX,
        _sha256(msg),
        b"\xee" * 5777,
    )
    env_path = tmp_path / "sig.ksh"
    msg_path = tmp_path / "sig.msg"
    env_path.write_bytes(env_bytes)
    msg_path.write_bytes(msg)

    fake_menu.next_choices = [1]  # Verify from SD
    fake_fm.next_paths = [str(env_path)]
    login._verify_signature_flow()
    assert ctx.wait_calls == 3
    verify_screen, verify_color = ctx.screens[-1]
    assert verify_color == 2
    assert "SHRINCS VALID" in verify_screen
    assert "Verify: 912 ms" in verify_screen
    assert "Press to continue" in verify_screen


def test_load_key_rebuilds_sl_top_cache_keeps_stateless_only_and_displays_elapsed_time(
    tmp_path, monkeypatch
):
    import types

    clock = _FakeClock(start=200)
    pubkey = b"\x55" * 48
    seckey = b"\x66" * 82
    p521_priv = b"\x77" * 66
    p521_pub = b"\x04" + b"\x88" * 132
    cache_calls = []

    def fake_build_sl_cache(sk, progress_cb=None):
        cache_calls.append((sk, callable(progress_cb)))
        clock.advance(2740)
        return True

    shrincs_stub = types.SimpleNamespace(
        MAX_LEAVES=256,
        pubkey_from_seckey=lambda sk: pubkey,
        p521_pubkey_from_priv=lambda priv: p521_pub,
        build_sl_cache=fake_build_sl_cache,
        is_pruned_top1=lambda sk: False,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, _, fake_fm, _ = _load_hw_app(monkeypatch, clock, shrincs_stub)
    kef_file = tmp_path / "backup.kef"
    kef_file.write_bytes(b"fake-kef-envelope")

    class _FakeKefCipher:
        def __init__(self, pin, id_bytes, iterations):
            pass

        def decrypt(self, payload, version):
            return hw_store.pack_key_backup_plaintext(seckey, p521_priv)

    monkeypatch.setattr(app_mod, "kef_unwrap", lambda _b: (b"id", 20, 100000, b"pay"))
    monkeypatch.setattr(app_mod, "KefCipher", _FakeKefCipher)

    ctx = _FakeCtx()
    login = app_mod.ShrincsLoginPage(ctx)
    monkeypatch.setattr(login, "_capture_pin", lambda _title: "1234")
    fake_menu.next_choices = [1]  # Load KEF from SD
    fake_fm.next_paths = [str(kef_file)]

    rc = login.load_key()
    assert rc == 1  # MENU_EXIT
    assert login.session is not None
    assert login.session.restored_backup is True
    assert cache_calls == [(seckey, True)]
    assert ctx.wait_calls == 1
    load_screen, load_color = ctx.screens[-1]
    assert load_color == 2  # theme.go_color
    assert "Loaded (STATELESS-ONLY)" in load_screen
    assert "FP: %s" % login.session.fp_hex[:16] in load_screen
    assert "SL Cache: 2.740 s" in load_screen
    assert "Press to continue" in load_screen


def test_firmware_sign_mode_menu_parity_and_stateless_without_burning_leaf(
    tmp_path, monkeypatch
):
    import types
    from shrincs_poc.ui_tree import SIGN_MODE_LABELS

    clock = _FakeClock(start=100)
    pubkey = b"\x11" * 48
    seckey = b"\x22" * 82
    sign_calls = []

    def fake_sign(sk, msg, ctx, use_sf, ctr, opt_rand, progress, prune_top1=False):
        sign_calls.append((use_sf, ctr))
        clock.advance(500 if not use_sf else 50)
        return (b"\xaa" * 660) if use_sf else (b"\xff" + b"\xbb" * 5776)

    def fake_verify(*args):
        clock.advance(20)
        return True

    shrincs_stub = types.SimpleNamespace(
        MAX_LEAVES=256,
        sign=fake_sign,
        verify=fake_verify,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, _, _, fake_sd = _load_hw_app(monkeypatch, clock, shrincs_stub)
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))
    hw_store.init_state(pubkey, _sha256, base_dir=str(tmp_path))

    ctx = _FakeCtx()
    session = app_mod.ShrincsSession(seckey, pubkey, b"", b"", restored_backup=False)
    page = app_mod.ShrincsHomePage(ctx, session)
    monkeypatch.setattr(page, "_acquire_message", lambda: b"try stateless first")

    # 1. Fresh key -> Sign -> SHRINCS Message (1) -> Stateless (2) -> Done (3)
    fake_menu.created_items = []
    fake_menu.next_choices = [1, 2, 3]
    page.sign_menu()

    # Exact screen-label parity with desktop simulator SIGN_MODE_LABELS[:2]
    mode_items = fake_menu.created_items[1]
    assert tuple(label for label, _cb in mode_items) == SIGN_MODE_LABELS[:2]
    assert callable(mode_items[0][1]) and callable(mode_items[1][1])

    assert sign_calls == [(False, 0)]
    sl_screen, sl_color = ctx.screens[-1]
    assert sl_color == 2
    assert "Signed (Stateless SLH-DSA)" in sl_screen
    assert "Sig: 5777 B" in sl_screen

    # Voluntary stateless must NOT burn any stateful flash leaf
    state_after_sl = hw_store.load_state(pubkey, _sha256, base_dir=str(tmp_path))
    assert state_after_sl is not None and state_after_sl[2] == 0

    # 2. Immediately sign Stateful (1) -> still gets leaf #0 and advances flash to 1
    fake_menu.created_items = []
    fake_menu.next_choices = [1, 1, 3]
    page.sign_menu()

    assert sign_calls == [(False, 0), (True, 0)]
    sf_screen, _ = ctx.screens[-1]
    assert "Signed (Stateful #0)" in sf_screen
    assert "Sig: 660 B" in sf_screen
    state_after_sf = hw_store.load_state(pubkey, _sha256, base_dir=str(tmp_path))
    assert state_after_sf is not None and state_after_sf[2] == 1


def test_firmware_sign_mode_disables_stateful_on_restored_corrupt_and_exhausted_keys(
    tmp_path, monkeypatch
):
    import types

    clock = _FakeClock(start=100)
    pubkey = b"\x33" * 48
    seckey = b"\x44" * 82
    sign_calls = []

    def fake_sign(sk, msg, ctx, use_sf, ctr, opt_rand, progress, prune_top1=False):
        sign_calls.append((use_sf, ctr))
        return (b"\xaa" * 660) if use_sf else (b"\xff" + b"\xbb" * 5776)

    shrincs_stub = types.SimpleNamespace(
        MAX_LEAVES=2,
        sign=fake_sign,
        verify=lambda *a: True,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, _, _, _ = _load_hw_app(monkeypatch, clock, shrincs_stub)
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))

    # Case A: Restored backup -> Stateful option is disabled (None) even if flash state exists
    hw_store.init_state(pubkey, _sha256, base_dir=str(tmp_path))
    ctx = _FakeCtx()
    restored = app_mod.ShrincsSession(seckey, pubkey, b"", b"", restored_backup=True)
    page_r = app_mod.ShrincsHomePage(ctx, restored)
    monkeypatch.setattr(page_r, "_acquire_message", lambda: b"restored")
    fake_menu.created_items = []
    fake_menu.next_choices = [1, None]
    page_r.sign_menu()
    mode_items = fake_menu.created_items[1]
    assert mode_items[0][0] == "Stateful (BXMSS-8)" and mode_items[0][1] is None
    assert mode_items[1][0] == "Stateless (SLH-DSA)" and callable(mode_items[1][1])

    # Defense in depth: even calling _sign_flow(want_stateful=True) stays stateless
    fake_menu.next_choices = [3]
    page_r._sign_flow(hybrid=False, want_stateful=True)
    assert sign_calls == [(False, 0)]

    # Case B: Exhausted leaves (ctr == MAX_LEAVES == 2) -> Stateful option disabled
    hw_store.reserve_next_leaf(pubkey, 2, _sha256, base_dir=str(tmp_path))
    hw_store.reserve_next_leaf(pubkey, 2, _sha256, base_dir=str(tmp_path))
    fresh = app_mod.ShrincsSession(seckey, pubkey, b"", b"", restored_backup=False)
    page_f = app_mod.ShrincsHomePage(ctx, fresh)
    fake_menu.created_items = []
    fake_menu.next_choices = [1, None]
    page_f.sign_menu()
    assert fake_menu.created_items[1][0][1] is None

    # Case C: Corrupted flash state slot -> Stateful option disabled
    hw_store.init_state(pubkey, _sha256, base_dir=str(tmp_path))
    (tmp_path / hw_store.STATE_SLOTS[0]).write_bytes(b"corrupt")
    fake_menu.created_items = []
    fake_menu.next_choices = [1, None]
    page_f.sign_menu()
    assert fake_menu.created_items[1][0][1] is None


def test_firmware_pruned_top1_create_sign_and_kef_restore_parity(tmp_path, monkeypatch):
    import json
    import types
    from shrincs_poc.ui_tree import KEYGEN_PROFILE_LABELS

    clock = _FakeClock(start=100)
    pubkey = b"\x55" * 48
    seckey = b"\x66" * 82
    p521_priv = b"\x77" * 66
    p521_pub = b"\x04" + b"\x88" * 132
    keygen_calls = []
    sign_calls = []
    build_cache_calls = []

    def fake_keygen(seed, shape, depth, pure, progress_cb=None, prune_top1=False):
        keygen_calls.append(bool(prune_top1))
        clock.advance(410)
        return (seckey, pubkey, p521_priv, p521_pub, True)

    def fake_sign(
        sk, msg, ctx, use_sf, ctr, opt_rand, progress_cb=None, prune_top1=False
    ):
        sign_calls.append((bool(use_sf), int(ctr), bool(prune_top1)))
        clock.advance(300)
        return (b"\xaa" * 660) if use_sf else (b"\xff" + b"\xbb" * 5776)

    shrincs_stub = types.SimpleNamespace(
        SEED_BYTES=48,
        FXMSS_SHAPE_BALANCED=1,
        FXMSS_DEPTH=8,
        MAX_LEAVES=256,
        hkdf_sha256=_hkdf,
        keygen=fake_keygen,
        sign=fake_sign,
        verify=lambda *a: True,
        pubkey_from_seckey=lambda sk: pubkey,
        p521_pubkey_from_priv=lambda priv: p521_pub,
        build_sl_cache=lambda sk, cb=None: build_cache_calls.append(sk) or True,
        is_pruned_top1=lambda sk: True,
        clear_cache=lambda: None,
    )
    app_mod, fake_menu, fake_cam, fake_fm, fake_sd = _load_hw_app(
        monkeypatch, clock, shrincs_stub
    )
    monkeypatch.setattr(app_mod, "FLASH_DIR", str(tmp_path))

    # 1. Create key picking Pruned Top-1 (2^31)
    ctx = _FakeCtx()
    fake_cam.frames = [b"\x01" * 32, b"\x02" * 32]
    login = app_mod.ShrincsLoginPage(ctx)
    fake_menu.created_items = []
    fake_menu.next_choices = [2]  # Pruned Top-1 (2^31)
    rc = login.create_key()
    assert rc == 1  # MENU_EXIT
    profile_items = fake_menu.created_items[0]
    assert tuple(label for label, _cb in profile_items) == KEYGEN_PROFILE_LABELS[:2]
    assert keygen_calls == [True]
    assert login.session is not None and login.session.prune_top1 is True
    kg_screen, kg_color = ctx.screens[-1]
    assert kg_color == 2
    assert "Key Ready (Pruned Top-1)" in kg_screen
    assert "Keygen: 410 ms" in kg_screen

    # 2. Sign stateless under Pruned Top-1 session -> passes prune_top1=True & logs metadata
    home = app_mod.ShrincsHomePage(ctx, login.session)
    monkeypatch.setattr(home, "_acquire_message", lambda: b"pruned msg")
    fake_sd.written = {}
    fake_menu.next_choices = [1, 2, 2, 3]  # SHRINCS -> Stateless -> Save SD -> Done
    home.sign_menu()
    assert sign_calls == [(False, 0, True)]
    sl_screen, _ = ctx.screens[-1]
    assert "Signed (Stateless Pruned)" in sl_screen
    json_files = [k for k in fake_sd.written if k.endswith(".json")]
    assert len(json_files) == 1
    meta = json.loads(fake_sd.written[json_files[0]])
    assert meta["prune_top1"] is True

    # 3. Restore KEF backup -> auto-detects prune_top1 and skips build_sl_cache!
    kef_file = tmp_path / "pruned.kef"
    kef_file.write_bytes(b"fake-kef")

    class _FakeKefCipher:
        def __init__(self, pin, id_bytes, iterations):
            pass

        def decrypt(self, payload, version):
            return hw_store.pack_key_backup_plaintext(seckey, p521_priv)

    monkeypatch.setattr(app_mod, "kef_unwrap", lambda _b: (b"id", 20, 100000, b"pay"))
    monkeypatch.setattr(app_mod, "KefCipher", _FakeKefCipher)
    login2 = app_mod.ShrincsLoginPage(ctx)
    monkeypatch.setattr(login2, "_capture_pin", lambda _t: "1234")
    fake_menu.next_choices = [1]  # Load KEF from SD
    fake_fm.next_paths = [str(kef_file)]
    assert login2.load_key() == 1
    assert build_cache_calls == []
    assert login2.session.restored_backup is True
    assert login2.session.prune_top1 is True
    load_screen, _ = ctx.screens[-1]
    assert "Loaded (STATELESS-ONLY)" in load_screen
    assert "Pruned Top-1 (2^31)" in load_screen
