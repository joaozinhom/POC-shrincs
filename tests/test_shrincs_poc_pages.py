from types import SimpleNamespace
import sys

import pytest

from shrincs_poc.hardware import (
    KEY_ACTIONS,
    MockInput,
    dispatch_touch,
    menu_row_index,
    window_to_lcd,
)
from shrincs_poc.pages import (
    MENU_CONTINUE,
    MENU_EXIT,
    MENU_SHUTDOWN,
    Home,
    KeygenProfile,
    Login,
    Menu,
    MessageSource,
    Preview,
    Sign,
    SignMode,
)
from shrincs_poc.qr_decoder import install_qr_decoder
from shrincs_poc.ui_tree import (
    HOME_LABELS,
    KEYGEN_PROFILE_LABELS,
    LOGIN_LABELS,
    MESSAGE_SOURCE_LABELS,
    SIGN_LABELS,
    SIGN_MODE_LABELS,
)


def _create_page_stub(mocker, actions, running=True):
    page = mocker.Mock()
    page.app.running = running
    page.ctx.input.next_action.side_effect = list(actions)
    return page


@pytest.mark.parametrize(
    "actions,expected_index,expected_result",
    [
        (["select"], 0, MENU_CONTINUE),
        (["next", "select"], 1, MENU_CONTINUE),
        (["previous", "select"], 2, MENU_CONTINUE),
        (["next", "next", "next", "select"], 0, MENU_CONTINUE),
        (["back"], 0, MENU_EXIT),
    ],
)
def test_menu_button_navigation_and_wraparound(
    mocker, actions, expected_index, expected_result
):
    callbacks = [mocker.Mock(return_value=MENU_CONTINUE) for _ in range(3)]
    page = _create_page_stub(mocker, actions)
    menu = Menu(page, "Test", ("One", "Two", "Three"), callbacks)

    result = menu.run()

    assert result == expected_result
    if expected_result == MENU_CONTINUE:
        assert menu.selected == expected_index
        callbacks[expected_index].assert_called_once_with()
        page.ctx.display.clear.assert_called_once_with()


def test_menu_exception_in_callback_shows_error_instead_of_crashing(mocker):
    boom = RuntimeError("corrupt payload")
    failing_action = mocker.Mock(side_effect=boom)
    page = _create_page_stub(mocker, ["select"])
    menu = Menu(page, "Home", ("Broken",), [failing_action])

    result = menu.run()

    assert result == MENU_CONTINUE
    page.app.show_error.assert_called_once_with(boom)


def test_menu_returns_shutdown_when_app_stops_before_input(mocker):
    page = _create_page_stub(mocker, [], running=False)
    menu = Menu(page, "Home", ("Item",), [mocker.Mock()])

    assert menu.run() == MENU_SHUTDOWN


def test_menu_touch_out_of_bounds_is_ignored_until_valid_action(mocker):
    valid_cb = mocker.Mock(return_value=MENU_EXIT)
    page = _create_page_stub(mocker, [("touch", 99), ("touch", -1), ("touch", 0)])
    menu = Menu(page, "Home", ("Only",), [valid_cb])

    assert menu.run() == MENU_EXIT
    valid_cb.assert_called_once_with()


@pytest.mark.parametrize(
    "page_cls,expected_title,expected_labels",
    [
        (Login, "Login", LOGIN_LABELS),
        (KeygenProfile, "Key profile", KEYGEN_PROFILE_LABELS),
        (Home, "Home", HOME_LABELS),
        (Sign, "Sign", SIGN_LABELS),
        (SignMode, "Sign mode", SIGN_MODE_LABELS),
        (MessageSource, "Load message", MESSAGE_SOURCE_LABELS),
    ],
)
def test_pages_bind_expected_titles_and_shrincs_labels(
    mocker, page_cls, expected_title, expected_labels
):
    ctx = mocker.Mock()
    app = mocker.Mock()
    app.can_sign_stateful.return_value = True
    page = page_cls(ctx, app)

    assert page.menu.title == expected_title
    assert page.menu.labels == expected_labels
    assert len(page.menu.actions) == len(expected_labels)


def test_preview_page_shows_all_navigation_trees(mocker):
    ctx = mocker.Mock()
    app = mocker.Mock()
    preview = Preview(ctx, app)

    assert preview.menu.back_index == 5
    preview.menu.actions[0]()
    preview.menu.actions[1]()
    preview.menu.actions[2]()
    preview.menu.actions[3]()
    preview.menu.actions[4]()
    preview.menu.actions[5]()

    assert app.show_tree.call_args_list == [
        mocker.call("Login", LOGIN_LABELS),
        mocker.call("Home", HOME_LABELS),
        mocker.call("Sign", SIGN_LABELS),
        mocker.call("Sign mode", SIGN_MODE_LABELS),
        mocker.call("Load message", MESSAGE_SOURCE_LABELS),
    ]
    app.show_login.assert_called_once_with()


@pytest.mark.parametrize(
    "pos,viewport,lcd_size,expected",
    [
        ((0, 0), (0, 0, 240, 320), (240, 320), (0, 0)),
        ((120, 160), (0, 0, 240, 320), (240, 320), (120, 160)),
        ((240, 320), (0, 0, 240, 320), (240, 320), None),
        ((9, 10), (10, 10, 200, 300), (200, 300), None),
        ((110, 160), (10, 10, 200, 300), (100, 150), (50, 75)),
    ],
)
def test_window_to_lcd_bounds_and_scaling(pos, viewport, lcd_size, expected):
    assert window_to_lcd(pos, viewport, lcd_size) == expected


@pytest.mark.parametrize(
    "y,expected",
    [(0, None), (39, None), (40, 0), (69, 0), (70, 1), (99, 1), (100, None)],
)
def test_menu_row_index_boundary_conditions(y, expected):
    bounds = [(40, 70), (70, 100)]
    assert menu_row_index(y, bounds) == expected


def test_dispatch_touch_respects_viewport_collision(mocker):
    viewport = mocker.Mock()
    viewport.collidepoint.return_value = False
    input_device = mocker.Mock()

    assert dispatch_touch((5, 5), viewport, (240, 320), input_device) is False
    input_device.push_touch.assert_not_called()

    viewport.collidepoint.return_value = True
    assert dispatch_touch((50, 60), viewport, (240, 320), input_device) is True
    input_device.push_touch.assert_called_once_with(50, 60, viewport, (240, 320))


def test_mock_input_unknown_key_ignored_and_wait_for_button_returns_action():
    display = SimpleNamespace(menu_row_bounds=[(0, 50)])
    controls = MockInput("maixpy_amigo", display=display)
    controls.push_key(999999)
    assert controls.next_action() is None

    for keycode, action_name in KEY_ACTIONS.items():
        controls.push_key(keycode)
        assert controls.wait_for_button() == action_name


def test_qr_decoder_installs_opencv_shim_and_handles_payloads(mocker):
    assert install_qr_decoder() == "opencv"
    assert "pyzbar.pyzbar" in sys.modules

    detector = mocker.Mock()
    detector.detectAndDecode.return_value = ("ur:bytes/test-payload", None, None)
    mocker.patch("cv2.QRCodeDetector", return_value=detector)

    from pyzbar.pyzbar import decode

    dummy = mocker.Mock()
    dummy.convert.return_value = [[0]]
    results = decode(dummy)
    assert len(results) == 1
    assert results[0].data == b"ur:bytes/test-payload"


def test_simulator_app_end_to_end_flows_with_native_c_bridge(mocker, tmp_path):
    from shrincs_poc.device_bridge import NativeCBridge
    from shrincs_poc.export import (
        decode_envelope,
        encode_animated_ur_parts,
        format_review_text,
    )
    from shrincs_poc.simulator import SimulatorApp

    # Verify overflow review shows hashes only (decision #9)
    short_txt = format_review_text(b"hello", b"ctx", "SHRINCS")
    assert "hello" in short_txt
    long_txt = format_review_text(b"A" * 200, b"ctx", "SHRINCS")
    assert "Overflow (200B) - hashes only" in long_txt
    assert "AAAA" not in long_txt

    app = SimulatorApp.__new__(SimulatorApp)
    app.ctx = mocker.Mock()
    app.ctx.input.wait_for_button.return_value = "select"
    app.running = True
    app.error = None
    app.logged_in = False
    app.sd_dir = tmp_path / "sd"
    app.kef_path = app.sd_dir / "shrincs_key.kef"
    app.bridge = NativeCBridge()
    app.key_seckey = None
    app.key_pubkey = None
    app.key_p521_priv = None
    app.key_p521_pub = None
    app.key_fingerprint = None
    app.key_bxmss8_cache = None
    app.key_sl_top_cache = None
    app.stateful_allowed = False
    app.leaf_counter = 0
    app._sign_hybrid = False
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    app.login = mocker.Mock()
    app.home = mocker.Mock()
    app.current = app.login

    # 1. Create SHRINCS key -> logs in with stateful BXMSS-8 enabled + cache populated
    assert app.create_key() == 1
    assert app.logged_in is True
    assert app.stateful_allowed is True
    assert len(app.key_seckey) == 82
    assert len(app.key_pubkey) == 48
    assert len(app.key_p521_pub) == 133
    assert app.key_bxmss8_cache is not None and len(app.key_bxmss8_cache) == 511 * 16
    assert app.key_sl_top_cache is not None and len(app.key_sl_top_cache) == 1023 * 16
    expected_sl_cache = app.key_sl_top_cache
    keygen_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Key Ready (256 leaves)" in keygen_text
    assert f"FP: {app.key_fingerprint.hex()[:16]}" in keygen_text
    assert "Keygen: " in keygen_text
    assert "Press to continue" in keygen_text
    assert "RV64 inst" not in keygen_text

    # 1b. Public key screen -> displays fingerprints, writes SD pubkey files, draws QR
    assert app.show_public_key() == 0
    assert (app.sd_dir / "shrincs_pubkey.bin").read_bytes() == app.key_pubkey
    assert (app.sd_dir / "shrincs_pubkey.json").is_file()
    app.ctx.display.draw_qr.assert_called()

    # 2. Backup raw KEF v20
    assert app.backup_key() == 0
    assert app.kef_path.is_file()

    # 3. Sign pure SHRINCS message (stateful leaf 0) + SD export + animated UR QR
    app._sign_hybrid = False
    assert app.load_message_sd() == 0
    assert app.leaf_counter == 1
    assert app.last_exported_envelope_path is not None
    env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(env.shrincs_sig) == 660
    assert env.p521_sig is None
    assert len(encode_animated_ur_parts(env.shrincs_sig)) >= 3
    sign_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Signed (Stateful #0)" in sign_text
    assert "Sig: 660 B" in sign_text
    assert "Sign: " in sign_text
    assert "Verify: " in sign_text
    assert "Press to continue" in sign_text
    sign_meta = __import__("json").loads(
        app.last_exported_envelope_path.with_suffix(".json").read_text(encoding="utf-8")
    )
    for key in ("shrincs_sign_ms", "p521_sign_ms", "sign_total_ms", "self_verify_ms"):
        assert key in sign_meta and isinstance(sign_meta[key], int)

    # 4. Sign hybrid SHRINCS + P-521 overflow payload (stateful leaf 1)
    app._sign_hybrid = True
    assert app.load_message_overflow() == 0
    assert app.leaf_counter == 2
    hyb_env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(hyb_env.shrincs_sig) == 660
    assert hyb_env.p521_sig is not None and len(hyb_env.p521_sig) == 132
    hyb_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Signed (Stateful #1)" in hyb_text
    assert "Sig: 660 B + P-521" in hyb_text
    assert "SHRINCS: " in hyb_text
    assert "P-521: " in hyb_text
    assert "Total: " in hyb_text
    assert "Verify: " in hyb_text
    assert "Press to continue" in hyb_text

    # 5. Verify hybrid signature
    assert app.verify_signature() == 0
    last_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "HYBRID VALID" in last_text
    assert "Sig: 660 B" in last_text
    assert "Verify: " in last_text
    assert "Press to continue" in last_text

    # 6. Restore from KEF backup -> MUST start stateless-only and rebuild SL top-tree cache!
    assert app.load_key() == 1
    assert app.stateful_allowed is False
    assert app.key_bxmss8_cache is None
    assert app.key_sl_top_cache == expected_sl_cache
    assert app.key_p521_pub is not None and len(app.key_p521_pub) == 133
    restore_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Loaded (STATELESS-ONLY)" in restore_text
    assert f"FP: {app.key_fingerprint.hex()[:16]}" in restore_text
    assert "SL Cache: " in restore_text
    assert "Press to continue" in restore_text
    assert "RV64 inst" not in restore_text

    # 6b. Stateless sign after restore uses rebuilt SL cache and produces valid 5,777B signature
    app._sign_hybrid = False
    assert app.load_message_sd() == 0
    sl_env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(sl_env.shrincs_sig) == 5777
    assert sl_env.shrincs_sig[0] == 255

    # 7. Verify signature from Login (no secret key, no in-memory path) loads latest SD .ksh + .msg
    app.key_seckey = None
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    assert app.verify_signature() == 0
    last_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "SHRINCS VALID" in last_text
    assert "Sig: 5777 B" in last_text
    assert "Verify: " in last_text


def test_display_clear_fills_surface_synchronously_without_async_lcd_event(mocker):
    import threading
    from shrincs_poc.hardware import Display

    disp = Display.__new__(Display)
    disp.lock = threading.RLock()
    disp.surface = mocker.Mock()
    disp.clear()
    disp.surface.fill.assert_called_once_with((0, 0, 0))


def test_wait_for_button_accepts_any_lcd_touch_and_exits_when_stopped():
    display = SimpleNamespace(menu_row_bounds=[(100, 150)])
    controls = MockInput("maixpy_amigo", display=display)
    # Touch in the header area (outside menu_row_bounds) must still dismiss wait_for_button
    controls.push_touch(50, 20, (0, 0, 240, 320), (240, 320))
    assert controls.wait_for_button() == ("touch", None)

    controls.is_running = lambda: False
    assert controls.wait_for_button() == "back"


def test_envelope_validation_rejects_invalid_mode_and_truncation():
    import hashlib
    from shrincs_poc.export import (
        MODE_HYBRID_P521_STATEFUL,
        MODE_SHRINCS_STATEFUL,
        SignatureEnvelope,
        decode_envelope,
        encode_envelope,
    )

    msg_hash = hashlib.sha256(b"test").digest()
    bad_mode = SignatureEnvelope(
        mode=99,
        pubkey=b"\x11" * 48,
        p521_pub=None,
        ctx=b"ctx",
        msg_sha256=msg_hash,
        shrincs_sig=b"\x01" * 10,
        p521_sig=None,
    )
    with pytest.raises(ValueError, match="Unsupported envelope mode"):
        encode_envelope(bad_mode)

    oversized_sig = SignatureEnvelope(
        mode=MODE_SHRINCS_STATEFUL,
        pubkey=b"\x11" * 48,
        p521_pub=None,
        ctx=b"ctx",
        msg_sha256=msg_hash,
        shrincs_sig=b"\x01" * 65536,
        p521_sig=None,
    )
    with pytest.raises(ValueError, match="65535"):
        encode_envelope(oversized_sig)

    valid_hyb = SignatureEnvelope(
        mode=MODE_HYBRID_P521_STATEFUL,
        pubkey=b"\x11" * 48,
        p521_pub=b"\x04" + b"\x22" * 132,
        ctx=b"krux-ctx",
        msg_sha256=msg_hash,
        shrincs_sig=b"\xaa" * 660,
        p521_sig=b"\xbb" * 132,
    )
    encoded = encode_envelope(valid_hyb)
    assert decode_envelope(encoded) == valid_hyb

    # Corrupt mode byte in header -> rejected cleanly
    corrupt_mode = bytearray(encoded)
    corrupt_mode[5] = 99
    with pytest.raises(ValueError, match="Unsupported envelope mode"):
        decode_envelope(bytes(corrupt_mode))

    # Truncation at every critical boundary must raise ValueError (never IndexError/struct.error)
    for cut in (0, 10, 90, 187, 195, 225, 230, len(encoded) - 10, len(encoded) - 1):
        with pytest.raises(ValueError):
            decode_envelope(encoded[:cut])


def test_kef_v20_wrap_and_unwrap_matches_krux_envelope_rules():
    from shrincs_poc.export import KEF_VERSION_GCM, kef_v20_unwrap, kef_v20_wrap

    payload = b"\x01" * 12 + b"\xab" * 32 + b"\xcd" * 4
    for iters in (10_000, 100_000, 12_345):
        wrapped = kef_v20_wrap(b"shrincs-id", iters, payload)
        id_out, version, iters_out, pay_out = kef_v20_unwrap(wrapped)
        assert id_out == b"shrincs-id"
        assert version == KEF_VERSION_GCM
        assert iters_out == iters
        assert pay_out == payload

    # Multiples of 10,000 use compact 3-byte encoding (iters // 10000)
    w100k = kef_v20_wrap(b"id", 100_000, payload)
    assert int.from_bytes(w100k[4:7], "big") == 10

    with pytest.raises(ValueError, match="iterations"):
        kef_v20_wrap(b"id", 9_999, payload)
    with pytest.raises(ValueError, match="payload"):
        kef_v20_wrap(b"id", 10_000, b"short")
    with pytest.raises(ValueError, match="Truncated"):
        kef_v20_unwrap(b"\x01a")

    bad_ver = bytearray(w100k)
    bad_ver[3] = 15
    with pytest.raises(ValueError, match="Unsupported KEF version"):
        kef_v20_unwrap(bytes(bad_ver))

    zero_iters = bytearray(w100k)
    zero_iters[4:7] = b"\x00\x00\x00"
    with pytest.raises(ValueError, match="Invalid KEF iterations"):
        kef_v20_unwrap(bytes(zero_iters))


def test_device_bridge_input_validation_and_native_hkdf_uses_c_core(tmp_path):
    import hashlib
    import hmac
    from shrincs_poc.device_bridge import (
        K210EmulatorBridge,
        NativeCBridge,
        POC_FXMSS_SHAPE_BALANCED,
    )

    nat = NativeCBridge()
    emu = K210EmulatorBridge(state_sector_path=tmp_path / "flash.bin")

    # NativeCBridge HKDF must match RFC 5869 via C core (empty and non-empty salt)
    frames = [b"\xaa" * 32, b"\xbb" * 32]
    for salt in (b"", b"custom-salt"):
        info = b"krux-test-info"
        res = nat.derive_seed_hkdf(frames, info=info, salt=salt)
        salt_eff = salt if salt else b"\x00" * 32
        prk = hmac.new(salt_eff, b"".join(frames), hashlib.sha256).digest()
        t1 = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        t2 = hmac.new(prk, t1 + info + b"\x02", hashlib.sha256).digest()
        assert res.seed == (t1 + t2)[:48]

    # Length validations on both bridges before invoking C/RPC
    for br in (nat, emu):
        with pytest.raises(ValueError):
            br.keygen(b"short")
        with pytest.raises(ValueError):
            br.sign_shrincs(b"short", b"msg")
        with pytest.raises(ValueError):
            br.sign_shrincs(b"\x00" * 82, b"msg", opt_rand=b"short")
        with pytest.raises(ValueError):
            br.sign_shrincs(b"\x00" * 82, b"msg", bxmss8_cache=b"short")
        with pytest.raises(ValueError):
            br.sign_shrincs(b"\x00" * 82, b"msg", sl_top_cache=b"short")
        with pytest.raises(ValueError):
            br.verify_shrincs(b"short", b"msg", b"\xff" + b"\x00" * 5776)
        with pytest.raises(ValueError):
            br.verify_hybrid_p521(
                b"\x00" * 48, b"short", b"msg", b"\x00" * 10, b"\x00" * 132
            )
        with pytest.raises(ValueError):
            br.kef_encrypt(b"pt", b"pw", b"salt", b"short-iv", iterations=100)
        with pytest.raises(ValueError):
            br.kef_decrypt(b"too-short", b"pw", b"salt", iterations=100)

    with pytest.raises(ValueError, match="SRAM mailbox"):
        emu._call_rpc(1, b"\x00" * 131072)

    # Pure SHRINCS keygen with init_flash=True initializes counter and falls back without wrap
    seed = bytes(range(48))
    kg = nat.keygen_shrincs_only(
        seed, tree_shape=POC_FXMSS_SHAPE_BALANCED, tree_depth=1, init_flash=True
    )
    assert kg.p521_priv == b""
    s0 = nat.sign_shrincs(
        kg.seckey, b"m0", use_stateful=True, use_flash_store_then_sign=True
    )
    s1 = nat.sign_shrincs(
        kg.seckey, b"m1", use_stateful=True, use_flash_store_then_sign=True
    )
    s2 = nat.sign_shrincs(
        kg.seckey, b"m2", use_stateful=True, use_flash_store_then_sign=True
    )
    assert s0.was_stateful is True and s0.used_leaf_ctr == 0 and s0.new_flash_ctr == 1
    assert s1.was_stateful is True and s1.used_leaf_ctr == 1 and s1.new_flash_ctr == 2
    assert (
        s2.was_stateful is False
        and len(s2.shrincs_sig) == 5777
        and s2.new_flash_ctr == 2
    )


def test_simulator_stateless_sd_stem_and_verify_hash_mismatch(mocker, tmp_path):
    from shrincs_poc.device_bridge import NativeCBridge
    from shrincs_poc.simulator import SimulatorApp

    app = SimulatorApp.__new__(SimulatorApp)
    app.ctx = mocker.Mock()
    app.ctx.input.wait_for_button.return_value = "select"
    app.running = True
    app.error = None
    app.logged_in = False
    app.sd_dir = tmp_path / "sd"
    app.kef_path = app.sd_dir / "shrincs_key.kef"
    app.bridge = NativeCBridge()
    app.key_seckey = None
    app.key_pubkey = None
    app.key_p521_priv = None
    app.key_p521_pub = None
    app.key_fingerprint = None
    app.key_bxmss8_cache = None
    app.key_sl_top_cache = None
    app.stateful_allowed = False
    app.leaf_counter = 0
    app._sign_hybrid = False
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    app.login = mocker.Mock()
    app.home = mocker.Mock()
    app.current = app.login

    assert app.create_key() == 1
    # Sign leaf 0 stateful first
    assert app.load_message_sd() == 0
    leaf0_path = app.last_exported_envelope_path
    assert leaf0_path is not None and "_leaf0.ksh" in leaf0_path.name

    # Force stateless mode -> must use _sl_<hash8> and NOT overwrite _leaf0.ksh
    app.stateful_allowed = False
    assert app.load_message_sd() == 0
    sl_path = app.last_exported_envelope_path
    assert sl_path is not None and "_sl_" in sl_path.name
    assert sl_path != leaf0_path
    assert leaf0_path.is_file()

    # Tampered in-memory message fails msg_sha256 check before calling backend
    app.last_message_bytes = b"tampered message bytes"
    verify_spy = mocker.spy(app.bridge, "verify_shrincs")
    assert app.verify_signature() == 0
    verify_spy.assert_not_called()
    last_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Message SHA-256 mismatch" in last_text


def test_simulator_fresh_key_can_choose_stateless_without_burning_leaf_then_stateful(
    mocker, tmp_path
):
    from shrincs_poc.device_bridge import NativeCBridge
    from shrincs_poc.export import decode_envelope
    from shrincs_poc.simulator import SimulatorApp

    app = SimulatorApp.__new__(SimulatorApp)
    app.ctx = mocker.Mock()
    app.ctx.input.wait_for_button.return_value = "select"
    app.running = True
    app.error = None
    app.logged_in = False
    app.sd_dir = tmp_path / "sd"
    app.kef_path = app.sd_dir / "shrincs_key.kef"
    app.bridge = NativeCBridge()
    app.key_seckey = None
    app.key_pubkey = None
    app.key_p521_priv = None
    app.key_p521_pub = None
    app.key_fingerprint = None
    app.key_bxmss8_cache = None
    app.key_sl_top_cache = None
    app.stateful_allowed = False
    app.leaf_counter = 0
    app._sign_hybrid = False
    app._sign_stateful = True
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    app.login = mocker.Mock()
    app.home = mocker.Mock()
    app.current = app.login

    assert app.create_key() == 1
    assert app.can_sign_stateful() is True

    # Choosing Stateless signs valid 5,777B stateless sig without burning leaf #0
    # and keeps stateful_allowed True for future signings!
    app._sign_hybrid = False
    app._sign_stateful = False
    assert app.load_message_sd() == 0
    sl_env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(sl_env.shrincs_sig) == 5777
    assert sl_env.shrincs_sig[0] == 255
    assert app.leaf_counter == 0
    assert app.stateful_allowed is True
    assert app.can_sign_stateful() is True
    sl_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Signed (Stateless SLH-DSA)" in sl_text

    # Choosing Stateful next immediately signs leaf #0 (660B) and increments counter to 1
    app._sign_stateful = True
    assert app.load_message_sd() == 0
    sf_env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(sf_env.shrincs_sig) == 660
    assert app.leaf_counter == 1
    sf_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Signed (Stateful #0)" in sf_text


def test_simulator_stateless_sign_omits_unused_bxmss8_cache(mocker, tmp_path):
    from shrincs_poc.device_bridge import NativeCBridge
    from shrincs_poc.simulator import SimulatorApp

    app = SimulatorApp.__new__(SimulatorApp)
    app.ctx = mocker.Mock()
    app.ctx.input.wait_for_button.return_value = "select"
    app.running = True
    app.error = None
    app.logged_in = False
    app.sd_dir = tmp_path / "sd"
    app.kef_path = app.sd_dir / "shrincs_key.kef"
    app.bridge = NativeCBridge()
    app.key_seckey = None
    app.key_pubkey = None
    app.key_p521_priv = None
    app.key_p521_pub = None
    app.key_fingerprint = None
    app.key_bxmss8_cache = None
    app.key_sl_top_cache = None
    app.stateful_allowed = False
    app.leaf_counter = 0
    app._sign_hybrid = False
    app._sign_stateful = False
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    app.login = mocker.Mock()
    app.home = mocker.Mock()
    app.current = app.login

    assert app.create_key() == 1
    assert app.key_bxmss8_cache is not None
    assert app.key_sl_top_cache is not None

    sign_spy = mocker.spy(app.bridge, "sign_shrincs")
    app._sign_stateful = False
    assert app.load_message_sd() == 0
    kwargs = sign_spy.call_args.kwargs
    assert kwargs["use_stateful"] is False
    assert kwargs["bxmss8_cache"] is None
    assert kwargs["sl_top_cache"] == app.key_sl_top_cache


def test_k210_bridge_ensure_firmware_rebuilds_when_elf_is_stale(mocker, tmp_path):
    import os
    from shrincs_poc import device_bridge

    fake_elf = tmp_path / "k210_shrincs_rpc.elf"
    fake_elf.write_bytes(b"old-elf")
    fake_src = tmp_path / "shrincs.c"
    fake_src.write_text("// updated", encoding="utf-8")

    # Source is 100s newer than ELF -> must rebuild
    os.utime(fake_elf, (1000, 1000))
    os.utime(fake_src, (1100, 1100))

    mocker.patch.object(device_bridge, "RPC_ELF", fake_elf)
    mocker.patch.object(device_bridge, "_rpc_firmware_sources", return_value=[fake_src])
    run_mock = mocker.patch("shrincs_poc.device_bridge.subprocess.run")

    bridge = device_bridge.K210EmulatorBridge(
        elf_path=fake_elf, state_sector_path=tmp_path / "flash.bin"
    )
    bridge.ensure_firmware()
    run_mock.assert_called_once()

    # When ELF is newer than all sources -> must NOT rebuild
    run_mock.reset_mock()
    os.utime(fake_elf, (1200, 1200))
    bridge.ensure_firmware()
    run_mock.assert_not_called()


def test_k210_bridge_sign_timing_excludes_renode_teardown_after_rpc_done(
    mocker, tmp_path
):
    import os
    import struct
    from shrincs_poc import device_bridge

    fake_elf = tmp_path / "k210_shrincs_rpc.elf"
    fake_elf.write_bytes(b"elf")
    fake_renode = tmp_path / "renode"
    fake_renode.write_text("#!/bin/sh\n", encoding="utf-8")

    now = [10.0]
    mocker.patch("shrincs_poc.device_bridge.time.monotonic", side_effect=lambda: now[0])

    def make_fake_popen(lines_with_deltas, out_payload, aux):
        def _popen(cmd, env=None, **kwargs):
            resp_path = env["K210_RESP_PATH"]
            hdr = struct.pack(
                "<IiQIIIII",
                device_bridge.RPC_RESP_MAGIC,
                0,
                123456,
                len(out_payload),
                *aux,
            )

            def _stream():
                for line, dt in lines_with_deltas:
                    now[0] += dt
                    yield line

            proc = mocker.Mock()
            proc.stdout = _stream()
            proc.returncode = 0

            def _wait():
                # Simulate 5.0 seconds of Renode teardown/exit after KRUX_RPC_DONE
                now[0] += 5.0
                with open(resp_path, "wb") as f:
                    f.write(hdr + out_payload)
                return 0

            proc.wait.side_effect = _wait
            return proc

        return _popen

    bridge = device_bridge.K210EmulatorBridge(
        renode_bin=fake_renode,
        elf_path=fake_elf,
        state_sector_path=tmp_path / "flash.bin",
    )
    mocker.patch.object(bridge, "ensure_firmware")

    # Pure SHRINCS stateless: FORS->SELF_VERIFY=1.20s, SELF_VERIFY->DONE=0.04s, teardown=5.0s
    sig = b"\xff" + b"\xab" * 5776
    out = struct.pack("<I", len(sig)) + sig
    mocker.patch(
        "shrincs_poc.device_bridge.subprocess.Popen",
        side_effect=make_fake_popen(
            [
                ("KRUX_PROG stage=FORS done=0 total=10\n", 0.10),
                ("KRUX_PROG stage=HYPERTREE done=5 total=5\n", 1.10),
                ("KRUX_PROG stage=SELF_VERIFY done=0 total=1\n", 0.10),
                ("KRUX_PROG stage=SELF_VERIFY done=1 total=1\n", 0.04),
                ("KRUX_RPC_DONE status=0 minstret=123456\n", 0.00),
            ],
            out,
            (0, 0, 0, 1),
        ),
    )
    res = bridge.sign_shrincs(
        b"\x11" * 82, b"msg", use_stateful=False, use_flash_store_then_sign=False
    )
    assert res.shrincs_sign_ms == 1200
    assert res.self_verify_ms == 40

    # Hybrid: FORS->SELF_VERIFY=1.00s, SELF_VERIFY->P521=0.05s, P521->DONE=0.70s, teardown=5.0s
    hyb_out = out + b"\xcd" * 132
    mocker.patch(
        "shrincs_poc.device_bridge.subprocess.Popen",
        side_effect=make_fake_popen(
            [
                ("KRUX_PROG stage=FORS done=0 total=10\n", 0.10),
                ("KRUX_PROG stage=SELF_VERIFY done=0 total=1\n", 1.00),
                ("KRUX_PROG stage=SELF_VERIFY done=1 total=1\n", 0.05),
                ("KRUX_PROG stage=P521_SIGN done=0 total=1\n", 0.00),
                ("KRUX_PROG stage=P521_SIGN done=1 total=1\n", 0.70),
                ("KRUX_RPC_DONE status=0 minstret=123456\n", 0.00),
            ],
            hyb_out,
            (0, 0, 0, 1),
        ),
    )
    hres = bridge.sign_hybrid_p521(
        b"\x11" * 82,
        b"\x22" * 66,
        b"\x04" + b"\x33" * 132,
        b"msg",
        use_stateful=False,
        use_flash_store_then_sign=False,
    )
    assert hres.shrincs_sign_ms == 1000
    assert hres.self_verify_ms == 50
    assert hres.p521_sign_ms == 700


def test_simulator_pruned_top1_end_to_end_create_sign_backup_and_restore(
    mocker, tmp_path
):
    import json
    from shrincs_poc.device_bridge import NativeCBridge
    from shrincs_poc.export import decode_envelope
    from shrincs_poc.simulator import SimulatorApp

    app = SimulatorApp.__new__(SimulatorApp)
    app.ctx = mocker.Mock()
    app.ctx.input.wait_for_button.return_value = "select"
    app.running = True
    app.error = None
    app.logged_in = False
    app.sd_dir = tmp_path / "sd"
    app.kef_path = app.sd_dir / "shrincs_key.kef"
    app.bridge = NativeCBridge()
    app.key_seckey = None
    app.key_pubkey = None
    app.key_p521_priv = None
    app.key_p521_pub = None
    app.key_fingerprint = None
    app.key_bxmss8_cache = None
    app.key_sl_top_cache = None
    app.key_prune_top1 = False
    app.stateful_allowed = False
    app.leaf_counter = 0
    app._sign_hybrid = False
    app._sign_stateful = True
    app.last_exported_envelope_path = None
    app.last_message_bytes = b""
    app.login = mocker.Mock()
    app.home = mocker.Mock()
    app.current = app.login

    # 1. Create Pruned Top-1 key -> skips Layer 4 cache, enables stateful leaves
    assert app.create_key_pruned_top1() == 1
    assert app.key_prune_top1 is True
    assert app.key_sl_top_cache is None
    assert app.key_bxmss8_cache is not None
    assert app.stateful_allowed is True
    kg_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Key Ready (Pruned Top-1)" in kg_text

    # 2. Voluntary stateless sign -> verifies, doesn't burn leaf 0, records prune_top1 + grind_trials
    app._sign_hybrid = False
    app._sign_stateful = False
    assert app.load_message_sd() == 0
    assert app.leaf_counter == 0
    assert app.stateful_allowed is True
    sl_env = decode_envelope(app.last_exported_envelope_path.read_bytes())
    assert len(sl_env.shrincs_sig) == 5777
    sl_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Signed (Stateless Pruned)" in sl_text
    sl_meta = json.loads(
        app.last_exported_envelope_path.with_suffix(".json").read_text(encoding="utf-8")
    )
    assert sl_meta["prune_top1"] is True
    assert sl_meta["grind_trials"] >= 1

    # 3. Backup KEF v20, then restore -> auto-detects prune_top1, stays stateless-only!
    assert app.backup_key() == 0
    assert app.load_key() == 1
    assert app.stateful_allowed is False
    assert app.key_prune_top1 is True
    assert app.key_sl_top_cache is None
    restore_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "Loaded (STATELESS-ONLY)" in restore_text
    assert "Pruned Top-1 (2^31)" in restore_text

    # 4. Sign stateless after restore and verify with unmodified shrincs_verify
    app._sign_stateful = False
    assert app.load_message_sd() == 0
    assert app.verify_signature() == 0
    v_text = app.ctx.display.draw_centered_text.call_args[0][0]
    assert "SHRINCS VALID" in v_text
    assert "Sig: 5777 B" in v_text
