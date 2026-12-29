"""Krux SHRINCS-only hardware UI for WonderMV (dan) and Yahboom (goE).

Reuses Krux's real K210 hardware drivers (display, touch, buttons, camera,
CameraEntropy, QRCodeCapture, FileManager, SDHandler, kef, uUR, wdt,
power_manager) and calls the native `shrincs` C module backed by K210
hardware SHA-256.
"""

import gc
import os
import time

try:
    import ujson as json
except ImportError:
    import json

import shrincs
from uUR import UR

from krux.display import FONT_HEIGHT
from krux.hashes import sha256 as sw_sha256, sha256_hw
from krux.kef import Cipher as KefCipher, wrap as kef_wrap, unwrap as kef_unwrap
from krux.pages import (
    Page,
    Menu,
    MENU_CONTINUE,
    MENU_EXIT,
    MENU_SHUTDOWN,
    ESC_KEY,
    LETTERS,
    UPPERCASE_LETTERS,
    NUM_SPECIAL_1,
    NUM_SPECIAL_2,
    DIGITS,
)
from krux.pages.capture_entropy import CameraEntropy
from krux.pages.file_manager import FileManager
from krux.pages.qr_capture import QRCodeCapture
from krux.qr import FORMAT_UR
from krux.sd_card import SDHandler
from krux.themes import theme
from krux.wdt import wdt

from shrincs_hw.envelope import (
    MODE_SHRINCS_STATEFUL,
    MODE_SHRINCS_STATELESS,
    MODE_HYBRID_P521_STATEFUL,
    MODE_HYBRID_P521_STATELESS,
    PURE_SHRINCS_CTX,
    HYBRID_P521_CTX,
    encode_envelope,
    decode_envelope,
    encode_ur_bytes_cbor,
    decode_ur_bytes_cbor,
    format_review_text,
    hex_encode,
)
from shrincs_hw.storage import (
    KEF_VERSION_GCM,
    KEF_DEFAULT_ITERATIONS,
    KEF_DEFAULT_ID,
    load_state,
    init_state,
    next_backup_counter,
    derive_iv12,
    reserve_next_leaf,
    pack_key_backup_plaintext,
    unpack_key_backup_plaintext,
)

FLASH_DIR = "/flash"
FLASH_BACKUP_PATH = "/flash/shrincs_key.kef"
MAX_SD_MESSAGE_BYTES = 16384
TEST_OVERFLOW_MESSAGE = b"KRUX-SHRINCS-OVERFLOW-DEMO-" * 10


def _sha256_bytes(data):
    return sw_sha256(data).digest()


def _elapsed_ms(start_ms):
    diff = time.ticks_diff(time.ticks_ms(), start_ms)
    return 0 if diff < 0 else diff


def format_elapsed_ms(elapsed_ms):
    """Format an elapsed millisecond duration cleanly for K210 LCD lines."""
    ms = 0 if elapsed_ms < 0 else int(elapsed_ms)
    if ms < 1000:
        return "%d ms" % ms
    return "%d.%03d s" % (ms // 1000, ms % 1000)


def _warmup_hw_sha256():
    """Warm up K210 SHA-256 peripheral before KEF PBKDF2-HMAC-SHA256 calls."""
    try:
        sha256_hw(b"").digest()
    except Exception:
        pass


def _random_iv12(seckey, entropy):
    """Derive a 12-byte GCM IV from camera entropy, monotonic counter, and ticks.

    Krux's MaixPy has no OS random source; raises ValueError if entropy is missing.
    """
    counter = next_backup_counter(base_dir=FLASH_DIR)
    return derive_iv12(
        entropy, seckey, counter, time.ticks_us(), shrincs.hkdf_sha256
    )


class ShrincsSession:
    """In-RAM active key session (cleared on logout/shutdown)."""

    def __init__(
        self,
        seckey,
        pubkey,
        p521_priv,
        p521_pub,
        restored_backup=False,
        prune_top1=False,
    ):
        self.seckey = seckey
        self.pubkey = pubkey
        self.p521_priv = p521_priv or b""
        self.p521_pub = p521_pub or b""
        self.fingerprint = _sha256_bytes(pubkey)
        self.fp_hex = hex_encode(self.fingerprint)
        self.restored_backup = restored_backup
        self.prune_top1 = bool(prune_top1)

    @property
    def has_p521(self):
        return len(self.p521_priv) == 66 and len(self.p521_pub) == 133

    def clear(self):
        self.seckey = b""
        self.pubkey = b""
        self.p521_priv = b""
        self.p521_pub = b""
        self.fingerprint = b""
        self.fp_hex = ""
        shrincs.clear_cache()
        gc.collect()


class ProgressRenderer:
    """Throttled LCD progress bar + WDT feed callback for native C ops."""

    def __init__(self, ctx, title):
        self.ctx = ctx
        self.title = title
        self.last_draw_ms = 0
        self.last_stage = ""

    def __call__(self, stage, done, total):
        wdt.feed()
        now = time.ticks_ms()
        if (
            stage == self.last_stage
            and done < total
            and time.ticks_diff(now, self.last_draw_ms) < 250
        ):
            return
        self.last_stage = stage
        self.last_draw_ms = now
        pct = 100 if total <= 0 else min(100, (done * 100) // total)
        self.ctx.display.clear()
        self.ctx.display.draw_centered_text(
            "%s\n\n%s\n%d / %d (%d%%)" % (self.title, stage, done, total, pct)
        )


class ShrincsBasePage(Page):
    """Shared helpers for SHRINCS hardware pages."""

    def _capture_pin(self, title="Enter KEF PIN"):
        pin = self.capture_from_keypad(
            title,
            [DIGITS, LETTERS, UPPERCASE_LETTERS, NUM_SPECIAL_1, NUM_SPECIAL_2],
        )
        if pin == ESC_KEY:
            return None
        if not pin:
            self.flash_error("PIN cannot be empty")
            return None
        return pin

    def _display_ur_bytes(self, raw_bytes, title=""):
        cbor = encode_ur_bytes_cbor(raw_bytes)
        ur_obj = UR("bytes", cbor)
        self.display_qr_codes(ur_obj, qr_format=FORMAT_UR, title=title)

    def _show_timed_result(self, text, color=None):
        """Hold a timed result on screen until the user presses a button/touch."""
        self.ctx.display.clear()
        if color is None:
            color = theme.go_color
        self.ctx.display.draw_centered_text(text, color)
        self.ctx.input.wait_for_button()

    def _verify_signature_flow(self):
        """Verify a KSH1 .ksh envelope + .msg from SD card or ur:bytes QR."""
        source_menu = Menu(
            self.ctx,
            [
                ("Verify from SD", lambda: 1),
                ("Verify QR (ur:bytes)", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, choice = source_menu.run_loop()
        if choice is None:
            return MENU_CONTINUE

        env_bytes = None
        msg_bytes = None
        if choice == 1:
            if not self.has_sd_card():
                self.flash_error("SD card not detected")
                return MENU_CONTINUE
            env_path = FileManager(self.ctx).select_file(file_extension=".ksh")
            if not env_path:
                return MENU_CONTINUE
            try:
                with open(env_path, "rb") as f:
                    env_bytes = f.read(16384)
            except Exception as e:
                self.flash_error("Read .ksh failed: %s" % repr(e))
                return MENU_CONTINUE

            # Look for sibling .msg automatically, otherwise ask user to pick
            sibling_msg = env_path[:-4] + ".msg"
            try:
                with open(sibling_msg, "rb") as f:
                    msg_bytes = f.read(MAX_SD_MESSAGE_BYTES + 1)
            except OSError:
                msg_path = FileManager(self.ctx).select_file()
                if not msg_path:
                    return MENU_CONTINUE
                try:
                    with open(msg_path, "rb") as f:
                        msg_bytes = f.read(MAX_SD_MESSAGE_BYTES + 1)
                except Exception as e:
                    self.flash_error("Read msg failed: %s" % repr(e))
                    return MENU_CONTINUE
        else:
            qr_data, qr_fmt = QRCodeCapture(self.ctx).qr_capture_loop()
            if qr_data is None:
                return MENU_CONTINUE
            try:
                if qr_fmt == FORMAT_UR and hasattr(qr_data, "cbor"):
                    env_bytes = decode_ur_bytes_cbor(qr_data.cbor)
                elif isinstance(qr_data, bytes):
                    env_bytes = qr_data
                else:
                    env_bytes = qr_data.encode("utf-8")
            except Exception as e:
                self.flash_error("Bad QR envelope: %s" % repr(e))
                return MENU_CONTINUE

            msg_text = self.capture_from_keypad(
                "Enter signed message",
                [LETTERS, UPPERCASE_LETTERS, NUM_SPECIAL_1, NUM_SPECIAL_2],
            )
            if msg_text == ESC_KEY:
                return MENU_CONTINUE
            msg_bytes = msg_text.encode("utf-8")

        if len(msg_bytes) > MAX_SD_MESSAGE_BYTES:
            self.flash_error("Message exceeds %dB limit" % MAX_SD_MESSAGE_BYTES)
            return MENU_CONTINUE

        try:
            env = decode_envelope(env_bytes)
        except Exception as e:
            self.flash_error("Invalid envelope:\n%s" % str(e))
            return MENU_CONTINUE

        if _sha256_bytes(msg_bytes) != env["msg_sha256"]:
            self.flash_error("INVALID:\nMessage SHA-256 mismatch")
            return MENU_CONTINUE

        self.ctx.display.clear()
        self.ctx.display.draw_centered_text("Verifying SHRINCS\non K210 HW...")
        wdt.feed()

        try:
            t_verify_start = time.ticks_ms()
            shrincs_ok = shrincs.verify(
                env["pubkey"], msg_bytes, env["shrincs_sig"], env["ctx"]
            )
            p521_ok = True
            is_hybrid = env["mode"] in (
                MODE_HYBRID_P521_STATEFUL,
                MODE_HYBRID_P521_STATELESS,
            )
            if is_hybrid:
                self.ctx.display.clear()
                self.ctx.display.draw_centered_text("Verifying P-521...")
                p521_ok = shrincs.p521_verify(
                    env["p521_pub"], msg_bytes, env["p521_sig"]
                )
            verify_ms = _elapsed_ms(t_verify_start)
        except Exception as e:
            self.flash_error("Verify error:\n%s" % str(e))
            return MENU_CONTINUE

        fp_short = hex_encode(_sha256_bytes(env["pubkey"]))[:12]
        if shrincs_ok and p521_ok:
            label = "HYBRID VALID" if is_hybrid else "SHRINCS VALID"
            self._show_timed_result(
                "%s\nFP: %s\nSig: %d B\nVerify: %s\n\nPress to continue"
                % (
                    label,
                    fp_short,
                    len(env["shrincs_sig"]),
                    format_elapsed_ms(verify_ms),
                )
            )
        else:
            self.flash_error(
                "SIGNATURE INVALID\nSHRINCS=%s P521=%s" % (shrincs_ok, p521_ok)
            )
        return MENU_CONTINUE


class ShrincsLoginPage(ShrincsBasePage):
    """Login menu: Create key, Load KEF backup, Verify signature, Shutdown."""

    def __init__(self, ctx):
        super().__init__(
            ctx,
            Menu(
                ctx,
                [
                    ("Create SHRINCS key", self.create_key),
                    ("Load SHRINCS key", self.load_key),
                    ("Verify signature", self._verify_signature_flow),
                    ("Shutdown", lambda: MENU_SHUTDOWN),
                ],
                back_label=None,
            ),
        )
        self.session = None

    def run(self):
        _, status = self.menu.run_loop()
        if status == MENU_SHUTDOWN:
            return None
        return self.session

    def create_key(self):
        profile_menu = Menu(
            self.ctx,
            [
                ("Standard (2^40 SL)", lambda: 1),
                ("Pruned Top-1 (2^31)", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, profile_choice = profile_menu.run_loop()
        if profile_choice is None:
            return MENU_CONTINUE
        prune_top1 = profile_choice == 2

        self.ctx.display.clear()
        self.ctx.display.draw_centered_text(
            "SHRINCS POC Keygen\n\nCapture 2 camera frames\nfor 48-byte HKDF seed.\n\nResearch-only BXMSS-8\n(256 stateful leaves)"
        )
        self.ctx.input.wait_for_button()

        frames = []
        for idx in (1, 2):
            self.ctx.display.clear()
            self.ctx.display.draw_centered_text("Camera entropy\nFrame %d of 2" % idx)
            time.sleep_ms(600)
            digest = CameraEntropy(self.ctx).capture(show_entropy_details=False)
            if digest is None:
                return MENU_CONTINUE
            frames.append(digest)

        if frames[0] == frames[1]:
            self.flash_error("Identical frames\nMove the camera\nand retry")
            return MENU_CONTINUE

        seed = shrincs.hkdf_sha256(
            frames[0] + frames[1],
            salt=b"krux-shrincs-camera-v1",
            info=b"krux-shrincs-seed-48",
            out_len=shrincs.SEED_BYTES,
        )
        del frames
        gc.collect()

        progress = ProgressRenderer(
            self.ctx,
            "Keygen Pruned + P-521" if prune_top1 else "Keygen BXMSS-8 + P-521",
        )
        t_keygen_start = time.ticks_ms()
        seckey, pubkey, p521_priv, p521_pub, _ = shrincs.keygen(
            seed,
            shrincs.FXMSS_SHAPE_BALANCED,
            shrincs.FXMSS_DEPTH,
            False,
            progress,
            prune_top1,
        )
        keygen_ms = _elapsed_ms(t_keygen_start)
        del seed
        gc.collect()

        # Commit initial Store-then-Sign counter = 0 on /flash SPIFFS
        init_state(pubkey, _sha256_bytes, base_dir=FLASH_DIR)

        self.session = ShrincsSession(
            seckey,
            pubkey,
            p521_priv,
            p521_pub,
            restored_backup=False,
            prune_top1=prune_top1,
        )
        ready_hdr = (
            "Key Ready (Pruned Top-1)" if prune_top1 else "Key Ready (256 leaves)"
        )
        self._show_timed_result(
            "%s\nFP: %s\nKeygen: %s\n\nPress to continue"
            % (ready_hdr, self.session.fp_hex[:16], format_elapsed_ms(keygen_ms))
        )
        return MENU_EXIT

    def load_key(self):
        _warmup_hw_sha256()
        loc_menu = Menu(
            self.ctx,
            [
                ("Load KEF from SD", lambda: 1),
                ("Load KEF from Flash", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, choice = loc_menu.run_loop()
        if choice is None:
            return MENU_CONTINUE

        kef_bytes = None
        if choice == 1:
            if not self.has_sd_card():
                self.flash_error("SD card not detected")
                return MENU_CONTINUE
            kef_path = FileManager(self.ctx).select_file(file_extension=".kef")
            if not kef_path:
                return MENU_CONTINUE
            try:
                with open(kef_path, "rb") as f:
                    kef_bytes = f.read(4096)
            except Exception as e:
                self.flash_error("Read failed: %s" % repr(e))
                return MENU_CONTINUE
        else:
            try:
                with open(FLASH_BACKUP_PATH, "rb") as f:
                    kef_bytes = f.read(4096)
            except OSError:
                self.flash_error("No backup in /flash")
                return MENU_CONTINUE

        pin = self._capture_pin("Enter backup PIN")
        if not pin:
            return MENU_CONTINUE

        self.ctx.display.clear()
        self.ctx.display.draw_centered_text("Decrypting KEF v20...")
        wdt.feed()
        try:
            id_bytes, version, iterations, payload = kef_unwrap(kef_bytes)
            if version != KEF_VERSION_GCM:
                raise ValueError("Only KEF v20 supported")
            cipher = KefCipher(pin, id_bytes, iterations)
            plain = cipher.decrypt(payload, version)
            if not plain:
                raise ValueError("Wrong PIN or corrupt KEF")
            seckey, p521_priv = unpack_key_backup_plaintext(plain)
            pubkey = shrincs.pubkey_from_seckey(seckey)
            p521_pub = shrincs.p521_pubkey_from_priv(p521_priv) if p521_priv else b""
            is_pruned = bool(shrincs.is_pruned_top1(seckey))
            cache_ms = 0
            if not is_pruned:
                progress = ProgressRenderer(self.ctx, "Caching SL top tree")
                t_cache_start = time.ticks_ms()
                shrincs.build_sl_cache(seckey, progress)
                cache_ms = _elapsed_ms(t_cache_start)
        except Exception as e:
            self.flash_error("Load failed:\n%s" % str(e))
            return MENU_CONTINUE

        # Security boundary: restored backups ALWAYS start stateless-only!
        self.session = ShrincsSession(
            seckey,
            pubkey,
            p521_priv,
            p521_pub,
            restored_backup=True,
            prune_top1=is_pruned,
        )
        if is_pruned:
            self._show_timed_result(
                "Loaded (STATELESS-ONLY)\nPruned Top-1 (2^31)\nFP: %s\n\nPress to continue"
                % self.session.fp_hex[:16]
            )
        else:
            self._show_timed_result(
                "Loaded (STATELESS-ONLY)\nFP: %s\nSL Cache: %s\n\nPress to continue"
                % (self.session.fp_hex[:16], format_elapsed_ms(cache_ms))
            )
        return MENU_EXIT


class ShrincsHomePage(ShrincsBasePage):
    """Home menu after key is loaded."""

    def __init__(self, ctx, session):
        self.session = session
        super().__init__(
            ctx,
            Menu(
                ctx,
                [
                    ("Sign", self.sign_menu),
                    ("Public key", self.public_key_view),
                    ("Backup SHRINCS key", self.backup_key),
                    ("Verify signature", self._verify_signature_flow),
                    ("State status", self.state_status),
                    ("Shutdown", lambda: MENU_SHUTDOWN),
                ],
                back_label=None,
            ),
        )

    def run(self):
        _, status = self.menu.run_loop()
        return status != MENU_SHUTDOWN

    def _state_summary(self):
        if self.session.restored_backup:
            return "STATELESS-ONLY\n(restored backup)"
        st = load_state(self.session.pubkey, _sha256_bytes, base_dir=FLASH_DIR)
        if st is None:
            return "STATELESS-ONLY\n(no flash state)"
        used = st[2]
        rem = max(0, shrincs.MAX_LEAVES - used)
        if rem == 0:
            return "EXHAUSTED (%d/%d)\nStateless fallback" % (used, shrincs.MAX_LEAVES)
        return "Stateful: %d/%d left\n(next leaf #%d)" % (
            rem,
            shrincs.MAX_LEAVES,
            used,
        )

    def state_status(self):
        self.ctx.display.clear()
        self.ctx.display.draw_centered_text(
            "SHRINCS BXMSS-8 POC\nFP: %s\nProfile: %s\n\n%s\n\nP-521: %s"
            % (
                self.session.fp_hex[:16],
                "Pruned Top-1" if self.session.prune_top1 else "Standard",
                self._state_summary(),
                "Enabled" if self.session.has_p521 else "None",
            )
        )
        self.ctx.input.wait_for_button()
        return MENU_CONTINUE

    def public_key_view(self):
        menu = Menu(
            self.ctx,
            [
                ("Show QR (ur:bytes)", lambda: 1),
                ("Save pubkey to SD", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, choice = menu.run_loop()
        if choice is None:
            return MENU_CONTINUE
        if choice == 1:
            self._display_ur_bytes(
                self.session.pubkey, title="FP: %s" % self.session.fp_hex[:12]
            )
        elif choice == 2:
            if not self.has_sd_card():
                self.flash_error("SD card not detected")
                return MENU_CONTINUE
            try:
                stem = "shrincs-%s" % self.session.fp_hex[:8]
                with SDHandler() as sd:
                    sd.write_binary("%s.pub" % stem, self.session.pubkey)
                    if self.session.has_p521:
                        sd.write_binary("%s.p521.pub" % stem, self.session.p521_pub)
                self.flash_success("Saved %s.pub to SD" % stem)
            except Exception as e:
                self.flash_error("SD save error:\n%s" % str(e))
        return MENU_CONTINUE

    def backup_key(self):
        _warmup_hw_sha256()
        pin1 = self._capture_pin("Set backup PIN")
        if not pin1:
            return MENU_CONTINUE
        pin2 = self._capture_pin("Confirm backup PIN")
        if not pin2:
            return MENU_CONTINUE
        if pin1 != pin2:
            self.flash_error("PINs do not match")
            return MENU_CONTINUE

        dest_menu = Menu(
            self.ctx,
            [
                ("Save KEF to SD", lambda: 1),
                ("Save KEF to Flash", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, dest = dest_menu.run_loop()
        if dest is None:
            return MENU_CONTINUE

        self.ctx.display.clear()
        self.ctx.display.draw_centered_text("Camera entropy\nfor backup IV")
        time.sleep_ms(600)
        iv_entropy = CameraEntropy(self.ctx).capture(show_entropy_details=False)
        if iv_entropy is None:
            self.flash_error("Entropy required\nfor backup IV")
            return MENU_CONTINUE

        self.ctx.display.clear()
        self.ctx.display.draw_centered_text("Encrypting KEF v20...")
        wdt.feed()
        try:
            plain = pack_key_backup_plaintext(
                self.session.seckey, self.session.p521_priv
            )
            iv = _random_iv12(self.session.seckey, iv_entropy)
            cipher = KefCipher(pin1, KEF_DEFAULT_ID, KEF_DEFAULT_ITERATIONS)
            payload = cipher.encrypt(plain, KEF_VERSION_GCM, iv=iv)
            kef_bytes = kef_wrap(
                KEF_DEFAULT_ID, KEF_VERSION_GCM, KEF_DEFAULT_ITERATIONS, payload
            )
            if dest == 1:
                if not self.has_sd_card():
                    self.flash_error("SD card not detected")
                    return MENU_CONTINUE
                fname = "shrincs-%s.kef" % self.session.fp_hex[:8]
                with SDHandler() as sd:
                    sd.write_binary(fname, kef_bytes)
                self.flash_success("Saved /sd/%s" % fname)
            else:
                with open(FLASH_BACKUP_PATH, "wb") as f:
                    f.write(kef_bytes)
                self.flash_success("Saved /flash backup")
        except Exception as e:
            self.flash_error("Backup failed:\n%s" % str(e))
        return MENU_CONTINUE

    def _can_sign_stateful(self):
        if self.session.restored_backup:
            return False
        st = load_state(self.session.pubkey, _sha256_bytes, base_dir=FLASH_DIR)
        if st is None:
            return False
        return st[2] < shrincs.MAX_LEAVES

    def sign_menu(self):
        items = [
            ("SHRINCS Message", lambda: 1),
            (
                "SHRINCS + P-521",
                (lambda: 2) if self.session.has_p521 else None,
            ),
        ]
        submenu = Menu(self.ctx, items, back_status=lambda: None)
        _, mode_idx = submenu.run_loop()
        if mode_idx is None:
            return MENU_CONTINUE
        return self._sign_mode_menu(hybrid=(mode_idx == 2))

    def _sign_mode_menu(self, hybrid=False):
        can_sf = self._can_sign_stateful()
        mode_menu = Menu(
            self.ctx,
            [
                ("Stateful (BXMSS-8)", (lambda: 1) if can_sf else None),
                ("Stateless (SLH-DSA)", lambda: 2),
            ],
            back_status=lambda: None,
        )
        _, sig_mode = mode_menu.run_loop()
        if sig_mode is None:
            return MENU_CONTINUE
        return self._sign_flow(hybrid=hybrid, want_stateful=(sig_mode == 1))

    def _acquire_message(self):
        src_menu = Menu(
            self.ctx,
            [
                ("Scan QR", lambda: 1),
                ("Load from SD", lambda: 2),
                ("Type message", lambda: 3),
                ("Test overflow msg", lambda: 4),
            ],
            back_status=lambda: None,
        )
        _, src = src_menu.run_loop()
        if src is None:
            return None
        if src == 1:
            qr_data, qr_fmt = QRCodeCapture(self.ctx).qr_capture_loop()
            if qr_data is None:
                return None
            if qr_fmt == FORMAT_UR and hasattr(qr_data, "cbor"):
                try:
                    return decode_ur_bytes_cbor(qr_data.cbor)
                except Exception:
                    return qr_data.cbor
            if isinstance(qr_data, bytes):
                return qr_data
            return qr_data.encode("utf-8")
        if src == 2:
            if not self.has_sd_card():
                self.flash_error("SD card not detected")
                return None
            path = FileManager(self.ctx).select_file()
            if not path:
                return None
            try:
                with open(path, "rb") as f:
                    data = f.read(MAX_SD_MESSAGE_BYTES + 1)
                if len(data) > MAX_SD_MESSAGE_BYTES:
                    self.flash_error("File > %dB limit" % MAX_SD_MESSAGE_BYTES)
                    return None
                return data
            except Exception as e:
                self.flash_error("Read error: %s" % repr(e))
                return None
        if src == 3:
            text = self.capture_from_keypad(
                "Message to sign",
                [LETTERS, UPPERCASE_LETTERS, NUM_SPECIAL_1, NUM_SPECIAL_2],
            )
            if text == ESC_KEY:
                return None
            return text.encode("utf-8")
        return TEST_OVERFLOW_MESSAGE

    def _sign_flow(self, hybrid=False, want_stateful=True):
        message = self._acquire_message()
        if message is None:
            return MENU_CONTINUE

        ctx_bytes = HYBRID_P521_CTX if hybrid else PURE_SHRINCS_CTX
        mode_label = "SHRINCS + P-521" if hybrid else "SHRINCS Message"
        review = format_review_text(message, ctx_bytes, mode_label, _sha256_bytes)

        self.ctx.display.clear()
        self.ctx.display.draw_hcentered_text(review, FONT_HEIGHT)
        if not self.prompt("Sign this payload?", self.ctx.display.height() - 4 * FONT_HEIGHT):
            return MENU_CONTINUE

        # STORE-THEN-SIGN: commit incremented leaf counter in /flash BEFORE signing!
        if (not want_stateful) or self.session.restored_backup:
            use_stateful, used_ctr, new_ctr = (False, 0, -1)
        else:
            use_stateful, used_ctr, new_ctr = reserve_next_leaf(
                self.session.pubkey,
                shrincs.MAX_LEAVES,
                _sha256_bytes,
                base_dir=FLASH_DIR,
            )

        sig_kind = (
            "Stateful #%d" % used_ctr
            if use_stateful
            else ("Stateless Pruned" if self.session.prune_top1 else "Stateless SLH-DSA")
        )
        progress = ProgressRenderer(self.ctx, "Signing (%s)" % sig_kind)
        try:
            t_sign_start = time.ticks_ms()
            shrincs_sig = shrincs.sign(
                self.session.seckey,
                message,
                ctx_bytes,
                use_stateful,
                used_ctr,
                None,
                progress,
                self.session.prune_top1,
            )
            shrincs_sign_ms = _elapsed_ms(t_sign_start)
            p521_sig = None
            p521_sign_ms = 0
            if hybrid:
                self.ctx.display.clear()
                self.ctx.display.draw_centered_text("Signing P-521...")
                t_p521_start = time.ticks_ms()
                p521_sig = shrincs.p521_sign(self.session.p521_priv, message)
                p521_sign_ms = _elapsed_ms(t_p521_start)
        except Exception as e:
            self.flash_error("Sign failed:\n%s" % str(e))
            return MENU_CONTINUE

        # Local self-verify before exporting
        self.ctx.display.clear()
        self.ctx.display.draw_centered_text("Self-verifying...")
        wdt.feed()
        t_verify_start = time.ticks_ms()
        ok = shrincs.verify(self.session.pubkey, message, shrincs_sig, ctx_bytes)
        if ok and hybrid:
            ok = shrincs.p521_verify(self.session.p521_pub, message, p521_sig)
        self_verify_ms = _elapsed_ms(t_verify_start)
        if not ok:
            self.flash_error("SELF-VERIFY FAILED!\nAborted export.")
            return MENU_CONTINUE

        if hybrid:
            timing_text = (
                "Signed (%s)\nSig: %d B + P-521\n\n"
                "SHRINCS: %s\nP-521: %s\nTotal: %s\nVerify: %s\n\n"
                "Press to continue"
                % (
                    sig_kind,
                    len(shrincs_sig),
                    format_elapsed_ms(shrincs_sign_ms),
                    format_elapsed_ms(p521_sign_ms),
                    format_elapsed_ms(shrincs_sign_ms + p521_sign_ms),
                    format_elapsed_ms(self_verify_ms),
                )
            )
        else:
            timing_text = (
                "Signed (%s)\nSig: %d B\n\n"
                "Sign: %s\nVerify: %s\n\n"
                "Press to continue"
                % (
                    sig_kind,
                    len(shrincs_sig),
                    format_elapsed_ms(shrincs_sign_ms),
                    format_elapsed_ms(self_verify_ms),
                )
            )
        self._show_timed_result(timing_text)

        if hybrid:
            env_mode = (
                MODE_HYBRID_P521_STATEFUL
                if use_stateful
                else MODE_HYBRID_P521_STATELESS
            )
        else:
            env_mode = (
                MODE_SHRINCS_STATEFUL if use_stateful else MODE_SHRINCS_STATELESS
            )

        msg_sha256 = _sha256_bytes(message)
        env_bytes = encode_envelope(
            env_mode,
            self.session.pubkey,
            ctx_bytes,
            msg_sha256,
            shrincs_sig,
            p521_pub=self.session.p521_pub if hybrid else None,
            p521_sig=p521_sig,
        )

        self._export_menu(
            hybrid=hybrid,
            use_stateful=use_stateful,
            used_ctr=used_ctr,
            new_ctr=new_ctr,
            shrincs_sig=shrincs_sig,
            p521_sig=p521_sig,
            env_bytes=env_bytes,
            message=message,
            msg_sha256=msg_sha256,
            ctx_bytes=ctx_bytes,
            shrincs_sign_ms=shrincs_sign_ms,
            p521_sign_ms=p521_sign_ms,
            self_verify_ms=self_verify_ms,
        )
        return MENU_CONTINUE

    def _export_menu(
        self,
        hybrid,
        use_stateful,
        used_ctr,
        new_ctr,
        shrincs_sig,
        p521_sig,
        env_bytes,
        message,
        msg_sha256,
        ctx_bytes,
        shrincs_sign_ms=0,
        p521_sign_ms=0,
        self_verify_ms=0,
    ):
        kind_tag = "sf%03d" % used_ctr if use_stateful else "sl"
        prefix = "hyb" if hybrid else "shr"
        stem = "%s_%s_%s" % (prefix, kind_tag, hex_encode(msg_sha256)[:8])

        while True:
            exp_menu = Menu(
                self.ctx,
                [
                    ("Show Animated QR", lambda: 1),
                    ("Save to SD card", lambda: 2),
                    ("Done", lambda: 3),
                ],
                back_label=None,
            )
            _, choice = exp_menu.run_loop()
            if choice == 1:
                self._display_ur_bytes(
                    env_bytes,
                    title="%s (%dB)" % ("Hybrid" if hybrid else "SHRINCS", len(env_bytes)),
                )
            elif choice == 2:
                if not self.has_sd_card():
                    self.flash_error("SD card not detected")
                    continue
                meta = {
                    "schema": "krux-shrincs-hw-v1",
                    "hybrid_p521": hybrid,
                    "stateful": use_stateful,
                    "prune_top1": self.session.prune_top1,
                    "used_leaf_ctr": used_ctr if use_stateful else None,
                    "new_flash_ctr": new_ctr,
                    "pubkey_hex": hex_encode(self.session.pubkey),
                    "fingerprint_hex": self.session.fp_hex,
                    "ctx_hex": hex_encode(ctx_bytes),
                    "msg_sha256_hex": hex_encode(msg_sha256),
                    "shrincs_sig_bytes": len(shrincs_sig),
                    "p521_sig_bytes": len(p521_sig) if p521_sig else 0,
                    "envelope_bytes": len(env_bytes),
                    "shrincs_sign_ms": shrincs_sign_ms,
                    "p521_sign_ms": p521_sign_ms,
                    "sign_total_ms": shrincs_sign_ms + p521_sign_ms,
                    "self_verify_ms": self_verify_ms,
                }
                try:
                    with SDHandler() as sd:
                        sd.write_binary("%s.sig" % stem, shrincs_sig)
                        sd.write_binary("%s.ksh" % stem, env_bytes)
                        sd.write_binary("%s.msg" % stem, message)
                        sd.write("%s.json" % stem, json.dumps(meta))
                    self.flash_success("Saved /sd/%s.*" % stem)
                except Exception as e:
                    self.flash_error("SD save failed:\n%s" % str(e))
            else:
                break


def run_shrincs_app(ctx):
    """Main Login -> Home lifecycle for the SHRINCS-only K210 firmware."""
    _warmup_hw_sha256()
    while True:
        login_page = ShrincsLoginPage(ctx)
        session = login_page.run()
        del login_page
        gc.collect()
        if session is None:
            break

        home_page = ShrincsHomePage(ctx, session)
        keep_running = home_page.run()
        del home_page
        session.clear()
        del session
        gc.collect()
        if not keep_running:
            break
