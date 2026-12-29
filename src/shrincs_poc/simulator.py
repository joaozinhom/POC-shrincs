import gc
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time

from .device_bridge import (
    BACKEND_LOGGER,
    K210EmulatorBridge,
    NativeCBridge,
    POC_FXMSS_DEPTH,
    POC_FXMSS_MAX_LEAVES,
    POC_FXMSS_SHAPE_BALANCED,
    configure_backend_logging,
)
from .entropy import capture_camera_frame_bytes, evaluate_frame_entropy
from .export import (
    MODE_HYBRID_P521_STATEFUL,
    MODE_HYBRID_P521_STATELESS,
    MODE_SHRINCS_STATEFUL,
    MODE_SHRINCS_STATELESS,
    SignatureEnvelope,
    decode_envelope,
    encode_animated_ur_parts,
    encode_envelope,
    export_to_sd,
    find_latest_sd_export,
    format_review_text,
    kef_v20_unwrap,
    kef_v20_wrap,
)
from .hardware import MockContext
from .pages import Home, Login, MENU_CONTINUE

DEVICE_CHOICES = (
    "amigo",
    "m5stickv",
    "pc",
    "dock",
    "yahboom",
    "cube",
    "wonder-mv",
    "wonder-k",
    "tzt",
    "embed-fire",
)

DEVICE_CONSTANTS = {
    "amigo": "AMIGO",
    "m5stickv": "M5STICKV",
    "pc": "PC",
    "dock": "DOCK",
    "yahboom": "YAHBOOM",
    "cube": "CUBE",
    "wonder-mv": "WONDER_MV",
    "wonder-k": "WONDER_K",
    "tzt": "TZT",
    "embed-fire": "EMBEDFIRE",
}

POC_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SD_DIR = POC_ROOT / "emulator/artifacts/sd_export"
DEFAULT_KEF_PATH = DEFAULT_SD_DIR / "shrincs_key.kef"
DEFAULT_KEF_PIN = b"krux-poc-pin"
DEFAULT_KEF_SALT = b"krux-shrincs-kef-v20"
DEFAULT_KEF_ITERS = 10_000
CTX_SHRINCS_MSG = b"krux-shrincs-message-v1"
CTX_HYBRID_P521 = b"krux-shrincs-p521-psbt-v1"
KRUX_GO_COLOR = 0xE007
KRUX_ERROR_COLOR = 0x00F8


def _elapsed_ms(start_monotonic: float) -> int:
    diff = int((time.monotonic() - start_monotonic) * 1000)
    return 0 if diff < 0 else diff


def format_elapsed_ms(elapsed_ms: int) -> str:
    """Format an elapsed millisecond duration identically to firmware/py/shrincs_hw/app.py."""
    ms = 0 if elapsed_ms < 0 else int(elapsed_ms)
    if ms < 1000:
        return "%d ms" % ms
    return "%d.%03d s" % (ms // 1000, ms % 1000)


def resolve_device(devices, name):
    try:
        constant = DEVICE_CONSTANTS[name]
    except KeyError:
        raise ValueError(f"Unknown device: {name}") from None
    return getattr(devices, constant)


def build_parser():
    import argparse

    parser = argparse.ArgumentParser(
        description="Run the standalone SHRINCS POC simulator"
    )
    parser.add_argument("--device", default="amigo", choices=DEVICE_CHOICES)
    parser.add_argument("--sequence", default="")
    parser.add_argument(
        "--backend",
        default="emulator",
        choices=("emulator", "native_c"),
        help="Crypto execution backend: emulator (K210 RV64 Renode, default) or native_c (host C)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING"),
        help="Backend terminal logging verbosity (default: INFO)",
    )
    return parser


class SimulatorApp:
    def __init__(self, device, backend="emulator", sd_dir=None, bridge=None):
        import runtime

        self.ctx = MockContext(device)
        self.ctx.input.is_running = lambda: self.running
        self.board_config = runtime.BOARD_CONFIG
        self.sequence_executor = runtime.SEQUENCE_EXECUTOR
        self.running = True
        self.error = None
        self.logged_in = False
        self.sd_dir = Path(sd_dir) if sd_dir is not None else DEFAULT_SD_DIR
        self.kef_path = self.sd_dir / "shrincs_key.kef"
        self.bridge = (
            bridge
            if bridge is not None
            else (K210EmulatorBridge() if backend == "emulator" else NativeCBridge())
        )

        # Loaded key state (restored KEF keys start stateless-only per spec)
        self.key_seckey = None
        self.key_pubkey = None
        self.key_p521_priv = None
        self.key_p521_pub = None
        self.key_fingerprint = None
        self.key_bxmss8_cache = None
        self.key_sl_top_cache = None
        self.key_prune_top1 = False
        self.stateful_allowed = False
        self.leaf_counter = 0

        # Current signing flow context
        self._sign_hybrid = False
        self._sign_stateful = True
        self.last_exported_envelope_path = None
        self.last_message_bytes = b""

        self.login = Login(self.ctx, self)
        self.home = Home(self.ctx, self)
        self.current = self.login
        self.splash_shown = False
        self.disclaimer_shown = False
        self.shown_error = False

    def run(self):
        try:
            self._run()
        except BaseException as error:
            self.error = error
            self.stop()

    def handle_key_event(self, key, buttons):
        self.ctx.input.push_key(key)
        if key == 13:
            buttons.buttons_control.enter_event_flag = True
        elif key == 1073741905:
            buttons.buttons_control.page_event_flag = True
        elif key == 1073741906:
            buttons.buttons_control.page_prev_event_flag = True

    def show_error(self, error):
        self.error = error
        self.shown_error = True
        self.running = False
        self.ctx.display.draw_centered_text(f"Error\n\n{error}")

    def _run(self):
        while self.running:
            if not self.splash_shown:
                self.ctx.display.draw_centered_text(
                    f"SHRINCS POC\nBackend: {self.bridge.backend_name}"
                )
                self.splash_shown = True
            if not self.disclaimer_shown:
                self.disclaimer_shown = True
                if self.sequence_executor is None:
                    self._show_message_and_wait(
                        "EXPERIMENTAL SHRINCS POC\n"
                        "Research only - NOT audited.\n"
                        "Stateful mode burns leaves.\n"
                        "Press any key to continue"
                    )
            result = self.current.run()
            if result == MENU_CONTINUE:
                result = None
            if result is None:
                time.sleep(0.01)
                continue
            if result == 2:
                self.stop()
            elif self.current is self.login and self.logged_in:
                self.current = self.home
            elif self.current is self.home and not self.logged_in:
                self.current = self.login
            gc.collect()

    def stop(self):
        self.running = False

    def shutdown(self):
        self.ctx.display.draw_centered_text("Shutting down")
        self.stop()
        return 2

    def unavailable(self):
        self.ctx.display.draw_centered_text("Not implemented yet\n\nPress any key")
        self.ctx.input.wait_for_button()
        return 0

    def _show_message_and_wait(self, text):
        self.ctx.display.draw_centered_text(text)
        return self.ctx.input.wait_for_button()

    def _show_timed_result(self, text, color=KRUX_GO_COLOR):
        self.ctx.display.draw_centered_text(text, color=color)
        return self.ctx.input.wait_for_button()

    def _make_progress_cb(self, title: str):
        def _cb(percent: int, stage: str, detail: str):
            if hasattr(self.ctx.display, "draw_progress"):
                self.ctx.display.draw_progress(title, stage, percent, detail)
            else:
                self.ctx.display.draw_centered_text(
                    f"{title}\n{stage} ({percent}%)\n{detail}"
                )

        return _cb

    # ==================== Key Creation / Load / Backup ====================

    def show_keygen_profile(self):
        from .pages import KeygenProfile

        result = KeygenProfile(self.ctx, self).run()
        return 0 if result == 0 else result

    def create_key_standard(self):
        return self.create_key(prune_top1=False)

    def create_key_pruned_top1(self):
        return self.create_key(prune_top1=True)

    def create_key(self, prune_top1: bool = False):
        """Multi-frame camera entropy (Krux CameraEntropy) -> K210 HKDF + BXMSS-8 keygen."""
        frame_digests = []
        camera = getattr(self.ctx, "camera", None)
        for idx in (1, 2):
            self._make_progress_cb("Camera Entropy")(
                (idx - 1) * 50, f"FRAME {idx}/2", "Measuring Shannon + stdev"
            )
            raw_frame, source = capture_camera_frame_bytes(camera)
            meas = evaluate_frame_entropy(raw_frame, source=source)
            BACKEND_LOGGER.info(
                "Entropy frame %d/2 [%s]: shannon=%.2f bits/px (%d bits) stdev=%d (%s) sha256=%s",
                idx,
                meas.source,
                meas.shannon_bits_per_px,
                meas.total_bits,
                meas.stdev_index,
                meas.level,
                meas.digest.hex()[:16],
            )
            frame_digests.append(meas.digest)

        seed_res = self.bridge.derive_seed_hkdf(
            frame_digests, progress_cb=self._make_progress_cb("K210 HKDF Seed")
        )
        t_keygen_start = time.monotonic()
        kg = self.bridge.keygen(
            seed_res.seed,
            POC_FXMSS_SHAPE_BALANCED,
            POC_FXMSS_DEPTH,
            progress_cb=self._make_progress_cb(
                "K210 Keygen (Pruned)" if prune_top1 else "K210 Keygen (HW SHA)"
            ),
            prune_top1=prune_top1,
        )
        keygen_ms = _elapsed_ms(t_keygen_start)

        self.key_seckey = kg.seckey
        self.key_pubkey = kg.pubkey
        self.key_p521_priv = kg.p521_priv
        self.key_p521_pub = kg.p521_pub
        self.key_fingerprint = kg.fingerprint
        self.key_bxmss8_cache = kg.bxmss8_cache
        self.key_sl_top_cache = kg.sl_top_cache
        self.key_prune_top1 = bool(prune_top1)
        self.stateful_allowed = True
        self.leaf_counter = 0
        self.logged_in = True
        self.current = self.home

        fp_hex = kg.fingerprint.hex()[:16]
        BACKEND_LOGGER.info(
            "Keygen complete: fp=%s prune_top1=%s keygen_ms=%d minstret=%d",
            fp_hex,
            prune_top1,
            keygen_ms,
            kg.minstret,
        )
        ready_hdr = (
            "Key Ready (Pruned Top-1)" if prune_top1 else "Key Ready (256 leaves)"
        )
        self._show_timed_result(
            "%s\nFP: %s\nKeygen: %s\n\nPress to continue"
            % (ready_hdr, fp_hex, format_elapsed_ms(keygen_ms))
        )
        return 1

    def backup_key(self):
        """Raw KEF v20 (AES-256-GCM on K210Aes) encrypted key backup + final hash."""
        if self.key_seckey is None or self.key_p521_priv is None:
            self._show_message_and_wait("No key loaded\nPress any key")
            return 0

        self.ctx.display.draw_centered_text(
            f"Encrypting raw KEF v20\non {self.bridge.backend_name}\n(K210Aes GCM)..."
        )
        raw_blob = self.key_seckey + self.key_p521_priv  # 82 + 66 = 148 bytes
        iv = secrets.token_bytes(12)
        enc = self.bridge.kef_encrypt(
            raw_blob,
            DEFAULT_KEF_PIN,
            DEFAULT_KEF_SALT,
            iv,
            iterations=DEFAULT_KEF_ITERS,
            progress_cb=self._make_progress_cb("K210 KEF Backup"),
        )
        self.sd_dir.mkdir(parents=True, exist_ok=True)
        wrapped = kef_v20_wrap(DEFAULT_KEF_SALT, DEFAULT_KEF_ITERS, enc.data)
        self.kef_path.write_bytes(wrapped)

        fp_hex = enc.fingerprint.hex()[:16]
        self._show_message_and_wait(
            "KEF v20 Backup Saved!\n"
            f"File: {self.kef_path.name}\n"
            f"Hash: {fp_hex}...\n"
            "(TODO: 5x5 TC visual grid)\n"
            f"RV64 inst: {enc.minstret}"
        )
        return 0

    def load_key(self):
        """Load raw KEF v20 backup via K210Aes decrypt (restores stateless-only per spec)."""
        if not self.kef_path.is_file():
            self._show_message_and_wait(
                "No KEF backup found.\nUse 'Create SHRINCS key'\nthen 'Backup SHRINCS key'."
            )
            return 0

        self.ctx.display.draw_centered_text(
            f"Decrypting KEF v20\non {self.bridge.backend_name}\n(K210Aes GCM)..."
        )
        salt, _ver, iters, raw_kef_payload = kef_v20_unwrap(self.kef_path.read_bytes())
        dec = self.bridge.kef_decrypt(
            raw_kef_payload,
            DEFAULT_KEF_PIN,
            salt,
            iterations=iters,
            progress_cb=self._make_progress_cb("K210 KEF Restore"),
        )
        raw = dec.data
        if len(raw) != 148:
            raise ValueError(f"Unexpected KEF key payload size: {len(raw)}")

        self.key_seckey = raw[:82]
        self.key_p521_priv = raw[82:148]
        # Derive SHRINCS 48B pubkey and P-521 133B pubkey on the active backend (K210 RV64 or host C)
        sh_pk_res = self.bridge.derive_shrincs_pubkey(
            self.key_seckey, progress_cb=self._make_progress_cb("K210 SHRINCS Pubkey")
        )
        p5_pk_res = self.bridge.derive_p521_pubkey(
            self.key_p521_priv, progress_cb=self._make_progress_cb("K210 P-521 Pubkey")
        )
        self.key_pubkey = sh_pk_res.pubkey
        self.key_p521_pub = p5_pk_res.pubkey
        self.key_fingerprint = sh_pk_res.fingerprint
        self.key_bxmss8_cache = None
        t_cache_start = time.monotonic()
        sl_cache_res = self.bridge.build_sl_top_cache(
            self.key_seckey,
            progress_cb=self._make_progress_cb("Caching SL top tree"),
        )
        cache_ms = _elapsed_ms(t_cache_start)
        self.key_sl_top_cache = sl_cache_res.sl_top_cache
        self.key_prune_top1 = bool(sl_cache_res.prune_top1)
        # Spec safety rule: restored static backup MUST start stateless-only!
        self.stateful_allowed = False
        self.logged_in = True
        self.current = self.home

        fp_hex = self.key_fingerprint.hex()[:16]
        BACKEND_LOGGER.info(
            "Restore complete: fp=%s prune_top1=%s cache_ms=%d dec_minstret=%d cache_minstret=%d",
            fp_hex,
            self.key_prune_top1,
            cache_ms,
            dec.minstret,
            sl_cache_res.minstret,
        )
        if self.key_prune_top1:
            self._show_timed_result(
                "Loaded (STATELESS-ONLY)\nPruned Top-1 (2^31)\nFP: %s\n\nPress to continue"
                % fp_hex
            )
        else:
            self._show_timed_result(
                "Loaded (STATELESS-ONLY)\nFP: %s\nSL Cache: %s\n\nPress to continue"
                % (fp_hex, format_elapsed_ms(cache_ms))
            )
        return 1

    def show_public_key(self):
        if self.key_pubkey is None:
            self._show_message_and_wait("No key loaded")
            return 0
        sh_fp = hashlib.sha256(self.key_pubkey).hexdigest()[:16]
        p5_fp = (
            hashlib.sha256(self.key_p521_pub).hexdigest()[:16]
            if self.key_p521_pub
            else "none"
        )
        mode_str = (
            f"Stateful {self.leaf_counter}/{POC_FXMSS_MAX_LEAVES}"
            if self.stateful_allowed
            else "Stateless-only (restored)"
        )
        action = self._show_message_and_wait(
            "Public Key (48B SHRINCS)\n"
            f"PK: {self.key_pubkey.hex()[:16]}...\n"
            f"SHRINCS FP: {sh_fp}\n"
            f"P-521 FP:   {p5_fp}\n"
            f"State: {mode_str}\n"
            "ENTER=QR+SD  BACK=Home"
        )
        if action == "back":
            return 0

        self.sd_dir.mkdir(parents=True, exist_ok=True)
        (self.sd_dir / "shrincs_pubkey.bin").write_bytes(self.key_pubkey)
        pub_doc = {
            "shrincs_pubkey_hex": self.key_pubkey.hex(),
            "shrincs_sha256": hashlib.sha256(self.key_pubkey).hexdigest(),
            "p521_pubkey_hex": self.key_p521_pub.hex() if self.key_p521_pub else None,
            "p521_sha256": (
                hashlib.sha256(self.key_p521_pub).hexdigest()
                if self.key_p521_pub
                else None
            ),
            "stateful_allowed": self.stateful_allowed,
            "leaf_counter": self.leaf_counter,
        }
        (self.sd_dir / "shrincs_pubkey.json").write_text(
            json.dumps(pub_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        if hasattr(self.ctx.display, "draw_qr"):
            ur_parts = encode_animated_ur_parts(self.key_pubkey, max_fragment_len=200)
            if ur_parts:
                self.ctx.display.draw_qr(
                    ur_parts[0],
                    subtitle=f"SHRINCS PK (48B)\nSaved to SD  Any key=Back",
                )
                self.ctx.input.wait_for_button()
        return 0

    # ==================== Signing & Export (SD + Animated UR QR) ====================

    def can_sign_stateful(self) -> bool:
        return bool(
            self.stateful_allowed and (self.leaf_counter < POC_FXMSS_MAX_LEAVES)
        )

    def sign_shrincs_message(self):
        self._sign_hybrid = False
        return self.show_sign_mode()

    def sign_hybrid_p521(self):
        self._sign_hybrid = True
        return self.show_sign_mode()

    def select_sign_stateful(self):
        self._sign_stateful = True
        return self.show_message_source()

    def select_sign_stateless(self):
        self._sign_stateful = False
        return self.show_message_source()

    def load_message_camera(self):
        msg = b"Krux SHRINCS camera QR message"
        return self._review_sign_and_export(msg, source="camera")

    def load_message_sd(self):
        self.sd_dir.mkdir(parents=True, exist_ok=True)
        msg_path = self.sd_dir / "message.txt"
        if not msg_path.is_file():
            msg_path.write_bytes(b"Krux SHRINCS SD card message")
        return self._review_sign_and_export(msg_path.read_bytes(), source="sd")

    def load_message_overflow(self):
        # Deliberately >96 chars to exercise decision #9 (show final hashes only on overflow)
        msg = b"PSBT_OVERFLOW_PAYLOAD:" + b"0123456789abcdef" * 16
        return self._review_sign_and_export(msg, source="overflow")

    def _review_sign_and_export(self, message: bytes, source: str):
        if self.key_seckey is None:
            self._show_message_and_wait("No key loaded")
            return 0

        ctx = CTX_HYBRID_P521 if self._sign_hybrid else CTX_SHRINCS_MSG
        mode_label = "SHRINCS+P-521 (PSBT)" if self._sign_hybrid else "SHRINCS Message"
        review = format_review_text(message, ctx, mode_label)
        action = self._show_message_and_wait(review + "\n\nENTER=Sign  BACK=Cancel")
        if action == "back":
            return 0

        want_sf = bool(getattr(self, "_sign_stateful", True))
        use_sf = (
            want_sf
            and self.stateful_allowed
            and (self.leaf_counter < POC_FXMSS_MAX_LEAVES)
        )
        sign_title = "K210 Sign (SF)" if use_sf else "K210 Sign (SL)"
        t_sign_wall = time.monotonic()
        bxmss8_cache_arg = self.key_bxmss8_cache if use_sf else None
        prune_top1 = bool(getattr(self, "key_prune_top1", False))
        if self._sign_hybrid:
            res = self.bridge.sign_hybrid_p521(
                self.key_seckey,
                self.key_p521_priv,
                self.key_p521_pub,
                message,
                ctx=ctx,
                use_stateful=use_sf,
                use_flash_store_then_sign=use_sf,
                state_ctr=self.leaf_counter,
                bxmss8_cache=bxmss8_cache_arg,
                sl_top_cache=getattr(self, "key_sl_top_cache", None),
                progress_cb=self._make_progress_cb(f"{sign_title}+P521"),
                prune_top1=prune_top1,
            )
            env_mode = (
                MODE_HYBRID_P521_STATEFUL
                if res.was_stateful
                else MODE_HYBRID_P521_STATELESS
            )
            raw_sig = res.shrincs_sig + (res.p521_sig or b"")
        else:
            res = self.bridge.sign_shrincs(
                self.key_seckey,
                message,
                ctx=ctx,
                use_stateful=use_sf,
                use_flash_store_then_sign=use_sf,
                state_ctr=self.leaf_counter,
                bxmss8_cache=bxmss8_cache_arg,
                sl_top_cache=getattr(self, "key_sl_top_cache", None),
                progress_cb=self._make_progress_cb(sign_title),
                prune_top1=prune_top1,
            )
            env_mode = (
                MODE_SHRINCS_STATEFUL if res.was_stateful else MODE_SHRINCS_STATELESS
            )
            raw_sig = res.shrincs_sig
        wall_ms = _elapsed_ms(t_sign_wall)
        shrincs_sign_ms = res.shrincs_sign_ms or wall_ms
        p521_sign_ms = res.p521_sign_ms if self._sign_hybrid else 0
        self_verify_ms = res.self_verify_ms

        if res.was_stateful:
            self.leaf_counter = res.new_flash_ctr
        elif use_sf:
            self.stateful_allowed = False

        msg_sha256 = hashlib.sha256(message).digest()
        env = SignatureEnvelope(
            mode=env_mode,
            pubkey=self.key_pubkey,
            p521_pub=self.key_p521_pub if self._sign_hybrid else None,
            ctx=ctx,
            msg_sha256=msg_sha256,
            shrincs_sig=res.shrincs_sig,
            p521_sig=res.p521_sig,
        )
        prefix = "hybrid" if self._sign_hybrid else "shrincs"
        if res.was_stateful:
            stem = f"{prefix}_{source}_leaf{res.used_leaf_ctr}"
        else:
            stem = f"{prefix}_{source}_sl_{msg_sha256.hex()[:8]}"
        paths = export_to_sd(
            self.sd_dir,
            stem,
            raw_sig,
            env,
            {
                "backend": res.backend,
                "hybrid_p521": self._sign_hybrid,
                "was_stateful": res.was_stateful,
                "prune_top1": prune_top1,
                "grind_trials": res.grind_trials,
                "used_leaf_ctr": res.used_leaf_ctr,
                "new_flash_ctr": res.new_flash_ctr,
                "self_verified": res.self_verified,
                "shrincs_sig_bytes": len(res.shrincs_sig),
                "p521_sig_bytes": len(res.p521_sig) if res.p521_sig else 0,
                "shrincs_sign_ms": shrincs_sign_ms,
                "p521_sign_ms": p521_sign_ms,
                "sign_total_ms": shrincs_sign_ms + p521_sign_ms,
                "self_verify_ms": self_verify_ms,
                "minstret": res.minstret,
                "sha256_stats": res.sha256_stats,
                "msg_sha256": hashlib.sha256(message).hexdigest(),
                "ctx_hex": ctx.hex(),
            },
            message=message,
        )
        self.last_exported_envelope_path = paths["envelope"]
        self.last_message_bytes = message

        # Animated UR QR parts for both raw signature and versioned envelope
        env_parts = encode_animated_ur_parts(encode_envelope(env), max_fragment_len=200)
        raw_parts = encode_animated_ur_parts(raw_sig, max_fragment_len=200)
        BACKEND_LOGGER.info(
            "Signed: sd=%s ur_raw=%d ur_env=%d shrincs_ms=%d p521_ms=%d verify_ms=%d minstret=%d",
            paths["envelope"].name,
            len(raw_parts),
            len(env_parts),
            shrincs_sign_ms,
            p521_sign_ms,
            self_verify_ms,
            res.minstret,
        )
        sig_kind = (
            "Stateful #%d" % res.used_leaf_ctr
            if res.was_stateful
            else ("Stateless Pruned" if prune_top1 else "Stateless SLH-DSA")
        )
        if self._sign_hybrid:
            timing_text = (
                "Signed (%s)\nSig: %d B + P-521\n\n"
                "SHRINCS: %s\nP-521: %s\nTotal: %s\nVerify: %s\n\n"
                "Press to continue"
                % (
                    sig_kind,
                    len(res.shrincs_sig),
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
                    len(res.shrincs_sig),
                    format_elapsed_ms(shrincs_sign_ms),
                    format_elapsed_ms(self_verify_ms),
                )
            )
        self._show_timed_result(timing_text)

        # Render animated UR QR frames on display (if draw_qr available)
        if hasattr(self.ctx.display, "draw_qr") and env_parts:
            idx = 0
            while self.running:
                self.ctx.display.draw_qr(
                    env_parts[idx],
                    subtitle=f"UR {idx + 1}/{len(env_parts)} ({len(raw_sig)}B)\nNEXT=frame BACK=done",
                )
                act = self.ctx.input.wait_for_button()
                if act in ("back", "select"):
                    break
                idx = (idx + 1) % len(env_parts)
        return 0

    def verify_signature(self):
        """Verify latest exported signature envelope on K210 RV64 (works from Login too)."""
        env_path = self.last_exported_envelope_path
        message = self.last_message_bytes
        if env_path is None or not env_path.is_file():
            found = find_latest_sd_export(self.sd_dir)
            if found is None:
                self._show_message_and_wait(
                    "No exported signature yet.\nSign a message first."
                )
                return 0
            env_path, message = found

        env = decode_envelope(env_path.read_bytes())
        if hashlib.sha256(message).digest() != env.msg_sha256:
            self._show_message_and_wait(
                "Verify: INVALID\nMessage SHA-256 mismatch\nPress key to continue"
            )
            return 0
        self.ctx.display.draw_centered_text(
            f"Verifying on {self.bridge.backend_name}..."
        )
        is_hybrid = env.p521_sig is not None and env.p521_pub is not None
        t_verify_start = time.monotonic()
        if is_hybrid:
            vres = self.bridge.verify_hybrid_p521(
                env.pubkey,
                env.p521_pub,
                message,
                env.shrincs_sig,
                env.p521_sig,
                ctx=env.ctx,
                progress_cb=self._make_progress_cb("K210 Verify+P521"),
            )
        else:
            vres = self.bridge.verify_shrincs(
                env.pubkey,
                message,
                env.shrincs_sig,
                ctx=env.ctx,
                progress_cb=self._make_progress_cb("K210 Verify"),
            )
        verify_ms = _elapsed_ms(t_verify_start)
        BACKEND_LOGGER.info(
            "Verify complete: valid=%s verify_ms=%d minstret=%d",
            vres.valid,
            verify_ms,
            vres.minstret,
        )

        fp_short = hashlib.sha256(env.pubkey).hexdigest()[:12]
        p521_ok = True if not is_hybrid else bool(vres.p521_valid)
        if vres.shrincs_valid and p521_ok:
            label = "HYBRID VALID" if is_hybrid else "SHRINCS VALID"
            self._show_timed_result(
                "%s\nFP: %s\nSig: %d B\nVerify: %s\n\nPress to continue"
                % (
                    label,
                    fp_short,
                    len(env.shrincs_sig),
                    format_elapsed_ms(verify_ms),
                )
            )
        else:
            self._show_timed_result(
                "SIGNATURE INVALID\nSHRINCS=%s P521=%s" % (vres.shrincs_valid, p521_ok),
                color=KRUX_ERROR_COLOR,
            )
        return 0

    # ==================== Navigation Helpers ====================

    def show_tree(self, title, labels):
        self.ctx.display.draw_centered_text(title + "\n\n" + " > ".join(labels))
        self.ctx.input.wait_for_button()

    def show_preview(self):
        from .pages import Preview

        return Preview(self.ctx, self).run()

    def show_sign(self):
        from .pages import Sign

        result = Sign(self.ctx, self).run()
        return 0 if result in (0, 1) else result

    def show_sign_mode(self):
        from .pages import SignMode

        result = SignMode(self.ctx, self).run()
        return 0 if result in (0, 1) else result

    def show_message_source(self):
        from .pages import MessageSource

        result = MessageSource(self.ctx, self).run()
        return 0 if result in (0, 1) else result

    def show_login(self):
        self.logged_in = False
        self.current = self.login
        return 0

    def show_home(self):
        self.logged_in = True
        self.current = self.home
        return 0

    def draw_menu(self, title, labels, selected):
        self.ctx.display.draw_menu(title, labels, selected)


def _ensure_krux_paths() -> None:
    krux_root = Path(
        os.environ.get("KRUX_ROOT", Path(__file__).resolve().parents[3] / "krux")
    ).resolve()
    krux_simulator = krux_root / "simulator"
    krux_source = krux_root / "src"
    if not (krux_simulator / "kruxsim").is_dir() or not (krux_source / "krux").is_dir():
        raise RuntimeError("Krux simulator/runtime checkout not found; set KRUX_ROOT")
    os.chdir(krux_simulator)
    for entry in (
        str(POC_ROOT / "src"),
        str(POC_ROOT / "simulator"),
        str(krux_source),
        str(krux_simulator),
    ):
        if entry not in sys.path:
            sys.path.insert(0, entry)


def run(device, sequence="", backend="emulator", log_level="INFO"):
    _ensure_krux_paths()

    import pygame as pg
    from kruxsim import events, devices

    import runtime

    configure_backend_logging(log_level)
    BACKEND_LOGGER.info(
        "Simulator starting: device=%s backend=%s log_level=%s",
        device,
        backend,
        log_level,
    )

    runtime.initialize(device)
    screen = pg.display.get_surface()
    sequence_executor = None
    if sequence:
        from kruxsim.sequence import SequenceExecutor

        sequence_executor = SequenceExecutor(sequence)
    if sequence_executor:
        runtime.register_sequence_executor(sequence_executor)

    app = SimulatorApp(device, backend=backend)
    if sequence_executor:
        app.ctx.input.sequence = sequence_executor
        app.ctx.input.sequence_board_config = app.board_config
    app_thread = __import__("threading").Thread(target=app.run, daemon=True)
    app_thread.start()
    clock = pg.time.Clock()

    try:
        while app_thread.is_alive():
            clock.tick(60)
            if sequence_executor:
                if not sequence_executor.commands:
                    app.stop()
                sequence_executor.execute()
            for event in pg.event.get():
                if event.type == pg.QUIT:
                    app.stop()
                elif event.type == events.SCREENSHOT_EVENT:
                    pg.image.save(screen, event.dict["filename"])
                elif event.type >= pg.USEREVENT:
                    callback = event.dict.get("f")
                    if callback:
                        callback()
                elif event.type == pg.KEYDOWN:
                    app.handle_key_event(event.key, runtime.BUTTONS)
                elif event.type == pg.MOUSEBUTTONDOWN and event.button == 1:
                    with app.ctx.display.lock:
                        if (
                            app.ctx.display.viewport is not None
                            and app.ctx.display.viewport.collidepoint(event.pos)
                        ):
                            touchscreen = (
                                runtime.GT911.touch_control
                                if device == devices.WONDER_K
                                else (
                                    runtime.CST816.touch_control
                                    if device == devices.EMBEDFIRE
                                    else runtime.FT6X36.touch_control
                                )
                            )
                            app.ctx.input.push_touch(
                                *event.pos,
                                app.ctx.display.viewport,
                                runtime.LCD.screen.get_size(),
                            )
                            touchscreen.trigger_event()
            with app.ctx.display.lock:
                screen.fill((0, 0, 0))
                surface = app.ctx.display.surface
                scaled = pg.transform.smoothscale(
                    surface, (app.ctx.display.width, app.ctx.display.height)
                )
                rect = scaled.get_rect(center=screen.get_rect().center)
                app.ctx.display.viewport = rect
                case_image = runtime.CASE_IMAGE
                if case_image is not None:
                    screen.blit(
                        case_image, case_image.get_rect(center=screen.get_rect().center)
                    )
                screen.blit(scaled, rect)
            pg.display.flip()
    finally:
        app.stop()
        pg.quit()
        gc.collect()
    if app.error is not None:
        raise app.error


def main(argv=None):
    args = build_parser().parse_args(argv)
    _ensure_krux_paths()
    from kruxsim import devices

    run(
        resolve_device(devices, args.device),
        args.sequence,
        backend=args.backend,
        log_level=args.log_level,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
