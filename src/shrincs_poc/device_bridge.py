"""Device execution bridge executing exact C/RV64 SHRINCS byte operations.

Two backends expose the exact same API and compile the exact same C sources
(src/shrincs_core/):
  1. K210EmulatorBridge (default in simulator): runs k210_shrincs_rpc.elf on
     Renode 1.17.1 (k210_amigo.repl) driving real K210Sha256, K210Aes, and
     SPI3 W25Q128 flash (Store-then-Sign state sector at 0x00700000).
  2. NativeCBridge: compiles the identical src/shrincs_core/*.c on host via
     ctypes for fast unit testing and byte-for-byte cross-parity checks.
"""

from dataclasses import dataclass
import ctypes
import hashlib
import logging
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable

BACKEND_LOGGER = logging.getLogger("shrincs_poc.backend")
ProgressCallback = Callable[[int, str, str], None]

PROG_LINE_RE = re.compile(r"KRUX_PROG\s+stage=([A-Z0-9_]+)\s+done=(\d+)\s+total=(\d+)")

OP_NAMES = {
    1: "OP_KEYGEN",
    2: "OP_SIGN_SHRINCS",
    3: "OP_SIGN_HYBRID_P521",
    4: "OP_VERIFY_SHRINCS",
    5: "OP_VERIFY_HYBRID",
    6: "OP_KEF_ENCRYPT",
    7: "OP_KEF_DECRYPT",
    8: "OP_DERIVE_SEED_HKDF",
    9: "OP_P521_PUBKEY",
    10: "OP_SHRINCS_PUBKEY",
    11: "OP_P521_KEYGEN",
    12: "OP_P521_SIGN",
    13: "OP_P521_VERIFY",
    14: "OP_BUILD_SL_CACHE",
}


def configure_backend_logging(level_name: str = "INFO") -> None:
    """Configure structured terminal logging for K210 emulator/C backend operations."""
    level = getattr(logging, str(level_name).upper(), logging.INFO)
    root = logging.getLogger("shrincs_poc")
    root.setLevel(level)
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter(
                "[%(asctime)s] [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"
            )
        )
        root.addHandler(handler)
    else:
        for handler in root.handlers:
            handler.setLevel(level)


def parse_k210_progress_line(line: str) -> tuple[str, int, int] | None:
    """Extract (stage, done, total) from a K210 UART KRUX_PROG line."""
    m = PROG_LINE_RE.search(line)
    if not m:
        return None
    return m.group(1), int(m.group(2)), int(m.group(3))


def compute_stage_percent(op: int, stage: str, done: int, total: int) -> int:
    """Map real K210 execution stage + sub-counter to overall 0..100% progress."""
    frac = min(1.0, max(0.0, (done / total) if total > 0 else 1.0))
    ranges: dict[int, dict[str, tuple[int, int]]] = {
        OP_KEYGEN: {
            "SL_XMSS": (5, 62),
            "SF_BXMSS8": (62, 92),
            "P521_KEYGEN": (92, 98),
            "FLASH_INIT": (98, 100),
        },
        OP_SIGN_SHRINCS: {
            "FLASH_COMMIT": (5, 15),
            "WOTS_C": (15, 75),
            "FORS": (5, 20),
            "HYPERTREE": (20, 95),
            "SELF_VERIFY": (95, 100),
        },
        OP_SIGN_HYBRID_P521: {
            "FLASH_COMMIT": (5, 15),
            "WOTS_C": (15, 55),
            "FORS": (5, 20),
            "HYPERTREE": (20, 82),
            "SELF_VERIFY": (82, 88),
            "P521_SIGN": (88, 100),
        },
        OP_VERIFY_SHRINCS: {
            "VERIFY_SHRINCS": (10, 98),
        },
        OP_VERIFY_HYBRID: {
            "VERIFY_SHRINCS": (10, 35),
            "VERIFY_P521": (35, 98),
        },
        OP_KEF_ENCRYPT: {
            "KEF_PBKDF2_AES": (10, 98),
        },
        OP_KEF_DECRYPT: {
            "KEF_PBKDF2_AES": (10, 98),
        },
        OP_DERIVE_SEED_HKDF: {
            "HKDF": (10, 98),
        },
        OP_P521_PUBKEY: {
            "P521_PUBKEY": (10, 98),
        },
        OP_SHRINCS_PUBKEY: {
            "SHRINCS_PUBKEY": (10, 98),
        },
        OP_P521_KEYGEN: {
            "P521_KEYGEN": (10, 98),
        },
        OP_P521_SIGN: {
            "P521_SIGN": (10, 98),
        },
        OP_P521_VERIFY: {
            "VERIFY_P521": (10, 98),
        },
        OP_BUILD_SL_CACHE: {
            "SL_XMSS": (5, 98),
        },
    }
    lo, hi = ranges.get(op, {}).get(stage, (10, 95))
    return int(round(lo + (hi - lo) * frac))


ROOT = Path(__file__).resolve().parents[2]
CORE_DIR = ROOT / "src/shrincs_core"
RPC_DIR = ROOT / "emulator/firmware/k210_shrincs_rpc"
RPC_ELF = ROOT / "emulator/tests/build/k210_shrincs_rpc.elf"


def _rpc_firmware_sources() -> list[Path]:
    sources = list(CORE_DIR.glob("*.c")) + list(CORE_DIR.glob("*.h"))
    sources.extend(
        [
            RPC_DIR / "k210_shrincs_rpc.c",
            RPC_DIR / "Makefile",
            ROOT / "emulator/tests/wp1/start_wp1.S",
            ROOT / "emulator/tests/wp1/link.ld",
        ]
    )
    return sources


def _default_renode_path() -> Path:
    env_renode = os.environ.get("RENODE")
    if env_renode:
        return Path(env_renode)
    found = shutil.which("renode")
    if found:
        return Path(found)
    home = Path.home()
    for candidate in (
        home / ".local/renode/Renode.app/Contents/MacOS/renode",
        home / ".local/renode/renode",
    ):
        if candidate.is_file():
            return candidate
    return home / ".local/renode/Renode.app/Contents/MacOS/renode"


DEFAULT_RENODE = _default_renode_path()
DEFAULT_STATE_SECTOR = ROOT / "emulator/artifacts/k210_state_sector.bin"

RPC_REQ_ADDR = 0x80400000
RPC_RESP_ADDR = 0x80420000
RPC_MAX_REQ_BYTES = 131072
RPC_MAX_RESP_BYTES = 131072
RPC_REQ_MAGIC = 0x4B525558
RPC_RESP_MAGIC = 0x4B525852
STATE_FLASH_ADDR = 0x00700000
STATE_SECTOR_SIZE = 0x1000

OP_KEYGEN = 1
OP_SIGN_SHRINCS = 2
OP_SIGN_HYBRID_P521 = 3
OP_VERIFY_SHRINCS = 4
OP_VERIFY_HYBRID = 5
OP_KEF_ENCRYPT = 6
OP_KEF_DECRYPT = 7
OP_DERIVE_SEED_HKDF = 8
OP_P521_PUBKEY = 9
OP_SHRINCS_PUBKEY = 10
OP_P521_KEYGEN = 11
OP_P521_SIGN = 12
OP_P521_VERIFY = 13
OP_BUILD_SL_CACHE = 14

KEYGEN_FLAG_PURE_SHRINCS = 1 << 0
KEYGEN_FLAG_INIT_FLASH = 1 << 1
KEYGEN_FLAG_EXP_PRUNE_TOP1 = 1 << 2

SIGN_FLAG_USE_STATE_CTR = 1 << 0
SIGN_FLAG_FLASH_STORE_SIGN = 1 << 1
SIGN_FLAG_HAS_OPT_RAND = 1 << 2
SIGN_FLAG_HAS_BXMSS8_CACHE = 1 << 3
SIGN_FLAG_HAS_SL_TOP_CACHE = 1 << 4
SIGN_FLAG_EXP_PRUNE_TOP1 = 1 << 5

POC_FXMSS_SHAPE_UNBALANCED = 0
POC_FXMSS_SHAPE_BALANCED = 1
POC_FXMSS_DEPTH = 8
POC_FXMSS_MAX_LEAVES = 256
BXMSS8_CACHE_BYTES = 511 * 16
SL_TOP_CACHE_BYTES = 1023 * 16


@dataclass
class KeygenResult:
    seckey: bytes
    pubkey: bytes
    p521_priv: bytes
    p521_pub: bytes
    fingerprint: bytes
    bxmss8_cache: bytes | None
    backend: str
    minstret: int = 0
    sha256_stats: str = ""
    sl_top_cache: bytes | None = None
    prune_top1: bool = False


@dataclass
class SlCacheResult:
    sl_top_cache: bytes | None
    backend: str
    minstret: int = 0
    sha256_stats: str = ""
    prune_top1: bool = False


@dataclass
class SignResult:
    shrincs_sig: bytes
    p521_sig: bytes | None
    was_stateful: bool
    used_leaf_ctr: int
    new_flash_ctr: int
    self_verified: bool
    backend: str
    minstret: int = 0
    sha256_stats: str = ""
    shrincs_sign_ms: int = 0
    p521_sign_ms: int = 0
    self_verify_ms: int = 0
    grind_trials: int = 0


@dataclass
class VerifyResult:
    valid: bool
    shrincs_valid: bool
    p521_valid: bool | None
    backend: str
    minstret: int = 0
    sha256_stats: str = ""


@dataclass
class KefResult:
    data: bytes
    fingerprint: bytes
    backend: str
    minstret: int = 0
    sha256_stats: str = ""
    aes_stats: str = ""


@dataclass
class SeedResult:
    seed: bytes
    fingerprint: bytes
    backend: str
    minstret: int = 0
    sha256_stats: str = ""


@dataclass
class PubkeyResult:
    pubkey: bytes
    fingerprint: bytes
    backend: str
    minstret: int = 0
    sha256_stats: str = ""


@dataclass
class P521KeygenResult:
    p521_priv: bytes
    p521_pub: bytes
    fingerprint: bytes
    backend: str
    minstret: int = 0
    sha256_stats: str = ""


@dataclass
class P521SignResult:
    p521_sig: bytes
    backend: str
    minstret: int = 0
    sha256_stats: str = ""


class DeviceBridgeError(RuntimeError):
    pass


class K210EmulatorBridge:
    """Executes every operation inside Renode 1.17.1 on k210_amigo.repl (RV64)."""

    backend_name = "k210_renode_rv64"

    def __init__(
        self,
        renode_bin: Path | None = None,
        elf_path: Path | None = None,
        state_sector_path: Path | None = None,
    ):
        self.renode_bin = Path(
            renode_bin or os.environ.get("RENODE") or _default_renode_path()
        )
        self.elf_path = Path(elf_path or RPC_ELF)
        self.state_sector_path = Path(state_sector_path or DEFAULT_STATE_SECTOR)
        self.state_sector_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.state_sector_path.exists():
            self.state_sector_path.write_bytes(b"\xff" * STATE_SECTOR_SIZE)
        self._last_rpc_done_monotonic: float | None = None

    def ensure_firmware(self) -> None:
        needs_build = not self.elf_path.is_file()
        if not needs_build and self.elf_path.resolve() == RPC_ELF.resolve():
            elf_mtime = self.elf_path.stat().st_mtime
            for src in _rpc_firmware_sources():
                if src.is_file() and src.stat().st_mtime > elf_mtime:
                    needs_build = True
                    break
        if needs_build:
            subprocess.run(
                ["make", "-C", str(RPC_DIR), "all"],
                check=True,
                capture_output=True,
                text=True,
            )

    def _call_rpc(
        self,
        op: int,
        payload: bytes,
        flags: int = 0,
        resp_dump_bytes: int = 12288,
        virtual_run: str = "00:00:08",
        persist_flash: bool = False,
        progress_cb: ProgressCallback | None = None,
    ) -> tuple[int, int, tuple[int, int, int, int], bytes, str, str]:
        self.ensure_firmware()
        if not self.renode_bin.is_file():
            raise DeviceBridgeError(f"Renode binary not found at {self.renode_bin}")

        op_name = OP_NAMES.get(op, f"OP_{op}")
        t_start = time.monotonic()
        BACKEND_LOGGER.info(
            "Starting %s on K210 RV64 (Renode k210_amigo.repl, K210Sha256/K210Aes HW, vtime=%s)",
            op_name,
            virtual_run,
        )
        if progress_cb is not None:
            progress_cb(2, "BOOT_K210", f"Starting {op_name} on K210 RV64...")

        req_blob = (
            struct.pack("<IIII", RPC_REQ_MAGIC, op, flags, len(payload)) + payload
        )
        if len(req_blob) > RPC_MAX_REQ_BYTES:
            raise ValueError(
                f"K210 RPC request exceeds {RPC_MAX_REQ_BYTES}-byte SRAM mailbox"
            )
        if not 36 <= resp_dump_bytes <= RPC_MAX_RESP_BYTES:
            raise ValueError(
                f"K210 RPC resp_dump_bytes must be within 36..{RPC_MAX_RESP_BYTES}"
            )

        with tempfile.TemporaryDirectory(prefix="k210_rpc_") as tmp:
            tmp_dir = Path(tmp)
            req_path = tmp_dir / "req.bin"
            resp_path = tmp_dir / "resp.bin"
            req_path.write_bytes(req_blob)

            # Use a staging copy of flash when persist_flash=False so read-only calls never mutate disk
            flash_target = self.state_sector_path
            if not persist_flash:
                flash_target = tmp_dir / "flash_ro.bin"
                flash_target.write_bytes(self.state_sector_path.read_bytes())

            init_cmds = (
                f'$elf_path="{self.elf_path}"; '
                f'$req_path="{req_path}"; '
                f'$flash_path="{flash_target}"; '
                f'$vtime="{virtual_run}"; '
                "i @emulator/renode/scripts/k210_shrincs_rpc.resc"
            )
            env = os.environ.copy()
            env["K210_RESP_PATH"] = str(resp_path)
            env["K210_RESP_LEN"] = str(resp_dump_bytes)

            proc = subprocess.Popen(
                [
                    str(self.renode_bin),
                    "--console",
                    "--disable-xwt",
                    "-e",
                    init_cmds,
                ],
                cwd=str(ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )

            lines: list[str] = []
            self._last_rpc_done_monotonic = None
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                lines.append(raw_line)
                stripped = raw_line.rstrip()
                if stripped:
                    BACKEND_LOGGER.debug("renode: %s", stripped)
                if (
                    "KRUX_RPC_DONE" in stripped
                    and self._last_rpc_done_monotonic is None
                ):
                    self._last_rpc_done_monotonic = time.monotonic()
                prog = parse_k210_progress_line(stripped)
                if prog is not None:
                    stage, done, total = prog
                    pct = compute_stage_percent(op, stage, done, total)
                    elapsed = time.monotonic() - t_start
                    BACKEND_LOGGER.info(
                        "%s progress: %3d%% stage=%s (%d/%d) elapsed=%.1fs",
                        op_name,
                        pct,
                        stage,
                        done,
                        total,
                        elapsed,
                    )
                    if progress_cb is not None:
                        progress_cb(pct, stage, f"{done}/{total} ({elapsed:.1f}s)")

            proc.wait()
            output = "".join(lines)
            if proc.returncode != 0 or not resp_path.is_file():
                raise DeviceBridgeError(
                    f"Renode RPC failed (rc={proc.returncode}): {output[-600:]}"
                )
            if "RPC_TRAP" in output:
                raise DeviceBridgeError(f"K210 RV64 trap during RPC: {output[-600:]}")
            if "KRUX_RPC_DONE" not in output:
                raise DeviceBridgeError(
                    f"K210 RV64 RPC did not finish within virtual time {virtual_run}: {output[-600:]}"
                )

            raw_resp = resp_path.read_bytes()
            if len(raw_resp) < 36:
                raise DeviceBridgeError(
                    f"Truncated K210 RPC response header: {len(raw_resp)} bytes"
                )
            magic, status, minstret, out_len, aux0, aux1, aux2, aux3 = struct.unpack(
                "<IiQIIIII", raw_resp[:36]
            )
            if magic != RPC_RESP_MAGIC:
                raise DeviceBridgeError(f"Bad K210 response magic: 0x{magic:08X}")
            if len(raw_resp) < 36 + out_len:
                raise DeviceBridgeError(
                    f"Truncated K210 RPC response payload: need {36 + out_len} bytes, dumped {len(raw_resp)}"
                )

            sha_m = re.search(
                r"resets=\d+ starts=\d+ compressions=\d+ fifo_writes=\d+", output
            )
            aes_m = re.search(r"ops=\d+ blocks=\d+", output)
            sha_stats = sha_m.group(0) if sha_m else ""
            aes_stats = aes_m.group(0) if aes_m else ""
            elapsed = time.monotonic() - t_start

            BACKEND_LOGGER.info(
                "Finished %s: status=%d minstret=%d elapsed=%.2fs sha256=[%s] aes=[%s]",
                op_name,
                status,
                minstret,
                elapsed,
                sha_stats,
                aes_stats,
            )
            if progress_cb is not None:
                progress_cb(100, "DONE", f"{minstret} inst ({elapsed:.1f}s)")

            return (
                status,
                minstret,
                (aux0, aux1, aux2, aux3),
                raw_resp[36 : 36 + out_len],
                sha_stats,
                aes_stats,
            )

    def derive_seed_hkdf(
        self,
        frame_digests: list[bytes],
        info: bytes = b"krux-shrincs-camera-seed-v1",
        salt: bytes = b"",
        progress_cb: ProgressCallback | None = None,
    ) -> SeedResult:
        ikm = b"".join(frame_digests)
        payload = (
            struct.pack("<III", len(ikm), len(info), len(salt)) + ikm + info + salt
        )
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_DERIVE_SEED_HKDF,
            payload,
            resp_dump_bytes=256,
            virtual_run="00:00:01",
            progress_cb=progress_cb,
        )
        if status != 0 or len(out) != 80:
            raise DeviceBridgeError(
                f"K210 HKDF seed derivation failed: status={status}"
            )
        return SeedResult(
            seed=out[:48],
            fingerprint=out[48:80],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def keygen(
        self,
        seed: bytes,
        tree_shape: int = POC_FXMSS_SHAPE_BALANCED,
        tree_depth: int = POC_FXMSS_DEPTH,
        progress_cb: ProgressCallback | None = None,
        include_p521: bool = True,
        init_flash: bool | None = None,
        prune_top1: bool = False,
    ) -> KeygenResult:
        if len(seed) != 48:
            raise ValueError("SHRINCS seed must be exactly 48 bytes")
        should_init_flash = include_p521 if init_flash is None else bool(init_flash)
        payload = seed + bytes([tree_shape, tree_depth])
        flags = 0
        if not include_p521:
            flags |= KEYGEN_FLAG_PURE_SHRINCS
            if should_init_flash:
                flags |= KEYGEN_FLAG_INIT_FLASH
        if prune_top1:
            flags |= KEYGEN_FLAG_EXP_PRUNE_TOP1
        status, minstret, aux, out, sha_stats, _ = self._call_rpc(
            OP_KEYGEN,
            payload,
            flags=flags,
            resp_dump_bytes=28672,
            virtual_run="00:00:20",
            persist_flash=should_init_flash,
            progress_cb=progress_cb,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 keygen failed: status={status}")
        offset = 361
        cache = None
        if aux[0] == 1:
            cache = out[offset : offset + BXMSS8_CACHE_BYTES]
            offset += BXMSS8_CACHE_BYTES
        sl_cache = None
        if aux[1] == 1:
            sl_cache = out[offset : offset + SL_TOP_CACHE_BYTES]
        return KeygenResult(
            seckey=out[0:82],
            pubkey=out[82:130],
            p521_priv=out[130:196] if include_p521 else b"",
            p521_pub=out[196:329] if include_p521 else b"",
            fingerprint=out[329:361],
            bxmss8_cache=cache,
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
            sl_top_cache=sl_cache,
            prune_top1=bool(prune_top1),
        )

    def build_sl_top_cache(
        self,
        seckey: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> SlCacheResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        status, minstret, aux, out, sha_stats, _ = self._call_rpc(
            OP_BUILD_SL_CACHE,
            seckey,
            resp_dump_bytes=20480,
            virtual_run="00:00:15",
            progress_cb=progress_cb,
        )
        if status == 0 and aux[0] == 2:
            return SlCacheResult(
                sl_top_cache=None,
                backend=self.backend_name,
                minstret=minstret,
                sha256_stats=sha_stats,
                prune_top1=True,
            )
        if status != 0 or aux[0] != 1 or len(out) != SL_TOP_CACHE_BYTES:
            raise DeviceBridgeError(
                f"K210 build_sl_top_cache failed: status={status} len={len(out)}"
            )
        return SlCacheResult(
            sl_top_cache=out,
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
            prune_top1=False,
        )

    def keygen_shrincs_only(
        self,
        seed: bytes,
        tree_shape: int = POC_FXMSS_SHAPE_BALANCED,
        tree_depth: int = POC_FXMSS_DEPTH,
        progress_cb: ProgressCallback | None = None,
        init_flash: bool = False,
        prune_top1: bool = False,
    ) -> KeygenResult:
        return self.keygen(
            seed,
            tree_shape=tree_shape,
            tree_depth=tree_depth,
            progress_cb=progress_cb,
            include_p521=False,
            init_flash=init_flash,
            prune_top1=prune_top1,
        )

    def _sign_common(
        self,
        op: int,
        seckey: bytes,
        message: bytes,
        ctx: bytes,
        use_stateful: bool,
        use_flash_store_then_sign: bool,
        state_ctr: int,
        opt_rand: bytes | None,
        bxmss8_cache: bytes | None,
        sl_top_cache: bytes | None = None,
        p521_priv: bytes = b"\x00" * 66,
        p521_pub: bytes = b"\x00" * 133,
        progress_cb: ProgressCallback | None = None,
        prune_top1: bool = False,
    ) -> SignResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        if len(p521_pub) != 133:
            raise ValueError("P-521 public key must be exactly 133 bytes")
        if opt_rand is not None and len(opt_rand) != 16:
            raise ValueError("opt_rand must be exactly 16 bytes")
        if bxmss8_cache is not None and len(bxmss8_cache) != BXMSS8_CACHE_BYTES:
            raise ValueError(f"bxmss8_cache must be exactly {BXMSS8_CACHE_BYTES} bytes")
        if sl_top_cache is not None and len(sl_top_cache) != SL_TOP_CACHE_BYTES:
            raise ValueError(f"sl_top_cache must be exactly {SL_TOP_CACHE_BYTES} bytes")
        flags = 0
        if use_stateful:
            flags |= SIGN_FLAG_USE_STATE_CTR
        if use_flash_store_then_sign:
            flags |= SIGN_FLAG_FLASH_STORE_SIGN
        if opt_rand is not None:
            flags |= SIGN_FLAG_HAS_OPT_RAND
        if bxmss8_cache is not None:
            flags |= SIGN_FLAG_HAS_BXMSS8_CACHE
        if sl_top_cache is not None and not prune_top1:
            flags |= SIGN_FLAG_HAS_SL_TOP_CACHE
        if prune_top1:
            flags |= SIGN_FLAG_EXP_PRUNE_TOP1

        opt_bytes = opt_rand if opt_rand is not None else b"\x00" * 16
        payload = (
            seckey
            + struct.pack("<Q", state_ctr)
            + opt_bytes
            + struct.pack("<II", len(ctx), len(message))
            + p521_priv
            + p521_pub
            + ctx
            + message
            + (bxmss8_cache if (flags & SIGN_FLAG_HAS_BXMSS8_CACHE) else b"")
            + (sl_top_cache if (flags & SIGN_FLAG_HAS_SL_TOP_CACHE) else b"")
        )
        # Stateless SLH-DSA takes ~35-45 virtual seconds; cached stateful <0.2s
        vtime = (
            "00:00:05"
            if (use_stateful and (flags & SIGN_FLAG_HAS_BXMSS8_CACHE))
            else "00:01:00"
        )
        stage_starts: dict[str, float] = {}
        t_call_start = time.monotonic()

        def _timed_progress(pct: int, stage: str, detail: str) -> None:
            if stage not in stage_starts:
                stage_starts[stage] = time.monotonic()
            if progress_cb is not None:
                progress_cb(pct, stage, detail)

        status, minstret, aux, out, sha_stats, _ = self._call_rpc(
            op,
            payload,
            flags=flags,
            resp_dump_bytes=8192,
            virtual_run=vtime,
            persist_flash=use_flash_store_then_sign,
            progress_cb=_timed_progress,
        )
        t_call_end = time.monotonic()
        if status != 0:
            raise DeviceBridgeError(f"K210 sign failed: status={status}")
        sig_len = struct.unpack("<I", out[:4])[0]
        shrincs_sig = out[4 : 4 + sig_len]
        p521_sig = (
            out[4 + sig_len : 4 + sig_len + 132] if op == OP_SIGN_HYBRID_P521 else None
        )
        t_sign_start = min(
            (
                stage_starts[s]
                for s in ("WOTS_C", "FORS", "HYPERTREE")
                if s in stage_starts
            ),
            default=t_call_start,
        )
        t_rpc_end = (
            self._last_rpc_done_monotonic
            if self._last_rpc_done_monotonic is not None
            else t_call_end
        )
        t_sv = stage_starts.get("SELF_VERIFY")
        t_p521 = stage_starts.get("P521_SIGN")
        if t_sv is not None:
            shrincs_sign_ms = max(0, int(round((t_sv - t_sign_start) * 1000)))
            sv_end = t_p521 if t_p521 is not None else t_rpc_end
            self_verify_ms = max(0, int(round((sv_end - t_sv) * 1000)))
        else:
            shrincs_sign_ms = max(0, int(round((t_rpc_end - t_sign_start) * 1000)))
            self_verify_ms = 0
        p521_sign_ms = (
            max(0, int(round((t_rpc_end - t_p521) * 1000)))
            if (op == OP_SIGN_HYBRID_P521 and t_p521 is not None)
            else 0
        )
        was_stateful = bool(aux[0])
        return SignResult(
            shrincs_sig=shrincs_sig,
            p521_sig=p521_sig,
            was_stateful=was_stateful,
            used_leaf_ctr=aux[1] if was_stateful else state_ctr,
            new_flash_ctr=aux[2],
            self_verified=bool(aux[3]),
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
            shrincs_sign_ms=shrincs_sign_ms,
            p521_sign_ms=p521_sign_ms,
            self_verify_ms=self_verify_ms,
            grind_trials=aux[1] if (not was_stateful and prune_top1) else 0,
        )

    def sign_shrincs(
        self,
        seckey: bytes,
        message: bytes,
        ctx: bytes = b"krux-shrincs-message-v1",
        use_stateful: bool = True,
        use_flash_store_then_sign: bool = True,
        state_ctr: int = 0,
        opt_rand: bytes | None = None,
        bxmss8_cache: bytes | None = None,
        sl_top_cache: bytes | None = None,
        progress_cb: ProgressCallback | None = None,
        prune_top1: bool = False,
    ) -> SignResult:
        return self._sign_common(
            OP_SIGN_SHRINCS,
            seckey,
            message,
            ctx,
            use_stateful,
            use_flash_store_then_sign,
            state_ctr,
            opt_rand,
            bxmss8_cache,
            sl_top_cache=sl_top_cache,
            progress_cb=progress_cb,
            prune_top1=prune_top1,
        )

    def sign_hybrid_p521(
        self,
        seckey: bytes,
        p521_priv: bytes,
        p521_pub: bytes,
        message: bytes,
        ctx: bytes = b"krux-shrincs-p521-psbt-v1",
        use_stateful: bool = True,
        use_flash_store_then_sign: bool = True,
        state_ctr: int = 0,
        opt_rand: bytes | None = None,
        bxmss8_cache: bytes | None = None,
        sl_top_cache: bytes | None = None,
        progress_cb: ProgressCallback | None = None,
        prune_top1: bool = False,
    ) -> SignResult:
        return self._sign_common(
            OP_SIGN_HYBRID_P521,
            seckey,
            message,
            ctx,
            use_stateful,
            use_flash_store_then_sign,
            state_ctr,
            opt_rand,
            bxmss8_cache,
            sl_top_cache=sl_top_cache,
            p521_priv=p521_priv,
            p521_pub=p521_pub,
            progress_cb=progress_cb,
            prune_top1=prune_top1,
        )

    def verify_shrincs(
        self,
        pubkey: bytes,
        message: bytes,
        signature: bytes,
        ctx: bytes = b"krux-shrincs-message-v1",
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(pubkey) != 48:
            raise ValueError("SHRINCS public key must be exactly 48 bytes")
        payload = (
            pubkey
            + struct.pack("<III", len(ctx), len(message), len(signature))
            + ctx
            + message
            + signature
        )
        status, minstret, aux, _, sha_stats, _ = self._call_rpc(
            OP_VERIFY_SHRINCS,
            payload,
            resp_dump_bytes=256,
            virtual_run="00:00:04",
            progress_cb=progress_cb,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 verify failed: status={status}")
        return VerifyResult(
            valid=bool(aux[0]),
            shrincs_valid=bool(aux[0]),
            p521_valid=None,
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def verify_hybrid_p521(
        self,
        pubkey: bytes,
        p521_pub: bytes,
        message: bytes,
        shrincs_sig: bytes,
        p521_sig: bytes,
        ctx: bytes = b"krux-shrincs-p521-psbt-v1",
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(pubkey) != 48:
            raise ValueError("SHRINCS public key must be exactly 48 bytes")
        if len(p521_pub) != 133 or len(p521_sig) != 132:
            raise ValueError("P-521 pubkey must be 133B and signature 132B")
        payload = (
            pubkey
            + p521_pub
            + struct.pack("<III", len(ctx), len(message), len(shrincs_sig))
            + p521_sig
            + ctx
            + message
            + shrincs_sig
        )
        status, minstret, aux, _, sha_stats, _ = self._call_rpc(
            OP_VERIFY_HYBRID,
            payload,
            resp_dump_bytes=256,
            virtual_run="00:00:08",
            progress_cb=progress_cb,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 hybrid verify failed: status={status}")
        return VerifyResult(
            valid=bool(aux[0]),
            shrincs_valid=bool(aux[1]),
            p521_valid=bool(aux[2]),
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def derive_p521_pubkey(
        self,
        p521_priv: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> PubkeyResult:
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_P521_PUBKEY,
            p521_priv,
            resp_dump_bytes=256,
            virtual_run="00:00:04",
            progress_cb=progress_cb,
        )
        if status != 0 or len(out) != 165:
            raise DeviceBridgeError(
                f"K210 P-521 pubkey derivation failed: status={status}"
            )
        return PubkeyResult(
            pubkey=out[:133],
            fingerprint=out[133:165],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def derive_shrincs_pubkey(
        self,
        seckey: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> PubkeyResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_SHRINCS_PUBKEY,
            seckey,
            resp_dump_bytes=256,
            virtual_run="00:00:01",
            progress_cb=progress_cb,
        )
        if status != 0 or len(out) != 80:
            raise DeviceBridgeError(
                f"K210 SHRINCS pubkey derivation failed: status={status}"
            )
        return PubkeyResult(
            pubkey=out[:48],
            fingerprint=out[48:80],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def p521_keygen(
        self,
        seed: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> P521KeygenResult:
        if len(seed) != 48:
            raise ValueError("seed must be exactly 48 bytes")
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_P521_KEYGEN,
            seed,
            resp_dump_bytes=512,
            virtual_run="00:00:04",
            progress_cb=progress_cb,
        )
        if status != 0 or len(out) != 231:
            raise DeviceBridgeError(f"K210 P-521 keygen failed: status={status}")
        return P521KeygenResult(
            p521_priv=out[:66],
            p521_pub=out[66:199],
            fingerprint=out[199:231],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def p521_sign(
        self,
        p521_priv: bytes,
        message: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> P521SignResult:
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        payload = p521_priv + struct.pack("<I", len(message)) + message
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_P521_SIGN,
            payload,
            resp_dump_bytes=256,
            virtual_run="00:00:06",
            progress_cb=progress_cb,
        )
        if status != 0 or len(out) != 132:
            raise DeviceBridgeError(f"K210 P-521 sign failed: status={status}")
        return P521SignResult(
            p521_sig=out[:132],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def p521_verify(
        self,
        p521_pub: bytes,
        message: bytes,
        p521_sig: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(p521_pub) != 133 or len(p521_sig) != 132:
            raise ValueError("P-521 pubkey must be 133B and signature 132B")
        payload = p521_pub + p521_sig + struct.pack("<I", len(message)) + message
        status, minstret, aux, _, sha_stats, _ = self._call_rpc(
            OP_P521_VERIFY,
            payload,
            resp_dump_bytes=256,
            virtual_run="00:00:06",
            progress_cb=progress_cb,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 P-521 verify failed: status={status}")
        return VerifyResult(
            valid=bool(aux[0]),
            shrincs_valid=False,
            p521_valid=bool(aux[0]),
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
        )

    def kef_encrypt(
        self,
        plaintext: bytes,
        password: bytes,
        salt: bytes,
        iv: bytes,
        iterations: int = 10000,
        progress_cb: ProgressCallback | None = None,
    ) -> KefResult:
        if len(iv) != 12:
            raise ValueError("KEF AES-GCM IV must be exactly 12 bytes")
        if iterations < 1:
            raise ValueError("KEF iterations must be >= 1")
        if len(plaintext) > 4080:
            raise ValueError("KEF plaintext exceeds 4080-byte K210 RPC limit")
        payload = (
            struct.pack("<IIII", iterations, len(password), len(salt), len(plaintext))
            + iv
            + password
            + salt
            + plaintext
        )
        resp_dump = min(RPC_MAX_RESP_BYTES, max(4096, 36 + 32 + len(plaintext) + 80))
        status, minstret, _, out, sha_stats, aes_stats = self._call_rpc(
            OP_KEF_ENCRYPT,
            payload,
            resp_dump_bytes=resp_dump,
            virtual_run="00:00:08",
            progress_cb=progress_cb,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 KEF encrypt failed: status={status}")
        return KefResult(
            data=out[32:],
            fingerprint=out[:32],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
            aes_stats=aes_stats,
        )

    def kef_decrypt(
        self,
        kef_payload: bytes,
        password: bytes,
        salt: bytes,
        iterations: int = 10000,
        progress_cb: ProgressCallback | None = None,
    ) -> KefResult:
        if iterations < 1:
            raise ValueError("KEF iterations must be >= 1")
        if not 16 <= len(kef_payload) <= 4096:
            raise ValueError("KEF payload must be between 16 and 4096 bytes")
        payload = (
            struct.pack("<IIII", iterations, len(password), len(salt), len(kef_payload))
            + password
            + salt
            + kef_payload
        )
        resp_dump = min(RPC_MAX_RESP_BYTES, max(4096, 36 + 32 + len(kef_payload) + 64))
        status, minstret, _, out, sha_stats, aes_stats = self._call_rpc(
            OP_KEF_DECRYPT,
            payload,
            resp_dump_bytes=resp_dump,
            virtual_run="00:00:08",
            progress_cb=progress_cb,
        )
        if status == -2:
            raise ValueError("KEF authentication tag mismatch or wrong password")
        if status != 0:
            raise DeviceBridgeError(f"K210 KEF decrypt failed: status={status}")
        return KefResult(
            data=out[32:],
            fingerprint=out[:32],
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
            aes_stats=aes_stats,
        )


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
        ("nodes", ctypes.c_uint8 * BXMSS8_CACHE_BYTES),
    ]


class _SlTopCacheC(ctypes.Structure):
    _fields_ = [
        ("valid", ctypes.c_uint8),
        ("pk_seed", ctypes.c_uint8 * 16),
        ("sl_root", ctypes.c_uint8 * 16),
        ("nodes", ctypes.c_uint8 * SL_TOP_CACHE_BYTES),
    ]


class NativeCBridge:
    """Host C bridge compiling the identical src/shrincs_core/*.c via ctypes."""

    backend_name = "native_c_host"
    _cached_lib = None

    def __init__(self):
        self._lib = self._load_lib()
        self._flash_counters: dict[bytes, int] = {}

    @classmethod
    def _load_lib(cls):
        if cls._cached_lib is not None:
            return cls._cached_lib
        build_dir = ROOT / "emulator/artifacts/host_c"
        build_dir.mkdir(parents=True, exist_ok=True)
        ext = ".dylib" if sys.platform == "darwin" else ".so"
        lib_path = build_dir / f"libshrincs_core{ext}"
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
            str(lib_path),
        ]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        lib = ctypes.CDLL(str(lib_path))

        lib.shrincs_hash_backend_sw_init.argtypes = [ctypes.POINTER(_HashBackendC)]
        lib.shrincs_hash_backend_sw_init.restype = None

        lib.shrincs_hkdf_sha256.argtypes = [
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
        lib.shrincs_hkdf_sha256.restype = ctypes.c_int

        lib.shrincs_keygen.argtypes = [
            ctypes.POINTER(_HashBackendC),
            ctypes.c_char_p,
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_Bxmss8CacheC),
            ctypes.POINTER(_SlTopCacheC),
        ]
        lib.shrincs_keygen.restype = ctypes.c_int

        lib.shrincs_build_sl_top_cache.argtypes = [
            ctypes.POINTER(_HashBackendC),
            ctypes.c_char_p,
            ctypes.POINTER(_SlTopCacheC),
        ]
        lib.shrincs_build_sl_top_cache.restype = ctypes.c_int

        lib.shrincs_sign.argtypes = [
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
        lib.shrincs_sign.restype = ctypes.c_int

        lib.shrincs_keygen_exp_pruned_top1.argtypes = [
            ctypes.POINTER(_HashBackendC),
            ctypes.c_char_p,
            ctypes.c_uint8,
            ctypes.c_uint8,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(_Bxmss8CacheC),
        ]
        lib.shrincs_keygen_exp_pruned_top1.restype = ctypes.c_int

        lib.shrincs_is_exp_pruned_top1.argtypes = [
            ctypes.POINTER(_HashBackendC),
            ctypes.c_char_p,
        ]
        lib.shrincs_is_exp_pruned_top1.restype = ctypes.c_int

        lib.shrincs_sign_exp_pruned_top1.argtypes = [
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
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        lib.shrincs_sign_exp_pruned_top1.restype = ctypes.c_int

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

        lib.p521_pubkey_from_priv.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.p521_pubkey_from_priv.restype = ctypes.c_int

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

        cls._cached_lib = lib
        return lib

    def derive_seed_hkdf(
        self,
        frame_digests: list[bytes],
        info: bytes = b"krux-shrincs-camera-seed-v1",
        salt: bytes = b"",
        progress_cb: ProgressCallback | None = None,
    ) -> SeedResult:
        if progress_cb is not None:
            progress_cb(10, "HKDF", "native C")
        ikm = b"".join(frame_digests)
        be = _HashBackendC()
        self._lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
        okm = ctypes.create_string_buffer(48)
        rc = self._lib.shrincs_hkdf_sha256(
            ctypes.byref(be),
            salt if salt else None,
            len(salt),
            ikm,
            len(ikm),
            info if info else None,
            len(info),
            okm,
            48,
        )
        if rc != 0:
            raise DeviceBridgeError(f"native C HKDF seed derivation failed: {rc}")
        seed = okm.raw
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return SeedResult(
            seed=seed,
            fingerprint=hashlib.sha256(seed).digest(),
            backend=self.backend_name,
        )

    def derive_p521_pubkey(
        self,
        p521_priv: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> PubkeyResult:
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        if progress_cb is not None:
            progress_cb(20, "P521_PUBKEY", "native C")
        pub = ctypes.create_string_buffer(133)
        if self._lib.p521_pubkey_from_priv(p521_priv, pub) != 0:
            raise ValueError("Invalid P-521 private key")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return PubkeyResult(
            pubkey=pub.raw,
            fingerprint=hashlib.sha256(pub.raw).digest(),
            backend=self.backend_name,
        )

    def derive_shrincs_pubkey(
        self,
        seckey: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> PubkeyResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        if progress_cb is not None:
            progress_cb(20, "SHRINCS_PUBKEY", "native C")
        pk = ctypes.create_string_buffer(48)
        if self._lib.shrincs_pubkey_from_seckey(seckey, pk) != 0:
            raise ValueError("Invalid SHRINCS secret key")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return PubkeyResult(
            pubkey=pk.raw,
            fingerprint=hashlib.sha256(pk.raw).digest(),
            backend=self.backend_name,
        )

    def p521_keygen(
        self,
        seed: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> P521KeygenResult:
        if len(seed) != 48:
            raise ValueError("seed must be exactly 48 bytes")
        if progress_cb is not None:
            progress_cb(20, "P521_KEYGEN", "native C")
        p_priv = ctypes.create_string_buffer(66)
        p_pub = ctypes.create_string_buffer(133)
        if self._lib.p521_keygen_from_seed(seed, p_priv, p_pub) != 0:
            raise DeviceBridgeError("native C P-521 keygen failed")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return P521KeygenResult(
            p521_priv=p_priv.raw,
            p521_pub=p_pub.raw,
            fingerprint=hashlib.sha256(p_pub.raw).digest(),
            backend=self.backend_name,
        )

    def p521_sign(
        self,
        p521_priv: bytes,
        message: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> P521SignResult:
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        if progress_cb is not None:
            progress_cb(20, "P521_SIGN", "native C")
        sig = ctypes.create_string_buffer(132)
        if self._lib.p521_sign(p521_priv, message, len(message), sig) != 0:
            raise DeviceBridgeError("native C P-521 sign failed")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return P521SignResult(p521_sig=sig.raw, backend=self.backend_name)

    def p521_verify(
        self,
        p521_pub: bytes,
        message: bytes,
        p521_sig: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(p521_pub) != 133 or len(p521_sig) != 132:
            raise ValueError("P-521 pubkey must be 133B and signature 132B")
        if progress_cb is not None:
            progress_cb(50, "VERIFY_P521", "native C")
        v = self._lib.p521_verify(p521_pub, message, len(message), p521_sig) == 1
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return VerifyResult(
            valid=v, shrincs_valid=False, p521_valid=v, backend=self.backend_name
        )

    def keygen(
        self,
        seed: bytes,
        tree_shape: int = POC_FXMSS_SHAPE_BALANCED,
        tree_depth: int = POC_FXMSS_DEPTH,
        progress_cb: ProgressCallback | None = None,
        include_p521: bool = True,
        init_flash: bool | None = None,
        prune_top1: bool = False,
    ) -> KeygenResult:
        if len(seed) != 48:
            raise ValueError("SHRINCS seed must be exactly 48 bytes")
        should_init_flash = include_p521 if init_flash is None else bool(init_flash)
        if progress_cb is not None:
            progress_cb(10, "SL_XMSS", "native C")
        be = _HashBackendC()
        self._lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
        cache_c = _Bxmss8CacheC()
        sl_cache_c = _SlTopCacheC()
        use_cache = tree_shape == POC_FXMSS_SHAPE_BALANCED and tree_depth == 8
        sk = ctypes.create_string_buffer(82)
        pk = ctypes.create_string_buffer(48)
        if prune_top1:
            rc = self._lib.shrincs_keygen_exp_pruned_top1(
                ctypes.byref(be),
                seed,
                tree_shape,
                tree_depth,
                sk,
                pk,
                ctypes.byref(cache_c) if use_cache else None,
            )
        else:
            rc = self._lib.shrincs_keygen(
                ctypes.byref(be),
                seed,
                tree_shape,
                tree_depth,
                sk,
                pk,
                ctypes.byref(cache_c) if use_cache else None,
                ctypes.byref(sl_cache_c),
            )
        if rc != 0:
            raise DeviceBridgeError(f"native C keygen failed: {rc}")
        p_priv_bytes = b""
        p_pub_bytes = b""
        if include_p521:
            if progress_cb is not None:
                progress_cb(85, "P521_KEYGEN", "native C")
            p_priv = ctypes.create_string_buffer(66)
            p_pub = ctypes.create_string_buffer(133)
            rc = self._lib.p521_keygen_from_seed(seed, p_priv, p_pub)
            if rc != 0:
                raise DeviceBridgeError(f"native C P-521 keygen failed: {rc}")
            p_priv_bytes = p_priv.raw
            p_pub_bytes = p_pub.raw
        if should_init_flash:
            self._flash_counters[pk.raw] = 0
        cache_bytes = (
            bytes(cache_c.nodes) if (use_cache and cache_c.valid == 1) else None
        )
        sl_cache_bytes = (
            bytes(sl_cache_c.nodes)
            if (not prune_top1 and sl_cache_c.valid == 1)
            else None
        )
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return KeygenResult(
            seckey=sk.raw,
            pubkey=pk.raw,
            p521_priv=p_priv_bytes,
            p521_pub=p_pub_bytes,
            fingerprint=hashlib.sha256(pk.raw).digest(),
            bxmss8_cache=cache_bytes,
            backend=self.backend_name,
            sl_top_cache=sl_cache_bytes,
            prune_top1=bool(prune_top1),
        )

    def build_sl_top_cache(
        self,
        seckey: bytes,
        progress_cb: ProgressCallback | None = None,
    ) -> SlCacheResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        if progress_cb is not None:
            progress_cb(10, "SL_XMSS", "native C")
        be = _HashBackendC()
        self._lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
        is_pruned = self._lib.shrincs_is_exp_pruned_top1(ctypes.byref(be), seckey)
        if is_pruned == 1:
            if progress_cb is not None:
                progress_cb(100, "DONE", "native C")
            return SlCacheResult(
                sl_top_cache=None,
                backend=self.backend_name,
                prune_top1=True,
            )
        sl_cache_c = _SlTopCacheC()
        rc = self._lib.shrincs_build_sl_top_cache(
            ctypes.byref(be), seckey, ctypes.byref(sl_cache_c)
        )
        if rc != 0 or sl_cache_c.valid != 1:
            raise DeviceBridgeError(f"native C build_sl_top_cache failed: {rc}")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return SlCacheResult(
            sl_top_cache=bytes(sl_cache_c.nodes),
            backend=self.backend_name,
            prune_top1=False,
        )

    def keygen_shrincs_only(
        self,
        seed: bytes,
        tree_shape: int = POC_FXMSS_SHAPE_BALANCED,
        tree_depth: int = POC_FXMSS_DEPTH,
        progress_cb: ProgressCallback | None = None,
        init_flash: bool = False,
        prune_top1: bool = False,
    ) -> KeygenResult:
        return self.keygen(
            seed,
            tree_shape=tree_shape,
            tree_depth=tree_depth,
            progress_cb=progress_cb,
            include_p521=False,
            init_flash=init_flash,
            prune_top1=prune_top1,
        )

    def sign_shrincs(
        self,
        seckey: bytes,
        message: bytes,
        ctx: bytes = b"krux-shrincs-message-v1",
        use_stateful: bool = True,
        use_flash_store_then_sign: bool = True,
        state_ctr: int = 0,
        opt_rand: bytes | None = None,
        bxmss8_cache: bytes | None = None,
        sl_top_cache: bytes | None = None,
        progress_cb: ProgressCallback | None = None,
        prune_top1: bool = False,
    ) -> SignResult:
        if len(seckey) != 82:
            raise ValueError("SHRINCS secret key must be exactly 82 bytes")
        if opt_rand is not None and len(opt_rand) != 16:
            raise ValueError("opt_rand must be exactly 16 bytes")
        if bxmss8_cache is not None and len(bxmss8_cache) != BXMSS8_CACHE_BYTES:
            raise ValueError(f"bxmss8_cache must be exactly {BXMSS8_CACHE_BYTES} bytes")
        if sl_top_cache is not None and len(sl_top_cache) != SL_TOP_CACHE_BYTES:
            raise ValueError(f"sl_top_cache must be exactly {SL_TOP_CACHE_BYTES} bytes")
        if progress_cb is not None:
            progress_cb(20, "SIGN", "native C")
        pk = ctypes.create_string_buffer(48)
        self._lib.shrincs_pubkey_from_seckey(seckey, pk)
        eff_use = use_stateful
        eff_ctr = state_ctr
        new_ctr = 0
        if eff_use and use_flash_store_then_sign:
            if pk.raw not in self._flash_counters:
                eff_use = False
            else:
                eff_ctr = self._flash_counters[pk.raw]
                tree_shape = seckey[64]
                tree_depth = seckey[65]
                max_leaves = (
                    (1 << tree_depth)
                    if (tree_shape == POC_FXMSS_SHAPE_BALANCED and tree_depth < 64)
                    else (tree_depth if tree_shape == 0 else 0)
                )
                if tree_depth == 0 or (max_leaves > 0 and eff_ctr >= max_leaves):
                    eff_use = False
                    new_ctr = eff_ctr
                else:
                    new_ctr = eff_ctr + 1
                    self._flash_counters[pk.raw] = new_ctr
        sig = ctypes.create_string_buffer(5777)
        sig_len = ctypes.c_size_t(0)
        grind_trials = ctypes.c_uint32(0)
        t_sign_start = time.monotonic()
        if prune_top1 or bxmss8_cache is not None or sl_top_cache is not None:
            be = _HashBackendC()
            self._lib.shrincs_hash_backend_sw_init(ctypes.byref(be))
            sf_cache_ptr = None
            sl_cache_ptr = None
            if bxmss8_cache is not None:
                cache_c = _Bxmss8CacheC()
                cache_c.valid = 1
                ctypes.memmove(cache_c.pk_seed, pk.raw[:16], 16)
                ctypes.memmove(cache_c.sf_root, pk.raw[32:48], 16)
                ctypes.memmove(cache_c.nodes, bxmss8_cache, BXMSS8_CACHE_BYTES)
                sf_cache_ptr = ctypes.byref(cache_c)
            if sl_top_cache is not None and not prune_top1:
                sl_cache_c = _SlTopCacheC()
                sl_cache_c.valid = 1
                ctypes.memmove(sl_cache_c.pk_seed, pk.raw[:16], 16)
                ctypes.memmove(sl_cache_c.sl_root, pk.raw[16:32], 16)
                ctypes.memmove(sl_cache_c.nodes, sl_top_cache, SL_TOP_CACHE_BYTES)
                sl_cache_ptr = ctypes.byref(sl_cache_c)
            if prune_top1:
                rc = self._lib.shrincs_sign_exp_pruned_top1(
                    ctypes.byref(be),
                    message,
                    len(message),
                    ctx,
                    len(ctx),
                    seckey,
                    1 if eff_use else 0,
                    eff_ctr,
                    opt_rand,
                    sf_cache_ptr,
                    sig,
                    5777,
                    ctypes.byref(sig_len),
                    ctypes.byref(grind_trials),
                )
            else:
                rc = self._lib.shrincs_sign(
                    ctypes.byref(be),
                    message,
                    len(message),
                    ctx,
                    len(ctx),
                    seckey,
                    1 if eff_use else 0,
                    eff_ctr,
                    opt_rand,
                    sf_cache_ptr,
                    sl_cache_ptr,
                    sig,
                    5777,
                    ctypes.byref(sig_len),
                )
        else:
            rc = self._lib.shrincs_sw_sign(
                message,
                len(message),
                ctx,
                len(ctx),
                seckey,
                1 if eff_use else 0,
                eff_ctr,
                opt_rand,
                sig,
                5777,
                ctypes.byref(sig_len),
            )
        shrincs_sign_ms = max(0, int((time.monotonic() - t_sign_start) * 1000))
        if rc != 0:
            raise DeviceBridgeError(f"native C sign failed: {rc}")
        sig_bytes = sig.raw[: sig_len.value]
        t_verify_start = time.monotonic()
        sv = self._lib.shrincs_sw_verify(
            message, len(message), sig_bytes, len(sig_bytes), ctx, len(ctx), pk.raw
        )
        self_verify_ms = max(0, int((time.monotonic() - t_verify_start) * 1000))
        if sv != 1:
            raise DeviceBridgeError("local self-verify failed")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return SignResult(
            shrincs_sig=sig_bytes,
            p521_sig=None,
            was_stateful=(sig_bytes[0] != 255),
            used_leaf_ctr=eff_ctr,
            new_flash_ctr=new_ctr,
            self_verified=True,
            backend=self.backend_name,
            shrincs_sign_ms=shrincs_sign_ms,
            self_verify_ms=self_verify_ms,
            grind_trials=grind_trials.value,
        )

    def sign_hybrid_p521(
        self,
        seckey: bytes,
        p521_priv: bytes,
        p521_pub: bytes,
        message: bytes,
        ctx: bytes = b"krux-shrincs-p521-psbt-v1",
        use_stateful: bool = True,
        use_flash_store_then_sign: bool = True,
        state_ctr: int = 0,
        opt_rand: bytes | None = None,
        bxmss8_cache: bytes | None = None,
        sl_top_cache: bytes | None = None,
        progress_cb: ProgressCallback | None = None,
        prune_top1: bool = False,
    ) -> SignResult:
        if len(p521_priv) != 66:
            raise ValueError("P-521 private scalar must be exactly 66 bytes")
        if len(p521_pub) != 133:
            raise ValueError("P-521 public key must be exactly 133 bytes")
        base = self.sign_shrincs(
            seckey,
            message,
            ctx,
            use_stateful,
            use_flash_store_then_sign,
            state_ctr,
            opt_rand,
            bxmss8_cache,
            sl_top_cache=sl_top_cache,
            progress_cb=progress_cb,
            prune_top1=prune_top1,
        )
        if progress_cb is not None:
            progress_cb(85, "P521_SIGN", "native C")
        p_sig = ctypes.create_string_buffer(132)
        t_p521_start = time.monotonic()
        if self._lib.p521_sign(p521_priv, message, len(message), p_sig) != 0:
            raise DeviceBridgeError("native C P-521 sign failed")
        base.p521_sign_ms = max(0, int((time.monotonic() - t_p521_start) * 1000))
        t_p521_v = time.monotonic()
        if self._lib.p521_verify(p521_pub, message, len(message), p_sig.raw) != 1:
            raise DeviceBridgeError("native C P-521 self-verify failed")
        base.self_verify_ms += max(0, int((time.monotonic() - t_p521_v) * 1000))
        base.p521_sig = p_sig.raw
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return base

    def verify_shrincs(
        self,
        pubkey: bytes,
        message: bytes,
        signature: bytes,
        ctx: bytes = b"krux-shrincs-message-v1",
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(pubkey) != 48:
            raise ValueError("SHRINCS public key must be exactly 48 bytes")
        if progress_cb is not None:
            progress_cb(50, "VERIFY_SHRINCS", "native C")
        v = self._lib.shrincs_sw_verify(
            message, len(message), signature, len(signature), ctx, len(ctx), pubkey
        )
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return VerifyResult(
            valid=(v == 1),
            shrincs_valid=(v == 1),
            p521_valid=None,
            backend=self.backend_name,
        )

    def verify_hybrid_p521(
        self,
        pubkey: bytes,
        p521_pub: bytes,
        message: bytes,
        shrincs_sig: bytes,
        p521_sig: bytes,
        ctx: bytes = b"krux-shrincs-p521-psbt-v1",
        progress_cb: ProgressCallback | None = None,
    ) -> VerifyResult:
        if len(pubkey) != 48:
            raise ValueError("SHRINCS public key must be exactly 48 bytes")
        if len(p521_pub) != 133 or len(p521_sig) != 132:
            raise ValueError("P-521 pubkey must be 133B and signature 132B")
        if progress_cb is not None:
            progress_cb(40, "VERIFY_SHRINCS", "native C")
        v1 = (
            self._lib.shrincs_sw_verify(
                message,
                len(message),
                shrincs_sig,
                len(shrincs_sig),
                ctx,
                len(ctx),
                pubkey,
            )
            == 1
        )
        if progress_cb is not None:
            progress_cb(80, "VERIFY_P521", "native C")
        v2 = self._lib.p521_verify(p521_pub, message, len(message), p521_sig) == 1
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return VerifyResult(
            valid=(v1 and v2),
            shrincs_valid=v1,
            p521_valid=v2,
            backend=self.backend_name,
        )

    def kef_encrypt(
        self,
        plaintext: bytes,
        password: bytes,
        salt: bytes,
        iv: bytes,
        iterations: int = 10000,
        progress_cb: ProgressCallback | None = None,
    ) -> KefResult:
        if len(iv) != 12:
            raise ValueError("KEF AES-GCM IV must be exactly 12 bytes")
        if iterations < 1:
            raise ValueError("KEF iterations must be >= 1")
        if progress_cb is not None:
            progress_cb(30, "KEF_PBKDF2_AES", "native C")
        out = ctypes.create_string_buffer(len(plaintext) + 32)
        out_len = ctypes.c_size_t(0)
        rc = self._lib.kef_v20_sw_encrypt(
            password,
            len(password),
            salt,
            len(salt),
            iterations,
            iv,
            plaintext,
            len(plaintext),
            out,
            len(out),
            ctypes.byref(out_len),
        )
        if rc != 0:
            raise DeviceBridgeError(f"KEF encrypt failed: {rc}")
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return KefResult(
            data=out.raw[: out_len.value],
            fingerprint=hashlib.sha256(plaintext).digest(),
            backend=self.backend_name,
        )

    def kef_decrypt(
        self,
        kef_payload: bytes,
        password: bytes,
        salt: bytes,
        iterations: int = 10000,
        progress_cb: ProgressCallback | None = None,
    ) -> KefResult:
        if iterations < 1:
            raise ValueError("KEF iterations must be >= 1")
        if len(kef_payload) < 16:
            raise ValueError("KEF payload must be at least 16 bytes")
        if progress_cb is not None:
            progress_cb(30, "KEF_PBKDF2_AES", "native C")
        out = ctypes.create_string_buffer(len(kef_payload))
        out_len = ctypes.c_size_t(0)
        rc = self._lib.kef_v20_sw_decrypt(
            password,
            len(password),
            salt,
            len(salt),
            iterations,
            kef_payload,
            len(kef_payload),
            out,
            len(out),
            ctypes.byref(out_len),
        )
        if rc == -2:
            raise ValueError("KEF authentication tag mismatch or wrong password")
        if rc != 0:
            raise DeviceBridgeError(f"KEF decrypt failed: {rc}")
        pt = out.raw[: out_len.value]
        if progress_cb is not None:
            progress_cb(100, "DONE", "native C")
        return KefResult(
            data=pt, fingerprint=hashlib.sha256(pt).digest(), backend=self.backend_name
        )
