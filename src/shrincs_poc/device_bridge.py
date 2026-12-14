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
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CORE_DIR = ROOT / "src/shrincs_core"
RPC_DIR = ROOT / "emulator/firmware/k210_shrincs_rpc"
RPC_ELF = ROOT / "emulator/tests/build/k210_shrincs_rpc.elf"
DEFAULT_RENODE = Path("/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/renode")
DEFAULT_STATE_SECTOR = ROOT / "emulator/artifacts/k210_state_sector.bin"

RPC_REQ_ADDR = 0x80400000
RPC_RESP_ADDR = 0x80420000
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

SIGN_FLAG_USE_STATE_CTR = 1 << 0
SIGN_FLAG_FLASH_STORE_SIGN = 1 << 1
SIGN_FLAG_HAS_OPT_RAND = 1 << 2
SIGN_FLAG_HAS_BXMSS8_CACHE = 1 << 3

POC_FXMSS_SHAPE_BALANCED = 1
POC_FXMSS_DEPTH = 8
POC_FXMSS_MAX_LEAVES = 256
BXMSS8_CACHE_BYTES = 511 * 16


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
            renode_bin or os.environ.get("RENODE", str(DEFAULT_RENODE))
        )
        self.elf_path = Path(elf_path or RPC_ELF)
        self.state_sector_path = Path(state_sector_path or DEFAULT_STATE_SECTOR)
        self.state_sector_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.state_sector_path.exists():
            self.state_sector_path.write_bytes(b"\xff" * STATE_SECTOR_SIZE)

    def ensure_firmware(self) -> None:
        if not self.elf_path.is_file():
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
    ) -> tuple[int, int, tuple[int, int, int, int], bytes, str, str]:
        self.ensure_firmware()
        if not self.renode_bin.is_file():
            raise DeviceBridgeError(f"Renode binary not found at {self.renode_bin}")

        req_blob = struct.pack("<IIII", RPC_REQ_MAGIC, op, flags, len(payload)) + payload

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

            proc = subprocess.run(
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
                capture_output=True,
                text=True,
                check=False,
            )

            output = proc.stdout + "\n" + proc.stderr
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
            magic, status, minstret, out_len, aux0, aux1, aux2, aux3 = struct.unpack(
                "<IiQIIIII", raw_resp[:36]
            )
            if magic != RPC_RESP_MAGIC:
                raise DeviceBridgeError(f"Bad K210 response magic: 0x{magic:08X}")

            sha_m = re.search(r"resets=\d+ starts=\d+ compressions=\d+ fifo_writes=\d+", output)
            aes_m = re.search(r"ops=\d+ blocks=\d+", output)
            sha_stats = sha_m.group(0) if sha_m else ""
            aes_stats = aes_m.group(0) if aes_m else ""

            return status, minstret, (aux0, aux1, aux2, aux3), raw_resp[36 : 36 + out_len], sha_stats, aes_stats

    def derive_seed_hkdf(
        self, frame_digests: list[bytes], info: bytes = b"krux-shrincs-camera-seed-v1", salt: bytes = b""
    ) -> SeedResult:
        ikm = b"".join(frame_digests)
        payload = struct.pack("<III", len(ikm), len(info), len(salt)) + ikm + info + salt
        status, minstret, _, out, sha_stats, _ = self._call_rpc(
            OP_DERIVE_SEED_HKDF, payload, resp_dump_bytes=256, virtual_run="00:00:01"
        )
        if status != 0 or len(out) != 80:
            raise DeviceBridgeError(f"K210 HKDF seed derivation failed: status={status}")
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
    ) -> KeygenResult:
        if len(seed) != 48:
            raise ValueError("SHRINCS seed must be exactly 48 bytes")
        payload = seed + bytes([tree_shape, tree_depth])
        status, minstret, aux, out, sha_stats, _ = self._call_rpc(
            OP_KEYGEN,
            payload,
            resp_dump_bytes=12288,
            virtual_run="00:00:20",
            persist_flash=True,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 keygen failed: status={status}")
        cache = out[361 : 361 + BXMSS8_CACHE_BYTES] if aux[0] == 1 else None
        return KeygenResult(
            seckey=out[0:82],
            pubkey=out[82:130],
            p521_priv=out[130:196],
            p521_pub=out[196:329],
            fingerprint=out[329:361],
            bxmss8_cache=cache,
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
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
        p521_priv: bytes = b"\x00" * 66,
        p521_pub: bytes = b"\x00" * 133,
    ) -> SignResult:
        flags = 0
        if use_stateful:
            flags |= SIGN_FLAG_USE_STATE_CTR
        if use_flash_store_then_sign:
            flags |= SIGN_FLAG_FLASH_STORE_SIGN
        if opt_rand is not None:
            flags |= SIGN_FLAG_HAS_OPT_RAND
        if bxmss8_cache is not None and len(bxmss8_cache) == BXMSS8_CACHE_BYTES:
            flags |= SIGN_FLAG_HAS_BXMSS8_CACHE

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
        )
        # Stateless SLH-DSA takes ~25-35 virtual seconds; cached stateful <0.2s
        vtime = "00:00:05" if (use_stateful and (flags & SIGN_FLAG_HAS_BXMSS8_CACHE)) else "00:00:45"
        status, minstret, aux, out, sha_stats, _ = self._call_rpc(
            op,
            payload,
            flags=flags,
            resp_dump_bytes=8192,
            virtual_run=vtime,
            persist_flash=use_flash_store_then_sign,
        )
        if status != 0:
            raise DeviceBridgeError(f"K210 sign failed: status={status}")
        sig_len = struct.unpack("<I", out[:4])[0]
        shrincs_sig = out[4 : 4 + sig_len]
        p521_sig = (
            out[4 + sig_len : 4 + sig_len + 132] if op == OP_SIGN_HYBRID_P521 else None
        )
        return SignResult(
            shrincs_sig=shrincs_sig,
            p521_sig=p521_sig,
            was_stateful=bool(aux[0]),
            used_leaf_ctr=aux[1],
            new_flash_ctr=aux[2],
            self_verified=bool(aux[3]),
            backend=self.backend_name,
            minstret=minstret,
            sha256_stats=sha_stats,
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
            p521_priv=p521_priv,
            p521_pub=p521_pub,
        )

    def verify_shrincs(
        self, pubkey: bytes, message: bytes, signature: bytes, ctx: bytes = b"krux-shrincs-message-v1"
    ) -> VerifyResult:
        payload = (
            pubkey
            + struct.pack("<III", len(ctx), len(message), len(signature))
            + ctx
            + message
            + signature
        )
        status, minstret, aux, _, sha_stats, _ = self._call_rpc(
            OP_VERIFY_SHRINCS, payload, resp_dump_bytes=256, virtual_run="00:00:04"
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
    ) -> VerifyResult:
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
            OP_VERIFY_HYBRID, payload, resp_dump_bytes=256, virtual_run="00:00:08"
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

    def kef_encrypt(
        self,
        plaintext: bytes,
        password: bytes,
        salt: bytes,
        iv: bytes,
        iterations: int = 1000,
    ) -> KefResult:
        payload = (
            struct.pack("<IIII", iterations, len(password), len(salt), len(plaintext))
            + iv
            + password
            + salt
            + plaintext
        )
        status, minstret, _, out, sha_stats, aes_stats = self._call_rpc(
            OP_KEF_ENCRYPT, payload, resp_dump_bytes=4096, virtual_run="00:00:04"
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
        iterations: int = 1000,
    ) -> KefResult:
        payload = (
            struct.pack("<IIII", iterations, len(password), len(salt), len(kef_payload))
            + password
            + salt
            + kef_payload
        )
        status, minstret, _, out, sha_stats, aes_stats = self._call_rpc(
            OP_KEF_DECRYPT, payload, resp_dump_bytes=4096, virtual_run="00:00:04"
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

        lib.shrincs_sw_keygen.argtypes = [
            ctypes.c_char_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_char_p, ctypes.c_char_p
        ]
        lib.shrincs_sw_keygen.restype = ctypes.c_int

        lib.shrincs_pubkey_from_seckey.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.shrincs_pubkey_from_seckey.restype = ctypes.c_int

        lib.shrincs_sw_sign.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.shrincs_sw_sign.restype = ctypes.c_int

        lib.shrincs_sw_verify.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
        ]
        lib.shrincs_sw_verify.restype = ctypes.c_int

        lib.p521_keygen_from_seed.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        lib.p521_keygen_from_seed.restype = ctypes.c_int

        lib.p521_sign.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.p521_sign.restype = ctypes.c_int

        lib.p521_verify.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.p521_verify.restype = ctypes.c_int

        lib.kef_v20_sw_encrypt.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.kef_v20_sw_encrypt.restype = ctypes.c_int

        lib.kef_v20_sw_decrypt.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.kef_v20_sw_decrypt.restype = ctypes.c_int

        cls._cached_lib = lib
        return lib

    def derive_seed_hkdf(
        self, frame_digests: list[bytes], info: bytes = b"krux-shrincs-camera-seed-v1", salt: bytes = b""
    ) -> SeedResult:
        import hmac

        ikm = b"".join(frame_digests)
        salt_used = salt if salt else b"\x00" * 32
        prk = hmac.new(salt_used, ikm, hashlib.sha256).digest()
        t1 = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
        t2 = hmac.new(prk, t1 + info + b"\x02", hashlib.sha256).digest()
        seed = (t1 + t2)[:48]
        return SeedResult(seed=seed, fingerprint=hashlib.sha256(seed).digest(), backend=self.backend_name)

    def keygen(
        self,
        seed: bytes,
        tree_shape: int = POC_FXMSS_SHAPE_BALANCED,
        tree_depth: int = POC_FXMSS_DEPTH,
    ) -> KeygenResult:
        sk = ctypes.create_string_buffer(82)
        pk = ctypes.create_string_buffer(48)
        p_priv = ctypes.create_string_buffer(66)
        p_pub = ctypes.create_string_buffer(133)
        rc = self._lib.shrincs_sw_keygen(seed, tree_shape, tree_depth, sk, pk)
        if rc != 0:
            raise DeviceBridgeError(f"native C keygen failed: {rc}")
        rc = self._lib.p521_keygen_from_seed(seed, p_priv, p_pub)
        if rc != 0:
            raise DeviceBridgeError(f"native C P-521 keygen failed: {rc}")
        self._flash_counters[pk.raw] = 0
        return KeygenResult(
            seckey=sk.raw,
            pubkey=pk.raw,
            p521_priv=p_priv.raw,
            p521_pub=p_pub.raw,
            fingerprint=hashlib.sha256(pk.raw).digest(),
            bxmss8_cache=None,
            backend=self.backend_name,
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
    ) -> SignResult:
        del bxmss8_cache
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
                new_ctr = eff_ctr + 1
                self._flash_counters[pk.raw] = new_ctr
        sig = ctypes.create_string_buffer(5777)
        sig_len = ctypes.c_size_t(0)
        rc = self._lib.shrincs_sw_sign(
            message, len(message), ctx, len(ctx), seckey,
            1 if eff_use else 0, eff_ctr, opt_rand, sig, 5777, ctypes.byref(sig_len)
        )
        if rc != 0:
            raise DeviceBridgeError(f"native C sign failed: {rc}")
        sig_bytes = sig.raw[: sig_len.value]
        sv = self._lib.shrincs_sw_verify(
            message, len(message), sig_bytes, len(sig_bytes), ctx, len(ctx), pk.raw
        )
        if sv != 1:
            raise DeviceBridgeError("local self-verify failed")
        return SignResult(
            shrincs_sig=sig_bytes,
            p521_sig=None,
            was_stateful=(sig_bytes[0] != 255),
            used_leaf_ctr=eff_ctr,
            new_flash_ctr=new_ctr,
            self_verified=True,
            backend=self.backend_name,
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
    ) -> SignResult:
        base = self.sign_shrincs(
            seckey, message, ctx, use_stateful, use_flash_store_then_sign,
            state_ctr, opt_rand, bxmss8_cache,
        )
        p_sig = ctypes.create_string_buffer(132)
        if self._lib.p521_sign(p521_priv, message, len(message), p_sig) != 0:
            raise DeviceBridgeError("native C P-521 sign failed")
        if self._lib.p521_verify(p521_pub, message, len(message), p_sig.raw) != 1:
            raise DeviceBridgeError("native C P-521 self-verify failed")
        base.p521_sig = p_sig.raw
        return base

    def verify_shrincs(
        self, pubkey: bytes, message: bytes, signature: bytes, ctx: bytes = b"krux-shrincs-message-v1"
    ) -> VerifyResult:
        v = self._lib.shrincs_sw_verify(
            message, len(message), signature, len(signature), ctx, len(ctx), pubkey
        )
        return VerifyResult(valid=(v == 1), shrincs_valid=(v == 1), p521_valid=None, backend=self.backend_name)

    def verify_hybrid_p521(
        self,
        pubkey: bytes,
        p521_pub: bytes,
        message: bytes,
        shrincs_sig: bytes,
        p521_sig: bytes,
        ctx: bytes = b"krux-shrincs-p521-psbt-v1",
    ) -> VerifyResult:
        v1 = self._lib.shrincs_sw_verify(
            message, len(message), shrincs_sig, len(shrincs_sig), ctx, len(ctx), pubkey
        ) == 1
        v2 = self._lib.p521_verify(p521_pub, message, len(message), p521_sig) == 1
        return VerifyResult(valid=(v1 and v2), shrincs_valid=v1, p521_valid=v2, backend=self.backend_name)

    def kef_encrypt(
        self, plaintext: bytes, password: bytes, salt: bytes, iv: bytes, iterations: int = 1000
    ) -> KefResult:
        out = ctypes.create_string_buffer(len(plaintext) + 32)
        out_len = ctypes.c_size_t(0)
        rc = self._lib.kef_v20_sw_encrypt(
            password, len(password), salt, len(salt), iterations, iv,
            plaintext, len(plaintext), out, len(out), ctypes.byref(out_len)
        )
        if rc != 0:
            raise DeviceBridgeError(f"KEF encrypt failed: {rc}")
        return KefResult(
            data=out.raw[: out_len.value],
            fingerprint=hashlib.sha256(plaintext).digest(),
            backend=self.backend_name,
        )

    def kef_decrypt(
        self, kef_payload: bytes, password: bytes, salt: bytes, iterations: int = 1000
    ) -> KefResult:
        out = ctypes.create_string_buffer(len(kef_payload))
        out_len = ctypes.c_size_t(0)
        rc = self._lib.kef_v20_sw_decrypt(
            password, len(password), salt, len(salt), iterations,
            kef_payload, len(kef_payload), out, len(out), ctypes.byref(out_len)
        )
        if rc == -2:
            raise ValueError("KEF authentication tag mismatch or wrong password")
        if rc != 0:
            raise DeviceBridgeError(f"KEF decrypt failed: {rc}")
        pt = out.raw[: out_len.value]
        return KefResult(data=pt, fingerprint=hashlib.sha256(pt).digest(), backend=self.backend_name)
