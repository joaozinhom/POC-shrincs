"""Versioned signature envelopes, SD card export, animated UR QR, and overflow review."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct

ENVELOPE_MAGIC = b"KSH1"
ENVELOPE_VERSION = 1

MODE_SHRINCS_STATEFUL = 0
MODE_SHRINCS_STATELESS = 1
MODE_HYBRID_P521_STATEFUL = 2
MODE_HYBRID_P521_STATELESS = 3


@dataclass
class SignatureEnvelope:
    mode: int
    pubkey: bytes
    p521_pub: bytes | None
    ctx: bytes
    msg_sha256: bytes
    shrincs_sig: bytes
    p521_sig: bytes | None


def encode_envelope(env: SignatureEnvelope) -> bytes:
    if len(env.pubkey) != 48:
        raise ValueError("pubkey must be 48 bytes")
    if len(env.ctx) > 255:
        raise ValueError("ctx exceeds 255 bytes")
    if len(env.msg_sha256) != 32:
        raise ValueError("msg_sha256 must be 32 bytes")
    has_p521 = env.mode in (MODE_HYBRID_P521_STATEFUL, MODE_HYBRID_P521_STATELESS)
    parts = [
        ENVELOPE_MAGIC,
        struct.pack(">BB", ENVELOPE_VERSION, env.mode),
        env.pubkey,
    ]
    if has_p521:
        if not env.p521_pub or len(env.p521_pub) != 133:
            raise ValueError("hybrid mode requires 133-byte P-521 pubkey")
        parts.append(env.p521_pub)
    parts.append(struct.pack(">B", len(env.ctx)))
    parts.append(env.ctx)
    parts.append(env.msg_sha256)
    parts.append(struct.pack(">H", len(env.shrincs_sig)))
    parts.append(env.shrincs_sig)
    if has_p521:
        if not env.p521_sig or len(env.p521_sig) != 132:
            raise ValueError("hybrid mode requires 132-byte P-521 signature")
        parts.append(env.p521_sig)
    return b"".join(parts)


def decode_envelope(raw: bytes) -> SignatureEnvelope:
    if len(raw) < 6 + 48 + 1 + 32 + 2 or raw[:4] != ENVELOPE_MAGIC:
        raise ValueError("Invalid SHRINCS envelope magic or truncated header")
    version, mode = struct.unpack(">BB", raw[4:6])
    if version != ENVELOPE_VERSION:
        raise ValueError(f"Unsupported envelope version: {version}")
    off = 6
    pubkey = raw[off : off + 48]
    off += 48
    has_p521 = mode in (MODE_HYBRID_P521_STATEFUL, MODE_HYBRID_P521_STATELESS)
    p521_pub = None
    if has_p521:
        p521_pub = raw[off : off + 133]
        off += 133
    ctx_len = raw[off]
    off += 1
    ctx = raw[off : off + ctx_len]
    off += ctx_len
    msg_sha256 = raw[off : off + 32]
    off += 32
    sig_len = struct.unpack(">H", raw[off : off + 2])[0]
    off += 2
    shrincs_sig = raw[off : off + sig_len]
    off += sig_len
    p521_sig = None
    if has_p521:
        p521_sig = raw[off : off + 132]
        off += 132
    if off != len(raw):
        raise ValueError("Trailing bytes in envelope")
    return SignatureEnvelope(
        mode=mode,
        pubkey=pubkey,
        p521_pub=p521_pub,
        ctx=ctx,
        msg_sha256=msg_sha256,
        shrincs_sig=shrincs_sig,
        p521_sig=p521_sig,
    )


def format_review_text(
    message: bytes, ctx: bytes, mode_label: str, max_inline_chars: int = 96
) -> str:
    """Display inline text if it fits on screen; otherwise show final hashes only (decision #9)."""
    msg_hash = hashlib.sha256(message).hexdigest()
    ctx_hash = hashlib.sha256(ctx).hexdigest()
    try:
        decoded = message.decode("utf-8")
        printable = decoded.isprintable()
    except UnicodeDecodeError:
        decoded = ""
        printable = False

    if printable and len(decoded) <= max_inline_chars:
        return (
            f"{mode_label}\n"
            f"Msg ({len(message)}B): {decoded}\n"
            f"SHA256: {msg_hash[:16]}..."
        )
    return (
        f"{mode_label}\n"
        f"Overflow ({len(message)}B) - hashes only\n"
        f"Msg: {msg_hash[:24]}...\n"
        f"Ctx: {ctx_hash[:24]}..."
    )


def encode_animated_ur_parts(data: bytes, max_fragment_len: int = 200) -> list[str]:
    """Encode raw or envelope bytes into animated ur:bytes frames via Krux's uUR."""
    from uUR import UR, UREncoder

    # CBOR byte string header for ur:bytes
    n = len(data)
    if n < 24:
        cbor = bytes([0x40 | n]) + data
    elif n < 256:
        cbor = bytes([0x58, n]) + data
    elif n < 65536:
        cbor = b"\x59" + struct.pack(">H", n) + data
    else:
        cbor = b"\x5a" + struct.pack(">I", n) + data

    ur_obj = UR("bytes", cbor)
    encoder = UREncoder(ur_obj, max_fragment_len, 0)
    count = max(1, encoder.fountain_encoder.seq_len())
    return [encoder.next_part() for _ in range(count)]


def export_to_sd(
    export_dir: Path,
    stem: str,
    raw_sig: bytes,
    envelope: SignatureEnvelope,
    metadata: dict,
    message: bytes | None = None,
) -> dict[str, Path]:
    """Write raw signature (.sig), versioned envelope (.ksh), optional .msg, and JSON receipt."""
    export_dir.mkdir(parents=True, exist_ok=True)
    env_bytes = encode_envelope(envelope)
    sig_path = export_dir / f"{stem}.sig"
    env_path = export_dir / f"{stem}.ksh"
    meta_path = export_dir / f"{stem}.json"

    sig_path.write_bytes(raw_sig)
    env_path.write_bytes(env_bytes)
    meta_path.write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    paths: dict[str, Path] = {
        "raw_sig": sig_path,
        "envelope": env_path,
        "metadata": meta_path,
    }
    if message is not None:
        msg_path = export_dir / f"{stem}.msg"
        msg_path.write_bytes(message)
        paths["message"] = msg_path
    return paths


def find_latest_sd_export(export_dir: Path) -> tuple[Path, bytes] | None:
    """Locate the newest .ksh envelope on SD and its hash-matched message bytes."""
    if not export_dir.is_dir():
        return None
    candidates = sorted(
        export_dir.glob("*.ksh"),
        key=lambda p: p.stat().st_mtime_ns,
        reverse=True,
    )
    for env_path in candidates:
        try:
            env = decode_envelope(env_path.read_bytes())
        except ValueError:
            continue
        for msg_candidate in (env_path.with_suffix(".msg"), export_dir / "message.txt"):
            if msg_candidate.is_file():
                msg_bytes = msg_candidate.read_bytes()
                if hashlib.sha256(msg_bytes).digest() == env.msg_sha256:
                    return env_path, msg_bytes
    return None
