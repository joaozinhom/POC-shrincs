"""Versioned SHRINCS signature envelopes, CBOR ur:bytes framing, and review text.

Written in the MicroPython subset used by MaixPy K210 while remaining 100%
byte-for-byte compatible with src/shrincs_poc/export.py and tools/verify_shrincs.py.
"""

import struct

try:
    import ubinascii as _binascii
except ImportError:
    import binascii as _binascii

ENVELOPE_MAGIC = b"KSH1"
ENVELOPE_VERSION = 1

MODE_SHRINCS_STATEFUL = 0
MODE_SHRINCS_STATELESS = 1
MODE_HYBRID_P521_STATEFUL = 2
MODE_HYBRID_P521_STATELESS = 3
VALID_MODES = (
    MODE_SHRINCS_STATEFUL,
    MODE_SHRINCS_STATELESS,
    MODE_HYBRID_P521_STATEFUL,
    MODE_HYBRID_P521_STATELESS,
)

PURE_SHRINCS_CTX = b"krux-shrincs-message-v1"
HYBRID_P521_CTX = b"krux-shrincs-p521-psbt-v1"


def hex_encode(data):
    """Return lowercase hex string for bytes (MicroPython + CPython)."""
    return _binascii.hexlify(data).decode("ascii")


def encode_envelope(
    mode,
    pubkey,
    ctx,
    msg_sha256,
    shrincs_sig,
    p521_pub=None,
    p521_sig=None,
):
    """Encode a KSH1 v1 signature envelope matching src/shrincs_poc/export.py."""
    if mode not in VALID_MODES:
        raise ValueError("Unsupported envelope mode: %d" % mode)
    if len(pubkey) != 48:
        raise ValueError("pubkey must be 48 bytes")
    if len(ctx) > 255:
        raise ValueError("ctx exceeds 255 bytes")
    if len(msg_sha256) != 32:
        raise ValueError("msg_sha256 must be 32 bytes")
    if len(shrincs_sig) > 0xFFFF:
        raise ValueError("shrincs_sig exceeds 65535 bytes")

    has_p521 = mode in (MODE_HYBRID_P521_STATEFUL, MODE_HYBRID_P521_STATELESS)
    parts = [
        ENVELOPE_MAGIC,
        struct.pack(">BB", ENVELOPE_VERSION, mode),
        pubkey,
    ]
    if has_p521:
        if not p521_pub or len(p521_pub) != 133:
            raise ValueError("hybrid mode requires 133-byte P-521 pubkey")
        parts.append(p521_pub)
    parts.append(struct.pack(">B", len(ctx)))
    parts.append(ctx)
    parts.append(msg_sha256)
    parts.append(struct.pack(">H", len(shrincs_sig)))
    parts.append(shrincs_sig)
    if has_p521:
        if not p521_sig or len(p521_sig) != 132:
            raise ValueError("hybrid mode requires 132-byte P-521 signature")
        parts.append(p521_sig)
    return b"".join(parts)


def _take(raw, off, n):
    if off + n > len(raw):
        raise ValueError("Truncated SHRINCS envelope")
    return raw[off : off + n], off + n


def decode_envelope(raw):
    """Decode a KSH1 v1 signature envelope into a dict."""
    if len(raw) < 6 + 48 + 1 + 32 + 2 or raw[:4] != ENVELOPE_MAGIC:
        raise ValueError("Invalid SHRINCS envelope magic or truncated header")
    version, mode = struct.unpack(">BB", raw[4:6])
    if version != ENVELOPE_VERSION:
        raise ValueError("Unsupported envelope version: %d" % version)
    if mode not in VALID_MODES:
        raise ValueError("Unsupported envelope mode: %d" % mode)

    off = 6
    pubkey, off = _take(raw, off, 48)
    has_p521 = mode in (MODE_HYBRID_P521_STATEFUL, MODE_HYBRID_P521_STATELESS)
    p521_pub = None
    if has_p521:
        p521_pub, off = _take(raw, off, 133)
    ctx_len_b, off = _take(raw, off, 1)
    ctx_len = ctx_len_b[0]
    ctx, off = _take(raw, off, ctx_len)
    msg_sha256, off = _take(raw, off, 32)
    sig_len_b, off = _take(raw, off, 2)
    sig_len = struct.unpack(">H", sig_len_b)[0]
    shrincs_sig, off = _take(raw, off, sig_len)
    p521_sig = None
    if has_p521:
        p521_sig, off = _take(raw, off, 132)
    if off != len(raw):
        raise ValueError("Trailing bytes in envelope")
    return {
        "mode": mode,
        "pubkey": pubkey,
        "p521_pub": p521_pub,
        "ctx": ctx,
        "msg_sha256": msg_sha256,
        "shrincs_sig": shrincs_sig,
        "p521_sig": p521_sig,
    }


def encode_ur_bytes_cbor(data):
    """Encode raw bytes as a CBOR major-type-2 byte string for ur:bytes."""
    n = len(data)
    if n < 24:
        hdr = bytes([0x40 | n])
    elif n < 256:
        hdr = bytes([0x58, n])
    elif n < 65536:
        hdr = b"\x59" + struct.pack(">H", n)
    else:
        hdr = b"\x5a" + struct.pack(">I", n)
    return hdr + data


def decode_ur_bytes_cbor(cbor):
    """Decode a CBOR major-type-2 byte string from ur:bytes back to raw bytes."""
    if not cbor:
        raise ValueError("Empty CBOR payload")
    first = cbor[0]
    if (first & 0xE0) != 0x40:
        raise ValueError("Expected CBOR byte string")
    addl = first & 0x1F
    if addl < 24:
        length = addl
        off = 1
    elif addl == 24:
        if len(cbor) < 2:
            raise ValueError("Truncated CBOR length")
        length = cbor[1]
        off = 2
    elif addl == 25:
        if len(cbor) < 3:
            raise ValueError("Truncated CBOR length")
        length = struct.unpack(">H", cbor[1:3])[0]
        off = 3
    elif addl == 26:
        if len(cbor) < 5:
            raise ValueError("Truncated CBOR length")
        length = struct.unpack(">I", cbor[1:5])[0]
        off = 5
    else:
        raise ValueError("Unsupported CBOR byte string length")
    if off + length != len(cbor):
        raise ValueError("CBOR byte string length mismatch")
    return cbor[off : off + length]


def _is_printable_ascii(text):
    for ch in text:
        code = ord(ch)
        if code < 32 or code > 126:
            return False
    return True


def format_review_text(message, ctx, mode_label, sha256_fn, max_inline_chars=96):
    """Display inline text if short printable ASCII; otherwise hashes only."""
    msg_hash = hex_encode(sha256_fn(message))
    ctx_hash = hex_encode(sha256_fn(ctx))
    decoded = ""
    printable = False
    try:
        decoded = message.decode("utf-8")
        printable = _is_printable_ascii(decoded)
    except Exception:
        decoded = ""
        printable = False

    if printable and len(decoded) <= max_inline_chars:
        return "%s\nMsg (%dB): %s\nSHA256: %s..." % (
            mode_label,
            len(message),
            decoded,
            msg_hash[:16],
        )
    return "%s\nOverflow (%dB) - hashes only\nMsg: %s...\nCtx: %s..." % (
        mode_label,
        len(message),
        msg_hash[:24],
        ctx_hash[:24],
    )
