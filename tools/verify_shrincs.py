#!/usr/bin/env python3
"""Verify SHRINCS inputs through a hash-pinned reference module."""

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path
from types import ModuleType

DEFAULT_REFERENCE = Path(
    os.environ.get(
        "SHRINCS_BIP_REF",
        Path(__file__).resolve().parents[1] / "vendor/shrincs-bip/impl/shrincs.py",
    )
)
DEFAULT_REFERENCE_SHA256 = (
    "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"
)
MAX_MESSAGE_BYTES = 1 << 20
MAX_CONTEXT_BYTES = 255
MAX_SIGNATURE_BYTES = 5777
MAX_REFERENCE_BYTES = 1 << 20


class VerificationInputError(ValueError):
    pass


def parse_hex(value, name, exact_length=None, max_length=None):
    if len(value) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", value):
        raise VerificationInputError(
            "%s must be an even-length hexadecimal string" % name
        )
    raw = bytes.fromhex(value)
    if exact_length is not None and len(raw) != exact_length:
        raise VerificationInputError(
            "%s must be exactly %d bytes" % (name, exact_length)
        )
    if max_length is not None and len(raw) > max_length:
        raise VerificationInputError("%s must be at most %d bytes" % (name, max_length))
    return raw


def read_bounded(path, limit, name):
    path = Path(path)
    size = path.stat().st_size
    if size > limit:
        raise VerificationInputError("%s exceeds the %d-byte limit" % (name, limit))
    data = path.read_bytes()
    if len(data) > limit:
        raise VerificationInputError("%s exceeds the %d-byte limit" % (name, limit))
    return data


def load_reference(path, expected_sha256):
    source = read_bounded(path, MAX_REFERENCE_BYTES, "reference source")
    actual = hashlib.sha256(source).hexdigest()
    if actual.lower() != expected_sha256.lower():
        raise VerificationInputError(
            "reference SHA-256 mismatch: expected %s, got %s"
            % (expected_sha256, actual)
        )

    module_name = "poc_pinned_shrincs_reference"
    module = ModuleType(module_name)
    module.__file__ = str(path)
    sys.modules[module_name] = module
    exec(compile(source, str(path), "exec"), module.__dict__)
    verifier = getattr(module, "shrincs_verify", None)
    if not callable(verifier):
        raise VerificationInputError("reference has no callable shrincs_verify")
    return module, actual


def validate_signature_length(signature):
    if not 1 <= len(signature) <= MAX_SIGNATURE_BYTES:
        raise VerificationInputError("signature must be 1 to 5777 bytes")

    indicator = signature[0]
    if indicator == 255:
        if len(signature) != 5777:
            raise VerificationInputError(
                "stateless signature must be exactly 5777 bytes"
            )
        return

    leaf_depth = 255 - indicator
    index_size = (min(leaf_depth, 64) + 7) // 8
    expected_size = 1 + 16 + index_size + 2 + 512 + 16 * leaf_depth
    if len(signature) != expected_size:
        raise VerificationInputError(
            "stateful signature length does not match its indicator byte"
        )


def verify_inputs(verifier, message, context, public_key, signature):
    if len(message) > MAX_MESSAGE_BYTES:
        raise VerificationInputError("message exceeds the POC limit of 1048576 bytes")
    if len(context) > MAX_CONTEXT_BYTES:
        raise VerificationInputError("context exceeds the SHRINCS limit of 255 bytes")
    if len(public_key) != 48:
        raise VerificationInputError("public key must be exactly 48 bytes")
    validate_signature_length(signature)
    return bool(verifier(message, signature, context, public_key))


def build_parser():
    parser = argparse.ArgumentParser(
        description="Verify exact message bytes with a hash-pinned SHRINCS reference."
    )
    parser.add_argument("--message", required=True, help="path to exact message bytes")
    parser.add_argument(
        "--context-hex", required=True, help="context as hex; empty is allowed"
    )
    parser.add_argument(
        "--public-key-hex", required=True, help="48-byte public key as hex"
    )
    parser.add_argument(
        "--signature", required=True, help="path to raw signature bytes"
    )
    parser.add_argument("--reference", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--expected-reference-sha256", default=DEFAULT_REFERENCE_SHA256)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        context = parse_hex(args.context_hex, "context", max_length=MAX_CONTEXT_BYTES)
        public_key = parse_hex(args.public_key_hex, "public key", exact_length=48)
        message = read_bounded(args.message, MAX_MESSAGE_BYTES, "message")
        signature = read_bounded(args.signature, MAX_SIGNATURE_BYTES, "signature")
        module, reference_hash = load_reference(
            args.reference, args.expected_reference_sha256
        )
        valid = verify_inputs(
            module.shrincs_verify, message, context, public_key, signature
        )
    except (OSError, SyntaxError, VerificationInputError, TypeError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    print("reference_sha256=%s" % reference_hash)
    print("VALID" if valid else "INVALID")
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
