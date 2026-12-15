#!/usr/bin/env python3
"""Build a Kboot-format 16 MiB SPI NOR flash image with Slot A and Slot B."""

import argparse
import hashlib
import struct
from pathlib import Path

BOOT_CONFIG_MAIN = 0x00004000
BOOT_CONFIG_BACKUP = 0x00005000
SLOT_A_ADDR = 0x00080000
SLOT_B_ADDR = 0x00390000
MAGIC_ACTIVE_SHA256_SIZE = (
    0x5AA5D0CD  # MAGIC_ID 0x5AA5D0C0 | ACTIVE(1) | SHA256(4) | SIZE(8)
)


def encode_config_entry(magic: int, address: int, size: int, name: str) -> bytes:
    info = name.encode("ascii")[:15].ljust(16, b"\x00")
    return struct.pack(">IIII", magic, address, size, 0) + info


def encode_app_block(app_bytes: bytes) -> bytes:
    header = b"\x00" + struct.pack("<I", len(app_bytes))
    digest = hashlib.sha256(header + app_bytes).digest()
    return header + app_bytes + digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--slot-a", type=Path, required=True)
    parser.add_argument("--slot-b", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    slot_a_raw = args.slot_a.read_bytes()
    slot_b_raw = args.slot_b.read_bytes()
    slot_a_blk = encode_app_block(slot_a_raw)
    slot_b_blk = encode_app_block(slot_b_raw)

    # Size image to cover up through Slot B block (rounded up to 4 KiB)
    total_size = ((SLOT_B_ADDR + len(slot_b_blk) + 4095) // 4096) * 4096
    image = bytearray(b"\xff" * total_size)

    # Main config sector: Slot A first, Slot B second
    main_cfg = encode_config_entry(
        MAGIC_ACTIVE_SHA256_SIZE, SLOT_A_ADDR, len(slot_a_raw), "SLOT_A"
    ) + encode_config_entry(
        MAGIC_ACTIVE_SHA256_SIZE, SLOT_B_ADDR, len(slot_b_raw), "SLOT_B"
    )
    image[BOOT_CONFIG_MAIN : BOOT_CONFIG_MAIN + len(main_cfg)] = main_cfg

    # Backup config sector: Slot B
    backup_cfg = encode_config_entry(
        MAGIC_ACTIVE_SHA256_SIZE, SLOT_B_ADDR, len(slot_b_raw), "SLOT_B"
    )
    image[BOOT_CONFIG_BACKUP : BOOT_CONFIG_BACKUP + len(backup_cfg)] = backup_cfg

    image[SLOT_A_ADDR : SLOT_A_ADDR + len(slot_a_blk)] = slot_a_blk
    image[SLOT_B_ADDR : SLOT_B_ADDR + len(slot_b_blk)] = slot_b_blk

    args.output.write_bytes(image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
