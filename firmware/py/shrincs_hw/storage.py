"""Crash-safe A/B ping-pong Store-then-Sign counter & KEF v20 key backup helpers.

Designed for MaixPy K210 SPIFFS (/flash is a flat filesystem where opening a
file with "wb" truncates immediately). Maintaining two alternating slots
(shrincs_st_a.bin and shrincs_st_b.bin) with monotonic generation counters and
SHA-256 integrity tags ensures that power loss mid-write never corrupts the
previous committed state, and Store-then-Sign always commits next_ctr BEFORE
signing so power loss burns a leaf rather than ever reusing a WOTS+C index.
"""

import struct

STATE_MAGIC = b"KST1"
STATE_VERSION = 1
STATE_BODY_LEN = 4 + 1 + 8 + 8 + 48  # 69 bytes
STATE_RECORD_LEN = STATE_BODY_LEN + 32  # 101 bytes

STATE_SLOTS = ("shrincs_st_a.bin", "shrincs_st_b.bin")

KEY_BACKUP_MAGIC = b"KSK1"
KEF_VERSION_GCM = 20
KEF_DEFAULT_ITERATIONS = 10000
KEF_DEFAULT_ID = b"krux-shrincs-v1"


def _slot_path(base_dir, slot_idx):
    base = base_dir[:-1] if base_dir.endswith("/") else base_dir
    return "%s/%s" % (base, STATE_SLOTS[slot_idx])


def _pack_state_record(generation, leaf_ctr, pubkey, sha256_fn):
    if len(pubkey) != 48:
        raise ValueError("pubkey must be 48 bytes")
    body = (
        STATE_MAGIC
        + struct.pack("<BQQ", STATE_VERSION, generation, leaf_ctr)
        + pubkey
    )
    digest = sha256_fn(body)
    if len(digest) != 32:
        raise ValueError("sha256_fn must return 32 bytes")
    return body + digest


def _parse_state_record(raw, sha256_fn):
    if not raw or len(raw) != STATE_RECORD_LEN:
        return None
    if raw[:4] != STATE_MAGIC:
        return None
    body = raw[:STATE_BODY_LEN]
    digest = raw[STATE_BODY_LEN:]
    if sha256_fn(body) != digest:
        return None
    ver, generation, leaf_ctr = struct.unpack("<BQQ", body[4:21])
    if ver != STATE_VERSION:
        return None
    pubkey = body[21:69]
    return (generation, leaf_ctr, pubkey)


def _read_all_valid_slots(sha256_fn, base_dir="/flash"):
    valid = []
    for idx in (0, 1):
        path = _slot_path(base_dir, idx)
        try:
            with open(path, "rb") as f:
                raw = f.read(STATE_RECORD_LEN + 1)
        except OSError:
            continue
        parsed = _parse_state_record(raw, sha256_fn)
        if parsed is not None:
            valid.append((idx, parsed[0], parsed[1], parsed[2]))
    return valid


def _write_slot(slot_idx, record, base_dir="/flash"):
    path = _slot_path(base_dir, slot_idx)
    with open(path, "wb") as f:
        f.write(record)
        if hasattr(f, "flush"):
            f.flush()


def load_state(pubkey, sha256_fn, base_dir="/flash"):
    """Return (slot_idx, generation, leaf_ctr) for pubkey or None if unmatched."""
    valid = _read_all_valid_slots(sha256_fn, base_dir=base_dir)
    if not valid:
        return None
    # Highest monotonic generation across both slots is the authoritative record.
    latest = valid[0]
    for entry in valid[1:]:
        if entry[1] > latest[1]:
            latest = entry
    if latest[3] != pubkey:
        return None
    return (latest[0], latest[1], latest[2])


def init_state(pubkey, sha256_fn, base_dir="/flash"):
    """Initialize Store-then-Sign counter = 0 for a freshly generated key."""
    valid = _read_all_valid_slots(sha256_fn, base_dir=base_dir)
    if valid:
        latest = valid[0]
        for entry in valid[1:]:
            if entry[1] > latest[1]:
                latest = entry
        next_slot = 1 - latest[0]
        next_gen = latest[1] + 1
    else:
        next_slot = 0
        next_gen = 1
    record = _pack_state_record(next_gen, 0, pubkey, sha256_fn)
    _write_slot(next_slot, record, base_dir=base_dir)
    return (next_slot, next_gen, 0)


def reserve_next_leaf(pubkey, max_leaves, sha256_fn, base_dir="/flash"):
    """Atomically commit leaf_ctr + 1 BEFORE signing (Store-then-Sign).

    Returns (use_stateful, used_leaf_ctr, new_persisted_ctr):
      - If no matching flash state exists (e.g. key restored from KEF backup),
        returns (False, 0, -1) forcing stateless-only mode.
      - If tree is exhausted (leaf_ctr >= max_leaves), does not rewrite flash
        and returns (False, leaf_ctr, leaf_ctr).
      - Otherwise writes leaf_ctr + 1 to the alternating slot and returns
        (True, leaf_ctr, leaf_ctr + 1).
    """
    current = load_state(pubkey, sha256_fn, base_dir=base_dir)
    if current is None:
        return (False, 0, -1)
    slot_idx, generation, leaf_ctr = current
    if leaf_ctr >= max_leaves:
        return (False, leaf_ctr, leaf_ctr)
    next_slot = 1 - slot_idx
    next_gen = generation + 1
    next_ctr = leaf_ctr + 1
    record = _pack_state_record(next_gen, next_ctr, pubkey, sha256_fn)
    _write_slot(next_slot, record, base_dir=base_dir)
    return (True, leaf_ctr, next_ctr)


def pack_key_backup_plaintext(seckey, p521_priv=b""):
    """Pack SHRINCS seckey (82B) and optional P-521 scalar (66B) for KEF v20."""
    if len(seckey) != 82:
        raise ValueError("seckey must be 82 bytes")
    if p521_priv and len(p521_priv) != 66:
        raise ValueError("p521_priv must be 0 or 66 bytes")
    return KEY_BACKUP_MAGIC + seckey + (p521_priv or b"")


def unpack_key_backup_plaintext(plain):
    """Unpack KSK1 backup plaintext into (seckey_82B, p521_priv_66B_or_empty)."""
    if not plain or len(plain) not in (4 + 82, 4 + 82 + 66):
        raise ValueError("Invalid SHRINCS backup payload length")
    if plain[:4] != KEY_BACKUP_MAGIC:
        raise ValueError("Invalid SHRINCS backup magic")
    seckey = plain[4:86]
    p521_priv = plain[86:] if len(plain) == 4 + 82 + 66 else b""
    return (seckey, p521_priv)
