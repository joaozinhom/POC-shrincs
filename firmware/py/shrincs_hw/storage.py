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
KEF_DEFAULT_ITERATIONS = 100000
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


def _scan_slots(sha256_fn, base_dir="/flash"):
    """Return (valid_entries, corrupt_count). Missing files are not corrupt."""
    valid = []
    corrupt = 0
    for idx in (0, 1):
        path = _slot_path(base_dir, idx)
        try:
            with open(path, "rb") as f:
                raw = f.read(STATE_RECORD_LEN + 1)
        except OSError:
            continue
        parsed = _parse_state_record(raw, sha256_fn)
        if parsed is None:
            corrupt += 1
        else:
            valid.append((idx, parsed[0], parsed[1], parsed[2]))
    return (valid, corrupt)


def _read_all_valid_slots(sha256_fn, base_dir="/flash"):
    return _scan_slots(sha256_fn, base_dir=base_dir)[0]


def _read_back(path):
    with open(path, "rb") as f:
        return f.read(STATE_RECORD_LEN + 1)


def _write_slot(slot_idx, record, base_dir="/flash"):
    path = _slot_path(base_dir, slot_idx)
    with open(path, "wb") as f:
        f.write(record)
    # Read-back verify after close: never release a signature on unpersisted state.
    if _read_back(path) != record:
        raise OSError("state slot read-back verify failed")


def load_state(pubkey, sha256_fn, base_dir="/flash"):
    """Return (slot_idx, generation, leaf_ctr) for pubkey or None if unmatched.

    A slot file that exists but fails its integrity check is treated as
    compromised state: returns None (stateless-only) instead of falling back to
    the other slot, which could reuse an already-signed WOTS+C leaf.
    """
    valid, corrupt = _scan_slots(sha256_fn, base_dir=base_dir)
    if corrupt or not valid:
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
    valid, corrupt = _scan_slots(sha256_fn, base_dir=base_dir)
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
    if corrupt:
        # Fresh key: heal the corrupted slot so state is not stuck stateless-only.
        next_slot = 1 - next_slot
        next_gen += 1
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


BACKUP_COUNTER_FILE = "shrincs_bkp_ctr.bin"
MIN_IV_ENTROPY_BYTES = 16


def next_backup_counter(base_dir="/flash"):
    """Increment and persist a monotonic 8-byte backup counter; return new value."""
    base = base_dir[:-1] if base_dir.endswith("/") else base_dir
    path = "%s/%s" % (base, BACKUP_COUNTER_FILE)
    current = 0
    try:
        with open(path, "rb") as f:
            raw = f.read(9)
        if len(raw) == 8:
            current = struct.unpack("<Q", raw)[0]
    except OSError:
        pass
    new_value = current + 1
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", new_value))
    return new_value


def derive_iv12(entropy, seckey, counter, ticks_us, hkdf_fn):
    """Derive a 12-byte GCM IV from real entropy, key, counter, and ticks.

    MaixPy in Krux has no os.urandom, so callers must supply camera entropy.
    Raises ValueError (never falls back silently) if entropy is missing/weak.
    """
    if not entropy or len(entropy) < MIN_IV_ENTROPY_BYTES:
        raise ValueError("insufficient entropy for AES-GCM IV")
    if entropy == b"\x00" * len(entropy):
        raise ValueError("insufficient entropy for AES-GCM IV")
    ikm = entropy + seckey + struct.pack("<QQ", counter, ticks_us & 0xFFFFFFFFFFFFFFFF)
    return hkdf_fn(
        ikm,
        salt=b"krux-shrincs-kef-iv",
        info=b"gcm-iv-12",
        out_len=12,
    )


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
