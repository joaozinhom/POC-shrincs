# Source Tree Overview

Standalone MicroPython/MaixPy firmware is not built in this directory yet. Both the native C cryptographic core and the host Krux-style Python UI/bridge live here and are verified on host (`ctypes`) and inside the K210 RV64 Renode emulator (`emulator/firmware/k210_shrincs_rpc/`).

## What exists

- `src/shrincs_core/` - freestanding C99 cryptographic core:
  - `primitives.{h,c}`: SHRINCS 22-byte address packing, tweakable `F`, and K210 POC BXMSS-8 constants.
  - `sha256_sw.{h,c}`: pluggable SHA-256 backend interface, software FIPS 180-4 SHA-256, HMAC, PBKDF2, and HKDF.
  - `shrincs.{h,c}`: full SHRINCS `keygen` (with optional 8,176-byte BXMSS-8 public node cache), `sign` (stateful FXMSS + stateless SLH-DSA), `verify`, and `pubkey_from_seckey`.
  - `p521.{h,c}`: experimental NIST P-521 (`secp521r1`) ECDSA + SHA-512 + RFC 6979 for the Tripwire hybrid flow (non-normative).
  - `kef_raw.{h,c}`: raw arbitrary-bytes KEF v20 (PBKDF2-HMAC-SHA256 + AES-256-GCM 4-byte tag) with pluggable hardware/software AES-GCM backend.
- `src/shrincs_poc/` - Python UX, pages, simulator, Krux-style camera entropy validation, SD + animated `uUR` export, and dual crypto bridges (`K210EmulatorBridge` default + `NativeCBridge`).

## Remaining target firmware gap

To boot directly on physical K210 silicon without the host simulator, wrap `src/shrincs_core/` in a MaixPy MicroPython native C module (`modshrincs.c` / `micropython.mk`) and package a minimal standalone `_boot.py` image. Do not copy unrelated Krux wallet, BIP39, or mainnet Bitcoin signing flows into this POC. Stateful signing on flash/SD remains research-only because K210 lacks rollback-resistant storage.
