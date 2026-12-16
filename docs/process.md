# Process and POC Trade-offs (`docs/process.md`)

Status: living engineering log for the Krux SHRINCS research POC (updated 2026-12-14).

This document records every deliberate simplification, workaround, and unresolved security gap in this POC. Every item below explains **why** the decision was made for rapid K210 research and **why** that same choice prevents calling this project production-ready.

---

## 1. Upstream SHRINCS Draft Pin (`37fd6d8a...`)

- **POC choice:** Pin the newest local `shrincs-bip` checkout (`SHRINCS.md` `6f2c26c3...` 181,447B, `impl/shrincs.py` `37fd6d8a...` 74,789B, `docs/state.md` `bc3e2da0...` 13,297B) and deal with upstream changes as they land.
- **Why:** Keeps the POC aligned with the latest Delving Bitcoin / BIP PR #2407 draft (`Result`/`Err` error types, rejection of `tree_depth == 0`, `BXMSS_MAX_DEPTH = 64`, `WotsCPrf` layout).
- **Why not production-ready:** SHRINCS itself is an unaudited draft specification whose own reference header states "for demonstration purposes only and not to be used in production environments". Breaking wire or parameter changes may still occur upstream.

## 2. Stateful Signing (`Store-then-Sign`) on K210 Flash / SD Card

- **POC choice:** Implement a draft stateful signing path in addition to stateless signing. State is stored on the Krux SD card or internal SPI NOR flash and strictly follows the **Store-then-Sign** rule from `docs/state.md`: the incremented leaf counter (or exhaustion record) is written and committed to storage *before* invoking the cryptographic signing routine. If power is lost before signing finishes, or if the resulting signature/transaction is never broadcast, that leaf is permanently burned and never reused.
- **Why:** Allows exercising the compact stateful path (660 bytes at BXMSS depth 8) and testing crash/power-loss burn behavior on K210 and in the Renode emulator.
- **Why not production-ready:** Standard K210 SPI NOR flash and removable SD cards have **no hardware monotonic counter and no secure element**. An attacker (or accidental user backup restore) can clone an SD card or dump/restore SPI flash to roll back the counter and force leaf reuse across two distinct messages, which breaks FXMSS security and allows signature forgery. In addition, the RPC POC currently uses a single 4 KiB NOR flash sector (`0x00700000`) with sector-erase followed by page-program; a power loss between erase and program leaves the sector erased (falling back safely to stateless-only, never reusing a leaf, but losing remaining stateful budget—production requires dual-sector A/B journaling with CRC/generation counters). Production stateful signing requires rollback-resistant storage (secure element, TPM, or hardware monotonic counter) or strict stateless-only operation after any restore.

## 3. Fixed FXMSS Structure: BXMSS Depth 8 (256 Leaves)

- **POC choice:** Fix `FXMSS_SHAPE_BALANCED` (`1`) with `tree_depth = 8` (`256` stateful leaves, constant **660-byte** stateful signature, automatic fallback to **5,777-byte** stateless signature after exhaustion). This constraint is explicitly encoded and commented in `src/shrincs_core/primitives.h` (`SHRINCS_POC_FXMSS_SHAPE_BALANCED`, `SHRINCS_POC_FXMSS_DEPTH`, `SHRINCS_POC_FXMSS_MAX_LEAVES`).
- **Why:** The K210 has only 6 MiB general SRAM (plus 2 MiB AI SRAM) shared with MicroPython, framebuffer, and runtime. Larger illustrative trees from the security paper such as BXMSS-20 require ~32 MiB to cache in memory and are impractical on K210. Depth 8 gives a predictable 256-signature budget and tiny RAM footprint.
- **Why not production-ready:** Depth 8 is a POC profile, not a finalized Bitcoin wallet standard, and burning all 256 leaves quickly pushes the device into 5,777-byte stateless signatures.

## 4. Dual Sign Flows: SHRINCS Message + Experimental `SHRINCS + P-521` (PSBT-like)

- **POC choice:** Provide two explicit signing buttons in the UI:
  1. **SHRINCS Message:** pure SHRINCS message signing following the SHRINCS spec (`ctx = b"krux-shrincs-message-v1"`), with no PSBT requirement.
  2. **SHRINCS + P-521 (PSBT-like experimental):** pairs SHRINCS with the NIST **P-521 (`secp521r1`)** elliptic curve used in the SeedSigner POC and the Delving Bitcoin "Design for a Bitcoin cryptography upgrade" (Tripwire) discussions, signing a test message/PSBT-like payload to emulate how a hybrid Bitcoin signing flow would behave.
- **Why:** Lets us evaluate UX, memory, latency, and QR/SD payload sizes for both pure SHRINCS and the Tripwire hybrid proposal on K210.
- **Why not production-ready:** The upstream SHRINCS BIP explicitly does not standardize a P-521 hybrid wire format, key derivation, or Bitcoin sighash/PSBT transcript. Until a normative BIP specifies hybrid P-521 encoding (ECDSA vs Schnorr over `secp521r1`, sighash serialization, script validation), our hybrid path uses the experimental benchmark convention (`secp521r1` ECDSA + SHA-512, black-box key/signature concatenation) and must never be treated as mainnet-compatible.

## 5. Native C Core + Python UX/Device Layer

- **POC choice:** All cryptographic primitives and SHRINCS signing/verification logic live in **C** (`src/shrincs_core/`) with Python bindings for host tests and future MicroPython integration. Higher-level UX, window/page flows, menu navigation, and device logic are written in **Python** mirroring the Krux architecture (`src/shrincs_poc/`).
- **Why:** Pure Python is far too slow for K210 hash-based signing, while Krux's UI/page architecture is already clean and testable in Python.
- **Why not production-ready:** The POC C core focuses on spec parity and functional correctness first. It has not undergone formal constant-time verification, assembly audit, or physical side-channel testing (power/EM analysis) on real K210 silicon.

## 6. Multi-Frame Camera Entropy (48-Byte / 384-Bit Seed)

- **POC choice:** Follow Krux's `CameraEntropy` protocol (`krux/pages/capture_entropy.py`, requiring LAB variance RMS > threshold and Shannon entropy >= 3 bits/pixel per frame) across **multiple camera frames** to collect >= 384 bits of raw image entropy, conditioned through a domain-separated KDF (HKDF-SHA256 / SHA-512) into the 48-byte SHRINCS seed.
- **Why:** A single Krux camera capture returns one 32-byte SHA-256 digest (256 bits), which is insufficient for SHRINCS's 48-byte seed without stretching. Capturing multiple independent frames matches Krux's existing UX and avoids naive concatenation or truncation.
- **Why not production-ready:** Camera sensor noise floors, lighting bias, and conditioning margins have not been statistically certified (e.g., NIST SP 800-90B min-entropy evaluation) on physical K210 hardware.

## 7. Raw Encrypted KEF Backup + Final Hash Fingerprint (No BIP39)

- **POC choice:** Encrypt the raw SHRINCS key material directly with a dedicated **KEF** arbitrary-bytes envelope (separate from Krux's BIP39 `MnemonicStorage`), and show a **final hash fingerprint** on screen so the user can verify they loaded or backed up the right key.
- **Why:** BIP39 wordlists and checksums are not specified for 48-byte / 82-byte post-quantum SHRINCS keys; forcing BIP39 onto SHRINCS would invent a non-standard mnemonic format with confusing recovery semantics.
- **Future TODO (visual key fingerprint):** Reuse Krux's Tamper Check visual fingerprint renderer (`FlashHash.hash_to_fingerprint` + `hash_to_random_color` in `krux/pages/flash_tools.py`), which converts a 256-bit SHA-256 hash into a symmetrical 5x5 colored pixelated pattern (plus optional short check words), so users can visually recognize their SHRINCS key at a glance.
- **Why not production-ready:** KEF protects confidentiality and integrity of a static backup, not stateful counter freshness. Restored KEF backups must always initialize as stateless-only unless paired with verified rollback-resistant state. Moreover, the host simulator currently uses a fixed POC PIN (`DEFAULT_KEF_PIN`) and `10_000` PBKDF2 iterations (Krux's KEF minimum floor) wrapped in Krux's KEF v20 envelope (`len_id || id || 20 || iters || iv || ct || tag4`); production Krux requires user-entered PIN/passphrase and defaults to `100_000` iterations.

## 8. Screen Overflow Review: Final Hashes Only

- **POC choice:** When a message or PSBT-like payload exceeds what fits cleanly on the K210 display, display only the **final hashes** (message SHA-256, context hash, and/or signing digest) instead of paginating the entire raw byte string.
- **Why:** Keeps Phase 1 UX simple and fast to test on small K210 screens (e.g., 240x135 M5StickV up to 320x480 Amigo) without building a full multi-page hex/UTF-8 viewer yet.
- **Why not production-ready:** Showing only a hash when content overflows is effectively blind signing unless the user independently computes and compares that exact hash on a trusted host. Production UX requires structured human-readable parsing (for transactions/PSBTs) or full reviewable message pagination.

## 9. Dual Export Formats and Transports (Raw + Envelope over SD Card + Animated QR)

- **POC choice:** Support both **raw signature bytes** and a **versioned envelope** (`version | mode | pk | ctx | msg_sha256 | sig`), exportable via both **SD card** and **animated QR codes** (UR and/or BBQr).
- **Why:** Lets us benchmark real-world UX and frame counts on K210 comparing compact stateful signatures (660 bytes) against full stateless signatures (5,777 bytes) and hybrid `SHRINCS + P-521` signatures.
- **Why not production-ready:** The versioned envelope is a POC research format with no external wallet ecosystem interoperability yet.

## 10. K210 Emulator Fidelity vs Physical Silicon Calibration

- **POC choice:** Develop and test RV64 execution, MMIO peripherals, Kboot A/B flash boot, and SHRINCS `minstret`/MMIO counts inside our Renode 1.17.1 K210 emulator (`emulator/`), while blocking wall-clock second claims via `calibrate.py` (`status="uncalibrated_no_hardware_data"`).
- **Why:** Eliminates repeated physical flash cycles during core development and gives byte-exact, deterministic regression tests.
- **Why not production-ready:** Renode virtual time is not cycle-accurate K210 RTL, and full unmodified Krux MicroPython firmware boot still requires closing remaining board blocks (`I2C`, touch, `PMU`) plus physical K210 `mcycle` calibration (WP6).

---

## 11. Host Simulator Camera & QR Decoder Approximations

- **POC choice:** On the host pygame simulator, `load_message_camera()` supplies a deterministic stub message instead of live webcam capture, and QR decoding uses OpenCV's `QRCodeDetector` lazily instead of native `zbar`.
- **Why:** Keeps host simulator startup portable across macOS and NixOS without native `libzbar` runtime crashes or webcam permissions.
- **Why not production-ready:** OpenCV's `QRCodeDetector.detectAndDecode()` returns UTF-8 strings only and cannot decode raw non-UTF-8 binary QR payloads (though `ur:bytes` ASCII frames work). Physical K210 firmware uses MaixPy's native `k_quirc` detector with live OV2640/GC2145 camera frames.
