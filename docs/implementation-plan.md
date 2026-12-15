# Krux SHRINCS-only POC plan

Status: draft finalized with approved POC decisions (2026-12-14). Scope follows joaozinho's direction: a standalone SHRINCS-only project in this folder, with a 100% native C cryptographic core (`src/shrincs_core/`) exposed via Python bindings and higher-level UX/window/device layers in Python (`src/shrincs_poc/`) mirroring Krux's navigation pattern. Existing Krux firmware checkout stays untouched. See `docs/process.md` for all intentional POC trade-offs and why this research scaffold is not production-ready.

## 1. Goal and boundaries

Build a small, isolated K210 research POC for SHRINCS signing (both pure SHRINCS message signing and an experimental `SHRINCS + P-521` PSBT-like flow) and public-key verification. Keep the existing Krux firmware checkout untouched. Implement only the minimal boot, input/display, menu, storage, and SHRINCS paths required for the experiment.

Out of scope for production claims: mainnet Bitcoin spending, BIP32/BIP39 seed mnemonics for SHRINCS, firmware update, production security assurance, and hypertree pruning.

## 2. UI/navigation specification

Keep Krux's `Login` and `Home` roots, `Menu` callback navigation, explicit Back behavior, and button/touch interaction:

```text
Boot
├── Splash
├── Experimental SHRINCS disclaimer
└── Login root
    ├── Load SHRINCS key (KEF raw encrypted + final hash fingerprint)
    ├── Create SHRINCS key (multi-frame camera entropy following Krux protocol)
    ├── Verify signature (no secret key required)
    └── Shutdown / Reboot

Home root (after key load)
├── Backup SHRINCS key (raw KEF encrypted, no BIP39 + final hash fingerprint)
├── Public key (48B SHRINCS + optional P-521 pubkey fingerprint)
├── Sign
│   ├── SHRINCS Message (pure SHRINCS spec, no PSBT required)
│   │   ├── Load exact UTF-8 message bytes from SD, camera QR, or keypad
│   │   ├── Review message (if larger than screen, show final hashes only)
│   │   ├── Confirm mode (stateful store-then-sign on flash/SD, or stateless fallback)
│   │   ├── Commit state update BEFORE signing (if stateful; burn leaf on interruption)
│   │   ├── Sign in C core + local self-verify
│   │   └── Export raw signature OR versioned envelope via SD card OR animated QR (UR/BBQr)
│   └── SHRINCS + P-521 (experimental PSBT-like flow)
│       ├── Emulates Tripwire / SeedSigner hybrid Bitcoin signing over test payload/message
│       ├── Review final hashes on screen overflow
│       ├── Sign SHRINCS + P-521 (secp521r1) + local self-verify
│       └── Export raw OR versioned envelope via SD card OR animated QR (UR/BBQr)
├── Verify signature
│   ├── Load message, context, public key, and signature
│   ├── Verify without loading a secret key
│   └── Show valid / invalid
└── Shutdown / Reboot
```

Future UI TODO (recorded in `docs/process.md`): reuse Krux's Tamper Check visual fingerprint (`FlashHash.hash_to_fingerprint`, 5x5 symmetrical colored grid from SHA-256) to render a recognizable visual identicon next to the SHRINCS key hash fingerprint.

## 3. Security and algorithm constraints

- **Fixed FXMSS profile for K210 POC:** `FXMSS_SHAPE_BALANCED` (`1`), `tree_depth = 8` (`256` stateful leaves, constant 660-byte stateful signatures), explicitly documented in C header comments (`src/shrincs_core/primitives.h`) and `docs/process.md`. Reject unsupported shapes or depths (including `depth == 0`, per the newest spec) before expensive work.
- **48-byte seed entropy:** follow Krux's `CameraEntropy` protocol (LAB variance RMS + Shannon entropy >= 3 bits/pixel) across multiple frames to gather >= 384 bits of entropy, conditioned via domain-separated HKDF-SHA256 / SHA-512 into 48 bytes. Never truncate or naively concatenate raw camera hashes.
- **Key and signature sizes:** Public key 48 bytes, secret key 82 bytes, BXMSS-8 stateful signature 660 bytes, stateless signature 5,777 bytes. Stateless signature budget 2^40 is an analysis budget, not a persisted counter.
- **Stateful Store-then-Sign draft (POC-only):** persist the incremented leaf counter (or exhaustion marker) to K210 flash or SD card *before* invoking signing. Power loss or unbroadcasted signatures burn that leaf permanently. Because K210 flash/SD lacks hardware rollback protection, restored backups always start stateless-only and stateful mode carries an explicit POC warning (see `docs/process.md`).
- **Context bytes:** pure SHRINCS message path uses `b"krux-shrincs-message-v1"` by default; experimental `SHRINCS + P-521` path uses a distinct domain context.
- **Screen overflow policy:** when a message exceeds screen capacity, display the final hashes only (no full byte-string pagination required in this POC; trade-off logged in `docs/process.md`).
- **Local self-verify:** verify every generated signature locally before export. On failure, export nothing.
- **KEF raw backup (no BIP39):** store raw encrypted key bytes in a dedicated arbitrary-bytes KEF record separate from Krux's BIP39 `MnemonicStorage`, displaying a final hash fingerprint for user confirmation.
- **Experimental P-521 hybrid:** uses `secp521r1` (P-521, matching the SeedSigner POC and Delving Bitcoin Tripwire discussions) under the benchmark ECDSA+SHA-512 convention until a normative Bitcoin hybrid BIP exists.

## 4. Source pin (approved migration to newest checkout)

Approved active POC pin (migrated from the earlier `f6ec72bc` baseline to the newest local checkout `/Users/joaorosa/shrincs-bip`, verified 2026-12-14):

- `SHRINCS.md`: `6f2c26c31a21a8527ecec1ea47a0947054ca9b8eb1d365db68a89cb58a1a3df3`, 181,447 bytes.
- `impl/shrincs.py`: `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`, 74,789 bytes.
- `docs/state.md`: `bc3e2da0e97c83e34f27ecd639478bf215a1a7f698034f62cd8d0a90e1eeb641`, 13,297 bytes.

Superseded historical baseline (kept for audit trail): upstream commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8` (`impl/shrincs.py` SHA-256 `b633a58f63d1799f6494209c64a6dea17445df847543540f632dffcf97d7d3dc`, 71,077 bytes).

Verified deltas in the active `37fd6d8a...` revision: explicit `Result`/`Err` dataclasses (`InvalidFxmssStructure`, `WotsCGrindExhausted`, `ContextTooLong`), strict rejection of `tree_depth == 0` in `shrincs_keygen` and `shrincs_sign`, `BXMSS_MAX_DEPTH = 64`, `FXMSS_INDEX_BITS = 64`, and unchanged 12 ADRS type flags (`0..6, 16..18, 21, 22`) compatible with `src/shrincs_core/primitives.c`. `tools/verify_shrincs.py` defaults to `37fd6d8a...` and fails closed on mismatch.

## 5. Architecture

```text
.
├── docs/implementation-plan.md   # finalized POC plan and locked decisions
├── docs/process.md               # POC trade-offs, workarounds, and production gaps
├── docs/shrincs-source-audit.md  # spec & P-521 reference audit
├── docs/k210-emulator-plan.md    # Renode K210 full-system emulator plan (WP0-WP6)
├── src/shrincs_core/             # 100% native C crypto core (primitives + full SHRINCS)
├── src/shrincs_poc/              # Python UX, page/menu flows, device logic (Krux style)
├── simulator/                    # host pygame UI simulator (kruxsim)
├── emulator/                     # Renode 1.17.1 K210 full-system emulator (WP0-WP6)
├── tools/verify_shrincs.py       # host hash-pinned reference verifier CLI
└── tests/                        # Krux-style pytest suite
```

Layering rules:
1. **Crypto core in C (`src/shrincs_core/`):** all SHRINCS primitives (`F`, `H`, `T_sl`, `T_sf`, `T_k`, `H_grind`, `PRF`, `H_msg_*`, `PRF_msg_*`), WOTS+C, WOTS-TW, FORS, XMSS, FXMSS (BXMSS depth 8), `keygen`, `sign` (stateful + stateless), and `verify`, exposed via C ABI + Python bindings (`ctypes` on host, MicroPython C module on K210) with explicit pluggable SHA-256 backend (software vs K210 `K210Sha256`).
2. **UX & device layer in Python (`src/shrincs_poc/`):** mirrors Krux's `Page`/`Menu`/`Context` architecture for Login, Home, multi-frame camera entropy, raw KEF backup + hash fingerprint, Sign (`SHRINCS Message` and `SHRINCS + P-521`), Verify, and SD/animated-QR export.
3. **State draft layer:** explicit store-then-sign persistence adapter targeting K210 flash/SD with crash-burn semantics and loud POC rollback disclaimer.

## 6. Work packages

WP0 (done): audit and pin newest SHRINCS spec (`37fd6d8a...`), record hashes and deltas, document POC trade-offs in `docs/process.md`.

WP1 (done): host CLI/reference adapter (`tools/verify_shrincs.py`) and malformed-input tests pinned to `37fd6d8a...`.

WP2 (done): Krux-style Python UI shell (`src/shrincs_poc/`), simulator launcher, and Krux-style unit tests.

WP3 (done): lock all 10 POC design decisions (entropy, BXMSS depth 8, stateful store-then-sign draft, C core + Python UX, raw KEF + hash fingerprint, dual sign buttons with P-521, overflow hash-only view, SD + animated QR export).

WP4 (done): complete freestanding C99 SHRINCS + P-521 + KEF core (`src/shrincs_core/`) with host `ctypes` and K210 RV64 Renode RPC (`emulator/firmware/k210_shrincs_rpc/`) parity verified byte-for-byte against pinned `impl/shrincs.py` (`37fd6d8a...`).

WP5 (in progress): emulator benchmarking (`emulator/benchmarks/`, WP5/WP6) + full-operation K210 RV64 `minstret`/MMIO benchmarks; physical K210 hardware calibration remains pending until authorized. Until measured on physical K210 silicon, wall-clock seconds remain `not_measured`.

WP6 (in progress): raw KEF v20 static encrypted key backup + hash fingerprint, SPI3 flash Store-then-Sign counter persistence on Renode, and SD + animated `uUR` QR export are implemented in the simulator/emulator POC. Remaining items: interactive PIN entry, live camera QR message capture, BBQr export, 5x5 Tamper Check visual fingerprint TODO, MicroPython C native module binding, and standalone K210 firmware build.

## 7. Locked POC decisions (all 10 closed 2026-12-14)

1. **SHRINCS spec pin:** migrated to the newest revision (`/Users/joaorosa/shrincs-bip`, `impl/shrincs.py` SHA-256 `37fd6d8a...`); deltas tracked in `docs/shrincs-source-audit.md` and `docs/process.md`.
2. **Stateful + Stateless:** include a draft **stateful** flow alongside stateless fallback, saving state on Krux SD card or internal flash with strict **store-then-sign** (commit incremented state before signing; power loss burns the leaf). Rollback vulnerability on non-SE media explicitly logged in `docs/process.md`.
3. **Fixed FXMSS profile:** **BXMSS depth 8 (256 leaves, 660B stateful signature)**, explicitly commented in C code (`src/shrincs_core/primitives.h`) and explained in `docs/process.md`.
4. **P-521 / Hybrid:** include an experimental **`SHRINCS + P-521`** (`secp521r1`) button alongside pure SHRINCS to emulate the SeedSigner / Delving Bitcoin Tripwire PSBT-like workflow (non-normative benchmark convention documented in `docs/process.md`).
5. **C vs Python boundary:** entire cryptographic core in **C** (`src/shrincs_core/`) with Python bindings; UX, windows, menus, and device logic in **Python** mirroring Krux.
6. **48-byte entropy:** multi-frame camera capture following Krux's `CameraEntropy` protocol (variance + Shannon entropy gates) conditioned via HKDF-SHA256 / SHA-512 to 48 bytes.
7. **Static backup:** **raw KEF encrypted** bytes (no BIP39) + final hash fingerprint displayed for user verification; future TODO to reuse Krux's Tamper Check 5x5 visual fingerprint (`FlashHash.hash_to_fingerprint`).
8. **Signing buttons and context:** two signing options: (a) pure SHRINCS message per spec (`b"krux-shrincs-message-v1"`, no PSBT required) and (b) experimental `SHRINCS + P-521` PSBT-like payload/message.
9. **Screen overflow display:** if payload exceeds screen size, display **final hashes only** (trade-off documented in `docs/process.md`).
10. **Export format and transport:** support **both** raw signature and versioned envelope over **both** SD card and animated QR (UR / BBQr) to evaluate practical viability.

## 8. Verification and non-goals

Nine test files exist in `tests/` (128 pytest cases, plus 7 bare-metal Renode suites under `emulator/tests/`: `run_wp0.sh`, `run_wp1.sh`, `run_sha256.sh`, `run_wp2.sh`, `run_wp3.sh`, `run_wp4.sh`, `run_wp5.sh`, combined in `run_all.sh` and exposed via `poe emulator-all`). `tests/test_verify_cli.py` covers the host verifier CLI. `tests/test_simulator_ui.py` covers the Python UI and simulator launcher. `tests/test_shrincs_poc_pages.py` provides Krux-style pytest-mock unit tests for `pages.py`, `hardware.py`, `qr_decoder.py`, `ui_tree.py`, and end-to-end `SimulatorApp` flows. `tests/test_native_core.py` validates `primitives.c`. `tests/test_shrincs_full_parity.py` verifies byte-for-byte parity of full C SHRINCS (stateful + stateless), P-521, and KEF v20 against pinned `impl/shrincs.py` (`37fd6d8a...`) and PyCryptodome. `tests/test_k210_emulator_bridge_parity.py` verifies HKDF seed derivation, keygen, pubkey derivation, stateful Store-then-Sign on SPI3 flash, stateless SLH-DSA, hybrid P-521, verify, and KEF v20 inside Renode `k210_amigo.repl`. `tests/test_progress_and_entropy.py` covers live K210 UART progress streaming and Krux-style Shannon/variance frame entropy checks. `tests/test_emulator_assets.py` and `tests/test_emulator_calibration.py` enforce emulator, Kboot, and WP6 honesty guardrails.

These tests do not prove SHRINCS production security, physical K210 wall-clock latency, entropy certification, rollback resistance, or physical side-channel resistance. See `docs/process.md`.
