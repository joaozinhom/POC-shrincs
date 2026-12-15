# Krux SHRINCS-only POC

Standalone research POC scaffold for SHRINCS on K210, using Krux's page/menu interaction pattern. This is not a patch to the full Krux firmware. Existing Bitcoin signing, wallet, address, mnemonic, PSBT, and firmware-update flows are deliberately out of scope.

Status: research POC with a complete freestanding C99 cryptographic core (`src/shrincs_core/`: full SHRINCS BXMSS-8 stateful + SLH-DSA stateless + verify, experimental NIST P-521 ECDSA+SHA-512, and raw KEF v20), a K210 RV64 RPC firmware (`emulator/firmware/k210_shrincs_rpc/`) running on pinned Renode 1.17.1 (`k210_amigo.repl` with pure C# `K210Sha256`, `K210Aes`, and SPI3 `K210W25qxxFlash` Store-then-Sign state persistence), a host Krux-style UI simulator (`src/shrincs_poc/`, `simulator/`), and a hash-pinned host verifier CLI (`tools/verify_shrincs.py`). There is still no standalone MaixPy/MicroPython native C module or physical K210 firmware build here, and physical K210 silicon timing calibration (WP6) remains `not_measured`. SHRINCS remains a draft with no Bitcoin mainnet consensus rule, and this project makes no production-security claim.

## Current safety boundary

All 10 POC design decisions are locked in `docs/implementation-plan.md`, and every intentional POC shortcut or non-production boundary is documented in `docs/process.md`:

- **Stateful draft (Store-then-Sign) + stateless fallback:** the POC includes a draft stateful path fixing **BXMSS depth 8 (256 leaves, 660-byte signature)** on Krux SD card or internal flash, committing the incremented state *before* signing (burning the leaf on interruption per `docs/state.md`). Because K210 flash/SD lacks hardware rollback protection, restored backups always start stateless-only and stateful mode is strictly research-only.
- **Dual signing paths:** pure SHRINCS message signing per spec (`b"krux-shrincs-message-v1"`, no PSBT required) plus an experimental **`SHRINCS + P-521`** (`secp521r1`) PSBT-like button matching the SeedSigner / Delving Bitcoin Tripwire discussions.
- **Architecture:** 100% native C crypto core (`src/shrincs_core/`) with Python bindings; UX, window flows, and device logic in Python (`src/shrincs_poc/`) mirroring Krux.
- **Keys & backup:** multi-frame camera entropy following Krux's `CameraEntropy` protocol (48-byte seed), raw KEF encrypted backup (no BIP39) with final hash fingerprint (future TODO: Krux Tamper Check 5x5 visual fingerprint), hash-only review on screen overflow, and raw + versioned envelope export over both SD card and animated QR (UR/BBQr).

## Navigation specification

The tree keeps Krux's Login/Home/Menu split while focusing on SHRINCS research flows:

```text
Boot
├── Splash
├── Experimental SHRINCS disclaimer
└── Login
    ├── Load SHRINCS key (raw KEF + final hash fingerprint)
    ├── Create SHRINCS key (multi-frame camera entropy)
    ├── Verify signature
    └── Shutdown / Reboot

Home (key loaded)
├── Backup SHRINCS key (raw KEF encrypted, no BIP39 + final hash fingerprint)
├── Public key
├── Sign
│   ├── SHRINCS Message (pure spec, no PSBT)
│   └── SHRINCS + P-521 (experimental PSBT-like flow)
├── Verify signature
└── Shutdown / Reboot
```

## Development environment

The project pins Python 3.12.15 and declares all test, CLI, and Krux simulator dependencies in `pyproject.toml` (verified against `uv.lock`). Commands via Poe:

```text
uv sync
uv run --no-sync poe test-simple
uv run --no-sync poe test-unit
uv run --no-sync poe test-emulator-guardrails
uv run --no-sync poe verify-help
uv run --no-sync poe emulator-all
uv run --no-sync poe bench
uv run --no-sync poe bench-shrincs
uv run --no-sync poe bench-host
uv run --no-sync poe bench-k210
uv run --no-sync poe check-all
```

Individual emulator suites are exposed as `emulator-wp0`, `emulator-wp1`, `emulator-sha256`, `emulator-wp2`, `emulator-wp3`, `emulator-wp4`, `emulator-wp5`, and `emulator-calibrate-check`.

The POC simulator launcher reuses Krux's `kruxsim` mocks and LCD/font mocks for the standalone menu UI. `pyproject.toml` declares the simulator dependencies (including `PyQRCode` and `pycryptodome`); QR decoding uses OpenCV lazily instead of native ZBar. Run `uv sync`, then `uv run --no-sync poe simulator-amigo`. See `simulator/README.md` for sequences and input behavior.

### NixOS / Nix dev shell

A `flake.nix` dev shell is provided for NixOS (`x86_64-linux`) and macOS (`aarch64-darwin`). On NixOS it bundles Python 3.12, `uv` (>= 0.13.6 from `nixpkgs-unstable`), pinned Renode 1.17.1, `riscv64-none-elf-` GCC + binutils, SDL2/X11/OpenGL runtime libraries for the Krux simulator, and Docker CLI, while pinning `UV_PYTHON` and `UV_PYTHON_DOWNLOADS=never` so `uv` uses the Nix-packaged interpreter.

Ensure the sibling `../krux` checkout (with initialized submodules `vendor/embit` and `firmware/MaixPy`, or override `KRUX_ROOT`) is present before running `uv sync --frozen`, and optionally place `../shrincs-bip` (or export `SHRINCS_BIP_REF`) for the pinned `impl/shrincs.py` parity tests:

```text
nix develop
uv sync --frozen
uv run --no-sync poe test-simple
uv run --no-sync poe emulator-all
uv run --no-sync poe bench
```

## Host verifier

`tools/verify_shrincs.py` is a standard-library CLI adapter around a separately supplied, hash-pinned `shrincs.py` reference. It accepts exact message bytes from a file, context and public key as hex arguments, and a raw signature file. It validates bounds and source hash before importing the reference. The reference is not bundled yet because the upstream files differ from the hashes in the supplied revision-2 plan and must be re-reviewed first.

Example after placing the reviewed reference at `vendor/shrincs-bip/impl/shrincs.py`:

```text
python3 tools/verify_shrincs.py \
  --message message.bin \
  --context-hex 6b7275782d736872696e63732d6d6573736167652d7631 \
  --public-key-hex <96 hex characters> \
  --signature signature.bin
```

The default expected reference SHA-256 is the active pinned revision `37fd6d8a...` (`/Users/joaorosa/shrincs-bip/impl/shrincs.py`, 74,789 bytes; migrated from the superseded `f6ec72bc` baseline `b633a58f...`). No vendored copy exists in this repository yet (`vendor/` is absent). The CLI exits 0 for a valid signature, 1 for an invalid signature, and 2 for input/source errors. See `python3 tools/verify_shrincs.py --help`.

## K210 full-system emulator (Renode)

Separate from the Python/pygame UI simulator in `simulator/`, `emulator/` runs real compiled RV64 binaries on pinned Renode 1.17.1 against custom K210 SoC and board platforms (`k210_soc.repl`, `k210_amigo.repl`) and 15 custom C# peripheral models derived from `kendryte-standalone-sdk` (`02576ba6...`) and Krux MaixPy/Kboot sources:

- **Implemented and verified now (WP0 through WP6 tooling):**
  - **WP0 & WP1 (SoC foundation):** real 6 MiB general SRAM (`0x80000000`/`0x40000000`), 2 MiB AI SRAM (`0x80600000`/`0x40600000`), 128 KiB Boot ROM (`0x88000000`), `0x0` unmapped (strict `ThrowException` traps NULL dereferences), 8 MHz CLINT (`CLINT_CLOCK_DIV = 50`), 65-source PLIC, `UARTHS`, `K210Sysctl`, deterministic traces, and mid-op snapshot/restore verification.
  - **WP2 (MaixPy boot peripherals):** `K210Fpioa`, `K210Gpiohs`, `K210Gpio`, `K210Rtc`, `K210Wdt` (`WDT0/1`), `K210Timer` (`TIMER0/1/2`), `K210Uart` (`UART1/2/3`), `K210Dmac` (6-ch AXI DMAC), `K210Spi` (`SPI0/1/3`), and `K210W25qxxFlash` (16 MiB SPI NOR flash on SPI3 CS0).
  - **WP3 (Crypto & Amigo board):** pure C# `K210Sha256` (FIPS 180-4 + `sha256_quick_init` + `sha256_update_length`) and pure C# `K210Aes` (FIPS 197 AES-128/192/256 ECB/CBC + SP 800-38D GCM/GHASH + Krux 4-byte KEF tag in `gcm_out_tag[3]`) with zero host crypto library bypass, `K210SdCard` (SPI1 CS0), and `K210Lcd` (SPI0 CS0 320x480 RGB565 framebuffer with GPIOHS pin 2 DCX).
  - **WP4 (Kboot A/B boot):** stage1 loader at `BOOTHI_SRAM_ADDR = 0x805E0000` verifying dual-slot Kboot flash images (`0x4000`/`0x5000` config sectors, `MAGIC_ID 0x5AA5D0CD`, Slot A `0x00080000`, Slot B `0x00390000`) via `K210Sha256`, tested across healthy Slot A boot, 1-byte Slot A corruption fallback to Slot B, and dual-corrupt safe halt.
  - **WP5 & WP6 (SHRINCS RV64 benchmarks & calibration framework):** deterministic RV64 SHRINCS benchmark harness (`F_102B`, `H_118B`, `T32_598B`, `T35_646B` across `hw_init`, `hw_quick`, `sw_sha256`), JSON schemas, physical K210 `mcycle` probe (`hw_probe.c`), and WP6 correlation CLI (`emulator/benchmarks/calibrate.py`).
  - Run all 7 Renode suites via `uv run --no-sync poe emulator-all` or `bash emulator/tests/run_all.sh`.
- **Remaining open items:**
  - Upstream RISC-V Architectural Certification Tests (ACT) for formal WP1 ISA certification.
  - `I2C`, touch (`FT6X36`/`GT911`/`CST816`), and `PMU` (`AXP173`/`AXP192`) if needed to boot an unmodified Docker-built MaixPy/Krux firmware binary interactively.
  - Physical K210 `mcycle` capture using `hw_probe.c` so `calibrate.py` can move WP6 from `uncalibrated_no_hardware_data` to `calibrated`.
- **Timing caveat:** Renode virtual time and RV64 `minstret`/MMIO counts are exact within the functional model, not physical K210 wall-clock seconds. `calibrate.py` explicitly sets `timing_claim_allowed = false` until physical K210 hardware data is supplied.

See `emulator/README.md` and `docs/k210-emulator-plan.md` for details.

## Layout

Key paths in this repository:

- `emulator/` - Renode K210 full-system emulator (`README.md`, `renode/platforms/k210_soc.repl`, `k210_amigo.repl`, 15 C# peripherals under `renode/peripherals/`, `.resc` scripts, `benchmarks/` WP5/WP6 workloads, schemas & calibration tool, `docs/gap-matrix.md`, `docs/sources-pin.md`, and suites `run_wp0.sh` through `run_wp5.sh`, `run_sha256.sh`, `run_all.sh`).
- `src/shrincs_core/` - freestanding C99 crypto core (`primitives`, `sha256_sw`, `shrincs`, `p521`, `kef_raw`), compiled both on host (`ctypes` via `NativeCBridge`) and for RV64 bare-metal (`emulator/firmware/k210_shrincs_rpc/`, `emulator/tests/sha256/`, `emulator/benchmarks/workloads/`).
- `src/shrincs_poc/` - Python UI, simulator, device bridge (`K210EmulatorBridge` + `NativeCBridge`), entropy gating, and SD/animated-UR export package.
- `tests/` - Krux-style `pytest` suite (128 tests covering native C core, byte-for-byte parity with pinned `impl/shrincs.py` and K210 RV64 Renode RPC, UI pages/hardware/QR, live UART progress and entropy, simulator flows, verifier CLI, emulator guardrails, Kboot flash builder, and WP6 calibration).
- `docs/k210-emulator-plan.md` - the Portuguese emulator plan (WP0 to WP6).
- `docs/shrincs-source-audit.md` - the SHRINCS source audit.
- `docs/implementation-plan.md` - the finalized POC plan, source pins, and locked decisions.
- `docs/process.md` - engineering log of all POC trade-offs, workarounds, and non-production limits.
- `docs/gemini-audit.md` - K210 emulator and documentation audit report.
- `docs/gitcommits.md` - suggested rebase commit messages and descriptions for commit history cleanup.

## Research boundary

All 10 design decisions for the POC draft are finalized in `docs/implementation-plan.md` and `docs/process.md`. No packages are installed implicitly and no physical hardware action is authorized without explicit approval.
