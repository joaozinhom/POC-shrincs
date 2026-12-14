# Krux SHRINCS-only POC

Standalone research POC scaffold for SHRINCS on K210, using Krux's page/menu interaction pattern. This is not a patch to the full Krux firmware. Existing Bitcoin signing, wallet, address, mnemonic, PSBT, and firmware-update flows are deliberately out of scope.

Status: research POC with host verifier adapter, standalone Python UI simulator, initial C SHRINCS primitives (`src/shrincs_core/`), and an incremental Renode 1.17.1 K210 full-system emulator (`emulator/`). There is still no on-device signer, entropy implementation, key store, state backend, or MaixPy/Krux firmware build here. SHRINCS remains a draft and this project makes no production-security claim.

## Current safety boundary

The POC is stateless-only until an approved rollback-resistant state backend exists. A KEF-encrypted SD backup is not rollback-resistant. The static key backup must never contain a state counter. Restored/imported keys start stateless-only. The proposed `Update state backup` button is therefore intentionally omitted; there is no safe stateful counter to back up or restore.

No Bitcoin transaction authorization is implemented. Phase 1 proposes exact-byte message signing only, with the verifier/context parameters shown before confirmation.

## Navigation proposal

The tree keeps Krux's Login/Home/Menu split while removing unrelated functions:

```text
Boot
├── Splash
├── Experimental SHRINCS disclaimer
└── Login
    ├── Load SHRINCS key
    ├── Create SHRINCS key [blocked pending entropy design]
    ├── Verify signature
    └── Shutdown / Reboot

Home (key loaded)
├── Backup SHRINCS key [static secret only, KEF encrypted]
├── Public key
├── Sign
│   └── Message
├── Verify signature
└── Shutdown / Reboot
```

This is a proposed SHRINCS-only adaptation, not a byte-for-byte copy of the full Krux menu tree. Stateful signing and its counter/status/backup controls are absent while the backend is unapproved.

## Development environment

The project pins Python 3.12.15 and declares Krux's simulator Python dependencies as default dependencies, so `uv sync` installs the test and simulator dependency sets without an extra flag. Commands:

```text
uv sync
uv run --no-sync poe test-simple
uv run --no-sync poe verify-help
uv run --no-sync poe emulator-all
```

The POC simulator launcher reuses Krux's `kruxsim` mocks and LCD/font mocks for the standalone menu UI. `pyproject.toml` declares the simulator dependencies (including `PyQRCode` and `pycryptodome`); QR decoding uses OpenCV lazily instead of native ZBar. Run `uv sync`, then `uv run poe simulator-amigo`. See `simulator/README.md` for sequences and input behavior.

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

The default expected reference SHA-256 is the approved baseline `b633a58f...` (upstream commit `f6ec72bc`, `impl/shrincs.py` at 71,077 bytes). The local checkout at `/Users/joaorosa/shrincs-bip` has hash `37fd6d8a...` (74,789 bytes), which is not the baseline. No vendored copy of the baseline exists in this repository yet (`vendor/` is absent). The CLI exits 0 for a valid signature, 1 for an invalid signature, and 2 for input/source errors. See `python3 tools/verify_shrincs.py --help`.

## K210 full-system emulator (Renode)

Separate from the Python/pygame UI simulator in `simulator/`, `emulator/` runs real compiled RV64 binaries on pinned Renode 1.17.1 against a custom K210 SoC platform (`emulator/renode/platforms/k210_soc.repl`) and custom C# peripheral models derived from `kendryte-standalone-sdk` (`02576ba6...`):

- **Implemented now:**
  - Real K210 SRAM map and uncached aliases: 6 MiB general SRAM (`0x80000000` / `0x40000000`), 2 MiB AI SRAM (`0x80600000` / `0x40600000`), 128 KiB Boot ROM (`0x88000000`), `0x0` unmapped (strict `ThrowException` traps NULL dereferences), 8 MHz CLINT (`CLINT_CLOCK_DIV = 50`), 65-source PLIC, `UARTHS`.
  - `K210Sysctl` (`0x50440000`): PLL0/1/2 lock, clock selectors/enables, thresholds, and `peri_reset` peripheral reset hooks.
  - `K210Sha256` (`0x502C0000`): pure C# FIPS 180-4 512-bit block compression over `sha_data_in1` (no host crypto library bypass), supporting SDK `sha256_init`, Krux MaixPy `sha256_quick_init`, dynamic `sha256_update_length`, and `SYSCTL` reset isolation.
  - Automated suites: WP0 (`emulator-wp0`), WP1 (`emulator-wp1`), and SHA-256 KATs + RV64-compiled `src/shrincs_core/primitives.c` `shrincs_f()` (`emulator-sha256`), runnable together via `uv run --no-sync poe emulator-all` or `bash emulator/tests/run_all.sh`.
- **Upcoming features (WP2 to WP6):**
  - WP2: `FPIOA`, `SPI3` + W25QXX SPI flash, `DMAC`, `RTC`, `WDT0/1`, `GPIOHS`/`GPIO`, `UART1..3`, `TIMER0..2` to boot a real MaixPy ELF.
  - WP3-WP4: `AES`, SD card, LCD/framebuffer, board input, and Kboot A/B boot of an unmodified Krux firmware image.
  - WP5-WP6: full SHRINCS RV64 workload harness and physical K210 `mcycle` calibration.
- **Timing caveat:** Renode virtual time and RV64 `minstret`/MMIO counts are exact within the functional model, not physical K210 wall-clock seconds. Hardware latency claims remain blocked until WP6 calibration on a physical K210.

See `emulator/README.md` and `docs/k210-emulator-plan.md` for details.

## Layout

Key paths in this repository:

- `emulator/` - Renode K210 full-system emulator (`README.md`, `renode/platforms/k210_soc.repl`, `renode/peripherals/K210Sysctl.cs`, `K210Sha256.cs`, `renode/scripts/`, `docs/gap-matrix.md`, `docs/sources-pin.md`, and bare-metal suites `run_wp0.sh`, `run_wp1.sh`, `run_sha256.sh`, `run_all.sh`).
- `src/shrincs_core/` - native C primitives `primitives.c` and `primitives.h` (tested both on host via `ctypes` and compiled to RV64 in `emulator/tests/sha256/`).
- `src/shrincs_poc/` - Python UI and simulator package.
- `docs/k210-emulator-plan.md` - the Portuguese emulator plan (WP0 to WP6).
- `docs/shrincs-source-audit.md` - the SHRINCS source audit.
- `docs/implementation-plan.md` - the POC plan, source pins and test coverage.
- `docs/gemini-audit.md` - K210 emulator and documentation audit report.

## Review gates

Before device implementation, joaozinho must decide the items in `docs/implementation-plan.md`, especially entropy construction, fixed tree structure, Python-vs-C boundary, context bytes, export format, and whether stateful signing is ever in scope. Source drift is also a gate. No packages are installed and no hardware action is authorized by this scaffold.
