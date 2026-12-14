# K210 Full-System Emulator (Renode 1.17.1)

This directory contains the Kendryte K210 full-system emulation layer built on pinned Renode 1.17.1 and xPack RV64 GCC 15.2.0-1. It is separate from `simulator/` (the host CPython + pygame + `kruxsim` UI mock layer): this layer executes real compiled RV64 instructions, traps, dual-hart interrupts, memory aliases, MMIO peripherals, SPI flash boot, and pure-C# hardware crypto models.

See `docs/k210-emulator-plan.md` for the full roadmap (WP0 to WP6) and `emulator/docs/sources-pin.md` / `emulator/docs/gap-matrix.md` for pinned revisions and peripheral coverage.

## What is implemented now (WP0 through WP6 tooling)

- **Custom K210 SoC and board platforms:**
  - `emulator/renode/platforms/k210_soc.repl`: 6 MiB general SRAM (`0x80000000` / uncached `0x40000000`), 2 MiB AI SRAM (`0x80600000` / uncached `0x40600000`), 128 KiB Boot ROM (`0x88000000`), `0x0` intentionally unmapped, two canonical RV64IMAFDC harts, 8 MHz `CLINT` (`CLINT_CLOCK_DIV=50`), 65-source `PLIC`, `UARTHS`, plus all SoC peripherals below.
  - `emulator/renode/platforms/k210_amigo.repl`: Sipeed Maix Amigo board layer attaching `K210W25qxxFlash` (SPI3 CS0), `K210SdCard` (SPI1 CS0), and `K210Lcd` (SPI0 CS0, 320x480 RGB565 with GPIOHS pin 2 DCX).
- **15 custom C# peripheral models** (derived from `kendryte-standalone-sdk` commit `02576ba67e8797444f3ee3f34c625b5ed048e707` and Krux MaixPy/Kboot sources):
  - Core & clocks: `K210Sysctl.cs` (`0x50440000`)
  - Pure C# crypto (no host crypto library bypass): `K210Sha256.cs` (`0x502C0000`, FIPS 180-4 + `sha256_quick_init` + `sha256_update_length`), `K210Aes.cs` (`0x50450000`, FIPS 197 AES-128/192/256 ECB/CBC + SP 800-38D GCM/GHASH + Krux 4-byte KEF tag in `gcm_out_tag[3]`)
  - Boot & I/O peripherals: `K210Fpioa.cs` (`0x502B0000`), `K210Gpiohs.cs` (`0x38001000`), `K210Gpio.cs` (`0x50200000`), `K210Rtc.cs` (`0x50460000`), `K210Wdt.cs` (`0x50400000`/`0x50410000`), `K210Timer.cs` (`0x502D0000..0x502F0000`), `K210Uart.cs` (`0x50210000..0x50230000`), `K210Dmac.cs` (`0x50000000`), `K210Spi.cs` (`0x52000000`/`0x53000000`/`0x54000000`)
  - Board devices: `K210W25qxxFlash.cs` (16 MiB W25Q128 SPI NOR flash), `K210SdCard.cs` (SPI-mode SDHC block device), `K210Lcd.cs` (320x480 RGB565 framebuffer with FNV-1a checksum and PPM dump)
- **7 automated headless test suites** (all strict `SetSerialExecution True`, zero `time.sleep`, strict `sysbus UnhandledAccessBehaviour ThrowException` on WP1-WP5):
  - **WP0** (`emulator/tests/run_wp0.sh`): baseline UART, `mtvec` illegal-instruction trap, byte-identical instruction traces, mid-op snapshot save/restore verified twice with post-restore trace SHA-256 diff, `wp0_manifest.json`.
  - **WP1** (`emulator/tests/run_wp1.sh`): `k210_soc.repl`, NULL `0x0` load fault, general/AI SRAM alias coherence, dual-hart CLINT IPI, CLINT machine timer IRQ, `K210Sysctl` PLL/clock/reset.
  - **SHA-256 + RV64 SHRINCS** (`emulator/tests/run_sha256.sh`): FIPS 180-4 KATs, `sha256_quick_init`, dynamic length streaming, SYSCTL reset isolation, and RV64-compiled `src/shrincs_core/primitives.c` `shrincs_f()`.
  - **WP2** (`emulator/tests/run_wp2.sh`): `FPIOA`, `GPIOHS`, `GPIO`, `RTC`, `WDT0`, `TIMER0`, `UART1`, `DMAC`, `SPI3` + `W25Q128` flash ID/erase/NOR-AND program/readback.
  - **WP3** (`emulator/tests/run_wp3.sh`): `K210Aes` NIST KATs (AES-128 ECB, AES-256 CBC, AES-128 GCM + 4-byte KEF tag + tamper rejection), `K210SdCard` CMD0/8/55+ACMD41/58/17/24 sector write/readback, `K210Lcd` 320x480 framebuffer fill + deterministic checksum.
  - **WP4** (`emulator/tests/run_wp4.sh`): Kboot-format stage1 loader at `BOOTHI_SRAM_ADDR = 0x805E0000` booting dual-slot flash images (`0x4000`/`0x5000` config sectors, `MAGIC_ID 0x5AA5D0CD`, Slot A `0x00080000`, Slot B `0x00390000`, `K210Sha256` verification) across 3 scenarios: healthy Slot A boot, 1-byte Slot A corruption fallback to Slot B, and dual-slot corruption backup scan + safe halt.
  - **WP5 / WP6** (`emulator/tests/run_wp5.sh` + `emulator/benchmarks/calibrate.py` + `emulator/benchmarks/workloads/hw_probe.c`): deterministic RV64 SHRINCS benchmark suite (`F_102B`, `H_118B`, `T32_598B`, `T35_646B` across `hw_init`, `hw_quick`, `sw_sha256`) run twice for manifest parity, plus WP6 hardware correlation/calibration CLI and physical K210 `mcycle` probe.

## Running the suites

Run all 7 Renode suites via Poe (without syncing/installing packages):

```sh
uv run --no-sync poe emulator-all
```

Or individually:

```sh
uv run --no-sync poe emulator-wp0
uv run --no-sync poe emulator-wp1
uv run --no-sync poe emulator-sha256
uv run --no-sync poe emulator-wp2
uv run --no-sync poe emulator-wp3
uv run --no-sync poe emulator-wp4
uv run --no-sync poe emulator-wp5
uv run --no-sync poe emulator-calibrate-check
```

Environment overrides:
- `RENODE=/path/to/renode`
- `CROSS_PREFIX=/path/to/riscv-none-elf-`

## Fidelity boundary (read before citing numbers)

- **Exact within the model:** RV64 instruction bytes, architectural state, `minstret` retired instruction counts, MMIO access ordering, SHA-256 and AES digests/ciphertexts, Kboot slot verification, LCD framebuffer checksums, and peripheral stats.
- **Not real K210 hardware time:** Renode runs on configurable virtual MIPS, not cycle-accurate K210 RTL. `emulator/benchmarks/calibrate.py` explicitly reports `status="uncalibrated_no_hardware_data"` and `timing_claim_allowed=false` until physical K210 `mcycle` measurements from `hw_probe.c` are supplied.
- **Still pending for full unmodified Krux firmware:** RISC-V ACT (formal WP1 ISA suite), `I2C` + touch (`FT6X36`/`GT911`/`CST816`) + `PMU` (`AXP173`/`AXP192`) if required by a Docker-built MaixPy/Krux firmware binary, and physical K210 hardware calibration (WP6).
