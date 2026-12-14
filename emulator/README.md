# K210 Full-System Emulator (Renode 1.17.1)

This directory contains the Kendryte K210 full-system emulation layer built on pinned Renode 1.17.1 and xPack RV64 GCC 15.2.0-1. It is separate from `simulator/` (the host CPython + pygame + `kruxsim` UI mock layer): this layer executes real compiled RV64 instructions, traps, dual-hart interrupts, memory aliases, and MMIO peripherals.

See `docs/k210-emulator-plan.md` for the full roadmap (WP0 to WP6) and `emulator/docs/sources-pin.md` / `emulator/docs/gap-matrix.md` for pinned revisions and peripheral coverage.

## What is implemented now

- **Custom K210 SoC platform** (`emulator/renode/platforms/k210_soc.repl`):
  - 6 MiB general SRAM at `0x80000000` aliased uncached at `0x40000000` (`0x0` intentionally unmapped so NULL dereferences trap).
  - 2 MiB AI SRAM at `0x80600000` aliased uncached at `0x40600000`.
  - 128 KiB Boot ROM at `0x88000000`.
  - Two canonical RV64IMAFDC harts (`cpu1` hart 0, `cpu2` hart 1), `CLINT` at `0x02000000` (8 MHz = 400 MHz / `CLINT_CLOCK_DIV(50)`), `PLIC` at `0x0C000000` (65 sources, 4 contexts), `UARTHS` at `0x38000000` -> `plic@33`.
- **Custom C# peripheral models** (register maps verified against `kendryte-standalone-sdk` commit `02576ba67e8797444f3ee3f34c625b5ed048e707`):
  - `emulator/renode/peripherals/K210Sysctl.cs` (`0x50440000`): PLL0/1/2 lock status, clock selectors/enables (`clk_en_cent`, `clk_en_peri`), clock thresholds (`clk_th0..6`), `soft_reset`, and `peri_reset` with peripheral reset notification hooks.
  - `emulator/renode/peripherals/K210Sha256.cs` (`0x502C0000`): genuine FIPS 180-4 512-bit block compression over `sha_data_in1` (`0x20`) with no host crypto library bypass, exact `sha_endian == 1` byte ordering, reverse `sha_result[7 - i]` output mapping, `sha256_quick_init` and `sha256_update_length` support (matching Krux MaixPy `moduhashlib_maixpy.c`), `SYSCTL` bit 26 clock/reset integration, and MMIO telemetry (`GetStats`).
- **Automated headless test suites**:
  - WP0 (`emulator/tests/run_wp0.sh`): deterministic virtual-time UART output, `mtvec` illegal-instruction trap test, byte-identical instruction traces, mid-operation snapshot save/restore verified twice with identical UART suffixes and post-restore trace SHA-256, and JSON manifest (`emulator/tests/out/wp0_manifest.json`).
  - WP1 (`emulator/tests/run_wp1.sh`): runs on `k210_soc.repl` with strict `sysbus UnhandledAccessBehaviour ThrowException` and `SetSerialExecution True`, verifying NULL (`0x0`) load fault (`mcause == 5`, `mtval == 0`), general/AI SRAM alias coherence, dual-hart CLINT IPI (`msip[1]`), CLINT machine timer IRQ (`mtimecmp[0]`), and `K210Sysctl` PLL lock / clock enable / reset pulse.
  - SHA-256 + RV64 SHRINCS (`emulator/tests/run_sha256.sh`): FIPS 180-4 KATs (empty, `"abc"`, 55/56/64/128-byte boundaries), consecutive `sha256_quick_init` + dynamic length streaming, mid-hash `SYSCTL` reset isolation, and real RV64-compiled `src/shrincs_core/primitives.c` `shrincs_f()` (102-byte input + 16-step chain) cross-checked against independent pure-C software SHA-256 with `minstret` and MMIO counter manifest (`emulator/tests/out/sha256_manifest.json`).

## Running the suites

```sh
bash emulator/tests/run_all.sh
```

Or via Poe (without syncing/installing packages):

```sh
uv run --no-sync poe emulator-wp0
uv run --no-sync poe emulator-wp1
uv run --no-sync poe emulator-sha256
uv run --no-sync poe emulator-all
```

Environment overrides:
- `RENODE=/path/to/renode`
- `CROSS_PREFIX=/path/to/riscv-none-elf-`

## Fidelity boundary (read before citing numbers)

- **Exact within the model:** RV64 instruction bytes, architectural state, `minstret` retired instruction counts, MMIO access ordering, SHA-256 digests, and peripheral reset/compression/FIFO counts.
- **Not real K210 hardware time:** Renode runs on configurable virtual MIPS, not cycle-accurate K210 RTL. Never report Renode virtual seconds or `minstret` as measured K210 wall-clock latency without physical K210 `mcycle` calibration (WP6).

## Upcoming features (WP2 to WP6)

Ordered by actual `maixpy_main()` boot dependencies:
1. **WP2 (MaixPy boot path):** `FPIOA` (`0x502B0000`), `SPI3` (`0x54000000`) + emulated W25QXX SPI NOR flash, `DMAC` (`0x50000000`), `RTC` (`0x50460000`), `WDT0/1` (`0x50400000`/`0x50410000`), `GPIOHS` (`0x38001000`) + `GPIO` (`0x50200000`), `UART1..3`, `TIMER0..2`.
2. **WP3 (Krux + crypto + first board):** `AES` (`0x50450000`), `SPI0/1`, SD card block device, LCD/framebuffer + button/touch input for the first board (Amigo or M5StickV).
3. **WP4 (Unmodified full firmware):** Boot ROM / Kboot stage 0/1 from SPI flash with A/B slot checks.
4. **WP5-WP6 (SHRINCS research & calibration):** full SHRINCS stateful/stateless RV64 workloads and physical K210 `mcycle` correlation with published error bounds.
