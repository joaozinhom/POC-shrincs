# Gap matrix: Renode 1.17.1 K210 platform vs full K210 SoC

Work item: WP0-WP3, plan §10 ("escrever a matriz de lacunas entre o modelo atual e o Krux").

Plan section numbers refer to `docs/k210-emulator-plan.md` (Portuguese); this file is in English.

## 1. Method and evidence base

Read in full (local files):

- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/platforms/cpus/kendryte_k210.repl` (34 lines).
- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/single-node/kendryte_k210.resc` (27 lines).
- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/complex/coverage/kendryte_k210_coverage.resc` (11 lines).

SDK headers and drivers, revision `02576ba67e8797444f3ee3f34c625b5ed048e707`:

- `lib/bsp/include/platform.h`, `lib/drivers/include/plic.h`, `clint.h`, `uarths.h`, `sysctl.h/c`, `sha256.h/c`, `aes.h/c`, `fpioa.h/c`, `gpiohs.h/c`, `gpio.h/c`, `rtc.h/c`, `wdt.h/c`, `timer.h/c`, `uart.h/c`, `dmac.h/c`, `spi.h/c`.

Krux firmware references consulted (read-only):

- `moduhashlib_maixpy.c` (`sha256_quick_init`, `sha256_update_length`), `moducryptolib_maix.c` (AES ECB/CBC/GCM and 4-byte KEF tag), `maixpy_main.c`, `w25qxx.h/c`, `Kboot/src/bootloader_lo/main.c`, `Kboot/src/bootloader_hi/main.c`.

## 2. Stock Renode 1.17.1 baseline inventory

From stock `kendryte_k210.repl`:

- Memory: one generic `rom` of 32 MiB mapped at `0x80000000` and `0x0`.
- Harts: `cpu1` (hart 0) and `cpu2` (hart 1), `CPU.RiscV64`, `Priv1_10`.
- Peripherals: `UART.SiFive_UART` (`0x38000000` -> `plic@33`), `CLINT` (`0x02000000`, 62 MHz), `PLIC` (`0x0C000000`, 65 sources, 4 contexts).

All remaining K210 SoC and board blocks are absent in stock Renode 1.17.1 and are provided by project models under `emulator/renode/platforms/` (`k210_soc.repl`, `k210_amigo.repl`) and `emulator/renode/peripherals/*.cs`.

## 3. Gap matrix

Status legend:
- `covered (project)` / `covered`: block instantiated and exercised by automated bare-metal Renode tests.
- `partial`: verified in bare-metal suites but formal upstream certification suite (e.g. RISC-V ACT) still open.
- `missing`: not modeled yet.

| Block | Plan priority (§6) | Present in Renode 1.17.1 stock | Project model (`k210_soc.repl` / `k210_amigo.repl`) | Status | Note |
|---|---|---|---|---|---|
| SYSCTL (clocks, resets, peripherals) | P0 | No (only `sysbus Tag` entries in demo `.resc`) | `K210Sysctl.cs @ 0x50440000` | covered (project) | PLL0/1/2 lock, `clk_sel0/1`, `clk_en_cent`, `clk_en_peri`, `soft_reset`, `peri_reset` callbacks, `clk_th0..6`, `reset_status`, `power_sel`. Verified by WP1, SHA-256, WP2. |
| UART (console UARTHS) | P0 | Yes (`SiFive_UART @ 0x38000000`, PLIC 33) | Same built-in type | covered | Guest-side TX enable and `UART_TX_FULL` polling verified across WP0-WP5. |
| CLINT (timers, IPIs) | P0 | Yes (`0x02000000`, 62 MHz) | `0x02000000`, 8 MHz (`CLINT_CLOCK_DIV=50`) | covered | Dual-hart `msip[1]` IPI and `mtimecmp[0]` timer IRQ verified by WP1. Virtual time is not hardware cycle time. |
| PLIC (interrupt controller) | P0 | Yes (`0x0C000000`, 65 sources, 4 contexts) | Same built-in type, wired to WP2 IRQs | covered | Claim/complete/priority routing exercised with `K210Timer`, `K210Wdt`, `K210Rtc`, `K210Gpiohs`, `K210Gpio`, `K210Uart`, `K210Dmac`. |
| GPIO and FPIOA (pin mux, pads) | P1 | No | `K210Fpioa.cs`, `K210Gpiohs.cs`, `K210Gpio.cs` | covered (project) | 48-pin FPIOA mux (`0x502B0000`), 32-pin GPIOHS (`0x38001000`, PLIC 34..65), 8-pin APB GPIO (`0x50200000`, PLIC 23). Verified by WP2 and WP3 (LCD DCX). |
| SPI and flash (SPI-nor/SPI flash) | P1 | No | `K210Spi.cs` + `K210W25qxxFlash.cs` | covered (project) | SPI0/1/3 controllers with distinct SPI0/1 vs SPI3 `ctrlr0` bitfields; 16 MiB W25Q128 NOR flash on SPI3 CS0 (ID `0xEF`/`0x17`, NOR-AND program, 4K/32K/64K/chip erase). Verified by WP2 and WP4 Kboot A/B. |
| SHA-256 accelerator | P1 | No | `K210Sha256.cs @ 0x502C0000` | covered (project) | Pure C# FIPS 180-4 512-bit block compression over `sha_data_in1` (no host crypto bypass), `sha256_quick_init`, `sha256_update_length`, SYSCTL bit 26 reset. Verified by SHA-256, WP4, WP5. |
| AES accelerator | P1 | No | `K210Aes.cs @ 0x50450000` | covered (project) | Pure C# FIPS 197 AES-128/192/256 ECB/CBC + SP 800-38D GCM/GHASH (no host crypto bypass), SDK reverse-word key/IV, Krux 4-byte KEF tag in `gcm_out_tag[3]`. Verified by WP3. |
| DMA | P1 (conditional) | No | `K210Dmac.cs @ 0x50000000` | covered (project) | 6-channel 64-bit AXI DMAC, PLIC 27..32, mem-to-mem bursts verified by WP2. |
| SD (storage) | P1 | No | `K210SdCard.cs` (SPI1 CS0) | covered (project) | SPI-mode SDHC block device (CMD0/8/55+ACMD41/58/17/24), 512-byte read/write verified by WP3. |
| LCD / framebuffer | P1 | No | `K210Lcd.cs` (SPI0 CS0) | covered (project) | 320x480 RGB565 Amigo framebuffer with GPIOHS pin 2 DCX, CASET/RASET/RAMWR, FNV-1a checksum and PPM dump verified by WP3. |
| Touch (FT6X36, GT911, CST816) | P2 | No | None | missing | Pending I2C + board touch controller model for interactive Krux firmware UI. |
| Camera / DVP | P2 | No | None | missing | Hardware-validated sensor path (plan §4.2); out of current bare-metal/Kboot scope. |
| PMU (power, battery, power button) | P2 | No | None | missing | Pending I2C AXP173/AXP192 power controller model. |
| I2C | P2 | No | None | missing | Needed before touch and PMU controllers. |
| I2S | P2 | No | None | missing | Audio peripheral, off current Krux path. |
| KPU | P3 | No | None | missing | Neural network accelerator, off Krux path. |
| FFT | P3 | No | None | missing | Off Krux path. |
| APU | P3 | No | None | missing | Off Krux path. |
| Timers (beyond CLINT) | P0 | No | `K210Timer.cs` (`TIMER0/1/2`) | covered (project) | 3 blocks x 4 channels (`0x502D0000..0x502F0000`, PLIC 14..19), free-running and user-defined countdown modes verified by WP2. |
| WDT0 (watchdog 0) | P0 | No | `K210Wdt.cs @ 0x50400000` | covered (project) | PLIC 21, restart `0x76`, EOI interrupt clear verified by WP2. |
| WDT1 (watchdog 1) | P0 | No | `K210Wdt.cs @ 0x50410000` | covered (project) | PLIC 22, same WDT model instantiated on `k210_soc.repl`. |
| RTC | P0 | No | `K210Rtc.cs @ 0x50460000` | covered (project) | PLIC 20, date/time/extended/alarm/register_ctrl verified by WP2. |
| OTP | P1 | No | None | missing | `0x50420000`; needed only if encrypted flash/OTP key boot is exercised. |
| GPIOHS (`0x38001000`) | P1 | No | `K210Gpiohs.cs @ 0x38001000` | covered (project) | PLIC 34..65, input/output/rising/falling/high/low IRQ pending verified by WP2 and WP3. |
| GPIO (`0x50200000`) | P1 | No | `K210Gpio.cs @ 0x50200000` | covered (project) | PLIC 23, 8-pin APB GPIO verified by WP2. |
| UART1 (`0x50210000`) | P0 | No | `K210Uart.cs @ 0x50210000` | covered (project) | PLIC 11, DW APB UART (DLAB, FIFO, PTIME LSR bit 5, loopback) verified by WP2. |
| UART2 (`0x50220000`) | P0 | No | `K210Uart.cs @ 0x50220000` | covered (project) | PLIC 12, instantiated on `k210_soc.repl`. |
| UART3 (`0x50230000`) | P0 | No | `K210Uart.cs @ 0x50230000` | covered (project) | PLIC 13, instantiated on `k210_soc.repl`. |
| SPI0 (`0x52000000`) | P1 | No | `K210Spi.cs @ 0x52000000` | covered (project) | PLIC 1, wired to `K210Lcd` on `k210_amigo.repl` (WP3). |
| SPI1 (`0x53000000`) | P1 | No | `K210Spi.cs @ 0x53000000` | covered (project) | PLIC 2, wired to `K210SdCard` on `k210_amigo.repl` (WP3). |
| SPI3 (`0x54000000`) | P1 | No | `K210Spi.cs @ 0x54000000` | covered (project) | PLIC 4, SPI3 `ctrlr0` layout, wired to `K210W25qxxFlash` on `k210_amigo.repl` (WP2, WP4). |
| TIMER0 (`0x502D0000`) | P0 | No | `K210Timer.cs @ 0x502D0000` | covered (project) | PLIC 14/15, verified by WP2. |
| TIMER1 (`0x502E0000`) | P0 | No | `K210Timer.cs @ 0x502E0000` | covered (project) | PLIC 16/17, instantiated on `k210_soc.repl`. |
| TIMER2 (`0x502F0000`) | P0 | No | `K210Timer.cs @ 0x502F0000` | covered (project) | PLIC 18/19, instantiated on `k210_soc.repl`. |
| Memory map and SRAM aliases | P0 | Partial (32 MiB at `0x80000000` and `0x0`) | `k210_soc.repl` (6 MiB SRAM + 2 MiB AI SRAM + 128 KiB ROM, `0x0` unmapped) | covered (project) | Verified by WP1 NULL load fault and cached/uncached alias coherence. |
| CSRs and reset of both harts | P0 | Partial | Built-in `CPU.RiscV64` canonical RV64IMAFDC | partial | Bare-metal traps, `mstatus.FS`, `minstret`, dual-hart `msip` IPI verified; full RISC-V Architectural Certification Tests (ACT) remain open. |

## 4. Coverage summary

On stock Renode 1.17.1 (`kendryte_k210.repl`): 3 covered (`UARTHS`, `CLINT`, `PLIC`), 4 partial, 30 missing.

On project platform (`emulator/renode/platforms/k210_soc.repl` + `k210_amigo.repl`):
- `covered` (27): `SYSCTL`, `UARTHS`, `CLINT`, `PLIC`, `GPIO`/`FPIOA`, `SPI` and flash, `SHA-256`, `AES`, `DMA`, `SD`, `LCD`/framebuffer, `Timers (beyond CLINT)`, `WDT0`, `WDT1`, `RTC`, `GPIOHS`, `GPIO`, `UART1`, `UART2`, `UART3`, `SPI0`, `SPI1`, `SPI3`, `TIMER0`, `TIMER1`, `TIMER2`, memory map and SRAM aliases.
- `partial` (1): CSRs and reset of both harts (bare-metal verified, RISC-V ACT pending).
- `missing` (9): `Touch`, `Camera/DVP`, `PMU`, `I2C`, `I2S`, `KPU`, `FFT`, `APU`, `OTP`.

Totals: 27 covered + 1 partial + 9 missing = 37 rows.

## 5. Remaining open items

1. Run upstream RISC-V Architectural Certification Tests (ACT) to close WP1 formal ISA certification.
2. Add `I2C` + board touch (`FT6X36`/`GT911`/`CST816`) and `PMU` (`AXP173`/`AXP192`) if full interactive unmodified MaixPy/Krux firmware boot (Docker-built binary) requires them.
3. Boot a real unmodified Krux `kboot.kfpkg` / `firmware.bin` image once an authorized firmware build artifact is available (WP4 currently validates the exact Kboot flash layout, SHA-256 verification, Slot A boot, Slot B fallback, and dual-corrupt halt using a bare-metal Kboot-format stage1 loader and dual RV64 app slots).
4. Execute `emulator/benchmarks/workloads/hw_probe.c` on an authorized physical K210 board and pass the resulting `mcycle` capture to `emulator/benchmarks/calibrate.py` to move WP6 from `uncalibrated_no_hardware_data` to `calibrated`.

## 6. What this matrix does not claim

- No claim that any Renode virtual time or `minstret` count equals physical K210 wall-clock seconds (plan §4.2, §10 WP6).
- No claim that an unmodified full Krux MicroPython firmware image has already booted end-to-end inside Renode.
- No claim of full K210 SoC coverage while `I2C`, `I2S`, `DVP`, `Touch`, `PMU`, `OTP`, `KPU`, `FFT`, and `APU` remain unmodeled.
