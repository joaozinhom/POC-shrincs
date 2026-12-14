# Gap matrix — Renode 1.17.1 K210 platform vs full K210 SoC

Work item: WP0, plan §10 ("escrever a matriz de lacunas entre o modelo atual e o Krux"; gate:
"sabemos exatamente o que já funciona e o que precisa ser modelado").

Plan section numbers refer to `docs/k210-emulator-plan.md` (Portuguese); this file is in English.

## 1. Method and evidence base

Read in full (local files):

- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/platforms/cpus/kendryte_k210.repl` — 34 lines.
  This is the only platform definition used here. It is the 1.17.1 artefact, not `master`
  (plan §14 lists the master URL; that URL was not fetched, see `sources-pin.md` §2).
- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/single-node/kendryte_k210.resc` — 27 lines.
- `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/complex/coverage/kendryte_k210_coverage.resc` — 11 lines.

SDK headers, read in full (revision `02576ba67e8797444f3ee3f34c625b5ed048e707`):

- `/Users/joaorosa/.local/src/k210/kendryte-standalone-sdk-02576ba67e8797444f3ee3f34c625b5ed048e707/lib/bsp/include/platform.h` — 98 lines; K210 peripheral base addresses.
- `/Users/joaorosa/.local/src/k210/kendryte-standalone-sdk-02576ba67e8797444f3ee3f34c625b5ed048e707/lib/drivers/include/plic.h` — 500 lines; PLIC source numbers.

Searches read-only over `Renode.app/Contents/MacOS`:

- File names containing `kendryte`, `k210`, `sha`, `aes`, `fpioa`, `sysctl`, `clint`, `plic`,
  `gpio`, `spi`, `timer`, `flash`, `sd`, `lcd`, `camera`, `touch`, `i2c`, `i2s`, `dma`, `apu`,
  `fft`, `pmu`.
- `find . -name "*.cs"` → 21 files, all unit-test peripherals, bus-isolation samples, seL4 extensions
  or ad-hoc compiler tests. No K210 peripheral model source exists in the bundle; models are compiled
  into `Infrastructure.dll` / `Renode.dll`.
- Content search of `platforms/` for `fpioa|sysctl|sha256|aes_dma` → only `vexpress.repl` and
  `versatile.repl`, unrelated to K210.

**Limitation (applies to every row):** the install ships no peripheral model sources, so a negative
file search proves "no model file / no K210-specific model" but not "no compiled model type exists
anywhere in the assemblies". Rows therefore use *missing* when the plan itself asserts absence
(plan §3: "Não há, nessa descrição de plataforma, os modelos necessários para SHA, AES, flash SPI,
LCD, câmera, touch, SD ou PMU") or when the block is not instantiated and no model file was found;
*unknown* is reserved for things not checked. No K210 register name, offset or behaviour is claimed
anywhere in this matrix unless it appears in a file quoted here. The SDK headers are quoted only for
peripheral base addresses and PLIC source numbers, in the rows added below; no SDK register
semantics or behaviour are claimed.

## 2. What the platform file actually provides (inventory)

From `kendryte_k210.repl`:

- Memory: `rom: Memory.MappedMemory`, `size: 0x2000000` (32 MiB), mapped at `0x80000000` and `0x0`
  (lines 1–5).
- Harts: `cpu1` hartId 0 and `cpu2` hartId 1, both `CPU.RiscV64`, `PrivilegedArchitecture.Priv1_10`,
  `timeProvider: clint`; cpuType strings `rv64imacfd_zicsr_zifencei` and `rv64imafdc_zicsr_zifencei`
  (lines 7–17).
- UART: `UART.SiFive_UART` at `0x38000000`, interrupt routed to `plic@33` (lines 19–20).
- CLINT: `IRQControllers.CoreLevelInterruptor` at `0x02000000`, 62 MHz, 2 targets,
  `[0,1] -> cpu1@[3,7]`, `[2,3] -> cpu2@[3,7]` (lines 22–26).
- PLIC: `IRQControllers.PlatformLevelInterruptController` at `0x0C000000`, 65 sources, 4 contexts,
  both harts at `[11,9]` (lines 28–32).

Demo script facts (`kendryte_k210.resc`): it tags the SYSCTL window `0x50440000` size `0x10000` and
pll/clk offsets `+0x8/+0xC/+0x18/+0x20/+0x28/+0x2C` with names (lines 11–17), writes a double word
at UART offset `0x8` with value 1 commented "enable uart tx" (line 20), and loads an ELF named
`$bin` fetched from `dl.antmicro.com` (line 6). Those tags are annotations; they are not register
models and do not implement clock or reset behaviour.

Coverage script facts: halts `cpu2`, sets `cpu1 SP 0x1000`, and creates a binary execution trace
(`PC isBinary=True compress=True`) (lines 8–11). This is evidence that trace plumbing is wired on
this platform, not that the peripherals behave correctly.

## 3. Gap matrix

Legend — *present in platform file*: yes only where a named model is instantiated by the `.repl`.
*other Renode model*: yes only where a model type is instantiated by a file I read, or a model file
was found. Status: `covered` = block present with a named model and visible wiring;
`partial` = some artifact exists but is not a functional model or is only one part of the block;
`missing` = no model in the platform file and none found in the install;
`unknown` = not verified.

| Block | Plan priority (§6) | Present in Renode 1.17.1 platform file | Other Renode model found | Status | Note |
|---|---|---|---|---|---|
| SYSCTL (clocks, resets, peripherals) | P0 | No. No SysController/FPIOA/sysctl instantiation; the only SYSCTL artefacts are `sysbus Tag` entries at `0x50440000` size `0x10000` in `kendryte_k210.resc` lines 11–17 | No. No SysController model file; tags are annotations, not a model | partial | Address window is named (SYSCTL, pll0/pll1/pll_lock, clk_sel0, clk_en_cent, clk_en_peri) but no register semantics. SDK clock/reset behaviour is unmodelled until the SDK revision is read (`sources-pin.md` §5). WP1 "corrigir memória, aliases, reset e CSRs" depends on this (plan §10). |
| UART (console) | P0 | Yes — `uart: UART.SiFive_UART @ sysbus 0x38000000`, `-> plic@33` (lines 19–20) | Yes — same type instantiated by this platform file; no separate model file in the install | covered | Only the TX path is exercised by the demo (line 20 writes offset `0x8` = 1). Receiver/loopback, baud/queue behaviour and interrupt routing beyond `plic@33` were not verified. Whether `0x38000000` is the K210 UART base was not checked against the SDK/datasheet. |
| CLINT (timers, IPIs) | P0 | Yes — `IRQControllers.CoreLevelInterruptor @ 0x02000000`, 62 MHz, 2 targets, `[0,1] -> cpu1@[3,7]`, `[2,3] -> cpu2@[3,7]` (lines 22–26) | Yes — same type instantiated by this platform file | covered | Wiring and frequency are visible in the file. CLINT internal register map, machine-timer/mtimecmp semantics and IPI delivery were not read in a K210 source, so no cycle or deadline claims are made. |
| PLIC (interrupt controller) | P0 | Yes — `IRQControllers.PlatformLevelInterruptController @ 0x0C000000`, `numberOfSources: 65`, `numberOfContexts: 4`, both harts at `[11,9]` (lines 28–32) | Yes — same type instantiated by this platform file | covered | Renode declares 65 sources / 4 contexts; whether that matches the K210 PLIC was not verified against the datasheet. Priority/claim/complete register behaviour unverified. |
| GPIO and FPIOA (pin mux, pads) | P1 | No. No GPIO/FPIOA instantiation in the `.repl`; no FPIOA model file | No K210 model. Generic GPIO references exist only in scripts/tests (e.g. `scripts/complex/external_control/renode_externally_controlled_gpio.resc`) | missing | Pin function selection, pad drives and interrupts are unmodelled. Needed for MaixPy/Krux board input (plan §6 P1, §9.3 "navegação por botões e touch"). |
| SPI and flash (SPI-nor/SPI flash) | P1 | No. No SPI or flash instantiation; the demo loads an ELF from the host (`$bin`, line 6) | No K210 SPI/flash model. Flash-controller references appear only in `tests/platforms/CC2538/cc2538_flash_controller.robot` (CC2538, not K210) | missing | No SPI mode/protocol model and no emulated SPI flash, so plan §7 Etapa C (Kboot from an emulated SPI flash, slots A/B) cannot be attempted yet (plan §10 WP4). |
| SHA-256 accelerator | P1 | No. No SHA instantiation | No SHA model file. `Lib/sha.py` is the Python standard-library `sha1` shim, unrelated | missing | Plan §3 states no SHA model exists in this platform description. The SHA accelerator must not fall back to host `hashlib` silently (plan §5 rule). KAT vectors and MMIO FIFO ordering are untested (plan §9.2). |
| AES accelerator | P1 | No. No AES instantiation | No AES model file. Only `licenses/aesir-license`, unrelated | missing | Plan §3 lists AES among the missing models. Required "when demanded by boot or KEF tests" (plan §6 P1); which boot path needs AES is not established from the sources read. |
| DMA | P1 (conditional) | No. No DMA instantiation | No K210 DMA model. DMA references only in `tests/peripherals/PL330_DMA.robot` (PL330) and `scripts/complex/coral_npu/external_control/simple_dma.py` | missing | Plan §6 makes DMA conditional: only if the exercised K210 path actually uses it. Which paths those are was not determined from the sources read, so DMA stays out of the minimum until a trace shows otherwise. |
| SD (storage) | P1 | No. No SD instantiation | No SD model file | missing | Plan §6 P1 and §9.3 "leitura de SD". No SD card/block model, so SD-backed firmware paths cannot run. |
| LCD / framebuffer | P1 | No. No LCD or framebuffer instantiation | No LCD/framebuffer model file | missing | Plan §6 P1 and §9.3 "captura de framebuffer". No display or framebuffer capture, so screen output cannot be compared. |
| Touch (FT6X36, GT911, CST816) | P2 | No. No touch instantiation | No touch model file | missing | Plan §6 P2 lists all three controllers. Touch/button navigation is a §9.3 Krux test. |
| Camera / DVP | P2 | No. No camera or DVP instantiation | No camera/DVP model file | missing | Plan §6 P2. Camera and physical display are explicitly only hardware-validatable (plan §4.2). |
| PMU (power, battery, power button) | P2 | No. No PMU instantiation | No PMU model file | missing | Plan §6 P2. Plan §7 notes boot ROM/OTP/AES behaviours may need their own model or a documented substitution; PMU/power sequencing is not covered. |
| I2C | P2 | No. No I2C instantiation | No K210 I2C model. Only an echo test peripheral (`tests/platforms/echo-i2c-peripheral.py`) | missing | Plan §6 P2 ("I2C, I2S e demais dispositivos de placa"). |
| I2S | P2 | No. No I2S instantiation | No K210 I2S model. A generic LiteX I2S platform exists (`platforms/cpus/litex_zephyr_vexriscv_i2s.repl`, `scripts/complex/litex_i2s/litex_vexriscv_i2s.resc`) but is not K210 and its suitability was not verified | missing | Plan §6 P2. Generic LiteX reuse is a candidate only; no register map was compared. |
| KPU | P3 | No. No KPU instantiation | No KPU model file | missing | Plan §6 P3 and §1 (K210 SoC complete goal). Must remain in an explicit coverage matrix even when off the Krux path (plan §5). |
| FFT | P3 | No. No FFT instantiation | No FFT model file | missing | Plan §6 P3. Out of the current Krux path. |
| APU | P3 | No. No APU instantiation | No APU model file | missing | Plan §6 P3. Audio is out of the current Krux path (plan §1). |
| Timers (beyond CLINT) | P0 | Partial. Only CLINT-backed timing exists (lines 22–26); no other timer instantiation | No additional timer model file | partial | Only the CLINT is modelled; whether the K210 has additional timer blocks was not verified against the datasheet/SDK. Timing is virtual and not cycle-accurate (plan §4.2), and per-plan §4.2 no real-time claim may be derived from default MIPS. |

Rows added after reading the SDK headers at revision `02576ba67e8797444f3ee3f34c625b5ed048e707`. For
every row below the Renode 1.17.1 platform file has no such instantiation: the file contains only
the generic ROM region, two harts, CLINT, PLIC and the SiFive UART (lines 1–32). No K210-specific
model was found for any of these blocks. Addresses and PLIC source numbers come from
`lib/bsp/include/platform.h` and `lib/drivers/include/plic.h`; they are SDK facts, not evidence that
Renode models the block.

| WDT0 (watchdog 0) | P0 | No. No WDT instantiation | No K210 WDT model; no watchdog model file found in the install | missing | Address `0x50400000` and PLIC source 21 (`IRQN_WDT0_INTERRUPT`) from `lib/bsp/include/platform.h:78` and `lib/drivers/include/plic.h:177`. Watchdog window, reset and kick semantics are unmodelled and unverified. |
| WDT1 (watchdog 1) | P0 | No. No WDT instantiation | No K210 WDT model; no watchdog model file found in the install | missing | Address `0x50410000` and PLIC source 22 (`IRQN_WDT1_INTERRUPT`) from `lib/bsp/include/platform.h:79` and `lib/drivers/include/plic.h:178`. Same unverified watchdog semantics as WDT0. |
| RTC | P0 | No. No RTC instantiation | No K210 RTC model; no RTC model file found in the install | missing | Address `0x50460000` and PLIC source 20 (`IRQN_RTC_INTERRUPT`, tick and alarm) from `lib/bsp/include/platform.h:84` and `lib/drivers/include/plic.h:176`. |
| OTP | P1 | No. No OTP instantiation | No K210 OTP model; no OTP model file found in the install | missing | Address `0x50420000` from `lib/bsp/include/platform.h:80`. `lib/drivers/include/plic.h` defines no OTP source (the table ends at source 65, GPIOHS31), so no PLIC IRQ number applies. |
| GPIOHS (0x38001000) | P1 | No. No GPIOHS instantiation, and no FPIOA either | No K210 GPIOHS model; no GPIOHS model file found in the install | missing | Address `0x38001000` from `lib/bsp/include/platform.h:32`; PLIC sources 34–65 (`IRQN_GPIOHS0`–`IRQN_GPIOHS31`) from `lib/drivers/include/plic.h:190-221`. Pin mux, pad drives and per-pin interrupts are unmodelled and unverified. |
| GPIO (0x50200000) | P1 | No. No APB GPIO instantiation | No K210 GPIO model; no GPIO model file found in the install | missing | Address `0x50200000` from `lib/bsp/include/platform.h:60` and PLIC source 23 (`IRQN_APB_GPIO_INTERRUPT`) from `lib/drivers/include/plic.h:179`. |
| UART1 (0x50210000) | P0 | No. The only UART instantiated is `UART.SiFive_UART` at `0x38000000` (lines 19–20); UART1–3 are not instantiated | No K210 UART1 model; the only UART type found is the SiFive UART used by this platform file | missing | Address `0x50210000` and PLIC source 11 (`IRQN_UART1_INTERRUPT`) from `lib/bsp/include/platform.h:61` and `lib/drivers/include/plic.h:167`. Receiver, baud and queue behaviour unmodelled and unverified. |
| UART2 (0x50220000) | P0 | No. No UART2 instantiation | No K210 UART2 model; the only UART type found is the SiFive UART used by this platform file | missing | Address `0x50220000` and PLIC source 12 (`IRQN_UART2_INTERRUPT`) from `lib/bsp/include/platform.h:62` and `lib/drivers/include/plic.h:168`. Same unverified UART behaviour as UART1. |
| UART3 (0x50230000) | P0 | No. No UART3 instantiation | No K210 UART3 model; the only UART type found is the SiFive UART used by this platform file | missing | Address `0x50230000` and PLIC source 13 (`IRQN_UART3_INTERRUPT`) from `lib/bsp/include/platform.h:63` and `lib/drivers/include/plic.h:169`. Same unverified UART behaviour as UART1. |
| SPI0 (0x52000000) | P1 | No. No SPI instantiation | No K210 SPI0 model; no SPI model file found in the install | missing | Address `0x52000000` and PLIC source 1 (`IRQN_SPI0_INTERRUPT`) from `lib/bsp/include/platform.h:88` and `lib/drivers/include/plic.h:157`. |
| SPI1 (0x53000000) | P1 | No. No SPI1 instantiation | No K210 SPI1 model; no SPI model file found in the install | missing | Address `0x53000000` and PLIC source 2 (`IRQN_SPI1_INTERRUPT`) from `lib/bsp/include/platform.h:89` and `lib/drivers/include/plic.h:158`. |
| SPI3 (0x54000000) | P1 | No. No SPI3 instantiation | No K210 SPI3 model; no SPI model file found in the install | missing | Address `0x54000000` and PLIC source 4 (`IRQN_SPI3_INTERRUPT`) from `lib/bsp/include/platform.h:90` and `lib/drivers/include/plic.h:160`. Source 3 is `IRQN_SPI_SLAVE_INTERRUPT`, not one of these blocks. |
| TIMER0 (0x502D0000) | P0 | No. Only CLINT-backed timing exists (lines 22–26); no other timer instantiation | No K210 TIMER0 model; no timer model file found in the install | missing | Address `0x502D0000`; PLIC sources 14 and 15 (`IRQN_TIMER0A` for channels 0/1, `IRQN_TIMER0B` for channels 2/3) from `lib/bsp/include/platform.h:73` and `lib/drivers/include/plic.h:170-171`. |
| TIMER1 (0x502E0000) | P0 | No. No TIMER1 instantiation | No K210 TIMER1 model; no timer model file found in the install | missing | Address `0x502E0000`; PLIC sources 16 and 17 (`IRQN_TIMER1A`, `IRQN_TIMER1B`) from `lib/bsp/include/platform.h:74` and `lib/drivers/include/plic.h:172-173`. |
| TIMER2 (0x502F0000) | P0 | No. No TIMER2 instantiation | No K210 TIMER2 model; no timer model file found in the install | missing | Address `0x502F0000`; PLIC sources 18 and 19 (`IRQN_TIMER2A`, `IRQN_TIMER2B`) from `lib/bsp/include/platform.h:75` and `lib/drivers/include/plic.h:174-175`. |

Additional P0 items from plan §6 (not in the task's row list, recorded for completeness):

| Block | Plan priority (§6) | Present in Renode 1.17.1 platform file | Other Renode model found | Status | Note |
|---|---|---|---|---|---|
| Memory map and SRAM aliases | P0 | Partial — one generic `rom` of `0x2000000` (32 MiB) at `0x80000000` and `0x0` (lines 1–5) | No separate memory model file | partial | The plan itself notes the real chip has 8 MiB SRAM in regions and aliases (plan §3), which this single 32 MiB region does not represent. Whether `0x0`/`0x80000000` aliases match K210 SRAM was not verified. |
| CSRs and reset of both harts | P0 | Partial — CPU configuration only: `cpuType`, `privilegedArchitecture: PrivilegedArchitecture.Priv1_10`, `timeProvider: clint`, `hartId` (lines 7–17). No CSR model and no explicit reset sequence | No CSR/reset model file | partial | `cpuType` lists the RV64 feature set and Zicsr/Zifencei, but CSR behaviour, trap handling and hart reset were not read from any K210 source. WP1 gate requires deterministic bare-metal execution without tags hiding essential behaviour (plan §10). |

## 4. Coverage summary

- `covered` (3): UART, CLINT, PLIC — the only blocks instantiated by named models in the platform file.
- `partial` (4): SYSCTL (tags only), timers (CLINT only), memory map/aliases (one generic 32 MiB region),
  CSRs/hart reset (CPU configuration only).
- `missing` (30): GPIO/FPIOA, SPI and flash, SHA-256, AES, DMA, SD, LCD/framebuffer, touch,
  camera/DVP, PMU, I2C, I2S, KPU, FFT, APU, plus WDT0, WDT1, RTC, OTP, GPIOHS, GPIO, UART1,
  UART2, UART3, SPI0, SPI1, SPI3, TIMER0, TIMER1 and TIMER2.

Totals: 3 covered + 4 partial + 30 missing = 37 rows (35 task rows + 2 additional §6 P0 rows).

## 5. WP0 consequences and gaps that must close first

1. The platform gives a working core/interrupt/console skeleton (two harts, CLINT, PLIC, SiFive UART)
   but no board, no flash and no crypto accelerators. Booting Krux/MaixPy on it is not supported by
   this model alone (plan §3: "o Krux não deve bootar nesse modelo sem trabalho adicional").
2. SYSCTL is annotated but not modelled, so SDK clock/reset initialisation cannot be validated
   (plan §6 P0, WP1). This is a prerequisite for any SPI/flash or SD work.
3. No SPI flash model blocks plan §7 Etapa C (Kboot from emulated SPI flash with slots A/B).
4. SHA/AES are absent, so plan §9.2 SHA requirements (vectors, ~512-bit lengths, real SHRINCS inputs,
   consecutive operations, clock reset, FIFO order) have nothing to run against; no host-`hashlib`
   substitution is allowed (plan §5).
5. Only PL0/PC trace plumbing is visible in the shipped coverage script. WP0 bare-metal UART,
   trace and snapshot runs have been executed (see `emulator/tests/run_wp0.sh` and
   `emulator/tests/out/`), but the broader trace, snapshot and determinism suite of plan §8 still
   needs to be written and run.

## 6. What this matrix does not claim

- No K210 register bit fields or reset values are asserted, and no SDK register semantics are
  claimed. The only addresses quoted are the base addresses and PLIC source numbers from
  `lib/bsp/include/platform.h` and `lib/drivers/include/plic.h`, the addresses written in
  `kendryte_k210.repl` and `kendryte_k210.resc`, and the plan's own description.
- No claim that a compiled Renode model type is absent where only files were searched; see §1.
- No claim that the platform boots, runs a given ELF, or produces correct output. WP0 bare-metal
  UART, trace and snapshot executions have been run; full boot, ELF loading and end-to-end
  behaviour remain unverified.
- No claim about cycle counts, latencies or real time (plan §4.2).