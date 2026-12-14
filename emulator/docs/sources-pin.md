# Sources and pins — WP0 (plan §10)

Status: 2026-12-14. Local paths are absolute and were read on this machine.
Plan section numbers refer to `docs/k210-emulator-plan.md` (Portuguese); this file is in English.

This file is the WP0 "fix sources, versions and hashes" item from plan §10. It records what was
actually read, what is pinned, and what remains unverified. No K210 register-level behaviour is
claimed here: the K210 datasheet was not read (see §5).

---

## 1. What was read

| Artifact | Path | Size / lines | How used |
|---|---|---|---|
| Renode K210 platform | `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/platforms/cpus/kendryte_k210.repl` | 34 lines, 829 bytes | read in full; inventory in §3 |
| Renode K210 demo script | `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/single-node/kendryte_k210.resc` | 27 lines | read in full; SYSCTL tags, UART write, ELF load |
| Renode K210 coverage script | `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/scripts/complex/coverage/kendryte_k210_coverage.resc` | 11 lines | read in full; execution tracing, hart 1 halted |
| Renode build metadata | `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/Renode.deps.json` | — | records `Renode/1.17.1` for `.NETCoreApp,Version=v10.0/osx-arm64` |
| Renode version query | `renode --version` (installed binary) | — | printed version/build/runtime |
| xPack GCC version query | `.../xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-gcc --version` | — | printed compiler version |
| File-name / content searches | whole `Renode.app/Contents/MacOS` tree | — | see §4 for hits |

Install root: `/Users/joaorosa/.local/renode/Renode.app` (contains `platforms/`, `scripts/`, `tests/`,
`Lib/`, `Infrastructure.dll`, `Renode.dll`).

## 2. Pin table

| Item | Pin value | Status | Evidence |
|---|---|---|---|
| Renode version | `v1.17.1`, tag `v1.17.1`, commit `e91f8232b77f0b73d8f0804da6d2b231be4af046` | **Verified locally** | `renode --version` printed `Renode v1.17.1`, build `1.17.1+20261123gite91f8232b`, runtime `.NET 10.0.14`; `Renode.deps.json` lists `Renode/1.17.1` for `osx-arm64`. The commit hash in the build string (`e91f8232b`) matches the pinned commit prefix. |
| Renode install path | `/Users/joaorosa/.local/renode/Renode.app` | **Verified present** | directory listing; contains `platforms/cpus/kendryte_k210.repl` and both `.resc` scripts |
| macOS arm64 portable DMG sha256 | `4582bf2e2e7b9e413559dac9c87839cd4067c7da37890765011c692e44561e60` | **Verified** | recomputed with `shasum -a 256` on `~/.hermes/cache/scratch/renode/renode-1.17.1.osx-arm64-portable.dmg` (the download kept in scratch; the installed copy was extracted from it). Also matches the GitHub release page asset digest. |
| xPack GCC 15.2.0-1 darwin-arm64 tarball sha256 | `6588e8351455fad8aca37551f0e5a5543f3346bfa9a837cf03cbd3bdd4989f8f` | **Verified** | recomputed with `shasum -a 256` on `~/.hermes/cache/scratch/xpack/xpack-riscv-none-elf-gcc-15.2.0-1-darwin-arm64.tar.gz`; matches the release-page digest. |
| xPack GCC install path | `/Users/joaorosa/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1` | **Verified present** | directory listing (`bin`, `lib`, `include`, `riscv-none-elf`, …) |
| Compiler version (installed) | `riscv-none-elf-gcc (xPack GNU RISC-V Embedded GCC arm64) 15.2.0` | **Verified by execution** | `--version` output above; this confirms the 15.2.0 major/minor, not the xPack package revision `15.2.0-1` nor the tarball hash. |
| Kendryte standalone SDK revision | `02576ba67e8797444f3ee3f34c625b5ed048e707` | **Fetched and verified** | downloaded from `https://github.com/kendryte/kendryte-standalone-sdk/archive/02576ba67e8797444f3ee3f34c625b5ed048e707.tar.gz`, archive sha256 `19f9fd629a1649a35372541f8517cacb4be8dbee94eacd212856196c2af29562`, extracted to `/Users/joaorosa/.local/src/k210/kendryte-standalone-sdk-02576ba67e8797444f3ee3f34c625b5ed048e707`. |
| K210 datasheet (plan §14 URL) | `https://kendryte-download.canaan-creative.com/developer/k210/HDK/kendryte_K210_datasheet_en.pdf` | **Not available** | the host does not resolve from this machine (curl: could not resolve host); the datasheet was not read. |
| Renode platform file from plan §14 (master) | `https://raw.githubusercontent.com/renode/renode/master/platforms/cpus/kendryte_k210.repl` | **Not fetched — unverified** | WP0 download restriction; the local 1.17.1 copy was used instead. Whether master differs from tag `v1.17.1` was not checked. |

## 3. Exactly what the K210 platform file declares

Source: `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/platforms/cpus/kendryte_k210.repl`
(read in full, 34 lines).

Memory:

- Lines 1–5: `rom: Memory.MappedMemory` with `sysbus 0x80000000;` and `sysbus 0x0`, and
  `size: 0x2000000` (32 MiB). One generic mapped region, mirrored at two base addresses.
  No flash, no SRAM sub-regions, no aliases are declared.

CPUs (two harts):

- Lines 7–11: `cpu1: CPU.RiscV64 @ sysbus`, `cpuType: "rv64imacfd_zicsr_zifencei"`,
  `privilegedArchitecture: PrivilegedArchitecture.Priv1_10`, `timeProvider: clint`, `hartId: 0`.
- Lines 13–17: `cpu2: CPU.RiscV64 @ sysbus`, `cpuType: "rv64imafdc_zicsr_zifencei"`,
  `privilegedArchitecture: PrivilegedArchitecture.Priv1_10`, `timeProvider: clint`, `hartId: 1`.
  Both harts use the same privilege level and the same CLINT as time provider.

Peripherals (exactly three):

- Line 19–20: `uart: UART.SiFive_UART @ sysbus 0x38000000`, with `-> plic@33` (interrupt 33 on the PLIC).
- Lines 22–26: `clint: IRQControllers.CoreLevelInterruptor @ sysbus 0x02000000`,
  `[0,1] -> cpu1@[3,7]`, `[2,3] -> cpu2@[3,7]`, `frequency: 62000000`, `numberOfTargets: 2`.
- Lines 28–32: `plic: IRQControllers.PlatformLevelInterruptController @ sysbus 0x0C000000`,
  `[0,1] -> cpu1@[11,9]`, `[2,3] -> cpu2@[11,9]`,
  `numberOfSources: 65`, `numberOfContexts: 4`.

That is the complete peripheral list: one UART, one CLINT, one PLIC, plus the generic ROM region.
There is no GPIO, FPIOA, SPI, flash, DMA, SHA, AES, SysController, SD, LCD, camera, touch, PMU,
I2C, I2S, KPU, FFT or APU instantiation in the file.

## 4. Searches performed for K210 peripheral models

Read-only searches under `/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS`:

- File-name matches for `*kendryte*` / `*k210*`: three files, all Renode K210 scripts/platform:
  `platforms/cpus/kendryte_k210.repl`, `scripts/single-node/kendryte_k210.resc`,
  `scripts/complex/coverage/kendryte_k210_coverage.resc`.
- File-name matches for `*sha*`: six hits, none a Renode peripheral model —
  `Lib/sha.py` is the Python standard-library deprecated `sha` shim
  (`from hashlib import sha1 as sha`, 15 lines), plus multiprocessing/licenses/Wireshark DLL files.
- File-name matches for `*aes*`: one hit, `licenses/aesir-license` (an unrelated third-party license).
- File-name matches for `*fpioa*` / `*sysctl*` / `*clint*` / `*plic*`: none (the `plic` hit was an
  unrelated Python email module path).
- Content search of `platforms/` for `fpioa|sysctl|sha256|aes_dma`: hits only in
  `platforms/cpus/vexpress.repl` and `platforms/cpus/versatile.repl`, unrelated to K210.
- Peripheral-model sources: `find . -name "*.cs"` returns 21 files, all unit-test peripherals,
  bus-isolation samples, seL4 extensions or an ad-hoc compiler test. **None is a K210 model.**
  Therefore the bundle ships no peripheral model sources; models are compiled into
  `Infrastructure.dll` / `Renode.dll`.

Consequence: absence of a model *file* is not proof that no compiled model type exists. The file-level
searches above are conclusive for "no model source or K210-specific model file in the install"; they
are not conclusive for "no compiled peripheral class anywhere in the assemblies". The gap matrix marks
those cases accordingly rather than asserting absence of every built-in type.

## 5. Unverified items (do not treat as established)

1. K210 datasheet contents — fetch blocked; the plan's own summary (plan §14) says two RV64IMAFDC
   cores, 8 MiB SRAM, CLINT, PLIC, AES and SHA-256, but that summary is plan text, not the datasheet.
2. (Resolved) Kendryte standalone SDK revision `02576ba67e8797444f3ee3f34c625b5ed048e707` - fetched and extracted. SDK headers and drivers consulted across WP1-WP5: `platform.h`, `plic.h`, `clint.h`, `uarths.h`, `sysctl.h/c`, `sha256.h/c`, `aes.h/c`, `fpioa.h/c`, `gpiohs.h/c`, `gpio.h/c`, `rtc.h/c`, `wdt.h/c`, `timer.h/c`, `uart.h/c`, `dmac.h/c`, `spi.h/c`. Krux firmware references consulted read-only: `moduhashlib_maixpy.c` (`sha256_quick_init`, `sha256_update_length`), `moducryptolib_maix.c` (AES ECB/CBC/GCM and 4-byte KEF tag in `gcm_out_tag[3]`), `maixpy_main.c`, `w25qxx.h/c`, and `Kboot/src/bootloader_{lo,hi}/main.c` (`BOOTHI_SRAM_ADDR = 0x805E0000`, `0x4000`/`0x5000` config sectors, `MAGIC_ID 0x5AA5D0C0`, Slot A `0x00080000` / Slot B `0x00390000`). All 15 custom C# models under `emulator/renode/peripherals/` (`K210Sysctl`, `K210Sha256`, `K210Aes`, `K210Fpioa`, `K210Gpiohs`, `K210Gpio`, `K210Rtc`, `K210Wdt`, `K210Timer`, `K210Uart`, `K210Dmac`, `K210Spi`, `K210W25qxxFlash`, `K210SdCard`, `K210Lcd`) and platform files (`k210_soc.repl`, `k210_amigo.repl`) derive from these pinned sources.
3. (Resolved) macOS arm64 portable DMG sha256 — recomputed and matched.
4. (Resolved) xPack GCC 15.2.0-1 tarball sha256 — recomputed and matched.
5. `master` version of `kendryte_k210.repl` vs tag `v1.17.1` — not compared; the local file is the
   pinned-version artefact.

## 6. Re-verification commands (read-only)

```sh
/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/renode --version
/Users/joaorosa/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-gcc --version
sed -n '1,40p' /Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/platforms/cpus/kendryte_k210.repl
sha256sum /path/to/Renode-*-arm64.dmg /path/to/xpack-riscv-none-elf-gcc-15.2.0-1-*tar.gz
```
