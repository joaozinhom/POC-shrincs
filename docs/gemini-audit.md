# Relatório de auditoria: emulador K210 e coerência da documentação

Data: 2026-12-14
Escopo: revisão da árvore atual de trabalho (`docs/*`, `emulator/*`, `simulator/*`, `src/*`, `tests/*`, `tools/*`, `README.md`, `pyproject.toml`, `.gitignore`), comparada contra o Renode 1.17.1 instalado localmente e o `kendryte-standalone-sdk` fixado (`02576ba67e8797444f3ee3f34c625b5ed048e707`).
Prioridade: emulador full-system do K210 (`emulator/` e `docs/k210-emulator-plan.md`).

> Nota de limite: nenhum comando `git` foi executado nesta auditoria. A verificação do diff ainda não commitado depende do envio de `git status` e `git diff` (ou autorização explícita). Nenhuma medição aqui representa ciclos reais, latência ou validação em hardware físico K210.

---

## 1. Resumo executivo

A base do WP0 do emulador K210 já compila um ELF bare-metal RV64 e imprime `K210 WP0 OK` via Renode 1.17.1 headless. Porém, os testes de determinismo, trace e snapshot do WP0 ainda não provam os critérios definidos em `docs/k210-emulator-plan.md` (§8 e §10), porque os scripts `.resc` usam espera de relógio real (`time.sleep`), salvam o snapshot somente depois que o programa já entrou em loop infinito e pré-habilitam o TX da UART pelo lado do host.

Além disso, a comparação da plataforma padrão do Renode (`kendryte_k210.repl`) contra o SDK fixado expõe divergências estruturais (mapa de memória, alias não cacheado em `0x40000000`, frequência do CLINT e blocos exigidos pelo Krux/MaixPy como WDT, RTC, GPIOHS e SPI3) que precisam ser resolvidas logo na entrada do WP1.

Na documentação e no restante do repositório, há contradições diretas entre `emulator/docs/sources-pin.md` e `emulator/docs/gap-matrix.md`, três pins diferentes da especificação upstream do SHRINCS sem reconciliação, textos desatualizados afirmando que nada foi implementado e um bug real no simulador Python que faz toda opção `--device` cair silenciosamente em `AMIGO`.

---

## 2. Prioridade 1: problemas no emulador K210 (`emulator/`)

### 2.1 `time.sleep(...)` quebra o determinismo e contradiz o log de tempo virtual
- Onde: `emulator/renode/scripts/k210_wp0.resc:9`, `emulator/renode/scripts/k210_wp0_trace.resc:10`, `emulator/renode/scripts/k210_wp0_snapshot.resc:9,15`, `emulator/tests/run_wp0.sh:33`.
- Problema: `run_wp0.sh` anuncia `(2 s each, virtual time)`, mas os scripts pausam com `python "import time; time.sleep(...)"`, que dorme em tempo real do host. O arquivo `emulator/tests/out/snapshot_result.txt:32-33` confirma o desvio (`Current virtual time: 00:00:02.196800000` para `Current real time: 00:00:02.196740600`).
- Efeito: como `emulator/tests/bare-metal/main.c:24-26` termina em `for (;;) { __asm__ volatile ("j ."); }`, 1 segundo de parede gerou **1.879.071 linhas** em `emulator/tests/out/wp0_trace.tr`, quase todas ruído do loop `j .`, com tamanho variável conforme a carga da CPU do host.

### 2.2 Os gates de determinismo e snapshot (plano §8.2) não são realmente testados
- Onde: `emulator/tests/run_wp0.sh:37-46,60-65`, `emulator/renode/scripts/k210_wp0_snapshot.resc:8-15`.
- Problema:
  1. A comparação entre `run1.txt` e `run2.txt` só faz `diff` da linha `K210 WP0 OK`. Não compara traces de instrução nem estado final dos registradores/memória.
  2. O snapshot é salvo após `main()` já ter terminado de imprimir e entrado no loop `j .`. O teste só verifica a presença das strings `Machine resumed` e `Current virtual time`. Isso não valida retomada no meio de uma operação nem igualdade do sufixo de trace em duas execuções a partir do mesmo snapshot (requisitos explícitos de `docs/k210-emulator-plan.md` §8.2).

### 2.3 Script do host mascara a inicialização da UART feita pelo guest
- Onde: `emulator/renode/scripts/k210_wp0.resc:6`, `k210_wp0_trace.resc:6`, `k210_wp0_snapshot.resc:6` vs `emulator/tests/bare-metal/main.c:18`.
- Problema: os três `.resc` executam `uart WriteDoubleWord 0x8 0x1` antes de `start`, repetindo o que `main.c` já faz em `*(volatile uint32_t *)(UART_BASE + UART_TX_CTRL) = 0x1u;`. Se a escrita do guest falhar, o teste continua passando.

### 2.4 Verificações frágeis e caminhos fixos no harness
- Onde: `emulator/tests/run_wp0.sh:9,21,56`.
- Problemas:
  - `grep -c '0x8000004A' "$TRACE"` depende de um PC mágico do compilador atual e nem faz `assert` de que a contagem vale 12 (apenas imprime). Qualquer mudança em `main.c` ou flags de compilação desloca esse endereço.
  - `RENODE=/Users/joaorosa/.local/renode/...` é fixo sem fallback via variável de ambiente (`${RENODE:-...}`), ao contrário do `CROSS_PREFIX ?=` em `emulator/tests/bare-metal/Makefile:1`.
  - Uso de `timeout 60` assume GNU coreutils no `PATH` (inexistente no macOS padrão fora de Nix/Homebrew).

### 2.5 Lacunas no bootstrap bare-metal e linker para o WP1
- `emulator/tests/bare-metal/start.S:11-21`:
  - Não zera `.bss` antes de chamar `main` (funciona hoje apenas porque a RAM nova do Renode nasce zerada).
  - Não configura `mtvec`, `gp`, `mstatus`/`mie` nem `mstatus.FS`, apesar de `Makefile:10` compilar com `-march=rv64gc -mabi=lp64d` (qualquer instrução de ponto flutuante emitida pelo compilador geraria trap de instrução ilegal sem handler).
  - Hart 1 (`cpu2`) fica em busy-spin `1: j 1b` em vez de `wfi`, consumindo ciclos de emulação à toa.
- `emulator/tests/bare-metal/main.c:8-11`: não consulta o bit 31 (`full`) de `UARTHS_TXDATA` antes de escrever (já registrado em `sources-pin.md:106` como pendência de WP1).
- `emulator/tests/bare-metal/link.ld:4-25`: não define blocos `MEMORY` com os limites reais do K210 (6 MiB em `0x80000000`) nem símbolos `_bss_start`/`_bss_end`.

### 2.6 Divergências críticas entre `kendryte_k210.repl` (Renode 1.17.1) e o SDK fixado
Verificadas diretamente em `lib/bsp/include/platform.h`, `lib/drivers/include/clint.h` e `lib/drivers/include/plic.h` do SDK `02576ba6...`:

| Item | Stock Renode 1.17.1 (`kendryte_k210.repl`) | SDK K210 (`02576ba6...`) | Impacto no Krux / MaixPy |
|---|---|---|---|
| SRAM e aliases | 1 bloco `rom` de 32 MiB em `0x80000000` e `0x0` | 6 MiB cacheado em `0x80000000` (alias não cacheado `0x40000000`), 2 MiB AI em `0x80600000` (alias `0x40600000`), Boot ROM 128 KiB em `0x88000000`; `0x0` não é SRAM | Mapear `0x0` esconde dereferência de ponteiro nulo; ausência do alias `0x40000000` quebra buffers DMA/uncached do SDK e MaixPy |
| Frequência CLINT | `62000000` (62 MHz) | `CLINT_CLOCK_DIV = 50` (CPU / 50; ex.: 8 MHz a 400 MHz) | Timers e ticks virtuais do FreeRTOS/SDK ficam com escala incorreta |
| ISA dos harts | `cpu1`: `rv64imacfd_zicsr_zifencei`; `cpu2`: `rv64imafdc_zicsr_zifencei` | Dois núcleos RV64IMAFDC | Canonizar em `.repl` próprio no WP1 |
| Periféricos ausentes na matriz/plano | Apenas `UARTHS` (`0x38000000`, PLIC 33), `CLINT` (`0x02000000`), `PLIC` (`0x0C000000`, 65 fontes) | Também existem `WDT0/1` (`0x50400000`/`0x50410000`, IRQs 21-22), `RTC` (`0x50460000`, IRQ 20), `GPIOHS` (`0x38001000`, IRQs 34-65), `GPIO` (`0x50200000`, IRQ 23), `UART1/2/3` (`0x50210000..0x50230000`), `TIMER0/1/2` (`0x502D0000..0x502F0000`), `OTP` (`0x50420000`), `SPI0/1/3` (`0x52000000`/`0x53000000`/`0x54000000`) | `WDT0/1` (usado pelo watchdog do Krux), `RTC` (inicializado no `maixpy_main`), `GPIOHS` e `SPI3` (flash) faltam em `docs/k210-emulator-plan.md` §6 e `emulator/docs/gap-matrix.md` |

### 2.7 Proteção de artefatos no `.gitignore`
- `.gitignore:11-13` ignora `build/` e `emulator/tests/out/`, mas não ignora `emulator/artifacts/` (previsto em `docs/k210-emulator-plan.md:391`) nem extensões `*.save` e `*.tr`. Como traces e snapshots futuros podem conter material de teste/chaves (plano §8.2), vale endurecer o `.gitignore`.

---

## 3. Melhorias recomendadas para fechar WP0 e iniciar WP1

### Curto prazo (fechar WP0 com honestidade)
1. **Trocar `time.sleep` por execução determinística em tempo virtual:**
   - Usar `machine SetSerialExecution True` e `emulation RunFor "00:00:00.01"` (ou parada controlada via `wfi`/watchpoint/símbolo) nos `.resc` do WP0.
   - Comparar o trace inteiro (ou hash SHA-256 do trace) entre `run1` e `run2`, não apenas a string da UART.
2. **Testar snapshot no meio de uma operação:**
   - Fazer o binário bare-metal emitir duas fases separadas (ou um cálculo determinístico em etapas com marcadores UART), salvar o snapshot entre as fases, restaurar duas vezes e validar com `diff` que a saída restante e o sufixo do trace são idênticos.
3. **Remover `uart WriteDoubleWord 0x8 0x1` dos `.resc`:** deixar o próprio código em `main.c` habilitar `TX_CTRL` e comprovar o acesso MMIO do guest.
4. **Eliminar o PC hardcoded `0x8000004A` e melhorar portabilidade do `run_wp0.sh`:**
   - Permitir `RENODE="${RENODE:-/Users/joaorosa/.local/renode/Renode.app/Contents/MacOS/renode}"`.
   - Verificar as 12 escritas na UART via símbolo/endereço extraído do ELF (`objdump`) ou log de acesso MMIO na `uart`, falhando se o total for diferente de 12.
   - Gerar manifesto JSON mínimo do WP0 (versão Renode, versão GCC, SHA-256 do `k210_wp0.elf`, hash do trace), alinhado ao plano §8.1 e §9.4.
5. **Adicionar `emulator/README.md` e proteger `emulator/artifacts/`, `*.tr`, `*.save` no `.gitignore`.**

### Próximo passo (entrada do WP1)
6. **Criar `emulator/renode/platforms/k210_soc.repl` próprio (sem depender da demo Linux do Renode):**
   - Mapear SRAM geral 6 MiB (`0x80000000`) com alias uncached em `0x40000000`, AI SRAM 2 MiB (`0x80600000`) com alias em `0x40600000`, Boot ROM 128 KiB (`0x88000000`), removendo o mapeamento em `0x0`.
   - Ajustar frequência do CLINT para refletir `CLINT_CLOCK_DIV = 50` (documentando a frequência de CPU configurada).
   - Canonizar `cpuType` dos dois harts e habilitar falha em acessos MMIO não mapeados no modo estrito de teste (plano §5).
7. **Endurecer o runtime bare-metal de testes (`start.S`, `link.ld`, `main.c`):**
   - Zerar `.bss`, instalar handler básico em `mtvec` (reportando `mcause`/`mepc` na UART em caso de trap), configurar `mstatus.FS` se mantiver `lp64d`, usar `wfi` no hart 1 e testar polling do bit `full` de `UARTHS_TXDATA`.
   - Adicionar testes WP1 separados para: acessos em `0x0` (deve gerar fault), coerência do alias `0x40000000`/`0x80000000`, IPI entre hart 0 e hart 1 via CLINT, interrupção de timer no CLINT e interrupção externa via PLIC.
8. **Preparar WP2 com inventário completo:** incluir `WDT0/1`, `RTC`, `GPIOHS` vs `GPIO`, `UART1..3`, `TIMER0..2`, `OTP` e `SPI0/1/3` na matriz de lacunas antes de tentar carregar o ELF do MaixPy.

---

## 4. Auditoria de coerência da documentação (`docs/*` e `emulator/docs/*`)

### 4.1 Contradições internas nos docs do emulador
- `emulator/docs/sources-pin.md`:
  - Linhas 37 e 106 dizem que o `kendryte-standalone-sdk` `02576ba6...` foi baixado, verificado por SHA-256 e consultado.
  - Linhas 41-43 ainda dizem *"Until that revision is fetched and read, no SDK-derived claim ... appears in the gap matrix."*
  - Linha 121 ainda diz *"No git commands, installs or downloads were run for WP0; the only network attempt was the blocked datasheet fetch"*, contradizendo a linha 37.
- `emulator/docs/gap-matrix.md`:
  - Linhas 73-76, 92 e 131-133 continuam tratando o SDK como não lido e o WP0 como não executado, apesar de `sources-pin.md:106` já ter conferido os endereços no SDK e de `run_wp0.sh` já ter sido escrito e rodado (os arquivos em `emulator/tests/out/` existem).
  - Faltam linhas para `WDT0/1`, `RTC`, `OTP`, separação `GPIOHS`/`GPIO`, `UART1..3` e `SPI0/1/3`.
- `docs/k210-emulator-plan.md:3`:
  - Ainda marca *"Status: proposta para discussão. Nenhuma implementação, instalação, build, boot ou flash foi executada"*, embora Renode 1.17.1, xPack GCC 15.2.0-1 e o SDK já estejam instalados e o WP0 bare-metal já tenha sido compilado e rodado.

### 4.2 Três pins diferentes da especificação SHRINCS sem reconciliação
- `docs/implementation-plan.md:65-67`, `README.md:64` e `tools/verify_shrincs.py:13`: pin padrão antigo (2026-12-10), `impl/shrincs.py` SHA-256 `ce8ea399...` (71.563 bytes).
- `docs/implementation-plan.md:71-73`: re-fetch posterior com `impl/shrincs.py` SHA-256 `37fd6d8a...` (74.789 bytes).
- `docs/shrincs-source-audit.md:20-26`: baseline proposto no commit `f6ec72bce4835a4b881a759c464c34c1aeb6d7a8` (2026-12-07), `impl/shrincs.py` SHA-256 `b633a58f...` (71.077 bytes).
- Ação recomendada: registrar uma decisão única de pin (ou tabela central de status) e cruzar links entre `docs/implementation-plan.md`, `docs/shrincs-source-audit.md`, `docs/k210-emulator-plan.md` e `README.md`.

### 4.3 Documentação desatualizada frente ao código atual
- `src/README.md:3-22` afirma que não há código implementado e descreve `src/krux_poc/`, mas o repositório já contém `src/shrincs_poc/` (7 arquivos Python) e `src/shrincs_core/` (`primitives.c`, `primitives.h`).
- `docs/shrincs-source-audit.md:56` ainda diz que o POC não tem código SHRINCS (desatualizado após `src/shrincs_core/primitives.c`).
- `docs/implementation-plan.md:128` diz que os testes cobrem apenas o adaptador CLI (`tests/test_verify_cli.py`), omitindo `tests/test_simulator_ui.py` e `tests/test_native_core.py`.
- `README.md` não menciona `emulator/`, `src/shrincs_core/`, `docs/k210-emulator-plan.md` nem `docs/shrincs-source-audit.md`.

### 4.4 Divergência da árvore de menus entre docs e simulador Python
- `docs/implementation-plan.md:19-43` e `README.md:18-34` afirmam que `PSBT` foi removido e que `Home` contém `Public key` e `Verify signature`.
- O código testado em `tests/test_simulator_ui.py:11-42` mantém `PSBT` em `SIGN_LABELS`, mantém `Extended Public Key`, `Wallet` e `Address` em `HOME_LABELS`, e inclui `UI preview (no key)` em `LOGIN_LABELS`.

---

## 5. Achados secundários fora do emulador K210

1. **Bug de seleção de placa no simulador Python (`simulator/launch.py:41-42` e `src/shrincs_poc/simulator.py:217-218`):**
   - O código constrói `device_key = "maixpy_" + args.device.replace("-", "_")` e busca `getattr(devices, device_key.upper(), devices.AMIGO)`.
   - Porém, em `../krux/simulator/kruxsim/devices.py:25-34`, as constantes se chamam `AMIGO`, `M5STICKV`, `DOCK`, `CUBE`, `WONDER_K`, `EMBEDFIRE` (sem prefixo `MAIXPY_`, e `EMBEDFIRE` sem underscore).
   - Resultado: toda execução com `--device m5stickv`, `--device dock`, `--device embed-fire` etc. falha no `getattr` e cai silenciosamente em `devices.AMIGO`. Além disso, `simulator/launch.py:26` aceita `"pc"`, enquanto `src/shrincs_poc/simulator.py:213` não inclui `"pc"`.
2. **Conflito de dependências OpenCV em `pyproject.toml:12-15`:**
   - Estão declarados simultaneamente `opencv-python-headless>=4.13.0.92,<5` e `opencv-python>=5.1`. Ambos instalam no mesmo namespace `cv2`, gerando sobrescrita não determinística. Deve permanecer apenas um deles (preferencialmente `opencv-python-headless`).
3. **Limpeza de buffers em `src/shrincs_core/primitives.c:71-78`:**
   - Os `memset(..., 0, ...)` imediatamente antes de `return` podem ser removidos por otimização de dead-store em `-O2`. Quando funções com segredos forem adicionadas ao núcleo C, usar uma rotina resistente à otimização (por exemplo `volatile` pointer loop ou `explicit_bzero` quando disponível).
4. **Código morto em `tools/verify_shrincs.py:75`:**
   - `if indicator > 254:` nunca executa porque `indicator` é um byte (`0..255`) e o caso `indicator == 255` já retornou na linha 74.

---

## 6. Revisão do diff não commitado

**Pendente:** nenhum comando `git` foi executado. Assim que `git status` e `git diff` forem fornecidos (ou autorizados), esta seção deve registrar quais arquivos desta auditoria fazem parte do diff pendente e se algum item novo aparece fora da árvore já inspecionada.

---

## 7. Atualização pós-implementação (2026-12-14)

Os itens de WP0, WP1 (fundação de SoC), a fatia inicial de `SHA-256` em hardware e os achados secundários listados nas seções 2 a 5 foram implementados e verificados:

- **WP0 fechado (`emulator/tests/run_wp0.sh`):** remoção de `time.sleep` e do bypass de TX UART no host, `SetSerialExecution True`, build antes do teste de override de `RENODE`, derivação do PC da UART em caixa alta via `objdump`, teste de trap `mtvec`, inicialização de `mstatus.FS`/`mie`/`mip` em `start.S`, snapshot no meio da execução com comparação de SHA-256 dos sufixos de trace pós-restore, manifesto JSON (`wp0_manifest.json`) e endurecimento de `.gitignore` (`emulator/artifacts/`, `*.save`, `*.tr`).
- **WP1 implementado (`emulator/tests/run_wp1.sh`):** plataforma própria `emulator/renode/platforms/k210_soc.repl` (6 MiB SRAM `0x80000000`/`0x40000000`, 2 MiB AI SRAM `0x80600000`/`0x40600000`, Boot ROM 128 KiB `0x88000000`, `0x0` não mapeado, CLINT 8 MHz), periférico C# `emulator/renode/peripherals/K210Sysctl.cs` (`0x50440000`) e suíte bare-metal estrita (`ThrowException`) validando fault em `0x0`, coerência de aliases, IPI entre dois harts, timer CLINT e sequências PLL/clock/reset do SYSCTL.
- **Fatia inicial WP3 SHA-256 + SHRINCS RV64 (`emulator/tests/run_sha256.sh`):** periférico C# `emulator/renode/peripherals/K210Sha256.cs` (`0x502C0000`) com compressão FIPS 180-4 pura sobre `sha_data_in1` (sem atalho de biblioteca criptográfica do host), integrado ao reset/clock bit 26 do `K210Sysctl`, validado contra KATs FIPS 180-4, `sha256_quick_init`, `sha256_update_length`, isolamento de reset e `src/shrincs_core/primitives.c` (`shrincs_f`) compilado para RV64. Contagens `minstret` e MMIO ficam registradas separadamente no manifesto `sha256_manifest.json` como métricas do modelo, não tempo real de hardware.
- **Achados secundários e docs:** conflito OpenCV removido em `pyproject.toml`/`uv.lock`, bug de seleção `--device` corrigido em `simulator/launch.py` e `src/shrincs_poc/simulator.py`, `PSBT` removido de `SIGN_LABELS`, `shrincs_zero()` volátil adicionado em `primitives.c`, `emulator/README.md` criado, `README.md`, `docs/k210-emulator-plan.md`, `emulator/docs/gap-matrix.md` e `emulator/docs/sources-pin.md` sincronizados, e guardrails de emulador adicionados em `tests/test_emulator_assets.py`.
- **Próximos passos abertos (WP2 a WP6):** RISC-V ACT (fechamento formal de WP1), periféricos de boot do `maixpy_main()` (`FPIOA`, `SPI3` + flash W25QXX, `DMAC`, `RTC`, `WDT0/1`, `GPIOHS`/`GPIO`, `UART1..3`, `TIMER0..2`), `AES` + SD + LCD/entrada (WP3), Kboot A/B (WP4) e calibração em K210 físico com `mcycle` (WP6).

---

## 8. Atualização WP2 a WP6, testes estilo Krux e usabilidade (2026-12-14)

- **WP2 concluído (`emulator/tests/run_wp2.sh`):** adicionados 10 periféricos C# (`K210Fpioa`, `K210Gpiohs`, `K210Gpio`, `K210Rtc`, `K210Wdt`, `K210Timer`, `K210Uart`, `K210Dmac`, `K210Spi`, `K210W25qxxFlash`) ligados em `k210_soc.repl` e na camada de placa `k210_amigo.repl`, validados em execução estrita (`ThrowException`).
- **WP3 concluído (`emulator/tests/run_wp3.sh`):** adicionados `K210Aes.cs` (C# puro FIPS 197 AES-128/192/256 ECB/CBC + SP 800-38D GCM/GHASH e tag KEF de 4 bytes em `gcm_out_tag[3]`, sem atalho criptográfico do host), `K210SdCard.cs` (SPI1 CS0 SDHC) e `K210Lcd.cs` (SPI0 CS0 320x480 RGB565 + GPIOHS DCX pino 2).
- **WP4 concluído (`emulator/tests/run_wp4.sh`):** carregador stage1 no formato Kboot em `BOOTHI_SRAM_ADDR = 0x805E0000`, setores de configuração `0x4000`/`0x5000`, `MAGIC_ID 0x5AA5D0CD`, Slot A (`0x00080000`), Slot B (`0x00390000`) e verificação via `K210Sha256`, testado nos cenários de boot saudável (Slot A), fallback por corrupção de 1 byte (Slot B) e parada segura quando ambos os slots estão corrompidos.
- **WP5 e ferramental WP6 concluídos (`emulator/tests/run_wp5.sh`, `emulator/benchmarks/calibrate.py`, `hw_probe.c`):** benchmarks RV64 SHRINCS (`F_102B`, `H_118B`, `T32_598B`, `T35_646B` em `hw_init`, `hw_quick` e `sw_sha256`) idênticos em duas execuções independentes, schemas JSON e trava explícita `uncalibrated_no_hardware_data` (`timing_claim_allowed = false`) até haver captura física `mcycle` em K210 real.
- **Testes unitários e usabilidade:** 109 testes `pytest` (incluindo `test_shrincs_poc_pages.py`, `test_emulator_calibration.py`, expansão de `test_emulator_assets.py` e `test_native_core.py`), `pyproject.toml` validado com `uv lock --check` e comandos completos no Poe (`emulator-wp0`..`wp5`, `emulator-sha256`, `emulator-calibrate-check`, `emulator-all`, `test-unit`, `test-emulator-guardrails`, `check-all`), além do guia de rebase em `docs/gitcommits.md`.
- **Pendências reais remanescentes:** RISC-V ACT (WP1 formal), `I2C`/touch/`PMU` para firmware MaixPy/Krux completo sem modificações, boot de imagem Docker completa do Krux e medição `mcycle` em hardware físico K210 (WP6).
