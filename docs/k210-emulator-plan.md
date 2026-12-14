# Plano separado: emulador K210 para Krux e SHRINCS

Status: em implementação incremental avançada (WP0 a WP5 e ferramental WP6 implementados e passando em Renode 1.17.1). Renode 1.17.1, toolchain xPack GCC 15.2.0-1 e SDK Kendryte standalone revisão `02576ba` estão instalados e fixados. Concluídos e validados em 7 suítes automatizadas (`poe emulator-all`): WP0 (UART bare-metal, trap `mtvec`, trace determinístico, snapshot no meio da execução com diff SHA-256 de sufixo, manifesto JSON), WP1 (`k210_soc.repl`, `K210Sysctl.cs`, fault em `0x0`, aliases SRAM/AI SRAM, IPI entre 2 harts, timer CLINT 8 MHz), WP2 (`FPIOA`, `GPIOHS`, `GPIO`, `RTC`, `WDT0/1`, `TIMER0/1/2`, `UART1..3`, `DMAC`, `SPI0/1/3`, flash `W25Q128` 16 MiB), WP3 (`K210Sha256.cs` e `K210Aes.cs` em C# puro sem atalho criptográfico do host, `K210SdCard.cs` SPI1, `K210Lcd.cs` 320x480 RGB565 SPI0 na placa `k210_amigo.repl`), WP4 (carregador stage1 no formato Kboot em `0x805E0000` com setores `0x4000`/`0x5000`, `MAGIC_ID 0x5AA5D0CD`, Slot A/B e verificação SHA-256 em hardware, testando boot saudável, fallback por corrupção de 1 byte e parada segura), WP5 (harness RV64 SHRINCS reproduzível para `F_102B`, `H_118B`, `T32_598B`, `T35_646B` em `hw_init`, `hw_quick` e `sw_sha256` com manifestos idênticos entre duas execuções) e WP6 (schemas JSON, `hw_probe.c` e `calibrate.py` com trava `uncalibrated_no_hardware_data`). Ainda pendentes: RISC-V ACT (certificação formal WP1), `I2C`/touch/`PMU` para firmware MaixPy/Krux completo sem modificações, build/boot de imagem Docker do Krux e medições `mcycle` em placa física K210 para fechar a calibração WP6. Nenhum build de firmware completo, flash ou execução em hardware físico aconteceu.

## 1. Objetivo

Construir um emulador de sistema do Kendryte K210 que execute o firmware real do Krux/MaixPy, e não uma reimplementação Python da interface. O emulador deve permitir:

- executar instruções RV64 e observar seus bytes, registradores e efeitos em memória;
- executar os dois harts, interrupções, timers e acessos MMIO;
- substituir gradualmente os atalhos do modelo K210 existente pelos blocos necessários ao Krux;
- carregar primeiro um ELF e, no estágio final, uma imagem de firmware sem modificações;
- produzir traces, contagens, snapshots e benchmarks reproduzíveis;
- reduzir a necessidade de flash a cada experimento, sem eliminar a validação ocasional em hardware.

O resultado útil para o Krux deve ser separado em duas metas:

1. K210 para Krux: cobre os blocos efetivamente usados pelo boot, MaixPy, Krux e pelas placas suportadas.
2. K210 SoC completo: também cobre KPU, FFT, DVP, I2S, APU e demais blocos não necessários ao caminho atual do Krux.

K210 para Krux não deve ser anunciado como emulação completa do chip.

## 2. O que temos hoje e o que falta

O diretório `simulator/` atual usa CPython, pygame e mocks do `kruxsim`. Ele é útil para UI e fluxos de páginas, mas não executa o conjunto de instruções do K210, não modela boot nativo e não valida o comportamento dos periféricos.

Os testes atuais do POC também não estabelecem, sozinhos:

- correção completa do SHRINCS;
- execução do binding MicroPython;
- comportamento do acelerador SHA do K210;
- temporização, consumo de RAM ou throughput no dispositivo.

Esses componentes continuam úteis como camada rápida de desenvolvimento. O emulador será uma segunda camada, mais fiel e mais lenta.

## 3. Decisão técnica recomendada: estender o Renode

Não recomendo começar um emulador do zero antes de aproveitar o que já existe.

O Renode já possui uma plataforma chamada `kendryte_k210`, com dois CPUs RISC-V de 64 bits, CLINT, PLIC, UART e memória genérica. Ele também oferece recursos que precisamos:

- trace de PC, opcode, PC mais opcode e disassembly;
- rastreamento de acessos à memória e logging de acessos a periféricos;
- contagem de opcodes e profiling;
- GDB, stepping e inspeção de registradores;
- snapshots com `Save` e `Load`;
- testes automatizados com Robot Framework;
- modelos de periféricos em C#, Python ou tags para registradores.

A plataforma K210 existente, porém, é apenas um ponto de partida. O arquivo `platforms/cpus/kendryte_k210.repl` consultado em 2026-12-14 descreve:

- dois harts RV64;
- CLINT e PLIC;
- uma UART SiFive;
- uma memória genérica de 32 MiB mapeada em `0x0` e `0x80000000`.

Isso não representa o mapa completo do K210, que possui 8 MiB de SRAM divididos em regiões e aliases. O script de demonstração também é voltado a Linux e usa tags para parte do SYSCTL. Não há, nessa descrição de plataforma, os modelos necessários para SHA, AES, flash SPI, LCD, câmera, touch, SD ou PMU.

A documentação do RTEMS sobre seu BSP K210 confirma o estado funcional dessa base: UART de console, controladora de interrupção e timer. Portanto, o Krux não deve bootar nesse modelo sem trabalho adicional.

Recomendação:

- fixar uma versão exata do Renode;
- manter inicialmente os modelos K210 em um diretório ou plugin do projeto;
- contribuir correções genéricas ao Renode quando estiverem maduras;
- não depender de `master` sem pin;
- registrar a procedência e a licença de qualquer código reutilizado.

## 4. Fidelidade pretendida

### 4.1 Fidelidade funcional e de bytes

O primeiro compromisso é funcional:

- mesma semântica das instruções suportadas;
- mesmos bytes de opcode executados;
- mesmos valores de registradores e memória nos pontos observados;
- mesmos endereços, larguras, valores e ordem dos acessos MMIO;
- mesmos resultados de SHA, AES e demais operações modeladas;
- mesmos traps para operações inválidas ou não implementadas, quando esse comportamento estiver estabelecido.

RISC-V é little-endian. Ainda assim, endianness, acessos não alinhados, aliases de memória e larguras de barramento precisam de testes específicos. Não devemos deduzir esses comportamentos apenas do nome RV64GC.

### 4.2 Tempo e ciclos

O modelo de tempo padrão do Renode usa tempo virtual e uma taxa configurável de instruções por segundo. Isso não reproduz automaticamente o pipeline, caches, stalls, contenção de barramento ou latência dos periféricos do K210.

Por isso, os resultados devem ser classificados:

- exatos dentro do modelo: opcodes, contagem de instruções, estado arquitetural, bytes e sequência de acessos;
- dependentes do modelo: ciclos, latência de periféricos, DMA, caches e contenção;
- somente validáveis em hardware: tempo real, consumo, comportamento elétrico, câmera, display físico, perda de energia e canais laterais.

Um modelo de ciclos pode ser adicionado depois, calibrado contra medições reais e acompanhado de erro medido. Até lá, não publicaremos "segundos no K210" a partir do valor padrão de MIPS do Renode.

### 4.3 O que o emulador não prova

Mesmo um boot perfeito não prova:

- segurança criptográfica;
- resistência a canais laterais;
- qualidade de entropia;
- atomicidade de flash;
- apagamento seguro;
- comportamento elétrico;
- correção de todos os periféricos não exercitados.

## 5. Arquitetura proposta

Separar o SoC dos dispositivos de placa:

```text
ELF ou firmware.bin + configuração da placa + roteiro de entrada
                              |
                       máquina K210 no Renode
             +----------------+----------------+
             |                                 |
       hart 0 / hart 1                  mapa de memória
       RV64IMAFDC, CSRs                 ROM, SRAM, aliases,
       CLINT, PLIC                      flash e janelas MMIO
             |                                 |
             +------------ barramento --------+
                              |
       SYSCTL, UART, GPIO/FPIOA, SPI, SHA, AES, DMA, timers
                              |
                modelos específicos da placa
             LCD, touch, botões, câmera, SD, PMU, áudio
                              |
          traces + snapshots + métricas + framebuffer
```

Regras de arquitetura:

- nenhum mock Python do Krux participa da execução do firmware;
- o acelerador SHA não pode cair silenciosamente para `hashlib` do host;
- acesso a região não modelada deve gerar log e falhar no modo estrito de testes;
- o modo de boot direto por ELF deve ser identificado como bypass de Kboot/ROM;
- somente o boot da imagem completa valida a cadeia Kboot e suas verificações;
- KPU, FFT e demais blocos permanecem em uma matriz explícita de cobertura, mesmo quando fora do caminho do Krux.

## 6. Periféricos por prioridade

P0, necessário para testes bare-metal:

- mapa de memória e aliases (6 MiB SRAM `0x80000000`/`0x40000000`, 2 MiB AI SRAM `0x80600000`/`0x40600000`, Boot ROM `0x88000000`, `0x0` não mapeado);
- UART (`UARTHS` em `0x38000000`, além de `UART1/2/3` em `0x50210000..0x50230000`);
- CLINT (divisor 50 / 8 MHz a 400 MHz), timers (`TIMER0/1/2` em `0x502D0000..0x502F0000`) e IPI;
- PLIC (`0x0C000000`, 65 fontes);
- CSRs e reset dos dois harts;
- SYSCTL (`0x50440000`), clocks e resets necessários ao SDK;
- WDT0/WDT1 (`0x50400000`/`0x50410000`) e RTC (`0x50460000`), inicializados no caminho de boot do MaixPy/Krux.

P1, necessário para MaixPy e Krux:

- `GPIOHS` (`0x38001000`), `GPIO` (`0x50200000`) e `FPIOA` (`0x502B0000`);
- `SPI0` (`0x52000000`), `SPI1` (`0x53000000`), `SPI3` (`0x54000000`) e flash SPI W25QXX;
- `SHA-256` (`0x502C0000`);
- `AES` (`0x50450000`) e `OTP` (`0x50420000`), quando exigidos pelo boot ou pelos testes de KEF;
- `DMAC` (`0x50000000`), inicializado no `maixpy_main`;
- armazenamento SD;
- framebuffer/LCD e entrada da placa escolhida.

P2, necessário para cobertura adicional de placas:

- touch FT6X36, GT911 e CST816;
- câmera e DVP;
- PMU, bateria e botão de power;
- I2C, I2S e demais dispositivos de placa.

P3, fora do caminho crítico atual:

- KPU;
- FFT;
- APU;
- recursos de visão e áudio não usados pelo Krux.

A prioridade pode mudar quando um trace de boot mostrar uma dependência real diferente.

## 7. Estratégia de boot

### Etapa A: ELF bare-metal

Executar programas pequenos, compilados para o K210, para validar UART, traps, timers, interrupções, memória e os dois harts.

### Etapa B: ELF do MaixPy/Krux

Carregar diretamente o ELF no endereço esperado e fornecer apenas os periféricos necessários. Essa etapa acelera o desenvolvimento, mas não valida Kboot, flash ou assinatura.

### Etapa C: Kboot e imagem de firmware

Executar os estágios reais do Kboot a partir de uma flash SPI emulada, com configuração de boot e slots A/B. Validar seleção de slot, falhas de integridade e atualização somente em imagens de teste.

### Etapa D: imagem completa sem modificações

Bootar o mesmo artefato de firmware que iria para o dispositivo, até a interface do Krux. O hash do artefato deve constar no manifesto do teste.

A ROM de boot do K210 e seus comportamentos de OTP/AES podem exigir modelo próprio ou substituição documentada. Qualquer substituição precisa ser identificada como tal.

## 8. Traces, snapshots e benchmarks

### 8.1 Trace mínimo

Para cada hart:

- índice monotônico da instrução;
- PC e opcode;
- disassembly opcional;
- registradores selecionados antes/depois;
- exceções e interrupções;
- tempo virtual e configuração de tempo do modelo.

Para memória e MMIO:

- hart e PC responsável;
- endereço;
- leitura ou escrita;
- largura em bytes;
- valor;
- região ou registrador;
- ordem relativa aos demais harts;
- resultado de accesses não mapeados.

O trace binário deve ser acompanhado de um manifesto JSON com versões, hashes, placa, configuração de clocks, ponto inicial, roteiro de entrada e sementes. O formato exato pode reutilizar os recursos nativos do Renode e acrescentar apenas os campos ausentes.

### 8.2 Snapshots

Um snapshot deve registrar o estado completo necessário para retomada determinística:

- CPUs, CSRs e interrupções;
- RAM, flash e dispositivos;
- estado dos modelos;
- tempo virtual;
- entradas pendentes;
- versão do emulador e dos modelos.

Testes obrigatórios:

- executar duas vezes do mesmo snapshot e obter o mesmo sufixo de trace;
- salvar no meio de uma operação, restaurar e obter o mesmo resultado;
- rejeitar ou sinalizar snapshot incompatível com outra versão;
- verificar que entradas externas e nondeterminismo foram controlados.

Snapshots e traces podem conter chaves e mensagens secretas. Devem usar somente material de teste, ficar fora do versionamento e ter política explícita de retenção.

### 8.3 Métricas para SHRINCS

Separar métricas de contagem e métricas de tempo:

- instruções por operação;
- histograma de opcodes;
- bytes lidos/escritos;
- quantidade e largura de acessos MMIO;
- bytes entregues ao SHA;
- quantidade de resets, inicializações e esperas de FIFO;
- memória alocada e pico observável;
- tempo virtual do modelo;
- tempo real no hardware, somente quando medido no hardware.

Os benchmarks devem usar as operações reais do SHRINCS, incluindo entradas F, H e T de diferentes tamanhos, e não apenas SHA de 32 ou 64 bytes. O harness deve permitir comparar software e hardware sem alterar o algoritmo medido.

## 9. Validação

### 9.1 ISA

- Executar RISC-V Architectural Certification Tests compatíveis com a configuração escolhida.
- Usar as assinaturas geradas pelo modelo Sail quando aplicável.
- Complementar com `riscv-tests` e testes diferenciais contra Spike ou Sail.
- Testar RV64IMAFDC, instruções comprimidas, atomics, CSRs, traps, F/D e comportamento de acesso não alinhado.
- Não tratar ACT como verificação exaustiva da microarquitetura.

### 9.2 Memória e periféricos

Para cada bloco:

- registrar a fonte do mapa de registradores;
- testar acessos de 8, 16, 32 e 64 bits quando suportados;
- verificar reset, clocks, interrupções e efeitos colaterais;
- comparar com SDK, device trees e programas de teste;
- quando a documentação divergir ou for omissa, marcar o comportamento como desconhecido até obter evidência;
- usar hardware como referência dourada ocasional, com autorização explícita.

Para SHA:

- vetores conhecidos;
- comprimentos em torno de 512 bits;
- entradas reais do SHRINCS;
- múltiplas operações consecutivas;
- reset e religamento de clock;
- ordem e largura das escritas no FIFO;
- comparação de digest e trace MMIO;
- nenhuma suposição sobre midstate, DMA ou reinício sem reset sem fonte e teste.

### 9.3 Krux

- boot por ELF;
- boot por Kboot;
- boot da imagem completa;
- navegação por botões e touch;
- captura de framebuffer;
- leitura de SD;
- operações de verificação e assinatura de teste;
- comparação de saídas com uma execução de referência;
- ausência de acessos não modelados no caminho coberto.

### 9.4 Reprodutibilidade

Um resultado só entra no relatório se houver:

- hash do firmware/ELF;
- versão do emulador e dos modelos;
- configuração da placa;
- snapshot ou estado inicial;
- roteiro de entrada;
- trace ou resumo verificável;
- repetição independente com o mesmo resultado;
- separação clara entre valor medido, valor modelado e valor estimado.

## 10. Pacotes de trabalho e gates

WP0, especificação e prova de conceito:

- fixar fontes, versões e hashes;
- executar a plataforma K210 existente;
- produzir um ELF bare-metal com UART;
- testar trace e snapshot;
- escrever a matriz de lacunas entre o modelo atual e o Krux;
- gate: sabemos exatamente o que já funciona e o que precisa ser modelado.

WP1, fundação do SoC:

- corrigir memória, aliases, reset e CSRs;
- validar dois harts, CLINT, PLIC e timers;
- passar testes de ISA e testes bare-metal;
- gate: execução bare-metal determinística, sem depender de tags para esconder comportamento essencial.

WP2, caminho mínimo do MaixPy:

- SYSCTL, GPIO/FPIOA, SPI e dispositivos exigidos pelo boot;
- carregar o ELF real;
- obter saída de diagnóstico e inicialização do runtime;
- gate: caminho até o MaixPy documentado, com todas as lacunas restantes identificadas.

WP3, Krux e criptografia:

- SHA e AES necessários;
- SD, display e entrada da primeira placa;
- boot do Krux por ELF;
- testes KAT e comparação de traces;
- gate: fluxo de teste do Krux executado sem mocks Python no guest.

WP4, boot completo:

- Kboot, flash SPI, slots e verificação;
- imagem completa sem modificação;
- testes de falha de boot e recuperação;
- gate: mesmo artefato de firmware bootável no emulador e elegível para validação em hardware.

WP5, harness de pesquisa:

- traces versionados;
- snapshots;
- benchmarks SHRINCS;
- relatórios com separação entre contagem, modelo e hardware;
- gate: duas execuções independentes produzem os mesmos artefatos lógicos.

WP6, correlação com hardware e tempo:

- executar o mesmo conjunto de testes em hardware, quando autorizado;
- comparar estado, MMIO e resultados;
- medir erro do modelo;
- só então avaliar um modelo de ciclos;
- gate: nenhuma alegação de precisão temporal sem números e limites publicados.

## 11. Estrutura futura sugerida

```text
emulator/
├── README.md
├── renode/
│   ├── platforms/          # descrição do SoC e das placas
│   ├── peripherals/        # modelos C#/Python necessários
│   └── scripts/            # boot ELF, Kboot e imagem completa
├── tests/
│   ├── isa/
│   ├── bare-metal/
│   ├── peripherals/
│   ├── boot/
│   └── determinism/
├── benchmarks/
│   ├── workloads/          # SHRINCS e microbenchmarks
│   └── schemas/            # manifesto e resumo
└── artifacts/              # traces/snapshots locais, não versionados
```

O diretório `simulator/` atual permanece intacto até haver substituto funcional para seus casos de uso.

## 12. Riscos principais

- confundir a demo Linux do Renode com um K210 completo;
- subestimar boot ROM, OTP, clocks, resets e periféricos de placa;
- usar tempo virtual padrão como se fosse tempo real;
- aceitar comportamento de registrador sem fonte ou teste;
- gerar traces grandes demais ou contendo segredos;
- manter modelos fora da árvore por tempo demais e acumular divergência;
- tentar modelar KPU e todos os periféricos antes de fechar o caminho do Krux;
- chamar boot por ELF de validação do firmware completo.

## 13. Decisões para fechar antes da implementação

1. Adotar o Renode como base, em vez de escrever um emulador do zero?
2. Assumir K210 para Krux como primeira entrega, mantendo K210 SoC completo como programa maior?
3. Qual placa vem primeiro? Candidatas: Amigo, por já ser o alvo principal do POC, ou M5StickV, por ser menor e usar botões.
4. Aceitar fidelidade funcional e traces exatos como primeira meta, deixando precisão de ciclos para uma fase calibrada?
5. Manter o emulador neste repositório em `emulator/` ou criar um projeto companheiro desde o início, com intenção de contribuição ao Krux/Renode?

Recomendação atual: Renode, K210 para Krux primeiro, Amigo como primeira placa após os testes de SoC, sem promessa inicial de cycle accuracy, e diretório `emulator/` separado do simulador Python atual.

## 14. Fontes consultadas

- K210 Datasheet, Canaan/Kendryte: dois núcleos RV64IMAFDC, 8 MiB de SRAM, CLINT, PLIC, AES e SHA-256. https://kendryte-download.canaan-creative.com/developer/k210/HDK/kendryte_K210_datasheet_en.pdf
- Descrição atual da plataforma K210 no Renode: https://raw.githubusercontent.com/renode/renode/master/platforms/cpus/kendryte_k210.repl
- Script K210 do Renode: https://raw.githubusercontent.com/renode/renode/master/scripts/single-node/kendryte_k210.resc
- RTEMS 6.2, BSP `kendrytek210`, incluindo os blocos suportados no Renode: https://docs.rtems.org/docs/6.2/user/bsps/bsps-riscv.html
- Renode, execution tracing: https://renode.readthedocs.io/en/latest/execution-tracing/execution-tracing.html
- Renode, métricas, profiling e contagem de opcodes: https://renode.readthedocs.io/en/latest/execution-tracing/metrics-and-profiling.html
- Renode, snapshots: https://renode.readthedocs.io/en/latest/basic/saving.html
- Renode, modelo de tempo virtual: https://renode.readthedocs.io/en/latest/advanced/time_framework.html
- Renode, guia de modelagem de periféricos: https://renode.readthedocs.io/en/latest/advanced/writing-peripherals.html
- RISC-V Architectural Certification Tests e uso do Sail para resultados esperados: https://github.com/riscv/riscv-arch-test/
- U-Boot, documentação MAIX/K210 com sequência de boot e mapa de memória como referência cruzada: https://docs.u-boot.org/en/v2026.04/board/sipeed/maix.html
- Kendryte standalone SDK, revisão `02576ba67e8797444f3ee3f34c625b5ed048e707`, para drivers e comportamento de clocks/resets: https://github.com/kendryte/kendryte-standalone-sdk/tree/02576ba67e8797444f3ee3f34c625b5ed048e707

As fontes acima estabelecem a viabilidade e as lacunas do ponto de partida. Elas não bastam, sozinhas, para especificar todos os registradores e timings do K210. Cada modelo novo precisa registrar sua própria fonte e seu nível de validação.