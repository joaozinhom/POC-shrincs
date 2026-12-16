CROSS_PREFIX ?= $(if $(shell command -v riscv64-none-elf-gcc 2>/dev/null),riscv64-none-elf-,$(HOME)/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-)
CC := $(CROSS_PREFIX)gcc

ARCH := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany
CFLAGS := $(ARCH) -ffreestanding -fno-builtin -O2 -Wall -Wextra -Werror -I../../../src/shrincs_core
LDFLAGS := $(ARCH) -nostdlib -nostartfiles -T ../../tests/wp1/link.ld -Wl,-e,_start -Wl,--no-warn-rwx-segments

BUILD_DIR ?= ../../tests/build
ELF := $(BUILD_DIR)/k210_wp5_bench.elf
OBJS := $(BUILD_DIR)/wp5_start.o $(BUILD_DIR)/wp5_bench.o $(BUILD_DIR)/wp5_primitives.o
PROBE_ELF := $(BUILD_DIR)/k210_wp6_hw_probe.elf
PROBE_OBJS := $(BUILD_DIR)/wp5_start.o $(BUILD_DIR)/wp6_hw_probe.o \
              $(BUILD_DIR)/wp5_primitives.o $(BUILD_DIR)/wp6_sha256_sw.o

.PHONY: all clean

all: $(ELF) $(PROBE_ELF)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/wp5_start.o: ../../tests/wp1/start_wp1.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp5_bench.o: shrincs_bench.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp5_primitives.o: ../../../src/shrincs_core/primitives.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp6_hw_probe.o: hw_probe.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp6_sha256_sw.o: ../../../src/shrincs_core/sha256_sw.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(ELF): $(OBJS) ../../tests/wp1/link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

$(PROBE_ELF): $(PROBE_OBJS) ../../tests/wp1/link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS) $(PROBE_OBJS) -o $@

clean:
	rm -f $(OBJS) $(ELF) $(PROBE_OBJS) $(PROBE_ELF)
