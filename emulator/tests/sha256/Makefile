CROSS_PREFIX ?= $(if $(shell command -v riscv64-none-elf-gcc 2>/dev/null),riscv64-none-elf-,$(HOME)/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-)
CC := $(CROSS_PREFIX)gcc

ARCH := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany
CFLAGS := $(ARCH) -ffreestanding -fno-builtin -O2 -Wall -Wextra -Werror -I../../../src/shrincs_core
LDFLAGS := $(ARCH) -nostdlib -nostartfiles -T ../wp1/link.ld -Wl,-e,_start -Wl,--no-warn-rwx-segments

BUILD_DIR ?= ../build
ELF := $(BUILD_DIR)/k210_sha256.elf
OBJS := $(BUILD_DIR)/sha_start.o $(BUILD_DIR)/sha256_test.o $(BUILD_DIR)/shrincs_primitives_rv64.o

.PHONY: all clean

all: $(ELF)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/sha_start.o: ../wp1/start_wp1.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/sha256_test.o: sha256_test.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/shrincs_primitives_rv64.o: ../../../src/shrincs_core/primitives.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(ELF): $(OBJS) ../wp1/link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

clean:
	rm -f $(OBJS) $(ELF)
