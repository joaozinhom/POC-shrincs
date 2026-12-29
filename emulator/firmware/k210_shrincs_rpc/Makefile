CROSS_PREFIX ?= $(if $(shell command -v riscv64-none-elf-gcc 2>/dev/null),riscv64-none-elf-,$(HOME)/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-)
CC := $(CROSS_PREFIX)gcc

CFLAGS := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany \
          -ffreestanding -fno-builtin -O2 -Wall -Wextra -Werror \
          -I../../../src/shrincs_core
LDFLAGS := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany \
           -nostdlib -nostartfiles -T ../../tests/wp1/link.ld -Wl,-e,_start \
           -Wl,--no-warn-rwx-segments

BUILD := ../../tests/build
TARGET := $(BUILD)/k210_shrincs_rpc.elf
CORE := ../../../src/shrincs_core
HEADERS := $(wildcard $(CORE)/*.h)

OBJS := $(BUILD)/rpc_start.o \
        $(BUILD)/rpc_main.o \
        $(BUILD)/rpc_primitives.o \
        $(BUILD)/rpc_sha256_sw.o \
        $(BUILD)/rpc_shrincs.o \
        $(BUILD)/rpc_p521.o \
        $(BUILD)/rpc_kef_raw.o

all: $(TARGET)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/rpc_start.o: ../../tests/wp1/start_wp1.S | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_main.o: k210_shrincs_rpc.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_primitives.o: $(CORE)/primitives.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_sha256_sw.o: $(CORE)/sha256_sw.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_shrincs.o: $(CORE)/shrincs.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_p521.o: $(CORE)/p521.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/rpc_kef_raw.o: $(CORE)/kef_raw.c $(HEADERS) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
