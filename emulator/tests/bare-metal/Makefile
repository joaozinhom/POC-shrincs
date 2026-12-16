CROSS_PREFIX ?= $(if $(shell command -v riscv64-none-elf-gcc 2>/dev/null),riscv64-none-elf-,$(HOME)/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-)
CC := $(CROSS_PREFIX)gcc
OBJDUMP := $(CROSS_PREFIX)objdump

# rv64gc/lp64d is the ISA option allowed by the WP0 task. The platform cpuType
# is rv64imacfd_zicsr_zifencei (cpu1/hart 0) and rv64imafdc_zicsr_zifencei
# (cpu2/hart 1). -mcmodel=medany is required because the link address
# 0x80000000 is outside the medlow low-2GB addressing assumption.
ARCH := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany
CFLAGS := $(ARCH) -ffreestanding -fno-builtin -O2
LDFLAGS := $(ARCH) -nostdlib -nostartfiles -T link.ld -Wl,-e,_start -Wl,--no-warn-rwx-segments

# Fixed-length deterministic computation between the PHASE1 and PHASE2 markers.
# The value only affects the length of the middle phase, not the output.
COMPUTE_ITERS ?= 30000000

BUILD_DIR ?= ../build
ELF := $(BUILD_DIR)/k210_wp0.elf
TRAP_TEST_ELF := $(BUILD_DIR)/trap_test.elf
OBJS := $(BUILD_DIR)/start.o $(BUILD_DIR)/main.o
TRAP_OBJS := $(BUILD_DIR)/start.o $(BUILD_DIR)/trap_test.o

.PHONY: all clean print-info trap-test

all: $(ELF)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/start.o: start.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/main.o: main.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DCOMPUTE_ITERS=$(COMPUTE_ITERS) -c $< -o $@

$(BUILD_DIR)/trap_test.o: trap_test.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(ELF): $(OBJS) link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

$(TRAP_TEST_ELF): $(TRAP_OBJS) link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS) $(TRAP_OBJS) -o $@

trap-test: $(TRAP_TEST_ELF)

clean:
	rm -f $(OBJS) $(TRAP_OBJS) $(ELF) $(TRAP_TEST_ELF)

print-info: $(ELF)
	$(OBJDUMP) -f $(ELF)
	$(OBJDUMP) -h $(ELF)