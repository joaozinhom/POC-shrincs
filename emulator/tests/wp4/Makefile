CROSS_PREFIX ?= $(if $(shell command -v riscv64-none-elf-gcc 2>/dev/null),riscv64-none-elf-,$(HOME)/.local/xpacks/riscv-none-elf-gcc/xpack-riscv-none-elf-gcc-15.2.0-1/bin/riscv-none-elf-)
CC := $(CROSS_PREFIX)gcc
OBJCOPY := $(CROSS_PREFIX)objcopy

ARCH := -march=rv64gc -mabi=lp64d -msmall-data-limit=0 -mcmodel=medany
CFLAGS := $(ARCH) -ffreestanding -fno-builtin -O2 -Wall -Wextra -Werror
LDFLAGS_APP := $(ARCH) -nostdlib -nostartfiles -T ../wp1/link.ld -Wl,-e,_start -Wl,--no-warn-rwx-segments
LDFLAGS_STAGE1 := $(ARCH) -nostdlib -nostartfiles -T link_stage1.ld -Wl,-e,_start -Wl,--no-warn-rwx-segments

BUILD_DIR ?= ../build
STAGE1_ELF := $(BUILD_DIR)/k210_wp4_stage1.elf
SLOT_A_ELF := $(BUILD_DIR)/k210_wp4_slot_a.elf
SLOT_B_ELF := $(BUILD_DIR)/k210_wp4_slot_b.elf
SLOT_A_BIN := $(BUILD_DIR)/k210_wp4_slot_a.bin
SLOT_B_BIN := $(BUILD_DIR)/k210_wp4_slot_b.bin
FLASH_IMG  := $(BUILD_DIR)/k210_wp4_flash.bin

.PHONY: all clean

all: $(STAGE1_ELF) $(FLASH_IMG)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/wp4_start.o: ../wp1/start_wp1.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp4_stage1.o: stage1_kboot.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/wp4_slot_a.o: app_slot.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DSLOT_BANNER='"WP4 BOOTED SLOT_A OK\n"' -c $< -o $@

$(BUILD_DIR)/wp4_slot_b.o: app_slot.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -DSLOT_BANNER='"WP4 BOOTED SLOT_B OK\n"' -c $< -o $@

$(STAGE1_ELF): $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_stage1.o link_stage1.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS_STAGE1) $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_stage1.o -o $@

$(SLOT_A_ELF): $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_slot_a.o ../wp1/link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS_APP) $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_slot_a.o -o $@

$(SLOT_B_ELF): $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_slot_b.o ../wp1/link.ld | $(BUILD_DIR)
	$(CC) $(LDFLAGS_APP) $(BUILD_DIR)/wp4_start.o $(BUILD_DIR)/wp4_slot_b.o -o $@

$(SLOT_A_BIN): $(SLOT_A_ELF)
	$(OBJCOPY) -O binary $< $@

$(SLOT_B_BIN): $(SLOT_B_ELF)
	$(OBJCOPY) -O binary $< $@

$(FLASH_IMG): $(SLOT_A_BIN) $(SLOT_B_BIN) build_flash_image.py
	python3 build_flash_image.py --slot-a $(SLOT_A_BIN) --slot-b $(SLOT_B_BIN) --output $@

clean:
	rm -f $(BUILD_DIR)/wp4_*.o $(STAGE1_ELF) $(SLOT_A_ELF) $(SLOT_B_ELF) $(SLOT_A_BIN) $(SLOT_B_BIN) $(FLASH_IMG)
