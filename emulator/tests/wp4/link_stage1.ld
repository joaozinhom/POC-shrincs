OUTPUT_ARCH(riscv)
ENTRY(_start)

/* Match real Kboot bootloader_hi SRAM placement (BOOTHI_SRAM_ADDR = 0x805E0000) */
MEMORY
{
    BOOTHI_SRAM (rwx) : ORIGIN = 0x805E0000, LENGTH = 128K
}

SECTIONS
{
    . = ORIGIN(BOOTHI_SRAM);

    .text : {
        KEEP(*(.text.init))
        *(.text .text.*)
    } > BOOTHI_SRAM

    .rodata : {
        *(.rodata .rodata.*)
    } > BOOTHI_SRAM

    .data : {
        *(.data .data.*)
    } > BOOTHI_SRAM

    .bss (NOLOAD) : {
        . = ALIGN(8);
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        _bss_end = .;
    } > BOOTHI_SRAM

    .stack (NOLOAD) : {
        . = ALIGN(16);
        _stack_bottom = .;
        . = . + 0x8000;
        _stack_top = .;
    } > BOOTHI_SRAM

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
    }
}
