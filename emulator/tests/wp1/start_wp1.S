# K210 WP1 bare-metal bootstrap (RV64, two harts with independent stacks and trap handler)

    .section .text.init, "ax"
    .balign 4
    .globl _start
    .type _start, @function

_start:
    csrw mie, zero
    csrw mip, zero
    li   t0, 0x6000
    csrw mstatus, t0

    la   t0, wp1_trap_entry
    csrw mtvec, t0

    csrr a0, mhartid
    # Give hart 0 top 16 KiB (_stack_top) and hart 1 next 16 KiB (_stack_top - 0x4000)
    la   sp, _stack_top
    slli t0, a0, 14
    sub  sp, sp, t0

    bnez a0, hart1_start

    # hart 0 zeroes .bss then signals hart 1
    la   t0, _bss_start
    la   t1, _bss_end
1:
    bge  t0, t1, 2f
    sd   zero, 0(t0)
    addi t0, t0, 8
    j    1b
2:
    fence rw, rw
    la   t0, bss_ready
    li   t1, 1
    sw   t1, 0(t0)
    fence rw, rw

    call main
3:
    wfi
    j    3b

hart1_start:
    la   t0, bss_ready
4:
    lw   t1, 0(t0)
    beqz t1, 4b
    fence rw, rw
    call hart1_main
5:
    wfi
    j    5b

    .balign 4
    .globl wp1_trap_entry
    .type wp1_trap_entry, @function
wp1_trap_entry:
    addi sp, sp, -144
    sd   ra,   0(sp)
    sd   t0,   8(sp)
    sd   t1,  16(sp)
    sd   t2,  24(sp)
    sd   a0,  32(sp)
    sd   a1,  40(sp)
    sd   a2,  48(sp)
    sd   a3,  56(sp)
    sd   a4,  64(sp)
    sd   a5,  72(sp)
    sd   a6,  80(sp)
    sd   a7,  88(sp)
    sd   t3,  96(sp)
    sd   t4, 104(sp)
    sd   t5, 112(sp)
    sd   t6, 120(sp)

    csrr a0, mcause
    csrr a1, mepc
    csrr a2, mtval
    csrr a3, mhartid
    call wp1_trap_handler
    csrw mepc, a0

    ld   ra,   0(sp)
    ld   t0,   8(sp)
    ld   t1,  16(sp)
    ld   t2,  24(sp)
    ld   a0,  32(sp)
    ld   a1,  40(sp)
    ld   a2,  48(sp)
    ld   a3,  56(sp)
    ld   a4,  64(sp)
    ld   a5,  72(sp)
    ld   a6,  80(sp)
    ld   a7,  88(sp)
    ld   t3,  96(sp)
    ld   t4, 104(sp)
    ld   t5, 112(sp)
    ld   t6, 120(sp)
    addi sp, sp, 144
    mret

    .section .data
    .balign 4
    .globl bss_ready
bss_ready:
    .word 0
