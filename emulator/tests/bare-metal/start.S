# K210 WP0 bare-metal bootstrap (RV64, two harts)
#
# hart 0 installs the trap handler, zeroes .bss and calls main. hart 1 parks
# in a wfi loop so it cannot touch the console. Any trap prints TRAP and halts.

    .section .text.init, "ax"
    .balign 4
    .globl _start
    .type _start, @function

_start:
    # Disable interrupts and enable FPU state (mstatus.FS = Dirty/Initial) to match lp64d ABI
    csrw mie, zero
    csrw mip, zero
    li t0, 0x6000
    csrw mstatus, t0

    la t0, trap_handler
    csrw mtvec, t0

    csrr a0, mhartid
    li t0, 0
    bne a0, t0, park

    # zero .bss before calling main
    la t0, _bss_start
    la t1, _bss_end
1:
    bge t0, t1, 2f
    sw zero, 0(t0)
    addi t0, t0, 4
    j 1b
2:
    la sp, _stack_top
    call main
3:
    wfi
    j 3b

park:
    wfi
    j park

# mtvec handler: print TRAP over the UART, then halt.
    .section .text.init, "ax"
    .balign 4
    .globl trap_handler
    .type trap_handler, @function
trap_handler:
    li t0, 0x38000000
    li t1, 0x1
    sw t1, 8(t0)
    la t1, trap_msg
trap_loop:
    lbu a0, 0(t1)
    beqz a0, trap_halt
poll:
    lw t2, 0(t0)
    li t3, 0x80000000
    and t2, t2, t3
    bnez t2, poll
    sw a0, 0(t0)
    addi t1, t1, 1
    j trap_loop
trap_halt:
    wfi
    j trap_halt

    .section .rodata
    .align 4
trap_msg:
    .asciz "TRAP\n"