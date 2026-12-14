/* Trigger an illegal instruction so the mtvec trap handler prints TRAP. */

__attribute__((noinline)) static void fault(void)
{
    __asm__ volatile (".word 0x00000000");
}

void main(void)
{
    fault();
    for (;;) {
        __asm__ volatile ("wfi");
    }
}