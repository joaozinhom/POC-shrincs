using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    /*
     * Kendryte K210 System Controller (SYSCTL) model.
     * Register map source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/sysctl.h, lib/drivers/sysctl.c), base 0x50440000.
     */
    public class K210Sysctl : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Sysctl(IMachine machine) : base(machine)
        {
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public event Action<uint, uint> PeripheralResetUpdated;

        public bool IsPeripheralClockEnabled(int bit)
        {
            return ((clkEnPeri.Value >> bit) & 1UL) != 0;
        }

        public bool IsPeripheralInReset(int bit)
        {
            return ((periReset.Value >> bit) & 1UL) != 0;
        }

        public uint PeripheralClockEnables => (uint)clkEnPeri.Value;

        public override void Reset()
        {
            base.Reset();
            lastPeriReset = 0;
        }

        private void DefineRegisters()
        {
            Registers.GitId.Define(this, 0x00000001)
                .WithValueField(0, 32, FieldMode.Read, name: "git_id");

            Registers.ClkFreq.Define(this, DefaultIn0FreqHz)
                .WithValueField(0, 32, FieldMode.Read, name: "clk_freq");

            Registers.Pll0.Define(this, 0x00200000)
                .WithValueField(0, 32, out pll0, name: "pll0");

            Registers.Pll1.Define(this, 0x00200000)
                .WithValueField(0, 32, out pll1, name: "pll1");

            Registers.Pll2.Define(this, 0x00200000)
                .WithValueField(0, 32, out pll2, name: "pll2");

            Registers.PllLock.Define(this)
                .WithValueField(0, 2, FieldMode.Read,
                    valueProviderCallback: _ => IsPllLocked(pll0.Value) ? 3u : 0u,
                    name: "pll_lock0")
                .WithFlag(2, FieldMode.Write, name: "pll_slip_clear0")
                .WithFlag(3, name: "test_clk_out0")
                .WithReservedBits(4, 4)
                .WithValueField(8, 2, FieldMode.Read,
                    valueProviderCallback: _ => IsPllLocked(pll1.Value) ? 3u : 0u,
                    name: "pll_lock1")
                .WithFlag(10, FieldMode.Write, name: "pll_slip_clear1")
                .WithFlag(11, name: "test_clk_out1")
                .WithReservedBits(12, 4)
                .WithValueField(16, 2, FieldMode.Read,
                    valueProviderCallback: _ => IsPllLocked(pll2.Value) ? 3u : 0u,
                    name: "pll_lock2")
                .WithFlag(18, FieldMode.Write, name: "pll_slip_clear2")
                .WithFlag(19, name: "test_clk_out2")
                .WithReservedBits(20, 12);

            Registers.RomError.Define(this)
                .WithValueField(0, 32, name: "rom_error");

            Registers.ClkSel0.Define(this)
                .WithValueField(0, 32, name: "clk_sel0");

            Registers.ClkSel1.Define(this)
                .WithValueField(0, 32, name: "clk_sel1");

            Registers.ClkEnCent.Define(this, 0x0000003F)
                .WithValueField(0, 32, name: "clk_en_cent");

            Registers.ClkEnPeri.Define(this)
                .WithValueField(0, 32, out clkEnPeri, name: "clk_en_peri");

            Registers.SoftReset.Define(this)
                .WithFlag(0, name: "soft_reset",
                    writeCallback: (_, val) =>
                    {
                        if (val)
                        {
                            this.Log(LogLevel.Info, "SYSCTL soft_reset requested");
                        }
                    })
                .WithReservedBits(1, 31);

            Registers.PeriReset.Define(this)
                .WithValueField(0, 32, out periReset, name: "peri_reset",
                    writeCallback: (_, val) =>
                    {
                        var previous = lastPeriReset;
                        var current = (uint)val;
                        lastPeriReset = current;
                        PeripheralResetUpdated?.Invoke(previous, current);
                    });

            Registers.ClkTh0.Define(this).WithValueField(0, 32, name: "clk_th0");
            Registers.ClkTh1.Define(this).WithValueField(0, 32, name: "clk_th1");
            Registers.ClkTh2.Define(this).WithValueField(0, 32, name: "clk_th2");
            Registers.ClkTh3.Define(this).WithValueField(0, 32, name: "clk_th3");
            Registers.ClkTh4.Define(this).WithValueField(0, 32, name: "clk_th4");
            Registers.ClkTh5.Define(this).WithValueField(0, 32, name: "clk_th5");
            Registers.ClkTh6.Define(this).WithValueField(0, 32, name: "clk_th6");
            Registers.Misc.Define(this).WithValueField(0, 32, name: "misc");
            Registers.Peri.Define(this).WithValueField(0, 32, name: "peri");
            Registers.SpiSleep.Define(this).WithValueField(0, 32, name: "spi_sleep");
            Registers.ResetStatus.Define(this).WithValueField(0, 32, name: "reset_status");
            Registers.DmaSel0.Define(this).WithValueField(0, 32, name: "dma_sel0");
            Registers.DmaSel1.Define(this).WithValueField(0, 32, name: "dma_sel1");
            Registers.PowerSel.Define(this).WithValueField(0, 32, name: "power_sel");
        }

        private static bool IsPllLocked(ulong pllValue)
        {
            bool reset = ((pllValue >> 20) & 1UL) != 0;
            bool powered = ((pllValue >> 21) & 1UL) != 0;
            return powered && !reset;
        }

        private const uint DefaultIn0FreqHz = 26000000;

        private IValueRegisterField pll0;
        private IValueRegisterField pll1;
        private IValueRegisterField pll2;
        private IValueRegisterField clkEnPeri;
        private IValueRegisterField periReset;
        private uint lastPeriReset;

        private enum Registers : long
        {
            GitId       = 0x00,
            ClkFreq     = 0x04,
            Pll0        = 0x08,
            Pll1        = 0x0C,
            Pll2        = 0x10,
            PllLock     = 0x18,
            RomError    = 0x1C,
            ClkSel0     = 0x20,
            ClkSel1     = 0x24,
            ClkEnCent   = 0x28,
            ClkEnPeri   = 0x2C,
            SoftReset   = 0x30,
            PeriReset   = 0x34,
            ClkTh0      = 0x38,
            ClkTh1      = 0x3C,
            ClkTh2      = 0x40,
            ClkTh3      = 0x44,
            ClkTh4      = 0x48,
            ClkTh5      = 0x4C,
            ClkTh6      = 0x50,
            Misc        = 0x54,
            Peri        = 0x58,
            SpiSleep    = 0x5C,
            ResetStatus = 0x60,
            DmaSel0     = 0x64,
            DmaSel1     = 0x68,
            PowerSel    = 0x6C,
        }
    }
}
