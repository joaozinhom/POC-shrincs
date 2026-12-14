using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.Timers
{
    /*
     * Kendryte K210 Watchdog Timer (WDT0 / WDT1) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/wdt.h, lib/drivers/wdt.c), bases 0x50400000 / 0x50410000,
     * PLIC sources 21 / 22.
     */
    public class K210Wdt : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Wdt(IMachine machine, ulong frequency = 13000000) : base(machine)
        {
            IRQ = new GPIO();
            watchdogTimer = new LimitTimer(machine.ClockSource, frequency, this, "wdt_timer",
                limit: 0x10000, direction: Direction.Descending, enabled: false,
                workMode: WorkMode.Periodic, eventEnabled: true);
            watchdogTimer.LimitReached += OnTimeout;
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public GPIO IRQ { get; }

        public ulong FeedCount => feedCount;

        public ulong TimeoutCount => timeoutCount;

        public override void Reset()
        {
            base.Reset();
            watchdogTimer.Enabled = false;
            cr = 0;
            torr = 0;
            stat = 0;
            protLevel = 0;
            feedCount = 0;
            timeoutCount = 0;
            IRQ.Unset();
        }

        private ulong ComputePeriodTicks()
        {
            int top = (int)(torr & 0xFu);
            return 1UL << (16 + top);
        }

        private void RestartCounter()
        {
            ulong period = ComputePeriodTicks();
            watchdogTimer.Limit = period;
            watchdogTimer.ResetValue();
        }

        private void OnTimeout()
        {
            timeoutCount++;
            bool rmodInterrupt = (cr & 0x2u) != 0;
            if (rmodInterrupt && stat == 0)
            {
                stat = 1;
                IRQ.Set();
            }
            else
            {
                this.Log(LogLevel.Warning, "WDT expired in reset mode (timeouts={0})", timeoutCount);
            }
        }

        private void DefineRegisters()
        {
            Registers.Cr.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => cr,
                    writeCallback: (_, v) =>
                    {
                        bool wasEnabled = (cr & 0x1u) != 0;
                        cr = (uint)v & 0x1Fu;
                        bool nowEnabled = (cr & 0x1u) != 0;
                        if (!wasEnabled && nowEnabled)
                        {
                            RestartCounter();
                            watchdogTimer.Enabled = true;
                        }
                        else if (!nowEnabled)
                        {
                            watchdogTimer.Enabled = false;
                        }
                    },
                    name: "cr");

            Registers.Torr.Define(this)
                .WithValueField(0, 8,
                    valueProviderCallback: _ => torr,
                    writeCallback: (_, v) => torr = (uint)v & 0xFFu,
                    name: "torr")
                .WithReservedBits(8, 24);

            Registers.Ccvr.Define(this)
                .WithValueField(0, 32, FieldMode.Read,
                    valueProviderCallback: _ => (uint)watchdogTimer.Value,
                    name: "ccvr");

            Registers.Crr.Define(this)
                .WithValueField(0, 8, FieldMode.Write,
                    writeCallback: (_, v) =>
                    {
                        if (((uint)v & 0xFFu) == 0x76u)
                        {
                            feedCount++;
                            RestartCounter();
                        }
                    },
                    name: "crr")
                .WithReservedBits(8, 24);

            Registers.Stat.Define(this)
                .WithValueField(0, 1, FieldMode.Read,
                    valueProviderCallback: _ => stat,
                    name: "stat")
                .WithReservedBits(1, 31);

            Registers.Eoi.Define(this)
                .WithValueField(0, 1,
                    valueProviderCallback: _ => { stat = 0; IRQ.Unset(); return 0u; },
                    writeCallback: (_, __) => { stat = 0; IRQ.Unset(); },
                    name: "eoi")
                .WithReservedBits(1, 31);

            Registers.ProtLevel.Define(this)
                .WithValueField(0, 3, valueProviderCallback: _ => protLevel, writeCallback: (_, v) => protLevel = (uint)v & 0x7u, name: "prot_level")
                .WithReservedBits(3, 29);

            Registers.CompVersion.Define(this, 0x3130392A)
                .WithValueField(0, 32, FieldMode.Read, name: "comp_version");

            Registers.CompType.Define(this, 0x44570120)
                .WithValueField(0, 32, FieldMode.Read, name: "comp_type");
        }

        private readonly LimitTimer watchdogTimer;
        private uint cr;
        private uint torr;
        private uint stat;
        private uint protLevel;
        private ulong feedCount;
        private ulong timeoutCount;

        private enum Registers : long
        {
            Cr          = 0x00,
            Torr        = 0x04,
            Ccvr        = 0x08,
            Crr         = 0x0C,
            Stat        = 0x10,
            Eoi         = 0x14,
            ProtLevel   = 0x1C,
            CompVersion = 0xF8,
            CompType    = 0xFC,
        }
    }
}
