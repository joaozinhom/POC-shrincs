using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.Timers
{
    /*
     * Kendryte K210 4-channel Hardware Timer (TIMER0 / TIMER1 / TIMER2) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/timer.h, lib/drivers/timer.c), bases 0x502D0000..0x502F0000,
     * PLIC sources TIMERnA (ch 0-1) and TIMERnB (ch 2-3).
     */
    public class K210Timer : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Timer(IMachine machine, ulong frequency = 13000000) : base(machine)
        {
            IrqA = new GPIO();
            IrqB = new GPIO();
            for (int ch = 0; ch < ChannelCount; ch++)
            {
                int idx = ch;
                timers[idx] = new LimitTimer(machine.ClockSource, frequency, this, $"timer_ch{idx}",
                    limit: 0xFFFFFFFF, direction: Direction.Descending, enabled: false,
                    workMode: WorkMode.Periodic, eventEnabled: true);
                timers[idx].LimitReached += () => OnChannelTimeout(idx);
            }
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public GPIO IrqA { get; }

        public GPIO IrqB { get; }

        public override void Reset()
        {
            base.Reset();
            for (int i = 0; i < ChannelCount; i++)
            {
                timers[i].Enabled = false;
                loadCount[i] = 0;
                loadCount2[i] = 0;
                control[i] = 0;
                rawIrq[i] = false;
            }
            UpdateIrqs();
        }

        private void OnChannelTimeout(int ch)
        {
            rawIrq[ch] = true;
            UpdateIrqs();
        }

        private bool IsChannelMasked(int ch) => (control[ch] & 0x4u) != 0;

        private bool IsChannelIrqActive(int ch) => rawIrq[ch] && !IsChannelMasked(ch);

        private void UpdateIrqs()
        {
            IrqA.Set(IsChannelIrqActive(0) || IsChannelIrqActive(1));
            IrqB.Set(IsChannelIrqActive(2) || IsChannelIrqActive(3));
        }

        private void DefineRegisters()
        {
            for (int ch = 0; ch < ChannelCount; ch++)
            {
                int idx = ch;
                long baseOff = idx * 0x14;

                ((Registers)(baseOff + 0x00)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => loadCount[idx],
                        writeCallback: (_, v) =>
                        {
                            loadCount[idx] = (uint)v;
                            ulong lim = loadCount[idx] == 0 ? 0xFFFFFFFFUL : loadCount[idx];
                            timers[idx].Limit = lim;
                            timers[idx].ResetValue();
                        },
                        name: $"ch{idx}_load_count");

                ((Registers)(baseOff + 0x04)).Define(this)
                    .WithValueField(0, 32, FieldMode.Read,
                        valueProviderCallback: _ => (uint)timers[idx].Value,
                        name: $"ch{idx}_current_value");

                ((Registers)(baseOff + 0x08)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => control[idx],
                        writeCallback: (_, v) =>
                        {
                            control[idx] = (uint)v & 0xFu;
                            bool enable = (control[idx] & 0x1u) != 0;
                            bool userMode = (control[idx] & 0x2u) != 0;
                            ulong lim = (userMode && loadCount[idx] > 0) ? loadCount[idx] : 0xFFFFFFFFUL;
                            timers[idx].Limit = lim;
                            if (enable && !timers[idx].Enabled)
                            {
                                timers[idx].ResetValue();
                            }
                            timers[idx].Enabled = enable;
                            UpdateIrqs();
                        },
                        name: $"ch{idx}_control");

                ((Registers)(baseOff + 0x0C)).Define(this)
                    .WithValueField(0, 32, FieldMode.Read,
                        valueProviderCallback: _ => { rawIrq[idx] = false; UpdateIrqs(); return 0u; },
                        name: $"ch{idx}_eoi");

                ((Registers)(baseOff + 0x10)).Define(this)
                    .WithValueField(0, 1, FieldMode.Read,
                        valueProviderCallback: _ => IsChannelIrqActive(idx) ? 1u : 0u,
                        name: $"ch{idx}_intr_stat")
                    .WithReservedBits(1, 31);

                ((Registers)(0xB0 + idx * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => loadCount2[idx],
                        writeCallback: (_, v) => loadCount2[idx] = (uint)v,
                        name: $"load_count2_{idx}");
            }

            Registers.IntrStat.Define(this)
                .WithValueField(0, 4, FieldMode.Read,
                    valueProviderCallback: _ =>
                    {
                        uint mask = 0;
                        for (int i = 0; i < ChannelCount; i++)
                        {
                            if (IsChannelIrqActive(i)) mask |= 1u << i;
                        }
                        return mask;
                    },
                    name: "intr_stat")
                .WithReservedBits(4, 28);

            Registers.Eoi.Define(this)
                .WithValueField(0, 32, FieldMode.Read,
                    valueProviderCallback: _ =>
                    {
                        for (int i = 0; i < ChannelCount; i++) rawIrq[i] = false;
                        UpdateIrqs();
                        return 0u;
                    },
                    name: "eoi");

            Registers.RawIntrStat.Define(this)
                .WithValueField(0, 4, FieldMode.Read,
                    valueProviderCallback: _ =>
                    {
                        uint mask = 0;
                        for (int i = 0; i < ChannelCount; i++)
                        {
                            if (rawIrq[i]) mask |= 1u << i;
                        }
                        return mask;
                    },
                    name: "raw_intr_stat")
                .WithReservedBits(4, 28);

            Registers.CompVersion.Define(this, 0x3230372A)
                .WithValueField(0, 32, FieldMode.Read, name: "comp_version");
        }

        private const int ChannelCount = 4;

        private readonly LimitTimer[] timers = new LimitTimer[ChannelCount];
        private readonly uint[] loadCount = new uint[ChannelCount];
        private readonly uint[] loadCount2 = new uint[ChannelCount];
        private readonly uint[] control = new uint[ChannelCount];
        private readonly bool[] rawIrq = new bool[ChannelCount];

        private enum Registers : long
        {
            Ch0LoadCount = 0x00,
            IntrStat     = 0xA0,
            Eoi          = 0xA4,
            RawIntrStat  = 0xA8,
            CompVersion  = 0xAC,
            LoadCount2_0 = 0xB0,
        }
    }
}
