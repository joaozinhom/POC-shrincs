using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.GPIOPort
{
    /*
     * Kendryte K210 APB GPIO (8 pins) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/gpio.h, lib/drivers/gpio.c), base 0x50200000, PLIC source 23.
     */
    public class K210Gpio : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Gpio(IMachine machine) : base(machine)
        {
            IRQ = new GPIO();
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public GPIO IRQ { get; }

        public void SetInputPin(int pin, bool high)
        {
            if (pin < 0 || pin >= 8)
            {
                return;
            }
            uint mask = 1u << pin;
            bool prev = ((externalInput & mask) != 0);
            if (high)
            {
                externalInput |= mask;
            }
            else
            {
                externalInput &= ~mask;
            }
            bool now = ((externalInput & mask) != 0);
            if (prev != now)
            {
                rawStatus |= mask;
            }
            UpdateIrq();
        }

        public override void Reset()
        {
            base.Reset();
            dataOutput = 0;
            direction = 0;
            source = 0;
            externalInput = 0;
            intEnable = 0;
            intMask = 0;
            intLevel = 0;
            intPolarity = 0;
            intDebounce = 0;
            intBothEdge = 0;
            rawStatus = 0;
            syncLevel = 0;
            UpdateIrq();
        }

        private void UpdateIrq()
        {
            uint masked = rawStatus & intEnable & (~intMask) & 0xFFu;
            IRQ.Set(masked != 0);
        }

        private void DefineRegisters()
        {
            Registers.DataOutput.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => dataOutput, writeCallback: (_, v) => dataOutput = (uint)v & 0xFFu, name: "data_output")
                .WithReservedBits(8, 24);

            Registers.Direction.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => direction, writeCallback: (_, v) => direction = (uint)v & 0xFFu, name: "direction")
                .WithReservedBits(8, 24);

            Registers.Source.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => source, writeCallback: (_, v) => source = (uint)v & 0xFFu, name: "source")
                .WithReservedBits(8, 24);

            Registers.InterruptEnable.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intEnable, writeCallback: (_, v) => { intEnable = (uint)v & 0xFFu; UpdateIrq(); }, name: "interrupt_enable")
                .WithReservedBits(8, 24);

            Registers.InterruptMask.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intMask, writeCallback: (_, v) => { intMask = (uint)v & 0xFFu; UpdateIrq(); }, name: "interrupt_mask")
                .WithReservedBits(8, 24);

            Registers.InterruptLevel.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intLevel, writeCallback: (_, v) => intLevel = (uint)v & 0xFFu, name: "interrupt_level")
                .WithReservedBits(8, 24);

            Registers.InterruptPolarity.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intPolarity, writeCallback: (_, v) => intPolarity = (uint)v & 0xFFu, name: "interrupt_polarity")
                .WithReservedBits(8, 24);

            Registers.InterruptStatus.Define(this)
                .WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => rawStatus & intEnable & (~intMask) & 0xFFu, name: "interrupt_status")
                .WithReservedBits(8, 24);

            Registers.InterruptStatusRaw.Define(this)
                .WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => rawStatus & 0xFFu, name: "interrupt_status_raw")
                .WithReservedBits(8, 24);

            Registers.InterruptDebounce.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intDebounce, writeCallback: (_, v) => intDebounce = (uint)v & 0xFFu, name: "interrupt_debounce")
                .WithReservedBits(8, 24);

            Registers.InterruptClear.Define(this)
                .WithValueField(0, 8, FieldMode.Write, writeCallback: (_, v) => { rawStatus &= ~((uint)v & 0xFFu); UpdateIrq(); }, name: "interrupt_clear")
                .WithReservedBits(8, 24);

            Registers.DataInput.Define(this)
                .WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => ((dataOutput & direction) | (externalInput & ~direction)) & 0xFFu, name: "data_input")
                .WithReservedBits(8, 24);

            Registers.SyncLevel.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => syncLevel, writeCallback: (_, v) => syncLevel = (uint)v, name: "sync_level");

            Registers.IdCode.Define(this, 0x00000001)
                .WithValueField(0, 32, FieldMode.Read, name: "id_code");

            Registers.InterruptBothEdge.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => intBothEdge, writeCallback: (_, v) => intBothEdge = (uint)v & 0xFFu, name: "interrupt_bothedge")
                .WithReservedBits(8, 24);
        }

        private uint dataOutput;
        private uint direction;
        private uint source;
        private uint externalInput;
        private uint intEnable;
        private uint intMask;
        private uint intLevel;
        private uint intPolarity;
        private uint intDebounce;
        private uint intBothEdge;
        private uint rawStatus;
        private uint syncLevel;

        private enum Registers : long
        {
            DataOutput         = 0x00,
            Direction          = 0x04,
            Source             = 0x08,
            InterruptEnable    = 0x30,
            InterruptMask      = 0x34,
            InterruptLevel     = 0x38,
            InterruptPolarity  = 0x3C,
            InterruptStatus    = 0x40,
            InterruptStatusRaw = 0x44,
            InterruptDebounce  = 0x48,
            InterruptClear     = 0x4C,
            DataInput          = 0x50,
            SyncLevel          = 0x60,
            IdCode             = 0x64,
            InterruptBothEdge  = 0x68,
        }
    }
}
