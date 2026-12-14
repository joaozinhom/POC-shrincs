using System.Collections.Generic;
using System.Collections.ObjectModel;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.GPIOPort
{
    /*
     * Kendryte K210 High-Speed GPIO (GPIOHS, 32 pins) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/gpiohs.h, lib/drivers/gpiohs.c), base 0x38001000,
     * PLIC sources 34..65 (IRQN_GPIOHS0..IRQN_GPIOHS31).
     */
    public class K210Gpiohs : BasicDoubleWordPeripheral, IKnownSize, INumberedGPIOOutput
    {
        public K210Gpiohs(IMachine machine) : base(machine)
        {
            var dict = new Dictionary<int, IGPIO>();
            for (int i = 0; i < PinCount; i++)
            {
                dict[i] = new GPIO();
            }
            Connections = new ReadOnlyDictionary<int, IGPIO>(dict);
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public IReadOnlyDictionary<int, IGPIO> Connections { get; }

        public void SetPin(int pin, bool high)
        {
            if (pin < 0 || pin >= PinCount)
            {
                return;
            }
            uint mask = 1u << pin;
            bool prev = (EffectiveInput() & mask) != 0;
            if (high)
            {
                externalInput |= mask;
            }
            else
            {
                externalInput &= ~mask;
            }
            bool now = (EffectiveInput() & mask) != 0;
            if (!prev && now)
            {
                riseIp |= mask;
            }
            if (prev && !now)
            {
                fallIp |= mask;
            }
            UpdateInterrupts();
        }

        public uint ReadEffectivePins() => EffectiveInput();

        public override void Reset()
        {
            base.Reset();
            externalInput = 0;
            inputEn = 0;
            outputEn = 0;
            outputVal = 0;
            pullupEn = 0;
            drive = 0;
            riseIe = 0;
            riseIp = 0;
            fallIe = 0;
            fallIp = 0;
            highIe = 0;
            highIp = 0;
            lowIe = 0;
            lowIp = 0;
            iofEn = 0;
            iofSel = 0;
            outputXor = 0;
            UpdateInterrupts();
        }

        private uint EffectiveInput()
        {
            uint driven = (outputVal ^ outputXor) & outputEn;
            uint ext = externalInput & ~outputEn;
            return driven | ext;
        }

        private void UpdateInterrupts()
        {
            uint level = EffectiveInput();
            highIp |= level & highIe;
            lowIp |= (~level) & lowIe;

            uint active = (riseIp & riseIe) | (fallIp & fallIe) | (highIp & highIe) | (lowIp & lowIe);
            for (int i = 0; i < PinCount; i++)
            {
                Connections[i].Set(((active >> i) & 1u) != 0);
            }
        }

        private void DefineRegisters()
        {
            Registers.InputVal.Define(this)
                .WithValueField(0, 32, FieldMode.Read,
                    valueProviderCallback: _ => EffectiveInput(),
                    name: "input_val");

            Registers.InputEn.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => inputEn,
                    writeCallback: (_, val) => inputEn = (uint)val,
                    name: "input_en");

            Registers.OutputEn.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => outputEn,
                    writeCallback: (_, val) => { outputEn = (uint)val; UpdateInterrupts(); },
                    name: "output_en");

            Registers.OutputVal.Define(this)
                .WithValueField(0, 32,
                    valueProviderCallback: _ => outputVal,
                    writeCallback: (_, val) =>
                    {
                        uint prev = EffectiveInput();
                        outputVal = (uint)val;
                        uint now = EffectiveInput();
                        riseIp |= (~prev) & now;
                        fallIp |= prev & (~now);
                        UpdateInterrupts();
                    },
                    name: "output_val");

            Registers.PullupEn.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => pullupEn, writeCallback: (_, v) => pullupEn = (uint)v, name: "pullup_en");

            Registers.Drive.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => drive, writeCallback: (_, v) => drive = (uint)v, name: "drive");

            Registers.RiseIe.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => riseIe, writeCallback: (_, v) => { riseIe = (uint)v; UpdateInterrupts(); }, name: "rise_ie");

            Registers.RiseIp.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => riseIp, writeCallback: (_, v) => { riseIp &= ~(uint)v; UpdateInterrupts(); }, name: "rise_ip");

            Registers.FallIe.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => fallIe, writeCallback: (_, v) => { fallIe = (uint)v; UpdateInterrupts(); }, name: "fall_ie");

            Registers.FallIp.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => fallIp, writeCallback: (_, v) => { fallIp &= ~(uint)v; UpdateInterrupts(); }, name: "fall_ip");

            Registers.HighIe.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => highIe, writeCallback: (_, v) => { highIe = (uint)v; UpdateInterrupts(); }, name: "high_ie");

            Registers.HighIp.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => highIp, writeCallback: (_, v) => { highIp &= ~(uint)v; UpdateInterrupts(); }, name: "high_ip");

            Registers.LowIe.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => lowIe, writeCallback: (_, v) => { lowIe = (uint)v; UpdateInterrupts(); }, name: "low_ie");

            Registers.LowIp.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => lowIp, writeCallback: (_, v) => { lowIp &= ~(uint)v; UpdateInterrupts(); }, name: "low_ip");

            Registers.IofEn.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => iofEn, writeCallback: (_, v) => iofEn = (uint)v, name: "iof_en");

            Registers.IofSel.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => iofSel, writeCallback: (_, v) => iofSel = (uint)v, name: "iof_sel");

            Registers.OutputXor.Define(this)
                .WithValueField(0, 32, valueProviderCallback: _ => outputXor, writeCallback: (_, v) => { outputXor = (uint)v; UpdateInterrupts(); }, name: "output_xor");
        }

        private const int PinCount = 32;

        private uint externalInput;
        private uint inputEn;
        private uint outputEn;
        private uint outputVal;
        private uint pullupEn;
        private uint drive;
        private uint riseIe;
        private uint riseIp;
        private uint fallIe;
        private uint fallIp;
        private uint highIe;
        private uint highIp;
        private uint lowIe;
        private uint lowIp;
        private uint iofEn;
        private uint iofSel;
        private uint outputXor;

        private enum Registers : long
        {
            InputVal  = 0x00,
            InputEn   = 0x04,
            OutputEn  = 0x08,
            OutputVal = 0x0C,
            PullupEn  = 0x10,
            Drive     = 0x14,
            RiseIe    = 0x18,
            RiseIp    = 0x1C,
            FallIe    = 0x20,
            FallIp    = 0x24,
            HighIe    = 0x28,
            HighIp    = 0x2C,
            LowIe     = 0x30,
            LowIp     = 0x34,
            IofEn     = 0x38,
            IofSel    = 0x3C,
            OutputXor = 0x40,
        }
    }
}
