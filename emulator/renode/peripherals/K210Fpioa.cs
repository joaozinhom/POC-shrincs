using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    /*
     * Kendryte K210 Field Programmable IO Array (FPIOA) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/fpioa.h, lib/drivers/fpioa.c), base 0x502B0000.
     */
    public class K210Fpioa : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Fpioa(IMachine machine) : base(machine)
        {
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public uint GetIoConfig(int index)
        {
            return (index >= 0 && index < 48) ? ioRegs[index] : 0u;
        }

        public override void Reset()
        {
            base.Reset();
            for (int i = 0; i < ioRegs.Length; i++)
            {
                ioRegs[i] = 0;
            }
            for (int i = 0; i < 8; i++)
            {
                tieEn[i] = 0;
                tieVal[i] = 0;
            }
        }

        private void DefineRegisters()
        {
            for (int i = 0; i < 48; i++)
            {
                int idx = i;
                ((Registers)(idx * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => ioRegs[idx],
                        writeCallback: (_, val) => ioRegs[idx] = (uint)val & 0x7FFFFFFFu,
                        name: $"io_{idx}");
            }

            for (int i = 0; i < 8; i++)
            {
                int idx = i;
                ((Registers)(0x0C0 + idx * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => tieEn[idx],
                        writeCallback: (_, val) => tieEn[idx] = (uint)val,
                        name: $"tie_en_{idx}");

                ((Registers)(0x0E0 + idx * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => tieVal[idx],
                        writeCallback: (_, val) => tieVal[idx] = (uint)val,
                        name: $"tie_val_{idx}");
            }
        }

        private readonly uint[] ioRegs = new uint[48];
        private readonly uint[] tieEn = new uint[8];
        private readonly uint[] tieVal = new uint[8];

        private enum Registers : long
        {
            Io0    = 0x000,
            TieEn0 = 0x0C0,
            TieVal0 = 0x0E0,
        }
    }
}
