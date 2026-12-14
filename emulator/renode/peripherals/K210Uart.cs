using System.Collections.Generic;
using System.Text;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.UART
{
    /*
     * Kendryte K210 APB UART (UART1 / UART2 / UART3, DesignWare 16550-style) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/uart.h, lib/drivers/uart.c), bases 0x50210000..0x50230000,
     * PLIC sources 11..13.
     */
    public class K210Uart : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Uart(IMachine machine) : base(machine)
        {
            IRQ = new GPIO();
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public GPIO IRQ { get; }

        public string GetTxText() => txLog.ToString();

        public int TxByteCount => txLog.Length;

        public void InjectRxByte(byte value)
        {
            rxFifo.Enqueue(value);
            UpdateIrq();
        }

        public override void Reset()
        {
            base.Reset();
            rxFifo.Clear();
            txLog.Clear();
            dll = 0;
            dlh = 0;
            dlf = 0;
            ier = 0;
            fcr = 0;
            lcr = 0;
            mcr = 0;
            scr = 0;
            stet = 0;
            srt = 0;
            IRQ.Unset();
        }

        private bool IsDlab() => (lcr & 0x80u) != 0;

        private void UpdateIrq()
        {
            bool rxPending = rxFifo.Count > 0 && (ier & 0x01u) != 0;
            bool txPending = (ier & 0x02u) != 0;
            IRQ.Set(rxPending || txPending);
        }

        private void DefineRegisters()
        {
            Registers.RbrThrDll.Define(this)
                .WithValueField(0, 8,
                    valueProviderCallback: _ =>
                    {
                        if (IsDlab()) return dll;
                        byte b = rxFifo.Count > 0 ? rxFifo.Dequeue() : (byte)0;
                        UpdateIrq();
                        return b;
                    },
                    writeCallback: (_, v) =>
                    {
                        byte b = (byte)(v & 0xFFu);
                        if (IsDlab())
                        {
                            dll = b;
                        }
                        else
                        {
                            txLog.Append((char)b);
                            UpdateIrq();
                        }
                    },
                    name: "rbr_thr_dll")
                .WithReservedBits(8, 24);

            Registers.IerDlh.Define(this)
                .WithValueField(0, 8,
                    valueProviderCallback: _ => IsDlab() ? dlh : ier,
                    writeCallback: (_, v) =>
                    {
                        uint b = (uint)v & 0xFFu;
                        if (IsDlab()) dlh = b;
                        else { ier = b; UpdateIrq(); }
                    },
                    name: "ier_dlh")
                .WithReservedBits(8, 24);

            Registers.IirFcr.Define(this)
                .WithValueField(0, 8,
                    valueProviderCallback: _ =>
                    {
                        if (rxFifo.Count > 0 && (ier & 0x01u) != 0) return 0xC4u;
                        if ((ier & 0x02u) != 0) return 0xC2u;
                        return 0xC1u;
                    },
                    writeCallback: (_, v) => fcr = (uint)v & 0xFFu,
                    name: "iir_fcr")
                .WithReservedBits(8, 24);

            Registers.Lcr.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => lcr, writeCallback: (_, v) => lcr = (uint)v & 0xFFu, name: "lcr")
                .WithReservedBits(8, 24);

            Registers.Mcr.Define(this)
                .WithValueField(0, 8, valueProviderCallback: _ => mcr, writeCallback: (_, v) => mcr = (uint)v & 0xFFu, name: "mcr")
                .WithReservedBits(8, 24);

            Registers.Lsr.Define(this)
                .WithValueField(0, 8, FieldMode.Read,
                    valueProviderCallback: _ =>
                    {
                        uint val = 0x40u; // TEMT=1 (transmitter empty)
                        if (rxFifo.Count > 0) val |= 0x01u; // DR=1
                        // When PTIME (ier & 0x80) is set, K210 SDK polls bit 5 == 0 for TX FIFO not full.
                        // When PTIME is clear, standard 16550 THRE bit 5 = 1.
                        if ((ier & 0x80u) == 0) val |= 0x20u;
                        return val;
                    },
                    name: "lsr")
                .WithReservedBits(8, 24);

            Registers.Msr.Define(this).WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => 0u, name: "msr").WithReservedBits(8, 24);
            Registers.Scr.Define(this).WithValueField(0, 8, valueProviderCallback: _ => scr, writeCallback: (_, v) => scr = (uint)v & 0xFFu, name: "scr").WithReservedBits(8, 24);
            Registers.Usr.Define(this).WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => 0x06u, name: "usr").WithReservedBits(8, 24);
            Registers.Tfl.Define(this).WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => 0u, name: "tfl").WithReservedBits(8, 24);
            Registers.Rfl.Define(this).WithValueField(0, 8, FieldMode.Read, valueProviderCallback: _ => (uint)rxFifo.Count, name: "rfl").WithReservedBits(8, 24);
            Registers.Srt.Define(this).WithValueField(0, 8, valueProviderCallback: _ => srt, writeCallback: (_, v) => srt = (uint)v & 0xFFu, name: "srt").WithReservedBits(8, 24);
            Registers.Stet.Define(this).WithValueField(0, 8, valueProviderCallback: _ => stet, writeCallback: (_, v) => stet = (uint)v & 0xFFu, name: "stet").WithReservedBits(8, 24);
            Registers.Dlf.Define(this).WithValueField(0, 8, valueProviderCallback: _ => dlf, writeCallback: (_, v) => dlf = (uint)v & 0xFFu, name: "dlf").WithReservedBits(8, 24);
        }

        private readonly Queue<byte> rxFifo = new Queue<byte>();
        private readonly StringBuilder txLog = new StringBuilder();
        private uint dll;
        private uint dlh;
        private uint dlf;
        private uint ier;
        private uint fcr;
        private uint lcr;
        private uint mcr;
        private uint scr;
        private uint srt;
        private uint stet;

        private enum Registers : long
        {
            RbrThrDll = 0x00,
            IerDlh    = 0x04,
            IirFcr    = 0x08,
            Lcr       = 0x0C,
            Mcr       = 0x10,
            Lsr       = 0x14,
            Msr       = 0x18,
            Scr       = 0x1C,
            Usr       = 0x7C,
            Tfl       = 0x80,
            Rfl       = 0x84,
            Srt       = 0x9C,
            Stet      = 0xA0,
            Dlf       = 0xC0,
        }
    }
}
