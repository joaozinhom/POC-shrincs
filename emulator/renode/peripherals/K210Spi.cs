using System;
using System.Collections.Generic;
using System.Linq;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.SPI
{
    public interface IK210SpiDevice : IPeripheral
    {
        void OnSelect(int chipSelect);
        void OnDeselect();
        byte TransferByte(byte txByte);
        string GetStats();
    }

    public interface IK210FlashDevice : IK210SpiDevice
    {
        void LoadBinary(string path, uint offset = 0);
        void DumpBinary(string path, uint offset, uint length);
        void WriteByte(uint offset, byte value);
    }

    /*
     * Kendryte K210 Master SPI Controller (SPI0 / SPI1 / SPI3, DesignWare SSI-style) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/spi.h, lib/drivers/spi.c).
     * Handles the critical ctrlr0 bitfield layout difference between SPI0/1 and SPI3.
     */
    public class K210Spi : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Spi(IMachine machine, bool isSpi3 = false) : base(machine)
        {
            this.isSpi3 = isSpi3;
            IRQ = new GPIO();
            DefineRegisters();
            Reset();
        }

        public long Size => 0x200;

        public GPIO IRQ { get; }

        public void AttachDevice(int chipSelect, IK210SpiDevice device)
        {
            devices[chipSelect] = device;
        }

        public string GetDeviceStats(int chipSelect)
        {
            return devices.TryGetValue(chipSelect, out var dev) ? dev.GetStats() : "none";
        }

        public void LoadFlashBinary(int chipSelect, string path, uint offset = 0)
        {
            if (devices.TryGetValue(chipSelect, out var dev) && dev is IK210FlashDevice flash)
            {
                flash.LoadBinary(path, offset);
            }
            else
            {
                this.Log(LogLevel.Error, "No IK210FlashDevice attached on CS {0}", chipSelect);
            }
        }

        public void DumpFlashBinary(int chipSelect, string path, uint offset, uint length)
        {
            if (devices.TryGetValue(chipSelect, out var dev) && dev is IK210FlashDevice flash)
            {
                flash.DumpBinary(path, offset, length);
            }
            else
            {
                this.Log(LogLevel.Error, "No IK210FlashDevice attached on CS {0}", chipSelect);
            }
        }

        public void WriteFlashByte(int chipSelect, uint offset, byte value)
        {
            if (devices.TryGetValue(chipSelect, out var dev) && dev is IK210FlashDevice flash)
            {
                flash.WriteByte(offset, value);
            }
            else
            {
                this.Log(LogLevel.Error, "No IK210FlashDevice attached on CS {0}", chipSelect);
            }
        }

        public override void Reset()
        {
            base.Reset();
            ctrlr0 = 0;
            ctrlr1 = 0;
            ssienr = 0;
            ser = 0;
            baudr = 0x14;
            txftlr = 0;
            rxftlr = 0;
            imr = 0;
            dmacr = 0;
            dmatdlr = 0;
            dmardlr = 0;
            spiCtrlr0 = 0;
            endian = 0;
            txQueue.Clear();
            rxQueue.Clear();
            activeDevice = null;
            IRQ.Unset();
        }

        private int GetTmod()
        {
            // SPI3: TMOD at [11:10]; SPI0/1: TMOD at [9:8]
            return isSpi3 ? (int)((ctrlr0 >> 10) & 0x3u) : (int)((ctrlr0 >> 8) & 0x3u);
        }

        private int GetFrameBytes()
        {
            // SPI3: DFS at [4:0]; SPI0/1: DFS at [20:16]
            int dfs = isSpi3 ? (int)(ctrlr0 & 0x1Fu) : (int)((ctrlr0 >> 16) & 0x1Fu);
            int bits = dfs + 1;
            if (bits <= 8) return 1;
            if (bits <= 16) return 2;
            return 4;
        }

        private IK210SpiDevice ResolveActiveDevice()
        {
            for (int cs = 0; cs < 4; cs++)
            {
                if (((ser >> cs) & 1u) != 0 && devices.TryGetValue(cs, out var dev))
                {
                    return dev;
                }
            }
            return null;
        }

        private void FlushTransactionIfActive()
        {
            if (ssienr == 0 || ser == 0)
            {
                return;
            }
            var dev = ResolveActiveDevice();
            if (dev == null)
            {
                txQueue.Clear();
                return;
            }
            if (activeDevice != dev)
            {
                activeDevice?.OnDeselect();
                activeDevice = dev;
                for (int cs = 0; cs < 4; cs++)
                {
                    if (((ser >> cs) & 1u) != 0)
                    {
                        activeDevice.OnSelect(cs);
                        break;
                    }
                }
            }

            int tmod = GetTmod();
            int frameBytes = GetFrameBytes();

            if (tmod == 1) // TRANS only
            {
                while (txQueue.Count > 0)
                {
                    uint word = txQueue.Dequeue();
                    TransferWordTx(activeDevice, word, frameBytes, captureRx: false);
                }
            }
            else if (tmod == 0) // TRANS_RECV full duplex
            {
                while (txQueue.Count > 0)
                {
                    uint word = txQueue.Dequeue();
                    uint rx = TransferWordTx(activeDevice, word, frameBytes, captureRx: true);
                    rxQueue.Enqueue(rx);
                }
            }
            else if (tmod == 3) // EEROM: TX command bytes first, then clock (ctrlr1 + 1) RX frames
            {
                if (txQueue.Count > 0)
                {
                    while (txQueue.Count > 0)
                    {
                        uint word = txQueue.Dequeue();
                        TransferWordTx(activeDevice, word, frameBytes, captureRx: false);
                    }
                    uint rxFrames = (ctrlr1 & 0xFFFFu) + 1u;
                    for (uint i = 0; i < rxFrames; i++)
                    {
                        uint rx = ReadWordFromDevice(activeDevice, frameBytes);
                        rxQueue.Enqueue(rx);
                    }
                }
            }
            else if (tmod == 2) // RECV only: trigger on dummy TX word
            {
                if (txQueue.Count > 0)
                {
                    txQueue.Clear();
                    uint rxFrames = (ctrlr1 & 0xFFFFu) + 1u;
                    for (uint i = 0; i < rxFrames; i++)
                    {
                        uint rx = ReadWordFromDevice(activeDevice, frameBytes);
                        rxQueue.Enqueue(rx);
                    }
                }
            }
        }

        private uint TransferWordTx(IK210SpiDevice dev, uint word, int frameBytes, bool captureRx)
        {
            uint rx = 0;
            if (frameBytes == 1)
            {
                byte r = dev.TransferByte((byte)(word & 0xFFu));
                return captureRx ? r : 0u;
            }
            if (frameBytes == 2)
            {
                byte b0 = (byte)((word >> 8) & 0xFFu);
                byte b1 = (byte)(word & 0xFFu);
                byte r0 = dev.TransferByte(b0);
                byte r1 = dev.TransferByte(b1);
                rx = ((uint)r0 << 8) | r1;
                return captureRx ? rx : 0u;
            }
            // 32-bit frame
            for (int i = 3; i >= 0; i--)
            {
                byte tx = (byte)((word >> (i * 8)) & 0xFFu);
                byte r = dev.TransferByte(tx);
                rx = (rx << 8) | r;
            }
            return captureRx ? rx : 0u;
        }

        private uint ReadWordFromDevice(IK210SpiDevice dev, int frameBytes)
        {
            uint rx = 0;
            for (int i = 0; i < frameBytes; i++)
            {
                rx = (rx << 8) | dev.TransferByte(0xFF);
            }
            return rx;
        }

        private void DefineRegisters()
        {
            Registers.Ctrlr0.Define(this).WithValueField(0, 32, valueProviderCallback: _ => ctrlr0, writeCallback: (_, v) => ctrlr0 = (uint)v, name: "ctrlr0");
            Registers.Ctrlr1.Define(this).WithValueField(0, 32, valueProviderCallback: _ => ctrlr1, writeCallback: (_, v) => ctrlr1 = (uint)v, name: "ctrlr1");
            Registers.Ssienr.Define(this).WithValueField(0, 32,
                valueProviderCallback: _ => ssienr,
                writeCallback: (_, v) =>
                {
                    ssienr = (uint)v & 1u;
                    if (ssienr == 0)
                    {
                        activeDevice?.OnDeselect();
                        activeDevice = null;
                        txQueue.Clear();
                    }
                    else
                    {
                        FlushTransactionIfActive();
                    }
                },
                name: "ssienr");

            Registers.Ser.Define(this).WithValueField(0, 32,
                valueProviderCallback: _ => ser,
                writeCallback: (_, v) =>
                {
                    ser = (uint)v & 0xFu;
                    if (ser == 0)
                    {
                        activeDevice?.OnDeselect();
                        activeDevice = null;
                    }
                    else
                    {
                        FlushTransactionIfActive();
                    }
                },
                name: "ser");

            Registers.Baudr.Define(this, 0x14).WithValueField(0, 32, valueProviderCallback: _ => baudr, writeCallback: (_, v) => baudr = (uint)v, name: "baudr");
            Registers.Txftlr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => txftlr, writeCallback: (_, v) => txftlr = (uint)v, name: "txftlr");
            Registers.Rxftlr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => rxftlr, writeCallback: (_, v) => rxftlr = (uint)v, name: "rxftlr");
            Registers.Txflr.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => (uint)txQueue.Count, name: "txflr");
            Registers.Rxflr.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => (uint)rxQueue.Count, name: "rxflr");
            Registers.Sr.Define(this).WithValueField(0, 32, FieldMode.Read,
                valueProviderCallback: _ =>
                {
                    uint sr = 0x02u; // TFNF = 1 (TX FIFO not full)
                    if (txQueue.Count == 0) sr |= 0x04u; // TFE = 1, BUSY = 0
                    if (rxQueue.Count > 0) sr |= 0x08u; // RFNE = 1
                    return sr;
                },
                name: "sr");

            Registers.Imr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => imr, writeCallback: (_, v) => imr = (uint)v, name: "imr");
            Registers.Isr.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => 0u, name: "isr");
            Registers.Risr.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => 0u, name: "risr");
            Registers.Icr.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => 0u, name: "icr");
            Registers.Dmacr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => dmacr, writeCallback: (_, v) => dmacr = (uint)v, name: "dmacr");
            Registers.Dmatdlr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => dmatdlr, writeCallback: (_, v) => dmatdlr = (uint)v, name: "dmatdlr");
            Registers.Dmardlr.Define(this).WithValueField(0, 32, valueProviderCallback: _ => dmardlr, writeCallback: (_, v) => dmardlr = (uint)v, name: "dmardlr");

            for (int i = 0; i < 36; i++)
            {
                ((Registers)(0x60 + i * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => rxQueue.Count > 0 ? rxQueue.Dequeue() : 0u,
                        writeCallback: (_, v) =>
                        {
                            txQueue.Enqueue((uint)v);
                            FlushTransactionIfActive();
                        },
                        name: $"dr_{i}");
            }

            Registers.SpiCtrlr0.Define(this).WithValueField(0, 32, valueProviderCallback: _ => spiCtrlr0, writeCallback: (_, v) => spiCtrlr0 = (uint)v, name: "spi_ctrlr0");
            Registers.Endian.Define(this).WithValueField(0, 32, valueProviderCallback: _ => endian, writeCallback: (_, v) => endian = (uint)v & 1u, name: "endian");
        }

        private readonly bool isSpi3;
        private readonly Dictionary<int, IK210SpiDevice> devices = new Dictionary<int, IK210SpiDevice>();
        private readonly Queue<uint> txQueue = new Queue<uint>();
        private readonly Queue<uint> rxQueue = new Queue<uint>();
        private IK210SpiDevice activeDevice;

        private uint ctrlr0;
        private uint ctrlr1;
        private uint ssienr;
        private uint ser;
        private uint baudr;
        private uint txftlr;
        private uint rxftlr;
        private uint imr;
        private uint dmacr;
        private uint dmatdlr;
        private uint dmardlr;
        private uint spiCtrlr0;
        private uint endian;

        private enum Registers : long
        {
            Ctrlr0    = 0x00,
            Ctrlr1    = 0x04,
            Ssienr    = 0x08,
            Ser       = 0x10,
            Baudr     = 0x14,
            Txftlr    = 0x18,
            Rxftlr    = 0x1C,
            Txflr     = 0x20,
            Rxflr     = 0x24,
            Sr        = 0x28,
            Imr       = 0x2C,
            Isr       = 0x30,
            Risr      = 0x34,
            Icr       = 0x48,
            Dmacr     = 0x4C,
            Dmatdlr   = 0x50,
            Dmardlr   = 0x54,
            SpiCtrlr0 = 0xF4,
            Endian    = 0x118,
        }
    }
}
