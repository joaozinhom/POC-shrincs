using System.Collections.Generic;
using System.Collections.ObjectModel;
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.DMA
{
    /*
     * Kendryte K210 6-channel AXI DMA Controller (DMAC) model.
     * Source: kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     * (lib/drivers/include/dmac.h, lib/drivers/dmac.c), base 0x50000000,
     * PLIC sources 27..32 (IRQN_DMA0..IRQN_DMA5).
     */
    public class K210Dmac : IQuadWordPeripheral, IDoubleWordPeripheral, IKnownSize, INumberedGPIOOutput
    {
        public K210Dmac(IMachine machine)
        {
            this.sysbus = machine.GetSystemBus(this);
            var dict = new Dictionary<int, IGPIO>();
            for (int i = 0; i < ChannelCount; i++)
            {
                dict[i] = new GPIO();
                channels[i] = new ChannelState();
            }
            Connections = new ReadOnlyDictionary<int, IGPIO>(dict);
            Reset();
        }

        public long Size => 0x800;

        public IReadOnlyDictionary<int, IGPIO> Connections { get; }

        public ulong TotalTransfers => totalTransfers;

        public void Reset()
        {
            cfg = 0;
            chen = 0;
            comIntStatus = 0;
            comIntStatusEn = 0;
            comIntSignalEn = 0;
            totalTransfers = 0;
            for (int i = 0; i < ChannelCount; i++)
            {
                channels[i].Reset();
                Connections[i].Unset();
            }
        }

        public ulong ReadQuadWord(long offset)
        {
            if (offset >= 0x100 && offset < 0x700)
            {
                int ch = (int)((offset - 0x100) / 0x100);
                long reg = (offset - 0x100) % 0x100;
                return ReadChannel(ch, reg);
            }
            switch (offset)
            {
                case 0x00: return 0x0000000000000001UL; // id
                case 0x08: return 0x000000003130302AUL; // compver
                case 0x10: return cfg;
                case 0x18: return chen;
                case 0x30: return ComputeGlobalIntStatus();
                case 0x40: return comIntStatusEn;
                case 0x48: return comIntSignalEn;
                case 0x50: return comIntStatus;
                case 0x58: return 0UL; // reset self-clears
                default:   return 0UL;
            }
        }

        public void WriteQuadWord(long offset, ulong value)
        {
            if (offset >= 0x100 && offset < 0x700)
            {
                int ch = (int)((offset - 0x100) / 0x100);
                long reg = (offset - 0x100) % 0x100;
                WriteChannel(ch, reg, value);
                return;
            }
            switch (offset)
            {
                case 0x10:
                    cfg = value & 0x3UL;
                    UpdateIrqs();
                    break;
                case 0x18:
                    HandleChenWrite(value);
                    break;
                case 0x38:
                    comIntStatus &= ~value;
                    break;
                case 0x40:
                    comIntStatusEn = value;
                    break;
                case 0x48:
                    comIntSignalEn = value;
                    break;
                case 0x58:
                    if ((value & 1UL) != 0)
                    {
                        Reset();
                    }
                    break;
            }
        }

        public uint ReadDoubleWord(long offset)
        {
            ulong q = ReadQuadWord(offset & ~7L);
            return ((offset & 4L) != 0) ? (uint)(q >> 32) : (uint)q;
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            long aligned = offset & ~7L;
            ulong q = ReadQuadWord(aligned);
            if ((offset & 4L) != 0)
            {
                q = (q & 0xFFFFFFFFUL) | ((ulong)value << 32);
            }
            else
            {
                q = (q & 0xFFFFFFFF00000000UL) | value;
            }
            WriteQuadWord(aligned, q);
        }

        private ulong ReadChannel(int ch, long reg)
        {
            var c = channels[ch];
            switch (reg)
            {
                case 0x00: return c.Sar;
                case 0x08: return c.Dar;
                case 0x10: return c.BlockTs;
                case 0x18: return c.Ctl;
                case 0x20: return c.Cfg;
                case 0x28: return c.Llp;
                case 0x30: return c.Status;
                case 0x80: return c.IntStatusEn;
                case 0x88: return c.IntStatus;
                case 0x90: return c.IntSignalEn;
                default:   return 0UL;
            }
        }

        private void WriteChannel(int ch, long reg, ulong value)
        {
            var c = channels[ch];
            switch (reg)
            {
                case 0x00: c.Sar = value; break;
                case 0x08: c.Dar = value; break;
                case 0x10: c.BlockTs = value & 0x3FFFFFUL; break;
                case 0x18: c.Ctl = value; break;
                case 0x20: c.Cfg = value; break;
                case 0x28: c.Llp = value; break;
                case 0x80: c.IntStatusEn = value; break;
                case 0x90: c.IntSignalEn = value; UpdateIrqs(); break;
                case 0x98:
                    c.IntStatus &= ~value;
                    UpdateIrqs();
                    break;
            }
        }

        private void HandleChenWrite(ulong value)
        {
            for (int ch = 0; ch < ChannelCount; ch++)
            {
                bool we = ((value >> (8 + ch)) & 1UL) != 0;
                if (!we) continue;
                bool en = ((value >> ch) & 1UL) != 0;
                if (en)
                {
                    chen |= (1UL << ch);
                    if ((cfg & 1UL) != 0)
                    {
                        ExecuteChannelTransfer(ch);
                    }
                }
                else
                {
                    chen &= ~(1UL << ch);
                }
            }
        }

        private void ExecuteChannelTransfer(int ch)
        {
            var c = channels[ch];
            ulong count = (c.BlockTs & 0x3FFFFFUL) + 1UL;
            int srcWidthPow = (int)((c.Ctl >> 8) & 0x7UL);
            int dstWidthPow = (int)((c.Ctl >> 11) & 0x7UL);
            uint srcWidth = (uint)(1 << srcWidthPow);
            uint dstWidth = (uint)(1 << dstWidthPow);
            bool srcNoInc = ((c.Ctl >> 4) & 1UL) != 0;
            bool dstNoInc = ((c.Ctl >> 6) & 1UL) != 0;

            ulong srcAddr = c.Sar;
            ulong dstAddr = c.Dar;

            // Total bytes transferred = count * srcWidth
            ulong totalBytes = count * srcWidth;
            ulong transferred = 0;

            // Fast aligned transfer matching requested bus widths (1, 2, 4, 8 bytes)
            while (transferred < totalBytes)
            {
                if (srcWidth == 8 && dstWidth == 8 && (totalBytes - transferred) >= 8)
                {
                    ulong data = sysbus.ReadQuadWord(srcAddr);
                    sysbus.WriteQuadWord(dstAddr, data);
                    if (!srcNoInc) srcAddr += 8;
                    if (!dstNoInc) dstAddr += 8;
                    transferred += 8;
                }
                else if (srcWidth == 4 && dstWidth == 4 && (totalBytes - transferred) >= 4)
                {
                    uint data = sysbus.ReadDoubleWord(srcAddr);
                    sysbus.WriteDoubleWord(dstAddr, data);
                    if (!srcNoInc) srcAddr += 4;
                    if (!dstNoInc) dstAddr += 4;
                    transferred += 4;
                }
                else if (srcWidth == 2 && dstWidth == 2 && (totalBytes - transferred) >= 2)
                {
                    ushort data = sysbus.ReadWord(srcAddr);
                    sysbus.WriteWord(dstAddr, data);
                    if (!srcNoInc) srcAddr += 2;
                    if (!dstNoInc) dstAddr += 2;
                    transferred += 2;
                }
                else
                {
                    byte data = sysbus.ReadByte(srcAddr);
                    sysbus.WriteByte(dstAddr, data);
                    if (!srcNoInc) srcAddr += 1;
                    if (!dstNoInc) dstAddr += 1;
                    transferred += 1;
                }
            }

            c.Sar = srcAddr;
            c.Dar = dstAddr;
            c.Status = count;
            // Mark DMA_TFR_DONE (bit 1) and BLOCK_TFR_DONE (bit 0)
            c.IntStatus |= 0x3UL;
            chen &= ~(1UL << ch);
            totalTransfers++;
            UpdateIrqs();
        }

        private ulong ComputeGlobalIntStatus()
        {
            ulong status = 0;
            for (int ch = 0; ch < ChannelCount; ch++)
            {
                if ((channels[ch].IntStatus & channels[ch].IntStatusEn) != 0)
                {
                    status |= (1UL << ch);
                }
            }
            return status;
        }

        private void UpdateIrqs()
        {
            bool globalIntEn = (cfg & 2UL) != 0;
            for (int ch = 0; ch < ChannelCount; ch++)
            {
                bool active = globalIntEn && ((channels[ch].IntStatus & channels[ch].IntSignalEn) != 0);
                Connections[ch].Set(active);
            }
        }

        private const int ChannelCount = 6;
        private readonly IBusController sysbus;
        private readonly ChannelState[] channels = new ChannelState[ChannelCount];
        private ulong cfg;
        private ulong chen;
        private ulong comIntStatus;
        private ulong comIntStatusEn;
        private ulong comIntSignalEn;
        private ulong totalTransfers;

        private sealed class ChannelState
        {
            public ulong Sar;
            public ulong Dar;
            public ulong BlockTs;
            public ulong Ctl;
            public ulong Cfg;
            public ulong Llp;
            public ulong Status;
            public ulong IntStatusEn;
            public ulong IntStatus;
            public ulong IntSignalEn;

            public void Reset()
            {
                Sar = 0; Dar = 0; BlockTs = 0; Ctl = 0; Cfg = 0; Llp = 0;
                Status = 0; IntStatusEn = 0; IntStatus = 0; IntSignalEn = 0;
            }
        }
    }
}
