using System;
using System.IO;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;

namespace Antmicro.Renode.Peripherals.SPI
{
    /*
     * W25Q128 (16 MiB) SPI NOR Flash attached to K210 SPI3 CS0.
     * Command set verified against Krux MaixPy components/drivers/flash/src/w25qxx.c:
     * 0x90 READ_ID (0xEF, 0x17), 0x9F JEDEC_ID (0xEF, 0x40, 0x18),
     * 0x06/0x04 WREN/WRDI, 0x05/0x35/0x15 RDSR1/2/3, 0x01/0x31 WRSR1/2,
     * 0x03 READ, 0x0B FAST_READ, 0x02 PAGE_PROGRAM (NOR AND semantics),
     * 0x20 SECTOR_ERASE (4 KiB), 0x52 BLOCK_32K, 0xD8 BLOCK_64K, 0xC7/0x60 CHIP_ERASE.
     */
    public class K210W25qxxFlash : IK210FlashDevice
    {
        public K210W25qxxFlash(K210Spi controller, int chipSelect = 0, int sizeBytes = 16 * 1024 * 1024)
        {
            flash = new byte[sizeBytes];
            Reset();
            controller.AttachDevice(chipSelect, this);
        }

        public void Reset()
        {
            for (int i = 0; i < flash.Length; i++)
            {
                flash[i] = 0xFF;
            }
            sr1 = 0;
            sr2 = 0;
            sr3 = 0;
            writeEnabled = false;
            ResetTransaction();
        }

        public void LoadBinary(string path, uint offset = 0)
        {
            byte[] data = File.ReadAllBytes(path);
            if ((long)offset + data.Length > flash.Length)
            {
                throw new ArgumentException($"Binary exceeds flash size ({offset} + {data.Length} > {flash.Length})");
            }
            Array.Copy(data, 0, flash, (int)offset, data.Length);
        }

        public void DumpBinary(string path, uint offset, uint length)
        {
            if ((long)offset + length > flash.Length)
            {
                throw new ArgumentException($"Dump exceeds flash size ({offset} + {length} > {flash.Length})");
            }
            byte[] slice = new byte[length];
            Array.Copy(flash, (int)offset, slice, 0, (int)length);
            File.WriteAllBytes(path, slice);
        }

        public void WriteByte(uint offset, byte value)
        {
            if (offset < flash.Length)
            {
                flash[offset] = value;
            }
        }

        public byte ReadByte(uint offset)
        {
            return offset < flash.Length ? flash[offset] : (byte)0xFF;
        }

        public string GetStats()
        {
            return $"size={flash.Length} sr1=0x{sr1:X2} sr2=0x{sr2:X2}";
        }

        public void OnSelect(int chipSelect)
        {
            ResetTransaction();
        }

        public void OnDeselect()
        {
            if (cmd == 0x02 || cmd == 0x20 || cmd == 0x52 || cmd == 0xD8 || cmd == 0xC7 || cmd == 0x60 || cmd == 0x01 || cmd == 0x31)
            {
                writeEnabled = false;
                sr1 &= unchecked((byte)~0x02);
            }
            ResetTransaction();
        }

        public byte TransferByte(byte txByte)
        {
            if (byteIndex == 0)
            {
                cmd = txByte;
                byteIndex = 1;
                if (cmd == 0x06) // WRITE_ENABLE
                {
                    writeEnabled = true;
                    sr1 |= 0x02;
                }
                else if (cmd == 0x04) // WRITE_DISABLE
                {
                    writeEnabled = false;
                    sr1 &= unchecked((byte)~0x02);
                }
                else if ((cmd == 0xC7 || cmd == 0x60) && writeEnabled) // CHIP_ERASE
                {
                    for (int i = 0; i < flash.Length; i++) flash[i] = 0xFF;
                }
                return 0xFF;
            }

            int idx = byteIndex++;
            switch (cmd)
            {
                case 0x90: // READ_ID: 3 addr bytes then manuf (0xEF), dev (0x17)
                    if (idx < 4) return 0xFF;
                    return ((idx - 4) & 1) == 0 ? (byte)0xEF : (byte)0x17;

                case 0x9F: // JEDEC_ID
                    if (idx == 1) return 0xEF;
                    if (idx == 2) return 0x40;
                    if (idx == 3) return 0x18;
                    return 0xFF;

                case 0x05: return (byte)(sr1 & ~0x01); // never busy in functional model
                case 0x35: return sr2;
                case 0x15: return sr3;

                case 0x01:
                    if (writeEnabled)
                    {
                        if (idx == 1) sr1 = (byte)((sr1 & 0x03) | (txByte & 0xFC));
                        else if (idx == 2) sr2 = txByte;
                    }
                    return 0xFF;

                case 0x31:
                    if (writeEnabled && idx == 1) sr2 = txByte;
                    return 0xFF;

                case 0x03: // READ_DATA
                    if (idx <= 3)
                    {
                        address = (address << 8) | txByte;
                        return 0xFF;
                    }
                    return ReadFlashAndAdvance();

                case 0x0B: // FAST_READ (1 dummy byte at idx == 4)
                    if (idx <= 3)
                    {
                        address = (address << 8) | txByte;
                        return 0xFF;
                    }
                    if (idx == 4) return 0xFF;
                    return ReadFlashAndAdvance();

                case 0x02: // PAGE_PROGRAM (256-byte page wrap, NOR AND semantics)
                    if (idx <= 3)
                    {
                        address = (address << 8) | txByte;
                        if (idx == 3) pageBase = address & ~0xFFu;
                        return 0xFF;
                    }
                    if (writeEnabled && address < flash.Length)
                    {
                        flash[address] &= txByte;
                        address = pageBase | ((address + 1u) & 0xFFu);
                    }
                    return 0xFF;

                case 0x20: // SECTOR_ERASE 4 KiB
                    return HandleErase(idx, txByte, 4096u);

                case 0x52: // BLOCK_32K_ERASE
                    return HandleErase(idx, txByte, 32768u);

                case 0xD8: // BLOCK_64K_ERASE
                    return HandleErase(idx, txByte, 65536u);

                default:
                    return 0xFF;
            }
        }

        private byte HandleErase(int idx, byte txByte, uint eraseSize)
        {
            if (idx <= 3)
            {
                address = (address << 8) | txByte;
                if (idx == 3 && writeEnabled)
                {
                    uint baseAddr = address & ~(eraseSize - 1u);
                    for (uint i = 0; i < eraseSize && (baseAddr + i) < flash.Length; i++)
                    {
                        flash[baseAddr + i] = 0xFF;
                    }
                }
            }
            return 0xFF;
        }

        private byte ReadFlashAndAdvance()
        {
            byte val = address < flash.Length ? flash[address] : (byte)0xFF;
            address = (address + 1u) % (uint)flash.Length;
            return val;
        }

        private void ResetTransaction()
        {
            cmd = 0;
            byteIndex = 0;
            address = 0;
            pageBase = 0;
        }

        private readonly byte[] flash;
        private byte sr1;
        private byte sr2;
        private byte sr3;
        private bool writeEnabled;
        private byte cmd;
        private int byteIndex;
        private uint address;
        private uint pageBase;
    }
}
