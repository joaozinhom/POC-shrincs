using System;
using System.Collections.Generic;
using System.IO;

namespace Antmicro.Renode.Peripherals.SPI
{
    /*
     * SPI-mode SDHC block storage model attached to K210 SPI1 CS0.
     * Supports CMD0, CMD8, CMD55+ACMD41, CMD58 (SDHC CCS=1), CMD17 (read 512B sector),
     * and CMD24 (write 512B sector).
     */
    public class K210SdCard : IK210SpiDevice
    {
        public K210SdCard(K210Spi controller, int chipSelect = 0, int sectorCount = 8192)
        {
            storage = new byte[sectorCount * 512];
            Reset();
            controller.AttachDevice(chipSelect, this);
        }

        public void Reset()
        {
            Array.Clear(storage, 0, storage.Length);
            initialized = false;
            nextIsAppCmd = false;
            ResetTransfer();
        }

        public void LoadImage(string path)
        {
            byte[] data = File.ReadAllBytes(path);
            Array.Copy(data, 0, storage, 0, Math.Min(data.Length, storage.Length));
        }

        public byte ReadByte(uint offset) => offset < storage.Length ? storage[offset] : (byte)0xFF;

        public string GetStats() => $"sectors={storage.Length / 512} initialized={initialized}";

        public void OnSelect(int chipSelect)
        {
            ResetTransfer();
        }

        public void OnDeselect()
        {
            ResetTransfer();
        }

        public byte TransferByte(byte txByte)
        {
            if (writeState == WriteState.WaitToken)
            {
                if (txByte == 0xFE)
                {
                    writeState = WriteState.ReceiveData;
                    writeOffset = 0;
                }
                return 0xFF;
            }
            if (writeState == WriteState.ReceiveData)
            {
                if (writeOffset < 512)
                {
                    long pos = (long)writeSector * 512 + writeOffset;
                    if (pos < storage.Length) storage[pos] = txByte;
                }
                writeOffset++;
                if (writeOffset == 514) // 512 data + 2 CRC bytes
                {
                    writeState = WriteState.None;
                    return 0x05; // data accepted token
                }
                return 0xFF;
            }

            if (responseQueue.Count > 0)
            {
                return responseQueue.Dequeue();
            }

            if (cmdLen == 0)
            {
                if ((txByte & 0xC0) != 0x40)
                {
                    return 0xFF;
                }
            }

            cmdBuf[cmdLen++] = txByte;
            if (cmdLen < 6)
            {
                return 0xFF;
            }

            int cmd = cmdBuf[0] & 0x3F;
            uint arg = ((uint)cmdBuf[1] << 24) | ((uint)cmdBuf[2] << 16) | ((uint)cmdBuf[3] << 8) | cmdBuf[4];
            cmdLen = 0;
            HandleCommand(cmd, arg);
            return responseQueue.Count > 0 ? responseQueue.Dequeue() : (byte)0xFF;
        }

        private void HandleCommand(int cmd, uint arg)
        {
            if (nextIsAppCmd)
            {
                nextIsAppCmd = false;
                if (cmd == 41) // ACMD41
                {
                    initialized = true;
                    responseQueue.Enqueue(0x00);
                    return;
                }
            }

            switch (cmd)
            {
                case 0: // CMD0 GO_IDLE_STATE
                    initialized = false;
                    responseQueue.Enqueue(0x01);
                    break;
                case 8: // CMD8 SEND_IF_COND
                    responseQueue.Enqueue(0x01);
                    responseQueue.Enqueue(0x00);
                    responseQueue.Enqueue(0x00);
                    responseQueue.Enqueue(0x01);
                    responseQueue.Enqueue((byte)(arg & 0xFFu));
                    break;
                case 55: // CMD55 APP_CMD
                    nextIsAppCmd = true;
                    responseQueue.Enqueue(initialized ? (byte)0x00 : (byte)0x01);
                    break;
                case 58: // CMD58 READ_OCR (SDHC CCS=1, powered up)
                    responseQueue.Enqueue(0x00);
                    responseQueue.Enqueue(0xC0);
                    responseQueue.Enqueue(0xFF);
                    responseQueue.Enqueue(0x80);
                    responseQueue.Enqueue(0x00);
                    break;
                case 17: // CMD17 READ_SINGLE_BLOCK
                    responseQueue.Enqueue(0x00);
                    responseQueue.Enqueue(0xFE);
                    long readBase = (long)arg * 512;
                    for (int i = 0; i < 512; i++)
                    {
                        responseQueue.Enqueue((readBase + i) < storage.Length ? storage[readBase + i] : (byte)0x00);
                    }
                    responseQueue.Enqueue(0x00);
                    responseQueue.Enqueue(0x00);
                    break;
                case 24: // CMD24 WRITE_BLOCK
                    responseQueue.Enqueue(0x00);
                    writeSector = arg;
                    writeState = WriteState.WaitToken;
                    writeOffset = 0;
                    break;
                default:
                    responseQueue.Enqueue(0x05); // illegal command
                    break;
            }
        }

        private void ResetTransfer()
        {
            cmdLen = 0;
            responseQueue.Clear();
            writeState = WriteState.None;
            writeOffset = 0;
        }

        private readonly byte[] storage;
        private readonly byte[] cmdBuf = new byte[6];
        private readonly Queue<byte> responseQueue = new Queue<byte>();
        private int cmdLen;
        private bool initialized;
        private bool nextIsAppCmd;
        private uint writeSector;
        private WriteState writeState;
        private int writeOffset;

        private enum WriteState
        {
            None,
            WaitToken,
            ReceiveData,
        }
    }
}
