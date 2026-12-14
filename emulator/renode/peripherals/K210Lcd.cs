using System;
using System.IO;
using Antmicro.Renode.Peripherals.GPIOPort;

namespace Antmicro.Renode.Peripherals.SPI
{
    /*
     * SPI LCD framebuffer model (320x480 RGB565 for Maix Amigo) attached to K210 SPI0 CS0.
     * Tracks DCX via a GPIOHS pin (0 = command, 1 = data) supporting CASET (0x2A),
     * RASET (0x2B), and RAMWR (0x2C), with deterministic FNV-1a framebuffer checksum
     * and PPM export for headless framebuffer verification.
     */
    public class K210Lcd : IK210SpiDevice
    {
        public K210Lcd(K210Spi controller, K210Gpiohs gpiohs = null, int dcPin = 2, int chipSelect = 0, int width = 320, int height = 480)
        {
            this.gpiohs = gpiohs;
            this.dcPin = dcPin;
            this.width = width;
            this.height = height;
            framebuffer = new ushort[width * height];
            Reset();
            controller.AttachDevice(chipSelect, this);
        }

        public void Reset()
        {
            Array.Clear(framebuffer, 0, framebuffer.Length);
            currentCmd = 0;
            paramIndex = 0;
            xStart = 0; xEnd = width - 1;
            yStart = 0; yEnd = height - 1;
            curX = 0; curY = 0;
            haveHighByte = false;
            pixelWrites = 0;
        }

        public uint GetPixelChecksum()
        {
            uint hash = 2166136261u;
            for (int i = 0; i < framebuffer.Length; i++)
            {
                hash ^= (byte)(framebuffer[i] & 0xFF);
                hash *= 16777619u;
                hash ^= (byte)(framebuffer[i] >> 8);
                hash *= 16777619u;
            }
            return hash;
        }

        public string GetStats()
        {
            return $"width={width} height={height} pixels_written={pixelWrites} checksum=0x{GetPixelChecksum():X8}";
        }

        public void DumpPpm(string path)
        {
            using (var fs = File.Create(path))
            {
                var header = System.Text.Encoding.ASCII.GetBytes($"P6\n{width} {height}\n255\n");
                fs.Write(header, 0, header.Length);
                byte[] rgb = new byte[width * height * 3];
                for (int i = 0; i < framebuffer.Length; i++)
                {
                    ushort p = framebuffer[i];
                    rgb[3 * i]     = (byte)(((p >> 11) & 0x1F) * 255 / 31);
                    rgb[3 * i + 1] = (byte)(((p >> 5) & 0x3F) * 255 / 63);
                    rgb[3 * i + 2] = (byte)((p & 0x1F) * 255 / 31);
                }
                fs.Write(rgb, 0, rgb.Length);
            }
        }

        public void OnSelect(int chipSelect) { }
        public void OnDeselect() { }

        public byte TransferByte(byte txByte)
        {
            bool isData = gpiohs == null || (((gpiohs.ReadEffectivePins() >> dcPin) & 1u) != 0);
            if (!isData)
            {
                currentCmd = txByte;
                paramIndex = 0;
                haveHighByte = false;
                if (currentCmd == 0x2C) // RAMWR
                {
                    curX = xStart;
                    curY = yStart;
                }
                return 0x00;
            }

            if (currentCmd == 0x2A && paramIndex < 4) // CASET
            {
                paramBuf[paramIndex++] = txByte;
                if (paramIndex == 4)
                {
                    xStart = Math.Min(width - 1, (paramBuf[0] << 8) | paramBuf[1]);
                    xEnd = Math.Min(width - 1, (paramBuf[2] << 8) | paramBuf[3]);
                    curX = xStart;
                }
            }
            else if (currentCmd == 0x2B && paramIndex < 4) // RASET
            {
                paramBuf[paramIndex++] = txByte;
                if (paramIndex == 4)
                {
                    yStart = Math.Min(height - 1, (paramBuf[0] << 8) | paramBuf[1]);
                    yEnd = Math.Min(height - 1, (paramBuf[2] << 8) | paramBuf[3]);
                    curY = yStart;
                }
            }
            else if (currentCmd == 0x2C) // RAMWR (RGB565 big-endian)
            {
                if (!haveHighByte)
                {
                    highByte = txByte;
                    haveHighByte = true;
                }
                else
                {
                    ushort px = (ushort)((highByte << 8) | txByte);
                    haveHighByte = false;
                    if (curX >= 0 && curX < width && curY >= 0 && curY < height)
                    {
                        framebuffer[curY * width + curX] = px;
                        pixelWrites++;
                    }
                    curX++;
                    if (curX > xEnd)
                    {
                        curX = xStart;
                        curY++;
                        if (curY > yEnd) curY = yStart;
                    }
                }
            }
            return 0x00;
        }

        private readonly K210Gpiohs gpiohs;
        private readonly int dcPin;
        private readonly int width;
        private readonly int height;
        private readonly ushort[] framebuffer;
        private readonly byte[] paramBuf = new byte[4];
        private byte currentCmd;
        private int paramIndex;
        private int xStart, xEnd, yStart, yEnd;
        private int curX, curY;
        private byte highByte;
        private bool haveHighByte;
        private ulong pixelWrites;
    }
}
