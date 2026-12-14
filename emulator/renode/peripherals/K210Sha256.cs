using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Peripherals.Miscellaneous;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    /*
     * Kendryte K210 SHA-256 hardware accelerator model.
     * Register map and driver semantics source:
     *   - kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     *     (lib/drivers/include/sha256.h, lib/drivers/sha256.c), base 0x502C0000
     *   - Krux MaixPy moduhashlib_maixpy.c (sha256_quick_init, sha256_update_length)
     *
     * Performs FIPS 180-4 512-bit block compression directly on words pushed into
     * sha_data_in1 (0x20), with no host crypto library bypass.
     */
    public class K210Sha256 : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Sha256(IMachine machine, K210Sysctl sysctl = null) : base(machine)
        {
            this.sysctl = sysctl;
            if (this.sysctl != null)
            {
                this.sysctl.PeripheralResetUpdated += OnPeripheralResetUpdated;
            }
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public string GetStats()
        {
            return $"resets={resetCount} starts={startCount} compressions={totalCompressions} fifo_writes={fifoWrites}";
        }

        public override void Reset()
        {
            base.Reset();
            ClearEngineState();
            resetCount = 0;
            startCount = 0;
            totalCompressions = 0;
            fifoWrites = 0;
        }

        private void OnPeripheralResetUpdated(uint previous, uint current)
        {
            bool wasReset = ((previous >> SysctlShaBit) & 1u) != 0;
            bool isReset = ((current >> SysctlShaBit) & 1u) != 0;
            if (!wasReset && isReset)
            {
                resetCount++;
                ClearEngineState();
            }
        }

        private void ClearEngineState()
        {
            LoadIv();
            Array.Clear(blockWords, 0, blockWords.Length);
            wordIndex = 0;
            dataCount = 0;
            blocksDone = 0;
            shaEnabled = false;
            completed = false;
            overflow = false;
            bigEndian = false;
            dmaEnabled = false;
        }

        private void LoadIv()
        {
            state[0] = 0x6a09e667u;
            state[1] = 0xbb67ae85u;
            state[2] = 0x3c6ef372u;
            state[3] = 0xa54ff53au;
            state[4] = 0x510e527fu;
            state[5] = 0x9b05688cu;
            state[6] = 0x1f83d9abu;
            state[7] = 0x5be0cd19u;
        }

        private void DefineRegisters()
        {
            for (int i = 0; i < 8; i++)
            {
                int idx = i;
                ((Registers)(idx * 4)).Define(this)
                    .WithValueField(0, 32, FieldMode.Read,
                        valueProviderCallback: _ => ReadResultWord(idx),
                        name: $"sha_result_{idx}");
            }

            Registers.DataIn1.Define(this)
                .WithValueField(0, 32, FieldMode.Write,
                    writeCallback: (_, val) => PushInputWord((uint)val),
                    name: "sha_data_in1");

            Registers.NumReg.Define(this)
                .WithValueField(0, 16,
                    valueProviderCallback: _ => dataCount,
                    writeCallback: (_, val) =>
                    {
                        dataCount = (uint)val & 0xFFFFu;
                        if (shaEnabled && dataCount > 0 && blocksDone >= dataCount)
                        {
                            completed = true;
                        }
                    },
                    name: "sha_data_cnt")
                .WithValueField(16, 16, FieldMode.Read,
                    valueProviderCallback: _ => blocksDone & 0xFFFFu,
                    name: "sha_data_num");

            Registers.FunctionReg0.Define(this)
                .WithFlag(0,
                    valueProviderCallback: _ => completed,
                    writeCallback: (_, val) =>
                    {
                        if (val)
                        {
                            StartHash();
                        }
                        else
                        {
                            shaEnabled = false;
                            completed = false;
                        }
                    },
                    name: "sha_en")
                .WithReservedBits(1, 7)
                .WithFlag(8, FieldMode.Read,
                    valueProviderCallback: _ => overflow,
                    name: "sha_overflow")
                .WithReservedBits(9, 7)
                .WithFlag(16,
                    valueProviderCallback: _ => bigEndian,
                    writeCallback: (_, val) => bigEndian = val,
                    name: "sha_endian")
                .WithReservedBits(17, 15);

            Registers.FunctionReg1.Define(this)
                .WithFlag(0,
                    valueProviderCallback: _ => dmaEnabled,
                    writeCallback: (_, val) =>
                    {
                        dmaEnabled = val;
                        if (val)
                        {
                            this.Log(LogLevel.Warning, "SHA-256 dma_en=1 requested, DMA handshake is not modeled yet");
                        }
                    },
                    name: "dma_en")
                .WithReservedBits(1, 7)
                .WithFlag(8, FieldMode.Read,
                    valueProviderCallback: _ => false,
                    name: "fifo_in_full")
                .WithReservedBits(9, 23);
        }

        private bool IsClockedAndActive()
        {
            if (sysctl == null)
            {
                return true;
            }
            return sysctl.IsPeripheralClockEnabled(SysctlShaBit) && !sysctl.IsPeripheralInReset(SysctlShaBit);
        }

        private void StartHash()
        {
            if (!IsClockedAndActive())
            {
                this.Log(LogLevel.Warning, "SHA-256 start requested while clock disabled or held in reset");
                return;
            }
            LoadIv();
            Array.Clear(blockWords, 0, blockWords.Length);
            wordIndex = 0;
            blocksDone = 0;
            completed = false;
            overflow = false;
            shaEnabled = true;
            startCount++;
        }

        private void PushInputWord(uint rawWord)
        {
            fifoWrites++;
            if (!shaEnabled || !IsClockedAndActive())
            {
                this.Log(LogLevel.Warning, "SHA-256 data write ignored (disabled, unclocked, or in reset)");
                return;
            }

            blockWords[wordIndex++] = bigEndian ? Swap32(rawWord) : rawWord;
            if (wordIndex == 16)
            {
                CompressBlock(state, blockWords);
                wordIndex = 0;
                blocksDone++;
                totalCompressions++;
                if (dataCount > 0)
                {
                    if (blocksDone == dataCount)
                    {
                        completed = true;
                    }
                    else if (blocksDone > dataCount)
                    {
                        overflow = true;
                        completed = true;
                    }
                }
            }
        }

        private uint ReadResultWord(int regIndex)
        {
            /* SDK reads sha_result[7 - i] for digest word H[i]. */
            uint word = state[7 - regIndex];
            return bigEndian ? Swap32(word) : word;
        }

        private static uint Swap32(uint x)
        {
            return ((x & 0x000000FFu) << 24) |
                   ((x & 0x0000FF00u) << 8) |
                   ((x & 0x00FF0000u) >> 8) |
                   ((x & 0xFF000000u) >> 24);
        }

        private static uint Rotr(uint x, int n)
        {
            return (x >> n) | (x << (32 - n));
        }

        private static void CompressBlock(uint[] h, uint[] block)
        {
            uint[] w = new uint[64];
            for (int i = 0; i < 16; i++)
            {
                w[i] = block[i];
            }
            for (int i = 16; i < 64; i++)
            {
                uint s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = unchecked(w[i - 16] + s0 + w[i - 7] + s1);
            }

            uint a = h[0];
            uint b = h[1];
            uint c = h[2];
            uint d = h[3];
            uint e = h[4];
            uint f = h[5];
            uint g = h[6];
            uint k = h[7];

            for (int i = 0; i < 64; i++)
            {
                uint S1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
                uint ch = (e & f) ^ ((~e) & g);
                uint t1 = unchecked(k + S1 + ch + RoundConstants[i] + w[i]);
                uint S0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
                uint maj = (a & b) ^ (a & c) ^ (b & c);
                uint t2 = unchecked(S0 + maj);

                k = g;
                g = f;
                f = e;
                e = unchecked(d + t1);
                d = c;
                c = b;
                b = a;
                a = unchecked(t1 + t2);
            }

            h[0] = unchecked(h[0] + a);
            h[1] = unchecked(h[1] + b);
            h[2] = unchecked(h[2] + c);
            h[3] = unchecked(h[3] + d);
            h[4] = unchecked(h[4] + e);
            h[5] = unchecked(h[5] + f);
            h[6] = unchecked(h[6] + g);
            h[7] = unchecked(h[7] + k);
        }

        private const int SysctlShaBit = 26;

        private static readonly uint[] RoundConstants =
        {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
            0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
            0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
            0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };

        private readonly K210Sysctl sysctl;
        private readonly uint[] state = new uint[8];
        private readonly uint[] blockWords = new uint[16];
        private int wordIndex;
        private uint dataCount;
        private uint blocksDone;
        private bool shaEnabled;
        private bool completed;
        private bool overflow;
        private bool bigEndian;
        private bool dmaEnabled;

        private ulong resetCount;
        private ulong startCount;
        private ulong totalCompressions;
        private ulong fifoWrites;

        private enum Registers : long
        {
            Result0      = 0x00,
            Result1      = 0x04,
            Result2      = 0x08,
            Result3      = 0x0C,
            Result4      = 0x10,
            Result5      = 0x14,
            Result6      = 0x18,
            Result7      = 0x1C,
            DataIn1      = 0x20,
            NumReg       = 0x28,
            FunctionReg0 = 0x2C,
            FunctionReg1 = 0x34,
        }
    }
}
