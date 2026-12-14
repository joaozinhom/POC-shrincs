using System;
using System.Collections.Generic;
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Miscellaneous
{
    /*
     * Kendryte K210 Hardware AES Accelerator (AES-128/192/256 ECB, CBC, GCM) model.
     * Sources:
     *   - kendryte-standalone-sdk @ 02576ba67e8797444f3ee3f34c625b5ed048e707
     *     (lib/drivers/include/aes.h, lib/drivers/aes.c), base 0x50450000
     *   - Krux MaixPy moducryptolib_maix.c (ECB, CBC, GCM with 4-byte KEF tag from gcm_out_tag[3])
     *
     * Pure C# FIPS 197 + SP 800-38D (GHASH) implementation: no host crypto library bypass.
     */
    public class K210Aes : BasicDoubleWordPeripheral, IKnownSize
    {
        public K210Aes(IMachine machine) : base(machine)
        {
            DefineRegisters();
            Reset();
        }

        public long Size => 0x100;

        public string GetStats()
        {
            return $"ops={opCount} blocks={blockCount}";
        }

        public override void Reset()
        {
            base.Reset();
            Array.Clear(keyRegs, 0, keyRegs.Length);
            Array.Clear(keyExtRegs, 0, keyExtRegs.Length);
            Array.Clear(ivRegs, 0, ivRegs.Length);
            Array.Clear(gcmInTagRegs, 0, gcmInTagRegs.Length);
            Array.Clear(gcmOutTag, 0, gcmOutTag.Length);
            encryptSel = 0;
            modeCtl = 0;
            aesEndian = 1;
            dmaSel = 0;
            gbAadNum = 0xFFFFFFFFu;
            gbPcNum = 0;
            finished = false;
            tagChk = 0;
            aadBytes.Clear();
            textBytes.Clear();
            outWords.Clear();
            opCount = 0;
            blockCount = 0;
        }

        private void DefineRegisters()
        {
            for (int i = 0; i < 4; i++)
            {
                int idx = i;
                ((Registers)(0x00 + idx * 4)).Define(this)
                    .WithValueField(0, 32, valueProviderCallback: _ => keyRegs[idx], writeCallback: (_, v) => keyRegs[idx] = (uint)v, name: $"aes_key_{idx}");

                ((Registers)(0x18 + idx * 4)).Define(this)
                    .WithValueField(0, 32, valueProviderCallback: _ => ivRegs[idx], writeCallback: (_, v) => ivRegs[idx] = (uint)v, name: $"aes_iv_{idx}");

                ((Registers)(0x50 + idx * 4)).Define(this)
                    .WithValueField(0, 32,
                        valueProviderCallback: _ => gcmInTagRegs[idx],
                        writeCallback: (_, v) =>
                        {
                            gcmInTagRegs[idx] = (uint)v;
                            if (idx == 3) CheckGcmTag();
                        },
                        name: $"gcm_in_tag_{idx}");

                ((Registers)(0x74 + idx * 4)).Define(this)
                    .WithValueField(0, 32, FieldMode.Read,
                        valueProviderCallback: _ => ReadGcmOutTagWord(idx),
                        name: $"gcm_out_tag_{idx}");

                ((Registers)(0x84 + idx * 4)).Define(this)
                    .WithValueField(0, 32, valueProviderCallback: _ => keyExtRegs[idx], writeCallback: (_, v) => keyExtRegs[idx] = (uint)v, name: $"aes_key_ext_{idx}");
            }

            Registers.EncryptSel.Define(this).WithValueField(0, 32, valueProviderCallback: _ => encryptSel, writeCallback: (_, v) => encryptSel = (uint)v & 1u, name: "encrypt_sel");
            Registers.ModeCtl.Define(this).WithValueField(0, 32, valueProviderCallback: _ => modeCtl, writeCallback: (_, v) => modeCtl = (uint)v, name: "mode_ctl");
            Registers.AesEndian.Define(this, 1).WithValueField(0, 32, valueProviderCallback: _ => aesEndian, writeCallback: (_, v) => aesEndian = (uint)v, name: "aes_endian");
            Registers.AesFinish.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => finished ? 1u : 0u, name: "aes_finish");
            Registers.DmaSel.Define(this).WithValueField(0, 32, valueProviderCallback: _ => dmaSel, writeCallback: (_, v) => dmaSel = (uint)v, name: "dma_sel");
            Registers.GbAadNum.Define(this, 0xFFFFFFFFu).WithValueField(0, 32, valueProviderCallback: _ => gbAadNum, writeCallback: (_, v) => gbAadNum = (uint)v, name: "gb_aad_num");
            Registers.GbPcNum.Define(this).WithValueField(0, 32, valueProviderCallback: _ => gbPcNum, writeCallback: (_, v) => gbPcNum = (uint)v, name: "gb_pc_num");

            Registers.AesTextData.Define(this).WithValueField(0, 32, FieldMode.Write,
                writeCallback: (_, v) => PushTextWord((uint)v), name: "aes_text_data");

            Registers.AesAadData.Define(this).WithValueField(0, 32, FieldMode.Write,
                writeCallback: (_, v) => PushAadWord((uint)v), name: "aes_aad_data");

            Registers.TagChk.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => tagChk, name: "tag_chk");
            Registers.DataInFlag.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => 1u, name: "data_in_flag");

            Registers.AesOutData.Define(this).WithValueField(0, 32, FieldMode.Read,
                valueProviderCallback: _ => outWords.Count > 0 ? outWords.Dequeue() : 0u, name: "aes_out_data");

            Registers.GbAesEn.Define(this).WithValueField(0, 32,
                valueProviderCallback: _ => 0u,
                writeCallback: (_, v) =>
                {
                    if ((v & 1UL) != 0) BeginOperation();
                },
                name: "gb_aes_en");

            Registers.DataOutFlag.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => outWords.Count > 0 ? 1u : 0u, name: "data_out_flag");
            Registers.TagInFlag.Define(this).WithValueField(0, 32, FieldMode.Read, valueProviderCallback: _ => finished ? 1u : 0u, name: "tag_in_flag");
            Registers.TagClear.Define(this).WithValueField(0, 32, FieldMode.Write, writeCallback: (_, __) => tagChk = 0, name: "tag_clear");
        }

        private int CipherMode => (int)(modeCtl & 0x7u); // 0=ECB, 1=CBC, 2=GCM
        private int KeyMode => (int)((modeCtl >> 3) & 0x3u); // 0=128, 1=192, 2=256
        private int KeyBytes => KeyMode == 0 ? 16 : (KeyMode == 1 ? 24 : 32);
        private bool IsDecrypt => (encryptSel & 1u) != 0;

        private void BeginOperation()
        {
            aadBytes.Clear();
            textBytes.Clear();
            outWords.Clear();
            Array.Clear(gcmOutTag, 0, gcmOutTag.Length);
            finished = false;
            tagChk = 0;

            expectedAadBytes = gbAadNum == 0xFFFFFFFFu ? 0 : (int)(gbAadNum + 1u);
            expectedTextBytes = gbPcNum == 0xFFFFFFFFu ? 0 : (int)(gbPcNum + 1u);

            // Reconstruct key & IV in SDK reverse-word order (aes.c:139-150)
            int keyLen = KeyBytes;
            byte[] key = new byte[keyLen];
            int words = keyLen / 4;
            for (int i = 0; i < words; i++)
            {
                uint w = i < 4 ? keyRegs[i] : keyExtRegs[i - 4];
                int off = keyLen - 4 * i - 4;
                key[off] = (byte)(w & 0xFFu);
                key[off + 1] = (byte)((w >> 8) & 0xFFu);
                key[off + 2] = (byte)((w >> 16) & 0xFFu);
                key[off + 3] = (byte)((w >> 24) & 0xFFu);
            }
            roundKeys = ExpandKey(key);
            rounds = keyLen == 16 ? 10 : (keyLen == 24 ? 12 : 14);

            int ivLen = CipherMode == 2 ? 12 : 16;
            ivBytes = new byte[ivLen];
            int ivWords = ivLen / 4;
            for (int i = 0; i < ivWords; i++)
            {
                uint w = ivRegs[i];
                int off = ivLen - 4 * i - 4;
                ivBytes[off] = (byte)(w & 0xFFu);
                ivBytes[off + 1] = (byte)((w >> 8) & 0xFFu);
                ivBytes[off + 2] = (byte)((w >> 16) & 0xFFu);
                ivBytes[off + 3] = (byte)((w >> 24) & 0xFFu);
            }

            if (CipherMode == 2)
            {
                // Initialize GCM state: H = E_K(0^128), J0 = IV || 0x00000001
                gcmH = new byte[16];
                EncryptBlock(gcmH, gcmH, roundKeys, rounds);
                gcmJ0 = new byte[16];
                Array.Copy(ivBytes, 0, gcmJ0, 0, 12);
                gcmJ0[15] = 1;
                gcmCounter = (byte[])gcmJ0.Clone();
                IncrementCounter32(gcmCounter);
                gcmS = new byte[16];
                gcmAadDone = (expectedAadBytes == 0);
            }
            else if (CipherMode == 1)
            {
                cbcChain = (byte[])ivBytes.Clone();
            }

            opCount++;
            if (expectedTextBytes == 0 && expectedAadBytes == 0)
            {
                FinalizeOperation();
            }
        }

        private void PushAadWord(uint w)
        {
            AppendWordLe(aadBytes, w);
            if (CipherMode == 2 && !gcmAadDone && aadBytes.Count >= expectedAadBytes)
            {
                byte[] aad = new byte[expectedAadBytes];
                for (int i = 0; i < expectedAadBytes; i++) aad[i] = aadBytes[i];
                GhashUpdate(gcmS, gcmH, aad);
                gcmAadDone = true;
                if (expectedTextBytes == 0)
                {
                    FinalizeOperation();
                }
            }
        }

        private void PushTextWord(uint w)
        {
            AppendWordLe(textBytes, w);
            int targetBytes = CipherMode == 2 ? expectedTextBytes : ((expectedTextBytes + 15) / 16) * 16;
            if (textBytes.Count < targetBytes)
            {
                return;
            }

            byte[] input = new byte[targetBytes];
            for (int i = 0; i < targetBytes; i++) input[i] = textBytes[i];

            byte[] output = new byte[targetBytes];
            if (CipherMode == 0) // ECB
            {
                for (int off = 0; off < targetBytes; off += 16)
                {
                    byte[] blk = new byte[16];
                    Array.Copy(input, off, blk, 0, 16);
                    byte[] res = new byte[16];
                    if (IsDecrypt) DecryptBlock(blk, res, roundKeys, rounds);
                    else EncryptBlock(blk, res, roundKeys, rounds);
                    Array.Copy(res, 0, output, off, 16);
                    blockCount++;
                }
            }
            else if (CipherMode == 1) // CBC
            {
                for (int off = 0; off < targetBytes; off += 16)
                {
                    byte[] blk = new byte[16];
                    Array.Copy(input, off, blk, 0, 16);
                    byte[] res = new byte[16];
                    if (IsDecrypt)
                    {
                        DecryptBlock(blk, res, roundKeys, rounds);
                        Xor16(res, cbcChain);
                        Array.Copy(blk, 0, cbcChain, 0, 16);
                    }
                    else
                    {
                        Xor16(blk, cbcChain);
                        EncryptBlock(blk, res, roundKeys, rounds);
                        Array.Copy(res, 0, cbcChain, 0, 16);
                    }
                    Array.Copy(res, 0, output, off, 16);
                    blockCount++;
                }
            }
            else if (CipherMode == 2) // GCM
            {
                for (int off = 0; off < targetBytes; off += 16)
                {
                    int chunk = Math.Min(16, targetBytes - off);
                    byte[] ks = new byte[16];
                    EncryptBlock(gcmCounter, ks, roundKeys, rounds);
                    IncrementCounter32(gcmCounter);
                    for (int k = 0; k < chunk; k++)
                    {
                        output[off + k] = (byte)(input[off + k] ^ ks[k]);
                    }
                    blockCount++;
                }
                // GHASH is always computed over CIPHERTEXT
                GhashUpdate(gcmS, gcmH, IsDecrypt ? input : output);
            }

            // Enqueue output words in 32-bit LE chunks (padded with zero bytes if final partial word)
            int outWordCount = (targetBytes + 3) / 4;
            for (int i = 0; i < outWordCount; i++)
            {
                uint ow = 0;
                for (int b = 0; b < 4; b++)
                {
                    int p = i * 4 + b;
                    if (p < targetBytes) ow |= (uint)output[p] << (8 * b);
                }
                outWords.Enqueue(ow);
            }

            FinalizeOperation();
        }

        private void FinalizeOperation()
        {
            if (CipherMode == 2)
            {
                byte[] lenBlk = new byte[16];
                ulong aadBits = (ulong)expectedAadBytes * 8UL;
                ulong txtBits = (ulong)expectedTextBytes * 8UL;
                for (int i = 0; i < 8; i++)
                {
                    lenBlk[i] = (byte)(aadBits >> (56 - 8 * i));
                    lenBlk[8 + i] = (byte)(txtBits >> (56 - 8 * i));
                }
                Xor16(gcmS, lenBlk);
                Gf128Mul(gcmS, gcmH);

                byte[] s0 = new byte[16];
                EncryptBlock(gcmJ0, s0, roundKeys, rounds);
                for (int i = 0; i < 16; i++)
                {
                    gcmOutTag[i] = (byte)(gcmS[i] ^ s0[i]);
                }
            }
            finished = true;
        }

        private uint ReadGcmOutTagWord(int idx)
        {
            // aes.c:100-122 reads gcm_out_tag[3] -> tag[0..3] big-endian, down to gcm_out_tag[0] -> tag[12..15]
            int off = (3 - idx) * 4;
            return ((uint)gcmOutTag[off] << 24) |
                   ((uint)gcmOutTag[off + 1] << 16) |
                   ((uint)gcmOutTag[off + 2] << 8) |
                   gcmOutTag[off + 3];
        }

        private void CheckGcmTag()
        {
            // gcm_check_tag writes tag_words[3 - i] as LE uint32 into gcm_in_tag[i]
            bool match = true;
            for (int i = 0; i < 4; i++)
            {
                uint w = gcmInTagRegs[i];
                int off = (3 - i) * 4;
                if ((byte)(w & 0xFFu) != gcmOutTag[off] ||
                    (byte)((w >> 8) & 0xFFu) != gcmOutTag[off + 1] ||
                    (byte)((w >> 16) & 0xFFu) != gcmOutTag[off + 2] ||
                    (byte)((w >> 24) & 0xFFu) != gcmOutTag[off + 3])
                {
                    match = false;
                }
            }
            tagChk = match ? 2u : 1u;
        }

        private static void AppendWordLe(List<byte> dst, uint w)
        {
            dst.Add((byte)(w & 0xFFu));
            dst.Add((byte)((w >> 8) & 0xFFu));
            dst.Add((byte)((w >> 16) & 0xFFu));
            dst.Add((byte)((w >> 24) & 0xFFu));
        }

        private static void Xor16(byte[] dst, byte[] src)
        {
            for (int i = 0; i < 16; i++) dst[i] ^= src[i];
        }

        private static void IncrementCounter32(byte[] ctr)
        {
            uint c = ((uint)ctr[12] << 24) | ((uint)ctr[13] << 16) | ((uint)ctr[14] << 8) | ctr[15];
            c = unchecked(c + 1u);
            ctr[12] = (byte)(c >> 24);
            ctr[13] = (byte)(c >> 16);
            ctr[14] = (byte)(c >> 8);
            ctr[15] = (byte)c;
        }

        private static void GhashUpdate(byte[] y, byte[] h, byte[] data)
        {
            for (int off = 0; off < data.Length; off += 16)
            {
                int chunk = Math.Min(16, data.Length - off);
                for (int i = 0; i < chunk; i++) y[i] ^= data[off + i];
                Gf128Mul(y, h);
            }
        }

        private static void Gf128Mul(byte[] x, byte[] y)
        {
            byte[] z = new byte[16];
            byte[] v = (byte[])y.Clone();

            for (int bit = 0; bit < 128; bit++)
            {
                if (((x[bit / 8] >> (7 - (bit % 8))) & 1) != 0)
                {
                    Xor16(z, v);
                }
                bool lsb = (v[15] & 1) != 0;
                for (int i = 15; i > 0; i--)
                {
                    v[i] = (byte)((v[i] >> 1) | ((v[i - 1] & 1) << 7));
                }
                v[0] = (byte)(v[0] >> 1);
                if (lsb) v[0] ^= 0xE1;
            }
            Array.Copy(z, 0, x, 0, 16);
        }

        /* ---- Pure C# FIPS 197 AES-128 / 192 / 256 ---- */
        private static readonly byte[] SBox = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
        };

        private static readonly byte[] InvSBox = {
            0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
            0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
            0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
            0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
            0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
            0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
            0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
            0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
            0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
            0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
            0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
            0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
            0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
            0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
            0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
            0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
        };

        private static readonly byte[] Rcon = { 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };

        private static byte[] ExpandKey(byte[] key)
        {
            int nk = key.Length / 4;
            int nr = nk + 6;
            byte[] rk = new byte[16 * (nr + 1)];
            Array.Copy(key, 0, rk, 0, key.Length);
            byte[] temp = new byte[4];
            int i = nk;
            while (i < 4 * (nr + 1))
            {
                Array.Copy(rk, (i - 1) * 4, temp, 0, 4);
                if (i % nk == 0)
                {
                    byte t = temp[0];
                    temp[0] = (byte)(SBox[temp[1]] ^ Rcon[i / nk]);
                    temp[1] = SBox[temp[2]];
                    temp[2] = SBox[temp[3]];
                    temp[3] = SBox[t];
                }
                else if (nk > 6 && (i % nk == 4))
                {
                    for (int k = 0; k < 4; k++) temp[k] = SBox[temp[k]];
                }
                for (int k = 0; k < 4; k++)
                {
                    rk[i * 4 + k] = (byte)(rk[(i - nk) * 4 + k] ^ temp[k]);
                }
                i++;
            }
            return rk;
        }

        private static byte XTime(byte x) => (byte)(((x << 1) ^ (((x >> 7) & 1) * 0x1B)) & 0xFF);
        private static byte Mul(byte a, byte b)
        {
            byte p = 0;
            for (int i = 0; i < 8; i++)
            {
                if ((b & 1) != 0) p ^= a;
                a = XTime(a);
                b >>= 1;
            }
            return p;
        }

        private static void AddRoundKey(byte[] s, byte[] rk, int round)
        {
            int off = round * 16;
            for (int i = 0; i < 16; i++) s[i] ^= rk[off + i];
        }

        private static void EncryptBlock(byte[] input, byte[] output, byte[] rk, int nr)
        {
            byte[] s = (byte[])input.Clone();
            AddRoundKey(s, rk, 0);
            for (int r = 1; r <= nr; r++)
            {
                for (int i = 0; i < 16; i++) s[i] = SBox[s[i]];
                // ShiftRows (column-major)
                byte t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
                t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
                t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
                if (r < nr)
                {
                    for (int c = 0; c < 4; c++)
                    {
                        int o = c * 4;
                        byte a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
                        s[o]     = (byte)(Mul(a0, 2) ^ Mul(a1, 3) ^ a2 ^ a3);
                        s[o + 1] = (byte)(a0 ^ Mul(a1, 2) ^ Mul(a2, 3) ^ a3);
                        s[o + 2] = (byte)(a0 ^ a1 ^ Mul(a2, 2) ^ Mul(a3, 3));
                        s[o + 3] = (byte)(Mul(a0, 3) ^ a1 ^ a2 ^ Mul(a3, 2));
                    }
                }
                AddRoundKey(s, rk, r);
            }
            Array.Copy(s, 0, output, 0, 16);
        }

        private static void DecryptBlock(byte[] input, byte[] output, byte[] rk, int nr)
        {
            byte[] s = (byte[])input.Clone();
            AddRoundKey(s, rk, nr);
            for (int r = nr - 1; r >= 0; r--)
            {
                // InvShiftRows
                byte t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
                t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
                t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
                for (int i = 0; i < 16; i++) s[i] = InvSBox[s[i]];
                AddRoundKey(s, rk, r);
                if (r > 0)
                {
                    for (int c = 0; c < 4; c++)
                    {
                        int o = c * 4;
                        byte a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
                        s[o]     = (byte)(Mul(a0, 14) ^ Mul(a1, 11) ^ Mul(a2, 13) ^ Mul(a3, 9));
                        s[o + 1] = (byte)(Mul(a0, 9) ^ Mul(a1, 14) ^ Mul(a2, 11) ^ Mul(a3, 13));
                        s[o + 2] = (byte)(Mul(a0, 13) ^ Mul(a1, 9) ^ Mul(a2, 14) ^ Mul(a3, 11));
                        s[o + 3] = (byte)(Mul(a0, 11) ^ Mul(a1, 13) ^ Mul(a2, 9) ^ Mul(a3, 14));
                    }
                }
            }
            Array.Copy(s, 0, output, 0, 16);
        }

        private readonly uint[] keyRegs = new uint[4];
        private readonly uint[] keyExtRegs = new uint[4];
        private readonly uint[] ivRegs = new uint[4];
        private readonly uint[] gcmInTagRegs = new uint[4];
        private readonly byte[] gcmOutTag = new byte[16];
        private readonly List<byte> aadBytes = new List<byte>();
        private readonly List<byte> textBytes = new List<byte>();
        private readonly Queue<uint> outWords = new Queue<uint>();

        private uint encryptSel;
        private uint modeCtl;
        private uint aesEndian;
        private uint dmaSel;
        private uint gbAadNum;
        private uint gbPcNum;
        private bool finished;
        private uint tagChk;

        private int expectedAadBytes;
        private int expectedTextBytes;
        private byte[] roundKeys;
        private int rounds;
        private byte[] ivBytes;
        private byte[] cbcChain;
        private byte[] gcmH;
        private byte[] gcmJ0;
        private byte[] gcmCounter;
        private byte[] gcmS;
        private bool gcmAadDone;

        private ulong opCount;
        private ulong blockCount;

        private enum Registers : long
        {
            AesKey0     = 0x00,
            EncryptSel  = 0x10,
            ModeCtl     = 0x14,
            AesIv0      = 0x18,
            AesEndian   = 0x28,
            AesFinish   = 0x2C,
            DmaSel      = 0x30,
            GbAadNum    = 0x34,
            GbPcNum     = 0x3C,
            AesTextData = 0x40,
            AesAadData  = 0x44,
            TagChk      = 0x48,
            DataInFlag  = 0x4C,
            GcmInTag0   = 0x50,
            AesOutData  = 0x60,
            GbAesEn     = 0x64,
            DataOutFlag = 0x68,
            TagInFlag   = 0x6C,
            TagClear    = 0x70,
            GcmOutTag0  = 0x74,
            AesKeyExt0  = 0x84,
        }
    }
}
