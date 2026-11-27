using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Memoria.Signing
{
    /// <summary>
    /// Minimal PE parser: locates the checksum field, the security data directory and the sections,
    /// extracts the Authenticode PKCS#7 blob and computes the Authenticode PE digest.
    /// </summary>
    internal sealed class PeFile
    {
        private struct Section
        {
            public uint RawPointer;
            public uint RawSize;
        }

        private const ushort Pe32Magic = 0x10B;
        private const ushort Pe32PlusMagic = 0x20B;
        private const ushort WinCertTypePkcsSignedData = 0x0002;

        public byte[] Data { get; private set; }
        public int ChecksumOffset { get; private set; }
        /// <summary>File offset of the 8-byte IMAGE_DIRECTORY_ENTRY_SECURITY entry in the optional header.</summary>
        public int SecurityDirEntryOffset { get; private set; }
        /// <summary>FILE OFFSET (not an RVA) of the certificate table; 0 when unsigned.</summary>
        public uint CertTableOffset { get; private set; }
        public uint CertTableSize { get; private set; }
        public uint SizeOfHeaders { get; private set; }
        private readonly List<Section> _sections = new List<Section>();

        public bool IsSigned => CertTableSize != 0;

        public static PeFile Parse(byte[] d)
        {
            if (d == null || d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z')
                throw new FormatException("Not a PE file (missing MZ header).");

            long peOff = ReadU32(d, 0x3C);
            Require(d, peOff, 24);
            if (d[peOff] != 'P' || d[peOff + 1] != 'E' || d[peOff + 2] != 0 || d[peOff + 3] != 0)
                throw new FormatException("Missing PE signature.");

            int numSections = ReadU16(d, peOff + 6);
            int optSize = ReadU16(d, peOff + 20);
            long opt = peOff + 24;
            Require(d, opt, optSize);

            ushort magic = ReadU16(d, opt);
            int rvaCountOff, dirOff;
            if (magic == Pe32Magic) { rvaCountOff = 92; dirOff = 96; }
            else if (magic == Pe32PlusMagic) { rvaCountOff = 108; dirOff = 112; }
            else throw new FormatException("Unknown optional header magic.");

            var pe = new PeFile { Data = d };
            pe.SizeOfHeaders = ReadU32(d, opt + 60);
            pe.ChecksumOffset = (int)(opt + 64);
            if (pe.SizeOfHeaders > d.Length) throw new FormatException("SizeOfHeaders beyond end of file.");

            uint rvaCount = ReadU32(d, opt + rvaCountOff);
            pe.SecurityDirEntryOffset = (int)(opt + dirOff + 4 * 8);
            if (rvaCount < 5 || pe.SecurityDirEntryOffset + 8 > opt + optSize)
                throw new FormatException("PE has no security data directory slot.");

            pe.CertTableOffset = ReadU32(d, pe.SecurityDirEntryOffset);
            pe.CertTableSize = ReadU32(d, pe.SecurityDirEntryOffset + 4);

            long secTable = opt + optSize;
            Require(d, secTable, (long)numSections * 40);
            for (int i = 0; i < numSections; i++)
            {
                long s = secTable + i * 40L;
                pe._sections.Add(new Section { RawSize = ReadU32(d, s + 16), RawPointer = ReadU32(d, s + 20) });
            }
            pe._sections.Sort((a, b) => a.RawPointer.CompareTo(b.RawPointer));

            if (pe.IsSigned)
            {
                // Certificate table must lie inside the file and be the last thing in it;
                // anything after it would be unhashed, unsigned content.
                if ((long)pe.CertTableOffset + pe.CertTableSize != d.Length)
                    throw new FormatException("Certificate table is not at the end of the file (or exceeds it).");
            }
            return pe;
        }

        /// <summary>
        /// Authenticode digest: all bytes except the checksum field, the security directory entry
        /// and the certificate table. Sections are hashed in file order, then trailing data.
        /// </summary>
        public byte[] ComputeAuthenticodeHash(HashAlgorithm alg)
        {
            var d = Data;
            alg.Initialize();
            Feed(alg, 0, ChecksumOffset);
            Feed(alg, ChecksumOffset + 4, SecurityDirEntryOffset);
            Feed(alg, SecurityDirEntryOffset + 8, (long)SizeOfHeaders);

            long sum = SizeOfHeaders;
            foreach (var s in _sections)
            {
                if (s.RawSize == 0) continue;
                long end = (long)s.RawPointer + s.RawSize;
                if (end > d.Length) throw new FormatException("Section raw data beyond end of file.");
                Feed(alg, s.RawPointer, end);
                sum += s.RawSize;
            }

            long tail = IsSigned ? CertTableOffset : d.Length;
            if (tail > sum) Feed(alg, sum, tail);

            alg.TransformFinalBlock(new byte[0], 0, 0);
            return alg.Hash;
        }

        private void Feed(HashAlgorithm alg, long from, long to)
        {
            if (to <= from) return;
            alg.TransformBlock(Data, (int)from, (int)(to - from), null, 0);
        }

        /// <summary>Returns the first PKCS#7 SignedData blob from the WIN_CERTIFICATE table, or null.</summary>
        public byte[] GetPkcs7()
        {
            if (!IsSigned) return null;
            long pos = CertTableOffset, end = (long)CertTableOffset + CertTableSize;
            while (pos + 8 <= end)
            {
                uint len = ReadU32(Data, pos);
                ushort type = ReadU16(Data, pos + 6);
                if (len < 8 || pos + len > end) throw new FormatException("Malformed WIN_CERTIFICATE entry.");
                if (type == WinCertTypePkcsSignedData)
                {
                    var blob = new byte[len - 8];
                    Buffer.BlockCopy(Data, (int)pos + 8, blob, 0, blob.Length);
                    return blob;
                }
                pos += (len + 7) & ~7u; // entries are 8-byte aligned
            }
            throw new FormatException("No PKCS#7 entry in certificate table.");
        }

        private static void Require(byte[] d, long off, long len)
        {
            if (off < 0 || len < 0 || off + len > d.Length) throw new FormatException("PE structure beyond end of file.");
        }

        private static ushort ReadU16(byte[] d, long o) { Require(d, o, 2); return (ushort)(d[o] | d[o + 1] << 8); }
        private static uint ReadU32(byte[] d, long o)
        {
            Require(d, o, 4);
            return (uint)(d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24);
        }
    }
}
