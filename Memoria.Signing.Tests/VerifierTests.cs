using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Org.BouncyCastle.Math;
using Xunit;

namespace Memoria.Signing.Tests
{
    public class VerifierTests : IClassFixture<TestPki>
    {
        private readonly TestPki _pki;
        private readonly string _plain;
        private readonly string _signed;

        public VerifierTests(TestPki pki)
        {
            _pki = pki;
            _plain = pki.BuildDll();
            _signed = pki.SignFull(_plain, pki.Author, pki.AuthorKeys.Private);
        }

        private static KeyValuePair<BigInteger, int> Rev(Org.BouncyCastle.X509.X509Certificate c, int reason) =>
            new KeyValuePair<BigInteger, int>(c.SerialNumber, reason);

        [Fact]
        public void ValidSignature_IsTrusted()
        {
            var d = Verifier.VerifyDll(_signed, _pki.Options());
            Assert.True(d.Verdict == LoadVerdict.Trusted, d.ToString());
            Assert.Equal(DecisionCode.Ok, d.Code);
            Assert.Contains("Memoria Developer Certificate for Test Author", d.SignerSubject);
        }

        [Fact]
        public void ValidSignature_WithCrlsAndEmptyBlocklist_IsTrusted()
        {
            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private);
            o.IssuingCrls.Add(TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private));
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private));
            var d = Verifier.VerifyDll(_signed, o);
            Assert.Equal(LoadVerdict.Trusted, d.Verdict);
            Assert.Empty(d.Warnings);
        }

        [Fact]
        public void TamperedBytes_AreRefused()
        {
            var bytes = File.ReadAllBytes(_signed);
            var pe = PeFile.Parse(bytes);
            // Flip a byte inside the first section's raw data (covered by the digest).
            int off = (int)pe.SizeOfHeaders + 16;
            bytes[off] ^= 0xFF;
            var d = Verifier.VerifyBytes(bytes, _pki.Options());
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
            Assert.Equal(DecisionCode.HashMismatch, d.Code);
        }

        [Fact]
        public void DataAppendedAfterCertificateTable_IsRefused()
        {
            var bytes = File.ReadAllBytes(_signed).Concat(new byte[] { 1, 2, 3, 4 }).ToArray();
            Assert.Equal(LoadVerdict.Refuse, Verifier.VerifyBytes(bytes, _pki.Options()).Verdict);
        }

        [Fact]
        public void WrongRoot_IsNotTrusted()
        {
            var o = _pki.Options();
            o.RootPublicKey = _pki.OtherRoot.GetPublicKey();
            var d = Verifier.VerifyDll(_signed, o);
            Assert.Equal(LoadVerdict.UntrustedLoadable, d.Verdict);
            Assert.Equal(DecisionCode.UnknownRoot, d.Code);
        }

        [Fact]
        public void RevokedAuthorCert_IsRefusedWithReason()
        {
            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private);
            o.IssuingCrls.Add(TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private));
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private, Rev(_pki.Author, 1)));
            var d = Verifier.VerifyDll(_signed, o);
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
            Assert.Equal(DecisionCode.CertRevoked, d.Code);
            Assert.Contains("keyCompromise", d.Reason);
        }

        [Fact]
        public void RevokedIssuingCa_IsRefusedWithReason()
        {
            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private, Rev(_pki.Issuing, 5));
            var d = Verifier.VerifyDll(_signed, o);
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
            Assert.Equal(DecisionCode.IssuerRevoked, d.Code);
            Assert.Contains("cessationOfOperation", d.Reason);
        }

        [Fact]
        public void CrlWithBadSignature_IsIgnoredNotTrustedForRevocation()
        {
            var o = _pki.Options();
            // CRL claiming to be from the Staff CA but signed by someone else must not revoke anything.
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.AuthorKeys.Private, Rev(_pki.Author, 1)));
            var d = Verifier.VerifyDll(_signed, o);
            Assert.Equal(LoadVerdict.Trusted, d.Verdict);
            Assert.Contains(d.Warnings, w => w.Contains("signature does not verify"));
        }

        [Fact]
        public void BlocklistedHash_IsRefused_SignedAndUnsigned()
        {
            string hash = Verifier.VerifyDll(_plain, _pki.Options()).AuthenticodeSha256;
            Assert.Equal(hash, Verifier.VerifyDll(_signed, _pki.Options()).AuthenticodeSha256); // hash is stable across signing

            string json = Blocklist.CreateSigned(new[] { new KeyValuePair<string, string>(hash, "malware in 1.2") },
                _pki.Issuing, _pki.IssuingKeys.Private, DateTime.UtcNow);
            var o = _pki.Options();
            o.Blocklist = Blocklist.ParseAndVerify(json, _pki.Root.GetPublicKey());

            foreach (var path in new[] { _signed, _plain })
            {
                var d = Verifier.VerifyDll(path, o);
                Assert.Equal(LoadVerdict.Refuse, d.Verdict);
                Assert.Equal(DecisionCode.DllBlocklisted, d.Code);
                Assert.Contains("malware in 1.2", d.Reason);
            }
        }

        [Fact]
        public void Blocklist_WithWrongSignerOrTampering_IsRejected()
        {
            string json = Blocklist.CreateSigned(new[] { new KeyValuePair<string, string>("ab", "x") }, _pki.Issuing, _pki.IssuingKeys.Private, DateTime.UtcNow);
            Assert.Throws<SigningException>(() => Blocklist.ParseAndVerify(json, _pki.OtherRoot.GetPublicKey()));
            Assert.Throws<SigningException>(() => Blocklist.ParseAndVerify(json.Replace("ab", "cd"), _pki.Root.GetPublicKey()));
            // signed by a non-CA author key
            string bad = Blocklist.CreateSigned(new[] { new KeyValuePair<string, string>("ab", "x") }, _pki.Author, _pki.AuthorKeys.Private, DateTime.UtcNow);
            Assert.Throws<SigningException>(() => Blocklist.ParseAndVerify(bad, _pki.Root.GetPublicKey()));
        }

        [Fact]
        public void UnsignedDll_IsUntrustedButLoadable()
        {
            var d = Verifier.VerifyDll(_plain, _pki.Options());
            Assert.Equal(LoadVerdict.UntrustedLoadable, d.Verdict);
            Assert.Equal(DecisionCode.Unsigned, d.Code);
        }

        [Fact]
        public void NonPeFile_IsRefused()
        {
            Assert.Equal(LoadVerdict.Refuse, Verifier.VerifyBytes(new byte[] { 1, 2, 3 }, _pki.Options()).Verdict);
        }

        [Fact]
        public void DevCert_IsTrustedOnlyInDeveloperMode()
        {
            var dir = Path.Combine(_pki.Dir, "dev");
            var dev = KeyAndCsr.GenerateLocalDevCert("dev-handle", CertPaths.In(dir));
            string signed;
            try
            {
                signed = Path.Combine(_pki.Dir, "dev-signed.dll");
                File.Copy(_pki.BuildDll(), signed);
                Signer.SignDll(signed, dev.Thumbprint);
            }
            finally { CertStoreInstaller.Remove(dev.Thumbprint); }

            var off = Verifier.VerifyDll(signed, _pki.Options(dev: false));
            Assert.Equal(LoadVerdict.UntrustedLoadable, off.Verdict);
            Assert.Equal(DecisionCode.DevCertNotAllowed, off.Code);

            var on = Verifier.VerifyDll(signed, _pki.Options(dev: true));
            Assert.Equal(LoadVerdict.Trusted, on.Verdict);
            Assert.Equal(DecisionCode.DevSigned, on.Code);
            Assert.False(File.Exists(Path.Combine(dir, "dev.pfx")));
            Assert.Empty(Directory.GetFiles(dir, "*.pfx"));
        }

        [Fact]
        public void ExpiredAndNotYetValidCerts_AreNotTrusted()
        {
            var late = _pki.Options(); late.Now = DateTime.UtcNow.AddYears(2); // author valid 1 year
            var d1 = Verifier.VerifyDll(_signed, late);
            Assert.Equal(LoadVerdict.UntrustedLoadable, d1.Verdict);
            Assert.Equal(DecisionCode.CertExpired, d1.Code);

            var early = _pki.Options(); early.Now = DateTime.UtcNow.AddYears(-2);
            var d2 = Verifier.VerifyDll(_signed, early);
            Assert.Equal(LoadVerdict.UntrustedLoadable, d2.Verdict);
            Assert.Equal(DecisionCode.CertNotYetValid, d2.Code);
        }

        [Fact]
        public void RevokedCertStillRefusedWhenAlsoExpired()
        {
            var o = _pki.Options(); o.Now = DateTime.UtcNow.AddYears(2);
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private, Rev(_pki.Author, 1)));
            Assert.Equal(LoadVerdict.Refuse, Verifier.VerifyDll(_signed, o).Verdict);
        }

        [Fact]
        public void AuthorCertWithCaTrue_IsRejected()
        {
            var keys = CertificateTemplates.GenerateKeyPair();
            var evil = _pki.MakeAuthor("Evil CA Author", keys, caFlag: true);
            string signed = _pki.SignFull(_pki.BuildDll(), evil, keys.Private);
            var d = Verifier.VerifyDll(signed, _pki.Options());
            Assert.Equal(LoadVerdict.UntrustedLoadable, d.Verdict);
            Assert.Equal(DecisionCode.BadCaConstraint, d.Code);
        }

        [Fact]
        public void StaffCertWithoutCaFlag_IsRejected()
        {
            // A "Staff CA" that is really a leaf (CA:false) must not be able to vouch for others.
            var fakeKeys = CertificateTemplates.GenerateKeyPair();
            var fake = CertificateTemplates.CreateAuthor(CertificateTemplates.StaffCaSubject("fake", "9"), fakeKeys.Public, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(5));
            var authKeys = CertificateTemplates.GenerateKeyPair();
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Under Fake"), authKeys.Public, fake, fakeKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            string signed = _pki.SignCopy(_pki.BuildDll(), author, authKeys.Private, fake, _pki.Issuing);
            var d = Verifier.VerifyDll(signed, _pki.Options());
            Assert.Equal(LoadVerdict.UntrustedLoadable, d.Verdict);
            Assert.Equal(DecisionCode.BadCaConstraint, d.Code);
        }
        [Fact]
        public void AuthorIssuedDirectlyByRoot_IsRejected()
        {
            var keys = CertificateTemplates.GenerateKeyPair();
            var direct = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Direct"), keys.Public, _pki.Root, _pki.RootKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            string signed = _pki.SignCopy(_pki.BuildDll(), direct, keys.Private);
            var d = Verifier.VerifyDll(signed, _pki.Options());
            Assert.Equal(LoadVerdict.UntrustedLoadable, d.Verdict);
            Assert.Equal(DecisionCode.InvalidChain, d.Code);
        }

        [Fact]
        public void MissingIntermediateInSignature_CanBeSuppliedByCaller()
        {
            string signed = _pki.SignCopy(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private /* no chain embedded */);
            var bare = Verifier.VerifyDll(signed, _pki.Options());
            Assert.Equal(LoadVerdict.UntrustedLoadable, bare.Verdict);
            var o = _pki.Options(); o.Intermediates.Add(_pki.StaffA.Cert); o.Intermediates.Add(_pki.Issuing);
            Assert.Equal(LoadVerdict.Trusted, Verifier.VerifyDll(signed, o).Verdict);
        }

        // ---- PE hash independent cross-check (WinVerifyTrust used ONLY here, never in the library) ----

        [Fact]
        public void PeHash_AgreesWithWindows_ForSignedAndTamperedFiles()
        {
            // Untrusted-root / chaining errors mean Windows accepted the digest; BAD_DIGEST means it did not.
            uint good = WinVerify(_signed);
            Assert.NotEqual(0x80096010u, good);
            Assert.NotEqual(0x800B0100u, good);

            var bytes = File.ReadAllBytes(_signed);
            bytes[PeFile.Parse(bytes).SizeOfHeaders + 16] ^= 0xFF;
            string tampered = Path.Combine(_pki.Dir, "tampered.dll");
            File.WriteAllBytes(tampered, bytes);
            Assert.Equal(0x80096010u, WinVerify(tampered));
            Assert.Equal(LoadVerdict.Refuse, Verifier.VerifyDll(tampered, _pki.Options()).Verdict);
        }

        [Fact]
        public void SecurityDirectory_IsAFileOffset()
        {
            var bytes = File.ReadAllBytes(_signed);
            var pe = PeFile.Parse(bytes);
            Assert.True(pe.IsSigned);
            Assert.Equal((long)bytes.Length, (long)pe.CertTableOffset + pe.CertTableSize);
            // WIN_CERTIFICATE.wCertificateType == WIN_CERT_TYPE_PKCS_SIGNED_DATA
            Assert.Equal(2, BitConverter.ToUInt16(bytes, (int)pe.CertTableOffset + 6));
        }

        private static uint WinVerify(string path)
        {
            var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), pcwszFilePath = path };
            IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(fileInfo));
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)), dwUIChoice = 2, dwUnionChoice = 1, pFile = pFile, dwProvFlags = 0x10 /* cache-only url retrieval */
            };
            IntPtr pData = Marshal.AllocHGlobal(Marshal.SizeOf(data));
            Marshal.StructureToPtr(data, pData, false);
            try { return unchecked((uint)WinVerifyTrust(IntPtr.Zero, new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"), pData)); }
            finally { Marshal.FreeHGlobal(pData); Marshal.FreeHGlobal(pFile); }
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, IntPtr data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
            public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice; public IntPtr pFile;
            public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
            public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
        }
    }
}
