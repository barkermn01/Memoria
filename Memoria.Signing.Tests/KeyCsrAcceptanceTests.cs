using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Utilities.IO.Pem;
using Xunit;

namespace Memoria.Signing.Tests
{
    public class KeyCsrAcceptanceTests : IClassFixture<TestPki>
    {
        private readonly TestPki _pki;
        public KeyCsrAcceptanceTests(TestPki pki) { _pki = pki; }

        private string NewDir() => Path.Combine(_pki.Dir, "k" + Guid.NewGuid().ToString("N"));

        private static CsrRequest Req() => new CsrRequest
        {
            Handle = "SomeHandle", Email = "a@example.invalid", Organization = "Org",
            NexusHandle = "nx", GitHubHandle = "gh", DiscordHandle = "dc"
        };

        [Fact]
        public void GetOrCreateCsr_CreatesKeyOnce_AndCsrCarriesAttributes()
        {
            var paths = CertPaths.In(NewDir());
            var first = KeyAndCsr.GetOrCreateCsr(Req(), paths);
            Assert.True(first.KeyWasCreated);
            string keyText = File.ReadAllText(paths.PrivateKeyPath);
            Assert.Contains("BEGIN PRIVATE KEY", keyText);

            var second = KeyAndCsr.GetOrCreateCsr(Req(), paths);
            Assert.False(second.KeyWasCreated);
            Assert.Equal(keyText, File.ReadAllText(paths.PrivateKeyPath));

            var obj = new PemReader(new StringReader(first.CsrPem)).ReadPemObject();
            Assert.Equal("CERTIFICATE REQUEST", obj.Type);
            var csr = new Pkcs10CertificationRequest(obj.Content);
            Assert.True(csr.Verify());
            string subject = csr.GetCertificationRequestInfo().Subject.ToString();
            Assert.Contains("CN=Memoria Developer Certificate for SomeHandle", subject);
            Assert.Contains(MemoriaOids.Handle + "=SomeHandle", subject);
            Assert.DoesNotContain("a@example.invalid", subject); // the email is only in the certificate when the developer opts in
            Assert.Contains(MemoriaOids.GitHubHandle + "=gh", subject);
            Assert.Contains(MemoriaOids.NexusHandle + "=nx", subject);
            Assert.Contains(MemoriaOids.DiscordHandle + "=dc", subject);
        }

        [Fact]
        public void PrivateKeyInBuildFolder_Warns()
        {
            var dir = Path.Combine(NewDir(), "bin", "Release");
            var res = KeyAndCsr.GetOrCreateCsr(Req(), CertPaths.In(dir));
            Assert.Single(res.Warnings);
        }

        [Fact]
        public void AcceptCertificate_InstallsNonExportable_NoPfx_AndSigns()
        {
            var paths = CertPaths.In(NewDir());
            KeyAndCsr.GetOrCreateCsr(Req(), paths);
            var priv = PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath));
            var pub = PemUtil.PublicFromPrivate(priv);
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.StaffA.Cert, _pki.StaffA.Keys.Private, _pki.Start, _pki.Start.AddYears(20));

            string bundle = PemUtil.ToPem(new[] { author, _pki.StaffA.Cert, _pki.Issuing });
            var res = CertificateAcceptance.AcceptCertificate(bundle, paths, _pki.Root.GetPublicKey());
            try
            {
                Assert.Equal(3, res.Chain.Count);
                Assert.True(File.Exists(paths.CertPath));
                Assert.DoesNotContain("PRIVATE", File.ReadAllText(paths.CertPath));
                Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(paths.CertPath), "*.pfx"));

                var stored = CertStoreInstaller.Find(res.Thumbprint);
                Assert.NotNull(stored);
                Assert.True(stored.HasPrivateKey);
                using (var ec = stored.GetECDsaPrivateKey())
                {
                    var cng = Assert.IsType<ECDsaCng>(ec);
                    Assert.Equal(CngExportPolicies.None, cng.Key.ExportPolicy & CngExportPolicies.AllowExport);
                    Assert.Throws<CryptographicException>(() => cng.Key.Export(CngKeyBlobFormat.Pkcs8PrivateBlob));
                }

                // The accepted material signs and verifies end-to-end.
                string signed = Path.Combine(_pki.Dir, "accepted-" + Guid.NewGuid().ToString("N") + ".dll");
                File.Copy(_pki.BuildDll(), signed);
                Signer.SignDll(signed, res.Thumbprint, res.Chain.Skip(1));
                Assert.Equal(LoadVerdict.Trusted, Verifier.VerifyDll(signed, _pki.Options()).Verdict);
            }
            finally { CertStoreInstaller.Remove(res.Thumbprint); }
            Assert.Null(CertStoreInstaller.Find(res.Thumbprint));
        }

        [Fact]
        public void AcceptCertificate_RejectsWrongChain_AndInstallsNothing()
        {
            var paths = CertPaths.In(NewDir());
            KeyAndCsr.GetOrCreateCsr(Req(), paths);
            var pub = PemUtil.PublicFromPrivate(PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath)));
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.StaffA.Cert, _pki.StaffA.Keys.Private, _pki.Start, _pki.Start.AddYears(1));
            string bundle = PemUtil.ToPem(new[] { author, _pki.StaffA.Cert, _pki.Issuing });

            var ex = Assert.Throws<SigningException>(() =>
                CertificateAcceptance.AcceptCertificate(bundle, paths, _pki.OtherRoot.GetPublicKey()));
            Assert.Contains("rejected", ex.Message);
            Assert.False(File.Exists(paths.CertPath));
        }

        [Fact]
        public void AcceptCertificate_RejectsCertForDifferentKey()
        {
            var paths = CertPaths.In(NewDir());
            KeyAndCsr.GetOrCreateCsr(Req(), paths);
            string bundle = PemUtil.ToPem(new[] { _pki.Author, _pki.StaffA.Cert, _pki.Issuing }); // belongs to another key
            Assert.Throws<SigningException>(() => CertificateAcceptance.AcceptCertificate(bundle, paths, _pki.Root.GetPublicKey()));
        }

        [Fact]
        public void AcceptCertificate_RejectsSelfSigned_AndCaTrueAuthor()
        {
            var paths = CertPaths.In(NewDir());
            KeyAndCsr.GetOrCreateCsr(Req(), paths);
            var pub = PemUtil.PublicFromPrivate(PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath)));
            var caAuthor = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.StaffA.Cert, _pki.StaffA.Keys.Private, _pki.Start, _pki.Start.AddYears(1), caFlag: true);
            Assert.Throws<SigningException>(() =>
                CertificateAcceptance.AcceptCertificate(PemUtil.ToPem(new[] { caAuthor, _pki.StaffA.Cert, _pki.Issuing }), paths, _pki.Root.GetPublicKey()));
        }

}
}
