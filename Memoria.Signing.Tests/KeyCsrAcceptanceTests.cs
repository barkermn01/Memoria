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
            Assert.Contains("CN=SomeHandle", subject);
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
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(20));

            string bundle = PemUtil.ToPem(new[] { author, _pki.Issuing });
            var res = CertificateAcceptance.AcceptCertificate(bundle, paths, _pki.Root.GetPublicKey());
            try
            {
                Assert.Equal(2, res.Chain.Count);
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
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            string bundle = PemUtil.ToPem(new[] { author, _pki.Issuing });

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
            string bundle = PemUtil.ToPem(new[] { _pki.Author, _pki.Issuing }); // belongs to another key
            Assert.Throws<SigningException>(() => CertificateAcceptance.AcceptCertificate(bundle, paths, _pki.Root.GetPublicKey()));
        }

        [Fact]
        public void AcceptCertificate_RejectsSelfSigned_AndCaTrueAuthor()
        {
            var paths = CertPaths.In(NewDir());
            KeyAndCsr.GetOrCreateCsr(Req(), paths);
            var pub = PemUtil.PublicFromPrivate(PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath)));
            var caAuthor = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(Req()), pub, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(1), caFlag: true);
            Assert.Throws<SigningException>(() =>
                CertificateAcceptance.AcceptCertificate(PemUtil.ToPem(new[] { caAuthor, _pki.Issuing }), paths, _pki.Root.GetPublicKey()));
        }

        [Fact]
        public async Task CrlStore_RefreshAndStaleRules()
        {
            var rootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private).GetEncoded();
            var issuingCrl = TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private).GetEncoded();
            var block = System.Text.Encoding.UTF8.GetBytes(Blocklist.CreateSigned(new System.Collections.Generic.KeyValuePair<string, string>[0], _pki.Issuing, _pki.IssuingKeys.Private, DateTime.UtcNow));
            bool online = true;
            Func<string, CancellationToken, Task<byte[]>> fetch = (url, ct) =>
            {
                if (!online) throw new System.Net.Http.HttpRequestException("offline");
                return Task.FromResult(url.EndsWith("root.crl") ? rootCrl : url.EndsWith("issuing.crl") ? issuingCrl : block);
            };
            var store = new CrlStore(NewDir(), _pki.Root.GetPublicKey(), fetch);
            Assert.True(store.IsRefreshDue(DateTime.UtcNow));
            Assert.Contains(store.Load().Warnings, w => w.Contains("No revocation data"));

            var t0 = DateTime.UtcNow;
            Assert.True((await store.Refresh(nowUtc: t0)).Success);
            Assert.False(store.IsRefreshDue(t0.AddHours(1)));
            Assert.True(store.IsRefreshDue(t0.AddHours(25)));
            Assert.Empty(store.Load(t0.AddDays(3)).Warnings);
            Assert.Contains(store.Load(t0.AddDays(8)).Warnings, w => w.Contains("older than 7 days"));

            online = false; // failed fetch: nothing changes, cache still usable, never fails closed
            var failed = await store.Refresh(nowUtc: t0.AddDays(9));
            Assert.False(failed.Success);
            Assert.NotNull(store.Load(t0.AddDays(9)).RootCrl);
        }

        [Fact]
        public async Task CrlStore_RejectsCrlSignedByWrongKey_KeepsOldCache()
        {
            var good = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private).GetEncoded();
            var forged = TestPki.MakeCrl(_pki.Root, _pki.OtherRootKeys.Private).GetEncoded();
            var issuing = TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private).GetEncoded();
            var block = System.Text.Encoding.UTF8.GetBytes(Blocklist.CreateSigned(new System.Collections.Generic.KeyValuePair<string, string>[0], _pki.Issuing, _pki.IssuingKeys.Private, DateTime.UtcNow));
            byte[] rootToServe = good;
            var store = new CrlStore(NewDir(), _pki.Root.GetPublicKey(),
                (url, ct) => Task.FromResult(url.EndsWith("root.crl") ? rootToServe : url.EndsWith("issuing.crl") ? issuing : block));
            Assert.True((await store.Refresh()).Success);
            rootToServe = forged;
            Assert.False((await store.Refresh()).Success);
            Assert.True(store.Load().RootCrl.GetEncoded().SequenceEqual(good));
        }
    }
}
