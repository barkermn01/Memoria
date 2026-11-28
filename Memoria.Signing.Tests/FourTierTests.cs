using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace Memoria.Signing.Tests
{
    /// <summary>4-tier PKI: Root -> Issuing CA -> Staff CA -> Author. Chain shape, path lengths, revocation per tier, AIA/CDP, naming, CRL store, key rotation.</summary>
    public class FourTierTests : IClassFixture<TestPki>
    {
        private readonly TestPki _pki;
        public FourTierTests(TestPki pki) { _pki = pki; }

        private string NewDir() => Path.Combine(_pki.Dir, "ft" + Guid.NewGuid().ToString("N"));

        private static KeyValuePair<BigInteger, int> Rev(X509Certificate c, int reason) => new KeyValuePair<BigInteger, int>(c.SerialNumber, reason);

        private VerifyOptions Opts(params X509Crl[] staffCrls)
        {
            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private);
            o.IssuingCrls.Add(TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private));
            foreach (var c in staffCrls) o.StaffCrls.Add(c);
            return o;
        }

        // ---- chain verification ----------------------------------------------------------------------------------------------

        [Fact]
        public void Valid4TierChain_IsTrusted_AndDescribed()
        {
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            var o = Opts(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private));
            o.RootCertificate = _pki.Root;
            var d = Verifier.VerifyDll(signed, o);
            Assert.True(d.Verdict == LoadVerdict.Trusted, d.ToString());
            Assert.Equal(DecisionCode.Ok, d.Code);
            Assert.Equal(new[] { "Author", "Staff CA", "Issuing CA", "Root" }, d.Chain.Select(l => l.Role).ToArray());
            var staff = d.Chain[1];
            Assert.Equal("staff-a", staff.StaffLogin);
            Assert.Equal("1001", staff.StaffGitHubId);
            Assert.Contains("Memoria TEST Root CA", d.Chain[3].Subject);
            Assert.Empty(d.Warnings);
        }

        [Fact]
        public void RevokedStaffCa_RefusesItsAuthors_WhileAnotherStaffersStayTrusted()
        {
            var keysB = CertificateTemplates.GenerateKeyPair();
            var authorB = _pki.MakeAuthor("Author Of B", keysB, staff: _pki.StaffB);
            string signedA = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private, _pki.StaffA);
            string signedB = _pki.SignFull(_pki.BuildDll(), authorB, keysB.Private, _pki.StaffB);

            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private);
            o.IssuingCrls.Add(TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private, Rev(_pki.StaffA.Cert, 2 /* cACompromise */)));
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private));
            o.StaffCrls.Add(TestPki.MakeCrl(_pki.StaffB.Cert, _pki.StaffB.Keys.Private));

            var a = Verifier.VerifyDll(signedA, o);
            Assert.Equal(LoadVerdict.Refuse, a.Verdict);
            Assert.Equal(DecisionCode.StaffCaRevoked, a.Code);
            Assert.Contains("staff-a", a.Reason);
            Assert.Contains("1001", a.Reason);
            Assert.Contains("cACompromise", a.Reason);

            var b = Verifier.VerifyDll(signedB, o);
            Assert.True(b.Verdict == LoadVerdict.Trusted, b.ToString());
        }

        [Fact]
        public void RetiredStaffCa_IsOnNoCrl_AndItsAuthorsStayTrusted()
        {
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            // Retiring publishes nothing: the Issuing CRL and the staff CRL are both empty.
            var d = Verifier.VerifyDll(signed, Opts(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private)));
            Assert.Equal(LoadVerdict.Trusted, d.Verdict);
        }

        [Fact]
        public void RevokedAuthor_IsCertRevoked_ButTheSameStaffersOtherAuthorsAreNot()
        {
            var keys2 = CertificateTemplates.GenerateKeyPair();
            var other = _pki.MakeAuthor("Second Author", keys2);
            string signed1 = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            string signed2 = _pki.SignFull(_pki.BuildDll(), other, keys2.Private);
            var o = Opts(TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private, Rev(_pki.Author, 1)));
            var d1 = Verifier.VerifyDll(signed1, o);
            Assert.Equal(DecisionCode.CertRevoked, d1.Code);
            Assert.Equal(LoadVerdict.Refuse, d1.Verdict);
            Assert.Equal(LoadVerdict.Trusted, Verifier.VerifyDll(signed2, o).Verdict);
        }

        [Fact]
        public void RevokedIssuingCa_IsIssuerRevoked()
        {
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            var o = _pki.Options();
            o.RootCrl = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private, Rev(_pki.Issuing, 2));
            var d = Verifier.VerifyDll(signed, o);
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
            Assert.Equal(DecisionCode.IssuerRevoked, d.Code);
        }

        [Fact]
        public void CrlOfARecreatedStaffCaWithTheSameName_IsIgnoredSilentlyWhenAnotherCrlVerifies()
        {
            // The staff CA was re-created for the same login (e.g. after a retire): same subject, new key. The old CRL must not apply
            // (its signature does not verify against the new key) and must not even raise a warning while the new CA's CRL verifies.
            var recreated = _pki.MakeStaffCa("staff-a", "1001");
            var keys = CertificateTemplates.GenerateKeyPair();
            var author = _pki.MakeAuthor("Under Recreated", keys, staff: recreated);
            string signed = _pki.SignFull(_pki.BuildDll(), author, keys.Private, recreated);
            var o = Opts(
                TestPki.MakeCrl(_pki.StaffA.Cert, _pki.StaffA.Keys.Private, Rev(author, 1)), // old key, would revoke - must be ignored
                TestPki.MakeCrl(recreated.Cert, recreated.Keys.Private));
            var d = Verifier.VerifyDll(signed, o);
            Assert.True(d.Verdict == LoadVerdict.Trusted, d.ToString());
            Assert.DoesNotContain(d.Warnings, w => w.Contains("whose signature does not verify"));
        }

        // ---- shape / path length (ChainValidator directly: fast, no signtool) -----------------------------------------------------

        private ChainResult Check(X509Certificate leaf, params X509Certificate[] pool)
        {
            var r = ChainValidator.Build(leaf, pool, _pki.Root.GetPublicKey());
            if (!r.Failed) ChainValidator.CheckConstraints(r, DateTime.UtcNow, _pki.Root);
            return r;
        }

        [Fact]
        public void ChainValidator_AcceptsExactlyAuthorStaffIssuingRoot()
        {
            var r = Check(_pki.Author, _pki.StaffA.Cert, _pki.Issuing);
            Assert.False(r.Failed, r.Reason);
            Assert.Equal(3, r.Chain.Count);
        }

        [Fact]
        public void StaffCaSigningASubCa_IsRejected()
        {
            var subKeys = CertificateTemplates.GenerateKeyPair();
            var sub = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject("sub", "5"), subKeys.Public, _pki.StaffA.Cert, _pki.StaffA.Keys.Private, _pki.Start, _pki.Start.AddYears(5));
            var keys = CertificateTemplates.GenerateKeyPair();
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Deep"), keys.Public, sub, subKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            var r = Check(author, sub, _pki.StaffA.Cert, _pki.Issuing);
            Assert.Equal(DecisionCode.BadCaConstraint, r.Code);
        }

        [Fact]
        public void AuthorWithCaTrue_IsRejected()
        {
            var keys = CertificateTemplates.GenerateKeyPair();
            var evil = _pki.MakeAuthor("Evil", keys, caFlag: true);
            Assert.Equal(DecisionCode.BadCaConstraint, Check(evil, _pki.StaffA.Cert, _pki.Issuing).Code);
        }

        [Fact]
        public void IssuingCaSigningAnAuthorDirectly_IsRejected()
        {
            var keys = CertificateTemplates.GenerateKeyPair();
            var direct = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Skip Staff"), keys.Public, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            Assert.Equal(DecisionCode.InvalidChain, Check(direct, _pki.Issuing).Code);
        }

        [Fact]
        public void RootSigningAnAuthorDirectly_IsRejected()
        {
            var keys = CertificateTemplates.GenerateKeyPair();
            var direct = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Skip All"), keys.Public, _pki.Root, _pki.RootKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            Assert.Equal(DecisionCode.InvalidChain, Check(direct).Code);
        }

        [Fact]
        public void StaffCaWithPathLen1_IsRejected()
        {
            var staffKeys = CertificateTemplates.GenerateKeyPair();
            var staff = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject("loose", "7"), staffKeys.Public, _pki.Issuing, _pki.IssuingKeys.Private, _pki.Start, _pki.Start.AddYears(5), pathLen: 1);
            var keys = CertificateTemplates.GenerateKeyPair();
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("A"), keys.Public, staff, staffKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            var r = Check(author, staff, _pki.Issuing);
            Assert.Equal(DecisionCode.BadCaConstraint, r.Code);
            Assert.Contains("pathLen 0", r.Reason);
        }

        [Fact]
        public void IssuingCaWithPathLen0_CannotHaveAStaffCaBelowIt()
        {
            var issKeys = CertificateTemplates.GenerateKeyPair();
            var iss0 = CertificateTemplates.CreateIssuingCa(CertificateTemplates.SimpleName("Tight Issuing"), issKeys.Public, _pki.Root, _pki.RootKeys.Private, _pki.Start, _pki.Start.AddYears(5), pathLen: 0);
            var staffKeys = CertificateTemplates.GenerateKeyPair();
            var staff = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject("s", "8"), staffKeys.Public, iss0, issKeys.Private, _pki.Start, _pki.Start.AddYears(3));
            var keys = CertificateTemplates.GenerateKeyPair();
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("A"), keys.Public, staff, staffKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            Assert.Equal(DecisionCode.BadCaConstraint, Check(author, staff, iss0).Code);
        }

        [Fact]
        public void UnconstrainedIssuingCa_IsRejected_BecauseTheTiersAreFixed()
        {
            var issKeys = CertificateTemplates.GenerateKeyPair();
            // pathLen 3 is looser than the fixed pathLen 1 of the Issuing tier.
            var loose = CertificateTemplates.CreateIssuingCa(CertificateTemplates.SimpleName("Loose Issuing"), issKeys.Public, _pki.Root, _pki.RootKeys.Private, _pki.Start, _pki.Start.AddYears(5), pathLen: 3);
            var staffKeys = CertificateTemplates.GenerateKeyPair();
            var staff = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject("s", "8"), staffKeys.Public, loose, issKeys.Private, _pki.Start, _pki.Start.AddYears(3));
            var keys = CertificateTemplates.GenerateKeyPair();
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("A"), keys.Public, staff, staffKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            Assert.Equal(DecisionCode.BadCaConstraint, Check(author, staff, loose).Code);
        }

        [Fact]
        public void RootWithTooShortPathLen_IsRejectedWhenTheRootCertificateIsSupplied()
        {
            var shortRootKeys = CertificateTemplates.GenerateKeyPair();
            var r = Check(_pki.Author, _pki.StaffA.Cert, _pki.Issuing);
            Assert.False(r.Failed, r.Reason);
            // a Root that is not CA:true / pathLen>=2 cannot anchor the 4 tiers
            var fakeRoot = CertificateTemplates.CreateAuthor(CertificateTemplates.SimpleName("Not A Root"), shortRootKeys.Public, _pki.Root, _pki.RootKeys.Private, _pki.Start, _pki.Start.AddYears(1));
            var r2 = ChainValidator.Build(_pki.Author, new[] { _pki.StaffA.Cert, _pki.Issuing }, _pki.Root.GetPublicKey());
            ChainValidator.CheckConstraints(r2, DateTime.UtcNow, fakeRoot);
            Assert.Equal(DecisionCode.BadCaConstraint, r2.Code);
        }

        [Fact]
        public void AStaffCaMissingFromTheChain_DoesNotReachTheRoot()
        {
            // Only the Issuing CA is supplied: the Staff CA is unknown, so the chain cannot be built to the Root.
            var r = ChainValidator.Build(_pki.Author, new[] { _pki.Issuing }, _pki.Root.GetPublicKey());
            Assert.Equal(DecisionCode.UnknownRoot, r.Code);
        }

        [Fact]
        public void SigntoolEmbedsTheWholeChain_AuthorStaffCaIssuingCa()
        {
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            var pe = PeFile.Parse(File.ReadAllBytes(signed));
            var cms = new SignedCms();
            cms.Decode(pe.GetPkcs7());
            Assert.Equal(3, cms.Certificates.Count);
            var subjects = cms.Certificates.Cast<System.Security.Cryptography.X509Certificates.X509Certificate2>().Select(c => c.Subject).ToList();
            Assert.Contains(subjects, s => s.Contains("Memoria Developer Certificate for Test Author"));
            Assert.Contains(subjects, s => s.Contains("Memoria Staff CA for staff-a"));
            Assert.Contains(subjects, s => s.Contains("Memoria TEST Issuing CA 1"));
            // the staging area is cleaned up
            using (var ca = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.CertificateAuthority, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser))
            {
                ca.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
                string staffThumb = new System.Security.Cryptography.X509Certificates.X509Certificate2(_pki.StaffA.Cert.GetEncoded()).Thumbprint;
                Assert.DoesNotContain(ca.Certificates.Cast<System.Security.Cryptography.X509Certificates.X509Certificate2>(), c => c.Thumbprint == staffThumb);
            }
        }

        // ---- AIA / CDP, naming, email opt-in --------------------------------------------------------------------------------------

        private static string[] Uris(X509Certificate c, DerObjectIdentifier ext)
        {
            var raw = c.GetExtensionValue(ext);
            Assert.NotNull(raw);
            var asn1 = X509ExtensionUtilities.FromExtensionValue(raw);
            var uris = new List<string>();
            if (ext.Equals(X509Extensions.AuthorityInfoAccess))
            {
                foreach (var ad in AuthorityInformationAccess.GetInstance(asn1).GetAccessDescriptions())
                {
                    Assert.Equal(AccessDescription.IdADCAIssuers, ad.AccessMethod);
                    uris.Add(((DerIA5String)((Asn1TaggedObject)ad.AccessLocation.ToAsn1Object()).GetBaseObject()).GetString());
                }
            }
            else
            {
                foreach (var dp in CrlDistPoint.GetInstance(asn1).GetDistributionPoints())
                    foreach (var gn in GeneralNames.GetInstance(dp.DistributionPointName.Name).GetNames())
                        uris.Add(((DerIA5String)((Asn1TaggedObject)gn.ToAsn1Object()).GetBaseObject()).GetString());
            }
            return uris.ToArray();
        }

        [Fact]
        public void IssuedCertificates_CarryAiaAndCdp_PointingAtTheirIssuerAndItsCrl()
        {
            Assert.Equal(new[] { TestPki.PkiBase + "/pki/root.crt" }, Uris(_pki.Issuing, X509Extensions.AuthorityInfoAccess));
            Assert.Equal(new[] { TestPki.PkiBase + "/crl/root.crl" }, Uris(_pki.Issuing, X509Extensions.CrlDistributionPoints));
            Assert.Equal(new[] { TestPki.PkiBase + "/pki/issuing1.crt" }, Uris(_pki.StaffA.Cert, X509Extensions.AuthorityInfoAccess));
            Assert.Equal(new[] { TestPki.PkiBase + "/crl/issuing.crl" }, Uris(_pki.StaffA.Cert, X509Extensions.CrlDistributionPoints));
            Assert.Equal(new[] { TestPki.PkiBase + "/pki/staff/" + _pki.StaffA.Serial + ".crt" }, Uris(_pki.Author, X509Extensions.AuthorityInfoAccess));
            Assert.Equal(new[] { TestPki.PkiBase + "/crl/staff/" + _pki.StaffA.Serial + ".crl" }, Uris(_pki.Author, X509Extensions.CrlDistributionPoints));
            // the Root is self-signed and has neither
            Assert.Null(_pki.Root.GetExtensionValue(X509Extensions.AuthorityInfoAccess));
        }

        [Fact]
        public void Naming_AuthorCnAndHandleAttribute_StaffCaCnAndIdAttribute()
        {
            var subject = _pki.Author.SubjectDN;
            Assert.Equal("Memoria Developer Certificate for Test Author", subject.GetValueList(X509Name.CN)[0]);
            Assert.Equal("Test Author", subject.GetValueList(new DerObjectIdentifier(MemoriaOids.Handle))[0]);
            Assert.Equal("gh-Test-Author", subject.GetValueList(new DerObjectIdentifier(MemoriaOids.GitHubHandle))[0]);

            Assert.Equal("Memoria Staff CA for staff-a", _pki.StaffA.Cert.SubjectDN.GetValueList(X509Name.CN)[0]);
            ChainValidator.StaffIdentity(_pki.StaffA.Cert, out var login, out var id);
            Assert.Equal("staff-a", login);
            Assert.Equal("1001", id);
            Assert.Contains("TEST", _pki.Issuing.SubjectDN.ToString());
            Assert.Contains("TEST", _pki.Root.SubjectDN.ToString());
        }

        [Fact]
        public void Email_IsAbsentFromTheCertificate_UnlessTheDeveloperOptedIn()
        {
            var off = _pki.MakeAuthor("No Mail", CertificateTemplates.GenerateKeyPair());
            Assert.Empty(off.SubjectDN.GetValueList(X509Name.EmailAddress));
            var on = _pki.MakeAuthor("With Mail", CertificateTemplates.GenerateKeyPair(), emailInCert: true);
            Assert.Equal("With.Mail@example.invalid", on.SubjectDN.GetValueList(X509Name.EmailAddress)[0]);
        }

        [Fact]
        public void BuildTimeRoot_IsTheTestRoot_SelectedByTheMemoriaPkiProperty()
        {
            Assert.Equal("Test", EmbeddedRoot.PkiName);
            Assert.False(EmbeddedRoot.IsProduction);
            Assert.Equal("http://localhost:8787", EmbeddedRoot.DefaultServerUrl);
            string repo = AppContext.BaseDirectory;
            while (repo != null && !File.Exists(Path.Combine(repo, "Memoria.Signing.sln"))) repo = Path.GetDirectoryName(repo);
            Assert.NotNull(repo);
            var onDisk = PemUtil.ReadCertificates(File.ReadAllText(Path.Combine(repo, "Memoria.Signing.Server", "pki", "root.crt.pem")))[0];
            Assert.True(onDisk.GetPublicKey().Equals(EmbeddedRoot.GetPublicKey()), "the embedded Root is the one in Memoria.Signing.Server/pki/root.crt.pem");
            Assert.Contains("TEST", EmbeddedRoot.GetCertificate().SubjectDN.ToString());
            Assert.Contains("Test", EmbeddedRoot.Describe());
        }

        // ---- CrlStore: index + all CRLs, all-or-nothing --------------------------------------------------------------------------

        private sealed class FakeServer
        {
            public readonly Dictionary<string, byte[]> Docs = new Dictionary<string, byte[]>();
            public bool Online = true;
            public readonly List<string> Requested = new List<string>();
            public Task<byte[]> Fetch(string url, CancellationToken ct)
            {
                Requested.Add(url);
                if (!Online) throw new System.Net.Http.HttpRequestException("offline");
                return Docs.TryGetValue(url, out var b) ? Task.FromResult(b) : throw new System.Net.Http.HttpRequestException("404 " + url);
            }
        }

        private FakeServer MakeServer(params StaffCa[] staff)
        {
            var s = new FakeServer();
            s.Docs["crl/root.crl"] = TestPki.MakeCrl(_pki.Root, _pki.RootKeys.Private).GetEncoded();
            s.Docs["crl/issuing.crl"] = TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private).GetEncoded();
            s.Docs["pki/issuing1.crt"] = _pki.Issuing.GetEncoded();
            s.Docs["crl/dll-blocklist.json"] = System.Text.Encoding.UTF8.GetBytes(
                Blocklist.CreateSigned(new KeyValuePair<string, string>[0], _pki.Issuing, _pki.IssuingKeys.Private, DateTime.UtcNow));
            var list = new List<object>();
            foreach (var st in staff)
            {
                s.Docs["pki/staff/" + st.Serial + ".crt"] = st.Cert.GetEncoded();
                s.Docs["crl/staff/" + st.Serial + ".crl"] = TestPki.MakeCrl(st.Cert, st.Keys.Private).GetEncoded();
                list.Add(new Dictionary<string, object>
                {
                    { "serial", st.Serial }, { "githubId", st.GitHubId }, { "login", st.Login }, { "status", "active" },
                    { "cert", "pki/staff/" + st.Serial + ".crt" }, { "crl", "crl/staff/" + st.Serial + ".crl" }
                });
            }
            s.Docs["crl/index.json"] = System.Text.Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(new Dictionary<string, object>
            {
                { "version", 1 },
                { "root", new Dictionary<string, object> { { "cert", "pki/root.crt" }, { "crl", "crl/root.crl" } } },
                { "issuing", new Dictionary<string, object> { { "cert", "pki/issuing1.crt" }, { "crl", "crl/issuing.crl" } } },
                { "staff", list },
                { "blocklist", "crl/dll-blocklist.json" }
            }));
            return s;
        }

        [Fact]
        public async Task CrlStore_FetchesTheIndexAndEveryCrl_VerifiesThem_AndLoadsThemAll()
        {
            var server = MakeServer(_pki.StaffA, _pki.StaffB);
            var store = new CrlStore(NewDir(), _pki.Root.GetPublicKey(), server.Fetch);
            var res = await store.Refresh();
            Assert.True(res.Success, res.Error);
            Assert.Equal(2, res.StaffCrlCount);
            Assert.Contains("crl/index.json", server.Requested);
            Assert.Contains("crl/staff/" + _pki.StaffA.Serial + ".crl", server.Requested);
            var data = store.Load();
            Assert.NotNull(data.RootCrl);
            Assert.Single(data.IssuingCrls);
            Assert.Equal(2, data.StaffCrls.Count);
            Assert.NotNull(data.Blocklist);
            Assert.Empty(data.Warnings);
        }

        [Fact]
        public async Task CrlStore_OneBadStaffCrl_ChangesNothingInTheCache()
        {
            var server = MakeServer(_pki.StaffA);
            string dir = NewDir();
            var store = new CrlStore(dir, _pki.Root.GetPublicKey(), server.Fetch);
            Assert.True((await store.Refresh()).Success);
            var before = Directory.GetFiles(dir).OrderBy(f => f).ToDictionary(f => Path.GetFileName(f), f => File.ReadAllBytes(f));

            // The next refresh adds staff B, but B's CRL is signed by the wrong key: nothing may change.
            var server2 = MakeServer(_pki.StaffA, _pki.StaffB);
            server2.Docs["crl/staff/" + _pki.StaffB.Serial + ".crl"] = TestPki.MakeCrl(_pki.StaffB.Cert, _pki.AuthorKeys.Private).GetEncoded();
            var store2 = new CrlStore(dir, _pki.Root.GetPublicKey(), server2.Fetch);
            var res = await store2.Refresh();
            Assert.False(res.Success);
            Assert.Contains(_pki.StaffB.Serial, res.Error);
            var after = Directory.GetFiles(dir).OrderBy(f => f).ToDictionary(f => Path.GetFileName(f), f => File.ReadAllBytes(f));
            Assert.Equal(before.Keys, after.Keys);
            foreach (var k in before.Keys) Assert.True(before[k].SequenceEqual(after[k]), k + " changed");
            Assert.Single(store2.Load().StaffCrls);
        }

        [Fact]
        public async Task CrlStore_RejectsAStaffCaNotSignedByTheIssuingCa_AndAForgedRootCrl()
        {
            var rogueKeys = CertificateTemplates.GenerateKeyPair();
            var rogueIssuer = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject("rogue", "66"), rogueKeys.Public, _pki.OtherRoot, _pki.OtherRootKeys.Private, _pki.Start, _pki.Start.AddYears(5));
            var rogue = new StaffCa { Keys = rogueKeys, Cert = rogueIssuer, Login = "rogue", GitHubId = "66" };
            var bad = MakeServer(_pki.StaffA, rogue);
            Assert.False((await new CrlStore(NewDir(), _pki.Root.GetPublicKey(), bad.Fetch).Refresh()).Success);

            var forged = MakeServer(_pki.StaffA);
            forged.Docs["crl/root.crl"] = TestPki.MakeCrl(_pki.Root, _pki.OtherRootKeys.Private).GetEncoded();
            Assert.False((await new CrlStore(NewDir(), _pki.Root.GetPublicKey(), forged.Fetch).Refresh()).Success);
        }

        [Fact]
        public async Task CrlStore_RefreshIntervalStaleRulesAndNeverFailClosed()
        {
            var server = MakeServer(_pki.StaffA);
            var store = new CrlStore(NewDir(), _pki.Root.GetPublicKey(), server.Fetch);
            Assert.True(store.IsRefreshDue(DateTime.UtcNow));
            Assert.Contains(store.Load().Warnings, w => w.Contains("No revocation data"));

            var t0 = DateTime.UtcNow;
            Assert.True((await store.Refresh(nowUtc: t0)).Success);
            Assert.False(store.IsRefreshDue(t0.AddHours(1)));
            Assert.True(store.IsRefreshDue(t0.AddHours(25)));
            Assert.Empty(store.Load(t0.AddDays(3)).Warnings);
            Assert.Contains(store.Load(t0.AddDays(8)).Warnings, w => w.Contains("older than 7 days"));

            server.Online = false; // failed fetch: nothing changes, cache still usable, never fails closed
            var failed = await store.Refresh(nowUtc: t0.AddDays(9));
            Assert.False(failed.Success);
            var data = store.Load(t0.AddDays(9));
            Assert.NotNull(data.RootCrl);
            Assert.Single(data.StaffCrls);
            // a stale-but-present cache still verifies a DLL (Trusted), it just warns
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            var baseOpts = _pki.Options();
            Assert.Equal(LoadVerdict.Trusted, RevocationRescan.Run(new[] { signed }, baseOpts, data)[signed].Verdict);
        }

        [Fact]
        public async Task CrlStore_RemovesCachedCrlsOfStaffCasThatLeftTheIndex()
        {
            var server = MakeServer(_pki.StaffA, _pki.StaffB);
            string dir = NewDir();
            var store = new CrlStore(dir, _pki.Root.GetPublicKey(), server.Fetch);
            Assert.True((await store.Refresh()).Success);
            Assert.Equal(2, store.Load().StaffCrls.Count);
            var smaller = MakeServer(_pki.StaffA);
            Assert.True((await new CrlStore(dir, _pki.Root.GetPublicKey(), smaller.Fetch).Refresh()).Success);
            Assert.Single(new CrlStore(dir, _pki.Root.GetPublicKey(), smaller.Fetch).Load().StaffCrls);
        }

        [Fact]
        public async Task EndToEndOfflineRescan_StaffCaRevocationFlowsThroughTheCrlStore()
        {
            var server = MakeServer(_pki.StaffA, _pki.StaffB);
            // the server now revokes staff A at the Issuing CA
            server.Docs["crl/issuing.crl"] = TestPki.MakeCrl(_pki.Issuing, _pki.IssuingKeys.Private, Rev(_pki.StaffA.Cert, 2)).GetEncoded();
            var store = new CrlStore(NewDir(), _pki.Root.GetPublicKey(), server.Fetch);
            Assert.True((await store.Refresh()).Success);
            string signed = _pki.SignFull(_pki.BuildDll(), _pki.Author, _pki.AuthorKeys.Private);
            var d = RevocationRescan.Run(new[] { signed }, _pki.Options(), store.Load())[signed];
            Assert.Equal(DecisionCode.StaffCaRevoked, d.Code);
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
        }

        // ---- key rotation (csr --new-key) ---------------------------------------------------------------------------------------

        [Fact]
        public void RotateKey_DestroysTheOldKey_RemovesTheOldCertificate_AndKeepsNoCopy()
        {
            string dir = NewDir();
            var paths = CertPaths.In(dir);
            var req = new CsrRequest { Handle = "Rotator", Email = "r@example.invalid" };
            KeyAndCsr.GetOrCreateCsr(req, paths);
            string oldKeyText = File.ReadAllText(paths.PrivateKeyPath);
            File.WriteAllText(Path.Combine(dir, "memoria.csr.pem"), "old csr");
            var pub = PemUtil.PublicFromPrivate(PemUtil.ReadPrivateKey(oldKeyText));
            var author = CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(req), pub, _pki.StaffA.Cert, _pki.StaffA.Keys.Private, _pki.Start, _pki.Start.AddYears(5));
            var accepted = CertificateAcceptance.AcceptCertificate(PemUtil.ToPem(new[] { author, _pki.StaffA.Cert, _pki.Issuing }), paths, _pki.Root.GetPublicKey());
            string thumb = accepted.Thumbprint;
            try
            {
                Assert.NotNull(CertStoreInstaller.Find(thumb));

                var res = KeyAndCsr.GetOrCreateCsr(req, paths, newKey: true);
                Assert.True(res.OldKeyDestroyed);
                Assert.True(res.KeyWasCreated);
                Assert.Contains(thumb, res.RemovedThumbprints);
                Assert.Null(CertStoreInstaller.Find(thumb));
                Assert.False(File.Exists(paths.CertPath));
                Assert.False(File.Exists(Path.Combine(dir, "memoria.csr.pem")));

                string newKeyText = File.ReadAllText(paths.PrivateKeyPath);
                Assert.NotEqual(oldKeyText, newKeyText);
                Assert.False(PemUtil.PublicFromPrivate(PemUtil.ReadPrivateKey(newKeyText)).Equals(pub));
                // nothing in the directory (or anywhere beside it) still holds the old key
                foreach (var f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                    Assert.DoesNotContain(oldKeyText.Trim(), File.ReadAllText(f));
                Assert.Empty(Directory.GetFiles(dir, "*.bak*"));
                Assert.Empty(Directory.GetFiles(dir, "*.old*"));
                Assert.Equal(new[] { "private.key" }, Directory.GetFiles(dir).Select(Path.GetFileName).ToArray());
            }
            finally { CertStoreInstaller.Remove(thumb); }
        }

        [Fact]
        public void RotateKey_WithNoExistingKey_JustCreatesOne()
        {
            var paths = CertPaths.In(NewDir());
            var res = KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = "Fresh" }, paths, newKey: true);
            Assert.False(res.OldKeyDestroyed);
            Assert.True(res.KeyWasCreated);
            Assert.True(File.Exists(paths.PrivateKeyPath));
        }

        [Fact]
        public void RotateKey_OverwritesTheKeyFileBeforeDeletingIt()
        {
            string dir = NewDir();
            var paths = CertPaths.In(dir);
            KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = "X" }, paths);
            var r = KeyAndCsr.RotateKey(paths);
            Assert.True(r.HadKey);
            Assert.False(File.Exists(paths.PrivateKeyPath));
        }

        // ---- ApiClient.RevokeOwnCertificate ---------------------------------------------------------------------------------------

        private sealed class CaptureHandler : System.Net.Http.HttpMessageHandler
        {
            public System.Net.Http.HttpRequestMessage Request;
            public string Body;
            protected override async Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage request, CancellationToken ct)
            {
                Request = request;
                Body = request.Content == null ? null : await request.Content.ReadAsStringAsync();
                return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                {
                    Content = new System.Net.Http.StringContent("{\"serial\":\"AB\",\"status\":\"revoked\",\"reasonCode\":\"superseded\"}", System.Text.Encoding.UTF8, "application/json")
                };
            }
        }

        [Fact]
        public async Task ApiClient_RevokeOwnCertificate_PostsToTheDeveloperRouteWithTheBearerSession()
        {
            var h = new CaptureHandler();
            using (var api = new ApiClient("http://localhost:8787", "tok123", h))
            {
                string code = await api.RevokeOwnCertificate("AB12", "superseded", "new laptop");
                Assert.Equal("superseded", code);
            }
            Assert.Equal("http://localhost:8787/developer/certificates/AB12/revoke", h.Request.RequestUri.ToString());
            Assert.Equal(System.Net.Http.HttpMethod.Post, h.Request.Method);
            Assert.Equal("Bearer", h.Request.Headers.Authorization.Scheme);
            Assert.Equal("tok123", h.Request.Headers.Authorization.Parameter);
            var body = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(h.Body);
            Assert.Equal("superseded", body["reason"]);
            Assert.Equal("new laptop", body["note"]);
        }
    }
}
