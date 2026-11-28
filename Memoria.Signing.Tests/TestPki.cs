using System;
using System.CodeDom.Compiler;
using System.Collections.Generic;
using System.IO;
using Microsoft.CSharp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Memoria.Signing.Tests
{
    /// <summary>A Staff CA of the test PKI: certificate, key and the identity it was issued for.</summary>
    public sealed class StaffCa
    {
        public AsymmetricCipherKeyPair Keys;
        public X509Certificate Cert;
        public string Login, GitHubId;
        public string Serial => PemUtil.SerialHex(Cert.SerialNumber).ToUpperInvariant();
    }

    /// <summary>Test-only 4-tier PKI: Root -> Issuing CA -> Staff CA (A and B) -> Author, a real compiled DLL and real signtool signing.</summary>
    public sealed class TestPki : IDisposable
    {
        public const string PkiBase = "http://pki.test.invalid";

        public readonly string Dir = Path.Combine(Path.GetTempPath(), "memoria-signing-tests-" + Guid.NewGuid().ToString("N"));
        private readonly List<string> _thumbs = new List<string>();
        private int _counter;

        public readonly DateTime Start = DateTime.UtcNow.AddDays(-1);
        public AsymmetricCipherKeyPair RootKeys, IssuingKeys, AuthorKeys;
        public X509Certificate Root, Issuing, Author;
        /// <summary>Two staffers' CAs: Author is issued by StaffA.</summary>
        public StaffCa StaffA, StaffB;
        /// <summary>A second, unrelated Root (for the wrong-root test).</summary>
        public AsymmetricCipherKeyPair OtherRootKeys;
        public X509Certificate OtherRoot;

        public TestPki()
        {
            Directory.CreateDirectory(Dir);
            RootKeys = CertificateTemplates.GenerateKeyPair();
            IssuingKeys = CertificateTemplates.GenerateKeyPair();
            AuthorKeys = CertificateTemplates.GenerateKeyPair();
            Root = CertificateTemplates.CreateRoot(CertificateTemplates.SimpleName("Memoria TEST Root CA"), RootKeys, Start, Start.AddYears(40));
            Issuing = CertificateTemplates.CreateIssuingCa(CertificateTemplates.SimpleName("Memoria TEST Issuing CA 1"), IssuingKeys.Public, Root, RootKeys.Private, Start, Start.AddYears(30),
                aiaUrl: PkiBase + "/pki/root.crt", crlUrl: PkiBase + "/crl/root.crl");
            StaffA = MakeStaffCa("staff-a", "1001");
            StaffB = MakeStaffCa("staff-b", "1002");
            Author = MakeAuthor("Test Author", AuthorKeys);
            OtherRootKeys = CertificateTemplates.GenerateKeyPair();
            OtherRoot = CertificateTemplates.CreateRoot(CertificateTemplates.SimpleName("Other Root"), OtherRootKeys, Start, Start.AddYears(30));
        }

        public StaffCa MakeStaffCa(string login, string githubId, AsymmetricCipherKeyPair keys = null)
        {
            keys = keys ?? CertificateTemplates.GenerateKeyPair();
            var cert = CertificateTemplates.CreateStaffCa(CertificateTemplates.StaffCaSubject(login, githubId), keys.Public, Issuing, IssuingKeys.Private, Start, Start.AddYears(20),
                aiaUrl: PkiBase + "/pki/issuing1.crt", crlUrl: PkiBase + "/crl/issuing.crl");
            return new StaffCa { Keys = keys, Cert = cert, Login = login, GitHubId = githubId };
        }

        /// <summary>An author certificate issued by <paramref name="staff"/> (default: StaffA), with AIA/CDP pointing at that staff CA.</summary>
        public X509Certificate MakeAuthor(string cn, AsymmetricCipherKeyPair keys, bool caFlag = false, DateTime? nb = null, DateTime? na = null, StaffCa staff = null, bool emailInCert = false)
        {
            staff = staff ?? StaffA;
            return CertificateTemplates.CreateAuthor(
                CertificateTemplates.BuildSubject(new CsrRequest { Handle = cn, Email = cn.Replace(' ', '.') + "@example.invalid", EmailInCert = emailInCert, GitHubHandle = "gh-" + cn.Replace(' ', '-') }),
                keys.Public, staff.Cert, staff.Keys.Private, nb ?? Start, na ?? Start.AddYears(1), caFlag,
                aiaUrl: PkiBase + "/pki/staff/" + staff.Serial + ".crt", crlUrl: PkiBase + "/crl/staff/" + staff.Serial + ".crl");
        }

        public VerifyOptions Options(bool dev = false) => new VerifyOptions { RootPublicKey = Root.GetPublicKey(), DeveloperMode = dev };

        public static X509Crl MakeCrl(X509Certificate issuer, AsymmetricKeyParameter issuerKey, params KeyValuePair<BigInteger, int>[] revoked)
        {
            var g = new X509V2CrlGenerator();
            g.SetIssuerDN(issuer.SubjectDN);
            g.SetThisUpdate(DateTime.UtcNow.AddHours(-1));
            g.SetNextUpdate(DateTime.UtcNow.AddDays(7));
            foreach (var r in revoked) g.AddCrlEntry(r.Key, DateTime.UtcNow.AddMinutes(-30), r.Value);
            return g.Generate(new Asn1SignatureFactory("SHA256WITHECDSA", issuerKey, new SecureRandom()));
        }

        /// <summary>Compiles a small real .NET Framework class library.</summary>
        public string BuildDll(string name = null)
        {
            string path = Path.Combine(Dir, (name ?? "TestMod" + (++_counter)) + ".dll");
            using (var cs = new CSharpCodeProvider())
            {
                var p = new CompilerParameters { GenerateExecutable = false, OutputAssembly = path };
                var r = cs.CompileAssemblyFromSource(p,
                    "namespace T { public class M" + _counter + " { public static int Add(int a, int b) { return a + b; } public static string Id = \"" + Guid.NewGuid() + "\"; } }");
                if (r.Errors.HasErrors) throw new InvalidOperationException(string.Join("\n", r.Errors.Cast()));
            }
            return path;
        }

        /// <summary>Installs the author key non-exportably, signs a COPY with real signtool, removes the store entry.</summary>
        public string SignCopy(string dll, X509Certificate author, AsymmetricKeyParameter authorKey, params X509Certificate[] chain)
        {
            string copy = Path.Combine(Dir, "signed-" + (++_counter) + "-" + Path.GetFileName(dll));
            File.Copy(dll, copy);
            string thumb = CertStoreInstaller.InstallNonExportable(author, authorKey);
            _thumbs.Add(thumb);
            try { Signer.SignDll(copy, thumb, chain); }
            finally { CertStoreInstaller.Remove(thumb); }
            return copy;
        }

        /// <summary>Signs a copy of <paramref name="dll"/> with the default full chain (Staff CA A, Issuing CA).</summary>
        public string SignFull(string dll, X509Certificate author, AsymmetricKeyParameter authorKey, StaffCa staff = null) =>
            SignCopy(dll, author, authorKey, (staff ?? StaffA).Cert, Issuing);

        public void Dispose()
        {
            foreach (var t in _thumbs) CertStoreInstaller.Remove(t);
            try { Directory.Delete(Dir, true); } catch (IOException) { }
        }
    }

    internal static class Ext
    {
        public static IEnumerable<object> Cast(this CompilerErrorCollection c) { foreach (CompilerError e in c) yield return e.ToString(); }
    }
}
