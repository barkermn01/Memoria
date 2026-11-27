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
    /// <summary>Test-only PKI: Root -> Issuing CA -> Author, a real compiled DLL and real signtool signing.</summary>
    public sealed class TestPki : IDisposable
    {
        public readonly string Dir = Path.Combine(Path.GetTempPath(), "memoria-signing-tests-" + Guid.NewGuid().ToString("N"));
        private readonly List<string> _thumbs = new List<string>();
        private int _counter;

        public readonly DateTime Start = DateTime.UtcNow.AddDays(-1);
        public AsymmetricCipherKeyPair RootKeys, IssuingKeys, AuthorKeys;
        public X509Certificate Root, Issuing, Author;
        /// <summary>A second, unrelated Root (for the wrong-root test).</summary>
        public AsymmetricCipherKeyPair OtherRootKeys;
        public X509Certificate OtherRoot;

        public TestPki()
        {
            Directory.CreateDirectory(Dir);
            RootKeys = CertificateTemplates.GenerateKeyPair();
            IssuingKeys = CertificateTemplates.GenerateKeyPair();
            AuthorKeys = CertificateTemplates.GenerateKeyPair();
            Root = CertificateTemplates.CreateRoot(CertificateTemplates.SimpleName("Test Memoria Root"), RootKeys, Start, Start.AddYears(30));
            Issuing = CertificateTemplates.CreateIssuingCa(CertificateTemplates.SimpleName("Test Issuing CA"), IssuingKeys.Public, Root, RootKeys.Private, Start, Start.AddYears(30));
            Author = MakeAuthor("Test Author", AuthorKeys);
            OtherRootKeys = CertificateTemplates.GenerateKeyPair();
            OtherRoot = CertificateTemplates.CreateRoot(CertificateTemplates.SimpleName("Other Root"), OtherRootKeys, Start, Start.AddYears(30));
        }

        public X509Certificate MakeAuthor(string cn, AsymmetricCipherKeyPair keys, bool caFlag = false, DateTime? nb = null, DateTime? na = null) =>
            CertificateTemplates.CreateAuthor(CertificateTemplates.BuildSubject(new CsrRequest { Handle = cn, Email = cn.Replace(' ', '.') + "@example.invalid", GitHubHandle = "gh-" + cn.Replace(' ', '-') }),
                keys.Public, Issuing, IssuingKeys.Private, nb ?? Start, na ?? Start.AddYears(1), caFlag);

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
