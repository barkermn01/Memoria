using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public sealed class CsrRequest
    {
        /// <summary>Public handle (CN). NOT a legal name; pseudonymity is allowed.</summary>
        public string Handle { get; set; }
        public string Email { get; set; }
        /// <summary>Opt-in: put the (verified) email address in the PUBLIC certificate subject. Default false.</summary>
        public bool EmailInCert { get; set; }
        public string Organization { get; set; }
        public string NexusHandle { get; set; }
        public string GitHubHandle { get; set; }
        public string DiscordHandle { get; set; }
    }

    public sealed class CertPaths
    {
        public string PrivateKeyPath { get; set; }
        public string CertPath { get; set; }

        public static CertPaths Default() => In(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "memoria.compiler.cert"));

        public static CertPaths In(string dir) => new CertPaths
        {
            PrivateKeyPath = Path.Combine(dir, "private.key"),
            CertPath = Path.Combine(dir, "cert.crt")
        };
    }

    public sealed class CsrResult
    {
        public string CsrPem { get; set; }
        public bool KeyWasCreated { get; set; }
        /// <summary>True when --new-key destroyed an existing key first (see <see cref="KeyAndCsr.RotateKey"/>).</summary>
        public bool OldKeyDestroyed { get; set; }
        /// <summary>CurrentUser\My thumbprints of the old certificate(s) that were removed together with the old key.</summary>
        public List<string> RemovedThumbprints { get; } = new List<string>();
        public string PrivateKeyPath { get; set; }
        public List<string> Warnings { get; } = new List<string>();
    }

    public sealed class DevCertResult
    {
        public string Thumbprint { get; set; }
        public X509Certificate Certificate { get; set; }
        public string CertPath { get; set; }
    }

    public static class KeyAndCsr
    {
        /// <summary>
        /// Returns a PKCS#10 CSR for the local key, creating the ECDSA P-256 key on first use.
        /// The private key never leaves the machine; only the CSR (public key) is sent to the server.
        /// </summary>
        /// <param name="newKey">Rotate: destroy the existing key (and its certificate) first and create a fresh one. No copy of the old key is kept.</param>
        public static CsrResult GetOrCreateCsr(CsrRequest request, CertPaths paths = null, bool newKey = false)
        {
            paths = paths ?? CertPaths.Default();
            var result = new CsrResult { PrivateKeyPath = paths.PrivateKeyPath };
            if (newKey)
            {
                var rotated = RotateKey(paths);
                result.OldKeyDestroyed = rotated.HadKey;
                result.RemovedThumbprints.AddRange(rotated.RemovedThumbprints);
            }

            AsymmetricKeyParameter priv, pub;
            if (File.Exists(paths.PrivateKeyPath))
            {
                priv = PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath));
                pub = PemUtil.PublicFromPrivate(priv);
            }
            else
            {
                var kp = CertificateTemplates.GenerateKeyPair();
                priv = kp.Private; pub = kp.Public;
                Directory.CreateDirectory(Path.GetDirectoryName(paths.PrivateKeyPath));
                File.WriteAllText(paths.PrivateKeyPath, PemUtil.PrivateKeyToPem(priv));
                result.KeyWasCreated = true;
            }

            var warn = BuildOutputGuard.CheckPrivateKeyLocation(paths.PrivateKeyPath);
            if (warn != null) result.Warnings.Add(warn);

            var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", priv, new SecureRandom()),
                CertificateTemplates.BuildSubject(request), pub, null);
            result.CsrPem = PemUtil.Write(new PemObject("CERTIFICATE REQUEST", csr.GetEncoded()));
            return result;
        }

        public sealed class RotateResult
        {
            public bool HadKey { get; set; }
            public List<string> RemovedThumbprints { get; } = new List<string>();
        }

        /// <summary>
        /// `csr --new-key`: destroys the local key so a compromised key can never be used again. The private key file is overwritten with zeros and
        /// deleted (no backup, no copy), the old CSR and cert.crt are deleted, and the old certificate(s) are removed from CurrentUser\My together
        /// with their persisted key container. The next <see cref="GetOrCreateCsr"/> creates a fresh key.
        /// </summary>
        public static RotateResult RotateKey(CertPaths paths)
        {
            var res = new RotateResult();
            string dir = Path.GetDirectoryName(Path.GetFullPath(paths.PrivateKeyPath));
            if (File.Exists(paths.CertPath))
            {
                foreach (var c in PemUtil.ReadCertificates(File.ReadAllText(paths.CertPath)))
                {
                    string thumb = new System.Security.Cryptography.X509Certificates.X509Certificate2(c.GetEncoded()).Thumbprint;
                    if (CertStoreInstaller.Remove(thumb)) res.RemovedThumbprints.Add(thumb);
                }
                File.Delete(paths.CertPath);
            }
            if (File.Exists(paths.PrivateKeyPath))
            {
                res.HadKey = true;
                long len = new FileInfo(paths.PrivateKeyPath).Length;
                using (var fs = new FileStream(paths.PrivateKeyPath, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    var zeros = new byte[Math.Max(1, (int)Math.Min(len, 64 * 1024))];
                    for (long written = 0; written < len; written += zeros.Length) fs.Write(zeros, 0, (int)Math.Min(zeros.Length, len - written));
                    fs.Flush(true);
                }
                File.Delete(paths.PrivateKeyPath);
            }
            string oldCsr = Path.Combine(dir, "memoria.csr.pem");
            if (File.Exists(oldCsr)) File.Delete(oldCsr);
            return res;
        }

        /// <summary>
        /// Offline self-signed developer certificate (honoured only when the loading machine has DeveloperMode=1).
        /// The key is generated here, written as PKCS#8 PEM to <paramref name="paths"/> and the certificate is
        /// installed into CurrentUser\My as a NON-EXPORTABLE key so signtool can sign by thumbprint. No .pfx is written.
        /// </summary>
        public static DevCertResult GenerateLocalDevCert(string handle, CertPaths paths, DateTime? notBefore = null, DateTime? notAfter = null, bool install = true)
        {
            var kp = CertificateTemplates.GenerateKeyPair();
            var subject = CertificateTemplates.BuildSubject(new CsrRequest { Handle = handle });
            var nb = notBefore ?? DateTime.UtcNow.AddMinutes(-5);
            var cert = CertificateTemplates.CreateSelfSignedDev(subject, kp, nb, notAfter ?? nb.AddYears(30));

            Directory.CreateDirectory(Path.GetDirectoryName(paths.PrivateKeyPath));
            File.WriteAllText(paths.PrivateKeyPath, PemUtil.PrivateKeyToPem(kp.Private));
            File.WriteAllText(paths.CertPath, PemUtil.ToPem(cert));

            var res = new DevCertResult { Certificate = cert, CertPath = paths.CertPath };
            if (install) res.Thumbprint = CertStoreInstaller.InstallNonExportable(cert, kp.Private);
            return res;
        }
    }

    /// <summary>Warns when a private key sits inside something that looks like a mod build/output folder.</summary>
    public static class BuildOutputGuard
    {
        private static readonly string[] OutputDirNames = { "bin", "obj", "out", "output", "build", "release", "debug", "publish", "dist" };

        public static string CheckPrivateKeyLocation(string keyPath)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(keyPath)) ?? "";
            bool nameHit = dir.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                .Any(p => OutputDirNames.Contains(p, StringComparer.OrdinalIgnoreCase));
            bool modDll = Directory.Exists(dir) && Directory.EnumerateFiles(dir, "Memoria.Scripts.*.dll").Any();
            return nameHit || modDll
                ? "WARNING: the private key '" + keyPath + "' appears to be inside a mod build/output folder. Move it out so it is never published with the mod."
                : null;
        }
    }
}
