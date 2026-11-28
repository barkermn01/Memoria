using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public sealed class AcceptResult
    {
        public string Thumbprint { get; set; }
        public string CertPath { get; set; }
        public List<X509Certificate> Chain { get; } = new List<X509Certificate>();
        public List<string> Warnings { get; } = new List<string>();
    }

    public static class CertificateAcceptance
    {
        /// <summary>
        /// Verifies the certificate bundle returned by the server (author cert, Staff CA, Issuing CA) forms the exact 4-tier chain
        /// Author -> Staff CA -> Issuing CA -> the embedded Root (CA flags, path lengths, key usage and validity enforced at every tier), that it matches the local private key, then installs it.
        /// Installation = non-exportable import into CurrentUser\My and a public-only cert.crt chain file.
        /// A .pfx is never produced. Throws <see cref="SigningException"/> on any failure; nothing is installed then.
        /// </summary>
        /// <summary>Same as <see cref="AcceptCertificate"/> but reads the PEM bundle from a downloaded file (`accept --file`).</summary>
        public static AcceptResult AcceptCertificateFile(string bundlePath, CertPaths paths, AsymmetricKeyParameter rootPublicKey,
            DateTime? now = null, bool install = true)
        {
            if (string.IsNullOrWhiteSpace(bundlePath) || !File.Exists(bundlePath)) throw new SigningException("Certificate file not found: " + bundlePath);
            string pem = File.ReadAllText(bundlePath);
            if (pem.Contains("PRIVATE KEY")) throw new SigningException("That file contains a private key, not a certificate bundle. Download the certificate from the request page.");
            return AcceptCertificate(pem, paths, rootPublicKey, now, install);
        }

        public static AcceptResult AcceptCertificate(string certificateBundlePem, CertPaths paths, AsymmetricKeyParameter rootPublicKey,
            DateTime? now = null, bool install = true)
        {
            if (!File.Exists(paths.PrivateKeyPath)) throw new SigningException("No local private key at " + paths.PrivateKeyPath + "; create a CSR first.");
            var priv = PemUtil.ReadPrivateKey(File.ReadAllText(paths.PrivateKeyPath));
            var pub = PemUtil.PublicFromPrivate(priv);

            var certs = PemUtil.ReadCertificates(certificateBundlePem);
            var leaf = certs.FirstOrDefault(c => c.GetPublicKey().Equals(pub))
                ?? throw new SigningException("None of the supplied certificates matches the local private key.");

            var chain = ChainValidator.Build(leaf, certs, rootPublicKey);
            if (!chain.Failed && !chain.AnchoredToRoot)
                throw new SigningException("Certificate is self-signed; only certificates chaining to the Memoria Root can be accepted.");
            if (!chain.Failed) ChainValidator.CheckConstraints(chain, now ?? DateTime.UtcNow);
            if (chain.Failed) throw new SigningException("Certificate rejected: " + chain.Reason);

            var res = new AcceptResult { CertPath = paths.CertPath };
            res.Chain.AddRange(chain.Chain);
            var warn = BuildOutputGuard.CheckPrivateKeyLocation(paths.PrivateKeyPath);
            if (warn != null) res.Warnings.Add(warn);

            Directory.CreateDirectory(Path.GetDirectoryName(paths.CertPath));
            File.WriteAllText(paths.CertPath, PemUtil.ToPem(chain.Chain)); // public certificates only
            res.Thumbprint = install
                ? CertStoreInstaller.InstallNonExportable(leaf, priv)
                : System.BitConverter.ToString(System.Security.Cryptography.SHA1.Create().ComputeHash(leaf.GetEncoded())).Replace("-", "");
            return res;
        }
    }
}
