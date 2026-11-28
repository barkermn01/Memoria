using System;
using System.IO;
using System.Linq;
using System.Reflection;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    /// <summary>
    /// The Root trust anchor shipped inside the client. It is chosen at BUILD time (never at runtime, never by a server or a flag):
    ///   dotnet build -p:MemoriaPki=Test        (default) embeds Memoria.Signing.Server/pki/root.crt.pem, the TEST Root.
    ///   dotnet build -p:MemoriaPki=Production  embeds Memoria.Signing.Server/pki/production/root.crt.pem (written by tools/pki-ceremony.ps1)
    ///                                           and needs -p:MemoriaServerUrl=https://your-site.workers.dev.
    /// The PEM is compiled in as a manifest resource and its flavour/URL are recorded as AssemblyMetadata, so a test build and a production build
    /// can never be confused (the CLI prints which one it is). Only the PUBLIC certificate is ever embedded.
    /// </summary>
    public static class EmbeddedRoot
    {
        private const string ResourceName = "Memoria.Signing.RootCertificate.pem";

        private static string Metadata(string key) =>
            typeof(EmbeddedRoot).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == key)?.Value;

        /// <summary>"Test" or "Production": which PKI this build trusts.</summary>
        public static string PkiName => Metadata("MemoriaPki") ?? "Unknown";

        /// <summary>The signing server this build talks to by default (build-time; the user can still pick another server with --server, but never another Root).</summary>
        public static string DefaultServerUrl => Metadata("MemoriaServerUrl") ?? "http://localhost:8787";

        public static bool IsProduction => string.Equals(PkiName, "Production", StringComparison.OrdinalIgnoreCase);

        /// <summary>One-line description for the CLI header.</summary>
        public static string Describe() => "PKI: " + PkiName + " (built for " + DefaultServerUrl + ")";

        /// <summary>The embedded Root certificate in PEM form.</summary>
        public static string RootCertificatePem
        {
            get
            {
                using (var s = typeof(EmbeddedRoot).Assembly.GetManifestResourceStream(ResourceName))
                {
                    if (s == null) throw new SigningException("No Root certificate is embedded in this build.");
                    using (var r = new StreamReader(s)) return r.ReadToEnd();
                }
            }
        }

        public static X509Certificate GetCertificate()
        {
            var certs = PemUtil.ReadCertificates(RootCertificatePem);
            if (certs.Count == 0) throw new SigningException("The embedded Root certificate could not be read.");
            return certs[0];
        }

        public static AsymmetricKeyParameter GetPublicKey() => GetCertificate().GetPublicKey();
    }
}
