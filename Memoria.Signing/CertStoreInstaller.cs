using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

namespace Memoria.Signing
{
    /// <summary>
    /// Imports an author key + certificate into CurrentUser\My with a NON-EXPORTABLE key so that
    /// <c>signtool sign /sha1 &lt;thumbprint&gt;</c> can be used without any .pfx in a user-visible place.
    /// The transient PKCS#12 blob used for the import exists only in memory (never written to disk).
    /// The Root is never installed in any OS store.
    /// </summary>
    public static class CertStoreInstaller
    {
        public static string InstallNonExportable(Org.BouncyCastle.X509.X509Certificate cert, AsymmetricKeyParameter privateKey)
        {
            var rng = new SecureRandom();
            char[] pwd = Guid.NewGuid().ToString("N").ToCharArray();
            byte[] pfx;
            var store = new Pkcs12StoreBuilder().Build();
            store.SetKeyEntry("memoria", new AsymmetricKeyEntry(privateKey), new[] { new X509CertificateEntry(cert) });
            using (var ms = new MemoryStream())
            {
                store.Save(ms, pwd, rng);
                pfx = ms.ToArray();
            }

            // No X509KeyStorageFlags.Exportable => the persisted CNG key cannot be exported again.
            var imported = new X509Certificate2(pfx, new string(pwd), X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);
            Array.Clear(pfx, 0, pfx.Length);
            Array.Clear(pwd, 0, pwd.Length);

            using (var my = new X509Store(StoreName.My, StoreLocation.CurrentUser))
            {
                my.Open(OpenFlags.ReadWrite);
                my.Add(imported);
            }
            return imported.Thumbprint;
        }

        public static X509Certificate2 Find(string thumbprint)
        {
            using (var my = new X509Store(StoreName.My, StoreLocation.CurrentUser))
            {
                my.Open(OpenFlags.ReadOnly);
                var found = my.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
                return found.Count > 0 ? found[0] : null;
            }
        }

        /// <summary>Removes the certificate from CurrentUser\My and deletes its persisted key container.</summary>
        public static bool Remove(string thumbprint)
        {
            var cert = Find(thumbprint);
            if (cert == null) return false;
            try
            {
                using (var ec = cert.GetECDsaPrivateKey())
                    (ec as ECDsaCng)?.Key.Delete();
            }
            catch (CryptographicException) { /* key already gone */ }

            using (var my = new X509Store(StoreName.My, StoreLocation.CurrentUser))
            {
                my.Open(OpenFlags.ReadWrite);
                my.Remove(cert);
            }
            return true;
        }
    }
}
