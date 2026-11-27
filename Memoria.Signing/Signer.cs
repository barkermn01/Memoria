using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public sealed class SignResult
    {
        public int ExitCode { get; set; }
        public string Output { get; set; }
    }

    public static class Signer
    {
        /// <summary>
        /// Embeds a real Authenticode signature with <c>signtool sign /fd SHA256 /sha1 thumbprint</c>.
        /// The author key must already be in CurrentUser\My (see <see cref="CertStoreInstaller"/>).
        /// Issuing CA certificates are staged in CurrentUser\CA during signing so signtool embeds the chain. No timestamp (certs do not expire).
        /// </summary>
        public static SignResult SignDll(string dllPath, string thumbprint, IEnumerable<X509Certificate> chainCerts = null, string signtoolPath = null)
        {
            signtoolPath = signtoolPath ?? FindSigntool();
            var added = new List<System.Security.Cryptography.X509Certificates.X509Certificate2>();
            try
            {
                // signtool embeds the chain it can BUILD. /ac does not embed in this scenario (verified), so the Issuing CA
                // certificate (public, grants no trust) is placed in CurrentUser\CA for the duration of the signing call.
                added = AddIntermediates(chainCerts);
                var args = new List<string> { "sign", "/fd", "SHA256", "/sha1", thumbprint, "/s", "My", dllPath };

                var psi = new ProcessStartInfo(signtoolPath)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    Arguments = string.Join(" ", args.Select(Quote))
                };
                using (var p = Process.Start(psi))
                {
                    string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                    p.WaitForExit();
                    var res = new SignResult { ExitCode = p.ExitCode, Output = output };
                    if (p.ExitCode != 0) throw new SigningException("signtool failed (exit " + p.ExitCode + "): " + output);
                    return res;
                }
            }
            finally
            {
                RemoveIntermediates(added);
            }
        }

        private static List<System.Security.Cryptography.X509Certificates.X509Certificate2> AddIntermediates(IEnumerable<X509Certificate> certs)
        {
            var added = new List<System.Security.Cryptography.X509Certificates.X509Certificate2>();
            if (certs == null) return added;
            using (var ca = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.CertificateAuthority, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser))
            {
                ca.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadWrite);
                foreach (var c in certs)
                {
                    var w = new System.Security.Cryptography.X509Certificates.X509Certificate2(c.GetEncoded());
                    if (ca.Certificates.Find(System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint, w.Thumbprint, false).Count > 0) continue; // not ours to remove
                    ca.Add(w);
                    added.Add(w);
                }
            }
            return added;
        }

        private static void RemoveIntermediates(List<System.Security.Cryptography.X509Certificates.X509Certificate2> added)
        {
            if (added.Count == 0) return;
            using (var ca = new System.Security.Cryptography.X509Certificates.X509Store(System.Security.Cryptography.X509Certificates.StoreName.CertificateAuthority, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser))
            {
                ca.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadWrite);
                foreach (var w in added) ca.Remove(w);
            }
        }

        public static string FindSigntool()
        {
            string env = Environment.GetEnvironmentVariable("MEMORIA_SIGNTOOL");
            if (!string.IsNullOrEmpty(env) && File.Exists(env)) return env;

            string kits = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Windows Kits", "10", "bin");
            if (Directory.Exists(kits))
            {
                var hit = Directory.GetDirectories(kits).OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                    .Select(d => Path.Combine(d, "x64", "signtool.exe")).FirstOrDefault(File.Exists);
                if (hit != null) return hit;
            }
            throw new SigningException("signtool.exe not found. Install the Windows SDK or set MEMORIA_SIGNTOOL.");
        }

        private static string Quote(string a) => a.Contains(" ") || a.Length == 0 ? "\"" + a + "\"" : a;
    }
}
