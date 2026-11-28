using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Memoria.Signing.Cli
{
    /// <summary>
    /// Developer CLI for the Memoria mod-signing PoC. Thin wrapper over Memoria.Signing: no crypto lives here.
    /// Exit codes: 0 ok, 1 error, 2 usage; for `verify`: 0 Trusted, 3 UntrustedLoadable, 4 Refuse.
    /// </summary>
    internal static class Program
    {
        // The default server (and, more importantly, the trusted Root) are decided at BUILD time: see EmbeddedRoot / the MemoriaPki build property.
        private static string DefaultServer => EmbeddedRoot.DefaultServerUrl;
        // Cloudflare's published always-pass Turnstile TEST token; only works against the local STUB configuration.
        private const string TestTurnstileToken = "XXXX.DUMMY.TOKEN.XXXX";

        private static readonly string Usage = @"Memoria.Signing.Cli - mod signing developer tool (PoC)
" + EmbeddedRoot.Describe() + @"

Usage: Memoria.Signing.Cli <command> [arguments] [options]

Commands:
  login [--no-browser]       Sign in with GitHub in your browser (like `gh auth login`); saves a session in the cert dir.
  logout                     Sign out: delete the saved session (and invalidate it on the server).
  version                    Show the build (which PKI / Root is embedded, default server).
  request --handle <name> --email <addr> [--email-in-cert] [--org <o>] [--nexus <n>] [--github <g>] [--discord <d>]
          [--source-sample <ref>] [--session-token <t>]
                       Create/reuse the local key, build a CSR, submit it. Runs `login` first if there is no saved session.
                       --email-in-cert puts your email in the PUBLIC certificate (off by default; it is embedded in every DLL you sign).
                       --session-token overrides the saved session (manual override; the token is a secret).
  verify-email <id> <code>   Submit the 6-digit code that was emailed to you.
  status <id>                Show request status (pending | approved | denied).
  csr [--handle <name>] [--email <addr>] [--org <o>] [--out <file>] [--new-key [--yes]]
                             Create/reuse the local key and write a CSR (public key only) to a file. No network. Upload it in the web form.
                             --new-key DESTROYS the existing key (and its installed certificate) and creates a new one. No copy of the old key is kept.
                             Use it after revoking a certificate for key compromise.
  accept <id>                Fetch the issued certificate, verify it chains to the embedded Root, install it.
  revoke --serial <serial> [--reason keyCompromise|superseded|cessationOfOperation] [--note <t>] [--yes] [--session-token <t>]
                             Revoke YOUR OWN certificate (permanent). Every DLL signed with it is refused by loaders once their CRLs refresh (up to 24h).
  accept --file <path>       Same, from a certificate bundle downloaded from the website.
  sign <dll>                 Authenticode-sign a DLL with your installed certificate (needs signtool.exe).
  verify <dll> [--developer-mode]
                             End-user view: refresh CRLs + blocklist from --server, then verify the DLL.
  dev-cert [--handle <name>] [--force]
                             Offline self-signed developer certificate (trusted only with --developer-mode).
  cleanup [--yes]            Remove this tool's CurrentUser\My certificate(s) and the local cert directory.

Global options:
  --server <url>     Signing server (default " + DefaultServer + @")
  --cert-dir <dir>   Key/certificate directory (default ~/memoria.compiler.cert)

Exit codes: 0 ok, 1 error, 2 usage. verify: 0 Trusted, 3 UntrustedLoadable, 4 Refuse.";

        private sealed class Args
        {
            public readonly List<string> Positional = new List<string>();
            public readonly Dictionary<string, string> Options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> Flags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            private static readonly HashSet<string> FlagNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "developer-mode", "force", "yes", "help", "no-browser", "email-in-cert", "new-key" };

            public static Args Parse(string[] argv)
            {
                var a = new Args();
                for (int i = 0; i < argv.Length; i++)
                {
                    string s = argv[i];
                    if (!s.StartsWith("--")) { a.Positional.Add(s); continue; }
                    string name = s.Substring(2);
                    if (FlagNames.Contains(name)) { a.Flags.Add(name); continue; }
                    if (i + 1 >= argv.Length) throw new UsageException("Option --" + name + " needs a value.");
                    a.Options[name] = argv[++i];
                }
                return a;
            }

            public string Opt(string name, string def = null) => Options.TryGetValue(name, out var v) ? v : def;
            public string Require(string name) => Opt(name) ?? throw new UsageException("Missing required option --" + name + ".");
            public string Pos(int i, string what) => i < Positional.Count ? Positional[i] : throw new UsageException("Missing argument <" + what + ">.");
        }

        private sealed class UsageException : Exception { public UsageException(string m) : base(m) { } }

        private static int Main(string[] argv)
        {
            try
            {
                var a = Args.Parse(argv);
                if (a.Positional.Count == 0 || a.Flags.Contains("help")) { Console.WriteLine(Usage); return a.Positional.Count == 0 && !a.Flags.Contains("help") ? 2 : 0; }
                string cmd = a.Positional[0].ToLowerInvariant();
                string server = a.Opt("server", DefaultServer);
                if (cmd == "login" || cmd == "request" || cmd == "accept" || cmd == "verify" || cmd == "revoke") Console.WriteLine(EmbeddedRoot.Describe());
                string certDir = a.Opt("cert-dir") ?? Path.GetDirectoryName(CertPaths.Default().PrivateKeyPath);
                var paths = CertPaths.In(certDir);

                switch (cmd)
                {
                    case "version": Console.WriteLine(EmbeddedRoot.Describe()); return 0;
                    case "login": return Login(a, server, paths);
                    case "logout": return Logout(server, paths);
                    case "csr": return Csr(a, paths);
                    case "request": return Request(a, server, paths);
                    case "verify-email": return VerifyEmail(a, server);
                    case "status": return Status(a, server);
                    case "accept": return Accept(a, server, paths);
                    case "revoke": return Revoke(a, server, paths);
                    case "sign": return Sign(a, paths);
                    case "verify": return Verify(a, server, certDir);
                    case "dev-cert": return DevCert(a, paths);
                    case "cleanup": return Cleanup(a, paths);
                    default: throw new UsageException("Unknown command '" + cmd + "'.");
                }
            }
            catch (UsageException ex)
            {
                Console.Error.WriteLine("error: " + ex.Message);
                Console.Error.WriteLine("Run with --help for usage.");
                return 2;
            }
            catch (Exception ex) when (ex is SigningException || ex is IOException || ex is HttpRequestException
                || ex is UnauthorizedAccessException || ex is AggregateException || ex is System.Security.Cryptography.CryptographicException)
            {
                var inner = ex is AggregateException ag ? ag.Flatten().InnerExceptions.First() : ex;
                Console.Error.WriteLine("error: " + inner.Message);
                return 1;
            }
        }

        // ---- csr (no network) ---------------------------------------------------------------------
        private static int Csr(Args a, CertPaths paths)
        {
            bool newKey = a.Flags.Contains("new-key");
            if (newKey)
            {
                if (!File.Exists(paths.PrivateKeyPath)) Console.WriteLine("(There is no existing key, so --new-key just creates the first one.)");
                else if (!Confirm(a, "--new-key will PERMANENTLY DESTROY your current private key (" + paths.PrivateKeyPath + ") and remove its certificate from CurrentUser\\My. " +
                                     "No copy is kept. DLLs you already signed stay signed, but you cannot sign new ones with the old key."))
                    return 1;
            }
            // The server ignores the CSR subject and builds the certificate subject from the web form, so defaults are fine.
            var csr = KeyAndCsr.GetOrCreateCsr(new CsrRequest
            {
                Handle = a.Opt("handle", "Memoria Developer"), Email = a.Opt("email"), Organization = a.Opt("org"),
                NexusHandle = a.Opt("nexus"), GitHubHandle = a.Opt("github"), DiscordHandle = a.Opt("discord")
            }, paths, newKey);
            if (csr.OldKeyDestroyed)
            {
                Console.WriteLine("Destroyed the old private key (overwritten and deleted; no copy was kept).");
                foreach (var t in csr.RemovedThumbprints) Console.WriteLine("Removed the old certificate " + t + " from CurrentUser\\My.");
            }
            string dir = Path.GetDirectoryName(paths.PrivateKeyPath);
            string outPath = Path.GetFullPath(a.Opt("out") ?? Path.Combine(dir, "memoria.csr.pem"));
            Directory.CreateDirectory(Path.GetDirectoryName(outPath));
            File.WriteAllText(outPath, csr.CsrPem);
            Console.WriteLine(csr.KeyWasCreated ? "Created new private key: " + csr.PrivateKeyPath + " (never leaves this machine)"
                                                : "Using existing private key: " + csr.PrivateKeyPath);
            foreach (var w in csr.Warnings) Console.WriteLine(w);
            Console.WriteLine("CSR written to: " + outPath);
            Console.WriteLine("It contains only your PUBLIC key. Upload this file (or paste its text) in the website request form.");
            return 0;
        }

        // ---- request ------------------------------------------------------------------------------
        private static int Request(Args a, string server, CertPaths paths)
        {
            string handle = a.Require("handle");
            string email = a.Require("email");

            var csr = KeyAndCsr.GetOrCreateCsr(new CsrRequest
            {
                Handle = handle, Email = email, EmailInCert = a.Flags.Contains("email-in-cert"), Organization = a.Opt("org"),
                NexusHandle = a.Opt("nexus"), GitHubHandle = a.Opt("github"), DiscordHandle = a.Opt("discord")
            }, paths);
            Console.WriteLine(csr.KeyWasCreated ? "Created new private key: " + csr.PrivateKeyPath + " (never leaves this machine)"
                                                : "Using existing private key: " + csr.PrivateKeyPath);
            foreach (var w in csr.Warnings) Console.WriteLine(w);

            string token = a.Opt("session-token");
            var store = new SessionStore(Path.GetDirectoryName(paths.PrivateKeyPath));
            if (token != null) Console.WriteLine("Authenticating with the supplied GitHub session token.");
            else token = EnsureSession(a, server, store, false);
            string requestId;
            var submission = new CsrSubmission
            {
                CsrPem = csr.CsrPem, Handle = handle, Organization = a.Opt("org"), Email = email, EmailInCert = a.Flags.Contains("email-in-cert"),
                NexusHandle = a.Opt("nexus"), GitHubHandle = a.Opt("github"), DiscordHandle = a.Opt("discord"),
                SourceSampleRef = a.Opt("source-sample"),
                TurnstileToken = a.Opt("turnstile-token", TestTurnstileToken)
            };
            try
            {
                using (var api = new ApiClient(server, token)) requestId = api.SubmitCsr(submission).GetAwaiter().GetResult();
            }
            catch (AggregateException ex) when (a.Opt("session-token") == null && ex.Flatten().InnerExceptions.Any(i => i.Message.Contains(" 401 ")))
            {
                // Saved session no longer valid on the server (expired, or the local server state was reset): log in again once.
                Console.WriteLine("The saved session was rejected by the server; signing in again.");
                store.Delete();
                token = EnsureSession(a, server, store, true);
                using (var api = new ApiClient(server, token)) requestId = api.SubmitCsr(submission).GetAwaiter().GetResult();
            }
            if (a.Opt("turnstile-token") == null)
                Console.WriteLine("(Turnstile: sent Cloudflare's TEST token; only valid against the local test-secret configuration.)");
            Console.WriteLine(a.Flags.Contains("email-in-cert")
                ? "Your email address WILL be in the public certificate (you passed --email-in-cert)."
                : "Your email address will NOT be in the certificate (default); it is only verified and kept on the server.");
            Console.WriteLine("Request submitted. Request id: " + requestId);
            Console.WriteLine("Next: check your email for a 6-digit code, then: verify-email " + requestId + " <code>");
            return 0;
        }

        // ---- login / logout ----------------------------------------------------------------------
        private static int Login(Args a, string server, CertPaths paths)
        {
            var store = new SessionStore(Path.GetDirectoryName(paths.PrivateKeyPath));
            EnsureSession(a, server, store, true);
            return 0;
        }

        /// <summary>Returns the saved session token, or runs the GitHub browser login (always when <paramref name="force"/>).</summary>
        private static string EnsureSession(Args a, string server, SessionStore store, bool force)
        {
            if (!force)
            {
                var saved = store.Load(server);
                if (saved != null) { Console.WriteLine("Using saved GitHub session for '" + saved.Login + "' (run 'logout' to remove it)."); return saved.Token; }
                Console.WriteLine("Not signed in; starting the GitHub login.");
            }
            Action<string> open = a.Flags.Contains("no-browser") ? (Action<string>)null : OpenBrowser;
            var s = CliLogin.Login(server, open, TimeSpan.FromMinutes(5), Console.WriteLine).GetAwaiter().GetResult();
            store.Save(s);
            Console.WriteLine("Logged in to GitHub as " + s.Login + ". Session saved to " + store.Path_ + " (valid ~8 hours).");
            return s.Token;
        }

        private static void OpenBrowser(string url)
        {
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception || ex is InvalidOperationException)
            { Console.WriteLine("(Could not open the browser automatically: " + ex.Message + ")"); }
        }

        private static int Logout(string server, CertPaths paths)
        {
            var store = new SessionStore(Path.GetDirectoryName(paths.PrivateKeyPath));
            var saved = store.Load(server);
            if (saved != null)
            {
                try { using (var api = new ApiClient(server, saved.Token)) api.Logout().GetAwaiter().GetResult(); }
                catch (Exception ex) when (ex is SigningException || ex is HttpRequestException)
                { Console.WriteLine("(Could not reach the server to invalidate the session; it expires on its own: " + ex.Message + ")"); }
            }
            Console.WriteLine(store.Delete() ? "Logged out; saved session deleted." : "No saved session.");
            return 0;
        }
        // ---- verify-email / status ---------------------------------------------------------------
        private static int VerifyEmail(Args a, string server)
        {
            string id = a.Pos(1, "id"), code = a.Pos(2, "code");
            using (var api = new ApiClient(server)) api.SubmitEmailCode(id, code).GetAwaiter().GetResult();
            Console.WriteLine("Email verified. The request now waits for staff review; check with: status " + id);
            return 0;
        }

        private static int Status(Args a, string server)
        {
            string id = a.Pos(1, "id");
            using (var api = new ApiClient(server))
            {
                var st = api.PollStatus(id).GetAwaiter().GetResult();
                Console.WriteLine("Request " + st.Id + ": " + st.Status + (st.EmailVerified ? " (email verified)" : " (email NOT verified)"));
                if (!string.IsNullOrEmpty(st.ReviewReason)) Console.WriteLine("Review reason: " + st.ReviewReason);
                if (st.Status == "approved") Console.WriteLine("Next: accept " + id);
            }
            return 0;
        }

        // ---- accept ------------------------------------------------------------------------------
        private static int Accept(Args a, string server, CertPaths paths)
        {
            string file = a.Opt("file");
            AcceptResult res;
            if (file != null)
            {
                if (a.Positional.Count > 1) throw new UsageException("Use either accept <id> or accept --file <path>, not both.");
                res = CertificateAcceptance.AcceptCertificateFile(file, paths, EmbeddedRoot.GetPublicKey());
            }
            else
            {
                if (a.Positional.Count < 2) throw new UsageException("Give a request id or --file <path>.");
                string id = a.Positional[1];
                string bundle;
                using (var api = new ApiClient(server)) bundle = api.FetchCertificate(id).GetAwaiter().GetResult();
                res = CertificateAcceptance.AcceptCertificate(bundle, paths, EmbeddedRoot.GetPublicKey());
            }
            Console.WriteLine("Certificate verified against the embedded Root and installed (non-exportable) in CurrentUser\\My.");
            Console.WriteLine("Thumbprint: " + res.Thumbprint);
            Console.WriteLine("Public certificate chain: " + res.CertPath);
            Console.WriteLine("Chain (Author <- Staff CA <- Issuing CA <- Root):");
            foreach (var c in res.Chain) Console.WriteLine("  " + c.SubjectDN);
            foreach (var w in res.Warnings) Console.WriteLine(w);
            return 0;
        }

        // ---- revoke (own certificate) ------------------------------------------------------------
        private static bool Confirm(Args a, string warning)
        {
            Console.WriteLine(warning);
            if (a.Flags.Contains("yes")) return true;
            Console.Write("Type 'yes' to continue: ");
            if (string.Equals(Console.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase)) return true;
            Console.WriteLine("Aborted.");
            return false;
        }

        private static int Revoke(Args a, string server, CertPaths paths)
        {
            string serial = a.Require("serial");
            string reason = a.Opt("reason", "keyCompromise");
            if (reason != "keyCompromise" && reason != "superseded" && reason != "cessationOfOperation")
                throw new UsageException("--reason must be keyCompromise, superseded or cessationOfOperation.");
            if (!Confirm(a, "This PERMANENTLY revokes certificate " + serial + " (" + reason + "). Every DLL signed with it will be refused by Memoria loaders once their " +
                            "revocation lists refresh (up to 24 hours), and you will need a new key, a new CSR and staff approval to sign again."))
                return 1;
            string token = a.Opt("session-token");
            var store = new SessionStore(Path.GetDirectoryName(paths.PrivateKeyPath));
            if (token != null) Console.WriteLine("Authenticating with the supplied GitHub session token.");
            else token = EnsureSession(a, server, store, false);
            string recorded;
            try
            {
                using (var api = new ApiClient(server, token)) recorded = api.RevokeOwnCertificate(serial, reason, a.Opt("note")).GetAwaiter().GetResult();
            }
            catch (AggregateException ex) when (a.Opt("session-token") == null && ex.Flatten().InnerExceptions.Any(i => i.Message.Contains(" 401 ")))
            {
                Console.WriteLine("The saved session was rejected by the server; signing in again.");
                store.Delete();
                token = EnsureSession(a, server, store, true);
                using (var api = new ApiClient(server, token)) recorded = api.RevokeOwnCertificate(serial, reason, a.Opt("note")).GetAwaiter().GetResult();
            }
            Console.WriteLine("Certificate " + serial + " revoked (" + recorded + ").");
            if (recorded == "keyCompromise")
                Console.WriteLine("Next: run `csr --new-key` before requesting again. The old key can never be certified again.");
            else
                Console.WriteLine("Next: to sign again, create a CSR (`csr --new-key` if you want a fresh key) and request a new certificate.");
            return 0;
        }

        // ---- sign --------------------------------------------------------------------------------
        private static int Sign(Args a, CertPaths paths)
        {
            string dll = Path.GetFullPath(a.Pos(1, "dll"));
            if (!File.Exists(dll)) throw new SigningException("File not found: " + dll);
            if (!File.Exists(paths.CertPath)) throw new SigningException("No certificate at " + paths.CertPath + ". Run 'accept <id>' or 'dev-cert' first.");

            var chain = PemUtil.ReadCertificates(File.ReadAllText(paths.CertPath));
            if (chain.Count == 0) throw new SigningException("No certificate found in " + paths.CertPath + ".");
            string thumb = new X509Certificate2(chain[0].GetEncoded()).Thumbprint;
            if (CertStoreInstaller.Find(thumb) == null)
                throw new SigningException("Certificate " + thumb + " is not installed in CurrentUser\\My (was it removed by 'cleanup'?). Run 'accept <id>' or 'dev-cert' again.");

            Signer.SignDll(dll, thumb, chain.Skip(1));
            Console.WriteLine("Signed " + dll);
            Console.WriteLine("Signer: " + chain[0].SubjectDN + " (thumbprint " + thumb + ")");
            return 0;
        }

        // ---- verify ------------------------------------------------------------------------------
        private static int Verify(Args a, string server, string certDir)
        {
            string dll = Path.GetFullPath(a.Pos(1, "dll"));
            if (!File.Exists(dll)) throw new SigningException("File not found: " + dll);

            var root = EmbeddedRoot.GetPublicKey();
            var opts = new VerifyOptions { RootPublicKey = root, DeveloperMode = a.Flags.Contains("developer-mode") };

            using (var api = new ApiClient(server))
            {
                var store = new CrlStore(Path.Combine(certDir, "crlcache"), root, api.GetBytes);
                var refresh = store.Refresh().GetAwaiter().GetResult();
                Console.WriteLine(refresh.Success
                    ? "Revocation data refreshed from " + server + " (root.crl, issuing.crl, " + refresh.StaffCrlCount + " staff CA CRL(s), dll-blocklist.json)."
                    : "WARNING: could not refresh revocation data from " + server + ": " + refresh.Error + " (using cached data if any).");
                var data = store.Load();
                foreach (var w in data.Warnings) Console.WriteLine("WARNING: " + w);
                opts.RootCrl = data.RootCrl;
                opts.Blocklist = data.Blocklist;
                foreach (var c in data.IssuingCrls) opts.IssuingCrls.Add(c);
                foreach (var c in data.StaffCrls) opts.StaffCrls.Add(c);
            }
            opts.RootCertificate = EmbeddedRoot.GetCertificate();

            var d = Verifier.VerifyDll(dll, opts);
            Console.WriteLine("Verdict:      " + d.Verdict);
            Console.WriteLine("DecisionCode: " + d.Code);
            Console.WriteLine("Reason:       " + d.Reason);
            if (d.SignerSubject != null) Console.WriteLine("Signer:       " + d.SignerSubject);
            if (d.Chain.Count > 0)
                Console.WriteLine("Chain:        " + string.Join(" <- ", d.Chain.Select(l => l.Role == "Staff CA" && l.StaffGitHubId != null
                    ? "Staff CA (" + l.StaffLogin + "/" + l.StaffGitHubId + ")" : l.Role)));
            foreach (var l in d.Chain) Console.WriteLine("              " + l);
            if (d.AuthenticodeSha256 != null) Console.WriteLine("SHA-256:      " + d.AuthenticodeSha256);
            foreach (var w in d.Warnings) Console.WriteLine("WARNING: " + w);
            return d.Verdict == LoadVerdict.Trusted ? 0 : d.Verdict == LoadVerdict.UntrustedLoadable ? 3 : 4;
        }

        // ---- dev-cert ----------------------------------------------------------------------------
        private static int DevCert(Args a, CertPaths paths)
        {
            if (File.Exists(paths.PrivateKeyPath) && !a.Flags.Contains("force"))
                throw new SigningException("A private key already exists at " + paths.PrivateKeyPath + "; dev-cert would overwrite it. Use --cert-dir for a separate directory or --force.");
            var r = KeyAndCsr.GenerateLocalDevCert(a.Opt("handle", "Memoria Dev"), paths);
            Console.WriteLine("Self-signed dev certificate created (trusted only when the loader runs in developer mode).");
            Console.WriteLine("Thumbprint: " + r.Thumbprint + "   Certificate: " + r.CertPath);
            return 0;
        }

        // ---- cleanup -----------------------------------------------------------------------------
        private static int Cleanup(Args a, CertPaths paths)
        {
            string dir = Path.GetDirectoryName(paths.PrivateKeyPath);
            var thumbs = new List<string>();
            if (File.Exists(paths.CertPath))
                foreach (Match m in Regex.Matches(File.ReadAllText(paths.CertPath), "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", RegexOptions.Singleline))
                    thumbs.Add(new X509Certificate2(Convert.FromBase64String(Regex.Replace(m.Groups[1].Value, "\\s", ""))).Thumbprint);
            var installed = thumbs.Where(t => CertStoreInstaller.Find(t) != null).ToList();
            bool dirIsOurs = Directory.Exists(dir) && (File.Exists(paths.PrivateKeyPath) || File.Exists(paths.CertPath));

            if (installed.Count == 0 && !dirIsOurs) { Console.WriteLine("Nothing to clean up."); return 0; }
            Console.WriteLine("This will remove:");
            foreach (var t in installed) Console.WriteLine("  CurrentUser\\My certificate + private key " + t);
            if (dirIsOurs) Console.WriteLine("  directory " + dir + " (including your private key; this cannot be undone)");

            if (!a.Flags.Contains("yes"))
            {
                Console.Write("Type 'yes' to continue: ");
                if (!string.Equals(Console.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase)) { Console.WriteLine("Aborted."); return 1; }
            }
            foreach (var t in installed) { CertStoreInstaller.Remove(t); Console.WriteLine("Removed " + t); }
            if (dirIsOurs) { Directory.Delete(dir, true); Console.WriteLine("Removed " + dir); }
            return 0;
        }
    }
}
