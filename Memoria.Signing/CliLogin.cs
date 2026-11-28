using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Memoria.Signing
{
    /// <summary>A saved server session (GitHub login), stored as session.json in the cert directory.</summary>
    public sealed class SavedSession
    {
        public string Server { get; set; }
        public string Token { get; set; }
        public string Login { get; set; }
        public DateTime ExpiresUtc { get; set; }
    }

    /// <summary>session.json in the cert dir (user-only ACL). Holds a secret; never log the token.</summary>
    public sealed class SessionStore
    {
        private readonly string _path;
        private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

        public SessionStore(string certDir) { _path = Path.Combine(certDir, "session.json"); }
        public string Path_ => _path;

        public SavedSession Load(string server)
        {
            if (!File.Exists(_path)) return null;
            try
            {
                var d = Json.Deserialize<Dictionary<string, object>>(File.ReadAllText(_path));
                var s = new SavedSession
                {
                    Server = (string)d["server"], Token = (string)d["token"], Login = (string)d["login"],
                    ExpiresUtc = DateTime.Parse((string)d["expiresUtc"], null, System.Globalization.DateTimeStyles.RoundtripKind)
                };
                if (!string.Equals(s.Server.TrimEnd('/'), server.TrimEnd('/'), StringComparison.OrdinalIgnoreCase)) return null;
                return s.ExpiresUtc > DateTime.UtcNow ? s : null;
            }
            catch (Exception ex) when (ex is IOException || ex is KeyNotFoundException || ex is InvalidCastException || ex is FormatException || ex is ArgumentException || ex is InvalidOperationException)
            {
                return null; // unreadable/corrupt: treat as "not logged in"
            }
        }

        public void Save(SavedSession s)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path));
            if (File.Exists(_path)) File.Delete(_path);
            using (File.Create(_path)) { }
            var fi = new FileInfo(_path);
            var sec = fi.GetAccessControl();
            sec.SetAccessRuleProtection(true, false); // no inherited ACEs
            foreach (FileSystemAccessRule r in sec.GetAccessRules(true, false, typeof(SecurityIdentifier))) sec.RemoveAccessRule(r);
            sec.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User, FileSystemRights.FullControl, AccessControlType.Allow));
            fi.SetAccessControl(sec);
            File.WriteAllText(_path, Json.Serialize(new Dictionary<string, object>
            {
                { "server", s.Server }, { "token", s.Token }, { "login", s.Login }, { "expiresUtc", s.ExpiresUtc.ToString("o") }
            }));
        }

        public bool Delete()
        {
            if (!File.Exists(_path)) return false;
            File.Delete(_path);
            return true;
        }
    }

    /// <summary>
    /// "gh auth login"-style developer login: opens the browser to the server's GitHub login with a loopback listener
    /// (http://127.0.0.1:&lt;port&gt;/callback) and a PKCE S256 challenge. The server redirects back with a one-time code;
    /// the code + verifier are then exchanged for a session token over HTTPS/HTTP POST (the token never appears in a URL).
    /// </summary>
    public static class CliLogin
    {
        private static readonly Regex CodeRe = new Regex("^[0-9a-f]{32}$", RegexOptions.Compiled);

        public static string NewVerifier()
        {
            var b = new byte[32];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return Base64Url(b); // 43 chars
        }

        public static string ChallengeOf(string verifier)
        {
            using (var sha = SHA256.Create()) return Base64Url(sha.ComputeHash(Encoding.ASCII.GetBytes(verifier)));
        }

        private static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public static string BuildLoginUrl(string server, int port, string challenge) =>
            server.TrimEnd('/') + "/auth/github/login?mode=developer&cli_port=" + port + "&cli_challenge=" + challenge;

        /// <summary>Runs the browser login. <paramref name="openBrowser"/> receives the URL (null: only print it).</summary>
        public static async Task<SavedSession> Login(string server, Action<string> openBrowser, TimeSpan timeout, Action<string> log, CancellationToken ct = default(CancellationToken))
        {
            string verifier = NewVerifier(), challenge = ChallengeOf(verifier);
            HttpListener listener = null;
            int port = 0;
            for (int attempt = 0; attempt < 10 && listener == null; attempt++)
            {
                var probe = new TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                if (port < 1024) continue;
                var l = new HttpListener();
                l.Prefixes.Add("http://127.0.0.1:" + port + "/");
                try { l.Start(); listener = l; } catch (HttpListenerException) { l.Close(); }
            }
            if (listener == null) throw new SigningException("Could not open a loopback port for the login callback.");
            try
            {
                string url = BuildLoginUrl(server, port, challenge);
                log("Opening your browser to sign in with GitHub. If it does not open, visit:\n  " + url);
                openBrowser?.Invoke(url);
                string code = await WaitForCode(listener, timeout, ct).ConfigureAwait(false);
                using (var api = new ApiClient(server))
                {
                    var r = await api.RedeemCliCode(code, verifier, ct).ConfigureAwait(false);
                    return new SavedSession { Server = server.TrimEnd('/'), Token = r.Token, Login = r.Login, ExpiresUtc = DateTime.UtcNow.AddSeconds(Math.Max(60, r.ExpiresInSeconds - 60)) };
                }
            }
            finally { listener.Close(); }
        }

        private static async Task<string> WaitForCode(HttpListener listener, TimeSpan timeout, CancellationToken ct)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (true)
            {
                var remaining = deadline - DateTime.UtcNow;
                if (remaining <= TimeSpan.Zero) throw new SigningException("Timed out waiting for the browser login. Run 'login' again.");
                var getCtx = listener.GetContextAsync();
                var done = await Task.WhenAny(getCtx, Task.Delay(remaining, ct)).ConfigureAwait(false);
                if (done != getCtx) { ct.ThrowIfCancellationRequested(); throw new SigningException("Timed out waiting for the browser login. Run 'login' again."); }
                var c = getCtx.Result;
                var qm = c.Request.Url.AbsolutePath == "/callback" ? Regex.Match(c.Request.Url.Query, "[?&]code=([0-9a-f]{32})(&|$)") : Match.Empty;
                string code = qm.Success ? qm.Groups[1].Value : null;
                bool ok = code != null && CodeRe.IsMatch(code);
                string html = ok
                    ? "<!doctype html><meta charset=utf-8><title>Memoria CLI</title><h1>Signed in</h1><p>You can close this tab and return to the terminal.</p>"
                    : "<!doctype html><meta charset=utf-8><title>Memoria CLI</title><p>Not found.</p>";
                var bytes = Encoding.UTF8.GetBytes(html);
                c.Response.StatusCode = ok ? 200 : 404;
                c.Response.ContentType = "text/html; charset=utf-8";
                c.Response.ContentLength64 = bytes.Length;
                c.Response.OutputStream.Write(bytes, 0, bytes.Length);
                c.Response.Close();
                if (ok) return code;
            }
        }
    }
}
