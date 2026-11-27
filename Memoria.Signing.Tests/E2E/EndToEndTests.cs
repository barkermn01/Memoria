using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Xunit;
namespace Memoria.Signing.Tests.E2E
{
    /// <summary>Runs only when MEMORIA_SIGNING_E2E=1 (see Memoria.Signing.Server/scripts/run-e2e.ps1).</summary>
    public sealed class E2EFactAttribute : FactAttribute
    {
        public E2EFactAttribute()
        {
            if (Environment.GetEnvironmentVariable("MEMORIA_SIGNING_E2E") != "1")
                Skip = "Set MEMORIA_SIGNING_E2E=1 and start the local stack (Memoria.Signing.Server/scripts/run-e2e.ps1).";
        }
    }

    /// <summary>
    /// Handoff section 8 end-to-end test against a local `wrangler dev` (default http://localhost:8787):
    /// CSR -> email code (STUB mailbox) -> admin approve -> fetch cert -> AcceptCertificate -> sign a real DLL ->
    /// VerifyDll Trusted -> admin revoke -> Issuing CRL republished -> client fetch -> rescan Refuse.
    /// Also: failed fetch triggers nothing, and the DLL-hash blocklist path.
    /// Uses the STUB dev-login (DEV_STUB=1) and the STUB email recorder; Turnstile uses Cloudflare's TEST keys.
    /// </summary>
    [Trait("Category", "E2E")]
    public class EndToEndTests
    {
        private static readonly string Base = (Environment.GetEnvironmentVariable("MEMORIA_SIGNING_URL") ?? "http://localhost:8787").TrimEnd('/');
        private const string DummyTurnstile = "XXXX.DUMMY.TOKEN.XXXX";
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        private async Task<Dictionary<string, object>> Send(HttpMethod m, string path, object body = null, string token = null)
        {
            using (var http = new HttpClient())
            using (var req = new HttpRequestMessage(m, Base + path))
            {
                if (token != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                if (body != null) req.Content = new StringContent(_json.Serialize(body), Encoding.UTF8, "application/json");
                using (var r = await http.SendAsync(req))
                {
                    string text = await r.Content.ReadAsStringAsync();
                    Assert.True(r.IsSuccessStatusCode, m + " " + path + " -> " + (int)r.StatusCode + " " + text);
                    return string.IsNullOrWhiteSpace(text) ? new Dictionary<string, object>() : _json.Deserialize<Dictionary<string, object>>(text);
                }
            }
        }

        private async Task<string> Login(string login, string id) => (string)(await Send(HttpMethod.Post, "/auth/dev-login", new { login, id }))["token"];

        private static RevocationData Refresh(CrlStore store, out RefreshResult result)
        {
            result = store.Refresh().GetAwaiter().GetResult();
            return store.Load();
        }

        [E2EFact]
        public async Task Request_Approve_Sign_Verify_Revoke_Rescan()
        {
            string work = Path.Combine(Path.GetTempPath(), "memoria-e2e-" + Guid.NewGuid().ToString("N"));
            string thumb = null;
            using (var pki = new TestPki()) // only used for BuildDll + temp dir; trust comes from the SERVER's chain
            {
                try
                {
                    Directory.CreateDirectory(work);
                    string email = "e2e" + Guid.NewGuid().ToString("N").Substring(0, 8) + "@example.test";
                    string devToken = await Login("e2e-dev", "5150");
                    string staffToken = await Login("memoria-staff-dev", "1");

                    // 1. Local key + CSR (private key never leaves the temp "~/memoria.compiler.cert" stand-in).
                    var paths = CertPaths.In(Path.Combine(work, "cert"));
                    var csr = KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = "E2EModder", Email = email, Organization = "E2E Org", GitHubHandle = "e2e-gh" }, paths);

                    // 2. Submit, 3. email code read from the STUB mailbox, verify.
                    string id;
                    using (var api = new ApiClient(Base, devToken))
                    {
                        id = await api.SubmitCsr(new CsrSubmission
                        {
                            CsrPem = csr.CsrPem, Handle = "E2EModder", Organization = "E2E Org", Email = email, GitHubHandle = "e2e-gh",
                            SourceSampleRef = "e2e-sample", TurnstileToken = DummyTurnstile
                        });
                        var mail = await Send(HttpMethod.Get, "/dev/last-email?to=" + Uri.EscapeDataString(email));
                        var mails = (System.Collections.ArrayList)mail["mails"];
                        string text = (string)((Dictionary<string, object>)mails[mails.Count - 1])["text"];
                        string code = Regex.Match(text, @"\b(\d{6})\b").Groups[1].Value;
                        Assert.Matches(@"^\d{6}$", code);
                        await api.SubmitEmailCode(id, code);
                        var st = await api.PollStatus(id);
                        Assert.Equal("pending", st.Status);
                        Assert.True(st.EmailVerified);

                        // 4. Admin approve (staff session). The container signs the CSR.
                        var approved = await Send(HttpMethod.Post, "/admin/" + id + "/approve", new { reason = "e2e" }, staffToken);
                        string serial = (string)approved["serial"];
                        Assert.False(string.IsNullOrEmpty(serial));
                        Assert.Equal("approved", (await api.PollStatus(id)).Status);

                        // 5. Fetch + AcceptCertificate against the EMBEDDED Root (real server-issued chain).
                        string bundle = await api.FetchCertificate(id);
                        var accepted = CertificateAcceptance.AcceptCertificate(bundle, paths, EmbeddedRoot.GetPublicKey());
                        thumb = accepted.Thumbprint;
                        Assert.Empty(Directory.GetFiles(work, "*.pfx", SearchOption.AllDirectories));

                        // 6. Sign a real compiled DLL with signtool, verify with fresh CRLs from the server.
                        string signed = Path.Combine(pki.Dir, "e2e-signed.dll");
                        File.Copy(pki.BuildDll("E2EMod"), signed);
                        Signer.SignDll(signed, thumb, accepted.Chain.Skip(1));
                        var store = new CrlStore(Path.Combine(work, "crlcache"), EmbeddedRoot.GetPublicKey(), api.GetBytes);
                        var baseOpts = new VerifyOptions { RootPublicKey = EmbeddedRoot.GetPublicKey() };
                        var data = Refresh(store, out var r1);
                        Assert.True(r1.Success, r1.Error);
                        var d1 = RevocationRescan.Run(new[] { signed }, baseOpts, data)[signed];
                        Assert.True(d1.Verdict == LoadVerdict.Trusted, d1.ToString());
                        Assert.Contains("E2EModder", d1.SignerSubject);

                        // Tampering is still caught with real server chain.
                        string tampered = Path.Combine(pki.Dir, "e2e-tampered.dll");
                        var bytes = File.ReadAllBytes(signed);
                        bytes[bytes.Length / 4] ^= 0xFF;
                        File.WriteAllBytes(tampered, bytes);
                        Assert.Equal(LoadVerdict.Refuse, RevocationRescan.Run(new[] { tampered }, baseOpts, data)[tampered].Verdict);

                        // 7. Failed fetch (server unreachable) triggers nothing and changes nothing.
                        using (var dead = new ApiClient("http://127.0.0.1:9"))
                        {
                            var deadStore = new CrlStore(Path.Combine(work, "crlcache"), EmbeddedRoot.GetPublicKey(), dead.GetBytes);
                            Assert.False(deadStore.Refresh().GetAwaiter().GetResult().Success);
                            Assert.Equal(LoadVerdict.Trusted, RevocationRescan.Run(new[] { signed }, baseOpts, deadStore.Load())[signed].Verdict);
                        }

                        // 8. Admin revokes the Author cert; Issuing CRL is republished by the container.
                        await Send(HttpMethod.Post, "/admin/certificates/" + serial + "/revoke", new { reason = "keyCompromise: e2e" }, staffToken);

                        // 9. Client fetch (successful => rescan) catches the revocation, with reason.
                        data = Refresh(store, out var r2);
                        Assert.True(r2.Success, r2.Error);
                        var d2 = RevocationRescan.Run(new[] { signed }, baseOpts, data)[signed];
                        Assert.Equal(LoadVerdict.Refuse, d2.Verdict);
                        Assert.Equal(DecisionCode.CertRevoked, d2.Code);
                        Assert.Contains("revoked", d2.Reason, StringComparison.OrdinalIgnoreCase);

                        // 10. DLL-hash blocklist path (another, unsigned, release).
                        string other = pki.BuildDll("E2EOther");
                        string hash = Verifier.VerifyDll(other, baseOpts).AuthenticodeSha256;
                        Assert.Equal(LoadVerdict.UntrustedLoadable, RevocationRescan.Run(new[] { other }, baseOpts, data)[other].Verdict);
                        await Send(HttpMethod.Post, "/admin/blocklist", new { sha256 = hash, reason = "e2e bad release" }, staffToken);
                        try
                        {
                            data = Refresh(store, out var r3);
                            Assert.True(r3.Success, r3.Error);
                            var d3 = RevocationRescan.Run(new[] { other }, baseOpts, data)[other];
                            Assert.Equal(LoadVerdict.Refuse, d3.Verdict);
                            Assert.Equal(DecisionCode.DllBlocklisted, d3.Code);
                            Assert.Contains("e2e bad release", d3.Reason);
                        }
                        finally { await Send(HttpMethod.Post, "/admin/blocklist/remove", new { sha256 = hash }, staffToken); }
                    }
                }
                finally
                {
                    if (thumb != null) CertStoreInstaller.Remove(thumb);
                    try { Directory.Delete(work, true); } catch (IOException) { }
                }
                if (thumb != null) Assert.Null(CertStoreInstaller.Find(thumb));
            }
        }
    }
}
