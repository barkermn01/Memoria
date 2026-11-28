using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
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
    /// End-to-end tests against a local `wrangler dev` (default http://localhost:8787), 4-tier PKI (Root -> Issuing -> Staff CA -> Author).
    /// Uses the E2E-ONLY stubs (dev-login + KV mailbox; the server must run via wsl-dev.sh dev-e2e, which run-e2e.ps1 does); Turnstile uses Cloudflare's TEST keys.
    /// Stub identities seeded in the database by dev-login: 900000001 / 900000002 = staff, 900000003 = admin. Every scenario uses fresh
    /// GUID e-mail addresses and fresh GitHub ids (fresh staffers are promoted through the real admin API), because the scenarios share D1 state.
    /// </summary>
    [Trait("Category", "E2E")]
    public class EndToEndTests
    {
        private static readonly string Base = (Environment.GetEnvironmentVariable("MEMORIA_SIGNING_URL") ?? "http://localhost:8787").TrimEnd('/');
        private const string DummyTurnstile = "XXXX.DUMMY.TOKEN.XXXX";
        private static readonly Random Rng = new Random();
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        // ---- HTTP helpers -------------------------------------------------------------------------
        private async Task<KeyValuePair<int, Dictionary<string, object>>> Raw(HttpMethod m, string path, object body = null, string token = null)
        {
            using (var http = new HttpClient())
            using (var req = new HttpRequestMessage(m, Base + path))
            {
                if (token != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                if (body != null) req.Content = new StringContent(_json.Serialize(body), Encoding.UTF8, "application/json");
                using (var r = await http.SendAsync(req))
                {
                    string text = await r.Content.ReadAsStringAsync();
                    Dictionary<string, object> d = null;
                    try { d = string.IsNullOrWhiteSpace(text) ? new Dictionary<string, object>() : _json.Deserialize<Dictionary<string, object>>(text); }
                    catch (ArgumentException) { d = new Dictionary<string, object> { { "raw", text } }; }
                    return new KeyValuePair<int, Dictionary<string, object>>((int)r.StatusCode, d);
                }
            }
        }

        private async Task<Dictionary<string, object>> Send(HttpMethod m, string path, object body = null, string token = null)
        {
            var r = await Raw(m, path, body, token);
            Assert.True(r.Key >= 200 && r.Key < 300, m + " " + path + " -> " + r.Key + " " + _json.Serialize(r.Value));
            return r.Value;
        }

        private async Task AssertStatus(int expected, HttpMethod m, string path, object body, string token)
        {
            var r = await Raw(m, path, body, token);
            Assert.True(r.Key == expected, m + " " + path + " expected " + expected + " but got " + r.Key + " " + _json.Serialize(r.Value));
        }

        private async Task<string> Login(string login, string id) => (string)(await Send(HttpMethod.Post, "/auth/dev-login", new { login, id }))["token"];

        private static string FreshId() => Rng.Next(10000000, 800000000).ToString();
        private static string Tag() => Guid.NewGuid().ToString("N").Substring(0, 8);

        // ---- actors -------------------------------------------------------------------------------
        private sealed class Person { public string Id, Login, Token; }

        private async Task<Person> NewUser(string prefix)
        {
            string id = FreshId(), login = prefix + "-" + Tag();
            return new Person { Id = id, Login = login, Token = await Login(login, id) };
        }

        private async Task<Person> Admin() => new Person { Id = "900000003", Login = "memoria-admin-dev", Token = await Login("memoria-admin-dev", "900000003") };

        /// <summary>A fresh user promoted to staff through the real admin API (POST /admin/users/:id/role).</summary>
        private async Task<Person> NewStaff(Person admin)
        {
            var p = await NewUser("e2e-staff");
            await Send(HttpMethod.Post, "/admin/users/" + p.Id + "/role", new { role = "staff" }, admin.Token);
            return p;
        }

        // ---- scenario state (cleans the certificate store and temp files) -------------------------
        private sealed class Scenario : IDisposable
        {
            public readonly string Work = Path.Combine(Path.GetTempPath(), "memoria-e2e-" + Guid.NewGuid().ToString("N"));
            public readonly List<string> Thumbs = new List<string>();
            public readonly TestPki Pki = new TestPki(); // only BuildDll + temp dir; trust comes from the SERVER's chain
            public Scenario() { Directory.CreateDirectory(Work); }
            public void Dispose()
            {
                foreach (var t in Thumbs.Distinct()) { try { CertStoreInstaller.Remove(t); } catch (Exception) { } }
                try { Pki.Dispose(); } catch (IOException) { }
                try { Directory.Delete(Work, true); } catch (IOException) { }
                foreach (var t in Thumbs.Distinct()) Assert.Null(CertStoreInstaller.Find(t));
            }
        }

        private sealed class Author
        {
            public Person Dev;
            public string Handle, Email, RequestId, Serial, StaffCaSerial, Thumbprint, SignedDll;
            public CertPaths Paths;
            public CsrResult Csr;
            public AcceptResult Accepted;
        }

        private string MailCode(Dictionary<string, object> mail)
        {
            var mails = (System.Collections.ArrayList)mail["mails"];
            string text = (string)((Dictionary<string, object>)mails[mails.Count - 1])["text"];
            string code = Regex.Match(text, @"\b(\d{6})\b").Groups[1].Value;
            Assert.Matches(@"^\d{6}$", code);
            return code;
        }

        /// <summary>CSR -> submit -> e-mail code (from the STUB mailbox) -> verified, pending. Returns the request id.</summary>
        private async Task<string> SubmitAndVerify(Person dev, string handle, string email, string csrPem, bool emailInCert = false)
        {
            using (var api = new ApiClient(Base, dev.Token))
            {
                string id = await api.SubmitCsr(new CsrSubmission
                {
                    CsrPem = csrPem, Handle = handle, Organization = "E2E Org", Email = email, EmailInCert = emailInCert, GitHubHandle = dev.Login,
                    SourceSampleRef = "e2e-sample", TurnstileToken = DummyTurnstile
                });
                var mail = await Send(HttpMethod.Get, "/dev/last-email?to=" + Uri.EscapeDataString(email));
                await api.SubmitEmailCode(id, MailCode(mail));
                var st = await api.PollStatus(id);
                Assert.Equal("pending", st.Status);
                Assert.True(st.EmailVerified);
                return id;
            }
        }

        private async Task<Dictionary<string, object>> Approve(Person staff, string requestId) =>
            await Send(HttpMethod.Post, "/admin/" + requestId + "/approve", new { reason = "e2e" }, staff.Token);

        /// <summary>Full issuance: request, verify, staff approval, fetch, AcceptCertificate against the EMBEDDED Root, sign a real DLL.</summary>
        private async Task<Author> IssueAuthor(Scenario sc, Person dev, Person staff, string name, string csrPem = null, CertPaths paths = null, CsrResult csr = null)
        {
            var a = new Author { Dev = dev, Handle = "E2E" + name + Tag(), Email = "e2e" + Guid.NewGuid().ToString("N").Substring(0, 10) + "@example.test" };
            a.Paths = paths ?? CertPaths.In(Path.Combine(sc.Work, "cert-" + a.Handle));
            a.Csr = csr ?? KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = a.Handle, Email = a.Email, Organization = "E2E Org", GitHubHandle = dev.Login }, a.Paths);
            a.RequestId = await SubmitAndVerify(dev, a.Handle, a.Email, csrPem ?? a.Csr.CsrPem);
            var approved = await Approve(staff, a.RequestId);
            a.Serial = (string)approved["serial"];
            a.StaffCaSerial = (string)approved["staffCaSerial"];
            Assert.False(string.IsNullOrEmpty(a.Serial));
            Assert.False(string.IsNullOrEmpty(a.StaffCaSerial));
            using (var api = new ApiClient(Base, dev.Token))
            {
                Assert.Equal("approved", (await api.PollStatus(a.RequestId)).Status);
                string bundle = await api.FetchCertificate(a.RequestId);
                a.Accepted = CertificateAcceptance.AcceptCertificate(bundle, a.Paths, EmbeddedRoot.GetPublicKey());
            }
            a.Thumbprint = a.Accepted.Thumbprint;
            sc.Thumbs.Add(a.Thumbprint);
            Assert.Equal(3, a.Accepted.Chain.Count()); // Author + Staff CA + Issuing CA
            string signed = Path.Combine(sc.Pki.Dir, "e2e-" + a.Handle + ".dll");
            File.Copy(sc.Pki.BuildDll("E2E" + name), signed);
            Signer.SignDll(signed, a.Thumbprint, a.Accepted.Chain.Skip(1));
            a.SignedDll = signed;
            return a;
        }

        /// <summary>Fresh CRL refresh from the server (must fully succeed) followed by a rescan of the DLLs.</summary>
        private Dictionary<string, LoadDecision> Rescan(Scenario sc, params Author[] authors)
        {
            using (var api = new ApiClient(Base))
            {
                var store = new CrlStore(Path.Combine(sc.Work, "crlcache"), EmbeddedRoot.GetPublicKey(), api.GetBytes);
                var r = store.Refresh().GetAwaiter().GetResult();
                Assert.True(r.Success, r.Error);
                var opts = new VerifyOptions { RootPublicKey = EmbeddedRoot.GetPublicKey(), RootCertificate = EmbeddedRoot.GetCertificate() };
                return RevocationRescan.Run(authors.Select(x => x.SignedDll).ToArray(), opts, store.Load());
            }
        }

        private static void AssertTrusted(LoadDecision d)
        {
            Assert.True(d.Verdict == LoadVerdict.Trusted, d.ToString());
        }

        private static void AssertRefused(LoadDecision d, DecisionCode code)
        {
            Assert.Equal(LoadVerdict.Refuse, d.Verdict);
            Assert.True(d.Code == code, "expected " + code + " but got " + d);
        }

        // ---- 1. the base flow over the 4-tier chain ------------------------------------------------
        [E2EFact]
        public async Task Request_Approve_Sign_Verify_Revoke_Rescan()
        {
            using (var sc = new Scenario())
            {
                var admin = await Admin();
                var staff = await NewStaff(admin);
                var dev = await NewUser("e2e-dev");
                var a = await IssueAuthor(sc, dev, staff, "Base");
                Assert.Empty(Directory.GetFiles(sc.Work, "*.pfx", SearchOption.AllDirectories));
                Assert.Contains("Memoria Developer Certificate for " + a.Handle, a.Accepted.Chain.First().SubjectDN.ToString());

                string signed = a.SignedDll;
                var opts = new VerifyOptions { RootPublicKey = EmbeddedRoot.GetPublicKey() };
                var d1 = Rescan(sc, a)[signed];
                AssertTrusted(d1);
                Assert.Contains(a.Handle, d1.SignerSubject);

                // Tampering is still caught with the real server chain.
                string tampered = Path.Combine(sc.Pki.Dir, "e2e-tampered.dll");
                var bytes = File.ReadAllBytes(signed);
                bytes[bytes.Length / 4] ^= 0xFF;
                File.WriteAllBytes(tampered, bytes);
                Assert.Equal(LoadVerdict.Refuse, Verifier.VerifyDll(tampered, opts).Verdict);

                using (var api = new ApiClient(Base))
                {
                    var store = new CrlStore(Path.Combine(sc.Work, "crlcache"), EmbeddedRoot.GetPublicKey(), api.GetBytes);
                    Assert.True(store.Refresh().GetAwaiter().GetResult().Success);
                    // A failed fetch (server unreachable) triggers nothing and changes nothing.
                    using (var dead = new ApiClient("http://127.0.0.1:9"))
                    {
                        var deadStore = new CrlStore(Path.Combine(sc.Work, "crlcache"), EmbeddedRoot.GetPublicKey(), dead.GetBytes);
                        Assert.False(deadStore.Refresh().GetAwaiter().GetResult().Success);
                        Assert.Equal(LoadVerdict.Trusted, RevocationRescan.Run(new[] { signed }, opts, deadStore.Load())[signed].Verdict);
                    }

                    // Staff revoke the AUTHOR certificate: only that staff CA's CRL is republished.
                    await Send(HttpMethod.Post, "/admin/certificates/" + a.Serial + "/revoke", new { reason = "keyCompromise: e2e" }, staff.Token);
                    var d2 = Rescan(sc, a)[signed];
                    AssertRefused(d2, DecisionCode.CertRevoked);
                    Assert.Contains("revoked", d2.Reason, StringComparison.OrdinalIgnoreCase);

                    // DLL-hash blocklist path (another, unsigned, release).
                    string other = sc.Pki.BuildDll("E2EOther");
                    string hash = Verifier.VerifyDll(other, opts).AuthenticodeSha256;
                    Assert.Equal(LoadVerdict.UntrustedLoadable, Verifier.VerifyDll(other, opts).Verdict);
                    await Send(HttpMethod.Post, "/admin/blocklist", new { sha256 = hash, reason = "e2e bad release" }, staff.Token);
                    try
                    {
                        Assert.True(store.Refresh().GetAwaiter().GetResult().Success);
                        var o2 = new VerifyOptions { RootPublicKey = EmbeddedRoot.GetPublicKey() };
                        var d3 = RevocationRescan.Run(new[] { other }, o2, store.Load())[other];
                        Assert.Equal(LoadVerdict.Refuse, d3.Verdict);
                        Assert.Equal(DecisionCode.DllBlocklisted, d3.Code);
                        Assert.Contains("e2e bad release", d3.Reason);
                    }
                    finally { await Send(HttpMethod.Post, "/admin/blocklist/remove", new { sha256 = hash }, staff.Token); }
                }
            }
        }

        // ---- 2. two staffers, abuse revocation of one staff CA (two-person rule) -------------------
        [E2EFact]
        public async Task TwoStaffers_RevokeStaffCa_NeedsSecondPerson_OnlyThatStaffersAuthorsAreRefused()
        {
            using (var sc = new Scenario())
            {
                var staffA = new Person { Id = "900000001", Login = "memoria-staff-dev", Token = await Login("memoria-staff-dev", "900000001") };
                var staffB = new Person { Id = "900000002", Login = "memoria-staff-dev-2", Token = await Login("memoria-staff-dev-2", "900000002") };
                var devA = await NewUser("e2e-deva");
                var devB = await NewUser("e2e-devb");
                var authorA = await IssueAuthor(sc, devA, staffA, "AuthA");
                var authorB = await IssueAuthor(sc, devB, staffB, "AuthB");
                Assert.NotEqual(authorA.StaffCaSerial, authorB.StaffCaSerial); // each approver signs with their OWN staff CA

                var before = Rescan(sc, authorA, authorB);
                AssertTrusted(before[authorA.SignedDll]);
                AssertTrusted(before[authorB.SignedDll]);

                // Staffer A proposes revoking A's staff CA; a reason is mandatory; A cannot confirm their own proposal; B confirms.
                await AssertStatus(400, HttpMethod.Post, "/admin/staff-cas/" + authorA.StaffCaSerial + "/propose-revoke", new { reason = "" }, staffA.Token);
                var proposal = await Send(HttpMethod.Post, "/admin/staff-cas/" + authorA.StaffCaSerial + "/propose-revoke", new { reason = "e2e abuse" }, staffA.Token);
                string pid = (string)proposal["proposalId"];
                Assert.True(Convert.ToInt32(proposal["affectedCerts"]) >= 1);
                await AssertStatus(403, HttpMethod.Post, "/admin/staff-cas/proposals/" + pid + "/confirm", new { }, staffA.Token);
                await Send(HttpMethod.Post, "/admin/staff-cas/proposals/" + pid + "/confirm", new { }, staffB.Token);

                var after = Rescan(sc, authorA, authorB);
                var dA = after[authorA.SignedDll];
                AssertRefused(dA, DecisionCode.StaffCaRevoked);
                Assert.Contains("memoria-staff-dev", dA.Reason);
                AssertTrusted(after[authorB.SignedDll]);
            }
        }

        // ---- 3. offboarding: retiring a staff CA is not an abuse revocation ------------------------
        [E2EFact]
        public async Task RetireStaffCa_ExistingAuthorsStayTrusted_AndNextApprovalUsesANewStaffCa()
        {
            using (var sc = new Scenario())
            {
                var admin = await Admin();
                var staffX = await NewStaff(admin);
                var staffY = await NewStaff(admin);
                var devX = await NewUser("e2e-devx");
                var devY = await NewUser("e2e-devy");
                var authorX = await IssueAuthor(sc, devX, staffX, "RetX");
                var authorY = await IssueAuthor(sc, devY, staffY, "RetY");

                await AssertStatus(403, HttpMethod.Post, "/admin/staff-cas/" + authorY.StaffCaSerial + "/retire", new { }, staffX.Token); // not the owner
                var r = await Send(HttpMethod.Post, "/admin/staff-cas/" + authorY.StaffCaSerial + "/retire", new { }, staffY.Token);
                Assert.Equal("retired", (string)r["status"]);

                var res = Rescan(sc, authorX, authorY);
                AssertTrusted(res[authorX.SignedDll]);
                AssertTrusted(res[authorY.SignedDll]); // retired CA is on no CRL

                var devY2 = await NewUser("e2e-devy2");
                var authorY2 = await IssueAuthor(sc, devY2, staffY, "RetY2");
                Assert.NotEqual(authorY.StaffCaSerial, authorY2.StaffCaSerial);
                var res2 = Rescan(sc, authorX, authorY, authorY2);
                AssertTrusted(res2[authorY.SignedDll]);
                AssertTrusted(res2[authorY2.SignedDll]);
            }
        }

        // ---- 4. an admin promotes a user, the new staffer approves --------------------------------
        [E2EFact]
        public async Task AdminPromotesUserToStaff_NewStaffCanApprove()
        {
            using (var sc = new Scenario())
            {
                var admin = await Admin();
                var user = await NewUser("e2e-newstaff");
                var dev = await NewUser("e2e-dev");
                string handle = "E2EPromo" + Tag(), email = "e2e" + Tag() + "@example.test";
                var paths = CertPaths.In(Path.Combine(sc.Work, "cert-promo"));
                var csr = KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = handle, Email = email, GitHubHandle = dev.Login }, paths);
                string id = await SubmitAndVerify(dev, handle, email, csr.CsrPem);

                // A plain user can neither approve nor administer roles.
                await AssertStatus(403, HttpMethod.Post, "/admin/" + id + "/approve", new { }, user.Token);
                await AssertStatus(403, HttpMethod.Post, "/admin/users/" + user.Id + "/role", new { role = "staff" }, user.Token);

                // Staff cannot administer roles either; only admins.
                var staff0 = await NewStaff(admin);
                await AssertStatus(403, HttpMethod.Post, "/admin/users/" + user.Id + "/role", new { role = "admin" }, staff0.Token);

                var promoted = await Send(HttpMethod.Post, "/admin/users/" + user.Id + "/role", new { role = "staff" }, admin.Token);
                Assert.Equal("staff", (string)promoted["newRole"]);
                Assert.Equal("user", (string)promoted["oldRole"]);

                var approved = await Approve(user, id);
                using (var api = new ApiClient(Base, dev.Token))
                {
                    var accepted = CertificateAcceptance.AcceptCertificate(await api.FetchCertificate(id), paths, EmbeddedRoot.GetPublicKey());
                    sc.Thumbs.Add(accepted.Thumbprint);
                    string signed = Path.Combine(sc.Pki.Dir, "e2e-promo.dll");
                    File.Copy(sc.Pki.BuildDll("E2EPromo"), signed);
                    Signer.SignDll(signed, accepted.Thumbprint, accepted.Chain.Skip(1));
                    var a = new Author { SignedDll = signed };
                    AssertTrusted(Rescan(sc, a)[signed]);
                }
                Assert.False(string.IsNullOrEmpty((string)approved["staffCaSerial"]));

                // Demoted again: loses staff access at once (role is read from the database on every request).
                await Send(HttpMethod.Post, "/admin/users/" + user.Id + "/role", new { role = "user" }, admin.Token);
                await AssertStatus(403, HttpMethod.Post, "/admin/" + id + "/deny", new { reason = "x" }, user.Token);
            }
        }

        // ---- 5. developer block register, with and without revoking existing certificates ---------
        [E2EFact]
        public async Task BlockDeveloperWithRevoke_RefusesTheirCerts_BlocksNewRequests_UnblockRestores()
        {
            using (var sc = new Scenario())
            {
                var admin = await Admin();
                var staff = await NewStaff(admin);
                var dev = await NewUser("e2e-blocked");
                var author = await IssueAuthor(sc, dev, staff, "Blk");
                AssertTrusted(Rescan(sc, author)[author.SignedDll]);

                // A second, still-pending request that the block must auto-deny.
                string h2 = "E2EPend" + Tag(), e2 = "e2e" + Tag() + "@example.test";
                var csr2 = KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = h2, Email = e2 }, CertPaths.In(Path.Combine(sc.Work, "cert-pending")));
                string pendingId = await SubmitAndVerify(dev, h2, e2, csr2.CsrPem);

                var blocked = await Send(HttpMethod.Post, "/admin/blocked/developer",
                    new { github_id = dev.Id, reason = "e2e abuse", show_reason = true, revoke_certs = true }, staff.Token);
                Assert.Equal(1, Convert.ToInt32(blocked["pendingDenied"]));
                Assert.Equal(1, Convert.ToInt32(blocked["certsRevoked"]));

                using (var api = new ApiClient(Base, dev.Token))
                {
                    var st = await api.PollStatus(pendingId);
                    Assert.Equal("denied", st.Status);
                    Assert.Contains("e2e abuse", st.ReviewReason);
                }
                AssertRefused(Rescan(sc, author)[author.SignedDll], DecisionCode.CertRevoked);

                // New CSR: 403 with the reason (show_reason).
                var csr3 = KeyAndCsr.GetOrCreateCsr(new CsrRequest { Handle = "E2EBlk3", Email = e2 }, CertPaths.In(Path.Combine(sc.Work, "cert-blocked")));
                using (var api = new ApiClient(Base, dev.Token))
                {
                    var ex = await Assert.ThrowsAsync<SigningException>(() => api.SubmitCsr(new CsrSubmission
                    {
                        CsrPem = csr3.CsrPem, Handle = "E2EBlk3" + Tag(), Email = "e2e" + Tag() + "@example.test", TurnstileToken = DummyTurnstile
                    }));
                    Assert.Contains(" 403 ", ex.Message);
                    Assert.Contains("e2e abuse", ex.Message);
                }

                // A blocked EMAIL address stops a second GitHub account that reuses it.
                var other = await NewUser("e2e-other");
                string sharedEmail = "e2e" + Tag() + "@example.test";
                await Send(HttpMethod.Post, "/admin/blocked/email", new { email = "  " + sharedEmail.ToUpperInvariant() + " ", reason = "e2e email" }, staff.Token);
                using (var api = new ApiClient(Base, other.Token))
                {
                    var ex = await Assert.ThrowsAsync<SigningException>(() => api.SubmitCsr(new CsrSubmission
                    {
                        CsrPem = csr3.CsrPem, Handle = "E2EBlkMail" + Tag(), Email = sharedEmail, TurnstileToken = DummyTurnstile
                    }));
                    Assert.Contains(" 403 ", ex.Message);
                }
                await Send(HttpMethod.Post, "/admin/blocked/email/unblock", new { email = sharedEmail }, staff.Token);

                // Unblock restores the ability to request (with a new key; the revoked one was not keyCompromise-marked by the block).
                await Send(HttpMethod.Post, "/admin/blocked/developer/unblock", new { github_id = dev.Id }, staff.Token);
                var again = await IssueAuthor(sc, dev, staff, "BlkAgain");
                AssertTrusted(Rescan(sc, again)[again.SignedDll]);
            }
        }

        // ---- 6. developer self-revocation through the real CLI, key rotation ---------------------
        private static string FindCli()
        {
            string env = Environment.GetEnvironmentVariable("MEMORIA_SIGNING_CLI");
            if (!string.IsNullOrEmpty(env) && File.Exists(env)) return env;
            for (var dir = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory); dir != null; dir = dir.Parent)
                foreach (var cfg in new[] { "Debug", "Release" })
                {
                    string p = Path.Combine(dir.FullName, "Memoria.Signing.Cli", "bin", cfg, "net48", "Memoria.Signing.Cli.exe");
                    if (File.Exists(p)) return p;
                }
            throw new FileNotFoundException("Memoria.Signing.Cli.exe not found. Build Memoria.Signing.Cli or set MEMORIA_SIGNING_CLI.");
        }

        private static KeyValuePair<int, string> RunCli(params string[] args)
        {
            var psi = new ProcessStartInfo(FindCli())
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, CreateNoWindow = true,
                Arguments = string.Join(" ", args.Select(a => a.IndexOf(' ') >= 0 ? "\"" + a + "\"" : a))
            };
            using (var p = Process.Start(psi))
            {
                p.StandardInput.Close();
                var err = p.StandardError.ReadToEndAsync();
                string output = p.StandardOutput.ReadToEnd();
                if (!p.WaitForExit(120000)) { try { p.Kill(); } catch (InvalidOperationException) { } throw new TimeoutException("CLI timed out: " + string.Join(" ", args)); }
                return new KeyValuePair<int, string>(p.ExitCode, output + err.GetAwaiter().GetResult());
            }
        }

        [E2EFact]
        public async Task SelfRevoke_ViaCli_RefusesTheSignedDll_RejectsSameKey_NewKeyIsAccepted()
        {
            using (var sc = new Scenario())
            {
                var admin = await Admin();
                var staff = await NewStaff(admin);
                var dev = await NewUser("e2e-selfrev");
                var other = await NewUser("e2e-nosy");
                var author = await IssueAuthor(sc, dev, staff, "SelfRev");
                var bystander = await IssueAuthor(sc, await NewUser("e2e-bystander"), staff, "Bystander");
                AssertTrusted(Rescan(sc, author)[author.SignedDll]);
                string certDir = Path.GetDirectoryName(author.Paths.PrivateKeyPath);
                string oldKeyHash = Convert.ToBase64String(System.Security.Cryptography.SHA256.Create().ComputeHash(File.ReadAllBytes(author.Paths.PrivateKeyPath)));

                // Another developer cannot revoke it (403 through the API).
                await AssertStatus(403, HttpMethod.Post, "/developer/certificates/" + author.Serial + "/revoke", new { reason = "keyCompromise" }, other.Token);
                AssertTrusted(Rescan(sc, author)[author.SignedDll]);

                // The owner revokes with the real CLI, using the E2E stub session token.
                var cli = RunCli("revoke", "--serial", author.Serial, "--reason", "keyCompromise", "--yes", "--session-token", dev.Token, "--server", Base, "--cert-dir", certDir);
                Assert.True(cli.Key == 0, "CLI revoke exit " + cli.Key + ": " + cli.Value);
                Assert.Contains("revoked", cli.Value);
                Assert.Contains("csr --new-key", cli.Value);

                var res = Rescan(sc, author, bystander);
                AssertRefused(res[author.SignedDll], DecisionCode.CertRevoked);
                AssertTrusted(res[bystander.SignedDll]); // only the revoked cert (only its staff CA's CRL) changes

                // A second revoke is a conflict, and the old key can never be certified again.
                await AssertStatus(409, HttpMethod.Post, "/developer/certificates/" + author.Serial + "/revoke", new { reason = "keyCompromise" }, dev.Token);
                using (var api = new ApiClient(Base, dev.Token))
                {
                    var ex = await Assert.ThrowsAsync<SigningException>(() => api.SubmitCsr(new CsrSubmission
                    {
                        CsrPem = author.Csr.CsrPem, Handle = "E2ESame" + Tag(), Email = "e2e" + Tag() + "@example.test", TurnstileToken = DummyTurnstile
                    }));
                    Assert.True(ex.Message.Contains(" 400 ") || ex.Message.Contains(" 409 "), ex.Message);
                }

                // csr --new-key destroys the old key (no copy), removes the old certificate from CurrentUser\My, and creates a new key.
                Assert.NotNull(CertStoreInstaller.Find(author.Thumbprint));
                var rot = RunCli("csr", "--new-key", "--yes", "--cert-dir", certDir, "--handle", author.Handle);
                Assert.True(rot.Key == 0, "CLI csr --new-key exit " + rot.Key + ": " + rot.Value);
                Assert.Contains("Destroyed the old private key", rot.Value);
                Assert.Null(CertStoreInstaller.Find(author.Thumbprint));
                string newKeyHash = Convert.ToBase64String(System.Security.Cryptography.SHA256.Create().ComputeHash(File.ReadAllBytes(author.Paths.PrivateKeyPath)));
                Assert.NotEqual(oldKeyHash, newKeyHash);
                Assert.Empty(Directory.GetFiles(certDir, "*.bak*", SearchOption.AllDirectories));
                string newCsr = File.ReadAllText(Path.Combine(certDir, "memoria.csr.pem"));
                Assert.NotEqual(author.Csr.CsrPem.Trim(), newCsr.Trim());

                // The new key is accepted and certified end to end.
                var fresh = await IssueAuthor(sc, dev, staff, "SelfRev2", newCsr, CertPaths.In(certDir), new CsrResult { CsrPem = newCsr });
                Assert.NotEqual(author.Serial, fresh.Serial);
                AssertTrusted(Rescan(sc, fresh)[fresh.SignedDll]);
            }
        }
    }
}
