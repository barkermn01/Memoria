using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Memoria.Signing
{
    public sealed class CsrSubmission
    {
        public string CsrPem { get; set; }
        public string Handle { get; set; }
        public string Organization { get; set; }
        public string Email { get; set; }
        /// <summary>Opt-in: put the verified email address in the public certificate. Default false.</summary>
        public bool EmailInCert { get; set; }
        public string NexusHandle { get; set; }
        public string GitHubHandle { get; set; }
        public string DiscordHandle { get; set; }
        /// <summary>Reference to the one-time source sample uploaded for staff vetting.</summary>
        public string SourceSampleRef { get; set; }
        public string TurnstileToken { get; set; }
    }

    public sealed class CsrStatus
    {
        public string Id { get; set; }
        /// <summary>pending | approved | denied</summary>
        public string Status { get; set; }
        public bool EmailVerified { get; set; }
        public string ReviewReason { get; set; }
    }

    public sealed class CliTokenResult
    {
        public string Token { get; set; }
        public string Login { get; set; }
        public bool Staff { get; set; }
        public int ExpiresInSeconds { get; set; }
    }
    /// <summary>
    /// HTTP client for the Memoria signing Worker (PoC-specific plumbing). The route shapes mirror
    /// handoff section 8; the server side is implemented in Memoria.Signing.Server.
    /// </summary>
    public sealed class ApiClient : IDisposable
    {
        private readonly HttpClient _http;
        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        public ApiClient(string baseUrl, string sessionToken = null, HttpMessageHandler handler = null)
        {
            _http = handler == null ? new HttpClient() : new HttpClient(handler);
            _http.BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/");
            if (!string.IsNullOrEmpty(sessionToken))
                _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", sessionToken);
        }

        /// <summary>POST /csr. Returns the request id.</summary>
        public async Task<string> SubmitCsr(CsrSubmission s, CancellationToken ct = default(CancellationToken))
        {
            var body = new Dictionary<string, object>
            {
                { "csrPem", s.CsrPem }, { "handle", s.Handle }, { "org", s.Organization }, { "email", s.Email }, { "emailInCert", s.EmailInCert },
                { "nexus", s.NexusHandle }, { "github", s.GitHubHandle }, { "discord", s.DiscordHandle },
                { "sourceSampleRef", s.SourceSampleRef }, { "turnstileToken", s.TurnstileToken }
            };
            var resp = await Post("csr", body, ct).ConfigureAwait(false);
            return (string)resp["id"];
        }

        /// <summary>POST /auth/cli/token: exchanges the one-time login code + PKCE verifier for a session token.</summary>
        public async Task<CliTokenResult> RedeemCliCode(string code, string verifier, CancellationToken ct = default(CancellationToken))
        {
            var r = await Post("auth/cli/token", new Dictionary<string, object> { { "code", code }, { "verifier", verifier } }, ct).ConfigureAwait(false);
            return new CliTokenResult
            {
                Token = (string)r["token"], Login = (string)r["login"], Staff = r.ContainsKey("staff") && r["staff"] is bool b && b,
                ExpiresInSeconds = r.ContainsKey("expiresInSeconds") ? Convert.ToInt32(r["expiresInSeconds"]) : 8 * 3600
            };
        }
        /// <summary>
        /// POST /developer/certificates/:serial/revoke: the signed-in developer revokes their OWN author certificate (permanent).
        /// <paramref name="reasonCode"/> is keyCompromise (default), superseded or cessationOfOperation. Returns the reason code the server recorded.
        /// </summary>
        public async Task<string> RevokeOwnCertificate(string serial, string reasonCode = "keyCompromise", string note = null, CancellationToken ct = default(CancellationToken))
        {
            var body = new Dictionary<string, object> { { "reason", reasonCode } };
            if (!string.IsNullOrEmpty(note)) body["note"] = note;
            var r = await Post("developer/certificates/" + Uri.EscapeDataString(serial) + "/revoke", body, ct).ConfigureAwait(false);
            return r.ContainsKey("reasonCode") ? r["reasonCode"] as string : reasonCode;
        }

        /// <summary>POST /auth/logout (best effort server-side session delete).</summary>
        public async Task Logout(CancellationToken ct = default(CancellationToken)) => await Post("auth/logout", new Dictionary<string, object>(), ct).ConfigureAwait(false);
        /// <summary>POST /csr/:id/verify-email</summary>
        public async Task SubmitEmailCode(string id, string code, CancellationToken ct = default(CancellationToken))
        {
            await Post("csr/" + Uri.EscapeDataString(id) + "/verify-email", new Dictionary<string, object> { { "code", code } }, ct).ConfigureAwait(false);
        }

        /// <summary>GET /csr/:id/status</summary>
        public async Task<CsrStatus> PollStatus(string id, CancellationToken ct = default(CancellationToken))
        {
            var r = await Get("csr/" + Uri.EscapeDataString(id) + "/status", ct).ConfigureAwait(false);
            var d = _json.Deserialize<Dictionary<string, object>>(r);
            return new CsrStatus
            {
                Id = id,
                Status = d.ContainsKey("status") ? d["status"] as string : null,
                EmailVerified = d.ContainsKey("emailVerified") && d["emailVerified"] is bool b && b,
                ReviewReason = d.ContainsKey("reviewReason") ? d["reviewReason"] as string : null
            };
        }

        /// <summary>GET /csr/:id/certificate. Returns the PEM bundle (author certificate, Staff CA, Issuing CA).</summary>
        public Task<string> FetchCertificate(string id, CancellationToken ct = default(CancellationToken)) =>
            Get("csr/" + Uri.EscapeDataString(id) + "/certificate", ct);

        /// <summary>Plain GET used by <see cref="CrlStore"/>.</summary>
        public async Task<byte[]> GetBytes(string relativeUrl, CancellationToken ct = default(CancellationToken))
        {
            using (var r = await _http.GetAsync(relativeUrl, ct).ConfigureAwait(false))
            {
                r.EnsureSuccessStatusCode();
                return await r.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
            }
        }

        private async Task<string> Get(string url, CancellationToken ct)
        {
            using (var r = await _http.GetAsync(url, ct).ConfigureAwait(false))
            {
                string text = await r.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (!r.IsSuccessStatusCode) throw new SigningException("GET " + url + " failed: " + (int)r.StatusCode + " " + text);
                return text;
            }
        }

        private async Task<Dictionary<string, object>> Post(string url, object body, CancellationToken ct)
        {
            var content = new StringContent(_json.Serialize(body), Encoding.UTF8, "application/json");
            using (var r = await _http.PostAsync(url, content, ct).ConfigureAwait(false))
            {
                string text = await r.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (!r.IsSuccessStatusCode) throw new SigningException("POST " + url + " failed: " + (int)r.StatusCode + " " + text);
                return string.IsNullOrWhiteSpace(text) ? new Dictionary<string, object>() : _json.Deserialize<Dictionary<string, object>>(text);
            }
        }

        public void Dispose() => _http.Dispose();
    }
}
