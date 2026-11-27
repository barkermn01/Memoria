using System;
using System.Collections;
using System.Collections.Generic;
using System.Text;
using System.Web.Script.Serialization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    /// <summary>
    /// Signed flat DLL-hash blocklist. Envelope (JSON):
    /// { "payload": "<JSON text>", "signature": "<base64 DER ECDSA-SHA256 over UTF-8 payload>", "signerCertificate": "<base64 DER Issuing CA cert>" }
    /// payload: { "version":1, "generated":"ISO-8601", "entries":[ { "sha256":"hex Authenticode PE hash", "reason":"text" } ] }
    /// The signer certificate must chain directly to the embedded Root (Issuing CA, CA:true) and must not be revoked by the Root CRL.
    /// </summary>
    public sealed class Blocklist
    {
        public Dictionary<string, string> Entries { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public DateTime Generated { get; private set; }

        public bool TryGetReason(string sha256Hex, out string reason) => Entries.TryGetValue(sha256Hex, out reason);

        public static Blocklist ParseAndVerify(string json, AsymmetricKeyParameter rootKey, X509Crl rootCrl = null, DateTime? now = null)
        {
            var js = new JavaScriptSerializer();
            var env = js.DeserializeObject(json) as IDictionary<string, object>
                ?? throw new SigningException("Blocklist envelope is not a JSON object.");
            string payload = Str(env, "payload"), sig = Str(env, "signature"), signer = Str(env, "signerCertificate");

            var cert = new X509CertificateParser().ReadCertificate(Convert.FromBase64String(signer));
            var t = now ?? DateTime.UtcNow;

            if (!Crypto.TryVerify(cert, rootKey)) throw new SigningException("Blocklist signer certificate is not issued by the Root.");
            if (cert.GetBasicConstraints() < 0) throw new SigningException("Blocklist signer certificate is not a CA certificate.");
            if (t < cert.NotBefore || t > cert.NotAfter) throw new SigningException("Blocklist signer certificate is outside its validity window.");
            if (rootCrl != null && Crypto.TryVerify(rootCrl, rootKey) && rootCrl.IsRevoked(cert))
                throw new SigningException("Blocklist signer certificate has been revoked.");

            var verifier = SignerUtilities.GetSigner("SHA-256withECDSA");
            verifier.Init(false, cert.GetPublicKey());
            var data = Encoding.UTF8.GetBytes(payload);
            verifier.BlockUpdate(data, 0, data.Length);
            if (!verifier.VerifySignature(Convert.FromBase64String(sig)))
                throw new SigningException("Blocklist signature is invalid.");

            var inner = js.DeserializeObject(payload) as IDictionary<string, object>
                ?? throw new SigningException("Blocklist payload is not a JSON object.");
            var bl = new Blocklist();
            if (inner.TryGetValue("generated", out var g) && DateTime.TryParse(g as string, null,
                    System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var gd))
                bl.Generated = gd;
            if (inner.TryGetValue("entries", out var e) && e is IEnumerable items)
            {
                foreach (var item in items)
                {
                    var d = item as IDictionary<string, object>;
                    if (d == null) continue;
                    string h = Str(d, "sha256").ToLowerInvariant();
                    string r = d.TryGetValue("reason", out var rv) ? rv as string : null;
                    bl.Entries[h] = r ?? "no reason given";
                }
            }
            return bl;
        }

        /// <summary>Creates a signed envelope. The server signs with OpenSSL; this exists for tests and tooling.</summary>
        public static string CreateSigned(IEnumerable<KeyValuePair<string, string>> entries, X509Certificate issuingCert,
            AsymmetricKeyParameter issuingPrivateKey, DateTime generatedUtc)
        {
            var js = new JavaScriptSerializer();
            var list = new List<object>();
            foreach (var kv in entries) list.Add(new Dictionary<string, object> { { "sha256", kv.Key.ToLowerInvariant() }, { "reason", kv.Value } });
            string payload = js.Serialize(new Dictionary<string, object>
            {
                { "version", 1 },
                { "generated", generatedUtc.ToString("o") },
                { "entries", list }
            });
            var signer = SignerUtilities.GetSigner("SHA-256withECDSA");
            signer.Init(true, issuingPrivateKey);
            var data = Encoding.UTF8.GetBytes(payload);
            signer.BlockUpdate(data, 0, data.Length);
            return js.Serialize(new Dictionary<string, object>
            {
                { "payload", payload },
                { "signature", Convert.ToBase64String(signer.GenerateSignature()) },
                { "signerCertificate", Convert.ToBase64String(issuingCert.GetEncoded()) }
            });
        }

        private static string Str(IDictionary<string, object> d, string key) =>
            d.TryGetValue(key, out var v) && v is string s ? s : throw new SigningException("Missing field: " + key);
    }
}
