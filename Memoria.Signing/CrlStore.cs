using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public sealed class RevocationData
    {
        public X509Crl RootCrl { get; set; }
        /// <summary>The Issuing CA CRL(s): revoked Staff CAs.</summary>
        public IList<X509Crl> IssuingCrls { get; } = new List<X509Crl>();
        /// <summary>One CRL per Staff CA: revoked Author certificates.</summary>
        public IList<X509Crl> StaffCrls { get; } = new List<X509Crl>();
        public Blocklist Blocklist { get; set; }
        public DateTime? FetchedUtc { get; set; }
        public List<string> Warnings { get; } = new List<string>();
    }

    public sealed class RefreshResult
    {
        /// <summary>True only when ALL documents (index, Root CRL, Issuing CRL, every Staff CRL, blocklist) were fetched and verified. Only then should a rescan be triggered.</summary>
        public bool Success { get; set; }
        public string Error { get; set; }
        /// <summary>How many Staff CA CRLs were fetched and verified (for display).</summary>
        public int StaffCrlCount { get; set; }
    }

    /// <summary>
    /// Caches the 4-tier revocation documents: crl/index.json, the Root CRL, the Issuing CA CRL, one CRL per Staff CA, and dll-blocklist.json.
    /// Refresh about every 24h (caller schedules it). Stale rules (handoff section 6): cache is used silently while younger than 7 days,
    /// with a warning beyond that, and we NEVER fail closed because the network is down. A failed fetch changes nothing, and so does a
    /// refresh in which ANY document fails verification: everything is verified before any cache file is replaced.
    /// </summary>
    public sealed class CrlStore
    {
        public static readonly TimeSpan StaleAfter = TimeSpan.FromDays(7);
        public static readonly TimeSpan RefreshInterval = TimeSpan.FromHours(24);

        private readonly string _dir;
        private readonly Func<string, CancellationToken, Task<byte[]>> _fetch;
        private readonly AsymmetricKeyParameter _root;

        /// <param name="fetch">Fetches a relative URL (e.g. "crl/root.crl"); normally <c>ApiClient.GetBytes</c>.</param>
        public CrlStore(string cacheDir, AsymmetricKeyParameter rootPublicKey, Func<string, CancellationToken, Task<byte[]>> fetch)
        {
            _dir = cacheDir; _root = rootPublicKey; _fetch = fetch;
            Directory.CreateDirectory(_dir);
        }

        public bool IsRefreshDue(DateTime nowUtc)
        {
            var t = ReadStamp();
            return !t.HasValue || nowUtc - t.Value >= RefreshInterval;
        }

        private sealed class StaffEntry { public string Serial, CertUrl, CrlUrl; }

        private static readonly Func<string, string> Safe = s =>
        {
            // The serial becomes part of a cache file name: hex only.
            if (string.IsNullOrEmpty(s) || s.Any(c => !Uri.IsHexDigit(c))) throw new SigningException("Index contains an invalid staff CA serial.");
            return s.ToUpperInvariant();
        };

        public async Task<RefreshResult> Refresh(CancellationToken ct = default(CancellationToken), DateTime? nowUtc = null)
        {
            try
            {
                var now = nowUtc ?? DateTime.UtcNow;
                byte[] indexBytes = await _fetch("crl/index.json", ct).ConfigureAwait(false);
                var index = new JavaScriptSerializer().DeserializeObject(System.Text.Encoding.UTF8.GetString(indexBytes)) as IDictionary<string, object>
                    ?? throw new SigningException("crl/index.json is not a JSON object.");
                string rootCrlUrl = Url(index, "root", "crl"), issuingCrlUrl = Url(index, "issuing", "crl"), issuingCertUrl = Url(index, "issuing", "cert");
                string blockUrl = index.TryGetValue("blocklist", out var bl) && bl is string bls ? bls : "crl/dll-blocklist.json";
                var staff = new List<StaffEntry>();
                if (index.TryGetValue("staff", out var st) && st is IEnumerable items)
                    foreach (var o in items)
                    {
                        var d = o as IDictionary<string, object> ?? throw new SigningException("Index staff entry is not an object.");
                        staff.Add(new StaffEntry { Serial = Safe(d.TryGetValue("serial", out var sv) ? sv as string : null), CertUrl = Str(d, "cert"), CrlUrl = Str(d, "crl") });
                    }

                // Fetch everything first ...
                byte[] root = await _fetch(rootCrlUrl, ct).ConfigureAwait(false);
                byte[] issuing = await _fetch(issuingCrlUrl, ct).ConfigureAwait(false);
                byte[] issuingCert = await _fetch(issuingCertUrl, ct).ConfigureAwait(false);
                var staffDocs = new List<Tuple<StaffEntry, byte[], byte[]>>();
                foreach (var s in staff)
                    staffDocs.Add(Tuple.Create(s, await _fetch(s.CertUrl, ct).ConfigureAwait(false), await _fetch(s.CrlUrl, ct).ConfigureAwait(false)));
                byte[] block = await _fetch(blockUrl, ct).ConfigureAwait(false);

                // ... then verify everything before replacing anything: a bad document must not clobber a good cache.
                var rootCrl = new X509CrlParser().ReadCrl(root);
                if (!Crypto.TryVerify(rootCrl, _root)) throw new SigningException("root.crl signature does not verify against the embedded Root.");
                var issuingCa = new X509CertificateParser().ReadCertificate(issuingCert);
                if (!Crypto.TryVerify(issuingCa, _root)) throw new SigningException("The Issuing CA certificate is not signed by the embedded Root.");
                if (issuingCa.GetBasicConstraints() < 0) throw new SigningException("The Issuing CA certificate is not a CA certificate.");
                var issuingCrl = new X509CrlParser().ReadCrl(issuing);
                if (!Crypto.TryVerify(issuingCrl, issuingCa.GetPublicKey())) throw new SigningException("issuing.crl signature does not verify against the Issuing CA.");
                foreach (var sd in staffDocs)
                {
                    var staffCert = new X509CertificateParser().ReadCertificate(sd.Item2);
                    if (!Crypto.TryVerify(staffCert, issuingCa.GetPublicKey())) throw new SigningException("Staff CA " + sd.Item1.Serial + " is not signed by the Issuing CA.");
                    var staffCrl = new X509CrlParser().ReadCrl(sd.Item3);
                    if (!Crypto.TryVerify(staffCrl, staffCert.GetPublicKey())) throw new SigningException("Staff CA CRL " + sd.Item1.Serial + " does not verify against its Staff CA.");
                }
                Blocklist.ParseAndVerify(System.Text.Encoding.UTF8.GetString(block), _root, rootCrl, now);

                File.WriteAllBytes(Path.Combine(_dir, "root.crl"), root);
                File.WriteAllBytes(Path.Combine(_dir, "issuing.crl"), issuing);
                File.WriteAllBytes(Path.Combine(_dir, "issuing.crt"), issuingCert);
                var keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var sd in staffDocs)
                {
                    File.WriteAllBytes(Path.Combine(_dir, "staff-" + sd.Item1.Serial + ".crt"), sd.Item2);
                    File.WriteAllBytes(Path.Combine(_dir, "staff-" + sd.Item1.Serial + ".crl"), sd.Item3);
                    keep.Add("staff-" + sd.Item1.Serial + ".crt"); keep.Add("staff-" + sd.Item1.Serial + ".crl");
                }
                foreach (var f in Directory.GetFiles(_dir, "staff-*").Where(f => !keep.Contains(Path.GetFileName(f)))) File.Delete(f);
                File.WriteAllBytes(Path.Combine(_dir, "dll-blocklist.json"), block);
                File.WriteAllText(Path.Combine(_dir, "fetched.txt"), now.ToString("o"));
                return new RefreshResult { Success = true, StaffCrlCount = staffDocs.Count };
            }
            catch (Exception ex) when (!(ex is OperationCanceledException))
            {
                return new RefreshResult { Success = false, Error = ex.Message };
            }
        }

        private static string Str(IDictionary<string, object> d, string key) =>
            d.TryGetValue(key, out var v) && v is string s && s.Length > 0 ? s : throw new SigningException("crl/index.json is missing '" + key + "'.");

        private static string Url(IDictionary<string, object> index, string section, string key) =>
            index.TryGetValue(section, out var o) && o is IDictionary<string, object> d ? Str(d, key) : throw new SigningException("crl/index.json is missing '" + section + "'.");

        public RevocationData Load(DateTime? nowUtc = null)
        {
            var now = nowUtc ?? DateTime.UtcNow;
            var data = new RevocationData { FetchedUtc = ReadStamp() };
            if (!data.FetchedUtc.HasValue)
            {
                data.Warnings.Add("No revocation data cached yet; revocation not checked.");
                return data;
            }
            if (now - data.FetchedUtc.Value > StaleAfter)
                data.Warnings.Add("Revocation data is older than 7 days (last updated " + data.FetchedUtc.Value.ToString("u") + "); connect to refresh it.");

            data.RootCrl = new X509CrlParser().ReadCrl(File.ReadAllBytes(Path.Combine(_dir, "root.crl")));
            data.IssuingCrls.Add(new X509CrlParser().ReadCrl(File.ReadAllBytes(Path.Combine(_dir, "issuing.crl"))));
            foreach (var f in Directory.GetFiles(_dir, "staff-*.crl").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
                data.StaffCrls.Add(new X509CrlParser().ReadCrl(File.ReadAllBytes(f)));
            data.Blocklist = Blocklist.ParseAndVerify(File.ReadAllText(Path.Combine(_dir, "dll-blocklist.json")), _root, data.RootCrl, FetchedOrNow(data, now));
            return data;
        }

        // The blocklist signer cert is validated against the time the data was fetched, not the (possibly much later) load time.
        private static DateTime FetchedOrNow(RevocationData d, DateTime now) => d.FetchedUtc ?? now;

        private DateTime? ReadStamp()
        {
            string p = Path.Combine(_dir, "fetched.txt");
            if (!File.Exists(p)) return null;
            return DateTime.TryParse(File.ReadAllText(p), null, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? t.ToUniversalTime() : (DateTime?)null;
        }
    }

    public static class RevocationRescan
    {
        /// <summary>
        /// Re-verifies every DLL. Call this only after <see cref="CrlStore.Refresh"/> returned Success
        /// (a failed fetch triggers nothing).
        /// </summary>
        public static Dictionary<string, LoadDecision> Run(IEnumerable<string> dllPaths, VerifyOptions baseOptions, RevocationData data)
        {
            var opts = new VerifyOptions
            {
                RootPublicKey = baseOptions.RootPublicKey,
                RootCertificate = baseOptions.RootCertificate,
                Intermediates = baseOptions.Intermediates,
                DeveloperMode = baseOptions.DeveloperMode,
                Now = baseOptions.Now,
                RootCrl = data.RootCrl,
                Blocklist = data.Blocklist
            };
            foreach (var c in data.IssuingCrls) opts.IssuingCrls.Add(c);
            foreach (var c in data.StaffCrls) opts.StaffCrls.Add(c);
            var results = new Dictionary<string, LoadDecision>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in dllPaths) results[p] = Verifier.VerifyDll(p, opts);
            return results;
        }
    }
}
