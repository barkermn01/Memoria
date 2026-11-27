using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    public sealed class RevocationData
    {
        public X509Crl RootCrl { get; set; }
        public IList<X509Crl> IssuingCrls { get; } = new List<X509Crl>();
        public Blocklist Blocklist { get; set; }
        public DateTime? FetchedUtc { get; set; }
        public List<string> Warnings { get; } = new List<string>();
    }

    public sealed class RefreshResult
    {
        /// <summary>True only when ALL three documents were fetched and verified. Only then should a rescan be triggered.</summary>
        public bool Success { get; set; }
        public string Error { get; set; }
    }

    /// <summary>
    /// Caches root.crl, issuing.crl and dll-blocklist.json. Refresh about every 24h (caller schedules it).
    /// Stale rules (handoff section 6): cache is used silently while younger than 7 days, with a warning beyond
    /// that, and we NEVER fail closed because the network is down. A failed fetch changes nothing.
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

        public async Task<RefreshResult> Refresh(CancellationToken ct = default(CancellationToken), DateTime? nowUtc = null)
        {
            try
            {
                byte[] root = await _fetch("crl/root.crl", ct).ConfigureAwait(false);
                byte[] issuing = await _fetch("crl/issuing.crl", ct).ConfigureAwait(false);
                byte[] block = await _fetch("crl/dll-blocklist.json", ct).ConfigureAwait(false);

                // Verify before replacing anything: a bad document must not clobber a good cache.
                var rootCrl = new X509CrlParser().ReadCrl(root);
                if (!Crypto.TryVerify(rootCrl, _root)) throw new SigningException("root.crl signature does not verify against the embedded Root.");
                var issuingCrl = new X509CrlParser().ReadCrl(issuing);
                Blocklist.ParseAndVerify(System.Text.Encoding.UTF8.GetString(block), _root, rootCrl, nowUtc);

                File.WriteAllBytes(Path.Combine(_dir, "root.crl"), root);
                File.WriteAllBytes(Path.Combine(_dir, "issuing.crl"), issuing);
                File.WriteAllBytes(Path.Combine(_dir, "dll-blocklist.json"), block);
                File.WriteAllText(Path.Combine(_dir, "fetched.txt"), (nowUtc ?? DateTime.UtcNow).ToString("o"));
                return new RefreshResult { Success = true };
            }
            catch (Exception ex) when (!(ex is OperationCanceledException))
            {
                return new RefreshResult { Success = false, Error = ex.Message };
            }
        }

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
                Intermediates = baseOptions.Intermediates,
                DeveloperMode = baseOptions.DeveloperMode,
                Now = baseOptions.Now,
                RootCrl = data.RootCrl,
                Blocklist = data.Blocklist
            };
            foreach (var c in data.IssuingCrls) opts.IssuingCrls.Add(c);
            var results = new Dictionary<string, LoadDecision>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in dllPaths) results[p] = Verifier.VerifyDll(p, opts);
            return results;
        }
    }
}
