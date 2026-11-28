using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    /// <summary>
    /// Client-side verification (handoff section 6). Extracts the embedded Authenticode PKCS#7, recomputes the
    /// PE digest, and makes every trust decision with its own code: no X509Chain, no WinVerifyTrust,
    /// no OS certificate store.
    /// </summary>
    public static class Verifier
    {
        public static LoadDecision VerifyDll(string path, VerifyOptions options)
        {
            return VerifyBytes(File.ReadAllBytes(path), options);
        }

        public static LoadDecision VerifyBytes(byte[] file, VerifyOptions options)
        {
            if (options == null || options.RootPublicKey == null) throw new ArgumentException("VerifyOptions.RootPublicKey is required.");
            var now = options.Now ?? DateTime.UtcNow;
            var d = new LoadDecision();

            PeFile pe;
            try { pe = PeFile.Parse(file); }
            catch (FormatException ex) { return Done(d, LoadVerdict.Refuse, DecisionCode.NotPe, "Invalid PE file: " + ex.Message); }

            byte[] sha256;
            try
            {
                using (var h = SHA256.Create()) sha256 = pe.ComputeAuthenticodeHash(h);
            }
            catch (FormatException ex) { return Done(d, LoadVerdict.Refuse, DecisionCode.NotPe, "Invalid PE file: " + ex.Message); }
            d.AuthenticodeSha256 = PemUtil.Hex(sha256);

            if (options.Blocklist != null && options.Blocklist.TryGetReason(d.AuthenticodeSha256, out var blReason))
                return Done(d, LoadVerdict.Refuse, DecisionCode.DllBlocklisted, "This release is on the DLL blocklist: " + blReason);

            if (!pe.IsSigned)
                return Done(d, LoadVerdict.UntrustedLoadable, DecisionCode.Unsigned, "DLL is not signed (no trust signal).");

            // --- Authenticode signature ---
            SignedCms cms;
            try
            {
                var blob = pe.GetPkcs7();
                cms = new SignedCms();
                cms.Decode(blob);
            }
            catch (Exception ex) when (ex is FormatException || ex is CryptographicException)
            {
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Signature block is malformed: " + ex.Message);
            }

            if (cms.SignerInfos.Count != 1)
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Expected exactly one signer.");
            if (cms.ContentInfo.ContentType.Value != MemoriaOids.SpcIndirectData)
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Signature is not an Authenticode SpcIndirectData signature.");

            string digestOid; byte[] signedDigest;
            try { ParseIndirectData(cms.ContentInfo.Content, out digestOid, out signedDigest); }
            catch (Exception ex) when (!(ex is OutOfMemoryException))
            {
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Cannot parse SpcIndirectData: " + ex.Message);
            }

            HashAlgorithm alg = CreateHash(digestOid);
            if (alg == null)
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Unsupported digest algorithm " + digestOid + " (SHA-256/384/512 only).");
            byte[] actual;
            using (alg) actual = pe.ComputeAuthenticodeHash(alg);
            if (!actual.SequenceEqual(signedDigest))
                return Done(d, LoadVerdict.Refuse, DecisionCode.HashMismatch, "File contents do not match the signed digest (file was modified after signing).");

            try { cms.CheckSignature(true); } // signature only; no chain building, no trust
            catch (CryptographicException ex)
            {
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Signature verification failed: " + ex.Message);
            }

            // --- Chain ---
            var parser = new X509CertificateParser();
            X509Certificate leaf;
            var pool = new List<X509Certificate>();
            try
            {
                leaf = parser.ReadCertificate(cms.SignerInfos[0].Certificate.RawData);
                foreach (var c in cms.Certificates.Cast<System.Security.Cryptography.X509Certificates.X509Certificate2>())
                    pool.Add(parser.ReadCertificate(c.RawData));
            }
            catch (Exception ex) when (ex is CryptographicException || ex is Org.BouncyCastle.Security.Certificates.CertificateException || ex is NullReferenceException)
            {
                return Done(d, LoadVerdict.Refuse, DecisionCode.SignatureInvalid, "Signer certificate is missing or unreadable.");
            }
            pool.AddRange(options.Intermediates ?? Enumerable.Empty<X509Certificate>());
            d.SignerSubject = leaf.SubjectDN.ToString();

            var chain = ChainValidator.Build(leaf, pool, options.RootPublicKey);
            if (chain.Failed)
                return Done(d, LoadVerdict.UntrustedLoadable, chain.Code, chain.Reason);

            if (chain.SelfSigned)
            {
                ChainValidator.CheckConstraints(chain, now, options.RootCertificate);
                if (chain.Failed) return Done(d, LoadVerdict.UntrustedLoadable, chain.Code, chain.Reason);
                return options.DeveloperMode
                    ? Done(d, LoadVerdict.Trusted, DecisionCode.DevSigned, "Self-signed developer certificate accepted because DeveloperMode is enabled.")
                    : Done(d, LoadVerdict.UntrustedLoadable, DecisionCode.DevCertNotAllowed, "Self-signed developer certificate; DeveloperMode is disabled.");
            }

            d.Chain.AddRange(ChainValidator.Describe(chain, options.RootCertificate));

            // --- Revocation: Root CRL covers the Issuing CA, Issuing CA CRL covers the Staff CA, the Staff CA's own CRL covers the Author cert ---
            var crls = new List<X509Crl>();
            if (options.RootCrl != null) crls.Add(options.RootCrl);
            if (options.IssuingCrls != null) crls.AddRange(options.IssuingCrls);
            if (options.StaffCrls != null) crls.AddRange(options.StaffCrls);

            for (int i = chain.Chain.Count - 1; i >= 0; i--)
            {
                var cert = chain.Chain[i];
                var issuerKey = i == chain.Chain.Count - 1 ? options.RootPublicKey : chain.Chain[i + 1].GetPublicKey();
                string reason = CheckRevoked(cert, issuerKey, crls, d.Warnings, now);
                if (reason == null) continue;
                if (i == 0) return Done(d, LoadVerdict.Refuse, DecisionCode.CertRevoked, reason);
                if (i == 1 && chain.Chain.Count == 3)
                {
                    ChainValidator.StaffIdentity(cert, out var login, out var id);
                    return Done(d, LoadVerdict.Refuse, DecisionCode.StaffCaRevoked,
                        "The Staff CA that issued this certificate ('" + login + "', GitHub id " + (id ?? "unknown") + ") was revoked. " + reason);
                }
                return Done(d, LoadVerdict.Refuse, DecisionCode.IssuerRevoked, reason);
            }

            ChainValidator.CheckConstraints(chain, now, options.RootCertificate);
            if (chain.Failed) return Done(d, LoadVerdict.UntrustedLoadable, chain.Code, chain.Reason);

            return Done(d, LoadVerdict.Trusted, DecisionCode.Ok, "Signed by '" + leaf.SubjectDN + "', chain verified to the Memoria Root.");
        }

        /// <summary>
        /// Looks for a revocation entry for <paramref name="cert"/> in the CRLs issued under its issuer's name. CRLs are matched by issuer DN AND signature
        /// (a Staff CA re-created for the same login has the same name but a different key), and a mismatching CRL is only reported when NO CRL for
        /// that issuer verifies.
        /// </summary>
        private static string CheckRevoked(X509Certificate cert, AsymmetricKeyParameter issuerKey, List<X509Crl> crls, List<string> warnings, DateTime now)
        {
            bool haveCandidate = false, haveValid = false;
            foreach (var crl in crls)
            {
                if (!crl.IssuerDN.Equivalent(cert.IssuerDN)) continue;
                haveCandidate = true;
                if (!Crypto.TryVerify(crl, issuerKey)) continue;
                haveValid = true;
                if (crl.NextUpdate.HasValue && crl.NextUpdate.Value < now)
                    warnings.Add("CRL for '" + cert.IssuerDN + "' is past its nextUpdate.");
                var entry = crl.GetRevokedCertificate(cert.SerialNumber);
                if (entry != null)
                    return "Certificate '" + cert.SubjectDN + "' (serial " + PemUtil.SerialHex(cert.SerialNumber) + ") was revoked on " +
                           entry.RevocationDate.ToString("u") + ". Reason: " + Crypto.RevocationReason(entry) + ".";
            }
            if (haveCandidate && !haveValid) warnings.Add("Ignored a CRL for '" + cert.IssuerDN + "' whose signature does not verify.");
            if (!haveValid) warnings.Add("No valid CRL available for issuer '" + cert.IssuerDN + "'; revocation not checked (never fail closed).");
            return null;
        }
        private static void ParseIndirectData(byte[] content, out string digestOid, out byte[] digest)
        {
            var seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(content));
            var di = DigestInfo.GetInstance(seq[1]);
            digestOid = di.DigestAlgorithm.Algorithm.Id;
            digest = di.Digest.GetOctets();
        }

        private static HashAlgorithm CreateHash(string oid)
        {
            switch (oid)
            {
                case "2.16.840.1.101.3.4.2.1": return SHA256.Create();
                case "2.16.840.1.101.3.4.2.2": return SHA384.Create();
                case "2.16.840.1.101.3.4.2.3": return SHA512.Create();
                default: return null; // SHA-1/MD5 deliberately unsupported
            }
        }

        private static LoadDecision Done(LoadDecision d, LoadVerdict v, DecisionCode c, string reason)
        {
            d.Verdict = v; d.Code = c; d.Reason = reason;
            return d;
        }
    }
}
