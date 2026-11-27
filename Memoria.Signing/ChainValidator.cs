using System;
using System.Collections.Generic;
using System.Linq;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    internal sealed class ChainResult
    {
        /// <summary>leaf first, then issuers up to (not including) the Root.</summary>
        public List<X509Certificate> Chain { get; } = new List<X509Certificate>();
        public bool AnchoredToRoot { get; set; }
        public bool SelfSigned { get; set; }
        public DecisionCode Code { get; set; } = DecisionCode.Ok;
        public string Reason { get; set; }
        public bool Failed => Code != DecisionCode.Ok;
    }

    /// <summary>
    /// Hand-walks the certificate chain with BouncyCastle (no X509Chain / Windows trust).
    /// Step 1 (Build) links certificates by issuer name + signature up to the Root public key.
    /// Step 2 (CheckConstraints) validates CA flags, key purposes and validity windows.
    /// Revocation is checked by the caller between the two steps so that a revoked certificate is
    /// reported as revoked even when it is also expired.
    /// </summary>
    internal static class ChainValidator
    {
        private const int MaxDepth = 6;

        public static ChainResult Build(X509Certificate leaf, IEnumerable<X509Certificate> pool, AsymmetricKeyParameter root)
        {
            var poolList = pool.ToList();
            var r = new ChainResult();
            r.Chain.Add(leaf);
            var cur = leaf;
            for (int depth = 0; depth < MaxDepth; depth++)
            {
                if (Crypto.TryVerify(cur, root))
                {
                    r.AnchoredToRoot = true;
                    return r;
                }
                if (Crypto.IsSelfSigned(cur))
                {
                    if (r.Chain.Count == 1) { r.SelfSigned = true; return r; }
                    return Fail(r, DecisionCode.UnknownRoot, "Certificate chain ends in a root that is not the embedded Memoria Root.");
                }
                var parent = poolList.FirstOrDefault(p => !ReferenceEquals(p, cur) && !r.Chain.Contains(p)
                    && p.SubjectDN.Equivalent(cur.IssuerDN) && Crypto.TryVerify(cur, p.GetPublicKey()));
                if (parent == null)
                    return Fail(r, DecisionCode.UnknownRoot, "Issuer of '" + cur.SubjectDN + "' was not found or its signature does not verify; chain does not reach the Memoria Root.");
                r.Chain.Add(parent);
                cur = parent;
            }
            return Fail(r, DecisionCode.InvalidChain, "Certificate chain is too long.");
        }

        public static void CheckConstraints(ChainResult r, DateTime now)
        {
            var chain = r.Chain;
            if (r.AnchoredToRoot && chain.Count < 2)
            {
                Fail(r, DecisionCode.InvalidChain, "Author certificate must be issued by an Issuing CA, not directly by the Root.");
                return;
            }

            var leaf = chain[0];
            if (leaf.GetBasicConstraints() >= 0)
            {
                Fail(r, DecisionCode.BadCaConstraint, "Author certificate '" + leaf.SubjectDN + "' has basicConstraints CA:true.");
                return;
            }
            if (!Crypto.HasCodeSigningEku(leaf))
            {
                Fail(r, DecisionCode.InvalidChain, "Author certificate '" + leaf.SubjectDN + "' is not valid for code signing.");
                return;
            }

            for (int i = 1; i < chain.Count; i++)
            {
                var ca = chain[i];
                int pathLen = ca.GetBasicConstraints();
                if (pathLen < 0)
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Issuer '" + ca.SubjectDN + "' is not a CA (basicConstraints CA:true required).");
                    return;
                }
                var ku = ca.GetKeyUsage();
                if (ku != null && !(ku.Length > 5 && ku[5]))
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Issuer '" + ca.SubjectDN + "' lacks keyCertSign key usage.");
                    return;
                }
                if (pathLen != int.MaxValue && i - 1 > pathLen)
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Issuer '" + ca.SubjectDN + "' violates its path length constraint.");
                    return;
                }
            }

            foreach (var c in chain)
            {
                if (now < c.NotBefore)
                {
                    Fail(r, DecisionCode.CertNotYetValid, "Certificate '" + c.SubjectDN + "' is not valid before " + c.NotBefore.ToString("u") + ".");
                    return;
                }
                if (now > c.NotAfter)
                {
                    Fail(r, DecisionCode.CertExpired, "Certificate '" + c.SubjectDN + "' expired on " + c.NotAfter.ToString("u") + ".");
                    return;
                }
            }
        }

        private static ChainResult Fail(ChainResult r, DecisionCode code, string reason)
        {
            r.Code = code;
            r.Reason = reason;
            return r;
        }
    }
}
