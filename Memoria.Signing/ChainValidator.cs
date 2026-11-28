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
    /// Step 2 (CheckConstraints) validates CA flags, the exact 4-tier shape, path lengths, key purposes and validity windows.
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

        /// <summary>
        /// Validates CA flags, path lengths, key purposes and validity windows. For a chain that reaches the Root it must be EXACTLY
        /// Author -> Staff CA (CA, pathLen 0) -> Issuing CA (CA, pathLen 1) -> Root (CA, pathLen &gt;= 2).
        /// </summary>
        public static void CheckConstraints(ChainResult r, DateTime now, X509Certificate rootCertificate = null)
        {
            var chain = r.Chain;
            if (r.AnchoredToRoot)
            {
                if (chain.Count == 1)
                {
                    Fail(r, DecisionCode.InvalidChain, "Author certificate must be issued by a Staff CA, not directly by the Root.");
                    return;
                }
                if (chain.Count == 2)
                {
                    Fail(r, DecisionCode.InvalidChain, "Author certificate must be issued by a Staff CA, not directly by the Issuing CA.");
                    return;
                }
                if (chain.Count > 3)
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Certificate chain has more tiers than Author -> Staff CA -> Issuing CA -> Root.");
                    return;
                }
            }

            var leaf = chain[0];
            if (leaf.GetBasicConstraints() >= 0)
            {
                Fail(r, DecisionCode.BadCaConstraint, "Author certificate '" + leaf.SubjectDN + "' has basicConstraints CA:true.");
                return;
            }
            var leafKu = leaf.GetKeyUsage();
            if (leafKu != null && !(leafKu.Length > 0 && leafKu[0]))
            {
                Fail(r, DecisionCode.InvalidChain, "Author certificate '" + leaf.SubjectDN + "' lacks the digitalSignature key usage.");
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

            if (r.AnchoredToRoot)
            {
                // The tiers are fixed: a Staff CA may only sign authors (pathLen exactly 0), the Issuing CA only staff CAs (pathLen exactly 1).
                if (chain[1].GetBasicConstraints() != 0)
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Staff CA '" + chain[1].SubjectDN + "' must have pathLen 0.");
                    return;
                }
                if (chain[2].GetBasicConstraints() != 1)
                {
                    Fail(r, DecisionCode.BadCaConstraint, "Issuing CA '" + chain[2].SubjectDN + "' must have pathLen 1.");
                    return;
                }
                if (rootCertificate != null)
                {
                    int rootLen = rootCertificate.GetBasicConstraints();
                    if (rootLen < 0 || (rootLen != int.MaxValue && rootLen < 2))
                    {
                        Fail(r, DecisionCode.BadCaConstraint, "Root certificate '" + rootCertificate.SubjectDN + "' must be a CA with pathLen >= 2.");
                        return;
                    }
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

        /// <summary>Login (CN, display only) and numeric GitHub id (signed attribute, the identity) of a Staff CA certificate; null when absent.</summary>
        public static void StaffIdentity(X509Certificate staffCa, out string login, out string githubId)
        {
            var ids = staffCa.SubjectDN.GetValueList(new Org.BouncyCastle.Asn1.DerObjectIdentifier(MemoriaOids.StaffGitHubId));
            githubId = ids != null && ids.Count > 0 ? ids[0] : null;
            var cns = staffCa.SubjectDN.GetValueList(Org.BouncyCastle.Asn1.X509.X509Name.CN);
            string cn = cns != null && cns.Count > 0 ? cns[0] : null;
            login = cn != null && cn.StartsWith(CertificateTemplates.StaffCaCnPrefix) ? cn.Substring(CertificateTemplates.StaffCaCnPrefix.Length) : cn;
        }

        /// <summary>The verified chain for display: Author, Staff CA, Issuing CA, Root.</summary>
        public static List<ChainLink> Describe(ChainResult r, X509Certificate rootCertificate)
        {
            var links = new List<ChainLink>();
            string[] roles = { "Author", "Staff CA", "Issuing CA" };
            for (int i = 0; i < r.Chain.Count; i++)
            {
                var link = new ChainLink { Role = i < roles.Length ? roles[i] : "Intermediate", Subject = r.Chain[i].SubjectDN.ToString() };
                if (link.Role == "Staff CA")
                {
                    StaffIdentity(r.Chain[i], out var login, out var id);
                    link.StaffLogin = login; link.StaffGitHubId = id;
                }
                links.Add(link);
            }
            if (r.AnchoredToRoot)
                links.Add(new ChainLink { Role = "Root", Subject = (rootCertificate?.SubjectDN ?? r.Chain[r.Chain.Count - 1].IssuerDN).ToString() });
            return links;
        }
        private static ChainResult Fail(ChainResult r, DecisionCode code, string reason)
        {
            r.Code = code;
            r.Reason = reason;
            return r;
        }
    }
}
