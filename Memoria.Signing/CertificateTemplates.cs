using System;
using System.Collections.Generic;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace Memoria.Signing
{
    /// <summary>
    /// X.509 templates matching the handoff (sections 2-3), 4-tier PKI:
    /// Root (CA, pathLen 2) -> Issuing CA (CA, pathLen 1) -> Staff CA (CA, pathLen 0) -> Author (CA:false, code signing).
    /// Real issuance is server side (OpenSSL in the signing container); these are used for the local dev cert and by the test PKI.
    /// All keys are ECDSA P-256 with SHA-256.
    /// </summary>
    public static class CertificateTemplates
    {
        private const string SigAlg = "SHA256WITHECDSA";
        private static readonly SecureRandom Rng = new SecureRandom();

        public const string DeveloperCnPrefix = "Memoria Developer Certificate for ";
        public const string StaffCaCnPrefix = "Memoria Staff CA for ";
        /// <summary>Longest handle the server accepts (the CN may be at most 64 characters).</summary>
        public const int MaxHandleLength = 30;

        public static AsymmetricCipherKeyPair GenerateKeyPair()
        {
            var g = new ECKeyPairGenerator("ECDSA");
            g.Init(new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(
                Org.BouncyCastle.Asn1.Nist.NistNamedCurves.GetOid("P-256"), Rng));
            return g.GenerateKeyPair();
        }

        /// <summary>CN of an author certificate: "Memoria Developer Certificate for &lt;handle&gt;".</summary>
        public static string DeveloperCn(string handle) => DeveloperCnPrefix + handle;

        /// <summary>CN of a staff CA: "Memoria Staff CA for &lt;staff github login at issue time&gt;" (display only; the id attribute is the identity).</summary>
        public static string StaffCaCn(string login) => StaffCaCnPrefix + login;

        /// <summary>
        /// Author subject: CN = "Memoria Developer Certificate for &lt;handle&gt;", the handle again in its own private-arc attribute, and the platform
        /// handles. The email address is part of the (public) subject ONLY when <see cref="CsrRequest.EmailInCert"/> is true.
        /// </summary>
        public static X509Name BuildSubject(CsrRequest req)
        {
            if (string.IsNullOrWhiteSpace(req.Handle)) throw new ArgumentException("Handle (CN) is required.");
            var order = new List<DerObjectIdentifier>();
            var vals = new Dictionary<DerObjectIdentifier, string>();
            void Add(DerObjectIdentifier oid, string v)
            {
                if (string.IsNullOrWhiteSpace(v)) return;
                order.Add(oid); vals[oid] = v;
            }
            Add(X509Name.CN, DeveloperCn(req.Handle));
            Add(X509Name.O, req.Organization);
            if (req.EmailInCert) Add(X509Name.EmailAddress, req.Email);
            Add(new DerObjectIdentifier(MemoriaOids.Handle), req.Handle);
            Add(new DerObjectIdentifier(MemoriaOids.NexusHandle), req.NexusHandle);
            Add(new DerObjectIdentifier(MemoriaOids.GitHubHandle), req.GitHubHandle);
            Add(new DerObjectIdentifier(MemoriaOids.DiscordHandle), req.DiscordHandle);
            return new X509Name(order, vals);
        }

        /// <summary>Staff CA subject: CN = "Memoria Staff CA for &lt;login&gt;" plus the numeric GitHub id in a signed private attribute.</summary>
        public static X509Name StaffCaSubject(string login, string githubId)
        {
            var order = new List<DerObjectIdentifier> { X509Name.CN, X509Name.O, new DerObjectIdentifier(MemoriaOids.StaffGitHubId) };
            var vals = new Dictionary<DerObjectIdentifier, string>
            {
                { X509Name.CN, StaffCaCn(login) }, { X509Name.O, "Memoria" }, { new DerObjectIdentifier(MemoriaOids.StaffGitHubId), githubId }
            };
            return new X509Name(order, vals);
        }

        public static X509Name SimpleName(string cn) => new X509Name("CN=" + cn);

        /// <summary>Root: CA:true pathLen 2 (Issuing CA, Staff CA, then authors). Used only to sign the Issuing CA and the Root CRL.</summary>
        public static X509Certificate CreateRoot(X509Name subject, AsymmetricCipherKeyPair keys, DateTime notBefore, DateTime notAfter) =>
            Issue(subject, keys.Public, subject, keys.Private, keys.Public, notBefore, notAfter,
                isCa: true, pathLen: 2, codeSigning: false, memoriaExt: false, aiaUrl: null, crlUrl: null);

        /// <summary>Issuing CA: CA:true pathLen 1: it may only issue staff CAs.</summary>
        public static X509Certificate CreateIssuingCa(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Certificate issuer, AsymmetricKeyParameter issuerPrivate, DateTime notBefore, DateTime notAfter, int pathLen = 1,
            string aiaUrl = null, string crlUrl = null) =>
            Issue(subject, subjectKey, issuer.SubjectDN, issuerPrivate, issuer.GetPublicKey(), notBefore, notAfter,
                isCa: true, pathLen: pathLen, codeSigning: false, memoriaExt: false, aiaUrl: aiaUrl, crlUrl: crlUrl);

        /// <summary>Staff CA: CA:true pathLen 0: it may only sign authors.</summary>
        public static X509Certificate CreateStaffCa(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Certificate issuer, AsymmetricKeyParameter issuerPrivate, DateTime notBefore, DateTime notAfter, int pathLen = 0,
            string aiaUrl = null, string crlUrl = null) =>
            Issue(subject, subjectKey, issuer.SubjectDN, issuerPrivate, issuer.GetPublicKey(), notBefore, notAfter,
                isCa: true, pathLen: pathLen, codeSigning: false, memoriaExt: false, aiaUrl: aiaUrl, crlUrl: crlUrl);

        /// <param name="caFlag">Normally false (basicConstraints CA:false). True only to build negative test certs.</param>
        /// <param name="aiaUrl">Authority Information Access caIssuers URL (the issuer's certificate), or null.</param>
        /// <param name="crlUrl">CRL Distribution Point URL (the CRL covering this certificate), or null.</param>
        public static X509Certificate CreateAuthor(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Certificate issuer, AsymmetricKeyParameter issuerPrivate, DateTime notBefore, DateTime notAfter, bool caFlag = false,
            string aiaUrl = null, string crlUrl = null) =>
            Issue(subject, subjectKey, issuer.SubjectDN, issuerPrivate, issuer.GetPublicKey(), notBefore, notAfter,
                isCa: caFlag, pathLen: -1, codeSigning: true, memoriaExt: true, aiaUrl: aiaUrl, crlUrl: crlUrl);

        /// <summary>Self-signed developer certificate (offline GenerateCert).</summary>
        public static X509Certificate CreateSelfSignedDev(X509Name subject, AsymmetricCipherKeyPair keys, DateTime notBefore, DateTime notAfter) =>
            Issue(subject, keys.Public, subject, keys.Private, keys.Public, notBefore, notAfter,
                isCa: false, pathLen: -1, codeSigning: true, memoriaExt: true, aiaUrl: null, crlUrl: null);

        private static X509Certificate Issue(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Name issuerName, AsymmetricKeyParameter issuerPrivate, AsymmetricKeyParameter issuerPublic,
            DateTime notBefore, DateTime notAfter, bool isCa, int pathLen, bool codeSigning, bool memoriaExt, string aiaUrl, string crlUrl)
        {
            var gen = new X509V3CertificateGenerator();
            gen.SetSerialNumber(new BigInteger(127, Rng).Add(BigInteger.One));
            gen.SetIssuerDN(issuerName);
            gen.SetSubjectDN(subject);
            gen.SetNotBefore(notBefore.ToUniversalTime());
            gen.SetNotAfter(notAfter.ToUniversalTime());
            gen.SetPublicKey(subjectKey);

            gen.AddExtension(X509Extensions.BasicConstraints, true,
                isCa ? (pathLen >= 0 ? new BasicConstraints(pathLen) : new BasicConstraints(true)) : new BasicConstraints(false));
            gen.AddExtension(X509Extensions.KeyUsage, true,
                new KeyUsage(isCa ? KeyUsage.KeyCertSign | KeyUsage.CrlSign : KeyUsage.DigitalSignature));
            if (codeSigning)
                gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeID.id_kp_codeSigning));
            gen.AddExtension(X509Extensions.SubjectKeyIdentifier, false, X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectKey));
            if (!ReferenceEquals(issuerPublic, subjectKey))
                gen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuerPublic));
            if (!string.IsNullOrEmpty(aiaUrl))
                gen.AddExtension(X509Extensions.AuthorityInfoAccess, false, new AuthorityInformationAccess(
                    new AccessDescription(AccessDescription.IdADCAIssuers, new GeneralName(GeneralName.UniformResourceIdentifier, aiaUrl))));
            if (!string.IsNullOrEmpty(crlUrl))
                gen.AddExtension(X509Extensions.CrlDistributionPoints, false, new CrlDistPoint(new[]
                {
                    new DistributionPoint(
                        new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.UniformResourceIdentifier, crlUrl))), null, null)
                }));
            if (memoriaExt)
                gen.AddExtension(new DerObjectIdentifier(MemoriaOids.MemoriaCertExtension), false, new DerUtf8String(MemoriaOids.SchemaMarker));

            return gen.Generate(new Asn1SignatureFactory(SigAlg, issuerPrivate, Rng));
        }
    }
}
