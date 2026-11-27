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
    /// X.509 templates matching the handoff (section 3). Real issuance is server side (OpenSSL in the
    /// signing container); these are used for the local dev cert and by the test PKI.
    /// All keys are ECDSA P-256 with SHA-256.
    /// </summary>
    public static class CertificateTemplates
    {
        private const string SigAlg = "SHA256WITHECDSA";
        private static readonly SecureRandom Rng = new SecureRandom();

        public static AsymmetricCipherKeyPair GenerateKeyPair()
        {
            var g = new ECKeyPairGenerator("ECDSA");
            g.Init(new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(
                Org.BouncyCastle.Asn1.Nist.NistNamedCurves.GetOid("P-256"), Rng));
            return g.GenerateKeyPair();
        }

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
            Add(X509Name.CN, req.Handle);
            Add(X509Name.O, req.Organization);
            Add(X509Name.EmailAddress, req.Email);
            Add(new DerObjectIdentifier(MemoriaOids.NexusHandle), req.NexusHandle);
            Add(new DerObjectIdentifier(MemoriaOids.GitHubHandle), req.GitHubHandle);
            Add(new DerObjectIdentifier(MemoriaOids.DiscordHandle), req.DiscordHandle);
            return new X509Name(order, vals);
        }

        public static X509Name SimpleName(string cn) => new X509Name("CN=" + cn);

        public static X509Certificate CreateRoot(X509Name subject, AsymmetricCipherKeyPair keys, DateTime notBefore, DateTime notAfter) =>
            Issue(subject, keys.Public, subject, keys.Private, keys.Public, notBefore, notAfter,
                isCa: true, pathLen: 1, codeSigning: false, memoriaExt: false);

        public static X509Certificate CreateIssuingCa(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Certificate issuer, AsymmetricKeyParameter issuerPrivate, DateTime notBefore, DateTime notAfter, int pathLen = 0) =>
            Issue(subject, subjectKey, issuer.SubjectDN, issuerPrivate, issuer.GetPublicKey(), notBefore, notAfter,
                isCa: true, pathLen: pathLen, codeSigning: false, memoriaExt: false);

        /// <param name="caFlag">Normally false (basicConstraints CA:false). True only to build negative test certs.</param>
        public static X509Certificate CreateAuthor(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Certificate issuer, AsymmetricKeyParameter issuerPrivate, DateTime notBefore, DateTime notAfter, bool caFlag = false) =>
            Issue(subject, subjectKey, issuer.SubjectDN, issuerPrivate, issuer.GetPublicKey(), notBefore, notAfter,
                isCa: caFlag, pathLen: -1, codeSigning: true, memoriaExt: true);

        /// <summary>Self-signed developer certificate (offline GenerateCert).</summary>
        public static X509Certificate CreateSelfSignedDev(X509Name subject, AsymmetricCipherKeyPair keys, DateTime notBefore, DateTime notAfter) =>
            Issue(subject, keys.Public, subject, keys.Private, keys.Public, notBefore, notAfter,
                isCa: false, pathLen: -1, codeSigning: true, memoriaExt: true);

        private static X509Certificate Issue(X509Name subject, AsymmetricKeyParameter subjectKey,
            X509Name issuerName, AsymmetricKeyParameter issuerPrivate, AsymmetricKeyParameter issuerPublic,
            DateTime notBefore, DateTime notAfter, bool isCa, int pathLen, bool codeSigning, bool memoriaExt)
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
            if (memoriaExt)
                gen.AddExtension(new DerObjectIdentifier(MemoriaOids.MemoriaCertExtension), false, new DerUtf8String(MemoriaOids.SchemaMarker));

            return gen.Generate(new Asn1SignatureFactory(SigAlg, issuerPrivate, Rng));
        }
    }
}
