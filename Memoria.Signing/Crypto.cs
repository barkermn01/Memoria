using System;
using System.Collections.Generic;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace Memoria.Signing
{
    internal static class Crypto
    {
        public static bool TryVerify(X509Certificate cert, AsymmetricKeyParameter issuerKey)
        {
            try { cert.Verify(issuerKey); return true; } catch (Exception) { return false; }
        }

        public static bool TryVerify(X509Crl crl, AsymmetricKeyParameter issuerKey)
        {
            try { crl.Verify(issuerKey); return true; } catch (Exception) { return false; }
        }

        public static bool SameKey(AsymmetricKeyParameter a, AsymmetricKeyParameter b) => a.Equals(b);

        public static bool IsSelfSigned(X509Certificate c) =>
            c.SubjectDN.Equivalent(c.IssuerDN) && TryVerify(c, c.GetPublicKey());

        public static bool HasCodeSigningEku(X509Certificate c)
        {
            var raw = c.GetExtensionValue(X509Extensions.ExtendedKeyUsage);
            if (raw == null) return false;
            var eku = ExtendedKeyUsage.GetInstance(X509ExtensionUtilities.FromExtensionValue(raw));
            return eku.HasKeyPurposeId(KeyPurposeID.id_kp_codeSigning);
        }

        private static readonly string[] ReasonNames =
        {
            "unspecified", "keyCompromise", "cACompromise", "affiliationChanged", "superseded",
            "cessationOfOperation", "certificateHold", "unknown(7)", "removeFromCRL", "privilegeWithdrawn", "aACompromise"
        };

        public static string RevocationReason(X509CrlEntry entry)
        {
            var raw = entry.GetExtensionValue(X509Extensions.ReasonCode);
            if (raw == null) return "unspecified";
            int code = DerEnumerated.GetInstance(X509ExtensionUtilities.FromExtensionValue(raw)).IntValueExact;
            return code >= 0 && code < ReasonNames.Length ? ReasonNames[code] : "unknown(" + code + ")";
        }
    }
}
