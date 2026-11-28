using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Memoria.Signing
{
    /// <summary>Load policy outcome (handoff section 6).</summary>
    public enum LoadVerdict
    {
        /// <summary>Signed by a chain to the embedded Root (or dev-signed in developer mode).</summary>
        Trusted,
        /// <summary>No trust signal (unsigned, unchained, structurally invalid chain): warn and still load.</summary>
        UntrustedLoadable,
        /// <summary>Positive distrust (revoked, blocklisted, tampered): do not load.</summary>
        Refuse
    }

    public enum DecisionCode
    {
        Ok,
        DevSigned,
        Unsigned,
        DevCertNotAllowed,
        UnknownRoot,
        InvalidChain,
        BadCaConstraint,
        CertExpired,
        CertNotYetValid,
        NotPe,
        HashMismatch,
        SignatureInvalid,
        CertRevoked,
        IssuerRevoked,
        DllBlocklisted,
        /// <summary>The Staff CA that issued the author certificate was revoked (abuse): every author under it is refused.</summary>
        StaffCaRevoked
    }

    /// <summary>One certificate of the verified chain, for display (`verify` prints Author &lt;- Staff CA &lt;- Issuing CA &lt;- Root).</summary>
    public sealed class ChainLink
    {
        /// <summary>Author | Staff CA | Issuing CA | Root</summary>
        public string Role { get; set; }
        public string Subject { get; set; }
        /// <summary>Staff CA only: the login in the CN (display only).</summary>
        public string StaffLogin { get; set; }
        /// <summary>Staff CA only: the numeric GitHub id from the signed attribute (the identity).</summary>
        public string StaffGitHubId { get; set; }

        public override string ToString() =>
            Role + " '" + Subject + "'" + (StaffGitHubId != null ? " (" + StaffLogin + ", GitHub id " + StaffGitHubId + ")" : "");
    }

    public sealed class LoadDecision
    {
        public LoadVerdict Verdict { get; set; }
        public DecisionCode Code { get; set; }
        /// <summary>Human readable reason, includes the revocation reason for revoked certificates.</summary>
        public string Reason { get; set; }
        public string SignerSubject { get; set; }
        public string AuthenticodeSha256 { get; set; }
        /// <summary>The chain that was built (Author first, Root last) when the signature chained to the embedded Root; empty otherwise.</summary>
        public List<ChainLink> Chain { get; } = new List<ChainLink>();
        public List<string> Warnings { get; } = new List<string>();

        public override string ToString() => $"{Verdict}/{Code}: {Reason}";
    }

    public sealed class VerifyOptions
    {
        /// <summary>Embedded Root public key (trust anchor). Required.</summary>
        public AsymmetricKeyParameter RootPublicKey { get; set; }
        /// <summary>Optional: the embedded Root certificate itself. When given it must be CA:true with pathLen &gt;= 2, and its subject is shown in the chain.</summary>
        public X509Certificate RootCertificate { get; set; }
        /// <summary>CRL issued by the Root (revoked Issuing CAs). Optional.</summary>
        public X509Crl RootCrl { get; set; }
        /// <summary>CRLs issued by Issuing CAs (revoked STAFF CAs). Optional.</summary>
        public IList<X509Crl> IssuingCrls { get; set; } = new List<X509Crl>();
        /// <summary>CRLs issued by staff CAs (revoked Author certs), one per staff CA. Optional.</summary>
        public IList<X509Crl> StaffCrls { get; set; } = new List<X509Crl>();
        /// <summary>Already signature-verified DLL hash blocklist. Optional.</summary>
        public Blocklist Blocklist { get; set; }
        /// <summary>Extra intermediates when the signature does not embed the full chain.</summary>
        public IList<X509Certificate> Intermediates { get; set; } = new List<X509Certificate>();
        /// <summary>Dev-signed (self-signed) DLLs are trusted only when true.</summary>
        public bool DeveloperMode { get; set; }
        /// <summary>Override for the current time (tests). Defaults to UtcNow.</summary>
        public DateTime? Now { get; set; }
    }
}
