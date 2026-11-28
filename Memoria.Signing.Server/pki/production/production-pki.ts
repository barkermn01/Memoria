// The PRODUCTION PKI public documents, written by tools/pki-ceremony.ps1 (root.crt.pem, issuing.crt.pem, root.crl.pem next to this file).
// tools/deploy.ps1 maps the bare specifier "memoria-pki" to this module with `wrangler deploy --alias`. No private material ever lives here.
import issuingCertPem from "./issuing.crt.pem";
import rootCertPem from "./root.crt.pem";
import rootCrlPem from "./root.crl.pem";
export const pkiKind: "test" | "production" = "production";
export { issuingCertPem, rootCertPem, rootCrlPem };
