declare module "*.pem" {
  const content: string;
  export default content;
}
/** The PKI public documents; wrangler `alias` / the test loader map this to pki/test-pki.ts (or, via `wrangler deploy --alias` in tools/deploy.ps1, pki/production/production-pki.ts). */
declare module "memoria-pki" {
  export const issuingCertPem: string;
  export const rootCertPem: string;
  export const rootCrlPem: string;
  /** "test" for pki/test-pki.ts, "production" for pki/production/production-pki.ts. A production Worker refuses to serve unless this is "production". */
  export const pkiKind: "test" | "production";
}
