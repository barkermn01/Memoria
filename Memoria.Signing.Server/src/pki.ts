import { Hono } from "hono";
import type { AppEnv } from "./app";
import { crlIndex, getIssuingCertPem, getIssuingCrl, getRootCertPem, getRootCrl, getSignedBlocklist, getStaffCrl, pemToDer } from "./crl";
import { getStaffCaRow } from "./staffca";
import { HttpError } from "./util";

/**
 * Public PKI documents, served as DER (what Windows' AIA / CDP fetching expects) with a `.pem` twin of each.
 *   /pki/root.crt  /pki/issuing1.crt  /pki/staff/<serial>.crt        application/pkix-cert
 *   /crl/root.crl  /crl/issuing.crl   /crl/staff/<serial>.crl        application/pkix-crl
 *   /crl/index.json                                                   which CRLs/certs a client should fetch
 * These paths are also reachable over PLAIN HTTP on the PKI host (PKI_BASE_URL); see the host-canonicalisation middleware in index.ts.
 */
export const pki = new Hono<AppEnv>();

const CERT_CACHE = "public, max-age=86400";
const CRL_CACHE = "public, max-age=300";

const der = (bytes: Uint8Array, type: string, cache: string) => new Response(bytes, { headers: { "content-type": type, "cache-control": cache } });
const pem = (text: string, cache: string) => new Response(text, { headers: { "content-type": "application/x-pem-file", "cache-control": cache } });
const certResponse = (certPem: string, asPem: boolean) =>
  asPem ? pem(certPem, CERT_CACHE) : der(pemToDer(certPem), "application/pkix-cert", CERT_CACHE);
const crlResponse = (crlPem: string, asPem: boolean) =>
  asPem ? pem(crlPem, CRL_CACHE) : der(pemToDer(crlPem), "application/pkix-crl", CRL_CACHE);

pki.get("/pki/root.crt", () => certResponse(getRootCertPem(), false));
pki.get("/pki/root.pem", () => certResponse(getRootCertPem(), true));
pki.get("/pki/issuing1.crt", () => certResponse(getIssuingCertPem(), false));
pki.get("/pki/issuing1.pem", () => certResponse(getIssuingCertPem(), true));

pki.get("/pki/staff/:file", async (c) => {
  const m = /^([0-9A-Fa-f]{2,40})\.(crt|pem)$/.exec(c.req.param("file"));
  if (!m) throw new HttpError(404, "Not found.");
  const ca = await getStaffCaRow(c.env, m[1]);
  if (!ca) throw new HttpError(404, "Not found.");
  return certResponse(ca.cert_pem, m[2] === "pem");
});

pki.get("/crl/root.crl", async (c) => crlResponse(await getRootCrl(c.env), false));
pki.get("/crl/root.crl.pem", async (c) => crlResponse(await getRootCrl(c.env), true));
pki.get("/crl/issuing.crl", async (c) => crlResponse(await getIssuingCrl(c.env), false));
pki.get("/crl/issuing.crl.pem", async (c) => crlResponse(await getIssuingCrl(c.env), true));

pki.get("/crl/staff/:file", async (c) => {
  const m = /^([0-9A-Fa-f]{2,40})\.crl(\.pem)?$/.exec(c.req.param("file"));
  if (!m) throw new HttpError(404, "Not found.");
  const serial = m[1].toUpperCase();
  if (!(await getStaffCaRow(c.env, serial))) throw new HttpError(404, "Not found.");
  return crlResponse(await getStaffCrl(c.env, serial), !!m[2]);
});

pki.get("/crl/index.json", async (c) =>
  new Response(JSON.stringify(await crlIndex(c.env)), { headers: { "content-type": "application/json", "cache-control": CRL_CACHE } }));
pki.get("/crl/dll-blocklist.json", async (c) =>
  new Response(await getSignedBlocklist(c.env), { headers: { "content-type": "application/json", "cache-control": "no-store" } }));
