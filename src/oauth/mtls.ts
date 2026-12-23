import { getCertificateInfo, isoBase64URL } from "@simplewebauthn/server/helpers";
import type { Env } from "../env";
import { constantTimeTokenMatches } from "../security/tokens";
import { loadOidcSecurityProfile, type OidcSecurityProfile } from "./advanced-oidc-schema";

const encoder = new TextEncoder();
export const CERT_THUMBPRINT_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

interface ClientCertificate {
  thumbprint: string;
  subjectDn: string;
  verifiedByCloudflare: boolean;
  verifiedByProxy: boolean;
}

async function sha256Base64Url(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return isoBase64URL.fromBuffer(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function certDer(base64: string): Uint8Array<ArrayBuffer> | null {
  if (base64.length > 13_656 || !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) return null;
  try {
    const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
    return bytes.length <= 10_240 ? bytes : null;
  } catch {
    return null;
  }
}

/** The trusted TLS proxy strips both headers from ingress and supplies them over a private channel.
 * It confirms TLS proof of possession and signs the leaf DER bytes. The signature is base64url. */
async function proxyCertificate(request: Request, env: Env): Promise<ClientCertificate | null> {
  const secret = (env as Env & { MTLS_PROXY_SHARED_SECRET?: string }).MTLS_PROXY_SHARED_SECRET;
  const presented = request.headers.get("X-Client-Cert-Der-B64");
  const signature = request.headers.get("X-Client-Cert-Sig");
  if (!secret || !presented || !signature || !CERT_THUMBPRINT_PATTERN.test(signature)) return null;
  const der = certDer(presented);
  if (!der) return null;
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify("HMAC", key, isoBase64URL.toBuffer(signature), der)) return null;
  try {
    const { parsedCertificate, notBefore, notAfter } = getCertificateInfo(der);
    const now = Date.now();
    if (!(notBefore.getTime() <= now && now <= notAfter.getTime())) return null;
    const subjectDn = [...parsedCertificate.tbsCertificate.subject].reverse().map((rdn) =>
      rdn.map(({ type, value }) => `${type}=${value.toString().replace(/[,+=<>#;"\\]/g, "\\$&")}`).join("+"),
    ).join(",");
    return { thumbprint: await sha256Base64Url(der), subjectDn, verifiedByCloudflare: false, verifiedByProxy: true };
  } catch {
    return null;
  }
}

async function readClientCertificate(request: Request, env: Env): Promise<ClientCertificate | null> {
  const cf = (request as Request<unknown, IncomingRequestCfProperties>).cf;
  const tls = cf?.tlsClientAuth;
  if (tls?.certPresented !== "1") return proxyCertificate(request, env);
  if (tls.certRevoked === "1" || !["SUCCESS", "FAILED:self signed certificate"].includes(tls.certVerified)) return null;
  if (tls.certVerified !== "SUCCESS") {
    const now = Date.now();
    if ((tls.certNotBefore && !(Date.parse(tls.certNotBefore) <= now)) ||
        (tls.certNotAfter && !(Date.parse(tls.certNotAfter) >= now))) return null;
  }

  let thumbprint: string;
  if (/^:[A-Za-z0-9+/]+={0,2}:$/.test(tls.certRFC9440 ?? "")) {
    const der = certDer(tls.certRFC9440.slice(1, -1));
    if (!der) return null;
    thumbprint = await sha256Base64Url(der);
  } else {
    // Cloudflare also exposes the SHA-256 digest of the leaf DER as hexadecimal.
    const hex = tls.certFingerprintSHA256 ?? "";
    if (!/^[0-9a-f]{64}$/i.test(hex)) return null;
    thumbprint = isoBase64URL.fromBuffer(Uint8Array.from(hex.match(/../g)!, (byte) => Number.parseInt(byte, 16)));
  }
  return {
    thumbprint,
    subjectDn: tls.certSubjectDNRFC2253 || tls.certSubjectDN,
    verifiedByCloudflare: tls.certVerified === "SUCCESS",
    verifiedByProxy: false,
  };
}

export async function verifyMtlsClientAuth(
  request: Request,
  env: Env,
  clientId: string,
  loadedProfile?: OidcSecurityProfile | null,
): Promise<{ ok: true; thumbprint: string | null } | { ok: false }> {
  const profile = loadedProfile === undefined ? await loadOidcSecurityProfile(env, clientId) : loadedProfile;
  if (!profile || (profile.mtls_auth_method === "none" && profile.certificate_bound_access_tokens !== 1)) {
    return { ok: true, thumbprint: null };
  }
  const cert = await readClientCertificate(request, env);
  if (!cert) return profile.mtls_auth_method === "none" ? { ok: true, thumbprint: null } : { ok: false };
  if (profile.mtls_auth_method === "tls_client_auth" &&
      (!cert.verifiedByCloudflare || !profile.mtls_subject_dn || cert.subjectDn !== profile.mtls_subject_dn)) {
    return { ok: false };
  }
  if (profile.mtls_auth_method === "self_signed_tls_client_auth" &&
      (!profile.mtls_cert_thumbprint_s256 || !constantTimeTokenMatches(cert.thumbprint, profile.mtls_cert_thumbprint_s256))) {
    return { ok: false };
  }
  if (profile.mtls_auth_method === "none" && !cert.verifiedByCloudflare && !cert.verifiedByProxy) {
    return { ok: true, thumbprint: null };
  }
  return { ok: true, thumbprint: cert.thumbprint };
}

type CertBindingResult = { ok: true; cnf?: { "x5t#S256": string } } | { ok: false; response: Response };

function invalidToken(): CertBindingResult {
  return { ok: false, response: Response.json({ error: "invalid_token" }, {
    status: 401,
    headers: { "Cache-Control": "no-store", "WWW-Authenticate": 'Bearer error="invalid_token"' },
  }) };
}

/** Pass the actual token expiry when the issuance path overrides the provider's one-hour default. */
export async function bindAccessTokenToCertIfConfigured(
  env: Env, clientId: string, accessToken: string, thumbprint: string | null | undefined,
  expiresAt = new Date(Date.now() + 3_600_000),
): Promise<CertBindingResult> {
  const profile = await loadOidcSecurityProfile(env, clientId);
  if (profile?.certificate_bound_access_tokens !== 1) return { ok: true };
  if (!thumbprint || !CERT_THUMBPRINT_PATTERN.test(thumbprint) || !accessToken || !(expiresAt.getTime() > Date.now())) {
    return invalidToken();
  }
  const result = await env.DB.prepare(`INSERT INTO oauth_token_cert_bindings (token_hash, client_id, x5t_s256, expires_at)
    VALUES (?, ?, ?, ?) ON CONFLICT(token_hash) DO UPDATE SET expires_at = MAX(expires_at, excluded.expires_at)
    WHERE client_id = excluded.client_id AND x5t_s256 = excluded.x5t_s256`)
    .bind(await sha256Base64Url(encoder.encode(accessToken)), clientId, thumbprint, expiresAt.toISOString()).run();
  if (result.meta.changes !== 1) return invalidToken();
  return { ok: true, cnf: { "x5t#S256": thumbprint } };
}

/** Complements the resource endpoint's normal bearer-token validation. */
export async function enforceCertBoundAccessToken(request: Request, env: Env, bearerToken: string): Promise<CertBindingResult> {
  const binding = await env.DB.prepare("SELECT x5t_s256, expires_at FROM oauth_token_cert_bindings WHERE token_hash = ?")
    .bind(await sha256Base64Url(encoder.encode(bearerToken))).first<{ x5t_s256: string; expires_at: string }>();
  if (!binding) return { ok: true };
  if (binding.expires_at <= new Date().toISOString()) return invalidToken();
  const cert = await readClientCertificate(request, env);
  if (!cert || !constantTimeTokenMatches(cert.thumbprint, binding.x5t_s256)) return invalidToken();
  return { ok: true, cnf: { "x5t#S256": binding.x5t_s256 } };
}
