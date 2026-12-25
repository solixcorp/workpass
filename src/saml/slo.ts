import type { Env } from "../env";
import { hashSessionToken } from "../users/login-history";
import { NAME_ID_FORMATS, type SamlServiceProvider } from "./service-providers";
import { parseSamlXml } from "./sp-metadata-parser";

const PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";

function instant(value = "") {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(value) || !Number.isFinite(Date.parse(value))) {
    throw new Error("Invalid SAML instant");
  }
  return new Date(value);
}

export function parseSamlLogoutRequest(xml: string) {
  const root = parseSamlXml(xml, 65_536);
  const attrs = root.attributes;
  const id = attrs.get("ID") ?? "";
  const [issuer, nameId, index] = root.children;
  if (root.namespace !== PROTOCOL || root.name !== "LogoutRequest" || root.text || attrs.get("Version") !== "2.0" ||
      !/^[A-Za-z_][\w.-]{0,255}$/.test(id) || root.children.length > 3 ||
      issuer?.namespace !== ASSERTION || issuer.name !== "Issuer" ||
      nameId?.namespace !== ASSERTION || nameId.name !== "NameID" ||
      (index && (index.namespace !== PROTOCOL || index.name !== "SessionIndex")) ||
      root.children.some((node) => node.children.length || !node.text || node.text.length > 2048 || /[\u0000-\u001f\u007f]/.test(node.text))) {
    throw new Error("Invalid SAML LogoutRequest");
  }
  return {
    id, issueInstant: instant(attrs.get("IssueInstant")), destination: attrs.get("Destination") ?? null,
    notOnOrAfter: attrs.has("NotOnOrAfter") ? instant(attrs.get("NotOnOrAfter")) : null,
    issuer: issuer.text, nameId: nameId.text, format: nameId.attributes.get("Format"), sessionIndex: index?.text ?? null,
  };
}

// Scope the public SessionIndex to the provider and subject without disclosing
// the browser session identifier or allowing correlation across providers.
async function sessionIndexFor(providerId: string, sessionId: string, nameId: string) {
  return `si_${await hashSessionToken(JSON.stringify(["saml", providerId, sessionId, nameId]))}`;
}

export async function issueSamlSessionIndex(
  env: Env, provider: SamlServiceProvider, sessionId: string, nameId: string, expiresAt: Date,
) {
  if (!provider.sloUrl) return undefined;
  const index = await sessionIndexFor(provider.id, sessionId, nameId);
  if (provider.nameIdFormat === "transient") {
    // Transient names cannot be reconstructed from a user. Keep only the
    // digest in the expiring SAML claim store so NameID-only logout also works.
    // A colon cannot appear in an incoming request ID.
    await env.DB.prepare(`INSERT INTO saml_request_claims (provider_id, request_id, claimed_at, expires_at)
      VALUES (?, ?, ?, ?)`).bind(provider.id, `transient:${index}`, new Date().toISOString(), expiresAt.toISOString()).run();
  }
  return index;
}

export async function matchesSamlSession(
  env: Env, provider: SamlServiceProvider, request: ReturnType<typeof parseSamlLogoutRequest>,
  session: { session: { id: string; token?: string }; user: { id: string; email: string } },
) {
  const format = provider.nameIdFormat ?? "emailAddress";
  if (request.format !== undefined && request.format !== NAME_ID_FORMATS[format]) return false;
  const index = await sessionIndexFor(provider.id, session.session.id, request.nameId);
  if (request.sessionIndex !== null && request.sessionIndex !== index) return false;
  if (format === "transient") {
    return !!await env.DB.prepare(`SELECT 1 FROM saml_request_claims
      WHERE provider_id = ? AND request_id = ? AND expires_at > ?`)
      .bind(provider.id, `transient:${index}`, new Date().toISOString()).first();
  }
  if (format === "persistent") return request.nameId === session.user.id;
  if (request.nameId === session.user.email) return true;
  if (!session.session.token) return false;
  // A service provider can still log out an assertion issued before an email
  // change. Match the original NameID against this user's exact SP session.
  return !!await env.DB.prepare(`SELECT 1 FROM saml_active_sessions WHERE sp_id = ? AND user_id = ? AND session_token = ?
    AND name_id = ? AND name_id_format = ? AND session_index = ? AND logged_out_at IS NULL AND expires_at > ?`)
    .bind(provider.id, session.user.id, await hashSessionToken(session.session.token), request.nameId, NAME_ID_FORMATS[format], index, new Date().toISOString())
    .first().catch(() => null);
}
