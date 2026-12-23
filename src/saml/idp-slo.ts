import { Hono } from "hono";
import type { Env } from "../env";
import { auditStandaloneOperation } from "../audit/store";
import { createAuth } from "../auth/config";
import { requireSameOrigin } from "../security/authorization";
import { hashSessionToken } from "../users/login-history";
import { importSamlIdpPrivateKey } from "./certificates";
import { ensureSamlExtendedSchema } from "./encryption";
import { escapeSamlAttribute, escapeSamlText } from "./request-binding";

const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const base64 = (bytes: Uint8Array) => { let value = ""; for (const byte of bytes) value += String.fromCharCode(byte); return btoa(value); };

export async function recordSamlSpSession(env: Env, input: {
  userId: string; sessionToken: string; spId: string; entityId: string; nameId: string;
  nameIdFormat: string; sessionIndex: string; sloUrl: string | null; ttlSeconds?: number;
}): Promise<void> {
  await ensureSamlExtendedSchema(env);
  const now = new Date();
  const ttl = input.ttlSeconds ?? 3600;
  if (!Number.isFinite(ttl) || ttl <= 0) throw new Error("Invalid session lifetime");
  await env.DB.prepare(`INSERT INTO saml_active_sessions
    (id, user_id, session_token, sp_id, entity_id, name_id, name_id_format, session_index, slo_url, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .bind(crypto.randomUUID(), input.userId, await hashSessionToken(input.sessionToken), input.spId, input.entityId, input.nameId,
      input.nameIdFormat, input.sessionIndex, input.sloUrl, now.toISOString(), new Date(now.getTime() + ttl * 1000).toISOString()).run();
}

export async function buildIdpInitiatedLogoutRequestRedirectUrl(input: {
  idpEntityId: string; sloUrl: string; nameId: string; nameIdFormat: string; sessionIndex: string;
  privateKeyPem: string; relayState?: string;
}): Promise<{ id: string; redirectUrl: string; xml: string }> {
  const url = new URL(input.sloUrl);
  if ((url.protocol !== "https:" && url.protocol !== "http:") || url.username || url.password || url.hash) throw new Error("Invalid SLO URL");
  for (const key of ["SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature"]) if (url.searchParams.has(key)) throw new Error("Invalid SLO URL query");
  if (input.relayState !== undefined && new TextEncoder().encode(input.relayState).length > 80) throw new Error("RelayState too long");
  const id = `id${crypto.randomUUID().replace(/-/g, "")}`;
  const instant = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const xml = `<saml2p:LogoutRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${escapeSamlAttribute(input.sloUrl)}" ID="${id}" IssueInstant="${instant}" Version="2.0"><saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">${escapeSamlText(input.idpEntityId)}</saml2:Issuer><saml2:NameID xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" Format="${escapeSamlAttribute(input.nameIdFormat)}">${escapeSamlText(input.nameId)}</saml2:NameID><saml2p:SessionIndex>${escapeSamlText(input.sessionIndex)}</saml2p:SessionIndex></saml2p:LogoutRequest>`;
  const stream = new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  const query = `SAMLRequest=${encodeURIComponent(base64(compressed))}${input.relayState !== undefined ? `&RelayState=${encodeURIComponent(input.relayState)}` : ""}&SigAlg=${encodeURIComponent(RSA_SHA256)}`;
  const key = await importSamlIdpPrivateKey(input.privateKeyPem);
  const signature = base64(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(query))));
  return { id, xml, redirectUrl: `${url.href}${url.search ? "&" : "?"}${query}&Signature=${encodeURIComponent(signature)}` };
}

type SessionRow = { id: string; entity_id: string; slo_url: string | null; name_id: string; name_id_format: string; session_index: string };
export async function fanOutSamlIdpLogoutForUser(env: Env, userId: string, sessionToken?: string): Promise<Array<{ entityId: string; sloUrl: string; redirectUrl: string }>> {
  await ensureSamlExtendedSchema(env);
  const entityId = env.SAML_IDP_ENTITY_ID;
  const privateKeyPem = env.SAML_IDP_SIGNING_PRIVATE_KEY;
  if (!entityId || !privateKeyPem) throw new Error("SAML signing material is not configured");
  await importSamlIdpPrivateKey(privateKeyPem);
  const now = new Date().toISOString();
  const scope = sessionToken === undefined ? "" : " AND session_token = ?";
  const args = [userId, now, ...(sessionToken === undefined ? [] : [await hashSessionToken(sessionToken)])];
  const rows = await env.DB.prepare(`SELECT id, entity_id, slo_url, name_id, name_id_format, session_index FROM saml_active_sessions WHERE user_id = ? AND logged_out_at IS NULL AND expires_at > ?${scope}`).bind(...args).all<SessionRow>();
  const prepared: Array<{ id: string; target: { entityId: string; sloUrl: string; redirectUrl: string } | null }> = [];
  for (const row of rows.results) {
    if (!row.slo_url) { prepared.push({ id: row.id, target: null }); continue; }
    const request = await buildIdpInitiatedLogoutRequestRedirectUrl({ idpEntityId: entityId, sloUrl: row.slo_url, nameId: row.name_id, nameIdFormat: row.name_id_format, sessionIndex: row.session_index, privateKeyPem });
    prepared.push({ id: row.id, target: { entityId: row.entity_id, sloUrl: row.slo_url, redirectUrl: request.redirectUrl } });
  }
  const targets: Array<{ entityId: string; sloUrl: string; redirectUrl: string }> = [];
  for (const entry of prepared) {
    const claimed = await env.DB.prepare("UPDATE saml_active_sessions SET logged_out_at = ? WHERE id = ? AND logged_out_at IS NULL RETURNING id").bind(now, entry.id).first();
    if (claimed && entry.target) targets.push(entry.target);
  }
  return targets;
}

export const samlIdpSloRoutes = new Hono<{ Bindings: Env }>();
samlIdpSloRoutes.post("/api/saml/slo/idp", async context => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session || !session.session.token) return context.json({ error: "Unauthorized" }, 401);
  // Nobody can have signed in to a SAML app without signing material, so there is nobody to tell.
  const signing = Boolean(context.env.SAML_IDP_ENTITY_ID && context.env.SAML_IDP_SIGNING_PRIVATE_KEY);
  const targets = signing ? await fanOutSamlIdpLogoutForUser(context.env, session.user.id, session.session.token).catch(() => null) : [];
  // Ended through Better Auth, so the OIDC apps hear of it too and every cookie goes; the entry names the person.
  return auditStandaloneOperation(context.env, "authentication.session.sign_out", "/api/saml/slo/idp", async () => {
    const ended = await auth.api.signOut({ headers: context.req.raw.headers, asResponse: true });
    const response = !ended.ok
      ? Response.json({ error: "Sign-out failed" }, { status: 500 })
      : targets
        ? Response.json({ targets })
        : Response.json({ error: "Local session revoked; application logout could not be completed" }, { status: 503 });
    response.headers.set("Cache-Control", "no-store");
    for (const cookie of ended.headers.getSetCookie()) response.headers.append("Set-Cookie", cookie);
    return { response, actorUserId: session.user.id };
  });
});

// The GET only displays a confirmation; the same-origin POST performs logout.
samlIdpSloRoutes.get("/saml/slo/idp", context => {
  const nonce = base64(crypto.getRandomValues(new Uint8Array(16)));
  context.header("Cache-Control", "no-store");
  context.header("Referrer-Policy", "no-referrer");
  context.header("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; frame-src http: https:; base-uri 'none'; form-action 'none'`);
  return context.html(`<!doctype html><html><head><meta charset="utf-8"><title>Sign out</title></head><body><button id="logout">Sign out of your applications</button><p id="status"></p><div id="targets"></div><script nonce="${nonce}">document.getElementById('logout').onclick=async()=>{document.getElementById('logout').disabled=true;try{const response=await fetch('/api/saml/slo/idp',{method:'POST',headers:{'Origin':location.origin}});if(!response.ok)throw Error();const data=await response.json();for(const target of data.targets){const frame=document.createElement('iframe');frame.hidden=true;frame.src=target.redirectUrl;document.getElementById('targets').appendChild(frame)}document.getElementById('status').textContent='Signed out. Your applications are being notified.'}catch{document.getElementById('status').textContent='Could not sign out. Please try again.';document.getElementById('logout').disabled=false}};</script></body></html>`);
});
