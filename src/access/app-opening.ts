import type { Env } from "../env";
import { sessionAbsoluteDeadline } from "../auth/login-session";
import { loadAppAccessPolicy, type AppAccessPolicy } from "./policies";
import { OPENING_TTL_MS, openingId } from "./app-opening-store";
import { workpassClientId } from "../auth/workpass";
import { sessionSatisfiesRequireMfa, type MfaCheckedSession } from "../mfa/second-factor";
import { isBrowserNavigation } from "../pages/sign-in";
import { fingerprintBlocksSignIn } from "../security/fingerprint";
import { sealString } from "../crypto/sealed";
import { consumeBudget, requestClientIp } from "../security/rate-budget";
import { normalizeCidr, parseIp } from "../security/cidr";
import { answeredWithAuthenticator } from "../security/risk-auth-middleware";

export const OPENING_PATH = "/api/security/app-openings";
export const openingHeaders = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" };
export type OpeningSession = MfaCheckedSession & { session: { token: string }; user: { id: string; email?: string; role?: unknown } };
export type OpeningPolicy = Pick<AppAccessPolicy, "requireMfa" | "mfaMethods" | "mfaMaxAgeSeconds">;
export type GrantMfaProof = { method?: string | null; verifiedAt?: number | null; openingMethod?: string | null };

export async function loadOpeningPolicy(env: Env, subject: string): Promise<OpeningPolicy | null> {
  if (subject.startsWith("gateway:")) {
    const app = await env.DB.prepare("SELECT require_mfa, mfa_max_age_seconds, mfa_methods FROM access_gateway_apps WHERE slug = ? AND enabled = 1")
      .bind(subject.slice("gateway:".length)).first<{ require_mfa: number; mfa_max_age_seconds: number | null; mfa_methods: string }>();
    return app ? { requireMfa: app.require_mfa === 1, mfaMaxAgeSeconds: app.mfa_max_age_seconds, mfaMethods: app.mfa_methods.split(",").filter(Boolean) } : null;
  }
  const policy = await loadAppAccessPolicy(env, subject);
  if (policy?.mfaMaxAgeSeconds != null && subject.startsWith("oidc:") && subject === `oidc:${await workpassClientId(env)}`) {
    return { ...policy, mfaMaxAgeSeconds: null };
  }
  return policy;
}

type Delivery = "navigate" | "oauth" | "json" | "gateway";
export type AppOpening = {
  id: string;
  session_token: string;
  user_id: string;
  subject: string;
  destination: string;
  method: string;
  content_type: string | null;
  body: string | null;
  body_sealed: number;
  delivery: Delivery;
  state: "pending" | "awaiting_location" | "checking" | "checked" | "denied" | "consumed" | "consent" | "signin" | "gateway_handoff" | "gateway_active";
  reasons: string;
  verified_method: string | null;
  expires_at: number;
};

const continuations = new WeakMap<Request, Pick<AppOpening, "subject" | "session_token" | "user_id" | "verified_method">>();

export function attachAppOpening(request: Request, opening: AppOpening): void {
  continuations.set(request, opening);
}

export function isAppOpeningResume(request: Request): boolean {
  return continuations.has(request);
}

/** For a passage that no longer meets the app's rule, so the same request can start a new opening. */
export function detachAppOpening(request: Request): void {
  continuations.delete(request);
}

function resumedOpening(request: Request | null | undefined, session: MfaCheckedSession, subject: string) {
  const opening = request && continuations.get(request);
  return opening?.subject === subject && opening.session_token === session.session?.token && opening.user_id === session.user.id ? opening : null;
}

export function openingMfaMethod(request: Request | null | undefined, session: MfaCheckedSession, subject: string): string | null {
  return resumedOpening(request, session, subject)?.verified_method ?? null;
}

export function acceptsAppMfaMethod(policy: OpeningPolicy, method: string): boolean {
  return !policy.mfaMethods?.length || policy.mfaMethods.includes(method);
}

export async function sessionSatisfiesAppMfa(
  env: Env, session: MfaCheckedSession, subject: string, policy: OpeningPolicy,
  request?: Request | null, grantProof?: GrantMfaProof,
): Promise<boolean> {
  if (!policy.requireMfa) return true;
  const methods = policy.mfaMethods ?? [];
  const age = policy.mfaMaxAgeSeconds ?? null;
  const now = Date.now();
  if (grantProof?.method && acceptsAppMfaMethod(policy, grantProof.method)) {
    if (age === 0) return true;
    if (grantProof.verifiedAt != null && grantProof.verifiedAt <= now && (age === null || grantProof.verifiedAt > now - age * 1000)) return true;
  }
  if (age === null) return sessionSatisfiesRequireMfa(env, session, methods);
  if (age === 0) {
    const method = openingMfaMethod(request, session, subject) ?? grantProof?.openingMethod;
    return !!method && acceptsAppMfaMethod(policy, method);
  }
  const token = session.session?.token;
  if (typeof token !== "string" || !token) return false;
  const proofs = await env.DB.prepare(`SELECT method FROM session_mfa_method_proofs
    WHERE session_token = ? AND user_id = ? AND verified_at > ? AND verified_at <= ?`)
    .bind(token, session.user.id, now - age * 1000, now).all<{ method: string }>();
  return proofs.results.some(({ method }) => acceptsAppMfaMethod(policy, method));
}

export function browserOpening(request: Request): boolean {
  return request.headers.has("sec-fetch-mode") || request.headers.has("sec-fetch-site") || isBrowserNavigation(request);
}

const LOCATION_FIXES = ["no_signal", "needs_browser", "no_places"];
const POSTURE_FIXES = ["device_not_managed", "disk_not_encrypted", "edr_unhealthy", "os_family_not_allowed", "missing_or_expired_report"];
const UNCHECKED_REASONS = new Set([
  "missing_event", "invalid_event", "replayed_event", "open_id_missing", "open_id_invalid",
  "geo_position_unavailable", "low_identification_confidence", "provider_unavailable", "lookup_rate_limited",
]);

export function openingError(error: string, status: number, reasons: readonly string[] = [], message?: string): Response {
  let fix: string | undefined;
  if (error === "location_denied") fix = LOCATION_FIXES.find((reason) => reasons.includes(reason));
  if (error === "device_posture_denied") fix = POSTURE_FIXES.find((reason) => reasons.includes(reason));
  if (error === "device_risk_denied" && reasons.length > 0 && reasons.every((reason) => UNCHECKED_REASONS.has(reason))) fix = "unchecked";
  return Response.json({ state: "denied", error, fix, message }, { status, headers: openingHeaders });
}

export function samlHandoffCookie(id: string): string {
  return `workpass_saml_${id}`;
}

export const GATEWAY_OPENING_COOKIE = "workpass_gateway_opening";
const MAX_SAML_SIGNIN_POST_BYTES = 16 * 1024;
// Browsers keep at least 4096 bytes of name and value per cookie; the longest name here is 52 characters.
const SAML_HANDOFF_CHUNK = 3800;
const MAX_SAML_HANDOFF_CHUNKS = 6;
const MAX_SESSION_OPENINGS = 32;

/** Gateway content must keep its original address, including its base for relative resources. */
export async function acceptGatewayOpening(env: Env, request: Request, session: OpeningSession, subject: string, id: string, sessionExpiresAt: number): Promise<boolean> {
  const url = new URL(request.url);
  const now = Date.now();
  if (!(sessionExpiresAt > now)) return false;
  const own = [id, session.session.token, session.user.id, subject, now] as const;
  const identity = "id = ? AND session_token = ? AND user_id = ? AND subject = ? AND expires_at > ?";
  const mode = request.headers.get("sec-fetch-mode");
  const navigate = mode === "navigate" || (!mode && isBrowserNavigation(request));
  const sameOrigin = request.headers.get("sec-fetch-site") === "same-origin";
  let row = !navigate || sameOrigin
    ? await env.DB.prepare(`SELECT * FROM app_openings WHERE ${identity} AND state = 'gateway_active'`).bind(...own).first<AppOpening>() : null;
  if (!row && navigate && request.method === "GET") {
    const cap = (await sessionAbsoluteDeadline(env, session.session.token)).getTime();
    if (!(cap > now)) return false;
    row = await env.DB.prepare(`UPDATE app_openings SET state = 'gateway_active', expires_at = ? WHERE ${identity}
      AND destination = ? AND state = 'gateway_handoff' RETURNING *`)
      .bind(cap, ...own, `${url.pathname}${url.search}`).first<AppOpening>();
  }
  if (!row) return false;
  attachAppOpening(request, row);
  return true;
}

/** A cross-site SAML POST can arrive without the SameSite session cookie. */
export async function holdSamlSignIn(env: Env, request: Request, subject: string, body: string | null): Promise<Response> {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const url = new URL(request.url);
  if (url.origin !== origin || url.pathname !== "/saml/sso" || url.search.length > 32_768) return openingError("invalid_request", 400);
  let destination = `${url.pathname}${url.search}`;
  let contentType: string | null = null;
  if (body !== null) {
    if (new TextEncoder().encode(body).length > MAX_SAML_SIGNIN_POST_BYTES) return openingError("invalid_request", 400);
    const form = new URLSearchParams(body);
    const fields = new URLSearchParams();
    for (const name of ["SAMLRequest", "RelayState"]) {
      const value = form.get(name);
      if (value !== null) fields.set(name, value);
    }
    body = fields.toString();
    if (body.length > MAX_SAML_SIGNIN_POST_BYTES) return openingError("invalid_request", 400);
    destination = url.pathname;
    contentType = "application/x-www-form-urlencoded";
  }
  const ip = requestClientIp(request);
  const network = normalizeCidr(parseIp(ip)?.version === 6 ? `${ip}/64` : ip) ?? "unknown";
  const budget = await consumeBudget(env, `saml_signin_handoff:${network}`, 30, 60_000);
  if (!budget) return openingError("verification_unavailable", 503);
  if (!budget.allowed) return tooManyHandoffs(budget.retryAfter);
  // Nothing is stored for a signed-out browser: the trimmed request travels sealed in its own cookies.
  const id = crypto.randomUUID();
  const handoff: SamlHandoff = { subject, destination, method: request.method, contentType, body, expiresAt: Date.now() + OPENING_TTL_MS };
  const sealed = await sealSamlHandoff(env, id, handoff);
  const chunks = Array.from({ length: Math.ceil(sealed.length / SAML_HANDOFF_CHUNK) }, (_, index) =>
    sealed.slice(index * SAML_HANDOFF_CHUNK, (index + 1) * SAML_HANDOFF_CHUNK));
  if (chunks.length > MAX_SAML_HANDOFF_CHUNKS) return openingError("invalid_request", 400);
  const path = `${OPENING_PATH}/${id}/signin`;
  const headers = new Headers({ ...openingHeaders, Location: `/auth/login?${new URLSearchParams({ redirect: path })}` });
  chunks.forEach((chunk, index) => headers.append("Set-Cookie", handoffCookie(origin, path, `${samlHandoffCookie(id)}_${index}`, chunk, OPENING_TTL_MS / 1000)));
  return new Response(null, { status: 303, headers });
}

type SamlHandoff = { subject: string; destination: string; method: string; contentType: string | null; body: string | null; expiresAt: number };

function handoffCookie(origin: string, path: string, name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=${path}; Max-Age=${maxAge}; SameSite=Lax; HttpOnly${origin.startsWith("https:") ? "; Secure" : ""}`;
}

async function samlHandoffKey(env: Env, usage: KeyUsage): Promise<CryptoKey> {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is required for SAML sign-in handoffs");
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.AUTH_SECRET), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("workpass:saml-signin-handoff:v1") },
    material, { name: "AES-GCM", length: 256 }, false, [usage]);
}

async function transform(bytes: Uint8Array, stream: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  return new Uint8Array(await new Response(new Blob([bytes as BlobPart]).stream().pipeThrough(stream)).arrayBuffer());
}

const base64Url = (bytes: Uint8Array) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromBase64Url = (text: string) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));

async function sealSamlHandoff(env: Env, id: string, handoff: SamlHandoff): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const plain = await transform(new TextEncoder().encode(JSON.stringify(handoff)), new CompressionStream("deflate"));
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(`saml-signin:${id}`) },
    await samlHandoffKey(env, "encrypt"), plain as BufferSource);
  return `h1.${base64Url(nonce)}.${base64Url(new Uint8Array(sealed))}`;
}

async function openSamlHandoff(env: Env, id: string, sealed: string): Promise<SamlHandoff | null> {
  const [version, nonce, ciphertext, extra] = sealed.split(".");
  if (version !== "h1" || !nonce || nonce.length !== 16 || !ciphertext || extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(nonce + ciphertext)) return null;
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64Url(nonce) as BufferSource, additionalData: new TextEncoder().encode(`saml-signin:${id}`) },
      await samlHandoffKey(env, "decrypt"), fromBase64Url(ciphertext) as BufferSource);
    return JSON.parse(new TextDecoder().decode(await transform(new Uint8Array(plain), new DecompressionStream("deflate")))) as SamlHandoff;
  } catch {
    return null;
  }
}

/**
 * Reads the sealed handoff cookies of one SAML sign-in and spends it once for the signed-in session.
 * Returns the cookies to clear and, when the handoff is genuine, unexpired and unused, the request to replay.
 */
export async function takeSamlSignIn(
  env: Env, id: string, cookies: Record<string, string>, session: { token: string; userId: string },
): Promise<{ opening: AppOpening | null; clear: string[] }> {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const path = `${OPENING_PATH}/${id}/signin`;
  const names: string[] = [];
  for (let index = 0; index < MAX_SAML_HANDOFF_CHUNKS && cookies[`${samlHandoffCookie(id)}_${index}`] !== undefined; index += 1) {
    names.push(`${samlHandoffCookie(id)}_${index}`);
  }
  const legacy = cookies[samlHandoffCookie(id)];
  const clear = [...names, ...(legacy === undefined ? [] : [samlHandoffCookie(id)])].map((name) => handoffCookie(origin, path, name, "", 0));
  const now = Date.now();
  if (!names.length) {
    // Handoffs stored by the previous release during a rollout.
    const opening = legacy && openingId.test(legacy) ? await env.DB.prepare(`DELETE FROM app_openings WHERE id = ? AND session_token = ?
      AND expires_at > ? AND state = 'signin' RETURNING *`).bind(id, legacy, now).first<AppOpening>() : null;
    return { opening, clear };
  }
  const handoff = await openSamlHandoff(env, id, names.map((name) => cookies[name]).join(""));
  if (!handoff || typeof handoff.subject !== "string" || typeof handoff.destination !== "string" || !(handoff.expiresAt > now) ||
      handoff.expiresAt > now + OPENING_TTL_MS || (handoff.method !== "GET" && handoff.method !== "POST")) return { opening: null, clear };
  const used = await env.DB.prepare(`INSERT INTO app_openings (id, session_token, user_id, subject, destination, method, delivery, state, expires_at)
    VALUES (?, ?, ?, ?, '', ?, 'navigate', 'consumed', ?) ON CONFLICT(id) DO NOTHING`)
    .bind(id, session.token, session.userId, handoff.subject, handoff.method, handoff.expiresAt).run();
  if (used.meta.changes !== 1) return { opening: null, clear };
  return { opening: {
    id, session_token: session.token, user_id: session.userId, subject: handoff.subject, destination: handoff.destination,
    method: handoff.method, content_type: handoff.contentType, body: handoff.body, body_sealed: 0, delivery: "navigate",
    state: "consumed", reasons: "[]", verified_method: null, expires_at: handoff.expiresAt,
  }, clear };
}

function tooManyHandoffs(retryAfter?: number): Response {
  const response = openingError("too_many_openings", 429);
  if (retryAfter) response.headers.set("Retry-After", String(retryAfter));
  return response;
}

export async function gateAppOpening(
  env: Env, request: Request, session: OpeningSession, subject: string,
  options: { passive?: boolean; body?: string; delivery?: Delivery; required?: boolean; sensitive?: boolean } = {},
): Promise<Response | null> {
  if (resumedOpening(request, session, subject)) return null;
  if (isAppOpeningResume(request)) return openingError("opening_mismatch", 403);
  if (options.passive) return fingerprintBlocksSignIn(env) && !await answeredWithAuthenticator(env, session)
    ? openingError("interaction_required", 403) : null;
  if (!options.required && !fingerprintBlocksSignIn(env) && !browserOpening(request)) return null;
  const incoming = new URL(request.url);
  const dest = `${incoming.pathname}${incoming.search}`;
  if (incoming.origin !== new URL(env.AUTH_BASE_URL).origin || dest.startsWith("//") || dest.length > 32_768 ||
      (request.method !== "GET" && request.method !== "POST")) return openingError("invalid_request", 400);
  const body = request.method === "POST" ? options.body ?? await request.clone().text() : null;
  if (body !== null && new TextEncoder().encode(body).length > 96_000) return openingError("invalid_request", 400);
  const id = crypto.randomUUID();
  const sealed = options.sensitive === true && body !== null;
  const storedBody = sealed ? await sealString(env, body, `app-opening:${id}`) : body;
  const delivery = options.delivery ?? "navigate";
  const now = Date.now();
  const available = `SELECT COUNT(*) FROM app_openings WHERE session_token = ? AND expires_at > ?
    AND state IN ('pending', 'awaiting_location', 'checking', 'checked', 'consent', 'gateway_handoff')`;
  const [, inserted] = await env.DB.batch([
    env.DB.prepare(`DELETE FROM app_openings WHERE id = (
      SELECT id FROM app_openings WHERE session_token = ? AND expires_at > ? AND state IN ('pending', 'awaiting_location')
      ORDER BY expires_at, rowid LIMIT 1) AND (${available}) >= ?`)
      .bind(session.session.token, now, session.session.token, now, MAX_SESSION_OPENINGS),
    env.DB.prepare(`INSERT INTO app_openings
      (id, session_token, user_id, subject, destination, method, content_type, body, body_sealed, delivery, expires_at)
      SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE (${available}) < ?`)
      .bind(id, session.session.token, session.user.id, subject, dest, request.method, request.headers.get("content-type"), storedBody,
        Number(sealed), delivery, now + OPENING_TTL_MS, session.session.token, now, MAX_SESSION_OPENINGS),
  ]);
  if (inserted?.meta.changes !== 1) return openingError("too_many_openings", 429);
  const verificationUrl = `/verify-device?opening=${id}`;
  if (delivery === "navigate" || delivery === "gateway" || isBrowserNavigation(request) || request.headers.get("sec-fetch-mode") === "navigate") {
    return new Response(null, { status: 303, headers: { ...openingHeaders, Location: verificationUrl } });
  }
  return Response.json({ error: "device_verification_required", state: "device_required", verificationUrl, openingId: id },
    { status: 428, headers: openingHeaders });
}

/** The signed OAuth consent query is itself a continuation of the checked opening. */
export async function consumeOpeningConsent(env: Env, request: Request, session: OpeningSession, subject: string, signature: string): Promise<void> {
  if (resumedOpening(request, session, subject)) return;
  const row = await env.DB.prepare(`UPDATE app_openings SET state = 'consumed'
    WHERE id = (SELECT id FROM app_openings WHERE destination = ? AND state = 'consent' AND subject = ?
      AND session_token = ? AND user_id = ? AND expires_at > ? ORDER BY expires_at LIMIT 1)
    RETURNING subject, session_token, user_id, verified_method`)
    .bind(signature, subject, session.session.token, session.user.id, Date.now()).first<AppOpening>();
  if (row) attachAppOpening(request, row);
}
