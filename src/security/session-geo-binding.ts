import type { Env } from "../env";
import { edgeClientIp } from "./cidr";
import type { AuthInstance } from "../auth/config";
import { insertAuditEvent } from "../audit/store";
import { hashSessionToken } from "../users/login-history";
import { digestVisitorId } from "./fingerprint";
import { consumeBudget } from "./rate-budget";
import { revokeTrustedDevice, revokeTrustedDeviceByDigest } from "./trusted-device-store";
import { liveSessionAt } from "./session-policy";

/**
 * Session network/GeoIP binding — the session-side half of authentik's
 * GeoIP model (docs.goauthentik.io/security/security-hardening). Login-time
 * geo checks alone never catch a session cookie that is hijacked later; the
 * binding ties an issued session to the network/location it was created in
 * and terminates it (with a logout-style audit event) when it is used from
 * outside that envelope.
 *
 * Binding data comes from Cloudflare edge context (`request.cf`, derived from
 * the client IP by the edge, not from any client-supplied header):
 * - network digest: HMAC of the client IP (no raw IP is stored),
 * - ASN digest: HMAC of the autonomous-system number,
 * - country code, city digest (city equality only; the raw string is not stored).
 *
 * Strictness levels follow authentik's choices, adapted to available data:
 * - network: off / asn / asn_and_ip — the exact-IP tier is redundant here
 *   because our only network identity is the IP, so the two upper tiers differ
 *   from `asn_and_ip` only in authentik's own DB, which adds prefixes.
 * - geoip: off / country / country_and_city.
 *
 * Documented deviations from authentik:
 * - A missing binding row (session predating the feature, or binding data
 *   unavailable at creation) is allowed, not terminated: we cannot reconstruct
 *   the envelope retroactively and a blanket kill would log out everyone at
 *   rollout. New sessions always bind when data exists.
 * - Missing location data at enforcement time on a bound session is treated
 *   as a violation in `enforce` (authentik-parallel fail-closed behavior).
 */

export type SessionBindingMode = "disabled" | "observe" | "enforce";
export type NetworkBindingLevel = "off" | "asn" | "asn_and_ip";
export type GeoIpBindingLevel = "off" | "country" | "country_and_city";

export function sessionBindingMode(env: Env): SessionBindingMode {
  const mode = env.SESSION_BINDING_MODE ?? "disabled";
  if (mode !== "disabled" && mode !== "observe" && mode !== "enforce") {
    throw new Error("SESSION_BINDING_MODE must be disabled, observe, or enforce");
  }
  return mode;
}

export function networkBindingLevel(env: Env): NetworkBindingLevel {
  const level = env.SESSION_BINDING_NETWORK ?? "off";
  if (level !== "off" && level !== "asn" && level !== "asn_and_ip") {
    throw new Error("SESSION_BINDING_NETWORK must be off, asn, or asn_and_ip");
  }
  return level;
}

export function geoIpBindingLevel(env: Env): GeoIpBindingLevel {
  const level = env.SESSION_BINDING_GEOIP ?? "off";
  if (level !== "off" && level !== "country" && level !== "country_and_city") {
    throw new Error("SESSION_BINDING_GEOIP must be off, country, or country_and_city");
  }
  return level;
}

export function validateSessionBindingConfig(env: Env): void {
  sessionBindingMode(env);
  networkBindingLevel(env);
  geoIpBindingLevel(env);
}

/** Paths where a bound session is actively used on an interactive surface. */
const enforcedPaths = new Set([
  "/api/auth/get-session",
  "/api/auth/oauth2/authorize",
  "/api/auth/oauth2/consent",
  "/api/auth/oauth2/continue",
  "/api/auth/oauth2/device/authorize",
  "/api/device/flow/verify",
  "/api/device/flow/approve",
  "/api/device/flow/deny",
  "/api/ciba/pending",
  "/api/ciba/decide",
  "/api/oauth1/authorize",
  "/api/oauth1/authorize/approve",
  "/api/swa/grants",
  "/api/swa/exchange",
  "/api/pam/targets",
  "/api/pam/ssh/certificates",
  "/api/pam/rdp/tickets",
]);

export function isSessionBindingEnforcedPath(path: string): boolean {
  return enforcedPaths.has(path) || /^\/oauth2\/(?!v1\/)[^/]+\/authorize$/.test(path) || path === "/saml/sso" || path.startsWith("/saml/login/") ||
    path.startsWith("/api/swa/launch/") ||
    path === "/wsfed/signin" || path.startsWith("/api/admin/") ||
    path.startsWith("/api/me/") || path.startsWith("/api/security/") ||
    path.startsWith("/api/mfa/push/") || path.startsWith("/api/swa/vault/") ||
    (path.startsWith("/api/iga/") && path !== "/api/iga/chatops/callback") ||
    path.startsWith("/api/gateway/");
}

/** One session's drift is recorded once in this time while nothing is enforced. */
const DRIFT_RECORD_MS = 24 * 60 * 60 * 1000;

interface BindingObservation {
  ip: string | null;
  asn: number | null;
  country: string | null;
  city: string | null;
}

/** Edge-derived client data. */
function observeClient(request: Request | null): BindingObservation {
  if (!request) {
    return { ip: null, asn: null, country: null, city: null };
  }
  const cf = (request as unknown as { cf?: unknown }).cf;
  let asn: number | null = null;
  let country: string | null = null;
  let city: string | null = null;
  if (cf && typeof cf === "object") {
    const cfRecord = cf as Record<string, unknown>;
    if (typeof cfRecord.asn === "number" && Number.isSafeInteger(cfRecord.asn)) {
      asn = cfRecord.asn;
    }
    if (typeof cfRecord.country === "string" && /^[A-Z]{2}$/.test(cfRecord.country)) {
      country = cfRecord.country;
    }
    if (typeof cfRecord.city === "string" && cfRecord.city.length > 0 && cfRecord.city.length <= 128) {
      city = cfRecord.city;
    }
  }
  return { ip: edgeClientIp(request.headers), asn, country, city };
}

interface BindingRow {
  session_token: string;
  network_digest: string | null;
  asn_digest: string | null;
  country_code: string | null;
  city_digest: string | null;
  network_level: NetworkBindingLevel;
  geoip_level: GeoIpBindingLevel;
}

/**
 * Persist the network/geo envelope for a freshly created session. Best-effort
 * bookkeeping: a failure never blocks sign-in, and no binding row is written
 * when mode is disabled or edge data is unavailable (the session then runs
 * unbound until re-login in an environment with data).
 */
export async function bindSessionNetwork(input: {
  env: Env;
  sessionToken: string;
  userId: string;
  request: Request | null;
  visitorDigest?: string | null;
}): Promise<boolean> {
  const mode = sessionBindingMode(input.env);
  const networkLevel = networkBindingLevel(input.env);
  const geoIpLevel = geoIpBindingLevel(input.env);
  if (mode === "disabled" || (networkLevel === "off" && geoIpLevel === "off")) {
    return false;
  }
  if (
    !input.sessionToken ||
    typeof input.sessionToken !== "string" ||
    input.sessionToken.length === 0 ||
    input.sessionToken.length > 512
  ) {
    return false;
  }
  const client = observeClient(input.request);
  const hasNetworkData = client.ip !== null || client.asn !== null;
  const hasGeoData = client.country !== null;
  // Store an envelope only when the data for at least one configured level is
  // complete; a partial envelope would turn every later check into a violation.
  if (!(networkLevel !== "off" && hasNetworkData) && !(geoIpLevel !== "off" && hasGeoData)) {
    return false;
  }

  const row: BindingRow = {
    session_token: input.sessionToken,
    network_digest: await digestVisitorId(input.env, `network:${client.ip ?? ""}`),
    asn_digest: await digestVisitorId(input.env, `asn:${client.asn ?? ""}`),
    country_code: client.country,
    city_digest: await digestVisitorId(input.env, `city:${client.city ?? ""}`),
    network_level: networkLevel,
    geoip_level: geoIpLevel,
  };
  const values = [
    row.session_token,
    input.userId,
    row.network_digest,
    row.asn_digest,
    row.country_code,
    row.city_digest,
    row.network_level,
    row.geoip_level,
    new Date().toISOString(),
  ];
  try {
    try {
      // The session creation hook can capture the envelope before a digest is available.
      await input.env.DB.prepare(
        `INSERT INTO session_network_bindings
          (session_token, user_id, network_digest, asn_digest, country_code, city_digest, network_level, geoip_level, bound_at, visitor_digest)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_token) DO UPDATE SET visitor_digest = excluded.visitor_digest
         WHERE session_network_bindings.user_id = excluded.user_id
           AND session_network_bindings.visitor_digest IS NULL AND excluded.visitor_digest IS NOT NULL`,
      ).bind(...values, input.visitorDigest ?? null).run();
    } catch (error) {
      if (!(error instanceof Error) || !error.message.includes("no column named visitor_digest")) throw error;
      await input.env.DB.prepare(
        `INSERT INTO session_network_bindings
          (session_token, user_id, network_digest, asn_digest, country_code, city_digest, network_level, geoip_level, bound_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(session_token) DO NOTHING`,
      ).bind(...values).run();
    }
    return true;
  } catch (error) {
    console.warn("Session network binding could not be recorded", {
      name: error instanceof Error ? error.name : "UnknownError",
    });
    return false;
  }
}

export type BindingVerdict =
  | { action: "allow" }
  | { action: "observe"; reason: "network_moved" | "location_moved" }
  | { action: "terminate"; reason: "network_moved" | "location_moved" };

export async function enforceSessionNetworkBinding(input: {
  request: Request;
  env: Env;
  sessionToken: string | null;
  userId: string | null;
  path: string;
}): Promise<Response | null> {
  const { env, sessionToken, userId } = input;
  const mode = sessionBindingMode(env);
  if (mode === "disabled" || !isSessionBindingEnforcedPath(input.path)) return null;

  const verdict = await evaluateSessionBinding({
    env,
    request: input.request,
    sessionToken,
    userId,
    mode,
  });
  if (verdict.action === "allow") return null;

  // While it only watches, the session goes on, so every request from the new place would be written down.
  if (verdict.action === "observe" && sessionToken) {
    const seen = await consumeBudget(env, `session_drift:${await hashSessionToken(sessionToken)}:${verdict.reason}`, 1, DRIFT_RECORD_MS);
    if (seen && !seen.allowed) return null;
  }

  try {
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: userId,
      target_user_id: userId,
      event_type: mode === "enforce"
        ? "authentication.session.location_violation"
        : "authentication.session.location_drift.observe",
      outcome: "success",
      request_path: input.path,
    });
  } catch {
    // The verdict below applies even if this audit row cannot be written;
    // session termination itself is the durable protection.
  }
  if (verdict.action === "observe" || !sessionToken || !userId) return null;

  // A certificate or an external IdP can use an existing trust without a
  // Fingerprint event at this sign-in. The lifetime link identifies it directly.
  const trust = await env.DB.prepare('SELECT coalesce(lifetimeTrustDeviceId, trustedDeviceId) AS trustedDeviceId FROM "session" WHERE token = ? AND userId = ?')
    .bind(sessionToken, userId).first<{ trustedDeviceId: string | null }>().catch(() => null);
  const linked = trust?.trustedDeviceId;
  let revokedId = linked && await revokeTrustedDevice(env, userId, linked).catch(() => false) ? linked : null;
  if (!revokedId) {
    const visitorDigest = await bindingVisitorDigest(env, sessionToken, userId);
    if (visitorDigest) revokedId = await revokeTrustedDeviceByDigest(env, userId, visitorDigest).catch(() => null);
  }
  if (revokedId) {
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: userId,
      target_user_id: userId,
      event_type: "authentication.trusted_device.session_binding_revoke",
      outcome: "success",
      request_path: input.path,
      event_context: { deviceId: revokedId, reason: verdict.reason },
    }).catch(() => {});
  }

  await revokeBoundSession(env, sessionToken, userId);
  return Response.json(
    { error: "Session was terminated because the network or location changed" },
    { status: 401 },
  );
}

async function bindingVisitorDigest(env: Env, sessionToken: string, userId: string): Promise<string | null> {
  let visitorDigest: string | null = null;
  try {
    const row = await env.DB.prepare(
      "SELECT visitor_digest FROM session_network_bindings WHERE session_token = ? LIMIT 1",
    ).bind(sessionToken).first<{ visitor_digest: string | null }>();
    visitorDigest = row?.visitor_digest ?? null;
  } catch {
    // Older binding schemas can still link a device through login history.
  }
  if (!visitorDigest) {
    try {
      const sessionTokenHash = await hashSessionToken(sessionToken);
      const row = await env.DB.prepare(
        `SELECT visitor_digest FROM login_history
         WHERE user_id = ? AND session_token_hash = ? AND visitor_digest IS NOT NULL
         ORDER BY occurred_at DESC LIMIT 1`,
      ).bind(userId, sessionTokenHash).first<{ visitor_digest: string }>();
      visitorDigest = row?.visitor_digest ?? null;
    } catch {
      // Session termination also applies when the login history is unavailable.
    }
  }
  return visitorDigest;
}

/** Atomically revoke a session and its token-bound application state. */
export async function revokeBoundSession(env: Env, token: string, userId: string): Promise<void> {
  await env.DB.batch([
    ...["session_mfa_proofs", "session_step_up_requirements", "session_network_bindings", "account_session_contexts",
      "session_first_factors", "mfa_enroll_gates", "mfa_gate_transcripts"]
      .map((table) => env.DB.prepare(`DELETE FROM ${table} WHERE session_token = ? AND user_id = ?`).bind(token, userId)),
    env.DB.prepare('DELETE FROM "session" WHERE token = ? AND "userId" = ?').bind(token, userId),
  ]);
  await env.DB.prepare("DELETE FROM session_adaptive_mfa_exemptions WHERE session_token = ? AND user_id = ?")
    .bind(token, userId).run().catch(() => undefined);
}

async function evaluateSessionBinding(input: {
  request: Request;
  env: Env;
  sessionToken: string | null;
  userId: string | null;
  mode: "observe" | "enforce";
}): Promise<BindingVerdict> {
  const env = input.env;
  if (!input.sessionToken || !input.userId) return { action: "allow" };

  const row = await env.DB.prepare(
    `SELECT session_token, network_digest, asn_digest, country_code, city_digest, network_level, geoip_level
     FROM session_network_bindings WHERE session_token = ? LIMIT 1`,
  )
    .bind(input.sessionToken)
    .first<BindingRow>();
  // Missing envelope: session predates the feature or was created without edge
  // data. Allowed (documented deviation); new sessions bind themselves.
  if (!row) return { action: "allow" };

  const client = observeClient(input.request);
  let movedNetwork: boolean | null = null;
  let movedLocation: boolean | null = null;

  if (row.network_level !== "off") {
    // A stored level with no captured data cannot be compared at all; skip
    // instead of terminating (the envelope was never complete for that level).
    if (row.asn_digest !== null && (row.network_level === "asn" || row.network_level === "asn_and_ip")) {
      movedNetwork = false;
      const asnDigest = await digestVisitorId(env, `asn:${client.asn ?? ""}`);
      if (!client.asn || row.asn_digest !== asnDigest) movedNetwork = true;
      if (row.network_level === "asn_and_ip" && row.network_digest !== null) {
        const networkDigest = await digestVisitorId(env, `network:${client.ip ?? ""}`);
        if (!client.ip || row.network_digest !== networkDigest) movedNetwork = true;
      }
    }
  }

  if (row.geoip_level !== "off" && row.country_code !== null) {
    movedLocation = false;
    if (!client.country) {
      // Location data is missing at enforcement time on a session that WAS
      // bound with location data: authentik treats lookup failure as a
      // binding violation, and so do we in enforce mode.
      movedLocation = true;
    } else {
      if (client.country !== row.country_code) movedLocation = true;
      // City granularity only when the edge reports a city for this request;
      // an unavailable city keeps the decision at country level.
      if (row.geoip_level === "country_and_city" && client.city) {
        const cityDigest = await digestVisitorId(env, `city:${client.city}`);
        if (row.city_digest !== cityDigest) movedLocation = true;
      }
    }
  }

  const networkViolation = movedNetwork === true;
  const locationViolation = movedLocation === true;
  if (!networkViolation && !locationViolation) return { action: "allow" };
  const reason = networkViolation ? "network_moved" : "location_moved";
  return input.mode === "enforce" ? { action: "terminate", reason } : { action: "observe", reason };
}

/** Remove envelope rows for ended sessions and old bindings. */
export async function cleanupSessionNetworkBindings(env: Env, now: Date): Promise<void> {
  const keepSince = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000).toISOString();
  await env.DB.prepare(`DELETE FROM session_network_bindings WHERE bound_at < ?1 AND NOT EXISTS (
    SELECT 1 FROM "session" s WHERE s.token = session_network_bindings.session_token
    AND s.userId = session_network_bindings.user_id AND ${liveSessionAt})`)
    .bind(keepSince, now.toISOString(), now.getTime())
    .run();
}

/** Extract the Better Auth session token from request cookies. */
export function sessionTokenFromRequest(request: Request): string | null {
  const header = request.headers.get("cookie");  if (!header) return null;
  for (const pair of header.split(";")) {
    const separator = pair.indexOf("=");
    if (separator < 0) continue;
    const name = pair.slice(0, separator).trim();
    if (!name.endsWith("session_token")) continue;
    const rawValue = pair.slice(separator + 1).trim();
    let decodedValue: string;
    try {
      decodedValue = decodeURIComponent(rawValue);
    } catch {
      decodedValue = rawValue;
    }
    const token = decodedValue.split(".", 1)[0];
    if (token) return token;
  }
  return null;
}

// The auth audit wrapper and the protocol handler can both reach the same request.
const bindingChecks = new WeakMap<Request, {
  env: Env;
  token: string;
  userId: string;
  response: Promise<Response | null>;
}>();

function bindingUnavailable(mode: SessionBindingMode): Response | null {
  return mode === "enforce" ? Response.json({ error: "Session binding verification is unavailable" }, { status: 503 }) : null;
}

/** Check an already authenticated session at an interactive protocol boundary. */
export async function enforceAuthenticatedSessionGeoBinding(
  env: Env,
  request: Request,
  session: { user: { id: string }; session?: { token?: unknown } | null },
): Promise<Response | null> {
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  const mode = sessionBindingMode(env);
  if (mode === "disabled" || !isSessionBindingEnforcedPath(path)) return null;
  const token = session.session?.token;
  if (typeof token !== "string" || !token) return bindingUnavailable(mode);
  const userId = session.user.id;
  const existing = bindingChecks.get(request);
  if (existing?.env === env && existing.token === token && existing.userId === userId) return existing.response;
  const response = enforceSessionNetworkBinding({ request, env, sessionToken: token, userId, path }).catch(() => bindingUnavailable(mode));
  bindingChecks.set(request, { env, token, userId, response });
  return response;
}

/** Resolve the acting session for auth middleware and check its network/location envelope. */
export async function enforceSessionGeoBinding(input: {
  request: Request;
  env: Env;
  auth: AuthInstance;
}): Promise<Response | null> {
  let path: string;
  try {
    path = new URL(input.request.url).pathname.replace(/\/+$/, "");
  } catch {
    return null;
  }
  let mode: SessionBindingMode;
  try {
    mode = sessionBindingMode(input.env);
  } catch {
    return null;
  }
  if (mode === "disabled" || !isSessionBindingEnforcedPath(path)) return null;
  try {
    const session = await input.auth.api.getSession({ headers: input.request.headers });
    if (!session) return null;
    return await enforceAuthenticatedSessionGeoBinding(input.env, input.request, session);
  } catch {
    return bindingUnavailable(mode);
  }
}
