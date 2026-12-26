import { Hono } from "hono";
import type { Env } from "../env";
import { createAuth } from "../auth/config";
import { describeDevice } from "../users/device";
import { deviceLabel } from "../users/device-model";
import { auditStandaloneOperation } from "../audit/store";
import { revokeTrustedDevices } from "./trusted-device-store";
import { enforceAuthenticatedSessionGeoBinding } from "./session-geo-binding";
import { requireAdministrator, requireSameOrigin } from "./authorization";
import { getStepUpChallenge, sessionChallengeBlocks } from "./step-up";
import { hashSessionToken } from "../users/login-history";
import { deviceRef, owesFactor, signedBrowserDigest } from "./browser-device";
import { opaqueLoginCookies } from "../auth/login-session";
import { SESSION_APP_PATH, SESSION_USE_PATH, type SessionApp, type SessionTrust, type SessionTrustAccepted } from "./session-trust-contract";
import { DAY_MS, sessionPolicy, trustedDeviceGrant } from "./session-policy";
import { useSession } from "./session-lifetime";
import { showsDeviceRisk } from "./pre-auth-network-gate";
import { keptSessionCheck, KEPT_FOR_MS } from "./device-check-history";
import { deviceTrustReasons, latestObservations } from "./device-trust";
import { notifySecurity } from "../users/notifications";
import { byAdmin, trustedDeviceAdded, trustedDevicesRemoved } from "../users/security-notices";
import { networksOfAddresses, type NetworkOwner } from "../users/network-owner";
import { WORKPASS_SLUG } from "../auth/workpass";
import { ENROLL_GATE_TTL_MS, enrollGateState, getSessionMfaProof, mayEnrollFactor } from "../mfa/second-factor";
import {
  consumeFingerprintLookupBudget,
  digestVisitorId,
  evaluateFingerprintRisk,
  fingerprintMode,
  verifyFingerprintEvent,
} from "./fingerprint";

export const trustedDeviceRoutes = new Hono<{ Bindings: Env }>();

const SESSION_APP_WINDOW_MS = 10 * 60 * 1000;

trustedDeviceRoutes.post(SESSION_USE_PATH.slice("/api/security".length), async (c) => {
  c.header("Cache-Control", "no-store");
  const originFailure = requireSameOrigin(c);
  if (originFailure) return originFailure;
  const acting = await createAuth(c.env).api.getSession({ headers: c.req.raw.headers });
  if (!acting) return c.json({ error: "Unauthorized" }, 401);
  return await useSession(c.env, c.req.raw, acting) ?? c.body(null, 204);
});

trustedDeviceRoutes.post("/session-app", async (c) => {
  c.header("Cache-Control", "no-store");
  const originFailure = requireSameOrigin(c);
  if (originFailure) return originFailure;
  const body = await c.req.json<unknown>().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).length) {
    return c.json({ error: "Invalid request" }, 400);
  }

  const { env } = c;
  const request = c.req.raw;
  const auth = createAuth(env);
  const acting = await auth.api.getSession({ headers: request.headers });
  if (!acting) return c.json({ error: "Unauthorized" }, 401);
  const { session, user } = acting;
  const unavailable = () => Response.json({ code: "not_offered" }, { status: 409 });
  if (session.impersonatedBy) return unavailable();
  const geoViolation = await enforceAuthenticatedSessionGeoBinding(env, request, acting);
  if (geoViolation) return geoViolation;
  const age = Date.now() - session.createdAt.getTime();
  if (age < 0 || age >= SESSION_APP_WINDOW_MS || await owesFactor(env, user.id, session.token, request)) return unavailable();

  const response = await auditStandaloneOperation(env, "authentication.session.app_lifetime", SESSION_APP_PATH, async () => {
    const now = new Date();
    const nowIso = now.toISOString();
    const freshAfter = new Date(now.getTime() - SESSION_APP_WINDOW_MS).toISOString();
    const eligible = `token = ?1 AND userId = ?2 AND impersonatedBy IS NULL AND lastUsedAt IS NOT NULL
      AND expiresAt > ?3 AND createdAt = ?4 AND createdAt > ?5
      AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ?1 AND satisfied_at IS NULL)`;
    const args = [session.token, user.id, nowIso, session.createdAt.toISOString(), freshAfter];
    const [, result] = await env.DB.batch<SessionApp>([
      env.DB.prepare(`UPDATE "session" SET appSession = 1 WHERE ${eligible} AND appSession IS NOT 1`).bind(...args),
      env.DB.prepare(`SELECT expiresAt FROM "session" WHERE ${eligible} AND appSession = 1`).bind(...args),
    ]);
    const updated = result.results[0];
    if (!updated) return { response: unavailable(), actorUserId: user.id };
    const authContext = await auth.$context;
    const cookies = await opaqueLoginCookies(env, { ...authContext, newSession: { session, user } }, request.headers);
    const response = Response.json(updated);
    for (const cookie of cookies.getSetCookie()) response.headers.append("Set-Cookie", cookie);
    return { response, actorUserId: user.id, targetUserId: user.id, eventContext: { expiresAt: updated.expiresAt } };
  });
  response.headers.set("Cache-Control", "no-store");
  return response;
});

trustedDeviceRoutes.on(["GET", "POST"], "/session-trust", async (c) => {
  c.header("Cache-Control", "no-store");
  const accept = c.req.method === "POST";
  if (accept) {
    const failure = requireSameOrigin(c);
    if (failure) return failure;
    const body = await c.req.json<{ trust?: unknown }>().catch(() => null);
    if (body?.trust !== true) return c.json({ error: "Invalid request" }, 400);
  }
  const { env } = c;
  const auth = createAuth(env);
  const acting = await auth.api.getSession({ headers: c.req.raw.headers });
  if (!acting) return c.json({ error: "Unauthorized" }, 401);
  const { session, user } = acting;
  const { trustedDays, trustedIdleDays } = sessionPolicy(env);
  const policy = { trustedDays, trustedIdleDays, expiresAt: session.expiresAt.toISOString() };
  const unavailable = (trusted = false) => accept ? c.json({ code: "not_offered" }, 409)
    : c.json({ offer: false, trusted, ...policy } satisfies SessionTrust);
  if (session.impersonatedBy) return unavailable();
  const geoViolation = await enforceAuthenticatedSessionGeoBinding(env, c.req.raw, acting);
  if (geoViolation) return geoViolation;
  const current = await env.DB.prepare(`SELECT s.browserDigest, t.id AS trustedDeviceId, s.trustedIdleMs, s.trustedAbsoluteExpiresAt FROM "session" s
    LEFT JOIN trusted_devices t ON t.id = coalesce(s.lifetimeTrustDeviceId, s.trustedDeviceId) AND t.user_id = s.userId AND t.revoked_at IS NULL AND t.expires_at > ?
    WHERE s.token = ? AND s.userId = ? AND s.impersonatedBy IS NULL`)
    .bind(new Date().toISOString(), session.token, user.id).first<{
      trustedDeviceId: string | null; browserDigest: string | null; trustedIdleMs: number | null; trustedAbsoluteExpiresAt: string | null;
    }>();
  if (!current) return unavailable();
  if (current.trustedIdleMs && current.trustedAbsoluteExpiresAt) {
    policy.trustedIdleDays = current.trustedIdleMs / DAY_MS;
    policy.trustedDays = (Date.parse(current.trustedAbsoluteExpiresAt) - session.createdAt.getTime()) / DAY_MS;
  }
  if (current.trustedDeviceId) return unavailable(true);
  if (!current.trustedAbsoluteExpiresAt || Date.now() - session.createdAt.getTime() >= KEPT_FOR_MS || fingerprintMode(env) === "disabled" ||
      await owesFactor(env, user.id, session.token, c.req.raw)) return unavailable();
  const kept = await keptSessionCheck(env, { sessionToken: session.token, userId: user.id, request: c.req.raw });
  if (!kept) return unavailable();
  if (kept.verdict === "deny" || showsDeviceRisk(kept.reasons)) return accept ? c.json({ code: "device_risk" }, 403) : unavailable();
  const browser = await signedBrowserDigest(env, user.id, c.req.raw);
  if (!browser || current.browserDigest !== browser) return unavailable();
  const existing = await env.DB.prepare(`SELECT id FROM trusted_devices WHERE user_id = ? AND (visitor_digest = ? OR browser_digest = ?)
    AND revoked_at IS NULL AND expires_at > ?`).bind(user.id, kept.visitorDigest, browser, new Date().toISOString()).first();
  if (existing) return unavailable();
  if (!accept) return c.json({ offer: true, trusted: false, ...policy } satisfies SessionTrust);

  return auditStandaloneOperation(env, "authentication.trusted_device.enroll", "/api/security/session-trust", async () => {
    const proof = await getSessionMfaProof(env, session.token, true);
    // Passkey sign-in itself writes a proof for application policies. It is a first factor here.
    const mfaVerified = (proof?.userId === user.id && proof.methods.some(method => method !== "passkey")) ||
      (await getStepUpChallenge(env, session.token, true)).satisfiedMethod === "risk_code";
    const now = new Date();
    const createdAt = now.toISOString();
    const freshAfter = new Date(now.getTime() - KEPT_FOR_MS).toISOString();
    const grant = trustedDeviceGrant(env, now);
    const id = crypto.randomUUID();
    const label = deviceLabel(session.userAgent, null).slice(0, 80);
    // D1 batches are atomic. A concurrent acceptance cannot replace an active record,
    // and a sign-out or a new challenge between the read and the write wins.
    const [device, , extended] = await env.DB.batch<{ expiresAt: string }>([
      env.DB.prepare(`INSERT INTO trusted_devices
        (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at, mfa_verified, browser_digest, idle_ms, absolute_expires_at)
        SELECT ?, userId, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ? FROM "session"
        WHERE token = ? AND userId = ? AND impersonatedBy IS NULL AND lastUsedAt IS NOT NULL
          AND browserDigest = ? AND expiresAt > ? AND createdAt > ?
          AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ? AND satisfied_at IS NULL)
          AND NOT EXISTS (SELECT 1 FROM trusted_devices WHERE user_id = ? AND browser_digest = ? AND revoked_at IS NULL AND expires_at > ?)
          AND EXISTS (SELECT 1 FROM device_check_signals WHERE id = ? AND checked_at > ? AND verdict = ? AND json(reasons) = ?)
        ON CONFLICT(user_id, visitor_digest) DO UPDATE SET
          id = excluded.id, label = excluded.label, created_at = excluded.created_at, last_seen_at = excluded.last_seen_at,
          expires_at = excluded.expires_at, revoked_at = NULL, mfa_verified = excluded.mfa_verified, browser_digest = excluded.browser_digest,
          idle_ms = excluded.idle_ms, absolute_expires_at = excluded.absolute_expires_at
        WHERE revoked_at IS NOT NULL OR expires_at <= excluded.created_at`)
        .bind(id, kept.visitorDigest, label, createdAt, createdAt, grant.expiresAt, Number(mfaVerified), browser, grant.idleMs, grant.absoluteExpiresAt,
          session.token, user.id, browser, createdAt, freshAfter, session.token,
          user.id, browser, createdAt, kept.id, freshAfter, kept.verdict, JSON.stringify(kept.reasons)),
      env.DB.prepare(`UPDATE "session" SET lifetimeTrustDeviceId = ?1
        WHERE token = ?2 AND userId = ?3 AND EXISTS (SELECT 1 FROM trusted_devices WHERE id = ?1 AND user_id = ?3)`)
        .bind(id, session.token, user.id),
      env.DB.prepare('SELECT expiresAt FROM "session" WHERE token = ? AND userId = ? AND lifetimeTrustDeviceId = ?')
        .bind(session.token, user.id, id),
    ]);
    const currentExpiry = extended.results[0]?.expiresAt;
    if (!device.meta.changes || !currentExpiry) return { response: Response.json({ code: "not_offered" }, { status: 409 }), actorUserId: user.id };
    const authContext = await auth.$context;
    const cookies = await opaqueLoginCookies(env, { ...authContext, newSession: { session, user } }, c.req.raw.headers);
    const response = Response.json({ trusted: true, ...policy, expiresAt: currentExpiry } satisfies SessionTrustAccepted);
    for (const cookie of cookies.getSetCookie()) response.headers.append("Set-Cookie", cookie);
    await notifySecurity(env, user.id, trustedDeviceAdded(label));
    return { response, actorUserId: user.id, targetUserId: user.id, eventContext: { fromSignIn: true, mfaVerified } };
  });
});

interface ActiveSession {
  id: string;
  token: string;
  createdAt: string;
  updatedAt: string | null;
  expiresAt: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  browserDigest: string | null;
}

/** How many open sessions the device list reads. Ending "all others" is not limited by it. */
const LISTED_SESSIONS = 1000;

/**
 * The account's unexpired sessions, read straight from the session table,
 * newest first and at most LISTED_SESSIONS of them; `total` counts them all.
 * better-auth's listSessions refuses a session older than its freshAge (one
 * day), which turned the device list into a 500 for anyone signed in longer.
 */
async function activeSessions(env: Env, userId: string): Promise<{ sessions: ActiveSession[]; total: number }> {
  const now = new Date();
  const read = (digest: string) => env.DB.prepare(
    `SELECT id, token, "createdAt" AS createdAt, "updatedAt" AS updatedAt, "expiresAt" AS expiresAt,
            "ipAddress" AS ipAddress, "userAgent" AS userAgent, ${digest} AS browserDigest, COUNT(*) OVER () AS total
     FROM "session" WHERE "userId" = ?
       AND CASE WHEN typeof("expiresAt") IN ('integer', 'real') THEN "expiresAt" > ? ELSE "expiresAt" > ? END
     ORDER BY "createdAt" DESC LIMIT ?`,
  ).bind(userId, now.getTime(), now.toISOString(), LISTED_SESSIONS).all<{ id: string; token: string; createdAt: string | number; updatedAt: string | number | null; expiresAt: string | number | null; ipAddress: string | null; userAgent: string | null; browserDigest: string | null; total: number }>();
  // Between a deployment and its migration the column may not be there yet.
  const rows = await read('"browserDigest"').catch((error: unknown) => {
    if (error instanceof Error && /no such column/i.test(error.message)) return read("NULL");
    throw error;
  });
  const iso = (value: string | number | null): string | null => {
    if (value === null || value === undefined) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  };
  const sessions = rows.results
    .map(({ total: _total, ...row }) => ({ ...row, createdAt: iso(row.createdAt) ?? "", updatedAt: iso(row.updatedAt), expiresAt: iso(row.expiresAt) }))
    .filter((row) => row.expiresAt !== null && Date.parse(row.expiresAt) > now.getTime());
  return { sessions, total: Number(rows.results[0]?.total ?? 0) };
}

trustedDeviceRoutes.get("/sessions/overview", async (context) => {
  context.header("Cache-Control", "no-store");
  const auth = createAuth(context.env);
  const headers = context.req.raw.headers;
  const session = await auth.api.getSession({ headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  const { sessions, total } = await activeSessions(context.env, session.user.id);
  const hashes = new Map(await Promise.all(sessions.map(async (item) => [item.token, await hashSessionToken(item.token)] as const)));
  const sessionHashes = [...hashes.values()];
  const readHistory = (browser: string) => context.env.DB.prepare(
    `SELECT id, occurred_at, ip, user_agent, device_name, city, region, country, session_token_hash, visitor_digest, ${browser} AS browser_digest, asn, as_organization FROM login_history
     WHERE user_id = ? AND (
       session_token_hash IN (SELECT value FROM json_each(?)) OR
       id IN (SELECT id FROM login_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 100)
     ) ORDER BY occurred_at DESC`,
  ).bind(session.user.id, JSON.stringify(sessionHashes), session.user.id).all<{
    id: string;
    occurred_at: string;
    asn: number | null;
    as_organization: string | null;
    session_token_hash: string | null;
    visitor_digest: string | null;
    browser_digest: string | null;
    ip: string | null;
    user_agent: string | null;
    device_name: string | null;
    city: string | null;
    region: string | null;
    country: string | null;
  }>();
  const history = await readHistory("browser_digest").catch((error: unknown) => {
    if (error instanceof Error && /no such column/i.test(error.message)) return readHistory("NULL");
    throw error;
  });
  // A browser is named to the page by a value of its own, neither its cookie nor the stored digest.
  const refs = new Map<string, string>();
  for (const digest of new Set([...sessions.map((item) => item.browserDigest), ...history.results.map((row) => row.browser_digest)])) {
    if (digest) refs.set(digest, await deviceRef(context.env, digest));
  }

  const historyBySession = new Map<string, (typeof history.results)[number]>();
  const digestBySession = new Map<string, string>();
  for (const row of history.results) {
    if (row.session_token_hash && !historyBySession.has(row.session_token_hash)) {
      historyBySession.set(row.session_token_hash, row);
    }
    if (row.session_token_hash && row.visitor_digest && !digestBySession.has(row.session_token_hash)) {
      digestBySession.set(row.session_token_hash, row.visitor_digest);
    }
  }
  const [observations, networks, firstSeen, apps] = await Promise.all([
    latestObservations(context.env, session.user.id, history.results.flatMap((row) => row.visitor_digest ?? [])),
    networksOfAddresses(context.env, session.user.id, [...sessions.map((item) => item.ipAddress), ...history.results.map((row) => row.ip)]),
    firstSignIns(context.env, session.user.id),
    appsBySession(context.env, session.user.id),
  ]);
  const networkOf = (row: (typeof history.results)[number] | undefined, ip: string | null): NetworkOwner | null =>
    row?.asn && row.as_organization ? { asn: row.asn, organization: row.as_organization } : (ip && networks.get(ip)) || (row?.asn ? { asn: row.asn, organization: null } : null);
  const reasonsOf = (digest: string | null | undefined) =>
    deviceTrustReasons((digest && observations.get(digest)?.reasons) || []).map(({ label, severity }) => ({ label, severity }));
  const trustedDigests = new Set<string>();
  if (digestBySession.size > 0) {
    const trusted = await context.env.DB.prepare(
      `SELECT visitor_digest FROM trusted_devices
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?`,
    ).bind(session.user.id, new Date().toISOString()).all<{ visitor_digest: string }>().catch(() => ({ results: [] as Array<{ visitor_digest: string }> }));
    for (const row of trusted.results) trustedDigests.add(row.visitor_digest);
  }

  return context.json({ sessions: sessions.map((item) => {
    const hash = hashes.get(item.token) ?? "";
    const linked = historyBySession.get(hash);
    const digest = digestBySession.get(hash);
    const observed = digest ? observations.get(digest) : undefined;
    const matches = item.ipAddress ? history.results.filter((row) => row.ip === item.ipAddress) : [];
    // A token hash identifies this sign-in even when better-auth left its IP
    // empty. Only older, unlinked sessions need the IP/agent fallback.
    const match = linked ?? (item.userAgent ? matches.find((row) => row.user_agent === item.userAgent) : undefined) ?? matches[0];
    // The token is the bearer credential itself; the page needs only an id
    // to tell sessions apart and to end one (DELETE /sessions/:id).
    const ipAddress = linked?.ip || item.ipAddress || null;
    const device = describeDevice(item.userAgent || match?.user_agent);
    return {
      id: item.id,
      loginId: linked?.id ?? null,
      os: device.os,
      network: networkOf(linked, ipAddress),
      riskReasons: reasonsOf(digest),
      firstSeenAt: (item.browserDigest ? firstSeen.byBrowser.get(item.browserDigest) : undefined)
        ?? (digest ? firstSeen.byDigest.get(digest) : firstSeen.byAgent.get(item.userAgent ?? "")) ?? item.createdAt,
      /** The browser it was signed in from; null for one from before browsers were told apart. */
      device: item.browserDigest ? refs.get(item.browserDigest) ?? null : null,
      apps: apps.get(item.id) ?? [],
      createdAt: item.createdAt,
      updatedAt: item.updatedAt ?? null,
      expiresAt: item.expiresAt ?? null,
      current: item.token === session.session.token,
      ipAddress,
      userAgent: item.userAgent || linked?.user_agent || null,
      label: deviceLabel(item.userAgent || match?.user_agent, linked?.device_name ?? (match?.user_agent === item.userAgent ? match?.device_name : null)),
      location: match ? { city: match.city, region: match.region, country: match.country } : null,
      trust: {
        ...(observed
          ? { level: observed.level, score: observed.score, observedAt: observed.observedAt }
          : { level: "unknown", score: 0, observedAt: null }),
        trusted: digest ? trustedDigests.has(digest) : false,
        canTrust: Boolean(digest) && !(digest && trustedDigests.has(digest)) && !showsDeviceRisk(observed?.reasons ?? []),
      },
    };
  }), signedOut: signedOutDevices(history.results, new Set(sessionHashes)).map((row) => {
    const observed = row.visitor_digest ? observations.get(row.visitor_digest) : undefined;
    const device = describeDevice(row.user_agent);
    return {
      id: row.id,
      loginId: row.id,
      os: device.os,
      label: deviceLabel(row.user_agent, row.device_name),
      lastAt: row.occurred_at,
      firstSeenAt: (row.browser_digest ? firstSeen.byBrowser.get(row.browser_digest) : undefined)
        ?? (row.visitor_digest ? firstSeen.byDigest.get(row.visitor_digest) : firstSeen.byAgent.get(row.user_agent ?? "")) ?? row.occurred_at,
      device: row.browser_digest ? refs.get(row.browser_digest) ?? null : null,
      ipAddress: row.ip,
      location: { city: row.city, region: row.region, country: row.country },
      network: networkOf(row, row.ip),
      trust: { level: observed?.level ?? "unknown", score: observed?.score ?? 0 },
      riskReasons: reasonsOf(row.visitor_digest),
    };
  }),
  // Past the bound the list stops; `others` still counts every other open session.
  more: total > sessions.length, others: Math.max(0, total - 1) });
});

interface SignIn { id: string; occurred_at: string; ip: string | null; user_agent: string | null; city: string | null; region: string | null; country: string | null; session_token_hash: string | null; visitor_digest: string | null; browser_digest: string | null }

/**
 * Devices that signed in during the last 30 days and have no session any more: the newest sign-in of each.
 * A sign-in that knows its browser is that browser, wherever it was, and is hidden only while that browser
 * is signed in. One from before browsers were told apart is grouped as before (the same browser name and
 * place, or the same device check) and is never taken for a known browser.
 */
function signedOutDevices<Row extends SignIn>(history: readonly Row[], active: ReadonlySet<string>): Row[] {
  const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const legacyKeys = (row: Row) => [
    `${describeDevice(row.user_agent).label}|${[row.city, row.country].filter(Boolean).join(",") || (row.ip ?? "")}`,
    ...(row.visitor_digest ? [`digest:${row.visitor_digest}`] : []),
  ];
  const keys = (row: Row) => (row.browser_digest ? [`browser:${row.browser_digest}`] : legacyKeys(row));
  const signedIn = history.filter((row) => row.session_token_hash && active.has(row.session_token_hash));
  // What is signed in now also hides the older sign-ins that look like it, as before.
  const known = new Set([...signedIn.flatMap(keys), ...signedIn.flatMap(legacyKeys)]);
  const gone: Row[] = [];
  for (const row of history) {
    // A sign-in from before sessions were linked says nothing about whether it still lasts.
    if (!row.session_token_hash || row.occurred_at < since || keys(row).some((key) => known.has(key))) continue;
    keys(row).forEach((key) => known.add(key));
    gone.push(row);
  }
  return gone.slice(0, 20);
}

/** When each browser first signed in, as far back as the history goes. */
async function firstSignIns(env: Env, userId: string) {
  const rows = await env.DB.prepare(
    "SELECT visitor_digest AS digest, user_agent AS agent, MIN(occurred_at) AS at FROM login_history WHERE user_id = ? GROUP BY visitor_digest, user_agent ORDER BY at",
  ).bind(userId).all<{ digest: string | null; agent: string | null; at: string }>();
  const byDigest = new Map<string, string>();
  const byAgent = new Map<string, string>();
  for (const row of rows.results) {
    if (row.digest && !byDigest.has(row.digest)) byDigest.set(row.digest, row.at);
    if (row.agent && !byAgent.has(row.agent)) byAgent.set(row.agent, row.at);
  }
  const browsers = await env.DB.prepare(
    "SELECT browser_digest AS digest, MIN(occurred_at) AS at FROM login_history WHERE user_id = ? AND browser_digest IS NOT NULL GROUP BY browser_digest",
  ).bind(userId).all<{ digest: string; at: string }>().catch(() => ({ results: [] as Array<{ digest: string; at: string }> }));
  const byBrowser = new Map(browsers.results.map((row) => [row.digest, row.at]));
  return { byDigest, byAgent, byBrowser };
}

/** The apps each session signed in to. This portal itself is not one of them. */
async function appsBySession(env: Env, userId: string): Promise<Map<string, string[]>> {
  const rows = await env.DB.prepare(
    `SELECT DISTINCT t.sessionId AS session, COALESCE(a.name, c.name, t.clientId) AS name
     FROM (SELECT clientId, sessionId FROM "oauthAccessToken" WHERE userId = ?1 AND revoked IS NULL AND sessionId IS NOT NULL
           UNION SELECT clientId, sessionId FROM "oauthRefreshToken" WHERE userId = ?1 AND revoked IS NULL AND sessionId IS NOT NULL) t
     LEFT JOIN "oauthClient" c ON c.clientId = t.clientId
     LEFT JOIN applications a ON a.protocol = 'oidc' AND a.binding = t.clientId
     WHERE COALESCE(a.slug, '') != ?2 ORDER BY name LIMIT 1000`,
  ).bind(userId, WORKPASS_SLUG).all<{ session: string; name: string }>().catch(() => ({ results: [] }));
  const apps = new Map<string, string[]>();
  for (const row of rows.results) apps.set(row.session, [...(apps.get(row.session) ?? []), row.name]);
  return apps;
}

/** End one of the caller's own sessions, named by its id rather than its token. */
trustedDeviceRoutes.delete("/sessions/:sessionId", async (context) => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);
  if (await sessionChallengeBlocks(context.env, session.session.token)) {
    return context.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, 403);
  }
  const sessionId = context.req.param("sessionId");
  if (!sessionId || sessionId.length > 256) return context.json({ error: "Session not found" }, 404);
  return auditStandaloneOperation(
    context.env,
    "identity.user.self_session_revoke",
    "/api/security/sessions/:sessionId",
    async () => {
      const removed = await context.env.DB.prepare('DELETE FROM "session" WHERE id = ? AND "userId" = ?')
        .bind(sessionId, session.user.id).run();
      return {
        // D1 also counts the rows of other tables that go with the session, such as its app sign-ins.
        response: removed.meta.changes > 0
          ? Response.json({ status: true })
          : Response.json({ error: "Session not found" }, { status: 404 }),
        actorUserId: session.user.id,
        targetUserId: session.user.id,
      };
    },
  );
});

trustedDeviceRoutes.get("/trusted-devices", async (context) => {
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  const rows = await context.env.DB.prepare(
    `SELECT id, label, created_at, last_seen_at, expires_at, revoked_at
     FROM trusted_devices WHERE user_id = ? ORDER BY created_at DESC`,
  )
    .bind(session.user.id)
    .all<{
      id: string;
      label: string;
      created_at: string;
      last_seen_at: string;
      expires_at: string;
      revoked_at: string | null;
    }>();
  return context.json({ devices: rows.results });
});

trustedDeviceRoutes.post("/trusted-devices", async (context) => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json({ error: "Invalid request" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return context.json({ error: "Invalid request" }, 400);
  }
  const { event_id: eventId, password, label: requestedLabel } = body as Record<string, unknown>;
  if (
    (eventId !== undefined && typeof eventId !== "string") ||
    (password !== undefined && typeof password !== "string") ||
    (requestedLabel !== undefined && typeof requestedLabel !== "string")
  ) {
    return context.json({ error: "event_id is required" }, 400);
  }
  const confirmation = await passwordConfirmation(context.env, session, password);
  if (confirmation instanceof Response) return confirmation;
  // Trust takes the second factor away for weeks, so the password alone does not give it.
  if (!await verifiedSecondRecently(context.env, session)) {
    return context.json({ error: "추가 인증이 필요해요.", code: "verification_required" }, 403);
  }
  const label = (requestedLabel ?? "Trusted device").trim().slice(0, 80) || "Trusted device";
  const browser = await signedBrowserDigest(context.env, session.user.id, context.req.raw);

  return auditStandaloneOperation(
    context.env,
    "authentication.trusted_device.enroll",
    "/api/security/trusted-devices",
    async () => {
      const mode = fingerprintMode(context.env);
      if (mode === "disabled") {
        return {
          response: Response.json({ error: "Device risk policy is disabled" }, { status: 404 }),
          actorUserId: session.user.id,
        };
      }

      // Right after the sign-in, the device it checked minutes ago in this very session, from the same address
      // and browser: no second identification. Otherwise, or later, a new event (src/security/device-check-history.ts).
      if (eventId === undefined) {
        const kept = await keptSessionCheck(context.env, { sessionToken: session.session.token, userId: session.user.id, request: context.req.raw });
        if (!kept) {
          return {
            response: Response.json({ error: "event_id is required", code: "device_check_needed" }, { status: 409 }),
            actorUserId: session.user.id,
          };
        }
        if (kept.verdict === "deny" || showsDeviceRisk(kept.reasons)) {
          return { response: riskyDevice(), actorUserId: session.user.id, eventContext: { reasons: kept.reasons } };
        }
        if (!await confirmation(auth, context.req.raw)) {
          return {
            response: Response.json({ error: "Device verification failed" }, { status: 403 }),
            actorUserId: session.user.id,
          };
        }
        const now = new Date();
        const createdAt = now.toISOString();
        const { expiresAt, idleMs, absoluteExpiresAt } = trustedDeviceGrant(context.env, now);
        const deviceId = crypto.randomUUID();
        await context.env.DB.prepare(
          `INSERT INTO trusted_devices
             (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at, browser_digest, idle_ms, absolute_expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
           ON CONFLICT(user_id, visitor_digest) DO UPDATE SET
             id = excluded.id, label = excluded.label, created_at = excluded.created_at,
             last_seen_at = excluded.last_seen_at, expires_at = excluded.expires_at, revoked_at = NULL,
             mfa_verified = 1, browser_digest = excluded.browser_digest, idle_ms = excluded.idle_ms, absolute_expires_at = excluded.absolute_expires_at`,
        ).bind(deviceId, session.user.id, kept.visitorDigest, label, createdAt, createdAt, expiresAt, browser, idleMs, absoluteExpiresAt).run();
        await notifySecurity(context.env, session.user.id, trustedDeviceAdded(label));
        return {
          response: Response.json({ device: { id: deviceId, label, createdAt, expiresAt } }, { status: 201 }),
          actorUserId: session.user.id,
          targetUserId: session.user.id,
          eventContext: { fromSignIn: true },
        };
      }

      let withinBudget = false;
      try {
        withinBudget = await consumeFingerprintLookupBudget({
          env: context.env,
          request: context.req.raw,
          limit: 10,
        });
      } catch {
        withinBudget = false;
      }
      if (!withinBudget) {
        return {
          response: Response.json({ error: "Device verification failed" }, { status: 429 }),
          actorUserId: session.user.id,
        };
      }

      const verified = await verifyFingerprintEvent({
        env: context.env,
        request: context.req.raw,
        eventId,
      });
      if (!verified.event || verified.error) {
        return {
          response: Response.json({ error: "Device verification failed" }, { status: 403 }),
          actorUserId: session.user.id,
        };
      }
      const event = verified.event;
      const risk = await evaluateFingerprintRisk({ env: context.env, userId: session.user.id, event, request: context.req.raw });
      if ((event.bot !== undefined && event.bot !== "not_detected") || showsDeviceRisk(risk.reasons)) {
        return { response: riskyDevice(), actorUserId: session.user.id, eventContext: { reasons: risk.reasons } };
      }

      if (!await confirmation(auth, context.req.raw)) {
        return {
          response: Response.json({ error: "Device verification failed" }, { status: 403 }),
          actorUserId: session.user.id,
        };
      }

      const visitorDigest = await digestVisitorId(context.env, event.visitorId);
      const now = new Date();
      const createdAt = now.toISOString();
      const { expiresAt, idleMs, absoluteExpiresAt } = trustedDeviceGrant(context.env, now);
      const deviceId = crypto.randomUUID();
      const claimToken = crypto.randomUUID();
      const consumedAt = createdAt;
      const enrollment = await context.env.DB.batch([
        context.env.DB.prepare(
          "DELETE FROM fingerprint_event_claims WHERE expires_at < ?",
        ).bind(createdAt),
        context.env.DB.prepare(
          `INSERT OR IGNORE INTO fingerprint_event_claims
            (event_id, user_id, context, claimed_at, expires_at, consumed_at, claim_token)
           VALUES (?, ?, 'trusted_device_enrollment', ?, ?, NULL, ?)`,
        ).bind(
          event.eventId,
          session.user.id,
          createdAt,
          new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString(),
          claimToken,
        ),
        context.env.DB.prepare(
          `UPDATE fingerprint_event_claims SET consumed_at = ?
           WHERE event_id = ? AND user_id = ? AND claim_token = ? AND consumed_at IS NULL`,
        ).bind(consumedAt, event.eventId, session.user.id, claimToken),
        context.env.DB.prepare(`INSERT INTO trusted_devices
          (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at, browser_digest, idle_ms, absolute_expires_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM fingerprint_event_claims
           WHERE event_id = ? AND user_id = ? AND claim_token = ? AND consumed_at = ?
         )
         ON CONFLICT(user_id, visitor_digest) DO UPDATE SET
           id = excluded.id,
           label = excluded.label,
           created_at = excluded.created_at,
           last_seen_at = excluded.last_seen_at,
           expires_at = excluded.expires_at,
           revoked_at = NULL, mfa_verified = 1, browser_digest = excluded.browser_digest,
           idle_ms = excluded.idle_ms, absolute_expires_at = excluded.absolute_expires_at`).bind(
          deviceId,
          session.user.id,
          visitorDigest,
          label,
          createdAt,
          createdAt,
          expiresAt,
          browser,
          idleMs,
          absoluteExpiresAt,
          event.eventId,
          session.user.id,
          claimToken,
          consumedAt,
        ),
      ]);

      if (enrollment[1]?.meta.changes !== 1 || enrollment[2]?.meta.changes !== 1 || enrollment[3]?.meta.changes !== 1) {
        return {
          response: Response.json({ error: "Device verification failed" }, { status: 403 }),
          actorUserId: session.user.id,
        };
      }

      await notifySecurity(context.env, session.user.id, trustedDeviceAdded(label));
      return {
        response: Response.json(
          { device: { id: deviceId, label, createdAt, expiresAt } },
          { status: 201 },
        ),
        actorUserId: session.user.id,
        targetUserId: session.user.id,
      };
    },
  );
});

const riskyDevice = () => Response.json({
  error: "VPN이나 프록시 같은 위험 신호가 확인되어 이 기기를 신뢰할 수 없어요. VPN이나 프록시를 끄고 다시 로그인한 뒤 시도하세요.",
  code: "device_risk",
}, { status: 403 });

trustedDeviceRoutes.post("/trusted-devices/from-session", async (context) => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json({ error: "Invalid request" }, 400);
  }
  const sessionId = body && typeof body === "object" ? (body as { sessionId?: unknown }).sessionId : undefined;
  if (typeof sessionId !== "string" || sessionId.length === 0 || sessionId.length > 256) {
    return context.json({ error: "sessionId is required" }, 400);
  }
  // Same fresh password and second verification that adding a factor needs.
  if (!await mayEnrollFactor(context.env, session as Parameters<typeof mayEnrollFactor>[1])) {
    return context.json({ error: "추가 인증이 필요합니다.", code: "verification_required" }, 403);
  }

  const { sessions } = await activeSessions(context.env, session.user.id);
  const target = sessions.find((item) => item.id === sessionId);
  if (!target) return context.json({ error: "Session not found" }, 404);
  const linked = await context.env.DB.prepare(
    `SELECT visitor_digest, user_agent, device_name FROM login_history
     WHERE user_id = ? AND session_token_hash = ? AND visitor_digest IS NOT NULL
     ORDER BY occurred_at DESC LIMIT 1`,
  ).bind(session.user.id, await hashSessionToken(target.token)).first<{ visitor_digest: string; user_agent: string | null; device_name: string | null }>();
  if (!linked) {
    return context.json({ error: "이 기기는 기기 확인 기록이 없어 신뢰할 수 없습니다. 다시 로그인한 뒤 시도하세요." }, 409);
  }
  const observed = (await latestObservations(context.env, session.user.id, [linked.visitor_digest])).get(linked.visitor_digest);
  if (observed && showsDeviceRisk(observed.reasons)) return riskyDevice();

  const label = deviceLabel(target.userAgent ?? linked.user_agent, linked.device_name).slice(0, 80);
  return auditStandaloneOperation(
    context.env,
    "authentication.trusted_device.enroll",
    "/api/security/trusted-devices/from-session",
    async () => {
      const now = new Date();
      const createdAt = now.toISOString();
      const { expiresAt, idleMs, absoluteExpiresAt } = trustedDeviceGrant(context.env, now);
      const deviceId = crypto.randomUUID();
      await context.env.DB.prepare(
        `INSERT INTO trusted_devices
           (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at, revoked_at, browser_digest, idle_ms, absolute_expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
         ON CONFLICT(user_id, visitor_digest) DO UPDATE SET
           id = excluded.id, label = excluded.label, created_at = excluded.created_at,
           last_seen_at = excluded.last_seen_at, expires_at = excluded.expires_at, revoked_at = NULL,
           mfa_verified = 1, browser_digest = excluded.browser_digest, idle_ms = excluded.idle_ms, absolute_expires_at = excluded.absolute_expires_at`,
      ).bind(deviceId, session.user.id, linked.visitor_digest, label, createdAt, createdAt, expiresAt, target.browserDigest, idleMs, absoluteExpiresAt).run();
      await notifySecurity(context.env, session.user.id, trustedDeviceAdded(label));
      return {
        response: Response.json({ device: { id: deviceId, label, createdAt, expiresAt } }, { status: 201 }),
        actorUserId: session.user.id,
        targetUserId: session.user.id,
      };
    },
  );
});

trustedDeviceRoutes.delete("/trusted-devices", async (context) => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json({ error: "Invalid request" }, 400);
  }
  const password = revokePassword(body);
  if (password instanceof Response) return password;
  const confirmation = await passwordConfirmation(context.env, session, password);
  if (confirmation instanceof Response) return confirmation;

  return revokeDevices(context.env, auth, context.req.raw, session.user.id, null, confirmation);
});

trustedDeviceRoutes.delete("/trusted-devices/:deviceId", async (context) => {
  const originFailure = requireSameOrigin(context);
  if (originFailure) return originFailure;
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);

  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json({ error: "Invalid request" }, 400);
  }
  const password = revokePassword(body);
  if (password instanceof Response) return password;
  const confirmation = await passwordConfirmation(context.env, session, password);
  if (confirmation instanceof Response) return confirmation;

  return revokeDevices(
    context.env,
    auth,
    context.req.raw,
    session.user.id,
    context.req.param("deviceId"),
    confirmation,
  );
});

trustedDeviceRoutes.delete("/trusted-devices/user/:userId", async (context) => {
  // The same gate as every other administrator surface: role, the
  // administrator's own second factor, no open challenge, exact origin.
  const administrator = await requireAdministrator(context);
  if (administrator instanceof Response) return administrator;
  const userId = context.req.param("userId");
  return auditStandaloneOperation(
    context.env,
    "identity.user.trusted_devices.revoke",
    "/api/security/trusted-devices/user/:userId",
    async () => {
      const revoked = await revokeTrustedDevices(context.env, userId);
      if (revoked > 0) await notifySecurity(context.env, userId, byAdmin(trustedDevicesRemoved(revoked)));
      return {
        response: Response.json({ status: true, revoked }),
        actorUserId: administrator.userId,
        targetUserId: userId,
      };
    },
  );
});

async function hasCredentialPassword(env: Env, userId: string): Promise<boolean> {
  const account = await env.DB.prepare(
    `SELECT id FROM account
     WHERE userId = ? AND providerId = 'credential' AND password IS NOT NULL
     LIMIT 1`,
  )
    .bind(userId)
    .first<{ id: string }>();
  return account !== null;
}

type Confirmation = (auth: ReturnType<typeof createAuth>, request: Request) => Promise<boolean>;

function revokePassword(body: unknown): string | undefined | Response {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return Response.json({ error: "Invalid request" }, { status: 400 });
  }
  const password = (body as { password?: unknown }).password;
  if (password !== undefined && typeof password !== "string") {
    return Response.json({ error: "Invalid request" }, { status: 400 });
  }
  return password;
}

/**
 * How this request proves the account password. The browser normally re-runs
 * the OPAQUE exchange first (/api/mfa/gate/password/*), which records a short
 * session-bound proof and never sends the password to the Worker; that is the
 * only way for OPAQUE accounts, which have no server-side password. A plain
 * password is still accepted, but only from an account that keeps a legacy
 * credential password. A session still owing its second factor gets neither.
 */
async function passwordConfirmation(
  env: Env,
  session: { user: { id: string }; session: { token: string } },
  password: string | undefined,
): Promise<Confirmation | Response> {
  if (await sessionChallengeBlocks(env, session.session.token)) {
    return Response.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, { status: 403 });
  }
  let confirmed = false;
  try {
    confirmed = (await enrollGateState(env, session)).passwordOk;
  } catch {
    return Response.json({ error: "확인 상태를 불러오지 못했어요." }, { status: 503 });
  }
  if (confirmed) return async () => true;
  if (password !== undefined && await hasCredentialPassword(env, session.user.id)) {
    return async (auth, request) => {
      try {
        await auth.api.verifyPassword({ body: { password }, headers: request.headers });
        return true;
      } catch {
        return false;
      }
    };
  }
  return Response.json({ error: "비밀번호를 다시 확인하세요.", code: "password_confirmation_required" }, { status: 403 });
}

/**
 * The other half of what adding a factor takes: this session verified a second
 * factor (or, for an account that has none, an emailed code) in the last ten
 * minutes. An answered challenge says the same, as only a proof answers one.
 */
async function verifiedSecondRecently(env: Env, session: { user: { id: string }; session: { token: string } }): Promise<boolean> {
  try {
    if ((await enrollGateState(env, session)).secondOk) return true;
    const { state, satisfiedAt } = await getStepUpChallenge(env, session.session.token, true);
    return state === "satisfied" && Date.now() - Date.parse(satisfiedAt ?? "") <= ENROLL_GATE_TTL_MS;
  } catch {
    return false;
  }
}

async function revokeDevices(
  env: Env,
  auth: ReturnType<typeof createAuth>,
  request: Request,
  userId: string,
  deviceId: string | null,
  confirmation: Confirmation,
): Promise<Response> {
  return auditStandaloneOperation(
    env,
    "authentication.trusted_device.revoke",
    "/api/security/trusted-devices",
    async () => {
      if (!await confirmation(auth, request)) {
        return {
          response: Response.json({ error: "Device verification failed" }, { status: 403 }),
          actorUserId: userId,
        };
      }

      const now = new Date().toISOString();
      const device = deviceId
        ? await env.DB.prepare(
            `UPDATE trusted_devices SET revoked_at = ?
             WHERE id = ? AND user_id = ? AND revoked_at IS NULL RETURNING label`,
          )
            .bind(now, deviceId, userId)
            .first<{ label: string | null }>()
        : null;
      const revoked = deviceId ? Number(!!device) : await revokeTrustedDevices(env, userId);
      if (revoked > 0) await notifySecurity(env, userId, trustedDevicesRemoved(revoked, device?.label));

      return {
        response: Response.json({ status: true, revoked }),
        actorUserId: userId,
        targetUserId: userId,
      };
    },
  );
}
