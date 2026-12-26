import { Hono, type ExecutionContext } from "hono";
import { getCookie } from "hono/cookie";
import { bodyLimit } from "hono/body-limit";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { createAuth } from "../auth/config";
import { sessionAbsoluteDeadline } from "../auth/login-session";
import { unsealString } from "../crypto/sealed";
import { reportRequestFailure } from "../audit/request-context";
import { APPROVAL_DEVICE_REQUIRED } from "../mfa/app-methods";
import { evaluateDevicePostureGate } from "../posture/routes";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { locationForApp } from "../security/location-gate";
import { recordAppActivity } from "../applications/activity-store";
import { owedChallenge } from "../security/owed-factor";
import { isRiskChallenge } from "../security/risk-code";
import { appMfaChallenge, getStepUpChallenge, openStepUpChallenge, riskSecondFactors, usableSecondFactors } from "../security/step-up";
import { stepUpUiFor, type StepUpUi } from "../security/step-up-ui";
import { answeredWithAuthenticator, writeRiskDecision } from "../security/risk-auth-middleware";
import { consumeBudget } from "../security/rate-budget";
import {
  claimAndConsumeFingerprintEvent, evaluateFingerprintRisk, fingerprintBlocksSignIn,
  fingerprintMode, isNewDeviceOnly, verifyFingerprintEvent,
} from "../security/fingerprint";
import { loadUserHasPrivilegedMfaRole } from "../security/pre-auth-network-gate";
import { getSessionMfaProof } from "../mfa/second-factor";
import { evaluateFallbackRisk, openIdDigest, readOpenId } from "../security/device-check-fallback";
import { keptSessionCheck, recordDeviceCheck } from "../security/device-check-history";
import { fallbackState } from "../security/device-check-usage";
import { iconDisplayPath } from "../applications/icons";
import { openingId } from "./app-opening-store";
import { acceptsAppMfaMethod, attachAppOpening, GATEWAY_OPENING_COOKIE, loadOpeningPolicy, OPENING_PATH, openingError, openingHeaders, samlHandoffCookie, sessionSatisfiesAppMfa, takeSamlSignIn, type AppOpening, type OpeningSession } from "./app-opening";

type Redispatch = (request: Request, env: Env, context?: ExecutionContext) => Response | Promise<Response>;
const json = (body: object, status = 200) => Response.json(body, { status, headers: openingHeaders });

function openingLocationUrl(id: string): string {
  return `/location?${new URLSearchParams({ redirect: `/verify-device?opening=${id}` })}`;
}

function withOpeningHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(openingHeaders)) headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function originalRequest(env: Env, request: Request, opening: AppOpening, origin: string, verified = true): Promise<Request> {
  const target = new URL(opening.destination, origin);
  if (target.origin !== origin) throw new Error("Invalid app opening destination");
  const headers = new Headers(request.headers);
  headers.delete("content-length");
  headers.delete("content-type");
  if (opening.content_type) headers.set("content-type", opening.content_type);
  if (opening.method === "POST") headers.set("origin", origin);
  if (opening.delivery === "oauth" && opening.method === "POST") headers.set("accept", "application/json");
  const body = opening.body_sealed && opening.body !== null ? await unsealString(env, opening.body, `app-opening:${opening.id}`) : opening.body;
  const restored = new Request(target, { method: opening.method, headers, body, cf: request.cf });
  if (request.cf && !restored.cf) Object.defineProperty(restored, "cf", { value: request.cf });
  if (verified) attachAppOpening(restored, opening);
  return restored;
}

/** The name the screen shows for what is being opened; nothing when there is none to show. */
async function openingApp(env: Env, subject: string): Promise<{ name: string; icon: string | null } | null> {
  const kind = subject.slice(0, subject.indexOf(":"));
  const value = subject.slice(kind.length + 1);
  try {
    if (kind === "gateway") {
      const row = await env.DB.prepare("SELECT name FROM access_gateway_apps WHERE slug = ?").bind(value).first<{ name: string }>();
      return row ? { name: row.name, icon: null } : null;
    }
    const where = kind === "app" ? "slug = ?" : "protocol = ? AND binding = ?";
    const app = await env.DB.prepare(`SELECT slug, name, icon_url AS iconUrl, icon_key AS iconKey FROM applications WHERE ${where} LIMIT 1`)
      .bind(...(kind === "app" ? [value] : [kind, value])).first<{ slug: string; name: string; iconUrl: string | null; iconKey: string | null }>();
    return app ? { name: app.name, icon: iconDisplayPath(app) } : null;
  } catch {
    return null;
  }
}

async function stateFor(env: Env, request: Request, opening: AppOpening, session: OpeningSession): Promise<Response> {
  const expiresAt = new Date(opening.expires_at).toISOString();
  if (opening.state === "denied") {
    const [error, ...reasons]: string[] = JSON.parse(opening.reasons);
    if (error === "location_denied" || error === "device_posture_denied" || error === "device_risk_denied") {
      return openingError(error, 403, reasons);
    }
    return openingError("device_risk_denied", 403);
  }
  const app = await openingApp(env, opening.subject);
  if (opening.state === "checking") return json({ state: "checking", expiresAt, app }, 409);
  if (opening.state === "pending" || opening.state === "awaiting_location") {
    // What the page has to send: nothing while this session's sign-in check is fresh, the open-source id
    // while the month's allowance is used up, otherwise a new event.
    const checking = fingerprintMode(env) !== "disabled";
    const kept = checking && await keptSessionCheck(env, { sessionToken: session.session.token, userId: session.user.id, request });
    const openSource = checking && !kept && await fallbackState(env).then((state) => state.active, () => false);
    return json({ state: "device_required", expiresAt, fingerprint: checking && !kept && !openSource, ...(openSource ? { openSource: true } : {}), app });
  }
  const challenge = await owedChallenge(env, session, session.session.token, request);
  if (challenge.state === "pending" || challenge.state === "expired") {
    const methods = await (isRiskChallenge(challenge.reasons) ? riskSecondFactors : usableSecondFactors)(env, session.user.id, session.session.token);
    if (!methods.length || challenge.state === "expired") return openingError("mfa_unavailable", 403);
    const ui = await stepUpUiFor(env, session.user.id, methods, challenge.reasons, { phoneHintForSession: session.session.token });
    return json({ state: "mfa_required", expiresAt, methods, ui, session: true, bindFactor: false, app });
  }
  const policy = await loadOpeningPolicy(env, opening.subject);
  // CIBA holds only a signed answer. Its replay checks the signature again and only a matching number approves the grant.
  const cibaAnswer = opening.body_sealed && new URL(request.url).pathname === "/api/ciba/decide";
  if (policy?.requireMfa && !(cibaAnswer && acceptsAppMfaMethod(policy, "push")) &&
      !await sessionSatisfiesAppMfa(env, session, opening.subject, policy, request)) {
    if (policy.mfaMaxAgeSeconds === 0 && opening.verified_method) return openingError("opening_policy_changed", 409);
    const challenge = await appMfaChallenge(env, session.user.id, policy.mfaMethods ?? [], session.session.token);
    const data = await challenge.json<{ required?: boolean; methods?: string[]; ui?: StepUpUi; error?: string; reason?: string }>();
    if (!data.required) {
      const error = data.reason === APPROVAL_DEVICE_REQUIRED.code ? data.reason : "mfa_unavailable";
      return openingError(error, 403, [], data.error);
    }
    const methods = data.methods ?? [];
    const allowBackup = !policy.mfaMethods?.length && methods.includes("totp");
    const offered = [...methods, ...(allowBackup ? ["backup_code"] : [])];
    if (policy.mfaMaxAgeSeconds === 0) {
      await env.DB.prepare("UPDATE app_openings SET offered_methods = ? WHERE id = ? AND state = 'checked' AND verified_method IS NULL")
        .bind(offered.join(","), opening.id).run();
    }
    return json({ state: "mfa_required", expiresAt, methods: offered, ui: data.ui, bindFactor: policy.mfaMaxAgeSeconds === 0, app });
  }
  return json({ state: "ready", expiresAt, resumeUrl: `${OPENING_PATH}/${opening.id}/resume`, delivery: opening.delivery === "json" ? "json" : "navigate", app });
}

async function assessFingerprint(env: Env, request: Request, opening: AppOpening, session: OpeningSession, eventId: string | null, browserId?: unknown): Promise<string[]> {
  if (fingerprintMode(env) === "disabled") return [];
  const blocking = fingerprintBlocksSignIn(env);
  const path = new URL(request.url).pathname;
  let verdict: { action: "allow" | "step_up" | "deny"; reasons: string[] } | null = null;
  let reasons: string[];
  // This session's sign-in was checked minutes ago from this address and browser: its verified result stands.
  // The page was told so; the minute of grace lets it finish what it started.
  const kept = eventId ? null : await keptSessionCheck(env, { sessionToken: session.session.token, userId: session.user.id, request, graceMs: 60_000 });
  const fallback = !eventId && !kept && await fallbackState(env).then((state) => state.active, () => false);
  if (kept) {
    verdict = { action: kept.verdict, reasons: kept.reasons };
    reasons = kept.reasons;
  } else if (fallback) {
    const open = readOpenId(browserId);
    if ("reason" in open) reasons = [open.reason];
    else {
      const risk = await evaluateFallbackRisk({ env, request, userId: session.user.id, openDigest: await openIdDigest(env, open.id),
        isPrivilegedUser: await loadUserHasPrivilegedMfaRole(env, session.user.id) });
      await recordDeviceCheck(env, { userId: session.user.id, action: "app.opening", request, risk, openDigest: risk.openDigest, sessionToken: session.session.token });
      verdict = risk;
      reasons = risk.reasons;
    }
  } else {
    const verification = await verifyFingerprintEvent({ env, request, eventId });
    const event = verification.event;
    if (!event) reasons = [verification.error ?? "invalid_event"];
    else if (!await claimAndConsumeFingerprintEvent({ env, eventId: event.eventId, userId: session.user.id, context: path })) {
      reasons = ["replayed_event"];
    } else {
      const risk = await evaluateFingerprintRisk({ env, request, event, userId: session.user.id,
        isPrivilegedUser: await loadUserHasPrivilegedMfaRole(env, session.user.id) });
      await recordDeviceCheck(env, { userId: session.user.id, action: "app.opening", request, risk, event, sessionToken: session.session.token });
      verdict = risk;
      reasons = risk.reasons;
    }
  }
  const riskAction = verdict?.action ?? "deny";
  const action = !blocking || (riskAction !== "allow" && await answeredWithAuthenticator(env, session)) ? "observe" : riskAction;
  const recorded = await writeRiskDecision(env, session.user.id, null, action, reasons, path, opening.subject);
  if (!recorded && blocking) throw new Error("Device risk decision could not be recorded");
  if (action === "deny") return ["device_risk_denied", ...reasons];
  if (action === "step_up") {
    const proof = await getSessionMfaProof(env, session.session.token);
    if (proof?.userId === session.user.id && proof.methods.some((method) => method !== "passkey")) return [];
    const existing = await getStepUpChallenge(env, session.session.token, true);
    if (existing.state === "satisfied") return [];
    if (isNewDeviceOnly(reasons) && (await usableSecondFactors(env, session.user.id)).length === 0) return [];
    if ((await riskSecondFactors(env, session.user.id, session.session.token)).length === 0) return ["device_risk_denied", ...reasons];
    if (!await openStepUpChallenge({ env, sessionToken: session.session.token, userId: session.user.id, reasons, requestPath: path })) {
      throw new Error("Device step-up could not be recorded");
    }
  }
  return [];
}

async function oauthResult(env: Env, original: Request, opening: AppOpening, response: Response): Promise<Response> {
  const location = response.headers.get("location");
  const payload = !location && response.ok && opening.method === "POST"
    ? await response.clone().json<{ url?: string; redirectURI?: string }>().catch(() => null) : null;
  const next = location ?? payload?.url ?? payload?.redirectURI;
  if (!next) return response;
  const target = URL.parse(next, original.url);
  if (!target) return openingError("invalid_request", 400);
  if (target.origin === new URL(env.AUTH_BASE_URL).origin && target.pathname === "/consent") {
    const signature = target.searchParams.get("sig");
    if (signature && await verifyOAuthQueryParams(target.searchParams.toString(), env.AUTH_SECRET)) {
      await env.DB.prepare(`INSERT OR IGNORE INTO app_openings
        (id, session_token, user_id, subject, destination, method, delivery, state, verified_method, expires_at)
        SELECT ?, session_token, user_id, subject, ?, 'POST', 'oauth', 'consent', verified_method, expires_at
        FROM app_openings WHERE id = ? AND state = 'consumed'`)
        .bind(`consent:${opening.id}`, signature, opening.id).run();
    }
  }
  // The provider supplies the destination after its own redirect-URI validation.
  if (location) return response;
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-type");
  headers.set("Location", target.href);
  for (const [name, value] of Object.entries(openingHeaders)) headers.set(name, value);
  return new Response(null, { status: 303, headers });
}

export function appOpeningRoutes(dispatch: Redispatch) {
  const routes = new Hono<{ Bindings: Env }>();
  const limitBody = bodyLimit({ maxSize: 4096, onError: () => openingError("invalid_request", 400) });
  routes.use(`${OPENING_PATH}/*`, (context, next) => {
    const cf = context.req.raw.cf;
    return limitBody(context, async () => {
      if (cf && !context.req.raw.cf) Object.defineProperty(context.req.raw, "cf", { value: cf });
      await next();
    });
  });
  routes.get(`${OPENING_PATH}/:id/signin`, async (context) => {
    const id = context.req.param("id");
    if (!openingId.test(id)) return openingError("opening_expired", 410);
    const cookies = getCookie(context);
    if (!Object.keys(cookies).some((name) => name.startsWith(samlHandoffCookie(id)))) return openingError("opening_expired", 410);
    const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
    if (!session) return openingError("session_required", 401);
    const { opening, clear } = await takeSamlSignIn(context.env, id, cookies, { token: session.session.token, userId: session.user.id });
    const withCleared = (response: Response) => {
      const headers = new Headers(response.headers);
      for (const cookie of clear) headers.append("Set-Cookie", cookie);
      return new Response(response.body, { status: response.status, headers });
    };
    if (!opening) return withCleared(openingError("opening_expired", 410));
    const origin = new URL(context.env.AUTH_BASE_URL).origin;
    const restored = await originalRequest(context.env, context.req.raw, opening, origin, false);
    restored.headers.set("accept", "text/html");
    let execution: ExecutionContext | undefined;
    try { execution = context.executionCtx; } catch { /* Local tests may omit it. */ }
    return withCleared(await dispatch(restored, context.env, execution));
  });
  routes.on(["GET", "POST"], [`${OPENING_PATH}/:id`, `${OPENING_PATH}/:id/resume`], async (context) => {
    const env = context.env;
    const request = context.req.raw;
    const id = context.req.param("id");
    const origin = new URL(env.AUTH_BASE_URL).origin;
    const resume = context.req.path.endsWith("/resume");
    if (request.headers.get("sec-fetch-site") === "cross-site" || (request.method === "POST" && request.headers.get("origin") !== origin)) {
      return openingError("invalid_origin", 403);
    }
    if (!id || !openingId.test(id)) return openingError("opening_expired", 410);
    try {
      const session = await createAuth(env).api.getSession({ headers: request.headers });
      if (!session) return openingError("session_required", 401);
      const opening = await env.DB.prepare(`SELECT * FROM app_openings WHERE id = ? AND session_token = ? AND user_id = ?
        AND expires_at > ? AND state IN ('pending', 'awaiting_location', 'checking', 'checked', 'denied')`)
        .bind(id, session.session.token, session.user.id, Date.now()).first<AppOpening>();
      if (!opening) return openingError("opening_expired", 410);
      if (resume && opening.delivery === "json" && request.method !== "POST") return openingError("invalid_request", 400);
      const original = await originalRequest(env, request, opening, origin);
      if (request.method === "POST" && !resume && (opening.state === "pending" || opening.state === "awaiting_location")) {
        const body = await request.json<{ fingerprintEventId?: unknown; browserId?: unknown }>().catch(() => null);
        if (!body || typeof body !== "object" || Array.isArray(body) ||
            (body.fingerprintEventId != null && (typeof body.fingerprintEventId !== "string" || body.fingerprintEventId.length > 160)) ||
            (body.browserId != null && (typeof body.browserId !== "string" || body.browserId.length > 64))) {
          return openingError("invalid_request", 400);
        }
        const network = await enforceAuthenticatedSessionGeoBinding(env, original, session);
        if (network) return openingError(network.status === 401 ? "session_network_changed" : "verification_unavailable", network.status);
        const path = new URL(original.url).pathname;
        const place = await locationForApp(env, { request: original, userId: session.user.id, path, subject: opening.subject });
        if (!place.allowed && place.needsBrowser && opening.state === "pending") {
          await env.DB.prepare("UPDATE app_openings SET state = 'awaiting_location' WHERE id = ? AND state = 'pending'").bind(id).run();
          return json({ state: "location_required", reason: place.reason, verificationUrl: openingLocationUrl(id) });
        }
        if (place.allowed && body.fingerprintEventId && fingerprintMode(env) !== "disabled") {
          const budget = await consumeBudget(env, `app_opening_fingerprint:${session.user.id}`, 20, 60_000);
          if (!budget) return openingError("verification_unavailable", 503);
          if (!budget.allowed) {
            return Response.json({ state: "device_required", error: "device_check_rate_limited", fingerprint: true,
              expiresAt: new Date(opening.expires_at).toISOString() },
            { status: 429, headers: { ...openingHeaders, "Retry-After": String(budget.retryAfter) } });
          }
        }
        const initial = opening.state;
        const claimed = await env.DB.prepare("UPDATE app_openings SET state = 'checking' WHERE id = ? AND state = ? AND expires_at > ?")
          .bind(id, initial, Date.now()).run();
        if (claimed.meta.changes !== 1) return json({ state: "checking", expiresAt: new Date(opening.expires_at).toISOString() }, 409);
        let denied: string[] = [];
        try {
          const posture = await evaluateDevicePostureGate(env, { userId: session.user.id, userEmail: session.user.email, subject: opening.subject });
          denied = !place.allowed ? ["location_denied", ...(place.reason ? [place.reason] : [])]
            : !posture.allowed ? ["device_posture_denied", ...posture.reasons]
            : await assessFingerprint(env, original, opening, session, body.fingerprintEventId ?? null, body.browserId).catch((error: unknown) => {
              if (fingerprintBlocksSignIn(env)) throw error;
              reportRequestFailure(error, "device_risk_unavailable");
              return [];
            });
        } catch (error) {
          await env.DB.prepare("UPDATE app_openings SET state = ? WHERE id = ? AND state = 'checking'").bind(initial, id).run();
          throw error;
        }
        opening.state = denied.length ? "denied" : "checked";
        opening.reasons = JSON.stringify(denied);
        const saved = await env.DB.prepare("UPDATE app_openings SET state = ?, reasons = ? WHERE id = ? AND state = 'checking'")
          .bind(opening.state, opening.reasons, id).run();
        if (saved.meta.changes && denied[0]) {
          const registrySlug = opening.subject.startsWith("app:");
          recordAppActivity(env, { subject: opening.subject, userId: session.user.id, kind: "opening", registrySlug,
            method: registrySlug ? "bookmark" : opening.subject.split(":", 1)[0]!, reason: denied[0] });
        }
      }
      const state = await stateFor(env, original, opening, session);
      if (!resume) return state;
      if ((await state.clone().json<{ state?: string }>()).state !== "ready") {
        return state.ok ? openingError("opening_incomplete", 409) : state;
      }
      // The browser proof may expire or a rule may change during the device or MFA check.
      // Keep the original request for another location check, especially for POST bindings.
      if (/^(oidc|saml|wsfed|swa):/.test(opening.subject)) {
        const path = new URL(original.url).pathname;
        const place = await locationForApp(env, { request: original, userId: session.user.id, path, subject: opening.subject }, "browser-denial");
        if (!place.allowed && place.needsBrowser) {
          const network = await enforceAuthenticatedSessionGeoBinding(env, original, session);
          if (network) return openingError(network.status === 401 ? "session_network_changed" : "verification_unavailable", network.status);
          const held = await env.DB.prepare(`UPDATE app_openings SET state = 'awaiting_location'
            WHERE id = ? AND state = 'checked' AND verified_method IS ? AND expires_at > ?`)
            .bind(id, opening.verified_method, Date.now()).run();
          if (held.meta.changes !== 1) return openingError("opening_incomplete", 409);
          const verificationUrl = openingLocationUrl(id);
          return opening.delivery === "json"
            ? json({ state: "location_required", verificationUrl }, 428)
            : new Response(null, { status: 303, headers: { ...openingHeaders, Location: verificationUrl } });
        }
      }
      const nextState = opening.delivery === "gateway" ? "gateway_handoff" : "consumed";
      const used = await env.DB.prepare(`UPDATE app_openings SET state = ?, body = NULL
        WHERE id = ? AND state = 'checked' AND verified_method IS ? AND expires_at > ?`)
        .bind(nextState, id, opening.verified_method, Date.now()).run();
      if (used.meta.changes !== 1) return openingError("opening_expired", 410);
      if (opening.delivery === "gateway") {
        const slug = opening.subject.slice("gateway:".length);
        const path = `/api/gateway/proxy/${encodeURIComponent(slug)}`;
        const cap = await sessionAbsoluteDeadline(env, session.session.token);
        const maxAge = Math.max(0, Math.floor((cap.getTime() - Date.now()) / 1000));
        return new Response(null, { status: 303, headers: { ...openingHeaders, Location: opening.destination,
          "Set-Cookie": `${GATEWAY_OPENING_COOKIE}=${id}; Path=${path}; Max-Age=${maxAge}; SameSite=Lax; HttpOnly${origin.startsWith("https:") ? "; Secure" : ""}`,
        } });
      }
      let execution: ExecutionContext | undefined;
      try { execution = context.executionCtx; } catch { /* Local tests may omit it. */ }
      const response = await dispatch(original, env, execution);
      return withOpeningHeaders(opening.delivery === "oauth" ? await oauthResult(env, original, opening, response) : response);
    } catch (error) {
      reportRequestFailure(error, "app_opening_unavailable");
      return openingError("verification_unavailable", 503);
    }
  });
  return routes;
}
