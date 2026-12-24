/**
 * OPAQUE endpoints (RFC 9807): the ONLY credential path where the wire
 * carries zero password material. The password never leaves the client and
 * the server stores no password, no hash, and no password-derived value —
 * only a password-protected credential record (sealed at rest).
 *
 * Registration is session-bound (the signed-in user enrolls their own
 * record), same-origin only, and needs a fresh proof from the acting session
 * so a stolen cookie cannot plant a password of the thief's choosing. Login
 * is public, rate-limited per IP and per account, single-transcript, and
 * resistant to user enumeration. Success issues a genuine Better Auth session with
 * the exact same signed cookie as the password sign-in.
 */

import { Hono } from "hono";
import type { Context } from "hono";
import type { Env } from "../env";
import { createAuth } from "./config";
import { issueLogin } from "./issue-login";
import { identifierKey } from "./login-codes";
import { beginCodeCheck, clearCodeFailures, codeLock, mfaBucket } from "../security/code-attempts";
import { authenticatorAllowed, authenticatorCodeValid } from "../mfa/authenticator-code";
import {
  base64Decode,
  base64Encode,
  opaqueBadRequest,
  opaqueConfig,
  opaqueIdentityFor,
  opaqueServer,
} from "./opaque";
import { sealString, unsealString } from "../crypto/sealed";
import { insertAuditEvent } from "../audit/store";
import { reportRequestFailure } from "../audit/request-context";
import { auditStandaloneOperation } from "../audit/store";
import { evaluateOpaqueLoginGate } from "./opaque-login";
import { evaluatePreAuthNetworkGate } from "../security/pre-auth-network-gate";
import { ENROLL_GATE_TTL_MS, getSessionMfaProof, mayEnrollFactor } from "../mfa/second-factor";
import { recordReputationOutcome } from "../policies/reputation";
import { sentByAnotherSite } from "../security/request-origin";
import { policyClientIp } from "../policies/password-entry";
import { consumeBudget, requestClientIp, resetBudget } from "../security/rate-budget";
import { hashSessionToken } from "../users/login-history";
import { notifySecurity } from "../users/notifications";

export const opaqueRoutes = new Hono<{ Bindings: Env }>();

const TRANSCRIPT_TTL_MS = 2 * 60 * 1000;

// ---------------------------------------------------------------------------
// Wire helpers: opaque messages travel as base64url strings inside JSON.
// ---------------------------------------------------------------------------

const WIRE_PATTERN = /^[A-Za-z0-9_-]{1,4096}$/;

/** OPAQUE JSON fields are base64url strings (1–4096 chars). */
export function wireToBase64(value: unknown): string {
  if (typeof value !== "string" || !WIRE_PATTERN.test(value)) {
    throw new Error("Malformed OPAQUE message");
  }
  return value;
}

function wireFromNumberArray(value: unknown): string {
  if (!Array.isArray(value) || !value.every((entry) => Number.isInteger(entry) && entry >= 0 && entry <= 255)) {
    throw new Error("Malformed OPAQUE message");
  }
  return base64Encode(Uint8Array.from(value as number[]));
}

async function requireSession(context: Context<{ Bindings: Env }>) {
  return await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
}

export async function storeCredentialRecord(env: Env, userId: string, identity: string, recordBytes: Uint8Array): Promise<void> {
  const sealed = await sealString(env, JSON.stringify(Array.from(recordBytes)), `opaque_record:${userId}`);
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO opaque_credential_records (user_id, record, credential_identifier, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (user_id) DO UPDATE SET record = excluded.record,
         credential_identifier = excluded.credential_identifier, updated_at = excluded.updated_at`,
    ).bind(userId, sealed, identity, now, now),
    // OPAQUE replaces the legacy credential password. Keeping a bootstrap hash
    // makes password confirmation (including MFA enrollment) ask for an obsolete
    // password that the user never chose. Retire it atomically with the record.
    env.DB.prepare(
      "UPDATE account SET password = NULL WHERE userId = ? AND providerId = 'credential'",
    ).bind(userId),
  ]);
}

export async function loadCredentialRecord(
  env: Env,
  userId: string,
): Promise<{ identity: string; record: Uint8Array } | null> {
  const row = await env.DB.prepare(
    "SELECT record, credential_identifier FROM opaque_credential_records WHERE user_id = ?",
  ).bind(userId).first<{ record: string; credential_identifier: string }>().catch(() => null);
  if (!row) return null;
  const plaintext = await unsealString(env, row.record, `opaque_record:${userId}`);
  const parsed = JSON.parse(plaintext) as unknown;
  const recordWire = typeof parsed === "string"
    ? parsed
    : Array.isArray(parsed)
      ? base64Encode(Uint8Array.from(parsed as number[]))
      : "";
  return { identity: row.credential_identifier, record: base64Decode(recordWire) };
}

async function lookupUser(
  env: Env,
  username: string,
): Promise<{ id: string; email: string } | null> {
  const normalized = username.trim().toLowerCase();
  if (!normalized || normalized.length > 256) return null;
  const row = await env.DB.prepare(
    `SELECT id, email FROM "user" WHERE lower(username) = ? OR lower(email) = ? LIMIT 1`,
  ).bind(normalized, normalized).first<{ id: string; email: string }>().catch(() => null);
  return row ?? null;
}

/** Seconds until the per-minute budgets start again. */
export function secondsToNextMinute(): string {
  return String(60 - Math.floor((Date.now() / 1000) % 60));
}

export async function rateBucket(env: Env, ip: string): Promise<boolean> {
  const nowMinute = Math.floor(Date.now() / 60_000);
  const result = await env.DB.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE
         WHEN fingerprint_lookup_limits.window_start = excluded.window_start
         THEN fingerprint_lookup_limits.request_count + 1
         ELSE 1
       END,
       window_start = excluded.window_start
     RETURNING request_count`,
  ).bind(`opaque_login:${ip}`, nowMinute).first<{ request_count: number }>();
  return (result?.request_count ?? Number.POSITIVE_INFINITY) <= 30;
}

// ---------------------------------------------------------------------------
// Password tries per account. The IP bucket alone lets a botnet guess one
// account's password at 30 tries per minute per address.
//
// The answer to /auth/start already tells whoever holds it if a password is
// right: a client that fails there never comes to /auth/finish, and neither
// does somebody who only wants to know. So the starts are what is counted, per
// address as it was typed, in fixed 15-minute windows; a finished sign-in
// clears the count. Past the limit a password is only looked at together with
// a right code from the account's authenticator app. Known or unknown, with or
// without an app, every address is counted and answered the same.
// ---------------------------------------------------------------------------

export const PASSWORD_TRY_LIMIT = 10;
export const PASSWORD_TRY_WINDOW_MS = 15 * 60 * 1000;

/** The counter of password tries for an address. */
export const passwordTryKey = (env: Env, identifier: string): Promise<string> => identifierKey(env, "password_try", identifier);

async function tellOwnerOfTries(env: Env, userId: string): Promise<void> {
  await notifySecurity(env, userId, {
    kind: "security_login_failures",
    title: "비밀번호 로그인 시도가 여러 번 있었어요",
    body: "잠시 동안 비밀번호만으로는 로그인할 수 없고, 인증 앱 코드도 함께 입력해야 해요. 직접 시도한 것이 아니라면 로그인 활동을 확인하고 비밀번호를 바꿔 주세요.",
    link: "/activity",
  }).catch(() => undefined);
  await insertAuditEvent(env, {
    id: crypto.randomUUID(),
    actor_user_id: null,
    target_user_id: userId,
    event_type: "authentication.opaque.throttled",
    outcome: "failure",
    request_path: "/api/opaque/auth/start",
  }).catch(() => undefined);
}

/** Work the caller must not be able to time. */
export async function afterAnswer(context: Context<{ Bindings: Env }>, work: Promise<unknown>): Promise<void> {
  const execution = (context as unknown as { executionCtx?: { waitUntil?: (promise: Promise<unknown>) => void } }).executionCtx;
  if (execution?.waitUntil) execution.waitUntil(work);
  else await work;
}

// ---------------------------------------------------------------------------
// Registration guards
// ---------------------------------------------------------------------------

function sameOrigin(context: Context<{ Bindings: Env }>): boolean {
  return context.req.header("origin") === new URL(context.env.AUTH_BASE_URL).origin;
}

/**
 * A fresh proof from the acting session, within ENROLL_GATE_TTL_MS:
 * the enrollment reverification (password + second factor), a second factor
 * or passkey verified on this very session (a passkey sign-in records one),
 * or a plaintext password sign-in that created this session (dev/legacy
 * accounts that still hold a credential hash and no OPAQUE record).
 */
async function hasFreshProof(
  env: Env,
  session: { user: { id: string }; session?: { token?: unknown } | null },
  hasCredentialPassword: boolean,
): Promise<boolean> {
  if (await mayEnrollFactor(env, session)) return true;
  const token = session.session?.token;
  if (typeof token !== "string" || token.length === 0 || token.length > 512) return false;
  const fresh = (at: string | null | undefined) => {
    const time = at ? Date.parse(at) : NaN;
    return Number.isFinite(time) && Date.now() - time <= ENROLL_GATE_TTL_MS && time <= Date.now() + 5_000;
  };
  const proof = await getSessionMfaProof(env, token).catch(() => null);
  if (proof && proof.userId === session.user.id && fresh(proof.verifiedAt)) return true;
  if (!hasCredentialPassword) return false;
  const login = await env.DB.prepare(
    `SELECT occurred_at AS occurredAt FROM login_history
     WHERE user_id = ? AND session_token_hash = ? AND method = 'password' ORDER BY occurred_at DESC LIMIT 1`,
  ).bind(session.user.id, await hashSessionToken(token)).first<{ occurredAt: string }>().catch(() => null);
  return fresh(login?.occurredAt);
}

/**
 * Whether the signed-in user may set a first OPAQUE record through this
 * endpoint. Replacing an existing record goes through /api/me/password,
 * which verifies the current one.
 */
async function registrationAllowed(
  env: Env,
  session: { user: { id: string }; session?: { token?: unknown } | null },
): Promise<"ok" | "exists" | "reauth"> {
  const existing = await env.DB.prepare("SELECT 1 AS present FROM opaque_credential_records WHERE user_id = ?")
    .bind(session.user.id).first<{ present: number }>().catch(() => ({ present: 1 }));
  if (existing) return "exists";
  const credential = await env.DB.prepare(
    "SELECT 1 AS present FROM account WHERE \"userId\" = ? AND providerId = 'credential' AND password IS NOT NULL LIMIT 1",
  ).bind(session.user.id).first<{ present: number }>().catch(() => null);
  return await hasFreshProof(env, session, Boolean(credential)) ? "ok" : "reauth";
}

async function registrationGate(context: Context<{ Bindings: Env }>) {
  if (!sameOrigin(context)) return { response: opaqueBadRequest(context, "Cross-origin OPAQUE registration is not allowed", 403) };
  const session = await requireSession(context);
  if (!session) return { response: opaqueBadRequest(context, "OPAQUE registration requires a session", 401) };
  const allowed = await registrationAllowed(context.env, session);
  if (allowed === "exists") return { response: opaqueBadRequest(context, "Existing credentials require password confirmation", 403) };
  if (allowed === "reauth") {
    return { response: context.json({ error: "Verify your identity again before setting a password", code: "reauthentication_required" }, 403) };
  }
  return { session };
}

// ---------------------------------------------------------------------------
// Registration (session-bound enrollment of the acting user)
// ---------------------------------------------------------------------------

opaqueRoutes.post("/api/opaque/register/start", async (context) => {
  const gate = await registrationGate(context);
  if (!gate.session) return gate.response;
  const session = gate.session;
  let body: unknown;
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The OPAQUE registration could not be processed"); }
  const value = (body ?? {}) as Record<string, unknown>;
  let wire: string;
  try { wire = wireToBase64(value.registrationRequest); } catch { return opaqueBadRequest(context, "The OPAQUE registration could not be processed"); }

  const config = opaqueConfig();
  const { RegistrationRequest, RegistrationRecord } = await import("@cloudflare/opaque-ts");
  const identity = opaqueIdentityFor(session.user.email);
  const { server } = await opaqueServer(context.env);
  const request = RegistrationRequest.deserialize(config, Array.from(base64Decode(wire)));
  const response = await server.registerInit(request, identity);
  if (response instanceof Error) return opaqueBadRequest(context, "The OPAQUE registration could not be processed");

  return auditStandaloneOperation(context.env, "opaque.register.start", "/api/opaque/register/start", async () => ({
    response: Response.json({
      registrationResponse: base64Encode(new Uint8Array(response.serialize())),
      credentialIdentifier: identity,
      serverIdentity: new URL(context.env.AUTH_BASE_URL).origin,
    }),
    actorUserId: session.user.id,
  }));
});

opaqueRoutes.post("/api/opaque/register/finish", async (context) => {
  const gate = await registrationGate(context);
  if (!gate.session) return gate.response;
  const session = gate.session;
  let body: unknown;
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The OPAQUE registration could not be processed"); }
  const value = (body ?? {}) as Record<string, unknown>;
  let recordBytes: Uint8Array;
  try { recordBytes = base64Decode(wireToBase64(value.record)); } catch { return opaqueBadRequest(context, "The OPAQUE registration could not be processed"); }
  try {
    // Validate the record parses before storing.
    const { RegistrationRecord } = await import("@cloudflare/opaque-ts");
    RegistrationRecord.deserialize(opaqueConfig(), Array.from(recordBytes));
  } catch {
    return opaqueBadRequest(context, "The OPAQUE registration could not be processed");
  }
  // A session alone is sufficient for first enrollment, never replacement.
  // INSERT (rather than a preceding existence check) closes concurrent races.
  const sealed = await sealString(context.env, JSON.stringify(Array.from(recordBytes)), `opaque_record:${session.user.id}`);
  const now = new Date().toISOString();
  const inserted = await context.env.DB.prepare(
    `INSERT INTO opaque_credential_records (user_id, record, credential_identifier, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id) DO NOTHING`,
  ).bind(session.user.id, sealed, opaqueIdentityFor(session.user.email), now, now).run();
  if (inserted.meta.changes !== 1) return opaqueBadRequest(context, "Existing credentials require password confirmation", 403);
  return auditStandaloneOperation(context.env, "opaque.register.finish", "/api/opaque/register/finish", async () => ({
    response: Response.json({ registered: true }, { status: 201 }),
    actorUserId: session.user.id,
  }));
});

// ---------------------------------------------------------------------------
// Login (public, zero-password)
// ---------------------------------------------------------------------------

opaqueRoutes.post("/api/opaque/auth/start", async (context) => {
  context.header("Cache-Control", "no-store");
  if (sentByAnotherSite(context.env, context.req.raw.headers)) return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 403);
  const pre = await evaluatePreAuthNetworkGate(context.env, context.req.raw, { enforceDefaultIpReputation: false });
  if (!pre.allowed) return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 403);
  try {
  let body: unknown;
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The OPAQUE authentication could not be processed"); }
  const value = (body ?? {}) as Record<string, unknown>;
  const username = typeof value.username === "string" ? value.username.trim().toLowerCase() : "";
  let ke1Wire: string;
  try { ke1Wire = wireToBase64(value.ke1); } catch { return opaqueBadRequest(context, "The OPAQUE authentication could not be processed"); }
  // Device-risk contract: event ids only; a sealed result is explicitly
  // rejected, matching the password/username/passkey login endpoints.
  let fingerprintEventId: string | null = null;
  if (value.fingerprint !== undefined) {
    const fingerprint = (value.fingerprint ?? {}) as Record<string, unknown>;
    if (typeof fingerprint !== "object" || fingerprint.sealed_result !== undefined || value.sealed_result !== undefined) {
      return context.json({ error: "Sealed Fingerprint results are not configured; use event_id" }, { status: 400 });
    }
    if (typeof fingerprint.event_id === "string" && fingerprint.event_id.length >= 1 && fingerprint.event_id.length <= 256) {
      fingerprintEventId = fingerprint.event_id;
    }
  }
  if (!username || username.length > 256) {
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed");
  }
  if (!(await rateBucket(context.env, requestClientIp(context.req.raw)))) {
    return context.json({ error: "Too many authentication attempts; retry later" }, 429, { "Retry-After": secondsToNextMinute() });
  }

  const authenticatorCode = typeof value.authenticatorCode === "string" ? value.authenticatorCode.trim() : null;

  const config = opaqueConfig();
  const { KE1, RegistrationRecord } = await import("@cloudflare/opaque-ts");
  let parsed: InstanceType<typeof KE1>;
  try {
    parsed = KE1.deserialize(config, Array.from(base64Decode(ke1Wire)));
  } catch {
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed");
  }
  const { server } = await opaqueServer(context.env);
  const serverIdentity = new URL(context.env.AUTH_BASE_URL).origin;

  const user = await lookupUser(context.env, username);
  // Without the record the exchange still runs to its end and fails like a wrong password.
  let withheld = false;
  let authenticator = false;
  if (authenticatorCode === null) {
    const tries = await consumeBudget(context.env, await passwordTryKey(context.env, username), PASSWORD_TRY_LIMIT, PASSWORD_TRY_WINDOW_MS);
    if (!tries) throw new Error("Password tries could not be counted");
    if (tries.count === PASSWORD_TRY_LIMIT && user) await afterAnswer(context, tellOwnerOfTries(context.env, user.id));
    if (!tries.allowed) {
      if (authenticatorAllowed(context.env)) {
        return context.json({ error: "Enter the password together with an authenticator code", code: "authenticator_required" }, 403);
      }
      withheld = true;
    }
  } else {
    const check = await beginCodeCheck(context.env, await identifierKey(context.env, "password_code", username));
    if (check instanceof Response) return check;
    // The client may never finish a wrong password exchange. Count starts and
    // clear only after BOTH proofs, so lock timing cannot identify a valid TOTP.
    await check.wrong();
    // A live MFA lock also applies here. Keep the start indistinguishable from
    // an unknown address, since the client has proved neither factor yet.
    const locked = await codeLock(context.env, mfaBucket(user?.id ?? ""));
    authenticator = await authenticatorCodeValid(context.env, locked ? null : user?.id ?? null, authenticatorCode);
    withheld = !authenticator;
  }
  const stored = user ? await loadCredentialRecord(context.env, user.id) : null;
  // Enumeration resistance: the transcript always binds the identifier the
  // caller typed, and the response echoes only that value. A real record is
  // used only when it was enrolled under exactly this identifier (the
  // lowercased email); an unknown identifier, an account without an OPAQUE
  // record, or a username entry gets a fake record, so the client-side proof
  // fails identically and no response field reveals whether the account exists.
  const usable = !withheld && stored && stored.identity === username ? stored : null;
  const record = usable
    ? RegistrationRecord.deserialize(config, Array.from(usable.record))
    : await RegistrationRecord.createFake(config);

  const init = await server.authInit(parsed, record, username, username);
  if (init instanceof Error) {
    reportRequestFailure(init, "opaque_auth_start");
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed");
  }

  await context.env.DB.prepare("DELETE FROM opaque_login_transcripts WHERE expires_at < ?")
    .bind(new Date().toISOString()).run();
  const transcriptId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + TRANSCRIPT_TTL_MS).toISOString();
  await context.env.DB.prepare(
    `INSERT INTO opaque_login_transcripts (id, user_id, client_identity, expected, created_at, expires_at, fingerprint_event_id)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    transcriptId,
    usable ? user!.id : null,
    username,
    JSON.stringify(Array.from(init.expected.serialize())),
    new Date().toISOString(),
    expiresAt,
    fingerprintEventId,
  ).run();
  if (authenticator && usable) {
    await context.env.DB.prepare("UPDATE opaque_login_transcripts SET authenticator = 1 WHERE id = ?").bind(transcriptId).run();
  }

  return Response.json({
    ke2: base64Encode(new Uint8Array(init.ke2.serialize())),
    credentialIdentifier: username,
    serverIdentity,
    transcriptId,
  });
  } catch (error) {
    // Nothing the caller sent can end here, for a known or an unknown address:
    // the server failed, and the person may simply try again.
    reportRequestFailure(error, "opaque_auth_start");
    return context.json({ error: "Sign-in is temporarily unavailable" }, 503);
  }
});

opaqueRoutes.post("/api/opaque/auth/finish", async (context) => {
  context.header("Cache-Control", "no-store");
  // A page elsewhere can carry a transcript its own server started, so the failure would be counted here.
  if (sentByAnotherSite(context.env, context.req.raw.headers)) return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 403);
  let body: unknown;
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The OPAQUE authentication could not be processed"); }
  const value = (body ?? {}) as Record<string, unknown>;
  const username = typeof value.username === "string" ? value.username.trim().toLowerCase() : "";
  const transcriptId = typeof value.transcriptId === "string" && value.transcriptId.length <= 64 ? value.transcriptId : "";
  let ke3Bytes: Uint8Array;
  try { ke3Bytes = base64Decode(wireToBase64(value.ke3)); } catch { return opaqueBadRequest(context, "The OPAQUE authentication could not be processed"); }
  if (!(await rateBucket(context.env, requestClientIp(context.req.raw)))) {
    return context.json({ error: "Too many authentication attempts; retry later" }, 429, { "Retry-After": secondsToNextMinute() });
  }

  if (!transcriptId || !username) return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
  const transcriptRow = await context.env.DB.prepare(
    `DELETE FROM opaque_login_transcripts WHERE id = ? AND expires_at > ?
     RETURNING *`,
  ).bind(transcriptId, new Date().toISOString()).first<{ user_id: string; client_identity: string; expected: string; fingerprint_event_id: string | null; authenticator?: number }>().catch((error) => {
    reportRequestFailure(error, "opaque_auth_finish");
    return null;
  });
  const policyIp = policyClientIp(context.req.raw);
  if (!transcriptRow) return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
  if (!transcriptRow.user_id) {
    // An unknown or unenrolled identifier: a failed attempt from this source.
    await recordReputationOutcome(context.env, policyIp, null, false).catch(() => undefined);
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
  }

  const config = opaqueConfig();
  const { KE3, ExpectedAuthResult } = await import("@cloudflare/opaque-ts");
  const { server } = await opaqueServer(context.env);
  let finish: ReturnType<typeof server.authFinish>;
  try {
    const expected = ExpectedAuthResult.deserialize(config, JSON.parse(transcriptRow.expected) as number[]);
    finish = server.authFinish(KE3.deserialize(config, Array.from(ke3Bytes)), expected);
  } catch {
    // A malformed KE3 must look exactly like a failed proof (401), never a 500
    // that would distinguish a real account's transcript from an unknown one.
    finish = new Error("Malformed OPAQUE message");
  }
  if (finish instanceof Error) {
    await recordReputationOutcome(context.env, policyIp, transcriptRow.user_id, false).catch(() => undefined);
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
  }

  // The login gate: account state plus the shared device-risk pipeline, run
  // after the cryptography succeeds and before any session issues. Denials
  // are indistinguishable to the caller, except that a refused device is told
  // when the authenticator app would get it in.
  const authenticator = transcriptRow.authenticator === 1;
  const gate = await evaluateOpaqueLoginGate(context.env, {
    userId: transcriptRow.user_id,
    eventId: transcriptRow.fingerprint_event_id,
    request: context.req.raw,
    contextPath: "/api/opaque/auth/finish",
    authenticator,
  });
  if (!gate.allowed) {
    try {
      await insertAuditEvent(context.env, {
        id: crypto.randomUUID(),
        actor_user_id: transcriptRow.user_id,
        target_user_id: transcriptRow.user_id,
        event_type: "authentication.opaque.login",
        outcome: "failure",
        request_path: "/api/opaque/auth/finish",
      });
    } catch {
      // The denial stands regardless; the audit gap is visible in logs.
    }
    if (gate.action === "authenticator") {
      return context.json({ error: "Enter the password together with an authenticator code", code: "authenticator_required" }, 403);
    }
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 403);
  }

  if (authenticator) {
    // Both factors are now proven. Respect any lock set during the exchange
    // and clear only the completed MFA failures on a successful proof.
    const check = await beginCodeCheck(context.env, mfaBucket(transcriptRow.user_id));
    if (check instanceof Response) return check;
    await check.success();
  }
  const response = await issueLogin(context, {
    userId: transcriptRow.user_id,
    method: "password",
    authenticator,
    gate,
    rememberMe: value.rememberMe,
    requestPath: "/api/opaque/auth/finish",
    eventType: "authentication.opaque.login",
    unavailable: () => opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 503),
  });
  // For the address the tries were counted under, never the one this request names.
  if (response.ok) {
    await resetBudget(context.env, await passwordTryKey(context.env, transcriptRow.client_identity));
    if (authenticator) await clearCodeFailures(context.env, await identifierKey(context.env, "password_code", transcriptRow.client_identity));
  }
  return response;
});
