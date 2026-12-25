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
import { alertRiskyLogin } from "../security/risky-login-alert";
import { authenticatorAllowed, authenticatorCodeValid } from "../mfa/authenticator-code";
import { releaseTotp, spendTotp, totpOnceKey } from "../access/app-opening-store";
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
import { sealLoginHint } from "./opaque-login-hint";
import {
  addNameRecords, credentialRecords, moveAddressStatements, nameTicket, namesOf, offerNameRecords, openRecord, recordDigest, replaceNameRecords,
  sealNameRecord, signInNames, stageNameRecords, takeWait, waitForSecondFactor, type NameTicket, type StagedRecord,
} from "./opaque-names";
import { sessionChallengeBlocks } from "../security/step-up";
import { consumeActivationStatement, type OpenActivation } from "../security/account-activation";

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

/**
 * Sets the password: the record of `identity` (the address) and, in `others`,
 * the records of the account's other sign-in names, made with the same
 * password. Every earlier name record goes; a name without one in `others`
 * gets its record at the next sign-in.
 */
export async function storeCredentialRecord(
  env: Env, userId: string, identity: string, recordBytes: Uint8Array, link?: OpenActivation,
  others: Array<{ identity: string; record: Uint8Array }> = [],
): Promise<boolean> {
  const sealed = await sealString(env, JSON.stringify(Array.from(recordBytes)), `opaque_record:${userId}`);
  const now = new Date().toISOString();
  const named = await Promise.all(others.filter((other) => other.identity !== identity)
    .map((other) => sealNameRecord(env, userId, other.identity, other.record, sealed)));
  const db = env.DB;
  const results = await db.batch([
    ...(link ? [consumeActivationStatement(env, link, now)] : []),
    env.DB.prepare(
      `INSERT INTO opaque_credential_records (user_id, record, credential_identifier, created_at, updated_at)
       SELECT ?, ?, ?, ?, ? ${link ? "WHERE changes() = 1" : ""}
       ON CONFLICT (user_id) DO UPDATE SET record = excluded.record,
         credential_identifier = excluded.credential_identifier, updated_at = excluded.updated_at`,
    ).bind(userId, sealed, identity, now, now),
    // OPAQUE replaces the legacy credential password. Keeping a bootstrap hash
    // makes password confirmation (including MFA enrollment) ask for an obsolete
    // password that the user never chose. Retire it atomically with the record.
    env.DB.prepare(
      "UPDATE account SET password = NULL WHERE userId = ? AND providerId = 'credential' AND changes() = 1",
    ).bind(userId),
    ...replaceNameRecords(env, userId, sealed, named, now),
  ]);
  if (link && results[0]?.meta.changes === 1) {
    await db.batch([
      db.prepare('DELETE FROM "session" WHERE "userId" = ?').bind(userId),
      db.prepare("UPDATE trusted_devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId),
    ]);
  }
  return results[0]?.meta.changes === 1;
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
): Promise<{ id: string; names: string[] } | null> {
  const normalized = username.trim().toLowerCase();
  if (!normalized || normalized.length > 256) return null;
  // Mail-shaped identifiers belong to the mailbox namespace, including for
  // accounts provisioned under a legacy mail-shaped username.
  const column = normalized.includes("@") ? "email" : "username";
  const row = await env.DB.prepare(`SELECT id, lower(email) AS email, lower(username) AS username FROM "user" WHERE lower(${column}) = ? LIMIT 1`)
    .bind(normalized).first<{ id: string; email: string | null; username: string | null }>().catch(() => null);
  return row ? { id: row.id, names: namesOf(row) } : null;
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
// without an app, every address is counted and answered the same. There is
// deliberately no account-wide budget: anonymous starts on one alias would
// then keep the owner out under every alias.
// ---------------------------------------------------------------------------

export const PASSWORD_TRY_LIMIT = 10;
export const PASSWORD_TRY_WINDOW_MS = 15 * 60 * 1000;

/** The counter of password tries for an address. */
export const passwordTryKey = (env: Env, identifier: string): Promise<string> => identifierKey(env, "password_try", identifier);

/**
 * Password proofs from a signed-in session (MFA enrollment gate, password
 * change) share one budget per account, as large as a typed name's at sign-in.
 * A stolen session would otherwise guess at the per-minute rate all day. The
 * key is separate from sign-in, so it never locks the owner out of signing in.
 */
const sessionPasswordTryKey = (env: Env, userId: string): Promise<string> => identifierKey(env, "session_password_try", userId);

export async function sessionPasswordTry(context: Context<{ Bindings: Env }>, userId: string): Promise<Response | null> {
  const tries = await consumeBudget(context.env, await sessionPasswordTryKey(context.env, userId), PASSWORD_TRY_LIMIT, PASSWORD_TRY_WINDOW_MS);
  if (!tries) return context.json({ error: "비밀번호를 확인할 수 없어요. 잠시 후 다시 시도하세요." }, 503);
  if (tries.allowed) return null;
  return context.json(
    { error: "비밀번호 확인을 너무 많이 시도했어요. 잠시 후 다시 시도하세요.", code: "password_tries_exceeded", retryAfter: tries.retryAfter },
    429,
    { "Retry-After": String(tries.retryAfter) },
  );
}

export async function clearSessionPasswordTries(env: Env, userId: string): Promise<void> {
  await resetBudget(env, await sessionPasswordTryKey(env, userId));
}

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
  const { RegistrationRequest } = await import("@cloudflare/opaque-ts");
  const { server } = await opaqueServer(context.env);
  const request = RegistrationRequest.deserialize(config, Array.from(base64Decode(wire)));
  // The account address can change between start and finish. Pin the first
  // enrollment identifier until a record has been stored for this account.
  const pinned = await context.env.DB.prepare(`INSERT INTO opaque_registration_identities (user_id, credential_identifier)
    VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET user_id = excluded.user_id RETURNING credential_identifier`)
    .bind(session.user.id, opaqueIdentityFor(session.user.email)).first<{ credential_identifier: string }>();
  if (!pinned) return opaqueBadRequest(context, "The OPAQUE registration could not be processed", 503);
  const identity = pinned.credential_identifier;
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
  // INSERT (rather than a preceding existence check) closes concurrent races.
  const sealed = await sealString(context.env, JSON.stringify(Array.from(recordBytes)), `opaque_record:${session.user.id}`);
  const now = new Date().toISOString();
  const db = context.env.DB;
  const [inserted] = await db.batch([db.prepare(
    `INSERT INTO opaque_credential_records (user_id, record, credential_identifier, created_at, updated_at)
     SELECT user_id, ?, credential_identifier, ?, ? FROM opaque_registration_identities WHERE user_id = ?
     ON CONFLICT(user_id) DO NOTHING`,
  ).bind(sealed, now, now, session.user.id),
  db.prepare("DELETE FROM opaque_registration_identities WHERE user_id = ? AND changes() = 1").bind(session.user.id),
  ...replaceNameRecords(context.env, session.user.id, sealed, [], now)]);
  if (inserted?.meta.changes !== 1) return opaqueBadRequest(context, "The OPAQUE registration could not be processed", 403);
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
  // The OPRF key comes from the identifier, so the name typed is the
  // identifier: the evaluation is then the same for a known, an unknown and a
  // renamed name, and differs between two names of one account. A name has
  // its own record once a client that held the password made one for it.
  const records = user ? await credentialRecords(context.env, user.id) : [];
  const own = records.find((entry) => entry.identity === username);
  // The one exception keeps the password working when no current name of the
  // account has a record (an administrator or the directory replaced the
  // address, and the person has not signed in since): the address is answered
  // under the name the password was set under. That links the two names until
  // the next sign-in gives the address a record of its own.
  const fallback = !own && user && username === user.names[0] && !records.some((entry) => user.names.includes(entry.identity))
    ? records.find((entry) => entry.primary)
    : undefined;
  const chosen = own ?? fallback;
  const identity = chosen?.identity ?? username;
  const withHint = value.loginHint === true;
  // The public response echoes the lookup name. When the identity differs,
  // only a client that knows the password can read it from the hint.
  const usable = !withheld && chosen && (withHint || identity === username) ? chosen : null;
  const record = usable
    ? RegistrationRecord.deserialize(config, Array.from(await openRecord(context.env, user!.id, usable, records.find((entry) => entry.primary)?.sealed)))
    : await RegistrationRecord.createFake(config);

  const init = await server.authInit(parsed, record, identity, identity);
  if (init instanceof Error) {
    reportRequestFailure(init, "opaque_auth_start");
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed");
  }

  await context.env.DB.prepare("DELETE FROM opaque_login_transcripts WHERE expires_at < ?")
    .bind(new Date().toISOString()).run();
  const transcriptId = crypto.randomUUID();
  const hint = withHint ? base64Encode(await sealLoginHint(record.masking_key, identity, username, transcriptId)) : undefined;
  const expiresAt = new Date(Date.now() + TRANSCRIPT_TTL_MS).toISOString();
  // The finish holds only while this exact record is still the account's, so
  // a sign-in started before a password change or reset cannot end after it.
  await context.env.DB.prepare(
    `INSERT INTO opaque_login_transcripts (id, user_id, client_identity, expected, created_at, expires_at, fingerprint_event_id,
       record_digest, credential_request)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    transcriptId,
    usable ? user!.id : null,
    username,
    JSON.stringify(Array.from(init.expected.serialize())),
    new Date().toISOString(),
    expiresAt,
    fingerprintEventId,
    usable ? await recordDigest(usable.sealed) : null,
    base64Encode(new Uint8Array(parsed.request.serialize())),
  ).run();
  if (authenticator && authenticatorCode && usable) {
    await context.env.DB.prepare("UPDATE opaque_login_transcripts SET authenticator = 1, authenticator_use = ? WHERE id = ?")
      .bind(await totpOnceKey(context.env, user!.id, authenticatorCode), transcriptId).run();
  }

  return Response.json({
    ke2: base64Encode(new Uint8Array(init.ke2.serialize())),
    credentialIdentifier: username,
    ...(hint ? { loginHint: hint } : {}),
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
  ).bind(transcriptId, new Date().toISOString()).first<{
    user_id: string; client_identity: string; expected: string; fingerprint_event_id: string | null; authenticator?: number;
    authenticator_use?: string | null; record_digest?: string | null; credential_request?: string | null;
  }>().catch((error) => {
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
  if (transcriptRow.client_identity !== username || (await lookupUser(context.env, username))?.id !== transcriptRow.user_id) {
    return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
  }
  // The password changed, was reset or removed since the start: the old one proves nothing now.
  if (!await recordStillHeld(context.env, transcriptRow.user_id, transcriptRow.record_digest)) {
    await recordReputationOutcome(context.env, policyIp, transcriptRow.user_id, false).catch(() => undefined);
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
  // The page asks the device agent only once the password has proved right here, so a wrong one costs no
  // identification: the event comes with the finish. One sent with the start (earlier pages) still counts.
  const finishProof = (value.fingerprint ?? null) as { event_id?: unknown; browser_id?: unknown } | null;
  const finishEvent = finishProof && typeof finishProof === "object" && typeof finishProof.event_id === "string" &&
    finishProof.event_id.length >= 1 && finishProof.event_id.length <= 256 ? finishProof.event_id : null;
  const gate = await evaluateOpaqueLoginGate(context.env, {
    userId: transcriptRow.user_id,
    eventId: finishEvent ?? transcriptRow.fingerprint_event_id,
    browserId: finishProof && typeof finishProof === "object" ? finishProof.browser_id : undefined,
    request: context.req.raw,
    contextPath: "/api/opaque/auth/finish",
    authenticator,
    method: "password",
  });
  if (!gate.allowed) {
    if (gate.unchecked) await alertRiskyLogin(context.env, { userId: transcriptRow.user_id, from: context.req.raw,
      reasons: gate.reasons, outcome: gate.action === "authenticator" ? "waiting" : "blocked", proof: "password", riskDetected: true });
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
    // Another sign-in was opened with this code since the start: it is a wrong one now.
    if (!transcriptRow.authenticator_use || !await spendTotp(context.env, transcriptRow.authenticator_use)) {
      await check.cancel();
      return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
    }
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
  if (!response.ok && transcriptRow.authenticator_use) await releaseTotp(context.env, transcriptRow.authenticator_use);
  // For the address the tries were counted under, never the one this request names.
  if (response.ok) {
    // A change, reset or lockdown that committed while the session was being
    // issued: the session goes again (one committing later ends it itself).
    if (!await recordStillHeld(context.env, transcriptRow.user_id, transcriptRow.record_digest)) {
      const issued = await response.clone().json().then((answer) => (answer as { token?: unknown } | null)?.token, () => null);
      if (typeof issued === "string") await context.env.DB.prepare('DELETE FROM "session" WHERE token = ?').bind(issued).run();
      return opaqueBadRequest(context, "The OPAQUE authentication could not be processed", 401);
    }
    await resetBudget(context.env, await passwordTryKey(context.env, transcriptRow.client_identity));
    if (authenticator) await clearCodeFailures(context.env, await identifierKey(context.env, "password_code", transcriptRow.client_identity));
    return await withNameOffer(context.env, response, transcriptRow.user_id, transcriptRow.credential_request ?? null, transcriptRow.record_digest ?? null);
  }
  return response;
});

/** Whether the record an exchange started with (by its digest) is still one the account's password opens. */
export async function recordStillHeld(env: Env, userId: string, digest: string | null | undefined): Promise<boolean> {
  if (!digest) return false;
  for (const record of await credentialRecords(env, userId)) if (await recordDigest(record.sealed) === digest) return true;
  return false;
}

/**
 * The password was just proved: a sign-in answer names the account's names
 * that have no record yet, with the ticket to add them (/api/opaque/names/*).
 * A session that still owes its second factor is offered nothing; the offer
 * waits for the factor (/api/opaque/names/offer). A failure here never fails
 * the sign-in.
 */
async function withNameOffer(env: Env, response: Response, userId: string, blinded: string | null, digest: string | null): Promise<Response> {
  try {
    const body = await response.clone().json() as Record<string, unknown>;
    if (typeof body.token !== "string") return response;
    if (body.stepUpChallenge) {
      await waitForSecondFactor(env, userId, body.token, blinded, digest);
      return response;
    }
    const offer = await offerNameRecords(env, userId, body.token, blinded, [], digest);
    if (!offer) return response;
    const headers = new Headers();
    response.headers.forEach((value, name) => { if (name.toLowerCase() !== "set-cookie") headers.set(name, value); });
    for (const cookie of response.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
    return new Response(JSON.stringify({ ...body, signInNames: offer }), { status: response.status, headers });
  } catch (error) {
    reportRequestFailure(error, "opaque_auth_finish");
    return response;
  }
}

// ---------------------------------------------------------------------------
// Records for further sign-in names, from a client that just proved the password.
//
//   names/start    the server evaluates the blinded password of that proof under
//                  each name: a record can only be made from that password.
//   names/finish   the records, each with a KE1 against itself; answered with KE2s.
//   names/confirm  the KE3s; only a record an exchange showed to open is stored.
// ---------------------------------------------------------------------------

async function nameTicketGate(context: Context<{ Bindings: Env }>, consume: boolean) {
  context.header("Cache-Control", "no-store");
  if (!sameOrigin(context)) return { response: opaqueBadRequest(context, "The OPAQUE registration could not be processed", 403) };
  if (!(await rateBucket(context.env, `names:${requestClientIp(context.req.raw)}`))) {
    return { response: context.json({ error: "Too many attempts; retry later" }, 429, { "Retry-After": secondsToNextMinute() }) };
  }
  const session = await requireSession(context);
  if (!session) return { response: opaqueBadRequest(context, "OPAQUE registration requires a session", 401) };
  // A session issued for the password alone adds nothing until its second factor is in.
  if (await sessionChallengeBlocks(context.env, session.session.token)) {
    return { response: context.json({ error: "Complete the additional verification first", code: "step_up_required" }, 403) };
  }
  let body: Record<string, unknown>;
  try { body = (await context.req.json() ?? {}) as Record<string, unknown>; } catch { body = {}; }
  const ticket = await nameTicket(context.env, body.ticket, session.session.token, consume);
  if (!ticket || ticket.userId !== session.user.id) return { response: opaqueBadRequest(context, "The OPAQUE registration could not be processed", 403) };
  return { ticket, body, ticketValue: body.ticket as string };
}

/** `[{credentialIdentifier, <field>}]`, each name at most once and, with `allowed`, only names from it. */
export function namedWire(value: unknown, field: string, allowed: readonly string[] | null): Array<{ identity: string; wire: string }> | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > 8) return null;
  const entries: Array<{ identity: string; wire: string }> = [];
  for (const entry of value) {
    const item = (entry ?? {}) as Record<string, unknown>;
    const identity = item.credentialIdentifier;
    if (typeof identity !== "string" || identity.length === 0 || identity.length > 256) return null;
    if ((allowed && !allowed.includes(identity)) || entries.some((seen) => seen.identity === identity)) return null;
    try { entries.push({ identity, wire: wireToBase64(item[field]) }); } catch { return null; }
  }
  return entries;
}

const ticketNames = (ticket: NameTicket) => [...ticket.names, ...ticket.pending];

/**
 * After a password sign-in that owed a second factor, once that factor is in:
 * the offer the sign-in itself could not make, for the password it proved
 * (still the account's) and its blinded password. Once per sign-in.
 */
opaqueRoutes.post("/api/opaque/names/offer", async (context) => {
  context.header("Cache-Control", "no-store");
  if (!sameOrigin(context)) return notProcessed(context, 403);
  if (!(await rateBucket(context.env, `names:${requestClientIp(context.req.raw)}`))) {
    return context.json({ error: "Too many attempts; retry later" }, 429, { "Retry-After": secondsToNextMinute() });
  }
  const session = await requireSession(context);
  if (!session) return opaqueBadRequest(context, "OPAQUE registration requires a session", 401);
  if (await sessionChallengeBlocks(context.env, session.session.token)) {
    return context.json({ error: "Complete the additional verification first", code: "step_up_required" }, 403);
  }
  const waiting = await takeWait(context.env, session.user.id, session.session.token);
  if (!waiting || !await recordStillHeld(context.env, session.user.id, waiting.digest)) return context.json({});
  const offer = await offerNameRecords(context.env, session.user.id, session.session.token, waiting.blinded, [], waiting.digest);
  return context.json(offer ? { signInNames: offer } : {});
});
const notProcessed = (context: Context<{ Bindings: Env }>, status: 400 | 403 = 400) => opaqueBadRequest(context, "The OPAQUE registration could not be processed", status);

opaqueRoutes.post("/api/opaque/names/start", async (context) => {
  const gate = await nameTicketGate(context, false);
  if (!gate.ticket) return gate.response;
  const allowed = ticketNames(gate.ticket);
  const listed = Array.isArray(gate.body.credentialIdentifiers) ? gate.body.credentialIdentifiers
    : Array.isArray(gate.body.registrations) ? gate.body.registrations.map((entry) => (entry as { credentialIdentifier?: unknown } | null)?.credentialIdentifier)
      : [];
  const names = listed.filter((name, index) => typeof name === "string" && listed.indexOf(name) === index) as string[];
  if (names.length === 0 || names.length !== listed.length || names.some((name) => !allowed.includes(name)) || !gate.ticket.blinded) return notProcessed(context);
  const config = opaqueConfig();
  const { RegistrationRequest } = await import("@cloudflare/opaque-ts");
  const { server } = await opaqueServer(context.env);
  const registrations: Array<{ credentialIdentifier: string; registrationResponse: string }> = [];
  for (const identity of names) {
    let response;
    try { response = await server.registerInit(RegistrationRequest.deserialize(config, Array.from(base64Decode(gate.ticket.blinded))), identity); }
    catch { return notProcessed(context); }
    if (response instanceof Error) return notProcessed(context);
    registrations.push({ credentialIdentifier: identity, registrationResponse: base64Encode(new Uint8Array(response.serialize())) });
  }
  return context.json({ serverIdentity: new URL(context.env.AUTH_BASE_URL).origin, registrations });
});

opaqueRoutes.post("/api/opaque/names/finish", async (context) => {
  const gate = await nameTicketGate(context, false);
  if (!gate.ticket) return gate.response;
  const ticket = gate.ticket;
  const records = namedWire(gate.body.records, "record", ticketNames(ticket));
  if (!records) return notProcessed(context);
  const config = opaqueConfig();
  const { KE1, RegistrationRecord } = await import("@cloudflare/opaque-ts");
  const { server } = await opaqueServer(context.env);
  const staged: StagedRecord[] = [];
  const verifications: Array<{ credentialIdentifier: string; ke2: string; freshKe2: string }> = [];
  for (const [index, { identity, wire }] of records.entries()) {
    const bytes = base64Decode(wire);
    const entry = (gate.body.records as unknown[])[index] as { ke1?: unknown; freshKe1?: unknown };
    let bound;
    let fresh;
    try {
      // Two exchanges against the new record: one with the proof's own blinded
      // password, one with a blinded password of the client's own. A record
      // made with another password than the proved one fails one of them,
      // unless the client skips the OPRF (see docs for what that leaves).
      const ke1 = KE1.deserialize(config, Array.from(base64Decode(wireToBase64(entry.ke1))));
      const freshKe1 = KE1.deserialize(config, Array.from(base64Decode(wireToBase64(entry.freshKe1))));
      if (base64Encode(new Uint8Array(ke1.request.serialize())) !== ticket.blinded) return notProcessed(context);
      if (base64Encode(new Uint8Array(freshKe1.request.serialize())) === ticket.blinded) return notProcessed(context);
      const record = RegistrationRecord.deserialize(config, Array.from(bytes));
      bound = await server.authInit(ke1, record, identity, identity);
      fresh = await server.authInit(freshKe1, record, identity, identity);
    } catch { return notProcessed(context); }
    if (bound instanceof Error || fresh instanceof Error) return notProcessed(context);
    const { sealed } = await sealNameRecord(context.env, ticket.userId, identity, bytes, ticket.snapshot);
    staged.push({ identity, sealed, expected: bound.expected.serialize(), freshExpected: fresh.expected.serialize() });
    verifications.push({ credentialIdentifier: identity, ke2: base64Encode(new Uint8Array(bound.ke2.serialize())), freshKe2: base64Encode(new Uint8Array(fresh.ke2.serialize())) });
  }
  if (!await stageNameRecords(context.env, gate.ticketValue, staged)) return notProcessed(context, 403);
  return context.json({ serverIdentity: new URL(context.env.AUTH_BASE_URL).origin, verifications });
});

opaqueRoutes.post("/api/opaque/names/confirm", async (context) => {
  const gate = await nameTicketGate(context, true);
  if (!gate.ticket) return gate.response;
  const ticket = gate.ticket;
  const proofs = Array.isArray(gate.body.proofs) && gate.body.proofs.length === 0 ? [] : namedWire(gate.body.proofs, "ke3", ticketNames(ticket));
  if (!proofs) return notProcessed(context);
  const config = opaqueConfig();
  const { KE3, ExpectedAuthResult } = await import("@cloudflare/opaque-ts");
  const { server } = await opaqueServer(context.env);
  const finished = (ke3: unknown, expected: number[] | undefined) => {
    try { return Array.isArray(expected) && !(server.authFinish(KE3.deserialize(config, Array.from(base64Decode(wireToBase64(ke3)))), ExpectedAuthResult.deserialize(config, expected)) instanceof Error); }
    catch { return false; }
  };
  const verified: Array<{ identity: string; sealed: string }> = [];
  for (const [index, { identity, wire }] of proofs.entries()) {
    const entry = ticket.staged.find((record) => record.identity === identity);
    if (!entry) continue;
    // Both exchanges must have succeeded.
    const freshKe3 = ((gate.body.proofs as unknown[])[index] as { freshKe3?: unknown }).freshKe3;
    if (finished(wire, entry.expected) && finished(freshKe3, entry.freshExpected)) verified.push({ identity, sealed: entry.sealed });
  }
  const digest = await recordDigest(ticket.snapshot);
  return auditStandaloneOperation(context.env, "opaque.names.added", "/api/opaque/names/confirm", async () => {
    const results = verified.length ? await context.env.DB.batch(addNameRecords(context.env, ticket, verified, new Date().toISOString(), digest)) : [];
    const added = verified.filter((_, index) => (results[index]?.meta.changes ?? 0) >= 1).map(({ identity }) => identity);
    // A record for the current address (after an administrator's change) becomes the password row, as after a self-service change.
    const [email] = await signInNames(context.env, ticket.userId);
    if (email && added.includes(email)) {
      const moves = await moveAddressStatements(context.env, ticket.userId, email).catch(() => []);
      if (moves.length) await context.env.DB.batch(moves).catch((error) => reportRequestFailure(error, "opaque_auth_finish"));
    }
    return { response: context.json({ credentialIdentifiers: added }, 201), actorUserId: ticket.userId, eventContext: { names: added.length } };
  });
});
