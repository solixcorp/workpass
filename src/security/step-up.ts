import type { Env } from "../env";
import { isBlockingRisk, keptReasons } from "./blocking-reasons";
import { insertAuditEvent } from "../audit/store";
import { liveSessionAt } from "./session-policy";

/**
 * Step-up challenge for risky interactive logins (authentik-style: bind the
 * Authenticator Validation stage to run ONLY when the GeoIP/device policy
 * flags the request, and let the session continue after the extra factor).
 *
 * Contract:
 * - `enforce` mode + risk action `step_up` with enrollable second factors:
 *   the session is issued and a challenge row is opened for it; the sign-in /
 *   authorize response carries `stepUpChallenge`, and OAuth authorization
 *   (SSO issuance) is withheld until the challenge is satisfied.
 * - No enrolled factor: a code to the account's verified phone or email address
 *   answers it (src/security/risk-code.ts). When none can be sent: fail closed,
 *   the session is withheld.
 * - Satisfaction: a session-bound MFA proof (`src/mfa/second-factor.ts` —
 *   TOTP/OTP/backup-code verify, Duo push, hardware OTP) marks only the
 *   acting session's unexpired pending challenge satisfied.
 * - Expiry: an open challenge is valid for `STEP_UP_CHALLENGE_TTL_SECONDS`
 *   (default 900). A satisfied requirement continues to authorize the session
 *   for 24 hours, after which a new risky decision challenges again. The cron
 *   removes expired rows.
 *
 * The challenge withholds SSO issuance (evaluation happens on the
 * identity-boundary paths, per docs/security/device-risk-and-trust.md). A
 * browser session with an open challenge was issued for the password alone,
 * so it may read its own account surfaces and answer the challenge, but not
 * change factors, sessions or self-service settings (sessionChallengeBlocks).
 */

export type StepUpChallengeState = "none" | "pending" | "satisfied" | "expired";

export interface StepUpChallenge {
  state: StepUpChallengeState;
  reasons: string[];
  requestPath: string;
  createdAt: string | null;
  expiresAt: string | null;
  satisfiedAt: string | null;
  satisfiedMethod: string | null;
}

export function stepUpChallengeTtlSeconds(env: Env): number {
  const raw = env.STEP_UP_CHALLENGE_TTL_SECONDS;
  if (raw === undefined || raw.trim() === "") return 900;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 300 || value > 3600) {
    throw new Error("STEP_UP_CHALLENGE_TTL_SECONDS must be an integer between 300 and 3600");
  }
  return value;
}

/** How long a satisfied requirement keeps authorizing the session. */
const SATISFIED_RETENTION_MS = 24 * 60 * 60 * 1000;

export function validateStepUpConfig(env: Env): void {
  stepUpChallengeTtlSeconds(env);
}

export async function openStepUpChallenge(input: {
  env: Env;
  sessionToken: string;
  userId: string;
  reasons: string[];
  requestPath: string;
}): Promise<boolean> {
  const ttl = stepUpChallengeTtlSeconds(input.env);
  const now = Date.now();
  const createdAt = new Date(now).toISOString();
  const expiresAt = new Date(now + ttl * 1000).toISOString();
  // A challenge that lapsed unanswered is opened anew: what the sign-in was suspected of is still true.
  const open = await readChallengeRow(input.env, input.sessionToken).catch(() => null);
  const suspected = open && open.satisfied_at === null ? parseReasons(open.reasons).filter((reason) => isBlockingRisk([reason])) : [];
  const reasonsJson = JSON.stringify(keptReasons([...input.reasons, ...suspected]));
  const result = await input.env.DB.prepare(
    `INSERT INTO session_step_up_requirements
      (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method)
     VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
     ON CONFLICT(session_token) DO UPDATE SET
       reasons = excluded.reasons,
       request_path = excluded.request_path,
       created_at = excluded.created_at,
       challenge_expires_at = excluded.challenge_expires_at,
       satisfied_at = NULL,
       satisfied_method = NULL`,
  )
    .bind(input.sessionToken, input.userId, reasonsJson, input.requestPath, createdAt, expiresAt)
    .run();
  return result.meta.changes >= 1;
}

async function readChallengeRow(
  env: Env,
  sessionToken: string,
): Promise<{
  reasons: string;
  request_path: string;
  created_at: string;
  challenge_expires_at: string;
  satisfied_at: string | null;
  satisfied_method: string | null;
} | null> {
  return env.DB.prepare(
    `SELECT reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method
     FROM session_step_up_requirements WHERE session_token = ? LIMIT 1`,
  )
    .bind(sessionToken)
    .first();
}

function parseReasons(json: string): string[] {
  try {
    const parsed: unknown = JSON.parse(json);
    return Array.isArray(parsed) ? parsed.filter((reason): reason is string => typeof reason === "string") : [];
  } catch {
    return [];
  }
}

/** Current challenge state for a session token (no DB errors surfaced). */
export async function getStepUpChallenge(env: Env, sessionToken: string, strict = false): Promise<StepUpChallenge> {
  const none: StepUpChallenge = {
    state: "none",
    reasons: [],
    requestPath: "",
    createdAt: null,
    expiresAt: null,
    satisfiedAt: null,
    satisfiedMethod: null,
  };
  if (!sessionToken || sessionToken.length > 512) return none;
  try {
    const row = await readChallengeRow(env, sessionToken);
    if (!row) return none;
    const reasons = parseReasons(row.reasons);
    if (row.satisfied_at !== null) {
      return {
        state: "satisfied",
        reasons,
        requestPath: row.request_path,
        createdAt: row.created_at,
        expiresAt: row.challenge_expires_at,
        satisfiedAt: row.satisfied_at,
        satisfiedMethod: row.satisfied_method,
      };
    }
    const expired = Date.parse(row.challenge_expires_at) <= Date.now();
    return {
      state: expired ? "expired" : "pending",
      reasons,
      requestPath: row.request_path,
      createdAt: row.created_at,
      expiresAt: row.challenge_expires_at,
      satisfiedAt: null,
      satisfiedMethod: null,
    };
  } catch (error) {
    if (strict) throw error;
    // Fail closed: an unreadable challenge state must not authorize issuance.
    return { ...none, state: "expired" };
  }
}

/**
 * Is this session still owing a second factor (an open or lapsed challenge)?
 * Such a session got its cookie from the password alone, so it may answer the
 * challenge and nothing else that changes the account. Unreadable state
 * counts as blocked.
 */
export async function sessionChallengeBlocks(env: Env, sessionToken: string | null | undefined): Promise<boolean> {
  if (typeof sessionToken !== "string" || !sessionToken || sessionToken.length > 512) return true;
  try {
    const challenge = await getStepUpChallenge(env, sessionToken, true);
    return challenge.state === "pending" || challenge.state === "expired";
  } catch {
    return true;
  }
}

/**
 * Mark only the proven session's unexpired challenge satisfied.
 */
export async function satisfyPendingStepUpChallenges(env: Env, userId: string, sessionToken: string, method: "mfa_proof" | "risk_code" = "mfa_proof"): Promise<number> {
  if (!userId || !sessionToken) return 0;
  const now = new Date().toISOString();
  const answered = await env.DB.prepare(
    `UPDATE session_step_up_requirements
     SET satisfied_at = ?, satisfied_method = ?
     WHERE user_id = ? AND session_token = ? AND satisfied_at IS NULL AND challenge_expires_at > ?
     RETURNING reasons`,
  )
    .bind(now, method, userId, sessionToken, now)
    .all<{ reasons: string }>();
  if (answered.results[0]) {
    // Where the device check only watches, a risky sign-in is through at this point. (Deferred import: no cycle.)
    const { alertRiskyLoginFinished } = await import("./risky-login-alert");
    await alertRiskyLoginFinished(env, userId, sessionToken, parseReasons(answered.results[0].reasons), method === "risk_code" ? "인증 코드" : "2차 인증");
    // Only now is the sign-in complete: the same browser's earlier session of the account ends.
    await import("./browser-device").then(({ endEarlierBrowserSessions }) => endEarlierBrowserSessions(env, sessionToken)).catch(() => 0);
    // And a browser known only by its open-source id counts as known to this account from now on.
    await import("./device-check-history").then(({ markSessionCheckCompleted }) => markSessionCheckCompleted(env, sessionToken)).catch(() => undefined);
  }
  return answered.results.length;
}

/** What opened a session stays true of the one that replaces it. */
async function transferFirstFactor(env: Env, userId: string, predecessor: string, successor: string): Promise<void> {
  const { sessionOpenedByCode } = await import("../mfa/second-factor");
  if (!await sessionOpenedByCode(env, predecessor)) return;
  await env.DB.prepare(`INSERT INTO session_first_factors (session_token, user_id, method, created_at)
    SELECT ?, user_id, method, created_at FROM session_first_factors WHERE session_token = ? AND user_id = ?
    ON CONFLICT(session_token) DO NOTHING`).bind(successor, predecessor, userId).run();
}

/** Called only at the verified, authenticated rotation boundary, never for ordinary sign-ins. */
export async function transferVerifiedStepUpChallenge(env: Env, userId: string, predecessor: string, successor: string): Promise<void> {
  if (!userId || !predecessor || !successor || predecessor === successor) return;
  const now = new Date().toISOString();
  const results = await env.DB.batch([
    env.DB.prepare(`INSERT INTO session_step_up_requirements
      (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method)
      SELECT ?, user_id, reasons, request_path, created_at, challenge_expires_at,
        CASE WHEN challenge_expires_at > ? THEN ? ELSE NULL END,
        CASE WHEN challenge_expires_at > ? THEN 'mfa_rotation' ELSE NULL END
      FROM session_step_up_requirements
      WHERE session_token = ? AND user_id = ? AND satisfied_at IS NULL
      ON CONFLICT(session_token) DO NOTHING`).bind(successor, now, now, now, predecessor, userId),
    env.DB.prepare(`UPDATE session_step_up_requirements SET satisfied_at = ?, satisfied_method = 'mfa_rotation'
      WHERE session_token = ? AND user_id = ? AND satisfied_at IS NULL AND challenge_expires_at > ?`)
      .bind(now, predecessor, userId, now),
  ]);
  await transferFirstFactor(env, userId, predecessor, successor);
  if (results[0]?.meta.changes) {
    const digest = async (token: string) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))))
      .map((byte) => byte.toString(16).padStart(2, "0")).join("");
    await insertAuditEvent(env, {
      id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId,
      event_type: "authentication.session.rotation_transfer", outcome: "success",
      request_path: "/api/auth/two-factor/verify", event_context: {
        predecessorDigest: await digest(predecessor), successorDigest: await digest(successor),
      },
    });
  }
}

/**
 * Remove lapsed unanswered challenges once their sessions can no longer be used.
 * Satisfied rows have their own authorization retention.
 */
export async function cleanupStepUpChallenges(env: Env, now: Date): Promise<void> {
  const expiredBefore = new Date(now.getTime()).toISOString();
  const staleSatisfied = new Date(now.getTime() - SATISFIED_RETENTION_MS).toISOString();
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM session_step_up_requirements WHERE satisfied_at IS NULL AND challenge_expires_at <= ?1
      AND NOT EXISTS (SELECT 1 FROM "session" s WHERE s.token = session_step_up_requirements.session_token
        AND s.userId = session_step_up_requirements.user_id AND ${liveSessionAt})`)
      .bind(expiredBefore, expiredBefore, now.getTime()),
    env.DB.prepare("DELETE FROM session_step_up_requirements WHERE satisfied_at IS NOT NULL AND satisfied_at < ?")
      .bind(staleSatisfied),
    env.DB.prepare("DELETE FROM step_up_passkey_challenges WHERE expires_at <= ?").bind(expiredBefore),
  ]);
}

/**
 * Risk challenges exclude passkeys: the sign-in being assessed may itself be a passkey.
 * With the acting session, one that a code opened is not offered another code.
 */
export async function usableSecondFactors(env: Env, userId: string, sessionToken?: string | null): Promise<string[]> {
  const { mfaPolicy } = await import("../mfa/policy");
  const policy = mfaPolicy(env);
  const methods: string[] = [];
  try {
    const user = await env.DB.prepare(
      `SELECT "twoFactorEnabled" AS twoFactorEnabled FROM "user" WHERE id = ? LIMIT 1`,
    )
      .bind(userId)
      .first<{ twoFactorEnabled: number | boolean | null }>();
    if (user?.twoFactorEnabled === 1 || user?.twoFactorEnabled === true) {
      const secret = await env.DB.prepare(
        `SELECT verified FROM "twoFactor" WHERE userId = ? LIMIT 1`,
      ).bind(userId).first<{ verified: number | boolean | null }>().catch(() => null);
      // An authenticator secret exists only after TOTP enrollment; OTP-only
      // accounts have none. Backup codes ride on the same row.
      const hasSecret = secret !== null && secret.verified !== 0 && secret.verified !== false;
      if (hasSecret && policy.allow.totp) methods.push("totp");
      if (policy.allow.otp) methods.push("otp");
      if (hasSecret) methods.push("backup_code");
    }
  } catch {
    // Treat as unknown below; fall through to platform-managed factors.
  }
  try {
    const { userHasHotpToken } = await import("../mfa/hotp");
    if (policy.allow.hotp && await userHasHotpToken(env, userId)) methods.push("hotp");
  } catch {
    // Unreadable hardware token state stays silent; availability is best-effort.
  }
  try {
    const { duoConfig } = await import("../mfa/duo");
    if (policy.allow.duo && duoConfig(env)) methods.push("duo_push");
  } catch {
    // Duo presence check is best-effort.
  }
  if (sessionToken && methods.includes("otp")) {
    const { sessionOpenedByCode } = await import("../mfa/second-factor");
    if (await sessionOpenedByCode(env, sessionToken)) return methods.filter((method) => method !== "otp");
  }
  return methods;
}

/**
 * What answers a risky sign-in: the account's own factors, or, when it has
 * none, a code to its verified phone or its email address (see risk-code.ts).
 * A session that such a code opened gets no second one.
 */
export async function riskSecondFactors(env: Env, userId: string, sessionToken?: string | null): Promise<string[]> {
  const own = await usableSecondFactors(env, userId);
  if (own.length > 0) return sessionToken ? usableSecondFactors(env, userId, sessionToken) : own;
  const { mfaPolicy } = await import("../mfa/policy");
  if (!mfaPolicy(env).allow.otp) return [];
  try {
    if (sessionToken && await (await import("../mfa/second-factor")).sessionOpenedByCode(env, sessionToken)) return [];
    return (await (await import("../mfa/otp-destination")).reachableChannels(env, userId)).length > 0 ? ["otp"] : [];
  } catch {
    return [];
  }
}

/** App policy identifiers are deliberately distinct from the legacy UI keys. */
export async function appMfaChallenge(env: Env, userId: string, requiredMethods: string[], sessionToken?: unknown): Promise<Response> {
  const { APP_MFA_METHODS, APPROVAL_DEVICE_REQUIRED, availableAppMfaMethods } = await import("../mfa/app-methods");
  const requested = requiredMethods.length ? requiredMethods : APP_MFA_METHODS;
  const enabled = new Set((await availableAppMfaMethods(env)).filter((m) => m.enabledGlobally).map((m) => m.id));
  const legacy = await usableSecondFactors(env, userId);
  const usable = new Set(legacy.filter((m) => ["totp", "hotp"].includes(m)));
  if (legacy.includes("duo_push")) usable.add("duo");
  const user = await env.DB.prepare('SELECT email, "phoneNumber" AS phone, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?')
    .bind(userId).first<{ email: string | null; phone: string | null; verified: number | boolean | null }>().catch(() => null);
  // The person chooses the channel, and the proof records the one the code came by.
  const { sessionOpenedByCode } = await import("../mfa/second-factor");
  const byCode = typeof sessionToken === "string" && await sessionOpenedByCode(env, sessionToken);
  if (user?.email && !byCode) usable.add("email");
  if (user?.phone && user.verified && !byCode) usable.add("sms");
  if (requested.includes("push")) {
    const { hasApprovalDevice } = await import("../mfa/push-store");
    if (await hasApprovalDevice(env, userId)) usable.add("push");
  }
  if (requested.includes("passkey") && enabled.has("passkey")) {
    const passkey = await env.DB.prepare('SELECT id FROM "passkey" WHERE "userId" = ? LIMIT 1')
      .bind(userId).first<{ id: string }>().catch(() => null);
    if (passkey) usable.add("passkey");
  }
  const methods = requested.filter((method) => enabled.has(method) && usable.has(method));
  if (methods.length === 0) {
    if (requiredMethods.includes("push")) {
      return Response.json({ error: APPROVAL_DEVICE_REQUIRED.message, reason: APPROVAL_DEVICE_REQUIRED.code, requiredMethods }, { status: 403 });
    }
    const error = requiredMethods.includes("passkey") && enabled.has("passkey")
      ? "이 앱은 패스키가 필요합니다. 보안 설정에서 패스키를 등록하세요."
      : "이 앱에 필요한 인증 수단을 사용할 수 없습니다. 관리자에게 문의하세요.";
    return Response.json({ error, requiredMethods }, { status: 403 });
  }
  const uiMethods = methods.map((method) => method === "duo" ? "duo_push" : method === "push" ? "workpass_push" : method);
  const { stepUpUiFor } = await import("./step-up-ui");
  const ui = await stepUpUiFor(env, userId, uiMethods, ["mfa_required"], {
    allowBackup: !requiredMethods.length,
    phoneHintForSession: typeof sessionToken === "string" ? sessionToken : undefined,
  });
  return Response.json({ error: "추가 인증이 필요해요.", required: true, requiredMethods, methods, ui: { ...ui, push: methods.includes("push") } }, { status: 403 });
}
