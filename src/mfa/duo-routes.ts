/**
 * Duo secondary-authentication routes (Duo Free edition includes the Auth
 * API): the acting user verifies with Duo Push, SMS passcodes, phone callback
 * or a hardware-token passcode through the /auth/v2/auth call.
 */

import { Hono } from "hono";
import type { Context } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import { auditStandaloneOperation } from "../audit/store";
import { duoAuthCall, duoConfig } from "./duo";
import { sealString } from "../crypto/sealed";
import { generateHotpSecret, hotpEnrollVerify, hotpVerify, userHasHotpToken } from "./hotp";
import { mayEnrollFactor, recordSessionMfaProof } from "./second-factor";
import { recordOpeningFactor } from "../access/app-opening-store";
import { mfaPolicy } from "./policy";
import { checkOtpChallenge, otpUnavailable, sendOtpWithFallback } from "./otp-senders";
import { consumeBudget } from "../security/rate-budget";
import { beginCodeCheck, codeLock, mfaBucket } from "../security/code-attempts";
import { notifySecurity } from "../users/notifications";

const FAILURE_WINDOW_MS = 15 * 60 * 1000;
const DUO_PUSHES_PER_WINDOW = 5;
const OTP_SENDS_PER_HOUR = 10;
const OTP_MAX_ATTEMPTS = 5;

const hotpLockedNotice = {
  kind: "security_mfa",
  title: "보안 토큰 코드가 여러 번 틀렸어요",
  body: "잠시 동안 보안 토큰으로 확인할 수 없어요. 본인이 시도한 게 아니라면 비밀번호를 바꾸고 관리자에게 알려 주세요.",
  link: "/security",
};

export const mfaRoutes = new Hono<{ Bindings: Env }>();

mfaRoutes.post("/mfa/duo/verify", async (context) => {
  const baseOrigin = new URL(context.env.AUTH_BASE_URL).origin;
  if (context.req.header("origin") !== baseOrigin) {
    return context.json({ error: "The Duo verification cannot be processed" }, 403);
  }
  if (!duoConfig(context.env)) {
    reportRequestFailure(undefined, "mfa_provider_unavailable");
    return context.json({ error: "Duo secondary authentication is not configured" }, 503);
  }
  if (!mfaPolicy(context.env).allow.duo) return context.json({ error: "Duo secondary authentication is not allowed" }, 403);
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "The Duo verification cannot be processed" }, 401);
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "The Duo verification cannot be processed" }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  // This deployment uses Duo for PUSH NOTIFICATIONS ONLY. SMS passcodes and
  // hardware-token passcodes are managed by the platform's own factors
  // (phone-number OTP and HOTP tokens), not through Duo.
  return auditStandaloneOperation(context.env, "mfa.duo.verify", "/api/mfa/duo/verify", async () => {
    // Each call rings the person's phone. Unthrottled, a password-only session
    // could keep pushing until a tired person taps approve.
    const budget = await consumeBudget(context.env, `duo_push:${session.user.id}`, DUO_PUSHES_PER_WINDOW, FAILURE_WINDOW_MS);
    if (!budget) return { response: Response.json({ error: "요청을 처리할 수 없어요." }, { status: 503 }), actorUserId: session.user.id };
    if (!budget.allowed) {
      return {
        response: Response.json({ error: "승인 요청을 너무 많이 보냈어요. 잠시 후 다시 시도하세요." }, { status: 429, headers: { "Retry-After": String(budget.retryAfter) } }),
        actorUserId: session.user.id,
      };
    }
    const result = await duoAuthCall(context.env, {
      user: session.user.email,
      factor: "push",
    });
    if (!result) {
      reportRequestFailure(undefined, "mfa_provider_unavailable");
      return { response: Response.json({ error: "Duo secondary authentication is not configured" }, { status: 503 }), actorUserId: session.user.id };
    }
    if (result.result === "allow") {
      // A push approval in this session is a session-bound second factor.
      const token = proofSessionToken(session);
      const verified = token !== null && await recordSessionMfaProof(context.env, token, session.user.id, "duo")
        && await recordOpeningFactor(context.env, context.req.raw, token, session.user.id, "duo");
      if (!verified) {
        return { response: Response.json({ error: "The verification could not be recorded" }, { status: 503 }), actorUserId: session.user.id };
      }
    }
    return {
      response: Response.json({ result: result.result, status: result.status, statusMessage: result.statusMessage }),
      actorUserId: session.user.id,
    };
  }, { method: "duo" });
});

// --- Hardware OTP (HOTP) tokens managed by this platform ---------------------

mfaRoutes.post("/mfa/hotp/enroll", async (context) => {
  const baseOrigin = new URL(context.env.AUTH_BASE_URL).origin;
  if (context.req.header("origin") !== baseOrigin) {
    return context.json({ error: "The hardware token enrollment cannot be processed" }, 403);
  }
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "The hardware token enrollment cannot be processed" }, 401);
  if (!mfaPolicy(context.env).allow.hotp || !await mayEnrollFactor(context.env, session)) {
    return context.json({ error: "Additional verification is required or this method is unavailable" }, 403);
  }
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "The hardware token enrollment cannot be processed" }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  const label = typeof value.label === "string" && value.label.length > 0 && value.label.length <= 64 ? value.label : "";
  if (label.length === 0) return context.json({ error: "The hardware token enrollment cannot be processed" }, 400);
  const secret = await generateHotpSecret();
  const sealedSecret = await sealString(context.env, secret, `mfa_hotp_token:${session.user.id}`);
  const id = crypto.randomUUID();
  // Verify-gated enrollment: the token stays pending until its code verifies.
  await context.env.DB.prepare(
    "INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, counter, verified, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)",
  ).bind(id, session.user.id, label, sealedSecret, new Date().toISOString()).run();
  return auditStandaloneOperation(context.env, "mfa.hotp.enroll", "/api/mfa/hotp/enroll", async () => ({
    response: Response.json({ tokenId: id, label, secretBase32: secret }, { status: 201 }),
    actorUserId: session.user.id,
  }), { method: "hotp", tokenLabel: label.trim().slice(0, 64) });
});

mfaRoutes.post("/mfa/hotp/verify", async (context) => {
  const baseOrigin = new URL(context.env.AUTH_BASE_URL).origin;
  if (context.req.header("origin") !== baseOrigin) {
    return context.json({ error: "The verification cannot be processed" }, 403);
  }
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "The verification cannot be processed" }, 401);
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "The verification cannot be processed" }, 400); }
  const value = (body ?? {}) as Record<string, unknown>;
  const code = typeof value.code === "string" ? value.code : "";
  // The enrollment confirm step names its token; the sign-in proof path does
  // not (any verified token's code may satisfy it).
  const tokenId = typeof value.tokenId === "string" && value.tokenId.length > 0 ? value.tokenId.slice(0, 64) : null;
  if (!mfaPolicy(context.env).allow.hotp) return context.json({ error: "Hardware tokens are not allowed" }, 403);
  if (tokenId) {
    const row = await context.env.DB.prepare('SELECT verified FROM mfa_hotp_tokens WHERE id = ? AND user_id = ?')
      .bind(tokenId, session.user.id).first<{ verified: number }>();
    if (row && !row.verified && !await mayEnrollFactor(context.env, session)) {
      return context.json({ error: "Additional verification is required" }, 403);
    }
  }
  return auditStandaloneOperation(context.env, "mfa.hotp.verify", "/api/mfa/hotp/verify", async () => {
    const check = await beginCodeCheck(context.env, mfaBucket(session.user.id));
    if (check instanceof Response) return { response: check, actorUserId: session.user.id, eventContext: { locked: true } };
    const enrolled = tokenId
      ? await hotpEnrollVerify(context.env, session.user.id, tokenId, code)
      : null;
    if (tokenId && enrolled && !enrolled.verified && enrolled.notFound) {
      await check.cancel();
      return { response: Response.json({ error: "That token is not enrolled" }, { status: 404 }), actorUserId: session.user.id };
    }
    const result = tokenId
      ? { verified: enrolled!.verified, tokenId }
      // Re-verifying an already-verified token still counts: the code proved
      // possession again.
      : await hotpVerify(context.env, session.user.id, code);
    if (!result.verified) {
      const locked = await check.wrong({ userId: session.user.id, token: session.session.token });
      if (locked) {
        await notifySecurity(context.env, session.user.id, hotpLockedNotice);
        return { response: locked, actorUserId: session.user.id, eventContext: { locked: true } };
      }
    } else {
      await check.success();
      const token = proofSessionToken(session);
      const recorded = token !== null && await recordSessionMfaProof(context.env, token, session.user.id, "hotp")
        && (enrolled?.alreadyVerified === false || await recordOpeningFactor(context.env, context.req.raw, token, session.user.id, "hotp"));
      if (!recorded) {
        // The code itself was correct, but the proof must be durable or MFA
        // policies cannot honor it later; do not report a passing verification.
        return { response: Response.json({ error: "The verification could not be recorded" }, { status: 503 }), actorUserId: session.user.id };
      }
    }
    return {
      response: Response.json({ verified: result.verified }, { status: result.verified ? 200 : 400 }),
      actorUserId: session.user.id,
    };
  }, { method: "hotp" });
});

mfaRoutes.post("/mfa/otp/start", async (context) => {
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) return context.json({ error: "Invalid origin" }, 403);
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);
  if (!mfaPolicy(context.env).allow.otp) return context.json({ error: "One-time codes are not allowed" }, 403);
  if (!await mayEnrollFactor(context.env, session)) return context.json({ error: "Additional verification is required" }, 403);
  const user = await context.env.DB.prepare('SELECT email, twoFactorEnabled FROM "user" WHERE id = ?').bind(session.user.id)
    .first<{ email: string; twoFactorEnabled: number | boolean }>();
  if (!user?.email) return context.json({ error: "The enrollment cannot be processed" }, 400);
  if (user.twoFactorEnabled) return context.json({ error: "Two-factor authentication is already enabled" }, 409);
  const locked = await codeLock(context.env, mfaBucket(session.user.id));
  if (locked) return locked;
  const sends = await consumeBudget(context.env, `otp_enroll_send:${session.user.id}`, OTP_SENDS_PER_HOUR, 60 * 60 * 1000);
  if (!sends) return context.json({ error: "요청을 처리할 수 없어요." }, 503);
  if (!sends.allowed) return context.json({ error: "코드를 너무 많이 요청했어요. 잠시 후 다시 시도하세요." }, 429, { "Retry-After": String(sends.retryAfter) });
  return auditStandaloneOperation(context.env, "mfa.otp.enroll_start", "/api/mfa/otp/start", async () => {
    let challenge;
    try {
      challenge = await sendOtpWithFallback(context.env, { userId: session.user.id, binding: `enroll:${session.session.id}`, ttlSeconds: 600 });
    } catch (error) {
      return { response: otpUnavailable(error), actorUserId: session.user.id };
    }
    const now = Date.now();
    await context.env.DB.prepare("INSERT OR REPLACE INTO mfa_enroll_verifications (user_id, code_digest, attempts, created_at, expires_at) VALUES (?, ?, 0, ?, ?)")
      .bind(session.user.id, challenge.digest, now, challenge.expiresAt).run();
    return { response: context.json({ sent: true, expires_in: Math.ceil((challenge.expiresAt - now) / 1000) }), actorUserId: session.user.id, eventContext: { method: challenge.method } };
  }, { method: "otp" });
});

mfaRoutes.post("/mfa/otp/confirm", async (context) => {
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) return context.json({ error: "Invalid origin" }, 403);
  const auth = createAuth(context.env);
  const session = await auth.api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);
  if (!mfaPolicy(context.env).allow.otp) return context.json({ error: "One-time codes are not allowed" }, 403);
  if (!await mayEnrollFactor(context.env, session)) return context.json({ error: "Additional verification is required" }, 403);
  let body: { code?: unknown; password?: unknown };
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid verification request" }, 400); }
  if (!body || typeof body.code !== "string" || (body.password !== undefined && typeof body.password !== "string")) return context.json({ error: "Invalid verification request" }, 400);
  const check = await beginCodeCheck(context.env, mfaBucket(session.user.id));
  if (check instanceof Response) return check;
  // One statement both checks and counts the try, so parallel requests cannot
  // each read the same count and win extra guesses.
  const restart = (status: 400 | 429) => context.json({ error: "새 인증 코드를 받아 다시 시도하세요.", reason: "restart" }, status);
  const now = Date.now();
  const row = await context.env.DB.prepare(
    `UPDATE mfa_enroll_verifications SET attempts = attempts + 1
     WHERE user_id = ? AND expires_at > ? AND attempts < ?
     RETURNING code_digest, attempts`,
  ).bind(session.user.id, now, OTP_MAX_ATTEMPTS).first<{ code_digest: string; attempts: number }>();
  if (!row) {
    await check.cancel();
    const stale = await context.env.DB.prepare("DELETE FROM mfa_enroll_verifications WHERE user_id = ? AND (expires_at <= ? OR attempts >= ?) RETURNING expires_at")
      .bind(session.user.id, now, OTP_MAX_ATTEMPTS).first<{ expires_at: number }>();
    return restart(stale && stale.expires_at > now ? 429 : 400);
  }
  // Verify consumes a matching SMS code immediately. Check any required
  // password first so a typo can be corrected without another paid send.
  const requiresPassword = await context.env.DB.prepare(
    "SELECT 1 FROM account WHERE userId = ? AND providerId = 'credential' AND password IS NOT NULL AND password != '' LIMIT 1",
  ).bind(session.user.id).first();
  const password = body.password;
  if (requiresPassword) {
    const valid = password && await auth.api.verifyPassword({ body: { password }, headers: context.req.raw.headers }).catch(() => null);
    if (!valid || !valid.status) {
      await check.cancel();
      return context.json({ error: "계정 비밀번호를 다시 확인하세요.", reason: "password" }, 400);
    }
  }
  const remove = () => context.env.DB.prepare("DELETE FROM mfa_enroll_verifications WHERE user_id = ? AND code_digest = ?").bind(session.user.id, row.code_digest).run();
  let method;
  try {
    method = await checkOtpChallenge(context.env, session.user.id, `enroll:${session.session.id}`, row.code_digest, body.code);
  } catch (error) {
    await check.cancel();
    await context.env.DB.prepare("UPDATE mfa_enroll_verifications SET attempts = attempts - 1 WHERE user_id = ? AND code_digest = ? AND attempts > 0")
      .bind(session.user.id, row.code_digest).run();
    return otpUnavailable(error);
  }
  if (method === "wrong" || method === "exhausted") {
    const locked = await check.wrong();
    if (method === "exhausted") await remove();
    return locked ?? (method === "exhausted" ? restart(429) : context.json({ error: "Invalid verification code" }, 400));
  }
  if (method === "expired") {
    await check.cancel();
    await remove();
    return restart(400);
  }
  // Claim only the checked challenge. A concurrent resend must not let an
  // older proof authorize enrollment or delete its replacement.
  if ((await remove()).meta.changes !== 1) {
    await check.cancel();
    return context.json({ error: "새로 받은 코드를 입력하세요." }, 400);
  }
  await check.success();
  return auditStandaloneOperation(context.env, "mfa.otp.enroll_verified", "/api/mfa/otp/confirm", async () => {
    const response = await auth.api.enableTwoFactor({ body: { method: "otp", password }, headers: context.req.raw.headers, asResponse: true })
      .catch((error: unknown) => { reportRequestFailure(error, "mfa_enrollment_failed"); return null; });
    if (response?.ok) return { response, actorUserId: session.user.id };
    if (response) reportRequestFailure(undefined, "mfa_enrollment_failed");
    return { response: restart(400), actorUserId: session.user.id };
  }, { method });
});

interface MfaProofSession {
  user: { id: string };
  session?: { token?: unknown } | null;
}

/** The acting session token for a proof record (fail closed). */
function proofSessionToken(session: MfaProofSession): string | null {
  const token = session.session?.token;
  return typeof token === "string" && token.length > 0 && token.length <= 512 ? token : null;
}

// The admin-facing second-factor status endpoint (display only); the SSO
// routes gate on sessionSatisfiesRequireMfa (src/mfa/second-factor.ts).
mfaRoutes.get("/mfa/second-factor", async (context) => {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return context.json({ error: "Unauthorized" }, 401);
  const twoFactorEnabled = session.user.twoFactorEnabled === true;
  const hotp = await userHasHotpToken(context.env, session.user.id);
  return context.json({ secondFactor: twoFactorEnabled || hotp, via: twoFactorEnabled ? "better-auth" : hotp ? "hardware-otp" : null });
});
