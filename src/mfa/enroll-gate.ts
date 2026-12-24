/**
 * Reverification before a second factor is added.
 *
 * A stolen session must not be able to attach its own authenticator. Adding
 * any factor therefore needs, from the acting session and within
 * ENROLL_GATE_TTL_MS: (1) a fresh proof of the account password, run as a
 * session-bound OPAQUE exchange that issues no new session, and (2) a second
 * verification. The second verification is one of the account's existing
 * factors (recorded as a session MFA proof elsewhere) or, when the account has
 * none, a one-time code sent to the account's own address.
 */

import { Hono } from "hono";
import type { Env } from "../env";
import { reportRequestFailure } from "../audit/request-context";
import { createAuth } from "../auth/config";
import { base64Decode, base64Encode, opaqueBadRequest, opaqueConfig, opaqueServer } from "../auth/opaque";
import { loadCredentialRecord, rateBucket, wireToBase64 } from "../auth/opaque-routes";
import { auditStandaloneOperation } from "../audit/store";
import { otpUnavailable } from "./otp-senders";
import { sendSessionCode, useSessionCode } from "./session-code";
import { enrollGateState, ENROLL_GATE_TTL_MS } from "./second-factor";
import { consumeBudget } from "../security/rate-budget";
import { codeLock, mfaBucket } from "../security/code-attempts";

export const mfaEnrollGateRoutes = new Hono<{ Bindings: Env }>();

const TRANSCRIPT_TTL_MS = 2 * 60 * 1000;
const CODE_TTL_MS = 10 * 60 * 1000;
const MAX_CODE_SENDS_PER_HOUR = 10;

async function actingSession(context: { env: Env; req: { raw: Request; header(name: string): string | undefined } }) {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  const token = session?.session?.token;
  if (!session || typeof token !== "string" || token.length === 0 || token.length > 512) return null;
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) return null;
  return { session, token, userId: session.user.id };
}

mfaEnrollGateRoutes.use("/mfa/gate/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

mfaEnrollGateRoutes.post("/mfa/gate/password/start", async (context) => {
  const acting = await actingSession(context);
  if (!acting) return context.json({ error: "Unauthorized" }, 401);
  let body: { ke1?: unknown };
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The verification could not be processed"); }
  let ke1Wire: string;
  try { ke1Wire = wireToBase64(body?.ke1); } catch { return opaqueBadRequest(context, "The verification could not be processed"); }
  if (!(await rateBucket(context.env, `gate:${acting.userId}`))) return context.json({ error: "Too many attempts; retry later" }, 429);
  try {
    const stored = await loadCredentialRecord(context.env, acting.userId);
    if (!stored) return context.json({ error: "이 계정에는 확인할 비밀번호가 없습니다. 관리자에게 문의하세요." }, 409);
    const config = opaqueConfig();
    const { KE1, RegistrationRecord } = await import("@cloudflare/opaque-ts");
    const { server } = await opaqueServer(context.env);
    const record = RegistrationRecord.deserialize(config, Array.from(stored.record));
    const init = await server.authInit(KE1.deserialize(config, Array.from(base64Decode(ke1Wire))), record, stored.identity, stored.identity);
    if (init instanceof Error) {
      reportRequestFailure(init, "mfa_password_start");
      return opaqueBadRequest(context, "The verification could not be processed");
    }
    const id = crypto.randomUUID();
    const now = Date.now();
    await context.env.DB.prepare("DELETE FROM mfa_gate_transcripts WHERE expires_at < ?").bind(now).run();
    await context.env.DB.prepare("INSERT INTO mfa_gate_transcripts (id, user_id, session_token, expected, expires_at) VALUES (?, ?, ?, ?, ?)")
      .bind(id, acting.userId, acting.token, JSON.stringify(Array.from(init.expected.serialize())), now + TRANSCRIPT_TTL_MS).run();
    return context.json({
      ke2: base64Encode(new Uint8Array(init.ke2.serialize())),
      credentialIdentifier: stored.identity,
      serverIdentity: new URL(context.env.AUTH_BASE_URL).origin,
      transcriptId: id,
    });
  } catch (error) {
    reportRequestFailure(error, "mfa_password_start");
    return opaqueBadRequest(context, "The verification could not be processed", 503);
  }
});

mfaEnrollGateRoutes.post("/mfa/gate/password/finish", async (context) => {
  const acting = await actingSession(context);
  if (!acting) return context.json({ error: "Unauthorized" }, 401);
  let body: { ke3?: unknown; transcriptId?: unknown };
  try { body = await context.req.json(); } catch { return opaqueBadRequest(context, "The verification could not be processed"); }
  let ke3Bytes: Uint8Array;
  try { ke3Bytes = base64Decode(wireToBase64(body?.ke3)); } catch { return opaqueBadRequest(context, "The verification could not be processed"); }
  const transcriptId = typeof body.transcriptId === "string" && body.transcriptId.length <= 64 ? body.transcriptId : "";
  if (!transcriptId) return opaqueBadRequest(context, "The verification could not be processed", 401);
  if (!(await rateBucket(context.env, `gate:${acting.userId}`))) return context.json({ error: "Too many attempts; retry later" }, 429);
  return auditStandaloneOperation(context.env, "mfa.gate.password", "/api/mfa/gate/password/finish", async () => {
    // Single use, and bound to this session and user.
    const row = await context.env.DB.prepare(
      "DELETE FROM mfa_gate_transcripts WHERE id = ? AND user_id = ? AND session_token = ? AND expires_at > ? RETURNING expected",
    ).bind(transcriptId, acting.userId, acting.token, Date.now()).first<{ expected: string }>().catch((error) => {
      reportRequestFailure(error, "mfa_password_finish");
      return null;
    });
    if (!row) return { response: opaqueBadRequest(context, "비밀번호가 올바르지 않습니다.", 401), actorUserId: acting.userId };
    const config = opaqueConfig();
    const { KE3, ExpectedAuthResult } = await import("@cloudflare/opaque-ts");
    const { server } = await opaqueServer(context.env);
    let proof: ReturnType<typeof server.authFinish>;
    try {
      proof = server.authFinish(KE3.deserialize(config, Array.from(ke3Bytes)), ExpectedAuthResult.deserialize(config, JSON.parse(row.expected) as number[]));
    } catch (error) {
      reportRequestFailure(error, "mfa_password_finish");
      proof = new Error("Malformed OPAQUE message");
    }
    if (proof instanceof Error) {
      return { response: opaqueBadRequest(context, "비밀번호가 올바르지 않습니다.", 401), actorUserId: acting.userId, eventContext: { outcome: "invalid" } };
    }
    await context.env.DB.prepare(
      `INSERT INTO mfa_enroll_gates (session_token, user_id, password_at) VALUES (?, ?, ?)
       ON CONFLICT (session_token) DO UPDATE SET
         password_at = excluded.password_at,
         second_at = CASE WHEN mfa_enroll_gates.user_id = excluded.user_id THEN mfa_enroll_gates.second_at ELSE NULL END,
         user_id = excluded.user_id`,
    ).bind(acting.token, acting.userId, Date.now()).run();
    return { response: context.json({ verified: true, validForSeconds: ENROLL_GATE_TTL_MS / 1000 }), actorUserId: acting.userId };
  }, { method: "password" });
});

/** One-time code to the account's own address: the minimum second check when no factor exists yet. */
mfaEnrollGateRoutes.post("/mfa/gate/code/start", async (context) => {
  const acting = await actingSession(context);
  if (!acting) return context.json({ error: "Unauthorized" }, 401);
  if (!(await rateBucket(context.env, `gate:${acting.userId}`))) return context.json({ error: "Too many attempts; retry later" }, 429);
  let state;
  try {
    state = await enrollGateState(context.env, acting.session);
  } catch (error) {
    reportRequestFailure(error, "mfa_state_unavailable");
    return context.json({ error: "확인 상태를 불러오지 못했습니다." }, 503);
  }
  if (state.secondMode !== "email") return context.json({ error: "이미 등록한 인증 수단으로 확인하세요." }, 409);
  const locked = await codeLock(context.env, mfaBucket(acting.userId));
  if (locked) return locked;
  // The per-minute bucket above stops bursts; this stops a steady trickle of
  // mail (or texts, once a phone is verified) through a long-lived session.
  const sends = await consumeBudget(context.env, `gate_code_send:${acting.userId}`, MAX_CODE_SENDS_PER_HOUR, 60 * 60 * 1000);
  if (!sends) return context.json({ error: "요청을 처리할 수 없어요." }, 503);
  if (!sends.allowed) return context.json({ error: "코드를 너무 많이 요청했어요. 잠시 후 다시 시도하세요." }, 429, { "Retry-After": String(sends.retryAfter) });
  return auditStandaloneOperation(context.env, "mfa.gate.code_start", "/api/mfa/gate/code/start", async () => {
    let challenge;
    try {
      challenge = await sendSessionCode(context.env, "gate", acting, CODE_TTL_MS / 1000);
    } catch (error) {
      return { response: otpUnavailable(error), actorUserId: acting.userId };
    }
    return { response: context.json({ sent: true, expiresIn: Math.ceil((challenge.expiresAt - Date.now()) / 1000) }), actorUserId: acting.userId, eventContext: { method: challenge.method } };
  }, { method: "otp" });
});

mfaEnrollGateRoutes.post("/mfa/gate/code/confirm", async (context) => {
  const acting = await actingSession(context);
  if (!acting) return context.json({ error: "Unauthorized" }, 401);
  let body: { code?: unknown };
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid verification request" }, 400); }
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!/^[0-9]{6}$/.test(code)) return context.json({ error: "6자리 코드를 입력하세요." }, 400);
  return auditStandaloneOperation(context.env, "mfa.gate.code_confirm", "/api/mfa/gate/code/confirm", async () => {
    const method = await useSessionCode(context.env, "gate", acting, code);
    if (method instanceof Response) return { response: method, actorUserId: acting.userId };
    return { response: context.json({ verified: true }), actorUserId: acting.userId, eventContext: { method } };
  }, { method: "otp" });
});

/** Gates outlive neither their window nor the session that earned them. */
export async function cleanupEnrollGates(env: Env, now = Date.now()): Promise<void> {
  const cutoff = now - 2 * ENROLL_GATE_TTL_MS;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM mfa_enroll_gates WHERE COALESCE(second_at, password_at, 0) < ? AND COALESCE(code_expires_at, 0) < ?").bind(cutoff, now),
    env.DB.prepare("DELETE FROM mfa_gate_transcripts WHERE expires_at < ?").bind(now),
  ]);
}
