import { Hono, type Context } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { requireSameOrigin } from "../security/authorization";
import { userIsActive } from "../security/issuance-guard";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";
import { satisfyPendingStepUpChallenges, sessionChallengeBlocks } from "../security/step-up";
import { loginRequiresSecondFactor } from "./policy";
import { mayEnrollFactor, sessionSatisfiesRequireMfa, type MfaCheckedSession } from "./second-factor";
import { base64url, decodeBase64url, findChallenge, publicKey, randomNumber } from "./push-store";

export const pushMfaRoutes = new Hono<{ Bindings: Env }>();
type Ctx = Context<{ Bindings: Env }>;
async function authenticate(c: Ctx) {
  const session = await createAuth(c.env).api.getSession({ headers: c.req.raw.headers });
  if (!session || !await userIsActive(c.env, session.user.id).catch(() => false)) return Response.json({ error: "Unauthorized" }, { status: 401 });
  const violation = await enforceAuthenticatedSessionGeoBinding(c.env, c.req.raw, session);
  if (violation) return violation;
  const token = session.session?.token;
  if (typeof token !== "string" || !token || token.length > 512) return Response.json({ error: "Unauthorized" }, { status: 401 });
  return { session, token, userId: session.user.id };
}
async function body(c: Ctx): Promise<Record<string, unknown> | null> {
  try { const value: unknown = await c.req.json(); return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null; } catch { return null; }
}
/**
 * Whether a session was opened by the password alone and still has to pass a second factor. The challenge
 * row is not enough: some sign-ins only get one when the client asks, and the daily cleanup removes lapsed ones.
 */
async function owesSecondFactor(env: Env, session: MfaCheckedSession, token: string): Promise<boolean> {
  return await sessionChallengeBlocks(env, token) ||
    (await loginRequiresSecondFactor(env, session.user.id) && !await sessionSatisfiesRequireMfa(env, session));
}
const fail = (message: string, status: number) => Response.json({ error: message }, { status });

pushMfaRoutes.get("/mfa/push/devices", async (c) => {
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const rows = await c.env.DB.prepare("SELECT id, label, created_at AS createdAt, last_used_at AS lastUsedAt FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC").bind(auth.userId).all();
  return c.json({ devices: rows.results });
});

pushMfaRoutes.post("/mfa/push/devices", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  if (!await mayEnrollFactor(c.env, auth.session)) return fail("Additional verification is required", 403);
  const input = await body(c);
  const label = typeof input?.label === "string" ? input.label.trim() : "";
  const key = await publicKey(input?.publicKeyJwk);
  if (!label || label.length > 64 || !key) return fail("Invalid device", 400);
  const id = crypto.randomUUID(), createdAt = new Date().toISOString();
  try {
    const results = await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: auth.userId, target_user_id: auth.userId, event_type: "mfa.push.device.enroll", outcome: "success", request_path: "/api/mfa/push/devices" }, [
      c.env.DB.prepare("INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at) SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL) < 10").bind(id, auth.userId, label, JSON.stringify(key.jwk), key.thumbprint, createdAt, auth.userId),
    ]);
    if (!results[0]?.meta.changes) return fail("Device limit reached", 409);
  } catch { return fail("Device could not be enrolled", 409); }
  return c.json({ device: { id, label, createdAt, lastUsedAt: null } }, 201);
});

pushMfaRoutes.delete("/mfa/push/devices/:id", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  // What takes the place of the factor for sign-in does not do so here.
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return fail("Additional verification is required", 403);
  const result = await c.env.DB.prepare("UPDATE mfa_push_devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL").bind(new Date().toISOString(), c.req.param("id"), auth.userId).run();
  if (!result.meta.changes) return fail("Not found", 404);
  await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: auth.userId, target_user_id: auth.userId, event_type: "mfa.push.device.revoke", outcome: "success", request_path: "/api/mfa/push/devices/:id" });
  return c.json({ success: true });
});

pushMfaRoutes.post("/mfa/push/challenges", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c); if (!input) return fail("Invalid request", 400);
  const contextLabel = typeof input.contextLabel === "string" ? input.contextLabel.trim().slice(0, 128) : "";
  const device = await c.env.DB.prepare("SELECT id FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL LIMIT 1").bind(auth.userId).first();
  if (!device) return fail("No enrolled device", 409);
  const options = new Set<number>(); while (options.size < 3) options.add(10 + randomNumber(90));
  const values = [...options], number = values[0]!;
  for (let i = values.length - 1; i > 0; i--) { const j = randomNumber(i + 1); [values[i], values[j]] = [values[j]!, values[i]!]; }
  const id = crypto.randomUUID(), createdAt = new Date().toISOString(), expiresAt = new Date(Date.now() + 180000).toISOString();
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));
  await c.env.DB.prepare("INSERT INTO mfa_push_challenges (id, user_id, session_token, correct_number, options_json, challenge_nonce, context_label, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)").bind(id, auth.userId, auth.token, number, JSON.stringify(values), nonce, contextLabel, createdAt, expiresAt).run();
  return c.json({ challengeId: id, number, expiresAt }, 201);
});

pushMfaRoutes.get("/mfa/push/challenges/pending", async (c) => {
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const rows = await c.env.DB.prepare("SELECT id, options_json, challenge_nonce, context_label, created_at, expires_at FROM mfa_push_challenges WHERE user_id = ? AND session_token <> ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 50").bind(auth.userId, auth.token, new Date().toISOString()).all<{ id: string; options_json: string; challenge_nonce: string; context_label: string; created_at: string; expires_at: string }>();
  return c.json({ challenges: rows.results.map((r) => ({ id: r.id, options: JSON.parse(r.options_json), nonce: r.challenge_nonce, contextLabel: r.context_label, createdAt: r.created_at, expiresAt: r.expires_at })) });
});

pushMfaRoutes.post("/mfa/push/challenges/:id/respond", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c);
  if (!input || typeof input.deviceId !== "string" || (input.action !== "approve" && input.action !== "deny") || typeof input.signature !== "string" || (input.action === "approve" && (!Number.isInteger(input.selectedNumber) || (input.selectedNumber as number) < 10 || (input.selectedNumber as number) > 99))) return fail("Invalid response", 400);
  const challenge = await findChallenge(c.env, c.req.param("id"), auth.userId);
  if (!challenge) return fail("Not found", 404);
  if (challenge.session_token === auth.token) return fail("로그인을 요청한 기기에서는 답할 수 없어요. 이미 로그인한 다른 기기에서 답해 주세요.", 403);
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return fail("이 기기에서 추가 인증을 먼저 마쳐야 답할 수 있어요.", 403);
  if (challenge.status !== "pending" || challenge.expires_at <= new Date().toISOString()) return fail("Challenge unavailable", 409);
  const device = await c.env.DB.prepare("SELECT public_key_jwk FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL").bind(input.deviceId, auth.userId).first<{ public_key_jwk: string }>();
  if (!device) return fail("Not found", 404);
  const signature = decodeBase64url(input.signature);
  if (!signature || signature.length !== 64) return fail("Invalid signature", 403);
  let valid = false;
  try {
    const key = await crypto.subtle.importKey("jwk", JSON.parse(device.public_key_jwk), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const message = `workpass:push:v1:${challenge.id}:${input.action}:${input.action === "approve" ? input.selectedNumber : "deny"}:${challenge.challenge_nonce}`;
    valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(signature), new TextEncoder().encode(message));
  } catch { /* Invalid key or signature. */ }
  if (!valid) return fail("Invalid signature", 403);
  const status = input.action === "approve" && input.selectedNumber === challenge.correct_number ? "approved" : "denied";
  const now = new Date().toISOString();
  // Both refusals above are repeated here: the answer and the state it depends on are one statement.
  const statements = [c.env.DB.prepare("UPDATE mfa_push_challenges SET status = ?, approved_device_id = ?, decided_at = ? WHERE id = ? AND user_id = ? AND status = 'pending' AND expires_at > ? AND EXISTS (SELECT 1 FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL) AND session_token <> ? AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ? AND satisfied_at IS NULL)").bind(status, status === "approved" ? input.deviceId : null, now, challenge.id, auth.userId, now, input.deviceId, auth.userId, auth.token, auth.token)];
  if (status === "approved") statements.push(c.env.DB.prepare(`INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods)
    SELECT ?, ?, ?, 'totp' WHERE changes() = 1
    ON CONFLICT (session_token) DO UPDATE SET methods = CASE WHEN session_mfa_proofs.user_id != excluded.user_id THEN excluded.methods WHEN instr(',' || session_mfa_proofs.methods || ',', ',totp,') > 0 THEN session_mfa_proofs.methods ELSE session_mfa_proofs.methods || ',totp' END, user_id = excluded.user_id, verified_at = excluded.verified_at`).bind(challenge.session_token, auth.userId, now));
  const results = await c.env.DB.batch(statements);
  if (!results[0]?.meta.changes) return fail("Challenge unavailable", 409);
  if (status === "approved") {
    await satisfyPendingStepUpChallenges(c.env, auth.userId, challenge.session_token);
    await c.env.DB.prepare("UPDATE mfa_push_devices SET last_used_at = ? WHERE id = ? AND user_id = ?").bind(now, input.deviceId, auth.userId).run();
  }
  return c.json({ status });
});

pushMfaRoutes.post("/mfa/push/challenges/:id/poll", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const challenge = await findChallenge(c.env, c.req.param("id"), auth.userId);
  if (!challenge || challenge.session_token !== auth.token) return fail("Not found", 404);
  const status = challenge.status === "pending" && challenge.expires_at <= new Date().toISOString() ? "expired" : challenge.status;
  if (status === "approved") await satisfyPendingStepUpChallenges(c.env, auth.userId, auth.token);
  return c.json({ status });
});
