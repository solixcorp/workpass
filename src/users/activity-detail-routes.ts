/**
 * One entry of a person's own activity in full: the network and the device's risk beside what the list of
 * /api/me/activity says, and their word that it was them.
 */

import { Hono, type Context } from "hono";
import { createAuth } from "../auth/config";
import { requireSameOrigin } from "../security/authorization";
import { deviceTrustAt } from "../security/device-trust";
import { sessionChallengeBlocks } from "../security/step-up";
import type { Env } from "../env";
import { describeDevice } from "./device";
import { networksOfAddresses, type NetworkOwner } from "./network-owner";
import { ACTIVITY_CATEGORY, ACTIVITY_OWNER, activityContext } from "./security-activity";

export const activityDetailRoutes = new Hono<{ Bindings: Env }>();

type Entry = { at: string; ip: string | null; network: NetworkOwner | null; digest: string | null; method: string | null };

async function signedIn(context: Context<{ Bindings: Env }>) {
  context.header("Cache-Control", "no-store");
  return createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
}

/** A sign-in of this person, or something they did themselves. Somebody else's address is not theirs to see. */
async function findEntry(env: Env, userId: string, id: string): Promise<Entry | "others" | null> {
  const login = await env.DB.prepare(
    "SELECT occurred_at AS at, ip, asn, as_organization AS organization, visitor_digest AS digest, method FROM login_history WHERE id = ? AND user_id = ?",
  ).bind(id, userId).first<{ at: string; ip: string | null; asn: number | null; organization: string | null; digest: string | null; method: string | null }>();
  if (login) return { at: login.at, ip: login.ip, network: login.asn ? { asn: login.asn, organization: login.organization } : null, digest: login.digest, method: login.method };

  const event = await env.DB.prepare(
    `SELECT e.occurred_at AS at, e.actor_user_id AS actor, e.client_ip AS ip, e.event_context AS context,
            ${ACTIVITY_CATEGORY} AS category FROM audit_events e WHERE e.id = ?2 AND ${ACTIVITY_OWNER}`,
  ).bind(userId, id).first<{ at: string; actor: string | null; ip: string | null; context: string | null; category: string | null }>();
  if (!event) return null;
  const details = activityContext(event.context);
  if (typeof details.impersonatedBy === "string" || (event.actor !== null && event.actor !== userId)) return "others";
  if (details.serverRequest === true) return { at: event.at, ip: null, network: null, digest: null, method: null };
  if (event.actor === null && !event.category) return "others";
  // An event does not name the browser; the sign-in it followed does. Both are compared by their User-Agent.
  const agent = (details.client as { userAgent?: unknown } | null | undefined)?.userAgent;
  const browser = typeof agent === "string" ? describeDevice(agent).label : details.device;
  const before = await env.DB.prepare(
    `SELECT user_agent AS userAgent, visitor_digest AS digest FROM login_history
     WHERE user_id = ? AND ip = ? AND occurred_at <= ? AND visitor_digest IS NOT NULL ORDER BY occurred_at DESC LIMIT 10`,
  ).bind(userId, event.ip, event.at).all<{ userAgent: string | null; digest: string }>();
  return { at: event.at, ip: event.ip, network: null, digest: before.results.find((row) => describeDevice(row.userAgent).label === browser)?.digest ?? null, method: null };
}

activityDetailRoutes.get("/api/me/security-state", async (context) => {
  const session = await signedIn(context);
  if (!session) return context.json({ error: "로그인이 필요합니다." }, 401);
  const db = context.env.DB;
  const [confirmed, password] = await Promise.all([
    db.prepare("SELECT activity_id AS id FROM confirmed_activity WHERE user_id = ? ORDER BY confirmed_at DESC LIMIT 500").bind(session.user.id).all<{ id: string }>(),
    db.prepare("SELECT updated_at AS at FROM opaque_credential_records WHERE user_id = ?").bind(session.user.id).first<{ at: string }>(),
  ]);
  return context.json({ confirmedActivity: confirmed.results.map((row) => row.id), passwordChangedAt: password?.at ?? null });
});

activityDetailRoutes.get("/api/me/activity/:id", async (context) => {
  const session = await signedIn(context);
  if (!session) return context.json({ error: "로그인이 필요합니다." }, 401);
  const entry = await findEntry(context.env, session.user.id, context.req.param("id"));
  if (!entry) return context.json({ error: "활동을 찾을 수 없습니다." }, 404);
  if (entry === "others") return context.json({ method: null, network: null, risk: null });
  const [networks, risk] = await Promise.all([
    entry.network?.organization ? null : networksOfAddresses(context.env, session.user.id, [entry.ip]),
    deviceTrustAt(context.env, session.user.id, entry.digest, entry.at),
  ]);
  return context.json({
    method: entry.method,
    network: entry.network?.organization ? entry.network : (entry.ip && networks?.get(entry.ip)) || entry.network,
    risk: risk && { level: risk.level, score: risk.score, reasons: risk.reasons.map(({ label, severity }) => ({ label, severity })) },
  });
});

/** Record the person's confirmation. Administrator actions can be reported. */
activityDetailRoutes.post("/api/me/activity/:id/confirm", async (context) => {
  const session = await signedIn(context);
  if (!session) return context.json({ error: "로그인이 필요합니다." }, 401);
  const foreign = requireSameOrigin(context);
  if (foreign) return foreign;
  // Whoever has only the password must not wave a warning away.
  if (await sessionChallengeBlocks(context.env, session.session.token)) {
    return context.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, 403);
  }
  const id = context.req.param("id");
  const entry = await findEntry(context.env, session.user.id, id);
  if (!entry || entry === "others") return context.json({ error: "활동을 찾을 수 없습니다." }, 404);
  // A report already says it was not them. In one statement, so the two answers never stand side by side.
  await context.env.DB.prepare(
    `INSERT OR IGNORE INTO confirmed_activity (user_id, activity_id, confirmed_at)
     SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM suspicious_reports WHERE user_id = ?1 AND login_id = ?2)`,
  ).bind(session.user.id, id, new Date().toISOString()).run();
  const reported = await context.env.DB.prepare("SELECT 1 AS n FROM suspicious_reports WHERE user_id = ? AND login_id = ?").bind(session.user.id, id).first();
  if (reported) return context.json({ error: "이미 본인이 아니라고 신고한 활동이에요." }, 409);
  return context.json({ confirmed: true });
});
