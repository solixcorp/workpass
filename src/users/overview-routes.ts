/** The administrator's overview: counts, service status, things to do, recent changes and security signals. */

import { Hono } from "hono";
import { transactionEmailAvailable } from "../mail/send";
import { auditStandaloneOperation } from "../audit/store";
import { maySeeResource, resolveAuditResources } from "../audit/targets";
import { parseAdminRoles } from "../security/delegated-rbac";
import type { Env } from "../env";
import { requireAdministrator, requireSuperAdministrator } from "../security/authorization";
import { fingerprintMode } from "../security/fingerprint";
import { smsOtpAvailable, usesKoreaAiTel } from "../sms/verification";
import { deviceLabel } from "./device-model";
import { notifyUser } from "./notifications";

export const overviewRoutes = new Hono<{ Bindings: Env }>();

async function count(env: Env, sql: string, ...values: unknown[]): Promise<number> {
  const row = await env.DB.prepare(sql).bind(...values).first<{ n: number }>().catch(() => null);
  return row?.n ?? 0;
}

/** Active people who have not set a password: who the overview's to-do counts and its list shows. */
const WITHOUT_PASSWORD = `(u.banned IS NULL OR u.banned = 0) AND NOT EXISTS (SELECT 1 FROM opaque_credential_records o WHERE o.user_id = u.id)`;

/** Event types that are changes to the organization, not sign-ins. */
const CHANGE_TYPES = ["app.%", "directory.%", "policy.%", "access.policy.%", "oauth.client.%", "saml.%", "wsfed.%", "identity.user.create%", "identity.user.role_change%", "identity.user.disable%", "identity.user.enable%", "admin.setting.%", "attributes.%"];

overviewRoutes.get("/overview", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const env = context.env;
  const day = 24 * 60 * 60 * 1000;
  const since = new Date(Date.now() - 30 * day).toISOString();

  const [users, activeUsers, groups, apps, enabledApps, pendingRequests, openReports, noPassword, protectedUsers] = await Promise.all([
    count(env, 'SELECT COUNT(*) AS n FROM "user"'),
    count(env, 'SELECT COUNT(*) AS n FROM "user" WHERE banned IS NULL OR banned = 0'),
    count(env, "SELECT COUNT(*) AS n FROM directory_groups"),
    count(env, "SELECT COUNT(*) AS n FROM applications"),
    count(env, "SELECT COUNT(*) AS n FROM applications WHERE enabled = 1"),
    count(env, "SELECT COUNT(*) AS n FROM access_requests WHERE status = 'pending'"),
    count(env, "SELECT COUNT(*) AS n FROM suspicious_reports WHERE status = 'open'"),
    count(env, `SELECT COUNT(*) AS n FROM "user" u WHERE ${WITHOUT_PASSWORD}`),
    count(env, `SELECT COUNT(*) AS n FROM "user" u WHERE (u.banned IS NULL OR u.banned = 0) AND (u."twoFactorEnabled" = 1 OR EXISTS (SELECT 1 FROM passkey p WHERE p."userId" = u.id) OR EXISTS (SELECT 1 FROM mfa_hotp_tokens t WHERE t.user_id = u.id))`),
  ]);

  const [failedSignIns, riskStepUps, riskDenied, locationViolations, lockdowns] = await Promise.all([
    count(env, "SELECT COUNT(*) AS n FROM audit_events WHERE occurred_at >= ? AND outcome = 'failure' AND event_type LIKE 'authentication.%'", since),
    count(env, "SELECT COUNT(*) AS n FROM audit_events WHERE occurred_at >= ? AND event_type = 'authentication.fingerprint.risk_step_up'", since),
    count(env, "SELECT COUNT(*) AS n FROM audit_events WHERE occurred_at >= ? AND event_type = 'authentication.fingerprint.risk_deny'", since),
    count(env, "SELECT COUNT(*) AS n FROM audit_events WHERE occurred_at >= ? AND event_type = 'authentication.session.location_violation'", since),
    count(env, "SELECT COUNT(*) AS n FROM audit_events WHERE occurred_at >= ? AND event_type = 'identity.user.lockdown'", since),
  ]);

  const likes = CHANGE_TYPES.map(() => "event_type LIKE ?").join(" OR ");
  const changes = await env.DB.prepare(
    `SELECT id, occurred_at AS at, event_type AS type, outcome, actor_user_id AS actorId, target_user_id AS targetId,
            request_path AS path, event_context AS context
     FROM audit_events WHERE outcome != 'started' AND (${likes}) ORDER BY occurred_at DESC LIMIT 8`,
  ).bind(...CHANGE_TYPES).all<{ id: string; at: string; type: string; outcome: string; actorId: string | null; targetId: string | null; path: string; context: string | null }>().then((r) => r.results).catch(() => []);
  const actorIds = [...new Set(changes.map((c) => c.actorId).filter((id): id is string => Boolean(id)))];
  const names = new Map<string, string>();
  if (actorIds.length) {
    const found = await env.DB.prepare(`SELECT id, name FROM "user" WHERE id IN (${actorIds.map(() => "?").join(",")})`).bind(...actorIds).all<{ id: string; name: string }>().catch(() => ({ results: [] as Array<{ id: string; name: string }> }));
    for (const row of found.results) names.set(row.id, row.name);
  }

  // The same names the audit log gives, as far as this administrator may see them.
  const roles = parseAdminRoles((await env.DB.prepare('SELECT role FROM "user" WHERE id = ?').bind(admin.userId).first<{ role: string | null }>())?.role);
  const resources = await resolveAuditResources(env, changes.map((c) => ({ id: c.id, event_type: c.type, target_user_id: c.targetId, request_path: c.path, event_context: c.context })));

  const tasks: Array<{ id: string; title: string; count: number; to: string; search?: Record<string, string>; severity: "high" | "normal" }> = [];
  if (openReports > 0) tasks.push({ id: "reports", title: "사용자가 신고한 의심스러운 활동", count: openReports, to: "/admin/reports", severity: "high" });
  if (pendingRequests > 0) tasks.push({ id: "requests", title: "승인을 기다리는 접근 요청", count: pendingRequests, to: "/admin/access-requests", severity: "normal" });
  // Only a full administrator may see and decide these.
  const registrations = roles.includes("admin") ? await count(env, "SELECT COUNT(*) AS n FROM self_service_registrations WHERE status = 'pending_approval'") : 0;
  if (registrations > 0) tasks.push({ id: "registrations", title: "승인을 기다리는 계정 신청", count: registrations, to: "/admin/users", search: { tab: "requests" }, severity: "normal" });
  if (noPassword > 0) tasks.push({ id: "passwords", title: "아직 비밀번호를 설정하지 않은 사용자", count: noPassword, to: "/admin/users", search: { filter: "no-password" }, severity: "normal" });

  const fingerprint = fingerprintMode(env);
  return context.json({
    counts: { users, activeUsers, groups, apps, enabledApps },
    services: [
      { name: "인증 서버와 데이터베이스", state: "ok", note: "응답 중" },
      { name: "메일 발송", state: transactionEmailAvailable(env) ? "ok" : "off", note: transactionEmailAvailable(env) ? "설정됨" : "설정하지 않음" },
      { name: "문자(SMS) 코드", state: smsOtpAvailable(env) ? "ok" : "off", note: smsOtpAvailable(env) ? (usesKoreaAiTel(env) ? "한국AI통신 Verify" : "설정됨") : "설정하지 않음" },
      { name: "기기 위험 판정", state: fingerprint === "disabled" ? "off" : "ok", note: fingerprint === "disabled" ? "꺼짐" : "적용 중" },
    ],
    tasks,
    changes: changes.map((c) => {
      const resource = resources.get(c.id);
      return { id: c.id, at: c.at, type: c.type, outcome: c.outcome, actor: c.actorId ? names.get(c.actorId) ?? null : null, resource: resource && maySeeResource(roles, resource.kind) ? resource : null };
    }),
    security: {
      windowDays: 30,
      protectedUsers, activeUsers,
      threats: { failedSignIns, riskStepUps, riskDenied, locationViolations, lockdowns },
      openReports,
    },
  });
});

/**
 * The people behind the "no password" to-do, newest first. The list of all
 * accounts is the full administrator's, so this part of it is too.
 */
overviewRoutes.get("/users-without-password", async (context) => {
  const admin = await requireSuperAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const query = new URL(context.req.url).searchParams;
  const limit = Number(query.get("limit") ?? 25);
  const offset = Number(query.get("offset") ?? 0);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !Number.isInteger(offset) || offset < 0) {
    return context.json({ error: "limit must be 1-100 and offset a non-negative integer" }, 400);
  }
  const text = (query.get("q") ?? "").trim().slice(0, 100);
  const like = `%${text.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
  const where = text ? `${WITHOUT_PASSWORD} AND (u.name LIKE ? ESCAPE '\\' OR u.email LIKE ? ESCAPE '\\')` : WITHOUT_PASSWORD;
  const values = text ? [like, like] : [];
  const [rows, total] = await Promise.all([
    context.env.DB.prepare(
      `SELECT u.id, u.name, u.email, u.role, u.banned, u.image, u."createdAt" AS createdAt FROM "user" u
       WHERE ${where} ORDER BY u."createdAt" DESC, u.id ASC LIMIT ? OFFSET ?`,
    ).bind(...values, limit, offset).all<{ id: string; name: string; email: string; role: string | null; banned: number | null; image: string | null; createdAt: string }>(),
    context.env.DB.prepare(`SELECT COUNT(*) AS n FROM "user" u WHERE ${where}`).bind(...values).first<{ n: number }>(),
  ]);
  return context.json({ users: rows.results.map((user) => ({ ...user, banned: user.banned === 1 })), total: total?.n ?? 0 });
});

const REPORT_COLUMNS = `r.id, r.user_id AS userId, u.name, u.email, r.summary, r.created_at AS createdAt, r.status, r.handled_at AS handledAt, h.name AS handledBy
     FROM suspicious_reports r LEFT JOIN "user" u ON u.id = r.user_id LEFT JOIN "user" h ON h.id = r.handled_by`;

overviewRoutes.get("/suspicious-reports", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const status = new URL(context.req.url).searchParams.get("status") === "closed" ? "closed" : "open";
  const reports = await context.env.DB.prepare(
    `SELECT ${REPORT_COLUMNS} WHERE r.status = ? ORDER BY r.created_at DESC LIMIT 100`,
  ).bind(status).all().then((r) => r.results).catch(() => []);
  return context.json({ reports });
});

/** One report with what it is about: the reported event of the audit log, or the sign-in when no event of it is left. */
overviewRoutes.get("/suspicious-reports/:id", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const db = context.env.DB;
  const found = await db.prepare(`SELECT r.login_id AS subject, ${REPORT_COLUMNS} WHERE r.id = ?`)
    .bind(context.req.param("id")).first<{ subject: string | null; userId: string } & Record<string, unknown>>();
  if (!found) return context.json({ error: "신고를 찾을 수 없습니다." }, 404);
  const { subject, ...report } = found;
  // `login_id` holds a sign-in or an audit event of this person (src/users/me-routes.ts).
  const login = subject ? await db.prepare(
    `SELECT id, occurred_at AS at, ip, user_agent AS userAgent, device_name AS deviceName, city, region, country, method FROM login_history WHERE id = ? AND user_id = ?`,
  ).bind(subject, found.userId).first<{ id: string; at: string; ip: string | null; userAgent: string | null; deviceName: string | null; city: string | null; region: string | null; country: string | null; method: string | null }>() : null;
  if (login) {
    const at = Date.parse(login.at);
    // The two records of one sign-in are written moments apart, from the same address.
    const event = await db.prepare(
      `SELECT id FROM audit_events WHERE occurred_at BETWEEN ? AND ? AND (actor_user_id = ? OR target_user_id = ?) AND event_type LIKE 'authentication.%'
         AND outcome = 'success' AND client_ip IS ? ORDER BY ABS(julianday(occurred_at) - julianday(?)) LIMIT 1`,
    ).bind(new Date(at - 10_000).toISOString(), new Date(at + 10_000).toISOString(), found.userId, found.userId, login.ip, login.at).first<{ id: string }>();
    return context.json({
      report, at: login.at, eventId: event?.id ?? null,
      signIn: { ip: login.ip, device: deviceLabel(login.userAgent, login.deviceName), location: [login.city, login.region, login.country].filter(Boolean).join(", ") || null, method: login.method },
    });
  }
  const event = subject ? await db.prepare("SELECT id, occurred_at AS at FROM audit_events WHERE id = ?").bind(subject).first<{ id: string; at: string }>() : null;
  return context.json({ report, at: event?.at ?? null, eventId: event?.id ?? null, signIn: null });
});

overviewRoutes.post("/suspicious-reports/:id/close", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const report = await context.env.DB.prepare("SELECT user_id AS userId, status FROM suspicious_reports WHERE id = ?").bind(id).first<{ userId: string; status: string }>().catch(() => null);
  if (!report) return context.json({ error: "신고를 찾을 수 없습니다." }, 404);
  return auditStandaloneOperation(context.env, "security.suspicious_report_close", context.req.path, async () => {
    await context.env.DB.prepare("UPDATE suspicious_reports SET status = 'closed', handled_by = ?, handled_at = ? WHERE id = ? AND status = 'open'")
      .bind(admin.userId, new Date().toISOString(), id).run();
    await notifyUser(context.env, report.userId, { kind: "report_closed", title: "신고를 확인했습니다", body: "관리자가 신고하신 의심스러운 활동을 확인했습니다.", link: "/activity" });
    return { response: Response.json({ closed: true }), actorUserId: admin.userId, targetUserId: report.userId };
  });
});
