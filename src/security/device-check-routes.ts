/**
 * Administrator routes for our own device-check record (docs/api/backend-api-v1.md,
 * "Device checks: usage and record"):
 *
 * - GET  /api/admin/usage/device-checks           this usage month's count (admin, auditor)
 * - PUT  /api/admin/usage/device-checks/fallback  switch the open-source fallback on or off for the rest of the month (full administrator, audited)
 * - GET  /api/admin/users/:id/sign-ins/:loginId/device-signals  what was known of the device of one sign-in (the roles that read sign-in history)
 */

import { Hono } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { requireAdministrator, requireSuperAdministrator } from "./authorization";
import { canAccessAdminSurface, parseAdminRoles } from "./delegated-rbac";
import { DEFAULT_MONTHLY_LIMIT, monthlyLimit, setManualFallback, usageSummary } from "./device-check-usage";

export const deviceCheckRoutes = new Hono<{ Bindings: Env }>();

deviceCheckRoutes.get("/usage/device-checks", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const summary = await usageSummary(context.env);
  const by = summary.fallback.manualBy
    ? await context.env.DB.prepare('SELECT name FROM "user" WHERE id = ?').bind(summary.fallback.manualBy).first<{ name: string }>().catch(() => null)
    : null;
  return context.json({ ...summary, fallback: { ...summary.fallback, manualBy: by?.name ?? (summary.fallback.manualBy ? "관리자" : null) } }, 200, { "Cache-Control": "no-store" });
});

deviceCheckRoutes.put("/usage/device-checks/fallback", async (context) => {
  const admin = await requireSuperAdministrator(context);
  if (admin instanceof Response) return admin;
  const body = await context.req.json<{ on?: unknown }>().catch(() => null);
  if (typeof body?.on !== "boolean") return context.json({ error: "on must be true or false" }, 400);
  const on = body.on;
  return auditStandaloneOperation(context.env, "admin.setting.device_check_fallback", "/api/admin/usage/device-checks/fallback", async () => {
    await setManualFallback(context.env, on, admin.userId);
    return { response: Response.json(await usageSummary(context.env), { headers: { "Cache-Control": "no-store" } }), actorUserId: admin.userId, eventContext: { on } };
  });
});

type SignalRow = Record<string, string | number | null> & {
  id: string; user_id: string; source: string; action: string; checked_at: string; verdict: string | null; reasons: string;
  visitor_digest: string | null; open_digest: string | null; network_digest: string | null; completed: number;
};

const flag = (value: unknown) => (value === null || value === undefined ? null : value === 1);
const json = <T>(value: unknown): T | null => {
  if (typeof value !== "string") return null;
  try { return JSON.parse(value) as T; } catch { return null; }
};

deviceCheckRoutes.get("/users/:id/sign-ins/:loginId/device-signals", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const db = context.env.DB;
  const userId = context.req.param("id");
  const loginId = context.req.param("loginId");
  const signIn = await db.prepare("SELECT id, occurred_at AS at FROM login_history WHERE id = ? AND user_id = ?")
    .bind(loginId, userId).first<{ id: string; at: string }>();
  if (!signIn) return context.json({ error: "로그인 기록을 찾을 수 없어요.", code: "sign_in_not_found" }, 404);
  const row = await db.prepare("SELECT * FROM device_check_signals WHERE login_id = ? AND user_id = ? ORDER BY checked_at DESC LIMIT 1")
    .bind(loginId, userId).first<SignalRow>().catch(() => null);
  if (!row) return context.json({ signIn, check: null, device: null });

  const digestColumn = row.visitor_digest ? "visitor_digest" : "open_digest";
  const digest = row.visitor_digest ?? row.open_digest;
  const since = (ms: number) => new Date(Date.parse(row.checked_at) - ms).toISOString();
  const here = digest
    ? await db.prepare(
        `SELECT MIN(checked_at) AS firstAt, COUNT(*) AS checks,
                SUM(CASE WHEN login_id IS NOT NULL THEN 1 ELSE 0 END) AS signIns,
                SUM(CASE WHEN checked_at > ? AND checked_at <= ? THEN 1 ELSE 0 END) AS lastDay,
                SUM(CASE WHEN checked_at > ? AND checked_at <= ? THEN 1 ELSE 0 END) AS lastWeek
         FROM device_check_signals WHERE user_id = ? AND ${digestColumn} = ?`,
      ).bind(since(24 * 3_600_000), row.checked_at, since(7 * 24 * 3_600_000), row.checked_at, userId, digest)
        .first<{ firstAt: string | null; checks: number; signIns: number | null; lastDay: number | null; lastWeek: number | null }>()
    : null;
  const others = digest
    ? (await db.prepare(
        `SELECT s.user_id AS id, u.name, u.email, MAX(s.checked_at) AS lastAt FROM device_check_signals s
         LEFT JOIN "user" u ON u.id = s.user_id
         WHERE s.${digestColumn} = ? AND s.user_id != ? GROUP BY s.user_id ORDER BY lastAt DESC LIMIT 20`,
      ).bind(digest, userId).all<{ id: string; name: string | null; email: string | null; lastAt: string }>()).results
    : [];
  // Only people this administrator may read anyway; the others are a number.
  const roles = parseAdminRoles((await db.prepare('SELECT role FROM "user" WHERE id = ?').bind(admin.userId).first<{ role: string | null }>())?.role);
  const readable = others.filter((other) => canAccessAdminSurface(roles, "GET", `/api/admin/users/${encodeURIComponent(other.id)}`));
  const onNetwork = row.network_digest
    ? await db.prepare("SELECT COUNT(*) AS n FROM device_check_signals WHERE user_id = ? AND network_digest = ? AND checked_at > ? AND checked_at <= ?")
        .bind(userId, row.network_digest, since(24 * 3_600_000), row.checked_at).first<{ n: number }>()
    : null;

  const reasons = json<string[]>(row.reasons) ?? [];
  return context.json({
    signIn,
    // Which wording a missing signal gets: the Free plan leaves some out, otherwise it was not received.
    plan: monthlyLimit(context.env) <= DEFAULT_MONTHLY_LIMIT ? "free" : "paid",
    check: {
      source: row.source,
      action: row.action,
      checkedAt: row.checked_at,
      verdict: row.verdict,
      reasons,
      completed: row.completed === 1,
      confidence: row.confidence,
      visitorFound: flag(row.visitor_found),
      firstSeenAt: row.first_seen_at,
      lastSeenAt: row.last_seen_at,
      vpn: {
        detected: flag(row.vpn), confidence: row.vpn_confidence, originTimezone: row.vpn_origin_timezone,
        originCountry: row.vpn_origin_country, originCountryConfidence: row.vpn_origin_country_confidence,
        methods: json<Record<string, boolean>>(row.vpn_methods),
      },
      proxy: { detected: flag(row.proxy), confidence: row.proxy_confidence, type: row.proxy_type, provider: row.proxy_provider },
      tampering: { detected: flag(row.tampering), confidence: row.tampering_confidence, anomalyScore: row.tampering_anomaly, antiDetectBrowser: flag(row.anti_detect_browser) },
      developerTools: flag(row.developer_tools),
      suspectScore: row.suspect_score,
      highActivity: flag(row.high_activity),
      blocklist: { torNode: flag(row.tor_node), attackSource: flag(row.attack_source), emailSpam: flag(row.email_spam) },
      datacenter: flag(row.datacenter),
      asn: row.asn,
      asnName: row.asn_name,
      bot: row.bot,
      incognito: flag(row.incognito),
      virtualMachine: flag(row.virtual_machine),
      rareDevice: flag(row.rare_device),
      privacySettings: flag(row.privacy_settings),
      velocity: json<Record<string, { m5: number | null; h1: number | null; h24: number | null }>>(row.velocity),
      place: {
        countryCode: row.country_code, countryName: row.country_name, region: row.region_name, city: row.city_name,
        timezone: row.timezone, latitude: row.latitude, longitude: row.longitude, accuracyKm: row.accuracy_km,
      },
      browser: { name: row.browser_name, version: row.browser_version, os: row.os_name, osVersion: row.os_version, device: row.device_name },
    },
    device: here ? {
      firstSeenAt: here.firstAt,
      checks: here.checks,
      signIns: here.signIns ?? 0,
      lastDay: here.lastDay ?? 0,
      lastWeek: here.lastWeek ?? 0,
      sameNetworkLastDay: onNetwork?.n ?? null,
      otherAccounts: readable.map((other) => ({ id: other.id, name: other.name, email: other.email, lastAt: other.lastAt })),
      otherAccountsHidden: others.length - readable.length,
    } : null,
  });
});
