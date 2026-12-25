import { Hono } from "hono";
import type { Env } from "../env";
import { auditStandaloneOperation, insertAuditEvent } from "../audit/store";
import { noteAuditClient } from "../audit/request-context";
import { WORKPASS_SLUG, workpassClientId } from "../auth/workpass";
import { requireAdministrator } from "../security/authorization";
import { ensureDevicePostureSchema } from "./schema";

export const devicePostureAdminRoutes = new Hono<{ Bindings: Env }>();
export const devicePostureIngestRoutes = new Hono<{ Bindings: Env }>();
const vendors = ["crowdstrike", "intune", "jamf", "kolide", "custom"] as const;
const osFamilies = ["macos", "windows", "linux", "ios", "android"] as const;
const hex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
async function sha256(value: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}
function object(value: unknown): value is Record<string, unknown> { return !!value && typeof value === "object" && !Array.isArray(value); }
function boolInt(value: unknown): number | null { return typeof value === "boolean" ? Number(value) : null; }

/** WorkPass itself, by client or by slug: a device rule on it could keep out every administrator who could change the rule. */
const isWorkPass = async (env: Env, subject: string) => subject === `app:${WORKPASS_SLUG}` || subject === `oidc:${await workpassClientId(env)}`;

export async function evaluateDevicePostureGate(env: Env, input: { userId: string; userEmail: string; subject: string; deviceSerial?: string | null }): Promise<{ allowed: boolean; mode: "off" | "observe" | "enforce"; reasons: string[] }> {
  if (await isWorkPass(env, input.subject)) return { allowed: true, mode: "off", reasons: [] };
  let policy = await env.DB.prepare("SELECT * FROM device_posture_policies WHERE subject = ?").bind(input.subject).first<PolicyRow>();
  if (!policy && input.subject !== "global") policy = await env.DB.prepare("SELECT * FROM device_posture_policies WHERE subject = ?").bind("global").first<PolicyRow>();
  if (!policy) return { allowed: true, mode: "off", reasons: [] };
  const rows = await env.DB.prepare(`SELECT * FROM device_posture_reports WHERE lower(user_email) = lower(?) AND expires_at > ? ${input.deviceSerial ? "AND device_serial = ?" : ""} ORDER BY reported_at DESC LIMIT 100`)
    .bind(...(input.deviceSerial ? [input.userEmail, new Date().toISOString(), input.deviceSerial] : [input.userEmail, new Date().toISOString()])).all<ReportRow>();
  const report = rows.results[0];
  const reasons: string[] = [];
  if (!report) reasons.push("missing_or_expired_report");
  else {
    if (policy.require_managed && !report.managed) reasons.push("device_not_managed");
    if (policy.require_disk_encrypted && !report.disk_encrypted) reasons.push("disk_not_encrypted");
    if (policy.require_edr_healthy && !report.edr_healthy) reasons.push("edr_unhealthy");
    const allowed = JSON.parse(policy.allowed_os_families) as unknown;
    if (Array.isArray(allowed) && allowed.length && !allowed.includes(report.os_family)) reasons.push("os_family_not_allowed");
    if (report.risk_score > policy.max_risk_score) reasons.push("risk_score_too_high");
  }
  return { allowed: policy.enforcement_mode === "observe" || reasons.length === 0, mode: policy.enforcement_mode, reasons };
}

type PolicyRow = { require_managed: number; require_disk_encrypted: number; require_edr_healthy: number; allowed_os_families: string; max_risk_score: number; enforcement_mode: "observe" | "enforce" };
type ReportRow = { managed: number; disk_encrypted: number; edr_healthy: number; os_family: string; risk_score: number };

devicePostureAdminRoutes.use("/device-posture-*", async (c, next) => { c.header("Cache-Control", "no-store"); await next(); });
devicePostureAdminRoutes.get("/device-posture-providers", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureDevicePostureSchema(c.env);
  const rows = await c.env.DB.prepare("SELECT id, slug, name, vendor, max_report_age_seconds, enabled, created_by, created_at FROM device_posture_providers ORDER BY created_at DESC").all();
  return c.json({ providers: rows.results });
});
devicePostureAdminRoutes.post("/device-posture-providers", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  let body: unknown; try { body = await c.req.json(); } catch { return c.json({ error: "Invalid JSON body" }, 400); }
  if (!object(body) || typeof body.slug !== "string" || !/^[a-z0-9][a-z0-9-]{1,62}$/.test(body.slug) || typeof body.name !== "string" || !vendors.includes(body.vendor as typeof vendors[number])) return c.json({ error: "Invalid provider" }, 400);
  const name = body.name.trim(); const slug = body.slug; const providerVendor = body.vendor as typeof vendors[number];
  if (!name || name.length > 128) return c.json({ error: "Invalid provider name" }, 400);
  const token = `wpp_${crypto.randomUUID()}${crypto.randomUUID().replaceAll("-", "")}`;
  const id = crypto.randomUUID(); const now = new Date().toISOString();
  return auditStandaloneOperation(c.env, "security.posture.provider.create", c.req.path, async () => {
    await ensureDevicePostureSchema(c.env);
    await c.env.DB.prepare("INSERT INTO device_posture_providers (id,slug,name,vendor,webhook_secret_hash,max_report_age_seconds,enabled,created_by,created_at) VALUES (?,?,?,?,?,?,1,?,?)")
      .bind(id, slug, name, providerVendor, await sha256(token), Number.isInteger(body.maxReportAgeSeconds) ? Math.max(60, Math.min(604800, body.maxReportAgeSeconds as number)) : 86400, admin.userId, now).run();
    return { response: Response.json({ id, slug, name, vendor: providerVendor, ingestToken: token }), actorUserId: admin.userId };
  });
});
devicePostureAdminRoutes.patch("/device-posture-providers/:id", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  let body: unknown; try { body = await c.req.json(); } catch { return c.json({ error: "Invalid JSON body" }, 400); }
  if (!object(body) || typeof body.enabled !== "boolean") return c.json({ error: "enabled must be boolean" }, 400);
  return auditStandaloneOperation(c.env, "security.posture.provider.update", c.req.path, async () => {
    const result = await c.env.DB.prepare("UPDATE device_posture_providers SET enabled = ? WHERE id = ?").bind(Number(body.enabled), c.req.param("id")).run();
    return { response: result.meta.changes ? Response.json({ updated: true }) : Response.json({ error: "Provider not found" }, { status: 404 }), actorUserId: admin.userId };
  });
});
devicePostureAdminRoutes.delete("/device-posture-providers/:id", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  return auditStandaloneOperation(c.env, "security.posture.provider.delete", c.req.path, async () => {
    const provider = await c.env.DB.prepare("SELECT enabled FROM device_posture_providers WHERE id = ?").bind(c.req.param("id")).first<{ enabled: number }>();
    if (!provider) return { response: Response.json({ error: "Provider not found" }, { status: 404 }), actorUserId: admin.userId };
    if (provider.enabled) return { response: Response.json({ error: "Disable provider before deleting" }, { status: 409 }), actorUserId: admin.userId };
    await c.env.DB.prepare("DELETE FROM device_posture_providers WHERE id = ?").bind(c.req.param("id")).run();
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId };
  });
});
devicePostureAdminRoutes.get("/device-posture-reports", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureDevicePostureSchema(c.env);
  const rows = await c.env.DB.prepare("SELECT r.*, p.name AS provider_name FROM device_posture_reports r JOIN device_posture_providers p ON p.id = r.provider_id ORDER BY reported_at DESC LIMIT 500").all();
  return c.json({ reports: rows.results });
});
devicePostureAdminRoutes.get("/device-posture-policies/:subject", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const policy = await c.env.DB.prepare("SELECT * FROM device_posture_policies WHERE subject = ?").bind(c.req.param("subject")).first();
  return policy ? c.json({ policy }) : c.json({ error: "Policy not found" }, 404);
});
devicePostureAdminRoutes.put("/device-posture-policies/:subject", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  let body: unknown; try { body = await c.req.json(); } catch { return c.json({ error: "Invalid JSON body" }, 400); }
  if (!object(body) || (body.enforcementMode !== "observe" && body.enforcementMode !== "enforce") || !Array.isArray(body.allowedOsFamilies) || body.allowedOsFamilies.some((os) => !osFamilies.includes(os as typeof osFamilies[number])) || !Number.isInteger(body.maxRiskScore) || (body.maxRiskScore as number) < 0 || (body.maxRiskScore as number) > 100) return c.json({ error: "Invalid policy" }, 400);
  if (await isWorkPass(c.env, c.req.param("subject"))) return c.json({ error: "WorkPass에는 기기 조건을 정할 수 없어요. 관리자까지 로그인하지 못하게 될 수 있어요." }, 400);
  return auditStandaloneOperation(c.env, "security.posture.policy.update", c.req.path, async () => {
    await c.env.DB.prepare(`INSERT INTO device_posture_policies (subject,require_managed,require_disk_encrypted,require_edr_healthy,allowed_os_families,max_risk_score,enforcement_mode,updated_by,updated_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(subject) DO UPDATE SET require_managed=excluded.require_managed,require_disk_encrypted=excluded.require_disk_encrypted,require_edr_healthy=excluded.require_edr_healthy,allowed_os_families=excluded.allowed_os_families,max_risk_score=excluded.max_risk_score,enforcement_mode=excluded.enforcement_mode,updated_by=excluded.updated_by,updated_at=excluded.updated_at`)
      .bind(c.req.param("subject"), Number(body.requireManaged === true), Number(body.requireDiskEncrypted === true), Number(body.requireEdrHealthy === true), JSON.stringify(body.allowedOsFamilies), body.maxRiskScore, body.enforcementMode, admin.userId, new Date().toISOString()).run();
    return { response: Response.json({ updated: true }), actorUserId: admin.userId };
  });
});
devicePostureAdminRoutes.delete("/device-posture-policies/:subject", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  return auditStandaloneOperation(c.env, "security.posture.policy.delete", c.req.path, async () => {
    await c.env.DB.prepare("DELETE FROM device_posture_policies WHERE subject = ?").bind(c.req.param("subject")).run();
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId };
  });
});

devicePostureIngestRoutes.post("/posture/ingest/:slug", async (c) => {
  await ensureDevicePostureSchema(c.env);
  const authorization = c.req.header("authorization") ?? ""; const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  const provider = await c.env.DB.prepare("SELECT id, webhook_secret_hash, max_report_age_seconds FROM device_posture_providers WHERE slug = ? AND enabled = 1").bind(c.req.param("slug")).first<{ id: string; webhook_secret_hash: string; max_report_age_seconds: number }>();
  const actual = await sha256(supplied || "invalid");
  let difference = actual.length ^ (provider?.webhook_secret_hash.length ?? 0); for (let i = 0; i < Math.max(actual.length, provider?.webhook_secret_hash.length ?? 0); i++) difference |= (actual.charCodeAt(i) || 0) ^ (provider?.webhook_secret_hash.charCodeAt(i) || 0);
  if (!provider || !supplied || difference !== 0) return c.json({ error: "Unauthorized" }, 401);
  noteAuditClient(provider.id, c.req.param("slug"));
  let body: unknown; try { body = await c.req.json(); } catch { return c.json({ error: "Invalid JSON body" }, 400); }
  if (!object(body) || !Array.isArray(body.reports) || body.reports.length > 200) return c.json({ error: "reports must contain at most 200 devices" }, 400);
  const now = new Date(); const expiry = new Date(now.getTime() + provider.max_report_age_seconds * 1000).toISOString();
  const parsed = body.reports.map((item) => {
    if (!object(item) || typeof item.deviceSerial !== "string" || !item.deviceSerial || item.deviceSerial.length > 256 || typeof item.userEmail !== "string" || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(item.userEmail) || !osFamilies.includes(item.osFamily as typeof osFamilies[number]) || typeof item.osVersion !== "string" || item.osVersion.length > 64 || [item.diskEncrypted,item.firewallEnabled,item.edrHealthy,item.managed].some((v) => boolInt(v) === null) || !Number.isInteger(item.riskScore ?? 0) || Number(item.riskScore ?? 0) < 0 || Number(item.riskScore ?? 0) > 100) return null;
    return item;
  });
  if (parsed.some((item) => item === null)) return c.json({ error: "Invalid device report" }, 400);
  const statements = parsed.map((item) => c.env.DB.prepare(`INSERT INTO device_posture_reports (device_serial,provider_id,user_email,os_family,os_version,disk_encrypted,firewall_enabled,edr_healthy,managed,risk_score,reported_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_serial) DO UPDATE SET provider_id=excluded.provider_id,user_email=excluded.user_email,os_family=excluded.os_family,os_version=excluded.os_version,disk_encrypted=excluded.disk_encrypted,firewall_enabled=excluded.firewall_enabled,edr_healthy=excluded.edr_healthy,managed=excluded.managed,risk_score=excluded.risk_score,reported_at=excluded.reported_at,expires_at=excluded.expires_at`)
    .bind(item!.deviceSerial, provider.id, item!.userEmail, item!.osFamily, item!.osVersion, boolInt(item!.diskEncrypted), boolInt(item!.firewallEnabled), boolInt(item!.edrHealthy), boolInt(item!.managed), item!.riskScore ?? 0, now.toISOString(), expiry));
  await c.env.DB.batch(statements);
  await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: null, target_user_id: null, event_type: "security.posture.ingest", outcome: "success", request_path: c.req.path, event_context: { providerId: provider.id, count: parsed.length } });
  return c.json({ accepted: parsed.length });
});
