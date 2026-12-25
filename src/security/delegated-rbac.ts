import { Hono, type Context } from "hono";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { requireSuperAdministrator } from "./authorization";

export const DELEGATED_ROLES = ["auditor", "helpdesk", "app_admin"] as const;
export type DelegatedRole = typeof DELEGATED_ROLES[number];
const ADMIN_ROLES = ["admin", ...DELEGATED_ROLES];
export const ROLE_DEFINITIONS = [
  { role: "admin", label: "최고 관리자", description: "모든 관리자 기능을 사용할 수 있어요." },
  { role: "auditor", label: "감사 전용 관리자", description: "앱 사용 기록과 전달한 항목 이름을 비롯한 감사 및 보고 정보를 읽을 수 있어요." },
  { role: "helpdesk", label: "사용자 지원 관리자", description: "일반 사용자의 로그인과 인증을 지원할 수 있어요." },
  { role: "app_admin", label: "앱 관리자", description: "앱과 프로토콜 연동을 관리하고, 앱 사용 집계와 전달한 항목 이름을 볼 수 있어요. 사용자 계정은 볼 수 없어요." },
];
export function parseAdminRoles(role: unknown): string[] {
  return typeof role === "string" ? role.split(",").map((value) => value.trim()).filter(Boolean) : [];
}
const under = (path: string, base: string) => path === base || path.startsWith(`${base}/`);
const matches = (path: string, paths: string[]) => paths.some((base) => under(path, `/api/admin/${base}`));

export function canAccessAdminSurface(roles: readonly string[], method: string, path: string): boolean {
  if (roles.includes("admin")) return true;
  const read = method === "GET" || method === "HEAD";
  if (/^\/api\/admin\/applications\/[^/]+\/(?:usage|log|disclosures)\/?$/.test(path)) {
    return read && (roles.includes("auditor") || roles.includes("app_admin"));
  }
  // `network`: the address pages, for the same roles that read people's sign-in history.
  if (roles.includes("auditor") && read && matches(path, ["audit", "audit-events", "usage", "usage-snapshot", "overview", "users", "directory-groups", "applications", "policies", "integrations/status", "access-requests", "admin-roles", "network"])) return true;
  if (roles.includes("helpdesk")) {
    if (read && matches(path, ["overview", "users", "directory-groups", "access-requests", "network"])) return true;
    if (method === "POST" && /^\/api\/admin\/network\/[^/]+\/(?:refresh|ping)$/.test(path)) return true;
    if (method === "POST" && /^\/api\/admin\/users\/[^/]+\/(activation-link|unban|mfa\/[^/]+(?:\/[^/]+)*)$/.test(path)) return true;
    if (method === "DELETE" && /^\/api\/admin\/users\/[^/]+\/(?:mfa\/[^/]+(?:\/[^/]+)*|sessions(?:\/[^/]+)?)$/.test(path)) return true;
  }
  if (roles.includes("app_admin")) {
    if (read && matches(path, ["overview", "directory-groups", "integrations/status"])) return true;
    if (["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(method) && matches(path, ["applications", "oidc-clients", "oauth-client-security", "saml", "saml-service-providers", "wsfed", "wsfed-relying-parties", "swa", "swa-applications", "swa-revocations", "oidc-logout-approvals", "claim-release-policies"])) return true;
  }
  return false;
}

export function appActivityVisibility(roles: readonly string[]) {
  const values = roles.includes("admin");
  return { values, people: values || (roles.includes("auditor") && !roles.includes("app_admin")) };
}

export async function enforceDelegatedTargetGuard(context: Context<{ Bindings: Env }>, roles: readonly string[]): Promise<Response | null> {
  if (roles.includes("admin") || !roles.includes("helpdesk") || ["GET", "HEAD"].includes(context.req.method)) return null;
  const path = new URL(context.req.url).pathname;
  const match = /^\/api\/admin\/users\/([^/]+)(?:\/|$)/.exec(path);
  if (!match) return null;
  let id: string;
  try { id = decodeURIComponent(match[1]!); } catch { return Response.json({ error: "Forbidden" }, { status: 403 }); }
  try {
    const target = await context.env.DB.prepare('SELECT role FROM "user" WHERE id = ?').bind(id).first<{ role: string | null }>();
    if (!target || parseAdminRoles(target.role).some((role) => ADMIN_ROLES.includes(role))) {
      return Response.json({ error: "위임 관리자는 최고 관리자 계정을 변경할 수 없습니다." }, { status: 403 });
    }
    return null;
  } catch { return Response.json({ error: "Forbidden" }, { status: 403 }); }
}

export async function ensureDelegatedRbacSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS delegated_admin_assignments (
    user_id TEXT NOT NULL, role TEXT NOT NULL, assigned_by TEXT NOT NULL, assigned_at TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
  )`).run();
}
export const delegatedAdminRoutes = new Hono<{ Bindings: Env }>();
delegatedAdminRoutes.get("/admin-roles", async (context) => {
  const actor = await requireSuperAdministrator(context);
  if (actor instanceof Response) return actor;
  const rows = await context.env.DB.prepare('SELECT id, name, email, role FROM "user" ORDER BY name, id').all<{ id: string; name: string; email: string; role: string | null }>();
  context.header("Cache-Control", "no-store");
  return context.json({ users: rows.results.filter((row) => parseAdminRoles(row.role).some((role) => ADMIN_ROLES.includes(role))), roles: ROLE_DEFINITIONS });
});

async function updateRoles(context: Context<{ Bindings: Env }>, revoke: boolean): Promise<Response> {
  const actor = await requireSuperAdministrator(context);
  if (actor instanceof Response) return actor;
  let roles: DelegatedRole[] = [];
  if (!revoke) {
    let body: unknown;
    try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON body" }, 400); }
    const input = (body as { roles?: unknown } | null)?.roles;
    if (!Array.isArray(input) || input.some((role) => typeof role !== "string" || !DELEGATED_ROLES.includes(role as DelegatedRole))) return context.json({ error: "Invalid roles" }, 400);
    roles = [...new Set(input)] as DelegatedRole[];
  }
  const userId = context.req.param("userId")!;
  const user = await context.env.DB.prepare('SELECT role FROM "user" WHERE id = ?').bind(userId).first<{ role: string | null }>();
  if (!user) return context.json({ error: "사용자를 찾을 수 없습니다." }, 404);
  const current = parseAdminRoles(user.role);
  if (revoke && current.includes("admin")) return context.json({ error: "최고 관리자 계정의 역할은 삭제할 수 없어요." }, 403);
  const next = [...new Set([...current.filter((role) => !DELEGATED_ROLES.includes(role as DelegatedRole)), "user", ...roles])];
  await ensureDelegatedRbacSchema(context.env);
  const db = context.env.DB;
  const statements = [
    db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind(next.join(","), userId),
    db.prepare('DELETE FROM delegated_admin_assignments WHERE user_id = ?').bind(userId),
    ...roles.map((role) => db.prepare('INSERT INTO delegated_admin_assignments (user_id, role, assigned_by, assigned_at) VALUES (?, ?, ?, ?)').bind(userId, role, actor.userId, new Date().toISOString())),
    db.prepare('DELETE FROM "session" WHERE "userId" = ?').bind(userId),
  ];
  await insertAuditEvent(context.env, { id: crypto.randomUUID(), actor_user_id: actor.userId, target_user_id: userId, event_type: revoke ? "admin.role.delegate_revoke" : "admin.role.delegate_update", outcome: "success", request_path: context.req.path, event_context: { roles } }, statements);
  return context.json({ userId, roles: next });
}
delegatedAdminRoutes.put("/admin-roles/:userId", (context) => updateRoles(context, false));
delegatedAdminRoutes.delete("/admin-roles/:userId", (context) => updateRoles(context, true));
