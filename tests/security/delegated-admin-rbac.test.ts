import { expect, test } from "bun:test";
import { Hono } from "hono";
import type { Env } from "../../src/env";
import { delegatedAdminRoutes, canAccessAdminSurface } from "../../src/security/delegated-rbac";
import { requireAdministrator } from "../../src/security/authorization";
import { logoutApprovalRoutes } from "../../src/oauth/logout-approvals-routes";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";

test("delegated roles enforce scope, target protection, and super-admin role management", async () => {
  const app = await startApp();
  const adminCookie = [...app.jar].map(([key, value]) => `${key}=${value}`).join("; ");
  const router = new Hono<{ Bindings: Env }>();
  router.route("/api/admin", delegatedAdminRoutes);
  router.route("/api/admin", logoutApprovalRoutes);
  router.all("/api/admin/*", async (context) => {
    const actor = await requireAdministrator(context);
    return actor instanceof Response ? actor : context.json({ ok: true });
  });
  const request = (path: string, cookie: string, method = "GET", body?: unknown) => router.request(`${ORIGIN}${path}`, {
    method, headers: { cookie, origin: ORIGIN, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }, app.env);
  const ids: Record<string, string> = {};
  for (const role of ["auditor", "helpdesk", "app_admin", "regular"]) {
    const response = await app.call('/api/auth/admin/create-user', { name: role, email: `${role}@delegated.test`, password: PASSWORD }, { Cookie: adminCookie });
    expect(response.status).toBe(200);
    ids[role] = ((await response.json()) as { user: { id: string } }).user.id;
    if (role !== "regular") {
      const assigned = await request(`/api/admin/admin-roles/${ids[role]}`, adminCookie, "PUT", { roles: [role] });
      expect(assigned.status).toBe(200);
      expect(app.sqlite.query('SELECT role FROM "user" WHERE id = ?').get(ids[role])).toEqual({ role: `user,${role}` });
    }
  }
  async function login(role: string) {
    app.jar.clear();
    const response = await app.call('/api/auth/sign-in/email', { email: `${role}@delegated.test`, password: PASSWORD });
    expect(response.status).toBe(200);
    return [...app.jar].map(([key, value]) => `${key}=${value}`).join('; ');
  }
  const auditor = await login('auditor');
  expect((await request('/api/admin/audit', auditor)).status).toBe(200);
  expect((await request('/api/admin/applications', auditor)).status).toBe(200);
  expect((await request('/api/admin/applications', auditor, 'POST', {})).status).toBe(403);
  expect((await request(`/api/admin/admin-roles/${ids.regular}`, auditor, 'PUT', { roles: ['auditor'] })).status).toBe(403);
  const helpdesk = await login('helpdesk');
  expect((await request(`/api/admin/users/${ids.regular}`, helpdesk)).status).toBe(200);
  expect((await request(`/api/admin/users/${ids.regular}/activation-link`, helpdesk, 'POST', {})).status).toBe(200);
  for (const id of [app.adminId, ids.auditor, ids.helpdesk, ids.app_admin]) {
    const response = await request(`/api/admin/users/${id}/activation-link`, helpdesk, 'POST', {});
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: '위임 관리자는 최고 관리자 계정을 변경할 수 없습니다.' });
  }
  expect((await request('/api/admin/settings', helpdesk)).status).toBe(403);
  const appAdmin = await login('app_admin');
  expect((await request('/api/admin/applications', appAdmin, 'POST', {})).status).toBe(200);
  expect((await request('/api/admin/applications', appAdmin)).status).toBe(200);
  for (const path of ['/api/admin/users', '/api/admin/settings', '/api/admin/admin-roles']) expect((await request(path, appAdmin)).status).toBe(403);
  const approvals = '/api/admin/oidc-logout-approvals', uri = 'https://app.example.com/logout';
  for (const other of [auditor, helpdesk]) {
    expect((await request(approvals, other)).status).toBe(403);
    expect((await request(approvals, other, 'POST', { uri })).status).toBe(403);
    expect((await request(`${approvals}?uri=${encodeURIComponent(uri)}`, other, 'DELETE')).status).toBe(403);
  }
  expect((await request(approvals, appAdmin, 'POST', { uri })).status).toBe(200);
  expect(await (await request(approvals, appAdmin)).json()).toEqual({ approvals: [{ uri, inUseBy: [] }] });
  expect((await request(`${approvals}?uri=${encodeURIComponent(uri)}`, appAdmin, 'DELETE')).status).toBe(200);
  expect((await request(`/api/admin/admin-roles/${ids.helpdesk}`, adminCookie, 'DELETE')).status).toBe(200);
  expect((await request(`/api/admin/users/${ids.regular}`, helpdesk)).status).toBe(401);
});

test("role scopes require exact path boundaries and do not allow write methods for auditors", () => {
  expect(canAccessAdminSurface(['auditor'], 'GET', '/api/admin/applications-extra')).toBe(false);
  expect(canAccessAdminSurface(['auditor'], 'DELETE', '/api/admin/users/u')).toBe(false);
  expect(canAccessAdminSurface(['helpdesk'], 'PATCH', '/api/admin/users/u/role')).toBe(false);
  expect(canAccessAdminSurface(['app_admin'], 'GET', '/api/admin/users')).toBe(false);
});
