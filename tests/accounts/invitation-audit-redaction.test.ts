import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { invitationAuditPath } from "../../src/accounts/admin";
import { createTestD1 } from "../test-d1";

/**
 * An invitation token is a bearer credential: the routes that carry it in
 * the path must record only the route shape in the audit log (and so in its
 * R2 backup).
 */

test("invitation tokens never reach audit_events.request_path", async () => {
  const { db } = createTestD1();
  const base = "http://127.0.0.1:8787";
  const env = { DB: db, AUTH_BASE_URL: base, AUTH_SECRET: "invitation-audit-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-012345",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-012345",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", INVITATION_EMAIL_WEBHOOK_URL: "https://mail.example.test/",
    INVITATION_EMAIL_FROM: "no-reply@solixcorp.test" } as unknown as Env;
  const cookies = new Map<string, string>();
  async function call(path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { Origin: base, ...headers };
    if (cookies.size) h.Cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    if (body !== undefined) h["Content-Type"] = "application/json";
    const response = await worker.fetch(new Request(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!, at = pair.indexOf("=");
      if (at > 0) cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  }
  expect((await call("/_internal/migrate", "POST", undefined, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
  expect((await call("/api/admin/bootstrap", "POST", { username: "auditinv", email: "admin@auditinv.test", name: "Admin", password: "TestOnly-7d9Kpw9zL2" }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` })).status).toBe(201);
  expect((await call("/api/auth/sign-in/username", "POST", { username: "auditinv", password: "TestOnly-7d9Kpw9zL2" })).status).toBe(200);
  const account = (await (await call("/api/admin/accounts", "POST", { name: "audited" })).json() as any).account;
  const path = `/api/admin/accounts/${account.id}/invitations`;
  const invitation = (await (await call(path, "POST", { role: "member", ttlDays: 2 })).json() as any).invitation;

  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () => new Response("ok")) as typeof fetch;
    expect((await call(`${path}/${invitation.token}/deliver`, "POST", { to: "guest@example.test" })).status).toBe(200);
  } finally { globalThis.fetch = originalFetch; }
  expect((await call(`${path}/${invitation.token}`, "DELETE")).status).toBe(200);

  const rows = await db.prepare("SELECT event_type, request_path FROM audit_events WHERE event_type LIKE 'account.invitation.%'").all<{ event_type: string; request_path: string }>();
  expect(rows.results.length).toBeGreaterThan(0);
  for (const row of rows.results) expect(row.request_path).not.toContain(invitation.token);
  expect(rows.results.map((row) => row.request_path)).toEqual(expect.arrayContaining([
    `${path}/:token/deliver`,
    `${path}/:token`,
  ]));
  const anywhere = await db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE instr(COALESCE(request_path, '') || COALESCE(event_context, ''), ?) > 0")
    .bind(invitation.token).first<{ n: number }>();
  expect(anywhere!.n).toBe(0);
});

test("by-id routes keep their identifier", () => {
  expect(invitationAuditPath("/api/admin/accounts/a1/invitations/by-id/i1/reissue")).toBe("/api/admin/accounts/a1/invitations/by-id/i1/reissue");
  expect(invitationAuditPath("/api/admin/accounts/a1/invitations/abc123/deliver")).toBe("/api/admin/accounts/a1/invitations/:token/deliver");
});
