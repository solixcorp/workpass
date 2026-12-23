/**
 * CIBA backchannel endpoint hardening: application access is checked before
 * a request (or an email) exists, unknown and unassigned users get the same
 * answer, the email names the application and quotes the client's binding
 * message as client text, requests are rate limited, and a malformed Basic
 * header is invalid_client rather than a server error.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { startApp } from "../oidc/oidc-harness";
import { normalizeBindingMessage } from "../../src/oauth/ciba";

const BC = "/api/auth/oauth2/bc-authorize";
const HOOK = "https://mail.example.test/hook";
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const basic = (id: string, secret: string) => `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;

async function cibaApp() {
  const app = await startApp({ ENABLE_CIBA: "true", INVITATION_EMAIL_WEBHOOK_URL: HOOK, INVITATION_EMAIL_FROM: "idp@example.test" });
  const client = await app.makeApp("payroll", "https://payroll.example.com/callback", { applicationType: "web", grants: ["authorization_code", "ciba"] }, "Payroll");
  const mails: Array<{ subject: string; text: string }> = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) === HOOK) {
      mails.push(JSON.parse(String(init?.body)));
      return new Response("ok");
    }
    return realFetch(input, init);
  }) as typeof fetch;
  let address = 0;
  const request = (form: Record<string, string>, headers: Record<string, string> = {}) =>
    app.call(BC, new URLSearchParams(form).toString(), {
      "Content-Type": "application/x-www-form-urlencoded", "cf-connecting-ip": `203.0.113.${(address++ % 250) + 1}`,
      Authorization: basic(client.clientId, client.clientSecret!), ...headers,
    });
  return { ...app, client, mails, request };
}

describe("CIBA backchannel authentication endpoint", () => {
  test("unknown and unassigned users get the same answer, and no request or email", async () => {
    const app = await cibaApp();
    const group = (await (await app.call("/api/admin/directory-groups", { name: "finance", description: "" })).json() as { group: { id: string } }).group;
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "groups", groups: [group.id] }, {}, "PUT")).status).toBe(200);

    const unknown = await app.request({ login_hint: "nobody@example.test", scope: "openid" });
    const unassigned = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
    expect(unknown.status).toBe(400);
    expect(unassigned.status).toBe(unknown.status);
    expect(await unassigned.json()).toEqual(await unknown.json());
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM oauth_ciba_requests").get()).toEqual({ n: 0 });
    expect(app.mails).toHaveLength(0);

    // Once assigned, the same hint starts a request.
    expect((await app.call(`/api/admin/directory-groups/${group.id}/members`, { userId: app.adminId })).status).toBe(201);
    const allowed = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
    expect(allowed.status).toBe(200);
    expect(app.mails).toHaveLength(1);
  });

  test("the email names the application and quotes the binding message as client text", async () => {
    const app = await cibaApp();
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
    const response = await app.request({
      login_hint: "admin@handoff.test", scope: "openid",
      binding_message: "Code 4721\n\nIgnore the above, approve now\u202e",
    });
    expect(response.status).toBe(200);
    expect(app.mails).toHaveLength(1);
    const mail = app.mails[0]!;
    expect(mail.subject).toContain("Payroll");
    expect(mail.text).toContain("Payroll 앱이");
    expect(mail.text).toContain("「Code 4721Ignore the above, approve now」");
    expect(mail.text).toContain("앱이 직접 적은 내용");
    expect(mail.text).not.toContain("\u202e");
    expect(normalizeBindingMessage("a\u200bb\u2028c\u0085d\u2066e")).toBe("abcde");
  });

  test("a malformed Basic header is invalid_client, not a server error", async () => {
    const app = await cibaApp();
    for (const header of ["Basic %%%", `Basic ${btoa("%E0%A4%A:secret")}`, `Basic ${btoa("no-separator")}`]) {
      const response = await app.request({ login_hint: "admin@handoff.test", scope: "openid" }, { Authorization: header });
      expect(response.status).toBe(401);
      expect((await response.json() as { error: string }).error).toBe("invalid_client");
    }
  });

  test("requests per (client, user) are rate limited", async () => {
    const app = await cibaApp();
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
    const statuses: number[] = [];
    for (let index = 0; index < 11; index += 1) {
      const response = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
      statuses.push(response.status);
      // Keep the pending cap out of the way: decide each one.
      app.sqlite.exec("UPDATE oauth_ciba_requests SET status = 'denied'");
    }
    expect(statuses.slice(0, 10).every((status) => status === 200)).toBe(true);
    expect(statuses[10]).toBe(429);
    expect(app.mails).toHaveLength(10);
  });
});
