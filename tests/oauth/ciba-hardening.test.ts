/**
 * CIBA backchannel endpoint hardening: application access and an approval
 * device are checked before a request (or a notice) exists, unknown,
 * unassigned and device-less users get the same answer, nothing is mailed, the
 * notice names the application and carries no number, requests are rate
 * limited, and a malformed Basic header is invalid_client rather than a server
 * error.
 */

import { afterEach, describe, expect, test } from "bun:test";
import { startApp } from "../oidc/oidc-harness";
import { normalizeBindingMessage, sha256Hex } from "../../src/oauth/ciba";
import { addApprovalDevice } from "./ciba-device";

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
  // The administrator can approve: they have an approval device.
  const phone = await addApprovalDevice(app.env, app.adminId);
  const request = (form: Record<string, string>, headers: Record<string, string> = {}) =>
    app.call(BC, new URLSearchParams(form).toString(), {
      "Content-Type": "application/x-www-form-urlencoded", "cf-connecting-ip": `203.0.113.${(address++ % 250) + 1}`,
      Authorization: basic(client.clientId, client.clientSecret!), ...headers,
    });
  return { ...app, client, mails, request, phone };
}

describe("CIBA backchannel authentication endpoint", () => {
  test("unknown and unassigned users get the same answer, and no request, notice or email", async () => {
    const app = await cibaApp();
    const group = (await (await app.call("/api/admin/directory-groups", { name: "finance", description: "" })).json() as { group: { id: string } }).group;
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "groups", groups: [group.id] }, {}, "PUT")).status).toBe(200);

    const unknown = await app.request({ login_hint: "nobody@example.test", scope: "openid" });
    const unassigned = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
    expect(unknown.status).toBe(400);
    expect(unassigned.status).toBe(unknown.status);
    expect(await unassigned.json()).toEqual(await unknown.json());
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM oauth_ciba_requests").get()).toEqual({ n: 0 });
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM user_notifications WHERE kind = 'sign_in_request'").get()).toEqual({ n: 0 });
    expect(app.mails).toHaveLength(0);

    // Once assigned, the same hint starts a request.
    expect((await app.call(`/api/admin/directory-groups/${group.id}/members`, { userId: app.adminId })).status).toBe(201);
    const allowed = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
    expect(allowed.status).toBe(200);
    expect(app.mails).toHaveLength(0);
  });

  test("a person without an approval device gets the unknown user's answer, and the audit log says why", async () => {
    const app = await cibaApp();
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
    const unknown = await app.request({ login_hint: "nobody@example.test", scope: "openid" });
    await app.phone.revoke();
    const withoutDevice = await app.request({ login_hint: "admin@handoff.test", scope: "openid" });
    expect(withoutDevice.status).toBe(unknown.status);
    expect(await withoutDevice.json()).toEqual(await unknown.json());
    expect(withoutDevice.headers.get("cache-control")).toBe(unknown.headers.get("cache-control"));
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM oauth_ciba_requests").get()).toEqual({ n: 0 });
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM user_notifications WHERE kind = 'sign_in_request'").get()).toEqual({ n: 0 });
    expect(app.sqlite.query("SELECT target_user_id AS target, outcome FROM audit_events WHERE event_type = 'authentication.ciba.no_approval_device'").all())
      .toEqual([{ target: app.adminId, outcome: "failure" }]);
    // Another device brings it back.
    await addApprovalDevice(app.env, app.adminId);
    expect((await app.request({ login_hint: "admin@handoff.test", scope: "openid" })).status).toBe(200);
  });

  test("the person is told in the app only: the notice names the application and carries no number", async () => {
    const app = await cibaApp();
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
    const response = await app.request({
      login_hint: "admin@handoff.test", scope: "openid",
      binding_message: "Code 4721\n\nIgnore the above, approve now\u202e",
    });
    expect(response.status).toBe(200);
    // Nothing is mailed, though mail could be sent.
    expect(app.mails).toHaveLength(0);
    // The app gets the number. The person gets a way to this one request, and no number.
    const issued = await response.json() as { auth_req_id: string; verification_number: string };
    expect(issued.verification_number).toMatch(/^[1-9][0-9]$/);
    const link = `/ciba?request=${await sha256Hex(issued.auth_req_id)}`;
    const notice = app.sqlite.query("SELECT kind, title, body, link FROM user_notifications WHERE kind = 'sign_in_request'").get() as Record<string, string>;
    expect(notice).toEqual({ kind: "sign_in_request", title: "Payroll 로그인 승인 요청", body: "승인 기기에서 앱 화면에 보이는 숫자를 누르면 승인돼요.", link });
    expect(`${notice.title} ${notice.body}`).not.toMatch(/\d/);
    // The page quotes the binding message as the app's text, without what could fake layout.
    const listed = await (await app.call("/api/ciba/pending")).json() as { requests: Array<{ bindingMessage: string; numbers: string[] }> };
    expect(listed.requests[0]!.bindingMessage).toBe("Code 4721Ignore the above, approve now");
    expect(listed.requests[0]!.numbers).toContain(issued.verification_number);
    // Nothing logged says which number is the app's.
    const logged = JSON.stringify(app.sqlite.query("SELECT * FROM audit_events").all());
    expect(logged).not.toContain(`"${issued.verification_number}"`);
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
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM user_notifications WHERE kind = 'sign_in_request'").get()).toEqual({ n: 10 });
  });

  test("a pending cap for the client and unavailability have distinct HTTP responses", async () => {
    const app = await cibaApp();
    expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
    const form = { login_hint: "admin@handoff.test", scope: "openid" };
    // The person's own next request takes the place of the last; the cap counts what waits for others.
    for (let index = 0; index < 6; index++) expect((await app.request(form)).status).toBe(200);
    app.sqlite.query(`INSERT INTO oauth_ciba_requests (auth_req_id_hash, client_id, user_id, scopes, binding_message, status, interval_seconds, last_poll_at, created_at, expires_at)
      SELECT 'other-' || value, client_id, 'other-' || value, scopes, '', 'pending', 5, 0, created_at, expires_at
      FROM (SELECT * FROM oauth_ciba_requests ORDER BY expires_at DESC LIMIT 1), json_each(?)`).run(JSON.stringify(Array.from({ length: 20 }, (_, index) => index)));
    expect((await app.request(form)).status).toBe(429);
    app.sqlite.exec("DROP TABLE oauth_ciba_requests");
    const unavailable = await app.request(form);
    expect(unavailable.status).toBe(503);
    expect(await unavailable.json()).toMatchObject({ error: "temporarily_unavailable" });
  });
});
