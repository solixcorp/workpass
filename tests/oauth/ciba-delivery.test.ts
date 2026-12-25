/**
 * An app's CIBA request tells the person's phones and tablets the way a sign-in does (src/mfa/approval-delivery.ts),
 * while the app's own answer stays exactly what it was, and the approval page alone says where it went.
 */
import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { startApp } from "../oidc/oidc-harness";
import { sha256Hex } from "../../src/oauth/ciba";
import { generateVapidKeys } from "../../src/mfa/web-push";
import { addApprovalDevice, PHONE } from "./ciba-device";
import { browserSubscription, decryptPush } from "../mfa/push-helpers";

const HOOK = "https://sms-hook.solixllc.com/send";
const vapid = await generateVapidKeys();
const app = await startApp({ ENABLE_CIBA: "true", MFA_SMS_WEBHOOK_URL: HOOK, WEB_PUSH_VAPID_PUBLIC_KEY: vapid.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: vapid.privateKey });
const client = await app.makeApp("payroll", "https://payroll.example.com/callback", { applicationType: "web", grants: ["authorization_code", "ciba"] }, "Payroll");
expect((await app.call("/api/admin/applications/payroll/assignment", { mode: "everyone" }, {}, "PUT")).status).toBe(200);
const basic = `Basic ${btoa(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.clientSecret!)}`)}`;
app.sqlite.query('UPDATE "user" SET "phoneNumber" = \'01099998888\', "phoneNumberVerified" = 1 WHERE id = ?').run(app.adminId);
const phone = await addApprovalDevice(app.env, app.adminId);
const reader = await browserSubscription();
app.sqlite.query("UPDATE mfa_push_devices SET push_endpoint = ?, push_p256dh = ?, push_auth = ? WHERE id = ?").run(reader.endpoint, reader.p256dh, reader.auth, phone.id);

const sent: Array<{ url: string; init: RequestInit }> = [];
const realFetch = globalThis.fetch;
beforeAll(() => {
  spyOn(globalThis, "fetch").mockImplementation((async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(HOOK) && !url.startsWith("https://fcm.googleapis.com/")) return realFetch(input, init);
    sent.push({ url, init: init ?? {} });
    return new Response(null, { status: url.startsWith(HOOK) ? 200 : 201 });
  }) as typeof fetch);
});
afterAll(() => { (globalThis.fetch as unknown as { mockRestore?: () => void }).mockRestore?.(); });

let address = 0;
async function ask(loginHint = "admin@handoff.test") {
  address += 1;
  return app.call("/api/auth/oauth2/bc-authorize", new URLSearchParams({ login_hint: loginHint, scope: "openid" }).toString(), {
    "Content-Type": "application/x-www-form-urlencoded", Authorization: basic, "cf-connecting-ip": `198.51.100.${address}`,
  });
}
/** Sending runs after the response. */
async function settled(count: number) {
  for (let tries = 0; tries < 100 && sent.length < count; tries += 1) await new Promise((resolve) => setTimeout(resolve, 10));
  await new Promise((resolve) => setTimeout(resolve, 20));
}

describe("an app's request", () => {
  test("the app's answer is the same as before, and the phone is told by text and notification, without the number", async () => {
    sent.length = 0;
    const response = await ask();
    expect(response.status).toBe(200);
    const issued = await response.json() as Record<string, string>;
    expect(Object.keys(issued).sort()).toEqual(["auth_req_id", "expires_in", "interval", "verification_number"]);
    await settled(2);
    const text = sent.find(({ url }) => url.startsWith(HOOK));
    const push = sent.find(({ url }) => url === reader.endpoint);
    expect(JSON.parse(String(text!.init.body))).toMatchObject({ to: "01099998888", text: expect.stringContaining("로그인 승인 요청\n본인 아니면 거절\nhttp://127.0.0.1:8787/a") });
    const payload = JSON.parse(await decryptPush(push!.init.body as Uint8Array, reader.receiver)) as Record<string, string>;
    const id = await sha256Hex(issued.auth_req_id!);
    expect(payload).toMatchObject({ kind: "ciba", title: "Payroll 로그인 승인 요청", url: `/ciba?request=${id}`, tag: "workpass-ciba" });
    expect((push!.init.headers as Record<string, string>).Topic).toBe("ciba");
    for (const words of [JSON.parse(String(text!.init.body)).text, payload.title, payload.body]) expect(words).not.toContain(issued.verification_number);
    // The in-app notice carries no number either.
    const notices = app.sqlite.query("SELECT title, body FROM user_notifications WHERE kind = 'sign_in_request'").all() as Array<{ title: string; body: string }>;
    expect(JSON.stringify(notices)).not.toContain(issued.verification_number);
  });

  test("the approval page says where it went, only past the second factor; the app is never told", async () => {
    const listed = await (await app.call("/api/ciba/pending")).json() as { requests: Array<{ deliveries?: unknown }> };
    expect(listed.requests[0]!.deliveries).toEqual([{ label: "Test phone", kind: "phone", via: ["sms", "push"] }]);
    const token = decodeURIComponent([...app.jar].find(([key]) => key.endsWith("session_token"))![1]).split(".")[0]!;
    app.sqlite.query("INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at) VALUES (?, ?, '[]', '/t', ?, '2999-01-01T00:00:00.000Z')").run(token, app.adminId, new Date().toISOString());
    try {
      const owed = await (await app.call("/api/ciba/pending")).json() as { requests: Array<Record<string, unknown>> };
      expect(Object.keys(owed.requests[0]!)).not.toContain("deliveries");
    } finally {
      app.sqlite.query("DELETE FROM session_step_up_requirements WHERE session_token = ?").run(token);
    }
  });

  test("sending again keeps to the limits and says what went out", async () => {
    sent.length = 0;
    const listed = await (await app.call("/api/ciba/pending")).json() as { requests: Array<{ id: string }> };
    const again = await app.call(`/api/ciba/requests/${listed.requests[0]!.id}/resend`, {});
    expect(await again.json()).toEqual({ deliveries: [{ label: "Test phone", kind: "phone", via: ["push"], missed: ["sms"] }] });
    await settled(1);
    expect(sent.map(({ url }) => url)).toEqual([reader.endpoint]);
    expect((await app.call(`/api/ciba/requests/${listed.requests[0]!.id}/resend`, {}, { Origin: "https://evil.example" })).status).toBe(403);
  });

  test("approved only on the phone: a computer's browser gets phone_only and the request stays open", async () => {
    const listed = await (await app.call("/api/ciba/pending")).json() as { requests: Array<{ id: string; numbers: string[] }> };
    const [request] = listed.requests;
    const number = (app.sqlite.query("SELECT verification_number FROM oauth_ciba_requests WHERE auth_req_id_hash = ?").get(request!.id) as { verification_number: string }).verification_number;
    const body = await phone.approve(request!.id, number);
    const refused = await app.call("/api/ciba/decide", body, { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36" });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ reason: "phone_only" });
    expect(await (await app.call("/api/ciba/decide", body, PHONE)).json()).toEqual({ status: "approved" });
  });

  test("a person whose only approval device is a computer gets no request, alike for the app", async () => {
    app.sqlite.query("UPDATE mfa_push_devices SET device_kind = 'computer' WHERE id = ?").run(phone.id);
    try {
      const refused = await ask();
      expect(refused.status).toBe(400);
      expect(await refused.json()).toEqual({ error: "unknown_user_id" });
    } finally {
      app.sqlite.query("UPDATE mfa_push_devices SET device_kind = NULL WHERE id = ?").run(phone.id);
    }
  });
});
