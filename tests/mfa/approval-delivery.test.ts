/**
 * Telling the phones and tablets of a sign-in (src/mfa/approval-delivery.ts, src/mfa/push-routes.ts): by
 * notification, or else by text, within limits, honestly when something did not go out, never with the number, and only
 * phones and tablets approve.
 */
import { pretending } from "../../src/mfa/device-kind";
import { afterAll, beforeAll, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { Hono } from "hono";
import worker from "../../src/index";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import {
  approvalText, deliverApprovalRequest, offerLine, PUSH_BUDGET, signInTarget, SMS_BUDGET, smsBytes, towards, withinBudget,
} from "../../src/mfa/approval-delivery";
import { KIND_SQL, kindFromLabel, mayApprove } from "../../src/mfa/device-kind";
import { loginRequiresSecondFactor } from "../../src/mfa/policy";
import { base64url } from "../../src/mfa/push-store";
import { notificationsMessage, pushMfaRoutes } from "../../src/mfa/push-routes";
import { cleanupPushChallenges, COMPUTER_DEVICES_NOTICE } from "../../src/mfa/push-schema";
import { generateVapidKeys } from "../../src/mfa/web-push";
import { riskSecondFactors, usableSecondFactors } from "../../src/security/step-up";
import { createCibaRequest, loadCibaRequest } from "../../src/oauth/ciba";
import { createTestD1 } from "../test-d1";
import { browserSubscription, decryptPush } from "./push-helpers";
import { APP_DETAILS, PAIRINGS, verifyPushPairing } from "./pairing-helper";
import { deviceDetails } from "../../src/users/device";

const ORIGIN = "https://auth.solixllc.com";
const PASSWORD = "Deliver-7d9Kpw9zL2x";
const HOOK = "https://sms-hook.solixllc.com/send";
const UA = {
  iphone: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
  ipadAsMac: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
  android: "Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
  androidTablet: "Mozilla/5.0 (Linux; Android 14; SM-X710N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  windows: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
};

const vapid = await generateVapidKeys();
const { db, sqlite } = createTestD1();
const env = {
  MFA_PUSH_COLOUR_CHECK: "on",
  DB: db, AUTH_SECRET: "deliver-test-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "deliver-migration-token-0123456789abcdef-012345",
  ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "deliver-bootstrap-token-0123456789abcdef-01234",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", MFA_SMS_WEBHOOK_URL: HOOK,
  WEB_PUSH_VAPID_PUBLIC_KEY: vapid.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: vapid.privateKey,
} as unknown as Env;
const app = new Hono<{ Bindings: Env }>();
app.route("/api", pushMfaRoutes);

/** What left the Worker: texts to the webhook and messages to push services, with what each answered. */
const sent: Array<{ url: string; init: RequestInit }> = [];
const answers = { sms: 200, push: 201 };
const realFetch = globalThis.fetch;
const logged: unknown[][] = [];
beforeAll(() => {
  spyOn(globalThis, "fetch").mockImplementation((async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(HOOK) && !url.startsWith("https://fcm.googleapis.com/")) return realFetch(input, init);
    sent.push({ url, init: init ?? {} });
    return new Response(null, { status: url.startsWith(HOOK) ? answers.sms : answers.push });
  }) as typeof fetch);
  spyOn(console, "error").mockImplementation((...args: unknown[]) => { logged.push(args); });
});
afterAll(() => { (globalThis.fetch as unknown as { mockRestore?: () => void }).mockRestore?.(); });

const sessions = new Map<string, { cookie: string; token: string; userId: string }>();
async function callWorker(path: string, init: RequestInit = {}) {
  return worker.fetch(new Request(`${ORIGIN}${path}`, init), env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
}
async function signIn(username: string) {
  const response = await callWorker("/api/auth/sign-in/username", {
    method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify({ username, password: PASSWORD }),
  });
  expect(response.status).toBe(200);
  const cookie = response.headers.getSetCookie().map((value) => value.split(";")[0]).join("; ");
  const session = await createAuth(env).api.getSession({ headers: new Headers({ Cookie: cookie }) });
  return { cookie, token: session!.session.token, userId: session!.user.id };
}
/** One request from one of the sessions, from a browser that says what it is. */
async function call(path: string, { method = "GET", body, as = "phone", userAgent = UA.iphone, origin = ORIGIN }: { method?: string; body?: unknown; as?: string; userAgent?: string; origin?: string } = {}) {
  const session = sessions.get(as)!;
  const headers = new Headers({ Origin: origin, Cookie: session.cookie, "User-Agent": userAgent });
  if (body !== undefined) headers.set("Content-Type", "application/json");
  return app.request(path, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }, env);
}
const owe = (as: string) => sqlite.query("INSERT OR REPLACE INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at) VALUES (?, ?, '[]', '/test', ?, '2999-01-01T00:00:00.000Z')")
  .run(sessions.get(as)!.token, sessions.get(as)!.userId, new Date().toISOString());
const settle = (as: string) => sqlite.query("DELETE FROM session_step_up_requirements WHERE session_token = ?").run(sessions.get(as)!.token);
const resetLimits = () => sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'approval_%'").run();

type Device = { id: string; sign: (text: string) => Promise<string> };
async function enroll(label: string, userAgent = UA.iphone, extra: Record<string, unknown> = {}, as = "phone"): Promise<{ status: number; device: Device | null; body: Record<string, unknown> }> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  // Each its own endpoint, unless the test says which.
  const { endpoint, p256dh, auth } = await browserSubscription(`https://fcm.googleapis.com/fcm/send/${crypto.randomUUID()}`);
  const pc = (path: string, body: unknown) => call(`/api${path}`, { method: "POST", body, as: "laptop", userAgent: UA.windows });
  const handset = (path: string, body: unknown) => call(`/api${path}`, { method: "POST", body, userAgent, as });
  const touchPoints = typeof extra.touchPoints === "number" ? extra.touchPoints : 0;
  const pairingId = deviceDetails(userAgent, { touchPoints }).kind === "computer" ? undefined
    : await verifyPushPairing(pc, handset, pair, { ...APP_DETAILS, touchPoints });
  const response = await handset("/mfa/push/devices", { label, publicKeyJwk, standalone: true, pairingId, subscription: { endpoint, keys: { p256dh, auth } }, ...extra });
  if (pairingId && !response.ok) await pc(`${PAIRINGS}/${pairingId}/cancel`, {});
  const body = await response.json() as { device?: { id: string } } & Record<string, unknown>;
  const sign = async (text: string) => base64url(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(text))));
  return { status: response.status, device: body.device ? { id: body.device.id, sign } : null, body };
}
async function subscribe(device: Device, endpoint?: string, userAgent = UA.iphone) {
  const browser = await browserSubscription(endpoint);
  const signedAt = Date.now();
  const signature = await device.sign(notificationsMessage(device.id, signedAt, browser));
  const response = await call(`/api/mfa/push/devices/${device.id}/notifications`, { method: "PUT", body: { endpoint: browser.endpoint, keys: { p256dh: browser.p256dh, auth: browser.auth }, signedAt, signature }, userAgent });
  return { response, browser };
}
const start = async (body: Record<string, unknown> = {}) => {
  const response = await call("/api/mfa/push/challenges", { method: "POST", body, as: "laptop", userAgent: UA.windows });
  return { status: response.status, answer: await response.json() as { challengeId: string; number: number; expiresAt: string; deliveries: Array<Record<string, unknown>> } };
};
const pushes = () => sent.filter(({ url }) => url.startsWith("https://fcm.googleapis.com/"));
const texts = () => sent.filter(({ url }) => url.startsWith(HOOK)).map(({ init }) => JSON.parse(String(init.body)) as { to: string; text: string; code?: string });

let phone: Device;
let reader: Awaited<ReturnType<typeof browserSubscription>>;

beforeAll(async () => {
  expect((await callWorker("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await callWorker("/api/admin/bootstrap", {
    method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" },
    body: JSON.stringify({ email: "deliver-admin@solixllc.com", name: "Admin", username: "deliveradmin", password: PASSWORD }),
  })).status).toBe(201);
  for (const [username, email] of [["deliveruser", "user@solixllc.com"], ["otheruser", "other@solixllc.com"]]) {
    await createAuth(env).api.createUser({ body: { email, name: username, password: PASSWORD, role: "user", data: { username, emailVerified: true } } });
  }
  sessions.set("laptop", await signIn("deliveruser"));
  sessions.set("phone", await signIn("deliveruser"));
  sessions.set("other", await signIn("otheruser"));
  for (const session of sessions.values()) {
    sqlite.query("INSERT INTO mfa_enroll_gates (session_token, user_id, password_at, second_at) VALUES (?, ?, ?, ?)").run(session.token, session.userId, Date.now(), Date.now());
  }
  sqlite.query('UPDATE "user" SET "phoneNumber" = \'01012345678\', "phoneNumberVerified" = 1 WHERE username = \'deliveruser\'').run();
  const enrolled = await enroll("내 iPhone");
  expect(enrolled.status).toBe(201);
  phone = enrolled.device!;
  const saved = await subscribe(phone);
  expect(saved.response.status).toBe(200);
  reader = saved.browser;
});
beforeEach(() => {
  sent.length = 0;
  logged.length = 0;
  answers.sms = 200;
  answers.push = 201;
  resetLimits();
  sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'push_pairing:%'").run();
});

describe("only a phone or a tablet is an approval device", () => {
  test("a computer cannot enrol; an iPad that says it is a Mac can, by its touch points", async () => {
    expect(await enroll("내 노트북", UA.windows)).toMatchObject({ status: 403, body: { reason: "phone_only" } });
    expect(await enroll("내 맥", UA.ipadAsMac, { touchPoints: 0 })).toMatchObject({ status: 403 });
    const ipad = await enroll("내 iPad", UA.ipadAsMac, { touchPoints: 5, standalone: true });
    expect(ipad.status).toBe(201);
    expect(ipad.body.device).toMatchObject({ kind: "tablet", os: "ipados", browser: "safari", standalone: true, usable: true });
    sqlite.query("UPDATE mfa_push_devices SET revoked_at = 'x' WHERE id = ?").run(ipad.device!.id);
  });

  test("nothing is registered until the browser's notifications are allowed; without VAPID keys there are none to ask for", async () => {
    const count = () => (sqlite.query("SELECT COUNT(*) AS n FROM mfa_push_devices WHERE revoked_at IS NULL").get() as { n: number }).n;
    const before = count();
    for (const subscription of [undefined, null, {}, { endpoint: "https://evil.example/push", keys: { p256dh: reader.p256dh, auth: reader.auth } }, { endpoint: reader.endpoint, keys: { p256dh: "x", auth: reader.auth } }]) {
      expect(await enroll("알림 없는 폰", UA.android, { subscription })).toMatchObject({ status: 400, body: { reason: "notifications_required" } });
    }
    expect(count()).toBe(before);
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
    const plain = { ...env, WEB_PUSH_VAPID_PUBLIC_KEY: undefined, WEB_PUSH_VAPID_PRIVATE_KEY: undefined } as Env;
    const pairingId = await verifyPushPairing(
      (path, body) => call(`/api${path}`, { method: "POST", body, as: "laptop", userAgent: UA.windows }),
      (path, body) => call(`/api${path}`, { method: "POST", body, userAgent: UA.android }), pair,
    );
    const response = await app.request("/api/mfa/push/devices", {
      method: "POST", headers: { Origin: ORIGIN, Cookie: sessions.get("phone")!.cookie, "User-Agent": UA.android, "Content-Type": "application/json" },
      body: JSON.stringify({ label: "키 없는 서버", publicKeyJwk: await crypto.subtle.exportKey("jwk", pair.publicKey), pairingId, standalone: true }),
    }, plain);
    expect(response.status).toBe(201);
    sqlite.query("UPDATE mfa_push_devices SET revoked_at = 'x' WHERE label = '키 없는 서버'").run();
  });

  test("a browser registered again takes its notifications along: the older device is not told a second time", async () => {
    const endpoint = "https://fcm.googleapis.com/fcm/send/same-browser";
    const { p256dh, auth } = await browserSubscription(endpoint);
    const subscription = { endpoint, keys: { p256dh, auth } };
    const older = (await enroll("같은 폰", UA.android, { subscription })).device!;
    const newer = (await enroll("같은 폰", UA.android, { subscription })).device!;
    const stored = (id: string) => (sqlite.query("SELECT push_endpoint FROM mfa_push_devices WHERE id = ?").get(id) as { push_endpoint: string | null }).push_endpoint;
    expect([stored(older.id), stored(newer.id)]).toEqual([null, endpoint]);
    for (const { id } of [older, newer]) sqlite.query("UPDATE mfa_push_devices SET revoked_at = 'x' WHERE id = ?").run(id);
  });

  test("the list says what each is, never its endpoint", async () => {
    const response = await call("/api/mfa/push/devices");
    const text = await response.text();
    expect(text).not.toContain("fcm.googleapis.com");
    expect(text).not.toContain(reader.p256dh);
    const { devices, notifications } = JSON.parse(text) as { devices: Array<Record<string, unknown>>; notifications: { publicKey: string } };
    expect(notifications.publicKey).toBe(vapid.publicKey);
    expect(devices.find((device) => device.id === phone.id)).toMatchObject({ kind: "phone", os: "ios", browser: "safari", usable: true, push: true, via: ["push"] });
  });

  test("a session still owing its second factor is told no device names", async () => {
    owe("laptop");
    try {
      expect((await call("/api/mfa/push/devices", { as: "laptop" })).status).toBe(403);
    } finally { settle("laptop"); }
  });
});

describe("telling the devices of a sign-in", () => {
  test("a phone gets a notification and no text; the answer names it, nothing more", async () => {
    const { status, answer } = await start();
    expect(status).toBe(201);
    expect(answer.deliveries).toEqual([{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["push"] }]);
    const raw = JSON.stringify(answer.deliveries);
    for (const secret of [phone.id, "fcm.googleapis.com", "5678", "010"]) expect(raw).not.toContain(secret);

    expect(texts()).toHaveLength(0);
    const [push] = pushes();
    expect(push!.url).toBe(reader.endpoint);
    const headers = push!.init.headers as Record<string, string>;
    expect(Number(headers.TTL)).toBeGreaterThan(170);
    expect(Number(headers.TTL)).toBeLessThanOrEqual(180);
    expect(headers).toMatchObject({ Topic: "request", Urgency: "high" });
    const payload = JSON.parse(await decryptPush(push!.init.body as Uint8Array, reader.receiver)) as Record<string, unknown>;
    expect(Object.keys(payload).sort()).toEqual(["body", "expiresAt", "kind", "tag", "title", "url", "v"]);
    expect(payload).toMatchObject({ kind: "sign_in", title: "로그인 승인 요청", url: "/a", tag: "workpass-request" });
    expect(payload.expiresAt).toBe(Date.parse(answer.expiresAt));
    // The number stays on the screen that signs in: not in the notification, or anything stored for the pages.
    const number = String(answer.number);
    for (const words of [String(payload.title), String(payload.body)]) expect(words).not.toMatch(new RegExp(`(^|\\D)${number}(\\D|$)`));
    expect(sqlite.query("SELECT deliveries FROM mfa_push_challenges WHERE id = ?").get(answer.challengeId)).toEqual({ deliveries: JSON.stringify(answer.deliveries) });
  });

  /** Runs with the phone's notifications off, and turns them on again. */
  async function silent(run: () => Promise<void>) {
    sqlite.query("UPDATE mfa_push_devices SET push_endpoint = NULL, push_p256dh = NULL, push_auth = NULL WHERE id = ?").run(phone.id);
    try { await run(); } finally { reader = (await subscribe(phone)).browser; }
  }

  test("a text goes out only where no phone has notifications, at most one a minute, and the answer says honestly", async () => {
    await silent(async () => {
      expect((await start()).answer.deliveries).toEqual([{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["sms"] }]);
      const [text] = texts();
      expect(text!.to).toBe("01012345678");
      expect(text!.text).toBe(approvalText(env));
      expect(text!.code).toBeUndefined();
      expect((await start()).answer.deliveries).toEqual([{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["open"], missed: ["sms"] }]);
      expect(texts()).toHaveLength(1);
      expect(pushes()).toHaveLength(0);
    });
  });

  test("one request at a time: the new one ends the one before, whose screen hears that it was replaced", async () => {
    const poll = async (id: string) => (await call(`/api/mfa/push/challenges/${id}/poll`, { method: "POST", body: {}, as: "laptop", userAgent: UA.windows })).json() as Promise<{ status: string; replaced?: boolean }>;
    const { answer: first } = await start();
    const { answer: second } = await start();
    const pending = await (await call("/api/mfa/push/challenges/pending")).json() as { challenges: Array<{ id: string }> };
    expect(pending.challenges.map(({ id }) => id)).toEqual([second.challengeId]);
    expect(await poll(first.challengeId)).toMatchObject({ status: "expired", replaced: true });
    expect((await poll(second.challengeId)).replaced).toBeUndefined();
    // An app's request takes its place the same way, and the other way round.
    const userId = sessions.get("phone")!.userId;
    const app1 = await createCibaRequest(env, { clientId: "cli-1", userId, scopes: ["openid"], bindingMessage: "" });
    expect(await poll(second.challengeId)).toMatchObject({ status: "expired", replaced: true });
    expect(await loadCibaRequest(env, app1.authReqId)).toMatchObject({ status: "pending" });
    await start();
    expect(await loadCibaRequest(env, app1.authReqId)).toBeNull();
  });

  test("the text and the notification budgets: 1 a minute, 5 an hour, 10 a day; notifications looser", async () => {
    expect(SMS_BUDGET).toEqual({ minute: 1, hour: 5, day: 10 });
    expect(PUSH_BUDGET.minute).toBeGreaterThan(SMS_BUDGET.minute);
    const userId = "budget-user";
    let now = Date.parse("2026-12-25T00:00:30Z");
    const clock = spyOn(Date, "now").mockImplementation(() => now);
    try {
      const sms: boolean[] = [];
      for (let minute = 0; minute < 12; minute += 1) {
        sms.push(await withinBudget(env, "sms", userId), await withinBudget(env, "sms", userId));
        now += 60_000;
      }
      // One of each pair, and only five in the hour.
      expect(sms.filter(Boolean)).toHaveLength(5);
      expect(sms.slice(0, 10).filter((allowed, index) => allowed && index % 2 === 1)).toHaveLength(0);
      now += 3600_000;
      for (let hour = 0; hour < 3; hour += 1) {
        for (let minute = 0; minute < 6; minute += 1) { await withinBudget(env, "sms", userId); now += 60_000; }
        now += 3600_000;
      }
      // Ten in the day: the next hours add nothing.
      expect(await withinBudget(env, "sms", userId)).toBeFalse();
      const pushed: boolean[] = [];
      for (let index = 0; index <= PUSH_BUDGET.minute; index += 1) pushed.push(await withinBudget(env, "push", userId));
      expect(pushed.filter(Boolean)).toHaveLength(PUSH_BUDGET.minute);
    } finally {
      clock.mockRestore();
    }
  });

  test("when no phone's notification can be handed over, the text goes out after all; what failed is not claimed", async () => {
    answers.push = 500;
    answers.sms = 500;
    const { answer } = await start();
    expect(answer.deliveries[0]!.via).toEqual(["push"]);
    expect(texts()).toHaveLength(1);
    const poll = await (await call(`/api/mfa/push/challenges/${answer.challengeId}/poll`, { method: "POST", body: {}, as: "laptop", userAgent: UA.windows })).json() as { status: string; deliveries: unknown };
    expect(poll).toEqual({ status: "pending", deliveries: [{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["open"], missed: ["sms", "push"] }] });
    // A provider's answer may repeat the number: only the kind of failure is logged.
    expect(JSON.stringify(logged)).not.toContain("01012345678");
  });

  test("a push service that no longer knows the subscription drops it", async () => {
    answers.push = 410;
    const { answer } = await start();
    const poll = await (await call(`/api/mfa/push/challenges/${answer.challengeId}/poll`, { method: "POST", body: {}, as: "laptop", userAgent: UA.windows })).json() as { deliveries: unknown };
    expect(poll.deliveries).toEqual([{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["sms"], missed: ["push"] }]);
    expect(sqlite.query("SELECT push_endpoint, push_p256dh, push_auth FROM mfa_push_devices WHERE id = ?").get(phone.id)).toEqual({ push_endpoint: null, push_p256dh: null, push_auth: null });
    expect(JSON.stringify(logged)).not.toContain("test-endpoint");
    reader = (await subscribe(phone)).browser;
  });

  test("the browser asking is not told of its own request", async () => {
    const { answer } = await start({ here: [phone.id] });
    expect(answer).toMatchObject({ reason: "same_approval_device" });
    expect(sent).toHaveLength(0);
  });

  test("nothing goes out for a request that is over before it is sent", async () => {
    const list: unknown[] = [];
    const delivered = await deliverApprovalRequest(env, {
      userId: sessions.get("phone")!.userId,
      notice: { kind: "sign_in", title: "로그인 승인 요청", body: "", url: "/a" },
      target: { openUntil: async () => null, record: async (value) => { list.push(value); } },
    });
    expect(delivered[0]!.via).toEqual(["push"]);
    expect(sent).toHaveLength(0);
  });

  test("a revoked device is told nothing, and its subscription goes with it", async () => {
    const spare = (await enroll("두 번째 폰", UA.android)).device!;
    await subscribe(spare, "https://fcm.googleapis.com/fcm/send/spare-endpoint", UA.android);
    expect((await call(`/api/mfa/push/devices/${spare.id}`, { method: "DELETE" })).status).toBe(200);
    expect(sqlite.query("SELECT push_endpoint FROM mfa_push_devices WHERE id = ?").get(spare.id)).toEqual({ push_endpoint: null });
    await start();
    expect(pushes().map(({ url }) => url)).toEqual([reader.endpoint]);
  });

  test("a request sent to a picked device goes there alone", async () => {
    const spare = (await enroll("두 번째 폰", UA.android)).device!;
    await subscribe(spare, "https://fcm.googleapis.com/fcm/send/picked-endpoint", UA.android);
    const { status, answer } = await start({ deviceId: spare.id });
    expect(status).toBe(201);
    expect(answer.deliveries.map(({ label }) => label)).toEqual(["두 번째 폰"]);
    expect(pushes().map(({ url }) => url)).toEqual(["https://fcm.googleapis.com/fcm/send/picked-endpoint"]);
    // Not one that is not the person's, nor one this browser holds itself.
    expect((await start({ deviceId: crypto.randomUUID() })).status).toBe(409);
    expect((await start({ deviceId: spare.id, here: [spare.id] })).status).toBe(409);
    expect((await call(`/api/mfa/push/devices/${spare.id}`, { method: "DELETE" })).status).toBe(200);
  });

  test("a computer's device emulation registers nothing", () => {
    const says = (headers: Record<string, string>) => pretending(new Headers(headers));
    expect(says({ "user-agent": UA.iphone })).toBeFalse();
    expect(says({ "user-agent": UA.iphone, "sec-ch-ua": '"Chromium";v="143"' })).toBeTrue();
    expect(says({ "user-agent": UA.iphone, "sec-ch-ua-platform": '"iOS"' })).toBeTrue();
    expect(says({ "user-agent": UA.android, "sec-ch-ua-platform": '"Android"' })).toBeFalse();
    expect(says({ "user-agent": UA.android, "sec-ch-ua-platform": '"macOS"' })).toBeTrue();
  });

  test("an account starts only so many sign-in requests, and the screen can say so before", async () => {
    for (let index = 0; index < 5; index += 1) expect((await start()).status).toBe(201);
    const over = await call("/api/mfa/push/challenges", { method: "POST", body: {}, as: "laptop", userAgent: UA.windows });
    expect(over.status).toBe(429);
    expect(Number(over.headers.get("Retry-After"))).toBeGreaterThan(0);
    const offer = await (await call("/api/mfa/push/offer", { method: "POST", body: { here: [] }, as: "laptop", userAgent: UA.windows })).json() as { offer: { unavailable?: string } };
    expect(offer.offer.unavailable).toMatch(/^요청을 너무 많이 보냈어요\. \d+분 뒤에 다시 쓸 수 있어요\.$/);
  });
});

describe("the method on the sign-in screen", () => {
  test("where it goes, and why it cannot be used from the phone that holds the key", async () => {
    owe("laptop");
    try {
      const offer = await (await call("/api/mfa/push/offer", { method: "POST", body: { here: [] }, as: "laptop", userAgent: UA.windows })).json();
      expect(offer).toEqual({ offer: { line: "내 iPhone에 알림을 보내요", devices: [{ id: phone.id, label: "내 iPhone", kind: "phone" }] } });
      const same = await (await call("/api/mfa/push/offer", { method: "POST", body: { here: [phone.id] }, as: "laptop" })).json() as { offer: { unavailable: string } };
      expect(same.offer.unavailable).toBeTruthy();
    } finally { settle("laptop"); }
    expect(await (await call("/api/mfa/push/offer", { method: "POST", body: {}, as: "other" })).json()).toEqual({ offer: null });
    expect(offerLine([{ label: "내 휴대폰", via: ["sms"] }])).toBe("내 휴대폰으로 문자를 보내요");
    expect(offerLine([{ label: "내 iPad", via: ["push"] }])).toBe("내 iPad에 알림을 보내요");
    expect(offerLine([{ label: "a", via: ["open"] }, { label: "b", via: ["push"] }])).toBe("a 외 1대에 요청을 보내요");
    expect(towards("내 휴대폰")).toBe("내 휴대폰으로");
    expect(towards("회사 폰")).toBe("회사 폰으로");
    expect(towards("내 iPhone")).toBe("내 iPhone에");
    expect(offerLine([{ label: "내 iPhone", via: ["sms"] }])).toBe("내 iPhone에 문자를 보내요");
  });
});

describe("approving needs a phone or tablet; turning down does not", () => {
  const answer = async (challenge: { challengeId: string; number: number }, number: number | null, userAgent: string, device = phone) => {
    const nonce = (sqlite.query("SELECT challenge_nonce FROM mfa_push_challenges WHERE id = ?").get(challenge.challengeId) as { challenge_nonce: string }).challenge_nonce;
    const action = number === null ? "deny" : "approve";
    const signature = await device.sign(`workpass:push:v1:${challenge.challengeId}:${action}:${number ?? "deny"}:${nonce}`);
    return call(`/api/mfa/push/challenges/${challenge.challengeId}/respond`, { method: "POST", body: { deviceId: device.id, action, ...(number === null ? {} : { selectedNumber: number }), signature }, userAgent });
  };
  const state = (id: string) => (sqlite.query("SELECT status FROM mfa_push_challenges WHERE id = ?").get(id) as { status: string }).status;

  test("the device's signature and the right number from a phone approve, as before", async () => {
    const { answer: challenge } = await start();
    expect(await (await answer(challenge, challenge.number, UA.iphone)).json()).toEqual({ status: "approved" });
  });

  test("the same signature from a browser that says it is a computer approves nothing, and the request stays open", async () => {
    const { answer: challenge } = await start();
    const refused = await answer(challenge, challenge.number, UA.windows);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ reason: "phone_only" });
    expect(state(challenge.challengeId)).toBe("pending");
    // An iPad (Mac User-Agent) approves only as a device enrolled as a tablet.
    expect((await answer(challenge, challenge.number, UA.ipadAsMac)).status).toBe(403);
    expect(state(challenge.challengeId)).toBe("pending");
  });

  test("the deciding statement itself requires it: a device that turns into a computer meanwhile approves nothing", async () => {
    const { answer: challenge } = await start();
    const late = { ...env, DB: new Proxy(db, { get(target, key) {
      if (key === "batch") return (statements: D1PreparedStatement[]) => {
        sqlite.query("UPDATE mfa_push_devices SET device_kind = 'computer' WHERE id = ?").run(phone.id);
        return target.batch(statements);
      };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    } }) } as Env;
    const nonce = (sqlite.query("SELECT challenge_nonce FROM mfa_push_challenges WHERE id = ?").get(challenge.challengeId) as { challenge_nonce: string }).challenge_nonce;
    const signature = await phone.sign(`workpass:push:v1:${challenge.challengeId}:approve:${challenge.number}:${nonce}`);
    const session = sessions.get("phone")!;
    const response = await app.request(`/api/mfa/push/challenges/${challenge.challengeId}/respond`, {
      method: "POST", headers: { Origin: ORIGIN, Cookie: session.cookie, "User-Agent": UA.iphone, "Content-Type": "application/json" },
      body: JSON.stringify({ deviceId: phone.id, action: "approve", selectedNumber: challenge.number, signature }),
    }, late);
    sqlite.query("UPDATE mfa_push_devices SET device_kind = 'phone' WHERE id = ?").run(phone.id);
    expect(response.status).toBe(409);
    expect(state(challenge.challengeId)).toBe("pending");
  });

  test("turning a sign-in down works from any browser of the person, even without a key", async () => {
    const { answer: first } = await start();
    expect(await (await answer(first, null, UA.windows)).json()).toEqual({ status: "denied" });
    const { answer: second } = await start();
    const unsigned = await call(`/api/mfa/push/challenges/${second.challengeId}/respond`, { method: "POST", body: { action: "deny" }, userAgent: UA.windows });
    expect(await unsigned.json()).toEqual({ status: "denied" });
    // But never approving without the device, nor from the session that asked, nor someone else's.
    const { answer: third } = await start();
    expect((await call(`/api/mfa/push/challenges/${third.challengeId}/respond`, { method: "POST", body: { action: "approve", selectedNumber: third.number } })).status).toBe(400);
    expect((await call(`/api/mfa/push/challenges/${third.challengeId}/respond`, { method: "POST", body: { action: "deny" }, as: "laptop" })).status).toBe(403);
    expect((await call(`/api/mfa/push/challenges/${third.challengeId}/respond`, { method: "POST", body: { action: "deny" }, as: "other" })).status).toBe(404);
    expect(state(third.challengeId)).toBe("pending");
  });

  test("the rule, both halves", () => {
    expect(mayApprove("phone", "phone")).toBeTrue();
    expect(mayApprove("tablet", "mac")).toBeTrue();
    expect(mayApprove("phone", "mac")).toBeFalse();
    expect(mayApprove("phone", "computer")).toBeFalse();
    expect(mayApprove("computer", "phone")).toBeFalse();
  });
});

describe("notifications are the device's own to turn on", () => {
  test("same origin, the device's signature, a time close to now, and the push services' hosts only", async () => {
    const browser = await browserSubscription();
    const signedAt = Date.now();
    const signature = await phone.sign(notificationsMessage(phone.id, signedAt, browser));
    const body = { endpoint: browser.endpoint, keys: { p256dh: browser.p256dh, auth: browser.auth }, signedAt, signature };
    const put = (over: Record<string, unknown> = {}, as = "phone", origin = ORIGIN) => call(`/api/mfa/push/devices/${phone.id}/notifications`, { method: "PUT", body: { ...body, ...over }, as, origin });
    expect((await put({}, "phone", "https://evil.example")).status).toBe(403);
    expect((await put({ signature: await phone.sign("something else") })).status).toBe(403);
    expect((await put({ endpoint: "https://evil.example/push" })).status).toBe(400);
    expect((await put({ endpoint: "http://fcm.googleapis.com/fcm/send/x" })).status).toBe(400);
    expect((await put({ signedAt: signedAt - 11 * 60_000 })).status).toBe(400);
    expect((await put({}, "other")).status).toBe(404);
    owe("phone");
    try {
      expect((await put()).status).toBe(403);
    } finally { settle("phone"); }
    expect((await put()).status).toBe(200);
    reader = browser;
  });

  test("a test notification goes only where they are on", async () => {
    const test1 = await call(`/api/mfa/push/devices/${phone.id}/notifications/test`, { method: "POST", body: {} });
    expect(await test1.json()).toEqual({ result: "sent" });
    const payload = JSON.parse(await decryptPush(pushes()[0]!.init.body as Uint8Array, reader.receiver)) as Record<string, unknown>;
    expect(payload).toMatchObject({ kind: "test", url: "/security?view=push" });
    sqlite.query("UPDATE mfa_push_devices SET push_endpoint = NULL WHERE id = ?").run(phone.id);
    expect((await call(`/api/mfa/push/devices/${phone.id}/notifications/test`, { method: "POST", body: {} })).status).toBe(409);
    reader = (await subscribe(phone)).browser;
  });

  test("without the VAPID pair there are none to offer, and nothing breaks", async () => {
    const plain = { ...env, WEB_PUSH_VAPID_PUBLIC_KEY: undefined, WEB_PUSH_VAPID_PRIVATE_KEY: undefined } as Env;
    const session = sessions.get("phone")!;
    const listed = await (await app.request("/api/mfa/push/devices", { headers: { Cookie: session.cookie } }, plain)).json() as { notifications: unknown; devices: Array<{ push: boolean; via: string[] }> };
    expect(listed.notifications).toBeNull();
    expect(listed.devices.every((device) => !device.push && !device.via.includes("push"))).toBeTrue();
    const started = await app.request("/api/mfa/push/challenges", { method: "POST", headers: { Origin: ORIGIN, Cookie: sessions.get("laptop")!.cookie, "Content-Type": "application/json" }, body: "{}" }, plain);
    expect(((await started.json()) as { deliveries: unknown }).deliveries).toEqual([{ label: "내 iPhone", kind: "phone", browser: "safari", standalone: true, via: ["sms"] }]);
    expect(pushes()).toHaveLength(0);
  });
});

describe("the text", () => {
  test("one SMS: under 90 bytes in EUC-KR with the default name, no number, the page of requests", () => {
    const text = approvalText(env);
    expect(text).toBe("[Solix Corporation] 로그인 승인 요청\n본인 아니면 거절\nhttps://auth.solixllc.com/a");
    expect(smsBytes(text)).toBeLessThanOrEqual(90);
    expect(smsBytes("가a")).toBe(3);
  });

  test("a long organisation name is cut to fit; an address that leaves no room drops it", () => {
    const long = approvalText({ ...env, ORGANIZATION_NAME: "솔릭스코퍼레이션 주식회사 경영지원본부 정보보안팀" } as Env);
    expect(smsBytes(long)).toBeLessThanOrEqual(90);
    expect(long).toStartWith("[솔릭스");
    expect(long.split("\n")[0]).toEndWith("] 로그인 승인 요청");
    const host = approvalText({ ...env, AUTH_BASE_URL: `https://${"a".repeat(60)}.example.com` } as Env);
    expect(host).toStartWith("로그인 승인 요청\n");
  });
});

describe("computers enrolled before the rule", () => {
  test("they stay listed, count for nothing, and their owner is told once how to go on", async () => {
    const userId = sessions.get("other")!.userId;
    sqlite.query("INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at) VALUES ('old-laptop', ?, '회사 노트북', '{}', 'old-laptop', 'x')").run(userId);
    const listed = await (await call("/api/mfa/push/devices", { as: "other", userAgent: UA.windows })).json() as { devices: Array<Record<string, unknown>> };
    expect(listed.devices).toEqual([expect.objectContaining({ id: "old-laptop", kind: "computer", usable: false, via: [] })]);
    expect(await (await call("/api/mfa/push/offer", { method: "POST", body: {}, as: "other" })).json()).toEqual({ offer: null });
    expect((await call("/api/mfa/push/challenges", { method: "POST", body: {}, as: "other" })).status).toBe(409);
    // An approval device never counted as a second factor: whether one is owed does not change.
    expect(await usableSecondFactors(env, userId)).toEqual([]);
    expect(await loginRequiresSecondFactor(env, userId)).toBeFalse();
    // A risky sign-in is still answered by a code to the account's mail when codes are allowed.
    expect(await riskSecondFactors({ ...env, MFA_OTP_EMAIL_WEBHOOK_URL: "https://mail-hook.solixllc.com/x" } as Env, userId)).toEqual(["otp"]);
    await cleanupPushChallenges(env);
    await cleanupPushChallenges(env);
    const notices = sqlite.query("SELECT title, link FROM user_notifications WHERE user_id = ? AND kind = ?").all(userId, COMPUTER_DEVICES_NOTICE.kind);
    expect(notices).toEqual([{ title: COMPUTER_DEVICES_NOTICE.title, link: "/security?view=push" }]);
    // A person with a phone as well is not told.
    expect(sqlite.query("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ? AND kind = ?").get(sessions.get("phone")!.userId, COMPUTER_DEVICES_NOTICE.kind)).toEqual({ n: 0 });
  });

  test("an old device whose name says nothing becomes a phone once it answers from one", async () => {
    const plain = (await enroll("업무용", UA.iphone)).device!;
    sqlite.query("UPDATE mfa_push_devices SET device_kind = NULL, device_os = NULL, device_browser = NULL WHERE id = ?").run(plain.id);
    expect(kindFromLabel("업무용")).toBe("computer");
    const { answer: challenge } = await start();
    const nonce = (sqlite.query("SELECT challenge_nonce FROM mfa_push_challenges WHERE id = ?").get(challenge.challengeId) as { challenge_nonce: string }).challenge_nonce;
    const signature = await plain.sign(`workpass:push:v1:${challenge.challengeId}:approve:${challenge.number}:${nonce}`);
    const approved = await call(`/api/mfa/push/challenges/${challenge.challengeId}/respond`, { method: "POST", body: { deviceId: plain.id, action: "approve", selectedNumber: challenge.number, signature } });
    expect(await approved.json()).toEqual({ status: "approved" });
    expect(sqlite.query("SELECT device_kind FROM mfa_push_devices WHERE id = ?").get(plain.id)).toEqual({ device_kind: "phone" });
    sqlite.query("UPDATE mfa_push_devices SET revoked_at = 'x' WHERE id = ?").run(plain.id);
  });

  test("the name is read the same way in the code and in SQL", () => {
    for (const label of ["내 iPhone", "iOS Safari", "Android Chrome", "회사 태블릿", "내 iPad", "갤럭시 탭 S9", "Galaxy S24", "아이폰", "회사 노트북", "Windows Chrome", "업무용", "MOBILE"]) {
      const row = sqlite.query(`SELECT ${KIND_SQL} AS kind FROM (SELECT NULL AS device_kind, ? AS label) AS mfa_push_devices`).get(label) as { kind: string };
      expect({ label, kind: row.kind }).toEqual({ label, kind: kindFromLabel(label) });
    }
  });
});

describe("the request's own row", () => {
  test("the list is kept with the request for the pages, and only shown past the second factor", async () => {
    const { answer } = await start();
    const pending = await (await call("/api/mfa/push/challenges/pending")).json() as { challenges: Array<Record<string, unknown>> };
    expect(pending.challenges.find((item) => item.id === answer.challengeId)).toMatchObject({
      deliveries: answer.deliveries,
      // From the sign-in history of the session that asked (this one signed in without a browser name or place).
      origin: { device: null, location: { city: null, region: null, country: null } },
    });
    owe("phone");
    try {
      const owed = await (await call("/api/mfa/push/challenges/pending")).json() as { challenges: Array<Record<string, unknown>> };
      expect(Object.keys(owed.challenges[0]!)).not.toContain("deliveries");
      expect(Object.keys(owed.challenges[0]!)).not.toContain("origin");
    } finally { settle("phone"); }
    const target = signInTarget(env, answer.challengeId);
    expect(await target.openUntil()).toBe(Date.parse(answer.expiresAt));
  });
});
