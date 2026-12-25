/** Registering a browser takes the second factor away for weeks, so it needs one itself. */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { openStepUpChallenge } from "../../src/security/step-up";
import { harness, ORIGIN, PASSWORD } from "./hardening-harness";

const h = harness({ FINGERPRINT_SERVER_API_KEY: "test", FINGERPRINT_PUBLIC_API_KEY: "public" });
const realFetch = globalThis.fetch;
let signals: Record<string, unknown> = {};
let userId = "";
let b: ReturnType<typeof h.browser>;

beforeAll(async () => {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (!url.startsWith("https://api.fpjs.io/")) return realFetch(input, init);
    return Response.json({ event_id: url.split("/").at(-1), timestamp: Date.now(), url: `${ORIGIN}/login`,
      identification: { visitor_id: "laptop", confidence: { score: 0.99 } }, bot: "not_detected", ...signals });
  }) as typeof fetch;
  await h.setup();
  const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email: "p@harden.test", name: "P", password: PASSWORD, role: "user", data: { username: "person" } } });
  userId = ((await created.json()) as { user: { id: string } }).user.id;
  await h.db.prepare("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('t', ?, 'key', 'x', 1, 'x')").bind(userId).run();
});
afterAll(() => { globalThis.fetch = realFetch; });
beforeEach(async () => {
  signals = {};
  b = h.browser();
  await b.signIn("person");
});
afterEach(async () => { await h.db.prepare("DELETE FROM trusted_devices").run(); await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); });

const register = async (extra: Record<string, unknown> = {}) => {
  const response = await b.call("/api/security/trusted-devices", { method: "POST", body: { event_id: crypto.randomUUID(), label: "Laptop", ...extra } });
  return { status: response.status, body: await response.json() as { code?: string; error?: string } };
};
const registered = async () => (await h.db.prepare("SELECT COUNT(*) AS n FROM trusted_devices WHERE revoked_at IS NULL").first<{ n: number }>())!.n;
const challenge = () => openStepUpChallenge({ env: h.env, sessionToken: b.token(), userId, reasons: ["mfa_required"], requestPath: "/" });

describe("trusting this browser", () => {
  test("needs more than the password", async () => {
    await h.passwordProof(b.token(), userId);
    expect(await register()).toMatchObject({ status: 403, body: { code: "verification_required" } });
    expect(await register({ password: PASSWORD })).toMatchObject({ status: 403 });
    // A session let off the second factor has shown none either.
    await h.db.prepare("INSERT INTO session_adaptive_mfa_exemptions (session_token, user_id, reason, created_at, expires_at) VALUES (?, ?, 'corporate_network', 'x', '2099-01-01')").bind(b.token(), userId).run();
    expect(await register()).toMatchObject({ status: 403 });
    expect(await registered()).toBe(0);
  });

  test("works right after the second factor and the password, as the sign-in page does it", async () => {
    expect(await challenge()).toBeTrue();
    await h.passwordProof(b.token(), userId);
    expect(await register()).toMatchObject({ status: 403, body: { code: "step_up_required" } });
    expect(await recordSessionMfaProof(h.env, b.token(), userId, "hotp")).toBeTrue();
    expect((await register()).status).toBe(201);
    expect(await registered()).toBe(1);
    // It stands in for the second factor from now on, so the owner hears of it.
    const told = await h.db.prepare("SELECT title FROM user_notifications WHERE user_id = ? AND kind = 'security_account'").bind(userId).all<{ title: string }>();
    expect(told.results.map((row) => row.title)).toEqual(["신뢰 기기가 등록되었습니다"]);
  });

  test("still needs the password, and a second factor of the last ten minutes", async () => {
    expect(await recordSessionMfaProof(h.env, b.token(), userId, "hotp")).toBeTrue();
    expect(await register()).toMatchObject({ status: 403, body: { code: "password_confirmation_required" } });
    await h.passwordProof(b.token(), userId);
    const earlier = new Date(Date.now() - 11 * 60_000).toISOString();
    await h.db.prepare("UPDATE session_mfa_proofs SET verified_at = ?").bind(earlier).run();
    expect(await register()).toMatchObject({ status: 403, body: { code: "verification_required" } });
    expect(await registered()).toBe(0);
  });

  test.each([
    ["vpn", { vpn: true }], ["proxy", { proxy: true }], ["virtual_machine", { virtual_machine: true }],
    ["datacenter address", { ip_info: { v4: { datacenter_result: true } } }], ["low confidence", { identification: { visitor_id: "laptop", confidence: { score: 0.2 } } }],
  ])("is not offered over a %s", async (_name, seen) => {
    expect(await recordSessionMfaProof(h.env, b.token(), userId, "hotp")).toBeTrue();
    await h.passwordProof(b.token(), userId);
    signals = seen;
    const refused = await register();
    expect(refused).toMatchObject({ status: 403, body: { code: "device_risk" } });
    expect(refused.body.error).toEndWith("세요.");
    expect(await registered()).toBe(0);
    // The password was right, so the same page may try again without it.
    signals = { incognito: true, developer_tools: true };
    expect((await register()).status).toBe(201);
  });
});
