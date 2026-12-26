import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { getStepUpChallenge, openStepUpChallenge } from "../../src/security/step-up";
import { loginRequiresSecondFactor } from "../../src/mfa/policy";
import { checkOidcAccess } from "../../src/access/oidc-gate";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { workpassClientId } from "../../src/auth/workpass";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";
import { forgetUsedCodes, harness, totpNow } from "./hardening-harness";

/**
 * A password-only session (OPAQUE login with a second factor still owed) used
 * to be able to read the enrolled TOTP seed with POST /two-factor/get-totp-uri,
 * answer its own challenge with it, and mint backup codes or turn the factor
 * off: Better Auth skips its password check for accounts without a server-side
 * password. Self-enrolled factors were also never asked for under the default
 * policy.
 */
describe("second factor owed by a password-only session", () => {
  const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/send" });
  const attacker = h.browser();
  const [second, third] = [h.browser(), h.browser()];
  let userId = "";
  let secret = "";
  const realFetch = globalThis.fetch;

  beforeAll(async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input) === "https://otp.test/send" ? new Response(null, { status: 204 }) : realFetch(input, init)) as typeof fetch;
    userId = await h.setup();
    // Someone who knows only the password signs in before the owner adds an authenticator.
    for (const browser of [attacker, second, third]) expect((await browser.signIn("hardenadmin")).status).toBe(200);
    expect(await loginRequiresSecondFactor(h.env, userId)).toBeFalse();

    await grantEnrollGate(h.db);
    const enable = await h.admin.call("/api/auth/two-factor/enable", { method: "POST", body: { password: "Harden-7d9Kpw9zL2xQ" } });
    expect(enable.status).toBe(200);
    secret = new URL(((await enable.json()) as { totpURI: string }).totpURI).searchParams.get("secret")!;
    expect((await h.admin.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    await h.db.prepare("DELETE FROM mfa_enroll_gates").run();
    await h.dropCredentialPasswords();
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("a self-enrolled factor is asked for at sign-in under the default policy", async () => {
    expect(await loginRequiresSecondFactor(h.env, userId)).toBeTrue();
    // Duo being configured says nothing about whether this account enrolled anything.
    const duo = { ...h.env, DUO_IKEY: "DIK", DUO_SKEY: "s", DUO_API_HOSTNAME: "api.duo.test" } as typeof h.env;
    const other = crypto.randomUUID();
    const now = new Date().toISOString();
    await h.db.prepare('INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt") VALUES (?, ?, ?, 0, ?, ?)')
      .bind(other, "Plain", "plain@harden.test", now, now).run();
    expect(await loginRequiresSecondFactor(duo, other)).toBeFalse();

    // The session that skipped the factor is challenged when the app looks, and WorkPass itself refuses it.
    const status = await (await attacker.call("/api/security/step-up/challenge")).json();
    expect(status).toMatchObject({ required: true });
    expect(status).not.toHaveProperty("reasons");
    expect((await getStepUpChallenge(h.env, attacker.token())).reasons).toEqual(["mfa_required"]);
    const session = { user: { id: userId }, session: { token: attacker.token() } };
    expect(await (await checkOidcAccess(h.env, await workpassClientId(h.env), session))!.json()).toMatchObject({ reason: "mfa_required" });
  });

  test("the challenged session cannot read the seed, mint codes, remove the factor or change the account", async () => {
    expect(await openStepUpChallenge({ env: h.env, sessionToken: attacker.token(), userId, reasons: ["mfa_required"], requestPath: "/api/opaque/auth/finish" })).toBeTrue();
    const leak = await attacker.call("/api/auth/two-factor/get-totp-uri", { method: "POST", body: {} });
    expect(leak.status).toBe(403);
    expect(await leak.text()).not.toContain("otpauth");
    expect((await attacker.call("/api/auth/two-factor/generate-backup-codes", { method: "POST", body: {} })).status).toBe(403);
    expect((await attacker.call("/api/auth/two-factor/disable", { method: "POST", body: {} })).status).toBe(403);
    expect((await attacker.call("/api/auth/two-factor/enable", { method: "POST", body: {} })).status).toBe(403);
    expect((await attacker.call("/api/auth/passkey/generate-register-options")).status).toBe(403);
    expect((await attacker.call("/api/auth/passkey/delete-passkey", { method: "POST", body: { id: "x" } })).status).toBe(403);
    expect((await attacker.call("/api/auth/revoke-other-sessions", { method: "POST", body: {} })).status).toBe(403);
    expect((await h.db.prepare('SELECT "twoFactorEnabled" AS e FROM "user" WHERE id = ?').bind(userId).first<{ e: number }>())!.e).toBe(1);
    // The owner's session survived.
    expect((await h.admin.call("/api/auth/get-session")).status).toBe(200);
    expect(await (await h.admin.call("/api/auth/get-session")).json()).not.toBeNull();
    expect((await getStepUpChallenge(h.env, attacker.token())).state).toBe("pending");
  });

  test("the challenge can still be answered, and send-otp is capped per account", async () => {
    // Sending and checking codes are exactly what a challenged session needs.
    const email = (await h.db.prepare('SELECT email FROM "user" WHERE id = ?').bind(userId).first<{ email: string }>())!.email;
    const send = () => attacker.call("/api/auth/two-factor/send-otp", { method: "POST", body: { channel: "email", confirm: email } });
    for (let i = 0; i < 10; i += 1) expect((await send()).status).not.toBe(429);
    const capped = await send();
    expect(capped.status).toBe(429);
    expect(capped.headers.get("Retry-After")).not.toBeNull();
  });

  test("an authenticator code counts once, also when two sign-ins send it together", async () => {
    const code = await totpNow(secret);
    const answer = (browser: typeof second) => browser.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code } });
    await forgetUsedCodes(h.db);
    // A wrong code is not kept: only what counted is.
    expect((await second.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: "invalid" } })).status).toBe(401);
    expect(await h.db.prepare("SELECT COUNT(*) AS n FROM app_opening_totp_uses").first()).toEqual({ n: 0 });
    expect((await Promise.all([answer(second), answer(third)])).map(({ status }) => status).sort()).toEqual([200, 409]);
    const again = await answer(third);
    expect(again.status).toBe(409);
    expect(await again.json()).toMatchObject({ code: "code_used", message: expect.stringContaining("이미 쓴 코드예요") });
    // Refusing it is not a wrong guess, and it opened nothing.
    expect((await h.db.prepare("SELECT COUNT(*) AS n FROM code_verification_attempts WHERE failed = 1").first<{ n: number }>())!.n).toBe(0);
    await forgetUsedCodes(h.db);
  });

  test("a confirmed authenticator's key is never shown again, and backup codes need reverification", async () => {
    // The real owner answers with the real code; now the session is not owing anything.
    expect((await attacker.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    expect((await getStepUpChallenge(h.env, attacker.token())).state).toBe("satisfied");
    await grantEnrollGate(h.db);
    expect((await attacker.call("/api/auth/two-factor/get-totp-uri", { method: "POST", body: {} })).status).toBe(403);
    await h.db.prepare("DELETE FROM mfa_enroll_gates").run();
    const refused = await attacker.call("/api/auth/two-factor/generate-backup-codes", { method: "POST", body: {} });
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({ code: "verification_required" });
    await h.passwordProof(attacker.token(), userId);
    const codes = await attacker.call("/api/auth/two-factor/generate-backup-codes", { method: "POST", body: {} });
    expect(codes.status).toBe(200);
    expect(((await codes.json()) as { backupCodes: string[] }).backupCodes.length).toBeGreaterThan(5);
    // A passkey sign-in's proof satisfies the issuance gate.
    const sessionToken = h.admin.token();
    const session = { user: { id: userId }, session: { token: sessionToken } };
    const clientId = await workpassClientId(h.env);
    expect(await recordSessionMfaProof(h.env, sessionToken, userId, "passkey")).toBeTrue();
    expect(await checkOidcAccess(h.env, clientId, session)).toBeNull();

    // The same proof leaves a separate risk challenge pending.
    expect(await openStepUpChallenge({ env: h.env, sessionToken, userId, reasons: ["untrusted_device"], requestPath: "/api/auth/passkey/verify-authentication" })).toBeTrue();
    const blocked = await checkOidcAccess(h.env, clientId, session);
    expect(blocked?.status).toBe(403);
    expect(await blocked?.json()).toEqual({ error: "access_denied", reason: "step_up_required" });
  });

  test("authenticator and backup codes share the allowance across challenged sessions", async () => {
    const token = attacker.token();
    await openStepUpChallenge({ env: h.env, sessionToken: token, userId, reasons: ["mfa_required"], requestPath: "/api/opaque/auth/finish" });
    const totp = "/api/auth/two-factor/verify-totp";
    const backup = "/api/auth/two-factor/verify-backup-code";
    const invalid = { method: "POST", body: { code: "invalid" } };
    expect((await attacker.call(totp, { ...invalid, origin: "https://other.test" })).status).toBe(403);
    for (const path of [totp, backup, totp, backup]) {
      expect((await attacker.call(path, invalid)).status).toBe(401);
    }
    const ended = await attacker.call(totp, invalid);
    expect(ended.status).toBe(429);
    expect(await ended.json()).toMatchObject({ code: "challenge_terminated" });
    expect(await (await attacker.call("/api/auth/get-session")).json()).toBeNull();
    expect((await h.admin.call(totp, { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(429);
    expect(await (await h.admin.call("/api/auth/get-session")).json()).not.toBeNull();
  });
});

describe("one-time code budgets", () => {
  const h = harness({ MFA_OTP_EMAIL_WEBHOOK_URL: "https://otp.test/send" });
  const realFetch = globalThis.fetch;
  let lastCode = "";
  let userId = "";

  beforeAll(async () => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) !== "https://otp.test/send") return realFetch(input, init);
      lastCode = (JSON.parse(String(init?.body)) as { otp: string }).otp;
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    userId = await h.setup("codesadmin");
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("a parallel burst of guesses on the reverification code gets five tries, not more", async () => {
    expect((await h.admin.call("/api/mfa/gate/code/start", { method: "POST" })).status).toBe(200);
    const code = lastCode;
    const wrong = code === "000000" ? "000001" : "000000";
    const answers = await Promise.all(Array.from({ length: 12 }, () =>
      h.admin.call("/api/mfa/gate/code/confirm", { method: "POST", body: { code: wrong } }).then(async (r) => (await r.json() as { error: string }).error)));
    expect(answers.filter((error) => error === "코드가 올바르지 않습니다.")).toHaveLength(4);
    // The code is used up: even the right one no longer opens the gate.
    expect((await h.admin.call("/api/mfa/gate/code/confirm", { method: "POST", body: { code } })).ok).toBeFalse();
    const gate = await h.db.prepare("SELECT second_at, code_attempts FROM mfa_enroll_gates WHERE user_id = ?").bind(userId).first<{ second_at: number | null; code_attempts: number }>();
    expect(gate!.second_at).toBeNull();
    expect(gate!.code_attempts).toBe(5);
  });

  test("sending reverification and enrollment codes is capped per hour", async () => {
    await h.db.prepare("DELETE FROM code_verification_attempts").run();
    await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
    for (let i = 0; i < 10; i += 1) expect((await h.admin.call("/api/mfa/gate/code/start", { method: "POST" })).status).toBe(200);
    expect((await h.admin.call("/api/mfa/gate/code/start", { method: "POST" })).status).toBe(429);

    await grantEnrollGate(h.db);
    for (let i = 0; i < 10; i += 1) expect((await h.admin.call("/api/mfa/otp/start", { method: "POST" })).status).toBe(200);
    expect((await h.admin.call("/api/mfa/otp/start", { method: "POST" })).status).toBe(429);
  });

  test("the enrollment code confirm counts parallel guesses atomically", async () => {
    await grantEnrollGate(h.db);
    await h.dropCredentialPasswords();
    await h.db.prepare("DELETE FROM code_verification_attempts").run();
    await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
    expect((await h.admin.call("/api/mfa/otp/start", { method: "POST" })).status).toBe(200);
    const code = lastCode;
    const wrong = code === "000000" ? "000001" : "000000";
    const errors = await Promise.all(Array.from({ length: 12 }, () =>
      h.admin.call("/api/mfa/otp/confirm", { method: "POST", body: { code: wrong } }).then(async (r) => (await r.json() as { error: string }).error)));
    expect(errors.filter((error) => error === "Invalid verification code")).toHaveLength(4);
    expect((await h.admin.call("/api/mfa/otp/confirm", { method: "POST", body: { code } })).ok).toBeFalse();
    expect((await h.db.prepare('SELECT "twoFactorEnabled" AS e FROM "user" WHERE id = ?').bind(userId).first<{ e: number | null }>())!.e).not.toBe(1);
  });
});
