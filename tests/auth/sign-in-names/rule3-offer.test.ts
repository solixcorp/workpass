/** Second review, rule 3 (names/offer) and rule 6 (an account with only the main record). */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createAuth } from "../../../src/auth/config";
import { opaqueLoginCookies } from "../../../src/auth/login-session";
import { addOfferedNames, PASSWORD, setupHarness, signIn, totpNow } from "./common";

const s = setupHarness();
const { h } = s;
type Browser = ReturnType<typeof h.browser>;
beforeAll(async () => { await s.init("r2admin3"); });
beforeEach(async () => { await s.resetLimits(); await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined); });

const offer = (from: Browser) => from.call("/api/opaque/names/offer", { method: "POST", body: {} });

async function withAuthenticator(email: string, username: string) {
  const account = await s.person(email, username);
  const browser = h.browser();
  expect((await signIn(browser, email, PASSWORD, { enroll: false })).finish?.status).toBe(200);
  const secret = await s.enrollTotp(browser);
  await s.resetLimits();
  await h.db.prepare("DELETE FROM app_opening_totp_uses").run();
  return { account, secret };
}

async function passkeySession(userId: string): Promise<Browser> {
  const auth = await createAuth(h.env).$context;
  const session = await auth.internalAdapter.createSession(userId, false, {});
  const user = await auth.internalAdapter.findUserById(userId);
  const cookies = await opaqueLoginCookies({ ...auth, newSession: { session, user } } as never, new Headers(), false);
  const browser = h.browser();
  for (const cookie of cookies.getSetCookie()) {
    const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
    browser.jar.set(pair.slice(0, i), pair.slice(i + 1));
  }
  await h.db.prepare("INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, 'passkey')")
    .bind(session.token, userId, new Date().toISOString()).run().catch(() => undefined);
  return browser;
}

describe("names/offer", () => {
  test("a wait past its five minutes offers nothing, and is spent", async () => {
    const { account, secret } = await withAuthenticator("o3exp@company.test", "o3exp");
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    expect(await first.finish!.clone().json()).toMatchObject({ stepUpChallenge: { required: true } });
    expect((await h.db.prepare("SELECT COUNT(*) AS n FROM opaque_name_waits WHERE user_id = ?").bind(account.id).first<{ n: number }>())?.n).toBe(1);
    await h.db.prepare("UPDATE opaque_name_waits SET expires_at = ? WHERE user_id = ?").bind(new Date(Date.now() - 1000).toISOString(), account.id).run();
    expect((await browser.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    expect(await (await offer(browser)).json()).toEqual({});
    expect(await s.records(account.id)).toEqual(["o3exp@company.test"]);
  });

  test("a passkey session of the same account gets nothing, also while the password session's wait is open", async () => {
    const { account, secret } = await withAuthenticator("o3pk@company.test", "o3pk");
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    expect(first.offer).toBeUndefined();
    const passkey = await passkeySession(account.id);
    expect(await (await offer(passkey)).json()).toEqual({});
    // The password session's wait is still there for it after the factor.
    expect((await browser.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    const answer = await (await offer(browser)).json() as { signInNames?: { ticket: string; credentialIdentifiers: string[] } };
    expect(answer.signInNames?.credentialIdentifiers).toEqual(["o3pk"]);
    // The passkey session cannot spend that ticket either.
    expect(await addOfferedNames(passkey, { ...answer.signInNames!, proof: first.proof })).toEqual([]);
    expect(await addOfferedNames(browser, { ...answer.signInNames!, proof: first.proof })).toEqual(["o3pk"]);
    expect(await (await offer(browser)).json()).toEqual({});
  });

  test("cross-origin and signed-out calls are refused", async () => {
    const { account } = await withAuthenticator("o3org@company.test", "o3org");
    const browser = h.browser();
    await signIn(browser, account.email, PASSWORD, { enroll: false });
    expect((await browser.call("/api/opaque/names/offer", { method: "POST", body: {}, origin: "https://evil.example" })).status).toBe(403);
    expect((await h.browser().call("/api/opaque/names/offer", { method: "POST", body: {} })).status).toBe(401);
  });
});

describe("rule 6: an account with only the main record", () => {
  test("its login name, which signed in on 14f74b3, fails until a sign-in with the address (documented)", async () => {
    const account = await s.person("o6only@company.test", "o6only");
    expect(await s.records(account.id)).toEqual(["o6only@company.test"]);
    const viaLoginName = await s.works("o6only", PASSWORD, { enroll: false });
    await s.resetLimits();
    const viaAddress = await s.works(account.email, PASSWORD);
    await s.resetLimits();
    const viaLoginNameAfter = await s.works("o6only", PASSWORD, { enroll: false });
    expect({ viaLoginName, viaAddress, viaLoginNameAfter }).toEqual({ viaLoginName: false, viaAddress: true, viaLoginNameAfter: true });
  });
});
