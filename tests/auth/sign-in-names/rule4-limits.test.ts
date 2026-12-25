/**
 * Rule 4: the new paths (sign-in under a login name's own record, names/start,
 * names/finish, the offer after a session password proof) apply the same
 * second-factor, lock and attempt limits as the existing sign-in.
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { KE2 } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { opaqueLoginClient } from "../../../src/auth/opaque-login-hint";
import { PASSWORD_TRY_LIMIT } from "../../../src/auth/opaque-routes";
import { CODE_FAILURE_LIMIT, mfaBucket } from "../../../src/security/code-attempts";
import { addOfferedNames, config, enrollUnder, NEW_PASSWORD, PASSWORD, reverify, setupHarness, signIn, totpNow } from "./common";

const s = setupHarness();
const { h } = s;
type Browser = ReturnType<typeof h.browser>;
beforeAll(async () => { await s.init("rule4admin"); });
beforeEach(async () => { await s.resetLimits(); });

/** Full sign-in with an optional authenticator code, returning the parsed finish body. */
async function signInWith(browser: Browser, identifier: string, password: string, authenticatorCode?: string) {
  const username = identifier.toLowerCase();
  const protocol = opaqueLoginClient(config);
  const ke1 = await protocol.start(password);
  if (ke1 instanceof Error) throw ke1;
  const start = await browser.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1: base64Encode(ke1.serialize()), loginHint: true, ...(authenticatorCode ? { authenticatorCode } : {}) } });
  if (start.status !== 200) return { start: start.status, finish: null as number | null, body: await start.json() as Record<string, unknown> };
  const body = await start.json() as Record<string, string>;
  const proved = await protocol.finish(KE2.deserialize(config, Array.from(base64Decode(body.ke2!))), body.serverIdentity!, username, body.transcriptId!, base64Decode(body.loginHint!));
  if (proved instanceof Error) return { start: 200, finish: null, body: {} };
  const finish = await browser.call("/api/opaque/auth/finish", { method: "POST", body: { username, transcriptId: body.transcriptId, ke3: base64Encode(proved.ke3.serialize()) } });
  return { start: 200, finish: finish.status, body: await finish.json() as Record<string, unknown> };
}

/**
 * An account with an authenticator app. A session that still owes its second
 * factor adds no name records, so unless `names` is false the login name gets
 * its record from a sign-in with the password and a code together.
 */
async function withAuthenticator(email: string, username: string, { names = true } = {}) {
  const account = await s.person(email, username);
  const browser = h.browser();
  expect((await signIn(browser, email, PASSWORD, { enroll: false })).finish?.status).toBe(200);
  const secret = await s.enrollTotp(browser);
  if (names) {
    await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined);
    expect((await signIn(h.browser(), email, PASSWORD, { authenticatorCode: await totpNow(secret) })).added).toEqual([username]);
    await s.resetLimits();
  }
  return { account, secret };
}

describe("second factor", () => {
  test("the login name's sign-in owes the same second factor as the address", async () => {
    const { account } = await withAuthenticator("r4mfa@company.test", "r4mfa");
    const viaAddress = await signIn(h.browser(), account.email);
    const body = await viaAddress.finish!.json() as Record<string, unknown>;
    expect(body.stepUpChallenge).toMatchObject({ required: true });
    await s.resetLimits();
    const viaName = await signInWith(h.browser(), "r4mfa", PASSWORD);
    expect(viaName.finish).toBe(200);
    expect(viaName.body.stepUpChallenge).toMatchObject({ required: true });
  });

  test("a session that still owes its second factor cannot add name records", async () => {
    const { account } = await withAuthenticator("r4owed@company.test", "r4owed", { names: false });
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    const body = await first.finish!.clone().json() as Record<string, unknown>;
    expect(body.stepUpChallenge).toMatchObject({ required: true });
    // House rule (src/users/me-routes.ts requireMe): an open challenge blocks account changes.
    expect((await browser.call("/api/me/username", { method: "PUT", body: { username: "r4owednext" } })).status).toBe(403);
    expect({ offered: first.offer?.credentialIdentifiers ?? [], added: await addOfferedNames(browser, first.offer) }).toEqual({ offered: [], added: [] });
  });

  test("once the challenge is met, the sign-in's own password adds the login name's record, once, and only for that session", async () => {
    const { account, secret } = await withAuthenticator("r4after@company.test", "r4after", { names: false });
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    expect(await first.finish!.clone().json()).toMatchObject({ stepUpChallenge: { required: true } });
    expect(first.offer).toBeUndefined();
    const offer = (from: Browser) => from.call("/api/opaque/names/offer", { method: "POST", body: {} });
    // Still owed: nothing yet.
    expect(await (await offer(browser)).json()).toMatchObject({ code: "step_up_required" });
    expect(await s.records(account.id)).toEqual(["r4after@company.test"]);
    await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined);
    expect((await browser.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    // Another session of the account has no sign-in waiting.
    const other = h.browser();
    await h.db.prepare("DELETE FROM app_opening_totp_uses").run();
    expect((await signIn(other, account.email, PASSWORD, { enroll: false, authenticatorCode: await totpNow(secret) })).offer?.credentialIdentifiers).toEqual(["r4after"]);
    expect(await (await offer(other)).json()).toEqual({});
    const answer = await (await offer(browser)).json() as { signInNames?: { ticket: string; credentialIdentifiers: string[] } };
    expect(answer.signInNames?.credentialIdentifiers).toEqual(["r4after"]);
    // Made from the sign-in's own password and blind, and confirmed by an exchange.
    expect(await addOfferedNames(browser, { ...answer.signInNames!, proof: first.proof })).toEqual(["r4after"]);
    expect(await (await offer(browser)).json()).toEqual({});
    expect(await s.records(account.id)).toEqual(["r4after", "r4after@company.test"]);
    const viaName = await signInWith(h.browser(), "r4after", PASSWORD);
    expect(viaName.finish).toBe(200);
  });

  test("a sign-in waiting for its second factor gets no offer once its password is no longer the account's", async () => {
    const { account, secret } = await withAuthenticator("r4moved@company.test", "r4moved", { names: false });
    const waiting = h.browser();
    expect((await signIn(waiting, account.email, PASSWORD, { enroll: false })).offer).toBeUndefined();
    // The password row is replaced without ending this session (a password change would end it).
    await enrollUnder(h.env, account.id, account.email, NEW_PASSWORD);
    await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined);
    expect((await waiting.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    expect(await (await waiting.call("/api/opaque/names/offer", { method: "POST", body: {} })).json()).toEqual({});
    expect(await s.records(account.id)).toEqual(["r4moved@company.test"]);
  });

  test("the authenticator code sent with the password under the login name counts as the second factor, as under the address", async () => {
    const { account, secret } = await withAuthenticator("r4code@company.test", "r4code");
    expect((await signIn(h.browser(), account.email)).finish?.status).toBe(200);
    await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined);
    const result = await signInWith(h.browser(), "r4code", PASSWORD, await totpNow(secret));
    expect(result.finish).toBe(200);
    expect(result.body.stepUpChallenge).toBeUndefined();
  });
});

describe("locks", () => {
  test("a live MFA lock refuses password + code under the login name like under the address", async () => {
    const { account, secret } = await withAuthenticator("r4lock@company.test", "r4lock");
    expect(await s.records(account.id)).toEqual(["r4lock", "r4lock@company.test"]);
    const until = Date.now() + 10 * 60_000;
    for (let i = 0; i < CODE_FAILURE_LIMIT; i++) {
      await h.db.prepare("INSERT INTO code_verification_attempts (id, bucket, expires_at, failed) VALUES (?, ?, ?, 1)")
        .bind(crypto.randomUUID(), mfaBucket(account.id), until).run();
    }
    for (const name of [account.email, "r4lock"]) {
      const result = await signInWith(h.browser(), name, PASSWORD, await totpNow(secret));
      expect(result.finish === 200 && !result.body.stepUpChallenge, name).toBe(false);
    }
  });
});

describe("attempt limits", () => {
  test("password tries are counted per typed name: tries spent on the address do not lock the login name", async () => {
    const account = await s.person("r4tries@company.test", "r4tries");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r4tries"]);
    await s.resetLimits();
    for (let i = 0; i < PASSWORD_TRY_LIMIT; i++) await signInWith(h.browser(), account.email, `wrong-${i}-xxxxxxxx`);
    const address = await signInWith(h.browser(), account.email, PASSWORD);
    expect(address.finish).not.toBe(200);
    // The owner's decision: no account-wide count, so anonymous tries on one
    // name never lock the person out under the other. The cost is a budget per
    // name, 2 x PASSWORD_TRY_LIMIT guesses per window for an account with a
    // login name (docs/api/backend-api-v1.md, "Password with the authenticator app").
    const name = await signInWith(h.browser(), "r4tries", PASSWORD);
    expect(name.finish).toBe(200);
  });

  test("names/start and names/finish are limited per address", async () => {
    const account = await s.person("r4rate@company.test", "r4rate");
    const browser = h.browser();
    const offer = (await signIn(browser, account.email, PASSWORD, { enroll: false })).offer!;
    const statuses: number[] = [];
    for (let i = 0; i < 32; i++) statuses.push((await browser.call("/api/opaque/names/start", { method: "POST", body: { ticket: offer.ticket, registrations: [] } })).status);
    expect(statuses.filter((status) => status === 429).length).toBeGreaterThan(0);
  });

  test("the session password proof keeps its account-wide budget and only then offers names", async () => {
    const account = await s.person("r4gate@company.test", "r4gate");
    const browser = h.browser();
    expect((await signIn(browser, account.email, PASSWORD, { enroll: false })).finish?.status).toBe(200);
    const statuses: number[] = [];
    for (let i = 0; i < PASSWORD_TRY_LIMIT + 1; i++) {
      statuses.push((await reverify(browser, `wrong-${i}-xxxxxxxx`)).status);
      await h.db.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'opaque_login:%'").run();
    }
    expect(statuses.at(-1)).toBe(429);
    const right = await reverify(browser, PASSWORD);
    expect(right.status).toBe(429);
    expect(right.added).toEqual([]);
  });
});
