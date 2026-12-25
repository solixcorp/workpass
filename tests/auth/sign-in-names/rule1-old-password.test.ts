/**
 * Rule 1: after a password change, reset, removal, lockdown or deactivation the
 * previous password signs in under no name, also while a name registration is
 * in flight at the same moment.
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { performAccountLockdown } from "../../../src/security/account-lockdown";
import { KE2, OpaqueClient, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { opaqueLoginClient } from "../../../src/auth/opaque-login-hint";
import { addOfferedNames, config, NEW_PASSWORD, PASSWORD, registerUnderNames, reverify, setupHarness, signIn } from "./common";

const s = setupHarness();
const { h } = s;
beforeAll(async () => { await s.init("rule1admin"); });
beforeEach(async () => { await s.resetLimits(); });

/** A session that proved the old password and holds a ticket plus finished name records it has not sent yet. */
async function inFlight(email: string, username: string) {
  const account = await s.person(email, username);
  const browser = h.browser();
  const first = await signIn(browser, email, PASSWORD, { enroll: false });
  expect(first.offer?.credentialIdentifiers).toEqual([username]);
  const prepared = await s.prepareNames(browser, first.offer!);
  expect(prepared.status).toBe(200);
  return { account, browser, ticket: first.offer!.ticket, made: prepared.records };
}

async function nobodyWithOld(names: string[], password = PASSWORD) {
  for (const name of names) expect(await s.works(name, password, { enroll: false }), name).toBe(false);
}

/** auth/start with `password`, proved on the client, KE3 held back. Returns a function that sends auth/finish. */
async function heldSignIn(browser: ReturnType<typeof h.browser>, identifier: string, password = PASSWORD) {
  const username = identifier.toLowerCase();
  const protocol = opaqueLoginClient(config);
  const ke1 = await protocol.start(password);
  if (ke1 instanceof Error) throw ke1;
  const start = await browser.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1: base64Encode(ke1.serialize()), loginHint: true } });
  expect(start.status).toBe(200);
  const body = await start.json() as Record<string, string>;
  const proved = await protocol.finish(KE2.deserialize(config, Array.from(base64Decode(body.ke2!))), body.serverIdentity!, username, body.transcriptId!, base64Decode(body.loginHint!));
  if (proved instanceof Error) throw proved;
  return async () => {
    const finish = await browser.call("/api/opaque/auth/finish", { method: "POST", body: { username, transcriptId: body.transcriptId, ke3: base64Encode(proved.ke3.serialize()) } });
    const offer = finish.ok ? ((await finish.clone().json()) as { signInNames?: { ticket: string; credentialIdentifiers: string[] } }).signInNames : undefined;
    return { finish, offer };
  };
}

describe("a sign-in started with the old password before the change", () => {
  test("finishing it after a self-service change must not open a session (also true before this change)", async () => {
    const account = await s.person("r1held@company.test", "r1held");
    const owner = h.browser();
    expect((await signIn(owner, account.email)).added).toEqual(["r1held"]);
    const attacker = h.browser();
    const finishLater = await heldSignIn(attacker, account.email, PASSWORD);
    expect((await s.change(owner, PASSWORD, NEW_PASSWORD)).status).toBe(200);
    const { finish, offer } = await finishLater();
    // Every name got a new record in the change, so nothing is offered here.
    expect(offer).toBeUndefined();
    expect(finish.status).toBe(401);
  });

  test("finishing it after an older client's self-service change must not let the old password plant a record", async () => {
    const account = await s.person("r1held3@company.test", "r1held3");
    const owner = h.browser();
    expect((await signIn(owner, account.email)).added).toEqual(["r1held3"]);
    const attacker = h.browser();
    const finishLater = await heldSignIn(attacker, account.email, PASSWORD);
    // An older client registers the address only; the login name loses its record.
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const start = await (await owner.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
    const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
    if (proved instanceof Error) throw proved;
    await owner.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } });
    const { records: made } = await registerUnderNames(NEW_PASSWORD, [start.credentialIdentifier!], async ([registration]) => {
      const response = await owner.call("/api/me/password/register-start", { method: "POST", body: { registrationRequest: (registration as { registrationRequest: string }).registrationRequest } });
      const body = await response.json() as { registrationResponse: string; credentialIdentifier: string; serverIdentity: string };
      return Response.json({ serverIdentity: body.serverIdentity, registrations: [{ credentialIdentifier: body.credentialIdentifier, registrationResponse: body.registrationResponse }] });
    });
    expect((await owner.call("/api/me/password/register-finish", { method: "POST", body: { record: made![0]!.record } })).status).toBe(200);
    const { finish, offer } = await finishLater();
    const plantedWith = finish.status === 200 && offer ? await addOfferedNames(attacker, offer, PASSWORD) : [];
    expect({ finish: finish.status, planted: plantedWith, oldWorksUnderLoginName: await s.works("r1held3", PASSWORD, { enroll: false }) })
      .toEqual({ finish: 401, planted: [], oldWorksUnderLoginName: false });
  });

  test("finishing it after an administrator's reset link must not either", async () => {
    const account = await s.person("r1held2@company.test", "r1held2");
    const attacker = h.browser();
    const finishLater = await heldSignIn(attacker, account.email, PASSWORD);
    const reset = await (await h.admin.call(`/api/admin/users/${account.id}/activation-link`, { method: "POST", body: { sendEmail: false } })).json() as { activation: { activationUrl: string } };
    const token = reset.activation.activationUrl.split("#")[1]!;
    const anonymous = h.browser();
    const inspected = await (await anonymous.call("/api/activation/inspect", { method: "POST", body: { token } })).json() as { credentialIdentifiers: string[] };
    // An older client that registers the address only, so the login name has no record yet.
    const { records: fresh } = await registerUnderNames(NEW_PASSWORD, [inspected.credentialIdentifiers[0]!], (registrations) =>
      anonymous.call("/api/activation/register/start", { method: "POST", body: { token, registrations } }));
    expect((await anonymous.call("/api/activation/register/finish", { method: "POST", body: { token, records: fresh } })).status).toBe(200);
    const { finish, offer } = await finishLater();
    const plantedWith = finish.status === 200 && offer ? await addOfferedNames(attacker, offer, PASSWORD) : [];
    expect({ finish: finish.status, planted: plantedWith, oldWorksUnderLoginName: await s.works("r1held2", PASSWORD, { enroll: false }) })
      .toEqual({ finish: 401, planted: [], oldWorksUnderLoginName: false });
  });
});

describe("the old password is refused under every name", () => {
  test("self-service change, with names/finish landing after the change", async () => {
    const { account, browser, ticket, made } = await inFlight("r1change@company.test", "r1change");
    expect((await s.change(browser, PASSWORD, NEW_PASSWORD)).status).toBe(200);
    const late = await s.finishNames(browser, ticket, made);
    expect(await late.json()).toEqual({ credentialIdentifiers: [] });
    await nobodyWithOld([account.email, "r1change"]);
    expect(await s.records(account.id)).toEqual(["r1change", "r1change@company.test"].sort());
  });

  test("self-service change and names/finish sent at the same moment", async () => {
    for (let round = 0; round < 4; round++) {
      await s.resetLimits();
      const email = `r1race${round}@company.test`, username = `r1race${round}`;
      const { account, browser, ticket, made } = await inFlight(email, username);
      // Same session, both requests in flight together, in both orders.
      const [first, second] = round % 2
        ? await Promise.all([s.change(browser, PASSWORD, NEW_PASSWORD), s.finishNames(browser, ticket, made)])
        : (await Promise.all([s.finishNames(browser, ticket, made), s.change(browser, PASSWORD, NEW_PASSWORD)])).reverse();
      expect(first.status).toBe(200);
      expect([201, 403]).toContain(second.status);
      await nobodyWithOld([email, username]);
      expect(await s.works(username, NEW_PASSWORD, { enroll: false })).toBe(true);
      void account;
    }
  });

  test("reset through an administrator's activation link, while another session's registration is in flight", async () => {
    const { account, browser, ticket, made } = await inFlight("r1reset@company.test", "r1reset");
    const reset = await (await h.admin.call(`/api/admin/users/${account.id}/activation-link`, { method: "POST", body: { sendEmail: false } })).json() as { activation: { activationUrl: string } };
    const token = reset.activation.activationUrl.split("#")[1]!;
    const anonymous = h.browser();
    const inspected = await (await anonymous.call("/api/activation/inspect", { method: "POST", body: { token } })).json() as { credentialIdentifiers: string[] };
    const { records: fresh } = await registerUnderNames(NEW_PASSWORD, inspected.credentialIdentifiers, (registrations) =>
      anonymous.call("/api/activation/register/start", { method: "POST", body: { token, registrations } }));
    expect((await anonymous.call("/api/activation/register/finish", { method: "POST", body: { token, records: fresh } })).status).toBe(200);
    // The old session was signed out by the reset; its ticket adds nothing either way.
    const late = await s.finishNames(browser, ticket, made);
    expect(late.status).not.toBe(201);
    await nobodyWithOld([account.email, "r1reset"]);
    expect(await s.works("r1reset", NEW_PASSWORD, { enroll: false })).toBe(true);
  });

  test("lockdown (password removal), with names/finish landing after it", async () => {
    const { account, browser, ticket, made } = await inFlight("r1lock@company.test", "r1lock");
    await performAccountLockdown({ env: h.env, userId: account.id, actorUserId: h.adminId(), source: "admin", reason: "review" });
    const late = await s.finishNames(browser, ticket, made);
    expect(late.status).not.toBe(201);
    expect(await s.records(account.id)).toEqual([]);
    await nobodyWithOld([account.email, "r1lock"]);
  });

  test("lockdown removes a waiting (pending) name's record too", async () => {
    const account = await s.person("r1pend@company.test", "r1pend");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["r1pend"]);
    expect(await (await browser.call("/api/me/username", { method: "PUT", body: { username: "r1pendnext" } })).json()).toMatchObject({ code: "verification_required" });
    expect((await reverify(browser)).added).toEqual(["r1pendnext"]);
    await performAccountLockdown({ env: h.env, userId: account.id, actorUserId: h.adminId(), source: "admin", reason: "review" });
    expect(await s.records(account.id)).toEqual([]);
  });

  test("deactivation (ban): no name signs in, and a ticket from before adds nothing", async () => {
    const { account, browser, ticket, made } = await inFlight("r1ban@company.test", "r1ban");
    expect((await h.admin.call("/api/auth/admin/ban-user", { method: "POST", body: { userId: account.id } })).status).toBe(200);
    const late = await s.finishNames(browser, ticket, made);
    expect(late.status).not.toBe(201);
    expect(await s.records(account.id)).toEqual(["r1ban@company.test"]);
    await nobodyWithOld([account.email, "r1ban"]);
  });

  test("deactivation of an account whose login name already has a record", async () => {
    const account = await s.person("r1ban2@company.test", "r1ban2");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r1ban2"]);
    expect((await h.admin.call("/api/auth/admin/ban-user", { method: "POST", body: { userId: account.id } })).status).toBe(200);
    await nobodyWithOld([account.email, "r1ban2"]);
  });
});
