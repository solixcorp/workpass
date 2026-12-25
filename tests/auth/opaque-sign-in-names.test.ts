/**
 * Sign-in names and OPAQUE: every name is answered under itself, so nothing
 * before a proven password links two names of one account or tells a known
 * name from an unknown one, and the password keeps working across changes of
 * the address and the login name. Real OPAQUE clients throughout.
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { KE2, OpaqueClient, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode, opaqueConfig } from "../../src/auth/opaque";
import { opaqueLoginClient } from "../../src/auth/opaque-login-hint";
import { performAccountLockdown } from "../../src/security/account-lockdown";
import { harness, PASSWORD } from "../security/hardening-harness";
import { addOfferedNames, enrollUnder, evaluationFor, finishNames, prepareNames, registerUnderNames, reverify, signIn } from "../security/opaque-client";

const NEW_PASSWORD = "Renamed-4Lk9pXq2Vw7z";
const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))), MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@company.test" });
const mail: Array<{ to: string; text: string }> = [];
Object.assign(h.env, { EMAIL: { async send(message: typeof mail[number]) { mail.push(message); return { messageId: "mail" }; } } });
const config = opaqueConfig();
const anonymous = h.browser();

async function person(email: string, username?: string, { enrolled = true } = {}) {
  const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email, name: username ?? email, password: PASSWORD, data: username ? { username } : {} } });
  expect(created.status).toBe(200);
  const id = ((await created.json()) as { user: { id: string } }).user.id;
  // What production holds today: one record, under the lowercased address.
  if (enrolled) await enrollUnder(h.env, id, email.toLowerCase());
  return { id, email, username };
}
const resetLimits = () => h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();

/** A fixed KE1 an attacker would replay to compare answers. */
async function probe() {
  const ke1 = await new OpaqueClient(config, ScryptMemHardFn).authInit("not-the-password");
  if (ke1 instanceof Error) throw ke1;
  return base64Encode(Uint8Array.from(ke1.serialize()));
}
const evaluation = async (name: string, ke1: string, hint = true) => (await evaluationFor(anonymous, name, ke1, hint)).evaluation;
const works = async (name: string, password = PASSWORD, options?: { enroll?: boolean }) => (await signIn(h.browser(), name, password, options)).finish?.status === 200;
const records = (userId: string) => h.db.prepare(`SELECT credential_identifier AS name FROM opaque_credential_records WHERE user_id = ?
  UNION ALL SELECT credential_identifier FROM opaque_name_records WHERE user_id = ? ORDER BY name`).bind(userId, userId).all<{ name: string }>()
  .then(({ results }) => results.map(({ name }) => name));
const adminProfile = (userId: string, body: object) => h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body });

beforeAll(async () => {
  await h.setup("namesadmin");
  for (const field of ["email", "username"]) {
    expect((await h.admin.call(`/api/admin/settings/profile.self_edit_${field}`, { method: "PUT", body: { value: "on" } })).status).toBe(200);
  }
});
// Budgets per address and per typed name are not what these tests are about.
beforeEach(async () => { await resetLimits(); });

describe("before a proven password", () => {
  test("two names of one account are never answered alike, known or unknown, with or without a hint, however often", async () => {
    const victim = await person("victim@company.test", "victimlogin");
    const other = await person("other@company.test", "otherlogin");
    const ke1 = await probe();
    // Today's rows: the login name has no record yet. It is still answered under itself.
    const before = await evaluation("victimlogin", ke1);
    expect(before).not.toBe(await evaluation("victim@company.test", ke1));
    expect(await works("victimlogin")).toBe(false);
    // The first sign-in with the address gives the login name its own record.
    for (const account of [victim, other]) {
      const first = await signIn(h.browser(), account.email);
      expect(first.finish?.status).toBe(200);
      expect(first.added).toEqual([account.username!]);
    }
    expect(await records(victim.id)).toEqual(["victim@company.test", "victimlogin"]);
    expect(await works("victimlogin")).toBe(true);
    await resetLimits();

    const names = ["victimlogin", "victim@company.test", "otherlogin", "other@company.test", "nobodyhere", "nobody@company.test"];
    const answers = new Map<string, string>();
    for (const name of names) answers.set(name, await evaluation(name, ke1));
    expect(new Set(answers.values()).size).toBe(names.length);
    // Repeated probes, and probes without the hint, answer each name the same as before.
    expect(await evaluation("victimlogin", ke1)).toBe(before);
    for (const name of names) {
      expect(await evaluation(name, ke1)).toBe(answers.get(name)!);
      expect(await evaluation(name, ke1, false)).toBe(answers.get(name)!);
    }
    // Nothing in the answer's shape tells a known name from an unknown one.
    const known = (await evaluationFor(anonymous, "victimlogin", ke1)).body;
    const unknown = (await evaluationFor(anonymous, "nobodyhere", ke1)).body;
    expect(Object.keys(known).sort()).toEqual(Object.keys(unknown).sort());
    for (const field of ["ke2", "loginHint", "serverIdentity"]) expect(known[field]!.length).toBe(unknown[field]!.length);
    expect(known.credentialIdentifier).toBe("victimlogin");
  });

  test("a name is answered the same before and after it changes hands", async () => {
    const account = await person("mover@company.test", "moverlogin");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["moverlogin"]);
    const ke1 = await probe();
    const old = await evaluation("moverlogin", ke1);
    const next = await evaluation("movedlogin", ke1);
    expect((await adminProfile(account.id, { username: "movedlogin" })).status).toBe(200);
    expect(await evaluation("moverlogin", ke1)).toBe(old);
    expect(await evaluation("movedlogin", ke1)).toBe(next);
    // The record of the old name went with it; the new name gets one at the next sign-in.
    expect(await records(account.id)).toEqual(["mover@company.test"]);
    expect((await signIn(h.browser(), account.email)).added).toEqual(["movedlogin"]);
    expect(await evaluation("movedlogin", ke1)).toBe(next);
    expect(await works("movedlogin")).toBe(true);
    expect(await works("moverlogin")).toBe(false);
  });
});

describe("the password keeps working", () => {
  test("after a self-service change of login name and of address, with no window", async () => {
    const account = await person("self@company.test", "selflogin");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["selflogin"]);
    expect((await reverify(browser)).status).toBe(200);

    // The new name is registered with the password before it is taken.
    const rename = () => browser.call("/api/me/username", { method: "PUT", body: { username: "selfnext" } });
    expect(await (await rename()).json()).toMatchObject({ code: "verification_required" });
    expect((await reverify(browser)).added).toEqual(["selfnext"]);
    expect(await (await rename()).json()).toEqual({ saved: true, username: "selfnext" });
    const renamed = await signIn(h.browser(), "selfnext", PASSWORD, { enroll: false });
    expect(renamed.finish?.status).toBe(200);
    expect(renamed.offer).toBeUndefined();
    expect(await works("selflogin")).toBe(false);

    const send = () => browser.call("/api/me/email/send-code", { method: "POST", body: { email: "self.next@company.test" } });
    expect(await (await send()).json()).toMatchObject({ code: "verification_required" });
    expect(mail.filter(({ to }) => to === "self.next@company.test")).toHaveLength(0);
    expect((await reverify(browser)).added).toEqual(["self.next@company.test"]);
    expect((await send()).status).toBe(200);
    // Until the address is confirmed its record is not used.
    expect(await works("self.next@company.test", PASSWORD, { enroll: false })).toBe(false);
    const code = /\b\d{6}\b/.exec(mail.at(-1)!.text)![0];
    expect((await browser.call("/api/me/email/verify", { method: "POST", body: { code } })).status).toBe(200);
    const moved = await signIn(h.browser(), "self.next@company.test", PASSWORD, { enroll: false });
    expect(moved.finish?.status).toBe(200);
    expect(moved.offer).toBeUndefined();
    expect(await works(account.email)).toBe(false);
    const ke1 = await probe();
    expect(await evaluation("self.next@company.test", ke1)).not.toBe(await evaluation("selfnext", ke1));
    expect(await evaluation("self.next@company.test", ke1)).not.toBe(await evaluation(account.email, ke1));
  });

  test("a client that proves the password but never registers the new name is not asked forever", async () => {
    const account = await person("older@company.test", "olderlogin");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).finish?.status).toBe(200);
    // A client that ignores the offer.
    const proveOnly = async () => expect((await reverify(browser, PASSWORD, { enroll: false })).status).toBe(200);
    await proveOnly();
    const rename = () => browser.call("/api/me/username", { method: "PUT", body: { username: "oldernext" } });
    expect(await (await rename()).json()).toMatchObject({ code: "verification_required" });
    await proveOnly();
    expect(await (await rename()).json()).toEqual({ saved: true, username: "oldernext" });
    // The address has a record: the new name works after the next sign-in with it.
    expect(await works("oldernext", PASSWORD, { enroll: false })).toBe(false);
    expect((await signIn(h.browser(), account.email)).added).toEqual(["oldernext"]);
    expect(await works("oldernext")).toBe(true);
  });

  test("after an administrator replaces the names, only until the next sign-in is the address answered under its old name", async () => {
    const account = await person("before@company.test", "beforelogin");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["beforelogin"]);
    const ke1 = await probe();
    const fresh = await evaluation("after@company.test", ke1);
    expect((await adminProfile(account.id, { email: "after@company.test", username: "afterlogin" })).status).toBe(200);
    expect(await records(account.id)).toEqual(["before@company.test"]);
    // The window: no current name has a record, so the address is answered
    // under the one the password was set under, and the two can be linked.
    expect(await evaluation("after@company.test", ke1)).toBe(await evaluation("before@company.test", ke1));
    // A login name is never answered under another name, so it waits for the sign-in.
    expect(await evaluation("afterlogin", ke1)).not.toBe(await evaluation("before@company.test", ke1));
    expect(await works("afterlogin", PASSWORD, { enroll: false })).toBe(false);
    const first = await signIn(h.browser(), "after@company.test");
    expect(first.finish?.status).toBe(200);
    expect(first.added.sort()).toEqual(["after@company.test", "afterlogin"]);
    // The window is closed: each name is answered under itself again.
    expect(await evaluation("after@company.test", ke1)).toBe(fresh);
    expect(await works("afterlogin")).toBe(true);
    expect(await works("before@company.test")).toBe(false);
    expect(await works("beforelogin")).toBe(false);
  });

  test("when the login name has a record, a replaced address waits for a sign-in with the login name", async () => {
    const account = await person("keeps@company.test", "keepslogin");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["keepslogin"]);
    const ke1 = await probe();
    const fresh = await evaluation("kept@company.test", ke1);
    expect((await adminProfile(account.id, { email: "kept@company.test" })).status).toBe(200);
    expect(await evaluation("kept@company.test", ke1)).toBe(fresh);
    expect(await works("kept@company.test", PASSWORD, { enroll: false })).toBe(false);
    expect((await signIn(h.browser(), "keepslogin")).added).toEqual(["kept@company.test"]);
    expect(await works("kept@company.test")).toBe(true);
    expect(await evaluation("kept@company.test", ke1)).toBe(fresh);
  });

  test("for activation: the address and the login name are registered together, and an older client's single record still works", async () => {
    const created = await h.admin.call("/api/admin/users", { method: "POST", body: { email: "Invited@company.test", name: "Invited", sendEmail: false } });
    expect(created.status).toBe(201);
    const { user, activation } = await created.json() as { user: { id: string }; activation: { activationUrl: string } };
    expect((await adminProfile(user.id, { username: "invitedlogin" })).status).toBe(200);
    const token = activation.activationUrl.split("#")[1]!;
    const inspected = await (await anonymous.call("/api/activation/inspect", { method: "POST", body: { token } })).json() as { credentialIdentifiers: string[] };
    expect(inspected.credentialIdentifiers).toEqual(["invited@company.test", "invitedlogin"]);
    // Only the link's names: another account's name is refused.
    const foreign = await registerUnderNames(PASSWORD, ["invited@company.test", "victimlogin"], (registrations) =>
      anonymous.call("/api/activation/register/start", { method: "POST", body: { token, registrations } }));
    expect(foreign.response.status).toBe(400);
    const { records: made } = await registerUnderNames(PASSWORD, inspected.credentialIdentifiers, (registrations) =>
      anonymous.call("/api/activation/register/start", { method: "POST", body: { token, registrations } }));
    expect((await anonymous.call("/api/activation/register/finish", { method: "POST", body: { token, records: made } })).status).toBe(200);
    expect(await records(user.id)).toEqual(["invited@company.test", "invitedlogin"]);
    expect(await works("invitedlogin", PASSWORD, { enroll: false })).toBe(true);
    expect(await works("invited@company.test", PASSWORD, { enroll: false })).toBe(true);

    // A link the person asked for later (reset), used by an older client: the
    // login name's old record goes, and comes back with the next sign-in.
    const reset = await (await h.admin.call(`/api/admin/users/${user.id}/activation-link`, { method: "POST", body: { sendEmail: false } })).json() as { activation: { activationUrl: string } };
    const resetToken = reset.activation.activationUrl.split("#")[1]!;
    const { records: single } = await registerUnderNames(NEW_PASSWORD, ["invited@company.test"], async ([registration]) => {
      const response = await anonymous.call("/api/activation/register/start", { method: "POST", body: { token: resetToken, registrationRequest: (registration as { registrationRequest: string }).registrationRequest } });
      const body = await response.json() as { registrationResponse: string; credentialIdentifier: string; serverIdentity: string };
      return Response.json({ serverIdentity: body.serverIdentity, registrations: [{ credentialIdentifier: body.credentialIdentifier, registrationResponse: body.registrationResponse }] });
    });
    expect((await anonymous.call("/api/activation/register/finish", { method: "POST", body: { token: resetToken, record: single![0]!.record } })).status).toBe(200);
    expect(await records(user.id)).toEqual(["invited@company.test"]);
    expect(await works("invitedlogin", PASSWORD)).toBe(false);
    expect(await works("invitedlogin", NEW_PASSWORD, { enroll: false })).toBe(false);
    expect((await signIn(h.browser(), "invited@company.test", NEW_PASSWORD)).added).toEqual(["invitedlogin"]);
    expect(await works("invitedlogin", NEW_PASSWORD)).toBe(true);
  });
});

describe("changing or removing the password", () => {
  async function change(browser: ReturnType<typeof h.browser>, current: string, next: string, legacy = false) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(current);
    if (ke1 instanceof Error) throw ke1;
    const start = await (await browser.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
    const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
    if (proved instanceof Error) throw proved;
    const confirmed = await (await browser.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } })).json() as { credentialIdentifiers: string[] };
    const names = legacy ? [start.credentialIdentifier!] : confirmed.credentialIdentifiers;
    const { records: made } = await registerUnderNames(next, names, async (registrations) => {
      if (!legacy) return browser.call("/api/me/password/register-start", { method: "POST", body: { registrations } });
      const response = await browser.call("/api/me/password/register-start", { method: "POST", body: { registrationRequest: (registrations[0] as { registrationRequest: string }).registrationRequest } });
      const body = await response.json() as { registrationResponse: string; credentialIdentifier: string; serverIdentity: string };
      return Response.json({ serverIdentity: body.serverIdentity, registrations: [{ credentialIdentifier: body.credentialIdentifier, registrationResponse: body.registrationResponse }] });
    });
    return browser.call("/api/me/password/register-finish", { method: "POST", body: legacy ? { record: made![0]!.record } : { records: made } });
  }

  test("a change replaces every name's record: the old password is refused under each, the new one works under each", async () => {
    const account = await person("changer@company.test", "changerlogin");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["changerlogin"]);
    // A record waiting for a change that never happened is replaced too.
    expect(await (await browser.call("/api/me/username", { method: "PUT", body: { username: "changerpending" } })).json()).toMatchObject({ code: "verification_required" });
    expect((await reverify(browser)).added).toEqual(["changerpending"]);
    expect(await records(account.id)).toEqual(["changer@company.test", "changerlogin", "changerpending"]);
    // Names the client did not register for refuse the change.
    const partial = await (async () => {
      const client = new OpaqueClient(config, ScryptMemHardFn);
      const ke1 = await client.authInit(PASSWORD);
      if (ke1 instanceof Error) throw ke1;
      const start = await (await browser.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
      const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
      if (proved instanceof Error) throw proved;
      await browser.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } });
      return (await registerUnderNames(NEW_PASSWORD, ["changerlogin"], (registrations) =>
        browser.call("/api/me/password/register-start", { method: "POST", body: { registrations } }))).response;
    })();
    expect(partial.status).toBe(409);

    expect((await change(browser, PASSWORD, NEW_PASSWORD)).status).toBe(200);
    expect(await records(account.id)).toEqual(["changer@company.test", "changerlogin"]);
    for (const name of [account.email, "changerlogin"]) {
      expect(await works(name, PASSWORD)).toBe(false);
      const signed = await signIn(h.browser(), name, NEW_PASSWORD, { enroll: false });
      expect(signed.finish?.status).toBe(200);
      expect(signed.offer).toBeUndefined();
    }
  });

  test("an older client's change removes the other names' records, so none keeps the old password", async () => {
    const account = await person("legacy@company.test", "legacylogin");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["legacylogin"]);
    expect((await change(browser, PASSWORD, NEW_PASSWORD, true)).status).toBe(200);
    expect(await records(account.id)).toEqual(["legacy@company.test"]);
    expect(await works("legacylogin", PASSWORD)).toBe(false);
    expect(await works("legacylogin", NEW_PASSWORD, { enroll: false })).toBe(false);
    expect(await works(account.email, PASSWORD)).toBe(false);
    expect((await signIn(h.browser(), account.email, NEW_PASSWORD)).added).toEqual(["legacylogin"]);
    expect(await works("legacylogin", NEW_PASSWORD)).toBe(true);
  });

  test("a ticket serves only the session it was given to, once, and not after the password changed", async () => {
    const account = await person("ticket@company.test", "ticketlogin");
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    expect(first.offer?.credentialIdentifiers).toEqual(["ticketlogin"]);
    // Another session, or this one without the ticket, cannot add a record.
    expect(await addOfferedNames(h.browser(), first.offer)).toEqual([]);
    expect((await prepareNames(browser, { ...first.offer!, ticket: "A".repeat(43) }, "attacker-chosen")).status).toBe(403);
    // Only the names on the ticket.
    expect((await prepareNames(browser, first.offer!, PASSWORD, ["victimlogin"])).status).toBe(400);
    // A record made with the old password is not stored once the password changed.
    const { records: made } = await prepareNames(browser, first.offer!);
    expect((await change(browser, PASSWORD, NEW_PASSWORD)).status).toBe(200);
    const late = await finishNames(browser, first.offer!.ticket, made);
    expect(await late.json()).toEqual({ credentialIdentifiers: [] });
    expect((await finishNames(browser, first.offer!.ticket, made)).status).toBe(403);
    expect(await works("ticketlogin", PASSWORD)).toBe(false);
    expect(await works("ticketlogin", NEW_PASSWORD)).toBe(true);
  });

  test("a session password proof, or a sign-in under the login name, started before a change cannot finish after it", async () => {
    const account = await person("held@company.test", "heldlogin");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["heldlogin"]);
    const gate = new OpaqueClient(config, ScryptMemHardFn);
    const gateKe1 = await gate.authInit(PASSWORD);
    if (gateKe1 instanceof Error) throw gateKe1;
    const gateStart = await (await browser.call("/api/mfa/gate/password/start", { method: "POST", body: { ke1: base64Encode(gateKe1.serialize()) } })).json() as Record<string, string>;
    const gateProof = await gate.authFinish(KE2.deserialize(config, Array.from(base64Decode(gateStart.ke2!))), gateStart.serverIdentity!, gateStart.credentialIdentifier!);
    if (gateProof instanceof Error) throw gateProof;
    const login = opaqueLoginClient(config);
    const loginKe1 = await login.start(PASSWORD);
    if (loginKe1 instanceof Error) throw loginKe1;
    const loginStart = await (await h.browser().call("/api/opaque/auth/start", { method: "POST", body: { username: "heldlogin", ke1: base64Encode(loginKe1.serialize()), loginHint: true } })).json() as Record<string, string>;
    const loginProof = await login.finish(KE2.deserialize(config, Array.from(base64Decode(loginStart.ke2!))), loginStart.serverIdentity!, "heldlogin", loginStart.transcriptId!, base64Decode(loginStart.loginHint!));
    if (loginProof instanceof Error) throw loginProof;

    expect((await change(browser, PASSWORD, NEW_PASSWORD)).status).toBe(200);
    expect((await browser.call("/api/mfa/gate/password/finish", { method: "POST", body: { transcriptId: gateStart.transcriptId, ke3: base64Encode(gateProof.ke3.serialize()) } })).status).toBe(401);
    expect((await h.browser().call("/api/opaque/auth/finish", { method: "POST", body: { username: "heldlogin", transcriptId: loginStart.transcriptId, ke3: base64Encode(loginProof.ke3.serialize()) } })).status).toBe(401);
  });

  test("a lockdown removes the record of every name", async () => {
    const account = await person("locked@company.test", "lockedlogin");
    expect((await signIn(h.browser(), account.email)).added).toEqual(["lockedlogin"]);
    await performAccountLockdown({ env: h.env, userId: account.id, actorUserId: h.adminId(), source: "admin", reason: "test" });
    expect(await records(account.id)).toEqual([]);
    for (const name of [account.email, "lockedlogin"]) expect(await works(name)).toBe(false);
  });
});
