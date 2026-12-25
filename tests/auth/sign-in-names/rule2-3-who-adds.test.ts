/**
 * Rule 2: a name record is added only for a current name of the signed-in
 * account, only after that session proved the password, once per ticket, only
 * in the session it was issued to; a passkey / external-provider session cannot.
 * Rule 3: when a name stops belonging to an account, its record is gone before
 * anyone else can use the name.
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { createAuth } from "../../../src/auth/config";
import { opaqueLoginCookies } from "../../../src/auth/login-session";
import { NEW_PASSWORD, PASSWORD, registerUnderNames, reverify, setupHarness, signIn } from "./common";
import { prepareNames } from "../../security/opaque-client";

const s = setupHarness();
const { h } = s;
type Browser = ReturnType<typeof h.browser>;
beforeAll(async () => { await s.init("rule23admin"); });
beforeEach(async () => { await s.resetLimits(); });

const nameRows = (name: string) => h.db.prepare("SELECT user_id AS userId FROM opaque_name_records WHERE credential_identifier = ?")
  .bind(name).all<{ userId: string }>().then(({ results }) => results.map((row) => row.userId));

/** A session the way a passkey or an external provider leaves it: no password proved on it, a fresh passkey proof. */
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
  const now = Date.now();
  await h.db.prepare("INSERT INTO session_mfa_method_proofs (session_token, user_id, method, verified_at) VALUES (?, ?, 'passkey', ?)")
    .bind(session.token, userId, now).run().catch(() => undefined);
  await h.db.prepare("INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods) VALUES (?, ?, ?, 'passkey')")
    .bind(session.token, userId, new Date(now).toISOString()).run().catch(() => undefined);
  expect(((await (await browser.call("/api/auth/get-session")).json()) as { user?: { id: string } } | null)?.user?.id).toBe(userId);
  return browser;
}

describe("rule 2: who may add a name record", () => {
  test("the session that proved the password, once, with its own ticket only", async () => {
    const account = await s.person("r2once@company.test", "r2once");
    const browser = h.browser();
    const first = await signIn(browser, account.email, PASSWORD, { enroll: false });
    const offer = first.offer!;
    expect(offer.credentialIdentifiers).toEqual(["r2once"]);
    // Another browser of the same account, signed in on its own, cannot spend this ticket.
    const sibling = h.browser();
    expect((await signIn(sibling, account.email, PASSWORD, { enroll: false })).finish?.status).toBe(200);
    expect((await s.prepareNames(sibling, offer)).status).toBe(403);
    // Wrong-origin requests are refused.
    expect((await browser.call("/api/opaque/names/start", { method: "POST", origin: "https://evil.example", body: { ticket: offer.ticket, registrations: [] } })).status).toBe(403);
    // Only the ticket's names.
    expect((await s.prepareNames(browser, offer, PASSWORD, ["r2once@company.test"])).status).toBe(400);
    const { records: made } = await s.prepareNames(browser, offer);
    expect((await s.finishNames(sibling, offer.ticket, made)).status).toBe(403);
    expect((await s.finishNames(browser, offer.ticket, made)).status).toBe(201);
    expect((await s.finishNames(browser, offer.ticket, made)).status).toBe(403);
    expect(await s.records(account.id)).toEqual(["r2once", "r2once@company.test"]);
  });

  test("a passkey / external-provider session gets no ticket and cannot use one", async () => {
    const account = await s.person("r2pk@company.test", "r2pk");
    const owner = h.browser();
    const offer = (await signIn(owner, account.email, PASSWORD, { enroll: false })).offer!;
    const passkey = await passkeySession(account.id);
    expect((await s.prepareNames(passkey, offer)).status).toBe(403);
    expect((await s.prepareNames(passkey, { ticket: "A".repeat(43), credentialIdentifiers: ["r2pk"] })).status).toBe(403);
    // A self-service change from it asks for the password; a passkey alone is not enough when a password exists.
    expect(await (await passkey.call("/api/me/username", { method: "PUT", body: { username: "r2pknext" } })).json()).toMatchObject({ code: "verification_required" });
    expect(await s.records(account.id)).toEqual(["r2pk@company.test"]);
  });

  test("not for a name that stopped being the account's after the ticket was issued", async () => {
    const account = await s.person("r2race@company.test", "r2race");
    const browser = h.browser();
    const offer = (await signIn(browser, account.email, PASSWORD, { enroll: false })).offer!;
    const { records: made } = await s.prepareNames(browser, offer);
    // The administrator renames the login name while the client is registering it.
    expect((await s.adminProfile(account.id, { username: "r2racenext" })).status).toBe(200);
    const finished = await s.finishNames(browser, offer.ticket, made);
    expect(await finished.json()).toEqual({ credentialIdentifiers: [] });
    expect(await nameRows("r2race")).toEqual([]);
  });

  test("not for a name of another account asked for as a pending login name", async () => {
    const owner = await s.person("r2owner@company.test", "r2taken");
    const asker = await s.person("r2asker@company.test", "r2asker");
    const browser = h.browser();
    expect((await signIn(browser, asker.email)).added).toEqual(["r2asker"]);
    await browser.call("/api/me/username", { method: "PUT", body: { username: "r2taken" } });
    const proof = await reverify(browser);
    expect(proof.status).toBe(200);
    expect({ offered: proof.offer?.credentialIdentifiers ?? [], added: proof.added }).toEqual({ offered: [], added: [] });
    expect(await nameRows("r2taken")).not.toContain(asker.id);
    void owner;
  });

  test("not for another account's address asked for as a pending address", async () => {
    await s.person("r2victim@company.test", "r2victim");
    const asker = await s.person("r2mail@company.test", "r2mail");
    const browser = h.browser();
    expect((await signIn(browser, asker.email)).added).toEqual(["r2mail"]);
    await browser.call("/api/me/email/send-code", { method: "POST", body: { email: "r2victim@company.test" } });
    const proof = await reverify(browser);
    expect(proof.status).toBe(200);
    expect({ offered: proof.offer?.credentialIdentifiers ?? [], added: proof.added }).toEqual({ offered: [], added: [] });
  });

  test("a record made with another password than the proved one is never stored, and does not stand in the way", async () => {
    const account = await s.person("r2other@company.test", "r2other");
    const chosen = "chosen-by-client-0000";
    // The client registers a password of its own choosing for the login name:
    // finished with the proof's blind, and with a blind of its own (whose
    // exchange names/finish refuses outright: it is not the proof's).
    for (const blind of ["proof", "own"] as const) {
      const browser = h.browser();
      const offer = (await signIn(browser, account.email, PASSWORD, { enroll: false })).offer!;
      const { records: made } = await prepareNames(browser, offer, chosen, offer.credentialIdentifiers, blind === "proof" ? offer.proof : null);
      const added = await (await s.finishNames(browser, offer.ticket, made)).json() as { credentialIdentifiers?: string[] };
      expect({ added: added.credentialIdentifiers ?? [], otherPasswordUnderLoginName: await s.works("r2other", chosen, { enroll: false }) }, blind)
        .toEqual({ added: [], otherPasswordUnderLoginName: false });
      await s.resetLimits();
    }
    // Nothing was stored, so the login name has no record yet (a login name is
    // never answered under another one). The next proof adds the right one.
    expect(await s.works("r2other", PASSWORD, { enroll: false })).toBe(false);
    expect((await signIn(h.browser(), account.email)).added).toEqual(["r2other"]);
    expect({
      ownPasswordUnderLoginName: await s.works("r2other", PASSWORD, { enroll: false }),
      otherPasswordUnderLoginName: await s.works("r2other", chosen, { enroll: false }),
    }).toEqual({ ownPasswordUnderLoginName: true, otherPasswordUnderLoginName: false });
  });
});

describe("rule 3: a name's record leaves with the name", () => {
  test("a login name moved by the administrator from one account to another", async () => {
    const a = await s.person("r3a@company.test", "r3moved");
    const b = await s.person("r3b@company.test", "r3b");
    expect((await signIn(h.browser(), a.email)).added).toEqual(["r3moved"]);
    expect((await s.adminProfile(a.id, { username: "r3aelse" })).status).toBe(200);
    expect(await nameRows("r3moved")).toEqual([]);
    expect((await s.adminProfile(b.id, { username: "r3moved" })).status).toBe(200);
    expect(await s.works("r3moved", PASSWORD, { enroll: false })).toBe(false);
    expect((await signIn(h.browser(), b.email)).added).toEqual(["r3moved"]);
    expect(await nameRows("r3moved")).toEqual([b.id]);
  });

  test("an address and a login name swapped between two accounts in one admin edit each", async () => {
    const a = await s.person("r3swapa@company.test", "r3swapa");
    const b = await s.person("r3swapb@company.test", "r3swapb");
    expect((await signIn(h.browser(), a.email)).added).toEqual(["r3swapa"]);
    expect((await signIn(h.browser(), b.email)).added).toEqual(["r3swapb"]);
    expect((await s.adminProfile(a.id, { username: "r3tmp" })).status).toBe(200);
    expect((await s.adminProfile(b.id, { username: "r3swapa" })).status).toBe(200);
    expect(await nameRows("r3swapa")).toEqual([]);
  });

  test("a removed account's records go with it (remove-user is unimplemented and fails closed; the row is deleted directly)", async () => {
    const a = await s.person("r3gone@company.test", "r3gone");
    expect((await signIn(h.browser(), a.email)).added).toEqual(["r3gone"]);
    await h.db.prepare('DELETE FROM "user" WHERE id = ?').bind(a.id).run();
    expect(await nameRows("r3gone")).toEqual([]);
  });

  test("a registration in flight when the name moves leaves no record behind for the old account", async () => {
    const a = await s.person("r3fly@company.test", "r3fly");
    const b = await s.person("r3flyb@company.test", "r3flyb");
    const browser = h.browser();
    const offer = (await signIn(browser, a.email, PASSWORD, { enroll: false })).offer!;
    const { records: made } = await s.prepareNames(browser, offer);
    expect((await s.adminProfile(a.id, { username: "r3flyelse" })).status).toBe(200);
    expect((await s.adminProfile(b.id, { username: "r3fly" })).status).toBe(200);
    await s.finishNames(browser, offer.ticket, made);
    // B now has the name; A must hold no record for it.
    expect(await nameRows("r3fly")).toEqual([]);
    expect(await s.works("r3fly", PASSWORD, { enroll: false })).toBe(false);
  });

  test("after a self-service address change, the old address keeps no usable record", async () => {
    const a = await s.person("r3self@company.test", "r3self");
    const browser = h.browser();
    expect((await signIn(browser, a.email)).added).toEqual(["r3self"]);
    expect((await reverify(browser)).status).toBe(200);
    const send = () => browser.call("/api/me/email/send-code", { method: "POST", body: { email: "r3self.next@company.test" } });
    await send();
    expect((await reverify(browser)).added).toEqual(["r3self.next@company.test"]);
    expect((await send()).status).toBe(200);
    const code = /\b\d{6}\b/.exec(s.mail.at(-1)!.text)![0];
    expect((await browser.call("/api/me/email/verify", { method: "POST", body: { code } })).status).toBe(200);
    // Somebody else gets the old address.
    const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email: "r3self@company.test", name: "New", password: NEW_PASSWORD } });
    expect(created.status).toBe(200);
    expect(await s.works("r3self@company.test", PASSWORD, { enroll: false })).toBe(false);
    // A's password row moved to the record made for the new address (so an
    // older release signs it in too); A keeps nothing under the old one.
    const main = await h.db.prepare("SELECT credential_identifier AS id FROM opaque_credential_records WHERE user_id = ?").bind(a.id).first<{ id: string }>();
    expect(main?.id).toBe("r3self.next@company.test");
    expect(await s.records(a.id)).toEqual(["r3self", "r3self.next@company.test"]);
    expect(await s.works("r3self.next@company.test", PASSWORD, { enroll: false })).toBe(true);
  });
});

void registerUnderNames;
