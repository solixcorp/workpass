/**
 * Second review, rule 2: names/finish must not store a record for a password
 * the session never proved. auth/start evaluates any blinded password under
 * any name (also one without a record), so a client can build a record for a
 * password of its own choosing without names/start. names/finish now accepts
 * only an exchange that carries the proof's own blinded password.
 *
 * The last test pins what that does not stop (docs/api/backend-api-v1.md,
 * "Adding name records"): a client that knows the password and writes its own
 * OPAQUE code answers the exchange with the record's own key.
 */
import { beforeAll, beforeEach, expect, test } from "bun:test";
import { KE1, KE2, OpaqueClient, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { blindOf } from "../../../src/auth/opaque-name-client";
import { config, PASSWORD, registerUnderNames, setupHarness, signIn } from "./common";

const s = setupHarness();
const { h } = s;
beforeAll(async () => { await s.init("r2admin2"); });
beforeEach(async () => { await s.resetLimits(); });
const bytes = (wire: string) => Array.from(base64Decode(wire));

/** A record for `chosen` under `name`, from the OPRF evaluation the public auth/start gives for it. */
async function recordFor(chosen: string, name: string, serverIdentity: string, serverKey: Uint8Array) {
  const probe = new OpaqueClient(config, ScryptMemHardFn);
  const ke1 = await probe.authInit(chosen);
  if (ke1 instanceof Error) throw ke1;
  const blind = blindOf(probe)!;
  const answer = await (await h.browser().call("/api/opaque/auth/start", { method: "POST", body: { username: name, ke1: base64Encode(ke1.serialize()) } })).json() as { ke2: string };
  const evaluation = KE2.deserialize(config, bytes(answer.ke2)).response.evaluation;
  const maker = new OpaqueClient(config, ScryptMemHardFn);
  if ((await maker.registerInit(chosen)) instanceof Error) throw new Error("registerInit");
  (maker as unknown as { blind: Uint8Array }).blind = blind;
  const made = await maker.registerFinish(new RegistrationResponse(config, Uint8Array.from(evaluation), serverKey), serverIdentity, name);
  if (made instanceof Error) throw made;
  return { record: made.record, blind, evaluation: Uint8Array.from(evaluation) };
}

async function serverKeyFrom(browser: ReturnType<typeof h.browser>, ticket: string, name: string) {
  const started = await (await browser.call("/api/opaque/names/start", { method: "POST", body: { ticket, credentialIdentifiers: [name] } })).json() as
    { serverIdentity: string; registrations: Array<{ registrationResponse: string }> };
  return { serverIdentity: started.serverIdentity, serverKey: Uint8Array.from(RegistrationResponse.deserialize(config, bytes(started.registrations[0]!.registrationResponse)).server_public_key) };
}

test("a record for a password the session never proved is not stored for the login name", async () => {
  const account = await s.person("o2other@company.test", "o2other");
  const chosen = "Chosen-by-client-9qX2";
  const browser = h.browser();
  const offer = (await signIn(browser, account.email, PASSWORD, { enroll: false })).offer!;
  expect(offer.credentialIdentifiers).toEqual(["o2other"]);
  const { serverIdentity, serverKey } = await serverKeyFrom(browser, offer.ticket, "o2other");
  const { record } = await recordFor(chosen, "o2other", serverIdentity, serverKey);

  // An exchange with a KE1 of its own (the chosen password): refused, nothing staged.
  const verifier = new OpaqueClient(config, ScryptMemHardFn);
  const vke1 = await verifier.authInit(chosen);
  if (vke1 instanceof Error) throw vke1;
  const finish = await browser.call("/api/opaque/names/finish", { method: "POST", body: { ticket: offer.ticket,
    records: [{ credentialIdentifier: "o2other", record: base64Encode(record.serialize()), ke1: base64Encode(vke1.serialize()) }] } });
  expect(finish.status).toBe(400);
  const confirm = await (await browser.call("/api/opaque/names/confirm", { method: "POST", body: { ticket: offer.ticket, proofs: [] } })).json() as { credentialIdentifiers: string[] };
  await s.resetLimits();
  const result = {
    stored: confirm.credentialIdentifiers,
    chosenWorksUnderLoginName: await s.works("o2other", chosen, { enroll: false }),
    passwordWorksUnderLoginName: await s.works("o2other", PASSWORD, { enroll: false }),
  };
  expect(result).toEqual({ stored: [], chosenWorksUnderLoginName: false, passwordWorksUnderLoginName: false });
});

test("after an administrator's address change, a chosen password does not become the password through names/confirm", async () => {
  const account = await s.person("o2adm@company.test", "o2adm");
  expect((await s.adminProfile(account.id, { email: "o2adm-new@company.test" })).status).toBe(200);
  const chosen = "x";
  const browser = h.browser();
  const offer = (await signIn(browser, "o2adm-new@company.test", PASSWORD, { enroll: false })).offer!;
  expect(offer.credentialIdentifiers.sort()).toEqual(["o2adm", "o2adm-new@company.test"]);
  // During the window auth/start evaluates the new address under the old one, so the
  // evaluation under the new address comes from /api/me/password/register-start (password proved, change never finished).
  const other = h.browser();
  expect((await signIn(other, "o2adm-new@company.test", PASSWORD, { enroll: false })).finish?.status).toBe(200);
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const vke1 = await client.authInit(PASSWORD);
  if (vke1 instanceof Error) throw vke1;
  const vs = await (await browser.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(vke1.serialize()) } })).json() as Record<string, string>;
  const vp = await client.authFinish(KE2.deserialize(config, bytes(vs.ke2!)), vs.serverIdentity!, vs.credentialIdentifier!);
  if (vp instanceof Error) throw vp;
  const confirmed = await (await browser.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(vp.ke3.serialize()), transcriptId: vs.transcriptId } })).json() as { credentialIdentifiers: string[] };
  const { records } = await registerUnderNames(chosen, confirmed.credentialIdentifiers, (registrations) =>
    browser.call("/api/me/password/register-start", { method: "POST", body: { registrations } }));
  const record = records!.find((entry) => entry.credentialIdentifier === "o2adm-new@company.test")!.record;
  const verifier = new OpaqueClient(config, ScryptMemHardFn);
  const k1 = await verifier.authInit(chosen);
  if (k1 instanceof Error) throw k1;
  const finish = await browser.call("/api/opaque/names/finish", { method: "POST", body: { ticket: offer.ticket,
    records: [{ credentialIdentifier: "o2adm-new@company.test", record, ke1: base64Encode(k1.serialize()) }] } });
  expect(finish.status).toBe(400);
  const stored = ((await (await browser.call("/api/opaque/names/confirm", { method: "POST", body: { ticket: offer.ticket, proofs: [] } })).json()) as { credentialIdentifiers: string[] }).credentialIdentifiers;
  await s.resetLimits();
  const main = await h.db.prepare("SELECT credential_identifier AS name FROM opaque_credential_records WHERE user_id = ?").bind(account.id).first<{ name: string }>();
  const result = {
    stored, mainRowName: main?.name,
    chosenWorks: await s.works("o2adm-new@company.test", chosen, { enroll: false }),
    passwordWorks: await s.works("o2adm-new@company.test", PASSWORD, { enroll: false }),
    otherSessionStillSignedIn: Boolean(((await (await other.call("/api/auth/get-session")).json()) as { user?: unknown } | null)?.user),
  };
  expect(result).toEqual({ stored: [], mainRowName: "o2adm@company.test", chosenWorks: false, passwordWorks: true, otherSessionStillSignedIn: true });
});

test("limitation (documented): a client that knows the password and writes its own OPAQUE code still stores a record for another password", async () => {
  const account = await s.person("o2own@company.test", "o2own");
  const chosen = "Own-code-client-4Lp7";
  const browser = h.browser();
  const signedIn = await signIn(browser, account.email, PASSWORD, { enroll: false });
  const offer = signedIn.offer!;
  const { serverIdentity, serverKey } = await serverKeyFrom(browser, offer.ticket, "o2own");
  const { record, blind, evaluation } = await recordFor(chosen, "o2own", serverIdentity, serverKey);
  // One KE1 carries the proof's blinded password, as names/finish requires; the other is the chosen password's own.
  const attacker = new OpaqueClient(config, ScryptMemHardFn);
  const started = await attacker.authInit(chosen);
  if (started instanceof Error) throw started;
  const ke1 = KE1.deserialize(config, [...signedIn.proof!.request, ...started.auth_init.serialize()]);
  const own = new OpaqueClient(config, ScryptMemHardFn);
  const freshKe1 = await own.authInit(chosen);
  if (freshKe1 instanceof Error) throw freshKe1;
  const finish = await browser.call("/api/opaque/names/finish", { method: "POST", body: { ticket: offer.ticket,
    records: [{ credentialIdentifier: "o2own", record: base64Encode(record.serialize()), ke1: base64Encode(ke1.serialize()), freshKe1: base64Encode(freshKe1.serialize()) }] } });
  expect(finish.status).toBe(200);
  const staged = await finish.json() as { serverIdentity: string; verifications: Array<{ ke2: string; freshKe2: string }> };
  // The record really is the chosen password's, so the fresh exchange passes as is...
  const freshDone = await own.authFinish(KE2.deserialize(config, bytes(staged.verifications[0]!.freshKe2)), staged.serverIdentity, "o2own");
  if (freshDone instanceof Error) throw freshDone;
  // ...and the other needs no OPRF at all: the client opens its own record with the evaluation it already has, and the AKE uses only the record's key.
  const ke2 = KE2.deserialize(config, bytes(staged.verifications[0]!.ke2));
  const internals = attacker as unknown as {
    ke1: KE1; blind: Uint8Array; password: Uint8Array;
    opaque_core: { recoverCredentials(password: Uint8Array, blind: Uint8Array, response: unknown, server?: Uint8Array, client?: Uint8Array): Promise<{ client_ake_keypair: { private_key: Uint8Array } } | Error> };
    ake: { finalize(clientIdentity: Uint8Array, key: Uint8Array, serverIdentity: Uint8Array, serverKey: Uint8Array, ke1: KE1, ke2: KE2, context: Uint8Array): Promise<{ auth_finish: { serialize(): number[] } } | Error> };
  };
  const text = new TextEncoder();
  const substituted = KE2.deserialize(config, [...evaluation, ...ke2.response.serialize().slice(evaluation.length), ...ke2.auth_response.serialize()]);
  const recovered = await internals.opaque_core.recoverCredentials(text.encode(chosen), blind, substituted.response, text.encode(staged.serverIdentity), text.encode("o2own"));
  if (recovered instanceof Error) throw recovered;
  const finished = await internals.ake.finalize(text.encode("o2own"), recovered.client_ake_keypair.private_key, text.encode(staged.serverIdentity), serverKey, ke1, ke2, new Uint8Array(0));
  if (finished instanceof Error) throw finished;
  const confirm = await (await browser.call("/api/opaque/names/confirm", { method: "POST", body: { ticket: offer.ticket,
    proofs: [{ credentialIdentifier: "o2own", ke3: base64Encode(finished.auth_finish.serialize()), freshKe3: base64Encode(freshDone.ke3.serialize()) }] } })).json() as { credentialIdentifiers: string[] };
  await s.resetLimits();
  expect({ stored: confirm.credentialIdentifiers, chosenWorksUnderLoginName: await s.works("o2own", chosen, { enroll: false }) })
    .toEqual({ stored: ["o2own"], chosenWorksUnderLoginName: true });
  // It lasts until the next password change or reset, which replaces every name's record.
});
