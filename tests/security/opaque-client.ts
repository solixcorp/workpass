/** A real OPAQUE client for the tests, doing what web/src/lib/opaque.ts does in the browser. */
import { KE1, KE2, OpaqueClient, RegistrationRequest, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import type { Env } from "../../src/env";
import { base64Decode, base64Encode, opaqueConfig, opaqueServer } from "../../src/auth/opaque";
import { opaqueLoginClient } from "../../src/auth/opaque-login-hint";
import { addOfferedNameRecords, proofOf, type NameProof } from "../../src/auth/opaque-name-client";
import { storeCredentialRecord } from "../../src/auth/opaque-routes";
import { ORIGIN, PASSWORD } from "./hardening-harness";

type Browser = { call(path: string, init?: { method?: string; body?: unknown }): Promise<Response> };
/** The server's offer, with the blind and blinded password of the proof it came from (kept by the client). */
export type NameOffer = { ticket: string; credentialIdentifiers: string[]; proof?: NameProof | null };

const config = opaqueConfig();
const bytes = (wire: string) => Array.from(base64Decode(wire));

/** One registration per name, each under that name, through `start` (password set, change, activation). */
export async function registerUnderNames(password: string, names: string[], start: (registrations: unknown[]) => Promise<Response>) {
  const clients = names.map(() => new OpaqueClient(config, ScryptMemHardFn));
  const requests = [];
  for (const client of clients) {
    const request = await client.registerInit(password);
    if (request instanceof Error) throw request;
    requests.push(request);
  }
  const response = await start(names.map((credentialIdentifier, index) => ({ credentialIdentifier, registrationRequest: base64Encode(requests[index]!.serialize()) })));
  if (!response.ok) return { response, records: null };
  const body = await response.json() as { serverIdentity: string; registrations: Array<{ credentialIdentifier: string; registrationResponse: string }> };
  const records = [];
  for (const registration of body.registrations) {
    const finished = await clients[names.indexOf(registration.credentialIdentifier)]!.registerFinish(
      RegistrationResponse.deserialize(config, bytes(registration.registrationResponse)), body.serverIdentity, registration.credentialIdentifier);
    if (finished instanceof Error) throw finished;
    records.push({ credentialIdentifier: registration.credentialIdentifier, record: base64Encode(finished.record.serialize()) });
  }
  return { response, records };
}

const poster = (browser: Browser) => async (path: string, body: Record<string, unknown>) => {
  const response = await browser.call(path, { method: "POST", body });
  if (!response.ok) throw new Error(`${path} answered ${response.status}`);
  return response.json();
};

/** Adds the records a proof offered, with the browser's own code path. Returns the names stored. */
export async function addOfferedNames(browser: Browser, offer: NameOffer | undefined, password = PASSWORD): Promise<string[]> {
  if (!offer) return [];
  return addOfferedNameRecords(config, password, offer.proof ?? null, offer, poster(browser)).catch(() => []);
}

/** Step by step, for tests that hold records back or tamper with them: names/start and the records made from its answer. */
export type PreparedNames = {
  records: Array<{ credentialIdentifier: string; record: string; ke1: string; freshKe1: string }>;
  verifiers: Map<string, { bound: OpaqueClient; fresh: OpaqueClient }>;
};
/** With `proof` null the records and their exchanges use blinds of their own, as an unrelated client would. */
export async function prepareNames(browser: Browser, offer: NameOffer, password = PASSWORD, names = offer.credentialIdentifiers, proof = offer.proof ?? null) {
  const response = await browser.call("/api/opaque/names/start", { method: "POST", body: { ticket: offer.ticket, credentialIdentifiers: names } });
  if (!response.ok) return { status: response.status, records: null };
  const started = await response.json() as { serverIdentity: string; registrations: Array<{ credentialIdentifier: string; registrationResponse: string }> };
  const prepared: PreparedNames = { records: [], verifiers: new Map() };
  for (const { credentialIdentifier, registrationResponse } of started.registrations) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    if ((await client.registerInit(password)) instanceof Error) throw new Error("registerInit");
    if (proof) (client as unknown as { blind: Uint8Array }).blind = Uint8Array.from(proof.blind);
    const made = await client.registerFinish(RegistrationResponse.deserialize(config, bytes(registrationResponse)), started.serverIdentity, credentialIdentifier);
    if (made instanceof Error) throw made;
    // As the browser does: one exchange carries the proof's blinded password and is finished with its blind, one is its own.
    const bound = new OpaqueClient(config, ScryptMemHardFn);
    const boundInit = await bound.authInit(password);
    if (boundInit instanceof Error) throw boundInit;
    const ke1 = proof ? KE1.deserialize(config, [...proof.request, ...boundInit.auth_init.serialize()]) : boundInit;
    if (proof) Object.assign(bound as unknown as { blind: Uint8Array; ke1: KE1 }, { blind: Uint8Array.from(proof.blind), ke1 });
    const fresh = new OpaqueClient(config, ScryptMemHardFn);
    const freshKe1 = await fresh.authInit(password);
    if (freshKe1 instanceof Error) throw freshKe1;
    prepared.verifiers.set(credentialIdentifier, { bound, fresh });
    prepared.records.push({ credentialIdentifier, record: base64Encode(made.record.serialize()), ke1: base64Encode(ke1.serialize()), freshKe1: base64Encode(freshKe1.serialize()) });
  }
  return { status: response.status, records: prepared };
}

/** names/finish, the two exchanges against each record, and names/confirm. Answers with the first refusal or the confirmation. */
export async function finishNames(browser: Browser, ticket: string, prepared: PreparedNames | null) {
  const finish = await browser.call("/api/opaque/names/finish", { method: "POST", body: { ticket, records: prepared?.records ?? null } });
  if (!finish.ok) return finish;
  const staged = await finish.json() as { serverIdentity: string; verifications: Array<{ credentialIdentifier: string; ke2: string; freshKe2: string }> };
  const answer = (client: OpaqueClient, ke2: string, name: string) =>
    client.authFinish(KE2.deserialize(config, bytes(ke2)), staged.serverIdentity, name).catch((error: unknown) => error as Error);
  const proofs = [];
  for (const { credentialIdentifier, ke2, freshKe2 } of staged.verifications) {
    const { bound, fresh } = prepared!.verifiers.get(credentialIdentifier)!;
    const done = await answer(bound, ke2, credentialIdentifier);
    const doneFresh = await answer(fresh, freshKe2, credentialIdentifier);
    if (!(done instanceof Error) && !(doneFresh instanceof Error)) {
      proofs.push({ credentialIdentifier, ke3: base64Encode(done.ke3.serialize()), freshKe3: base64Encode(doneFresh.ke3.serialize()) });
    }
  }
  return browser.call("/api/opaque/names/confirm", { method: "POST", body: { ticket, proofs } });
}

/** The account's password as it is stored today: one record under the lowercased address. */
export async function enrollUnder(env: Env, userId: string, identity: string, password = PASSWORD) {
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const request = await client.registerInit(password);
  if (request instanceof Error) throw request;
  const { server } = await opaqueServer(env);
  const response = await server.registerInit(RegistrationRequest.deserialize(config, request.serialize()), identity);
  if (response instanceof Error) throw response;
  const finished = await client.registerFinish(response, ORIGIN, identity);
  if (finished instanceof Error) throw finished;
  await storeCredentialRecord(env, userId, identity, Uint8Array.from(finished.record.serialize()));
}

/** `proof`: the KE1's blind and blinded password, which the browser keeps in memory for names it adds after a second factor. */
export type SignIn = { start: Response; body: Record<string, string> | null; finish: Response | null; offer?: NameOffer; added: string[]; proof?: NameProof | null };

/**
 * The browser's sign-in: the typed name as identifier, the login hint, and
 * afterwards the records of the names the answer offered (unless `enroll` is false).
 */
export async function signIn(browser: Browser, identifier: string, password = PASSWORD, { enroll = true, authenticatorCode }: { enroll?: boolean; authenticatorCode?: string } = {}): Promise<SignIn> {
  const username = identifier.trim().toLowerCase();
  const protocol = opaqueLoginClient(config);
  const ke1 = await protocol.start(password);
  if (ke1 instanceof Error) throw ke1;
  const start = await browser.call("/api/opaque/auth/start", { method: "POST", body: {
    username, ke1: base64Encode(ke1.serialize()), loginHint: true, ...(authenticatorCode ? { authenticatorCode } : {}),
  } });
  if (start.status !== 200) return { start, body: null, finish: null, added: [] };
  const body = await start.clone().json() as Record<string, string>;
  const proved = await protocol.finish(KE2.deserialize(config, bytes(body.ke2!)), body.serverIdentity!, username, body.transcriptId!, base64Decode(body.loginHint!));
  if (proved instanceof Error) return { start, body, finish: null, added: [] };
  const finish = await browser.call("/api/opaque/auth/finish", { method: "POST", body: { username, transcriptId: body.transcriptId, ke3: base64Encode(proved.ke3.serialize()) } });
  const offered = finish.ok ? ((await finish.clone().json()) as { signInNames?: NameOffer }).signInNames : undefined;
  const offer = offered && { ...offered, proof: protocol.proof() };
  return { start, body, finish, offer, added: enroll ? await addOfferedNames(browser, offer, password) : [], proof: protocol.proof() };
}

/** The session's password proof (/api/mfa/gate/password/*), with the records it offers (unless `enroll` is false). */
export async function reverify(browser: Browser, password = PASSWORD, { enroll = true } = {}): Promise<{ status: number; offer?: NameOffer; added: string[] }> {
  const protocol = new OpaqueClient(config, ScryptMemHardFn);
  const ke1 = await protocol.authInit(password);
  if (ke1 instanceof Error) throw ke1;
  const proof = proofOf(protocol, ke1);
  const start = await browser.call("/api/mfa/gate/password/start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } });
  if (start.status !== 200) return { status: start.status, added: [] };
  const body = await start.json() as Record<string, string>;
  const finished = await protocol.authFinish(KE2.deserialize(config, bytes(body.ke2!)), body.serverIdentity!, body.credentialIdentifier!);
  if (finished instanceof Error) return { status: 401, added: [] };
  const finish = await browser.call("/api/mfa/gate/password/finish", { method: "POST", body: { transcriptId: body.transcriptId, ke3: base64Encode(finished.ke3.serialize()) } });
  const offered = finish.ok ? ((await finish.json()) as { signInNames?: NameOffer }).signInNames : undefined;
  const offer = offered && { ...offered, proof };
  return { status: finish.status, offer, added: enroll ? await addOfferedNames(browser, offer, password) : [] };
}

/** The OPRF evaluation in the answer to `ke1` for `username`: what an anonymous caller can compare. */
export async function evaluationFor(browser: Browser, username: string, ke1: string, loginHint = true): Promise<{ evaluation: string; body: Record<string, string> }> {
  const response = await browser.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1, loginHint } });
  if (response.status !== 200) throw new Error(`auth/start answered ${response.status}`);
  const body = await response.json() as Record<string, string>;
  const ke2 = KE2.deserialize(config, bytes(body.ke2!));
  return { evaluation: base64Encode(Uint8Array.from(ke2.response.evaluation)), body };
}
