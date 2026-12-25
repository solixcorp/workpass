/**
 * The client half of /api/opaque/names/* (src/auth/opaque-routes.ts), shared
 * by the browser (web/src/lib/opaque.ts) and the tests. Browser-safe: only
 * the OPAQUE library.
 *
 * After a password proof the server offers the names of the account that have
 * no record of their own. It evaluates the blinded password of that proof under
 * each name, so a record is made from that password (the client finishes it
 * with the proof's own blind), and stores a record only once two exchanges
 * against it succeeded: one with that same blinded password, one with a
 * blinded password of the client's own.
 */
import { KE1, KE2, OpaqueClient, RegistrationResponse, ScryptMemHardFn, type Config } from "@cloudflare/opaque-ts";

export type NameOffer = { ticket: string; credentialIdentifiers: string[] };
/** What the client keeps from its proof's KE1, in memory only: the blind and the blinded password it sent. */
export type NameProof = { blind: Uint8Array; request: number[] };
export type Post = (path: string, body: Record<string, unknown>) => Promise<unknown>;

const toWire = (bytes: number[] | Uint8Array) => {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const fromWire = (wire: string) => Array.from(atob(wire.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));

/**
 * The blind of the KE1 a client sent, read right after authInit. The library
 * keeps it private and forgets it at a successful finish; null if it ever
 * stops keeping it this way (then no names are added from this client).
 */
export function blindOf(client: OpaqueClient): Uint8Array | null {
  const blind = (client as unknown as { blind?: unknown }).blind;
  return blind instanceof Uint8Array ? Uint8Array.from(blind) : null;
}

/** The proof a KE1 from `client` makes, read right after authInit. */
export function proofOf(client: OpaqueClient, ke1: KE1): NameProof | null {
  const blind = blindOf(client);
  return blind ? { blind, request: ke1.request.serialize() } : null;
}

/** Adds the offered names' records made from `password` and the proof's blind. Returns the names stored. */
export async function addOfferedNameRecords(config: Config, password: string, proof: NameProof | null, offer: NameOffer, post: Post): Promise<string[]> {
  if (!proof || offer.credentialIdentifiers.length === 0) return [];
  const names = offer.credentialIdentifiers;
  const started = await post("/api/opaque/names/start", { ticket: offer.ticket, credentialIdentifiers: names }) as {
    serverIdentity: string; registrations: Array<{ credentialIdentifier: string; registrationResponse: string }>;
  };
  const verifiers = new Map<string, { bound: OpaqueClient; fresh: OpaqueClient }>();
  const records: Array<{ credentialIdentifier: string; record: string; ke1: string; freshKe1: string }> = [];
  for (const { credentialIdentifier, registrationResponse } of started.registrations) {
    if (!names.includes(credentialIdentifier)) continue;
    const client = new OpaqueClient(config, ScryptMemHardFn);
    if ((await client.registerInit(password)) instanceof Error) continue;
    // The response evaluates the proof's blinded password, so it is finished with that blind.
    (client as unknown as { blind: Uint8Array }).blind = Uint8Array.from(proof.blind);
    const made = await client.registerFinish(RegistrationResponse.deserialize(config, fromWire(registrationResponse)), started.serverIdentity, credentialIdentifier);
    if (made instanceof Error) continue;
    // Two exchanges against the new record: one carrying the proof's blinded
    // password (finished with its blind), one with a blinded password of its own.
    const bound = new OpaqueClient(config, ScryptMemHardFn);
    const boundInit = await bound.authInit(password);
    if (boundInit instanceof Error) continue;
    const ke1 = KE1.deserialize(config, [...proof.request, ...boundInit.auth_init.serialize()]);
    Object.assign(bound as unknown as { blind: Uint8Array; ke1: KE1 }, { blind: Uint8Array.from(proof.blind), ke1 });
    const fresh = new OpaqueClient(config, ScryptMemHardFn);
    const freshKe1 = await fresh.authInit(password);
    if (freshKe1 instanceof Error) continue;
    verifiers.set(credentialIdentifier, { bound, fresh });
    records.push({ credentialIdentifier, record: toWire(made.record.serialize()), ke1: toWire(ke1.serialize()), freshKe1: toWire(freshKe1.serialize()) });
  }
  if (records.length === 0) return [];
  const staged = await post("/api/opaque/names/finish", { ticket: offer.ticket, records }) as {
    serverIdentity: string; verifications: Array<{ credentialIdentifier: string; ke2: string; freshKe2: string }>;
  };
  const answer = (client: OpaqueClient, ke2: string, name: string) => client.authFinish(KE2.deserialize(config, fromWire(ke2)), staged.serverIdentity, name)
    .catch((error: unknown) => (error instanceof Error ? error : new Error("OPAQUE finish failed")));
  const proofs: Array<{ credentialIdentifier: string; ke3: string; freshKe3: string }> = [];
  for (const { credentialIdentifier, ke2, freshKe2 } of staged.verifications) {
    const verifier = verifiers.get(credentialIdentifier);
    if (!verifier) continue;
    const done = await answer(verifier.bound, ke2, credentialIdentifier);
    const doneFresh = await answer(verifier.fresh, freshKe2, credentialIdentifier);
    if (!(done instanceof Error) && !(doneFresh instanceof Error)) {
      proofs.push({ credentialIdentifier, ke3: toWire(done.ke3.serialize()), freshKe3: toWire(doneFresh.ke3.serialize()) });
    }
  }
  const confirmed = await post("/api/opaque/names/confirm", { ticket: offer.ticket, proofs }) as { credentialIdentifiers?: unknown };
  return Array.isArray(confirmed.credentialIdentifiers) ? confirmed.credentialIdentifiers.filter((name): name is string => typeof name === "string") : [];
}
