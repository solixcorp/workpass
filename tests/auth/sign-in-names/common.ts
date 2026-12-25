/** Shared helpers for the sign-in-name review tests. Real OPAQUE clients against the worker. */
import { expect, setDefaultTimeout } from "bun:test";
import { KE2, OpaqueClient, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode, opaqueConfig } from "../../../src/auth/opaque";
import { harness, PASSWORD, totpNow } from "../../security/hardening-harness";
import { addOfferedNames, enrollUnder, finishNames, prepareNames, registerUnderNames, reverify, signIn, type NameOffer, type PreparedNames } from "../../security/opaque-client";
import { grantEnrollGate } from "../../mfa/enroll-gate-helper";

export { PASSWORD, addOfferedNames, enrollUnder, registerUnderNames, reverify, signIn, totpNow };
export const NEW_PASSWORD = "Renamed-4Lk9pXq2Vw7z";
export const config = opaqueConfig();

export function setupHarness(extra: Record<string, string> = {}) {
  // Per test file: a module-level call runs only for the first file that imports this one.
  setDefaultTimeout(90_000);
  const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))), MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@company.test", ...extra });
  const mail: Array<{ to: string; text: string }> = [];
  Object.assign(h.env, { EMAIL: { async send(message: { to: string; text: string }) { mail.push(message); return { messageId: "mail" }; } } });
  type Browser = ReturnType<typeof h.browser>;

  async function init(adminName: string) {
    await h.setup(adminName);
    for (const field of ["email", "username"]) {
      expect((await h.admin.call(`/api/admin/settings/profile.self_edit_${field}`, { method: "PUT", body: { value: "on" } })).status).toBe(200);
    }
  }

  async function person(email: string, username?: string, { enrolled = true } = {}) {
    const created = await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email, name: username ?? email, password: PASSWORD, data: username ? { username } : {} } });
    expect(created.status).toBe(200);
    const id = ((await created.json()) as { user: { id: string } }).user.id;
    if (enrolled) await enrollUnder(h.env, id, email.toLowerCase());
    return { id, email, username };
  }

  const resetLimits = () => h.db.prepare("DELETE FROM fingerprint_lookup_limits").run();
  const works = async (name: string, password = PASSWORD, options?: { enroll?: boolean }) => (await signIn(h.browser(), name, password, options)).finish?.status === 200;
  const records = (userId: string) => h.db.prepare(`SELECT credential_identifier AS name FROM opaque_credential_records WHERE user_id = ?
    UNION ALL SELECT credential_identifier FROM opaque_name_records WHERE user_id = ? ORDER BY name`).bind(userId, userId).all<{ name: string }>()
    .then(({ results }) => results.map(({ name }) => name));
  const adminProfile = (userId: string, body: object) => h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body });

  /** Self-service password change with the current client (records for every name). */
  async function change(browser: Browser, current: string, next: string) {
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(current);
    if (ke1 instanceof Error) throw ke1;
    const start = await (await browser.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
    const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
    if (proved instanceof Error) throw proved;
    const confirmed = await (await browser.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } })).json() as { credentialIdentifiers: string[] };
    const { records: made } = await registerUnderNames(next, confirmed.credentialIdentifiers, (registrations) =>
      browser.call("/api/me/password/register-start", { method: "POST", body: { registrations } }));
    return browser.call("/api/me/password/register-finish", { method: "POST", body: { records: made } });
  }

  /**
   * names/start for an offer, with records made from `password` and the offer's
   * proof's blind, plus a KE1 against each with the proof's blinded password; returns them without finishing.
   */
  const prepare = (browser: Browser, offer: NameOffer, password = PASSWORD, names = offer.credentialIdentifiers) => prepareNames(browser, offer, password, names);
  /** names/finish, the exchange against each record, names/confirm: the record counts only after it. */
  const finish = (browser: Browser, ticket: string, made: PreparedNames | null) => finishNames(browser, ticket, made);

  /** Enrols an authenticator app for the signed-in browser's account. Returns the secret. */
  async function enrollTotp(browser: Browser) {
    await grantEnrollGate(h.db);
    const enable = await browser.call("/api/auth/two-factor/enable", { method: "POST", body: {} });
    expect(enable.status).toBe(200);
    const secret = new URL(((await enable.json()) as { totpURI: string }).totpURI).searchParams.get("secret")!;
    expect((await browser.call("/api/auth/two-factor/verify-totp", { method: "POST", body: { code: await totpNow(secret) } })).status).toBe(200);
    await h.db.prepare("DELETE FROM mfa_enroll_gates").run();
    await h.db.prepare("DELETE FROM session_mfa_proofs").run();
    return secret;
  }

  return { h, mail, init, person, resetLimits, works, records, adminProfile, change, prepareNames: prepare, finishNames: finish, enrollTotp };
}
