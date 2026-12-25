/**
 * The browser's own OPAQUE code (web/src/lib) against the worker: activation,
 * sign-in, the session password proof and the password change register every
 * sign-in name under itself, and no name keeps an old password.
 */
import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { activateAccount } from "../../web/src/lib/activation";
import { opaqueConfirmPassword, opaqueSignIn } from "../../web/src/lib/opaque";
import { confirmCurrentPassword, registerNewPassword } from "../../web/src/lib/password-change";
import { harness, totpNow } from "../security/hardening-harness";
import { enrollUnder } from "../security/opaque-client";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";

const EMAIL = "browser-names@company.test";
const PASSWORD = "Browser-7d9Kpw9zL2xQ";
const NEW_PASSWORD = "Changed-4Lk9pXq2Vw7z";
const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
const person = h.browser();
const realFetch = globalThis.fetch;
let userId = "";

const signIn = async (name: string, password: string) => (await opaqueSignIn(name, password, { send: (request) => request(new AbortController().signal) })).status;
const names = () => h.db.prepare(`SELECT credential_identifier AS name FROM opaque_credential_records WHERE user_id = ?
  UNION ALL SELECT credential_identifier FROM opaque_name_records WHERE user_id = ? ORDER BY name`).bind(userId, userId).all<{ name: string }>()
  .then(({ results }) => results.map(({ name }) => name));

beforeAll(async () => {
  await h.setup("browsernamesadmin");
  const created = await (await h.admin.call("/api/admin/users", { method: "POST", body: { email: EMAIL, name: "Browser", sendEmail: false } })).json() as { user: { id: string }; activation: { activationUrl: string } };
  userId = created.user.id;
  expect((await h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body: { username: "browserlogin" } })).status).toBe(200);
  expect((await h.admin.call("/api/admin/settings/profile.self_edit_username", { method: "PUT", body: { value: "on" } })).status).toBe(200);
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    if (!url.startsWith("/")) return realFetch(input, init);
    return person.call(url, { method: init.method, ...(init.body ? { body: JSON.parse(String(init.body)) } : {}) });
  }) as typeof fetch;
  expect(await activateAccount(new URL(created.activation.activationUrl).hash.slice(1), PASSWORD)).toBe("ok");
});
beforeEach(async () => { await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); });
afterAll(() => { globalThis.fetch = realFetch; });

test("activation registers the address and the login name, each signs in", async () => {
  expect(await names()).toEqual([EMAIL, "browserlogin"]);
  expect(await signIn("BrowserLogin", PASSWORD)).toBe("ok");
  expect(await signIn(EMAIL, PASSWORD)).toBe("ok");
});

test("a login name an administrator assigns gets its record at the next sign-in", async () => {
  expect((await h.admin.call(`/api/admin/users/${userId}/profile`, { method: "PUT", body: { username: "browsernext" } })).status).toBe(200);
  expect(await signIn("browsernext", PASSWORD)).toBe("invalid_credentials");
  expect(await signIn(EMAIL, PASSWORD)).toBe("ok");
  expect(await names()).toEqual([EMAIL, "browsernext"]);
  expect(await signIn("browsernext", PASSWORD)).toBe("ok");
  expect(await signIn("browserlogin", PASSWORD)).toBe("invalid_credentials");
});

test("the session's password proof registers the login name a change waits on", async () => {
  expect(await signIn(EMAIL, PASSWORD)).toBe("ok");
  const rename = () => fetch("/api/me/username", { method: "PUT", body: JSON.stringify({ username: "browserself" }) });
  const refused = await rename();
  expect(refused.status).toBe(403);
  expect(await refused.json()).toMatchObject({ code: "verification_required" });
  expect(await opaqueConfirmPassword(PASSWORD)).toBe("ok");
  expect(await (await rename()).json()).toEqual({ saved: true, username: "browserself" });
  expect(await signIn("browserself", PASSWORD)).toBe("ok");
});

test("with an authenticator app: the login name gets its record once the challenge is met, from the same sign-in", async () => {
  const created = await (await h.admin.call("/api/auth/admin/create-user", { method: "POST", body: { email: "browser-mfa@company.test", name: "Mfa", password: PASSWORD } })).json() as { user: { id: string } };
  await enrollUnder(h.env, created.user.id, "browser-mfa@company.test", PASSWORD);
  const sending = (request: <T>(signal: AbortSignal) => Promise<T>) => request(new AbortController().signal)
  expect((await opaqueSignIn("browser-mfa@company.test", PASSWORD, { send: sending })).status).toBe("ok");
  await grantEnrollGate(h.db);
  const enable = await (await fetch("/api/auth/two-factor/enable", { method: "POST", body: "{}" })).json() as { totpURI: string };
  const secret = new URL(enable.totpURI).searchParams.get("secret")!;
  expect((await fetch("/api/auth/two-factor/verify-totp", { method: "POST", body: JSON.stringify({ code: await totpNow(secret) }) })).status).toBe(200);
  await h.db.prepare("DELETE FROM app_opening_totp_uses").run().catch(() => undefined);
  // The administrator gives the account a login name: it has no record yet.
  expect((await h.admin.call(`/api/admin/users/${created.user.id}/profile`, { method: "PUT", body: { username: "browsermfa" } })).status).toBe(200);

  const result = await opaqueSignIn("browser-mfa@company.test", PASSWORD, { send: sending });
  if (result.status !== "ok") throw new Error(result.status);
  expect(result.stepUp?.required).toBe(true);
  expect(typeof result.afterChallenge).toBe("function");
  const nameRows = () => h.db.prepare("SELECT credential_identifier AS name FROM opaque_name_records WHERE user_id = ?").bind(created.user.id).all<{ name: string }>()
    .then(({ results }) => results.map(({ name }) => name));
  expect(await nameRows()).toEqual([]);
  // The sign-in screen answers the challenge, then runs what the sign-in left for afterwards.
  expect((await fetch("/api/auth/two-factor/verify-totp", { method: "POST", body: JSON.stringify({ code: await totpNow(secret) }) })).status).toBe(200);
  await result.afterChallenge!(PASSWORD);
  expect(await nameRows()).toEqual(["browsermfa"]);
  expect((await opaqueSignIn("browsermfa", PASSWORD, { send: sending })).status).toBe("ok");
});

test("a password change replaces every name's record", async () => {
  expect(await signIn(EMAIL, PASSWORD)).toBe("ok");
  const confirmed = await confirmCurrentPassword(EMAIL, PASSWORD);
  expect(confirmed.outcome).toBe("ok");
  expect(confirmed.session?.credentialIdentifiers).toEqual([EMAIL, "browserself"]);
  expect(await registerNewPassword(confirmed.session!, NEW_PASSWORD)).toBe("ok");
  for (const name of [EMAIL, "browserself"]) {
    expect(await signIn(name, PASSWORD)).toBe("invalid_credentials");
    expect(await signIn(name, NEW_PASSWORD)).toBe("ok");
  }
  expect(await names()).toEqual([EMAIL, "browserself"]);
});
