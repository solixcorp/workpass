/**
 * Rule 6: accounts with only the main record still sign in; and the previous
 * release (HEAD, extracted to ./prev) keeps working on a database the new
 * release migrated and wrote name records into, and back again.
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { KE2, OpaqueClient, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";

/**
 * The previous release: the last commit before sign-in names, its src
 * extracted with git archive, next to this checkout's node_modules.
 */
const PREVIOUS_RELEASE = "14f74b3f24ee1ce4a2c75ec117fbd19008b41447";
const checkout = resolve(import.meta.dir, "../../..");
const release = join(tmpdir(), `workpass-release-${PREVIOUS_RELEASE.slice(0, 12)}`);
if (!existsSync(join(release, "src/index.ts"))) {
  rmSync(release, { recursive: true, force: true });
  mkdirSync(release, { recursive: true });
  try {
    execFileSync("sh", ["-c", 'git -C "$1" archive "$2" src package.json | tar -x -C "$3"', "sh", checkout, PREVIOUS_RELEASE, release], { stdio: "pipe" });
  } catch (error) {
    rmSync(release, { recursive: true, force: true });
    throw new Error(`The previous release ${PREVIOUS_RELEASE} is not in this checkout (a shallow clone?): ${(error as Error).message}`);
  }
}
if (!existsSync(join(release, "node_modules"))) symlinkSync(join(checkout, "node_modules"), join(release, "node_modules"));
const previous = (await import(join(release, "src/index.ts"))).default as { fetch(request: Request, env: unknown, context: unknown): Promise<Response> };
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { recordDigest } from "../../../src/auth/opaque-names";
import { ORIGIN } from "../../security/hardening-harness";
import { config, NEW_PASSWORD, PASSWORD, reverify, setupHarness, signIn } from "./common";

const s = setupHarness();
const { h } = s;
type Jar = Map<string, string>;

/** A browser against the previous release, on the same database and secrets. */
function oldBrowser(jar: Jar = new Map()) {
  async function call(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { ...(init.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    const method = init.method ?? "GET";
    if (method !== "GET") headers.Origin = ORIGIN;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await previous.fetch(new Request(`${ORIGIN}${path}`, { method, headers, redirect: "manual", body: init.body === undefined ? undefined : JSON.stringify(init.body) }),
      h.env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
      if (i <= 0) continue;
      const value = pair.slice(i + 1);
      if (value === "") jar.delete(pair.slice(0, i)); else jar.set(pair.slice(0, i), value);
    }
    return response;
  }
  return { jar, call };
}
type Old = ReturnType<typeof oldBrowser>;

/** The previous release's web client sign-in: plain OPAQUE under the typed name. */
async function oldSignIn(browser: Old, identifier: string, password = PASSWORD): Promise<number> {
  const username = identifier.trim().toLowerCase();
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const ke1 = await client.authInit(password);
  if (ke1 instanceof Error) throw ke1;
  const start = await browser.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1: base64Encode(ke1.serialize()) } });
  if (start.status !== 200) return start.status;
  const body = await start.json() as Record<string, string>;
  const finished = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(body.ke2!))), body.serverIdentity!, username);
  if (finished instanceof Error) return 401;
  const finish = await browser.call("/api/opaque/auth/finish", { method: "POST", body: { username, transcriptId: body.transcriptId, ke3: base64Encode(finished.ke3.serialize()) } });
  return finish.status;
}

/** The previous release's password change (one record, under the enrolled identifier). */
async function oldChange(browser: Old, current: string, next: string): Promise<number> {
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const ke1 = await client.authInit(current);
  if (ke1 instanceof Error) throw ke1;
  const start = await (await browser.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
  const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
  if (proved instanceof Error) throw proved;
  expect((await browser.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } })).status).toBe(200);
  const registering = new OpaqueClient(config, ScryptMemHardFn);
  const request = await registering.registerInit(next);
  if (request instanceof Error) throw request;
  const response = await (await browser.call("/api/me/password/register-start", { method: "POST", body: { registrationRequest: base64Encode(request.serialize()) } })).json() as Record<string, string>;
  const finished = await registering.registerFinish(RegistrationResponse.deserialize(config, Array.from(base64Decode(response.registrationResponse!))), response.serverIdentity!, response.credentialIdentifier!);
  if (finished instanceof Error) throw finished;
  const done = await browser.call("/api/me/password/register-finish", { method: "POST", body: { record: base64Encode(finished.record.serialize()) } });
  return done.status;
}

const migrate = (fetcher: (path: string, init: { method: string; headers: Record<string, string> }) => Promise<Response>) =>
  fetcher("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${h.env.MIGRATION_TOKEN}` } });
const nameRecords = (userId: string) => h.db.prepare("SELECT credential_identifier AS name FROM opaque_name_records WHERE user_id = ? ORDER BY name")
  .bind(userId).all<{ name: string }>().then(({ results }) => results.map((row) => row.name));

let legacy: { id: string; email: string };
let named: { id: string; email: string };
let moved: { id: string; email: string };
let changer: { id: string; email: string };
let changerJar: Jar;
let renamed: { id: string; email: string };

beforeAll(async () => {
  await s.init("rule6admin");
  legacy = await s.person("r6legacy@company.test", "r6legacy");
  named = await s.person("r6named@company.test", "r6named");
  expect((await signIn(h.browser(), named.email)).added).toEqual(["r6named"]);
  changer = await s.person("r6changer@company.test", "r6changer");
  const changerBrowser = h.browser();
  expect((await signIn(changerBrowser, changer.email)).added).toEqual(["r6changer"]);
  changerJar = changerBrowser.jar;
  renamed = await s.person("r6renamed@company.test", "r6renamed");
  expect((await signIn(h.browser(), renamed.email)).added).toEqual(["r6renamed"]);
  // A self-service address change under the new release.
  moved = await s.person("r6moved@company.test", "r6moved");
  const browser = h.browser();
  expect((await signIn(browser, moved.email)).added).toEqual(["r6moved"]);
  expect((await reverify(browser)).status).toBe(200);
  const send = () => browser.call("/api/me/email/send-code", { method: "POST", body: { email: "r6moved.next@company.test" } });
  await send();
  expect((await reverify(browser)).added).toEqual(["r6moved.next@company.test"]);
  expect((await send()).status).toBe(200);
  const code = /\b\d{6}\b/.exec(s.mail.at(-1)!.text)![0];
  expect((await browser.call("/api/me/email/verify", { method: "POST", body: { code } })).status).toBe(200);
  expect(await s.works("r6moved.next@company.test", PASSWORD, { enroll: false })).toBe(true);
  await s.resetLimits();
});

describe("on the new release", () => {
  test("an account with only the main record signs in with its address", async () => {
    expect(await nameRecords(legacy.id)).toEqual([]);
    expect(await s.works(legacy.email, PASSWORD, { enroll: false })).toBe(true);
  });
});

describe("back on the previous release", () => {
  test("its migration runs on the new schema", async () => {
    const admin = oldBrowser(h.admin.jar);
    expect((await migrate((path, init) => admin.call(path, init))).status).toBe(200);
  });

  test("accounts sign in with their address, with and without name records", async () => {
    await s.resetLimits();
    expect(await oldSignIn(oldBrowser(), legacy.email)).toBe(200);
    expect(await oldSignIn(oldBrowser(), named.email)).toBe(200);
  });

  test("an account that changed its own address on the new release still signs in with its address", async () => {
    await s.resetLimits();
    expect(await oldSignIn(oldBrowser(), "r6moved.next@company.test")).toBe(200);
  });

  test("a password change there leaves no name record that opens with the old password", async () => {
    await s.resetLimits();
    const status = await oldChange(oldBrowser(changerJar), PASSWORD, NEW_PASSWORD);
    // The change is committed, and the answer says so: no trigger adds to its change count.
    expect(status).toBe(200);
    expect(await oldSignIn(oldBrowser(), changer.email, NEW_PASSWORD)).toBe(200);
    // The login name's row is still there (the previous release does not know
    // it), but it was made with the replaced password row, so no release counts
    // it: below, the new release refuses the old password under the login name
    // and removes the row at the next sign-in.
    const row = await h.db.prepare("SELECT main_digest AS digest FROM opaque_name_records WHERE user_id = ?").bind(changer.id).first<{ digest: string }>();
    const main = await h.db.prepare("SELECT record FROM opaque_credential_records WHERE user_id = ?").bind(changer.id).first<{ record: string }>();
    expect(row?.digest).not.toBe(await recordDigest(main!.record));
  });

  test("a rename there (directory / SCIM write of the login name) drops the old name's record", async () => {
    // The previous release's admin profile route does not edit login names; any write of the column fires the trigger.
    await h.db.prepare('UPDATE "user" SET username = ? WHERE id = ?').bind("r6renamednext", renamed.id).run();
    expect(await nameRecords(renamed.id)).toEqual([]);
  });
});

describe("forward again", () => {
  test("the new release migrates and signs in as before", async () => {
    expect((await migrate((path, init) => h.admin.call(path, init))).status).toBe(200);
    await s.resetLimits();
    expect(await s.works("r6named", PASSWORD, { enroll: false })).toBe(true);
    expect(await s.works("r6changer", PASSWORD, { enroll: false })).toBe(false);
    expect(await s.works("r6changer", NEW_PASSWORD, { enroll: false })).toBe(false);
    // The first sign-in with the new password removes the dead row and registers the login name again.
    expect(await s.works(changer.email, NEW_PASSWORD)).toBe(true);
    expect(await nameRecords(changer.id)).toEqual(["r6changer"]);
    expect(await s.works("r6changer", NEW_PASSWORD, { enroll: false })).toBe(true);
    expect(await s.works("r6changer", PASSWORD, { enroll: false })).toBe(false);
    expect(await s.works("r6renamed", PASSWORD, { enroll: false })).toBe(false);
  });
});
