/**
 * Second review, rule 1: a sign-in with the old password whose auth/finish
 * passed the record check (opaque-routes.ts:565) and is still inside
 * issueLogin when the owner changes the password. The change is run from a
 * hook just before the attacker's session row is inserted, i.e. between the
 * check and the session (and between the check and offerNameRecords).
 */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { KE2, OpaqueClient, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode } from "../../../src/auth/opaque";
import { opaqueLoginClient } from "../../../src/auth/opaque-login-hint";
import { credentialRecords, offerNameRecords, recordDigest } from "../../../src/auth/opaque-names";
import { addOfferedNames, config, enrollUnder, NEW_PASSWORD, PASSWORD, registerUnderNames, setupHarness, signIn } from "./common";

const s = setupHarness();
const { h } = s;
type Browser = ReturnType<typeof h.browser>;
beforeAll(async () => { await s.init("r2admin1"); });
beforeEach(async () => { await s.resetLimits(); });

/** Runs `work` right before the next statement matching `pattern` executes (once). */
function before(pattern: RegExp, work: () => Promise<void>) {
  const raw = h.env.DB;
  let armed = true;
  const wrap = (statement: D1PreparedStatement): D1PreparedStatement => new Proxy(statement, {
    get(target, key) {
      if (key === "bind") return (...args: unknown[]) => wrap(target.bind(...args));
      if (["all", "run", "first", "raw"].includes(key as string)) {
        return async (...args: unknown[]) => { await work(); return (target as never as Record<string, (...a: unknown[]) => unknown>)[key as string]!(...args); };
      }
      return Reflect.get(target, key);
    },
  });
  (h.env as { DB: D1Database }).DB = new Proxy(raw, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => {
        const statement = target.prepare(sql);
        if (!armed || !pattern.test(sql)) return statement;
        armed = false;
        return wrap(statement);
      };
      return Reflect.get(target, key);
    },
  });
  return () => { (h.env as { DB: D1Database }).DB = raw; };
}

async function heldSignIn(browser: Browser, identifier: string, password = PASSWORD) {
  const username = identifier.toLowerCase();
  const protocol = opaqueLoginClient(config);
  const ke1 = await protocol.start(password);
  if (ke1 instanceof Error) throw ke1;
  const start = await browser.call("/api/opaque/auth/start", { method: "POST", body: { username, ke1: base64Encode(ke1.serialize()), loginHint: true } });
  expect(start.status).toBe(200);
  const body = await start.json() as Record<string, string>;
  const proved = await protocol.finish(KE2.deserialize(config, Array.from(base64Decode(body.ke2!))), body.serverIdentity!, username, body.transcriptId!, base64Decode(body.loginHint!));
  if (proved instanceof Error) throw proved;
  return {
    proof: protocol.proof(),
    finish: () => browser.call("/api/opaque/auth/finish", { method: "POST", body: { username, transcriptId: body.transcriptId, ke3: base64Encode(proved.ke3.serialize()) } }),
  };
}

/** The self-service change of an older client: one record, for the address only. */
async function olderClientChange(owner: Browser, current: string, next: string) {
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const ke1 = await client.authInit(current);
  if (ke1 instanceof Error) throw ke1;
  const start = await (await owner.call("/api/me/password/verify-start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
  const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
  if (proved instanceof Error) throw proved;
  await owner.call("/api/me/password/verify-finish", { method: "POST", body: { ke3: base64Encode(proved.ke3.serialize()), transcriptId: start.transcriptId } });
  const { records: made } = await registerUnderNames(next, [start.credentialIdentifier!], async ([registration]) => {
    const response = await owner.call("/api/me/password/register-start", { method: "POST", body: { registrationRequest: (registration as { registrationRequest: string }).registrationRequest } });
    const body = await response.json() as { registrationResponse: string; credentialIdentifier: string; serverIdentity: string };
    return Response.json({ serverIdentity: body.serverIdentity, registrations: [{ credentialIdentifier: body.credentialIdentifier, registrationResponse: body.registrationResponse }] });
  });
  return owner.call("/api/me/password/register-finish", { method: "POST", body: { record: made![0]!.record } });
}

const sessionUser = async (browser: Browser) =>
  ((await (await browser.call("/api/auth/get-session")).json()) as { user?: { id: string } } | null)?.user?.id ?? null;

describe("auth/finish with the old password, the change landing inside issueLogin", () => {
  test("current client's change: the old password still gets a session that outlives the change", async () => {
    const account = await s.person("w1now@company.test", "w1now");
    const owner = h.browser();
    expect((await signIn(owner, account.email)).added).toEqual(["w1now"]);
    const attacker = h.browser();
    const held = await heldSignIn(attacker, account.email, PASSWORD);
    let changed = 0;
    const restore = before(/insert into "session"/i, async () => {
      restore();
      changed = (await s.change(owner, PASSWORD, NEW_PASSWORD)).status;
    });
    const finish = await held.finish();
    restore();
    expect(changed).toBe(200);
    // Expected by rule 1: 401 and no session. Observed: 200 and a live session after the change.
    expect({ finish: finish.status, attackerSignedInAs: await sessionUser(attacker) }).toEqual({ finish: 401, attackerSignedInAs: null });
  });

  test("older client's change: the old password plants a record for the login name bound to the NEW password row", async () => {
    const account = await s.person("w1old@company.test", "w1old");
    const owner = h.browser();
    expect((await signIn(owner, account.email)).added).toEqual(["w1old"]);
    const attacker = h.browser();
    const held = await heldSignIn(attacker, account.email, PASSWORD);
    let changed = 0;
    const restore = before(/insert into "session"/i, async () => {
      restore();
      changed = (await olderClientChange(owner, PASSWORD, NEW_PASSWORD)).status;
    });
    const finish = await held.finish();
    restore();
    expect(changed).toBe(200);
    const offer = finish.ok ? ((await finish.clone().json()) as { signInNames?: { ticket: string; credentialIdentifiers: string[] } }).signInNames : undefined;
    const planted = offer ? await addOfferedNames(attacker, { ...offer, proof: held.proof }, PASSWORD) : [];
    await s.resetLimits();
    const result = {
      finish: finish.status,
      planted,
      oldWorksUnderLoginName: await s.works("w1old", PASSWORD, { enroll: false }),
      newWorksUnderAddress: await s.works(account.email, NEW_PASSWORD, { enroll: false }),
    };
    // Expected by rule 1: 401, nothing planted, old password refused under the login name.
    expect(result).toEqual({ finish: 401, planted: [], oldWorksUnderLoginName: false, newWorksUnderAddress: true });
  });

  test("lockdown landing in the same place: the old password still gets a session", async () => {
    const { performAccountLockdown } = await import("../../../src/security/account-lockdown");
    const account = await s.person("w1lock@company.test", "w1lock");
    const attacker = h.browser();
    const held = await heldSignIn(attacker, account.email, PASSWORD);
    const restore = before(/insert into "session"/i, async () => {
      restore();
      await performAccountLockdown({ env: h.env, userId: account.id, actorUserId: h.adminId(), source: "admin", reason: "review" });
    });
    const finish = await held.finish();
    restore();
    const row = await h.db.prepare('SELECT COUNT(*) AS n FROM "session" WHERE "userId" = ?').bind(account.id).first<{ n: number }>();
    expect({ finish: finish.status, sessionRows: row?.n, attackerSignedInAs: await sessionUser(attacker) }).toEqual({ finish: 401, sessionRows: 0, attackerSignedInAs: null });
  });

  test("after an administrator's address change: the planted address record becomes the password row (names/confirm move)", async () => {
    const account = await s.person("w1adm@company.test", "w1adm");
    const owner = h.browser();
    expect((await signIn(owner, account.email)).added).toEqual(["w1adm"]);
    expect((await s.adminProfile(account.id, { email: "w1adm-new@company.test" })).status).toBe(200);
    const attacker = h.browser();
    // The login name has its own record, so the attacker signs in with it.
    const held = await heldSignIn(attacker, "w1adm", PASSWORD);
    let changed = 0;
    const restore = before(/insert into "session"/i, async () => {
      restore();
      changed = (await olderClientChange(owner, PASSWORD, NEW_PASSWORD)).status;
    });
    const finish = await held.finish();
    restore();
    expect(changed).toBe(200);
    const offer = finish.ok ? ((await finish.clone().json()) as { signInNames?: { ticket: string; credentialIdentifiers: string[] } }).signInNames : undefined;
    const planted = offer ? await addOfferedNames(attacker, { ...offer, proof: held.proof }, PASSWORD) : [];
    await s.resetLimits();
    const main = await h.db.prepare("SELECT credential_identifier AS name FROM opaque_credential_records WHERE user_id = ?").bind(account.id).first<{ name: string }>();
    const result = {
      finish: finish.status,
      planted: planted.sort(),
      mainRowName: main?.name,
      oldWorksUnderAddress: await s.works("w1adm-new@company.test", PASSWORD, { enroll: false }),
      newWorksUnderAddress: await s.works("w1adm-new@company.test", NEW_PASSWORD, { enroll: false }),
    };
    expect(result).toEqual({ finish: 401, planted: [], mainRowName: "w1adm@company.test", oldWorksUnderAddress: false, newWorksUnderAddress: true });
  });
});

describe("the same window on the other proof paths", () => {
  test("a session password proof whose password changes while it is recorded does not stand", async () => {
    const account = await s.person("w1gate@company.test", "w1gate");
    const browser = h.browser();
    expect((await signIn(browser, account.email)).added).toEqual(["w1gate"]);
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const ke1 = await client.authInit(PASSWORD);
    if (ke1 instanceof Error) throw ke1;
    const start = await (await browser.call("/api/mfa/gate/password/start", { method: "POST", body: { ke1: base64Encode(ke1.serialize()) } })).json() as Record<string, string>;
    const proved = await client.authFinish(KE2.deserialize(config, Array.from(base64Decode(start.ke2!))), start.serverIdentity!, start.credentialIdentifier!);
    if (proved instanceof Error) throw proved;
    // The same person changes the password from this session between the gate's check and its record of the proof.
    const restore = before(/INSERT INTO mfa_enroll_gates \(session_token, user_id, password_at\)/, async () => {
      restore();
      await enrollUnder(h.env, account.id, account.email, NEW_PASSWORD);
    });
    const finish = await browser.call("/api/mfa/gate/password/finish", { method: "POST", body: { transcriptId: start.transcriptId, ke3: base64Encode(proved.ke3.serialize()) } });
    restore();
    const gate = await h.db.prepare("SELECT password_at AS at FROM mfa_enroll_gates WHERE user_id = ?").bind(account.id).first<{ at: number | null }>();
    expect({ finish: finish.status, offered: ((await finish.json()) as { signInNames?: unknown }).signInNames ?? null, provedAt: gate?.at ?? null })
      .toEqual({ finish: 401, offered: null, provedAt: null });
  });

  test("an offer is made only for a proof whose record is among the records read with the snapshot", async () => {
    const account = await s.person("w1unit@company.test", "w1unit");
    const [main] = await credentialRecords(h.env, account.id);
    const token = "unit-session-token";
    expect(await offerNameRecords(h.env, account.id, token, "blinded", [], "not-a-record-digest")).toBeNull();
    expect(await offerNameRecords(h.env, account.id, token, "blinded", [], null)).toBeNull();
    expect((await offerNameRecords(h.env, account.id, token, "blinded", [], await recordDigest(main!.sealed)))?.credentialIdentifiers).toEqual(["w1unit"]);
  });
});
