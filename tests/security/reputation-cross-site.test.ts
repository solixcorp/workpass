/** A web page somewhere else must not be able to close an office's sign-in by failing in its name. */
import { beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { getOpaqueConfig, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import mod from "../../src/index";
import { harness, ORIGIN } from "./hardening-harness";

const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
const OFFICE = "203.0.113.15", HOME = "198.51.100.7", EVIL = "https://evil.example";
const PASSKEY = "/api/auth/passkey/verify-authentication";
const execution = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const b64u = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const text = (value: string) => new TextEncoder().encode(value);

const send = (path: string, body: string, headers: Record<string, string> = {}, ip = OFFICE) =>
  mod.fetch(new Request(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip, ...headers }, body }), h.env, execution);
const score = async (ip = OFFICE) => (await h.db.prepare("SELECT score FROM reputation_scores WHERE kind = 'ip' AND identifier = ?").bind(ip).first<{ score: number }>())?.score ?? 0;
const entry = async (ip = OFFICE) => (await send("/idp/idx/introspect", "{}", { origin: ORIGIN }, ip)).status;
const fail = (value: number, ip = OFFICE) => h.db.prepare("INSERT INTO reputation_scores (kind, identifier, score, updated_at) VALUES ('ip', ?, ?, ?)").bind(ip, value, new Date().toISOString()).run();

/** A complete assertion for a passkey that is registered here, with a signature that is not its own. */
async function assertion() {
  const options = await mod.fetch(new Request(ORIGIN + "/api/auth/passkey/generate-authenticate-options", { headers: { "cf-connecting-ip": OFFICE } }), h.env, execution);
  const { challenge } = await options.json() as { challenge: string };
  const data = new Uint8Array(37);
  data.set(new Uint8Array(await crypto.subtle.digest("SHA-256", text("127.0.0.1")))); data[32] = 5;
  return {
    cookie: options.headers.getSetCookie().map((value) => value.split(";")[0]).join("; "),
    body: { response: { id: "a2V5", rawId: "a2V5", type: "public-key", clientExtensionResults: {}, response: {
      clientDataJSON: b64u(text(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }))), authenticatorData: b64u(data), signature: b64u(new Uint8Array(64).fill(1)),
    } } },
  };
}

async function transcript(username: string) {
  const client = new OpaqueClient(getOpaqueConfig(OpaqueID.OPAQUE_P256), ScryptMemHardFn);
  const ke1 = await client.authInit("Wrong-password-1x"); if (ke1 instanceof Error) throw ke1;
  // What another site's own server can fetch for itself, with no browser involved.
  const start = await send("/api/opaque/auth/start", JSON.stringify({ username, ke1: b64u(Uint8Array.from(ke1.serialize())) }), {}, "192.0.2.66");
  expect(start.status).toBe(200);
  return JSON.stringify({ username, transcriptId: (await start.json() as { transcriptId: string }).transcriptId, ke3: b64u(new Uint8Array(32).fill(1)) });
}

beforeAll(async () => {
  const adminId = await h.setup();
  await h.db.prepare(`INSERT INTO "passkey" (id, name, "publicKey", "userId", "credentialID", counter, "deviceType", "backedUp", "createdAt")
    VALUES ('pk', 'key', 'AAAA', ?, 'a2V5', 0, 'singleDevice', 0, ?)`).bind(adminId, new Date().toISOString()).run();
});
beforeEach(async () => {
  for (const table of ["reputation_scores", "location_places", "fingerprint_lookup_limits"]) await h.db.prepare(`DELETE FROM ${table}`).run();
  delete (h.env as unknown as Record<string, unknown>).PRE_AUTH_IP_REPUTATION_THRESHOLD;
});

describe("what a page of another site can do to an address", () => {
  test.each(["text/plain", "application/json", "application/x-www-form-urlencoded"])("passkey posts as %s neither count nor close the sign-in", async (type) => {
    for (let i = 0; i < 4; i++) expect((await send(PASSKEY, "{}", { origin: EVIL, "content-type": type })).status).toBe(403);
    expect(await score()).toBe(0);
    expect(await entry()).toBe(200);
  });

  test("a password exchange started elsewhere is not finished in the office's name", async () => {
    for (const username of ["hardenadmin@harden.test", "nobody@harden.test"]) {
      for (const headers of [{ origin: EVIL, "content-type": "text/plain" }, { origin: "null", "content-type": "text/plain" }]) {
        expect((await send("/api/opaque/auth/finish", await transcript(username), headers)).status).toBe(403);
      }
    }
    expect(await score()).toBe(0);
  });

  test("password forms and codes posted from elsewhere do not count", async () => {
    for (const path of ["/api/auth/sign-in/email", "/api/auth/sign-in/username", "/idp/idx/code/verify"]) {
      for (const type of ["application/x-www-form-urlencoded", "application/json", "text/plain"]) {
        const body = type.endsWith("json") ? JSON.stringify({ email: "a@b.test", username: "a", password: "nope" }) : "email=a%40b.test&username=a&password=nope";
        expect((await send(path, body, { origin: EVIL, "content-type": type })).status).toBe(403);
      }
    }
    expect(await score()).toBe(0);
  });
});

describe("what still counts", () => {
  test("a wrong password, with or without a browser", async () => {
    expect((await send("/api/opaque/auth/finish", await transcript("nobody@harden.test"), { origin: ORIGIN })).status).toBe(401);
    expect((await send("/api/opaque/auth/finish", await transcript("nobody@harden.test"))).status).toBe(401);
    expect((await send("/api/auth/sign-in/username", JSON.stringify({ username: "hardenadmin", password: "nope-nope-nope" }), { origin: ORIGIN })).status).toBe(401);
    expect(await score()).toBe(-3);
    expect(await entry()).toBe(403);
    expect(await entry(HOME)).toBe(200);
  });

  test("a passkey that does not verify; not a lapsed challenge, an unknown passkey or half a message", async () => {
    const { cookie, body } = await assertion();
    const own = { origin: ORIGIN, cookie };
    expect((await send(PASSKEY, "{}", own)).status).toBe(400);
    expect((await send(PASSKEY, JSON.stringify(body), { origin: ORIGIN })).status).toBe(400);
    const unknown = await assertion();
    expect((await send(PASSKEY, JSON.stringify({ response: { ...unknown.body.response, id: "b3RoZXI" } }), { origin: ORIGIN, cookie: unknown.cookie })).status).toBe(401);
    expect(await score()).toBe(0);
    const failed = await send(PASSKEY, JSON.stringify(body), own);
    expect(await failed.json()).toMatchObject({ code: "AUTHENTICATION_FAILED" });
    expect(await score()).toBe(-1);
  });
});

describe("a registered company network", () => {
  beforeEach(async () => {
    const now = new Date().toISOString();
    await h.db.prepare(`INSERT INTO location_places (id, name, latitude, longitude, radius_m, allowed_cidrs, created_by, created_at, updated_at)
      VALUES ('office', 'Office', 37, 127, 100, '["203.0.113.0/24"]', 'test', ?, ?)`).bind(now, now).run();
    await fail(-50); await fail(-3, HOME);
  });
  test("is not closed by the default record, while other addresses are", async () => {
    expect(await entry()).toBe(200);
    expect(await entry(HOME)).toBe(403);
    await h.db.prepare("UPDATE location_places SET enabled = 0").run();
    expect(await entry()).toBe(403);
  });
  test("is closed by a threshold an administrator chose", async () => {
    (h.env as unknown as Record<string, unknown>).PRE_AUTH_IP_REPUTATION_THRESHOLD = "-10";
    expect(await entry()).toBe(403);
    expect(await entry(HOME)).toBe(200);
    delete (h.env as unknown as Record<string, unknown>).PRE_AUTH_IP_REPUTATION_THRESHOLD;
    const now = new Date().toISOString();
    await h.db.prepare(`INSERT INTO policies (id, name, type, config, enabled, execution_logging, created_by, created_at)
      VALUES ('rep', 'rep', 'reputation', '{"check":"ip","threshold":-20}', 1, 0, 'test', ?)`).bind(now).run();
    await h.db.prepare("INSERT INTO policy_bindings (id, target, target_ref, policy_id, created_by, created_at) VALUES ('rep', 'login', '', 'rep', 'test', ?)").bind(now).run();
    try { expect(await entry()).toBe(403); } finally { await h.db.prepare("DELETE FROM policies WHERE id = 'rep'").run(); }
  });
});
