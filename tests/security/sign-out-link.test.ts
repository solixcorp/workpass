import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { sha256Hex } from "../../src/oauth/device-flow";
import { ensureOAuth1Tables } from "../../src/oauth1/store";
import { cleanupSignOutLinks, createSignOutLink, createSignOutLinks, drawShortCode, WRONG_CODES_PER_WINDOW } from "../../src/security/sign-out-link";
import { SHORT_CODE_ALPHABET, shortCodeKind } from "../../web/src/lib/short-code";
import { createTestD1, type TestD1 } from "../test-d1";

const ORIGIN = "https://auth.test";
const LOGOUT_URI = "https://rp.test/backchannel";
const HOUR = 60 * 60 * 1000;
const EVENT = "identity.user.sessions_revoke.success_or_failure";

let sqlite: TestD1["sqlite"];
let env: Env;
let notified: number;
const realFetch = globalThis.fetch;

const iso = (offset = 0) => new Date(Date.now() + offset).toISOString();
const count = (sql: string, ...params: string[]) => (sqlite.query(sql).get(...params) as { n: number }).n;
const sessions = (user: string) => count('SELECT COUNT(*) AS n FROM "session" WHERE "userId" = ?', user);
const addSession = (id: string, user: string, impersonatedBy: string | null = null) =>
  sqlite.query('INSERT INTO "session" (id, token, "userId", "expiresAt", "createdAt", "updatedAt", "impersonatedBy") VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(id, `session-token-${id}`, user, iso(HOUR), iso(), iso(), impersonatedBy);

/** Everything that outlives or stands beside a session: tokens, codes, tickets and a trusted device. */
function addAccess(user: string) {
  for (const table of ["oauthAccessToken", "oauthRefreshToken"]) {
    sqlite.query(`INSERT INTO "${table}" (id, token, "clientId", "userId", scopes, "createdAt", "expiresAt") VALUES (?, ?, 'client', ?, '[]', ?, ?)`)
      .run(`${table}-${user}`, `${table}-${user}`, user, iso(), iso(HOUR));
  }
  sqlite.query("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at) VALUES (?, ?, 'digest', 'Laptop', ?, ?, ?)")
    .run(`device-${user}`, user, iso(), iso(), iso(HOUR));
  sqlite.query("INSERT INTO oauth1_access_tokens (token, consumer_key, user_id, sealed_secret, created_at) VALUES (?, 'consumer', ?, 'sealed', 1)").run(`oauth1-${user}`, user);
  sqlite.query("INSERT INTO oauth1_temporary_tokens (token, consumer_key, callback, verifier, sealed_secret, user_id, created_at, expires_at) VALUES (?, 'consumer', 'cb', 'v', 'sealed', ?, 1, 9999999999)").run(`temporary-${user}`, user);
  sqlite.query("INSERT INTO custom_auth_codes (code_hash, server_id, client_id, user_id, redirect_uri, scope, audience, code_challenge, expires_at) VALUES (?, 's', 'client', ?, 'cb', 'openid', 'aud', 'c', ?)").run(`code-${user}`, user, iso(HOUR));
  sqlite.query("INSERT INTO pam_issued_grants (id, serial, user_id, user_email, target_id, protocol, principals_json, ticket_hash, issued_at, expires_at) VALUES (?, ?, ?, 'x@test', 'target', 'rdp', '[]', ?, ?, ?)")
    .run(`ticket-${user}`, user === "u1" ? 1 : 2, user, `ticket-${user}`, iso(), iso(HOUR));
}

/** Rows that still let the user, or whoever holds them, in. */
const liveAccess = (user: string) => ({
  access: count('SELECT COUNT(*) AS n FROM "oauthAccessToken" WHERE "userId" = ? AND revoked IS NULL', user),
  refresh: count('SELECT COUNT(*) AS n FROM "oauthRefreshToken" WHERE "userId" = ? AND revoked IS NULL', user),
  devices: count("SELECT COUNT(*) AS n FROM trusted_devices WHERE user_id = ? AND revoked_at IS NULL", user),
  oauth1: count("SELECT COUNT(*) AS n FROM oauth1_access_tokens WHERE user_id = ?", user),
  oauth1Pending: count("SELECT COUNT(*) AS n FROM oauth1_temporary_tokens WHERE user_id = ?", user),
  codes: count("SELECT COUNT(*) AS n FROM custom_auth_codes WHERE user_id = ?", user),
  tickets: count("SELECT COUNT(*) AS n FROM pam_issued_grants WHERE user_id = ? AND revoked_at IS NULL", user),
});
const none = { access: 0, refresh: 0, devices: 0, oauth1: 0, oauth1Pending: 0, codes: 0, tickets: 0 };
const all = { access: 1, refresh: 1, devices: 1, oauth1: 1, oauth1Pending: 1, codes: 1, tickets: 1 };

const send = (body: string, headers: Record<string, string> = {}) => worker.fetch(new Request(`${ORIGIN}/api/sign-out-link`, {
  method: "POST", headers: { origin: ORIGIN, "content-type": "application/json", ...headers }, body,
}), env);
const press = (token: string, headers?: Record<string, string>) => send(JSON.stringify({ token }), headers);
const link = async (user = "u1") => {
  const url = await createSignOutLink(env, user);
  expect(url).toMatch(/^https:\/\/auth\.test\/sign-out#[A-Za-z0-9_-]{22}$/);
  return url!.split("#")[1]!;
};
const events = () => sqlite.query("SELECT * FROM audit_events WHERE event_type = ? ORDER BY log_pos").all(EVENT) as Array<Record<string, unknown>>;

beforeEach(async () => {
  const created = createTestD1();
  sqlite = created.sqlite;
  env = {
    DB: created.db, AUTH_SECRET: "sign-out-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
  } as unknown as Env;
  notified = 0;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    if (String(input) === LOGOUT_URI) { notified++; return new Response(null, { status: 200 }); }
    throw new Error("unexpected request");
  }) as typeof fetch;
  const migrated = await worker.fetch(new Request(`${ORIGIN}/_internal/migrate`, { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } }), env);
  expect(migrated.status).toBe(200);
  await ensureOAuth1Tables(env.DB);
  sqlite.query("INSERT INTO oidc_logout_uri_approvals (uri) VALUES (?)").run(LOGOUT_URI);
  sqlite.query(`INSERT INTO "oauthClient" (id, "clientId", name, "redirectUris", "backchannelLogoutUri") VALUES ('client', 'client', 'App', '["https://rp.test/cb"]', ?)`).run(LOGOUT_URI);
  sqlite.query("INSERT INTO pam_server_targets (id, slug, name, protocol, hostname, port, created_by, created_at, updated_at) VALUES ('target', 'target', 'Server', 'rdp', 'host', 3389, 'admin', ?, ?)").run(iso(), iso());
  for (const user of ["u1", "u2"]) {
    sqlite.query('INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt") VALUES (?, ?, ?, 1, ?, ?)').run(user, user, `${user}@solix.kr`, iso(), iso());
    addSession(`${user}-a`, user);
    addAccess(user);
  }
  addSession("u1-b", "u1");
  addSession("u1-support", "u1", "u2");
});
afterEach(() => { globalThis.fetch = realFetch; });

describe("sign-out link", () => {
  test("ends every session, token and trusted device of that user only, and tells the apps", async () => {
    const token = await link();
    const response = await press(token);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({ ok: true, again: false });
    expect(sessions("u1")).toBe(0);
    expect(liveAccess("u1")).toEqual(none);
    expect(notified).toBe(1);
    expect(sessions("u2")).toBe(1);
    expect(liveAccess("u2")).toEqual(all);

    const [event, ...rest] = events();
    expect(rest).toEqual([]);
    expect(event).toMatchObject({ actor_user_id: null, target_user_id: "u1", outcome: "success", request_path: "/api/sign-out-link" });
    expect(JSON.parse(String(event!.event_context))).toMatchObject({ via: "sign_out_link", sessionCount: 3 });
    expect(count("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ?", "u1")).toBe(1);
  });

  test("keeps the token out of the link table and the audit log", async () => {
    const token = await link();
    const digest = await sha256Hex(token);
    expect(JSON.stringify(sqlite.query("SELECT * FROM sign_out_links").all())).not.toContain(token);
    await press(token);
    await press(token);
    await press(`${token}x`);
    const log = JSON.stringify(sqlite.query("SELECT * FROM audit_events").all());
    expect(log).not.toContain(token);
    expect(log).not.toContain(digest);
  });

  test("works in a browser that is signed in, even as someone else", async () => {
    const response = await press(await link(), { cookie: "__Secure-better-auth.session_token=session-token-u2-a.signature" });
    expect(await response.json()).toEqual({ ok: true, again: false });
    expect(sessions("u1")).toBe(0);
    expect(sessions("u2")).toBe(1);
  });

  test("a second use says so and leaves a later session alone", async () => {
    const token = await link();
    await press(token);
    addSession("u1-later", "u1");
    const again = await press(token);
    expect(again.status).toBe(200);
    expect(await again.json()).toEqual({ ok: true, again: true });
    expect(sessions("u1")).toBe(1);
    expect(events()).toHaveLength(1);
  });

  test("two presses at once run it once", async () => {
    const token = await link();
    // Both have read the link as unused before either claims it; like D1, one transaction at a time.
    const batch = env.DB.batch.bind(env.DB);
    let arrived = 0;
    let open = () => {};
    const both = new Promise<void>((resolve) => { open = resolve; });
    let queue: Promise<unknown> = Promise.resolve();
    env.DB.batch = (async (statements: D1PreparedStatement[]) => {
      if (++arrived === 2) open();
      await both;
      const result = queue.then(() => batch(statements));
      queue = result.catch(() => undefined);
      return result;
    }) as typeof env.DB.batch;
    const answers = await Promise.all((await Promise.all([press(token), press(token)])).map((response) => response.json() as Promise<{ again: boolean }>));
    expect(answers.map((answer) => answer.again).sort()).toEqual([false, true]);
    expect(events()).toHaveLength(1);
    expect(notified).toBe(1);
  });

  test("unknown, malformed and expired tokens get the same answer", async () => {
    const expired = await link();
    sqlite.query("UPDATE sign_out_links SET expires_at = ?").run(iso(-1000));
    const bodies = [
      JSON.stringify({ token: "A".repeat(22) }), JSON.stringify({ token: expired }), JSON.stringify({ token: "short" }),
      JSON.stringify({ token: 1 }), "{}", "null", "not json", "", JSON.stringify({ token: "A".repeat(22), padding: "x".repeat(2000) }),
    ];
    const answers = new Set<string>();
    for (const body of bodies) {
      const response = await send(body);
      expect(response.status, body.slice(0, 40)).toBe(404);
      expect(response.headers.get("cache-control")).toBe("no-store");
      answers.add(await response.text());
    }
    expect(answers.size).toBe(1);
    expect(JSON.parse([...answers][0]!)).toEqual({ error: expect.stringMatching(/요\.$/), code: "invalid_link" });
    expect(sessions("u1")).toBe(3);
  });

  test("another origin is refused", async () => {
    const token = await link();
    const response = await press(token, { origin: "https://evil.test" });
    expect(response.status).toBe(403);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(sessions("u1")).toBe(3);
    expect(await (await press(token)).json()).toEqual({ ok: true, again: false });
  });

  test("too many requests from one address are refused, and a broken counter refuses too", async () => {
    for (let index = 0; index < 20; index++) expect((await press("A".repeat(22))).status).toBe(404);
    const token = await link();
    const limited = await press(token);
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(await limited.json()).toMatchObject({ code: "rate_limited" });
    expect((await press(token, { "cf-connecting-ip": "192.0.2.7" })).status).toBe(200);

    sqlite.exec("DROP TABLE fingerprint_lookup_limits");
    const broken = await press(await link("u2"));
    expect(broken.status).toBe(503);
    expect(await broken.json()).toMatchObject({ code: "unavailable" });
    expect(sessions("u2")).toBe(1);
  });

  test("a failed sign-out changes nothing and the link still works", async () => {
    const token = await link();
    sqlite.exec(`CREATE TRIGGER fail_revoke BEFORE UPDATE ON "oauthRefreshToken" BEGIN SELECT RAISE(ABORT, 'down'); END`);
    const failed = await press(token);
    expect(failed.status).toBe(503);
    expect(await failed.json()).toMatchObject({ code: "unavailable" });
    expect(sessions("u1")).toBe(3);
    expect(liveAccess("u1")).toEqual(all);
    expect(count("SELECT COUNT(*) AS n FROM sign_out_links WHERE used_at IS NOT NULL")).toBe(0);
    expect(notified).toBe(0);

    sqlite.exec("DROP TRIGGER fail_revoke");
    expect(await (await press(token)).json()).toEqual({ ok: true, again: false });
    expect(sessions("u1")).toBe(0);
    expect(liveAccess("u1")).toEqual(none);
    expect(events().map((event) => event.outcome)).toEqual(["failure", "success"]);
  });

  test("when the apps could not be told, the link can be pressed again", async () => {
    const token = await link();
    const batch = env.DB.batch.bind(env.DB);
    let calls = 0;
    env.DB.batch = (async (statements: D1PreparedStatement[]) => {
      // The first is the claim, the next two are the app logout and its second try.
      if ([2, 3].includes(++calls)) throw new Error("down");
      return batch(statements);
    }) as typeof env.DB.batch;
    expect((await press(token)).status).toBe(503);
    expect(sessions("u1")).toBe(0);
    expect(liveAccess("u1")).toEqual(none);
    expect(await (await press(token)).json()).toEqual({ ok: true, again: false });
    expect(events().map((event) => event.outcome)).toEqual(["failure", "success"]);
  });

  test("an app that does not answer its logout call does not fail the sign-out", async () => {
    globalThis.fetch = (async () => { throw new Error("down"); }) as unknown as typeof fetch;
    expect(await (await press(await link())).json()).toEqual({ ok: true, again: false });
    expect(sessions("u1")).toBe(0);
  });

  test("links are kept until a day after they expire", async () => {
    await link();
    const { expires_at } = sqlite.query("SELECT expires_at FROM sign_out_links").get() as { expires_at: string };
    const expiry = Date.parse(expires_at);
    expect(Math.abs(expiry - Date.now() - 7 * 24 * HOUR)).toBeLessThan(60_000);
    await cleanupSignOutLinks(env, new Date(expiry + 23 * HOUR));
    expect(count("SELECT COUNT(*) AS n FROM sign_out_links")).toBe(1);
    await cleanupSignOutLinks(env, new Date(expiry + 24 * HOUR));
    expect(count("SELECT COUNT(*) AS n FROM sign_out_links")).toBe(0);
  });

  test("before the migration there is no link, and a press is unavailable", async () => {
    sqlite.exec("DROP TABLE sign_out_links");
    expect(await createSignOutLink(env, "u1")).toBeNull();
    expect((await press("A".repeat(22))).status).toBe(503);
  });
});

describe("short link in the text message", () => {
  const SHAPE = new RegExp(`^https://auth\\.test/t/([${SHORT_CODE_ALPHABET}]{8})$`);
  const both = async (kind: "sign_out" | "password" = "sign_out", user = "u1") => {
    const links = await createSignOutLinks(env, user, undefined, kind);
    expect(links?.mail).toMatch(/^https:\/\/auth\.test\/sign-out#[A-Za-z0-9_-]{22}$/);
    expect(links?.text).toMatch(SHAPE);
    return { token: links!.mail.split("#")[1]!, code: links!.text!.split("/t/")[1]! };
  };
  const tap = (code: unknown, ip = "198.51.100.1") => send(JSON.stringify({ code }), { "cf-connecting-ip": ip });
  const wrongCount = () => (sqlite.query("SELECT COALESCE(SUM(request_count), 0) AS n FROM fingerprint_lookup_limits WHERE budget_key = 'sign-out-code:wrong'").get() as { n: number }).n;

  test("eight characters from 32 that cannot be mixed up, drawn evenly, with the kind in the last one", () => {
    expect(SHORT_CODE_ALPHABET).toHaveLength(32);
    expect(SHORT_CODE_ALPHABET).not.toMatch(/[01OIl]/);
    expect(new Set(SHORT_CODE_ALPHABET).size).toBe(32);
    const seen = new Map<string, number>();
    const draws = 4000;
    for (let index = 0; index < draws; index++) {
      const kind = index % 2 ? "password" : "sign_out";
      const code = drawShortCode(kind);
      expect(code).toMatch(new RegExp(`^[${SHORT_CODE_ALPHABET}]{8}$`));
      expect(shortCodeKind(code)).toBe(kind);
      for (const char of code.slice(0, 7)) seen.set(char, (seen.get(char) ?? 0) + 1);
    }
    // 28,000 characters: 875 expected of each; a skew of a byte's modulo or a missing character would show.
    expect(seen.size).toBe(32);
    for (const [char, times] of seen) expect(Math.abs(times - 875), char).toBeLessThan(150);
  });

  test("only a keyed digest of the code is stored, next to the mail's, for seven days", async () => {
    const { code, token } = await both();
    const row = sqlite.query("SELECT * FROM sign_out_links").get() as Record<string, string>;
    expect(row.token_digest).toBe(await sha256Hex(token));
    expect(row.short_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(row.short_digest).not.toBe(await sha256Hex(code));
    expect(JSON.stringify(row)).not.toContain(code);
    expect(Math.abs(Date.parse(row.expires_at!) - Date.now() - 7 * 24 * HOUR)).toBeLessThan(60_000);
    // The mail alone makes no short code.
    await createSignOutLink(env, "u2");
    expect(sqlite.query("SELECT short_digest FROM sign_out_links WHERE user_id = 'u2'").get()).toEqual({ short_digest: null });
  });

  test("a short code that is taken already is drawn again", async () => {
    const real = crypto.getRandomValues.bind(crypto);
    let shortDraws = 0;
    crypto.getRandomValues = (<T extends ArrayBufferView | null>(array: T): T => {
      // The first two short codes come out the same; the token keeps its own randomness.
      if (array instanceof Uint8Array && array.length === 8 && ++shortDraws <= 2) return array.fill(0) as T;
      return real(array as Uint8Array) as unknown as T;
    }) as typeof crypto.getRandomValues;
    try {
      const first = await both();
      const second = await both("sign_out", "u2");
      expect(first.code).toBe("22222222");
      expect(second.code).not.toBe("22222222");
      expect(shortDraws).toBe(3);
    } finally {
      crypto.getRandomValues = real;
    }
    expect(count("SELECT COUNT(DISTINCT short_digest) AS n FROM sign_out_links")).toBe(2);
  });

  test("opening the link changes nothing: only the press signs out", async () => {
    const { code } = await both();
    const before = JSON.stringify(sqlite.query("SELECT * FROM sign_out_links").all());
    await worker.fetch(new Request(`${ORIGIN}/t/${code}`), env);
    await worker.fetch(new Request(`${ORIGIN}/t/${code}`, { method: "HEAD" }), env);
    expect(JSON.stringify(sqlite.query("SELECT * FROM sign_out_links").all())).toBe(before);
    expect(sessions("u1")).toBe(3);
    expect(events()).toEqual([]);

    const response = await tap(code);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({ ok: true, again: false });
    expect(sessions("u1")).toBe(0);
    expect(liveAccess("u1")).toEqual(none);
    expect(sessions("u2")).toBe(1);
    // The code is nowhere: not in the audit log, the link table or the budgets.
    const stored = JSON.stringify([sqlite.query("SELECT * FROM audit_events").all(), sqlite.query("SELECT * FROM sign_out_links").all(), sqlite.query("SELECT * FROM fingerprint_lookup_limits").all()]);
    expect(stored).not.toContain(code);
    expect(events()[0]).toMatchObject({ request_path: "/api/sign-out-link", outcome: "success" });
  });

  test("the mail and the text are one incident: whichever is pressed second was done already", async () => {
    const first = await both();
    expect(await (await tap(first.code)).json()).toEqual({ ok: true, again: false });
    expect(await (await press(first.token)).json()).toEqual({ ok: true, again: true });

    const second = await both("password", "u2");
    expect(await (await press(second.token)).json()).toEqual({ ok: true, again: false });
    expect(await (await tap(second.code)).json()).toEqual({ ok: true, again: true });
    expect(events()).toHaveLength(2);
  });

  test("small letters are read as the code; wrong, malformed and expired codes get the mail's answer", async () => {
    const { code } = await both();
    const expired = await both("sign_out", "u2");
    sqlite.query("UPDATE sign_out_links SET expires_at = ? WHERE user_id = 'u2'").run(iso(-1000));
    const answers = new Set<string>();
    for (const wrong of ["22222222", expired.code, "2222222", "222222222", "0OIl2222", 12345678, null]) {
      const response = await tap(wrong);
      expect(response.status, String(wrong)).toBe(404);
      answers.add(await response.text());
    }
    answers.add(await (await press("A".repeat(22))).text());
    expect(answers.size).toBe(1);
    // Only well-formed codes count as guesses.
    expect(wrongCount()).toBe(2);
    expect(await (await tap(code.toLowerCase())).json()).toEqual({ ok: true, again: false });
    expect(wrongCount()).toBe(2);
  });

  test("wrong codes from one address stop that address only, and never the mail's link", async () => {
    const { code, token } = await both();
    for (let index = 0; index < 20; index++) expect((await tap("22222222")).status).toBe(404);
    expect((await tap(code)).status).toBe(429);
    expect(await (await press(token, { "cf-connecting-ip": "198.51.100.1" })).json()).toEqual({ ok: true, again: false });
  });

  test("wrong codes spread over many addresses share one budget, which the mail's link does not use", async () => {
    const mailOnly = await both("sign_out", "u2");
    const { code } = await both();
    for (let index = 0; index < WRONG_CODES_PER_WINDOW; index++) expect((await tap("22222222", `203.0.113.${index}`)).status).toBe(404);
    const refused = await tap("33333333", "192.0.2.200");
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get("retry-after"))).toBeGreaterThan(0);
    // A right code waits for the window too: the answer must not tell it apart from a guess.
    expect((await tap(code, "192.0.2.201")).status).toBe(429);
    expect(sessions("u1")).toBe(3);
    expect(await (await press(mailOnly.token, { "cf-connecting-ip": "192.0.2.202" })).json()).toEqual({ ok: true, again: false });

    // The next window: the right code works and gives back its place.
    sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key = 'sign-out-code:wrong'").run();
    expect(await (await tap(code, "192.0.2.201")).json()).toEqual({ ok: true, again: false });
    expect(wrongCount()).toBe(0);
  });

  test("a short link that cannot be stored leaves the mail's", async () => {
    sqlite.exec("DROP INDEX sign_out_links_short_idx");
    sqlite.exec("ALTER TABLE sign_out_links DROP COLUMN short_digest");
    const links = await createSignOutLinks(env, "u1", undefined, "password");
    expect(links?.text).toBeNull();
    expect(links?.mail).toMatch(/\/sign-out#/);
  });
});
