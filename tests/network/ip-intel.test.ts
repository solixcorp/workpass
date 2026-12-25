/**
 * The IP information for administrators (src/network/*): when the outside service is asked, what it is
 * sent, what is kept and who reads it. Every answer of ip.net.coffee comes from the recorded files in
 * tests/fixtures/ip-net-coffee; no request leaves the test.
 */

import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { cleanupIpIntel } from "../../src/network/ip-intel-store";
import { SOURCE_ORIGIN } from "../../src/network/ip-intel-source";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Activity-7d9Kpw9zL2";
const HOME = "1.2.3.162";
const CF = { colo: "ICN", country: "KR", region: "Gyeonggi-do", city: "Suwon-si", asn: 4766, tlsVersion: "TLSv1.3", httpProtocol: "HTTP/2", clientTcpRtt: 12, timezone: "Asia/Seoul" };

type Source = { calls: string[]; others: string[]; status: number | null; gate: Promise<void> | null; release: () => void; hold: () => void };
const realFetch = globalThis.fetch;
let source: Source;

/** ip.net.coffee from the recorded files; anything else is refused and noted. */
function fakeSource(): Source {
  const state: Source = { calls: [], others: [], status: null, gate: null, release: () => undefined, hold: () => undefined };
  state.hold = () => { state.gate = new Promise((resolve) => { state.release = resolve; }); };
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.origin !== SOURCE_ORIGIN) {
      state.others.push(url.origin);
      return new Response("{}", { status: 404 });
    }
    state.calls.push(`${url.pathname}${url.search}`);
    expect(init?.redirect).toBe("manual");
    if (state.gate) await state.gate;
    if (state.status !== null) return new Response("unavailable", { status: state.status });
    const [, , kind, subject] = url.pathname.split("/").filter(Boolean);
    const name = url.pathname.startsWith("/api/ip/lookup/") ? `lookup-${url.pathname.split("/").pop()}`
      : url.pathname.startsWith("/api/ping/") ? `ping-${url.searchParams.get("host")}`
        : `${kind}-${kind === "radar" || kind === "asncos" ? `AS${subject}` : subject}`;
    const file = Bun.file(new URL(`../fixtures/ip-net-coffee/${name!.replaceAll(":", "_")}.json`, import.meta.url));
    return (await file.exists()) ? new Response(await file.text(), { status: 200 }) : new Response("{}", { status: 404 });
  }) as typeof fetch;
  return state;
}

beforeEach(() => { source = fakeSource(); });
afterEach(() => { globalThis.fetch = realFetch; });

async function start(extra: Record<string, string> = {}) {
  const { db, sqlite } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "ip-intel-secret-0123456789abcdef-0123456789", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", NETWORK_IP_LOOKUP: "on",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    ...extra,
  } as unknown as Env;
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (work: Promise<unknown>) => { pending.push(work); }, passThroughOnException: () => {} } as unknown as ExecutionContext;
  /** Everything that runs after the responses so far. */
  const settle = async () => { while (pending.length) await Promise.allSettled(pending.splice(0)); };
  const jars = new Map<string, Map<string, string>>();
  async function call(who: string, path: string, options: { body?: unknown; method?: string; ip?: string; cf?: unknown; headers?: Record<string, string> } = {}) {
    const jar = jars.get(who) ?? new Map<string, string>();
    jars.set(who, jar);
    const headers: Record<string, string> = { ...options.headers };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (options.ip) headers["cf-connecting-ip"] = options.ip;
    const method = options.method ?? (options.body === undefined ? "GET" : "POST");
    if (method !== "GET") headers.Origin = ORIGIN;
    if (options.body !== undefined) headers["Content-Type"] = "application/json";
    const request = new Request(new URL(path, ORIGIN), { method, headers, redirect: "manual", body: options.body === undefined ? undefined : JSON.stringify(options.body) });
    if (options.cf) Object.defineProperty(request, "cf", { value: options.cf });
    const response = await mod.fetch(request, env, ctx);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!;
      const i = pair.indexOf("=");
      if (i > 0) { if (pair.slice(i + 1)) jar.set(pair.slice(0, i), pair.slice(i + 1)); else jar.delete(pair.slice(0, i)); }
    }
    return response;
  }
  expect((await call("admin", "/_internal/migrate", { body: {}, headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await call("admin", "/api/admin/bootstrap", { body: { email: "admin@ip.test", name: "Admin", username: "ipadmin", password: PASSWORD }, headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` } })).status).toBe(201);
  expect((await call("admin", "/api/auth/sign-in/username", { body: { username: "ipadmin", password: PASSWORD } })).status).toBe(200);
  await settle();
  const ids: Record<string, string> = {};
  async function person(name: string, role?: string) {
    const created = await call("admin", "/api/auth/admin/create-user", { body: { name, email: `${name}@ip.test`, password: PASSWORD } });
    expect(created.status).toBe(200);
    ids[name] = ((await created.json()) as { user: { id: string } }).user.id;
    if (role) expect((await call("admin", `/api/admin/admin-roles/${ids[name]}`, { method: "PUT", body: { roles: [role] } })).status).toBe(200);
    return ids[name]!;
  }
  const signIn = (name: string, ip?: string, password = PASSWORD) => call(name, "/api/auth/sign-in/email", { body: { email: `${name}@ip.test`, password }, ip, cf: CF });
  return { env, sqlite, call, settle, person, signIn, ids };
}

const count = (prefix: string) => source.calls.filter((call) => call.startsWith(prefix)).length;

describe("collection after a proven sign-in", () => {
  test("is behind the response, asks for the address, its network and the blocklists, and keeps a snapshot", async () => {
    const app = await start();
    const userId = await app.person("avery");
    source.hold();
    const response = await app.signIn("avery", HOME);
    // The sign-in answered while the service had not.
    expect(response.status).toBe(200);
    const body = await response.text();
    for (const word of ["ip.net.coffee", "KT", "Yongin", "trust", "residential"]) expect(body).not.toContain(word);
    source.release();
    await app.settle();
    expect(source.calls.sort()).toEqual(["/api/ip/lookup/1.2.3.162", "/api/ipv2/dnsbl/1.2.3.162", "/api/ipv2/radar/4766"]);
    const login = app.sqlite.query("SELECT id FROM login_history WHERE user_id = ?").get(userId) as { id: string };
    const kept = app.sqlite.query("SELECT ip, edge, snapshot, known_at FROM login_ip_snapshots WHERE login_id = ?").get(login.id) as { ip: string; edge: string; snapshot: string; known_at: string };
    expect(JSON.parse(kept.snapshot)).toEqual({
      type: "residential", provider: "KT", asn: 4766, asOrganization: "Korea Telecom", countryCode: "KR", region: "Gyeonggi-do", city: "Suwon-si",
      flags: { vpn: false, proxy: false, tor: false, datacenter: false, abuser: false, mobile: false }, trustScore: 100,
    });
    expect(JSON.parse(kept.edge)).toMatchObject({ colo: "ICN", tlsVersion: "TLSv1.3", httpProtocol: "HTTP/2", clientTcpRtt: 12, asn: 4766 });
    const stored = String((app.sqlite.query("SELECT group_concat(data) AS all_data FROM ip_intel_cache").get() as { all_data: string }).all_data);
    expect(stored).not.toContain("192.0.2.44");
    expect(stored).not.toContain("neighbour.example");
    // A second sign-in the same day asks nothing again, yet keeps its own snapshot.
    await app.signIn("avery", HOME);
    await app.settle();
    expect(source.calls).toHaveLength(3);
    expect((app.sqlite.query("SELECT COUNT(*) AS n FROM login_ip_snapshots WHERE snapshot IS NOT NULL").get() as { n: number }).n).toBe(2);
    // Nothing of it reaches the person.
    const own = await app.call("avery", "/api/me/activity", { ip: HOME });
    expect(own.status).toBe(200);
    for (const word of ["Yongin", "KIXS", "trustScore", "residential"]) expect(await own.clone().text()).not.toContain(word);
    for (const path of [`/api/admin/network/${HOME}`, `/api/admin/network/summaries?ip=${HOME}`, `/api/admin/users/${userId}/sign-ins/${login.id}`, `/api/admin/users/${userId}/sign-in-networks`]) {
      expect((await app.call("avery", path, { ip: HOME })).status).toBe(403);
    }
  });

  test("a wrong password, an internal address and a switched-off setting send nothing; a broken service changes nothing", async () => {
    const app = await start();
    await app.person("avery");
    expect((await app.signIn("avery", "8.8.8.8", "wrong-password-123")).status).not.toBe(200);
    expect((await app.signIn("avery", "10.0.0.5")).status).toBe(200);
    expect((await app.signIn("avery", "::1")).status).toBe(200);
    await app.settle();
    expect(source.calls).toEqual([]);
    expect((app.sqlite.query("SELECT COUNT(*) AS n FROM login_ip_snapshots WHERE edge IS NOT NULL AND snapshot IS NULL").get() as { n: number }).n).toBe(2);
    globalThis.fetch = (async () => { throw new TypeError("network down"); }) as unknown as typeof fetch;
    expect((await app.signIn("avery", HOME)).status).toBe(200);
    await app.settle();
    source = fakeSource();
    const off = await start({ NETWORK_IP_LOOKUP: "off" });
    await off.person("avery");
    expect((await off.signIn("avery", HOME)).status).toBe(200);
    await off.settle();
    expect(source.calls).toEqual([]);
  });
});

describe("the address page", () => {
  test("asks the heavier parts once on opening, the probe only on its button, and shows stale data with its age when the service is down", async () => {
    const app = await start();
    await app.person("avery");
    await app.signIn("avery", HOME);
    await app.settle();
    source.calls.length = 0;
    const page = await app.call("admin", `/api/admin/network/${HOME}`);
    expect(page.status).toBe(200);
    const first = await page.json() as { checking: string[]; sections: Record<string, { state: string }> };
    expect(first.checking.sort()).toEqual(["asncos", "bgp", "heat"]);
    await app.settle();
    // Opening it again, or polling while it fills in, does not ask again.
    for (let i = 0; i < 3; i += 1) {
      const again = await (await app.call("admin", `/api/admin/network/${HOME}`)).json() as { checking: string[]; sections: Record<string, { state: string; data: unknown }> };
      expect(again.checking).toEqual([]);
      expect(again.sections.heat!.state).toBe("fresh");
      expect(again.sections.ping!.state).toBe("missing");
    }
    await app.settle();
    expect(source.calls.sort()).toEqual(["/api/ipv2/asncos/4766", "/api/ipv2/bgp/1.2.3.162", "/api/ipv2/heat/1.2.3.162"]);
    // The hover summaries read our tables only.
    expect((await app.call("admin", `/api/admin/network/summaries?ip=${HOME}`)).status).toBe(200);
    await app.settle();
    expect(source.calls).toHaveLength(3);
    // The probe: only by its button, and a result of the last ten minutes is shown again.
    const ping = await app.call("admin", `/api/admin/network/${HOME}/ping`, { method: "POST" });
    expect(ping.status).toBe(200);
    expect(((await ping.json()) as { sections: { ping: { data: { results: Record<string, number> } } } }).sections.ping.data.results.n01).toBe(32);
    expect((await app.call("admin", `/api/admin/network/${HOME}/ping`, { method: "POST" })).status).toBe(200);
    expect(count("/api/ping/global")).toBe(1);
    // The blocklists as they mean: PBL is a policy list, rcode2 could not be checked.
    const report = await (await app.call("admin", `/api/admin/network/${HOME}`)).json() as { sections: { dnsbl: { data: { counts: Record<string, number> } } }; signIns: { total: number; people: number } };
    expect(report.sections.dnsbl.data.counts).toMatchObject({ listed: 0, policy: 1, unchecked: 2 });
    expect(report.signIns).toMatchObject({ total: 1, people: 1 });

    // The service goes down: a manual refresh shows what was known, with its age, and leaves the service alone for a while.
    app.sqlite.query("UPDATE ip_intel_cache SET fetched_at = ? WHERE kind = 'lookup'").run(new Date(Date.now() - 3 * 86_400_000).toISOString());
    source.status = 503;
    source.calls.length = 0;
    const refreshed = await app.call("admin", `/api/admin/network/${HOME}/refresh`, { method: "POST" });
    expect(refreshed.status).toBe(200);
    const down = await refreshed.json() as { pausedUntil: string | null; sections: { lookup: { state: string; failure: string; fetchedAt: string; data: { companyName: string } } } };
    expect(down.sections.lookup).toMatchObject({ state: "stale", failure: "server_error", data: { companyName: "KT" } });
    expect(down.pausedUntil).not.toBeNull();
    expect(source.calls).toEqual(["/api/ip/lookup/1.2.3.162"]);
    app.sqlite.query("UPDATE ip_intel_cache SET fetched_at = ? WHERE kind = 'heat'").run(new Date(Date.now() - 86_400_000).toISOString());
    const paused = await (await app.call("admin", `/api/admin/network/${HOME}`)).json() as { checking: string[] };
    expect(paused.checking).toEqual([]);
    await app.settle();
    expect(source.calls).toHaveLength(1);
    // By hand again within the minute: refused, and audited either way.
    expect((await app.call("admin", `/api/admin/network/${HOME}/refresh`, { method: "POST" })).status).toBe(429);
    const audited = app.sqlite.query("SELECT event_type, outcome FROM audit_events WHERE event_type LIKE 'admin.network.%' ORDER BY occurred_at").all() as Array<{ event_type: string; outcome: string }>;
    expect(audited.map((row) => `${row.event_type}:${row.outcome}`)).toEqual(expect.arrayContaining(["admin.network.ping:success", "admin.network.refresh:success", "admin.network.refresh:failure"]));
  });

  test("two openings at once ask once, a used-up budget asks nothing, and 429 backs off", async () => {
    const app = await start();
    await app.person("avery");
    await app.call("admin", "/api/admin/settings/network.ip_lookup", { method: "PUT", body: { value: "off" } });
    await app.signIn("avery", HOME);
    await app.settle();
    expect(source.calls).toEqual([]);
    // Off: the page still opens with what is stored, and nothing is asked.
    const off = await (await app.call("admin", `/api/admin/network/${HOME}`)).json() as { lookupOn: boolean; checking: string[] };
    expect(off).toMatchObject({ lookupOn: false, checking: [] });
    expect((await app.call("admin", `/api/admin/network/${HOME}/refresh`, { method: "POST" })).status).toBe(409);
    await app.call("admin", "/api/admin/settings/network.ip_lookup", { method: "DELETE" });

    source.hold();
    const [a, b] = await Promise.all([app.call("admin", `/api/admin/network/${HOME}`), app.call("admin", `/api/admin/network/${HOME}`)]);
    expect([a.status, b.status]).toEqual([200, 200]);
    source.release();
    await app.settle();
    for (const path of ["/api/ip/lookup/", "/api/ipv2/dnsbl/", "/api/ipv2/heat/", "/api/ipv2/bgp/"]) expect([path, count(path)]).toEqual([path, 1]);

    // The day's budget is used up: nothing is sent and the reason is kept.
    app.sqlite.query("UPDATE ip_intel_cache SET fetched_at = ?, failure = NULL, checked_at = NULL").run(new Date(Date.now() - 30 * 86_400_000).toISOString());
    const dayEnd = Math.ceil((Math.floor(Date.now() / 86_400_000) + 1) * 86_400_000 / 60_000);
    app.sqlite.query("INSERT OR REPLACE INTO fingerprint_lookup_limits (budget_key, window_start, request_count) VALUES ('ip_intel:day', ?, 1500)").run(dayEnd);
    source.calls.length = 0;
    await app.call("admin", `/api/admin/network/${HOME}`);
    await app.settle();
    expect(source.calls).toEqual([]);
    expect((app.sqlite.query("SELECT failure FROM ip_intel_cache WHERE kind = 'lookup'").get() as { failure: string }).failure).toBe("budget");

    app.sqlite.query("DELETE FROM fingerprint_lookup_limits WHERE budget_key = 'ip_intel:day'").run();
    app.sqlite.query("UPDATE ip_intel_cache SET failure = NULL, checked_at = NULL").run();
    source.status = 429;
    await app.call("admin", `/api/admin/network/${HOME}`);
    await app.settle();
    const backoff = app.sqlite.query("SELECT failures, until, reason FROM ip_intel_backoff").get() as { failures: number; until: string; reason: string };
    expect(backoff).toMatchObject({ failures: 1, reason: "rate_limited" });
    expect(Date.parse(backoff.until)).toBeGreaterThan(Date.now() + 30_000);
    const asked = source.calls.length;
    app.sqlite.query("UPDATE ip_intel_cache SET failure = NULL, checked_at = NULL").run();
    await app.call("admin", `/api/admin/network/${HOME}`);
    await app.settle();
    expect(source.calls.length).toBe(asked);
  });
});

describe("who may read and ask", () => {
  test("the roles that read sign-in history read addresses; only those that help people may ask again; stable codes", async () => {
    const app = await start();
    const avery = await app.person("avery");
    for (const [name, role] of [["auditor", "auditor"], ["helpdesk", "helpdesk"], ["appadmin", "app_admin"]] as const) {
      await app.person(name, role);
      expect((await app.signIn(name)).status).toBe(200);
    }
    await app.signIn("avery", HOME);
    await app.signIn("avery", "8.8.8.8");
    await app.settle();
    const login = (app.sqlite.query("SELECT id FROM login_history WHERE user_id = ? AND ip = ?").get(avery, HOME) as { id: string }).id;
    for (const who of ["admin", "auditor", "helpdesk"]) {
      expect([who, (await app.call(who, `/api/admin/network/${HOME}`)).status]).toEqual([who, 200]);
      expect([who, (await app.call(who, `/api/admin/users/${avery}/sign-ins/${login}`)).status]).toEqual([who, 200]);
    }
    expect((await app.call("appadmin", `/api/admin/network/${HOME}`)).status).toBe(403);
    expect((await app.call("nobody", `/api/admin/network/${HOME}`)).status).toBe(401);
    expect((await app.call("auditor", `/api/admin/network/${HOME}/refresh`, { method: "POST" })).status).toBe(403);
    expect((await app.call("auditor", `/api/admin/network/${HOME}/ping`, { method: "POST" })).status).toBe(403);
    expect((await app.call("helpdesk", "/api/admin/network/8.8.8.8/refresh", { method: "POST" })).status).toBe(200);
    const codes = async (path: string) => {
      const response = await app.call("admin", path);
      return [response.status, ((await response.json()) as { code: string }).code];
    };
    expect(await codes("/api/admin/network/not-an-ip")).toEqual([400, "invalid_address"]);
    expect(await codes("/api/admin/network/10.0.0.5")).toEqual([400, "not_public_address"]);
    expect(await codes("/api/admin/network/9.9.9.9")).toEqual([404, "address_not_seen"]);
    expect(await codes(`/api/admin/users/${avery}/sign-ins/nope`)).toEqual([404, "sign_in_not_found"]);
    const view = await (await app.call("admin", `/api/admin/users/${avery}/sign-ins/${login}`)).json() as { edge: { colo: string }; snapshot: { data: { provider: string } }; address: string };
    expect(view).toMatchObject({ edge: { colo: "ICN" }, snapshot: { data: { provider: "KT" } }, address: HOME });
    const networks = await (await app.call("admin", `/api/admin/users/${avery}/sign-in-networks`)).json() as { networks: Record<string, { type: string }> };
    expect(networks.networks[login]).toMatchObject({ type: "residential" });
  });

  test("the hover summaries: same roles, at most 100, only addresses our records name, never the outside service", async () => {
    const app = await start();
    await app.person("avery");
    await app.person("auditor", "auditor");
    await app.person("appadmin", "app_admin");
    await app.signIn("auditor");
    await app.signIn("appadmin");
    await app.signIn("avery", HOME);
    await app.settle();
    source.calls.length = 0;
    const many = Array.from({ length: 101 }, (_, i) => `ip=8.8.${Math.floor(i / 250)}.${i % 250}`).join("&");
    expect((await app.call("admin", `/api/admin/network/summaries?${many}`)).status).toBe(400);
    const hundred = [HOME, ...Array.from({ length: 99 }, (_, i) => `8.8.4.${i}`)].map((ip) => `ip=${ip}`).join("&");
    const big = await (await app.call("admin", `/api/admin/network/summaries?${hundred}&ip=${HOME}`)).json() as { summaries: Record<string, unknown> };
    expect(Object.keys(big.summaries)).toEqual([HOME]);
    const response = await app.call("auditor", `/api/admin/network/summaries?ip=${HOME}&ip=10.0.0.1&ip=9.9.9.9&ip=::ffff:${HOME}`);
    expect(response.status).toBe(200);
    const { summaries } = await response.json() as { summaries: Record<string, { address: string; lookup: { provider: string; type: string }; signIns: number; people: number; blocklists: Record<string, number> }> };
    expect(Object.keys(summaries).sort()).toEqual([HOME, `::ffff:${HOME}`].sort());
    expect(summaries[HOME]).toMatchObject({ address: HOME, lookup: { provider: "KT", type: "residential" }, signIns: 1, people: 1, blocklists: { listed: 0, policy: 1 } });
    expect((await app.call("appadmin", `/api/admin/network/summaries?ip=${HOME}`)).status).toBe(403);
    expect((await app.call("avery", `/api/admin/network/summaries?ip=${HOME}`, { ip: HOME })).status).toBe(403);
    await app.settle();
    expect(source.calls).toEqual([]);
  });
});

describe("retention", () => {
  test("an address no sign-in names any more is forgotten, with its snapshots and a network no address belongs to", async () => {
    const app = await start();
    const avery = await app.person("avery");
    await app.signIn("avery", HOME);
    await app.settle();
    await app.call("admin", `/api/admin/network/${HOME}`);
    await app.settle();
    expect((app.sqlite.query("SELECT COUNT(*) AS n FROM ip_intel_cache").get() as { n: number }).n).toBe(6);
    await cleanupIpIntel(app.env);
    expect((app.sqlite.query("SELECT COUNT(*) AS n FROM ip_intel_cache").get() as { n: number }).n).toBe(6);
    app.sqlite.query("DELETE FROM login_history WHERE user_id = ?").run(avery);
    await cleanupIpIntel(app.env);
    expect(app.sqlite.query("SELECT subject, kind FROM ip_intel_cache").all()).toEqual([]);
    expect(app.sqlite.query("SELECT login_id FROM login_ip_snapshots").all()).toEqual([]);
  });
});
