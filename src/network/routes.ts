/**
 * The administrator's view of one address (/api/admin/network/:address) and of
 * one sign-in (/api/admin/users/:id/sign-ins/:loginId). The same roles that may
 * read a person's sign-in history read these (src/security/delegated-rbac.ts);
 * asking the outside service again by hand, or sending it the latency probe, is
 * for the roles that also help people sign in, rate-limited and audited.
 *
 * Nothing here reaches a person who is not an administrator, and nothing here is
 * read by a sign-in decision (src/network/ip-intel.ts).
 */

import { Hono, type Context } from "hono";
import { afterResponse } from "../audit/request-context";
import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { consumeBudgets } from "../security/rate-budget";
import { deviceLabel } from "../users/device-model";
import { addressSpellings, checkPublicAddress, type CheckedAddress } from "./ip-address";
import { judgeLists, type ListState } from "./dnsbl";
import { addressSections, gather, ipLookupEnabled, kindsToAsk, PAGE_KINDS, snapshotOf, type AddressSnapshot } from "./ip-intel";
import type { DnsblData, LookupData } from "./ip-intel-source";
import { backoffUntil, TTL_MS } from "./ip-intel-store";

type Address = Extract<CheckedAddress, { ok: true }>;
type Ctx = Context<{ Bindings: Env }>;

export const networkAdminRoutes = new Hono<{ Bindings: Env }>();

const HOUR = 60 * 60 * 1000;

const refuse = (context: Ctx, status: 400 | 404 | 409 | 429 | 503, code: string, error: string, headers?: Record<string, string>) =>
  context.json({ error, code }, status, { "Cache-Control": "no-store", ...headers });

function rawParam(context: Ctx): string {
  const raw = context.req.param("address") ?? "";
  try { return raw.includes("%") ? decodeURIComponent(raw) : raw; } catch { return ""; }
}

/** The address, if it is one we may look up and one our own records name. */
async function knownAddress(context: Ctx): Promise<{ address: Address; spellings: string[] } | Response> {
  const raw = rawParam(context);
  const checked = checkPublicAddress(raw);
  if (!checked.ok) {
    return checked.reason === "invalid"
      ? refuse(context, 400, "invalid_address", "IP 주소를 읽을 수 없어요.")
      : context.json({ error: "공인 IP 주소가 아니라서 조회하지 않아요.", code: "not_public_address", reason: checked.reason }, 400, { "Cache-Control": "no-store" });
  }
  const spellings = addressSpellings(raw, checked.address);
  const db = context.env.DB;
  const list = JSON.stringify(spellings);
  const seen = await db.prepare("SELECT 1 AS n FROM login_history WHERE ip IN (SELECT value FROM json_each(?)) LIMIT 1").bind(list).first().catch(() => null)
    ?? await db.prepare('SELECT 1 AS n FROM "session" WHERE "ipAddress" IN (SELECT value FROM json_each(?)) LIMIT 1').bind(list).first().catch(() => null)
    ?? await db.prepare("SELECT 1 AS n FROM audit_events WHERE client_ip IN (SELECT value FROM json_each(?)) LIMIT 1").bind(list).first().catch(() => null);
  // Only addresses that came to us: nobody can use this page to look up any address they like.
  if (!seen) return refuse(context, 404, "address_not_seen", "이 주소로 들어온 기록이 없어요.");
  return { address: checked, spellings };
}

interface SignInRow { id: string; userId: string; at: string; method: string | null; userAgent: string | null; deviceName: string | null; name: string | null; email: string | null }

/** Who in the company signed in from the address, from our own sign-in history: newest first. */
async function signInsFrom(env: Env, spellings: string[]) {
  const list = JSON.stringify(spellings);
  const rows = await env.DB.prepare(
    `SELECT l.id, l.user_id AS userId, l.occurred_at AS at, l.method, l.user_agent AS userAgent, l.device_name AS deviceName, u.name, u.email
     FROM login_history l LEFT JOIN "user" u ON u.id = l.user_id
     WHERE l.ip IN (SELECT value FROM json_each(?)) ORDER BY l.occurred_at DESC LIMIT 50`,
  ).bind(list).all<SignInRow>().then((result) => result.results).catch(() => [] as SignInRow[]);
  const totals = await env.DB.prepare(
    "SELECT COUNT(*) AS signIns, COUNT(DISTINCT user_id) AS people, MIN(occurred_at) AS firstAt FROM login_history WHERE ip IN (SELECT value FROM json_each(?))",
  ).bind(list).first<{ signIns: number; people: number; firstAt: string | null }>().catch(() => null);
  return {
    total: totals?.signIns ?? rows.length,
    people: totals?.people ?? new Set(rows.map((row) => row.userId)).size,
    firstAt: totals?.firstAt ?? null,
    recent: rows.map((row) => ({
      loginId: row.id, userId: row.userId, at: row.at, method: row.method, device: deviceLabel(row.userAgent, row.deviceName),
      name: row.name, email: row.email,
    })),
  };
}

/** What we knew of the address at each sign-in, one entry per stretch in which it stayed the same. */
async function knownOverTime(env: Env, spellings: string[]) {
  const rows = await env.DB.prepare(
    `SELECT snapshot, created_at AS at FROM login_ip_snapshots
     WHERE ip IN (SELECT value FROM json_each(?)) AND snapshot IS NOT NULL ORDER BY created_at ASC LIMIT 500`,
  ).bind(JSON.stringify(spellings)).all<{ snapshot: string; at: string }>().then((result) => result.results).catch(() => []);
  const stretches: Array<{ from: string; to: string; signIns: number; snapshot: AddressSnapshot }> = [];
  for (const row of rows) {
    let snapshot: AddressSnapshot;
    try { snapshot = JSON.parse(row.snapshot) as AddressSnapshot; } catch { continue; }
    const same = (a: AddressSnapshot, b: AddressSnapshot) => a.type === b.type && a.provider === b.provider && a.asn === b.asn
      && JSON.stringify(a.flags) === JSON.stringify(b.flags) && a.countryCode === b.countryCode && a.city === b.city;
    const last = stretches[stretches.length - 1];
    if (last && same(last.snapshot, snapshot)) {
      last.to = row.at;
      last.signIns += 1;
    } else {
      stretches.push({ from: row.at, to: row.at, signIns: 1, snapshot });
    }
  }
  return stretches.reverse().slice(0, 20);
}

async function report(env: Env, address: Address, spellings: string[], checking: string[]) {
  const now = Date.now();
  const [{ asn, sections }, signIns, known, paused] = await Promise.all([
    addressSections(env, address, now),
    signInsFrom(env, spellings),
    knownOverTime(env, spellings),
    backoffUntil(env, now).catch(() => null),
  ]);
  return {
    address: address.address,
    version: address.version,
    asn,
    lookupOn: ipLookupEnabled(env),
    // The service answered 429 or a server error: it is left alone until then.
    pausedUntil: paused === null ? null : new Date(paused).toISOString(),
    checking,
    sections,
    signIns,
    known,
  };
}

export const SUMMARY_LIMIT = 100;

/**
 * What is kept about up to 100 addresses at once, for the short card shown on hover. Reads only our own
 * tables and never asks the outside service; an address none of our records name is left out.
 */
networkAdminRoutes.get("/network/summaries", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const asked = [...new Set((context.req.queries("ip") ?? []).map((value) => value.trim()).filter(Boolean))];
  if (asked.length > SUMMARY_LIMIT) return refuse(context, 400, "too_many_addresses", `한 번에 ${SUMMARY_LIMIT}개까지 볼 수 있어요.`);
  const wanted = new Map<string, { version: 4 | 6; spellings: string[]; asked: string[] }>();
  for (const raw of asked) {
    const checked = checkPublicAddress(raw);
    if (!checked.ok) continue;
    const entry = wanted.get(checked.address) ?? { version: checked.version, spellings: [], asked: [] };
    entry.spellings = [...new Set([...entry.spellings, ...addressSpellings(raw, checked.address)])];
    entry.asked.push(raw);
    wanted.set(checked.address, entry);
  }
  const summaries: Record<string, unknown> = {};
  if (!wanted.size) return context.json({ summaries }, 200, { "Cache-Control": "no-store" });
  const db = context.env.DB;
  const spellingOf = new Map<string, string>();
  for (const [address, entry] of wanted) for (const spelling of entry.spellings) spellingOf.set(spelling, address);
  const all = JSON.stringify([...spellingOf.keys()]);
  const canonical = JSON.stringify([...wanted.keys()]);
  const [logins, sessions, audits, cached] = await Promise.all([
    db.prepare(
      `SELECT ip, COUNT(*) AS signIns, COUNT(DISTINCT user_id) AS people, MAX(occurred_at) AS lastAt
       FROM login_history WHERE ip IN (SELECT value FROM json_each(?)) GROUP BY ip`,
    ).bind(all).all<{ ip: string; signIns: number; people: number; lastAt: string }>().then((result) => result.results).catch(() => []),
    db.prepare('SELECT DISTINCT "ipAddress" AS ip FROM "session" WHERE "ipAddress" IN (SELECT value FROM json_each(?))')
      .bind(all).all<{ ip: string }>().then((result) => result.results).catch(() => []),
    db.prepare("SELECT DISTINCT client_ip AS ip FROM audit_events WHERE client_ip IN (SELECT value FROM json_each(?))")
      .bind(all).all<{ ip: string }>().then((result) => result.results).catch(() => []),
    db.prepare(
      `SELECT subject, kind, data, fetched_at AS fetchedAt FROM ip_intel_cache
       WHERE subject IN (SELECT value FROM json_each(?)) AND kind IN ('lookup', 'dnsbl') AND data IS NOT NULL`,
    ).bind(canonical).all<{ subject: string; kind: "lookup" | "dnsbl"; data: string; fetchedAt: string | null }>().then((result) => result.results).catch(() => []),
  ]);
  const seen = new Set<string>();
  const counts = new Map<string, { signIns: number; people: number; lastAt: string | null }>();
  for (const row of logins) {
    const address = spellingOf.get(row.ip);
    if (!address) continue;
    seen.add(address);
    const before = counts.get(address);
    // Two spellings of one address are counted together; people may then be counted twice, which is rare.
    counts.set(address, before
      ? { signIns: before.signIns + row.signIns, people: before.people + row.people, lastAt: [before.lastAt ?? "", row.lastAt].sort()[1] ?? null }
      : { signIns: row.signIns, people: row.people, lastAt: row.lastAt });
  }
  for (const row of [...sessions, ...audits]) {
    const address = spellingOf.get(row.ip);
    if (address) seen.add(address);
  }
  const now = Date.now();
  for (const [address, entry] of wanted) {
    if (!seen.has(address)) continue;
    const lookupRow = cached.find((row) => row.subject === address && row.kind === "lookup");
    const dnsblRow = cached.find((row) => row.subject === address && row.kind === "dnsbl");
    let lookup: (AddressSnapshot & { publicService: boolean | null }) | null = null;
    try {
      if (lookupRow) {
        const data = JSON.parse(lookupRow.data) as LookupData;
        lookup = { ...snapshotOf(data), publicService: data.flags.publicService };
      }
    } catch { lookup = null; }
    let blocklists: Record<ListState, number> | null = null;
    try {
      const data = dnsblRow ? JSON.parse(dnsblRow.data) as DnsblData : null;
      if (data?.supported) blocklists = judgeLists(data.results).counts;
    } catch { blocklists = null; }
    const summary = {
      address,
      version: entry.version,
      lookup,
      lookupAt: lookupRow?.fetchedAt ?? null,
      lookupFresh: lookupRow?.fetchedAt ? now - Date.parse(lookupRow.fetchedAt) < TTL_MS.lookup : false,
      blocklists,
      blocklistsAt: dnsblRow?.fetchedAt ?? null,
      ...(counts.get(address) ?? { signIns: 0, people: 0, lastAt: null }),
    };
    for (const raw of entry.asked) summaries[raw] = summary;
  }
  return context.json({ summaries }, 200, { "Cache-Control": "no-store" });
});

networkAdminRoutes.get("/network/:address", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const found = await knownAddress(context);
  if (found instanceof Response) return found;
  const env = context.env;
  const { ask, running } = await kindsToAsk(env, found.address, PAGE_KINDS).catch(() => ({ ask: [], running: [] }));
  const paused = await backoffUntil(env, Date.now()).catch(() => null);
  const asking = paused === null ? ask : [];
  // What is missing or old is asked for behind the response; the page looks again while `checking` is not empty.
  if (asking.length) void afterResponse(() => gather(env, found.address, asking)).catch(() => undefined);
  return context.json(await report(env, found.address, found.spellings, [...new Set([...asking, ...running])]), 200, { "Cache-Control": "no-store" });
});

networkAdminRoutes.post("/network/:address/refresh", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const found = await knownAddress(context);
  if (found instanceof Response) return found;
  const env = context.env;
  if (!ipLookupEnabled(env)) return refuse(context, 409, "lookup_off", "설정에서 IP 주소 정보 조회가 꺼져 있어요.");
  return auditStandaloneOperation(env, "admin.network.refresh", context.req.path, async () => {
    const audit = { actorUserId: admin.userId, eventContext: { address: found.address.address } };
    const limit = await consumeBudgets(env, [[`ip_intel:refresh:${admin.userId}`, 20, HOUR], [`ip_intel:refresh:${found.address.address}`, 1, 60_000]]);
    if (!limit) return { response: refuse(context, 503, "refresh_unavailable", "지금은 다시 확인할 수 없어요. 잠시 뒤에 해 보세요."), ...audit };
    if (!limit.allowed) {
      return { response: refuse(context, 429, "refresh_rate_limited", "방금 확인했어요. 잠시 뒤에 다시 해 보세요.", { "Retry-After": String(limit.retryAfter) }), ...audit };
    }
    await gather(env, found.address, PAGE_KINDS, { force: true });
    return { response: Response.json(await report(env, found.address, found.spellings, []), { headers: { "Cache-Control": "no-store" } }), ...audit };
  });
});

networkAdminRoutes.post("/network/:address/ping", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const found = await knownAddress(context);
  if (found instanceof Response) return found;
  const env = context.env;
  if (!ipLookupEnabled(env)) return refuse(context, 409, "lookup_off", "설정에서 IP 주소 정보 조회가 꺼져 있어요.");
  return auditStandaloneOperation(env, "admin.network.ping", context.req.path, async () => {
    const audit = { actorUserId: admin.userId, eventContext: { address: found.address.address } };
    const limit = await consumeBudgets(env, [[`ip_intel:ping:${admin.userId}`, 10, HOUR]]);
    if (!limit) return { response: refuse(context, 503, "ping_unavailable", "지금은 잴 수 없어요. 잠시 뒤에 해 보세요."), ...audit };
    if (!limit.allowed) {
      return { response: refuse(context, 429, "ping_rate_limited", "잠시 뒤에 다시 잴 수 있어요.", { "Retry-After": String(limit.retryAfter) }), ...audit };
    }
    // A result of the last ten minutes is shown again rather than probing the address again.
    await gather(env, found.address, ["ping"]);
    return { response: Response.json(await report(env, found.address, found.spellings, []), { headers: { "Cache-Control": "no-store" } }), ...audit };
  });
});

type LoginRow = {
  id: string; at: string; ip: string | null; userAgent: string | null; deviceName: string | null; country: string | null; region: string | null; city: string | null;
  method: string | null; asn: number | null; organization: string | null;
};

/** One sign-in: when, how, from where by our own Cloudflare data, and what was known of its address then. */
networkAdminRoutes.get("/users/:id/sign-ins/:loginId", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const db = context.env.DB;
  const userId = context.req.param("id");
  const loginId = context.req.param("loginId");
  const read = (network: string) => db.prepare(
    `SELECT id, occurred_at AS at, ip, user_agent AS userAgent, device_name AS deviceName, country, region, city, method, ${network}
     FROM login_history WHERE id = ? AND user_id = ?`,
  ).bind(loginId, userId).first<LoginRow>();
  const row = await read("asn, as_organization AS organization").catch((error: unknown) => {
    if (error instanceof Error && /no such column/i.test(error.message)) return read("NULL AS asn, NULL AS organization");
    throw error;
  });
  if (!row) return refuse(context, 404, "sign_in_not_found", "로그인 기록을 찾을 수 없어요.");
  const kept = await db.prepare("SELECT edge, snapshot, known_at AS knownAt FROM login_ip_snapshots WHERE login_id = ?")
    .bind(row.id).first<{ edge: string | null; snapshot: string | null; knownAt: string | null }>().catch(() => null);
  const reported = await db.prepare("SELECT 1 AS n FROM suspicious_reports WHERE login_id = ? AND user_id = ? LIMIT 1").bind(row.id, userId).first().catch(() => null);
  const parse = (value: string | null | undefined) => {
    if (!value) return null;
    try { return JSON.parse(value) as unknown; } catch { return null; }
  };
  const address = row.ip ? checkPublicAddress(row.ip) : null;
  return context.json({
    signIn: {
      id: row.id, at: row.at, method: row.method, device: deviceLabel(row.userAgent, row.deviceName),
      location: [row.city, row.region, row.country].filter(Boolean).join(", ") || null,
      ip: row.ip, asn: row.asn, organization: row.organization, reported: reported !== null,
    },
    edge: parse(kept?.edge),
    snapshot: kept?.snapshot ? { data: parse(kept.snapshot), knownAt: kept.knownAt } : null,
    address: address?.ok ? address.address : null,
  }, 200, { "Cache-Control": "no-store" });
});

/** The address summary of a person's recent sign-ins, by sign-in. */
networkAdminRoutes.get("/users/:id/sign-in-networks", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const rows = await context.env.DB.prepare(
    `SELECT s.login_id AS loginId, s.snapshot, s.known_at AS knownAt FROM login_ip_snapshots s
     JOIN login_history l ON l.id = s.login_id
     WHERE l.user_id = ? AND s.snapshot IS NOT NULL ORDER BY l.occurred_at DESC LIMIT 100`,
  ).bind(context.req.param("id")).all<{ loginId: string; snapshot: string; knownAt: string | null }>().then((result) => result.results).catch(() => []);
  const networks: Record<string, AddressSnapshot & { knownAt: string | null }> = {};
  for (const row of rows) {
    try { networks[row.loginId] = { ...(JSON.parse(row.snapshot) as AddressSnapshot), knownAt: row.knownAt }; } catch { /* skipped */ }
  }
  return context.json({ networks }, 200, { "Cache-Control": "no-store" });
});
