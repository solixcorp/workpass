/**
 * Where a sign-in may come from: named places (a centre and a radius) and a
 * policy that says how a sign-in is checked against them.
 *
 * Two signals exist and they differ in what they can be trusted for:
 * - the network position the Cloudflare edge derives from the client address:
 *   the visitor cannot set it, but it is coarse (a city, often tens of
 *   kilometres) and a VPN moves it;
 * - the position the browser reports after the person allows it: precise, but
 *   it comes from the person's own device and can be faked.
 * The policy is a way to reduce risk, not proof of where someone is.
 *
 * The browser signal is therefore only additive. A browser proof counts when
 * the edge position does not contradict it: the network position must lie
 * within BROWSER_CORROBORATION_KM of the claimed place (roughly the same
 * country or region), both when the proof is minted and when it is used, and
 * an edge that reports no position at all (anonymizing networks) never
 * corroborates. A proof is also bound to the client address that minted it
 * and, when minted inside a signed-in session, to that account, so it cannot
 * be minted elsewhere and replayed.
 *
 * What remains: within that radius the coordinates are still self-asserted.
 * Someone whose network already places them in the right region can claim to
 * be inside a place without being there; the policy narrows the lie to the
 * region the edge sees, it does not remove it. Local Wrangler can simulate
 * `cf` data. A missing `cf` object is tolerated on a loopback auth origin.
 */

import type { Env } from "../env";
import { edgeCoordinate, haversineKm } from "./geo";
import { edgeClientIp, isLoopbackAuthOrigin, matchCorporateNetwork, matchCorporatePlaces, parseAsnNumber } from "./cidr";
import { digestVisitorId, fingerprintMode, verifyFingerprintEvent } from "./fingerprint";
import { proofClientIp } from "./location-envelope";

export { proofClientIp };

export type LocationMode = "off" | "observe" | "enforce";
export type LocationSignal = "network" | "browser" | "network_or_browser";

export interface LocationPolicy {
  mode: LocationMode;
  signal: LocationSignal;
  /** Allowance added to a place's radius for the network position, which is coarse. */
  networkMarginKm: number;
  /** A browser position less precise than this is not accepted. */
  maxAccuracyM: number;
  corroborationKm: number;
  exemptGroups: string[];
}

export const DEFAULT_LOCATION_POLICY: LocationPolicy = {
  mode: "off",
  signal: "network_or_browser",
  networkMarginKm: 30,
  maxAccuracyM: 1000,
  corroborationKm: 40,
  exemptGroups: [],
};

export interface Place {
  id: string;
  name: string;
  latitude: number;
  longitude: number;
  radiusM: number;
  enabled: boolean;
  allowedCidrs: string[];
  allowedAsns: number[];
}

export const PROOF_COOKIE = "wp_location";
export const PROOF_TTL_SECONDS = 15 * 60;
/** How far the edge network position may lie from a place a browser claims to be in. */
export const BROWSER_CORROBORATION_KM = 40;
/** Proof attempts (every attempt, accepted or not) per client address and per account. */
export const PROOF_ATTEMPT_LIMIT = 30;
export const PROOF_ATTEMPT_WINDOW_MS = 10 * 60_000;

const MODES = new Set(["off", "observe", "enforce"]);
const SIGNALS = new Set(["network", "browser", "network_or_browser"]);

export async function loadLocationPolicy(env: Env, strict = false): Promise<LocationPolicy> {
  try {
    let row: { mode: string; signal: string; networkMarginKm: number; maxAccuracyM: number; corroborationKm?: number; exemptGroups: string } | null;
    try {
      row = await env.DB.prepare(
        "SELECT mode, signal, network_margin_km AS networkMarginKm, max_accuracy_m AS maxAccuracyM, corroboration_km AS corroborationKm, exempt_groups AS exemptGroups FROM location_policy WHERE id = 1",
      ).first();
    } catch {
      row = await env.DB.prepare(
        "SELECT mode, signal, network_margin_km AS networkMarginKm, max_accuracy_m AS maxAccuracyM, exempt_groups AS exemptGroups FROM location_policy WHERE id = 1",
      ).first();
    }
    if (!row || !MODES.has(row.mode) || !SIGNALS.has(row.signal)) return DEFAULT_LOCATION_POLICY;
    let exempt: string[] = [];
    try {
      const parsed: unknown = JSON.parse(row.exemptGroups);
      if (Array.isArray(parsed)) exempt = parsed.filter((id): id is string => typeof id === "string");
    } catch { /* unreadable: no exemptions */ }
    const rawCorroborationKm = Number(row.corroborationKm ?? BROWSER_CORROBORATION_KM);
    const corroborationKm = Number.isFinite(rawCorroborationKm) && rawCorroborationKm >= 1 && rawCorroborationKm <= 500 ? rawCorroborationKm : BROWSER_CORROBORATION_KM;
    return { mode: row.mode as LocationMode, signal: row.signal as LocationSignal, networkMarginKm: row.networkMarginKm, maxAccuracyM: row.maxAccuracyM, corroborationKm, exemptGroups: exempt };
  } catch {
    if (strict) throw new Error("Location policy unavailable");
    // Not migrated yet: the policy is off.
    return DEFAULT_LOCATION_POLICY;
  }
}

export async function saveLocationPolicy(env: Env, policy: LocationPolicy, adminId: string): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO location_policy (id, mode, signal, network_margin_km, max_accuracy_m, corroboration_km, exempt_groups, updated_by, updated_at)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET mode = excluded.mode, signal = excluded.signal, network_margin_km = excluded.network_margin_km,
         max_accuracy_m = excluded.max_accuracy_m, corroboration_km = excluded.corroboration_km, exempt_groups = excluded.exempt_groups, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
    ).bind(policy.mode, policy.signal, policy.networkMarginKm, policy.maxAccuracyM, policy.corroborationKm ?? 40, JSON.stringify(policy.exemptGroups), adminId, new Date().toISOString()).run();
  } catch {
    await env.DB.prepare(
      `INSERT INTO location_policy (id, mode, signal, network_margin_km, max_accuracy_m, exempt_groups, updated_by, updated_at)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET mode = excluded.mode, signal = excluded.signal, network_margin_km = excluded.network_margin_km,
         max_accuracy_m = excluded.max_accuracy_m, exempt_groups = excluded.exempt_groups, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
    ).bind(policy.mode, policy.signal, policy.networkMarginKm, policy.maxAccuracyM, JSON.stringify(policy.exemptGroups), adminId, new Date().toISOString()).run();
  }
}

export async function listPlaces(env: Env, onlyEnabled = false, strict = false): Promise<Place[]> {
  try {
    let rows: { results: Array<{ id: string; name: string; latitude: number; longitude: number; radiusM: number; enabled: number; allowedCidrs?: string | null; allowedAsns?: string | null }> };
    try {
      rows = await env.DB.prepare(
        `SELECT id, name, latitude, longitude, radius_m AS radiusM, enabled, allowed_cidrs AS allowedCidrs, allowed_asns AS allowedAsns FROM location_places ${onlyEnabled ? "WHERE enabled = 1" : ""} ORDER BY name ASC LIMIT 200`,
      ).all();
    } catch {
      rows = await env.DB.prepare(
        `SELECT id, name, latitude, longitude, radius_m AS radiusM, enabled FROM location_places ${onlyEnabled ? "WHERE enabled = 1" : ""} ORDER BY name ASC LIMIT 200`,
      ).all();
    }
    return rows.results.map((row) => ({ ...row, enabled: row.enabled === 1, allowedCidrs: parseJsonArray(row.allowedCidrs, "string") as string[], allowedAsns: parseJsonArray(row.allowedAsns, "number") as number[] }));
  } catch {
    if (strict) throw new Error("Location places unavailable");
    return [];
  }
}

function parseJsonArray(raw: unknown, kind: "string" | "number"): Array<string | number> {
  if (typeof raw !== "string") return [];
  try {
    const value: unknown = JSON.parse(raw);
    if (!Array.isArray(value)) return [];
    return kind === "string"
      ? value.filter((item): item is string => typeof item === "string")
      : value.map(parseAsnNumber).filter((item): item is number => item !== null);
  } catch { return []; }
}

/** The position the edge derived for this request, when it provides one. */
export function networkPoint(request: Request): { latitude: number; longitude: number; country: string | null; city: string | null } | null {
  const cf = (request as unknown as { cf?: { latitude?: unknown; longitude?: unknown; country?: unknown; city?: unknown } }).cf;
  const latitude = edgeCoordinate(cf?.latitude, 90);
  const longitude = edgeCoordinate(cf?.longitude, 180);
  if (!cf || latitude === null || longitude === null) return null;
  return { latitude, longitude, country: typeof cf.country === "string" ? cf.country : null, city: typeof cf.city === "string" ? cf.city : null };
}

/**
 * Whether the edge's view of this request leaves room for a browser claim to
 * be inside `place`. See the file header for what this does and does not buy.
 */
export function networkCorroborates(request: Request, place: { latitude: number; longitude: number; radiusM: number }, options?: { authBaseUrl?: string; corroborationKm?: number }): boolean {
  const cf = (request as unknown as { cf?: unknown }).cf;
  if (cf === undefined || cf === null) return options?.authBaseUrl === undefined || isLoopbackAuthOrigin(options.authBaseUrl);
  const point = networkPoint(request);
  if (!point) return false;
  const distanceM = haversineKm({ ...point, source: "event" }, { latitude: place.latitude, longitude: place.longitude, source: "event" }) * 1000;
  return distanceM <= place.radiusM + (options?.corroborationKm ?? BROWSER_CORROBORATION_KM) * 1000;
}

export function nearestPlace(point: { latitude: number; longitude: number }, places: Place[]): { place: Place; distanceM: number } | null {
  let best: { place: Place; distanceM: number } | null = null;
  for (const place of places) {
    const distanceM = haversineKm({ ...point, source: "event" }, { latitude: place.latitude, longitude: place.longitude, source: "event" }) * 1000;
    if (!best || distanceM - place.radiusM < best.distanceM - best.place.radiusM) best = { place, distanceM };
  }
  return best;
}

export interface LocationVerdict {
  /** The sign-in may go on (always true unless the policy enforces and the check failed). */
  allowed: boolean;
  /** The check itself passed, whatever the mode. */
  pass: boolean;
  mode: LocationMode;
  method: "off" | "exempt" | "corporate" | "network" | "browser" | "none";
  /** The browser could still satisfy the check by sharing its position. */
  needsBrowser: boolean;
  reason: "ok" | "outside" | "no_signal" | "needs_browser" | "no_places";
  placeName: string | null;
  distanceM: number | null;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function proofTokenFromRequest(request: Request): string | null {
  const header = request.headers.get("cookie") ?? "";
  for (const part of header.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === PROOF_COOKIE) {
      const value = rest.join("=");
      return /^[A-Za-z0-9_-]{20,100}$/.test(value) ? value : null;
    }
  }
  return null;
}

/**
 * The registered place to name for this connection, for display only: a
 * company network (address range or ASN), else a position the browser proved.
 * The edge's own position is left out, being too coarse: a whole city would
 * read as being at the office.
 */
export async function currentPlaceName(env: Env, request: Request, userId: string): Promise<string | null> {
  const network = await matchCorporateNetwork(env, { request });
  if (network.matched) return network.placeName;
  const token = proofTokenFromRequest(request);
  const proof = token ? await validProof(env, token, request, userId) : null;
  return proof?.placeName ?? null;
}

async function validProof(
  env: Env,
  token: string,
  request: Request,
  userId: string | null,
  /** The places as they would be after a change that is not written yet. */
  candidates?: Place[],
): Promise<{ placeId: string; placeName: string; distanceM: number } | null> {
  const row = await env.DB.prepare(
    `SELECT p.distance_m AS distanceM, p.client_ip AS clientIp, p.user_id AS userId,
            l.name AS name, l.id AS placeId, l.latitude AS latitude, l.longitude AS longitude, l.radius_m AS radiusM
     FROM location_proofs p
     JOIN location_places l ON l.id = p.place_id AND l.enabled = 1
     WHERE p.token_hash = ? AND p.expires_at > ?`,
  ).bind(await sha256Hex(token), new Date().toISOString()).first<{
    distanceM: number; clientIp: string | null; userId: string | null;
    name: string; placeId: string; latitude: number; longitude: number; radiusM: number;
  }>().catch(() => null);
  if (!row) return null;
  if (candidates) {
    // The position itself was not kept, only how far it was from the centre,
    // so a place that moves or shrinks must still hold it at worst.
    const next = candidates.find((place) => place.id === row.placeId && place.enabled);
    if (!next) return null;
    const movedM = haversineKm({ ...row, source: "event" }, { ...next, source: "event" }) * 1000;
    if ((movedM > 0 || next.radiusM !== row.radiusM) && row.distanceM + movedM > next.radiusM) return null;
    Object.assign(row, { latitude: next.latitude, longitude: next.longitude, radiusM: next.radiusM, name: next.name });
  }
  // Bound to where and for whom it was minted, and still not contradicted by the edge.
  if (row.clientIp !== proofClientIp(request)) return null;
  if (row.userId && userId && row.userId !== userId) return null;
  if (await hasDisqualifyingLocationSignals(env, request, userId ?? row.userId, null, candidates)) return null;
  const policy = await loadLocationPolicy(env);
  if (!networkCorroborates(request, row, { authBaseUrl: env.AUTH_BASE_URL, corroborationKm: policy.corroborationKm })) return null;
  return { placeId: row.placeId, placeName: row.name, distanceM: row.distanceM };
}

const DISQUALIFYING_LOCATION_REASONS = new Set([
  "vpn_detected", "proxy_detected", "tampering_detected", "tor_network_detected",
  "ip_blocklisted", "bot_detected", "datacenter_ip_detected",
]);

export async function hasDisqualifyingLocationSignals(
  env: Env,
  request: Request,
  userId: string | null,
  fingerprintEventId?: string | null,
  candidates?: Place[],
): Promise<boolean> {
  if ((request as unknown as { cf?: { country?: unknown } }).cf?.country === "T1") return true;
  const corporate = candidates
    ? matchCorporatePlaces(candidates, { ip: edgeClientIp(request.headers), asns: [parseAsnNumber((request as unknown as { cf?: { asn?: unknown } }).cf?.asn)] })
    : await matchCorporateNetwork(env, { request });
  const isDisqualifyingReason = (reason: string) => DISQUALIFYING_LOCATION_REASONS.has(reason) &&
    (reason !== "datacenter_ip_detected" || !corporate.matched);

  if (fingerprintEventId && fingerprintMode(env) !== "disabled") {
    const verified = await verifyFingerprintEvent({ env, request, eventId: fingerprintEventId });
    const event = verified.event;
    // The service being unreachable says nothing about the person: that is as if no event had been sent.
    if (!event && verified.error !== "provider_unavailable") return true;
    if (event && (event.vpn || event.proxy || event.tampering || event.torNode || event.attackSource || event.emailSpam || event.bot === "bad" || (event.datacenterIp && !corporate.matched))) return true;
  }

  try {
    const rawIp = edgeClientIp(request.headers);
    const networkDigest = rawIp ? await digestVisitorId(env, `network:${rawIp}`) : null;
    if (userId || networkDigest) {
      const conditions: string[] = [];
      const bindings: string[] = [];
      if (userId) { conditions.push("user_id = ?"); bindings.push(userId); }
      if (networkDigest) { conditions.push("network_digest = ?"); bindings.push(networkDigest); }
      const row = await env.DB.prepare(
        `SELECT risk_reasons AS riskReasons FROM auth_device_observations WHERE occurred_at > ? AND (${conditions.join(" OR ")}) ORDER BY occurred_at DESC LIMIT 1`,
      ).bind(new Date(Date.now() - 15 * 60_000).toISOString(), ...bindings).first<{ riskReasons: string | null }>();
      if (row?.riskReasons) {
        const reasons: unknown = JSON.parse(row.riskReasons);
        if (Array.isArray(reasons) && reasons.some((reason) => typeof reason === "string" && isDisqualifyingReason(reason))) return true;
      }
    }
  } catch { /* isolated DBs may not have fingerprint observations */ }
  return false;
}

export function parsePlaceIds(value: string): string[] {
  try { const ids: unknown = JSON.parse(value); return Array.isArray(ids) ? ids.filter((id): id is string => typeof id === "string") : []; } catch { return []; }
}

async function exempt(env: Env, policy: LocationPolicy, userId: string): Promise<boolean> {
  if (policy.exemptGroups.length === 0) return false;
  const row = await env.DB.prepare(
    `SELECT 1 AS n FROM directory_group_members WHERE user_id = ? AND group_id IN (${policy.exemptGroups.map(() => "?").join(",")}) LIMIT 1`,
  ).bind(userId, ...policy.exemptGroups).first().catch(() => null);
  return row !== null;
}

/** A change to the places or to one app's rule, judged before it is written. `places` is the whole list after it. */
export interface LocationCandidate {
  places?: Place[];
  /** The rule of `subject`; null when it is taken away. */
  appRule?: { placeIds: string[]; mode: "observe" | "enforce" } | null;
}

/** Check a request against the policy. `policy`, `groupOverride` and `candidate` stand in for what is stored (to test a change before saving it). */
export async function evaluateLocation(
  env: Env,
  input: { request: Request; userId: string | null; policy?: LocationPolicy; subject?: string; groupOverride?: { groupId: string; placeIds: string[] }; candidate?: LocationCandidate },
): Promise<LocationVerdict> {
  let policy = input.policy ?? await loadLocationPolicy(env);
  let scopedIds: string[] | null = null;
  const candidates = input.candidate?.places;
  // Deleting a place takes it out of the rules, and a rule left without places goes with it.
  const afterChange = (ids: string[]) => candidates ? ids.filter((id) => candidates.some((place) => place.id === id)) : ids;
  if (input.subject) {
    const row = input.candidate?.appRule !== undefined ? null
      : await env.DB.prepare("SELECT place_ids, mode FROM location_app_rules WHERE subject = ?").bind(input.subject).first<{ place_ids: string; mode: "observe" | "enforce" }>();
    const rule = row ? { placeIds: afterChange(parsePlaceIds(row.place_ids)), mode: row.mode } : input.candidate?.appRule;
    if (!rule || (candidates && rule.placeIds.length === 0)) return { allowed: true, pass: true, mode: "off", method: "off", needsBrowser: false, reason: "ok", placeName: null, distanceM: null };
    policy = { ...policy, mode: rule.mode };
    scopedIds = rule.placeIds;
  }
  const result = (pass: boolean, rest: Partial<LocationVerdict>): LocationVerdict => ({
    allowed: pass || policy.mode !== "enforce", pass, mode: policy.mode, method: "none", needsBrowser: false,
    reason: pass ? "ok" : "outside", placeName: null, distanceM: null, ...rest,
  });
  if (policy.mode === "off") return result(true, { method: "off" });
  if (input.userId && await exempt(env, policy, input.userId)) return result(true, { method: "exempt" });
  if (!input.subject && input.userId) {
    const rows = await env.DB.prepare("SELECT r.group_id, r.place_ids FROM location_group_rules r JOIN directory_group_members m ON m.group_id = r.group_id WHERE m.user_id = ?").bind(input.userId).all<{ group_id: string; place_ids: string }>();
    const rules = rows.results.filter((row) => row.group_id !== input.groupOverride?.groupId).map((row) => afterChange(parsePlaceIds(row.place_ids))).filter((ids) => !candidates || ids.length > 0);
    if (input.groupOverride) {
      const member = await env.DB.prepare("SELECT 1 FROM directory_group_members WHERE group_id = ? AND user_id = ?").bind(input.groupOverride.groupId, input.userId).first();
      if (member && input.groupOverride.placeIds.length) rules.push(input.groupOverride.placeIds);
    }
    if (rules.length) scopedIds = [...new Set(rules.flat())];
  }
  const places = (candidates?.filter((place) => place.enabled) ?? await listPlaces(env, true, true)).filter((place) => scopedIds === null || scopedIds.includes(place.id));
  if (places.length === 0) return result(scopedIds === null, { reason: "no_places" });

  const cfCountry = (input.request as unknown as { cf?: { country?: unknown } }).cf?.country;
  const ip = edgeClientIp(input.request.headers);
  const cfAsn = parseAsnNumber((input.request as unknown as { cf?: { asn?: unknown } }).cf?.asn);
  if (cfCountry !== "T1") {
    const match = matchCorporatePlaces(places, { ip, asns: [cfAsn] });
    if (match.matched) return result(true, { method: "corporate", placeName: match.placeName, distanceM: 0 });
  }

  const point = policy.signal === "browser" ? null : networkPoint(input.request);
  let nearest: { place: Place; distanceM: number } | null = null;
  if (point) {
    nearest = nearestPlace(point, places);
    if (nearest && nearest.distanceM <= nearest.place.radiusM + policy.networkMarginKm * 1000) {
      return result(true, { method: "network", placeName: nearest.place.name, distanceM: Math.round(nearest.distanceM) });
    }
  }
  if (policy.signal !== "network") {
    const token = proofTokenFromRequest(input.request);
    const proof = token ? await validProof(env, token, input.request, input.userId, candidates) : null;
    if (proof && places.some((place) => place.id === proof.placeId)) return result(true, { method: "browser", placeName: proof.placeName, distanceM: proof.distanceM });
  }
  const needsBrowser = policy.signal !== "network";
  return result(false, {
    needsBrowser,
    reason: point ? "outside" : policy.signal === "network" ? "no_signal" : "needs_browser",
    placeName: nearest?.place.name ?? null,
    distanceM: nearest ? Math.round(nearest.distanceM) : null,
  });
}

/**
 * Check a position the browser reported against the places and, when it is
 * inside one that the edge position corroborates, remember that for a few
 * minutes under a random token that the caller sets as a cookie. The position
 * itself is not stored. Every refusal is the same `rejected`, so the endpoint
 * does not say whether a coordinate was outside, imprecise or contradicted;
 * the caller counts every attempt against a budget before calling this.
 */
export async function recordLocationProof(
  env: Env,
  input: { request: Request; latitude: number; longitude: number; accuracyM: number; userId: string | null; fingerprintEventId?: string | null },
): Promise<{ ok: true; token: string } | { ok: false; reason: "rejected" | "unavailable" }> {
  const policy = await loadLocationPolicy(env);
  if (policy.signal === "network") return { ok: false, reason: "unavailable" };
  const places = await listPlaces(env, true);
  if (input.accuracyM > policy.maxAccuracyM) return { ok: false, reason: "rejected" };
  const nearest = nearestPlace(input, places);
  if (!nearest || nearest.distanceM > nearest.place.radiusM) return { ok: false, reason: "rejected" };
  if (await hasDisqualifyingLocationSignals(env, input.request, input.userId, input.fingerprintEventId)) return { ok: false, reason: "rejected" };
  const corroborationPolicy = await loadLocationPolicy(env);
  if (!networkCorroborates(input.request, nearest.place, { authBaseUrl: env.AUTH_BASE_URL, corroborationKm: corroborationPolicy.corroborationKm })) return { ok: false, reason: "rejected" };
  const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO location_proofs (token_hash, place_id, distance_m, accuracy_m, client_ip, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind(
    await sha256Hex(token), nearest.place.id, Math.round(nearest.distanceM), Math.round(input.accuracyM),
    proofClientIp(input.request), input.userId, new Date(now).toISOString(), new Date(now + PROOF_TTL_SECONDS * 1000).toISOString(),
  ).run();
  return { ok: true, token };
}

export function proofCookie(env: Env, token: string): string {
  const secure = env.AUTH_BASE_URL.startsWith("https://") ? "; Secure" : "";
  return `${PROOF_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${PROOF_TTL_SECONDS}${secure}`;
}
