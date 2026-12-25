/**
 * The device check once the month's Fingerprint allowance is used up
 * (src/security/device-check-usage.ts decides that, never the browser).
 *
 * The browser computes an id with the open-source FingerprintJS library and
 * sends it. It is the browser's own word and can be forged, so it only ever
 * answers "has this account completed a sign-in from this browser before?":
 * a new one is treated like a device not seen before (a second factor where
 * the account has one), a known one like an ordinary device. It has a digest
 * namespace of its own and is never mixed with Fingerprint's visitor digests:
 * it never marks or renews a trusted device, never stands for a verified
 * device or location proof, and never removes a reason found elsewhere.
 *
 * What is still known without Fingerprint stays in force: Tor and the network
 * from Cloudflare, travel between sign-ins from Cloudflare's position of the
 * request, the company network, and every other rule of the sign-in.
 */

import type { Env } from "../env";
import { edgeClientIp, matchCorporateNetwork } from "./cidr";
import { knownOpenBrowser } from "./device-check-history";
import { decideRiskAction, digestVisitorId, evaluateGeoIpHistory, geoIpHistoryPolicy, type FingerprintRisk } from "./fingerprint";
import { edgeCoordinate, resolveGeoPoint, type GeoPoint } from "./geo";

/** FingerprintJS's visitorId: 32 lowercase hexadecimal characters. */
const OPEN_ID = /^[0-9a-f]{32}$/;

/** The reasons for "no usable id": the same rule as a missing Fingerprint event. */
export const OPEN_ID_MISSING = "open_id_missing";
export const OPEN_ID_INVALID = "open_id_invalid";

export function readOpenId(value: unknown): { id: string } | { reason: typeof OPEN_ID_MISSING | typeof OPEN_ID_INVALID } {
  if (value === undefined || value === null || value === "") return { reason: OPEN_ID_MISSING };
  return typeof value === "string" && OPEN_ID.test(value) ? { id: value } : { reason: OPEN_ID_INVALID };
}

/** Its own namespace: never equal to a Fingerprint visitor digest. */
export function openIdDigest(env: Env, id: string): Promise<string> {
  return digestVisitorId(env, `open-source:${id}`);
}

export interface FallbackRisk extends FingerprintRisk {
  /** The account completed a sign-in with this id before. */
  known: boolean;
  openDigest: string;
}

type Located = Request & { cf?: Record<string, unknown> };

export async function evaluateFallbackRisk(input: {
  env: Env;
  userId: string;
  openDigest: string;
  request: Request;
  isPrivilegedUser?: boolean;
}): Promise<FallbackRisk> {
  const { env, userId, openDigest, request } = input;
  const cf = (request as Located).cf ?? {};
  const country = typeof cf.country === "string" ? cf.country.toUpperCase() : null;
  const reasons: string[] = [];
  if (country === "T1") reasons.push("tor_network_detected");
  const known = await knownOpenBrowser(env, userId, openDigest);
  if (!known) reasons.push("untrusted_device");

  const ip = edgeClientIp(request.headers);
  const networkDigest = ip ? await digestVisitorId(env, `network:${ip}`) : null;
  const policy = geoIpHistoryPolicy(env);
  const historyChecks = policy.checkHistoryDistance || policy.checkImpossibleTravel;
  // Earlier sign-ins of either kind: Fingerprint's observations and the fallback's own checks.
  const prior = await env.DB.prepare(
    `SELECT network_digest AS network, country_code AS country, latitude, longitude, occurred_at AS at FROM auth_device_observations WHERE user_id = ?
     UNION ALL
     SELECT network_digest, country_code, latitude, longitude, checked_at FROM device_check_signals WHERE user_id = ? AND source = 'open_source'
     ORDER BY at DESC LIMIT ?`,
  ).bind(userId, userId, historyChecks ? policy.historyLoginCount : 1)
    .all<{ network: string | null; country: string | null; latitude: number | null; longitude: number | null; at: string }>();
  const now = Date.now();
  const previous = prior.results[0];
  if (previous && networkDigest && previous.network && previous.network !== networkDigest) {
    const age = now - Date.parse(previous.at);
    if (age >= 0 && age <= 15 * 60 * 1000) reasons.push("rapid_network_change");
  }
  if (historyChecks) {
    const current = resolveGeoPoint({ latitude: edgeCoordinate(cf.latitude, 90), longitude: edgeCoordinate(cf.longitude, 180), countryCode: country });
    if (!current) {
      reasons.push("geo_position_unavailable");
    } else {
      const history = prior.results
        .map((row) => ({ point: resolveGeoPoint({ latitude: row.latitude, longitude: row.longitude, countryCode: row.country }), occurredAt: Date.parse(row.at) }))
        .filter((entry): entry is { point: GeoPoint; occurredAt: number } => entry.point !== null);
      reasons.push(...evaluateGeoIpHistory({ policy, current, history, now }).reasons);
    }
  }

  const onCompanyNetwork = country !== "T1" && (await matchCorporateNetwork(env, { request })).matched;
  const { action, networkTier } = decideRiskAction(env, reasons, onCompanyNetwork, input.isPrivilegedUser === true);
  return {
    action,
    reasons,
    // Never the open-source digest: whatever reads a visitor digest reads a verified one.
    visitorDigest: null,
    trustedDeviceId: null,
    countryCode: country,
    networkDigest,
    networkTier,
    trustedDeviceRevoked: false,
    known,
    openDigest,
  };
}
