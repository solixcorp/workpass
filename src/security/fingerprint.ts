/**
 * Fingerprint v4 signals: bot/bot_info, suspect score, replay, tampering,
 * VPN, proxy, IP blocklist, incognito, developer tools, privacy settings,
 * virtual machine, simulator, rare/high-activity device, velocity and IP
 * information (ASN, datacenter and geolocation). Auxiliary confidence,
 * ML scores, methods and details are not used in risk decisions.
 * MITM attack and location spoofing are retired here in favor of network signals.
 */
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { edgeClientIp, matchCorporateNetwork, type NetworkTier } from "./cidr";
import { haversineKm, resolveGeoPoint, type GeoPoint } from "./geo";
import { revokeTrustedDevice } from "./trusted-device-store";

export type FingerprintMode = "disabled" | "enforce";

/** A three-step rating the provider gives some signals. */
export type SignalConfidence = "low" | "medium" | "high";

/** Counts for the last 5 minutes, hour and day; null where the provider gave none. */
export type VelocityCounts = { m5: number | null; h1: number | null; h24: number | null };

/**
 * One verified identification. A signal that is `undefined` was not provided:
 * absent, null, or (for a Smart Signal the Free plan does not include) in a
 * shape we do not know. It is never read as "no".
 */
export interface FingerprintEvent {
  eventId: string;
  visitorId: string;
  /** null: the provider sent no confidence score. The device is then not taken as known. */
  confidence: number | null;
  timestamp: number;
  bot?: "bad" | "good" | "not_detected";
  suspectScore?: number;
  replayed: boolean;
  tampering?: boolean;
  tamperingConfidence?: SignalConfidence;
  tamperingAnomalyScore?: number;
  antiDetectBrowser?: boolean;
  vpnConfidence?: SignalConfidence;
  vpnOriginTimezone?: string;
  vpnOriginCountry?: string;
  vpnOriginCountryConfidence?: SignalConfidence;
  vpnMethods?: Partial<Record<"timezone_mismatch" | "public_vpn" | "auxiliary_mobile" | "os_mismatch" | "relay" | "ml_prediction", boolean>>;
  proxyConfidence?: SignalConfidence;
  proxyType?: "residential" | "data_center" | "unknown";
  proxyProvider?: string;
  velocity?: Partial<Record<"events" | "ip_events" | "distinct_ip" | "distinct_country" | "distinct_linked_id" | "distinct_ip_by_linked_id" | "distinct_visitor_id_by_linked_id", VelocityCounts>>;
  visitorFound?: boolean;
  firstSeenAt?: number;
  lastSeenAt?: number;
  place?: { countryName?: string; region?: string; city?: string; timezone?: string; accuracyKm?: number };
  asnName?: string;
  browser?: { name?: string; version?: string; os?: string; osVersion?: string; device?: string };
  vpn?: boolean;
  proxy?: boolean;
  incognito?: boolean;
  developerTools?: boolean;
  privacySettings?: boolean;
  virtualMachine?: boolean;
  simulator?: boolean;
  rareDevice?: boolean;
  highActivityDevice?: boolean;
  torNode?: boolean;
  attackSource?: boolean;
  emailSpam?: boolean;
  datacenterIp?: boolean;
  asnV4?: string;
  asnV6?: string;
  countryCode: string | null;
  latitude: number | null;
  longitude: number | null;
  eventOrigin: string;
  networkAddress: string | null;
}

export interface VerifiedFingerprint {
  event: FingerprintEvent | null;
  error?: "missing_event" | "invalid_event" | "provider_unavailable" | "replayed_event";
}

export interface FingerprintRisk {
  action: "allow" | "step_up" | "deny";
  reasons: string[];
  visitorDigest: string | null;
  trustedDeviceId: string | null;
  countryCode: string | null;
  networkDigest: string | null;
  networkTier: NetworkTier;
  trustedDeviceRevoked: boolean;
}

const REGION_HOSTS: Record<NonNullable<Env["FINGERPRINT_REGION"]>, string> = {
  us: "api.fpjs.io",
  eu: "eu.api.fpjs.io",
  ap: "ap.api.fpjs.io",
};

/**
 * Device assessment is not a setting. It applies to every sign-in whenever the
 * provider's server key exists. The operator's FINGERPRINT_BREAK_GLASS switch
 * is the only way to turn it off, and a missing server key leaves nothing to
 * assess with.
 */
export function fingerprintMode(env: Env): FingerprintMode {
  if (env.FINGERPRINT_BREAK_GLASS === "true") return "disabled";
  return env.FINGERPRINT_SERVER_API_KEY?.trim() ? "enforce" : "disabled";
}

/**
 * Whether a device verdict may stop a sign-in. Off by default: the verdict, the
 * score and the reasons are still computed and recorded for every sign-in, but
 * nothing is refused or challenged because of them. Set
 * FINGERPRINT_BLOCK_SIGN_IN=true to bring the deny and step-up gates back.
 */
export function fingerprintBlocksSignIn(env: Env): boolean {
  return fingerprintMode(env) !== "disabled" &&
    env.FINGERPRINT_BLOCK_SIGN_IN === "true";
}

/**
 * A device the account has simply not used before. When these are the only
 * reasons for a step-up and the account has no second factor to answer with,
 * sign-in continues instead of locking the person out of every new device.
 * Any stronger reason still needs the factor.
 */
const NEW_DEVICE_REASONS = new Set(["untrusted_device"]);

export function isNewDeviceOnly(reasons: string[]): boolean {
  const meaningful = reasons.filter((reason) => reason !== "incognito_detected" && reason !== "developer_tools_detected");
  return meaningful.length > 0 && meaningful.every((reason) => NEW_DEVICE_REASONS.has(reason));
}

export function validateFingerprintConfig(env: Env): void {
  validateGeoIpHistoryPolicy(env);
  const mode = fingerprintMode(env);
  const region = env.FINGERPRINT_REGION ?? "us";
  if (!Object.hasOwn(REGION_HOSTS, region)) {
    throw new Error("FINGERPRINT_REGION must be us, eu, or ap");
  }
  if (mode === "disabled") return;

  const rawConfidence = env.FINGERPRINT_MIN_CONFIDENCE ?? "0.7";
  const confidence = rawConfidence.trim() ? Number(rawConfidence) : Number.NaN;
  if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
    throw new Error("FINGERPRINT_MIN_CONFIDENCE must be between 0 and 1");
  }
  if (env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD !== undefined && env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD !== "") {
    const threshold = env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD.trim()
      ? Number(env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD)
      : Number.NaN;
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
      throw new Error("FINGERPRINT_SUSPECT_SCORE_THRESHOLD must be between 0 and 100");
    }
  }
  const rawMaxAge = env.FINGERPRINT_MAX_EVENT_AGE_SECONDS ?? "120";
  const maxAge = rawMaxAge.trim() ? Number(rawMaxAge) : Number.NaN;
  if (!Number.isInteger(maxAge) || maxAge < 30 || maxAge > 600) {
    throw new Error("FINGERPRINT_MAX_EVENT_AGE_SECONDS must be between 30 and 600");
  }
  for (const origin of (env.FINGERPRINT_ALLOWED_ORIGINS ?? "").split(",").map((value) => value.trim()).filter(Boolean)) {
    const url = new URL(origin);
    if (
      url.origin !== origin.replace(/\/$/, "") ||
      (url.protocol !== "https:" &&
        !(url.protocol === "http:" &&
          (url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]"))) ||
      url.username !== "" ||
      url.password !== "" ||
      url.pathname !== "/" ||
      url.search ||
      url.hash
    ) {
      throw new Error("FINGERPRINT_ALLOWED_ORIGINS entries must be HTTPS origins");
    }
  }
}

/**
 * GeoIP history policy, mirroring authentik's GeoIP Policy distance settings
 * (docs.goauthentik.io/customize/policies/types/geoip/, introduced 2025.2).
 * The built-in impossible-travel allowance is authentik's hardcoded
 * MAX_DISTANCE_HOUR_KM = 1,000 km per hour, rounded DOWN to whole hours and
 * clamped to at least one hour; `impossibleToleranceKm` is added on top.
 */
export interface GeoIpHistoryPolicy {
  checkHistoryDistance: boolean;
  historyMaxDistanceKm: number;
  distanceToleranceKm: number;
  historyLoginCount: number;
  checkImpossibleTravel: boolean;
  impossibleToleranceKm: number;
}

/** authentik's built-in impossible-travel allowance (km per hour). */
export const IMPOSSIBLE_TRAVEL_KM_PER_HOUR = 1000;

function configNumber(env: Env, name: string, min: number, max: number, fallback: number): number {
  const raw = (env as unknown as Record<string, string | undefined>)[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function configBoolean(env: Env, name: string, fallback: boolean): boolean {
  const raw = (env as unknown as Record<string, string | undefined>)[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  if (raw === "true") return true;
  if (raw === "false") return false;
  throw new Error(`${name} must be "true" or "false"`);
}

export function geoIpHistoryPolicy(env: Env): GeoIpHistoryPolicy {
  // checkImpossibleTravel defaults ON: the detection is the point of the
  // feature and the pipeline itself is already gated behind the server API key (device assessment is on whenever it is set).
  // checkHistoryDistance defaults OFF (authentik's default) because its range
  // is deployment-specific and must be calibrated in observe mode first.
  return {
    checkHistoryDistance: configBoolean(env, "GEOIP_CHECK_HISTORY_DISTANCE", false),
    historyMaxDistanceKm: configNumber(env, "GEOIP_HISTORY_MAX_DISTANCE_KM", 10, 20_000, 100),
    distanceToleranceKm: configNumber(env, "GEOIP_DISTANCE_TOLERANCE_KM", 0, 10_000, 50),
    historyLoginCount: configNumber(env, "GEOIP_HISTORY_LOGIN_COUNT", 1, 50, 5),
    checkImpossibleTravel: configBoolean(env, "GEOIP_CHECK_IMPOSSIBLE_TRAVEL", true),
    impossibleToleranceKm: configNumber(env, "GEOIP_IMPOSSIBLE_TOLERANCE_KM", 0, 10_000, 100),
  };
}

/** Result of comparing a current login position against login history. */
export interface GeoIpHistoryFinding {
  reasons: string[];
  /** Distances evaluated against history, for observe-mode calibration. */
  distances: Array<{ distanceKm: number; elapsedHours: number }>;
}

/**
 * Compare a current position with the most recent historical observations,
 * authentik-style: the policy fails if ANY compared login exceeds the allowed
 * distance or the impossible-travel allowance. Returns the reason codes that
 * feed the shared risk policy.
 */
export function evaluateGeoIpHistory(input: {
  policy: GeoIpHistoryPolicy;
  current: GeoPoint;
  history: Array<{ point: GeoPoint; occurredAt: number }>;
  now: number;
}): GeoIpHistoryFinding {
  const reasons: string[] = [];
  const distances: GeoIpHistoryFinding["distances"] = [];
  for (const entry of input.history) {
    const distanceKm = haversineKm(input.current, entry.point);
    const elapsedHours = input.now > entry.occurredAt
      ? (input.now - entry.occurredAt) / 3_600_000
      : 0;
    distances.push({ distanceKm, elapsedHours });
    if (input.policy.checkHistoryDistance &&
        distanceKm >= input.policy.historyMaxDistanceKm + input.policy.distanceToleranceKm) {
      reasons.push("history_distance_exceeded");
      return { reasons, distances };
    }
    if (input.policy.checkImpossibleTravel) {
      // Round down to whole hours, clamped to at least one hour (authentik).
      const relHours = Math.max(Math.floor(elapsedHours), 1);
      if (distanceKm >= IMPOSSIBLE_TRAVEL_KM_PER_HOUR * relHours + input.policy.impossibleToleranceKm) {
        reasons.push("impossible_travel");
        return { reasons, distances };
      }
    }
  }
  return { reasons, distances };
}

function validateGeoIpHistoryPolicy(env: Env): void {
  geoIpHistoryPolicy(env);
}

export async function verifyFingerprintEvent(input: {
  env: Env;
  request: Request;
  eventId: string | null;
}): Promise<VerifiedFingerprint> {
  if (!input.eventId) return { event: null, error: "missing_event" };
  const mode = fingerprintMode(input.env);
  if (mode === "disabled") return { event: null, error: "invalid_event" };
  if (!input.env.FINGERPRINT_SERVER_API_KEY) {
    return { event: null, error: "provider_unavailable" };
  }
  if (input.eventId.length > 160 || /[\u0000-\u0020/\\?#]/.test(input.eventId)) {
    return { event: null, error: "invalid_event" };
  }

  const region = input.env.FINGERPRINT_REGION ?? "us";
  const host = REGION_HOSTS[region];
  if (!host) return { event: null, error: "invalid_event" };

  let response: Response;
  try {
    response = await fetch(
      `https://${host}/v4/events/${encodeURIComponent(input.eventId)}`,
      {
        headers: {
          Authorization: `Bearer ${input.env.FINGERPRINT_SERVER_API_KEY}`,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(3000),
      },
    );
  } catch {
    return { event: null, error: "provider_unavailable" };
  }
  if (!response.ok) {
    return {
      event: null,
      error: response.status >= 500 || response.status === 429
        ? "provider_unavailable"
        : "invalid_event",
    };
  }

  let raw: unknown;
  try {
    raw = await response.json();
  } catch {
    return { event: null, error: "invalid_event" };
  }
  // Fingerprint billed it whatever we make of it below. (Deferred import: the usage module reads the mode from here.)
  // A request the dashboard's filters dropped carries an event id and nothing else, and is not billed.
  if (plainObject(raw) && raw.event_id === input.eventId && plainObject(raw.identification) && typeof raw.identification.visitor_id === "string") {
    const at = typeof raw.timestamp === "number" ? raw.timestamp : Date.now();
    await import("./device-check-usage").then(({ countIdentification }) => countIdentification(input.env, input.eventId!, at));
  }
  const parsed = parseEvent(raw);
  if (!parsed || parsed.eventId !== input.eventId) {
    return { event: null, error: "invalid_event" };
  }

  const now = Date.now();
  const maxAge = Number(input.env.FINGERPRINT_MAX_EVENT_AGE_SECONDS ?? "120") * 1000;
  if (parsed.timestamp > now + 30_000 || now - parsed.timestamp > maxAge) {
    return { event: null, error: "invalid_event" };
  }

  const allowedOrigins = new Set([
    ...getAuthOrigins(input.env),
    ...(input.env.FINGERPRINT_ALLOWED_ORIGINS ?? "")
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean)
      .flatMap((origin) => {
        try {
          return [new URL(origin).origin];
        } catch {
          return [];
        }
      }),
  ]);
  if (!allowedOrigins.has(parsed.eventOrigin)) {
    return { event: null, error: "invalid_event" };
  }
  const requestOrigin = input.request.headers.get("origin");
  if (requestOrigin) {
    try {
      const normalizedRequestOrigin = new URL(requestOrigin).origin;
      if (
        !allowedOrigins.has(normalizedRequestOrigin) ||
        normalizedRequestOrigin !== parsed.eventOrigin
      ) {
        return { event: null, error: "invalid_event" };
      }
    } catch {
      return { event: null, error: "invalid_event" };
    }
  }

  if (parsed.replayed) return { event: null, error: "replayed_event" };
  return { event: parsed };
}

function getAuthOrigins(env: Env): string[] {
  try {
    return [new URL(env.AUTH_BASE_URL).origin];
  } catch {
    return [];
  }
}

export async function consumeFingerprintLookupBudget(input: {
  env: Env;
  request: Request;
  limit?: number;
}): Promise<boolean> {
  const clientAddress = edgeClientIp(input.request.headers) ?? "local";
  const budgetKey = await digestVisitorId(input.env, `fingerprint-lookup:${clientAddress}`);
  const window = Math.floor(Date.now() / 60_000);
  const result = await input.env.DB.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE
         WHEN fingerprint_lookup_limits.window_start = excluded.window_start
         THEN fingerprint_lookup_limits.request_count + 1
         ELSE 1
       END,
       window_start = excluded.window_start
     RETURNING request_count`,
  )
    .bind(budgetKey, window)
    .first<{ request_count: number }>();
  return (result?.request_count ?? Number.POSITIVE_INFINITY) <= (input.limit ?? 10);
}

export async function claimAndConsumeFingerprintEvent(input: {
  env: Env;
  eventId: string;
  userId?: string | null;
  context: string;
}): Promise<boolean> {
  const now = new Date();
  const claimedAt = now.toISOString();
  const claimToken = crypto.randomUUID();
  const results = await input.env.DB.batch([
    input.env.DB.prepare(
      "DELETE FROM fingerprint_event_claims WHERE expires_at < ?",
    ).bind(claimedAt),
    input.env.DB.prepare(
      `INSERT OR IGNORE INTO fingerprint_event_claims
        (event_id, user_id, context, claimed_at, expires_at, consumed_at, claim_token)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      input.eventId,
      input.userId ?? null,
      input.context,
      claimedAt,
      new Date(now.getTime() + 24 * 60 * 60 * 1000).toISOString(),
      claimedAt,
      claimToken,
    ),
  ]);
  return results[1]?.meta.changes === 1;
}

export async function digestVisitorId(env: Env, visitorId: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(visitorId)),
  );
  return Array.from(signature, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Recorded for administrators but never a reason to challenge or block:
 * browsers opened in private mode and people with developer tools open are
 * ordinary. Everything else keeps its existing weight.
 */
export const INFORMATIONAL_REASONS: ReadonlySet<string> = new Set(["incognito_detected", "developer_tools_detected"]);

/**
 * On a registered company network by both accounts: the address the device check
 * saw and the one this request came from. Either alone could be somewhere else.
 * What the edge knows of the request speaks for the event only where the event
 * names no other address.
 */
async function cameFromCompanyNetwork({ env, event, request }: { env: Env; event: FingerprintEvent; request?: Request | null }): Promise<boolean> {
  const own = edgeClientIp(request?.headers);
  const elsewhere = event.networkAddress != null && event.networkAddress !== own;
  const seen = await matchCorporateNetwork(env, {
    ip: event.networkAddress ?? own, asns: [event.asnV4, event.asnV6], request: elsewhere ? null : request,
  });
  return seen.matched && (!request || (await matchCorporateNetwork(env, { request })).matched);
}

const HARD_SIGNALS: ReadonlySet<string> = new Set([
  "bot_detected",
  "tor_network_detected",
  "ip_blocklisted",
  "datacenter_ip_detected",
  "tampering_detected",
  "impossible_travel",
]);

/** From the reasons to the verdict, the same for a Fingerprint event and for the open-source fallback. */
export function decideRiskAction(env: Env, reasons: string[], onCompanyNetwork: boolean, isPrivilegedUser: boolean): { action: FingerprintRisk["action"]; networkTier: NetworkTier } {
  if (reasons.some((reason) => HARD_SIGNALS.has(reason))) return { action: "deny", networkTier: "tier3_hostile" };
  if (reasons.some((reason) => reason !== "untrusted_device" && !INFORMATIONAL_REASONS.has(reason))) {
    return { action: "step_up", networkTier: "tier2_degraded" };
  }
  const networkTier: NetworkTier = onCompanyNetwork ? "tier0_corporate" : "tier1_clean";
  const exempt = onCompanyNetwork && !isPrivilegedUser && env.MFA_EXEMPT_CORPORATE_NETWORK !== "off";
  return { action: !exempt && reasons.includes("untrusted_device") ? "step_up" : "allow", networkTier };
}

export async function evaluateFingerprintRisk(input: {
  env: Env;
  userId: string;
  event: FingerprintEvent;
  request?: Request | null;
  isPrivilegedUser?: boolean;
}): Promise<FingerprintRisk> {
  const visitorDigest = await digestVisitorId(input.env, input.event.visitorId);
  const now = new Date();
  const minimumConfidence = Number(input.env.FINGERPRINT_MIN_CONFIDENCE ?? "0.7");
  const reasons: string[] = [];

  const onCompanyNetwork = !input.event.torNode && input.event.countryCode !== "T1" && await cameFromCompanyNetwork(input);

  if (input.event.bot === "bad") reasons.push("bot_detected");
  if (input.event.tampering) reasons.push("tampering_detected");
  const signals = [
    [input.event.torNode, "tor_network_detected"],
    [input.event.attackSource === true || input.event.emailSpam === true, "ip_blocklisted"],
    [input.event.virtualMachine, "virtual_machine_detected"],
    [input.event.developerTools, "developer_tools_detected"],
    [input.event.vpn, "vpn_detected"],
    [input.event.proxy, "proxy_detected"],
    [input.event.incognito, "incognito_detected"],
    [input.event.privacySettings, "privacy_settings_detected"],
    [input.event.rareDevice, "rare_device_detected"],
    [input.event.highActivityDevice, "high_activity_device_detected"],
    [input.event.simulator, "simulator_detected"],
    [input.event.datacenterIp === true && !onCompanyNetwork, "datacenter_ip_detected"],
  ] as const;
  for (const [detected, reason] of signals) if (detected === true) reasons.push(reason);
  const suspectThreshold = input.env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD
    ? Number(input.env.FINGERPRINT_SUSPECT_SCORE_THRESHOLD)
    : null;
  if (
    suspectThreshold !== null &&
    input.event.suspectScore !== undefined &&
    input.event.suspectScore >= suspectThreshold
  ) {
    reasons.push("suspect_score_threshold");
  }

  const trustedDevice = await input.env.DB.prepare(
    `SELECT id, mfa_verified FROM trusted_devices
     WHERE user_id = ? AND visitor_digest = ? AND revoked_at IS NULL AND expires_at > ?
     LIMIT 1`,
  )
    .bind(input.userId, visitorDigest, now.toISOString())
    .first<{ id: string; mfa_verified: number }>();

  if (input.event.confidence !== null && input.event.confidence < minimumConfidence) {
    reasons.push("low_identification_confidence");
  } else if (!trustedDevice?.mfa_verified || input.event.confidence === null) {
    // Without a score the provider does not say it is this device: like one not seen before.
    reasons.push("untrusted_device");
  }

  const policy = geoIpHistoryPolicy(input.env);
  const historyChecksEnabled = policy.checkHistoryDistance || policy.checkImpossibleTravel;
  // Rapid-change signals only need the most recent observation; the GeoIP
  // history checks compare the configured number of prior logins.
  const priorRows = await input.env.DB.prepare(
    `SELECT visitor_digest, network_digest, country_code, latitude, longitude, geo_source, occurred_at
     FROM auth_device_observations
     WHERE user_id = ?
     ORDER BY occurred_at DESC LIMIT ?`,
  )
    .bind(input.userId, historyChecksEnabled ? policy.historyLoginCount : 1)
    .all<{
      visitor_digest: string;
      network_digest: string | null;
      country_code: string | null;
      latitude: number | null;
      longitude: number | null;
      geo_source: string | null;
      occurred_at: string;
    }>();
  const previous = priorRows.results[0] ?? null;

  const networkDigest = input.event.networkAddress
    ? await digestVisitorId(input.env, `network:${input.event.networkAddress}`)
    : null;

  const currentPoint = resolveGeoPoint({
    latitude: input.event.latitude,
    longitude: input.event.longitude,
    countryCode: input.event.countryCode,
  });

  if (previous) {
    const ageMs = now.getTime() - Date.parse(previous.occurred_at);
    const differentDevice = previous.visitor_digest !== visitorDigest;
    const differentNetwork = networkDigest !== null &&
      previous.network_digest !== null &&
      previous.network_digest !== networkDigest;
    if (
      ageMs >= 0 &&
      ageMs <= 30 * 60 * 1000 &&
      differentDevice &&
      previous.country_code &&
      input.event.countryCode &&
      previous.country_code !== input.event.countryCode
    ) {
      reasons.push("rapid_device_and_country_change");
    } else if (ageMs >= 0 && ageMs <= 15 * 60 * 1000 && differentNetwork) {
      reasons.push("rapid_network_change");
    } else if (ageMs >= 0 && ageMs <= 15 * 60 * 1000 && differentDevice) {
      reasons.push("rapid_device_change");
    }
  }

  // Login-time GeoIP history checks (authentik GeoIP Policy semantics): the
  // checks fail when ANY of the compared historical logins is farther than
  // the allowed distance or the impossible-travel allowance.
  if (historyChecksEnabled) {
    if (!currentPoint) {
      // Authentik fails the policy when no GeoIP data is available for the
      // client. Here the outcome is a soft failure: step-up, never a deny.
      reasons.push("geo_position_unavailable");
    } else {
      const history = priorRows.results
        .map((row) => ({ point: resolveGeoPointFromRow(row), occurredAt: Date.parse(row.occurred_at) }))
        .filter((entry): entry is { point: GeoPoint; occurredAt: number } => entry.point !== null);
      const finding = evaluateGeoIpHistory({
        policy,
        current: currentPoint,
        history,
        now: now.getTime(),
      });
      reasons.push(...finding.reasons);
    }
  }

  const { action, networkTier } = decideRiskAction(input.env, reasons, onCompanyNetwork, input.isPrivilegedUser === true);

  let trustedDeviceRevoked = false;
  if (action === "deny" && trustedDevice?.id && input.userId) {
    trustedDeviceRevoked = await revokeTrustedDevice(input.env, input.userId, trustedDevice.id).catch(() => false);
    if (trustedDeviceRevoked) {
      await insertAuditEvent(input.env, {
        id: crypto.randomUUID(),
        actor_user_id: input.userId,
        target_user_id: input.userId,
        event_type: "authentication.trusted_device.auto_revoke",
        outcome: "success",
        request_path: "/security/fingerprint",
        event_context: { deviceId: trustedDevice.id, reasons },
      }).catch(() => {});
    }
  }

  return {
    action,
    reasons,
    visitorDigest,
    trustedDeviceId: input.event.confidence === null ? null : trustedDevice?.id ?? null,
    countryCode: input.event.countryCode,
    networkDigest,
    networkTier,
    trustedDeviceRevoked,
  };
}

function resolveGeoPointFromRow(row: {
  latitude: number | null;
  longitude: number | null;
  country_code: string | null;
}): GeoPoint | null {
  return resolveGeoPoint({
    latitude: row.latitude,
    longitude: row.longitude,
    countryCode: row.country_code,
  });
}

/**
 * The provider signals kept with each observation for administrators. The raw
 * visitor ID and network address are left out: the device is identified by its
 * keyed digest and the address is already in the login history.
 */
export function fingerprintSignalSnapshot(event: FingerprintEvent): Record<string, unknown> {
  return {
    confidence: event.confidence,
    suspectScore: event.suspectScore ?? null,
    bot: event.bot ?? null,
    tampering: event.tampering ?? null,
    vpn: event.vpn ?? null,
    proxy: event.proxy ?? null,
    incognito: event.incognito ?? null,
    developerTools: event.developerTools ?? null,
    privacySettings: event.privacySettings ?? null,
    virtualMachine: event.virtualMachine ?? null,
    simulator: event.simulator ?? null,
    rareDevice: event.rareDevice ?? null,
    highActivityDevice: event.highActivityDevice ?? null,
    torNode: event.torNode ?? null,
    attackSource: event.attackSource ?? null,
    datacenterIp: event.datacenterIp ?? null,
    asnV4: event.asnV4 ?? null,
    asnV6: event.asnV6 ?? null,
    countryCode: event.countryCode,
    eventOrigin: event.eventOrigin,
    eventTimestamp: event.timestamp,
  };
}

export async function recordFingerprintObservation(input: {
  env: Env;
  userId: string;
  event: FingerprintEvent;
  risk: FingerprintRisk;
}): Promise<void> {
  const now = new Date().toISOString();
  const keepSince = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const geoPoint = resolveGeoPoint({
    latitude: input.event.latitude,
    longitude: input.event.longitude,
    countryCode: input.event.countryCode,
  });
  await input.env.DB.batch([
    input.env.DB.prepare("DELETE FROM auth_device_observations WHERE occurred_at < ?")
      .bind(keepSince),
    input.env.DB.prepare(
      `INSERT INTO auth_device_observations
        (id, user_id, visitor_digest, network_digest, country_code, latitude, longitude, geo_source, occurred_at,
         risk_action, risk_reasons, signals)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      input.userId,
      input.risk.visitorDigest,
      input.risk.networkDigest,
      input.event.countryCode,
      geoPoint?.latitude ?? null,
      geoPoint?.longitude ?? null,
      geoPoint?.source ?? null,
      now,
      input.risk.action,
      JSON.stringify(input.risk.reasons),
      JSON.stringify(fingerprintSignalSnapshot(input.event)),
    ),
    ...(input.risk.trustedDeviceId && input.risk.action === "allow" && !input.risk.trustedDeviceRevoked
      ? [input.env.DB.prepare(
          "UPDATE trusted_devices SET last_seen_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
        ).bind(now, input.risk.trustedDeviceId, input.userId)]
      : []),
  ]);
}

/**
 * The Free plan leaves these Smart Signals out (fingerprint.com/pricing). They
 * may come absent, null or in a shape we do not know; each of those reads as
 * not provided and never refuses the event. A signal the plan includes still
 * refuses the event when it has the wrong type, as it always did, because
 * reading it as "no" would let a device through on a broken answer.
 */
export const SIGNALS_NOT_ON_FREE_PLAN = ["bot", "incognito", "virtual_machine", "rare_device", "privacy_settings", "simulator"] as const;

const MALFORMED = Symbol("malformed");
const absent = (value: unknown): value is null | undefined => value === undefined || value === null;
const plainObject = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);

/** v3 nested `{ vpn: { vpn: true } }` and v4 flat `vpn: true` both read the same. */
function unnest(value: unknown, name: string): unknown {
  return plainObject(value) ? value[name] : value;
}

function includedFlag(value: unknown): boolean | undefined | typeof MALFORMED {
  if (absent(value)) return undefined;
  return typeof value === "boolean" ? value : MALFORMED;
}

function excludedFlag(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

/** Descriptive details: wrong shapes read as not provided, they decide nothing. */
function text(value: unknown, max = 80): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim().slice(0, max) : undefined;
}

function level(value: unknown): SignalConfidence | undefined {
  return value === "low" || value === "medium" || value === "high" ? value : undefined;
}

function count(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function instant(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

const VELOCITY_KEYS = ["events", "ip_events", "distinct_ip", "distinct_country", "distinct_linked_id", "distinct_ip_by_linked_id", "distinct_visitor_id_by_linked_id"] as const;
const VPN_METHODS = ["timezone_mismatch", "public_vpn", "auxiliary_mobile", "os_mismatch", "relay", "ml_prediction"] as const;

function parseVelocity(value: unknown): FingerprintEvent["velocity"] {
  if (!plainObject(value)) return undefined;
  const result: NonNullable<FingerprintEvent["velocity"]> = {};
  for (const key of VELOCITY_KEYS) {
    const data = value[key];
    if (!plainObject(data)) continue;
    const counts = { m5: count(data["5_minutes"]), h1: count(data["1_hour"]), h24: count(data["24_hours"]) };
    if (counts.m5 !== null || counts.h1 !== null || counts.h24 !== null) result[key] = counts;
  }
  return Object.keys(result).length ? result : undefined;
}

function parseVpnMethods(value: unknown): FingerprintEvent["vpnMethods"] {
  if (!plainObject(value)) return undefined;
  const result: NonNullable<FingerprintEvent["vpnMethods"]> = {};
  for (const key of VPN_METHODS) if (typeof value[key] === "boolean") result[key] = value[key] as boolean;
  return Object.keys(result).length ? result : undefined;
}

function parseBrowser(record: Record<string, unknown>): FingerprintEvent["browser"] {
  const details = plainObject(record.browser_details) ? record.browser_details : {};
  const browser = {
    name: text(details.browser_name, 40),
    version: text(details.browser_full_version, 40) ?? text(details.browser_major_version, 40),
    os: text(details.os, 40) ?? text(record.os, 40),
    osVersion: text(details.os_version, 40) ?? text(record.os_version, 40),
    device: text(details.device, 60) ?? text(record.device, 60),
  };
  return Object.values(browser).some((entry) => entry !== undefined) ? browser : undefined;
}

function parseEvent(value: unknown): FingerprintEvent | null {
  if (!plainObject(value)) return null;
  const record = value;
  const identification = record.identification;
  if (!plainObject(identification)) return null;
  // The score is optional in the v4 schema; without it the device is not taken as known.
  let confidenceScore: number | null = null;
  if (!absent(identification.confidence)) {
    if (!plainObject(identification.confidence)) return null;
    const score = identification.confidence.score;
    if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 1) return null;
    confidenceScore = score;
  }
  const timestamp = record.timestamp;
  const eventUrl = record.url;
  const visitorId = identification.visitor_id;
  const eventId = record.event_id;
  if (
    typeof eventId !== "string" ||
    eventId.length === 0 ||
    typeof visitorId !== "string" ||
    visitorId.length === 0 ||
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    typeof eventUrl !== "string"
  ) {
    return null;
  }

  let eventOrigin: string;
  try {
    const parsedEventUrl = new URL(eventUrl);
    // HTTPS only, except loopback HTTP for local development. The origin
    // allowlist (AUTH_BASE_URL + FINGERPRINT_ALLOWED_ORIGINS) still decides
    // whether the event is accepted, and config validation only admits
    // loopback HTTP origins explicitly.
    const loopbackHttp = parsedEventUrl.protocol === "http:" &&
      (parsedEventUrl.hostname === "localhost" || parsedEventUrl.hostname === "127.0.0.1" || parsedEventUrl.hostname === "[::1]");
    if (
      (parsedEventUrl.protocol !== "https:" && !loopbackHttp) ||
      parsedEventUrl.username !== "" ||
      parsedEventUrl.password !== ""
    ) return null;
    eventOrigin = parsedEventUrl.origin;
  } catch {
    return null;
  }
  const ipInfo = absent(record.ip_info) ? undefined : record.ip_info;
  if (ipInfo !== undefined && !plainObject(ipInfo)) return null;
  let countryCode: string | null = null;
  let latitude: number | null = null;
  let longitude: number | null = null;
  let asnV4: string | undefined;
  let asnV6: string | undefined;
  let asnName: string | undefined;
  let datacenterIp: boolean | undefined;
  let place: FingerprintEvent["place"];
  // Inspect both address families independently of the geolocation selection.
  if (ipInfo) {
    for (const version of ["v4", "v6"] as const) {
      const network = ipInfo[version];
      if (absent(network)) continue;
      if (!plainObject(network)) return null;
      if (!absent(network.asn) && typeof network.asn !== "string") return null;
      if (!absent(network.datacenter_result) && typeof network.datacenter_result !== "boolean") return null;
      const asn = typeof network.asn === "string" ? network.asn : undefined;
      if (version === "v4") asnV4 = asn;
      else asnV6 = asn;
      asnName ??= text(network.asn_name);
      if (network.datacenter_result === true) datacenterIp = true;
      else if (network.datacenter_result === false && datacenterIp === undefined) datacenterIp = false;
    }
    for (const version of ["v4", "v6"] as const) {
      const network = ipInfo[version];
      if (!plainObject(network) || !plainObject(network.geolocation)) continue;
      const location = network.geolocation;
      const code = location.country_code;
      if (typeof code === "string" && (/^[A-Z]{2}$/.test(code) || code === "T1")) {
        countryCode = code;
      }
      latitude = parseCoordinate(location.latitude, 90);
      longitude = parseCoordinate(location.longitude, 180);
      const subdivision = Array.isArray(location.subdivisions) && plainObject(location.subdivisions[0]) ? location.subdivisions[0] : null;
      const accuracy = count(location.accuracy_radius);
      place = {
        countryName: text(location.country_name),
        region: text(subdivision?.name),
        city: text(location.city_name),
        timezone: text(location.timezone, 64),
        ...(accuracy !== null ? { accuracyKm: accuracy } : {}),
      };
      if (countryCode) break;
    }
  }
  let suspectScore: number | undefined;
  if (!absent(record.suspect_score)) {
    const score = record.suspect_score;
    if (typeof score !== "number" || !Number.isFinite(score) || score < 0 || score > 100) return null;
    suspectScore = score;
  }
  const ipAddress = typeof record.ip_address === "string" ? record.ip_address : null;

  const bot = record.bot === "bad" || record.bot === "good" || record.bot === "not_detected" ? record.bot : undefined;
  const included: Record<string, boolean | undefined> = {};
  for (const flag of ["replayed", "tampering", "developer_tools", "high_activity_device"] as const) {
    const parsed = includedFlag(record[flag]);
    if (parsed === MALFORMED) return null;
    included[flag] = parsed;
  }
  for (const name of ["vpn", "proxy"] as const) {
    if (Array.isArray(record[name])) return null;
    const parsed = includedFlag(unnest(record[name], name));
    if (parsed === MALFORMED) return null;
    included[name] = parsed;
  }
  const blocklist = absent(record.ip_blocklist) ? {} : record.ip_blocklist;
  if (!plainObject(blocklist)) return null;
  for (const flag of ["tor_node", "attack_source", "email_spam"] as const) {
    const parsed = includedFlag(blocklist[flag]);
    if (parsed === MALFORMED) return null;
    included[flag] = parsed;
  }
  const proxyDetails = plainObject(record.proxy_details) ? record.proxy_details : {};
  const proxyType = proxyDetails.proxy_type;
  const tamperingDetails = plainObject(record.tampering_details) ? record.tampering_details : {};
  const anomaly = tamperingDetails.anomaly_score;

  return {
    eventId,
    visitorId,
    confidence: confidenceScore,
    timestamp,
    bot,
    suspectScore,
    replayed: included.replayed === true,
    tampering: included.tampering,
    tamperingConfidence: level(record.tampering_confidence),
    tamperingAnomalyScore: typeof anomaly === "number" && Number.isFinite(anomaly) && anomaly >= 0 && anomaly <= 1 ? anomaly : undefined,
    antiDetectBrowser: excludedFlag(tamperingDetails.anti_detect_browser),
    vpn: included.vpn,
    vpnConfidence: level(record.vpn_confidence),
    vpnOriginTimezone: text(record.vpn_origin_timezone, 64),
    vpnOriginCountry: text(record.vpn_origin_country, 16),
    vpnOriginCountryConfidence: level(record.vpn_origin_country_confidence),
    vpnMethods: parseVpnMethods(record.vpn_methods),
    proxy: included.proxy,
    proxyConfidence: level(record.proxy_confidence),
    proxyType: proxyType === "residential" || proxyType === "data_center" || proxyType === "unknown" ? proxyType : undefined,
    proxyProvider: text(proxyDetails.provider),
    virtualMachine: excludedFlag(unnest(record.virtual_machine, "virtual_machine")),
    incognito: excludedFlag(record.incognito),
    developerTools: included.developer_tools,
    privacySettings: excludedFlag(record.privacy_settings),
    simulator: excludedFlag(record.simulator),
    rareDevice: excludedFlag(record.rare_device),
    highActivityDevice: included.high_activity_device,
    torNode: included.tor_node,
    attackSource: included.attack_source,
    emailSpam: included.email_spam,
    velocity: parseVelocity(record.velocity),
    visitorFound: excludedFlag(identification.visitor_found),
    firstSeenAt: instant(identification.first_seen_at),
    lastSeenAt: instant(identification.last_seen_at),
    place,
    asnName,
    browser: parseBrowser(record),
    asnV4,
    asnV6,
    datacenterIp,
    countryCode,
    latitude,
    longitude,
    eventOrigin,
    networkAddress: ipAddress,
  };
}

/** Accept a plausible coordinate or reject it entirely — coordinates are either trusted or absent. */
function parseCoordinate(value: unknown, range: number): number | null {
  if (typeof value !== "number" || !Number.isFinite(value) || Math.abs(value) > range) {
    return null;
  }
  return value;
}
