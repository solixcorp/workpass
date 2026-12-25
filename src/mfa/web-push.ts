/**
 * Web Push straight from the Worker, without a library: the VAPID header (RFC 8292) and the aes128gcm payload
 * encryption (RFC 8291 on RFC 8188), with WebCrypto only. Off unless both WEB_PUSH_VAPID_* secrets are set and
 * belong together; a Worker without them starts as before.
 *
 * The endpoint comes from a browser and so from whoever controls the page: it is only ever sent to on the push
 * services' own hosts, over https, without following a redirect, and it is never logged or given back.
 */

import type { Env } from "../env";
import { base64url, decodeBase64url } from "./push-store";

type Bytes = Uint8Array<ArrayBuffer>;

const encoder = new TextEncoder();
const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

/** Where browsers subscribe: Chrome (FCM), Firefox (Mozilla), Safari (Apple) and Edge on Windows (WNS). */
const PUSH_HOSTS: ReadonlySet<string> = new Set([
  "fcm.googleapis.com",
  "jmt17.google.com",
  "updates.push.services.mozilla.com",
  "web.push.apple.com",
]);
/** Apple and Microsoft spread subscriptions over hosts of their own domain: exactly one label under it. */
const PUSH_HOST_PATTERNS: readonly RegExp[] = [/^[a-z0-9-]{1,63}\.push\.apple\.com$/, /^[a-z0-9-]{1,63}\.notify\.windows\.com$/];

export const MAX_ENDPOINT_LENGTH = 2048;
/** The push services hold no more than 4096 octets; RFC 8291 §4 leaves 3993 for the plaintext. */
const MAX_PLAINTEXT = 3993;
const RECORD_SIZE = 4096;
const SEND_TIMEOUT_MS = 5_000;

/** The endpoint as it is stored and sent to, or null when it is not one of a known push service. */
export function pushEndpoint(value: unknown): string | null {
  if (typeof value !== "string" || !value || value.length > MAX_ENDPOINT_LENGTH || /[\s\u0000-\u001f\u007f]/.test(value)) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.hash) return null;
  if (!PUSH_HOSTS.has(url.hostname) && !PUSH_HOST_PATTERNS.some((pattern) => pattern.test(url.hostname))) return null;
  return url.href.length <= MAX_ENDPOINT_LENGTH ? url.href : null;
}

/** For a log line: which service, never the endpoint, whose path is the subscription's secret. */
function serviceName(endpoint: string): string {
  const host = new URL(endpoint).hostname;
  if (host.endsWith("google.com") || host.endsWith("googleapis.com")) return "fcm";
  if (host.endsWith("mozilla.com")) return "mozilla";
  if (host.endsWith("apple.com")) return "apple";
  return "windows";
}

export interface SubscriptionKeys {
  /** The browser's P-256 key, uncompressed (65 octets), base64url. */
  p256dh: string;
  /** Its 16-octet authentication secret, base64url. */
  auth: string;
}

/** The subscription's keys when they are a P-256 point on the curve and a 16-octet secret. */
export async function subscriptionKeys(p256dh: unknown, auth: unknown): Promise<SubscriptionKeys | null> {
  if (typeof p256dh !== "string" || typeof auth !== "string" || p256dh.length > 100 || auth.length > 32) return null;
  const point = decodeBase64url(p256dh);
  const secret = decodeBase64url(auth);
  if (point?.length !== 65 || point[0] !== 4 || secret?.length !== 16) return null;
  try {
    // Refuses a point that is not on the curve (RFC 8291 §7).
    await crypto.subtle.importKey("raw", new Uint8Array(point), ECDH, false, []);
  } catch {
    return null;
  }
  return { p256dh, auth };
}

export interface Vapid {
  /** The application server key browsers subscribe with: 65 octets, base64url. */
  publicKey: string;
  signingKey: CryptoKey;
}

let loaded: { from: string; vapid: Promise<Vapid | null> } | null = null;

async function loadVapid(publicKey: string, privateKey: string): Promise<Vapid | null> {
  const point = decodeBase64url(publicKey);
  const scalar = decodeBase64url(privateKey);
  if (point?.length !== 65 || point[0] !== 4 || scalar?.length !== 32) return null;
  try {
    const jwk = { kty: "EC", crv: "P-256", x: base64url(point.slice(1, 33)), y: base64url(point.slice(33)), d: privateKey };
    const signingKey = await crypto.subtle.importKey("jwk", jwk, ECDSA, false, ["sign"]);
    const verifyKey = await crypto.subtle.importKey("raw", new Uint8Array(point), ECDSA, false, ["verify"]);
    // A private key that is not the public one's would make every push service refuse every message.
    const probe = encoder.encode("workpass:vapid:pair");
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signingKey, probe);
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifyKey, signature, probe)) return null;
    return { publicKey, signingKey };
  } catch {
    return null;
  }
}

/** The VAPID pair, or null when approval notifications are off: a secret missing, malformed, or not a pair. */
export function vapidKeys(env: Pick<Env, "WEB_PUSH_VAPID_PUBLIC_KEY" | "WEB_PUSH_VAPID_PRIVATE_KEY">): Promise<Vapid | null> {
  const publicKey = env.WEB_PUSH_VAPID_PUBLIC_KEY?.trim() ?? "";
  const privateKey = env.WEB_PUSH_VAPID_PRIVATE_KEY?.trim() ?? "";
  if (!publicKey || !privateKey) return Promise.resolve(null);
  const from = `${publicKey}.${privateKey}`;
  if (loaded?.from !== from) {
    const vapid = loadVapid(publicKey, privateKey);
    loaded = { from, vapid };
    void vapid.then((value) => {
      if (!value) console.error("web push is off: the VAPID secrets are not a valid key pair");
    });
  }
  return loaded.vapid;
}

/** A new pair as the secrets hold it (scripts/generate-vapid-keys.ts). */
export async function generateVapidKeys(): Promise<{ publicKey: string; privateKey: string }> {
  const pair = await crypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer);
  const { d } = await crypto.subtle.exportKey("jwk", pair.privateKey) as JsonWebKey;
  return { publicKey: base64url(raw), privateKey: d! };
}

/** RFC 8292 §2: `sub` is how the push service reaches the sender. An https origin, never a person's mail address. */
export function vapidSubject(env: Pick<Env, "AUTH_BASE_URL">): string | null {
  try {
    const origin = new URL(env.AUTH_BASE_URL).origin;
    return origin.startsWith("https://") ? origin : null;
  } catch {
    return null;
  }
}

/** One token per push service and key for an hour: Apple asks not to sign a new one more often (12 hours valid). */
const tokens = new Map<string, { header: string; until: number }>();

export async function vapidAuthorization(vapid: Vapid, audience: string, subject: string | null, now = Date.now()): Promise<string> {
  const cacheKey = `${vapid.publicKey}|${audience}|${subject ?? ""}`;
  const kept = tokens.get(cacheKey);
  if (kept && kept.until > now) return kept.header;
  const part = (value: object) => base64url(encoder.encode(JSON.stringify(value)));
  const unsigned = `${part({ typ: "JWT", alg: "ES256" })}.${part({ aud: audience, exp: Math.floor(now / 1000) + 12 * 3600, ...(subject ? { sub: subject } : {}) })}`;
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, vapid.signingKey, encoder.encode(unsigned)));
  const header = `vapid t=${unsigned}.${base64url(signature)}, k=${vapid.publicKey}`;
  if (tokens.size > 32) tokens.clear();
  tokens.set(cacheKey, { header, until: now + 3600_000 });
  return header;
}

async function hmac(key: Bytes, data: Bytes): Promise<Bytes> {
  const imported = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, data));
}

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

const ONE = new Uint8Array([1]);
const ZERO = new Uint8Array([0]);

/** RFC 8291 §3.4: the content key and nonce of one message, with the values that lead to them. */
export async function contentKeys(input: { ecdhSecret: Bytes; authSecret: Bytes; uaPublic: Bytes; asPublic: Bytes; salt: Bytes }) {
  const prkKey = await hmac(input.authSecret, input.ecdhSecret);
  const keyInfo = concat(encoder.encode("WebPush: info"), ZERO, input.uaPublic, input.asPublic);
  const ikm = await hmac(prkKey, concat(keyInfo, ONE));
  const prk = await hmac(input.salt, ikm);
  const cek = (await hmac(prk, concat(encoder.encode("Content-Encoding: aes128gcm"), ZERO, ONE))).slice(0, 16);
  const nonce = (await hmac(prk, concat(encoder.encode("Content-Encoding: nonce"), ZERO, ONE))).slice(0, 12);
  return { prkKey, ikm, prk, cek, nonce };
}

/**
 * One aes128gcm record (RFC 8188 §2) for the subscription's keys. `sender` and `salt` are fixed only by the test
 * that checks the RFC 8291 example; otherwise both are new for every message.
 */
export async function encryptPayload(
  plaintext: Uint8Array,
  keys: SubscriptionKeys,
  fixed?: { salt: Uint8Array; sender: { privateKey: CryptoKey; publicKey: Uint8Array } },
): Promise<Bytes> {
  if (plaintext.length > MAX_PLAINTEXT) throw new Error("Push message too long");
  const uaPublic = new Uint8Array(decodeBase64url(keys.p256dh) ?? []);
  const authSecret = new Uint8Array(decodeBase64url(keys.auth) ?? []);
  if (uaPublic.length !== 65 || authSecret.length !== 16) throw new Error("Invalid subscription keys");
  let sender = fixed?.sender;
  if (!sender) {
    const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]) as CryptoKeyPair;
    sender = { privateKey: pair.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer) };
  }
  const asPublic = new Uint8Array(sender.publicKey);
  const salt = new Uint8Array(fixed?.salt ?? crypto.getRandomValues(new Uint8Array(16)));
  const receiver = await crypto.subtle.importKey("raw", uaPublic, ECDH, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: receiver }, sender.privateKey, 256));
  const { cek, nonce } = await contentKeys({ ecdhSecret, authSecret, uaPublic, asPublic, salt });
  const key = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["encrypt"]);
  // The last (and only) record ends with the delimiter 0x02 and no padding.
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, key, concat(plaintext, new Uint8Array([2]))));
  const header = new Uint8Array(16 + 4 + 1 + 65);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, RECORD_SIZE);
  header[20] = 65;
  header.set(asPublic, 21);
  return concat(header, ciphertext);
}

export interface PushMessage {
  /** What the service worker shows (web/public/sw.js). Never the number to tap. */
  payload: Record<string, unknown>;
  /** Seconds the push service may hold it: what is left of the request it is about. */
  ttl: number;
  /** One per kind of request, so a newer message replaces one not yet delivered (RFC 8030 §5.4). */
  topic?: string;
  urgency?: "very-low" | "low" | "normal" | "high";
}

/** `gone`: the push service no longer knows the subscription, and it is to be dropped. */
export type PushResult = "sent" | "gone" | "failed";

export interface StoredSubscription extends SubscriptionKeys {
  endpoint: string;
}

/** Send one message. Never throws: a push that does not arrive changes nothing about the request. */
export async function sendWebPush(env: Env, subscription: StoredSubscription, message: PushMessage, send: typeof fetch = fetch): Promise<PushResult> {
  const endpoint = pushEndpoint(subscription.endpoint);
  // Stored before the list was narrowed, or never a push service: not sent to, and dropped.
  if (!endpoint) return "gone";
  const ttl = Math.floor(message.ttl);
  if (!(ttl > 0)) return "failed";
  try {
    const vapid = await vapidKeys(env);
    if (!vapid) return "failed";
    const body = await encryptPayload(encoder.encode(JSON.stringify(message.payload)), subscription);
    const headers: Record<string, string> = {
      Authorization: await vapidAuthorization(vapid, new URL(endpoint).origin, vapidSubject(env)),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: String(Math.min(ttl, 2_419_200)),
      Urgency: message.urgency ?? "normal",
    };
    if (message.topic && /^[A-Za-z0-9_-]{1,32}$/.test(message.topic)) headers.Topic = message.topic;
    const response = await send(endpoint, { method: "POST", headers, body, redirect: "manual", signal: AbortSignal.timeout(SEND_TIMEOUT_MS) });
    await response.body?.cancel().catch(() => undefined);
    if (response.status === 201 || response.status === 200 || response.status === 202) return "sent";
    if (response.status === 404 || response.status === 410) return "gone";
    console.error("web push refused", { service: serviceName(endpoint), status: response.status });
    return "failed";
  } catch (error) {
    console.error("web push failed", { service: serviceName(endpoint), name: error instanceof Error ? error.name : "UnknownError" });
    return "failed";
  }
}
