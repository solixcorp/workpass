import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { edgeClientIp } from "./cidr";

export const LOCATION_CHALLENGE_TTL_MS = 60_000;
export const LOCATION_ENVELOPE_WIRE_VERSION = 0x01;
export const LOCATION_FRAME_MAGIC = new Uint8Array([0x57, 0x50, 0x4c, 0x01]);

const HAS_ALTITUDE = 0x01;
const HAS_MOTION = 0x02;
const WEBDRIVER = 0x04;
const SYNTHETIC = 0x08;
const CHALLENGE_BYTES = 16;
const PUBLIC_KEY_OFFSET = 1 + CHALLENGE_BYTES;
const PUBLIC_KEY_BYTES = 65;
const IV_OFFSET = PUBLIC_KEY_OFFSET + PUBLIC_KEY_BYTES;
const IV_BYTES = 12;
const CIPHERTEXT_OFFSET = IV_OFFSET + IV_BYTES;
const TAG_BYTES = 16;
const FINGERPRINT_OFFSET = 63;
const FIXED_FRAME_BYTES = FINGERPRINT_OFFSET + 1; // Includes the padding length byte.
const MAX_FINGERPRINT_BYTES = 256;
const MIN_PADDING_BYTES = 16;
const MAX_PADDING_BYTES = 64;
const MIN_PACKET_BYTES = CIPHERTEXT_OFFSET + FIXED_FRAME_BYTES + MIN_PADDING_BYTES + TAG_BYTES;
const MAX_PACKET_BYTES = 1024;
const MAX_CLOCK_SKEW_MS = 60_000;
const MAX_FIX_AGE_MS = 5 * 60_000;

const ecdh = { name: "ECDH", namedCurve: "P-256" };
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const challengeSchemas = new WeakMap<D1Database, Promise<void>>();

interface LocationProofFrame {
  latitude: number;
  longitude: number;
  accuracyM: number;
  fingerprintEventId: string | null;
}

interface SealLocationProofInput {
  challengeId: string;
  serverPublicKey: string;
  origin: string;
  latitude: number;
  longitude: number;
  accuracy: number;
  altitude?: number | null;
  altitudeAccuracy?: number | null;
  heading?: number | null;
  speed?: number | null;
  fixTimestampMs?: number;
  sentAtMs?: number;
  fingerprintEventId?: string | null;
  webdriver?: boolean;
  synthetic?: boolean;
  padBytes?: number;
}

/** The edge address a proof is bound to. Local runs share a single value. */
export function proofClientIp(request: Request): string {
  return edgeClientIp(request.headers) ?? "local";
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decodeBase64url(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url");
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), (byte) => byte.charCodeAt(0));
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const output = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function ensureLocationProofChallengeSchema(env: Env): Promise<void> {
  const db = env.DB;
  const existing = challengeSchemas.get(db);
  if (existing) return existing;
  const pending = db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS location_proof_challenges (
      id TEXT PRIMARY KEY NOT NULL,
      client_ip TEXT NOT NULL,
      user_id TEXT,
      private_jwk_sealed TEXT NOT NULL,
      public_key_b64u TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    )`),
    db.prepare("CREATE INDEX IF NOT EXISTS location_proof_challenges_expires_idx ON location_proof_challenges (expires_at)"),
  ]).then(() => undefined).catch((error) => {
    challengeSchemas.delete(db);
    throw error;
  });
  challengeSchemas.set(db, pending);
  return pending;
}

async function deriveAesKey(secret: BufferSource, salt: BufferSource, info: BufferSource, usage: KeyUsage): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info }, material, { name: "AES-GCM", length: 256 }, false, [usage],
  );
}

function fallbackKey(env: Env, purpose: string, usage: KeyUsage): Promise<CryptoKey> {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is required to seal location challenges");
  return deriveAesKey(encoder.encode(env.AUTH_SECRET), new Uint8Array(32), encoder.encode(purpose), usage);
}

async function sealPrivateJwk(env: Env, challengeId: string, jwk: JsonWebKey): Promise<string> {
  const purpose = `location_challenge:${challengeId}`;
  const json = JSON.stringify(jwk);
  if (env.AEAD_SEALING_KEY) return sealString(env, json, purpose);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await fallbackKey(env, purpose, "encrypt");
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(json));
  return `hkdf1.${base64url(iv)}.${base64url(new Uint8Array(ciphertext))}`;
}

async function unsealPrivateJwk(env: Env, challengeId: string, sealed: string): Promise<JsonWebKey> {
  const purpose = `location_challenge:${challengeId}`;
  if (!sealed.startsWith("hkdf1.")) return JSON.parse(await unsealString(env, sealed, purpose));
  const [, nonce, ciphertext, extra] = sealed.split(".");
  if (!nonce || nonce.length !== 16 || !ciphertext || extra !== undefined) throw new Error("Invalid location challenge envelope");
  const key = await fallbackKey(env, purpose, "decrypt");
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64url(nonce) }, key, decodeBase64url(ciphertext));
  return JSON.parse(decoder.decode(opened));
}

export async function issueLocationProofChallenge(
  env: Env,
  { request, userId, now = Date.now() }: { request: Request; userId: string | null; now?: number },
): Promise<{ challengeId: string; publicKey: string; expiresAt: string }> {
  await ensureLocationProofChallengeSchema(env);
  const challengeId = base64url(crypto.getRandomValues(new Uint8Array(CHALLENGE_BYTES)));
  const keys = await crypto.subtle.generateKey(ecdh, true, ["deriveBits"]);
  const [publicRaw, privateJwk] = await Promise.all([
    crypto.subtle.exportKey("raw", keys.publicKey),
    crypto.subtle.exportKey("jwk", keys.privateKey),
  ]);
  const publicKey = base64url(new Uint8Array(publicRaw));
  const privateJwkSealed = await sealPrivateJwk(env, challengeId, privateJwk);
  const createdAt = new Date(now).toISOString();
  const expiresAt = new Date(now + LOCATION_CHALLENGE_TTL_MS).toISOString();
  await env.DB.prepare("DELETE FROM location_proof_challenges WHERE expires_at <= ?").bind(createdAt).run();
  await env.DB.prepare(
    `INSERT INTO location_proof_challenges (id, client_ip, user_id, private_jwk_sealed, public_key_b64u, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(challengeId, proofClientIp(request), userId, privateJwkSealed, publicKey, createdAt, expiresAt).run();
  return { challengeId, publicKey, expiresAt };
}

function encodeFrame(input: SealLocationProofInput): Uint8Array<ArrayBuffer> {
  const fingerprint = encoder.encode(input.fingerprintEventId ?? "");
  if (fingerprint.length > MAX_FINGERPRINT_BYTES) throw new RangeError("Fingerprint event ID is too long");
  const paddingLength = input.padBytes ?? 32;
  if (!Number.isInteger(paddingLength) || paddingLength < MIN_PADDING_BYTES || paddingLength > MAX_PADDING_BYTES) {
    throw new RangeError("Invalid location frame padding length");
  }

  let flags = 0;
  if (input.altitude != null || input.altitudeAccuracy != null) flags |= HAS_ALTITUDE;
  if (input.heading != null || input.speed != null) flags |= HAS_MOTION;
  if (input.webdriver) flags |= WEBDRIVER;
  if (input.synthetic) flags |= SYNTHETIC;

  const frame = new Uint8Array(FIXED_FRAME_BYTES + fingerprint.length + paddingLength);
  const view = new DataView(frame.buffer);
  const sentAt = input.sentAtMs ?? Date.now();
  frame.set(LOCATION_FRAME_MAGIC);
  view.setUint8(4, flags);
  view.setFloat64(5, sentAt);
  view.setFloat64(13, input.fixTimestampMs ?? sentAt);
  view.setFloat64(21, input.latitude);
  view.setFloat64(29, input.longitude);
  view.setFloat64(37, input.accuracy);
  view.setFloat32(45, input.altitude ?? NaN);
  view.setFloat32(49, input.altitudeAccuracy ?? NaN);
  view.setFloat32(53, input.heading ?? NaN);
  view.setFloat32(57, input.speed ?? NaN);
  view.setUint16(61, fingerprint.length);
  frame.set(fingerprint, FINGERPRINT_OFFSET);
  view.setUint8(FINGERPRINT_OFFSET + fingerprint.length, paddingLength);
  crypto.getRandomValues(frame.subarray(FIXED_FRAME_BYTES + fingerprint.length));
  return frame;
}

function decodeFrame(frame: Uint8Array<ArrayBuffer>, now: number): LocationProofFrame | null {
  if (frame.length < FIXED_FRAME_BYTES + MIN_PADDING_BYTES || !LOCATION_FRAME_MAGIC.every((byte, index) => frame[index] === byte)) return null;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const flags = view.getUint8(4);
  if ((flags & ~0x0f) !== 0 || (flags & (WEBDRIVER | SYNTHETIC)) !== 0) return null;

  const sentAtMs = view.getFloat64(5);
  const fixTimestampMs = view.getFloat64(13);
  if (!(Math.abs(now - sentAtMs) <= MAX_CLOCK_SKEW_MS && fixTimestampMs >= now - MAX_FIX_AGE_MS && fixTimestampMs <= now + MAX_CLOCK_SKEW_MS)) return null;

  const latitude = view.getFloat64(21);
  const longitude = view.getFloat64(29);
  const accuracyM = view.getFloat64(37);
  if (!Number.isFinite(latitude) || Math.abs(latitude) > 90 || !Number.isFinite(longitude) || Math.abs(longitude) > 180 || !Number.isFinite(accuracyM) || accuracyM < 0) return null;

  const altitudeAccuracyM = view.getFloat32(49);
  const headingDeg = view.getFloat32(53);
  const speedMps = view.getFloat32(57);
  if ((Number.isFinite(altitudeAccuracyM) && altitudeAccuracyM < 0) ||
      (Number.isFinite(headingDeg) && (headingDeg < 0 || headingDeg > 360)) ||
      (Number.isFinite(speedMps) && (speedMps < 0 || speedMps > 400))) return null;

  const fingerprintLength = view.getUint16(61);
  const paddingOffset = FINGERPRINT_OFFSET + fingerprintLength;
  if (fingerprintLength > MAX_FINGERPRINT_BYTES || paddingOffset >= frame.byteLength) return null;
  const paddingLength = view.getUint8(paddingOffset);
  if (paddingLength < MIN_PADDING_BYTES || paddingLength > MAX_PADDING_BYTES || paddingOffset + 1 + paddingLength !== frame.byteLength) return null;

  const fingerprintEventId = fingerprintLength ? decoder.decode(frame.subarray(FINGERPRINT_OFFSET, paddingOffset)) : null;
  return { latitude, longitude, accuracyM, fingerprintEventId };
}

function envelopeAad(origin: string, challenge: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(encoder.encode(`WPL1|${origin}|/api/location/proof|`), challenge);
}

async function envelopeKey(
  privateKey: CryptoKey, peerKey: CryptoKey, challenge: Uint8Array<ArrayBuffer>, origin: string,
  clientPublic: Uint8Array, serverPublic: Uint8Array, usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const sharedSecret = await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, privateKey, 256);
  const info = concat(encoder.encode(`workpass:location-proof:v1:${origin}`), clientPublic, serverPublic);
  return deriveAesKey(sharedSecret, challenge, info, usage);
}

export async function sealLocationProofEnvelope(input: SealLocationProofInput): Promise<Uint8Array<ArrayBuffer>> {
  const challenge = decodeBase64url(input.challengeId);
  const serverPublic = decodeBase64url(input.serverPublicKey);
  if (challenge.length !== CHALLENGE_BYTES || base64url(challenge) !== input.challengeId ||
      serverPublic.length !== PUBLIC_KEY_BYTES || serverPublic[0] !== 0x04) throw new Error("Invalid location challenge");

  const frame = encodeFrame(input);
  const [keys, peerKey] = await Promise.all([
    crypto.subtle.generateKey(ecdh, false, ["deriveBits"]),
    crypto.subtle.importKey("raw", serverPublic, ecdh, false, []),
  ]);
  const clientPublic = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));
  const key = await envelopeKey(keys.privateKey, peerKey, challenge, input.origin, clientPublic, serverPublic, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: envelopeAad(input.origin, challenge), tagLength: TAG_BYTES * 8 }, key, frame,
  );
  return concat(Uint8Array.of(LOCATION_ENVELOPE_WIRE_VERSION), challenge, clientPublic, iv, new Uint8Array(ciphertext));
}

export async function openLocationProofEnvelope(
  env: Env,
  { packet, request, userId, now = Date.now() }: { packet: Uint8Array; request: Request; userId: string | null; now?: number },
): Promise<LocationProofFrame | null> {
  if (packet.byteLength < MIN_PACKET_BYTES || packet.byteLength > MAX_PACKET_BYTES ||
      packet[0] !== LOCATION_ENVELOPE_WIRE_VERSION || packet[PUBLIC_KEY_OFFSET] !== 0x04) return null;

  try {
    const challenge = packet.slice(1, PUBLIC_KEY_OFFSET);
    const challengeId = base64url(challenge);
    // Consume before checking bindings or decrypting so even a rejected attempt cannot reuse the key.
    const row = await env.DB.prepare(
      `DELETE FROM location_proof_challenges WHERE id = ? AND expires_at > ?
       RETURNING client_ip, user_id, private_jwk_sealed, public_key_b64u`,
    ).bind(challengeId, new Date(now).toISOString()).first<{
      client_ip: string;
      user_id: string | null;
      private_jwk_sealed: string;
      public_key_b64u: string;
    }>();
    if (!row || row.client_ip !== proofClientIp(request) || (row.user_id !== null && row.user_id !== userId)) return null;

    const origin = new URL(env.AUTH_BASE_URL).origin;
    const clientPublic = packet.slice(PUBLIC_KEY_OFFSET, IV_OFFSET);
    const serverPublic = decodeBase64url(row.public_key_b64u);
    const [privateKey, peerKey] = await Promise.all([
      unsealPrivateJwk(env, challengeId, row.private_jwk_sealed).then((jwk) => crypto.subtle.importKey("jwk", jwk, ecdh, false, ["deriveBits"])),
      crypto.subtle.importKey("raw", clientPublic, ecdh, false, []),
    ]);
    const key = await envelopeKey(privateKey, peerKey, challenge, origin, clientPublic, serverPublic, "decrypt");
    const plaintext = await crypto.subtle.decrypt({
      name: "AES-GCM", iv: packet.slice(IV_OFFSET, CIPHERTEXT_OFFSET), additionalData: envelopeAad(origin, challenge), tagLength: TAG_BYTES * 8,
    }, key, packet.slice(CIPHERTEXT_OFFSET));
    return decodeFrame(new Uint8Array(plaintext), now);
  } catch {
    return null;
  }
}
