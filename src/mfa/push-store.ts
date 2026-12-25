import type { Env } from "../env";
import { deviceDetails } from "../users/device";
import { kindFromLabel, kindOf, usable, USABLE_SQL, type DeviceKind } from "./device-kind";

export function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64url(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  try {
    const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));
    const bytes = Uint8Array.from(raw, (character) => character.charCodeAt(0));
    return base64url(bytes) === value ? bytes : null;
  } catch { return null; }
}

export async function publicKey(value: unknown): Promise<{ jwk: JsonWebKey; thumbprint: string } | null> {
  if (!value || typeof value !== "object") return null;
  const key = value as JsonWebKey;
  if (key.kty !== "EC" || key.crv !== "P-256" || typeof key.x !== "string" || typeof key.y !== "string" || key.d !== undefined || decodeBase64url(key.x)?.length !== 32 || decodeBase64url(key.y)?.length !== 32) return null;
  const jwk: JsonWebKey = { crv: "P-256", kty: "EC", x: key.x, y: key.y };
  try {
    await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(jwk)));
    return { jwk, thumbprint: base64url(new Uint8Array(digest)) };
  } catch { return null; }
}

export type DeviceProof = "valid" | "no_device" | "invalid_signature";

export async function validDeviceSignature(jwk: JsonWebKey, signature: unknown, message: string): Promise<boolean> {
  const bytes = typeof signature === "string" && signature.length === 86 ? decodeBase64url(signature) : null;
  if (!bytes || bytes.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(bytes), new TextEncoder().encode(message));
  } catch { return false; }
}

/**
 * Whether `signature` (base64url, raw P-256 r||s) is the user's non-revoked approval device's signature of
 * `message`. Says which failed, for the caller's answer; whether the device still counts when the answer is
 * stored is for that statement to require again.
 */
export async function verifyDeviceSignature(env: Env, userId: string, deviceId: unknown, signature: unknown, message: string): Promise<DeviceProof> {
  if (typeof deviceId !== "string" || !deviceId || deviceId.length > 64) return "no_device";
  const device = await env.DB.prepare("SELECT public_key_jwk FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(deviceId, userId).first<{ public_key_jwk: string }>();
  if (!device) return "no_device";
  try {
    return await validDeviceSignature(JSON.parse(device.public_key_jwk), signature, message)
      ? "valid" : "invalid_signature";
  } catch {
    return "invalid_signature";
  }
}

/**
 * The kind of an approval device whose signature was just checked. One enrolled before kinds were kept takes it
 * from the browser holding its key, once, when that browser says it is a phone or tablet; until then its name
 * decides (an iPad named so approves from its Mac User-Agent).
 */
export async function provenDeviceKind(env: Env, userId: string, deviceId: string, userAgent: string | null | undefined): Promise<DeviceKind | null> {
  const row = await env.DB.prepare("SELECT label, device_kind FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(deviceId, userId).first<{ label: string; device_kind: string | null }>();
  if (!row) return null;
  if (row.device_kind !== null) return kindOf(row);
  const details = deviceDetails(userAgent);
  // A desktop page (a phone browser's "desktop site" too) answers nothing and settles nothing: its name decides.
  if (!usable(details.kind)) return kindFromLabel(row.label);
  await env.DB.prepare("UPDATE mfa_push_devices SET device_kind = ? WHERE id = ? AND user_id = ? AND device_kind IS NULL").bind(details.kind, deviceId, userId).run();
  return details.kind;
}

/**
 * Whether the user has an approval device that is not revoked and may approve: a phone or a tablet
 * (src/mfa/device-kind.ts). A computer enrolled before that rule stays listed, and counts for nothing.
 */
export async function hasApprovalDevice(env: Env, userId: string): Promise<boolean> {
  return await env.DB.prepare(`SELECT 1 FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL AND ${USABLE_SQL} LIMIT 1`).bind(userId).first() !== null;
}

export function randomNumber(max: number): number {
  const buffer = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  do { crypto.getRandomValues(buffer); } while (buffer[0]! >= limit);
  return buffer[0]! % max;
}

export interface PushChallenge {
  id: string; user_id: string; session_token: string; correct_number: number; options_json: string;
  challenge_nonce: string; context_label: string; status: string; created_at: string; expires_at: string;
  /** Where the request went (src/mfa/approval-delivery.ts), as JSON. Null before it was told, and for older rows. */
  deliveries?: string | null;
}

export async function findChallenge(env: Env, id: string, userId: string): Promise<PushChallenge | null> {
  return env.DB.prepare("SELECT * FROM mfa_push_challenges WHERE id = ? AND user_id = ?").bind(id, userId).first<PushChallenge>();
}
