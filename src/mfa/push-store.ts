import type { Env } from "../env";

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

export function randomNumber(max: number): number {
  const buffer = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  do { crypto.getRandomValues(buffer); } while (buffer[0]! >= limit);
  return buffer[0]! % max;
}

export interface PushChallenge {
  id: string; user_id: string; session_token: string; correct_number: number; options_json: string;
  challenge_nonce: string; context_label: string; status: string; created_at: string; expires_at: string;
}

export async function findChallenge(env: Env, id: string, userId: string): Promise<PushChallenge | null> {
  return env.DB.prepare("SELECT * FROM mfa_push_challenges WHERE id = ? AND user_id = ?").bind(id, userId).first<PushChallenge>();
}
