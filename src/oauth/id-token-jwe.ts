import { isoBase64URL } from "@simplewebauthn/server/helpers";
import type { Env } from "../env";
import { loadOidcSecurityProfile } from "./advanced-oidc-schema";

export const ID_TOKEN_JWE_ALG = "RSA-OAEP-256";
export const ID_TOKEN_JWE_ENC = "A256GCM";
const RSA_OAEP = { name: "RSA-OAEP", hash: "SHA-256" };
const TAG_BYTES = 16;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
type RsaOaepKeyAlgorithm = KeyAlgorithm & { modulusLength: number; hash: KeyAlgorithm };

export type EncryptionJwk = JsonWebKey & { kid?: string };

export async function importIdTokenEncryptionKey(jwk: EncryptionJwk): Promise<CryptoKey> {
  if (!jwk || jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string" ||
      ["d", "p", "q", "dp", "dq", "qi", "oth", "k"].some((name) => Object.hasOwn(jwk, name)) ||
      (jwk.kid !== undefined && (typeof jwk.kid !== "string" || !jwk.kid || jwk.kid.length > 256))) {
    throw new Error("Expected a public RSA encryption JWK");
  }
  const key = await crypto.subtle.importKey("jwk", jwk, RSA_OAEP, false, ["encrypt"]);
  if ((key.algorithm as RsaOaepKeyAlgorithm).modulusLength < 2048) throw new Error("RSA key is shorter than 2048 bits");
  return key;
}

export async function encryptIdTokenJwe(innerSignedJwt: string, recipientPublicJwk: EncryptionJwk): Promise<string> {
  const recipient = await importIdTokenEncryptionKey(recipientPublicJwk);
  const { kid } = recipientPublicJwk;
  const header = isoBase64URL.fromUTF8String(JSON.stringify({
    alg: ID_TOKEN_JWE_ALG, enc: ID_TOKEN_JWE_ENC, cty: "JWT", ...(kid ? { kid } : {}),
  }));
  const cek = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const encryptedKey = new Uint8Array(await crypto.subtle.encrypt(RSA_OAEP, recipient, cek));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({
    name: "AES-GCM", iv, additionalData: encoder.encode(header), tagLength: TAG_BYTES * 8,
  }, key, encoder.encode(innerSignedJwt)));
  return [header, ...[encryptedKey, iv, encrypted.subarray(0, -TAG_BYTES), encrypted.subarray(-TAG_BYTES)]
    .map((part) => isoBase64URL.fromBuffer(part))].join(".");
}

function decodePart(part: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) throw new Error("Invalid compact JWE encoding");
  const bytes = isoBase64URL.toBuffer(part);
  if (isoBase64URL.fromBuffer(bytes) !== part) throw new Error("Invalid compact JWE encoding");
  return bytes;
}

/** Unwraps the signed JWT. The recipient verifies the inner signature and claims separately. */
export async function decryptIdTokenJwe(jweCompact: string, recipientPrivateKey: CryptoKey): Promise<string> {
  const parts = jweCompact.split(".");
  if (parts.length !== 5) throw new Error("Invalid compact JWE");
  const [header, encryptedKey, iv, ciphertext, tag] = parts.map(decodePart);
  const protectedHeader = JSON.parse(decoder.decode(header));
  if (protectedHeader?.alg !== ID_TOKEN_JWE_ALG || protectedHeader.enc !== ID_TOKEN_JWE_ENC ||
      protectedHeader.cty !== "JWT" || protectedHeader.crit !== undefined || protectedHeader.zip !== undefined ||
      iv.length !== 12 || tag.length !== TAG_BYTES ||
      recipientPrivateKey.algorithm.name !== RSA_OAEP.name ||
      (recipientPrivateKey.algorithm as RsaOaepKeyAlgorithm).hash.name !== RSA_OAEP.hash) {
    throw new Error("Unsupported ID token JWE");
  }
  const cek = await crypto.subtle.decrypt(RSA_OAEP, recipientPrivateKey, encryptedKey);
  if (cek.byteLength !== 32) throw new Error("Invalid A256GCM key length");
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]);
  const encrypted = new Uint8Array(ciphertext.length + tag.length);
  encrypted.set(ciphertext);
  encrypted.set(tag, ciphertext.length);
  return decoder.decode(await crypto.subtle.decrypt({
    name: "AES-GCM", iv, additionalData: encoder.encode(parts[0]), tagLength: TAG_BYTES * 8,
  }, key, encrypted));
}

export async function maybeEncryptTokenResponseIdToken(response: Response, clientId: string, env: Env): Promise<Response> {
  if (!response.ok) return response;
  const profile = await loadOidcSecurityProfile(env, clientId);
  if (!profile || !(profile.id_token_encrypted_response_alg || profile.id_token_encrypted_response_enc || profile.id_token_encryption_jwk)) {
    return response;
  }

  try {
    const body = await response.clone().json<Record<string, unknown>>();
    if (!Object.hasOwn(body, "id_token")) return response;
    if (typeof body.id_token !== "string" || !body.id_token || profile.id_token_encrypted_response_alg !== ID_TOKEN_JWE_ALG ||
        profile.id_token_encrypted_response_enc !== ID_TOKEN_JWE_ENC || !profile.id_token_encryption_jwk) {
      throw new Error("Invalid ID token encryption settings");
    }
    body.id_token = await encryptIdTokenJwe(body.id_token, JSON.parse(profile.id_token_encryption_jwk));
    const headers = new Headers(response.headers);
    headers.delete("Content-Length");
    headers.delete("Content-Encoding");
    headers.set("Cache-Control", "no-store");
    return Response.json(body, { status: response.status, statusText: response.statusText, headers });
  } catch {
    return Response.json({ error: "server_error" }, { status: 500, headers: { "Cache-Control": "no-store" } });
  }
}
