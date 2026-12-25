/** A browser's side of Web Push, for tests: its subscription keys, and reading what it was sent (RFC 8291). */
import { expect } from "bun:test";
import { base64url } from "../../src/mfa/push-store";
import { contentKeys } from "../../src/mfa/web-push";

const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

/** What the browser does with a message: the receiving half of RFC 8291, to read what was sent. */
export async function decryptPush(body: Uint8Array, receiver: { privateKey: CryptoKey; publicKey: Uint8Array; auth: Uint8Array }): Promise<string> {
  const salt = body.slice(0, 16);
  const idLength = body[20]!;
  const asPublic = body.slice(21, 21 + idLength);
  const sender = await crypto.subtle.importKey("raw", asPublic, ECDH, false, []);
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: sender }, receiver.privateKey, 256));
  const { cek, nonce } = await contentKeys({ ecdhSecret, authSecret: new Uint8Array(receiver.auth), uaPublic: new Uint8Array(receiver.publicKey), asPublic, salt });
  const key = await crypto.subtle.importKey("raw", cek, { name: "AES-GCM" }, false, ["decrypt"]);
  const padded = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, body.slice(21 + idLength)));
  expect(padded.at(-1)).toBe(2);
  return new TextDecoder().decode(padded.slice(0, -1));
}

/** A browser's subscription keys, with the private half to read what it gets. */
export async function browserSubscription(endpoint = "https://fcm.googleapis.com/fcm/send/test-endpoint:APA91b-secret") {
  const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer);
  const auth = crypto.getRandomValues(new Uint8Array(16));
  return { endpoint, p256dh: base64url(publicKey), auth: base64url(auth), receiver: { privateKey: pair.privateKey, publicKey, auth } };
}
