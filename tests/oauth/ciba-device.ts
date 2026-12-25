/**
 * An approval device (mfa_push_devices) for CIBA tests: a P-256 key whose private half signs approvals the way
 * the browser does (web/src/features/approvals/ciba.ts).
 */
import type { Env } from "../../src/env";
import { cibaApprovalMessage } from "../../src/oauth/ciba";
import { base64url } from "../../src/mfa/push-store";

export type TestDevice = Awaited<ReturnType<typeof addApprovalDevice>>;

/** Only a phone or tablet approves (src/mfa/device-kind.ts): the answering browser says it is an iPhone. */
export const PHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1";
export const PHONE = { "User-Agent": PHONE_UA } as const;

/** `label` decides the kind of a row stored without one, as for a device enrolled before kinds were kept. */
export async function addApprovalDevice(env: Pick<Env, "DB">, userId: string, id: string = crypto.randomUUID(), label = "Test phone") {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  await env.DB.prepare("INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, userId, label, JSON.stringify({ crv: "P-256", kty: "EC", x, y }), `thumb-${id}`, new Date().toISOString()).run();
  const sign = async (message: string) =>
    base64url(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(message))));
  return {
    id,
    sign,
    /** The body the approval page posts to approve `request` (the digest) with `number`. */
    approve: async (request: string, number: string) =>
      ({ request, decision: "approve", number, deviceId: id, signature: await sign(cibaApprovalMessage(request, number)) }),
    revoke: () => env.DB.prepare("UPDATE mfa_push_devices SET revoked_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run(),
  };
}

/** The numbers offered for one request, as stored. */
export async function storedOptions(env: Pick<Env, "DB">, requestIdHash: string): Promise<string[]> {
  const row = await env.DB.prepare("SELECT number_options FROM oauth_ciba_requests WHERE auth_req_id_hash = ?").bind(requestIdHash).first<{ number_options: string }>();
  return JSON.parse(row!.number_options) as string[];
}

/** One of the two numbers offered that is not the app's. */
export async function decoyOf(env: Pick<Env, "DB">, requestIdHash: string, correct: string): Promise<string> {
  return (await storedOptions(env, requestIdHash)).find((number) => number !== correct)!;
}
