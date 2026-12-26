import { expect } from "bun:test";
import { createAuth } from "../../src/auth/config";
import { opaqueLoginCookies } from "../../src/auth/login-session";
import type { Env } from "../../src/env";
import { pairingReadMessage, type PairingPlayback, type PairingStart, type PairingStatus, type Round } from "../../src/mfa/pairing-contract";
import { base64url } from "../../src/mfa/push-store";

export const PAIRINGS = "/mfa/push/pairings";
export const PC_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
export const APP_DETAILS = { touchPoints: 5, standalone: true, screen: { width: 393, height: 852, pixelRatio: 3 } };
export type PairingRequest = (path: string, body: Record<string, unknown>) => Promise<Response>;

export async function pairingTestSession(env: Env, userId: string) {
  const context = await createAuth(env).$context;
  const session = await context.internalAdapter.createSession(userId, false, {});
  const user = await context.internalAdapter.findUserById(userId);
  const headers = await opaqueLoginCookies({ ...context, newSession: { session, user } } as never, new Headers(), false);
  return { token: session.token, cookie: headers.getSetCookie().map((value) => value.split(";")[0]).join("; ") };
}

export async function readSignature(key: CryptoKey, id: string, round: Round, code: string): Promise<string> {
  const bytes = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(pairingReadMessage(id, round, code)));
  return base64url(new Uint8Array(bytes));
}

/** Runs the real route sequence for tests covering what happens once a device is registered. */
export async function verifyPushPairing(pc: PairingRequest, phone: PairingRequest, key: CryptoKeyPair, options = APP_DETAILS): Promise<string> {
  const response = await pc(PAIRINGS, {});
  expect(response.status).toBe(201);
  const { status, qr } = await response.json() as PairingStart;
  const id = status.id, path = `${PAIRINGS}/${id}`;
  const claim = await phone(`${path}/claim`, { ...options, qr, publicKeyJwk: await crypto.subtle.exportKey("jwk", key.publicKey) });
  expect(claim.status).toBe(200);
  if (status.mode === "qr") {
    expect((await claim.json() as { status: PairingStatus }).status.state).toBe("verified");
    return id;
  }
  expect((await phone(`${path}/ready`, { attempt: 1, round: 1 })).status).toBe(200);
  for (const round of [1, 2] as const) {
    const play = await pc(`${path}/play`, { attempt: 1, round });
    expect(play.status).toBe(200);
    const { code } = await play.json() as PairingPlayback;
    const read = await phone(`${path}/read`, { attempt: 1, round, code, signature: await readSignature(key.privateKey, id, { attempt: 1, round }, code) });
    expect(read.status).toBe(200);
    expect((await read.json() as PairingStatus).state).toBe(round === 1 ? "ready" : "verified");
  }
  return id;
}
