import type { Env } from "../env";
import type { DeviceDetails } from "../users/device";
import { PAIRING_ATTEMPTS, pairingId, type PairingFailure, type PairingMode, type PairingPhone, type PairingRetryReason, type PairingState, type PairingStatus, type Round } from "./pairing-contract";

const LIVE_STATES: readonly PairingState[] = ["waiting_phone", "position", "ready", "reading", "verified"];
export const LIVE = LIVE_STATES.map((state) => `'${state}'`).join(", ");
export const PAIRING_COLUMNS = `id, user_id, pc_hash, app_hash, phone_kind, phone_os, phone_json, app_jwk, app_thumbprint,
  mode, state, expires_at, round_expires_at, finish_expires_at, attempt, round, code, reason`;

// A row left in a retired state can still block the old unique index.
export const PAIRING_DUE = `state NOT IN ('expired', 'cancelled', 'failed', 'complete')
  AND (state NOT IN (${LIVE}) OR expires_at <= ? OR finish_expires_at <= ?)`;

export interface PairingRow {
  id: string;
  user_id: string;
  pc_hash: string;
  app_hash: string | null;
  phone_kind: string | null;
  phone_os: string | null;
  phone_json: string | null;
  app_jwk: string | null;
  app_thumbprint: string | null;
  mode: PairingMode;
  state: PairingState;
  expires_at: number;
  round_expires_at: number | null;
  finish_expires_at: number | null;
  attempt: number;
  round: 1 | 2;
  code: string | null;
  reason: PairingRetryReason | null;
}

export function pairingError(reason: PairingFailure, status: number, headers?: HeadersInit): Response {
  return Response.json({ error: reason, reason }, { status, headers });
}

export async function findPairing(env: Env, id: unknown): Promise<PairingRow | null> {
  if (typeof id !== "string" || !pairingId.test(id)) return null;
  return env.DB.prepare(`SELECT ${PAIRING_COLUMNS} FROM mfa_push_pairings WHERE id = ?`).bind(id).first<PairingRow>();
}

export function statusOf(row: PairingRow, now = Date.now()): PairingStatus {
  const expiresAt = Math.min(row.expires_at, row.finish_expires_at ?? row.expires_at);
  const finished = row.state === "complete" || row.state === "cancelled" || row.state === "failed";
  const state = finished || (now < expiresAt && LIVE_STATES.includes(row.state)) ? row.state : "expired";
  return {
    id: row.id, mode: row.mode, state, now, expiresAt,
    attempt: row.attempt, round: row.round, roundExpiresAt: row.round_expires_at,
    phone: row.phone_json ? JSON.parse(row.phone_json) as PairingPhone : null, reason: row.reason,
  };
}

export function terminalError(row: PairingRow): Response | null {
  switch (statusOf(row).state) {
    case "expired": return pairingError("expired", 410);
    case "complete": return pairingError("reused", 409);
    case "cancelled": return pairingError("cancelled", 409);
    case "failed": return pairingError("attempts_exhausted", 409);
    default: return null;
  }
}

export const samePhone = (row: PairingRow, details: DeviceDetails) => row.phone_kind === details.kind && row.phone_os === details.os;

export function mayPairHere(mode: PairingMode, details: DeviceDetails, standalone: unknown): boolean {
  return standalone === true || (standalone === false && mode === "qr" && details.os === "android");
}

export function roundOf(input: Record<string, unknown> | null): Round | null {
  const { attempt, round } = input ?? {};
  return typeof attempt === "number" && Number.isInteger(attempt) && attempt >= 1 && attempt <= PAIRING_ATTEMPTS
    && (round === 1 || round === 2) ? { attempt, round } : null;
}

export function sameRound(row: PairingRow, round: Round): boolean {
  return row.attempt === round.attempt && row.round === round.round;
}

/** Inputs have already been checked for their fixed wire lengths. */
export function sameSecret(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual?: (a: Uint8Array, b: Uint8Array) => boolean };
  if (typeof subtle.timingSafeEqual === "function") {
    const encoder = new TextEncoder();
    return subtle.timingSafeEqual(encoder.encode(left), encoder.encode(right));
  }
  // The Worker uses the runtime primitive above. The test runtime exposes standard Web Crypto only.
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return difference === 0;
}

/** Every transition compares the old state and round inside the write. */
export function changePairing(env: Env, row: PairingRow, now: number, assignments: string, values: (number | string | null)[], allowPlay = false): D1PreparedStatement {
  // A concurrent play can issue this round while either side requests realignment.
  const states = allowPlay && row.state === "ready" ? ["ready", "reading"] : [row.state];
  return env.DB.prepare(`UPDATE mfa_push_pairings SET ${assignments}
    WHERE id = ? AND state IN (${states.map(() => "?").join(",")}) AND attempt = ? AND round = ? AND expires_at > ? AND (finish_expires_at IS NULL OR finish_expires_at > ?)`)
    .bind(...values, row.id, ...states, row.attempt, row.round, now, now);
}
