import type { DeviceOs } from "../users/device";

export const PAIRING_TTL_MS = 15 * 60_000;
export const PAIRING_ROUND_MS = 25_000;
export const PAIRING_FINISH_MS = 2 * 60_000;
export const PAIRING_ATTEMPTS = 8;
export const PAIRING_CODE_BYTES = 3;
export const pairingId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const pairingCode = /^[a-f0-9]{6}$/;

export type ScreenSize = { width: number; height: number; pixelRatio: number };
export type PairingPhone = ScreenSize & { kind: "phone" | "tablet"; os: DeviceOs; model: string };
export type PairingState = "waiting_phone" | "position" | "ready" | "reading" | "verified"
  | "complete" | "cancelled" | "failed" | "expired";
export type Round = { attempt: number; round: 1 | 2 };
/**
 * How the phone shows it is in front of the computer: it scans the QR code on the screen (the default), or it reads
 * colours with its camera (beta, the `mfa.push_colour_check` setting). Fixed when the pairing starts.
 */
export type PairingMode = "qr" | "colour";
export type PairingRetryReason = "wrong_colours" | "round_expired" | "unreadable" | "moved";
export type PairingRetry = Round & { reason?: "moved" | "unreadable"; unreadable?: boolean };
export type PairingStatus = Round & {
  id: string;
  mode: PairingMode;
  state: PairingState;
  now: number;
  expiresAt: number;
  roundExpiresAt: number | null;
  phone: PairingPhone | null;
  reason: PairingRetryReason | null;
};
/** `qr`, in QR mode only and only for the computer that started: the one-time value its QR code holds. */
export type PairingStart = { status: PairingStatus; qr?: string };
export type PairingPlayback = Round & { code: string; now: number; roundExpiresAt: number };
export type PairingClaim = { status: PairingStatus; notifications: { publicKey: string } | null };

export type PairingFailure = "unauthorized" | "invalid_origin" | "invalid_request" | "mfa_required"
  | "computer_only" | "phone_only" | "standalone_required" | "limit" | "unavailable" | "live_pairing"
  | "not_found" | "wrong_account" | "wrong_session" | "wrong_device" | "invalid_signature"
  | "out_of_order" | "pairing_required" | "expired" | "cancelled" | "attempts_exhausted" | "reused"
  | "invalid_qr" | "notifications_required" | "device_limit" | "device_key_exists" | "invalid_device" | PairingRetryReason;

/** What the computer's QR code holds. The value is in the fragment, which is never sent to a server or logged. */
export const pairingQrUrl = (origin: string, id: string, qr: string) => `${origin}/phone#pair=${id}.${qr}`;
/** The pairing a scanned QR code, or the fragment of the page it opened, is about; null for anything else. */
export function readPairingQr(text: string): { id: string; qr: string } | null {
  const found = /#pair=([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\.([A-Za-z0-9_-]{43})$/.exec(text);
  return found ? { id: found[1]!, qr: found[2]! } : null;
}

export const pairingReadMessage = (id: string, round: Round, code: string) =>
  `workpass:push-pairing:v1:${id}:${round.attempt}:${round.round}:${code}`;
