import type { DeviceOs } from "../users/device";

export const PAIRING_TTL_MS = 15 * 60_000;
export const PAIRING_ROUND_MS = 25_000;
export const PAIRING_FINISH_MS = 2 * 60_000;
export const PAIRING_ATTEMPTS = 8;
export const PAIRING_CODE_BYTES = 3;
export const pairingId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export const pairingKey = /^[A-Za-z0-9_-]{43}$/;
export const pairingCode = /^[a-f0-9]{6}$/;

export type ScreenSize = { width: number; height: number; pixelRatio: number };
export type PairingPhone = ScreenSize & { kind: "phone" | "tablet"; os: DeviceOs; model: string };
export type PairingState = "waiting_phone" | "install" | "position" | "ready" | "reading" | "verified"
  | "complete" | "cancelled" | "failed" | "expired";
export type Round = { attempt: number; round: 1 | 2 };
export type PairingRetryReason = "wrong_colours" | "round_expired" | "unreadable" | "moved";
export type PairingRetry = Round & { reason?: "moved" | "unreadable"; unreadable?: boolean };
export type PairingStatus = Round & {
  id: string;
  state: PairingState;
  now: number;
  expiresAt: number;
  roundExpiresAt: number | null;
  phone: PairingPhone | null;
  reason: PairingRetryReason | null;
};
export type PairingStart = { status: PairingStatus; key: string };
export type PairingPlayback = Round & { code: string; now: number; roundExpiresAt: number };
export type PairingClaim = { status: PairingStatus; notifications: { publicKey: string } | null };

export type PairingFailure = "unauthorized" | "invalid_origin" | "invalid_request" | "mfa_required"
  | "computer_only" | "phone_only" | "standalone_required" | "limit" | "unavailable" | "live_pairing"
  | "not_found" | "wrong_account" | "wrong_session" | "wrong_device" | "invalid_key" | "invalid_signature"
  | "not_joined" | "out_of_order" | "pairing_required" | "expired" | "cancelled" | "attempts_exhausted" | "reused"
  | "notifications_required" | "device_limit" | "device_key_exists" | "invalid_device" | PairingRetryReason;

export const pairingReadMessage = (id: string, round: Round, code: string) =>
  `workpass:push-pairing:v1:${id}:${round.attempt}:${round.round}:${code}`;
