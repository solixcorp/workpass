/**
 * OpenID Connect Client-Initiated Backchannel Authentication (CIBA) — poll
 * mode store. The client authenticates and pushes an authentication request
 * through the backchannel endpoint; the user approves on a signed-in page
 * (no redirect flows exist in CIBA). The auth_req_id is a high-entropy bearer
 * value stored only as a SHA-256 digest. The app shows a two-digit number; the
 * approval page shows it among two decoys, and the person taps the one the app
 * shows on a registered approval device (mfa_push_devices), whose key signs the
 * choice. So nobody approves a request they do not see on the screen they are
 * signing in on, and only a device of theirs can approve at all. Fail-closed
 * behind ENABLE_CIBA: routes and the token grant extension both check the flag.
 * Poll-mode only; the person is told in the app (a notice), never by mail.
 */

import type { Env } from "../env";
import { mayApproveSql, type Answering } from "../mfa/device-kind";

export const CIBA_GRANT = "urn:openid:params:grant-type:ciba";

/** Backchannel requests are short: the user must act within minutes. */
export const CIBA_REQUEST_TTL_SECONDS = 300;
export const CIBA_POLL_INTERVAL_SECONDS = 5;
/**
 * One client cannot drown a user in pending approvals, nor hoard them across
 * users. The user cap is per (client, user): counted across clients, one
 * noisy client could keep a user from approving any other.
 */
export const MAX_PENDING_CIBA_PER_USER = 5;
const MAX_PENDING_CIBA_PER_CLIENT = 20;
/** The approval page lists at most this many pending requests. */
const MAX_LISTED_PENDING = 50;
const MAX_BINDING_MESSAGE_LENGTH = 128;

export interface CibaRequest {
  clientId: string;
  userId: string;
  scopes: string[];
  bindingMessage: string;
  status: "pending" | "approved" | "denied" | "consumed";
  sessionId: string | null;
  approvalMfaMethod?: string | null;
  approvalVerifiedAt?: number | null;
  openingMfaMethod?: string | null;
  /**
   * The three numbers the page offers, in the order shown: the app's and two decoys, unmarked. Null for a
   * request stored without them (an older release), which can only be denied.
   */
  numberOptions: string[] | null;
  intervalSeconds: number;
  createdAt: number;
  expiresAt: number;
}

export interface CibaIssuance {
  authReqId: string;
  /** For the app's own screen. Only the app is ever told which of the three it is: no notice, page or log marks it. */
  verificationNumber: string;
  expiresInSeconds: number;
  intervalSeconds: number;
}

export class CibaPendingLimit extends Error {}

function randomToken(length: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (byte) => byte % 64).map((value) => {
    const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    return alphabet[value]!;
  }).join("");
}

export const VERIFICATION_NUMBER = /^[1-9][0-9]$/;

/** 0 to below `max` (at most 256), each equally likely. */
function randomBelow(max: number): number {
  const limit = 256 - (256 % max);
  for (;;) {
    const byte = crypto.getRandomValues(new Uint8Array(1))[0]!;
    if (byte < limit) return byte % max;
  }
}

/** 10 to 99, each equally likely. */
function randomNumber(): string {
  return String(10 + randomBelow(90));
}

/** How many numbers the approval page offers. */
export const NUMBER_CHOICES = 3;

/**
 * The app's number and two other random ones, all different, in random order: where the right one stands and
 * what the others are says nothing about it.
 */
export function numberChoices(correct: string): string[] {
  const choices = [correct];
  while (choices.length < NUMBER_CHOICES) {
    const decoy = randomNumber();
    if (!choices.includes(decoy)) choices.push(decoy);
  }
  for (let index = choices.length - 1; index > 0; index -= 1) {
    const other = randomBelow(index + 1);
    [choices[index], choices[other]] = [choices[other]!, choices[index]!];
  }
  return choices;
}

/**
 * The binding message is client-supplied text shown to the user: strip
 * control characters, including C1, bidirectional overrides and line
 * separators, so it cannot fake layout or reorder what the user reads.
 */
export function normalizeBindingMessage(input: string | undefined): string {
  const value = (input ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, "")
    .trim();
  return value.slice(0, MAX_BINDING_MESSAGE_LENGTH);
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Create a backchannel authentication request. A user cap keeps the approval
 * page (and the notification surface) bounded; a client cap contains hoarding.
 */
export async function createCibaRequest(
  env: Env,
  input: { clientId: string; userId: string; scopes: string[]; bindingMessage: string },
): Promise<CibaIssuance> {
  const authReqId = randomToken(43);
  const verificationNumber = randomNumber();
  const options = numberChoices(verificationNumber);
  const now = Date.now();
  // Both quotas are enforced atomically with insertion, excluding expired rows
  // using the same millisecond units as the stored timestamps.
  const result = await env.DB.prepare(
    `INSERT INTO oauth_ciba_requests
       (auth_req_id_hash, client_id, user_id, scopes, binding_message, status,
        verification_number, number_options, interval_seconds, last_poll_at, created_at, expires_at)
     SELECT ?, ?, ?, ?, ?, 'pending', ?, ?, ?, 0, ?, ?
     WHERE (SELECT COUNT(*) FROM oauth_ciba_requests
            WHERE client_id = ? AND user_id = ? AND status = 'pending' AND expires_at > ?) < ?
       AND (SELECT COUNT(*) FROM oauth_ciba_requests
            WHERE client_id = ? AND status = 'pending' AND expires_at > ?) < ?`,
  ).bind(await sha256Hex(authReqId), input.clientId, input.userId, JSON.stringify(input.scopes),
    input.bindingMessage, verificationNumber, JSON.stringify(options), CIBA_POLL_INTERVAL_SECONDS, now, now + CIBA_REQUEST_TTL_SECONDS * 1000,
    input.clientId, input.userId, now, MAX_PENDING_CIBA_PER_USER, input.clientId, now, MAX_PENDING_CIBA_PER_CLIENT).run();
  if (!result.success || typeof result.meta?.changes !== "number") throw new Error("CIBA request storage failed");
  if (result.meta.changes !== 1) {
    // Diagnostic only: the INSERT above already refused issuance atomically.
    const pendingForUser = await env.DB.prepare(
      "SELECT COUNT(*) AS count FROM oauth_ciba_requests WHERE client_id = ? AND user_id = ? AND status = 'pending' AND expires_at > ?",
    ).bind(input.clientId, input.userId, now).first<{ count: number }>();
    throw new CibaPendingLimit((pendingForUser?.count ?? 0) >= MAX_PENDING_CIBA_PER_USER ? "ciba_user_cap_reached" : "ciba_client_cap_reached");
  }
  return { authReqId, verificationNumber, expiresInSeconds: CIBA_REQUEST_TTL_SECONDS, intervalSeconds: CIBA_POLL_INTERVAL_SECONDS };
}

const CIBA_COLUMNS = "client_id, user_id, scopes, binding_message, status, session_id, number_options, interval_seconds, created_at, expires_at";
interface CibaRow {
  client_id: string;
  user_id: string;
  scopes: string;
  binding_message: string;
  status: CibaRequest["status"];
  session_id: string | null;
  approval_mfa_method?: string | null;
  approval_verified_at?: number | null;
  opening_mfa_method?: string | null;
  number_options?: string | null;
  interval_seconds: number;
  created_at: number;
  expires_at: number;
}

function storedOptions(value: string | null | undefined): string[] | null {
  if (!value) return null;
  try {
    const options = JSON.parse(value) as unknown;
    return Array.isArray(options) && options.length === NUMBER_CHOICES && options.every((option) => typeof option === "string" && VERIFICATION_NUMBER.test(option))
      ? options as string[] : null;
  } catch {
    return null;
  }
}

function rowToRequest(raw: CibaRow): CibaRequest {
  return {
    clientId: raw.client_id,
    userId: raw.user_id,
    scopes: JSON.parse(raw.scopes) as string[],
    bindingMessage: raw.binding_message,
    status: raw.status,
    sessionId: raw.session_id,
    ...(raw.approval_mfa_method ? { approvalMfaMethod: raw.approval_mfa_method } : {}),
    ...(raw.approval_verified_at != null ? { approvalVerifiedAt: raw.approval_verified_at } : {}),
    ...(raw.opening_mfa_method ? { openingMfaMethod: raw.opening_mfa_method } : {}),
    numberOptions: storedOptions(raw.number_options),
    intervalSeconds: raw.interval_seconds,
    createdAt: raw.created_at,
    expiresAt: raw.expires_at,
  };
}

export async function loadCibaRequest(env: Env, authReqId: string): Promise<CibaRequest | null> {
  const raw = await env.DB.prepare(
    "SELECT * FROM oauth_ciba_requests WHERE auth_req_id_hash = ?",
  ).bind(await sha256Hex(authReqId)).first<CibaRow>();
  if (!raw || raw.expires_at < Date.now()) return null;
  return rowToRequest(raw);
}

/**
 * Pending approvals for one user (the approval page). `deliveries`: how the approval devices were told, as stored
 * (src/mfa/approval-delivery.ts); only the owner's page shows it, never the client.
 */
export async function listPendingCibaRequests(env: Env, userId: string): Promise<Array<CibaRequest & { id: string; deliveries: string | null }>> {
  const result = await env.DB.prepare(
    `SELECT auth_req_id_hash, deliveries, ${CIBA_COLUMNS} FROM oauth_ciba_requests
     WHERE user_id = ? AND status = 'pending' AND expires_at > ?
     ORDER BY created_at ASC LIMIT ${MAX_LISTED_PENDING}`,
  ).bind(userId, Date.now()).all<CibaRow & { auth_req_id_hash: string; deliveries: string | null }>();
  return result.results.map((row) => ({ ...rowToRequest(row), id: row.auth_req_id_hash, deliveries: row.deliveries ?? null }));
}

/**
 * What an approval device signs to approve: the request (its digest, the id the page has), the decision and the
 * number tapped. Its own prefix, so that no sign-in push answer (`workpass:push:v1:…`) can stand for it.
 */
export function cibaApprovalMessage(requestIdHash: string, number: string): string {
  return `workpass:ciba:v1:${requestIdHash}:approve:${number}`;
}

/** What approves: the number tapped, on which approval device, from which session and which kind of browser. */
export interface CibaApproval {
  number: string;
  deviceId: string;
  sessionToken: string;
  /** From the answering request's User-Agent (src/mfa/device-kind.ts): only a phone or tablet approves. */
  answering: Answering;
}

/**
 * Answer one pending request, once. The caller passes only the row id (the
 * digest), and `approval` to approve, null to deny. Comparing the number and
 * changing the row are one statement, so a wrong number ends the request and
 * there is no second guess, not even a simultaneous one. The same statement
 * requires what approving needs, so that nothing can change in between: the
 * number is one of the request's choices, the device is still an approval
 * device of this user, a phone or tablet answering from a browser that says
 * it is one, and the session owes no second factor. When one of those fails,
 * nothing changes. Null when there is nothing (more) to answer.
 */
export async function decideCibaRequest(
  env: Env,
  requestIdHash: string,
  userId: string,
  approval: CibaApproval | null,
  sessionId: string,
  openingMfaMethod: string | null = null,
): Promise<"approved" | "denied" | null> {
  const statement = env.DB.prepare(
    `UPDATE oauth_ciba_requests SET status = CASE WHEN verification_number = ?1 THEN 'approved' ELSE 'denied' END, session_id = ?2,
       approved_device_id = CASE WHEN verification_number = ?1 THEN ?6 ELSE NULL END,
       approval_mfa_method = CASE WHEN verification_number = ?1 THEN 'push' ELSE NULL END,
       approval_verified_at = CASE WHEN verification_number = ?1 THEN ?5 ELSE NULL END,
       opening_mfa_method = CASE WHEN verification_number = ?1 THEN ?9 ELSE NULL END
     WHERE auth_req_id_hash = ?3 AND user_id = ?4 AND status = 'pending' AND expires_at > ?5
       AND (?1 IS NULL OR (verification_number IS NOT NULL
         AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(number_options) THEN number_options ELSE '[]' END) WHERE json_each.value = ?1)
         AND EXISTS (SELECT 1 FROM mfa_push_devices WHERE id = ?6 AND user_id = ?4 AND revoked_at IS NULL AND ${mayApproveSql("?8")})
         AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ?7 AND satisfied_at IS NULL)))
     RETURNING status`,
  );
  const args: Array<string | number | null> = [approval?.number ?? null, sessionId, requestIdHash, userId, Date.now(),
    approval?.deviceId ?? null, approval?.sessionToken ?? null, approval?.answering ?? null, openingMfaMethod];
  const row = await statement.bind(...args).first<{ status: "approved" | "denied" }>();
  return row?.status ?? null;
}

/** Poll bookkeeping (same semantics as the device grant). */
export async function cibaPollIntervalViolated(env: Env, authReqId: string, _intervalSeconds: number): Promise<boolean> {
  const hash = await sha256Hex(authReqId);
  const now = Date.now();
  const [early] = await env.DB.batch([
    env.DB.prepare(`UPDATE oauth_ciba_requests SET interval_seconds = interval_seconds + 5
      WHERE auth_req_id_hash = ? AND last_poll_at > 0 AND ? - last_poll_at < interval_seconds * 1000`).bind(hash, now),
    env.DB.prepare("UPDATE oauth_ciba_requests SET last_poll_at = MAX(last_poll_at, ?) WHERE auth_req_id_hash = ?").bind(now, hash),
  ]);
  return early?.meta.changes === 1;
}

/** Single-use consumption for an approved request. */
export async function consumeCibaRequest(env: Env, authReqId: string): Promise<boolean> {
  const result = await env.DB.prepare(
    `UPDATE oauth_ciba_requests SET status = 'consumed'
     WHERE auth_req_id_hash = ? AND status = 'approved' AND expires_at > ?`,
  ).bind(await sha256Hex(authReqId), Date.now()).run();
  if (!result.success || typeof result.meta?.changes !== "number") throw new Error("CIBA consumption failed");
  return result.meta.changes === 1;
}

export async function cleanupCibaRequests(env: Env, now: Date): Promise<number> {
  const result = await env.DB.prepare("DELETE FROM oauth_ciba_requests WHERE expires_at < ? OR status IN ('denied', 'consumed')")
    .bind(now.getTime()).run();
  return result.meta?.changes ?? 0;
}
