import { AsyncLocalStorage } from "node:async_hooks";
import { describeDevice } from "../users/device";
import { generateTraceId } from "./trace-code";
import type { ErrorKind } from "../pages/sign-in";
import { edgeClientIp } from "../security/cidr";
import { auditClientOf, type AuditClient } from "./client";

export const AUDIT_ORIGINS = ["person", "admin", "impersonation", "client", "system", "anonymous", "unknown"] as const;
export type AuditOrigin = { kind: typeof AUDIT_ORIGINS[number]; id?: string; name?: string };
interface AuditSession {
  userId: string;
  token: string;
  impersonatedBy: string | null;
  issued: boolean;
  privileged: boolean;
}

export interface AuditGeo { country: string | null; region: string | null; city: string | null; asn: string | null; asOrganization?: string; timezone: string | null }
export interface AuditRequestState {
  traceId?: string;
  failure?: { errorName: string; reason: string };
  /** Code positions only, for the console line; never stored. */
  failureStack?: string[];
  ip: string | null;
  geo: AuditGeo | null;
  device?: string | null;
  client?: AuditClient | null;
  request?: Request;
  beforeSession?: boolean;
  session?: AuditSession;
  clientOrigin?: AuditOrigin;
  deviceCheck?: { userId: string; id: string };
  administrator?: boolean;
  sessionLink?: Promise<{ sessionHash: string; browserDigest: string | null }>;
  /** Keeps work alive after the response, where the platform can. */
  waitUntil?: (work: Promise<unknown>) => void;
}
export const auditRequestContext = new AsyncLocalStorage<AuditRequestState>();

/**
 * Mail and text messages go out behind the response: a provider that hangs must not
 * hold up the sign-in it tells of, and a client that leaves must not stop them.
 */
export async function afterResponse(work: () => Promise<void>): Promise<void> {
  const running = work().catch((error) => console.error("work after the response failed", { name: error instanceof Error ? error.name : "UnknownError" }));
  try {
    const waitUntil = auditRequestContext.getStore()?.waitUntil;
    if (waitUntil) return waitUntil(running);
  } catch {
    // Without it the work is waited for here.
  }
  await running;
}

/** Call only after the auth provider has verified the session. */
export function noteAuditSession(user: { id: string; role?: unknown }, session: { token?: unknown; impersonatedBy?: unknown }, issued = false): void {
  const state = auditRequestContext.getStore();
  if (!state || typeof session.token !== "string" || !session.token || (!issued && state.session?.issued)) return;
  if (state.session?.token !== session.token || state.session.userId !== user.id) state.sessionLink = undefined;
  state.session = {
    userId: user.id,
    token: session.token,
    impersonatedBy: typeof session.impersonatedBy === "string" ? session.impersonatedBy : null,
    privileged: typeof user.role === "string" && /(?:^|,)\s*(?:admin|auditor|app_admin|helpdesk)\s*(?:,|$)/.test(user.role),
    issued,
  };
}

export function noteAuditAdministrator(): void {
  const state = auditRequestContext.getStore();
  if (state) state.administrator = true;
}

export function noteAuditDeviceCheck(userId: string, id: string): void {
  const state = auditRequestContext.getStore();
  if (state) state.deviceCheck = { userId, id };
}

/** IDs and display names come from the verified client registration, never credentials. */
export function noteAuditClient(id: string, name?: string | null): void {
  const state = auditRequestContext.getStore();
  if (!state) return;
  const clientId = id.slice(0, 160);
  const label = name?.slice(0, 120) ?? (state.clientOrigin?.id === clientId ? state.clientOrigin.name : undefined);
  state.clientOrigin = { kind: "client", id: clientId, ...(label ? { name: label } : {}) };
}

export function auditContextForRequest(request: Request): AuditRequestState & { traceId: string } {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf;
  const text = (value: unknown) => typeof value === "string" ? value.slice(0, 120) : typeof value === "number" && Number.isFinite(value) ? String(value) : null;
  const asOrganization = text(cf?.asOrganization)?.slice(0, 120);
  const geo = cf ? { country: text(cf.country), region: text(cf.region), city: text(cf.city), asn: text(cf.asn), timezone: text(cf.timezone), ...(asOrganization ? { asOrganization } : {}) } : null;
  return {
    traceId: generateTraceId(),
    ip: edgeClientIp(request.headers),
    geo: geo && Object.values(geo).some(Boolean) ? geo : null,
    device: request.headers.get("user-agent") ? describeDevice(request.headers.get("user-agent")).label : null,
    client: auditClientOf(request.headers),
    request,
  };
}

const errorNames = new Set([
  "Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "URIError",
  "AbortError", "TimeoutError", "OperationError", "APIError", "BetterAuthError", "SQLiteError", "D1Error",
]);

type FailureReason = "opaque_auth_start" | "opaque_auth_finish" | "mfa_password_start" | "mfa_password_finish"
  | "mfa_state_unavailable" | "mfa_delivery_failed" | "mfa_enrollment_failed" | "mfa_provider_unavailable" | "oauth_policy_unavailable"
  | "oauth_device_issuance_failed" | "oauth_ciba_issuance_failed" | "oauth_rate_budget_failed"
  | "oauth_callback_session_failed" | "oauth_callback_exchange_failed" | "oauth_callback_invalid_response"
  | "oauth_grant_revocation_failed" | "oauth_device_lookup_failed" | "oauth_decision_failed"
  | "auth_handler_failed" | "device_risk_unavailable" | "audit_write_failed" | "audit_finalize_failed" | "app_opening_unavailable"
  | `page_${ErrorKind}`;

export function requestFailureDetails(error: unknown, reason?: FailureReason): NonNullable<AuditRequestState["failure"]> {
  let errorName = error === undefined ? "ResponseError" : "UnknownError";
  let category: string | undefined;
  // Only fixed categories leave this function. D1 messages can include SQL and values.
  try {
    if (error instanceof Error) {
      const name = error.name;
      errorName = errorNames.has(name) ? name : "Error";
      const message = error.message;
      if (/^(?:D1_ERROR:\s*)?(?:no such (?:table|column):|table \S+ has no column named )/i.test(message)) category = "sqlite_schema";
      else if (/^(?:D1_ERROR:\s*)?(?:(?:UNIQUE|CHECK|FOREIGN KEY|NOT NULL) constraint failed|SQLITE_CONSTRAINT\b)/i.test(message)) category = "sqlite_constraint";
      else if (/^(?:D1_ERROR:\s*)?(?:database (?:table )?is locked|SQLITE_(?:BUSY|LOCKED)\b)/i.test(message)) category = "sqlite_busy";
      else if (/^D1_[A-Z_]+[:\s]/.test(message)) category = "d1_error";
    }
  } catch {
    // An unusual error object must never interfere with the response.
  }
  return { errorName, reason: [reason, category].filter(Boolean).join(": ") || (error === undefined ? "server_error" : errorName) };
}

/** The frames of a stack without its message, which may hold values. */
function stackFrames(error: unknown): string[] | undefined {
  try {
    if (!(error instanceof Error) || typeof error.stack !== "string") return undefined;
    const message = String(error.message);
    const stack = message ? error.stack.replace(message, "") : error.stack;
    const frames = stack.split("\n").map((line) => line.trim())
      .filter((line) => /^at (?:[\w$.<>\[\] ]+ )?\(?[\w@/.:-]+:\d+:\d+\)?$/.test(line)).slice(0, 8);
    return frames.length ? frames : undefined;
  } catch {
    return undefined;
  }
}

/** Carry a caught failure to the Worker boundary, which logs and audits the final status once. */
export function reportRequestFailure(error: unknown, reason?: FailureReason): void {
  const state = auditRequestContext.getStore();
  if (state && (error !== undefined || !state.failure)) {
    state.failure = requestFailureDetails(error, reason);
    state.failureStack = stackFrames(error);
  }
}

export function auditClientGeo(raw: unknown): { country: string | null; region: string | null; city: string | null; asn: string | null } | null {
  try {
    const obj = typeof raw === "string" ? JSON.parse(raw) : raw;
    const geo = obj && typeof obj === "object" ? obj.geo : null;
    if (!geo || typeof geo !== "object" || Array.isArray(geo)) return null;
    const field = (key: string) => typeof geo[key] === "string" ? geo[key] : null;
    return { country: field("country"), region: field("region"), city: field("city"), asn: field("asn") };
  } catch { return null; }
}
