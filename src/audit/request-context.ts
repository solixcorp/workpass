import { AsyncLocalStorage } from "node:async_hooks";
import { describeDevice } from "../users/device";

export interface AuditGeo { country: string | null; region: string | null; city: string | null; asn: string | null; timezone: string | null }
export interface AuditRequestState {
  ip: string | null;
  geo: AuditGeo | null;
  device?: string | null;
  /** The session cookie's token part (unverified): used only to look up who is impersonating. */
  sessionToken?: string | null;
  /** Memoized impersonator lookup for this request: undefined until asked. */
  impersonatedBy?: string | null;
}
export const auditRequestContext = new AsyncLocalStorage<AuditRequestState>();

const SESSION_COOKIE_NAMES = new Set(["better-auth.session_token", "__Secure-better-auth.session_token"]);

/** The session token from the Better Auth cookie (`token.signature`), without checking the signature. */
export function sessionTokenFromCookie(header: string | null): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    if (!SESSION_COOKIE_NAMES.has(part.slice(0, index).trim())) continue;
    let value = part.slice(index + 1).trim();
    try { value = decodeURIComponent(value); } catch { return null; }
    const token = value.split(".")[0] ?? "";
    return /^[A-Za-z0-9_-]{16,128}$/.test(token) ? token : null;
  }
  return null;
}

export function auditContextForRequest(request: Request): AuditRequestState {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf;
  const text = (value: unknown) => typeof value === "string" ? value : typeof value === "number" && Number.isFinite(value) ? String(value) : null;
  const geo = cf ? { country: text(cf.country), region: text(cf.region), city: text(cf.city), asn: text(cf.asn), timezone: text(cf.timezone) } : null;
  return {
    ip: request.headers.get("cf-connecting-ip") ?? request.headers.get("x-real-ip") ?? request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null,
    geo: geo && Object.values(geo).some(Boolean) ? geo : null,
    device: request.headers.get("user-agent") ? describeDevice(request.headers.get("user-agent")).label : null,
    sessionToken: sessionTokenFromCookie(request.headers.get("cookie")),
  };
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
