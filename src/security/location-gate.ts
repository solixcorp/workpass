import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { edgeClientIp } from "./cidr";
import { evaluateLocation, loadLocationPolicy, type LocationVerdict, type LocationPolicy } from "./location-policy";
import { notifySecurity } from "../users/notifications";
import { revokeBoundSession } from "./session-geo-binding";

type LocationAudit = "all" | "browser-denial";

/**
 * Check a sign-in against the place policy and leave an audit event when it
 * does not pass: `authentication.location.denied` when the policy enforces,
 * `authentication.location.observe` when it only watches. Never throws; if
 * the check cannot be made while the policy enforces, the sign-in is refused.
 */
export async function locationGate(
  env: Env,
  input: { request: Request; userId: string | null; path: string; subject?: string },
  audit: LocationAudit = "all",
): Promise<LocationVerdict> {
  let verdict: LocationVerdict;
  let policy: LocationPolicy | undefined;
  try {
    policy = await loadLocationPolicy(env, true);
    verdict = await evaluateLocation(env, { request: input.request, userId: input.userId, subject: input.subject, policy });
  } catch {
    const mode = policy?.mode ?? "enforce";
    return { allowed: mode !== "enforce", pass: false, mode, method: "none", needsBrowser: false, reason: "no_signal", placeName: null, distanceM: null };
  }
  if (verdict.pass || verdict.mode === "off" || (audit === "browser-denial" && (verdict.allowed || !verdict.needsBrowser))) return verdict;
  try {
    await insertAuditEvent(env, {
      id: crypto.randomUUID(),
      actor_user_id: input.userId,
      target_user_id: input.userId,
      event_type: verdict.mode === "enforce" ? "authentication.location.denied" : "authentication.location.observe",
      outcome: verdict.mode === "enforce" ? "failure" : "success",
      request_path: input.path,
      client_ip: edgeClientIp(input.request.headers),
      event_context: { reason: verdict.reason, nearestPlace: verdict.placeName, distanceM: verdict.distanceM, ...(input.subject ? { subject: input.subject } : {}) },
    });
  } catch {
    // The decision stands; the audit gap shows in the logs.
  }
  return verdict;
}

export async function locationForApp(env: Env, input: { request: Request; userId: string; path: string; subject: string }, audit: LocationAudit = "all"): Promise<LocationVerdict> {
  const { subject, ...session } = input;
  const verdict = await locationGate(env, session, audit);
  return verdict.allowed ? locationGate(env, { ...session, subject }, audit) : verdict;
}

export async function notifyLocationDenied(env: Env, userId: string): Promise<void> {
  await notifySecurity(env, userId, { kind: "security_location", title: "허용되지 않은 위치에서 로그인이 시도되었습니다", body: "로그인 활동을 확인하세요.", link: "/activity" });
}

/** The passkey proof succeeded; revoke its newly issued session if location denies it. */
export async function enforceLocationAfterPasskeyLogin(env: Env, request: Request, response: Response, userId: string, path: string, sessionToken?: string | null): Promise<Response | null> {
  const place = await locationGate(env, { request, userId, path });
  if (place.allowed) return null;
  try {
    const issued = sessionToken ? { token: sessionToken, userId } : await (await import("./risk-auth-middleware")).findNewSessionFromResponse(env, response);
    if (!issued || issued.userId !== userId) throw new Error("Issued session unavailable");
    await revokeBoundSession(env, issued.token, userId);
  } catch {
    return Response.json({ error: "Session revocation is unavailable" }, { status: 503 });
  }
  await notifyLocationDenied(env, userId).catch(() => {});
  return Response.json({ error: "Sign-in is not allowed from this location", code: "location_denied" }, { status: 403 });
}
