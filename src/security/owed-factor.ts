import type { Env } from "../env";
import { loginRequiresSecondFactor, owedFactorReason } from "../mfa/policy";
import { baselineMfaState } from "../mfa/second-factor";
import { hasApprovalDevice } from "../mfa/push-store";
import { isBrowserNavigation } from "../pages/sign-in";
import { deviceCheckRedirect } from "./risk-auth-middleware";
import { isRiskChallenge } from "./risk-code";
import { getStepUpChallenge, openStepUpChallenge, riskSecondFactors, usableSecondFactors, type StepUpChallenge } from "./step-up";

type SignedIn = { user: { id: string; role?: unknown } };

/**
 * The session's challenge. A required second factor opens its own the first
 * time the session is looked at, whichever sign-in path created it.
 */
export async function owedChallenge(env: Env, session: SignedIn, token: string | null, request: Request, strict = false): Promise<StepUpChallenge> {
  const challenge = await getStepUpChallenge(env, token ?? "", strict);
  if (!token || challenge.state === "pending") return challenge;
  if (challenge.state === "satisfied" && challenge.satisfiedMethod !== "risk_code") return challenge;
  const userId = session.user.id;
  const baseline = await baselineMfaState(env, { user: session.user, session: { token } }, request);
  if (baseline === "satisfied") return challenge;
  const privilegedPasskey = baseline === "privileged_passkey";
  if (challenge.state === "satisfied" && !privilegedPasskey) return challenge;
  if (!privilegedPasskey && (!await loginRequiresSecondFactor(env, userId) || (await usableSecondFactors(env, userId, token)).length === 0)) return challenge;
  const reasons = [privilegedPasskey ? "mfa_required" : await owedFactorReason(env, userId)];
  const opened = await openStepUpChallenge({ env, sessionToken: token, userId, reasons, requestPath: new URL(request.url).pathname }).catch((error) => {
    if (strict) throw error;
    return false;
  });
  if (strict && !opened) throw new Error("Step-up challenge unavailable");
  return opened ? getStepUpChallenge(env, token, strict) : challenge;
}

export async function sessionChallengeMethods(env: Env, userId: string, token: string | null, reasons: string[]): Promise<string[]> {
  if (isRiskChallenge(reasons)) return riskSecondFactors(env, userId, token);
  const methods = await usableSecondFactors(env, userId, token);
  if (reasons.includes("mfa_required") && await hasApprovalDevice(env, userId)) methods.push("workpass_push");
  return methods;
}

/**
 * Someone signed in who opens an app while a second factor is owed is taken to
 * where it is asked, and from there back to the app. Null for a program, or
 * when there is no factor to ask for: the refusal then stands.
 */
export async function askForOwedFactor(env: Env, request: Request, session: SignedIn & { session: { token: string } }): Promise<Response | null> {
  const url = new URL(request.url);
  if (request.method !== "GET" || !isBrowserNavigation(request) || url.searchParams.get("prompt")?.split(" ").includes("none")) return null;
  if ((await owedChallenge(env, session, session.session.token, request)).state !== "pending") return null;
  if (url.pathname === "/api/auth/oauth2/authorize") return deviceCheckRedirect(env, request, true);
  // The other protocols go through WorkPass's own sign-in, which ends up at the line above.
  const back = `${url.pathname}${url.search}`;
  if (back.length > 2048) return null;
  return new Response(null, { status: 302, headers: { Location: `/auth/login?${new URLSearchParams({ redirect: back })}`, "Cache-Control": "no-store" } });
}
