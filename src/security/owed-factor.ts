import type { Env } from "../env";
import { loginRequiresSecondFactor, owedFactorReason } from "../mfa/policy";
import { sessionSatisfiesBaselineMfa } from "../mfa/second-factor";
import { isBrowserNavigation } from "../pages/sign-in";
import { deviceCheckRedirect } from "./risk-auth-middleware";
import { getStepUpChallenge, openStepUpChallenge, usableSecondFactors, type StepUpChallenge } from "./step-up";

type SignedIn = { user: { id: string; role?: unknown } };

/**
 * The session's challenge. A required second factor opens its own the first
 * time the session is looked at, whichever sign-in path created it.
 */
export async function owedChallenge(env: Env, session: SignedIn, token: string | null, request: Request): Promise<StepUpChallenge> {
  const challenge = await getStepUpChallenge(env, token ?? "");
  if (!token || (challenge.state !== "none" && challenge.state !== "expired")) return challenge;
  const userId = session.user.id;
  // Required by policy, or a factor the person enrolled themselves.
  if (await sessionSatisfiesBaselineMfa(env, { user: session.user, session: { token } }, request) || !await loginRequiresSecondFactor(env, userId)) return challenge;
  if ((await usableSecondFactors(env, userId, token)).length === 0) return challenge;
  const opened = await openStepUpChallenge({ env, sessionToken: token, userId, reasons: [await owedFactorReason(env, userId)], requestPath: new URL(request.url).pathname }).catch(() => false);
  return opened ? getStepUpChallenge(env, token) : challenge;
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
