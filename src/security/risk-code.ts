/**
 * A code by email or text message as the answer to a risky sign-in, for an
 * account that has no second factor. Without it such a sign-in was refused and
 * the person needed an administrator.
 *
 * The code answers the risk challenge of this one session and nothing else: it
 * is no recorded second factor, so it neither enrolls one nor meets a
 * requirement for one (an app's, the administrator console's).
 */

import type { Env } from "../env";
import { auditStandaloneOperation } from "../audit/store";
import { otpUnavailable } from "../mfa/otp-senders";
import type { OtpChannel } from "../mfa/otp-destination";
import { sendSessionCode, useSessionCode } from "../mfa/session-code";
import { getStepUpChallenge, riskSecondFactors, satisfyPendingStepUpChallenges, usableSecondFactors } from "./step-up";

const CODE_TTL_SECONDS = 3 * 60;

type Owner = { token: string; userId: string };

/** Does a code answer this session's challenge? Throws when that cannot be told. */
export async function answersRiskByCode(env: Env, { token, userId }: Owner): Promise<boolean> {
  const challenge = await getStepUpChallenge(env, token, true);
  if (challenge.state !== "pending" && challenge.state !== "expired") return false;
  if (!isRiskChallenge(challenge.reasons) || (await usableSecondFactors(env, userId)).length > 0) return false;
  return (await riskSecondFactors(env, userId, token)).length > 0;
}

/** A challenge the device check opened, not one for a second factor that is owed anyway. */
export const isRiskChallenge = (reasons: string[]) => !reasons.some((reason) => reason === "mfa_required" || reason === "mfa_enrolled");

const lapsed = () => Response.json({ error: "확인할 시간이 지났어요. 다시 로그인하세요.", code: "challenge_expired" }, { status: 403 });
const pending = async (env: Env, token: string) => (await getStepUpChallenge(env, token, true)).state === "pending";

/** `channel` is one the person named and `confirmOtpDestination` let through. */
export async function sendRiskCode(env: Env, owner: Owner, channel: OtpChannel): Promise<Response> {
  if (!await pending(env, owner.token)) return lapsed();
  try {
    await sendSessionCode(env, "risk", owner, CODE_TTL_SECONDS, channel);
    return Response.json({ status: true }, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    return otpUnavailable(error);
  }
}

export async function verifyRiskCode(env: Env, owner: Owner, body: unknown): Promise<Response> {
  const code = (body as { code?: unknown } | null)?.code;
  return auditStandaloneOperation(env, "mfa.otp.verify", "/api/auth/two-factor/verify-otp", async () => {
    if (!await pending(env, owner.token)) return { response: lapsed(), actorUserId: owner.userId };
    const method = await useSessionCode(env, "risk", owner, typeof code === "string" ? code.trim() : "");
    if (method instanceof Response) return { response: method, actorUserId: owner.userId };
    const answered = await satisfyPendingStepUpChallenges(env, owner.userId, owner.token, "risk_code");
    return {
      response: answered === 1 ? Response.json({ status: true }, { headers: { "Cache-Control": "no-store" } }) : lapsed(),
      actorUserId: owner.userId, eventContext: { method },
    };
  }, { method: "otp" });
}
