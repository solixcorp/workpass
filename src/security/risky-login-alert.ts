import { afterResponse, auditContextForRequest, auditRequestContext, type AuditRequestState } from "../audit/request-context";
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { mailTime, riskySignInMail, type RiskyOutcome, type SignInProof } from "../mail/messages";
import { sendTransactionEmail } from "../mail/send";
import { sendSms, smsAvailable } from "../sms/provider";
import { passwordFirst, riskySignInText } from "../sms/texts";
import { deviceLabel } from "../users/device-model";
import { hashSessionToken } from "../users/login-history";
import { notifyUser } from "../users/notifications";
import { deviceName, networkLabel } from "../users/where";
import { isBlockingRisk } from "./blocking-reasons";
import { createSignOutLinks } from "./sign-out-link";

/** Not a verdict: the authenticator app let a sign-in through whose device could not be checked. */
const UNCHECKED = "device_unchecked";
const UNKNOWN = "알 수 없음";
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
/** Attempts are told once an hour and five times a day, so a loop cannot flood a phone. */
const ATTEMPTS_PER_DAY = 5;
/** Each sign-in that went through is an incident of its own; only past this many a day it is once an hour as well. */
const SUCCESSES_PER_DAY = 10;

export function countryName(code: string | null): string {
  if (!code) return "";
  if (code === "KR") return "Korea";
  try {
    return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? code;
  } catch {
    return code;
  }
}

export interface AlertContext {
  /** With its network: `203.0.113.24 (AS4766, Korea Telecom)`. */
  ip: string;
  place: string;
  device: string;
  when: string;
}

type Origin = Pick<AuditRequestState, "ip" | "geo" | "device">;

/** `Seoul, Korea` / `Windows Chrome`: the short forms shown in the message. */
export function describeAttempt(from: Origin, now = new Date()): AlertContext {
  return {
    ip: networkLabel(from.ip, from.geo?.asn, from.geo?.asOrganization) ?? UNKNOWN,
    place: [from.geo?.city, countryName(from.geo?.country ?? null)].filter(Boolean).join(", ") || UNKNOWN,
    device: from.device ?? UNKNOWN,
    when: mailTime(now),
  };
}

type Cause = { short: string; long: string; title: Record<RiskyOutcome, string>; retry: string; line?: string };

const OTHER_NETWORK = "VPN이나 Tor를 끄고 다른 인터넷에서 다시 시도하세요.";
const from = (where: string, blocked: string): Cause["title"] => ({
  blocked: `${blocked} 로그인을 막았어요`, waiting: `${where}에서 내 계정에 로그인을 시도했어요`, signed_in: `${where}에서 내 계정에 로그인했어요`,
});

function cause(reasons: readonly string[]): Cause {
  if (reasons.includes("bot_detected") || reasons.includes("tampering_detected")) {
    return { short: "봇 의심", long: "봇이거나 변조된 브라우저로 보여요", retry: "브라우저 확장 프로그램을 끄거나 다른 브라우저로 다시 시도하세요.",
      title: { blocked: "봇으로 의심되는 로그인을 막았어요", waiting: "봇으로 의심되는 로그인 시도가 있어요", signed_in: "봇으로 의심되는 로그인이 성공했어요" } };
  }
  if (reasons.includes("tor_network_detected") || reasons.includes("ip_blocklisted")) {
    return { short: "위험 네트워크", long: "Tor 또는 차단된 IP에서 접속했어요", retry: OTHER_NETWORK, title: from("위험한 네트워크", "위험한 네트워크의") };
  }
  if (reasons.includes("impossible_travel")) {
    return { short: "먼 위치", long: "바로 전 로그인한 곳에서 그사이에 이동할 수 없는 거리예요", retry: "VPN을 끄고 다시 시도하세요.", title: from("너무 먼 곳", "너무 먼 곳의") };
  }
  if (reasons.includes(UNCHECKED)) {
    return { short: "확인 안 된 기기", long: "기기 정보를 받지 못해서 안전한지 확인하지 못했어요", retry: "브라우저 확장 프로그램을 끄거나 다른 브라우저로 다시 시도하세요.",
      title: from("확인하지 못한 기기", "확인하지 못한 기기의"), line: "기기를 확인하지 못한 채로 로그인됐어요. 아직 접속해 있을 수 있어요." };
  }
  return { short: "서버 네트워크", long: "개인 인터넷이 아닌 서버용 네트워크에서 접속했어요", retry: OTHER_NETWORK, title: from("서버용 네트워크", "서버용 네트워크의") };
}

const NOTICE_END: Record<RiskyOutcome, string> = { blocked: "로그인을 막았어요", waiting: "로그인을 감지했어요", signed_in: "로그인이 성공했어요" };

export function alertMessages(env: Env, reasons: readonly string[], ctx: AlertContext, outcome: RiskyOutcome = "blocked",
  extra: { signOutUrl?: string | null; textUrl?: string | null; proof?: SignInProof; second?: string } = {}) {
  const why = cause(reasons);
  const title = why.title[outcome];
  const message = {
    title, outcome, proof: extra.proof ?? "password" as const, signOutUrl: extra.signOutUrl ?? null, retry: why.retry,
    facts: { ...ctx, reason: why.long, ...(extra.second ? { second: extra.second } : {}) },
    ...(why.line && outcome === "signed_in" ? { line: why.line } : {}),
  };
  return {
    title,
    mail: riskySignInMail(env, message),
    sms: riskySignInText(env, { outcome, proof: message.proof, url: extra.textUrl ?? null }),
    notice: `${ctx.place} · ${ctx.ip} · ${ctx.device}에서 ${why.short} ${NOTICE_END[outcome]}.`,
  };
}

export interface RiskyLogin {
  userId: string;
  /** The request that signs in, or where the sign-in was recorded to come from. */
  from: Request | Origin;
  reasons: readonly string[];
  /** `signed_in` only once the session exists and nothing is owed any more. */
  outcome: RiskyOutcome;
  proof: SignInProof;
  /** The second factor that was answered, in words. */
  second?: string;
  visitorDigest?: string | null;
  /** A risk decision outside the set that triggers delivery. */
  riskDetected?: boolean;
}

/** When the owner last pressed a sign-out link. What came before it is dealt with and counts for nothing after. */
async function lastSignOut(env: Env, userId: string): Promise<string> {
  const row = await env.DB.prepare("SELECT MAX(used_at) AS at FROM sign_out_links WHERE user_id = ?").bind(userId).first<{ at: string | null }>().catch(() => null);
  return row?.at ?? "";
}

/**
 * Tell the account owner about a sign-in that looks like someone else's, after its
 * credential was proven. Best effort: it never throws and never changes the result.
 * Only a sign-in that went through or was refused is texted; one that still waits
 * for the second factor is mailed. Says whether the owner is being told.
 */
export async function alertRiskyLogin(env: Env, input: RiskyLogin): Promise<boolean> {
  try {
    const inside = input.outcome === "signed_in";
    const unchecked = inside && input.reasons.includes(UNCHECKED);
    const notify = unchecked || isBlockingRisk(input.reasons);
    if (!notify && !input.riskDetected) return false;
    const origin = input.from instanceof Request ? auditContextForRequest(input.from) : input.from;
    if (inside || input.proof === "password") {
      // A completion may happen on the approving device. Attribute it to the original sign-in.
      const state = auditRequestContext.getStore();
      await auditRequestContext.run({ ...state, ...origin, traceId: state?.traceId }, () => insertAuditEvent(env, {
        id: crypto.randomUUID(), actor_user_id: input.userId, target_user_id: input.userId,
        event_type: inside ? "authentication.risky_login_succeeded" : "authentication.risky_password_attempt",
        outcome: inside ? "success" : "failure", request_path: input.from instanceof Request ? new URL(input.from.url).pathname : "/api/security/step-up",
        event_context: { disposition: input.outcome, reasons: input.reasons, method: input.proof },
      })).catch((error: unknown) => console.error("risky login audit failed", error instanceof Error ? error.name : "UnknownError"));
    }
    if (!notify) return false;
    const now = new Date();
    const handled = await lastSignOut(env, input.userId);
    const since = (ms: number) => [new Date(now.getTime() - ms).toISOString(), handled].sort()[1]!;

    // Whoever leaves the device check out must not pass unseen, yet some browsers always block it: told once per address.
    if (unchecked && origin.ip && await env.DB.prepare("SELECT 1 FROM login_history WHERE user_id = ? AND ip = ? AND occurred_at > ? LIMIT 1")
      .bind(input.userId, origin.ip, since(90 * DAY_MS)).first()) return false;

    const kind = inside ? "risky_login_succeeded" : "risky_login_blocked";
    const { results: recent } = await env.DB.prepare(
      "SELECT created_at FROM user_notifications WHERE user_id = ? AND kind = ? AND created_at > ? ORDER BY created_at DESC",
    ).bind(input.userId, kind, since(DAY_MS)).all<{ created_at: string }>();
    const justTold = recent[0] !== undefined && Date.parse(recent[0].created_at) > now.getTime() - HOUR_MS;
    if (inside ? recent.length >= SUCCESSES_PER_DAY && justTold : recent.length >= ATTEMPTS_PER_DAY || justTold) return false;

    const user = await env.DB.prepare(
      'SELECT email, "phoneNumber" AS phone, "phoneNumberVerified" AS phoneVerified FROM "user" WHERE id = ?',
    ).bind(input.userId).first<{ email: string; phone: string | null; phoneVerified: number | boolean | null }>();
    if (!user) return false;

    const attempt = describeAttempt(origin, now);
    const ctx = { ...attempt, device: await deviceName(env, input.userId, input.visitorDigest, attempt.device) };
    const texted = input.outcome !== "waiting" && user.phone && (user.phoneVerified === true || user.phoneVerified === 1) && smsAvailable(env);
    // The short link exists only when it goes out: an unsent one could still be guessed.
    const links = await createSignOutLinks(env, input.userId, user, texted ? (passwordFirst(input.outcome, input.proof) ? "password" : "sign_out") : undefined);
    const text = alertMessages(env, input.reasons, ctx, input.outcome, {
      signOutUrl: links?.mail ?? null, textUrl: links?.text ?? null, proof: input.proof, ...(input.second ? { second: input.second } : {}),
    });
    await notifyUser(env, input.userId, { kind, title: text.title, body: text.notice, link: "/activity" });

    await afterResponse(async () => {
      await Promise.all([
        sendTransactionEmail(env, { to: user.email, ...text.mail })
          .catch((error) => console.error("risky login email failed", error instanceof Error ? error.message : String(error))),
        texted ? sendSms(env, { to: user.phone!, text: text.sms })
          // A provider's answer can repeat the phone number, so only the kind of failure is logged.
          .catch((error) => console.error("risky login text message failed", error instanceof Error ? error.name : "UnknownError")) : undefined,
      ]);
    });
    return true;
  } catch (error) {
    console.error("risky login alert failed", error instanceof Error ? error.message : String(error));
    return false;
  }
}

/** The session's owed factor was just answered: what was mailed as waiting has now signed in. */
export async function alertRiskyLoginFinished(env: Env, userId: string, sessionToken: string, reasons: readonly string[], second: string): Promise<void> {
  // A normal MFA requirement is not itself a detection. Risk-origin challenges record their own reasons.
  const riskDetected = reasons.length > 0 && !["mfa_required", "mfa_enrolled"].includes(reasons[0]!);
  if (!isBlockingRisk(reasons) && !riskDetected) return;
  // Where the sign-in came from, not where it was approved: that may be the phone.
  const row = await env.DB.prepare(
    "SELECT ip, user_agent, device_name, country, region, city, asn, as_organization, visitor_digest, method FROM login_history WHERE user_id = ? AND session_token_hash = ? ORDER BY occurred_at DESC LIMIT 1",
  ).bind(userId, await hashSessionToken(sessionToken)).first<{ ip: string | null; user_agent: string | null; device_name: string | null; country: string | null; region: string | null; city: string | null;
    asn: number | null; as_organization: string | null; visitor_digest: string | null; method: string | null }>().catch(() => null);
  const proof = (["passkey", "email", "sms"] as const).find((method) => method === row?.method) ?? "password";
  await alertRiskyLogin(env, {
    userId, reasons, outcome: "signed_in", proof, second, riskDetected, visitorDigest: row?.visitor_digest ?? null,
    from: {
      ip: row?.ip ?? null,
      device: row?.user_agent ? deviceLabel(row.user_agent, row.device_name) : null,
      geo: row ? { country: row.country, region: row.region, city: row.city, asn: row.asn === null ? null : String(row.asn), timezone: null, ...(row.as_organization ? { asOrganization: row.as_organization } : {}) } : null,
    },
  });
}
