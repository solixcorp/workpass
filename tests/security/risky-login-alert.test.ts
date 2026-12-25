import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { auditContextForRequest } from "../../src/audit/request-context";
import { alertMessages, alertRiskyLogin, describeAttempt } from "../../src/security/risky-login-alert";
import { isBlockingRisk, keptReasons } from "../../src/security/blocking-reasons";
import { createTestD1 } from "../test-d1";

const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0 Safari/537.36";

function attempt(cf: Record<string, unknown> | null = { city: "Seoul", country: "KR", asn: 4766, asOrganization: "Korea Telecom" }) {
  const request = new Request("https://auth.test/api/opaque/auth/finish", {
    method: "POST", headers: { "cf-connecting-ip": "211.108.12.34", "user-agent": UA },
  });
  if (cf) Object.defineProperty(request, "cf", { value: cf, enumerable: true });
  return request;
}

const from = (cf?: Record<string, unknown> | null) => auditContextForRequest(attempt(cf));

test("only blocking verdicts trigger an alert", () => {
  expect(isBlockingRisk(["bot_detected", "untrusted_device"])).toBe(true);
  expect(isBlockingRisk(["tor_network_detected"])).toBe(true);
  expect(isBlockingRisk(["untrusted_device", "vpn_detected"])).toBe(false);
  expect(isBlockingRisk([])).toBe(false);
});

test("the message names the full IP, the place and a short device", () => {
  const ctx = describeAttempt(from(), new Date("2026-11-14T06:16:00Z"));
  expect(ctx).toEqual({ ip: "211.108.12.34 (AS4766, Korea Telecom)", place: "Seoul, Korea", device: "Mac · Chrome 120", when: "2026-11-14 15:16 (한국 시간)" });
  const text = alertMessages({ AUTH_BASE_URL: "https://auth.solixllc.com" } as Env, ["bot_detected"], ctx);
  expect(text.mail.subject).toBe("봇으로 의심되는 로그인을 막았어요");
  for (const part of ["211.108.12.34", "Seoul, Korea", "Mac · Chrome 120", "https://auth.solixllc.com/security"]) { expect(text.mail.text).toContain(part); expect(text.mail.html).toContain(part); }
  // One SMS: what happened and what to do, nothing of where it came from.
  expect(text.sms).toBe("[WorkPass] 위험 로그인 막았어요\n본인 아니면 비번 변경\nhttps://auth.solixllc.com/security");
  expect(alertMessages({ AUTH_BASE_URL: "https://x.test" } as Env, ["tor_network_detected"], ctx).mail.text).toContain("Tor");
});

test("a missing edge location reads as unknown, and a city is optional", () => {
  expect(describeAttempt(from(null)).place).toBe("알 수 없음");
  expect(describeAttempt(from({ country: "JP" })).place).toBe("Japan");
});

for (const provider of ["webhook", "cloudflare"]) test(`the owner gets one ${provider} alert per hour and an app notice, and no soft alerts`, async () => {
  const { db } = createTestD1();
  const sent: Array<{ to: string; subject: string }> = [];
  const hook = "https://mail.test/hook";
  const env = {
    DB: db, AUTH_SECRET: "alert-secret-0123456789abcdef-0123456789abcdef", AUTH_BASE_URL: "https://auth.test",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    INVITATION_EMAIL_WEBHOOK_URL: hook, MAIL_FROM: "noreply@auth.test",
  } as unknown as Env;
  if (provider === "cloudflare") {
    env.MAIL_PROVIDER = "cloudflare";
    env.EMAIL = { async send({ to, subject }) { sent.push({ to, subject }); return { messageId: "alert-id" }; } };
  }
  let webhookCalls = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) === hook) { webhookCalls++; const body = JSON.parse(String(init?.body)); sent.push({ to: body.to, subject: body.subject }); return new Response("ok"); }
    return realFetch(input, init);
  }) as typeof fetch;
  try {
    expect((await worker.fetch(new Request("https://auth.test/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } }), env)).status).toBe(200);
    const now = new Date().toISOString();
    await db.prepare('INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt") VALUES (?, ?, ?, 1, ?, ?)').bind("u1", "A", "a@solix.kr", now, now).run();

    await alertRiskyLogin(env, { userId: "u1", from: attempt(), outcome: "blocked", proof: "password", reasons: ["untrusted_device"] });
    expect(sent).toHaveLength(0);

    await alertRiskyLogin(env, { userId: "u1", from: attempt(), outcome: "blocked", proof: "password", reasons: ["bot_detected", "tampering_detected"] });
    expect(sent).toEqual([{ to: "a@solix.kr", subject: "봇으로 의심되는 로그인을 막았어요" }]);
    expect(webhookCalls).toBe(provider === "cloudflare" ? 0 : 1);
    const notice = await db.prepare("SELECT kind, body FROM user_notifications WHERE user_id = 'u1'").first<{ kind: string; body: string }>();
    expect(notice?.kind).toBe("risky_login_blocked");
    expect(notice?.body).toContain("211.108.12.34");

    await alertRiskyLogin(env, { userId: "u1", from: attempt(), outcome: "blocked", proof: "password", reasons: ["bot_detected"] });
    expect(sent).toHaveLength(1);
    await alertRiskyLogin(env, { userId: "missing", from: attempt(), outcome: "blocked", proof: "password", reasons: ["bot_detected"] });
    expect(sent).toHaveLength(1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a sign-in that went through is told as such, with signing out as the first thing to do", () => {
  const ctx = describeAttempt(from(), new Date("2026-11-14T06:16:00Z"));
  const signOutUrl = "https://auth.test/sign-out#AAAAAAAAAAAAAAAAAAAAAA";
  const env = { AUTH_BASE_URL: "https://auth.test" } as Env;
  const textUrl = "https://auth.test/t/K7MX4PQA";
  const { mail, sms, notice } = alertMessages(env, ["bot_detected"], ctx, "signed_in", { signOutUrl, textUrl, proof: "passkey" });
  expect(mail.subject).toBe("봇으로 의심되는 로그인이 성공했어요");
  expect(mail.text).toContain("인증 방법: 패스키");
  expect(mail.text.indexOf(signOutUrl)).toBeLessThan(mail.text.indexOf("https://auth.test/security"));
  expect(mail.html).toContain(`href="${signOutUrl}"`);
  expect(sms).toBe(`[WorkPass] 위험 로그인 있었어요\n본인 아니면 로그아웃\n${textUrl}`);
  expect(notice).toEndWith("로그인이 성공했어요.");

  const refused = alertMessages(env, ["bot_detected"], ctx, "blocked", { signOutUrl });
  expect(refused.mail.text.indexOf("https://auth.test/security?view=password")).toBeLessThan(refused.mail.text.indexOf(signOutUrl));
  expect(refused.sms).not.toContain("sign-out");
  // The link could not be stored: the mail still goes out, with the password first.
  const plain = alertMessages(env, ["bot_detected"], ctx, "signed_in");
  expect(plain.mail.text).toContain("https://auth.test/security");
  expect(plain.mail.text + plain.sms).not.toContain("로그아웃");
  // A code by mail that someone else used says nothing about the password.
  const byMail = alertMessages(env, ["tor_network_detected"], ctx, "blocked", { proof: "email" });
  expect(byMail.mail.text + byMail.sms).toContain("내 메일을 보고");
  expect(byMail.mail.text + byMail.sms).not.toContain("비밀번호가 노출");
  expect(byMail.mail.text).toContain("다른 인터넷에서");
});

test("each cause is named for what it is", () => {
  const ctx = describeAttempt(from());
  const env = { AUTH_BASE_URL: "https://auth.test" } as Env;
  const reasons = ["bot_detected", "tor_network_detected", "impossible_travel", "datacenter_ip_detected"];
  expect(new Set(reasons.map((reason) => alertMessages(env, [reason], ctx).mail.subject)).size).toBe(4);
  expect(alertMessages(env, ["impossible_travel"], ctx).mail.text).not.toContain("Tor");
});

test("what the owner must hear of is kept, behind the reason that words the screen", () => {
  expect(keptReasons(["mfa_enrolled", "a", "b", "c", "d", "e", "impossible_travel"])).toEqual(["mfa_enrolled", "impossible_travel", "a", "b", "c"]);
  expect(keptReasons([])).toEqual([]);
});
