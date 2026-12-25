import { expect, test } from "bun:test";
import { duration, invitationMail, passwordLinkMail, policyMail, ruleEventMail, secondFactorCodeMail, securityChangeMail, testMail } from "../../src/mail/messages";
import { auditRequestContext } from "../../src/audit/request-context";
import { ensureApplicationTables } from "../../src/db/schema";
import { dispatchPendingEventNotifications } from "../../src/policies/notifications";
import { hashSessionToken, recordLogin } from "../../src/users/login-history";
import { notifySecurity } from "../../src/users/notifications";
import { notifySecurityEvent, trustedDeviceAdded } from "../../src/users/security-notices";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

const env = { AUTH_BASE_URL: "https://auth.test" } as Env;

test("every mail says the same thing as text and as HTML, and loads only our logo", () => {
  const url = "https://auth.test/activate#token";
  const mails = [
    secondFactorCodeMail(env, "482913", 3), passwordLinkMail(env, { url, minutes: 1440, asked: true }),
    invitationMail(env, { organization: "Team", admin: false, token: "tok", expiresAt: "2026-12-31T00:00:00Z" }),
    securityChangeMail(env, "password", { byAdmin: false, facts: [["IP", "192.0.2.1"]] }),
    ruleEventMail(env, { id: "e1", type: "app.create", at: "2026-12-24T00:00:00Z", ip: null }), testMail(env),
  ];
  for (const { subject, text, html } of mails) {
    expect(subject).not.toMatch(/[\[\]]/);
    for (const line of text.split("\n").filter((entry) => entry && entry !== "--" && !/^(「|[^ ]+( [^ ]+)?: )/.test(entry))) expect(html).toContain(line);
    expect([...html.matchAll(/<img[^>]+src="([^"]+)"/g)].map((match) => match[1])).toEqual(["https://auth.test/mail-logo.png"]);
    expect(html).not.toMatch(/<(script|style|link|svg|form)\b/i);
    // Gmail cuts a mail off at 102 KB.
    expect(html.length).toBeLessThan(20_000);
  }
});

test("names and messages from outside stay text", () => {
  const evil = '"><img src=x onerror=1><a href="https://evil.test">';
  for (const { html } of [
    policyMail(env, evil, evil),
    invitationMail(env, { organization: evil, admin: true, token: "t", expiresAt: "2026-12-31T00:00:00Z" }),
  ]) {
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain('href="https://evil.test"');
  }
});

test("the invitation code stays out of server logs, and times are exact", () => {
  const { text } = invitationMail(env, { organization: "Team", admin: false, token: "a b", expiresAt: "2026-12-31T00:00:00Z" });
  expect(text).toContain("https://auth.test/accounts#invite=a%20b");
  expect([3, 60, 90, 1440, 2880, 4320].map(duration)).toEqual(["3분", "1시간", "90분", "24시간", "2일", "3일"]);
});

test("a policy's own words are sent unchanged", () => {
  expect(policyMail(env, "Weekly report", "one\ntwo\n\nthree")).toMatchObject({ subject: "Weekly report", text: "one\ntwo\n\nthree" });
});

async function mailbox() {
  const { db, sqlite } = createTestD1();
  const sent: Array<{ to: string; subject: string; text: string }> = [];
  const mailing = { ...env, DB: db, MAIL_PROVIDER: "cloudflare", MAIL_FROM: "noreply@auth.test",
    EMAIL: { async send(mail: { to: string; subject: string; text: string }) { sent.push(mail); return { messageId: "m" }; } } } as unknown as Env;
  await ensureApplicationTables(mailing);
  sqlite.exec(`CREATE TABLE IF NOT EXISTS "user" (id TEXT PRIMARY KEY NOT NULL, email TEXT, name TEXT, username TEXT);
    INSERT INTO "user" (id, email) VALUES ('u1', 'a@auth.test');`);
  return { mailing, sqlite, sent };
}

const TOKEN = "session-token-0123456789";
const from = { ip: "192.0.2.7", geo: { country: "KR", region: null, city: "Seoul", asn: "4766", asOrganization: "Korea Telecom", timezone: null }, device: "Mac OS X Chrome",
  session: { userId: "u1", token: TOKEN, impersonatedBy: null, issued: false, privileged: false } };
/** The facts of a mail, in their order. */
const factsOf = (mail: { text: string }) => mail.text.split("\n").filter((line) => /^(인증 수단|추가한 기기|시각|IP|위치|기기): /.test(line)).map((line) => line.startsWith("시각") ? "시각" : line);

test("the owner is mailed once when the password changes, with where from only for their own change", async () => {
  const { mailing, sqlite, sent } = await mailbox();
  const event = (type: string, context?: Record<string, unknown>) => auditRequestContext.run(from, () => notifySecurityEvent(mailing, type, "u1", context));

  await event("identity.user.password_change.success_or_failure");
  await event("opaque.register.finish");
  expect(sent.map(({ to, subject }) => [to, subject])).toEqual([["a@auth.test", "비밀번호가 바뀌었어요"]]);
  expect(factsOf(sent[0]!)).toEqual(["시각", "IP: 192.0.2.7 (AS4766, Korea Telecom)", "위치: Seoul, Korea", "기기: macOS Chrome"]);

  await event("mfa.admin_reset", { factorChanged: false });
  expect(sent).toHaveLength(1);
  await event("mfa.admin_reset", { factorChanged: true });
  expect(sent[1]!.subject).toBe("2차 인증 수단이 삭제됐어요: 패스키를 뺀 전부");
  expect(sent[1]!.text).toContain("관리자가");
  expect(factsOf(sent[1]!)).toEqual(["인증 수단: 패스키를 뺀 전부", "시각"]);

  await event("identity.user.sessions_revoke.success_or_failure");
  expect(sent).toHaveLength(2);
  (mailing as { EMAIL: unknown }).EMAIL = { async send() { throw new Error("down"); } };
  await event("mfa.hotp.enroll_verified");
  expect(sqlite.query("SELECT count(*) AS n FROM user_notifications WHERE user_id = 'u1'").get()).toEqual({ n: 4 });
});

test("every factor is mailed by name, also within a minute, with the registered device it was changed on", async () => {
  const { mailing, sqlite, sent } = await mailbox();
  sqlite.query("INSERT INTO login_history (id, user_id, occurred_at, session_token_hash, visitor_digest) VALUES ('l', 'u1', 'x', ?, 'd')").run(await hashSessionToken(TOKEN));
  sqlite.exec("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at) VALUES ('t', 'u1', 'd', '회사 노트북', 'x', 'x', '2999-01-01')");
  const named: Array<[string, string]> = [
    ["authentication.passkey.registration.success_or_failure", "패스키"], ["mfa.hotp.enroll_verified", "보안 토큰"],
    ["mfa.otp.enroll_verified", "일회용 코드"], ["mfa.hotp.remove", "보안 토큰"],
  ];
  for (const [type] of named) await auditRequestContext.run(from, () => notifySecurityEvent(mailing, type, "u1", { factorChanged: true }));
  expect(sent.map((mail) => factsOf(mail)[0])).toEqual(named.map(([, factor]) => `인증 수단: ${factor}`));
  for (const mail of sent) expect(factsOf(mail).at(-1)).toBe("기기: 등록된 기기 · 회사 노트북");
  expect(sqlite.query("SELECT count(*) AS n FROM user_notifications WHERE user_id = 'u1'").get()).toEqual({ n: 2 });

  // A trusted device stands in for a factor: each one is told as well.
  for (const label of ["집 컴퓨터", "휴대폰"]) await auditRequestContext.run(from, () => notifySecurity(mailing, "u1", trustedDeviceAdded(label)));
  expect(sent.slice(-2).map((mail) => [mail.subject, factsOf(mail)[0]])).toEqual([
    ["신뢰하는 기기가 추가됐어요: 집 컴퓨터", "추가한 기기: 집 컴퓨터"], ["신뢰하는 기기가 추가됐어요: 휴대폰", "추가한 기기: 휴대폰"]]);

  // The same cookie says nothing about somebody else.
  sqlite.exec(`INSERT INTO "user" (id, email) VALUES ('u2', 'b@auth.test')`);
  await auditRequestContext.run(from, () => notifySecurityEvent(mailing, "mfa.hotp.enroll_verified", "u2"));
  expect(factsOf(sent.at(-1)!).at(-1)).toBe("기기: macOS Chrome");
});

test("a new device is mailed with what is known of it, but not on top of a risky sign-in that was just reported", async () => {
  const { mailing, sqlite, sent } = await mailbox();
  const login = (country: string, digest: string | null, told: boolean) => auditRequestContext.run(from, () =>
    recordLogin(mailing, { headers: new Headers({ "user-agent": "Macintosh Chrome/1" }), cf: { country } }, "u1", "password", "fresh", digest, told));
  const notices = () => sqlite.query("SELECT count(*) AS n FROM user_notifications WHERE kind = 'security_new_device'").get();
  await login("KR", "d1", false);
  await login("US", "d2", true);
  expect(sent).toHaveLength(0);
  expect(notices()).toEqual({ n: 0 });
  expect(sqlite.query("SELECT count(*) AS n FROM login_history").get()).toEqual({ n: 2 });

  await login("JP", "d3", false);
  expect(sent.map((mail) => [mail.subject, factsOf(mail).at(-1)])).toEqual([["새 기기에서 로그인했어요", "기기: 등록되지 않은 기기 · macOS Chrome"]]);
  expect(notices()).toEqual({ n: 1 });
});

test("a rule's mail names the network of the activity", async () => {
  const { mailing, sqlite, sent } = await mailbox();
  sqlite.exec(`INSERT INTO notification_rules (id, name, transports, enabled, created_by, created_at) VALUES ('r', 'r', '[{"kind":"email","to":"ops@auth.test"}]', 1, 'a', 'x')`);
  const contexts = [JSON.stringify({ geo: { asn: "4766", asOrganization: "Korea Telecom" } }), "not json", null];
  for (const [index, context] of contexts.entries()) {
    sqlite.query(`INSERT INTO audit_events (id, occurred_at, event_type, outcome, request_path, client_ip, event_context, log_pos, content_hash)
      VALUES (?, '2026-12-24T00:00:00Z', 'app.create', 'success', '/x', '192.0.2.7', ?, ?, 'h')`).run(`e${index}`, context, index + 1);
    sqlite.query("INSERT INTO pending_event_notifications (id, rule_id, event_id, created_at) VALUES (?, 'r', ?, ?)").run(`p${index}`, `e${index}`, String(index));
  }
  expect(await dispatchPendingEventNotifications(mailing)).toEqual({ dispatched: 3, skipped: 0 });
  expect(sent.map((mail) => factsOf(mail).at(-1))).toEqual(["IP: 192.0.2.7 (AS4766, Korea Telecom)", "IP: 192.0.2.7", "IP: 192.0.2.7"]);
});
