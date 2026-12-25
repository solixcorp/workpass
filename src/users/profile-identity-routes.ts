import { Hono, type Context } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import { identifierKey } from "../auth/login-codes";
import type { Env } from "../env";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { renderMail } from "../mail/template";
import { beginCodeCheck, codeLock } from "../security/code-attempts";
import { consumeBudget } from "../security/rate-budget";
import { constantTimeTokenMatches } from "../security/tokens";
import { hashSessionToken } from "./login-history";
import { requireMe } from "./me-routes";
import { awaitNameRecord, impersonatedProfileWrite, requireFreshProfileProof, requireNameRecord } from "./profile-identity-proof";
import { identityConflict, identityRow, normalizeProfileEmail, normalizeProfileUsername, profileEmailDomainAllowed, writeProfileIdentity } from "./profile-identity";
import { LOCKED_FIELD_MESSAGES, selfEditLocks } from "./profile-lock";

type Ctx = Context<{ Bindings: Env }>;
type Me = Exclude<Awaited<ReturnType<typeof requireMe>>, Response>;
const TTL = 600;
const RESEND = 60;
const USERNAME_WRITES_PER_HOUR = 10;
const emailBucket = (userId: string) => `profile-email:${userId}`;
const fail = (status: number, reason: string, error: string, extra?: Record<string, unknown>, headers?: HeadersInit) =>
  Response.json({ error, reason, ...extra }, { status, headers });

async function gate(env: Env, me: Me, field: "email" | "username", name: (() => Promise<string | null>) | undefined): Promise<Response | null> {
  if (me.impersonated) return impersonatedProfileWrite();
  try {
    if ((await selfEditLocks(env))[field]) return fail(403, "field_locked", LOCKED_FIELD_MESSAGES[field], { field });
  } catch {
    return fail(500, "settings_unavailable", "설정을 확인하지 못했어요. 잠시 후 다시 시도하세요.");
  }
  const refused = await requireFreshProfileProof(env, me);
  // The password asked for now also registers the new sign-in name, so it is asked once.
  const requested = refused && name ? await name().catch(() => null) : null;
  if (requested) await awaitNameRecord(env, me, requested).catch(() => undefined);
  return refused;
}

async function auditChange(context: Ctx, field: "email" | "username", event: string, op: (me: Me) => Promise<Response>, name?: (me: Me) => Promise<string | null>) {
  context.header("Cache-Control", "no-store");
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  return auditStandaloneOperation(context.env, event, context.req.path, async () => ({
    response: await gate(context.env, me, field, name && (() => name(me))) ?? await op(me), actorUserId: me.userId, targetUserId: me.userId,
  }));
}

/** The sign-in name a request asks for, as the change itself would normalize it. */
async function requestedEmail(context: Ctx): Promise<string | null> {
  return normalizeProfileEmail((await context.req.json<{ email?: unknown }>().catch(() => null))?.email);
}
async function requestedUsername(context: Ctx, me: Me): Promise<string | null> {
  const current = await identityRow(context.env, me.userId);
  const username = current ? normalizeProfileUsername((await context.req.json<{ username?: unknown }>().catch(() => null))?.username, current.email) : null;
  return username && !username.includes("@") && username !== current?.username?.toLowerCase() ? username : null;
}

function sendLimit(reason: "too_soon" | "too_many", seconds: number): Response {
  return fail(429, reason, "잠시 후 코드를 다시 요청하세요.", { retryAfterSeconds: seconds }, { "Retry-After": String(seconds) });
}

const domainDenied = () => fail(403, "domain_not_allowed", "허용된 이메일 도메인이 아니에요.");
const unavailable = () => fail(503, "unavailable", "이메일을 확인할 수 없어요. 잠시 후 다시 시도하세요.");
const noCode = () => fail(400, "no_code", "먼저 인증 코드를 요청하세요.");

export const profileIdentityRoutes = new Hono<{ Bindings: Env }>();

profileIdentityRoutes.post("/api/me/email/send-code", (c) => auditChange(c, "email", "identity.user.email_code_sent", async (me) => {
  const env = c.env;
  const body = await c.req.json<{ email?: unknown }>().catch(() => null);
  const email = normalizeProfileEmail(body?.email);
  if (!email) return fail(400, "invalid_email", "올바른 이메일 주소를 입력하세요.");
  const current = await identityRow(env, me.userId);
  if (!current) return fail(404, "not_found", "계정을 찾을 수 없어요.");
  if (email === current.email.toLowerCase()) return fail(409, "unchanged", "현재 이메일과 같아요.");
  if (!await profileEmailDomainAllowed(env, email)) return domainDenied();
  if (!transactionEmailAvailable(env)) return unavailable();
  const locked = await codeLock(env, emailBucket(me.userId));
  if (locked) return locked;
  // The password must work with the new address the moment it is confirmed.
  const unregistered = await requireNameRecord(env, me, email);
  if (unregistered) return unregistered;

  const db = env.DB;
  const now = Date.now();
  const open = await db.prepare("SELECT sent_at AS sentAt FROM profile_email_changes WHERE user_id = ?").bind(me.userId).first<{ sentAt: string }>();
  const remaining = open ? RESEND - Math.floor((now - Date.parse(open.sentAt)) / 1000) : 0;
  if (remaining > 0) return sendLimit("too_soon", remaining);
  for (const key of [emailBucket(me.userId), await identifierKey(env, "profile-email-destination", email)]) {
    const budget = await consumeBudget(env, key, 5, 60 * 60_000);
    if (!budget) return unavailable();
    if (!budget.allowed) return sendLimit("too_many", budget.retryAfter);
  }

  const id = crypto.randomUUID();
  const sessionDigest = await hashSessionToken(me.sessionToken);
  const reserved = await db.prepare(`INSERT INTO profile_email_changes (user_id, session_digest, old_email, email, id, code_hash, sent_at, expires_at)
    SELECT ?, ?, ?, ?, ?, '', ?, ? WHERE EXISTS (SELECT 1 FROM "user" WHERE id = ? AND email = ?)
    ON CONFLICT(user_id) DO UPDATE SET session_digest = excluded.session_digest, old_email = excluded.old_email,
      email = excluded.email, id = excluded.id, code_hash = '', sent_at = excluded.sent_at, expires_at = excluded.expires_at
    WHERE profile_email_changes.sent_at <= ?`)
    .bind(me.userId, sessionDigest, current.email, email, id, new Date(now).toISOString(), new Date(now + TTL * 1000).toISOString(),
      me.userId, current.email, new Date(now - RESEND * 1000).toISOString()).run();
  if (reserved.meta.changes !== 1) return sendLimit("too_soon", RESEND);

  const digits = new Uint32Array(1);
  do { crypto.getRandomValues(digits); } while (digits[0]! >= 4_294_000_000);
  const code = String(digits[0]! % 1_000_000).padStart(6, "0");
  try {
    // Ownership is deliberately never looked up here. Every allowed address
    // receives the same code, and the same response goes to the browser.
    await sendTransactionEmail(env, { to: email, ...renderMail(env, {
      title: "새 이메일 주소를 확인하세요",
      lines: ["WorkPass에 이 코드를 10분 안에 입력하세요."], code,
      notes: ["요청하지 않았다면 이 메일을 무시하세요. 코드는 누구에게도 알려 주지 마세요."],
    }) });
  } catch {
    await db.prepare("DELETE FROM profile_email_changes WHERE user_id = ? AND id = ?").bind(me.userId, id).run();
    return fail(502, "delivery_failed", "코드를 보내지 못했어요. 잠시 후 다시 시도하세요.");
  }
  const hash = await identifierKey(env, "profile-email-code", `${id}:${code}`);
  const saved = await db.prepare("UPDATE profile_email_changes SET code_hash = ? WHERE user_id = ? AND id = ?").bind(hash, me.userId, id).run();
  return saved.meta.changes === 1 ? c.json({ sent: true, expiresInSeconds: TTL }) : identityConflict("stale");
}, () => requestedEmail(c)));

profileIdentityRoutes.post("/api/me/email/verify", (c) => auditChange(c, "email", "identity.user.email_changed", async (me) => {
  const env = c.env;
  const db = env.DB;
  const body = await c.req.json<{ code?: unknown }>().catch(() => null);
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!/^\d{6}$/.test(code)) return fail(400, "invalid_code", "6자리 코드를 입력하세요.");
  const check = await beginCodeCheck(env, emailBucket(me.userId));
  if (check instanceof Response) return check;
  const sessionDigest = await hashSessionToken(me.sessionToken);
  const pending = await db.prepare(`SELECT id, code_hash AS hash, old_email AS oldEmail, email, expires_at AS expiresAt
    FROM profile_email_changes WHERE user_id = ? AND session_digest = ? AND code_hash != ''`)
    .bind(me.userId, sessionDigest).first<{ id: string; hash: string; oldEmail: string; email: string; expiresAt: string }>();
  if (!pending || Date.parse(pending.expiresAt) <= Date.now()) {
    await check.cancel();
    return pending ? fail(400, "expired", "코드가 만료됐어요. 새 코드를 요청하세요.") : noCode();
  }
  if (!constantTimeTokenMatches(await identifierKey(env, "profile-email-code", `${pending.id}:${code}`), pending.hash)) {
    const locked = await check.wrong();
    return locked ?? fail(400, "wrong", "코드가 맞지 않아요.", { attemptsLeft: check.remaining });
  }
  const spent = await db.prepare("UPDATE profile_email_changes SET code_hash = '' WHERE user_id = ? AND id = ? AND code_hash = ? AND expires_at > ?")
    .bind(me.userId, pending.id, pending.hash, new Date().toISOString()).run();
  if (spent.meta.changes !== 1) { await check.cancel(); return noCode(); }
  await check.success();
  if (!await profileEmailDomainAllowed(env, pending.email)) return domainDenied();
  const current = await identityRow(env, me.userId);
  if (!current || current.email !== pending.oldEmail) return identityConflict("stale");
  const result = await writeProfileIdentity(env, current, { email: pending.email }, { admin: false, token: me.sessionToken, emailProof: pending.id });
  return result === "saved" ? c.json({ verified: true, email: pending.email }) : identityConflict(result);
}));

profileIdentityRoutes.put("/api/me/username", (c) => auditChange(c, "username", "identity.user.username_changed", async (me) => {
  const budget = await consumeBudget(c.env, `profile-username:${me.userId}`, USERNAME_WRITES_PER_HOUR, 60 * 60_000);
  if (!budget) return fail(503, "budget_unavailable", "변경을 요청할 수 없어요. 잠시 후 다시 시도하세요.");
  if (!budget.allowed) return fail(429, "too_many", "잠시 후 로그인 이름을 다시 바꾸세요.",
    { retryAfterSeconds: budget.retryAfter }, { "Retry-After": String(budget.retryAfter) });
  const body = await c.req.json<{ username?: unknown }>().catch(() => null);
  const current = await identityRow(c.env, me.userId);
  if (!current) return fail(404, "not_found", "계정을 찾을 수 없어요.");
  const username = normalizeProfileUsername(body?.username, current.email);
  if (!username) return fail(400, "invalid_username", "사용할 수 있는 로그인 이름을 입력하세요.");
  // A mail-shaped login name is no sign-in name of its own (the address is).
  if (!username.includes("@") && username !== current.username?.toLowerCase()) {
    // A name somebody has is refused before the password is asked again.
    if (await c.env.DB.prepare('SELECT 1 FROM "user" WHERE lower(username) = ? AND id != ?').bind(username, me.userId).first()) {
      return identityConflict("username_conflict");
    }
    const unregistered = await requireNameRecord(c.env, me, username);
    if (unregistered) return unregistered;
  }
  const result = await writeProfileIdentity(c.env, current, { username }, { admin: false, token: me.sessionToken });
  return result === "saved" ? c.json({ saved: true, username }) : identityConflict(result);
}, (me) => requestedUsername(c, me)));
