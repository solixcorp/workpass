/**
 * What a signed-in person sees about themselves: notifications, their profile
 * and phone number, recent sign-ins with security events, reports of
 * activity they do not recognise, and requests for an app they cannot open.
 */

import { Hono } from "hono";
import { createAuth } from "../auth/config";
import { auditStandaloneOperation } from "../audit/store";
import { auditClientGeo } from "../audit/request-context";
import type { Env } from "../env";
import { describeDevice } from "./device";
import { categoryOfKind, notifyAdmins, notifyUser } from "./notifications";
import { sendPhoneCode, verifyPhoneCode } from "./phone-verification";
import { beginCodeCheck, codeLock, phoneBucket } from "../security/code-attempts";
import { smsOtpAvailable } from "../sms/verification";
import { readTelegramUsername, validateProfile, writeUserColumns } from "./profile";
import { pictureFailure, readPictureUpload, recognizedPicture, removePicture, storePicture } from "./picture";
import { LOCKED_FIELD_MESSAGES, lockedChange, locksFromEnv, selfEditLocks, type ProfileLocks } from "./profile-lock";
import { hashSessionToken } from "./login-history";
import { sessionChallengeBlocks, usableSecondFactors } from "../security/step-up";
import { mayEnrollFactor } from "../mfa/second-factor";
import { heldSecondFactors } from "../mfa/policy";
import { consumeBudget } from "../security/rate-budget";

export const meRoutes = new Hono<{ Bindings: Env }>();

meRoutes.use("/api/me/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

type Me = { userId: string; name: string; email: string; sessionToken: string };

async function requireMe(context: { env: Env; req: { raw: { headers: Headers }; method: string; header: (name: string) => string | undefined } }): Promise<Me | Response> {
  const session = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  if (!session) return Response.json({ error: "로그인이 필요합니다." }, { status: 401 });
  if (context.req.method !== "GET" && context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) {
    return Response.json({ error: "요청을 처리할 수 없습니다." }, { status: 403 });
  }
  // A session that still owes its second factor was issued for the password
  // alone; it can look, but changing the account (deleting a security notice,
  // swapping the phone that receives codes) waits until the challenge is met.
  if (context.req.method !== "GET" && await sessionChallengeBlocks(context.env, session.session.token)) {
    return Response.json({ error: "추가 인증을 마친 뒤 다시 시도하세요.", code: "step_up_required" }, { status: 403 });
  }
  return { userId: session.user.id, name: session.user.name, email: session.user.email, sessionToken: session.session.token };
}

/**
 * The verified phone receives second-factor codes (it is chosen before the
 * account email) and answers app policies that ask for SMS. Once the account
 * holds any factor, changing or verifying the number is changing a factor, so
 * it takes the same fresh password and second check as adding one. A verified
 * number counts as a factor when it is being replaced, not when the number in
 * question is the one being proved. Returns a rejection, or null to continue.
 */
async function phoneChangeGate(env: Env, me: Me, countPhone: boolean): Promise<Response | null> {
  try {
    if (!(await accountHoldsFactor(env, me.userId, countPhone))) return null;
    if (await mayEnrollFactor(env, { user: { id: me.userId }, session: { token: me.sessionToken } })) return null;
  } catch {
    return Response.json({ error: "확인 상태를 불러오지 못했어요. 잠시 후 다시 시도하세요." }, { status: 503 });
  }
  return Response.json({ error: "휴대전화 번호를 바꾸려면 본인 확인이 필요해요.", code: "verification_required" }, { status: 403 });
}

async function accountHoldsFactor(env: Env, userId: string, countPhone: boolean): Promise<boolean> {
  if (heldSecondFactors(await usableSecondFactors(env, userId)).length > 0) return true;
  const row = await env.DB.prepare(
    `SELECT "twoFactorEnabled" AS enabled, "phoneNumberVerified" AS phoneVerified,
            EXISTS (SELECT 1 FROM "passkey" WHERE "userId" = "user".id) AS passkey,
            EXISTS (SELECT 1 FROM mfa_hotp_tokens WHERE user_id = "user".id AND verified = 1) AS hotp
     FROM "user" WHERE id = ?`,
  ).bind(userId).first<{ enabled: number | null; phoneVerified: number | null; passkey: number; hotp: number }>();
  if (!row) throw new Error("Missing user");
  return Boolean(row.enabled) || (countPhone && row.phoneVerified === 1) || Boolean(row.passkey) || Boolean(row.hotp);
}

/** Per-person hourly cap on messages that land in administrators' inboxes. */
async function messageBudget(env: Env, me: Me, kind: string): Promise<Response | null> {
  const budget = await consumeBudget(env, `me_${kind}:${me.userId}`, MESSAGES_PER_HOUR, 60 * 60 * 1000);
  if (!budget) return Response.json({ error: "요청을 처리할 수 없어요. 잠시 후 다시 시도하세요." }, { status: 503 });
  if (!budget.allowed) {
    return Response.json({ error: "요청이 너무 많아요. 잠시 후 다시 시도하세요." }, { status: 429, headers: { "Retry-After": String(budget.retryAfter) } });
  }
  return null;
}

const MESSAGES_PER_HOUR = 10;

const rows = async <T>(promise: Promise<{ results: T[] }>): Promise<T[]> => promise.then((r) => r.results).catch(() => []);

meRoutes.get("/api/me/notifications", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const pageParam = context.req.query("page");
  if (pageParam === undefined) {
    const notifications = await rows(context.env.DB.prepare(
    `SELECT id, kind, title, body, link, created_at AS createdAt, read_at AS readAt
     FROM user_notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`,
  ).bind(me.userId).all<{ id: string; kind: string; title: string; body: string; link: string | null; createdAt: string; readAt: string | null }>());
    return context.json({ notifications: notifications.map((n) => ({ ...n, category: categoryOfKind(n.kind) })), unread: notifications.filter((n) => !n.readAt).length });
  }
  const page = Number(pageParam);
  const limit = Number(context.req.query("limit") ?? "25");
  const category = context.req.query("category");
  if (!/^\d+$/.test(pageParam) || !Number.isSafeInteger(page) || page < 1 || !Number.isSafeInteger(limit) || limit < 1 || limit > 100 || (category !== undefined && !["security", "apps", "requests"].includes(category)) || !Number.isSafeInteger((page - 1) * limit)) {
    return context.json({ error: "올바르지 않은 요청입니다." }, 400);
  }
  const filter = category === "apps" ? " AND kind = 'app_assigned'" : category === "requests" ? " AND kind IN ('access_request', 'app_request')" : category === "security" ? " AND kind NOT IN ('app_assigned', 'access_request', 'app_request')" : "";
  const where = `user_id = ?${context.req.query("unread") === "1" ? " AND read_at IS NULL" : ""}${filter}`;
  const db = context.env.DB;
  const [notifications, total, unread] = await Promise.all([
    rows(db.prepare(`SELECT id, kind, title, body, link, created_at AS createdAt, read_at AS readAt FROM user_notifications WHERE ${where} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`).bind(me.userId, limit, (page - 1) * limit).all<{ id: string; kind: string; title: string; body: string; link: string | null; createdAt: string; readAt: string | null }>()),
    db.prepare(`SELECT COUNT(*) AS n FROM user_notifications WHERE ${where}`).bind(me.userId).first<{ n: number }>(),
    db.prepare("SELECT COUNT(*) AS n FROM user_notifications WHERE user_id = ? AND read_at IS NULL").bind(me.userId).first<{ n: number }>(),
  ]);
  return context.json({ notifications: notifications.map((n) => ({ ...n, category: categoryOfKind(n.kind) })), unread: unread?.n ?? 0, total: total?.n ?? 0, page, limit });
});

meRoutes.delete("/api/me/notifications/:id", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const result = await context.env.DB.prepare("DELETE FROM user_notifications WHERE user_id = ? AND id = ?").bind(me.userId, context.req.param("id")).run();
  if (!result.meta.changes) return context.json({ error: "알림을 찾을 수 없습니다." }, 404);
  return context.json({ deleted: true });
});

meRoutes.delete("/api/me/notifications", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  if (context.req.query("read") !== "1") return context.json({ error: "읽은 알림만 삭제할 수 있습니다." }, 400);
  const result = await context.env.DB.prepare("DELETE FROM user_notifications WHERE user_id = ? AND read_at IS NOT NULL").bind(me.userId).run();
  return context.json({ deleted: result.meta.changes });
});

const categories = [
  { id: "security", label: "보안", description: "계정과 보안 활동 알림", locked: true },
  { id: "apps", label: "앱", description: "새로 사용할 수 있는 앱 알림", locked: false },
  { id: "requests", label: "접근 요청", description: "앱과 접근 요청 알림", locked: false },
] as const;

meRoutes.get("/api/me/notification-preferences", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const prefs = await context.env.DB.prepare("SELECT category, enabled FROM notification_preferences WHERE user_id = ?").bind(me.userId).all<{ category: string; enabled: number }>();
  return context.json({ categories: categories.map((c) => ({ ...c, enabled: c.locked || prefs.results.find((p) => p.category === c.id)?.enabled !== 0 })) });
});

meRoutes.put("/api/me/notification-preferences", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = await context.req.json().catch(() => null) as { categories?: unknown } | null;
  const value = body?.categories;
  if (!value || typeof value !== "object" || Array.isArray(value)) return context.json({ error: "올바르지 않은 요청입니다." }, 400);
  const entries = Object.entries(value);
  if (entries.some(([key]) => key === "security")) return context.json({ error: "보안 알림은 끌 수 없습니다." }, 400);
  if (entries.some(([key, enabled]) => !["apps", "requests"].includes(key) || typeof enabled !== "boolean")) return context.json({ error: "올바르지 않은 요청입니다." }, 400);
  const now = new Date().toISOString();
  if (entries.length) await context.env.DB.batch(entries.map(([key, enabled]) => context.env.DB.prepare(
    `INSERT INTO notification_preferences (user_id, category, enabled, updated_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(user_id, category) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at`,
  ).bind(me.userId, key, enabled ? 1 : 0, now)));
  return context.json({ saved: true });
});

/** Mark some notifications (or all) as read. */
meRoutes.post("/api/me/notifications/read", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = (await context.req.json().catch(() => null)) as { ids?: unknown } | null;
  const now = new Date().toISOString();
  if (Array.isArray(body?.ids) && body!.ids.length > 0) {
    const ids = (body!.ids as unknown[]).filter((id): id is string => typeof id === "string").slice(0, 50);
    if (ids.length > 0) {
      await context.env.DB.prepare(
        `UPDATE user_notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL AND id IN (${ids.map(() => "?").join(",")})`,
      ).bind(now, me.userId, ...ids).run().catch(() => null);
    }
  } else {
    await context.env.DB.prepare("UPDATE user_notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL")
      .bind(now, me.userId).run().catch(() => null);
  }
  return context.json({ ok: true });
});

meRoutes.get("/api/me/profile", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const user = await context.env.DB.prepare(
    `SELECT name, email, username, "phoneNumber" AS phoneNumber, "phoneNumberVerified" AS phoneVerified, "twoFactorEnabled" AS twoFactor, image FROM "user" WHERE id = ?`,
  ).bind(me.userId).first<{ name: string; email: string; username: string | null; phoneNumber: string | null; phoneVerified: number | null; twoFactor: number | null; image: string | null }>();
  if (!user) return context.json({ error: "사용자를 찾을 수 없습니다." }, 404);
  const profile = await context.env.DB.prepare("SELECT data FROM user_profiles WHERE user_id = ?").bind(me.userId).first<{ data: string }>().catch(() => null);
  let fields: Record<string, string> = {};
  try { fields = profile ? (JSON.parse(profile.data) as Record<string, string>) : {}; } catch { /* unreadable: show none */ }
  return context.json({
    name: user.name, email: user.email, login: user.username ?? user.email,
    phoneNumber: user.phoneNumber, phoneVerified: user.phoneVerified === 1, smsAvailable: smsOtpAvailable(context.env), twoFactorEnabled: user.twoFactor === 1,
    telegramUsername: await readTelegramUsername(context.env, me.userId),
    picture: recognizedPicture(context.env, user.image),
    // From the cached settings, so it can trail a change by up to their cache time; the save itself reads the lock fresh.
    editable: editableFields(locksFromEnv(context.env)),
    // What the administrator keeps about this person, read-only here.
    fields: { title: fields.title ?? null, department: fields.department ?? null, organization: fields.organization ?? null, manager: fields.manager ?? null },
  });
});

const editableFields = (locks: ProfileLocks) => ({ name: !locks.name, phoneNumber: !locks.phoneNumber, telegramUsername: !locks.telegramUsername, picture: !locks.picture });

/**
 * A person may change their own name, phone number and Telegram username, except
 * the ones an administrator closed; a closed field may be resubmitted unchanged.
 * A new number is unverified until it is proven.
 */
meRoutes.put("/api/me/profile", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = (await context.req.json().catch(() => null)) as Record<string, unknown> | null;
  return auditStandaloneOperation(context.env, "identity.user.self_profile_update", context.req.path, async () => {
    const audit = { actorUserId: me.userId, targetUserId: me.userId };
    let locks: ProfileLocks;
    try {
      locks = await selfEditLocks(context.env);
    } catch {
      return { response: Response.json({ error: "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.", reason: "settings_unavailable" }, { status: 500 }), ...audit };
    }
    const row = await context.env.DB.prepare('SELECT name, "phoneNumber" AS phoneNumber FROM "user" WHERE id = ?').bind(me.userId).first<{ name: string; phoneNumber: string | null }>();
    const current = { name: row?.name, phoneNumber: row ? row.phoneNumber : undefined, telegramUsername: row ? await readTelegramUsername(context.env, me.userId) : undefined };
    const change = lockedChange(locks, current, body);
    if ("field" in change) {
      return { response: Response.json({ error: LOCKED_FIELD_MESSAGES[change.field], reason: "field_locked", field: change.field }, { status: 403 }), ...audit };
    }
    const checked = validateProfile(change.update);
    if ("error" in checked) return { response: Response.json({ error: checked.error }, { status: 400 }), ...audit };
    if (checked.phoneNumber !== undefined && checked.phoneNumber !== (row?.phoneNumber ?? null)) {
      const refused = await phoneChangeGate(context.env, me, true);
      if (refused) return { response: refused, ...audit };
    }
    if (await writeUserColumns(context.env, me.userId, checked) === "phone_conflict") {
      return { response: Response.json({ error: "이 번호는 쓸 수 없습니다." }, { status: 409 }), ...audit };
    }
    return { response: Response.json({ saved: true }), ...audit };
  });
});

const settingsUnavailable = () => Response.json({ error: "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.", reason: "settings_unavailable" }, { status: 500 });
const pictureLocked = () => Response.json({ error: LOCKED_FIELD_MESSAGES.picture, reason: "field_locked", field: "picture" }, { status: 403 });

/** A person may upload their own picture unless an administrator closed the field. */
meRoutes.post("/api/me/picture", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  return auditStandaloneOperation(context.env, "identity.user.self_picture_update", context.req.path, async () => {
    const audit = { actorUserId: me.userId, targetUserId: me.userId };
    let locks: ProfileLocks;
    try {
      locks = await selfEditLocks(context.env);
    } catch {
      return { response: settingsUnavailable(), ...audit };
    }
    if (locks.picture) return { response: pictureLocked(), ...audit };
    if (!context.env.PROFILE_PICTURES) return { response: pictureFailure("storage_unavailable"), ...audit };
    const upload = await readPictureUpload(context.req.raw);
    if ("failure" in upload) return { response: pictureFailure(upload.failure), ...audit };
    const stored = await storePicture(context.env, me.userId, upload.bytes, upload.contentType);
    if (!stored.ok) return { response: pictureFailure(stored.reason), ...audit };
    return { response: Response.json({ picture: stored.picture }), ...audit, eventContext: { contentType: upload.contentType, size: upload.bytes.byteLength } };
  });
});

/** Removing the picture is refused while the field is closed, unless there is no picture of ours to remove. */
meRoutes.delete("/api/me/picture", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  return auditStandaloneOperation(context.env, "identity.user.self_picture_remove", context.req.path, async () => {
    const audit = { actorUserId: me.userId, targetUserId: me.userId };
    let locks: ProfileLocks;
    try {
      locks = await selfEditLocks(context.env);
    } catch {
      return { response: settingsUnavailable(), ...audit };
    }
    if (locks.picture) {
      const row = await context.env.DB.prepare('SELECT image FROM "user" WHERE id = ?').bind(me.userId).first<{ image: string | null }>();
      return { response: recognizedPicture(context.env, row?.image) === null ? Response.json({ deleted: true }) : pictureLocked(), ...audit };
    }
    const removed = await removePicture(context.env, me.userId);
    return { response: removed.ok ? Response.json({ deleted: true }) : pictureFailure(removed.reason), ...audit };
  });
});

/** Send a code to the number saved on the account. */
meRoutes.post("/api/me/phone/send-code", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const refused = await phoneChangeGate(context.env, me, false);
  if (refused) return refused;
  return auditStandaloneOperation(context.env, "identity.user.phone_code_sent", context.req.path, async () => {
    const locked = await codeLock(context.env, phoneBucket(me.userId));
    if (locked) return { response: locked, actorUserId: me.userId, targetUserId: me.userId };
    const outcome = await sendPhoneCode(context.env, me.userId);
    const audit = { actorUserId: me.userId, targetUserId: me.userId };
    if (outcome.ok) return { response: Response.json({ sent: true, expiresInSeconds: outcome.expiresInSeconds }), ...audit };
    const message = {
      no_number: "먼저 휴대전화 번호를 저장하세요.",
      already_verified: "이미 확인된 번호입니다.",
      unavailable: "문자 발송이 설정되어 있지 않습니다. 관리자에게 문의하세요.",
      too_soon: outcome.retryAfterSeconds === undefined ? "잠시 후 다시 요청하세요." : `${outcome.retryAfterSeconds}초 뒤에 다시 요청하세요.`,
      too_many: "코드를 너무 많이 요청했습니다. 한 시간 뒤에 다시 시도하세요.",
      delivery_failed: "문자를 보내지 못했습니다. 번호를 확인하거나 잠시 후 다시 시도하세요.",
    }[outcome.reason];
    const status = outcome.reason === "too_soon" || outcome.reason === "too_many" ? 429 : outcome.reason === "delivery_failed" ? 502 : 409;
    const headers = outcome.retryAfterSeconds !== undefined ? { "Retry-After": String(outcome.retryAfterSeconds) } : undefined;
    return { response: Response.json({ error: message, reason: outcome.reason, ...(outcome.reason === "too_soon" ? { retryAfterSeconds: outcome.retryAfterSeconds } : {}) }, { status, headers }), ...audit };
  });
});

/** Check the code; a right one marks the number verified. */
meRoutes.post("/api/me/phone/verify", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = (await context.req.json().catch(() => null)) as { code?: unknown } | null;
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  const refused = await phoneChangeGate(context.env, me, false);
  if (refused) return refused;
  return auditStandaloneOperation(context.env, "identity.user.phone_verify", context.req.path, async () => {
    const audit = { actorUserId: me.userId, targetUserId: me.userId };
    const check = await beginCodeCheck(context.env, phoneBucket(me.userId));
    if (check instanceof Response) return { response: check, ...audit };
    const outcome = await verifyPhoneCode(context.env, me.userId, code);
    if (outcome.ok) {
      await check.success();
      await notifyUser(context.env, me.userId, { kind: "phone_verified", title: "휴대전화 번호를 확인했습니다", body: "이 번호로 2차 인증 코드를 받을 수 있습니다.", link: "/me" });
      return { response: Response.json({ verified: true }), ...audit };
    }
    if (outcome.reason === "wrong" || outcome.reason === "too_many_attempts") {
      const locked = await check.wrong();
      if (locked) return { response: locked, ...audit };
      if (outcome.reason === "wrong") outcome.attemptsLeft = Math.min(outcome.attemptsLeft ?? Infinity, check.remaining);
    } else await check.cancel();
    const message = {
      no_code: "인증 코드를 먼저 요청하세요.",
      expired: "코드가 만료되었습니다. 새 코드를 요청하세요.",
      wrong: "코드가 맞지 않습니다.",
      unavailable: "지금은 코드를 확인할 수 없습니다. 잠시 후 다시 시도하세요.",
      rate_limited: "요청이 많습니다. 잠시 후 다시 시도하세요.",
      too_many_attempts: "시도 횟수를 넘었습니다. 새 코드를 요청하세요.",
    }[outcome.reason];
    const status = outcome.reason === "too_many_attempts" || outcome.reason === "rate_limited" ? 429 : outcome.reason === "unavailable" ? 503 : 400;
    const headers = outcome.reason === "rate_limited" && outcome.retryAfterSeconds !== undefined ? { "Retry-After": String(outcome.retryAfterSeconds) } : undefined;
    return { response: Response.json({ error: message, reason: outcome.reason, ...(outcome.reason === "wrong" ? { attemptsLeft: outcome.attemptsLeft } : {}) }, { status, headers }), ...audit };
  });
});

/** Audit event types a person should see about their own account. */
const SECURITY_EVENTS = [
  "identity.user.password_%", "identity.user.activation.completed", "identity.user.account_recovery", "identity.user.recovery_link.issued",
  "identity.user.sessions_revoke%", "identity.user.lockdown%", "identity.user.trusted_devices.revoke", "identity.user.role_change%",
  "authentication.passkey.registration%", "authentication.session.location_violation", "mfa.%", "opaque.register.finish",
];

function activityContext(raw: string | null): Record<string, unknown> {
  try {
    const value: unknown = raw ? JSON.parse(raw) : null;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch { return {}; }
}

function activityDetail(type: string, details: Record<string, unknown>): string | null {
  if (type.startsWith("mfa.") && typeof details.method === "string" && ["totp", "hotp", "duo", "passkey", "email", "sms", "backup_code", "otp"].includes(details.method)) {
    if (type.startsWith("mfa.hotp.") && details.method === "hotp" && typeof details.tokenLabel === "string") {
      const label = details.tokenLabel.trim().slice(0, 64);
      if (label) return `hotp · ${label}`;
    }
    return details.method;
  }
  if (type.startsWith("identity.user.sessions_revoke") && typeof details.sessionCount === "number" && Number.isSafeInteger(details.sessionCount) && details.sessionCount >= 0) return `sessions:${details.sessionCount}`;
  return null;
}

meRoutes.get("/api/me/activity", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const db = context.env.DB;
  const sessionHash = await hashSessionToken(me.sessionToken);
  const since = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const logins = await rows(db.prepare(
    `SELECT id, occurred_at AS at, ip, user_agent AS userAgent, country, region, city, method, session_token_hash AS sessionTokenHash, visitor_digest AS visitorDigest
     FROM login_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 200`,
  ).bind(me.userId).all<{ id: string; at: string; ip: string | null; userAgent: string | null; country: string | null; region: string | null; city: string | null; method: string | null; sessionTokenHash: string | null; visitorDigest: string | null }>());
  const reported = new Set((await rows(db.prepare("SELECT login_id AS loginId FROM suspicious_reports WHERE user_id = ? AND login_id IS NOT NULL").bind(me.userId).all<{ loginId: string }>())).map((r) => r.loginId));

  // One row per device and place: when it last signed in, how many times.
  const groups = new Map<string, { loginId: string; device: string; os: string; lastAt: string; location: string | null; ip: string | null; count: number; reported: boolean; current: boolean; digestTag: string | null }>();
  for (const login of logins) {
    const device = describeDevice(login.userAgent);
    const place = [login.city, login.region, login.country].filter(Boolean).join(", ") || null;
    const key = login.visitorDigest ? `digest:${login.visitorDigest}` : `${device.label}|${place ?? login.ip ?? ""}`;
    const existing = groups.get(key);
    if (existing) {
      existing.count += 1;
      existing.reported ||= reported.has(login.id);
      existing.current ||= login.sessionTokenHash === sessionHash;
    } else {
      groups.set(key, { loginId: login.id, device: device.label, os: device.os, lastAt: login.at, location: place, ip: login.ip, count: 1, reported: reported.has(login.id), current: login.sessionTokenHash === sessionHash, digestTag: login.visitorDigest?.slice(0, 8) ?? null });
    }
  }

  const likes = SECURITY_EVENTS.map(() => "e.event_type LIKE ?").join(" OR ");
  const events = await rows(db.prepare(
    `SELECT e.id, e.occurred_at AS at, e.event_type AS type, e.outcome, e.actor_user_id AS actorId,
            u.name AS actorName, e.client_ip AS ip, e.event_context AS eventContext
     FROM audit_events e LEFT JOIN "user" u ON u.id = e.actor_user_id
     WHERE (e.actor_user_id = ? OR e.target_user_id = ?) AND e.occurred_at >= ? AND e.outcome != 'started' AND (${likes})
     ORDER BY e.occurred_at DESC LIMIT 50`,
  ).bind(me.userId, me.userId, since, ...SECURITY_EVENTS).all<{ id: string; at: string; type: string; outcome: string; actorId: string | null; actorName: string | null; ip: string | null; eventContext: string | null }>());

  return context.json({
    logins: [...groups.values()].slice(0, 20),
    events: events.map((event) => {
      const actor = event.actorId === null ? "system" : event.actorId === me.userId ? "self" : "administrator";
      const geo = auditClientGeo(event.eventContext);
      const details = activityContext(event.eventContext);
      return {
        id: event.id, at: event.at, type: event.type, outcome: event.outcome, byAdministrator: actor === "administrator",
        actor, actorName: actor === "administrator" ? event.actorName : null,
        ip: actor === "administrator" ? null : event.ip,
        place: actor === "administrator" || !geo ? null : [geo.city, geo.region, geo.country].filter(Boolean).join(", ") || null,
        device: actor === "administrator" || typeof details.device !== "string" ? null : details.device,
        detail: activityDetail(event.type, details), reported: reported.has(event.id),
      };
    }),
  });
});

/** "I do not recognise this": a sign-in, or something else that happened to the account (an audit event of theirs). */
meRoutes.post("/api/me/suspicious-reports", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = (await context.req.json().catch(() => null)) as { loginId?: unknown; eventId?: unknown; summary?: unknown } | null;
  const summary = typeof body?.summary === "string" ? body.summary.trim().slice(0, 500) : "";
  const loginId = typeof body?.loginId === "string" ? body.loginId.slice(0, 64) : null;
  const eventId = !loginId && typeof body?.eventId === "string" ? body.eventId.slice(0, 64) : null;
  const db = context.env.DB;
  let where = "";
  if (loginId) {
    const mine = await db.prepare("SELECT ip, user_agent AS userAgent, city, country, occurred_at AS at FROM login_history WHERE id = ? AND user_id = ?")
      .bind(loginId, me.userId).first<{ ip: string | null; userAgent: string | null; city: string | null; country: string | null; at: string }>().catch(() => null);
    if (!mine) return context.json({ error: "그 로그인 기록을 찾을 수 없습니다." }, 404);
    where = `${describeDevice(mine.userAgent).label}, ${[mine.city, mine.country].filter(Boolean).join(", ") || mine.ip || "위치 알 수 없음"}`;
  }
  if (eventId) {
    const mine = await db.prepare("SELECT 1 AS n FROM audit_events WHERE id = ? AND (actor_user_id = ? OR target_user_id = ?)")
      .bind(eventId, me.userId, me.userId).first();
    if (!mine) return context.json({ error: "그 활동을 찾을 수 없습니다." }, 404);
  }
  // `login_id` holds either one: both are random ids, and only this person's own are accepted.
  const subject = loginId ?? eventId;
  const open = await db.prepare("SELECT 1 AS n FROM suspicious_reports WHERE user_id = ? AND status = 'open' AND COALESCE(login_id, '') = ?")
    .bind(me.userId, subject ?? "").first().catch(() => null);
  if (open) return context.json({ error: "이미 신고했고 관리자가 확인 중입니다." }, 409);
  const limited = await messageBudget(context.env, me, "suspicious_report");
  if (limited) return limited;
  const id = crypto.randomUUID();
  return auditStandaloneOperation(context.env, "security.suspicious_report", context.req.path, async () => {
    await db.prepare("INSERT INTO suspicious_reports (id, user_id, login_id, summary, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(id, me.userId, subject, [where, summary].filter(Boolean).join(" · ") || "의심스러운 활동", new Date().toISOString()).run();
    await notifyAdmins(context.env, {
      kind: "suspicious_report", title: "의심스러운 활동 신고",
      body: `${me.name}(${me.email})님이 ${eventId ? "계정 활동" : "로그인"}을 의심스럽다고 신고했습니다.${where ? ` ${where}` : ""}`,
      link: `/admin/users/${me.userId}`,
    });
    return { response: Response.json({ id }, { status: 201 }), actorUserId: me.userId, targetUserId: me.userId };
  });
});

/** Ask the administrators for an app the person cannot open; `slug` is optional. */
meRoutes.post("/api/me/app-requests", async (context) => {
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  const body = (await context.req.json().catch(() => null)) as { slug?: unknown; message?: unknown } | null;
  const slug = typeof body?.slug === "string" ? body.slug : "";
  const message = typeof body?.message === "string" ? body.message.trim().slice(0, 500) : "";
  if (!message) return context.json({ error: "관리자에게 보낼 내용을 적어 주세요." }, 400);
  // The app is optional: a person may not know what it is called in this system.
  let appName: string | null = null;
  if (slug) {
    const app = await context.env.DB.prepare("SELECT name FROM applications WHERE slug = ?").bind(slug).first<{ name: string }>().catch(() => null);
    if (!app) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
    appName = app.name;
  }
  const limited = await messageBudget(context.env, me, "app_request");
  if (limited) return limited;
  return auditStandaloneOperation(context.env, "app.access_request_message", context.req.path, async () => {
    await notifyAdmins(context.env, {
      kind: "app_request", title: appName ? `앱 접근 요청: ${appName}` : "앱 접근 요청",
      body: `${me.name}(${me.email}): ${message}`, link: `/admin/users/${me.userId}`,
    });
    return { response: Response.json({ sent: true }, { status: 201 }), actorUserId: me.userId, targetUserId: slug || null };
  });
});
