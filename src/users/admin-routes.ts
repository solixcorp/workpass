/**
 * The administrator's view of one user: summary, groups, apps, devices,
 * authenticators and the profile. Reads are administrator-only; the profile
 * is the one thing an administrator can change here.
 */

import { gradeDeviceTrust } from "../security/device-trust";
import { deviceRef } from "../security/browser-device";
import { Hono } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { requireAdministrator, requireSuperAdministrator } from "../security/authorization";
import { auditStandaloneOperation } from "../audit/store";
import { describeDevice } from "./device";
import { deviceLabel } from "./device-model";
import { PROFILE_FIELDS, readProfile, readTelegramUsername, validateProfile, vouchForPhone, writeUserColumns } from "./profile";
import { pictureFailure, readPictureUpload, recognizedPicture, removePicture, storePicture } from "./picture";
import { effectiveEntitlements } from "../entitlements/store";
import { identityConflict, normalizeProfileEmail, normalizeProfileUsername, writeProfileIdentity } from "./profile-identity";

export const userDetailRoutes = new Hono<{ Bindings: Env }>();

userDetailRoutes.use("/users/:id/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

async function userRow(env: Env, id: string) {
  return env.DB.prepare(
    `SELECT id, name, email, username, role, banned, "emailVerified" AS emailVerified, "phoneNumber" AS phoneNumber,
            "phoneNumberVerified" AS phoneVerified, "twoFactorEnabled" AS twoFactor, "createdAt" AS createdAt, image
     FROM "user" WHERE id = ?`,
  ).bind(id).first<{
    id: string; name: string; email: string; username: string | null; role: string | null; banned: number | null;
    emailVerified: number | null; phoneNumber: string | null; phoneVerified: number | null; twoFactor: number | null; createdAt: unknown; image: string | null;
  }>();
}

const rows = async <T>(promise: Promise<{ results: T[] }>): Promise<T[]> => promise.then((r) => r.results).catch(() => []);

userDetailRoutes.get("/users/:id/detail", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const db = context.env.DB;
  const user = await userRow(context.env, context.req.param("id"));
  if (!user) return context.json({ error: "사용자를 찾을 수 없습니다." }, 404);
  const last = await db.prepare("SELECT occurred_at AS at FROM login_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 1")
    .bind(user.id).first<{ at: string }>().catch(() => null);
  const lockdown = await db.prepare("SELECT 1 AS n FROM account_lockdowns WHERE user_id = ? AND lifted_at IS NULL LIMIT 1")
    .bind(user.id).first().catch(() => null);
  const reports = await db.prepare("SELECT COUNT(*) AS n FROM suspicious_reports WHERE user_id = ? AND status = 'open'")
    .bind(user.id).first<{ n: number }>().catch(() => null);
  return context.json({
    user: {
      id: user.id, name: user.name, email: user.email, username: user.username,
      roles: (user.role ?? "user").split(",").filter(Boolean),
      active: !user.banned, lockedDown: lockdown !== null, emailVerified: user.emailVerified === 1,
      phoneNumber: user.phoneNumber, phoneVerified: user.phoneVerified === 1,
      twoFactorEnabled: user.twoFactor === 1, createdAt: user.createdAt, lastLoginAt: last?.at ?? null,
      openReports: reports?.n ?? 0, picture: recognizedPicture(context.env, user.image),
    },
  });
});

userDetailRoutes.get("/users/:id/groups", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const groups = await rows(context.env.DB.prepare(
    `SELECT g.id, g.name, g.description FROM directory_group_members m
     JOIN directory_groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.name ASC`,
  ).bind(id).all<{ id: string; name: string; description: string | null }>());
  return context.json({ groups });
});

/** Every app the user can open, and why: the whole organization or one of their groups. */
userDetailRoutes.get("/users/:id/applications", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const db = context.env.DB;
  const memberOf = new Map((await rows(db.prepare(
    "SELECT g.id, g.name FROM directory_group_members m JOIN directory_groups g ON g.id = m.group_id WHERE m.user_id = ?",
  ).bind(id).all<{ id: string; name: string }>())).map((g) => [g.id, g.name]));
  const apps = await rows(db.prepare(
    `SELECT id, slug, name, protocol, binding, enabled, icon_key AS iconKey, icon_url AS iconUrl, hide_from_dashboard AS hidden
     FROM applications ORDER BY name ASC LIMIT 300`,
  ).all<{ id: string; slug: string; name: string; protocol: string; binding: string | null; enabled: number; iconKey: string | null; iconUrl: string | null; hidden: number }>());
  const policyGroups = await rows(db.prepare("SELECT subject, group_id FROM app_policy_groups").all<{ subject: string; group_id: string }>());
  const bySubject = new Map<string, string[]>();
  for (const row of policyGroups) bySubject.set(row.subject, [...(bySubject.get(row.subject) ?? []), row.group_id]);
  const last = new Map((await rows(db.prepare(
    "SELECT subject, MAX(occurred_at) AS at FROM app_grant_events WHERE user_id = ? GROUP BY subject",
  ).bind(id).all<{ subject: string; at: string }>())).map((r) => [r.subject, r.at]));

  const result = await Promise.all(apps.map(async (app) => {
    const required = bySubject.get(`app:${app.slug}`) ?? [];
    const matching = required.filter((groupId) => memberOf.has(groupId));
    const subject = app.binding ? `${app.protocol}:${app.binding}` : null;
    return {
      slug: app.slug, name: app.name, protocol: app.protocol, enabled: app.enabled === 1, hidden: app.hidden === 1,
      icon: app.iconKey ? `/application/${app.slug}/icon` : app.iconUrl,
      access: required.length === 0 ? "everyone" : matching.length > 0 ? "group" : "none",
      via: matching.map((groupId) => memberOf.get(groupId)!),
      lastSignInAt: subject ? last.get(subject) ?? null : null,
      entitlements: await effectiveEntitlements(context.env, app, id),
    };
  }));
  return context.json({ applications: result });
});

function parseStoredJson<T>(value: string | null, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

userDetailRoutes.get("/users/:id/devices", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const db = context.env.DB;
  const currentSession = id === admin.userId ? await createAuth(context.env).api.getSession({ headers: context.req.raw.headers }) : null;
  const sessions = await rows(db.prepare(
    `SELECT id, "ipAddress" AS ip, "userAgent" AS userAgent, "createdAt" AS createdAt, "expiresAt" AS expiresAt
     FROM "session" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 50`,
  ).bind(id).all<{ id: string; ip: string | null; userAgent: string | null; createdAt: unknown; expiresAt: unknown }>());
  const trusted = await rows(db.prepare(
    `SELECT id, label, created_at AS createdAt, last_seen_at AS lastSeenAt, expires_at AS expiresAt, revoked_at AS revokedAt
     FROM trusted_devices WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 50`,
  ).bind(id).all<{ id: string; label: string; createdAt: string; lastSeenAt: string; expiresAt: string; revokedAt: string | null }>());
  const readLogins = (browser: string) => db.prepare(
    `SELECT id, occurred_at AS at, ip, user_agent AS userAgent, device_name AS deviceName, country, region, city, method, visitor_digest AS visitorDigest, ${browser} AS browserDigest
     FROM login_history WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 100`,
  ).bind(id).all<{ id: string; at: string; ip: string | null; userAgent: string | null; deviceName: string | null; country: string | null; region: string | null; city: string | null; method: string | null; visitorDigest: string | null; browserDigest: string | null }>();
  const logins = await rows(readLogins("browser_digest").catch((error: unknown) => {
    if (error instanceof Error && /no such column/i.test(error.message)) return readLogins("NULL");
    throw error;
  }));
  const observations = await rows(db.prepare(
    `SELECT id, visitor_digest AS visitorDigest, network_digest AS networkDigest, country_code AS countryCode,
            latitude, longitude, geo_source AS geoSource, occurred_at AS at,
            risk_action AS action, risk_reasons AS reasons, signals
     FROM auth_device_observations WHERE user_id = ? ORDER BY occurred_at DESC LIMIT 100`,
  ).bind(id).all<{
    id: string; visitorDigest: string; networkDigest: string | null; countryCode: string | null;
    latitude: number | null; longitude: number | null; geoSource: string | null; at: string;
    action: string | null; reasons: string | null; signals: string | null;
  }>().catch(() => ({ results: [] as never[] })));
  const reports = await rows(db.prepare(
    "SELECT id, login_id AS loginId, created_at AS createdAt, status FROM suspicious_reports WHERE user_id = ? ORDER BY created_at DESC LIMIT 20",
  ).bind(id).all<{ id: string; loginId: string | null; createdAt: string; status: string }>());

  // One row per browser, newest sign-in first, wherever it signed in from. A sign-in from before browsers
  // were told apart is grouped as before, by OS and browser, and never with a known browser.
  const devices = new Map<string, { key: string; label: string; lastAt: string; location: string | null; ip: string | null; count: number; digests: string[] }>();
  for (const login of logins) {
    const label = describeDevice(login.userAgent).label;
    const place = [login.city, login.region, login.country].filter(Boolean).join(", ") || null;
    const group = login.browserDigest ? `browser:${login.browserDigest}` : `label:${label}`;
    const existing = devices.get(group);
    if (existing) {
      existing.count += 1;
      if (login.visitorDigest && !existing.digests.includes(login.visitorDigest)) existing.digests.push(login.visitorDigest);
    } else {
      // The page tells rows apart by `key`: for a browser, a value of its own rather than its digest.
      const key = login.browserDigest ? `browser:${await deviceRef(context.env, login.browserDigest)}` : group;
      devices.set(group, { key, label: deviceLabel(login.userAgent, login.deviceName), lastAt: login.at, location: place, ip: login.ip, count: 1, digests: login.visitorDigest ? [login.visitorDigest] : [] });
    }
  }
  return context.json({
    devices: [...devices.values()],
    sessions: sessions.map((s) => ({ id: s.id, ip: s.ip, device: deviceLabel(s.userAgent, logins.find((login) => login.userAgent === s.userAgent && login.ip === s.ip)?.deviceName), createdAt: s.createdAt, expiresAt: s.expiresAt, current: s.id === currentSession?.session.id })),
    trusted,
    logins: logins.map((l) => ({
      id: l.id, at: l.at, ip: l.ip, device: deviceLabel(l.userAgent, l.deviceName), method: l.method,
      location: [l.city, l.region, l.country].filter(Boolean).join(", ") || null,
      reported: reports.some((r) => r.loginId === l.id),
    })),
    reports,
    fingerprints: observations.map((o) => {
      const reasons = parseStoredJson<string[]>(o.reasons, []);
      const signals = parseStoredJson<Record<string, unknown> | null>(o.signals, null);
      return {
        id: o.id,
        at: o.at,
        visitorDigest: o.visitorDigest,
        networkDigest: o.networkDigest,
        countryCode: o.countryCode,
        latitude: o.latitude,
        longitude: o.longitude,
        geoSource: o.geoSource,
        action: o.action,
        reasons,
        signals,
        ...gradeDeviceTrust(o.action, reasons, signals),
      };
    }),
  });
});

userDetailRoutes.delete("/users/:id/sessions/:sessionId", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const userId = context.req.param("id");
  const sessionId = context.req.param("sessionId");
  const current = await createAuth(context.env).api.getSession({ headers: context.req.raw.headers });
  return auditStandaloneOperation(context.env, "identity.user.session_revoke.success_or_failure", context.req.path, async () => {
    const audit = { actorUserId: admin.userId, targetUserId: userId };
    const db = context.env.DB;
    const session = await db.prepare('SELECT token FROM "session" WHERE id = ? AND "userId" = ?').bind(sessionId, userId).first<{ token: string }>();
    if (!session) return { response: Response.json({ error: "세션을 찾을 수 없습니다." }, { status: 404 }), ...audit };
    if (admin.userId === userId && current?.session.id === sessionId) return { response: Response.json({ error: "지금 쓰는 세션은 종료할 수 없습니다. 로그아웃을 이용하세요." }, { status: 409 }), ...audit };
    const results = await db.batch([
      ...["session_mfa_proofs", "session_step_up_requirements", "session_network_bindings", "account_session_contexts"].map((table) => db.prepare(`DELETE FROM ${table} WHERE session_token = ? AND user_id = ?`).bind(session.token, userId)),
      db.prepare('DELETE FROM "session" WHERE id = ? AND "userId" = ? AND token = ?').bind(sessionId, userId, session.token),
    ]);
    if (!results[results.length - 1]?.meta.changes) return { response: Response.json({ error: "세션을 찾을 수 없습니다." }, { status: 404 }), ...audit };
    return { response: Response.json({ revoked: true }), ...audit };
  });
});

userDetailRoutes.get("/users/:id/authenticators", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const db = context.env.DB;
  const password = await db.prepare("SELECT updated_at AS at FROM opaque_credential_records WHERE user_id = ?")
    .bind(id).first<{ at: string }>().catch(() => null);
  const passkeys = await rows(db.prepare(
    `SELECT id, name, "createdAt" AS createdAt, "deviceType" AS deviceType FROM passkey WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 20`,
  ).bind(id).all<{ id: string; name: string | null; createdAt: unknown; deviceType: string | null }>());
  const totp = await db.prepare(`SELECT verified FROM "twoFactor" WHERE "userId" = ? LIMIT 1`)
    .bind(id).first<{ verified: number | null }>().catch(() => null);
  const tokens = await rows(db.prepare(
    "SELECT id, label, created_at AS createdAt FROM mfa_hotp_tokens WHERE user_id = ? ORDER BY created_at ASC LIMIT 20",
  ).bind(id).all<{ id: string; label: string; createdAt: string }>());
  const user = await userRow(context.env, id);
  return context.json({
    password: { set: password !== null, changedAt: password?.at ?? null },
    passkeys,
    totp: totp !== null && totp.verified !== 0,
    otp: user?.twoFactor === 1,
    hardwareTokens: tokens,
  });
});

userDetailRoutes.get("/users/:id/profile", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const user = await userRow(context.env, id);
  if (!user) return context.json({ error: "사용자를 찾을 수 없습니다." }, 404);
  return context.json({
    login: user.username ?? user.email, username: user.username, name: user.name, email: user.email, phoneNumber: user.phoneNumber,
    phoneVerified: user.phoneVerified === 1, self: admin.userId === id,
    telegramUsername: await readTelegramUsername(context.env, id),
    picture: recognizedPicture(context.env, user.image),
    fields: await readProfile(context.env, id),
    schema: PROFILE_FIELDS,
  });
});

userDetailRoutes.put("/users/:id/profile", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const user = await userRow(context.env, id);
  if (!user) return context.json({ error: "사용자를 찾을 수 없습니다." }, 404);
  const body = await context.req.json<{ email?: unknown; username?: unknown; phoneVerified?: unknown }>().catch(() => null);
  const checked = validateProfile(body);
  if ("error" in checked) return context.json({ error: checked.error }, 400);
  if (body?.email !== undefined || body?.username !== undefined) {
    const superAdmin = await requireSuperAdministrator(context);
    if (superAdmin instanceof Response) return superAdmin;
  }
  const email = body?.email === undefined ? undefined : normalizeProfileEmail(body.email);
  if (email === null) return context.json({ error: "올바른 이메일 주소를 입력하세요.", reason: "invalid_email" }, 400);
  const username = body?.username === undefined ? undefined : normalizeProfileUsername(body.username, email ?? user.email);
  if (username === null) return context.json({ error: "사용할 수 있는 로그인 이름을 입력하세요.", reason: "invalid_username" }, 400);
  const emailChanged = email !== undefined && email !== user.email.toLowerCase();
  const usernameChanged = username !== undefined && username !== user.username;
  return auditStandaloneOperation(context.env, "identity.user.profile_update", context.req.path, async () => {
    const db = context.env.DB;
    const audit = { actorUserId: admin.userId, targetUserId: id };
    // Confirm only the number still on the account. A stale confirmation must never assign an old number again.
    if (body?.phoneVerified === true && admin.userId !== id) {
      if (Object.keys(body).some(key => key !== "phoneNumber" && key !== "phoneVerified")) {
        return { response: Response.json({ error: "휴대폰 번호 확인은 다른 변경과 따로 해 주세요." }, { status: 400 }), ...audit };
      }
      if (!checked.phoneNumber || checked.phoneNumber !== user.phoneNumber ||
          (!user.phoneVerified && !await vouchForPhone(context.env, id, checked.phoneNumber))) {
        return { response: Response.json({ error: "휴대폰 정보가 바뀌었어요. 새로고침 후 다시 확인해 주세요.", reason: "stale" }, { status: 409 }), ...audit };
      }
      return { response: Response.json({ saved: true }), ...audit };
    }
    if (emailChanged || usernameChanged) {
      const result = await writeProfileIdentity(context.env, user, { email: emailChanged ? email : undefined, username }, {
        admin: true, userId: admin.userId, profile: checked, previousPhone: user.phoneNumber, wasVerified: user.phoneVerified === 1,
      });
      return { response: result === "saved" ? Response.json({ saved: true }) : identityConflict(result), ...audit,
        eventContext: { emailChanged, usernameChanged } };
    }
    if (await writeUserColumns(context.env, id, checked, admin.userId) === "phone_conflict") {
      return { response: Response.json({ error: "이 번호는 쓸 수 없습니다." }, { status: 409 }), actorUserId: admin.userId, targetUserId: id };
    }
    if (checked.fields) {
      const merged = { ...(await readProfile(context.env, id)), ...checked.fields };
      for (const key of Object.keys(merged)) if (!merged[key]) delete merged[key];
      await db.prepare(
        `INSERT INTO user_profiles (user_id, data, updated_by, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT (user_id) DO UPDATE SET data = excluded.data, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      ).bind(id, JSON.stringify(merged), admin.userId, new Date().toISOString()).run();
    }
    return { response: Response.json({ saved: true }), ...audit };
  });
});

userDetailRoutes.post("/users/:id/picture", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  if (!await userRow(context.env, id)) return pictureFailure("not_found");
  return auditStandaloneOperation(context.env, "identity.user.picture_update", context.req.path, async () => {
    const audit = { actorUserId: admin.userId, targetUserId: id };
    if (!context.env.PROFILE_PICTURES) return { response: pictureFailure("storage_unavailable"), ...audit };
    const upload = await readPictureUpload(context.req.raw);
    if ("failure" in upload) return { response: pictureFailure(upload.failure), ...audit };
    const stored = await storePicture(context.env, id, upload.bytes, upload.contentType);
    if (!stored.ok) return { response: pictureFailure(stored.reason), ...audit };
    return { response: Response.json({ picture: stored.picture }), ...audit, eventContext: { contentType: upload.contentType, size: upload.bytes.byteLength } };
  });
});

userDetailRoutes.delete("/users/:id/picture", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  if (!await userRow(context.env, id)) return pictureFailure("not_found");
  return auditStandaloneOperation(context.env, "identity.user.picture_remove", context.req.path, async () => {
    const audit = { actorUserId: admin.userId, targetUserId: id };
    const removed = await removePicture(context.env, id);
    return { response: removed.ok ? Response.json({ deleted: true }) : pictureFailure(removed.reason), ...audit };
  });
});
