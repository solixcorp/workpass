/** The profile fields an administrator keeps for a user, beyond name and e-mail. */

import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { notifySecurity } from "./notifications";
import { byAdmin, factorAdded, factorRemoved, phoneFactor } from "./security-notices";
import { groupRuleSnapshot } from "../groups/rules-engine";

export interface ProfileField {
  key: string;
  label: string;
  group: "identity" | "work" | "contact" | "locale";
}

export const PROFILE_FIELDS: ProfileField[] = [
  { key: "displayName", label: "표시 이름", group: "identity" },
  { key: "nickName", label: "별명", group: "identity" },
  { key: "honorificPrefix", label: "호칭(앞)", group: "identity" },
  { key: "honorificSuffix", label: "호칭(뒤)", group: "identity" },
  { key: "profileUrl", label: "프로필 주소", group: "identity" },
  { key: "title", label: "직함", group: "work" },
  { key: "userType", label: "사용자 유형", group: "work" },
  { key: "employeeNumber", label: "사번", group: "work" },
  { key: "costCenter", label: "코스트 센터", group: "work" },
  { key: "organization", label: "조직", group: "work" },
  { key: "division", label: "본부", group: "work" },
  { key: "department", label: "부서", group: "work" },
  { key: "managerId", label: "관리자 ID", group: "work" },
  { key: "manager", label: "관리자", group: "work" },
  { key: "secondEmail", label: "보조 이메일", group: "contact" },
  { key: "primaryPhone", label: "대표 전화", group: "contact" },
  { key: "streetAddress", label: "주소", group: "contact" },
  { key: "city", label: "시", group: "contact" },
  { key: "state", label: "도", group: "contact" },
  { key: "zipCode", label: "우편번호", group: "contact" },
  { key: "countryCode", label: "국가 코드", group: "contact" },
  { key: "postalAddress", label: "우편 주소", group: "contact" },
  { key: "preferredLanguage", label: "선호 언어", group: "locale" },
  { key: "locale", label: "로케일", group: "locale" },
  { key: "timezone", label: "시간대", group: "locale" },
];

const KEYS = new Set(PROFILE_FIELDS.map((field) => field.key));
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/;
/**
 * A name is one line shown in lists, mail headers and audit views: no control
 * characters at all (tab and line feed included), and no bidirectional
 * overrides, which can make a name read as someone else's.
 */
const NAME_FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;

export async function readProfile(env: Env, userId: string): Promise<Record<string, string>> {
  try {
    const row = await env.DB.prepare("SELECT data FROM user_profiles WHERE user_id = ?").bind(userId).first<{ data: string }>();
    const parsed: unknown = row ? JSON.parse(row.data) : {};
    return parsed && typeof parsed === "object" ? (parsed as Record<string, string>) : {};
  } catch {
    return {};
  }
}

export interface ProfileUpdate {
  name?: string;
  phoneNumber?: string | null;
  telegramUsername?: string | null;
  fields?: Record<string, string>;
}

/**
 * Canonical forms of the three user-column fields. The self-service lock
 * compares these, so a resubmitted value that differs only by spacing or a
 * leading @ counts as unchanged. A value that is not a string (or null, where
 * null is allowed) returns undefined, which callers must treat as equal to
 * nothing, including another undefined.
 */
export function normalizeName(value: unknown): string | undefined {
  return typeof value === "string" ? value.trim() : undefined;
}

export function normalizePhoneNumber(value: unknown): string | null | undefined {
  if (value === null || value === "") return null;
  return typeof value === "string" ? value.replace(/[\s-]/g, "") : undefined;
}

export function normalizeTelegramUsername(value: unknown): string | null | undefined {
  if (value === null) return null;
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.startsWith("@") ? trimmed.slice(1) : trimmed;
}

const MISSING_TELEGRAM_COLUMN = /^(?:D1_ERROR: )?no such column: telegramUsername(?: at offset \d+)?(?:: SQLITE_ERROR)?$/;

/**
 * Reads the handle in a statement of its own, so a database that has not run
 * the migration yet still serves the rest of the profile. The column is named
 * without quotes: SQLite treats a double-quoted name that matches no column as
 * a string literal when double-quoted strings are enabled, which would return
 * the column's own name as the value.
 */
export async function readTelegramUsername(env: Env, userId: string): Promise<string | null> {
  try {
    const row = await env.DB.prepare('SELECT telegramUsername FROM "user" WHERE id = ?').bind(userId).first<{ telegramUsername: string | null }>();
    return row?.telegramUsername ?? null;
  } catch (error) {
    if (error instanceof Error && MISSING_TELEGRAM_COLUMN.test(error.message)) return null;
    throw error;
  }
}

/**
 * Writes name and handle in one statement, then the phone, and only when it
 * differs from the stored one: a number an administrator sets for somebody
 * else counts as verified (owner's rule, 2026-12), any other new number is
 * unverified, the same number keeps what it was. A phone the database refuses (taken by
 * another user) returns "phone_conflict" after the first statement has run.
 * A verified number receives sign-in codes, so its owner hears when it goes.
 */
type PhoneSnapshot = { phoneNumber: string | null; verified: number | null };

/** `ruleSnapshot`: a self-service name change commits only while the group rule inputs it was checked against still hold. */
export async function writeUserColumns(
  env: Env, userId: string, update: ProfileUpdate, actorUserId: string, previousPhone?: PhoneSnapshot, ruleSnapshot?: string,
): Promise<"ok" | "phone_conflict" | "stale"> {
  const db = env.DB;
  const now = new Date().toISOString();
  const sets: string[] = [];
  const values: unknown[] = [];
  if (update.name !== undefined) { sets.push("name = ?"); values.push(update.name); }
  if (update.telegramUsername !== undefined) { sets.push('"telegramUsername" = ?'); values.push(update.telegramUsername); }
  if (sets.length) {
    const guard = ruleSnapshot === undefined ? "" : ` AND ${groupRuleSnapshot} = ?`;
    const written = await db.prepare(`UPDATE "user" SET ${sets.join(", ")}, "updatedAt" = ? WHERE id = ?${guard}`)
      .bind(...values, now, userId, ...(ruleSnapshot === undefined ? [] : [ruleSnapshot])).run();
    if (ruleSnapshot !== undefined && written.meta.changes !== 1) return "stale";
  }
  if (update.phoneNumber !== undefined) {
    const vouched = vouchedPhone(actorUserId, userId, update.phoneNumber);
    const current = previousPhone ?? await db.prepare('SELECT "phoneNumber" AS phoneNumber, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?').bind(userId).first<PhoneSnapshot>();
    if (current && current.phoneNumber !== update.phoneNumber) {
      const change = db.prepare('UPDATE "user" SET "phoneNumber" = ?, "phoneNumberVerified" = ?, "updatedAt" = ? WHERE id = ? AND "phoneNumber" IS ? AND "phoneNumberVerified" IS ?')
        .bind(update.phoneNumber, vouched, now, userId, current.phoneNumber, current.verified);
      try {
        const result = current.phoneNumber && current.verified
          ? (await insertAuditEvent(env, {
            id: crypto.randomUUID(), actor_user_id: actorUserId, target_user_id: userId,
            event_type: "identity.user.phone_removed", outcome: "success",
            request_path: actorUserId === userId ? "/api/me/profile" : "/api/admin/users/:id/profile",
          }, [change], { sql: "changes() = 1" }))[0]
          : await change.run();
        if (!result?.meta.changes) return "phone_conflict";
      } catch (error) {
        if (error instanceof Error && /UNIQUE constraint failed: user\.phoneNumber/i.test(error.message)) return "phone_conflict";
        throw error;
      }
      if (current?.phoneNumber && current.verified) {
        const notice = factorRemoved(phoneFactor(current.phoneNumber));
        await notifySecurity(env, userId, actorUserId === userId ? notice : byAdmin(notice));
      }
      if (vouched && update.phoneNumber) await notifySecurity(env, userId, byAdmin(factorAdded(phoneFactor(update.phoneNumber))));
    }
  }
  return "ok";
}

/**
 * Whether a number counts as verified without a code: when an administrator sets it for somebody else. Their own
 * they prove with a code like everyone (내 정보), so a taken-over session cannot add itself a second factor here.
 */
export const vouchedPhone = (actorUserId: string, userId: string, phone: string | null): 0 | 1 => (phone && actorUserId !== userId ? 1 : 0);

/** An administrator vouches for the number somebody already has. False when it is another one by now, or was verified before. */
export async function vouchForPhone(env: Env, userId: string, phone: string): Promise<boolean> {
  const written = await env.DB.prepare(`UPDATE "user" SET "phoneNumberVerified" = 1, "updatedAt" = ?
    WHERE id = ? AND "phoneNumber" = ? AND COALESCE("phoneNumberVerified", 0) = 0`).bind(new Date().toISOString(), userId, phone).run();
  if (written.meta.changes !== 1) return false;
  await notifySecurity(env, userId, byAdmin(factorAdded(phoneFactor(phone))));
  return true;
}

/** Checks a profile update; the message is shown to the person who sent it. */
export function validateProfile(body: unknown): ProfileUpdate | { error: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "요청 형식이 올바르지 않습니다." };
  const value = body as Record<string, unknown>;
  const out: ProfileUpdate = {};
  if (value.name !== undefined) {
    if (typeof value.name !== "string" || !value.name.trim() || value.name.trim().length > 128) {
      return { error: "이름은 1자에서 128자 사이여야 합니다." };
    }
    if (NAME_FORBIDDEN.test(value.name)) return { error: "이름에는 줄바꿈이나 제어 문자를 쓸 수 없어요." };
    out.name = normalizeName(value.name);
  }
  if (value.phoneNumber !== undefined) {
    const phone = normalizePhoneNumber(value.phoneNumber);
    if (phone === null || (phone !== undefined && /^010\d{8}$/.test(phone))) out.phoneNumber = phone;
    else return { error: "휴대폰 번호는 01012345678처럼 010으로 시작하는 숫자 11자리로 넣으세요." };
  }
  if (value.telegramUsername !== undefined) {
    const handle = normalizeTelegramUsername(value.telegramUsername);
    if (handle === null || (handle !== undefined && /^[A-Za-z0-9_]{5,32}$/.test(handle))) out.telegramUsername = handle;
    else return { error: "텔레그램 사용자 이름은 @ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣으세요." };
  }
  if (value.fields !== undefined) {
    if (!value.fields || typeof value.fields !== "object" || Array.isArray(value.fields)) return { error: "프로필 항목 형식이 올바르지 않습니다." };
    const fields: Record<string, string> = {};
    for (const [key, raw] of Object.entries(value.fields as Record<string, unknown>)) {
      if (!KEYS.has(key)) return { error: `알 수 없는 항목입니다: ${key}` };
      if (raw === null || raw === "") { fields[key] = ""; continue; }
      if (typeof raw !== "string" || raw.length > 256 || CONTROL.test(raw)) return { error: "항목 값은 256자 이하의 글자여야 합니다." };
      fields[key] = raw.trim();
    }
    if (fields.secondEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.secondEmail)) return { error: "보조 이메일 형식이 올바르지 않습니다." };
    if (fields.profileUrl && !/^https:\/\/\S+$/.test(fields.profileUrl)) return { error: "프로필 주소는 https 주소여야 합니다." };
    out.fields = fields;
  }
  return out;
}
