/**
 * The administrator's lock on self-service editing of name, phone number,
 * Telegram username and profile picture. The lock is read fresh on every self-service save, so a
 * change an administrator saves applies to the very next request, whatever an
 * isolate has cached. Administrator routes never consult it.
 */

import type { Env } from "../env";
import { settingDefinition } from "../settings/registry";
import { deploymentEnv } from "../settings/store";
import { normalizeName, normalizePhoneNumber, normalizeTelegramUsername } from "./profile";

export type LockableField = ProfileTextField | "picture" | "email" | "username";

/** The lockable fields a PUT /api/me/profile body can carry; the picture has routes of its own. */
export type ProfileTextField = "name" | "phoneNumber" | "telegramUsername";

/** `true` means the field is closed to self-service editing. */
export type ProfileLocks = Record<LockableField, boolean>;

/** In the order a refused request reports them. */
export const LOCKABLE_FIELDS: readonly LockableField[] = ["name", "phoneNumber", "telegramUsername", "picture", "email", "username"];

const TEXT_FIELDS: readonly ProfileTextField[] = ["name", "phoneNumber", "telegramUsername"];

export const LOCK_SETTING_KEYS: Record<LockableField, string> = {
  name: "profile.self_edit_name",
  phoneNumber: "profile.self_edit_phone_number",
  telegramUsername: "profile.self_edit_telegram_username",
  picture: "profile.self_edit_picture",
  email: "profile.self_edit_email",
  username: "profile.self_edit_username",
};

export const LOCKED_FIELD_MESSAGES: Record<LockableField, string> = {
  name: "이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  phoneNumber: "휴대폰 번호는 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  telegramUsername: "텔레그램 사용자 이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  picture: "프로필 사진은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  email: "이메일은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  username: "로그인 이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
};

function fromEnv(env: Env, field: LockableField): boolean {
  const { envName, default: fallback } = settingDefinition(LOCK_SETTING_KEYS[field])!;
  const value = (env as unknown as Record<string, unknown>)[envName];
  return (typeof value === "string" ? value.trim() || fallback : value ?? fallback) !== "on";
}

export const inboundScimEnabled = (env: Env): boolean => env.ENABLE_INBOUND_SCIM === "true" &&
  typeof env.INBOUND_SCIM_BEARER_TOKEN === "string" && env.INBOUND_SCIM_BEARER_TOKEN.length >= 32;

/** The locks as an Env (a request's overlay included) states them; may lag a stored change by the settings cache. */
export function locksFromEnv(env: Env): ProfileLocks {
  const locks = Object.fromEntries(LOCKABLE_FIELDS.map((field) => [field, fromEnv(env, field)])) as ProfileLocks;
  if (inboundScimEnabled(env)) locks.username = true;
  return locks;
}

/** Recheck a lock inside the final write, including after a code provider round trip. */
export const selfEditPredicate = "COALESCE((SELECT trim(value) FROM app_settings WHERE key = ?), ?) = 'on'";
export function selfEditParameters(env: Env, field: LockableField): [string, string] {
  return [LOCK_SETTING_KEYS[field], fromEnv(deploymentEnv(env), field) ? "off" : "on"];
}

/** Reads the stored rows with no cache. Throws when the read fails, so a caller never guesses. */
export async function selfEditLocks(env: Env): Promise<ProfileLocks> {
  const keys = LOCKABLE_FIELDS.map((field) => LOCK_SETTING_KEYS[field]);
  const result = await env.DB.prepare(`SELECT key, value FROM app_settings WHERE key IN (${keys.map(() => "?").join(", ")})`)
    .bind(...keys).all<{ key: string; value: unknown }>();
  if ((result as { success?: unknown }).success === false) throw new Error("Settings read failed");
  if (!Array.isArray(result.results)) throw new Error("Settings read returned an invalid shape");
  const stored = new Map(result.results.map((row) => [row.key, row.value]));
  // The overlay a request carries may hold a stored value that has since been reset; the deployment's own Env cannot.
  const deployment = deploymentEnv(env);
  const locks = {} as ProfileLocks;
  for (const field of LOCKABLE_FIELDS) {
    const key = LOCK_SETTING_KEYS[field];
    locks[field] = stored.has(key) ? typeof stored.get(key) !== "string" || (stored.get(key) as string).trim() !== "on" : fromEnv(deployment, field);
  }
  if (inboundScimEnabled(deployment)) locks.username = true;
  return locks;
}

const NORMALIZERS: Record<ProfileTextField, (value: unknown) => string | null | undefined> = {
  name: normalizeName,
  phoneNumber: normalizePhoneNumber,
  telegramUsername: normalizeTelegramUsername,
};

/** An undefined normal form (not a string, or null where null is not allowed) equals nothing, itself included. */
const sameValue = (a: string | null | undefined, b: string | null | undefined): boolean => a !== undefined && b !== undefined && a === b;

export type SubmittedProfile = Partial<Record<ProfileTextField, unknown>>;

/**
 * Drops each closed field the body resubmits unchanged and refuses the first
 * closed field it would change. Values are compared in their normalized form,
 * so spacing, hyphens and a leading @ do not count as a change. Nothing is
 * written for a refused request, open fields included.
 */
export function lockedChange(
  locks: ProfileLocks,
  current: Record<ProfileTextField, unknown>,
  body: unknown,
): { field: ProfileTextField } | { update: SubmittedProfile } {
  const submitted = body && typeof body === "object" ? body as Record<string, unknown> : {};
  const update: SubmittedProfile = {};
  for (const field of TEXT_FIELDS) {
    const value = submitted[field];
    if (value === undefined) continue;
    if (locks[field]) {
      const normalize = NORMALIZERS[field];
      if (sameValue(normalize(value), normalize(current[field]))) continue;
      return { field };
    }
    update[field] = value;
  }
  return { update };
}
