import { afterResponse } from "../audit/request-context";
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { isMailAddress } from "../mail/address";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { renderMail } from "../mail/template";
import { scheduleScimIdentitySync } from "../scim/executor";
import { notifySecurity, notifyUser } from "./notifications";
import { vouchedPhone, type ProfileUpdate } from "./profile";
import { inboundScimEnabled, selfEditParameters, selfEditPredicate } from "./profile-lock";
import { evaluateGroupRuleChange, groupRuleSnapshot } from "../groups/rules-engine";
import { byAdmin, factorAdded, factorRemoved, phoneFactor } from "./security-notices";
import { moveAddressStatements } from "../auth/opaque-names";

type Identity = { id: string; email: string; username: string | null };
type IdentityUpdate = { email?: string; username?: string };
type Result = "saved" | "stale" | "email_conflict" | "username_conflict" | "phone_conflict" | "email_group_rule_conflict" | "name_group_rule_conflict";
type AdminUpdate = { admin: true; userId: string; profile: ProfileUpdate; previousPhone: string | null; wasVerified: boolean };

const RESERVED_NAMES = new Set([
  "admin", "administrator", "administrators", "root", "system", "support", "security", "helpdesk", "postmaster",
  "abuse", "webmaster", "workpass", "noreply", "no-reply", "anonymous", "null", "undefined", "me",
]);

export function normalizeProfileEmail(input: unknown): string | null {
  const email = typeof input === "string" ? input.trim().toLowerCase() : "";
  if (!isMailAddress(email)) return null;
  const [local, domain] = email.split("@") as [string, string];
  if (local.length > 64 || !/^[a-z0-9!#$%&'*+/=?^_`{|}~.-]+$/.test(local) || /^\.|\.$|\.\./.test(local)) return null;
  return domain.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ? email : null;
}

export function normalizeProfileUsername(input: unknown, email: string): string | null {
  if (typeof input !== "string") return null;
  const username = input.trim().toLowerCase();
  if (username === email.toLowerCase() && normalizeProfileEmail(username)) return username;
  return /^[a-z0-9][a-z0-9._-]{2,31}$/.test(username) && !RESERVED_NAMES.has(username) ? username : null;
}

export function identityRow(env: Env, userId: string): Promise<Identity | null> {
  return env.DB.prepare('SELECT id, email, username FROM "user" WHERE id = ?').bind(userId).first<Identity>();
}

export async function profileEmailDomainAllowed(env: Env, email: string): Promise<boolean> {
  const config = await env.DB.prepare("SELECT allowed_email_domains AS domains FROM self_service_registration_config WHERE id = 1")
    .first<{ domains: string }>();
  if (!config) return true;
  const domains: unknown = JSON.parse(config.domains);
  if (!Array.isArray(domains) || domains.some((domain) => typeof domain !== "string")) throw new Error("Invalid registration domains");
  return domains.length === 0 || domains.some((domain: string) => domain.toLowerCase() === email.split("@")[1]);
}

export function identityConflict(result: Exclude<Result, "saved">): Response {
  const error = {
    stale: "계정 정보가 바뀌었어요. 새로고침하고 다시 시도하세요.",
    email_conflict: "이 이메일을 사용할 수 없어요.",
    username_conflict: "이 로그인 이름을 사용할 수 없어요.",
    phone_conflict: "이 번호는 쓸 수 없습니다.",
    email_group_rule_conflict: "이 이메일로 바꾸면 자동 그룹 배정이 달라져요. 관리자에게 변경을 요청하세요.",
    name_group_rule_conflict: "이 이름으로 바꾸면 자동 그룹 배정이 달라져요. 관리자에게 변경을 요청하세요.",
  }[result];
  const refused = result === "email_group_rule_conflict" || result === "name_group_rule_conflict";
  return Response.json({ error, reason: result }, { status: refused ? 403 : 409 });
}

/** The credential and provisioning keys are user IDs. The OPAQUE password row follows a new address that has a record made for it. */
export async function writeProfileIdentity(
  env: Env, current: Identity, update: IdentityUpdate, actor: AdminUpdate | { admin: false; token: string; emailProof?: string },
): Promise<Result> {
  const email = update.email ?? current.email;
  const changingEmail = email !== current.email;
  // A legacy username equal to the old mailbox is an email alias. Let it follow
  // the new address via the normal username fallback.
  const username = update.username ?? (changingEmail && current.username?.toLowerCase() === current.email.toLowerCase() ? null : current.username);
  const changingUsername = username !== current.username;
  if (!changingEmail && !changingUsername) return "saved";

  const now = new Date().toISOString();
  const assignments = ['email = ?', 'username = ?', '"displayUsername" = CASE WHEN ? THEN ? ELSE "displayUsername" END',
    '"emailVerified" = CASE WHEN ? THEN ? ELSE "emailVerified" END', '"updatedAt" = ?'];
  const assigned: Array<string | number | null> = [email, username, Number(changingUsername), username, Number(changingEmail), Number(!actor.admin), now];
  if (update.username !== undefined || changingUsername) {
    assignments.push("profile_username_self_assigned = ?");
    assigned.push(Number(!actor.admin && update.username !== undefined));
  }
  const clauses = ['id = ?', 'email = ?', 'username IS ?'];
  const values: Array<string | number | null> = [current.id, current.email, current.username];
  if (!actor.admin) {
    if (!changingEmail && inboundScimEnabled(env)) return "stale";
    clauses.push(selfEditPredicate, 'COALESCE(banned, 0) = 0', 'EXISTS (SELECT 1 FROM "session" WHERE token = ? AND "userId" = ? AND "impersonatedBy" IS NULL)',
      'NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ? AND satisfied_at IS NULL)');
    values.push(...selfEditParameters(env, changingEmail ? "email" : "username"), actor.token, current.id, actor.token);
    if (changingEmail) {
      if (!actor.emailProof) return "stale";
      const rules = await evaluateGroupRuleChange(env, current.id, { email });
      if (!rules || rules.email !== current.email) return "stale";
      if (rules.blocksChange) return "email_group_rule_conflict";
      // Compare the exact inputs used by the rule evaluator at the final write.
      clauses.push(`${groupRuleSnapshot} = ?`);
      values.push(rules.snapshot);
      clauses.push(`EXISTS (SELECT 1 FROM profile_email_changes WHERE user_id = ? AND id = ? AND code_hash = '' AND expires_at > ?)`);
      values.push(current.id, actor.emailProof, now);
      clauses.push(`NOT EXISTS (SELECT 1 FROM self_service_registration_config WHERE id = 1
        AND CASE WHEN json_valid(allowed_email_domains) AND json_type(allowed_email_domains) = 'array'
          THEN json_array_length(allowed_email_domains) > 0
            AND NOT EXISTS (SELECT 1 FROM json_each(allowed_email_domains) WHERE lower(value) = ?)
          ELSE 1 END)`);
      values.push(email.split("@")[1]!);
    }
  } else {
    const { profile, previousPhone } = actor;
    if (profile.name !== undefined) { assignments.push("name = ?"); assigned.push(profile.name); }
    if (profile.telegramUsername !== undefined) { assignments.push('"telegramUsername" = ?'); assigned.push(profile.telegramUsername); }
    if (profile.phoneNumber !== undefined && profile.phoneNumber !== previousPhone) {
      assignments.push('"phoneNumber" = ?', '"phoneNumberVerified" = ?');
      assigned.push(profile.phoneNumber, vouchedPhone(actor.userId, current.id, profile.phoneNumber));
      clauses.push('"phoneNumber" IS ?', 'COALESCE("phoneNumberVerified", 0) = ?');
      values.push(previousPhone, Number(actor.wasVerified));
    }
  }
  const db = env.DB;
  // A proof from the new mailbox is required for self-service. Administrator
  // assignments are marked unconfirmed by the same convention as SCIM.
  const statements = [db.prepare(`UPDATE "user" SET ${assignments.join(", ")} WHERE ${clauses.join(" AND ")}`).bind(...assigned, ...values)];
  if (actor.admin && actor.profile.fields) {
    const patch = Object.fromEntries(Object.entries(actor.profile.fields).map(([key, value]) => [key, value || null]));
    statements.push(db.prepare(`INSERT INTO user_profiles (user_id, data, updated_by, updated_at)
      SELECT ?, json_patch('{}', ?), ?, ? WHERE changes() = 1
      ON CONFLICT(user_id) DO UPDATE SET data = json_patch(
        CASE WHEN json_valid(user_profiles.data) THEN user_profiles.data ELSE '{}' END, ?),
        updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
      .bind(current.id, JSON.stringify(patch), actor.userId, now, JSON.stringify(patch)));
  }
  if (changingEmail) {
    statements.push(actor.admin
      ? db.prepare(`INSERT INTO unconfirmed_email_changes (user_id, email, source, changed_at)
        SELECT ?, ?, 'admin', ? WHERE changes() = 1 ON CONFLICT(user_id) DO UPDATE
        SET email = excluded.email, source = excluded.source, changed_at = excluded.changed_at`).bind(current.id, email, now)
      : db.prepare("DELETE FROM unconfirmed_email_changes WHERE user_id = ? AND changes() = 1").bind(current.id));
    // The password row moves to the record made for the new address, so every
    // release (also an older one after a rollback) signs it in. Each statement
    // checks the address was written, so they come last.
    statements.push(...await moveAddressStatements(env, current.id, email.toLowerCase()).catch(() => []));
  }
  try {
    const [result] = await db.batch(statements);
    if (!result?.meta.changes) return "stale";
  } catch (error) {
    if (error instanceof Error) {
      if (/profile email conflict|UNIQUE constraint failed: user\.email\b/i.test(error.message)) return "email_conflict";
      if (/profile username conflict|UNIQUE constraint failed: user\.username\b/i.test(error.message)) return "username_conflict";
      if (/UNIQUE constraint failed: user\.phoneNumber\b/i.test(error.message)) return "phone_conflict";
    }
    throw error;
  }

  await afterResponse(async () => {
    if (actor.admin && actor.wasVerified && actor.previousPhone && actor.profile.phoneNumber !== undefined && actor.previousPhone !== actor.profile.phoneNumber) {
      await insertAuditEvent(env, { id: crypto.randomUUID(), actor_user_id: actor.userId, target_user_id: current.id,
        event_type: "identity.user.phone_removed", outcome: "success", request_path: "/api/admin/users/:id/profile" }).catch(() => undefined);
      await notifySecurity(env, current.id, byAdmin(factorRemoved(phoneFactor(actor.previousPhone))));
    }
    if (actor.admin && actor.profile.phoneNumber && actor.profile.phoneNumber !== actor.previousPhone && vouchedPhone(actor.userId, current.id, actor.profile.phoneNumber)) {
      await notifySecurity(env, current.id, byAdmin(factorAdded(phoneFactor(actor.profile.phoneNumber))));
    }
    const title = changingEmail && changingUsername && update.username !== undefined ? "이메일과 로그인 이름이 변경됐어요"
      : changingEmail ? "이메일이 변경됐어요" : "로그인 이름이 변경됐어요";
    const action = "요청하지 않은 변경이라면 관리자에게 즉시 연락하고 WorkPass의 로그인 활동을 확인하세요.";
    const [local, domain] = email.split("@");
    const masked = `${local?.slice(0, 1) ?? ""}***@${domain?.slice(0, 1) ?? ""}***`;
    const facts: Array<[string, string]> = [];
    if (changingEmail) facts.push(["새 이메일", masked]);
    if (changingUsername && update.username !== undefined && !username?.includes("@")) facts.push(["새 로그인 이름", username ?? ""]);
    await Promise.allSettled([
      notifyUser(env, current.id, { kind: "security_account", title, body: action, link: "/activity" }),
      scheduleScimIdentitySync(env, current.id).catch(() => console.error("SCIM identity update could not be queued")),
      ...(transactionEmailAvailable(env) ? [sendTransactionEmail(env, {
        to: current.email,
        ...renderMail(env, { title, lines: [actor.admin ? "관리자가 WorkPass 계정 정보를 변경했어요." : "WorkPass 계정 정보가 변경됐어요."], facts,
          notes: [action], button: { label: "로그인 활동 확인", url: new URL("/activity", env.AUTH_BASE_URL).href } }),
      }).catch(() => console.error("Profile identity change email failed"))] : []),
    ]);
  });
  return "saved";
}
