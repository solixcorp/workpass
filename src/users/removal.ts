/**
 * Removing a user: who may not be removed, and everything of theirs that goes with them.
 * See docs/design/user-removal.md.
 */
import type { Env } from "../env";
import { loadScimExecutorConfig, scimAccountsStillOnQuery } from "../scim/executor";

/**
 * The user's own rows, by the column that names them. Cascading foreign keys cover the Better Auth tables;
 * they are listed anyway so that nothing rests on them.
 *
 * Kept on purpose: the audit trail, certificates and review decisions already made, and rules that name the
 * user (policy bindings, request requesters and reviewers). Dropping a rule's only subject could open what
 * it closed, and the id is never given to anybody else.
 */
export const OWNED: ReadonlyArray<readonly [table: string, column: string]> = [
  ["session", "userId"], ["account", "userId"], ["passkey", "userId"], ["twoFactor", "userId"],
  ["oauthAccessToken", "userId"], ["oauthRefreshToken", "userId"], ["oauthConsent", "userId"],
  ["oauth1_access_tokens", "user_id"], ["oauth1_temporary_tokens", "user_id"], ["oauth_ciba_requests", "user_id"],
  ["oauth_device_grants", "user_id"], ["custom_auth_codes", "user_id"], ["saml_active_sessions", "user_id"],
  ["opaque_credential_records", "user_id"], ["opaque_login_transcripts", "user_id"], ["opaque_name_records", "user_id"],
  ["opaque_name_tickets", "user_id"], ["opaque_name_waits", "user_id"], ["opaque_password_change_transcripts", "user_id"],
  ["opaque_password_confirmations", "user_id"], ["opaque_registration_identities", "user_id"],
  ["password_history", "user_id"], ["password_meta", "user_id"],
  ["mfa_enroll_gates", "user_id"], ["mfa_enroll_verifications", "user_id"], ["mfa_gate_transcripts", "user_id"],
  ["mfa_hotp_tokens", "user_id"], ["mfa_otp_channels", "user_id"], ["mfa_push_challenges", "user_id"], ["mfa_push_devices", "user_id"], ["mfa_push_pairings", "user_id"],
  ["login_codes", "user_id"], ["phone_verifications", "user_id"], ["profile_email_changes", "user_id"],
  ["unconfirmed_email_changes", "user_id"], ["account_activation_tokens", "user_id"], ["account_recovery_tokens", "user_id"],
  ["sign_out_links", "user_id"], ["step_up_passkey_challenges", "user_id"],
  ["session_adaptive_mfa_exemptions", "user_id"], ["session_first_factors", "user_id"], ["session_hardware_bindings", "user_id"],
  ["session_mfa_method_proofs", "user_id"], ["session_mfa_proofs", "user_id"], ["session_network_bindings", "user_id"],
  ["session_step_up_requirements", "user_id"], ["account_session_contexts", "user_id"],
  ["trusted_devices", "user_id"], ["auth_device_observations", "user_id"], ["device_check_signals", "user_id"],
  ["fingerprint_risk_decisions", "user_id"], ["location_proof_challenges", "user_id"], ["location_proofs", "user_id"],
  ["login_history", "user_id"], ["confirmed_activity", "user_id"], ["suspicious_reports", "user_id"],
  ["app_activity_events", "user_id"], ["app_disclosures", "user_id"], ["app_grant_events", "user_id"],
  ["app_issuance_history", "user_id"], ["app_openings", "user_id"], ["first_app_access", "user_id"],
  ["app_temporal_grants", "user_id"], ["access_requests", "user_id"], ["iga_staged_requests", "requester_user_id"],
  ["account_members", "user_id"], ["account_lockdowns", "user_id"], ["delegated_admin_assignments", "user_id"],
  ["directory_group_members", "user_id"], ["directory_group_rule_memberships", "user_id"],
  ["directory_connector_links", "user_id"], ["external_account_users", "user_id"],
  ["federated_identities", "user_id"], ["federated_saml_identities", "user_id"], ["x509_user_bindings", "user_id"],
  ["swa_grants", "user_id"], ["swa_vault_credentials", "owner_user_id"],
  ["scim_deactivations", "user_id"], ["scim_user_mappings", "user_id"], ["scim_operations", "user_id"],
  ["notification_preferences", "user_id"], ["user_notifications", "user_id"], ["user_profiles", "user_id"],
  ["user_removal_intents", "target_user_id"],
];

export interface RemovalTarget {
  id: string;
  name: string;
  email: string;
  image: string | null;
}

/** The account to remove, or why it may not be: what an administrator reads. */
export async function removalTarget(env: Env, actorUserId: string, userId: string):
  Promise<{ target: RemovalTarget } | { refused: string; status: 404 | 409 }> {
  const target = await env.DB.prepare('SELECT id, name, email, image, role, banned FROM "user" WHERE id = ?')
    .bind(userId).first<RemovalTarget & { role: string | null; banned: number | null }>();
  if (!target) return { refused: "사용자를 찾을 수 없어요.", status: 404 };
  if (userId === actorUserId) return { refused: "자기 자신은 삭제할 수 없어요.", status: 409 };
  const isAdmin = (role: string | null) => (role ?? "").split(",").some((part) => part.trim() === "admin");
  if (isAdmin(target.role) && !target.banned) {
    const { results } = await env.DB.prepare(`SELECT role FROM "user" WHERE id != ? AND COALESCE(banned, 0) = 0 AND role LIKE '%admin%'`)
      .bind(userId).all<{ role: string }>();
    if (!results.some((row) => isAdmin(row.role))) return { refused: "마지막 관리자는 삭제할 수 없어요. 다른 관리자를 먼저 지정하세요.", status: 409 };
  }
  // The same rule as account membership: an account keeps an administrator.
  const only = await env.DB.prepare(`SELECT COALESCE(NULLIF(a.display_name, ''), a.name) AS name FROM account_members m
    JOIN accounts a ON a.id = m.account_id WHERE m.user_id = ?1 AND m.role = 'admin'
    AND NOT EXISTS (SELECT 1 FROM account_members o WHERE o.account_id = m.account_id AND o.role = 'admin' AND o.user_id != ?1) LIMIT 1`)
    .bind(userId).first<{ name: string }>();
  if (only) return { refused: `‘${only.name}’ 계정의 마지막 관리자예요. 그 계정에 다른 관리자를 먼저 지정하세요.`, status: 409 };
  return { target: { id: target.id, name: target.name, email: target.email, image: target.image } };
}

/**
 * The user and everything of theirs, in one transaction: all of it goes or none of it does. Applications the
 * user registered stay and pass to the administrator removing them.
 */
export async function eraseUser(env: Env, target: RemovalTarget, actorUserId: string): Promise<string[]> {
  // Some features create their tables when first used.
  const { results } = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all<{ name: string }>();
  const present = new Set(results.map((row) => row.name));
  const id = target.id;
  const shared = loadScimExecutorConfig(env)?.targetId ?? null;
  const check = scimAccountsStillOnQuery(present.has("app_provisioning_targets"));
  // Every write checks within the batch. Keep mappings ahead of operations so the guard can still see a successful deactivation.
  const guarded = (sql: string, ...values: unknown[]) => env.DB.prepare(`${sql} AND NOT EXISTS (${check})`).bind(id, shared, ...values);
  const run = (table: string, sql: string, ...values: unknown[]) => present.has(table) ? [guarded(sql, ...values)] : [];
  const [blocked] = await env.DB.batch<{ targetId: string }>([
    env.DB.prepare(check).bind(id, shared),
    ...run("oauthClient", 'UPDATE "oauthClient" SET "userId" = ?3 WHERE "userId" = ?1', actorUserId),
    ...run("verification", `DELETE FROM verification WHERE (value = ?1
      OR (CASE WHEN json_valid(value) THEN json_extract(value, '$.userId') END) = ?1)`),
    ...run("session", 'DELETE FROM "session" WHERE "impersonatedBy" = ?1'),
    ...run("object_attributes", "DELETE FROM object_attributes WHERE object_type = 'user' AND object_id = ?1"),
    ...run("self_service_registrations", "DELETE FROM self_service_registrations WHERE (user_id = ?1 OR lower(email) = lower(?3))", target.email),
    // A review keeps what was decided; what nobody can decide any more goes.
    ...run("access_certification_items", "DELETE FROM access_certification_items WHERE user_id = ?1 AND decision = 'pending'"),
    ...OWNED.flatMap(([table, column]) => run(table, `DELETE FROM "${table}" WHERE "${column}" = ?1`)),
    guarded('DELETE FROM "user" WHERE id = ?1'),
  ]);
  return blocked!.results.map(({ targetId }) => targetId);
}
