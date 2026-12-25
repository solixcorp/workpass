/** The account described by the audit event, including changes made by an administrator. */
export const ACTIVITY_OWNER = "(e.target_user_id = ?1 OR (e.target_user_id IS NULL AND e.actor_user_id = ?1))";

const completedChanges = {
  password_changed: [
    "identity.user.password_change.success_or_failure", "identity.user.password_reset.success_or_failure",
    "identity.user.password_set", "identity.user.password_reset", "identity.user.activation.completed",
    "identity.user.account_recovery", "identity.admin.bootstrap", "opaque.register.finish",
  ],
  sign_in_step_added: [
    "authentication.passkey.registration.success_or_failure", "identity.user.phone_verify",
    "mfa.hotp.admin_attach", "mfa.hotp.enroll_verified", "mfa.otp.enroll_verified", "mfa.totp.enroll", "mfa.push.device.enroll",
    "mfa.backup_code.generate",
  ],
  sign_in_step_removed: [
    "authentication.passkey.delete", "identity.user.phone_removed", "mfa.push.device.revoke",
  ],
  app_access_granted: ["app.access_granted"],
} as const;

export type ActivityCategory = keyof typeof completedChanges | "suspicious_sign_in" | "suspicious_activity";

// Older audit events can have no context. Guard JSON extraction against malformed legacy rows.
const details = "CASE WHEN json_valid(e.event_context) THEN e.event_context ELSE '{}' END";
const contextValue = (key: string) => `json_extract(${details}, '$.${key}')`;
const changed = contextValue("factorChanged");

export const ACTIVITY_CATEGORY = `CASE
  ${Object.entries(completedChanges).map(([category, types]) =>
    `WHEN e.outcome = 'success' AND e.event_type IN (${types.map((type) => `'${type}'`).join(", ")}) THEN '${category}'`).join("\n  ")}
  WHEN e.outcome = 'success' AND e.event_type = 'identity.user.lockdown_lifted' AND ${contextValue("passwordReset")} = 1
    THEN 'password_changed'
  WHEN e.outcome = 'success' AND e.event_type = 'identity.user.create.success_or_failure' AND ${contextValue("passwordSet")} = 1
    THEN 'password_changed'
  WHEN e.outcome IN ('success', 'failure') AND e.event_type IN ('mfa.totp.verify', 'mfa.otp.verify') AND ${changed} = 1
    THEN 'sign_in_step_added'
  WHEN e.outcome = 'success' AND e.event_type IN ('mfa.two_factor.disable', 'mfa.admin_reset', 'mfa.hotp.remove', 'mfa.hotp.admin_remove') AND COALESCE(${changed}, 1) = 1
    THEN 'sign_in_step_removed'
  WHEN e.outcome = 'failure' AND e.event_type = 'authentication.risky_password_attempt' THEN 'suspicious_sign_in'
  WHEN e.outcome = 'success' AND e.event_type IN (
    'authentication.risky_login_succeeded', 'authentication.session.location_violation',
    'authentication.session.location_drift.observe', 'authentication.location.observe'
  ) THEN 'suspicious_activity'
  WHEN e.outcome = 'failure' AND e.event_type IN ('authentication.code_locked', 'authentication.opaque.throttled')
    THEN 'suspicious_activity'
END`;

export function activityContext(raw: string | null): Record<string, unknown> {
  try {
    const value: unknown = raw ? JSON.parse(raw) : null;
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
  } catch { return {}; }
}
