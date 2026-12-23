/**
 * Tables whose rows legitimately disappear without anyone deleting data: a
 * decrease in their row count is not a failure of `compare`. Every other table,
 * including a table this list has never heard of, fails on any decrease.
 *
 * Derived from the code that deletes rows by itself:
 *   - the scheduled cleanup jobs listed in src/index.ts (`cleanup*` functions),
 *   - consume-on-use and expire-on-read deletes in the request handlers,
 *   - Better Auth, which deletes expired sessions and verification codes and
 *     prunes rate-limit rows older than its longest window.
 * Rows that disappear only through deliberate user or administrator action
 * (applications, groups, policies, accounts, ...) are protected. tests/rollout/compare.test.ts
 * fails when a `cleanup*` function in src/ deletes from a table missing here.
 */
export const VOLATILE_TABLES: Readonly<Record<string, string>> = {
  session: "sessions expire, end at sign-out and are revoked by password change, lockdown and ban (Better Auth)",
  verification: "one-time codes and links expire or are consumed (Better Auth)",
  rateLimit: "rate-limit windows are pruned after the longest window (Better Auth)",
  session_network_bindings: "bound to a session; removed with it, and by the cleanup job",
  session_step_up_requirements: "step-up challenges expire; the cleanup job removes them and satisfied ones",
  step_up_passkey_challenges: "passkey challenges are single-use and expire",
  session_mfa_proofs: "MFA proofs end with their session and are pruned after 31 days",
  mfa_gate_transcripts: "enrolment-gate transcripts are single-use and expire",
  mfa_enroll_gates: "stale enrolment gates are removed by the cleanup job",
  mfa_enroll_verifications: "verification codes are deleted when used or abandoned",
  opaque_login_transcripts: "OPAQUE login transcripts are single-use and expire in two minutes",
  opaque_password_change_transcripts: "password-change transcripts are single-use and expire",
  opaque_password_confirmations: "password confirmations are single-use and expire",
  saml_request_claims: "SAML request ids are kept only until they expire",
  swa_grants: "SWA sign-in nonces are consumed or expire in minutes",
  oauth_device_grants: "device grants expire or are consumed, and the cleanup job removes them",
  oauth_ciba_requests: "CIBA requests expire or are consumed, and the cleanup job removes them",
  // cleanupAccessRequests withdraws access by client and user when a grant expires
  // and no other entitlement permits access (src/db/oidc-offboarding.ts).
  oauthAccessToken: "scheduled grant expiry deletes access tokens when access is withdrawn",
  oauthRefreshToken: "scheduled grant expiry deletes refresh tokens when access is withdrawn",
  oauthConsent: "scheduled grant expiry deletes stored consent when access is withdrawn",
  oauth1_temporary_tokens: "OAuth 1.0a temporary credentials expire in ten minutes",
  oauth1_access_tokens: "the cleanup job deletes expired OAuth 1.0a access tokens, including legacy tokens older than 30 days",
  oauth1_nonce_claims: "OAuth 1.0a nonces are kept only for the replay window",
  account_activation_tokens: "activation links are removed a week after use or expiry",
  account_recovery_tokens: "recovery links are removed a week after use or expiry",
  account_session_contexts: "a session's account switch ends with the session; old ones are pruned",
  account_invitations: "expired invitations are removed after 31 days",
  ssf_inbox: "handled security event tokens are pruned by age",
  ssf_deliveries: "finished deliveries are pruned by age",
  pending_event_notifications: "queued notifications are deleted once sent",
  fingerprint_event_claims: "device-assessment event claims expire",
  fingerprint_lookup_limits: "lookup rate-limit windows are pruned after ten minutes",
  fingerprint_risk_decisions: "risk decisions are removed after 90 days (retention)",
  auth_device_observations: "device observations are removed after 30 days (retention)",
  trusted_devices: "expired and long-revoked trusted devices are removed (retention)",
  app_grant_events: "application grant events are removed after one year (retention)",
  login_history: "sign-in history is removed after 180 days (retention)",
  location_proofs: "location proofs live minutes and are removed after a day",
  phone_verifications: "phone verification codes are removed a day after expiry",
  user_notifications: "read notifications are removed after 90 days; users can dismiss them",
};
