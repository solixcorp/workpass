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
 * (applications, groups, policies, accounts, ...) are protected, as are the
 * credential tables listed separately below.
 */
export const VOLATILE_TABLES: Readonly<Record<string, string>> = {
  session: "sessions expire, end at sign-out and are revoked by password change, lockdown and ban (Better Auth)",
  verification: "one-time codes and links expire or are consumed (Better Auth)",
  rateLimit: "rate-limit windows are pruned after the longest window (Better Auth)",
  session_network_bindings: "bound to a session; removed with it, and by the cleanup job",
  session_step_up_requirements: "step-up challenges expire; the cleanup job removes them and satisfied ones",
  step_up_passkey_challenges: "passkey challenges are single-use and expire",
  session_mfa_proofs: "MFA proofs end with their session and are pruned after 31 days",
  session_adaptive_mfa_exemptions: "adaptive MFA exemptions end with their session and are pruned after expiry",
  mfa_gate_transcripts: "enrolment-gate transcripts are single-use and expire",
  mfa_enroll_gates: "stale enrolment gates are removed by the cleanup job",
  mfa_enroll_verifications: "verification codes are deleted when used or abandoned",
  opaque_login_transcripts: "OPAQUE login transcripts are single-use and expire in two minutes",
  login_codes: "sign-in codes are single-use and expire in three minutes",
  code_verification_attempts: "reservations and failures expire or clear on successful verification",
  session_first_factors: "bound to a session; removed with it by the cleanup job",
  opaque_password_change_transcripts: "password-change transcripts are single-use and expire",
  opaque_password_confirmations: "password confirmations are single-use and expire",
  saml_request_claims: "SAML request ids are kept only until they expire",
  swa_grants: "SWA sign-in nonces are consumed or expire in minutes",
  oauth_device_grants: "device grants expire or are consumed, and the cleanup job removes them",
  oauth_ciba_requests: "CIBA requests expire or are consumed, and the cleanup job removes them",
  oauth1_temporary_tokens: "OAuth 1.0a temporary credentials expire in ten minutes",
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
  location_proof_challenges: "location proof encryption challenges are single-use and expire in 60 seconds",
  phone_verifications: "phone verification codes are removed a day after expiry",
  user_notifications: "read notifications are removed after 90 days; users can dismiss them",
  mfa_push_challenges: "number-matching push challenges expire or are decided and pruned after 24 hours",
  oauth_par_requests: "pushed authorization requests are single-use and expire in 60 seconds",
  oauth_token_cert_bindings: "certificate-bound token thumbprints expire with their access tokens",
  jwt_bearer_jti_cache: "JWT bearer assertion JTI replay records expire after their replay window",
  custom_auth_codes: "custom authorization server codes are single-use and expire in 60 seconds",
  saml_inbound_authn_requests: "inbound SAML AuthnRequest ids are single-use and expire in ten minutes",
  radius_request_nonces: "RADIUS gateway request nonces expire after the replay window",
  iga_chatops_nonces: "ChatOps signed callback nonces expire after the replay window",
  device_posture_reports: "expired EDR and MDM posture reports are pruned by the cleanup job",
  dbsc_challenges: "hardware-bound session challenges are single-use and expire in two minutes",
  automation_workflow_runs: "workflow run logs and deduplication records are pruned after 30 days (retention)",
  pam_issued_grants: "expired ephemeral SSH certificate and RDP ticket grants are pruned after retention",
};

/** These scheduled jobs can reduce counts, but a rollout must still flag any decrease. */
export const SCHEDULED_ROW_DELETIONS: Readonly<Record<string, string>> = {
  oauthAccessToken: "cleanupAccessRequests",
  oauthRefreshToken: "cleanupAccessRequests",
  oauthConsent: "cleanupAccessRequests",
  oauth1_access_tokens: "cleanupOAuth1Temporaries",
};
