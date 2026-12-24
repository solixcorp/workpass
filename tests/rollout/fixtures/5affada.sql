CREATE TABLE access_request_approvals (
      request_id TEXT NOT NULL REFERENCES access_requests (id) ON DELETE CASCADE,
      reviewer_id TEXT NOT NULL,
      decision TEXT NOT NULL CHECK (decision IN ('approved', 'denied')),
      note TEXT,
      decided_at TEXT NOT NULL,
      PRIMARY KEY (request_id, reviewer_id)
    );

CREATE TABLE access_requests (
      id TEXT PRIMARY KEY NOT NULL,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      justification TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'lapsed', 'revoked')),
      requested_expiry_seconds INTEGER NOT NULL,
      granted_expires_at TEXT,
      pending_expires_at TEXT NOT NULL,
      decided_at TEXT,
      decided_by TEXT,
      decision_note TEXT,
      created_at TEXT NOT NULL
    );

CREATE TABLE "account" ("id" text not null primary key, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" date, "refreshTokenExpiresAt" date, "scope" text, "password" text, "createdAt" date not null, "updatedAt" date not null);

CREATE TABLE account_activation_codes (
  user_id TEXT PRIMARY KEY NOT NULL, code_digest TEXT NOT NULL, created_by TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, used_at TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);

CREATE TABLE account_activation_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      token_digest TEXT NOT NULL UNIQUE,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      delivered_to TEXT,
      delivered_at TEXT
    , source_method TEXT);

CREATE TABLE account_applications (
  account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
  application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
  PRIMARY KEY (account_id, application_id)
);

CREATE TABLE account_invitations (
      token TEXT PRIMARY KEY NOT NULL,
      account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    , id TEXT, revoked_at TEXT, deliver_to TEXT, delivered_at TEXT);

CREATE TABLE account_lockdowns (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      actor_user_id TEXT NOT NULL,
      source TEXT NOT NULL CHECK (source IN ('admin', 'self_service')),
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL,
      lifted_at TEXT,
      lifted_by TEXT
    );

CREATE TABLE account_members (
      account_id TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
      granted_by TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (account_id, user_id)
    );

CREATE TABLE account_recovery_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      token_digest TEXT NOT NULL UNIQUE,
      lockdown_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT
    );

CREATE TABLE account_security_requirements (account_id TEXT NOT NULL, requirement TEXT NOT NULL, PRIMARY KEY (account_id, requirement));

CREATE TABLE account_session_contexts (
      session_token TEXT PRIMARY KEY NOT NULL,
      session_id TEXT,
      user_id TEXT NOT NULL,
      account_id TEXT NOT NULL,
      switched_at TEXT NOT NULL
    );

CREATE TABLE accounts (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    , kind TEXT NOT NULL DEFAULT 'internal' CHECK (kind IN ('internal', 'external')), display_name TEXT NOT NULL DEFAULT '');

CREATE TABLE app_access_policies (
      subject TEXT PRIMARY KEY NOT NULL,
      allowed_methods TEXT NOT NULL DEFAULT 'password,passkey',
      session_ttl_seconds INTEGER,
      bypass_window_seconds INTEGER NOT NULL DEFAULT 28800,
      enforcement_mode TEXT NOT NULL DEFAULT 'enforce' CHECK (enforcement_mode IN ('enforce', 'observe')),
      require_mfa INTEGER NOT NULL DEFAULT 0 CHECK (require_mfa IN (0, 1)),
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    , required_account TEXT, mfa_methods TEXT NOT NULL DEFAULT '');

CREATE TABLE app_entitlement_groups (
    entitlement_id TEXT NOT NULL REFERENCES app_entitlements(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(entitlement_id, group_id)
  );

CREATE TABLE app_entitlements (
    id TEXT PRIMARY KEY NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    key TEXT NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    UNIQUE(application_id, key)
  );

CREATE TABLE app_grant_events (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      subject TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('consent', 'sign_in')),
      scopes TEXT,
      method TEXT,
      occurred_at TEXT NOT NULL,
      risk_action TEXT,
      risk_reasons TEXT,
      risk_at TEXT,
      risk_scope TEXT CHECK (risk_scope IN ('app', 'session')),
      country_code TEXT
    , visitor_digest TEXT, session_token_hash TEXT);

CREATE TABLE app_issuance_history (
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      issued_at TEXT NOT NULL,
      enforcement_mode TEXT NOT NULL,
      method TEXT,
      PRIMARY KEY (subject, user_id, issued_at)
    );

CREATE TABLE app_policy_groups (
      subject TEXT NOT NULL,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (subject, group_id)
    );

CREATE TABLE app_provisioning_targets (
    slug TEXT PRIMARY KEY NOT NULL,
    base_url TEXT NOT NULL,
    sealed_token TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    last_test_at TEXT, last_test_ok INTEGER, last_sync_at TEXT,
    sync_cursor TEXT, sync_lock INTEGER NOT NULL DEFAULT 0
  , sync_lock_owner TEXT, sync_lock_at TEXT);

CREATE TABLE app_settings (
      key TEXT PRIMARY KEY NOT NULL,
      value TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE app_temporal_grants (
      request_id TEXT PRIMARY KEY NOT NULL REFERENCES access_requests (id) ON DELETE CASCADE,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      approved_by TEXT NOT NULL,
      revoked_at TEXT
    );

CREATE TABLE applications (
      id TEXT PRIMARY KEY NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      protocol TEXT NOT NULL CHECK (protocol IN ('bookmark', 'saml', 'wsfed', 'oidc', 'swa')),
      binding TEXT,
      launch_url TEXT,
      icon_url TEXT,
      icon_key TEXT,
      category_group TEXT,
      hide_from_dashboard INTEGER NOT NULL DEFAULT 0 CHECK (hide_from_dashboard IN (0, 1)),
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE audit_backup_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      log_pos INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

CREATE TABLE audit_events (
      id TEXT PRIMARY KEY NOT NULL,
      occurred_at TEXT NOT NULL,
      actor_user_id TEXT,
      target_user_id TEXT,
      event_type TEXT NOT NULL,
      outcome TEXT NOT NULL,
      request_path TEXT NOT NULL,
      log_pos INTEGER,
      content_hash TEXT
    , client_ip TEXT, event_context TEXT, hash_version INTEGER);

CREATE TABLE auth_device_observations (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      visitor_digest TEXT NOT NULL,
      network_digest TEXT,
      country_code TEXT,
      occurred_at TEXT NOT NULL
    , latitude REAL, longitude REAL, geo_source TEXT, risk_action TEXT, risk_reasons TEXT, signals TEXT);

CREATE TABLE bootstrap_state (
      slot INTEGER PRIMARY KEY CHECK (slot = 1),
      claimed_at TEXT NOT NULL
    );

CREATE TABLE claim_release_policies (
      subject TEXT PRIMARY KEY NOT NULL,
      allow_account_claims INTEGER NOT NULL DEFAULT 1 CHECK (allow_account_claims IN (0, 1)),
      allow_user_attributes INTEGER NOT NULL DEFAULT 1 CHECK (allow_user_attributes IN (0, 1)),
      updated_by TEXT,
      updated_at TEXT NOT NULL
    , attribute_allowlist TEXT, allow_account_attributes INTEGER, allow_group_attributes INTEGER);

CREATE TABLE delivery_settings (
      kind TEXT PRIMARY KEY NOT NULL CHECK (kind IN ('email', 'sms')),
      provider TEXT NOT NULL,
      config TEXT NOT NULL,
      secrets TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE directory_group_members (
      group_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      granted_by TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (group_id, user_id)
    );

CREATE TABLE directory_groups (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL DEFAULT '',
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE external_account_users (
  user_id TEXT PRIMARY KEY NOT NULL,
  restricted_at TEXT NOT NULL
);

CREATE TABLE fingerprint_event_claims (
      event_id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      context TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      claim_token TEXT
    );

CREATE TABLE fingerprint_lookup_limits (
      budget_key TEXT PRIMARY KEY NOT NULL,
      window_start INTEGER NOT NULL,
      request_count INTEGER NOT NULL
    );

CREATE TABLE fingerprint_risk_decisions (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      event_id TEXT,
      action TEXT NOT NULL,
      reasons TEXT NOT NULL,
      request_path TEXT NOT NULL,
      occurred_at TEXT NOT NULL
    , subject TEXT);

CREATE TABLE invitation_places (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, networks TEXT NOT NULL, created_by TEXT, created_at TEXT NOT NULL);

CREATE TABLE invitation_user_applications (user_id TEXT NOT NULL, application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE, invitation_id TEXT NOT NULL, PRIMARY KEY (user_id, application_id));

CREATE TABLE "jwks" ("id" text not null primary key, "publicKey" text not null, "privateKey" text not null, "createdAt" date not null, "expiresAt" date, "alg" text, "crv" text);

CREATE TABLE location_app_rules (
    subject TEXT PRIMARY KEY NOT NULL, place_ids TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('observe', 'enforce'))
  );

CREATE TABLE location_group_rules (
    group_id TEXT PRIMARY KEY NOT NULL, place_ids TEXT NOT NULL
  );

CREATE TABLE location_places (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      latitude REAL NOT NULL,
      longitude REAL NOT NULL,
      radius_m INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE location_policy (
      id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1),
      mode TEXT NOT NULL CHECK (mode IN ('off', 'observe', 'enforce')),
      signal TEXT NOT NULL CHECK (signal IN ('network', 'browser', 'network_or_browser')),
      network_margin_km INTEGER NOT NULL,
      max_accuracy_m INTEGER NOT NULL,
      exempt_groups TEXT NOT NULL DEFAULT '[]',
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE location_proofs (
      token_hash TEXT PRIMARY KEY NOT NULL,
      place_id TEXT NOT NULL,
      distance_m INTEGER NOT NULL,
      accuracy_m INTEGER NOT NULL,
      client_ip TEXT,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );

CREATE TABLE login_history (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      occurred_at TEXT NOT NULL,
      ip TEXT,
      user_agent TEXT,
      country TEXT,
      region TEXT,
      city TEXT,
      method TEXT,
      session_token_hash TEXT,
      visitor_digest TEXT
    );

CREATE TABLE login_method_challenges (
  id TEXT PRIMARY KEY NOT NULL, method TEXT NOT NULL, identifier_digest TEXT NOT NULL,
  user_id TEXT, destination TEXT, segment TEXT, answer_digest TEXT, code_digest TEXT,
  browser_digest TEXT, attempts INTEGER NOT NULL DEFAULT 0, used_at TEXT,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL);

CREATE TABLE login_method_limits (bucket TEXT PRIMARY KEY NOT NULL, count INTEGER NOT NULL, expires_at TEXT NOT NULL);

CREATE TABLE login_method_sessions (session_token TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL, expires_at TEXT NOT NULL);

CREATE TABLE mfa_disabled_methods (user_id TEXT NOT NULL, method TEXT NOT NULL, PRIMARY KEY (user_id, method));

CREATE TABLE mfa_enroll_gates (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      password_at INTEGER,
      second_at INTEGER,
      code_digest TEXT,
      code_attempts INTEGER NOT NULL DEFAULT 0,
      code_expires_at INTEGER
    );

CREATE TABLE mfa_enroll_verifications (
      user_id TEXT PRIMARY KEY NOT NULL,
      code_digest TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

CREATE TABLE mfa_gate_transcripts (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      session_token TEXT NOT NULL,
      expected TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );

CREATE TABLE mfa_hotp_tokens (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      label TEXT NOT NULL,
      secret_base32 TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    , verified INTEGER NOT NULL DEFAULT 1);

CREATE TABLE mfa_otp_channels (
    user_id TEXT PRIMARY KEY NOT NULL, code_hash TEXT NOT NULL,
    channel TEXT NOT NULL, sent_at TEXT NOT NULL
  );

CREATE TABLE notification_preferences (
    user_id TEXT NOT NULL, category TEXT NOT NULL, enabled INTEGER NOT NULL,
    updated_at TEXT NOT NULL, PRIMARY KEY (user_id, category)
  );

CREATE TABLE notification_rules (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      transports TEXT NOT NULL DEFAULT '[]',
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE oauth_ciba_requests (
      auth_req_id_hash TEXT PRIMARY KEY NOT NULL,
      client_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      scopes TEXT NOT NULL,
      binding_message TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
      session_id TEXT,
      interval_seconds INTEGER NOT NULL DEFAULT 5,
      last_poll_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

CREATE TABLE oauth_device_grants (
      device_code_hash TEXT PRIMARY KEY NOT NULL,
      user_code TEXT NOT NULL UNIQUE,
      client_id TEXT NOT NULL,
      scopes TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
      user_id TEXT,
      session_id TEXT,
      interval_seconds INTEGER NOT NULL DEFAULT 5,
      last_poll_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

CREATE TABLE oauth1_access_tokens (
      token TEXT PRIMARY KEY NOT NULL,
      consumer_key TEXT NOT NULL,
      user_id TEXT NOT NULL,
      sealed_secret TEXT NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      expires_at INTEGER
    );

CREATE TABLE oauth1_consumers (
      consumer_key TEXT PRIMARY KEY NOT NULL,
      consumer_name TEXT NOT NULL,
      sealed_secret TEXT NOT NULL,
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

CREATE TABLE oauth1_nonce_claims (
    consumer_key TEXT NOT NULL,
    token TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (consumer_key, token, timestamp, nonce)
  );

CREATE TABLE oauth1_temporary_tokens (
      token TEXT PRIMARY KEY NOT NULL,
      consumer_key TEXT NOT NULL,
      callback TEXT NOT NULL,
      verifier TEXT NOT NULL,
      sealed_secret TEXT NOT NULL,
      user_id TEXT,
      approved_at INTEGER,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

CREATE TABLE "oauthAccessToken" ("id" text not null primary key, "token" text not null unique, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "sessionId" text references "session" ("id") on delete set null, "userId" text references "user" ("id") on delete cascade, "referenceId" text, "authorizationCodeId" text, "resources" text, "requestedUserInfoClaims" text, "refreshId" text references "oauthRefreshToken" ("id") on delete cascade, "expiresAt" date not null, "createdAt" date not null, "revoked" date, "confirmation" text, "scopes" text not null);

CREATE TABLE "oauthClient" ("id" text not null primary key, "clientId" text not null unique, "clientSecret" text, "clientDiscoveryId" text, "disabled" integer, "skipConsent" integer, "enableEndSession" integer, "subjectType" text, "scopes" text, "clientCredentialsScopes" text, "userId" text references "user" ("id") on delete cascade, "createdAt" date, "updatedAt" date, "name" text, "uri" text, "icon" text, "contacts" text, "tos" text, "policy" text, "softwareId" text, "softwareVersion" text, "softwareStatement" text, "redirectUris" text not null, "postLogoutRedirectUris" text, "backchannelLogoutUri" text, "backchannelLogoutSessionRequired" integer, "tokenEndpointAuthMethod" text, "applicationType" text, "jwks" text, "jwksUri" text, "grantTypes" text, "responseTypes" text, "requirePKCE" integer, "dpopBoundAccessTokens" integer, "referenceId" text, "metadata" text);

CREATE TABLE "oauthClientAssertion" ("id" text not null primary key, "expiresAt" date not null);

CREATE TABLE "oauthClientResource" ("id" text not null primary key, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "resourceId" text not null references "oauthResource" ("identifier") on delete cascade, "metadata" text, "createdAt" date);

CREATE TABLE "oauthConsent" ("id" text not null primary key, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "userId" text references "user" ("id") on delete cascade, "referenceId" text, "resources" text, "requestedUserInfoClaims" text, "scopes" text not null, "createdAt" date not null, "updatedAt" date not null);

CREATE TABLE "oauthRefreshToken" ("id" text not null primary key, "token" text not null unique, "clientId" text not null references "oauthClient" ("clientId") on delete cascade, "sessionId" text references "session" ("id") on delete set null, "userId" text not null references "user" ("id") on delete cascade, "referenceId" text, "authorizationCodeId" text, "resources" text, "requestedUserInfoClaims" text, "expiresAt" date not null, "createdAt" date not null, "revoked" date, "rotatedAt" date, "rotationReplayResponse" text, "rotationReplayExpiresAt" date, "authTime" date, "confirmation" text, "scopes" text not null);

CREATE TABLE "oauthResource" ("id" text not null primary key, "identifier" text not null unique, "name" text not null, "accessTokenTtl" integer, "refreshTokenTtl" integer, "signingAlgorithm" text, "signingKeyId" text, "allowedScopes" text, "customClaims" text, "dpopBoundAccessTokensRequired" integer, "disabled" integer, "createdAt" date, "updatedAt" date, "policyVersion" integer, "metadata" text);

CREATE TABLE object_attributes (
      object_type TEXT NOT NULL CHECK (object_type IN ('user', 'group', 'account')),
      object_id TEXT NOT NULL,
      attributes TEXT NOT NULL,
      updated_by TEXT,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (object_type, object_id)
    );

CREATE TABLE oidc_logout_migration_guard (ok INTEGER NOT NULL CHECK (ok = 1));

CREATE TABLE oidc_logout_uri_approvals (uri TEXT PRIMARY KEY NOT NULL);

CREATE TABLE opaque_credential_records (
      user_id TEXT PRIMARY KEY NOT NULL,
      record TEXT NOT NULL,
      credential_identifier TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE opaque_login_transcripts (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT,
      client_identity TEXT,
      expected TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    , fingerprint_event_id TEXT);

CREATE TABLE opaque_password_change_transcripts (
      id TEXT PRIMARY KEY NOT NULL, user_id TEXT NOT NULL, session_digest TEXT NOT NULL,
      expected TEXT NOT NULL, record_snapshot TEXT NOT NULL, expires_at TEXT NOT NULL
    );

CREATE TABLE opaque_password_confirmations (
      user_id TEXT NOT NULL, session_digest TEXT NOT NULL, record_snapshot TEXT NOT NULL,
      expires_at TEXT NOT NULL, claim TEXT, PRIMARY KEY (user_id, session_digest)
    );

CREATE TABLE opaque_server_material (
      id TEXT PRIMARY KEY NOT NULL,
      material TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE "passkey" ("id" text not null primary key, "name" text, "publicKey" text not null, "userId" text not null references "user" ("id") on delete cascade, "credentialID" text not null, "counter" integer not null, "deviceType" text not null, "backedUp" integer not null, "transports" text, "createdAt" date, "aaguid" text);

CREATE TABLE password_history (
      user_id TEXT NOT NULL,
      salt TEXT NOT NULL,
      digest TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE password_meta (
      user_id TEXT PRIMARY KEY NOT NULL,
      changed_at TEXT NOT NULL,
      unusable INTEGER NOT NULL DEFAULT 0 CHECK (unusable IN (0, 1))
    );

CREATE TABLE pending_event_notifications (
      id TEXT PRIMARY KEY NOT NULL,
      rule_id TEXT NOT NULL REFERENCES notification_rules (id) ON DELETE CASCADE,
      event_id TEXT NOT NULL REFERENCES audit_events (id) ON DELETE CASCADE,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

CREATE TABLE phone_verifications (
      user_id TEXT PRIMARY KEY NOT NULL,
      phone TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      sent_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      window_start TEXT NOT NULL,
      sends_in_window INTEGER NOT NULL DEFAULT 1
    );

CREATE TABLE policies (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      type TEXT NOT NULL CHECK (type IN ('expression', 'password', 'password_expiry', 'password_uniqueness', 'reputation', 'geoip', 'event_matcher')),
      config TEXT NOT NULL DEFAULT '{}',
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      execution_logging INTEGER NOT NULL DEFAULT 0 CHECK (execution_logging IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE policy_bindings (
      id TEXT PRIMARY KEY NOT NULL,
      target TEXT NOT NULL CHECK (target IN ('application', 'login', 'password_entry', 'user_write', 'notification_rule')),
      target_ref TEXT NOT NULL,
      policy_id TEXT REFERENCES policies (id) ON DELETE CASCADE,
      bind_user_id TEXT,
      bind_group_id TEXT REFERENCES directory_groups (id) ON DELETE CASCADE,
      order_index INTEGER NOT NULL DEFAULT 0,
      mode TEXT NOT NULL DEFAULT 'all' CHECK (mode IN ('all', 'any')),
      negate INTEGER NOT NULL DEFAULT 0 CHECK (negate IN (0, 1)),
      failure_result TEXT NOT NULL DEFAULT 'fail' CHECK (failure_result IN ('fail', 'pass')),
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      CHECK (
        (CASE WHEN policy_id IS NULL THEN 0 ELSE 1 END)
        + (CASE WHEN bind_user_id IS NULL THEN 0 ELSE 1 END)
        + (CASE WHEN bind_group_id IS NULL THEN 0 ELSE 1 END) = 1
      )
    );

CREATE TABLE public_invitation_uses (invitation_id TEXT NOT NULL, user_id TEXT NOT NULL, ip TEXT, used_at TEXT NOT NULL, PRIMARY KEY (invitation_id, user_id));

CREATE TABLE public_invitations (id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', account_id TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member', place_ids TEXT NOT NULL DEFAULT '[]', browsers TEXT NOT NULL DEFAULT '[]', email_domains TEXT NOT NULL DEFAULT '[]', max_uses INTEGER, use_count INTEGER NOT NULL DEFAULT 0, expires_at TEXT, revoked_at TEXT, created_by TEXT, created_at TEXT NOT NULL, application_ids TEXT NOT NULL DEFAULT '[]', device_rules TEXT NOT NULL DEFAULT '[]', security_requirements TEXT NOT NULL DEFAULT '[]');

CREATE TABLE "rateLimit" ("id" text not null primary key, "key" text not null unique, "count" integer not null, "lastRequest" bigint not null);

CREATE TABLE reputation_scores (
      kind TEXT NOT NULL CHECK (kind IN ('ip', 'username')),
      identifier TEXT NOT NULL,
      score INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (kind, identifier)
    );

CREATE TABLE request_binding_requester_groups (
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (binding_id, group_id)
    );

CREATE TABLE request_binding_requesters (
      binding_id TEXT NOT NULL REFERENCES request_rule_bindings (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      PRIMARY KEY (binding_id, user_id)
    );

CREATE TABLE request_rule_bindings (
      id TEXT PRIMARY KEY NOT NULL,
      subject TEXT NOT NULL UNIQUE,
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      pending_expiry_seconds INTEGER NOT NULL CHECK (pending_expiry_seconds BETWEEN 60 AND 7776000),
      max_granted_expiry_seconds INTEGER NOT NULL CHECK (max_granted_expiry_seconds BETWEEN 3600 AND 2592000),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE request_rule_reviewer_groups (
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      group_id TEXT NOT NULL REFERENCES directory_groups (id) ON DELETE CASCADE,
      PRIMARY KEY (rule_id, group_id)
    );

CREATE TABLE request_rule_reviewers (
      rule_id TEXT NOT NULL REFERENCES request_rules (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      PRIMARY KEY (rule_id, user_id)
    );

CREATE TABLE request_rules (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL UNIQUE,
      min_reviewers INTEGER NOT NULL DEFAULT 1 CHECK (min_reviewers BETWEEN 1 AND 5),
      min_reviewers_per_group INTEGER NOT NULL DEFAULT 0 CHECK (min_reviewers_per_group IN (0, 1)),
      notify_mode TEXT NOT NULL DEFAULT 'all' CHECK (notify_mode IN ('all', 'random')),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE saml_attribute_mappings (
      provider_id TEXT NOT NULL REFERENCES saml_service_providers (id) ON DELETE CASCADE,
      position INTEGER NOT NULL,
      source TEXT NOT NULL,
      attribute_name TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (provider_id, attribute_name)
    );

CREATE TABLE saml_request_claims (
      provider_id TEXT NOT NULL,
      request_id TEXT NOT NULL,
      claimed_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      PRIMARY KEY (provider_id, request_id)
    );

CREATE TABLE saml_service_providers (
      id TEXT PRIMARY KEY NOT NULL,
      entity_id TEXT NOT NULL UNIQUE,
      acs_url TEXT NOT NULL,
      signing_certificate TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1))
    );

CREATE TABLE scim_operations (
      id TEXT PRIMARY KEY NOT NULL,
      target_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      operation TEXT NOT NULL CHECK (operation IN ('create', 'update', 'deactivate')),
      status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'succeeded', 'failed', 'outcome_unknown')),
      remote_status INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    , resolved_by TEXT, resolved_at TEXT, resolution_note TEXT, abandoned INTEGER NOT NULL DEFAULT 0);

CREATE TABLE scim_user_mappings (
      target_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      external_user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (target_id, user_id),
      UNIQUE (target_id, external_user_id)
    );

CREATE TABLE "session" ("id" text not null primary key, "expiresAt" date not null, "token" text not null unique, "createdAt" date not null, "updatedAt" date not null, "ipAddress" text, "userAgent" text, "userId" text not null references "user" ("id") on delete cascade, "impersonatedBy" text);

CREATE TABLE session_mfa_proofs (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      verified_at TEXT NOT NULL
    , methods TEXT NOT NULL DEFAULT 'unknown');

CREATE TABLE session_network_bindings (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      network_digest TEXT,
      asn_digest TEXT,
      country_code TEXT,
      city_digest TEXT,
      network_level TEXT NOT NULL CHECK (network_level IN ('off', 'asn', 'asn_and_ip')),
      geoip_level TEXT NOT NULL CHECK (geoip_level IN ('off', 'country', 'country_and_city')),
      bound_at TEXT NOT NULL
    );

CREATE TABLE session_step_up_requirements (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      reasons TEXT NOT NULL,
      request_path TEXT NOT NULL,
      created_at TEXT NOT NULL,
      challenge_expires_at TEXT NOT NULL,
      satisfied_at TEXT,
      satisfied_method TEXT
    );

CREATE TABLE ssf_deliveries (
    id TEXT PRIMARY KEY NOT NULL,
    recipient_id TEXT NOT NULL,
    set_id TEXT NOT NULL,
    set_token TEXT NOT NULL,
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_status INTEGER,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

CREATE TABLE ssf_inbox (
    stream_id TEXT NOT NULL, issuer TEXT NOT NULL, jti TEXT NOT NULL,
    token_hash TEXT NOT NULL, token TEXT NOT NULL, state TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (stream_id, issuer, jti)
  );

CREATE TABLE ssf_recipients (
    id TEXT PRIMARY KEY NOT NULL,
    audience TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    event_types TEXT NOT NULL,
    delivery_token TEXT,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

CREATE TABLE step_up_passkey_challenges (
      session_token TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      challenge TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );

CREATE TABLE suspicious_reports (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      login_id TEXT,
      summary TEXT NOT NULL,
      created_at TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
      handled_by TEXT,
      handled_at TEXT
    );

CREATE TABLE swa_applications (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      origin TEXT NOT NULL UNIQUE,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE TABLE swa_grants (
      nonce TEXT PRIMARY KEY NOT NULL,
      application_id TEXT NOT NULL REFERENCES swa_applications (id) ON DELETE CASCADE,
      user_id TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      consumed_at TEXT
    );

CREATE TABLE trusted_devices (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      visitor_digest TEXT NOT NULL,
      label TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      UNIQUE (user_id, visitor_digest)
    );

CREATE TABLE "twoFactor" ("id" text not null primary key, "secret" text not null, "backupCodes" text not null, "userId" text not null references "user" ("id") on delete cascade, "verified" integer, "failedVerificationCount" integer, "lockedUntil" date);

CREATE TABLE "user" ("id" text not null primary key, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null, "username" text unique, "displayUsername" text, "role" text, "banned" integer, "banReason" text, "banExpires" date, "phoneNumber" text unique, "phoneNumberVerified" integer, "twoFactorEnabled" integer, "telegramUsername" TEXT);

CREATE TABLE user_notifications (
      id TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      link TEXT,
      created_at TEXT NOT NULL,
      read_at TEXT
    );

CREATE TABLE user_profiles (
      user_id TEXT PRIMARY KEY NOT NULL,
      data TEXT NOT NULL,
      updated_by TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

CREATE TABLE user_required_security (user_id TEXT NOT NULL, requirement TEXT NOT NULL, invitation_id TEXT, PRIMARY KEY (user_id, requirement));

CREATE TABLE "verification" ("id" text not null primary key, "identifier" text not null, "value" text not null, "expiresAt" date not null, "createdAt" date not null, "updatedAt" date not null);

CREATE TABLE wsfed_relying_parties (
      id TEXT PRIMARY KEY NOT NULL,
      realm TEXT NOT NULL UNIQUE,
      reply_url TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

CREATE UNIQUE INDEX access_requests_one_pending_idx
      ON access_requests (user_id, subject) WHERE status = 'pending';

CREATE INDEX access_requests_pending_idx ON access_requests (status, pending_expires_at) WHERE status = 'pending';

CREATE INDEX access_requests_subject_idx ON access_requests (subject, status);

CREATE INDEX access_requests_user_idx ON access_requests (user_id, created_at);

CREATE INDEX account_activation_tokens_user_idx ON account_activation_tokens (user_id);

CREATE INDEX account_invitations_expiry_idx ON account_invitations (expires_at);

CREATE UNIQUE INDEX account_invitations_id_idx ON account_invitations (id);

CREATE INDEX account_lockdowns_active_idx ON account_lockdowns (user_id) WHERE lifted_at IS NULL;

CREATE INDEX account_lockdowns_user_idx ON account_lockdowns (user_id, created_at);

CREATE INDEX account_members_user_idx ON account_members (user_id);

CREATE INDEX account_recovery_tokens_expiry_idx ON account_recovery_tokens (expires_at);

CREATE INDEX account_session_contexts_session_idx ON account_session_contexts (session_id);

CREATE INDEX account_session_contexts_time_idx ON account_session_contexts (switched_at);

CREATE INDEX "account_userId_idx" on "account" ("userId");

CREATE INDEX app_grant_events_device_idx ON app_grant_events (user_id, visitor_digest, occurred_at);

CREATE INDEX app_grant_events_time_idx ON app_grant_events (occurred_at);

CREATE INDEX app_grant_events_user_idx ON app_grant_events (user_id, occurred_at);

CREATE INDEX app_issuance_history_user_idx ON app_issuance_history (user_id, issued_at);

CREATE INDEX app_temporal_grants_user_idx ON app_temporal_grants (user_id, subject);

CREATE INDEX audit_events_actor_idx ON audit_events (actor_user_id, occurred_at);

CREATE INDEX audit_events_log_pos_idx ON audit_events (log_pos);

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at);

CREATE INDEX audit_events_order_idx ON audit_events (occurred_at DESC, id DESC);

CREATE INDEX audit_events_target_idx ON audit_events (target_user_id, occurred_at);

CREATE INDEX auth_device_observations_device_idx ON auth_device_observations (user_id, visitor_digest, occurred_at);

CREATE INDEX auth_device_observations_time_idx ON auth_device_observations (occurred_at);

CREATE INDEX auth_device_observations_user_time_idx ON auth_device_observations (user_id, occurred_at);

CREATE INDEX directory_group_members_user_idx ON directory_group_members (user_id);

CREATE INDEX fingerprint_event_claims_expires_idx ON fingerprint_event_claims (expires_at);

CREATE INDEX fingerprint_risk_decisions_time_idx ON fingerprint_risk_decisions (occurred_at);

CREATE INDEX location_proofs_ip_idx ON location_proofs (client_ip, created_at);

CREATE INDEX login_history_device_idx ON login_history (user_id, visitor_digest, occurred_at);

CREATE INDEX login_history_occurred_idx ON login_history (occurred_at);

CREATE INDEX login_history_session_idx ON login_history (user_id, session_token_hash, occurred_at);

CREATE INDEX login_history_user_idx ON login_history (user_id, occurred_at);

CREATE INDEX login_method_challenges_identifier ON login_method_challenges(identifier_digest, method, created_at);

CREATE INDEX mfa_hotp_tokens_user_idx ON mfa_hotp_tokens (user_id);

CREATE INDEX oauth_ciba_requests_expiry_idx ON oauth_ciba_requests (expires_at);

CREATE INDEX oauth_ciba_requests_user_idx ON oauth_ciba_requests (user_id);

CREATE INDEX oauth_device_grants_expiry_idx ON oauth_device_grants (expires_at);

CREATE INDEX oauth1_nonce_expiry_idx ON oauth1_nonce_claims (expires_at);

CREATE INDEX "oauthAccessToken_authorizationCodeId_idx" on "oauthAccessToken" ("authorizationCodeId");

CREATE INDEX "oauthAccessToken_clientId_idx" on "oauthAccessToken" ("clientId");

CREATE INDEX "oauthAccessToken_refreshId_idx" on "oauthAccessToken" ("refreshId");

CREATE INDEX "oauthAccessToken_sessionId_idx" on "oauthAccessToken" ("sessionId");

CREATE INDEX "oauthAccessToken_userId_idx" on "oauthAccessToken" ("userId");

CREATE INDEX "oauthClient_userId_idx" on "oauthClient" ("userId");

CREATE INDEX "oauthClientResource_clientId_idx" on "oauthClientResource" ("clientId");

CREATE UNIQUE INDEX "oauthClientResource_clientId_resourceId_uidx" on "oauthClientResource" ("clientId", "resourceId");

CREATE INDEX "oauthClientResource_resourceId_idx" on "oauthClientResource" ("resourceId");

CREATE INDEX "oauthConsent_clientId_idx" on "oauthConsent" ("clientId");

CREATE INDEX "oauthConsent_userId_idx" on "oauthConsent" ("userId");

CREATE INDEX "oauthRefreshToken_authorizationCodeId_idx" on "oauthRefreshToken" ("authorizationCodeId");

CREATE INDEX "oauthRefreshToken_clientId_idx" on "oauthRefreshToken" ("clientId");

CREATE INDEX "oauthRefreshToken_sessionId_idx" on "oauthRefreshToken" ("sessionId");

CREATE INDEX "oauthRefreshToken_userId_idx" on "oauthRefreshToken" ("userId");

CREATE INDEX opaque_transcript_expiry_idx ON opaque_login_transcripts (expires_at);

CREATE INDEX "passkey_credentialID_idx" on "passkey" ("credentialID");

CREATE INDEX "passkey_userId_idx" on "passkey" ("userId");

CREATE INDEX password_history_user_idx ON password_history (user_id, created_at);

CREATE INDEX pending_event_notifications_rule_idx ON pending_event_notifications (rule_id, created_at);

CREATE INDEX policy_bindings_target_idx ON policy_bindings (target, target_ref, order_index);

CREATE INDEX saml_request_claims_expiry_idx ON saml_request_claims (expires_at);

CREATE UNIQUE INDEX scim_operations_active_idx
     ON scim_operations (target_id, user_id)
     WHERE status IN ('pending', 'in_progress', 'outcome_unknown');

CREATE INDEX scim_operations_status_created_idx ON scim_operations (status, created_at);

CREATE INDEX scim_operations_target_created_idx ON scim_operations (target_id, created_at);

CREATE INDEX session_mfa_proofs_time_idx ON session_mfa_proofs (verified_at);

CREATE INDEX session_network_bindings_user_idx ON session_network_bindings (user_id);

CREATE INDEX session_step_up_requirements_user_idx ON session_step_up_requirements (user_id, challenge_expires_at);

CREATE INDEX "session_userId_idx" on "session" ("userId");

CREATE INDEX ssf_deliveries_pending_idx ON ssf_deliveries (state, next_attempt_at);

CREATE INDEX ssf_inbox_pending_idx ON ssf_inbox (state, received_at);

CREATE INDEX suspicious_reports_status_idx ON suspicious_reports (status, created_at);

CREATE INDEX swa_grants_application_idx ON swa_grants (application_id);

CREATE INDEX trusted_devices_user_active_idx ON trusted_devices (user_id, revoked_at, expires_at);

CREATE INDEX "twoFactor_secret_idx" on "twoFactor" ("secret");

CREATE INDEX "twoFactor_userId_idx" on "twoFactor" ("userId");

CREATE INDEX user_notifications_read_idx ON user_notifications (read_at);

CREATE INDEX user_notifications_user_idx ON user_notifications (user_id, created_at);

CREATE INDEX "verification_identifier_idx" on "verification" ("identifier");

CREATE TRIGGER app_provisioning_delete
    AFTER DELETE ON applications BEGIN
      DELETE FROM app_provisioning_targets WHERE slug = OLD.slug;
    END;

CREATE TRIGGER oidc_approved_logout_uri_insert
   BEFORE INSERT ON "oauthClient" WHEN NEW."backchannelLogoutUri" IS NOT NULL AND NEW."backchannelLogoutUri" <> ''
     AND NOT EXISTS (SELECT 1 FROM oidc_logout_uri_approvals WHERE uri = NEW."backchannelLogoutUri")
   BEGIN SELECT RAISE(ABORT, 'unapproved backchannel logout URI'); END;

CREATE TRIGGER oidc_approved_logout_uri_update
   BEFORE UPDATE OF "backchannelLogoutUri" ON "oauthClient" WHEN NEW."backchannelLogoutUri" IS NOT NULL AND NEW."backchannelLogoutUri" <> ''
     AND NOT EXISTS (SELECT 1 FROM oidc_logout_uri_approvals WHERE uri = NEW."backchannelLogoutUri")
   BEGIN SELECT RAISE(ABORT, 'unapproved backchannel logout URI'); END;

CREATE TRIGGER oidc_block_banned_access_insert
   BEFORE INSERT ON "oauthAccessToken"
   WHEN NEW."userId" IS NOT NULL AND NOT EXISTS
     (SELECT 1 FROM "user" WHERE id = NEW."userId" AND COALESCE(banned, 0) = 0)
   BEGIN SELECT RAISE(ABORT, 'inactive user cannot receive access tokens'); END;

CREATE TRIGGER oidc_block_banned_refresh_insert
   BEFORE INSERT ON "oauthRefreshToken"
   WHEN NOT EXISTS (SELECT 1 FROM "user" WHERE id = NEW."userId" AND COALESCE(banned, 0) = 0)
   BEGIN SELECT RAISE(ABORT, 'inactive user cannot receive refresh tokens'); END;

CREATE TRIGGER oidc_logout_approval_immutable
   BEFORE UPDATE ON oidc_logout_uri_approvals
   BEGIN SELECT RAISE(ABORT, 'replace approval instead of updating'); END;

CREATE TRIGGER oidc_logout_approval_in_use
   BEFORE DELETE ON oidc_logout_uri_approvals WHEN EXISTS
     (SELECT 1 FROM "oauthClient" WHERE "backchannelLogoutUri" = OLD.uri)
   BEGIN SELECT RAISE(ABORT, 'logout URI approval is in use'); END;

CREATE TRIGGER oidc_revoke_tokens_on_user_ban
   AFTER UPDATE OF banned ON "user"
   WHEN NEW.banned = 1
   BEGIN
     UPDATE "oauthRefreshToken" SET revoked = unixepoch() * 1000,
       rotationReplayResponse = NULL, rotationReplayExpiresAt = NULL
       WHERE "userId" = NEW.id;
     UPDATE "oauthAccessToken" SET revoked = unixepoch() * 1000
       WHERE "userId" = NEW.id;
   END;

CREATE TRIGGER protect_last_active_admin_delete
      BEFORE DELETE ON "user"
      WHEN COALESCE(OLD.banned, 0) = 0 AND EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(OLD.role, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin') AND NOT EXISTS (SELECT 1 FROM "user" WHERE id != OLD.id AND COALESCE(banned, 0) = 0 AND EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(role, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin'))
      BEGIN SELECT RAISE(ABORT, 'last administrator'); END;

CREATE TRIGGER protect_last_active_admin_update
      BEFORE UPDATE OF role, banned ON "user"
      WHEN COALESCE(OLD.banned, 0) = 0 AND EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(OLD.role, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin')
        AND (COALESCE(NEW.banned, 0) != 0 OR NOT (EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(NEW.role, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin')))
        AND NOT EXISTS (SELECT 1 FROM "user" WHERE id != OLD.id AND COALESCE(banned, 0) = 0 AND EXISTS (WITH RECURSIVE roles(value, rest) AS (
      SELECT '', COALESCE(role, '') || ',' UNION ALL
      SELECT substr(rest, 1, instr(rest, ',') - 1), substr(rest, instr(rest, ',') + 1)
      FROM roles WHERE rest != ''
    ) SELECT 1 FROM roles WHERE trim(value, char(9,10,11,12,13,32,160,5760,8192,8193,8194,8195,8196,8197,8198,8199,8200,8201,8202,8232,8233,8239,8287,12288,65279)) = 'admin'))
      BEGIN SELECT RAISE(ABORT, 'last administrator'); END;

CREATE TRIGGER restrict_external_account_member
  AFTER INSERT ON account_members
  WHEN EXISTS (SELECT 1 FROM accounts WHERE id = NEW.account_id AND kind = 'external')
  BEGIN
    INSERT OR IGNORE INTO external_account_users (user_id, restricted_at) VALUES (NEW.user_id, NEW.granted_at);
  END;
