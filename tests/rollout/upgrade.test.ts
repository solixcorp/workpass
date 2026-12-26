import { expect, test } from "bun:test";
import type { Database } from "bun:sqlite";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { insertAuditEvent, verifyAuditEventChain } from "../../src/audit/store";
import { ensureWorkPassApplication, ensureWorkPassClient } from "../../src/auth/workpass";
import { ensureOAuth1Tables } from "../../src/oauth1/store";
import { ensureSsfDispatchTables } from "../../src/ssf/dispatch";
import { ensureSsfInboxTable } from "../../src/ssf/inbox";
import { additionRefusal } from "../../scripts/rollout/addition-sql";
import { computeAdditions } from "../../scripts/rollout/additions";
import { DEFINITIONS_SQL } from "../../scripts/rollout/schema";
import { createTestD1 } from "../test-d1";

const origin = "http://127.0.0.1:8787";
const fixture = await Bun.file(new URL("./fixtures/5affada.sql", import.meta.url)).text();

function database() {
  const { db, sqlite } = createTestD1();
  const env = {
    DB: db, AUTH_BASE_URL: origin, AUTH_SECRET: "upgrade-test-secret-0123456789abcdef-0123456789",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "upgrade-token-0123456789abcdef-0123456789",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  } as unknown as Env;
  const migrate = async () => {
    const pending: Promise<unknown>[] = [];
    const response = await worker.fetch(new Request(`${origin}/_internal/migrate`, {
      method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` },
    }), env, { waitUntil(task: Promise<unknown>) { pending.push(task); } } as unknown as ExecutionContext);
    await Promise.all(pending);
    return response;
  };
  return { db, sqlite, env, migrate };
}

async function populate({ sqlite, env }: ReturnType<typeof database>) {
  sqlite.exec(fixture);
  const at = "'2026-12-01T09:00:00.000Z'";
  const until = "'2027-01-01T09:00:00.000Z'";
  sqlite.exec(`
    INSERT INTO user (id,name,email,emailVerified,createdAt,updatedAt,username,role,banned,twoFactorEnabled) VALUES
      ('admin','Ada','ada@work.test',1,${at},${at},'ada','admin',0,0),
      ('member','Lee','lee@work.test',1,${at},${at},'lee','user',0,1),
      ('former','Sam','sam@work.test',1,${at},${at},'sam','user',0,0);
    INSERT INTO bootstrap_state VALUES (1,${at});
    INSERT INTO account (id,accountId,providerId,userId,password,createdAt,updatedAt)
      VALUES ('local','member','credential','member','salt:password-hash',${at},${at});
    INSERT INTO session (id,token,userId,createdAt,updatedAt,expiresAt,ipAddress) VALUES
      ('browser','cookie','member',${at},${at},${until},'192.0.2.10'), ('phone','mobile','admin',${at},${at},${until},'192.0.2.11');
    INSERT INTO twoFactor (id,secret,backupCodes,userId,verified) VALUES ('factor','sealed-secret','sealed-codes','member',1);
    INSERT INTO passkey (id,name,publicKey,userId,credentialID,counter,deviceType,backedUp)
      VALUES ('key','Laptop','public-key','member','credential-id',7,'multiDevice',1);
    INSERT INTO trusted_devices VALUES ('device','member','digest','Laptop',${at},${at},${until},NULL);
    INSERT INTO login_history (id,user_id,occurred_at,ip,method,session_token_hash,visitor_digest)
      VALUES ('login','member',${at},'192.0.2.10','password','token-hash','digest');
    INSERT INTO session_network_bindings (session_token,user_id,country_code,network_level,geoip_level,bound_at)
      VALUES ('cookie','member','KR','off','country',${at});
    INSERT INTO session_mfa_proofs VALUES ('cookie','member',${at},'totp');
    INSERT INTO session_step_up_requirements VALUES ('cookie','member','["new_device"]','/login',${at},${until},${at},'mfa_proof');
    INSERT INTO step_up_passkey_challenges VALUES ('mobile','admin','challenge',${until});
    INSERT INTO opaque_server_material VALUES ('primary','sealed-material',${at});
    INSERT INTO opaque_credential_records VALUES ('member','sealed-record','lee@work.test',${at},${at});
    INSERT INTO opaque_login_transcripts VALUES ('start','member','lee@work.test','[1,2,3]',${at},${until},'claim');
    INSERT INTO opaque_password_change_transcripts VALUES ('change','member','token-hash','[1,2,3]','sealed-record',${until});
    INSERT INTO opaque_password_confirmations VALUES ('member','token-hash','sealed-record',${until},NULL);
    INSERT INTO password_history VALUES ('member','salt','digest',${at});
    INSERT INTO password_meta VALUES ('member',${at},0);
    INSERT INTO mfa_hotp_tokens VALUES ('fob','member','Key fob','JBSWY3DPEHPK3PXP',9,${at},1);
    INSERT INTO mfa_otp_channels VALUES ('admin','code-hash','email',${at});
    INSERT INTO mfa_enroll_gates (session_token,user_id,password_at) VALUES ('mobile','admin',1796115600000);
    INSERT INTO mfa_enroll_verifications (user_id,code_digest,created_at,expires_at) VALUES ('admin','hash',1796115600000,1796115900000);
    INSERT INTO mfa_gate_transcripts VALUES ('gate','admin','mobile','[1,2]',1796115900000);
    INSERT INTO phone_verifications VALUES ('member','+12025550101','hash',1,${at},${until},${at},2);
    INSERT INTO verification VALUES ('challenge','verify-email','digest',${until},${at},${at});
    INSERT INTO rateLimit VALUES ('limit','login',2,1796115600000);
    INSERT INTO reputation_scores VALUES ('ip','192.0.2.10',1,${at});
    INSERT INTO fingerprint_lookup_limits VALUES ('ip-hash',1796115600,3);
    INSERT INTO fingerprint_event_claims VALUES ('claim','member','login',${at},${until},NULL,'nonce');
    INSERT INTO fingerprint_risk_decisions VALUES ('risk','member','claim','allow','[]','/login',${at},'oidc:reports');
    INSERT INTO auth_device_observations (id,user_id,visitor_digest,occurred_at,risk_action) VALUES ('seen','member','digest',${at},'allow');

    INSERT INTO app_settings VALUES ('workpass.client_id','dashboard','system',${at}), ('LOGIN_ALLOW_EMAIL_CODE','off','admin',${at});
    INSERT INTO applications (id,slug,name,protocol,binding,enabled,created_by,created_at,updated_at)
      VALUES ('app','reports','Reports','oidc','reports',1,'admin',${at},${at});
    INSERT INTO oidc_logout_uri_approvals VALUES ('https://rp.test/logout');
    INSERT INTO oauthClient (id,clientId,redirectUris,backchannelLogoutUri,grantTypes,name,disabled)
      VALUES ('client','reports','["https://rp.test/cb"]','https://rp.test/logout','["authorization_code","refresh_token"]','Reports',0);
    INSERT INTO oauthRefreshToken (id,token,clientId,sessionId,userId,expiresAt,createdAt,scopes) VALUES
      ('refresh','refresh-hash','reports','browser','member',${until},${at},'["openid","offline_access"]'),
      ('old','old-hash','reports',NULL,'former',${until},${at},'["openid"]');
    INSERT INTO oauthAccessToken (id,token,clientId,sessionId,userId,refreshId,expiresAt,createdAt,scopes) VALUES
      ('access','access-hash','reports','browser','member','refresh',${until},${at},'["openid"]'),
      ('expired','expired-hash','reports',NULL,'former','old',${until},${at},'["openid"]');
    UPDATE user SET banned = 1 WHERE id = 'former';
    UPDATE oauthAccessToken SET revoked = 1796115600000 WHERE id = 'expired';
    UPDATE oauthRefreshToken SET revoked = 1796115600000 WHERE id = 'old';
    INSERT INTO oauthConsent (id,clientId,userId,scopes,createdAt,updatedAt) VALUES ('consent','reports','member','["openid"]',${at},${at});
    INSERT INTO oauthResource (id,identifier,name) VALUES ('api','https://api.test','Reports API');
    INSERT INTO oauthClientResource (id,clientId,resourceId) VALUES ('link','reports','https://api.test');
    INSERT INTO oauthClientAssertion VALUES ('assertion',${until});
    INSERT INTO jwks (id,publicKey,privateKey,createdAt) VALUES ('signing','{}','sealed-key',${at});
    INSERT INTO oauth_device_grants (device_code_hash,user_code,client_id,scopes,status,created_at,expires_at)
      VALUES ('hash','ABCD-EFGH','reports','openid','pending',1796115600,1796115900);
    INSERT INTO oauth_ciba_requests (auth_req_id_hash,client_id,user_id,scopes,binding_message,status,created_at,expires_at)
      VALUES ('req','reports','member','openid','Check reports','pending',1796115600,1796115900);
    INSERT INTO saml_service_providers VALUES ('sp','urn:files','https://files.test/acs','certificate',1);
    INSERT INTO saml_attribute_mappings VALUES ('sp',1,'email','mail','admin',${at});
    INSERT INTO saml_request_claims VALUES ('sp','request',${at},${until});
    INSERT INTO wsfed_relying_parties VALUES ('legacy','urn:legacy','https://legacy.test/cb',1,'admin',${at});
    INSERT INTO swa_applications VALUES ('vault','Vault','https://vault.test',1,'admin',${at});
    INSERT INTO swa_grants VALUES ('nonce','vault','member',${at},${until},NULL);
    INSERT INTO app_provisioning_targets (slug,base_url,sealed_token,enabled,created_at,updated_at)
      VALUES ('reports','https://rp.test/scim','sealed-token',1,${at},${at});
    INSERT INTO scim_user_mappings VALUES ('reports','member','remote',${at});
    INSERT INTO scim_operations (id,target_id,user_id,operation,status,created_at,updated_at)
      VALUES ('job','reports','member','update','pending',${at},${at});

    INSERT INTO accounts VALUES ('org','sales','','admin',${at},${at},'external','Sales');
    INSERT INTO account_members VALUES ('org','member','member','admin',${at});
    INSERT INTO account_applications VALUES ('org','app');
    INSERT INTO account_session_contexts VALUES ('cookie','browser','member','org',${at});
    INSERT INTO account_invitations (token,account_id,created_by,created_at,expires_at,id) VALUES ('invite','org','admin',${at},${until},'invitation');
    INSERT INTO account_activation_tokens (id,user_id,token_digest,created_by,created_at,expires_at,source_method)
      VALUES ('activation','member','activation-hash','admin',${at},${until},'email');
    INSERT INTO account_lockdowns VALUES ('lock','former','admin','admin','Departure',${at},NULL,NULL);
    INSERT INTO account_recovery_tokens VALUES ('recovery','former','recovery-hash','lock','admin',${at},${until},NULL);
    INSERT INTO directory_groups VALUES ('team','Team','','admin',${at},${at});
    INSERT INTO directory_group_members VALUES ('team','member','admin',${at});
    INSERT INTO object_attributes VALUES ('group','team','{"region":"east"}','admin',${at});
    INSERT INTO app_access_policies (subject,require_mfa,updated_by,updated_at,required_account,mfa_methods)
      VALUES ('oidc:reports',1,'admin',${at},'org','totp');
    INSERT INTO app_policy_groups VALUES ('oidc:reports','team');
    INSERT INTO claim_release_policies (subject,updated_by,updated_at) VALUES ('oidc:reports','admin',${at});
    INSERT INTO app_entitlements VALUES ('read','app','read','Reader','');
    INSERT INTO app_entitlement_groups VALUES ('read','team');
    INSERT INTO app_issuance_history VALUES ('oidc:reports','member',${at},'enforce','password');
    INSERT INTO app_grant_events (id,user_id,subject,kind,occurred_at,visitor_digest,session_token_hash)
      VALUES ('grant','member','oidc:reports','sign_in',${at},'digest','token-hash');
    INSERT INTO policies (id,name,type,created_by,created_at) VALUES ('policy','Region','geoip','admin',${at});
    INSERT INTO policy_bindings (id,target,target_ref,policy_id,created_by,created_at) VALUES ('binding','application','oidc:reports','policy','admin',${at});
    INSERT INTO request_rules (id,name,created_by,created_at) VALUES ('rule','Manager','admin',${at});
    INSERT INTO request_rule_reviewers VALUES ('rule','admin');
    INSERT INTO request_rule_reviewer_groups VALUES ('rule','team');
    INSERT INTO request_rule_bindings VALUES ('temporary','oidc:reports','rule',600,7200,'admin',${at});
    INSERT INTO request_binding_requesters VALUES ('temporary','member');
    INSERT INTO request_binding_requester_groups VALUES ('temporary','team');
    INSERT INTO access_requests (id,subject,user_id,binding_id,justification,status,requested_expiry_seconds,pending_expires_at,created_at)
      VALUES ('request','oidc:reports','member','temporary','Review','approved',3600,${until},${at});
    INSERT INTO access_request_approvals VALUES ('request','admin','approved',NULL,${at});
    INSERT INTO app_temporal_grants VALUES ('request','oidc:reports','member',${at},${until},'admin',NULL);
    INSERT INTO location_places VALUES ('office','Office',37.5,127.0,250,1,'admin',${at},${at});
    INSERT INTO location_policy VALUES (1,'observe','network',10,100,'[]','admin',${at});
    INSERT INTO location_proofs VALUES ('proof','office',23,10,'192.0.2.10',${at},${until});
    INSERT INTO location_group_rules VALUES ('team','["office"]');
    INSERT INTO location_app_rules VALUES ('oidc:reports','["office"]','observe');
    INSERT INTO user_profiles VALUES ('member','{"title":"Lead"}','admin',${at});
    INSERT INTO user_notifications VALUES ('notice','member','security','Sign in','Laptop','/activity',${at},NULL);
    INSERT INTO suspicious_reports (id,user_id,login_id,summary,created_at) VALUES ('report','member','login','Unknown device',${at});
    INSERT INTO delivery_settings VALUES ('email','webhook','{}','sealed','admin',${at});
    INSERT INTO notification_preferences VALUES ('member','security',1,${at});
    INSERT INTO notification_rules VALUES ('alerts','Alerts','[]',0,'admin',${at});

    INSERT INTO oauth1_consumers VALUES ('old-app','Old App','sealed',0,1796115600);
    INSERT INTO oauth1_access_tokens VALUES ('token','old-app','member','sealed',0,1796115600,NULL);
    INSERT INTO oauth1_temporary_tokens VALUES ('temp','old-app','https://old.test/cb','verifier','sealed',NULL,NULL,1796115600,1796115900);
    INSERT INTO oauth1_nonce_claims VALUES ('old-app','token',1796115600,'nonce',1796115900);
    INSERT INTO ssf_recipients VALUES ('receiver','urn:reports','https://rp.test/ssf','[]',NULL,0,1796115600);
    INSERT INTO ssf_deliveries VALUES ('delivery','receiver','set','signed','pending',1,1796115700,NULL,NULL,1796115600,1796115600);
    INSERT INTO ssf_inbox VALUES ('stream','urn:issuer','jti','digest','signed','pending',1796115600);
    INSERT INTO account_activation_codes VALUES ('member','digest','admin',1,NULL,${at},${until});
    INSERT INTO account_security_requirements VALUES ('org','totp');
    INSERT INTO invitation_places VALUES ('place','HQ','[]','admin',${at});
    INSERT INTO public_invitations (id,slug,title,account_id,created_at) VALUES ('public','team','Join','org',${at});
    INSERT INTO public_invitation_uses VALUES ('public','member','192.0.2.10',${at});
    INSERT INTO invitation_user_applications VALUES ('member','app','public');
    INSERT INTO login_method_challenges (id,method,identifier_digest,created_at,expires_at) VALUES ('challenge','email','digest',${at},${until});
    INSERT INTO login_method_limits VALUES ('email',1,${until});
    INSERT INTO login_method_sessions VALUES ('cookie','member',${until});
    INSERT INTO mfa_disabled_methods VALUES ('member','sms');
    INSERT INTO user_required_security VALUES ('member','totp','public');
  `);
  await ensureWorkPassClient(env);
  await ensureWorkPassApplication(env);
  for (const type of ["user.created", "authentication.login"]) {
    await insertAuditEvent(env, {
      id: type, actor_user_id: "admin", target_user_id: "member", event_type: type,
      outcome: "success", request_path: "/api/auth", event_context: { traceId: "WP-1234-5678-9ABC" },
    });
  }
  sqlite.exec(`INSERT INTO audit_backup_state VALUES (1,2,${at});
    INSERT INTO pending_event_notifications VALUES ('queued','alerts','user.created',1,${at});`);
}

// ALTER appends columns. Compare whole declarations, keeping the order inside
// keys and expressions and the exact strings in defaults, checks and triggers.
function definition(type: string, sql: string) {
  const tokens = sql.match(/'(?:''|[^'])*'|"(?:""|[^"])*"|[^\s(),'"]+|[(),]/g)!;
  if (type !== "table") return tokens.join(" ");
  const clauses = [""];
  let depth = 0;
  for (const token of tokens.slice(tokens.indexOf("(") + 1, tokens.lastIndexOf(")"))) {
    if (token === "(") depth++;
    if (token === ")") depth--;
    if (token === "," && depth === 0) clauses.push("");
    else clauses[clauses.length - 1] += ` ${token}`;
  }
  return [...clauses.sort(), tokens.slice(tokens.lastIndexOf(")") + 1).join(" ")];
}

function schema(sqlite: Database) {
  const objects = sqlite.query<{ type: string; name: string; sql: string }, []>(
    "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name",
  ).all();
  return Object.fromEntries(objects.map(({ type, name, sql }) => [`${type} ${name}`, definition(type, sql)]));
}

function rows(sqlite: Database) {
  const tables = sqlite.query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all();
  return Object.fromEntries(tables.map(({ name }) => {
    const records = sqlite.query<Record<string, unknown>, []>(`SELECT * FROM "${name}" ORDER BY rowid`).all();
    // The portal refreshes its own registration timestamps on every run.
    for (const row of records) {
      if (name === "oauthClient" && row.clientId === "dashboard") delete row.updatedAt;
      if (name === "applications" && row.slug === "workpass-dashboard") delete row.updated_at;
    }
    return [name, records];
  }));
}

async function checkData(app: ReturnType<typeof database>, before: ReturnType<typeof rows>, failed = false) {
  const { sqlite, env } = app;
  expect(sqlite.query("PRAGMA foreign_key_check").all()).toEqual([]);
  expect(sqlite.query("PRAGMA integrity_check").all()).toEqual([{ integrity_check: "ok" }]);
  expect(await verifyAuditEventChain(env)).toMatchObject({ verified: true, entries: before.audit_events.length + 1, legacyEntries: 0 });
  const after = rows(sqlite);
  if (failed) {
    expect(after.audit_events.pop()).toMatchObject({ event_type: "system.request.failed", outcome: "failure" });
    // The error reporter counts both the client and the global failure budget.
    expect(after.fingerprint_lookup_limits.splice(-2).map(row => row.budget_key))
      .toEqual(["request_failure:server:unknown", "request_failure:server"]);
  } else {
    expect(after.audit_events.pop()).toMatchObject({ event_type: "admin.migration.executed", outcome: "success" });
  }
  for (const [table, original] of Object.entries(before)) {
    expect(after[table], table).toHaveLength(original.length);
    for (const [i, row] of original.entries()) {
      const migrated = after[table][i]!;
      if (table === "trusted_devices" && !row.absolute_expires_at && migrated.absolute_expires_at) {
        const cap = Date.parse(row.expires_at as string);
        const idle = Date.parse(row.last_seen_at as string) + 30 * 86_400_000;
        expect(migrated, table).toMatchObject({ ...row, absolute_expires_at: row.expires_at,
          idle_ms: 30 * 86_400_000, expires_at: new Date(Math.min(idle, cap)).toISOString() });
      } else {
        expect(migrated, table).toMatchObject(row);
      }
    }
  }
  return after;
}

test("an existing optical pairing survives the mode migration and repeated migrations", async () => {
  const { sqlite, migrate } = database();
  expect((await migrate()).status).toBe(200);
  sqlite.exec(`ALTER TABLE mfa_push_pairings DROP COLUMN mode;
    INSERT INTO mfa_push_pairings (id, user_id, pc_hash, state, expires_at)
    VALUES ('old', 'user', 'session', 'waiting_phone', 9999999999999)`);
  expect((await migrate()).status).toBe(200);
  expect(sqlite.query("SELECT mode, state FROM mfa_push_pairings").get()).toEqual({ mode: "colour", state: "waiting_phone" });
  sqlite.exec("UPDATE mfa_push_pairings SET mode = 'qr'");
  expect((await migrate()).status).toBe(200);
  expect(sqlite.query("SELECT mode FROM mfa_push_pairings").get()).toEqual({ mode: "qr" });
  sqlite.close();
});

test("the sliding session migration upgrades an existing trust and app schema in place", async () => {
  const app = database();
  const { sqlite, migrate } = app;
  await populate(app);
  sqlite.exec(`ALTER TABLE "session" ADD COLUMN trustedDeviceId TEXT;
    ALTER TABLE "session" ADD COLUMN untrustedExpiresAt TEXT;
    ALTER TABLE "session" ADD COLUMN appSession INTEGER;
    ALTER TABLE trusted_devices ADD COLUMN mfa_verified INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE trusted_devices ADD COLUMN browser_digest TEXT;
    UPDATE "session" SET trustedDeviceId = 'device', untrustedExpiresAt = expiresAt, appSession = 1;
    CREATE TRIGGER session_trust_delete AFTER DELETE ON trusted_devices BEGIN
      UPDATE "session" SET expiresAt = untrustedExpiresAt, trustedDeviceId = NULL WHERE trustedDeviceId = OLD.id;
    END;`);
  const before = sqlite.query('SELECT expiresAt, untrustedExpiresAt FROM "session"').get();
  const definitions = (sqlite.query(DEFINITIONS_SQL).all() as { sql: string }[]).map((row) => row.sql);
  expect((await computeAdditions(definitions)).every((statement) => additionRefusal(statement) === null)).toBeTrue();
  expect((await migrate()).status).toBe(200);
  expect((await migrate()).status).toBe(200);
  expect(sqlite.query('SELECT expiresAt, untrustedExpiresAt, appSession, lastUsedAt FROM "session"').get())
    .toMatchObject({ ...(before as object), appSession: 1, lastUsedAt: null });
  expect(sqlite.query("SELECT mfa_verified, idle_ms, absolute_expires_at FROM trusted_devices").get())
    .toMatchObject({ mfa_verified: 1, idle_ms: 30 * 86_400_000, absolute_expires_at: expect.any(String) });
  expect(sqlite.query("SELECT name FROM sqlite_master WHERE name = 'session_trust_delete'").get()).toEqual({ name: "session_trust_delete" });
  sqlite.exec("DELETE FROM trusted_devices WHERE id = 'device'");
  expect(sqlite.query('SELECT trustedDeviceId FROM "session"').get()).toEqual({ trustedDeviceId: null });
  sqlite.close();
});

test("the production schema upgrades in place, even after a failed column addition", async () => {
  const fresh = database();
  expect((await fresh.migrate()).status).toBe(200);
  // These are created on first use outside the migration route.
  await ensureOAuth1Tables(fresh.db);
  await ensureSsfDispatchTables(fresh.db);
  await ensureSsfInboxTable(fresh.db);
  // These old columns and the extra production tables and indexes must survive.
  fresh.sqlite.exec(`ALTER TABLE account_activation_tokens ADD COLUMN source_method TEXT;
    ALTER TABLE app_grant_events ADD COLUMN visitor_digest TEXT;
    ALTER TABLE app_grant_events ADD COLUMN session_token_hash TEXT;`);
  const target = schema(fresh.sqlite);
  fresh.sqlite.close();

  for (const failure of [null, "saml_service_providers ADD COLUMN acs_urls", "app_provisioning_targets ADD COLUMN sync_groups"]) {
    const app = database();
    const { sqlite, db, migrate } = app;
    await populate(app);
    const expected = { ...schema(sqlite), ...target };
    let before = rows(sqlite);
    // The logout guard only ever tries to insert a row that fails its CHECK.
    expect(Object.keys(before).filter(name => !before[name].length)).toEqual(["oidc_logout_migration_guard"]);
    if (failure) {
      const prepare = db.prepare;
      db.prepare = (sql) => sql.startsWith(`ALTER TABLE ${failure} `)
        ? prepare("ALTER TABLE missing_table ADD COLUMN example TEXT") : prepare(sql);
      expect((await migrate()).status).toBe(500);
      db.prepare = prepare;
      expect(schema(sqlite)).toHaveProperty("table login_codes");
      expect(schema(sqlite)).not.toHaveProperty("table confirmed_activity");
      await checkData(app, before, true);
      before = rows(sqlite);
    }

    expect((await migrate()).status).toBe(200);
    expect(schema(sqlite)).toEqual(expected);
    const first = await checkData(app, before);
    expect(first.saml_service_providers[0]).toMatchObject({
      acs_urls: "[]", slo_url: null, name_id_format: "emailAddress", want_authn_requests_signed: 1,
      encrypt_assertions: 0, encryption_certificate: "",
    });
    expect(first.app_provisioning_targets[0]).toMatchObject({ sync_groups: 0, auth_mode: "bearer" });
    expect(first.opaque_login_transcripts[0].authenticator).toBe(0);
    expect(first.location_policy[0].corroboration_km).toBe(40);
    expect(first.trusted_devices[0]).toMatchObject({ mfa_verified: 1, browser_digest: null });
    expect(first.session[0]).toMatchObject({ trustedDeviceId: null, untrustedExpiresAt: null, appSession: null });
    const migrated = rows(sqlite);
    expect((await migrate()).status).toBe(200);
    expect(schema(sqlite)).toEqual(expected);
    expect(await checkData(app, migrated)).toEqual(migrated);
    sqlite.close();
  }
});

test("what the rollout adds ahead of the deploy fits a filled database, and leaves the migration only data to do", async () => {
  const app = database();
  const { sqlite, migrate } = app;
  await populate(app);
  const before = rows(sqlite);
  const definitions = () => (sqlite.query(DEFINITIONS_SQL).all() as { sql: string }[]).map((row) => row.sql);

  const additions = await computeAdditions(definitions());
  expect(additions.length).toBeGreaterThan(0);
  for (const sql of additions) expect(additionRefusal(sql), sql).toBeNull();
  // Stopping anywhere is fine: the list made from what is there now is the rest of it.
  const half = Math.floor(additions.length / 2);
  for (const sql of additions.slice(0, half)) sqlite.exec(sql);
  expect(await computeAdditions(definitions())).toEqual(additions.slice(half));
  for (const sql of additions.slice(half)) sqlite.exec(sql);
  expect(await computeAdditions(definitions())).toEqual([]);
  for (const [table, original] of Object.entries(before)) expect(rows(sqlite)[table], table).toMatchObject(original);

  const staged = schema(sqlite);
  expect((await migrate()).status).toBe(200);
  expect(schema(sqlite)).toEqual(staged);
  sqlite.close();
});
