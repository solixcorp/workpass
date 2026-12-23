/**
 * RFC 8693 exchange re-checks application access for the subject user, as
 * refresh does: a user removed from the app (or whose just-in-time grant ran
 * out) cannot trade a still-live access token for a fresh one.
 */

import { describe, expect, test } from "bun:test";
import type { OAuthExtensionGrantHandlerInput } from "@better-auth/oauth-provider";
import type { Env } from "../../src/env";
import { ensureApplicationTables } from "../../src/db/schema";
import { ACCESS_TOKEN_TYPE } from "../../src/token/exchange-authorization";
import { handleTokenExchange } from "../../src/token/grant";
import { createTestD1 } from "../test-d1";

async function fixture() {
  const { db, sqlite } = createTestD1();
  const resource = "https://api.example.test/";
  const env = { DB: db, AUTH_BASE_URL: "https://auth.example.test",
    TOKEN_EXCHANGE_ALLOWED_RESOURCES: JSON.stringify({ "client-a": [resource] }) } as unknown as Env;
  await ensureApplicationTables(env);
  sqlite.exec(`CREATE TABLE IF NOT EXISTS "user" (id TEXT PRIMARY KEY, email TEXT, name TEXT, username TEXT, role TEXT, banned INTEGER);
    INSERT INTO "user" (id, role, banned) VALUES ('user-a', 'user', 0);
    INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
      VALUES ('app-client-a', 'app-client-a', 'Client A', 'oidc', 'client-a', 1, 'admin', 'now', 'now');
    INSERT INTO app_access_policies (subject, allowed_methods, bypass_window_seconds, enforcement_mode, require_mfa, mfa_methods, updated_by, updated_at)
      VALUES ('oidc:client-a', 'password', 0, 'enforce', 0, '', 'admin', 'now');
    INSERT INTO directory_groups (id, name, description, created_by, created_at, updated_at) VALUES ('group', 'Group', '', 'admin', 'now', 'now');
    INSERT INTO app_policy_groups (subject, group_id) VALUES ('oidc:client-a', 'group');`);
  let issued = 0;
  const now = Math.floor(Date.now() / 1000);
  const args = {
    ctx: {
      body: { subject_token: "opaque-token", subject_token_type: ACCESS_TOKEN_TYPE, resource, scope: "read" },
      context: { internalAdapter: { async findUserById() { return { id: "user-a" }; } },
        adapter: { async findOne() { return { identifier: resource, accessTokenTtl: null }; } } },
    },
    opts: { accessTokenExpiresIn: 300 },
    provider: {
      async authenticateClient() { return { client: { clientId: "client-a", tokenEndpointAuthMethod: "client_secret_basic" }, clientId: "client-a" }; },
      async requireActiveAccessToken() {
        return { active: true, client_id: "client-a", sub: "user-a", sid: "session-a", exp: now + 600, scope: "read write" };
      },
      async issueTokens(params: unknown) { issued++; return params; },
    },
  } as unknown as OAuthExtensionGrantHandlerInput;
  return { env, sqlite, args, issued: () => issued };
}

describe("token exchange entitlement", () => {
  test("issues only while the subject user may use the client", async () => {
    const f = await fixture();
    await expect(handleTokenExchange(f.env, f.args)).rejects.toThrow();
    expect(f.issued()).toBe(0);

    f.sqlite.exec("INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES ('group', 'user-a', 'admin', 'now')");
    await handleTokenExchange(f.env, f.args);
    expect(f.issued()).toBe(1);

    f.sqlite.exec("DELETE FROM directory_group_members WHERE user_id = 'user-a'");
    await expect(handleTokenExchange(f.env, f.args)).rejects.toThrow();
    expect(f.issued()).toBe(1);
  });

  test("a policy read failure never permits issuance", async () => {
    const f = await fixture();
    f.sqlite.exec("INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES ('group', 'user-a', 'admin', 'now')");
    f.sqlite.exec("DROP TABLE app_policy_groups");
    await expect(handleTokenExchange(f.env, f.args)).rejects.toThrow();
    expect(f.issued()).toBe(0);
  });
});
