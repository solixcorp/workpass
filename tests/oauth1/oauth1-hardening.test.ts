/**
 * OAuth 1.0a hardening: approval and issuance refuse banned accounts and
 * external organization members (consumers have no application binding, so
 * they are never among an organization's assigned apps), and access tokens
 * expire, legacy rows without an expiry included.
 */

import { describe, expect, test } from "bun:test";
import { startApp } from "../oidc/oidc-harness";
import {
  cleanupOAuth1Temporaries, createConsumer, issueAccessToken, issueTemporaryToken,
  OAUTH1_ACCESS_TTL_SECONDS, resolveOAuth1AccessToken,
} from "../../src/oauth1/store";
import { oauth1HmacSha1, oauth1SignatureBaseString, oauthPercentEncode } from "../../src/oauth1/signature";

async function oauth1App() {
  const app = await startApp({ ENABLE_OAUTH1: "true", OAUTH1_MANAGEMENT_TOKEN: "oauth1-mgmt-token-0123456789abcdef01234" });
  const consumer = await createConsumer(app.env, "legacy-app");
  // A second administrator, so the signed-in one may be banned or demoted.
  app.sqlite.query(`INSERT INTO "user" (id, name, email, "emailVerified", "createdAt", "updatedAt", role)
    VALUES ('other-admin', 'Other', 'other@handoff.test', 1, ?, ?, 'admin')`).run(Date.now(), Date.now());
  const approve = async () => {
    const temp = await issueTemporaryToken(app.env, consumer.consumerKey, "oob");
    const response = await app.call("/api/oauth1/authorize/approve",
      new URLSearchParams({ oauth_token: temp.token, decision: "approve" }).toString(),
      { "Content-Type": "application/x-www-form-urlencoded" });
    return { temp, response };
  };
  return { ...app, consumer, approve };
}

async function signedTokenRequest(consumer: { consumerKey: string; consumerSecret: string }, temp: { token: string; secret: string }, verifier: string) {
  const url = "http://127.0.0.1:8787/api/oauth1/token";
  const parameters: Record<string, string> = {
    oauth_consumer_key: consumer.consumerKey, oauth_nonce: crypto.randomUUID().replace(/-/g, ""),
    oauth_signature_method: "HMAC-SHA1", oauth_timestamp: String(Math.floor(Date.now() / 1000)),
    oauth_version: "1.0", oauth_token: temp.token, oauth_verifier: verifier,
  };
  const base = oauth1SignatureBaseString("POST", url, Object.entries(parameters));
  const signature = await oauth1HmacSha1(base, consumer.consumerSecret, temp.secret);
  const header = `OAuth ${Object.entries({ ...parameters, oauth_signature: signature })
    .map(([k, v]) => `${oauthPercentEncode(k)}="${oauthPercentEncode(v)}"`).join(", ")}`;
  return new Request(url, { method: "POST", headers: { Authorization: header } });
}

describe("OAuth 1.0a approval gate", () => {
  test("a banned account cannot approve, nor redeem an earlier approval", async () => {
    const app = await oauth1App();
    const { default: mod } = await import("../../src/index");
    const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
    const earlier = await app.approve();
    expect(earlier.response.status).toBe(200);

    app.sqlite.query('UPDATE "user" SET banned = 1 WHERE id = ?').run(app.adminId);
    const refused = await app.approve();
    // 401 if the ban also ended the session, 403 from the approval gate otherwise.
    expect([401, 403]).toContain(refused.response.status);
    expect(app.sqlite.query("SELECT approved_at FROM oauth1_temporary_tokens WHERE token = ?").get(refused.temp.token)).toEqual({ approved_at: null });

    const redeem = await mod.fetch(await signedTokenRequest(app.consumer, earlier.temp, earlier.temp.verifier), app.env, ctx);
    expect(redeem.status).toBe(401);
    expect(app.sqlite.query("SELECT COUNT(*) AS n FROM oauth1_access_tokens").get()).toEqual({ n: 0 });
  });

  test("an external organization member cannot approve an unassigned consumer", async () => {
    const app = await oauth1App();
    app.sqlite.query('UPDATE "user" SET role = \'user\' WHERE id = ?').run(app.adminId);
    app.sqlite.query("INSERT INTO external_account_users (user_id, restricted_at) VALUES (?, ?)").run(app.adminId, new Date().toISOString());
    const refused = await app.approve();
    expect(refused.response.status).toBe(403);
    expect(app.sqlite.query("SELECT approved_at FROM oauth1_temporary_tokens WHERE token = ?").get(refused.temp.token)).toEqual({ approved_at: null });
  });
});

describe("OAuth 1.0a access token expiry", () => {
  test("new tokens carry an expiry and stop resolving after it", async () => {
    const app = await oauth1App();
    const access = await issueAccessToken(app.env, app.consumer.consumerKey, app.adminId);
    const row = app.sqlite.query("SELECT created_at, expires_at FROM oauth1_access_tokens WHERE token = ?").get(access.token) as { created_at: number; expires_at: number };
    expect(row.expires_at - row.created_at).toBe(OAUTH1_ACCESS_TTL_SECONDS);
    expect(await resolveOAuth1AccessToken(app.env, access.token)).not.toBeNull();
    app.sqlite.query("UPDATE oauth1_access_tokens SET expires_at = ? WHERE token = ?").run(Math.floor(Date.now() / 1000) - 1, access.token);
    expect(await resolveOAuth1AccessToken(app.env, access.token)).toBeNull();
  });

  test("a legacy token without an expiry ends 30 days after creation, and cleanup removes it", async () => {
    const app = await oauth1App();
    const recent = await issueAccessToken(app.env, app.consumer.consumerKey, app.adminId);
    const old = await issueAccessToken(app.env, app.consumer.consumerKey, app.adminId);
    const now = Math.floor(Date.now() / 1000);
    app.sqlite.query("UPDATE oauth1_access_tokens SET expires_at = NULL, created_at = ? WHERE token = ?").run(now - 60, recent.token);
    app.sqlite.query("UPDATE oauth1_access_tokens SET expires_at = NULL, created_at = ? WHERE token = ?").run(now - OAUTH1_ACCESS_TTL_SECONDS - 1, old.token);
    expect(await resolveOAuth1AccessToken(app.env, recent.token)).not.toBeNull();
    expect(await resolveOAuth1AccessToken(app.env, old.token)).toBeNull();
    await cleanupOAuth1Temporaries(app.env, Date.now());
    expect((app.sqlite.query("SELECT token FROM oauth1_access_tokens").all() as Array<{ token: string }>).map((r) => r.token)).toEqual([recent.token]);
  });
});
