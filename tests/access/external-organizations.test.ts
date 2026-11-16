import { expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { ensureApplicationTables } from "../../src/db/schema";
import { accountApplicationIds, ensureExternalAccountTables, externalOrganizationAllows, setAccountApplications } from "../../src/accounts/external-access";
import { addAccountMember, createAccount, createAccountInvitation, deleteAccount, redeemAccountInvitation, removeAccountMember, switchActiveAccount } from "../../src/accounts/store";
import { evaluateAppAccess, type AppAccessPolicy } from "../../src/access/policies";
import { checkOidcAccess } from "../../src/access/oidc-gate";
import { listVisibleApplications } from "../../src/applications/store";
import { enforceRefreshEntitlement } from "../../src/auth/routes";
import { createTestD1 } from "../test-d1";

async function fixture() {
  const { db, sqlite } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: "https://auth.test" } as Env;
  await ensureApplicationTables(env);
  sqlite.exec(`CREATE TABLE "user" (id TEXT PRIMARY KEY, role TEXT, email TEXT, name TEXT, username TEXT, banned INTEGER);
    INSERT INTO "user" VALUES ('owner', 'admin', 'owner@test.test', 'Owner', 'owner', 0),
      ('guest', 'user', 'guest@test.test', 'Guest', 'guest', 0), ('staff', 'user', 'staff@test.test', 'Staff', 'staff', 0);`);
  for (const [id, protocol, binding] of [["wiki", "oidc", "wiki-client"], ["files", "saml", "https://files.test/sp"], ["fed", "wsfed", "urn:fed:test"], ["legacy", "swa", "https://legacy.test"], ["portal", "oidc", "workpass"]]) {
    await db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, 1, 'owner', '2026-01-01', '2026-01-01')`).bind(id, id, id, protocol, binding).run();
  }
  const organization = (await createAccount(env, { name: "partner", description: "", creatorUserId: "owner", kind: "external" }))!;
  await addAccountMember(env, organization.id, "guest", "member", "owner");
  return { env, db, sqlite, organization };
}

test("legacy organizations migrate to internal without changing their memberships", async () => {
  const { db, sqlite } = createTestD1();
  sqlite.exec(`CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT, created_by TEXT, created_at TEXT, updated_at TEXT);
    INSERT INTO accounts VALUES ('old', 'Old', '', 'staff', '2026-01-01', '2026-01-01');`);
  const env = { DB: db } as Env;
  await ensureApplicationTables(env);
  await addAccountMember(env, "old", "staff", "member", "staff");
  await ensureExternalAccountTables(env);
  expect(await db.prepare("SELECT kind FROM accounts WHERE id = 'old'").first()).toEqual({ kind: "internal" });
  expect(await externalOrganizationAllows(env, "staff", "oidc:anything")).toBe(true);
  expect(await db.prepare("SELECT COUNT(*) AS count FROM external_account_users").first()).toEqual({ count: 0 });
});

test("external members see and authenticate to only allowed apps, even with observe policies or another active organization", async () => {
  const { env, organization } = await fixture();
  expect((await listVisibleApplications(env, "guest")).map((app) => app.slug)).toEqual(["portal"]);
  expect(await checkOidcAccess(env, "wiki-client", { user: { id: "guest", role: "user" } })).toBeInstanceOf(Response);
  await setAccountApplications(env, organization.id, ["wiki"]);
  expect(await externalOrganizationAllows(env, "guest", "app:wiki")).toBe(true);
  expect(await checkOidcAccess(env, "wiki-client", { user: { id: "guest", role: "user" } })).toBeNull();
  expect((await listVisibleApplications(env, "guest")).map((app) => app.slug).sort()).toEqual(["portal", "wiki"]);
  const other = (await createAccount(env, { name: "staff-team", description: "", creatorUserId: "owner" }))!;
  await addAccountMember(env, other.id, "guest", "member", "owner");
  await switchActiveAccount(env, "session", "session-id", "guest", other.id);
  const openPolicy: AppAccessPolicy = { subject: "saml:https://files.test/sp", allowedMethods: "password", sessionTtlSeconds: null, bypassWindowSeconds: 0, enforcementMode: "observe", requireMfa: false, requiredAccount: null, groups: [] };
  expect(await evaluateAppAccess(env, openPolicy, "guest")).toMatchObject({ allowed: false, observedOnly: false });
  expect(await externalOrganizationAllows(env, "staff", "oidc:anything")).toBe(true);
  expect(await externalOrganizationAllows(env, "owner", "oidc:anything")).toBe(true);
});

test("external organization grants form a union and removal never restores open internal access", async () => {
  const { env, db, organization } = await fixture();
  await setAccountApplications(env, organization.id, ["wiki"]);
  const second = (await createAccount(env, { name: "second", description: "", creatorUserId: "owner", kind: "external", applicationIds: ["files", "fed", "legacy"] }))!;
  const invitation = await createAccountInvitation(env, { accountId: second.id, role: "member", ttlDays: 1, createdBy: "owner" });
  expect(await redeemAccountInvitation(env, invitation.token, "guest")).toMatchObject({ role: "member" });
  for (const subject of ["oidc:wiki-client", "saml:https://files.test/sp", "wsfed:urn:fed:test", "swa:https://legacy.test"]) {
    expect(await externalOrganizationAllows(env, "guest", subject)).toBe(true);
  }
  await removeAccountMember(env, organization.id, "guest");
  expect(await externalOrganizationAllows(env, "guest", "oidc:wiki-client")).toBe(false);
  expect(await externalOrganizationAllows(env, "guest", "saml:https://files.test/sp")).toBe(true);
  await deleteAccount(env, second.id);
  expect((await listVisibleApplications(env, "guest")).map((app) => app.slug)).toEqual(["portal"]);
  expect(await db.prepare("SELECT user_id FROM external_account_users WHERE user_id = 'guest'").first()).not.toBeNull();
  // Re-running migrations does not clear the durable restriction.
  await ensureExternalAccountTables(env);
  expect(await externalOrganizationAllows(env, "guest", "oidc:wiki-client")).toBe(false);
});

test("allowlist replacement rolls back invalid IDs and deletion cannot transfer a grant to a replacement app", async () => {
  const { env, db, organization } = await fixture();
  await setAccountApplications(env, organization.id, ["wiki", "wiki"]);
  await expect(setAccountApplications(env, organization.id, ["missing"])).rejects.toThrow();
  expect(await accountApplicationIds(env, organization.id)).toEqual(["wiki"]);
  await db.prepare("DELETE FROM applications WHERE id = 'wiki'").run();
  await db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
    VALUES ('replacement', 'wiki', 'Wiki', 'oidc', 'wiki-client', 1, 'owner', '2026-01-01', '2026-01-01')`).run();
  expect(await externalOrganizationAllows(env, "guest", "oidc:wiki-client")).toBe(false);
});

test("refresh grants honor allowlist changes without needing a per-app policy row", async () => {
  const { env, sqlite, organization } = await fixture();
  sqlite.exec('CREATE TABLE "oauthRefreshToken" (id TEXT PRIMARY KEY, token TEXT, userId TEXT, clientId TEXT)');
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("refresh-secret")));
  const hash = btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  sqlite.query('INSERT INTO "oauthRefreshToken" VALUES (?, ?, ?, ?)').run("r", hash, "guest", "wiki-client");
  const request = () => new Request("https://auth.test/api/auth/oauth2/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "refresh-secret" }) });
  await setAccountApplications(env, organization.id, ["wiki"]);
  expect(await enforceRefreshEntitlement(request(), env)).toBeNull();
  await setAccountApplications(env, organization.id, []);
  expect(await (await enforceRefreshEntitlement(request(), env))?.json()).toMatchObject({ error: "invalid_grant" });
});
