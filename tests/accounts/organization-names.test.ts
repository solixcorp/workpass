import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { ensureApplicationTables } from "../../src/db/schema";
import {
  addAccountMember, createAccount, getAccount, getSessionAccountContext,
  listAccounts, listUserAccountMemberships, switchActiveAccount, updateAccount,
} from "../../src/accounts/store";
import { accountApplicationIds, setAccountApplications } from "../../src/accounts/external-access";
import { createTestD1 } from "../test-d1";

test("display-name migration preserves organization identifiers, memberships, active sessions and app grants", async () => {
  const { db: DB, sqlite } = createTestD1();
  sqlite.exec(`CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT, created_by TEXT, created_at TEXT, updated_at TEXT);
    INSERT INTO accounts VALUES ('legacy-id', 'legacy-partner', '', 'owner', '2026-01-01', '2026-01-01');`);
  const env = { DB } as Env;
  await ensureApplicationTables(env);
  expect(await getAccount(env, "legacy-id")).toMatchObject({ id: "legacy-id", name: "legacy-partner", displayName: "legacy-partner" });
  const org = (await createAccount(env, { name: "sigmoid-inc", displayName: "시그모이드 협력사", description: "", kind: "external", creatorUserId: "owner" }))!;
  await addAccountMember(env, org.id, "member", "member", "owner");
  await switchActiveAccount(env, "member-token", "member-session", "member", org.id);
  await DB.prepare(`INSERT INTO applications (id, slug, name, protocol, enabled, created_by, created_at, updated_at)
    VALUES ('wiki-id', 'wiki', 'Wiki', 'bookmark', 1, 'owner', '2026-01-01', '2026-01-01')`).run();
  await setAccountApplications(env, org.id, ["wiki-id"]);

  const renamed = await updateAccount(env, org.id, { displayName: "시그모이드 주식회사" });
  expect(renamed).toMatchObject({ id: org.id, name: "sigmoid-inc", displayName: "시그모이드 주식회사" });
  await ensureApplicationTables(env);
  expect(await getAccount(env, org.id)).toEqual(renamed);
  expect((await listAccounts(env, 100, null)).accounts.find((row) => row.id === org.id)).toEqual({ ...renamed!, memberCount: 2 });
  expect((await listUserAccountMemberships(env, "member", "member-token")).memberships[0]).toMatchObject({
    active: true, role: "member", account: renamed,
  });
  expect(await getSessionAccountContext(env, "member-session")).toEqual({ account: renamed, role: "member" });
  expect(await accountApplicationIds(env, org.id)).toEqual(["wiki-id"]);
  expect(await switchActiveAccount(env, "member-token", "member-session", "member", org.id)).toEqual(renamed);
});

test("organization APIs separate a Unicode display name from the unique identifier and report the failing field", async () => {
  const { db: DB } = createTestD1();
  const base = "http://127.0.0.1:8787";
  const env = { DB, AUTH_BASE_URL: base, AUTH_SECRET: "integration-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-012345",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-012345",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true" } as Env;
  const cookies = new Map<string, string>();
  async function call(path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { Origin: base, ...headers };
    if (cookies.size) h.Cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    if (body !== undefined) h["Content-Type"] = "application/json";
    const response = await worker.fetch(new Request(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }), env, {} as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!, at = pair.indexOf("=");
      if (at > 0) cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  }
  expect((await call("/_internal/migrate", "POST", undefined, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
  expect((await call("/api/admin/bootstrap", "POST", { username: "orgadmin", email: "admin@org.test", name: "Admin", password: "TestOnly-7d9Kpw9zL2" }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` })).status).toBe(201);
  expect((await call("/api/auth/sign-in/username", "POST", { username: "orgadmin", password: "TestOnly-7d9Kpw9zL2" })).status).toBe(200);
  const created = await call("/api/admin/accounts", "POST", { name: " sigmoid-inc ", displayName: " 시그모이드 협력사 " });
  expect(created.status).toBe(201);
  const { account } = await created.json() as { account: { id: string; name: string; displayName: string } };
  expect(account).toMatchObject({ name: "sigmoid-inc", displayName: "시그모이드 협력사" });
  // Display labels may repeat; stable identifiers may not.
  expect((await call("/api/admin/accounts", "POST", { name: "another-partner", displayName: account.displayName })).status).toBe(201);
  const conflict = await call("/api/admin/accounts", "POST", { name: account.name, displayName: "다른 이름" });
  expect(conflict.status).toBe(409);
  expect(await conflict.json()).toMatchObject({ field: "name" });
  const path = `/api/admin/accounts/${account.id}`;
  for (const [field, value] of [
    ["displayName", " "], ["displayName", "a\u0000b"], ["displayName", "a\nb"], ["displayName", "가".repeat(129)],
    ["displayName", null], ["displayName", 42], ["name", "한글"], ["name", "en–dash"], ["applicationIds", ["missing-app"]],
  ] as const) {
    const denied = await call("/api/admin/accounts", "POST", { name: "candidate", displayName: "테스트 조직", kind: "external", [field]: value });
    expect(denied.status).toBe(400);
    expect(await denied.json()).toMatchObject({ field });
    if (field !== "applicationIds") {
      const invalidUpdate = await call(path, "PATCH", { [field]: value });
      expect(invalidUpdate.status).toBe(400);
      expect(await invalidUpdate.json()).toMatchObject({ field });
    }
  }
  const update = await call(path, "PATCH", { displayName: "시그모이드 주식회사" });
  expect(update.status).toBe(200);
  expect(await update.json()).toMatchObject({ account: { id: account.id, name: "sigmoid-inc", displayName: "시그모이드 주식회사" } });
  expect(await (await call(path)).json()).toMatchObject({ account: { displayName: "시그모이드 주식회사" } });
  const legacy = await call("/api/admin/accounts", "POST", { name: "legacy-api" });
  expect(legacy.status).toBe(201);
  expect(await legacy.json()).toMatchObject({ account: { name: "legacy-api", displayName: "legacy-api" } });
});
