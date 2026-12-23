import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parseJsonc } from "../../scripts/rollout/config";
import type { Env } from "../../src/env";
import worker from "../../src/index";
import { upsertScimGroup } from "../../src/scim/client";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const BASE_URL = "https://scim.example.test/scim/v2/";
const TOKEN = "scim-provisioning-token";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const execution = { waitUntil() {}, passThroughOnException() {} } as ExecutionContext;

describe("application SCIM group provisioning", () => {
  const { db, sqlite } = createTestD1();
  const env = {
    DB: db,
    AUTH_BASE_URL: ORIGIN,
    AUTH_SECRET: "scim-groups-auth-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true",
    MIGRATION_TOKEN: "scim-groups-migration-token-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true",
    ADMIN_BOOTSTRAP_TOKEN: "scim-groups-bootstrap-token-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa("g".repeat(32)),
  } as Env;
  const cookies = new Map<string, string>();
  const path = (slug: string) => `/api/admin/applications/${slug}/provisioning`;

  async function call(url: string, method = "GET", body?: unknown) {
    const headers = new Headers({ Origin: ORIGIN });
    if (cookies.size) headers.set("Cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
    if (body !== undefined) headers.set("Content-Type", "application/json");
    if (url === "/_internal/migrate") headers.set("Authorization", `Bearer ${env.MIGRATION_TOKEN}`);
    if (url === "/api/admin/bootstrap") headers.set("Authorization", `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`);
    const response = await worker.fetch(new Request(ORIGIN + url, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    }), env, execution);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";", 1)[0]!;
      const index = pair.indexOf("=");
      if (index > 0) cookies.set(pair.slice(0, index), pair.slice(index + 1));
    }
    return response;
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", "POST")).status).toBe(200);
    const credentials = { username: "scimgroupsadmin", password: "ScimGroups-7d9Kpw9zL2" };
    expect((await call("/api/admin/bootstrap", "POST", { ...credentials, email: "groups-admin@example.test", name: "Admin" })).status).toBe(201);
    expect((await call("/api/auth/sign-in/username", "POST", credentials)).status).toBe(200);
    sqlite.exec(`INSERT INTO applications (id, slug, name, protocol, binding, launch_url, enabled, created_by, created_at, updated_at) VALUES
      ('settings', 'settings', 'Settings', 'bookmark', NULL, 'https://example.test', 1, 'admin', '2026', '2026'),
      ('assigned', 'assigned', 'Assigned', 'oidc', 'assigned-oidc', NULL, 1, 'admin', '2026', '2026'),
      ('everyone', 'everyone', 'Everyone', 'bookmark', NULL, 'https://example.test', 1, 'admin', '2026', '2026');`);
  });

  test("GET and PUT expose group settings and preserve the preference when omitted", async () => {
    const url = path("settings");
    expect(await (await call(url)).json()).toMatchObject({ configured: false, syncGroups: false, groupCount: 0 });
    const settings = { baseUrl: BASE_URL, enabled: true };
    const initial = await call(url, "PUT", { ...settings, bearerToken: TOKEN });
    expect(initial.status).toBe(200);
    expect(await initial.json()).toMatchObject({ configured: true, enabled: true, baseUrl: BASE_URL, tokenSet: true, syncGroups: false, groupCount: 0 });

    const enabled = await call(url, "PUT", { ...settings, syncGroups: true });
    expect(enabled.status).toBe(200);
    expect(await enabled.json()).toMatchObject({ syncGroups: true, groupCount: 0 });
    expect(await (await call(url, "PUT", settings)).json()).toMatchObject({ syncGroups: true, groupCount: 0 });
    expect((await call(url, "PUT", { ...settings, syncGroups: "true" })).status).toBe(400);
    expect(await (await call(url)).json()).toMatchObject({ syncGroups: true, groupCount: 0 });
    expect(await (await call(url, "PUT", { ...settings, syncGroups: false })).json()).toMatchObject({ syncGroups: false });
  });

  test("sync provisions users before assigned groups, replaces groups, and recreates a missing group", async () => {
    const url = path("assigned");
    sqlite.exec(`INSERT INTO "user" (id, name, email, username, emailVerified, createdAt, updatedAt, banned) VALUES
        ('member', 'Member', 'member@example.test', 'member-login', 0, '2026', '2026', NULL),
        ('inactive', 'Inactive', 'inactive@example.test', NULL, 0, '2026', '2026', 1);
      INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES
        ('engineering', 'Engineering', 'admin', '2026', '2026'),
        ('protocol', 'Protocol Group', 'admin', '2026', '2026'),
        ('unassigned', 'Unassigned', 'admin', '2026', '2026');
      INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at) VALUES
        ('engineering', 'member', 'admin', '2026'),
        ('engineering', 'inactive', 'admin', '2026'),
        ('unassigned', 'member', 'admin', '2026');
      INSERT INTO app_access_policies (subject, updated_by, updated_at) VALUES ('app:assigned', 'admin', '2026');
      INSERT INTO app_policy_groups VALUES ('app:assigned', 'engineering'), ('oidc:assigned-oidc', 'protocol');
      INSERT INTO scim_user_mappings VALUES ('app:assigned', 'inactive', 'remote-inactive', '2026');`);
    expect((await call(url, "PUT", { baseUrl: BASE_URL, bearerToken: TOKEN, enabled: true, syncGroups: true })).status).toBe(200);

    const requests: Array<{ method: string | undefined; path: string; body: Record<string, unknown> }> = [];
    const agedHeartbeat = new Date(Date.now() - 4 * 60_000).toISOString();
    let missing = false;
    const original = globalThis.fetch;
    globalThis.fetch = (async (input: URL, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      requests.push({ method: init?.method, path: input.pathname, body });
      expect(init?.redirect).toBe("manual");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      expect(new Headers(init?.headers).get("Authorization")).toBe(`Bearer ${TOKEN}`);
      if (init?.method === "POST" && input.pathname.endsWith("/Users")) {
        return Response.json({ id: "remote-member" }, { status: 201 });
      }
      if (init?.method === "POST" && input.pathname.endsWith("/Groups")) {
        if (!missing && body.externalId === "engineering") {
          sqlite.run("UPDATE app_provisioning_targets SET sync_lock_at = ? WHERE slug = 'assigned'", [agedHeartbeat]);
        }
        if (body.externalId === "protocol") {
          const lease = sqlite.query<{ sync_lock_at: string }, []>("SELECT sync_lock_at FROM app_provisioning_targets WHERE slug = 'assigned'").get();
          expect(lease!.sync_lock_at > agedHeartbeat).toBe(true);
        }
        const id = body.externalId === "protocol" ? "remote-protocol" : missing ? "replacement" : "remote engineering/1";
        return Response.json({ id }, { status: 201 });
      }
      if (missing && init?.method === "PUT" && body.externalId === "engineering") return new Response(null, { status: 404 });
      return new Response(null, { status: 204 });
    }) as typeof fetch;

    try {
      const first = await call(`${url}/sync`, "POST");
      expect(first.status).toBe(200);
      expect(await first.json()).toMatchObject({ succeeded: 2, failed: 0, remaining: 0, groupsSynced: 2, groupsFailed: 0 });
      expect(requests.map(({ method, path }) => [method, path])).toEqual([
        ["PATCH", "/scim/v2/Users/remote-inactive"], ["POST", "/scim/v2/Users"],
        ["POST", "/scim/v2/Groups"], ["POST", "/scim/v2/Groups"],
      ]);
      expect(requests[2]!.body).toEqual({
        schemas: [GROUP_SCHEMA], externalId: "engineering", displayName: "Engineering",
        members: [{ value: "remote-member", display: "member-login" }],
      });
      expect(requests[3]!.body).toMatchObject({ externalId: "protocol", members: [] });
      expect(await (await call(url)).json()).toMatchObject({ syncGroups: true, groupCount: 2, syncRunning: false });

      requests.length = 0;
      sqlite.exec(`UPDATE directory_groups SET name = 'Updated Engineering' WHERE id = 'engineering';
        UPDATE "user" SET username = NULL WHERE id = 'member';`);
      expect(await (await call(`${url}/sync`, "POST")).json()).toMatchObject({ groupsSynced: 2, groupsFailed: 0 });
      expect(requests.filter(({ path }) => path.includes("/Groups"))).toContainEqual({
        method: "PUT", path: "/scim/v2/Groups/remote%20engineering%2F1",
        body: { schemas: [GROUP_SCHEMA], externalId: "engineering", displayName: "Updated Engineering", members: [{ value: "remote-member", display: "member@example.test" }] },
      });
      expect(requests.some(({ method }) => method === "POST")).toBe(false);

      requests.length = 0;
      missing = true;
      expect(await (await call(`${url}/sync`, "POST")).json()).toMatchObject({ groupsSynced: 2, groupsFailed: 0 });
      expect(requests.filter(({ body }) => body.externalId === "engineering").map(({ method, path }) => [method, path])).toEqual([
        ["PUT", "/scim/v2/Groups/remote%20engineering%2F1"], ["POST", "/scim/v2/Groups"],
      ]);
      expect(sqlite.query("SELECT external_group_id, display_name FROM scim_group_mappings WHERE target_id = 'app:assigned' AND group_id = 'engineering'").get())
        .toEqual({ external_group_id: "replacement", display_name: "Updated Engineering" });

      requests.length = 0;
      expect((await call(url, "PUT", { baseUrl: BASE_URL, enabled: true, syncGroups: false })).status).toBe(200);
      expect(await (await call(`${url}/sync`, "POST")).json()).toMatchObject({ groupsSynced: 0, groupsFailed: 0 });
      expect(requests.some(({ path }) => path.includes("/Groups"))).toBe(false);
      expect((await call(url, "DELETE")).status).toBe(200);
      expect(await (await call(url)).json()).toMatchObject({ configured: false, syncGroups: false, groupCount: 0 });
    } finally { globalThis.fetch = original; }
  });

  test("everyone syncs only groups with a target-mapped active member and caps each run at 50", async () => {
    const url = path("everyone");
    expect((await call(url, "PUT", { baseUrl: BASE_URL, bearerToken: TOKEN, enabled: true, syncGroups: true })).status).toBe(200);
    sqlite.exec(`INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt, banned) VALUES
        ('mapped', 'Mapped', 'mapped@example.test', 0, '2026', '2026', 0),
        ('mapped-banned', 'Banned', 'mapped-banned@example.test', 0, '2026', '2026', 1),
        ('mapped-elsewhere', 'Mapped Elsewhere', 'mapped-elsewhere@example.test', 0, '2026', '2026', 0);
      INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES
        ('no-mapping', 'No Mapping', 'admin', '2026', '2026'),
        ('only-banned', 'Only Banned', 'admin', '2026', '2026');
      INSERT INTO directory_group_members VALUES
        ('only-banned', 'mapped-banned', 'admin', '2026'),
        ('no-mapping', 'mapped-elsewhere', 'admin', '2026');
      INSERT INTO scim_user_mappings VALUES
        ('app:everyone', 'mapped', 'everyone-mapped', '2026'),
        ('app:everyone', 'mapped-banned', 'everyone-banned', '2026'),
        ('app:other', 'mapped-elsewhere', 'other-mapped', '2026');
      UPDATE app_provisioning_targets SET sync_cursor = 'zzzz' WHERE slug = 'everyone';`);
    for (let i = 0; i < 51; i++) {
      const id = `everyone-${String(i).padStart(2, "0")}`;
      sqlite.run("INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES (?, ?, 'admin', '2026', '2026')", [id, id]);
      sqlite.run("INSERT INTO directory_group_members VALUES (?, 'mapped', 'admin', '2026')", [id]);
    }

    const original = globalThis.fetch;
    const synced: string[] = [];
    globalThis.fetch = (async (input: URL, init?: RequestInit) => {
      expect(input.pathname).toContain("/scim/v2/Groups");
      const body = JSON.parse(String(init?.body)) as { externalId: string; members: unknown[] };
      expect(body.members).toEqual([{ value: "everyone-mapped", display: "mapped@example.test" }]);
      synced.push(body.externalId);
      if (body.externalId === "everyone-50") return new Response(null, { status: 403 });
      return init?.method === "POST" ? Response.json({ id: `remote-${body.externalId}` }, { status: 201 }) : new Response(null, { status: 204 });
    }) as typeof fetch;
    try {
      expect(await (await call(`${url}/sync`, "POST")).json()).toMatchObject({ processed: 0, groupsSynced: 50, groupsFailed: 0 });
      expect(synced).toEqual(Array.from({ length: 50 }, (_, i) => `everyone-${String(i).padStart(2, "0")}`));
      sqlite.exec("UPDATE app_provisioning_targets SET sync_cursor = 'zzzz' WHERE slug = 'everyone'");
      synced.length = 0;
      expect(await (await call(`${url}/sync`, "POST")).json()).toMatchObject({ groupsSynced: 49, groupsFailed: 1 });
      expect(synced).toHaveLength(50);
      expect(synced[0]).toBe("everyone-50");
    } finally { globalThis.fetch = original; }
  });

  test("rejects private group targets before sending credentials and allows explicit development loopback", async () => {
    const privateUrl = "https://192.168.0.10/scim/v2";
    expect((await call(path("settings"), "PUT", { baseUrl: privateUrl, bearerToken: TOKEN, enabled: true, syncGroups: true })).status).toBe(400);
    const group = { externalId: "local", displayName: "Local", members: [] };
    const requests: string[] = [];
    const original = globalThis.fetch;
    globalThis.fetch = (async (input: URL) => {
      requests.push(input.href);
      return Response.json({ id: "local-remote" }, { status: 201 });
    }) as typeof fetch;
    try {
      const target = { baseUrl: privateUrl, bearerToken: TOKEN, allowLoopbackHttp: true };
      expect(await upsertScimGroup(target, group, null)).toEqual({ ok: false, kind: "invalid_configuration" });
      expect(await upsertScimGroup(target, group, "already-mapped")).toEqual({ ok: false, kind: "invalid_configuration" });
      const loopback = { ...target, baseUrl: "http://127.0.0.1:9000/scim/v2" };
      expect(await upsertScimGroup({ ...loopback, allowLoopbackHttp: false }, group, null)).toEqual({ ok: false, kind: "invalid_configuration" });
      expect(requests).toEqual([]);
      expect(await upsertScimGroup(loopback, group, null)).toEqual({ ok: true, value: "local-remote" });
      expect(requests).toEqual(["http://127.0.0.1:9000/scim/v2/Groups"]);
    } finally { globalThis.fetch = original; }
  });
});

test("Wrangler config schedules five-minute dispatch and daily maintenance", () => {
  const config = parseJsonc(readFileSync(new URL("../../wrangler.jsonc", import.meta.url), "utf8"));
  expect(config).toMatchObject({ triggers: { crons: ["*/5 * * * *", "17 4 * * *"] } });
});
