import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";

/** GET /api/me/details: the signed-in person's filled profile fields and own attributes, and nobody else's. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Details-7d9Kpw9zL2xQ";

const { db } = createTestD1();
const env = {
  DB: db, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
  ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
  AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
} as unknown as Env;
const jar = new Map<string, string>();

async function call(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string>; anonymous?: boolean } = {}) {
  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (jar.size && !init.anonymous) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  if (init.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
    method: init.method ?? "GET", headers, redirect: "manual",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  }), env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
    if (i <= 0) continue;
    const value = pair.slice(i + 1);
    if (value === "") jar.delete(pair.slice(0, i)); else jar.set(pair.slice(0, i), value);
  }
  return response;
}
const json = async (response: Response) => (await response.json()) as any;

let meId = "";
let otherId = "";

const details = async () => json(await call("/api/me/details"));
const storeProfile = (userId: string, data: string) =>
  db.prepare("INSERT OR REPLACE INTO user_profiles (user_id, data, updated_by, updated_at) VALUES (?, ?, ?, ?)")
    .bind(userId, data, userId, new Date().toISOString()).run();
const storeAttributes = (type: string, objectId: string, attributes: string) =>
  db.prepare("INSERT OR REPLACE INTO object_attributes (object_type, object_id, attributes, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)")
    .bind(type, objectId, attributes, null, new Date().toISOString()).run();
const clear = async () => {
  await db.prepare("DELETE FROM user_profiles").run();
  await db.prepare("DELETE FROM object_attributes").run();
};

describe("GET /api/me/details", () => {
  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    meId = (await json(await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@details.test", name: "Admin", username: "detailsadmin", password: PASSWORD },
    }))).user.id;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "detailsadmin", password: PASSWORD } })).status).toBe(200);
    otherId = (await json(await call("/api/admin/users", { method: "POST", body: { email: "ana@details.test", name: "Ana", sendEmail: false } }))).user.id;
  });

  test("is refused without a session", async () => {
    expect((await call("/api/me/details", { anonymous: true })).status).toBe(401);
  });

  test("is empty when nothing is kept, and is not cached", async () => {
    await clear();
    const response = await call("/api/me/details");
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await json(response)).toEqual({ fields: [], attributes: [] });
  });

  test("returns what an administrator set, filled values only, in a stable order", async () => {
    await clear();
    expect((await call(`/api/admin/users/${meId}/profile`, { method: "PUT", body: { fields: { city: "서울", title: "개발자", nickName: "민", managerId: "u_123", department: "" } } })).status).toBe(200);
    expect((await call(`/api/admin/attributes/user/${meId}`, { method: "PUT", body: { attributes: { "team.code": "P-7", active: false, level: 0, alias: null, blank: "" } } })).status).toBe(200);
    expect(await details()).toEqual({
      fields: [
        { key: "nickName", label: "별명", group: "identity", value: "민" },
        { key: "title", label: "직함", group: "work", value: "개발자" },
        { key: "city", label: "시", group: "contact", value: "서울" },
      ],
      attributes: [
        { key: "active", value: false },
        { key: "alias", value: null },
        { key: "level", value: 0 },
        { key: "team.code", value: "P-7" },
      ],
    });
  });

  test("leaves out keys the profile does not define", async () => {
    await clear();
    await storeProfile(meId, JSON.stringify({ title: "개발자", internalNote: "no", title2: "no", managerId: "u_123", city: 3 }));
    expect((await details()).fields).toEqual([{ key: "title", label: "직함", group: "work", value: "개발자" }]);
  });

  test("never returns another user's values, or a group's or account's, whatever the request names", async () => {
    await clear();
    await storeProfile(otherId, JSON.stringify({ title: "남의 직함" }));
    await storeAttributes("user", otherId, JSON.stringify({ secret: "남의 속성" }));
    await storeAttributes("group", meId, JSON.stringify({ groupOnly: true }));
    await storeAttributes("account", meId, JSON.stringify({ accountOnly: true }));
    for (const path of ["/api/me/details", `/api/me/details?userId=${otherId}&id=${otherId}`]) {
      expect(await json(await call(path))).toEqual({ fields: [], attributes: [] });
    }
  });

  test("answers an error when a stored value cannot be read, not an empty list", async () => {
    for (const broken of ["not json", "[1]", "null"]) {
      await clear();
      await storeProfile(meId, broken);
      expect((await call("/api/me/details")).status).toBe(503);
      await clear();
      await storeAttributes("user", meId, broken);
      expect((await call("/api/me/details")).status).toBe(503);
    }
  });

  test("answers an error when the database read fails", async () => {
    await clear();
    for (const table of ["user_profiles", "object_attributes"]) {
      await db.prepare(`ALTER TABLE ${table} RENAME TO ${table}_away`).run();
      try {
        const response = await call("/api/me/details");
        expect(response.status).toBe(503);
        expect((await json(response)).error).toContain("불러오지 못했어요");
      } finally {
        await db.prepare(`ALTER TABLE ${table}_away RENAME TO ${table}`).run();
      }
    }
  });
});
