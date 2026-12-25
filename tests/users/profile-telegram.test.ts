import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { grantEnrollGate } from "../mfa/enroll-gate-helper";

/** The Telegram username field, the phone reset rule, the admin write order and the closed update-user route. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Telegram-7d9Kpw9zL2xQ";

function harness(label: string) {
  const { db, sqlite } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
  } as unknown as Env;
  const jar = new Map<string, string>();

  async function call(path: string, init?: { method?: string; body?: unknown; headers?: Record<string, string> }) {
    const headers: Record<string, string> = { ...(init?.headers ?? {}) };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init?.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
    if (init?.body !== undefined) headers["Content-Type"] = "application/json";
    const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
      method: init?.method ?? "GET", headers, redirect: "manual",
      body: init?.body === undefined ? undefined : JSON.stringify(init.body),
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
  const migrate = () => call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } });
  async function bootstrap(): Promise<string> {
    expect((await migrate()).status).toBe(200);
    const adminId = (await json(await call("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: `admin@${label}.test`, name: "Admin", username: `${label}admin`, password: PASSWORD },
    }))).user.id as string;
    expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: `${label}admin`, password: PASSWORD } })).status).toBe(200);
    return adminId;
  }
  const stored = (id: string) => db.prepare(
    'SELECT name, "phoneNumber" AS phoneNumber, "phoneNumberVerified" AS verified, telegramUsername AS telegram FROM "user" WHERE id = ?',
  ).bind(id).first<{ name: string; phoneNumber: string | null; verified: number | null; telegram: string | null }>();
  const phoneState = (id: string) => db.prepare(
    'SELECT name, "phoneNumber" AS phoneNumber, "phoneNumberVerified" AS verified FROM "user" WHERE id = ?',
  ).bind(id).first<{ name: string; phoneNumber: string | null; verified: number | null }>();
  return { db, sqlite, env, call, json, migrate, bootstrap, stored, phoneState };
}

describe("telegram username and profile writes", () => {
  const h = harness("tg");
  const { call, json, db, stored, phoneState } = h;
  let adminId = "";
  let anaId = "";
  const adminPut = (id: string, body: unknown) => call(`/api/admin/users/${id}/profile`, { method: "PUT", body });
  const adminGet = async (id: string) => json(await call(`/api/admin/users/${id}/profile`));
  const selfPut = (body: unknown) => call("/api/me/profile", { method: "PUT", body });

  beforeAll(async () => {
    adminId = await h.bootstrap();
    anaId = (await json(await call("/api/admin/users", { method: "POST", body: { email: "ana@tg.test", name: "Ana", sendEmail: false } }))).user.id;
  });

  test("1. an administrator stores a handle without its @, and both profile reads return it", async () => {
    expect((await adminPut(adminId, { telegramUsername: "@Solix_dev" })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBe("Solix_dev");
    expect((await adminGet(adminId)).telegramUsername).toBe("Solix_dev");
    expect((await json(await call("/api/me/profile"))).telegramUsername).toBe("Solix_dev");
  });

  test("1. the admin profile read has the contract's keys, and telegramUsername stays out of fields", async () => {
    const profile = await adminGet(adminId);
    expect(Object.keys(profile).sort()).toEqual(["email", "fields", "login", "name", "phoneNumber", "phoneVerified", "picture", "schema", "self", "telegramUsername", "username"]);
    expect(profile.fields).not.toHaveProperty("telegramUsername");
    expect((await adminPut(adminId, { fields: { telegramUsername: "Solix_dev" } })).status).toBe(400);
    expect((await stored(adminId))!.telegram).toBe("Solix_dev");
    const me = await json(await call("/api/me/profile"));
    expect(Object.keys(me).sort()).toEqual(["editable", "email", "fields", "login", "name", "phoneNumber", "phoneVerified", "picture", "smsAvailable", "telegramUsername", "twoFactorEnabled"]);
  });

  test("2. malformed handles get 400 and store nothing; empty values clear it", async () => {
    await adminPut(adminId, { telegramUsername: "keepme_1" });
    for (const bad of ["abcd", "@@abcde", "ab cde", "@", "a".repeat(33), "@" + "a".repeat(33), "abc-def", "한국어사용자이름", 12345, true, ["abcde"]]) {
      const response = await adminPut(adminId, { telegramUsername: bad });
      expect(response.status).toBe(400);
      expect((await json(response)).error).toBe("텔레그램 사용자 이름은 @ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣으세요.");
      expect((await stored(adminId))!.telegram).toBe("keepme_1");
      const self = await selfPut({ telegramUsername: bad });
      expect(self.status).toBe(400);
      expect((await stored(adminId))!.telegram).toBe("keepme_1");
    }
    expect((await adminPut(adminId, { telegramUsername: "a".repeat(32) })).status).toBe(200);
    expect((await adminPut(adminId, { telegramUsername: "  @abcde  " })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBe("abcde");
    expect((await adminPut(adminId, { telegramUsername: "" })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBeNull();
    await adminPut(adminId, { telegramUsername: "keepme_1" });
    expect((await adminPut(adminId, { telegramUsername: null })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBeNull();
    expect((await adminGet(adminId)).telegramUsername).toBeNull();
  });

  test("2. the handle keeps its case and two users may share one", async () => {
    expect((await adminPut(adminId, { telegramUsername: "MixedCase_9" })).status).toBe(200);
    expect((await adminPut(anaId, { telegramUsername: "MixedCase_9" })).status).toBe(200);
    expect((await stored(anaId))!.telegram).toBe("MixedCase_9");
    await adminPut(anaId, { telegramUsername: null });
    await adminPut(adminId, { telegramUsername: null });
  });

  test("3. a person saves their own handle and the change is audited", async () => {
    const before = await db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'identity.user.self_profile_update' AND target_user_id = ? AND outcome = 'success'").bind(adminId).first<{ n: number }>();
    expect((await selfPut({ telegramUsername: "@self_handle" })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBe("self_handle");
    expect((await json(await call("/api/me/profile"))).telegramUsername).toBe("self_handle");
    const after = await db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'identity.user.self_profile_update' AND target_user_id = ? AND outcome = 'success'").bind(adminId).first<{ n: number }>();
    expect(after!.n).toBe(before!.n + 1);
    // Name and handle in one request, and a request that sends no handle leaves it alone.
    expect((await selfPut({ name: "Admin Self" })).status).toBe(200);
    expect(await stored(adminId)).toMatchObject({ name: "Admin Self", telegram: "self_handle" });
    expect((await selfPut({ telegramUsername: null })).status).toBe(200);
    expect((await stored(adminId))!.telegram).toBeNull();
  });

  test("4. resending the stored phone with another change keeps it verified (no handle involved)", async () => {
    expect((await adminPut(anaId, { phoneNumber: "01033334444" })).status).toBe(200);
    await db.prepare('UPDATE "user" SET "phoneNumberVerified" = 1 WHERE id = ?').bind(anaId).run();
    expect((await adminPut(anaId, { name: "Ana R7", phoneNumber: "01033334444" })).status).toBe(200);
    expect(await phoneState(anaId)).toMatchObject({ name: "Ana R7", phoneNumber: "01033334444", verified: 1 });
    expect((await adminPut(anaId, { name: "Ana R7b", phoneNumber: "010-3333-4444" })).status).toBe(200);
    expect(await phoneState(anaId)).toMatchObject({ name: "Ana R7b", phoneNumber: "01033334444", verified: 1 });
    expect((await adminPut(anaId, { phoneNumber: null })).status).toBe(200);
    expect(await phoneState(anaId)).toMatchObject({ phoneNumber: null, verified: 0 });
  });

  test("4. an admin save that resends the stored phone keeps it verified; a number set by the administrator counts as verified", async () => {
    expect((await adminPut(anaId, { phoneNumber: "01022223333", telegramUsername: "ana_tg1" })).status).toBe(200);
    await db.prepare('UPDATE "user" SET "phoneNumberVerified" = 1 WHERE id = ?').bind(anaId).run();
    // Only the handle changes while the page sends the stored phone back.
    expect((await adminPut(anaId, { telegramUsername: "ana_tg2", phoneNumber: "01022223333" })).status).toBe(200);
    expect(await stored(anaId)).toMatchObject({ telegram: "ana_tg2", phoneNumber: "01022223333", verified: 1 });
    // The same number typed with hyphens is the same number.
    expect((await adminPut(anaId, { name: "Ana K", phoneNumber: "010-2222-3333" })).status).toBe(200);
    expect(await stored(anaId)).toMatchObject({ name: "Ana K", phoneNumber: "01022223333", verified: 1 });
    // A phone-less save leaves verification alone.
    expect((await adminPut(anaId, { telegramUsername: "ana_tg3" })).status).toBe(200);
    expect((await stored(anaId))!.verified).toBe(1);
    // Another number the administrator sets counts as verified; clearing it does not.
    expect((await adminPut(anaId, { phoneNumber: "01044445555" })).status).toBe(200);
    expect(await stored(anaId)).toMatchObject({ phoneNumber: "01044445555", verified: 1 });
    // A number from before: verified only when the administrator says so, not by saving something else.
    await db.prepare('UPDATE "user" SET "phoneNumberVerified" = 0 WHERE id = ?').bind(anaId).run();
    expect((await adminPut(anaId, { name: "Ana L", phoneNumber: "01044445555" })).status).toBe(200);
    expect((await stored(anaId))!.verified).toBe(0);
    // A confirmation from a stale screen cannot replace the current number.
    expect((await adminPut(anaId, { phoneNumber: "01022223333", phoneVerified: true })).status).toBe(409);
    expect(await stored(anaId)).toMatchObject({ phoneNumber: "01044445555", verified: 0 });
    expect((await adminPut(anaId, { phoneNumber: "01044445555", phoneVerified: true })).status).toBe(200);
    expect((await stored(anaId))!.verified).toBe(1);
    // Their own number an administrator proves with a code, like everyone.
    expect((await adminPut(adminId, { phoneNumber: "01066667777", phoneVerified: true })).status).toBe(200);
    expect((await stored(adminId))!.verified).toBe(0);
    expect((await adminPut(adminId, { phoneNumber: "01066667777", phoneVerified: true })).status).toBe(200);
    expect((await stored(adminId))!.verified).toBe(0);
    expect((await adminPut(adminId, { phoneNumber: null })).status).toBe(200);
    expect((await adminPut(anaId, { phoneNumber: null })).status).toBe(200);
    expect(await stored(anaId)).toMatchObject({ phoneNumber: null, verified: 0 });
  });

  test("4. a self save that resends the stored phone keeps it verified", async () => {
    expect((await adminPut(adminId, { phoneNumber: "01077778888" })).status).toBe(200);
    await db.prepare('UPDATE "user" SET "phoneNumberVerified" = 1 WHERE id = ?').bind(adminId).run();
    expect((await selfPut({ phoneNumber: "010 7777 8888", telegramUsername: "self_again" })).status).toBe(200);
    expect(await stored(adminId)).toMatchObject({ phoneNumber: "01077778888", verified: 1, telegram: "self_again" });
    // A verified number can be removed after re-verification.
    expect((await selfPut({ phoneNumber: null })).status).toBe(403);
    await grantEnrollGate(db);
    expect((await selfPut({ phoneNumber: null })).status).toBe(200);
    expect(await stored(adminId)).toMatchObject({ verified: 0, phoneNumber: null });
    await selfPut({ phoneNumber: null, telegramUsername: null });
  });

  test("5. a phone held by another user gets 409 after the name and handle are written", async () => {
    await adminPut(anaId, { phoneNumber: "01011112222" });
    await adminPut(adminId, { phoneNumber: "01099990000", name: "Before" });
    const response = await adminPut(adminId, { name: "New Name", telegramUsername: "new_handle", phoneNumber: "01011112222" });
    expect(response.status).toBe(409);
    expect((await json(response)).error).toBe("이 번호는 쓸 수 없습니다.");
    expect(await stored(adminId)).toMatchObject({ name: "New Name", telegram: "new_handle", phoneNumber: "01099990000" });
    // Self-service requires SMS for a replacement and writes none of this request.
    const self = await selfPut({ name: "Self Name", telegramUsername: "self_order", phoneNumber: "01011112222" });
    expect(self.status).toBe(409);
    expect(await json(self)).toMatchObject({ reason: "unavailable" });
    expect(await stored(adminId)).toMatchObject({ name: "New Name", telegram: "new_handle", phoneNumber: "01099990000" });
  });

  test("5. fields are written after the phone, so a phone conflict leaves them unwritten", async () => {
    const response = await adminPut(adminId, { phoneNumber: "01011112222", fields: { title: "Never saved" } });
    expect(response.status).toBe(409);
    expect((await adminGet(adminId)).fields).not.toHaveProperty("title");
  });

  test("6. a valid name with an invalid handle writes nothing", async () => {
    const before = await stored(adminId);
    const response = await adminPut(adminId, { name: "Should Not Land", telegramUsername: "bad", phoneNumber: "01012340000", fields: { title: "No" } });
    expect(response.status).toBe(400);
    expect(await stored(adminId)).toEqual(before);
    expect((await adminGet(adminId)).fields).not.toHaveProperty("title");
    const self = await selfPut({ name: "Should Not Land", telegramUsername: "bad" });
    expect(self.status).toBe(400);
    expect(await stored(adminId)).toEqual(before);
  });

  test("7. /api/auth/update-user answers 404 and changes nothing", async () => {
    await adminPut(adminId, { name: "Stays Put", phoneNumber: "01055556666" });
    const before = await stored(adminId);
    const rename = await call("/api/auth/update-user", { method: "POST", body: { name: "Renamed By Better Auth" } });
    expect(rename.status).toBe(404);
    const clear = await call("/api/auth/update-user", { method: "POST", body: { phoneNumber: null } });
    expect(clear.status).toBe(404);
    expect(await stored(adminId)).toEqual(before);
    expect((await call("/api/auth/get-session")).status).toBe(200);
  });

  test("8. /api/auth/phone-number/verify with updatePhoneNumber stays 404", async () => {
    const response = await call("/api/auth/phone-number/verify", {
      method: "POST", body: { phoneNumber: "01066667777", code: "123456", updatePhoneNumber: true },
    });
    expect(response.status).toBe(404);
    expect((await stored(adminId))!.phoneNumber).toBe("01055556666");
  });

});

describe("telegram column on older and existing databases", () => {
  test("9. both profile reads return null when the user table has no such column", async () => {
    const h = harness("old");
    const adminId = await h.bootstrap();
    await h.sqlite.exec('ALTER TABLE "user" DROP COLUMN "telegramUsername"');
    const admin = await h.json(await h.call(`/api/admin/users/${adminId}/profile`));
    expect(admin).toMatchObject({ name: "Admin", telegramUsername: null });
    const me = await h.json(await h.call("/api/me/profile"));
    expect(me).toMatchObject({ name: "Admin", telegramUsername: null });
    // Writes that do not touch the column still work on the old schema.
    expect((await h.call(`/api/admin/users/${adminId}/profile`, { method: "PUT", body: { name: "Old Schema" } })).status).toBe(200);
    expect((await h.call("/api/me/profile", { method: "PUT", body: { name: "Old Schema Self" } })).status).toBe(200);
  });

  test("9. an error other than a missing telegram column is not hidden", async () => {
    const h = harness("err");
    const adminId = await h.bootstrap();
    const failing = { ...h.db, prepare: (sql: string) => (/telegramUsername/.test(sql) && /^SELECT/.test(sql) ? (() => { throw new Error("D1_ERROR: database is locked"); })() : h.db.prepare(sql)) } as D1Database;
    const { readTelegramUsername } = await import("../../src/users/profile");
    await expect(readTelegramUsername({ ...h.env, DB: failing }, adminId)).rejects.toThrow("database is locked");
    const failWith = (message: string) => ({ ...h.db, prepare: (sql: string) => (/telegramUsername/.test(sql) ? (() => { throw new Error(message); })() : h.db.prepare(sql)) } as D1Database);
    // The text D1 returns, with the offset of the column in the statement, and the plain SQLite text.
    for (const message of [
      "D1_ERROR: no such column: telegramUsername at offset 7: SQLITE_ERROR",
      "D1_ERROR: no such column: telegramUsername at offset 123: SQLITE_ERROR",
      "D1_ERROR: no such column: telegramUsername: SQLITE_ERROR",
      "no such column: telegramUsername",
    ]) expect(await readTelegramUsername({ ...h.env, DB: failWith(message) }, adminId)).toBeNull();
    for (const message of [
      "D1_ERROR: no such column: telegramUsernameX at offset 7: SQLITE_ERROR",
      "D1_ERROR: no such column: otherColumn at offset 7: SQLITE_ERROR",
      "D1_ERROR: no such column: telegramUsername at offset 7: SQLITE_ERROR extra",
      "D1_ERROR: no such column: telegramUsername at offset x: SQLITE_ERROR",
      "D1_ERROR: no such table: user at offset 7: SQLITE_ERROR",
    ]) await expect(readTelegramUsername({ ...h.env, DB: failWith(message) }, adminId)).rejects.toThrow(message);
  });

  test("9. with the column absent and the error worded as D1 words it, both profile GETs answer 200 with null", async () => {
    const h = harness("d1");
    const adminId = await h.bootstrap();
    await h.sqlite.exec('ALTER TABLE "user" DROP COLUMN "telegramUsername"');
    const real = h.env.DB;
    const asD1 = { ...real, prepare: (sql: string) => {
      if (!/telegramUsername/.test(sql)) return real.prepare(sql);
      const fail = async () => { throw new Error("D1_ERROR: no such column: telegramUsername at offset 7: SQLITE_ERROR"); };
      return { bind: () => ({ first: fail, all: fail, run: fail }), first: fail, all: fail, run: fail };
    } } as unknown as D1Database;
    (h.env as { DB: D1Database }).DB = asD1;
    try {
      const admin = await h.call(`/api/admin/users/${adminId}/profile`);
      expect(admin.status).toBe(200);
      expect((await h.json(admin)).telegramUsername).toBeNull();
      const me = await h.call("/api/me/profile");
      expect(me.status).toBe(200);
      expect((await h.json(me)).telegramUsername).toBeNull();
    } finally {
      (h.env as { DB: D1Database }).DB = real;
    }
  });

  test("10. migrating twice succeeds, and users that existed before the column have none", async () => {
    const h = harness("mig");
    const adminId = await h.bootstrap();
    // A deployment from before this change has users and no column.
    h.sqlite.exec('ALTER TABLE "user" DROP COLUMN "telegramUsername"');
    expect((await h.sqlite.prepare('SELECT COUNT(*) AS n FROM pragma_table_info(\'user\') WHERE name = \'telegramUsername\'').get() as { n: number }).n).toBe(0);
    expect((await h.migrate()).status).toBe(200);
    expect((await h.migrate()).status).toBe(200);
    const columns = h.sqlite.prepare("SELECT name, type, \"notnull\" AS required, dflt_value AS dflt FROM pragma_table_info('user') WHERE name = 'telegramUsername'").all();
    expect(columns).toEqual([{ name: "telegramUsername", type: "TEXT", required: 0, dflt: null }]);
    expect(await h.stored(adminId)).toMatchObject({ telegram: null });
    expect(h.sqlite.prepare('SELECT COUNT(*) AS n FROM "user" WHERE "telegramUsername" IS NULL').get()).toEqual({ n: 1 });
    // And the profile pages work on the migrated table.
    expect((await h.json(await h.call("/api/me/profile"))).telegramUsername).toBeNull();
  });
});
