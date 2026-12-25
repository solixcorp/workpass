import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { applySettings, invalidateSettings } from "../../src/settings/store";
import { deploymentEnv } from "../../src/settings/store";
import { selfEditLocks, lockedChange } from "../../src/users/profile-lock";

/** The administrator's lock on self-service name, phone number and Telegram username. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "ProfileLock-7d9Kpw9zL2xQ";
const KEYS = {
  name: "profile.self_edit_name",
  phoneNumber: "profile.self_edit_phone_number",
  telegramUsername: "profile.self_edit_telegram_username",
} as const;
type Field = keyof typeof KEYS;
const FIELDS = Object.keys(KEYS) as Field[];
const LOCKED_MESSAGE = {
  name: "이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  phoneNumber: "휴대폰 번호는 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  telegramUsername: "텔레그램 사용자 이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
};
const UNAVAILABLE = "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.";

function harness(label: string, extra: Record<string, unknown> = {}) {
  const { db, sqlite } = createTestD1();
  let failSettingsRead = false;
  const guarded = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") {
        return (sql: string) => {
          if (failSettingsRead && /FROM app_settings WHERE key IN/.test(sql)) throw new Error("D1_ERROR: database is locked");
          return target.prepare(sql);
        };
      }
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  }) as D1Database;
  const env = {
    DB: guarded, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    ...extra,
  } as unknown as Env;

  function client() {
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
    return call;
  }
  const json = async (response: Response) => (await response.json()) as any;
  const stored = (id: string) => db.prepare(
    'SELECT name, "phoneNumber" AS phoneNumber, "phoneNumberVerified" AS verified, telegramUsername AS telegram FROM "user" WHERE id = ?',
  ).bind(id).first<{ name: string; phoneNumber: string | null; verified: number | null; telegram: string | null }>();

  const admin = client();
  const ana = client();
  const ids = { admin: "", ana: "" };
  async function bootstrap() {
    const migrated = await admin("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } });
    expect(migrated.status).toBe(200);
    ids.admin = (await json(await admin("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: `admin@${label}.test`, name: "Admin", username: `${label}admin`, password: PASSWORD },
    }))).user.id;
    expect((await admin("/api/auth/sign-in/username", { method: "POST", body: { username: `${label}admin`, password: PASSWORD } })).status).toBe(200);
    const created = await admin("/api/auth/admin/create-user", { method: "POST", body: { email: `ana@${label}.test`, name: "Ana", password: PASSWORD } });
    expect(created.status).toBe(200);
    ids.ana = (await json(created)).user.id;
    expect((await ana("/api/auth/sign-in/email", { method: "POST", body: { email: `ana@${label}.test`, password: PASSWORD } })).status).toBe(200);
  }
  const setting = (key: string, value: string) => admin(`/api/admin/settings/${key}`, { method: "PUT", body: { value } });
  const resetSetting = (key: string) => admin(`/api/admin/settings/${key}`, { method: "DELETE" });
  async function openAll() {
    for (const key of Object.values(KEYS)) expect((await resetSetting(key)).status).toBe(200);
    invalidateSettings(env);
  }
  const adminPut = (id: string, body: unknown) => admin(`/api/admin/users/${id}/profile`, { method: "PUT", body });
  const selfPut = (body: unknown) => ana("/api/me/profile", { method: "PUT", body });
  const reset = (row: { name?: string; phone?: string | null; telegram?: string | null; verified?: number }) => db.prepare(
    'UPDATE "user" SET name = ?, "phoneNumber" = ?, telegramUsername = ?, "phoneNumberVerified" = ? WHERE id = ?',
  ).bind(row.name ?? "Ana", row.phone ?? null, row.telegram ?? null, row.verified ?? 0, ids.ana).run();
  const failReads = (on: boolean) => { failSettingsRead = on; };
  return { db, sqlite, env, admin, ana, ids, json, stored, bootstrap, setting, resetSetting, openAll, adminPut, selfPut, reset, client, failReads };
}

describe("self-service profile lock", () => {
  const h = harness("lock");
  const { db, json, stored, setting, resetSetting, openAll, adminPut, selfPut, reset, ids } = h;
  const lockedBody = (field: Field) => ({ error: LOCKED_MESSAGE[field], reason: "field_locked", field });

  beforeAll(async () => { await h.bootstrap(); });

  test("11. each field, closed in turn, rejects a change with 403 field_locked and stays as it was", async () => {
    const changes: Record<Field, unknown> = { name: "Ana Renamed", phoneNumber: null, telegramUsername: "ana_new" };
    for (const field of FIELDS) {
      await openAll();
      await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg" });
      expect((await setting(KEYS[field], "off")).status).toBe(200);
      const before = await stored(ids.ana);
      const response = await selfPut({ [field]: changes[field] });
      expect(response.status).toBe(403);
      expect(await json(response)).toEqual(lockedBody(field));
      expect(await stored(ids.ana)).toEqual(before);
      // The other two fields are still open and still save.
      const others = FIELDS.filter((other) => other !== field);
      const ok = await selfPut(Object.fromEntries(others.map((other) => [other, changes[other]])));
      expect(ok.status).toBe(200);
      for (const other of others) {
        const column = other === "telegramUsername" ? "telegram" : other;
        expect((await stored(ids.ana))![column as "name"]).toBe(changes[other]);
      }
    }
    await openAll();
  });

  test("11. clearing a closed field is a change, and so is a malformed value for it", async () => {
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg" });
    for (const field of FIELDS) expect((await setting(KEYS[field], "off")).status).toBe(200);
    const before = await stored(ids.ana);
    for (const [field, value] of [
      ["phoneNumber", null], ["phoneNumber", ""], ["telegramUsername", null], ["telegramUsername", ""],
      ["name", 123], ["name", null], ["name", ["Ana"]], ["phoneNumber", 1011112222], ["telegramUsername", 12345], ["telegramUsername", true],
    ] as Array<[Field, unknown]>) {
      const response = await selfPut({ [field]: value });
      expect([field, value, response.status]).toEqual([field, value, 403]);
      expect((await json(response)).field).toBe(field);
    }
    expect(await stored(ids.ana)).toEqual(before);
    await openAll();
  });

  test("11. the first closed field in name, phone, handle order is the one named", async () => {
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg" });
    await setting(KEYS.phoneNumber, "off");
    await setting(KEYS.telegramUsername, "off");
    const response = await selfPut({ telegramUsername: "other_tg", phoneNumber: "01099990000", name: "Free Name" });
    expect(response.status).toBe(403);
    expect((await json(response)).field).toBe("phoneNumber");
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana", phoneNumber: "01011112222", telegram: "ana_tg" });
    await openAll();
  });

  test("12. resubmitting a closed field's value gets 200, also when only normalization differs", async () => {
    await reset({ name: " Kim", phone: "01012345678", telegram: "handle1", verified: 1 });
    for (const field of FIELDS) await setting(KEYS[field], "off");
    const same = await selfPut({ name: "Kim", phoneNumber: "010-1234-5678", telegramUsername: "@handle1" });
    expect(same.status).toBe(200);
    expect(await json(same)).toEqual({ saved: true });
    // Nothing was written: the stored name keeps its space and the number stays verified.
    expect(await stored(ids.ana)).toEqual({ name: " Kim", phoneNumber: "01012345678", verified: 1, telegram: "handle1" });
    expect((await selfPut({ name: " Kim ", phoneNumber: "010 1234 5678", telegramUsername: "  handle1" })).status).toBe(200);
    expect((await selfPut({ name: " Kim" })).status).toBe(200);
    expect(await stored(ids.ana)).toEqual({ name: " Kim", phoneNumber: "01012345678", verified: 1, telegram: "handle1" });
    // An empty request and a request for stored empties are unchanged too.
    expect((await selfPut({})).status).toBe(200);
    await reset({ name: "Ana", phone: null, telegram: null });
    expect((await selfPut({ phoneNumber: null, telegramUsername: "" })).status).toBe(200);
    expect((await selfPut({ phoneNumber: "", telegramUsername: "   " })).status).toBe(200);
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana", phoneNumber: null, telegram: null });
    await openAll();
  });

  test("12. an unchanged closed field is not validated, and the open fields beside it still are", async () => {
    // A stored value that today's rules would refuse (set by SQL or older code) can be resubmitted.
    await reset({ name: "Ana", phone: "+821012345678", telegram: "abc" });
    await setting(KEYS.phoneNumber, "off");
    await setting(KEYS.telegramUsername, "off");
    expect((await selfPut({ phoneNumber: "+821012345678", telegramUsername: "abc", name: "Ana Two" })).status).toBe(200);
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana Two", phoneNumber: "+821012345678", telegram: "abc" });
    const bad = await selfPut({ phoneNumber: "+821012345678", name: "x".repeat(200) });
    expect(bad.status).toBe(400);
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana Two" });
    await openAll();
  });

  test("13. changing an open field and a closed field together gets 403 and changes neither", async () => {
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg" });
    await setting(KEYS.telegramUsername, "off");
    const response = await selfPut({ name: "Ana Open", telegramUsername: "ana_other" });
    expect(response.status).toBe(403);
    expect(await json(response)).toEqual(lockedBody("telegramUsername"));
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana", telegram: "ana_tg" });
    // The same request with the closed field resubmitted unchanged saves the open one.
    expect((await selfPut({ name: "Ana Open", telegramUsername: "@ana_tg" })).status).toBe(200);
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana Open", telegram: "ana_tg" });
    // A closed field that changes is refused before an open field is validated.
    const order = await selfPut({ name: "", telegramUsername: "ana_other" });
    expect(order.status).toBe(403);
    await openAll();
  });

  test("11. a refused request is audited as a failure of identity.user.self_profile_update", async () => {
    await reset({ name: "Ana", phone: null, telegram: null });
    await setting(KEYS.name, "off");
    const count = async (outcome: string) => (await db.prepare(
      "SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'identity.user.self_profile_update' AND target_user_id = ? AND outcome = ?",
    ).bind(ids.ana, outcome).first<{ n: number }>())!.n;
    const failures = await count("failure");
    expect((await selfPut({ name: "Nope" })).status).toBe(403);
    expect(await count("failure")).toBe(failures + 1);
    await openAll();
  });

  test("14. an administrator changes all three fields while all three are closed", async () => {
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg", verified: 1 });
    for (const field of FIELDS) await setting(KEYS[field], "off");
    const response = await adminPut(ids.ana, { name: "Ana By Admin", phoneNumber: "01044445555", telegramUsername: "@by_admin" });
    expect(response.status).toBe(200);
    expect(await stored(ids.ana)).toEqual({ name: "Ana By Admin", phoneNumber: "01044445555", verified: 1, telegram: "by_admin" });
    expect((await selfPut({ name: "Back" })).status).toBe(403);
    await openAll();
  });

  test("15. an impersonation session obeys the lock", async () => {
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg" });
    for (const field of FIELDS) await setting(KEYS[field], "off");
    const boss = h.client();
    expect((await boss("/api/auth/sign-in/username", { method: "POST", body: { username: "lockadmin", password: PASSWORD } })).status).toBe(200);
    const started = await boss("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: ids.ana } });
    expect(started.status).toBe(200);
    expect((await json(await boss("/api/me/profile"))).name).toBe("Ana");
    for (const field of FIELDS) {
      const response = await boss("/api/me/profile", { method: "PUT", body: { [field]: field === "phoneNumber" ? "01077778888" : "changed_by_proxy" } });
      expect(response.status).toBe(403);
      expect(await json(response)).toEqual(lockedBody(field));
    }
    // The impersonated session is not an administrator on the admin route either.
    expect((await boss(`/api/admin/users/${ids.ana}/profile`, { method: "PUT", body: { name: "Via Admin Route" } })).status).toBeGreaterThanOrEqual(401);
    expect((await boss("/api/auth/update-user", { method: "POST", body: { name: "Via Better Auth" } })).status).toBe(404);
    expect(await stored(ids.ana)).toMatchObject({ name: "Ana", phoneNumber: "01011112222", telegram: "ana_tg" });
    await openAll();
  });

  test("17. editable mirrors the settings, and is true for all three with nothing stored or set", async () => {
    await openAll();
    const view = await json(await h.ana("/api/me/profile"));
    expect(view.editable).toEqual({ name: true, phoneNumber: true, telegramUsername: true, picture: true, email: false, username: false });
    expect(Object.keys(view).sort()).toEqual(["editable", "email", "fields", "login", "name", "phoneNumber", "phoneVerified", "picture", "smsAvailable", "telegramUsername", "twoFactorEnabled"]);
    await setting(KEYS.phoneNumber, "off");
    expect((await json(await h.ana("/api/me/profile"))).editable).toEqual({ name: true, phoneNumber: false, telegramUsername: true, picture: true, email: false, username: false });
    await setting(KEYS.name, "off");
    await setting(KEYS.telegramUsername, "off");
    expect((await json(await h.ana("/api/me/profile"))).editable).toEqual({ name: false, phoneNumber: false, telegramUsername: false, picture: true, email: false, username: false });
    await setting(KEYS.phoneNumber, "on");
    expect((await json(await h.ana("/api/me/profile"))).editable).toEqual({ name: false, phoneNumber: true, telegramUsername: false, picture: true, email: false, username: false });
    await openAll();
  });

  test("17. the settings page lists the three keys in a profile group, with on as the default", async () => {
    const page = await json(await h.admin("/api/admin/settings"));
    expect(page.groups.find((group: { id: string }) => group.id === "profile")).toMatchObject({ label: "사용자가 직접 바꿀 수 있는 정보" });
    for (const field of FIELDS) {
      const entry = page.settings.find((item: { key: string }) => item.key === KEYS[field]);
      expect(entry).toMatchObject({ group: "profile", type: "enum", default: "on", value: "on", source: "default" });
      expect(entry.options).toEqual([{ value: "on", label: "사용자가 바꿈" }, { value: "off", label: "관리자만" }]);
    }
    expect((await setting(KEYS.name, "maybe")).status).toBe(400);
    expect(await json(await setting(KEYS.name, "off"))).toEqual({ key: KEYS.name, value: "off" });
    expect(await json(await resetSetting(KEYS.name))).toEqual({ key: KEYS.name, reset: true });
  });

  test("18. a stored off closes the field on the very next PUT with the settings cache warm, and a reset reopens it", async () => {
    await openAll();
    await reset({ name: "Ana", phone: null, telegram: null });
    // Warm the cache, then change the table behind it: only an uncached read can notice.
    expect((await json(await h.ana("/api/me/profile"))).editable.name).toBe(true);
    await db.prepare("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, 'off', ?, ?)").bind(KEYS.name, ids.admin, new Date().toISOString()).run();
    expect((await json(await h.ana("/api/me/profile"))).editable.name).toBe(true); // the page may lag
    const closed = await selfPut({ name: "Ana Lagging" });
    expect(closed.status).toBe(403);
    expect((await json(closed)).field).toBe("name");
    expect((await stored(ids.ana))!.name).toBe("Ana");
    await db.prepare("DELETE FROM app_settings WHERE key = ?").bind(KEYS.name).run();
    expect((await selfPut({ name: "Ana Reopened" })).status).toBe(200);
    expect((await stored(ids.ana))!.name).toBe("Ana Reopened");
    // And through the administrator's own routes.
    await json(await h.ana("/api/me/profile"));
    expect((await setting(KEYS.name, "off")).status).toBe(200);
    expect((await selfPut({ name: "Ana Again" })).status).toBe(403);
    expect((await resetSetting(KEYS.name)).status).toBe(200);
    expect((await selfPut({ name: "Ana Again" })).status).toBe(200);
    invalidateSettings(h.env);
    await openAll();
  });

  test("19. a stored value that is not on closes the field, a stored on opens it, and spaces around on are ignored", async () => {
    await reset({ name: "Ana", phone: null, telegram: null });
    const put = (value: string) => db.prepare(
      `INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
    ).bind(KEYS.name, value, ids.admin, new Date().toISOString()).run();
    for (const [value, status] of [["on", 200], [" on ", 200], ["off", 403], ["ON", 403], ["yes", 403], ["", 403], ["  ", 403], ["true", 403]] as const) {
      await put(value);
      expect([value, (await selfPut({ name: "Ana Probe" })).status]).toEqual([value, status]);
      await reset({ name: "Ana", phone: null, telegram: null });
    }
    await db.prepare("DELETE FROM app_settings").run();
    invalidateSettings(h.env);
  });

  test("20. a failing app_settings read during a self PUT gives 500 settings_unavailable and writes nothing", async () => {
    await openAll();
    await reset({ name: "Ana", phone: "01011112222", telegram: "ana_tg", verified: 1 });
    // Warm the overlay so the request reaches the route; only the lock's own read fails.
    expect((await h.ana("/api/me/profile")).status).toBe(200);
    h.failReads(true);
    try {
      const response = await selfPut({ name: "Never Written", telegramUsername: "never_written", phoneNumber: "01099990000" });
      expect(response.status).toBe(500);
      expect(await json(response)).toEqual({ error: UNAVAILABLE, reason: "settings_unavailable", traceId: response.headers.get("X-Trace-Id") });
      expect((await selfPut({})).status).toBe(500);
    } finally {
      h.failReads(false);
    }
    expect(await stored(ids.ana)).toEqual({ name: "Ana", phoneNumber: "01011112222", verified: 1, telegram: "ana_tg" });
    expect((await selfPut({ name: "Written Now" })).status).toBe(200);
    // The administrator's route never reads the lock.
    h.failReads(true);
    try {
      expect((await adminPut(ids.ana, { name: "Admin Unaffected" })).status).toBe(200);
    } finally {
      h.failReads(false);
    }
  });

  test("a self PUT cannot reach the administrator-only fields or other columns", async () => {
    await reset({ name: "Ana", phone: null, telegram: null });
    expect((await selfPut({ fields: { title: "Boss" }, role: "admin", email: "x@y.test" })).status).toBe(403);
    expect(await json(await adminGetProfile())).toMatchObject({ name: "Ana", email: "ana@lock.test", fields: {} });
    expect(await db.prepare('SELECT role FROM "user" WHERE id = ?').bind(ids.ana).first()).toMatchObject({ role: "user" });
  });
  const adminGetProfile = () => h.admin(`/api/admin/users/${ids.ana}/profile`);
});

describe("self-service lock through the other routes", () => {
  const realFetch = globalThis.fetch;
  const texts: Array<{ to: string; code: string }> = [];
  const h = harness("lockphone", { MFA_SMS_WEBHOOK_URL: "https://sms.test/send" });
  const { db, json, stored, setting, openAll, ids } = h;

  beforeAll(async () => {
    await h.bootstrap();
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "https://sms.test/send") { texts.push(JSON.parse(String(init?.body))); return new Response("{}", { status: 200 }); }
      return realFetch(input, init);
    }) as typeof fetch;
  });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("16. with the phone number closed, send-code and verify still verify the stored number", async () => {
    await h.adminPut(ids.ana, { phoneNumber: "01055556666", name: "Ana Phone", telegramUsername: "ana_phone" });
    // A number from before administrators' numbers counted as verified.
    await db.prepare('UPDATE "user" SET "phoneNumberVerified" = 0 WHERE id = ?').bind(ids.ana).run();
    await setting(KEYS.phoneNumber, "off");
    expect((await h.selfPut({ phoneNumber: "01011110000" })).status).toBe(403);
    const sent = await h.ana("/api/me/phone/send-code", { method: "POST", body: {} });
    expect(sent.status).toBe(200);
    expect(texts.at(-1)).toMatchObject({ to: "01055556666" });
    const verified = await h.ana("/api/me/phone/verify", { method: "POST", body: { code: texts.at(-1)!.code } });
    expect(verified.status).toBe(200);
    expect(await json(verified)).toEqual({ verified: true });
    expect(await stored(ids.ana)).toMatchObject({ phoneNumber: "01055556666", verified: 1, name: "Ana Phone", telegram: "ana_phone" });
    expect((await json(await h.ana("/api/me/profile"))).phoneVerified).toBe(true);
    // Resubmitting the verified number is not a change and does not unverify it.
    expect((await h.selfPut({ phoneNumber: "010-5555-6666" })).status).toBe(200);
    expect((await stored(ids.ana))!.verified).toBe(1);
    await openAll();
  });
});

describe("how the lock reads settings", () => {
  const h = harness("lockenv");
  const { db, ids } = h;
  beforeAll(async () => { await h.bootstrap(); });

  test("19. PROFILE_SELF_EDIT_NAME=yes in Env with no stored row closes name", async () => {
    await h.reset({ name: "Ana", phone: null, telegram: null });
    const env = h.env as unknown as Record<string, string | undefined>;
    try {
      env.PROFILE_SELF_EDIT_NAME = "yes";
      invalidateSettings(h.env);
      const response = await h.selfPut({ name: "Ana Env" });
      expect(response.status).toBe(403);
      expect(await h.json(response)).toMatchObject({ reason: "field_locked", field: "name" });
      expect((await h.json(await h.ana("/api/me/profile"))).editable).toEqual({ name: false, phoneNumber: true, telegramUsername: true, picture: true, email: false, username: false });
      expect((await h.selfPut({ telegramUsername: "env_tg_ok" })).status).toBe(200);
      // A stored row wins over the Env value, in both directions.
      expect((await h.setting(KEYS.name, "on")).status).toBe(200);
      expect((await h.selfPut({ name: "Ana Stored On" })).status).toBe(200);
      expect((await h.resetSetting(KEYS.name)).status).toBe(200);
      expect((await h.selfPut({ name: "Ana Env Again" })).status).toBe(403);
      // Spaces around on are ignored, and an Env value of only spaces counts as unset.
      env.PROFILE_SELF_EDIT_NAME = "  on ";
      expect((await h.selfPut({ name: "Ana Spaced On" })).status).toBe(200);
      env.PROFILE_SELF_EDIT_NAME = "   ";
      expect((await h.selfPut({ name: "Ana Blank Env" })).status).toBe(200);
      env.PROFILE_SELF_EDIT_PHONE_NUMBER = "off";
      expect((await h.selfPut({ phoneNumber: "01012123434" })).status).toBe(403);
      env.PROFILE_SELF_EDIT_PHONE_NUMBER = " off";
      expect((await h.selfPut({ phoneNumber: "01012123434" })).status).toBe(403);
    } finally {
      delete env.PROFILE_SELF_EDIT_NAME;
      delete env.PROFILE_SELF_EDIT_PHONE_NUMBER;
      await h.openAll();
    }
    expect((await h.selfPut({ name: "Ana Open Again" })).status).toBe(200);
  });

  test("a reset cannot be hidden by a stale overlay of the stored value", async () => {
    await db.prepare("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, 'off', ?, ?)").bind(KEYS.name, ids.admin, new Date().toISOString()).run();
    invalidateSettings(h.env);
    const overlay = await applySettings(h.env);
    expect((overlay as unknown as Record<string, string>).PROFILE_SELF_EDIT_NAME).toBe("off");
    expect((await selfEditLocks(overlay)).name).toBe(true);
    await db.prepare("DELETE FROM app_settings WHERE key = ?").bind(KEYS.name).run();
    expect(await selfEditLocks(overlay)).toEqual({ name: false, phoneNumber: false, telegramUsername: false, picture: false, email: true, username: true });
    // The deployment's own value still applies underneath.
    (h.env as unknown as Record<string, string>).PROFILE_SELF_EDIT_TELEGRAM_USERNAME = "no";
    try {
      expect(await selfEditLocks(overlay)).toEqual({ name: false, phoneNumber: false, telegramUsername: true, picture: false, email: true, username: true });
    } finally {
      delete (h.env as unknown as Record<string, string>).PROFILE_SELF_EDIT_TELEGRAM_USERNAME;
    }
  });

  test("deploymentEnv follows every overlay back to the Env nobody produced", async () => {
    const raw = { DB: h.env.DB, AUTH_BASE_URL: ORIGIN, PROFILE_SELF_EDIT_NAME: "yes" } as unknown as Env;
    expect(deploymentEnv(raw)).toBe(raw);
    await db.prepare("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, 'off', ?, ?)").bind(KEYS.phoneNumber, ids.admin, new Date().toISOString()).run();
    invalidateSettings(raw);
    const once = await applySettings(raw);
    const twice = await applySettings(once);
    expect(once).not.toBe(raw);
    expect(twice).not.toBe(once);
    expect((twice as unknown as Record<string, string>).PROFILE_SELF_EDIT_PHONE_NUMBER).toBe("off");
    expect(deploymentEnv(once)).toBe(raw);
    expect(deploymentEnv(twice)).toBe(raw);
    expect(deploymentEnv(twice) as unknown as Record<string, unknown>).not.toHaveProperty("PROFILE_SELF_EDIT_PHONE_NUMBER");
    await db.prepare("DELETE FROM app_settings").run();
    invalidateSettings(raw);
  });

  test("20. selfEditLocks rejects when the read fails and when it reports failure", async () => {
    h.failReads(true);
    try {
      await expect(selfEditLocks(h.env)).rejects.toThrow();
    } finally {
      h.failReads(false);
    }
    const bad = { ...h.env, DB: { prepare: () => ({ bind: () => ({ all: async () => ({ success: false, results: [] }) }) }) } } as unknown as Env;
    await expect(selfEditLocks(bad)).rejects.toThrow();
    const shapeless = { ...h.env, DB: { prepare: () => ({ bind: () => ({ all: async () => ({ success: true }) }) }) } } as unknown as Env;
    await expect(selfEditLocks(shapeless)).rejects.toThrow();
  });
});

describe("lockedChange", () => {
  const open = { name: false, phoneNumber: false, telegramUsername: false };
  const closed = { name: true, phoneNumber: true, telegramUsername: true };
  const current = { name: "Kim", phoneNumber: "01012345678" as string | null, telegramUsername: "handle1" as string | null };

  test("12. equal values are removed from the update and open fields pass through", () => {
    expect(lockedChange(closed, current, { name: " Kim ", phoneNumber: "010-1234-5678", telegramUsername: "@handle1" })).toEqual({ update: {} });
    expect(lockedChange({ ...closed, name: false }, current, { name: "New", phoneNumber: "01012345678" })).toEqual({ update: { name: "New" } });
    expect(lockedChange(open, current, { name: "New", telegramUsername: "x" })).toEqual({ update: { name: "New", telegramUsername: "x" } });
    expect(lockedChange(closed, current, { other: 1, fields: {} })).toEqual({ update: {} });
  });

  test("11. a different value names the first closed field in name, phone, handle order", () => {
    expect(lockedChange(closed, current, { telegramUsername: "other", phoneNumber: "01000000000", name: "Lee" })).toEqual({ field: "name" });
    expect(lockedChange(closed, current, { telegramUsername: "other", phoneNumber: "01000000000" })).toEqual({ field: "phoneNumber" });
    expect(lockedChange({ ...closed, phoneNumber: false }, current, { telegramUsername: "other", phoneNumber: "01000000000" })).toEqual({ field: "telegramUsername" });
  });

  test("an undefined normal form equals nothing, not even another undefined", () => {
    const broken = { name: 5 as unknown as string, phoneNumber: 7 as unknown as string, telegramUsername: 9 as unknown as string };
    expect(lockedChange(closed, broken, { name: 5 })).toEqual({ field: "name" });
    expect(lockedChange(closed, broken, { phoneNumber: 7 })).toEqual({ field: "phoneNumber" });
    expect(lockedChange(closed, broken, { telegramUsername: 9 })).toEqual({ field: "telegramUsername" });
    expect(lockedChange(closed, current, { name: 5 })).toEqual({ field: "name" });
    expect(lockedChange(closed, current, { name: undefined })).toEqual({ update: {} });
  });
});
