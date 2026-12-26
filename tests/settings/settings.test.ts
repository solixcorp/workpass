import { beforeAll, describe, expect, spyOn, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { normalizeSettingValue, settingDefinition } from "../../src/settings/registry";
import { createTestD1 } from "../test-d1";
import { applySettings, invalidateSettings, resolveSettings, saveSetting } from "../../src/settings/store";
import { ensureApplicationTables } from "../../src/db/schema";
import { mfaPolicy, passkeyAllowed } from "../../src/mfa/policy";
import { selfEditLocks } from "../../src/users/profile-lock";
import { createAuth } from "../../src/auth/config";
import { openStepUpChallenge } from "../../src/security/step-up";

const ORIGIN = "http://127.0.0.1:8787";

function testEnv(db: D1Database): Env {
  return {
    DB: db,
    AUTH_SECRET: "settings-test-secret-0123456789abcdef-012345",
    AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true",
    MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true",
    ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    FINGERPRINT_PUBLIC_API_KEY: "public-key-for-tests",
    FINGERPRINT_REGION: "eu",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  } as unknown as Env;
}

const run = (request: Request, env: Env) =>
  mod.fetch(request, env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);

const ADMIN_LOGO = "/api/admin/organization/logo";
const PUBLIC_LOGO = "/api/config/organization/logo";
const PNG = Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a);
const JPEG = Uint8Array.of(0xff, 0xd8, 0xff, 0xe0);
const WEBP = new TextEncoder().encode("RIFF\0\0\0\0WEBP");
const SVG = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>');

function logoForm(bytes: Uint8Array<ArrayBuffer> = PNG, declaredType = "image/png"): FormData {
  const form = new FormData();
  form.set("file", new File([bytes], "logo", { type: declaredType }));
  return form;
}

function logoBucket() {
  const objects = new Map<string, Uint8Array<ArrayBuffer>>();
  return {
    objects,
    async put(key: string, bytes: Uint8Array<ArrayBuffer>) {
      objects.set(key, bytes.slice());
      return { key };
    },
    async head(key: string) { return objects.has(key) ? { key } : null; },
    async get(key: string) {
      const bytes = objects.get(key);
      return bytes ? { body: new Blob([bytes]).stream() } : null;
    },
    async delete(key: string) { objects.delete(key); },
  };
}

describe("normalizeSettingValue", () => {
  test("enforces the registry's types and ranges", () => {
    const ttl = settingDefinition("activation.token_ttl_minutes")!;
    expect(normalizeSettingValue(ttl, 60)).toBe("60");
    expect(normalizeSettingValue(ttl, " 90 ")).toBe("90");
    expect(() => normalizeSettingValue(ttl, 1)).toThrow();
    expect(() => normalizeSettingValue(ttl, 999999)).toThrow();
    expect(() => normalizeSettingValue(ttl, 10.5)).toThrow();
    expect(() => normalizeSettingValue(ttl, "abc")).toThrow();
    const mfa = settingDefinition("mfa.require")!;
    expect(normalizeSettingValue(mfa, "everyone")).toBe("everyone");
    expect(() => normalizeSettingValue(mfa, "yolo")).toThrow();
    expect(settingDefinition("fingerprint.mode")).toBeNull();
  });
});

describe("settings read failures", () => {
  async function fixture() {
    const { db } = createTestD1();
    let failing = false;
    let reads = 0;
    const env = testEnv(new Proxy(db, { get(target, key) {
      if (key === "prepare") return (sql: string) => {
        if (sql.includes("FROM app_settings")) {
          reads++;
          if (failing) throw new Error("D1 temporarily unavailable");
        }
        return target.prepare(sql);
      };
      return Reflect.get(target, key);
    } }));
    await ensureApplicationTables(env);
    return { env, fail(value: boolean) { failing = value; }, reads: () => reads };
  }

  test("cold read failure rejects requests, is not cached, and recovers", async () => {
    const f = await fixture();
    f.fail(true);
    await expect(applySettings(f.env)).rejects.toThrow("unavailable");
    await expect(resolveSettings(f.env)).rejects.toThrow("unavailable");
    const response = await run(new Request(`${ORIGIN}/api/config/login`), f.env);
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: "Internal server error", traceId: response.headers.get("X-Trace-Id") });
    expect(f.reads()).toBe(3);
    f.fail(false);
    await saveSetting(f.env, "mfa.require", "everyone", "admin");
    expect((await applySettings(f.env)).MFA_REQUIRE).toBe("everyone");
  });

  test("expired cache and forced refresh retain administrator security overrides", async () => {
    const f = await fixture();
    for (const [key, value] of [
      ["mfa.require", "everyone"],
      ["login.allow_passkey", "off"], ["mfa.allow_totp", "off"],
      ["step_up.challenge_ttl_seconds", "300"], ["activation.token_ttl_minutes", "5"],
    ]) await saveSetting(f.env, key!, value!, "admin");
    await applySettings(f.env);
    f.fail(true);
    const now = Date.now();
    const clock = spyOn(Date, "now").mockReturnValue(now + 31_000);
    try {
      const effective = await applySettings(f.env);
      expect(mfaPolicy(effective)).toMatchObject({ require: "everyone", allow: { totp: false } });
      expect(passkeyAllowed(effective)).toBe(false);
      expect(effective.STEP_UP_CHALLENGE_TTL_SECONDS).toBe("300");
      expect(effective.ACTIVATION_TOKEN_TTL_MINUTES).toBe("5");
      const reads = f.reads();
      await applySettings(f.env);
      expect(f.reads()).toBe(reads); // outage retry is also bounded by the TTL
      expect((await resolveSettings(f.env)).find((s) => s.definition.key === "mfa.require"))
        .toMatchObject({ value: "everyone", source: "admin" });
      invalidateSettings(f.env);
      expect((await applySettings(f.env)).MFA_REQUIRE).toBe("everyone");
      f.fail(false);
      await saveSetting(f.env, "mfa.require", "admins", "admin");
      expect((await applySettings(f.env)).MFA_REQUIRE).toBe("admins");
    } finally {
      clock.mockRestore();
    }
  });

  test("explicit missing table permits migration but never caches startup defaults", async () => {
    const { db } = createTestD1();
    const env = testEnv(db);
    expect(await applySettings(env)).toBe(env);
    await ensureApplicationTables(env);
    await db.prepare("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES ('mfa.require', 'everyone', 'admin', 'now')").run();
    expect((await applySettings(env)).MFA_REQUIRE).toBe("everyone");
    await db.prepare("DROP TABLE app_settings").run();
    invalidateSettings(env);
    expect((await applySettings(env)).MFA_REQUIRE).toBe("everyone");
  });
});

describe("admin settings", () => {
  const { db } = createTestD1();
  const env = testEnv(db);
  const jar = new Map<string, string>();

  async function call(path: string, init?: {
    method?: string; body?: unknown; origin?: boolean; headers?: Record<string, string>;
    cookies?: boolean; session?: Map<string, string>;
  }) {
    const session = init?.session ?? jar;
    const headers: Record<string, string> = { ...(init?.headers ?? {}) };
    if (init?.cookies !== false && session.size) headers.Cookie = [...session].map(([k, v]) => `${k}=${v}`).join("; ");
    if (init?.origin !== false && init?.method && init.method !== "GET") headers.Origin = ORIGIN;
    const form = init?.body instanceof FormData ? init.body : undefined;
    if (init?.body !== undefined && !form) headers["Content-Type"] = "application/json";
    const response = await run(new Request(`${ORIGIN}${path}`, {
      method: init?.method ?? "GET",
      headers,
      body: form ?? (init?.body === undefined ? undefined : JSON.stringify(init.body)),
    }), env);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!;
      const i = pair.indexOf("=");
      if (i > 0) session.set(pair.slice(0, i), pair.slice(i + 1));
    }
    return response;
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    expect((await call("/api/admin/bootstrap", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@settings.test", name: "Admin", username: "setadmin", password: "SettingsOnly-7d9Kpw9zL2" },
    })).status).toBe(201);
    expect((await call("/api/auth/sign-in/username", {
      method: "POST", body: { username: "setadmin", password: "SettingsOnly-7d9Kpw9zL2" },
    })).status).toBe(200);
  });

  test("requires an administrator", async () => {
    expect((await call("/api/admin/settings", { cookies: false })).status).toBe(401);
    expect((await call("/api/admin/settings/step_up.challenge_ttl_seconds", {
      method: "PUT", cookies: false, body: { value: 600 },
    })).status).toBe(401);
  });

  test("lists the registry with each value's source", async () => {
    const body = await (await call("/api/admin/settings")).json() as any;
    expect(body.groups.map((g: any) => g.id)).toContain("step-up");
    const ttl = body.settings.find((s: any) => s.key === "step_up.challenge_ttl_seconds");
    expect(ttl).toMatchObject({ value: "900", source: "default", unit: "초", min: 300, max: 3600 });
    const confidence = body.settings.find((s: any) => s.key === "fingerprint.min_confidence");
    expect(confidence.step).toBe(0.05);
    expect(confidence.options.map((o: any) => o.value)).toEqual(["0.95", "0.7", "0.5"]);
  });

  test("a stored value overrides the default, is audited, and can be reset", async () => {
    const put = await call("/api/admin/settings/step_up.challenge_ttl_seconds", { method: "PUT", body: { value: 600 } });
    expect(put.status).toBe(200);
    let body = await (await call("/api/admin/settings")).json() as any;
    expect(body.settings.find((s: any) => s.key === "step_up.challenge_ttl_seconds")).toMatchObject({ value: "600", source: "admin" });

    const audited = await db.prepare(
      "SELECT outcome FROM audit_events WHERE event_type = 'admin.setting.updated' ORDER BY log_pos DESC LIMIT 1",
    ).first<{ outcome: string }>();
    expect(audited?.outcome).toBe("success");

    expect((await call("/api/admin/settings/step_up.challenge_ttl_seconds", { method: "DELETE" })).status).toBe(200);
    body = await (await call("/api/admin/settings")).json() as any;
    expect(body.settings.find((s: any) => s.key === "step_up.challenge_ttl_seconds")).toMatchObject({ value: "900", source: "default" });
  });

  test.each([
    ["session.lifetime_hours", "SESSION_LIFETIME_HOURS", "24", ["8", "24", "72", "168"], "신뢰하지 않은 기기의 로그인 기간"],
    ["session.trusted_days", "SESSION_TRUSTED_DAYS", "30", ["7", "14", "30", "90"], "신뢰한 기기의 로그인 기간"],
    ["session.app_days", "SESSION_APP_DAYS", "10", ["1", "7", "10", "14", "30"], "설치한 앱의 로그인 기간"],
  ] as const)("lets administrators choose the configured durations for %s", async (key, variable, defaultValue, options, label) => {
    const body = await (await call("/api/admin/settings")).json() as any;
    const setting = body.settings.find((item: any) => item.key === key);
    expect(setting).toMatchObject({ group: "login", label, value: defaultValue, source: "default" });
    expect(setting.options.map((option: any) => option.value)).toEqual([...options]);
    const path = `/api/admin/settings/${key}`;
    expect((await call(path, { method: "PUT", body: { value: "999" } })).status).toBe(400);
    try {
      expect((await call(path, { method: "PUT", body: { value: options[0] } })).status).toBe(200);
      expect((await applySettings(env))[variable]).toBe(options[0]);
    } finally {
      expect((await call(path, { method: "DELETE" })).status).toBe(200);
    }
  });

  test("rejects unknown keys and out-of-range values", async () => {
    expect((await call("/api/admin/settings/AUTH_SECRET", { method: "PUT", body: { value: "x" } })).status).toBe(404);
    expect((await call("/api/admin/settings/step_up.challenge_ttl_seconds", { method: "PUT", body: { value: 5 } })).status).toBe(400);
    expect((await call("/api/admin/settings/mfa.require", { method: "PUT", body: { value: "bogus" } })).status).toBe(400);
    // Device assessment is not a setting: there is no mode to switch.
    expect((await call("/api/admin/settings/fingerprint.mode", { method: "PUT", body: { value: "enforce" } })).status).toBe(404);
  });

  test("23. a stored row for an unregistered key is ignored everywhere and cannot be changed or reset", async () => {
    // Pins what a release that does not know a key does with its row (a rollback keeps profile.self_edit_picture this way).
    const key = "profile.self_edit_unregistered";
    invalidateSettings(env);
    const before = { ...(await applySettings(env)) };
    await db.prepare("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, 'off', 'someone', '2026-01-01T00:00:00Z')").bind(key).run();
    invalidateSettings(env);
    expect({ ...(await applySettings(env)) }).toEqual(before);
    const listed = await (await call("/api/admin/settings")).json() as any;
    expect(listed.settings.map((s: any) => s.key)).not.toContain(key);
    expect(await selfEditLocks(env)).toEqual({ name: false, phoneNumber: false, telegramUsername: false, picture: false, email: true, username: true });
    expect((await call(`/api/admin/settings/${key}`, { method: "PUT", body: { value: "on" } })).status).toBe(404);
    expect((await call(`/api/admin/settings/${key}`, { method: "DELETE" })).status).toBe(404);
    expect(await db.prepare("SELECT value FROM app_settings WHERE key = ?").bind(key).first()).toEqual({ value: "off" });
    await db.prepare("DELETE FROM app_settings WHERE key = ?").bind(key).run();
    invalidateSettings(env);
  });

  test("the organization name is a validated text setting that reaches the login config", async () => {
    expect((await call("/api/admin/settings/organization.name", { method: "PUT", body: { value: "" } })).status).toBe(400);
    expect((await call("/api/admin/settings/organization.name", { method: "PUT", body: { value: "x".repeat(65) } })).status).toBe(400);
    expect((await call("/api/admin/settings/organization.name", { method: "PUT", body: { value: "  Acme Korea  " } })).status).toBe(200);
    const config = await (await call("/api/config/login", { cookies: false })).json() as any;
    expect(config.organization.name).toBe("Acme Korea");
    expect((await call("/api/admin/settings/organization.name", { method: "DELETE" })).status).toBe(200);
  });

  describe("organization logo", () => {
    const installBucket = () => {
      const bucket = logoBucket();
      env.APPLICATION_ICONS = bucket as unknown as R2Bucket;
      return bucket;
    };
    const upload = (body: FormData = logoForm()) => call(ADMIN_LOGO, { method: "PUT", body });
    const remove = () => call(ADMIN_LOGO, { method: "DELETE" });
    const publicLogo = (path = PUBLIC_LOGO) => call(path, { cookies: false });
    async function loginOrganization() {
      const response = await call("/api/config/login", { cookies: false });
      expect(response.status).toBe(200);
      return (await response.json() as { organization: { name: string; logo: string | null } }).organization;
    }
    async function uploadedPath(form?: FormData) {
      const response = await upload(form);
      expect(response.status).toBe(200);
      const { logo } = await response.json() as { logo: string };
      expect(logo).toMatch(/^\/api\/config\/organization\/logo\?v=[0-9a-f]{24}$/);
      return logo;
    }

    test("uploads, replaces and removes the public logo and returns its current URL in login config", async () => {
      const bucket = installBucket();
      expect(await loginOrganization()).toEqual({ name: "Solix Corporation", logo: null });
      expect((await publicLogo()).status).toBe(404);
      const first = await uploadedPath(logoForm(PNG, "text/plain"));
      expect((await loginOrganization()).logo).toBe(first);
      const png = await publicLogo(first);
      expect(png.status).toBe(200);
      expect(png.headers.get("content-type")).toBe("image/png");
      expect(png.headers.get("x-content-type-options")).toBe("nosniff");
      expect(new Uint8Array(await png.arrayBuffer())).toEqual(PNG);

      const second = await uploadedPath(logoForm(SVG, "image/png"));
      expect(second).not.toBe(first);
      expect((await loginOrganization()).logo).toBe(second);
      expect((await publicLogo(first)).status).toBe(404);
      expect(bucket.objects.size).toBe(1);
      const svg = await publicLogo();
      expect(svg.status).toBe(200);
      expect(svg.headers.get("content-type")).toBe("image/svg+xml");
      expect(svg.headers.get("content-security-policy")).toContain("default-src 'none'");
      expect(svg.headers.get("content-security-policy")).toContain("sandbox");
      expect(new Uint8Array(await svg.arrayBuffer())).toEqual(SVG);
      expect(await uploadedPath(logoForm(SVG))).toBe(second);

      const settings = await (await call("/api/admin/settings")).json() as { settings: Array<{ key: string }> };
      expect(settings.settings.map(({ key }) => key)).not.toContain("organization.logo");
      expect((await call("/api/admin/settings/organization.logo", { method: "PUT", body: { value: "arbitrary" } })).status).toBe(404);
      expect((await call("/api/admin/settings/organization.logo", { method: "DELETE" })).status).toBe(404);

      for (const [bytes, type] of [[JPEG, "image/jpeg"], [WEBP, "image/webp"]] as const) {
        const path = await uploadedPath(logoForm(bytes));
        expect((await publicLogo(path)).headers.get("content-type")).toBe(type);
      }
      for (let attempt = 0; attempt < 2; attempt++) {
        const response = await remove();
        expect(response.status).toBe(200);
        expect(await response.json()).toEqual({ logo: null });
      }
      expect(bucket.objects.size).toBe(0);
      expect((await publicLogo()).status).toBe(404);
      expect((await loginOrganization()).logo).toBeNull();
      const audit = await db.prepare(`SELECT DISTINCT event_type AS type, outcome FROM audit_events
        WHERE request_path = ? ORDER BY type`).bind(ADMIN_LOGO).all<{ type: string; outcome: string }>();
      expect(audit.results).toEqual([
        { type: "admin.organization.logo.deleted", outcome: "success" },
        { type: "admin.organization.logo.updated", outcome: "success" },
      ]);
    });

    test("rejects disguised content, GIF and oversize images with Korean errors", async () => {
      const bucket = installBucket();
      const text = new TextEncoder();
      for (const bytes of [text.encode("not an image"), text.encode("GIF89a"), new Uint8Array(1024 * 1024 + 1)]) {
        const response = await upload(logoForm(bytes));
        expect(response.status).toBe(400);
        expect(await response.json()).toEqual({ error: expect.stringMatching(/[가-힣]/) });
      }
      expect(bucket.objects.size).toBe(0);
    });

    test("requires the settings editor's administrator session, origin and step-up", async () => {
      installBucket();
      const session = new Map<string, string>();
      const credentials = { username: "logomember", password: "SettingsOnly-member-75HpF" };
      await createAuth(env).api.createUser({ body: {
        email: "logo-member@settings.test", name: "Logo Member", password: credentials.password,
        role: "user", data: { username: credentials.username, emailVerified: true },
      } });
      expect((await call("/api/auth/sign-in/username", { method: "POST", body: credentials, session })).status).toBe(200);
      for (const method of ["PUT", "DELETE"]) {
        const body = method === "PUT" ? logoForm() : undefined;
        expect((await call(ADMIN_LOGO, { method, body, cookies: false })).status).toBe(401);
        expect((await call(ADMIN_LOGO, { method, body, session })).status).toBe(403);
        const crossOrigin = await call(ADMIN_LOGO, { method, body, origin: false, headers: { Origin: "https://other.test" } });
        expect(crossOrigin.status).toBe(403);
        expect(await crossOrigin.json()).toEqual({ error: "Invalid origin" });
      }
      const admin = await db.prepare(`SELECT session.token, "user".id FROM session JOIN "user" ON "user".id = session.userId
        WHERE "user".username = 'setadmin'`).first<{ token: string; id: string }>();
      await openStepUpChallenge({ env, sessionToken: admin!.token, userId: admin!.id, reasons: ["risk"], requestPath: ADMIN_LOGO });
      try {
        for (const response of [await upload(), await remove()]) {
          expect(response.status).toBe(403);
          expect(await response.json()).toEqual({ error: "Additional verification is required" });
        }
      } finally {
        await db.prepare("DELETE FROM session_step_up_requirements WHERE session_token = ?").bind(admin!.token).run();
      }
    });

    test("binding and unreadable logo state return the documented fallbacks", async () => {
      delete env.APPLICATION_ICONS;
      expect((await upload()).status).toBe(503);
      expect((await remove()).status).toBe(503);
      expect((await publicLogo()).status).toBe(404);
      expect((await loginOrganization()).logo).toBeNull();

      const bucket = installBucket();
      const path = await uploadedPath();
      const read = spyOn(bucket, "head").mockRejectedValueOnce(new Error("R2 unavailable"));
      try {
        expect((await loginOrganization()).logo).toBeNull();
        expect((await loginOrganization()).logo).toBe(path);
      } finally {
        read.mockRestore();
      }
      bucket.objects.clear();
      expect((await loginOrganization()).logo).toBeNull();
      expect((await publicLogo(path)).status).toBe(404);
      expect((await remove()).status).toBe(200);
    });

    test("R2 and audit write failures leave the previous logo serving", async () => {
      const bucket = installBucket();
      const previous = await uploadedPath();
      const write = spyOn(bucket, "put").mockRejectedValueOnce(new Error("R2 unavailable"));
      try {
        expect((await upload(logoForm(SVG))).status).toBe(500);
      } finally {
        write.mockRestore();
      }
      expect((await loginOrganization()).logo).toBe(previous);
      await db.exec(`CREATE TRIGGER reject_logo_audit BEFORE INSERT ON audit_events
        WHEN NEW.event_type = 'admin.organization.logo.updated' AND NEW.outcome = 'success'
        BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
      try {
        expect((await upload(logoForm(SVG))).status).toBe(500);
        expect((await loginOrganization()).logo).toBe(previous);
        const response = await publicLogo(previous);
        expect(response.status).toBe(200);
        expect(new Uint8Array(await response.arrayBuffer())).toEqual(PNG);
      } finally {
        await db.exec("DROP TRIGGER reject_logo_audit");
        expect((await remove()).status).toBe(200);
        delete env.APPLICATION_ICONS;
      }
    });
  });

  test("the login config offers device assessment once the server key exists, and break-glass turns it off", async () => {
    const before = await (await call("/api/config/login", { cookies: false })).json() as any;
    expect(before.fingerprint).toBeNull();
    env.FINGERPRINT_SERVER_API_KEY = "server-key-for-tests";
    const after = await (await call("/api/config/login", { cookies: false })).json() as any;
    expect(after.fingerprint).toEqual({ publicKey: "public-key-for-tests", region: "eu", endpoint: null });
    env.FINGERPRINT_BREAK_GLASS = "true";
    invalidateSettings(env);
    const recovered = await (await call("/api/config/login", { cookies: false })).json() as any;
    expect(recovered.fingerprint).toBeNull();
    delete env.FINGERPRINT_BREAK_GLASS;
    delete (env as { FINGERPRINT_SERVER_API_KEY?: string }).FINGERPRINT_SERVER_API_KEY;
    invalidateSettings(env);
  });
});
