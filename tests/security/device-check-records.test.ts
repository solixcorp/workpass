import { describe, expect, test } from "bun:test";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { recordDeviceCheck, linkDeviceCheck } from "../../src/security/device-check-history";
import { cleanupFingerprintData } from "../../src/security/fingerprint-retention";
import { canAccessAdminSurface } from "../../src/security/delegated-rbac";
import { usageCycle, usageSummary } from "../../src/security/device-check-usage";
import { TestD1 } from "../helpers/test-d1";

const base = { AUTH_SECRET: "records-secret", AUTH_BASE_URL: "https://idp.test", FINGERPRINT_SERVER_API_KEY: "test" } as unknown as Env;

async function setup() {
  const db = new TestD1();
  const env = { ...base, DB: db as unknown as Env["DB"] };
  await ensureApplicationTables(env);
  return { db, env };
}

const risk = { action: "allow" as const, reasons: [], visitorDigest: "digest", networkDigest: null, countryCode: "KR" };
const request = () => Object.assign(new Request("https://idp.test", { headers: { "cf-connecting-ip": "203.0.113.7", "User-Agent": "Chrome" } }), { cf: { country: "KR", city: "Seoul", latitude: "37.5", longitude: "127.0", asn: 4766 } });

describe("our own record of device checks", () => {
  test("keeps no address, only the digests, and links to the sign-in", async () => {
    const { db, env } = await setup();
    const id = await recordDeviceCheck(env, { userId: "user", action: "login.password", request: request(), risk, openDigest: "open" });
    const row = await db.prepare("SELECT * FROM device_check_signals WHERE id = ?").bind(id).first<Record<string, unknown>>();
    expect(Object.values(row!)).not.toContain("203.0.113.7");
    expect(JSON.stringify(row)).not.toContain("203.0.113.7");
    expect(row).toMatchObject({ source: "open_source", open_digest: "open", visitor_digest: null, city_name: "Seoul", latitude: 37.5, asn: "AS4766", login_id: null, completed: 0 });
    await linkDeviceCheck(env, id, "login-1", "session-token", true);
    expect(await db.prepare("SELECT login_id, completed FROM device_check_signals WHERE id = ?").bind(id).first()).toEqual({ login_id: "login-1", completed: 0 });
    await linkDeviceCheck(env, id, null, "session-token", false);
    expect(await db.prepare("SELECT login_id, completed FROM device_check_signals WHERE id = ?").bind(id).first()).toEqual({ login_id: "login-1", completed: 1 });
  });

  test("is cleaned up after 180 days, like the sign-in history", async () => {
    const { db, env } = await setup();
    const id = await recordDeviceCheck(env, { userId: "user", action: "login.password", request: request(), risk });
    await db.prepare("UPDATE device_check_signals SET checked_at = ? WHERE id = ?").bind(new Date(Date.now() - 179 * 86_400_000).toISOString(), id).run();
    await db.prepare("INSERT INTO device_check_seen_events (event_id, seen_at) VALUES ('old', ?), ('new', ?)").bind(new Date(Date.now() - 3 * 86_400_000).toISOString(), new Date().toISOString()).run();
    await cleanupFingerprintData(env);
    expect(await db.prepare("SELECT COUNT(*) AS n FROM device_check_signals").first()).toEqual({ n: 1 });
    expect((await db.prepare("SELECT event_id FROM device_check_seen_events").all()).results).toEqual([{ event_id: "new" }]);
    await cleanupFingerprintData(env, new Date(Date.now() + 2 * 86_400_000));
    expect(await db.prepare("SELECT COUNT(*) AS n FROM device_check_signals").first()).toEqual({ n: 0 });
  });

  test("goes with the account when it is removed", async () => {
    const db = new TestD1();
    const env = { ...base, DB: db as unknown as Env["DB"] };
    db.inner.exec('CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT)');
    await ensureApplicationTables(env);
    db.inner.exec(`INSERT INTO "user" (id, email) VALUES ('gone', 'gone@test'), ('kept', 'kept@test')`);
    for (const userId of ["gone", "kept"]) await recordDeviceCheck(env, { userId, action: "login.password", request: request(), risk });
    db.inner.exec(`DELETE FROM "user" WHERE id = 'gone'`);
    expect((await db.prepare("SELECT user_id FROM device_check_signals").all()).results).toEqual([{ user_id: "kept" }]);
  });

  test("the schema is additive: a second migration changes nothing, and the old tables are untouched", async () => {
    const { db, env } = await setup();
    const before = (await db.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all()).results;
    await ensureApplicationTables(env);
    expect((await db.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").all()).results).toEqual(before);
    for (const table of ["auth_device_observations", "login_history", "fingerprint_event_claims", "trusted_devices"]) {
      expect(JSON.stringify(before.find((row) => (row as { name: string }).name === table))).not.toContain("device_check");
    }
  });
});

describe("the usage month", () => {
  test("starts on the plan's billing day, in UTC", () => {
    const day15 = { ...base, FINGERPRINT_BILLING_DAY: "15" } as Env;
    expect(usageCycle(day15, new Date("2026-12-14T23:59:59Z"))).toMatchObject({ cycle: "2026-11-15" });
    expect(usageCycle(day15, new Date("2026-12-15T00:00:00Z")).endsAt.toISOString()).toBe("2027-01-15T00:00:00.000Z");
    expect(usageCycle(base, new Date("2027-01-01T00:00:00Z"))).toMatchObject({ cycle: "2027-01-01" });
    expect(usageCycle(base, new Date("2026-12-31T23:59:59Z"))).toMatchObject({ cycle: "2026-12-01" });
  });

  test("is shown as not configured without a server key", async () => {
    const { env } = await setup();
    expect(await usageSummary({ ...env, FINGERPRINT_SERVER_API_KEY: "" })).toMatchObject({ configured: false, used: 0, limit: 1000 });
    expect(await usageSummary(env)).toMatchObject({ configured: true, limit: 1000, percent: 0 });
  });
});

describe("who may read what", () => {
  test("the count: the roles that read usage; one sign-in's device: the roles that read sign-in history", () => {
    const can = (roles: string[], path: string, method = "GET") => canAccessAdminSurface(roles, method, path);
    expect(can(["auditor"], "/api/admin/usage/device-checks")).toBeTrue();
    expect(can(["helpdesk"], "/api/admin/usage/device-checks")).toBeFalse();
    expect(can(["app_admin"], "/api/admin/usage/device-checks")).toBeFalse();
    expect(can(["auditor"], "/api/admin/usage/device-checks/fallback", "PUT")).toBeFalse();
    for (const roles of [["auditor"], ["helpdesk"]]) {
      expect(can(roles, "/api/admin/users/u/sign-ins/l/device-signals")).toBe(can(roles, "/api/admin/users/u/devices"));
    }
    expect(can(["app_admin"], "/api/admin/users/u/sign-ins/l/device-signals")).toBeFalse();
  });
});
