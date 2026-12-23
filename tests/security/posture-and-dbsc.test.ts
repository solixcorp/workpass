import { describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { ensureDevicePostureSchema } from "../../src/posture/schema";
import { devicePostureAdminRoutes, devicePostureIngestRoutes, evaluateDevicePostureGate } from "../../src/posture/routes";
import { WORKPASS_SLUG, workpassClientId } from "../../src/auth/workpass";
import { checkOidcAccess } from "../../src/access/oidc-gate";
import { listVisibleApplications } from "../../src/applications/store";
import { harness } from "./hardening-harness";
import { enforceHardwareBoundSession, ensureDbscSchema } from "../../src/security/dbsc";
import { TestD1 } from "../helpers/test-d1";
import { ensureApplicationTables } from "../../src/db/schema";

const secret = "wpp-a-long-random-ingest-token-for-tests";
function envFor(db: TestD1, extra: Record<string, string> = {}): Env {
  return { DB: db as unknown as Env["DB"], AUTH_SECRET: "test-secret-012345678901234567890123456789", AUTH_BASE_URL: "https://idp.test", ...extra } as unknown as Env;
}
async function postureSetup() {
  const db = new TestD1(); const env = envFor(db); await ensureApplicationTables(env); await ensureDevicePostureSchema(env);
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret)))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  await db.prepare("INSERT INTO device_posture_providers (id,slug,name,vendor,webhook_secret_hash,created_by,created_at) VALUES ('p1','edr','EDR','crowdstrike',?,'admin',?)").bind(digest, new Date().toISOString()).run();
  return { db, env };
}
const report = (overrides: Record<string, unknown> = {}) => ({ deviceSerial: "serial-1", userEmail: "person@example.test", osFamily: "macos", osVersion: "14.4", diskEncrypted: true, firewallEnabled: true, edrHealthy: true, managed: true, riskScore: 5, ...overrides });
async function ingest(env: Env, reports: unknown[]) {
  return devicePostureIngestRoutes.request("/posture/ingest/edr", { method: "POST", headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" }, body: JSON.stringify({ reports }) }, env);
}

describe("EDR and MDM posture gate", () => {
  test("ingests compliant devices and permits them under enforcement", async () => {
    const { db, env } = await postureSetup();
    expect((await ingest(env, [report()])).status).toBe(200);
    await db.prepare("INSERT INTO device_posture_policies (subject,updated_by,updated_at) VALUES ('app:payroll','admin',?)").bind(new Date().toISOString()).run();
    expect(await evaluateDevicePostureGate(env, { userId: "u1", userEmail: "person@example.test", subject: "app:payroll", deviceSerial: "serial-1" })).toEqual({ allowed: true, mode: "enforce", reasons: [] });
  });
  test("blocks unencrypted disk, observes noncompliance, and blocks expired reports", async () => {
    const { db, env } = await postureSetup(); await ingest(env, [report({ diskEncrypted: false })]);
    await db.prepare("INSERT INTO device_posture_policies (subject,updated_by,updated_at) VALUES ('global','admin',?)").bind(new Date().toISOString()).run();
    const blocked = await evaluateDevicePostureGate(env, { userId: "u1", userEmail: "person@example.test", subject: "app:x" });
    expect(blocked.allowed).toBe(false); expect(blocked.reasons).toContain("disk_not_encrypted");
    await db.prepare("UPDATE device_posture_policies SET enforcement_mode='observe' WHERE subject='global'").run();
    expect((await evaluateDevicePostureGate(env, { userId: "u1", userEmail: "person@example.test", subject: "app:x" })).allowed).toBe(true);
    await db.prepare("UPDATE device_posture_reports SET expires_at='2000-01-01T00:00:00.000Z'").run();
    const expired = await evaluateDevicePostureGate(env, { userId: "u1", userEmail: "person@example.test", subject: "app:x" });
    expect(expired.reasons).toContain("missing_or_expired_report");
  });
});

describe("device rules and WorkPass itself", () => {
  test("no rule keeps anyone out of WorkPass, while other apps follow it", async () => {
    const h = harness(); await h.setup(); await ensureDevicePostureSchema(h.env);
    const workpass = await workpassClientId(h.env);
    const now = new Date().toISOString();
    await h.db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES ('other', 'other', 'Other', 'oidc', 'other-client', 1, 'admin', ?, ?)").bind(now, now).run();
    const session = { user: { id: h.adminId(), role: "user,admin" }, session: { token: h.admin.token() } };
    const rule = (subject: string) => h.db.prepare("INSERT INTO device_posture_policies (subject,enforcement_mode,updated_by,updated_at) VALUES (?,'enforce','admin',?)").bind(subject, now).run();
    expect(await checkOidcAccess(h.env, "other-client", session)).toBeNull();
    // By the rule for every app, then by one stored for WorkPass itself.
    for (const subject of ["global", `oidc:${workpass}`]) {
      await rule(subject);
      expect(await checkOidcAccess(h.env, workpass, session)).toBeNull();
      expect((await checkOidcAccess(h.env, "other-client", session))?.status).toBe(403);
    }
    // The portal's list and the entitlements ask by slug.
    await rule(`app:${WORKPASS_SLUG}`);
    const visible = (await listVisibleApplications(h.env, h.adminId())).map((app) => app.slug);
    expect(visible).toContain(WORKPASS_SLUG);
    expect(visible).not.toContain("other");
  });
  test("a rule for WorkPass cannot be saved", async () => {
    const h = harness(); await h.setup(); await ensureDevicePostureSchema(h.env);
    const cookie = [...h.admin.jar].map(([key, value]) => `${key}=${value}`).join("; ");
    const put = (subject: string) => devicePostureAdminRoutes.request(`${h.env.AUTH_BASE_URL}/device-posture-policies/${encodeURIComponent(subject)}`, {
      method: "PUT", headers: { cookie, origin: h.env.AUTH_BASE_URL, "content-type": "application/json" },
      body: JSON.stringify({ enforcementMode: "observe", allowedOsFamilies: [], maxRiskScore: 50 }),
    }, h.env);
    for (const subject of [`oidc:${await workpassClientId(h.env)}`, `app:${WORKPASS_SLUG}`]) {
      const refused = await put(subject);
      expect(refused.status).toBe(400);
      expect((await refused.json() as { error: string }).error).toContain("WorkPass");
    }
    for (const subject of ["global", "oidc:other-client"]) expect((await put(subject)).status).toBe(200);
  });
});

describe("hardware bound session enforcement", () => {
  test("accepts the valid proof cookie and rejects a copied session cookie alone", async () => {
    const db = new TestD1(); const env = envFor(db); await ensureDbscSchema(env);
    const sessionToken = "session-token"; const proofToken = "hardware-proof";
    const digest = (value: string) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)).then((bytes) => {
      let raw = ""; for (const byte of new Uint8Array(bytes)) raw += String.fromCharCode(byte); return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    });
    const now = new Date().toISOString(); const expiry = new Date(Date.now() + 600_000).toISOString();
    await db.prepare("INSERT INTO session_hardware_bindings VALUES (?,?,?,?,?,?,?,?,?)").bind(await digest(sessionToken), "u1", "thumb", "{}", "ES256", await digest(proofToken), expiry, now, now).run();
    expect(await enforceHardwareBoundSession(env, new Request("https://idp.test", { headers: { cookie: `__wp_dbsc=${proofToken}` } }), sessionToken)).toBeNull();
    const rejected = await enforceHardwareBoundSession(env, new Request("https://idp.test"), sessionToken);
    expect(rejected?.status).toBe(401); expect((await rejected?.json() as { error: string }).error).toBe("dbsc_refresh_required");
  });
});
