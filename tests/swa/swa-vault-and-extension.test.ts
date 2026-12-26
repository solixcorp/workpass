import { afterEach, describe, expect, spyOn, test } from "bun:test";
import * as authConfig from "../../src/auth/config";
import { unsealString } from "../../src/crypto/sealed";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { issueSwaGrant } from "../../src/swa/applications";
import { ensureSwaVaultSchema, swaVaultAdminRoutes, swaVaultUserRoutes } from "../../src/swa/vault";
import { swaExtensionRoutes } from "../../src/swa/extension-bundle";
import { auditRequestContext } from "../../src/audit/request-context";
import { openDisclosure } from "../../src/applications/disclosures";

const ORIGIN = "https://auth.example.test";
const APP_ORIGIN = "https://portal.example.test";
const KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(17)));
let restoreSession: (() => void) | undefined;
afterEach(() => { restoreSession?.(); restoreSession = undefined; });

async function fixture(userActive = true) {
  const { db } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "test-secret-for-swa-vault", AEAD_SEALING_KEY: KEY } as unknown as Env;
  await ensureApplicationTables(env);
  await ensureSwaVaultSchema(env);
  await db.prepare('CREATE TABLE "user" (id TEXT PRIMARY KEY, role TEXT, banned INTEGER)').run();
  await db.prepare('INSERT INTO "user" VALUES (?, ?, ?)').bind("u1", "user", userActive ? 0 : 1).run();
  await db.prepare("INSERT INTO swa_applications (id, name, origin, enabled, created_by, created_at) VALUES ('swa-1', 'Portal', ?, 1, 'admin', '2026-01-01')").bind(APP_ORIGIN).run();
  await db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES ('bound-1', 'portal', 'Portal', 'swa', ?, 1, 'admin', '2026-01-01', '2026-01-01')").bind(APP_ORIGIN).run();
  const mock = spyOn(authConfig, "createAuth").mockReturnValue({ api: {
    async getSession() { return { user: { id: "u1", role: "admin" }, session: { id: "session-1", token: "session-token", createdAt: new Date() } }; },
  } } as unknown as ReturnType<typeof authConfig.createAuth>);
  restoreSession = () => mock.mockRestore();
  return { db, env };
}

describe("SWA credential vault and extension", () => {
  test("stores shared and user credentials with application and scope bound AAD", async () => {
    const { env, db } = await fixture();
    const adminResponse = await swaVaultAdminRoutes.request("/swa-applications/swa-1/vault", {
      method: "PUT", headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ username: "shared-user", password: "shared-secret", allowUserOverride: true }),
    }, env);
    expect(adminResponse.status).toBe(200);
    const adminViewResponse = await swaVaultAdminRoutes.request("/swa-applications/swa-1/vault", {}, env);
    const adminView = await adminViewResponse.json() as Record<string, unknown>;
    expect(adminViewResponse.status).toBe(200);
    expect(adminView).toMatchObject({ configured: true, username: "shared-user", hasPassword: true });
    expect(adminView).not.toHaveProperty("password");
    const shared = await db.prepare("SELECT sealed_password FROM swa_vault_credentials WHERE scope = 'shared'").first<{ sealed_password: string }>();
    expect(shared?.sealed_password).toBeTruthy();
    await expect(unsealString(env, shared!.sealed_password, "swa-vault:v1:swa-1:https://wrong.example.test:shared:")).rejects.toThrow();
    await expect(unsealString(env, shared!.sealed_password, "swa-vault:v1:swa-1:https://portal.example.test:shared:")).resolves.toBe("shared-secret");

    const userResponse = await swaVaultUserRoutes.request("/api/swa/vault/swa-1", {
      method: "PUT", headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ username: "personal-user", password: "personal-secret" }),
    }, env);
    expect(userResponse.status).toBe(200);
    const personal = await db.prepare("SELECT sealed_password FROM swa_vault_credentials WHERE scope = 'user'").first<{ sealed_password: string }>();
    await expect(unsealString(env, personal!.sealed_password, "swa-vault:v1:swa-1:https://portal.example.test:user:u1")).resolves.toBe("personal-secret");
  });

  test("redeems an SWA grant once, rejects replay and rejects a mismatched Origin", async () => {
    const { env, db } = await fixture();
    await db.prepare(`INSERT INTO swa_vault_credentials
      (id, swa_app_id, scope, owner_user_id, username, sealed_password, updated_by, updated_at)
      VALUES ('shared-1', 'swa-1', 'shared', '', 'account', ?, 'admin', '2026-01-01')`)
      .bind(await (await import("../../src/crypto/sealed")).sealString(env, "secret", "swa-vault:v1:swa-1:https://portal.example.test:shared:")).run();
    const grant = await issueSwaGrant(env, { applicationId: "swa-1", userId: "u1" });
    const redeem = (origin: string, grantToken: string) => swaVaultUserRoutes.request("/api/swa/autofill", {
      method: "POST", headers: { origin, "content-type": "application/json" }, body: JSON.stringify({ grantToken }),
    }, env);
    const wrongOrigin = await redeem("https://attacker.example.test", grant.nonce);
    expect(wrongOrigin.status).toBe(403);
    const pending: Promise<unknown>[] = [];
    const first = await auditRequestContext.run({ ip: null, geo: null, waitUntil: (work) => { pending.push(work); } },
      () => redeem(APP_ORIGIN, grant.nonce));
    for (const work of pending) await work;
    expect(first.status).toBe(200);
    expect(first.headers.get("access-control-allow-origin")).toBe(APP_ORIGIN);
    expect(await first.json()).toMatchObject({ username: "account", password: "secret", origin: APP_ORIGIN });
    const journal = await db.prepare(`SELECT subject, user_id AS userId, channel, digest, sealed_values AS sealedValues
      FROM app_disclosures WHERE channel = 'swa'`).first<Parameters<typeof openDisclosure>[1]>();
    expect(journal).not.toBeNull();
    expect(await openDisclosure(env, journal!)).toEqual({ autofill: "공용 로그인 정보" });
    expect((await redeem(APP_ORIGIN, grant.nonce)).status).toBe(401);
  });

  test("rejects a deactivated grant user", async () => {
    const { env } = await fixture(false);
    const grant = await issueSwaGrant(env, { applicationId: "swa-1", userId: "u1" });
    const response = await swaVaultUserRoutes.request("/api/swa/autofill", {
      method: "POST", headers: { origin: APP_ORIGIN, "content-type": "application/json" }, body: JSON.stringify({ grantToken: grant.nonce }),
    }, env);
    expect(response.status).toBe(401);
  });

  test("serves valid Manifest V3 JSON", async () => {
    const { env } = await fixture();
    const response = await swaExtensionRoutes.request("/api/swa/extension/manifest.json", {}, env);
    expect(response.status).toBe(200);
    const manifest = await response.json() as { manifest_version: number; content_scripts: unknown[]; host_permissions: string[] };
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.content_scripts.length).toBeGreaterThan(0);
    expect(manifest.host_permissions).toContain(`${ORIGIN}/*`);
  });
});
