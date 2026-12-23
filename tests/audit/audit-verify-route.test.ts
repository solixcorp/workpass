/**
 * GET /api/admin/audit-events/verify keeps its old fields (verified, entries,
 * legacyEntries, firstProblem) and adds coverage, so the admin screen can
 * tell a clean complete pass from a pass that did not reach the end.
 *
 * `bun test tests/audit/audit-verify-route.test.ts`
 */

import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { insertAuditEvent } from "../../src/audit/store";
import { sealAuditCheckpoints } from "../../src/audit/checkpoints";

const ORIGIN = "http://127.0.0.1:8787";

describe("audit verification route", () => {
  const { db } = createTestD1();
  const env = { DB: db, AUTH_SECRET: "verify-route-secret-0123456789abcdef-0123", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) } as unknown as Env;
  let cookie = "";
  async function call(path: string, init: { method?: string; headers?: Record<string, string>; body?: unknown } = {}) {
    const headers: Record<string, string> = { ...init.headers, ...(cookie ? { Cookie: cookie } : {}) };
    if (init.method && init.method !== "GET") headers.Origin = ORIGIN;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    return mod.fetch(new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) }),
      env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
  }

  beforeAll(async () => {
    expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    expect((await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: "admin@verify.test", name: "Admin", username: "verifyadmin", password: "Verify-7d9Kpw9zL2xQ" } })).status).toBe(201);
    const login = await call("/api/auth/sign-in/username", { method: "POST", body: { username: "verifyadmin", password: "Verify-7d9Kpw9zL2xQ" } });
    expect(login.status).toBe(200);
    cookie = login.headers.getSetCookie().map((v) => v.split(";")[0]).join("; ");
    for (let i = 0; i < 5; i += 1) {
      await insertAuditEvent(env, { id: `route-${i}`, actor_user_id: null, target_user_id: null, event_type: "test.route", outcome: "success", request_path: "/r" });
    }
  });

  test("reports coverage and accepts a continuation position", async () => {
    // Earlier requests (bootstrap, sign-in) may still have open events; seal what is final.
    await sealAuditCheckpoints(env, Date.now());
    const full = (await (await call("/api/admin/audit-events/verify")).json() as { verification: Record<string, unknown> }).verification;
    expect(full).toMatchObject({ verified: true, complete: true, firstProblem: null, legacyEntries: 0, checkedFrom: 0, nextAfter: null, anchor: "not_configured" });
    expect(full.entries).toBe(full.totalEntries);
    expect(full.checkpoints).toBe(1);

    const total = full.totalEntries as number;
    const tail = (await (await call(`/api/admin/audit-events/verify?after=${total - 2}`)).json() as { verification: Record<string, unknown> }).verification;
    expect(tail).toMatchObject({ verified: true, complete: true, entries: 2, checkedFrom: total - 2, checkedThrough: total });

    expect((await call("/api/admin/audit-events/verify?after=-1")).status).toBe(400);
    expect((await call("/api/admin/audit-events/verify?after=1e3")).status).toBe(400);
  });

  test("requires an administrator", async () => {
    const saved = cookie;
    cookie = "";
    try {
      expect((await call("/api/admin/audit-events/verify")).status).toBe(401);
    } finally {
      cookie = saved;
    }
  });
});
