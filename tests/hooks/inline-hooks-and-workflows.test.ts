import { afterEach, expect, mock, test } from "bun:test";
import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { sealString } from "../../src/crypto/sealed";
import type { Env } from "../../src/env";
import { executeInlineHooks, inlineHooksAdminRoutes } from "../../src/hooks/inline-hooks";
import { cleanupHooksWorkflowsLogs, ensureHooksWorkflowsSchema } from "../../src/hooks/schema";
import { runMatchingWorkflowsForEvent, workflowsAdminRoutes, type WorkflowStep } from "../../src/hooks/workflows";
import { MAX_NOTIFICATION_DEPTH, NOTIFICATION_DEPTH_KEY } from "../../src/policies/event-depth";
import { TestD1 } from "../helpers/test-d1";
import { harness, ORIGIN } from "../security/hardening-harness";

const originalFetch = globalThis.fetch;
const authSecret = "test-only-hooks-auth-secret";
const hookSecret = "test-only-receiver-signing-secret";
const endpoint = "https://hooks.example.com/receiver";
const now = "2026-01-01T00:00:00.000Z";

afterEach(() => { globalThis.fetch = originalFetch; });

function mockFetch(implementation: (url: string, init: RequestInit) => Response | Promise<Response>) {
  const fetcher = mock(implementation);
  globalThis.fetch = fetcher as unknown as typeof fetch;
  return fetcher;
}

async function fixture(withSealingKey = false) {
  const db = new TestD1();
  const env = {
    DB: db, AUTH_SECRET: authSecret, AUTH_BASE_URL: "https://workpass.example.com",
    ...(withSealingKey ? { AEAD_SEALING_KEY: btoa("k".repeat(32)) } : {}),
  } as unknown as Env;
  await ensureHooksWorkflowsSchema(env);
  return { db, env };
}

function fallbackEnvelope(slug: string) {
  const key = hkdfSync("sha256", authSecret, "", `workpass:inline-hook:${slug}`, 32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", Buffer.from(key), nonce);
  const ciphertext = Buffer.concat([cipher.update(hookSecret, "utf8"), cipher.final(), cipher.getAuthTag()]);
  return `hkdf-v1.${nonce.toString("base64")}.${ciphertext.toString("base64")}`;
}

async function insertHook(env: Env, slug: string, failMode: "fail_open" | "fail_closed" = "fail_closed", enabled = true, url = endpoint) {
  const secret = env.AEAD_SEALING_KEY ? await sealString(env, hookSecret, `workpass:inline-hook:${slug}`) : fallbackEnvelope(slug);
  await env.DB.prepare(`INSERT INTO inline_hooks (id, slug, name, hook_type, endpoint_url, secret_encrypted,
    fail_mode, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, 'token.pre_issue', ?, ?, ?, ?, 'operator', ?, ?)`)
    .bind(slug, slug, slug, url, secret, failMode, Number(enabled), now, now).run();
}

test("token hooks sign the original body and apply only custom claims", async () => {
  const { env } = await fixture(true);
  await insertHook(env, "token-claims");
  const fetcher = mockFetch(() => Response.json({ commands: [{ type: "com.workpass.tokens.claim.add", value: {
    department: "Research", clearance: 2, verified: true, tags: ["onboarded"], sub: "wrong", iss: "wrong", role: "admin",
    entitlements: ["escalated"], email_verified: true, nested: { unsupported: true },
    "https://workpass.example.com/claims/active-account": "wrong", ["__proto__"]: "wrong",
  } }] }));
  const payload = { userId: "new-user", clientId: "demo-client" };
  expect(await executeInlineHooks(env, "token.pre_issue", payload)).toEqual({
    allowed: true, addedClaims: { department: "Research", clearance: 2, verified: true, tags: ["onboarded"] }, addedSamlAttributes: [],
  });
  expect(fetcher).toHaveBeenCalledTimes(1);
  const [url, init] = fetcher.mock.calls[0];
  const headers = new Headers(init.headers);
  const timestamp = headers.get("X-WorkPass-Hook-Timestamp");
  expect(timestamp).toMatch(/^\d+$/);
  expect(url).toBe(endpoint);
  expect(init.method).toBe("POST");
  expect(init.redirect).toBe("manual");
  expect(init.signal).toBeInstanceOf(AbortSignal);
  expect(init.body).toBe(JSON.stringify(payload));
  expect(headers.get("X-WorkPass-Hook-Signature")).toBe(`sha256=${createHmac("sha256", hookSecret).update(`${timestamp}.${init.body}`).digest("hex")}`);
});

test("explicit denial stops subsequent hooks even in fail-open mode", async () => {
  const { env } = await fixture();
  await insertHook(env, "a-deny", "fail_open");
  await insertHook(env, "b-skipped");
  const fetcher = mockFetch(() => Response.json({ commands: [
    { type: "com.workpass.tokens.claim.add", value: { department: "Research" } },
    { type: "com.workpass.action.deny", value: { reason: "access_denied_here" } },
  ] }));
  expect(await executeInlineHooks(env, "token.pre_issue", {})).toEqual({
    allowed: false, denyReason: "access_denied_here", addedClaims: {}, addedSamlAttributes: [],
  });
  expect(fetcher).toHaveBeenCalledTimes(1);
});

test("upstream 503 obeys each failure mode and no enabled hooks cause no fetch", async () => {
  const { env, db } = await fixture();
  await insertHook(env, "unavailable");
  const fetcher = mockFetch(() => new Response("Unavailable", { status: 503 }));
  expect(await executeInlineHooks(env, "token.pre_issue", {})).toMatchObject({ allowed: false, denyReason: "inline_hook_failed" });
  expect(await db.prepare("SELECT last_status FROM inline_hooks WHERE slug = 'unavailable'").first()).toEqual({ last_status: "failed" });
  await db.prepare("UPDATE inline_hooks SET fail_mode = 'fail_open'").run();
  const allowed = { allowed: true, addedClaims: {}, addedSamlAttributes: [] };
  expect(await executeInlineHooks(env, "token.pre_issue", {})).toEqual(allowed);
  await db.prepare("UPDATE inline_hooks SET enabled = 0").run();
  const callsBeforeDisabled = fetcher.mock.calls.length;
  expect(await executeInlineHooks(env, "token.pre_issue", {})).toEqual(allowed);
  expect(fetcher).toHaveBeenCalledTimes(callsBeforeDisabled);
});

test("SAML hooks strip controls and reserve entitlements, and reject internal destinations before fetch", async () => {
  const { env, db } = await fixture();
  await insertHook(env, "saml");
  await db.prepare("UPDATE inline_hooks SET hook_type = 'saml.pre_issue'").run();
  const fetcher = mockFetch(() => Response.json({ commands: [
    { type: "com.workpass.saml.attribute.add", value: { name: "entitle\u0000ments", value: "wrong" } },
    { type: "com.workpass.saml.attribute.add", value: { name: "department\u001f", value: "R\u0085&D" } },
  ] }));
  expect(await executeInlineHooks(env, "saml.pre_issue", {})).toMatchObject({ addedSamlAttributes: [{ name: "department", value: "R&D" }] });
  await insertHook(env, "internal", "fail_closed", true, "https://127.0.0.1/internal");
  expect(await executeInlineHooks(env, "token.pre_issue", {})).toMatchObject({ allowed: false, denyReason: "inline_hook_failed" });
  expect(fetcher).toHaveBeenCalledTimes(1);
});

async function workflowFixture() {
  const { env, db } = await fixture();
  db.exec(`CREATE TABLE directory_groups (id TEXT PRIMARY KEY);
    CREATE TABLE directory_group_members (group_id TEXT, user_id TEXT, granted_by TEXT, granted_at TEXT, PRIMARY KEY (group_id, user_id));
    CREATE TABLE object_attributes (object_type TEXT, object_id TEXT, attributes TEXT, updated_by TEXT, updated_at TEXT,
      PRIMARY KEY (object_type, object_id));
    CREATE TABLE "user" (id TEXT PRIMARY KEY, role TEXT);
    CREATE TABLE "session" (id TEXT PRIMARY KEY, "userId" TEXT);
    INSERT INTO directory_groups VALUES ('onboarding');
    INSERT INTO "user" VALUES ('new-user', 'user'), ('admin-user', 'admin'), ('multi-role-admin', 'user, admin');
    INSERT INTO "session" VALUES ('regular-session', 'new-user'), ('admin-session', 'admin-user'), ('multi-role-session', 'multi-role-admin');
    INSERT INTO object_attributes VALUES ('user', 'new-user', '{"existing":true}', NULL, '${now}');`);
  return { env, db };
}

async function insertWorkflow(env: Env, id: string, steps: WorkflowStep[]) {
  await env.DB.prepare(`INSERT INTO automation_workflows (id, name, trigger_event_type, condition_outcome, steps_json, enabled,
    created_by, created_at, updated_at) VALUES (?, ?, 'registration.self_service.created', 'success', ?, 1, 'operator', ?, ?)`)
    .bind(id, id, JSON.stringify(steps), now, now).run();
}

const registration = { id: "registration-event", event_type: "registration.self_service.created", outcome: "success", target_user_id: "new-user" };

test("registration workflow applies ordered changes, signs its webhook, and claims a duplicate event only once", async () => {
  const { db, env } = await workflowFixture();
  await insertWorkflow(env, "onboarding-workflow", [
    { kind: "add_to_group", groupId: "onboarding" },
    { kind: "set_user_attribute", key: "department", value: "Research" },
    { kind: "send_webhook", url: endpoint },
  ]);
  let membersAtDelivery: unknown;
  let attributesAtDelivery: unknown;
  const fetcher = mockFetch(async () => {
    membersAtDelivery = await db.prepare("SELECT group_id, user_id FROM directory_group_members").first();
    const row = await db.prepare("SELECT attributes FROM object_attributes WHERE object_id = 'new-user'").first<{ attributes: string }>();
    attributesAtDelivery = JSON.parse(row!.attributes);
    return new Response(null, { status: 204 });
  });
  await runMatchingWorkflowsForEvent(env, { ...registration, outcome: "failure" });
  await runMatchingWorkflowsForEvent(env, { ...registration, event_context: { [NOTIFICATION_DEPTH_KEY]: MAX_NOTIFICATION_DEPTH } });
  expect(fetcher).not.toHaveBeenCalled();
  await Promise.all([runMatchingWorkflowsForEvent(env, registration), runMatchingWorkflowsForEvent(env, registration)]);
  await runMatchingWorkflowsForEvent(env, registration);
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(membersAtDelivery).toEqual({ group_id: "onboarding", user_id: "new-user" });
  expect(attributesAtDelivery).toEqual({ existing: true, department: "Research" });
  const [url, init] = fetcher.mock.calls[0];
  const headers = new Headers(init.headers);
  const timestamp = headers.get("X-WorkPass-Workflow-Timestamp");
  const key = createHmac("sha256", authSecret).update(`workpass:workflow:webhook:v1\nonboarding-workflow\n${endpoint}`).digest();
  expect(url).toBe(endpoint);
  expect(init.redirect).toBe("manual");
  expect(timestamp).toMatch(/^\d+$/);
  expect(headers.get("X-WorkPass-Workflow-Signature")).toBe(`sha256=${createHmac("sha256", key).update(`${timestamp}.${init.body}`).digest("hex")}`);
  expect(JSON.parse(String(init.body))).toMatchObject(registration);
  const runs = await db.prepare("SELECT trigger_event_id, status, step_results_json FROM automation_workflow_runs")
    .all<{ trigger_event_id: string; status: string; step_results_json: string }>();
  expect(runs.results).toHaveLength(1);
  expect(runs.results[0]).toMatchObject({ trigger_event_id: registration.id, status: "succeeded" });
  expect(JSON.parse(runs.results[0].step_results_json)).toEqual([
    { index: 0, kind: "add_to_group", status: "succeeded" }, { index: 1, kind: "set_user_attribute", status: "succeeded" },
    { index: 2, kind: "send_webhook", status: "succeeded" },
  ]);
});

test("session revocation skips administrator and multi-role administrator sessions", async () => {
  const { db, env } = await workflowFixture();
  await insertWorkflow(env, "session-workflow", [{ kind: "revoke_user_sessions" }]);
  await runMatchingWorkflowsForEvent(env, { ...registration, id: "admin-event", target_user_id: "admin-user" });
  await runMatchingWorkflowsForEvent(env, { ...registration, id: "multi-role-event", target_user_id: "multi-role-admin" });
  await runMatchingWorkflowsForEvent(env, registration);
  expect((await db.prepare('SELECT id FROM "session" ORDER BY id').all()).results).toEqual([{ id: "admin-session" }, { id: "multi-role-session" }]);
  const run = await db.prepare("SELECT status, step_results_json FROM automation_workflow_runs WHERE trigger_event_id = 'admin-event'")
    .first<{ status: string; step_results_json: string }>();
  expect(run?.status).toBe("skipped");
  expect(JSON.parse(run!.step_results_json)).toEqual([
    { index: 0, kind: "revoke_user_sessions", status: "skipped", reason: "administrator_protected" },
  ]);
  await db.prepare("UPDATE automation_workflow_runs SET created_at = ? WHERE trigger_event_id = 'admin-event'").bind(now).run();
  await cleanupHooksWorkflowsLogs(env, new Date("2026-02-01T00:00:00.000Z"));
  expect(await db.prepare("SELECT id FROM automation_workflow_runs WHERE trigger_event_id = 'admin-event'").first()).toBeNull();
});

test("admin routers validate inputs, protect enabled records, and audit mutations", async () => {
  const { env, db, admin, setup } = harness();
  const adminId = await setup("hookadmin");
  await ensureHooksWorkflowsSchema(env);
  const call = (routes: typeof inlineHooksAdminRoutes | typeof workflowsAdminRoutes, path: string, method = "GET", body?: unknown, authenticated = true, origin = ORIGIN) => {
    const cookie = [...admin.jar].map(([key, value]) => `${key}=${value}`).join("; ");
    return routes.request(`${ORIGIN}${path}`, {
      method, headers: { Origin: origin, Cookie: authenticated ? cookie : "", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    }, env);
  };
  expect((await call(inlineHooksAdminRoutes, "/inline-hooks", "GET", undefined, false)).status).toBe(401);
  expect((await call(workflowsAdminRoutes, "/workflows", "POST", {}, true, "https://other.example")).status).toBe(403);
  const hook = { slug: "sample", name: "Sample", hookType: "token.pre_issue", endpointUrl: endpoint, secret: hookSecret };
  expect((await call(inlineHooksAdminRoutes, "/inline-hooks", "POST", { ...hook, endpointUrl: "https://192.168.1.1/hook" })).status).toBe(400);
  const saved = await call(inlineHooksAdminRoutes, "/inline-hooks", "POST", hook);
  expect(saved.status).toBe(201);
  expect(await saved.json()).toMatchObject({ hook: { slug: "sample", enabled: 0, timeout_ms: 2500, fail_mode: "fail_closed" } });
  const listed = await (await call(inlineHooksAdminRoutes, "/inline-hooks")).text();
  expect(listed).not.toContain(hookSecret);
  expect(listed).not.toContain("secret_encrypted");
  expect((await call(inlineHooksAdminRoutes, "/inline-hooks/sample/enable", "POST")).status).toBe(200);
  expect((await call(inlineHooksAdminRoutes, "/inline-hooks/sample", "DELETE")).status).toBe(409);
  const fetcher = mockFetch(() => Response.json({}));
  expect(await (await call(inlineHooksAdminRoutes, "/inline-hooks/sample/test", "POST")).json()).toMatchObject({ status: "succeeded" });
  expect(JSON.parse(String(fetcher.mock.calls[0][1].body))).toMatchObject({ test: true });

  const workflow = { name: "Sample workflow", triggerEventType: registration.event_type, steps: [{ kind: "send_webhook", url: endpoint }] };
  expect((await call(workflowsAdminRoutes, "/workflows", "POST", {
    ...workflow, steps: [{ kind: "revoke_user_sessions", role: "admin" }],
  })).status).toBe(400);
  const created = await call(workflowsAdminRoutes, "/workflows", "POST", workflow);
  expect(created.status).toBe(201);
  const { workflow: { id } } = await created.json() as { workflow: { id: string } };
  expect((await call(workflowsAdminRoutes, `/workflows/${id}/enable`, "POST")).status).toBe(200);
  expect((await call(workflowsAdminRoutes, `/workflows/${id}`, "DELETE")).status).toBe(409);
  expect((await call(workflowsAdminRoutes, `/workflows/${id}/trigger`, "POST")).status).toBe(200);
  expect(await (await call(workflowsAdminRoutes, `/workflows/${id}/runs`)).json()).toMatchObject({ runs: [{ status: "succeeded" }] });
  expect((await call(workflowsAdminRoutes, `/workflows/${id}/disable`, "POST")).status).toBe(200);
  expect((await call(workflowsAdminRoutes, `/workflows/${id}`, "DELETE")).status).toBe(200);
  expect(await db.prepare("SELECT id FROM automation_workflow_runs WHERE workflow_id = ?").bind(id).first()).toBeNull();
  expect(await db.prepare("SELECT actor_user_id, outcome FROM audit_events WHERE event_type = 'inline_hook.create'").first())
    .toEqual({ actor_user_id: adminId, outcome: "success" });
  expect(await db.prepare("SELECT outcome FROM audit_events WHERE event_type = 'automation.workflow.trigger'").first()).toEqual({ outcome: "success" });
});
