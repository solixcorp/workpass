import { expect, spyOn, test } from "bun:test";
import { Hono } from "hono";
import { upsertAppAccessPolicy } from "../../src/access/policies";
import { createAccessRequest, createRequestBinding, createRequestRule, hasActiveTemporalGrant, reviewAccessRequest } from "../../src/access/requests";
import { createAuth } from "../../src/auth/config";
import type { Env } from "../../src/env";
import { hasActiveStagedGrant } from "../../src/iga/multi-stage-and-chatops";
import { igaAdminRoutes, igaUserRoutes } from "../../src/iga/routes";
import { cleanupIgaState } from "../../src/iga/schema";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";

async function setup() {
  const fixture = await startApp();
  const { env, jar, sqlite, adminId } = fixture;
  const router = new Hono<{ Bindings: Env }>();
  router.route("/api/admin", igaAdminRoutes);
  router.route("/", igaUserRoutes);
  const cookie = () => [...jar].map(([key, value]) => `${key}=${value}`).join("; ");
  const admin = { id: adminId, cookie: cookie() };

  async function user(username: string) {
    const { user } = await createAuth(env).api.createUser({ body: {
      email: `${username}@iga.test`, name: username, password: PASSWORD,
      role: "user", data: { username, emailVerified: true },
    } });
    jar.clear();
    expect((await fixture.call("/api/auth/sign-in/username", { username, password: PASSWORD })).status).toBe(200);
    return { id: user.id, cookie: cookie() };
  }

  function call(path: string, actor: { cookie: string } | null, body?: object, origin = ORIGIN) {
    const headers = new Headers({ Origin: origin });
    if (actor) headers.set("Cookie", actor.cookie);
    if (body) headers.set("Content-Type", "application/json");
    return router.request(new URL(path, ORIGIN), {
      method: body ? "POST" : "GET", headers, body: body && JSON.stringify(body),
    }, env);
  }

  function group(id: string, ...members: { id: string }[]) {
    const now = new Date().toISOString();
    sqlite.query(`INSERT INTO directory_groups (id, name, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`)
      .run(id, id, adminId, now, now);
    for (const member of members) sqlite.query(`INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at)
      VALUES (?, ?, ?, ?)`).run(id, member.id, adminId, now);
  }

  return { ...fixture, router, admin, user, call, group };
}

async function signature(secret: string, message: string) {
  const encode = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encode.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signed = await crypto.subtle.sign("HMAC", key, encode.encode(message));
  return Buffer.from(signed).toString("hex");
}

test("two-stage approval enforces order and separation of duties, signs notifications, and rejects a replay", async () => {
  const app = await setup();
  const requester = await app.user("requester");
  const lead = await app.user("teamlead");
  app.group("security-admins", app.admin);
  const subject = "oidc:gated-app";
  const secret = "chatops-test-key-0123456789abcdef-0123456789";
  const sent: { body: string; headers: Headers }[] = [];
  const fetch = spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
    sent.push({ body: String(init?.body), headers: new Headers(init?.headers) });
    return new Response(null, { status: 204 });
  });
  try {
    const workflow = await app.call("/api/admin/iga/workflows", app.admin, {
      name: "Two-stage", subject, grantedTtlSeconds: 900,
      stages: [
        { stageIndex: 0, name: "Team Lead", reviewerUserIds: [requester.id, lead.id], reviewerGroupIds: [], minApprovals: 1 },
        { stageIndex: 1, name: "Security Admin", reviewerUserIds: [], reviewerGroupIds: ["security-admins"], minApprovals: 1 },
      ],
      chatopsKind: "slack", chatopsWebhookUrl: "https://chat.example.com/workpass", chatopsSecret: secret,
    });
    expect(workflow.status).toBe(201);
    expect(await workflow.text()).not.toContain(secret);
    const endpoint = "/api/iga/staged-requests";
    const created = await app.call(endpoint, requester, { subject, justification: "Review production logs" });
    expect(created.status).toBe(201);
    const { request } = await created.json() as { request: { id: string; status: string; currentStage: number } };
    expect(request).toMatchObject({ status: "pending", currentStage: 0 });
    app.sqlite.query("UPDATE iga_staged_requests SET created_at = ? WHERE id = ?").run("2025-01-01T00:00:00.000Z", request.id);
    const decide = `${endpoint}/${request.id}/decide`;
    expect((await app.call(decide, app.admin, { decision: "approve", stageIndex: 0 })).status).toBe(403);
    expect((await app.call(decide, requester, { decision: "approve", stageIndex: 0 })).status).toBe(403);
    expect((await app.call(decide, lead, { decision: "approve" }, "https://other.example.com")).status).toBe(403);
    expect(await hasActiveStagedGrant(app.env, requester.id, subject)).toBe(false);
    const advanced = await app.call(decide, lead, { decision: "approve", stageIndex: 0 });
    expect(advanced.status).toBe(200);
    expect(await advanced.json()).toMatchObject({ request: { status: "pending", currentStage: 1 } });
    expect(sent).toHaveLength(2);
    expect(sent[0]!.body).toContain("Team Lead");
    expect(sent[1]!.body).toContain("Security Admin");
    for (const webhook of sent) expect(webhook.headers.get("X-WorkPass-Signature"))
      .toBe(await signature(secret, `${webhook.headers.get("X-WorkPass-Timestamp")}.${webhook.body}`));

    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = crypto.randomUUID();
    const body = JSON.stringify({ requestId: request.id, reviewerUserId: app.admin.id, stageIndex: 1, decision: "approve" });
    const digest = await signature(secret, `${timestamp}.${nonce}.${body}`);
    const callback = (raw = body) => app.router.request(`${ORIGIN}/api/iga/chatops/callback`, {
      method: "POST", body: raw, headers: { "X-WorkPass-Timestamp": timestamp, "X-WorkPass-Nonce": nonce, "X-WorkPass-Signature": digest },
    }, app.env);
    expect((await callback(`${body} `)).status).toBe(401);
    const approved = await callback();
    expect(approved.status).toBe(200);
    const result = await approved.json() as { request: { status: string; grantedExpiresAt: string; decidedAt: string } };
    expect(result.request.status).toBe("approved");
    expect(Date.parse(result.request.grantedExpiresAt) - Date.parse(result.request.decidedAt)).toBe(900_000);
    expect(await hasActiveStagedGrant(app.env, requester.id, subject)).toBe(true);
    expect((await callback()).status).toBe(401);
    expect(app.sqlite.query("SELECT count(*) AS count FROM iga_stage_decisions WHERE request_id = ?").get(request.id)).toEqual({ count: 2 });
    await cleanupIgaState(app.env, new Date(result.request.grantedExpiresAt));
    expect(await hasActiveStagedGrant(app.env, requester.id, subject)).toBe(false);
    expect(app.sqlite.query("SELECT count(*) AS count FROM iga_chatops_nonces").get()).toEqual({ count: 0 });
  } finally {
    fetch.mockRestore();
  }
});

test("group certification snapshots members, limits reviewers, and removes membership when revoked", async () => {
  const app = await setup();
  const reviewer = await app.user("reviewer");
  const userA = await app.user("membera");
  const userB = await app.user("memberb");
  app.group("target-group", userA, userB);
  const created = await app.call("/api/admin/iga/certifications", app.admin, {
    name: "Quarterly group review", scopeType: "group", scopeTargetId: "target-group",
    reviewerUserId: reviewer.id, dueAt: new Date(Date.now() + 86_400_000).toISOString(),
  });
  expect(created.status).toBe(201);
  const { campaign } = await created.json() as { campaign: { id: string; total: number } };
  expect(campaign.total).toBe(2);
  const list = await app.call("/api/iga/certifications", reviewer);
  const { items } = await list.json() as { items: { id: string; userEmail: string }[] };
  expect(items.map((item) => item.userEmail)).toEqual(["membera@iga.test", "memberb@iga.test"]);
  const endpoint = (id: string) => `/api/iga/certifications/${campaign.id}/items/${id}/decide`;
  expect((await app.call(endpoint(items[1]!.id), userA, { decision: "revoked" })).status).toBe(403);
  expect((await app.call(endpoint(items[0]!.id), reviewer, { decision: "certified", note: "Verified" })).status).toBe(200);
  expect(app.sqlite.query("SELECT status FROM access_certification_campaigns WHERE id = ?").get(campaign.id)).toEqual({ status: "active" });
  expect((await app.call(endpoint(items[1]!.id), reviewer, { decision: "revoked" })).status).toBe(200);
  expect(app.sqlite.query("SELECT user_id FROM directory_group_members WHERE group_id = ?").all("target-group"))
    .toEqual([{ user_id: userA.id }]);
  expect(app.sqlite.query("SELECT status FROM access_certification_campaigns WHERE id = ?").get(campaign.id)).toEqual({ status: "completed" });
  expect(app.sqlite.query("SELECT decision, decision_note FROM access_certification_items WHERE id = ?").get(items[0]!.id))
    .toEqual({ decision: "certified", decision_note: "Verified" });
  expect(app.sqlite.query("SELECT event_type, target_user_id FROM audit_events WHERE event_type LIKE 'iga.certification.%' AND outcome = 'success' ORDER BY log_pos").all())
    .toEqual([{ event_type: "iga.certification.certify", target_user_id: userA.id }, { event_type: "iga.certification.revoke", target_user_id: userB.id }]);
});

test("application certification snapshots group and temporal entitlements and withdraws OIDC access", async () => {
  const app = await setup();
  const { clientId } = await app.makeApp("certified-app", "https://client.example.test/callback");
  const subject = `oidc:${clientId}`;
  const reviewer = await app.user("appreviewer");
  const groupMember = await app.user("staticmember");
  const legacyUser = await app.user("legacymember");
  const stagedUser = await app.user("stagedmember");
  app.group("app-members", groupMember);
  await upsertAppAccessPolicy(app.env, {
    subject, groups: ["app-members"], allowedMethods: "password,passkey", sessionTtlSeconds: null,
    bypassWindowSeconds: 0, enforcementMode: "enforce", requireMfa: false, requiredAccount: null,
  }, app.admin.id);

  const rule = await createRequestRule(app.env, { name: "legacy-rule", reviewerUsers: [reviewer.id] }, app.admin.id);
  await createRequestBinding(app.env, { subject, ruleId: rule.id }, app.admin.id);
  const legacy = await createAccessRequest(app.env, { subject, userId: legacyUser.id, justification: "Legacy entitlement" });
  await reviewAccessRequest(app.env, { requestId: legacy.id, reviewerId: reviewer.id, decision: "approved" });
  expect(await hasActiveTemporalGrant(app.env, subject, legacyUser.id)).toBe(true);

  const workflow = await app.call("/api/admin/iga/workflows", app.admin, {
    name: "Group access", subject: "group:app-members",
    stages: [{ stageIndex: 0, name: "App Review", reviewerUserIds: [reviewer.id], reviewerGroupIds: [], minApprovals: 1 }],
  });
  expect(workflow.status).toBe(201);
  const staged = await app.call("/api/iga/staged-requests", stagedUser, { subject: "group:app-members", justification: "Temporary access" });
  const { request } = await staged.json() as { request: { id: string } };
  expect((await app.call(`/api/iga/staged-requests/${request.id}/decide`, reviewer, { decision: "approve" })).status).toBe(200);
  expect(await hasActiveStagedGrant(app.env, stagedUser.id, subject)).toBe(true);

  const now = Date.now();
  for (const user of [groupMember, legacyUser, stagedUser]) {
    app.sqlite.query(`INSERT INTO "oauthConsent" (id, clientId, userId, scopes, createdAt, updatedAt)
      VALUES (?, ?, ?, 'openid', ?, ?)`).run(`consent-${user.id}`, clientId, user.id, now, now);
    app.sqlite.query(`INSERT INTO "oauthRefreshToken" (id, token, clientId, userId, expiresAt, createdAt, scopes)
      VALUES (?, ?, ?, ?, ?, ?, 'openid')`).run(`refresh-${user.id}`, `token-${user.id}`, clientId, user.id, now + 900_000, now);
  }

  const application = app.sqlite.query<{ id: string }, []>("SELECT id FROM applications WHERE slug = 'certified-app'").get()!;
  const created = await app.call("/api/admin/iga/certifications", app.admin, {
    name: "App entitlement review", scopeType: "application", scopeTargetId: application.id,
    reviewerUserId: reviewer.id, dueAt: new Date(now + 86_400_000).toISOString(),
  });
  expect(created.status).toBe(201);
  const { campaign } = await created.json() as { campaign: { id: string; total: number } };
  expect(campaign.total).toBe(3);
  const queue = await app.call("/api/iga/certifications", reviewer);
  const { items } = await queue.json() as { items: { id: string; userName: string; entitlementKind: string; entitlementRef: string }[] };
  expect(items.map(({ entitlementKind, entitlementRef }) => [entitlementKind, entitlementRef])).toEqual([
    ["temporal_grant", `legacy:${legacy.id}`], ["temporal_grant", `staged:${request.id}`], ["group_member", "app-members"],
  ]);
  for (const item of items) {
    const actor = item.userName === "stagedmember" ? app.admin : reviewer;
    expect((await app.call(`/api/iga/certifications/${campaign.id}/items/${item.id}/decide`, actor, { decision: "revoked" })).status).toBe(200);
  }
  expect(await hasActiveTemporalGrant(app.env, subject, legacyUser.id)).toBe(false);
  expect(await hasActiveStagedGrant(app.env, stagedUser.id, subject)).toBe(false);
  expect(app.sqlite.query('SELECT count(*) AS n FROM "oauthConsent" WHERE clientId = ?').get(clientId)).toEqual({ n: 0 });
  expect(app.sqlite.query('SELECT count(*) AS n FROM "oauthRefreshToken" WHERE clientId = ?').get(clientId)).toEqual({ n: 0 });
});
