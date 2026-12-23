import { beforeAll, describe, expect, test } from "bun:test";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { registrationAdminRoutes, registrationPublicAndUserRoutes } from "../../src/registration/routes";
import { ensureRegistrationSchema } from "../../src/registration/schema";
import { createTestD1 } from "../test-d1";

const ORIGIN = "http://127.0.0.1:8787";
const { db } = createTestD1();
const key = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const env = {
  DB: db, AUTH_SECRET: "registration-test-secret-0123456789abcdef-01", AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "registration-migration-token-0123456789abcdef",
  ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "registration-bootstrap-token-0123456789abcdef",
  AEAD_SEALING_KEY: key, OPAQUE_MASTER_KEY: key, ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
} as unknown as Env;
const execution = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
const runApp = (request: Request) => mod.fetch(request, env, execution);
const runPublic = (path: string, method = "GET", body?: unknown, ip = "203.0.113.71") => registrationPublicAndUserRoutes.fetch(new Request(`${ORIGIN}${path}`, {
  method, headers: { Origin: ORIGIN, "Content-Type": "application/json", "cf-connecting-ip": ip }, body: body === undefined ? undefined : JSON.stringify(body),
}), env, execution);
const runAdmin = (path: string, method = "GET", body?: unknown, cookie = "") => registrationAdminRoutes.fetch(new Request(`${ORIGIN}${path}`, {
  method, headers: { Origin: ORIGIN, Cookie: cookie, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
}), env, execution);

describe("self service registration and progressive profiling", () => {
  let adminCookie = "";
  beforeAll(async () => {
    const migration = await runApp(new Request(`${ORIGIN}/_internal/migrate`, { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } }));
    expect(migration.status).toBe(200);
    const bootstrap = await runApp(new Request(`${ORIGIN}/api/admin/bootstrap`, { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify({ email: "admin@register.test", name: "Admin", username: "regadmin", password: "RegistrationAdmin-7xQ2" }) }));
    expect(bootstrap.status).toBe(201);
    const login = await runApp(new Request(`${ORIGIN}/api/auth/sign-in/username`, { method: "POST", headers: { Origin: ORIGIN, "Content-Type": "application/json" }, body: JSON.stringify({ username: "regadmin", password: "RegistrationAdmin-7xQ2" }) }));
    adminCookie = login.headers.getSetCookie().map((cookie) => cookie.split(";")[0]).join("; ");
    await ensureRegistrationSchema(env);
  });

  test("disabled registration rejects and immediate registration creates only a user with attributes and groups", async () => {
    const disabled = await runPublic("/api/registration/submit", "POST", { email: "new@register.test", name: "New" });
    expect(disabled.status).toBe(403);
    const now = new Date().toISOString();
    await db.prepare("INSERT INTO directory_groups (id,name,created_by,created_at,updated_at) VALUES ('registration-default','Registration Default','test',?,?)").bind(now,now).run();
    await runAdmin("/registration/config", "PUT", { enabled: true, requireAdminApproval: false, allowedEmailDomains: ["register.test"], defaultGroupIds: ["registration-default"], fields: [{ key: "department", label: "부서", required: true }] }, adminCookie);
    const response = await runPublic("/api/registration/submit", "POST", { email: "new@register.test", name: "New Person", fields: { department: "Research" } });
    expect(response.status).toBe(202);
    expect(await response.json()).toEqual({ accepted: true, mode: "activation" });
    const user = await db.prepare('SELECT id, role FROM "user" WHERE lower(email)=?').bind("new@register.test").first<{id:string;role:string}>();
    expect(user?.role).toBe("user");
    const attrs = await db.prepare("SELECT attributes FROM object_attributes WHERE object_type='user' AND object_id=?").bind(user!.id).first<{attributes:string}>();
    expect(JSON.parse(attrs!.attributes)).toEqual({ department: "Research" });
    expect(await db.prepare("SELECT 1 FROM directory_group_members WHERE group_id='registration-default' AND user_id=?").bind(user!.id).first()).toBeTruthy();
    expect(await db.prepare("SELECT id FROM account_activation_tokens WHERE user_id=?").bind(user!.id).first()).toBeTruthy();
    const duplicate = await runPublic("/api/registration/submit", "POST", { email: "NEW@register.test", name: "Overwrite", fields: { department: "Other" } }, "203.0.113.72");
    expect(duplicate.status).toBe(202);
    expect(await duplicate.json()).toEqual({ accepted: true, mode: "activation" });
    expect((await db.prepare('SELECT name FROM "user" WHERE id=?').bind(user!.id).first<{name:string}>())?.name).toBe("New Person");
  });

  test("admin approval creates user and returns an activation link", async () => {
    await runAdmin("/registration/config", "PUT", { enabled: true, requireAdminApproval: true, allowedEmailDomains: [], defaultGroupIds: [], fields: [] }, adminCookie);
    const submit = await runPublic("/api/registration/submit", "POST", { email: "pending@register.test", name: "Pending", fields: {} }, "203.0.113.73");
    expect(submit.status).toBe(202);
    const request = await db.prepare("SELECT id FROM self_service_registrations WHERE email=?").bind("pending@register.test").first<{id:string}>();
    const approved = await runAdmin(`/registration/requests/${request!.id}/approve`, "POST", {}, adminCookie);
    expect(approved.status).toBe(200);
    const body = await approved.json() as { approved:boolean; userId:string; activationUrl:string };
    expect(body.approved).toBe(true);
    expect(body.activationUrl).toContain("/activate#");
    expect((await db.prepare('SELECT role FROM "user" WHERE id=?').bind(body.userId).first<{role:string}>())?.role).toBe("user");
  });

  test("progressive profile only accepts configured prompt keys and merges attributes", async () => {
    const userId = (await db.prepare('SELECT id FROM "user" WHERE email=?').bind("admin@register.test").first<{id:string}>())!.id;
    const now = new Date().toISOString();
    await db.prepare("INSERT INTO progressive_profile_prompts (id,attribute_key,label,created_by,created_at) VALUES ('prompt-dept','department','부서','admin',?)").bind(now).run();
    await db.prepare("INSERT INTO object_attributes (object_type,object_id,attributes,updated_by,updated_at) VALUES ('user',?,'{\"existing\":\"keep\"}',?,?)").bind(userId,userId,now).run();
    const get = await registrationPublicAndUserRoutes.fetch(new Request(`${ORIGIN}/api/me/progressive-profile`,{headers:{Cookie:adminCookie}}),env,execution);
    expect(get.status).toBe(200);
    expect((await get.json() as any).missingFields.map((field:any)=>field.attributeKey)).toEqual(["department"]);
    const bad = await registrationPublicAndUserRoutes.fetch(new Request(`${ORIGIN}/api/me/progressive-profile`,{method:"POST",headers:{Origin:ORIGIN,Cookie:adminCookie,"Content-Type":"application/json"},body:JSON.stringify({values:{adminOnly:"no"}})}),env,execution);
    expect(bad.status).toBe(400);
    const saved = await registrationPublicAndUserRoutes.fetch(new Request(`${ORIGIN}/api/me/progressive-profile`,{method:"POST",headers:{Origin:ORIGIN,Cookie:adminCookie,"Content-Type":"application/json"},body:JSON.stringify({values:{department:"Engineering"}})}),env,execution);
    expect(saved.status).toBe(200);
    const attrs = await db.prepare("SELECT attributes FROM object_attributes WHERE object_type='user' AND object_id=?").bind(userId).first<{attributes:string}>();
    expect(JSON.parse(attrs!.attributes)).toEqual({existing:"keep",department:"Engineering"});
  });
});
