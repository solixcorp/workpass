import { Hono } from "hono";
import type { Context } from "hono";
import type { Env } from "../env";
import { requireAdministrator, requireSameOrigin } from "../security/authorization";
import { createAuth } from "../auth/config";
import { userIsActive } from "../security/issuance-guard";
import { auditStandaloneOperation, insertAuditEvent } from "../audit/store";
import { consumeBudget, requestClientIp } from "../security/rate-budget";
import { issueActivationLink, activationUrl, linkMinutes } from "../security/account-activation";
import { passwordLinkMail } from "../mail/messages";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { getObjectAttributes, parseAttributesInput, setObjectAttributes, type AttributeSet } from "../objects/attributes";
import { ensureRegistrationSchema } from "./schema";

type Field = { key: string; label: string; required: boolean; placeholder?: string };
type Config = { enabled: number; allowed_email_domains: string; require_admin_approval: number; default_group_ids: string; registration_fields_json: string };
type Prompt = { id: string; attribute_key: string; label: string; description: string; field_type: "text" | "select"; options_json: string; min_login_count: number; target_group_ids: string; required: number; position: number; enabled: number; created_by: string; created_at: string };

export const registrationAdminRoutes = new Hono<{ Bindings: Env }>();
export const registrationPublicAndUserRoutes = new Hono<{ Bindings: Env }>();

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const KEY = /^[A-Za-z0-9_.:-]{1,64}$/;
const jsonBody = async (c: Context<{ Bindings: Env }>): Promise<Record<string, unknown> | null> => {
  try { const value = await c.req.json(); return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null; } catch { return null; }
};
const parseJson = <T>(value: string, fallback: T): T => { try { return JSON.parse(value) as T; } catch { return fallback; } };
const bool = (value: unknown) => value === true || value === 1;

async function configRow(env: Env): Promise<Config | null> {
  return env.DB.prepare("SELECT * FROM self_service_registration_config WHERE id = 1").first<Config>();
}
async function emptyConfig(env: Env, by = "system"): Promise<Config> {
  const now = new Date().toISOString();
  await env.DB.prepare("INSERT OR IGNORE INTO self_service_registration_config (id, updated_by, updated_at) VALUES (1, ?, ?)").bind(by, now).run();
  return (await configRow(env))!;
}
function publicConfig(row: Config) {
  return { enabled: row.enabled === 1, fields: parseJson<Field[]>(row.registration_fields_json, []), requireAdminApproval: row.require_admin_approval === 1 };
}
function parseFields(input: unknown): Field[] | null {
  if (!Array.isArray(input) || input.length > 32) return null;
  const fields: Field[] = [];
  for (const item of input) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const f = item as Record<string, unknown>;
    if (typeof f.key !== "string" || !KEY.test(f.key) || typeof f.label !== "string" || !f.label.trim() || f.label.length > 128 || typeof f.required !== "boolean" || (f.placeholder !== undefined && (typeof f.placeholder !== "string" || f.placeholder.length > 256))) return null;
    fields.push({ key: f.key, label: f.label.trim(), required: f.required, ...(typeof f.placeholder === "string" ? { placeholder: f.placeholder } : {}) });
  }
  if (new Set(fields.map((f) => f.key)).size !== fields.length) return null;
  return fields;
}
function parseStringArray(value: unknown, max = 100): string[] | null {
  if (!Array.isArray(value) || value.length > max || value.some((item) => typeof item !== "string" || !item || item.length > 128)) return null;
  return [...new Set(value as string[])];
}
async function assignGroups(env: Env, userId: string, ids: string[], actor: string): Promise<void> {
  const now = new Date().toISOString();
  for (const groupId of ids) {
    await env.DB.prepare("INSERT OR IGNORE INTO directory_group_members (group_id, user_id, granted_by, granted_at) SELECT id, ?, ?, ? FROM directory_groups WHERE id = ?")
      .bind(userId, actor, now, groupId).run();
  }
}
async function createUser(env: Env, actor: string, email: string, name: string, attributes: AttributeSet, groups: string[]) {
  const id = crypto.randomUUID(); const now = new Date().toISOString();
  await env.DB.prepare(`INSERT INTO "user" (id, name, email, emailVerified, banned, createdAt, updatedAt, role) VALUES (?, ?, ?, 0, 0, ?, ?, 'user')`).bind(id, name, email, now, now).run();
  await setObjectAttributes(env, "user", id, attributes, actor);
  await assignGroups(env, id, groups, actor);
  const send = transactionEmailAvailable(env);
  const link = await issueActivationLink({ env, userId: id, actorUserId: actor, deliveredTo: send ? email : null });
  if (send) {
    try {
      await sendTransactionEmail(env, { to: email, ...passwordLinkMail(env, { url: activationUrl(env, link.token), minutes: linkMinutes(link), asked: false }) });
      await env.DB.prepare("UPDATE account_activation_tokens SET delivered_at = ? WHERE user_id = ? AND used_at IS NULL").bind(now, id).run();
    } catch { /* Link remains usable; a caller with an admin response can share it. */ }
  }
  return { id, activationUrl: activationUrl(env, link.token) };
}

registrationAdminRoutes.use("*", async (c, next) => {
  const actor = await requireAdministrator(c);
  if (actor instanceof Response) return actor;
  await ensureRegistrationSchema(c.env);
  c.header("Cache-Control", "no-store");
  await next();
});

registrationAdminRoutes.get("/registration/config", async (c) => {
  const row = await emptyConfig(c.env);
  return c.json({ ...publicConfig(row), allowedEmailDomains: parseJson<string[]>(row.allowed_email_domains, []), defaultGroupIds: parseJson<string[]>(row.default_group_ids, []) });
});
registrationAdminRoutes.put("/registration/config", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  const body = await jsonBody(c); if (!body) return c.json({ error: "올바른 JSON을 입력해 주세요." }, 400);
  const fields = parseFields(body.fields); const domains = parseStringArray(body.allowedEmailDomains); const groups = parseStringArray(body.defaultGroupIds);
  if (typeof body.enabled !== "boolean" || typeof body.requireAdminApproval !== "boolean" || !fields || !domains || domains.some((d) => !/^[A-Za-z0-9.-]{1,253}$/.test(d)) || !groups) return c.json({ error: "등록 설정을 확인해 주세요." }, 400);
  return auditStandaloneOperation(c.env, "registration.config.updated", c.req.path, async () => {
    await c.env.DB.prepare(`INSERT INTO self_service_registration_config (id, enabled, allowed_email_domains, require_admin_approval, default_group_ids, registration_fields_json, updated_by, updated_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, allowed_email_domains=excluded.allowed_email_domains, require_admin_approval=excluded.require_admin_approval, default_group_ids=excluded.default_group_ids, registration_fields_json=excluded.registration_fields_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at`).bind(Number(body.enabled), JSON.stringify(domains.map((d) => d.toLowerCase())), Number(body.requireAdminApproval), JSON.stringify(groups), JSON.stringify(fields), actor.userId, new Date().toISOString()).run();
    return { response: c.json({ saved: true }), actorUserId: actor.userId };
  });
});

registrationAdminRoutes.get("/registration/requests", async (c) => {
  const rows = await c.env.DB.prepare("SELECT id,email,name,attributes_json AS attributes,status,created_at AS createdAt FROM self_service_registrations ORDER BY created_at DESC LIMIT 200").all<Record<string, unknown>>();
  return c.json({ requests: rows.results.map((r) => ({ ...r, attributes: parseJson(r.attributes as string, {}) })) });
});
registrationAdminRoutes.post("/registration/requests/:id/approve", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, "registration.request.approved", c.req.path, async () => {
    const row = await c.env.DB.prepare("SELECT * FROM self_service_registrations WHERE id = ? AND status = 'pending_approval'").bind(c.req.param("id")).first<{ id: string; email: string; name: string; attributes_json: string }>();
    if (!row) return { response: c.json({ error: "요청을 찾을 수 없어요." }, 404), actorUserId: actor.userId };
    const config = await emptyConfig(c.env, actor.userId); const created = await createUser(c.env, actor.userId, row.email, row.name, parseJson<AttributeSet>(row.attributes_json, {}), parseJson<string[]>(config.default_group_ids, []));
    await c.env.DB.prepare("UPDATE self_service_registrations SET status='activated', user_id=?, decided_by=?, decided_at=? WHERE id=? AND status='pending_approval'").bind(created.id, actor.userId, new Date().toISOString(), row.id).run();
    return { response: c.json({ approved: true, userId: created.id, activationUrl: created.activationUrl }), actorUserId: actor.userId, targetUserId: created.id };
  });
});
registrationAdminRoutes.post("/registration/requests/:id/reject", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, "registration.request.rejected", c.req.path, async () => {
    const result = await c.env.DB.prepare("UPDATE self_service_registrations SET status='rejected', decided_by=?, decided_at=? WHERE id=? AND status='pending_approval'").bind(actor.userId, new Date().toISOString(), c.req.param("id")).run();
    return { response: result.meta.changes ? c.json({ rejected: true }) : c.json({ error: "요청을 찾을 수 없어요." }, 404), actorUserId: actor.userId };
  });
});

registrationAdminRoutes.get("/progressive-profiling", async (c) => {
  const rows = await c.env.DB.prepare("SELECT * FROM progressive_profile_prompts ORDER BY position,id").all<Prompt>();
  return c.json({ prompts: rows.results.map((p) => ({ id:p.id, attributeKey:p.attribute_key, label:p.label, description:p.description, fieldType:p.field_type, options:parseJson(p.options_json, []), minLoginCount:p.min_login_count, targetGroupIds:parseJson(p.target_group_ids, []), required:p.required===1, position:p.position, enabled:p.enabled===1 })) });
});
async function promptInput(body: Record<string, unknown>) {
  const groups = parseStringArray(body.targetGroupIds); const options = parseStringArray(body.options, 50);
  if (typeof body.attributeKey !== "string" || !KEY.test(body.attributeKey) || typeof body.label !== "string" || !body.label.trim() || body.label.length > 128 || (body.fieldType !== "text" && body.fieldType !== "select") || !groups || !options || (body.fieldType === "select" && options.length === 0) || !Number.isSafeInteger(body.minLoginCount) || Number(body.minLoginCount) < 1 || Number(body.minLoginCount) > 10000 || typeof body.required !== "boolean" || !Number.isSafeInteger(body.position ?? 0)) return null;
  return { attributeKey: body.attributeKey, label: body.label.trim(), description: typeof body.description === "string" ? body.description.slice(0, 512) : "", fieldType: body.fieldType, options, groups, minLoginCount: Number(body.minLoginCount), required: Number(body.required), position: Number(body.position ?? 0), enabled: body.enabled === undefined ? 1 : Number(bool(body.enabled)) };
}
registrationAdminRoutes.post("/progressive-profiling", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor; const body = await jsonBody(c); const p = body && await promptInput(body); if (!p) return c.json({ error: "프로필 질문을 확인해 주세요." }, 400);
  return auditStandaloneOperation(c.env, "registration.profile_prompt.created", c.req.path, async () => {
    const id = crypto.randomUUID(); const now = new Date().toISOString();
    await c.env.DB.prepare("INSERT INTO progressive_profile_prompts (id,attribute_key,label,description,field_type,options_json,min_login_count,target_group_ids,required,position,enabled,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,p.attributeKey,p.label,p.description,p.fieldType,JSON.stringify(p.options),p.minLoginCount,JSON.stringify(p.groups),p.required,p.position,p.enabled,actor.userId,now).run();
    return { response: c.json({ id }, 201), actorUserId: actor.userId };
  });
});
registrationAdminRoutes.put("/progressive-profiling/:id", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor; const body = await jsonBody(c); const p = body && await promptInput(body); if (!p) return c.json({ error: "프로필 질문을 확인해 주세요." }, 400);
  return auditStandaloneOperation(c.env, "registration.profile_prompt.updated", c.req.path, async () => {
    const r = await c.env.DB.prepare("UPDATE progressive_profile_prompts SET attribute_key=?,label=?,description=?,field_type=?,options_json=?,min_login_count=?,target_group_ids=?,required=?,position=?,enabled=? WHERE id=?").bind(p.attributeKey,p.label,p.description,p.fieldType,JSON.stringify(p.options),p.minLoginCount,JSON.stringify(p.groups),p.required,p.position,p.enabled,c.req.param("id")).run();
    return { response: r.meta.changes ? c.json({ saved:true }) : c.json({ error:"질문을 찾을 수 없어요." },404), actorUserId:actor.userId };
  });
});
registrationAdminRoutes.delete("/progressive-profiling/:id", async (c) => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, "registration.profile_prompt.deleted", c.req.path, async () => {
    const r = await c.env.DB.prepare("DELETE FROM progressive_profile_prompts WHERE id=?").bind(c.req.param("id")).run();
    return { response:r.meta.changes ? c.json({ deleted:true }) : c.json({ error:"질문을 찾을 수 없어요." },404), actorUserId:actor.userId };
  });
});

registrationPublicAndUserRoutes.get("/api/registration/config", async (c) => {
  await ensureRegistrationSchema(c.env); const row = await configRow(c.env);
  return c.json(row ? publicConfig(row) : { enabled:false, fields:[], requireAdminApproval:false }, 200, { "Cache-Control":"no-store" });
});
registrationPublicAndUserRoutes.post("/api/registration/submit", async (c) => {
  await ensureRegistrationSchema(c.env); const origin = requireSameOrigin(c); if (origin) return origin;
  const ip = requestClientIp(c.req.raw); const ipBudget = await consumeBudget(c.env, `registration:ip:${ip}`, 10, 60_000); if (!ipBudget) return c.json({ error:"요청을 처리하지 못했어요." },503); if (!ipBudget.allowed) return c.json({ error:"요청이 너무 많아요. 잠시 후 다시 시도해 주세요." },429);
  const body = await jsonBody(c); if (!body) return c.json({ error:"입력 내용을 확인해 주세요." },400);
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : ""; const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!EMAIL.test(email) || email.length > 254 || !name || name.length > 128) return c.json({ error:"이름과 올바른 이메일을 입력해 주세요." },400);
  const emailBudget = await consumeBudget(c.env, `registration:email:${email}`, 5, 60 * 60_000); if (!emailBudget) return c.json({ error:"요청을 처리하지 못했어요." },503); if (!emailBudget.allowed) return c.json({ error:"요청이 너무 많아요. 잠시 후 다시 시도해 주세요." },429);
  const config = await configRow(c.env); if (!config || config.enabled !== 1) return c.json({ error:"현재 회원 가입을 받고 있지 않아요." },403);
  const domains = parseJson<string[]>(config.allowed_email_domains, []); const domain = email.slice(email.lastIndexOf("@") + 1); if (domains.length && !domains.includes(domain)) return c.json({ error:"허용된 이메일 도메인이 아니에요." },403);
  const fields = parseJson<Field[]>(config.registration_fields_json, []); const rawAttrs = body.fields && typeof body.fields === "object" && !Array.isArray(body.fields) ? body.fields as Record<string, unknown> : {};
  const attrs: Record<string, unknown> = {};
  for (const field of fields) { const value = rawAttrs[field.key]; if (field.required && (typeof value !== "string" || !value.trim())) return c.json({ error:`${field.label} 항목을 입력해 주세요.` },400); if (value !== undefined && (typeof value !== "string" || value.length > 512)) return c.json({ error:"입력 내용을 확인해 주세요." },400); if (typeof value === "string" && value.trim()) attrs[field.key] = value.trim(); }
  const parsed = parseAttributesInput(attrs); if (!parsed.ok) return c.json({ error:"입력 내용을 확인해 주세요." },400);
  const mode = config.require_admin_approval === 1 ? "approval" : "activation";
  const existing = await c.env.DB.prepare('SELECT id FROM "user" WHERE lower(email)=? LIMIT 1').bind(email).first<{id:string}>();
  if (existing) {
    await insertAuditEvent(c.env,{ id:crypto.randomUUID(), actor_user_id:null, target_user_id:null, event_type:"registration.self_service.duplicate_ignored", outcome:"success", request_path:c.req.path, client_ip:ip }).catch(()=>undefined);
    return c.json({ accepted:true, mode },202);
  }
  if (config.require_admin_approval === 1) {
    await c.env.DB.prepare("INSERT INTO self_service_registrations (id,email,name,attributes_json,status,created_at) VALUES (?,?,?,?, 'pending_approval',?)").bind(crypto.randomUUID(),email,name,JSON.stringify(parsed.attributes),new Date().toISOString()).run();
    await insertAuditEvent(c.env,{id:crypto.randomUUID(),actor_user_id:null,target_user_id:null,event_type:"registration.self_service.created",outcome:"success",request_path:c.req.path,client_ip:ip}).catch(()=>undefined);
    return c.json({ accepted:true, mode:"approval" },202);
  }
  const created = await createUser(c.env,"self-service",email,name,parsed.attributes,parseJson<string[]>(config.default_group_ids,[]));
  await insertAuditEvent(c.env,{id:crypto.randomUUID(),actor_user_id:null,target_user_id:created.id,event_type:"registration.self_service.created",outcome:"success",request_path:c.req.path,client_ip:ip}).catch(()=>undefined);
  return c.json({ accepted:true, mode:"activation" },202);
});

async function requireProfileUser(c: Context<{Bindings:Env}>) {
  const session = await createAuth(c.env).api.getSession({ headers:c.req.raw.headers });
  if (!session || !(await userIsActive(c.env,session.user.id).catch(()=>false))) return Response.json({error:"로그인이 필요해요."},{status:401});
  if (c.req.method !== "GET") { const origin = requireSameOrigin(c); if (origin) return origin; }
  return session.user.id;
}
async function missingPrompts(env:Env,userId:string) {
  const prompts=(await env.DB.prepare("SELECT * FROM progressive_profile_prompts WHERE enabled=1 ORDER BY position,id").all<Prompt>()).results;
  const attrs=(await getObjectAttributes(env,"user",userId)).attributes;
  const missing=[];
  for (const p of prompts) {
    if (attrs[p.attribute_key] !== undefined && attrs[p.attribute_key] !== null && attrs[p.attribute_key] !== "") continue;
    const count=(await env.DB.prepare('SELECT COUNT(*) AS n FROM "session" WHERE "userId"=?').bind(userId).first<{n:number}>())?.n ?? 0;
    if (count < p.min_login_count) continue;
    const groups=parseJson<string[]>(p.target_group_ids,[]);
    if (groups.length && !(await env.DB.prepare(`SELECT 1 AS yes FROM directory_group_members WHERE user_id=? AND group_id IN (${groups.map(()=>"?").join(",")}) LIMIT 1`).bind(userId,...groups).first())) continue;
    missing.push({id:p.id,attributeKey:p.attribute_key,label:p.label,description:p.description,fieldType:p.field_type,options:parseJson(p.options_json,[]),required:p.required===1});
  }
  return missing;
}
registrationPublicAndUserRoutes.get("/api/me/progressive-profile",async(c)=>{
  await ensureRegistrationSchema(c.env); const userId=await requireProfileUser(c); if(userId instanceof Response)return userId;
  return c.json({missingFields:await missingPrompts(c.env,userId)});
});
registrationPublicAndUserRoutes.post("/api/me/progressive-profile",async(c)=>{
  await ensureRegistrationSchema(c.env); const userId=await requireProfileUser(c); if(userId instanceof Response)return userId;
  const body=await jsonBody(c); const values=body?.values; if(!values||typeof values!=="object"||Array.isArray(values))return c.json({error:"입력 내용을 확인해 주세요."},400);
  const prompts=(await c.env.DB.prepare("SELECT * FROM progressive_profile_prompts WHERE enabled=1").all<Prompt>()).results; const allowed=new Map(prompts.map((p)=>[p.attribute_key,p])); const input=values as Record<string,unknown>;
  if(Object.keys(input).some((key)=>!allowed.has(key)))return c.json({error:"설정된 질문에만 답할 수 있어요."},400);
  const submitted:Record<string,unknown>={};
  for(const [key,value] of Object.entries(input)){const p=allowed.get(key)!;if(typeof value!=="string"||value.length>512||(p.field_type==="select"&&!parseJson<string[]>(p.options_json,[]).includes(value)))return c.json({error:"입력 내용을 확인해 주세요."},400);submitted[key]=value.trim();}
  const parsed=parseAttributesInput(submitted);if(!parsed.ok)return c.json({error:"입력 내용을 확인해 주세요."},400);
  const current=await getObjectAttributes(c.env,"user",userId);await setObjectAttributes(c.env,"user",userId,{...current.attributes,...parsed.attributes},userId);
  await insertAuditEvent(c.env,{id:crypto.randomUUID(),actor_user_id:userId,target_user_id:userId,event_type:"user.progressive_profile.complete",outcome:"success",request_path:c.req.path}).catch(()=>undefined);
  return c.json({ok:true,missingFields:await missingPrompts(c.env,userId)});
});
