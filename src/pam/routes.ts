import { Hono, type Context } from "hono";
import { auditStandaloneOperation, insertAuditEvent } from "../audit/store";
import { createAuth } from "../auth/config";
import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { sessionSatisfiesRequireMfa } from "../mfa/second-factor";
import { requireAdministrator, requireSameOrigin } from "../security/authorization";
import { userIsActive } from "../security/issuance-guard";
import { enforceAuthenticatedSessionGeoBinding, isSessionBindingEnforcedPath } from "../security/session-geo-binding";
import { jwkToOpenSshEcdsaPublicKey, parseOpenSshEcdsaPublicKey, signOpenSshUserCert, writeBytes } from "./openssh-cert";
import { ensurePamSchema } from "./schema";

type PamContext = Context<{ Bindings: Env }>;
type Protocol = "ssh" | "rdp";
type Session = NonNullable<Awaited<ReturnType<ReturnType<typeof createAuth>["api"]["getSession"]>>>;

interface CaRow {
  private_jwk_encrypted: string;
  openssh_public_key: string;
  rotated_at: string;
}

interface TargetRow {
  id: string;
  slug: string;
  name: string;
  protocol: Protocol;
  hostname: string;
  port: number;
  allowed_group_ids: string;
  allowed_principals: string;
  require_mfa: number;
  max_ttl_seconds: number;
  bastion_secret_encrypted: string | null;
  enabled: number;
  updated_at: string;
}

interface GrantRow {
  id: string;
  serial: number;
  user_id: string;
  user_email: string;
  target_id: string;
  target_name?: string;
  protocol: Protocol;
  principals_json: string;
  issued_at: string;
  expires_at: string;
  consumed_at: string | null;
  revoked_at: string | null;
}

export const pamAdminRoutes = new Hono<{ Bindings: Env }>();
export const pamUserAndBastionRoutes = new Hono<{ Bindings: Env }>();

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const caPurpose = "workpass:pam:ssh-ca";
const ticketTtlSeconds = 120;
const principalPattern = /^[\p{L}\p{N}_.@+ $\\-]{1,128}$/u;
const slugPattern = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const grantColumns = `id, serial, user_id, user_email, target_id, protocol, principals_json,
  issued_at, expires_at, consumed_at, revoked_at`;

function base64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64url(value: string) {
  return Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (character) => character.charCodeAt(0));
}

async function fallbackKey(env: Env, purpose: string) {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is required for PAM sealed storage");
  const material = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: encoder.encode(purpose) },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function sealPamSecret(env: Env, value: string, purpose: string) {
  if (env.AEAD_SEALING_KEY) return sealString(env, value, purpose);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await fallbackKey(env, purpose);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(value));
  return `hkdf1.${base64url(iv)}.${base64url(new Uint8Array(ciphertext))}`;
}

async function unsealPamSecret(env: Env, envelope: string, purpose: string) {
  if (!envelope.startsWith("hkdf1.")) return unsealString(env, envelope, purpose);
  const [, nonce, ciphertext, extra] = envelope.split(".");
  if (!nonce || nonce.length !== 16 || !ciphertext || extra !== undefined) throw new Error("Invalid PAM secret envelope");
  const key = await fallbackKey(env, purpose);
  return decoder.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: decodeBase64url(nonce) }, key, decodeBase64url(ciphertext)));
}

const bastionPurpose = (id: string) => `workpass:pam:rdp-bastion:${id}`;

async function newCa(env: Env) {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const [privateJwk, publicJwk] = await Promise.all([
    crypto.subtle.exportKey("jwk", keys.privateKey),
    crypto.subtle.exportKey("jwk", keys.publicKey),
  ]);
  return {
    private_jwk_encrypted: await sealPamSecret(env, JSON.stringify(privateJwk), caPurpose),
    public_jwk: JSON.stringify(publicJwk),
    openssh_public_key: jwkToOpenSshEcdsaPublicKey(publicJwk, "workpass-pam-ca"),
    rotated_at: new Date().toISOString(),
  };
}

function caWrite(env: Env, ca: Awaited<ReturnType<typeof newCa>>, rotate: boolean) {
  return env.DB.prepare(`INSERT INTO pam_ssh_ca (id, private_jwk_encrypted, public_jwk, openssh_public_key, rotated_at)
    VALUES (1, ?, ?, ?, ?) ON CONFLICT(id) ${rotate ? `DO UPDATE SET
      private_jwk_encrypted = excluded.private_jwk_encrypted, public_jwk = excluded.public_jwk,
      openssh_public_key = excluded.openssh_public_key, rotated_at = excluded.rotated_at` : "DO NOTHING"}`)
    .bind(ca.private_jwk_encrypted, ca.public_jwk, ca.openssh_public_key, ca.rotated_at);
}

async function getCa(env: Env) {
  const query = env.DB.prepare("SELECT private_jwk_encrypted, openssh_public_key, rotated_at FROM pam_ssh_ca WHERE id = 1");
  const existing = await query.first<CaRow>();
  if (existing) return existing;
  await caWrite(env, await newCa(env), false).run();
  const created = await query.first<CaRow>();
  if (!created) throw new Error("PAM SSH CA could not be initialized");
  return created;
}

function publicCa(ca: CaRow) {
  return { opensshPublicKey: ca.openssh_public_key, rotatedAt: ca.rotated_at };
}

function publicTarget(target: TargetRow) {
  return {
    id: target.id, slug: target.slug, name: target.name, protocol: target.protocol,
    hostname: target.hostname, port: target.port, allowedPrincipals: JSON.parse(target.allowed_principals) as string[],
    requireMfa: target.require_mfa === 1, maxTtlSeconds: target.max_ttl_seconds, enabled: target.enabled === 1,
  };
}

function adminTarget(target: TargetRow) {
  return { ...publicTarget(target), allowedGroupIds: JSON.parse(target.allowed_group_ids) as string[], hasBastionSecret: !!target.bastion_secret_encrypted };
}

function publicGrant(grant: GrantRow) {
  return {
    id: grant.id, serial: grant.serial, userId: grant.user_id, email: grant.user_email,
    targetId: grant.target_id, targetName: grant.target_name, protocol: grant.protocol, principals: JSON.parse(grant.principals_json) as string[],
    issuedAt: grant.issued_at, expiresAt: grant.expires_at, consumedAt: grant.consumed_at, revokedAt: grant.revoked_at,
  };
}

function jsonObject(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

async function body(c: PamContext) {
  try {
    const bytes = await limitedBody(c.req.raw, 16_384);
    return bytes ? jsonObject(JSON.parse(decoder.decode(bytes))) : null;
  } catch {
    return null;
  }
}

async function limitedBody(request: Request, max: number) {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const buffer = new Uint8Array(max);
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return buffer.subarray(0, length);
      if (length + value.length > max) {
        await reader.cancel();
        return null;
      }
      buffer.set(value, length);
      length += value.length;
    }
  } finally {
    reader.releaseLock();
  }
}

function validList(value: unknown, pattern: RegExp): value is string[] {
  return Array.isArray(value) && value.length <= 64 && value.every((item) => typeof item === "string" && pattern.test(item));
}

function validHostname(hostname: string) {
  if (hostname.length > 253) return false;
  if (/^\[[0-9a-f:.]+\]$/i.test(hostname)) return URL.canParse(`https://${hostname}`);
  return hostname.replace(/\.$/, "").split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

function targetInput(input: Record<string, unknown> | null, existing?: TargetRow | null) {
  if (!input) return null;
  const { name, hostname, bastionSecret } = input;
  const slug = input.slug ?? existing?.slug;
  const protocol = input.protocol ?? existing?.protocol;
  const port = input.port ?? existing?.port ?? (protocol === "rdp" ? 3389 : 22);
  const maxTtl = input.maxTtlSeconds ?? existing?.max_ttl_seconds ?? 1800;
  const requireMfa = input.requireMfa ?? (existing ? existing.require_mfa === 1 : true);
  const groupIds = input.allowedGroupIds ?? (existing ? JSON.parse(existing.allowed_group_ids) as unknown : []);
  const principals = input.allowedPrincipals ?? (existing ? JSON.parse(existing.allowed_principals) as unknown : []);
  if (typeof slug !== "string" || !slugPattern.test(slug) || (existing && slug !== existing.slug) ||
      typeof name !== "string" || !name.trim() || name.length > 200 ||
      (protocol !== "ssh" && protocol !== "rdp") || (existing && protocol !== existing.protocol) ||
      typeof hostname !== "string" || !validHostname(hostname) ||
      typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof maxTtl !== "number" || !Number.isInteger(maxTtl) || maxTtl < 60 || maxTtl > 28800 ||
      typeof requireMfa !== "boolean" || !validList(groupIds, /^[A-Za-z0-9_.:-]{1,128}$/) ||
      !validList(principals, principalPattern) || principals.length === 0 || principals.some((principal) => principal !== principal.trim()) ||
      (bastionSecret !== undefined && (protocol !== "rdp" || typeof bastionSecret !== "string" || bastionSecret.length < 32 || bastionSecret.length > 512)) ||
      (protocol === "rdp" && !bastionSecret && !existing?.bastion_secret_encrypted)) return null;
  return {
    slug, name: name.trim(), protocol, hostname, port, maxTtl, requireMfa, bastionSecret,
    groupIds: JSON.stringify([...new Set(groupIds)]), principals: JSON.stringify([...new Set(principals)]),
  };
}

function targetBySlug(env: Env, slug: string) {
  return env.DB.prepare("SELECT * FROM pam_server_targets WHERE slug = ?").bind(slug).first<TargetRow>();
}

function auditEvent(c: PamContext, type: string, actor: string | null, context?: Record<string, unknown>, userId?: string) {
  return {
    id: crypto.randomUUID(), event_type: `pam.${type}`, actor_user_id: actor, target_user_id: userId ?? null,
    outcome: "success" as const, request_path: c.req.path, event_context: context,
  };
}

pamAdminRoutes.get("/pam/ca", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const ca = await getCa(c.env);
  await insertAuditEvent(c.env, auditEvent(c, "ca.read", admin.userId));
  return c.json(publicCa(ca));
});

pamAdminRoutes.post("/pam/ca/rotate", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const ca = await newCa(c.env);
  await insertAuditEvent(c.env, auditEvent(c, "ca.rotate", admin.userId), [caWrite(c.env, ca, true)]);
  return c.json(publicCa(ca));
});

pamAdminRoutes.get("/pam/targets", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const rows = await c.env.DB.prepare("SELECT * FROM pam_server_targets ORDER BY name, slug").all<TargetRow>();
  await insertAuditEvent(c.env, auditEvent(c, "targets.list", admin.userId));
  return c.json({ targets: rows.results.map(adminTarget) });
});

pamAdminRoutes.post("/pam/targets", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  const input = targetInput(await body(c));
  if (!input) return c.json({ error: "Invalid target" }, 400);
  await ensurePamSchema(c.env);
  if (await targetBySlug(c.env, input.slug)) return c.json({ error: "Target already exists" }, 409);
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const secret = input.bastionSecret ? await sealPamSecret(c.env, input.bastionSecret, bastionPurpose(id)) : null;
  const statement = c.env.DB.prepare(`INSERT INTO pam_server_targets
      (id, slug, name, protocol, hostname, port, allowed_group_ids, allowed_principals,
       require_mfa, max_ttl_seconds, bastion_secret_encrypted, created_by, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
    .bind(id, input.slug, input.name, input.protocol, input.hostname, input.port, input.groupIds, input.principals,
      Number(input.requireMfa), input.maxTtl, secret, admin.userId, now, now);
  try {
    const [result] = await insertAuditEvent<TargetRow>(c.env, auditEvent(c, "target.create", admin.userId, { targetId: id }), [statement]);
    return c.json({ target: adminTarget(result!.results[0]!) }, 201);
  } catch (error) {
    if (/UNIQUE constraint failed: pam_server_targets\.slug/.test(String(error))) return c.json({ error: "Target already exists" }, 409);
    throw error;
  }
});

pamAdminRoutes.put("/pam/targets/:slug", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const existing = await targetBySlug(c.env, c.req.param("slug"));
  if (!existing) return c.json({ error: "Target not found" }, 404);
  const input = targetInput(await body(c), existing);
  if (!input) return c.json({ error: "Invalid target" }, 400);
  const secret = input.bastionSecret ? await sealPamSecret(c.env, input.bastionSecret, bastionPurpose(existing.id)) : null;
  const now = new Date(Math.max(Date.now(), Date.parse(existing.updated_at) + 1)).toISOString();
  const statement = c.env.DB.prepare(`UPDATE pam_server_targets SET name = ?, hostname = ?, port = ?, allowed_group_ids = ?,
      allowed_principals = ?, require_mfa = ?, max_ttl_seconds = ?, bastion_secret_encrypted = COALESCE(?, bastion_secret_encrypted), updated_at = ?
    WHERE id = ? AND updated_at = ? RETURNING *`)
    .bind(input.name, input.hostname, input.port, input.groupIds, input.principals, Number(input.requireMfa),
      input.maxTtl, secret, now, existing.id, existing.updated_at);
  const updated = await statement.first<TargetRow>();
  if (!updated) return c.json({ error: "Target changed; reload and retry" }, 409);
  await insertAuditEvent(c.env, auditEvent(c, "target.update", admin.userId, { targetId: updated.id }));
  return c.json({ target: adminTarget(updated) });
});

for (const action of ["enable", "disable"] as const) {
  pamAdminRoutes.post(`/pam/targets/:slug/${action}`, async (c) => {
    const admin = await requireAdministrator(c);
    if (admin instanceof Response) return admin;
    await ensurePamSchema(c.env);
    const now = new Date().toISOString();
    const target = await c.env.DB.prepare(`UPDATE pam_server_targets SET enabled = ?,
      updated_at = CASE WHEN updated_at >= ? THEN strftime('%Y-%m-%dT%H:%M:%fZ', updated_at, '+0.001 seconds') ELSE ? END
      WHERE slug = ? RETURNING *`)
      .bind(Number(action === "enable"), now, now, c.req.param("slug")).first<TargetRow>();
    if (!target) return c.json({ error: "Target not found" }, 404);
    await insertAuditEvent(c.env, auditEvent(c, `target.${action}`, admin.userId, { targetId: target.id }));
    return c.json({ target: adminTarget(target) });
  });
}

pamAdminRoutes.delete("/pam/targets/:slug", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const slug = c.req.param("slug");
  const deleted = await c.env.DB.prepare("DELETE FROM pam_server_targets WHERE slug = ? AND enabled = 0 RETURNING id")
    .bind(slug).first<{ id: string }>();
  if (!deleted) return await targetBySlug(c.env, slug)
    ? c.json({ error: "Disable the target before deleting it" }, 409) : c.json({ error: "Target not found" }, 404);
  await insertAuditEvent(c.env, auditEvent(c, "target.delete", admin.userId, { targetId: deleted.id }));
  return c.json({ deleted: true });
});

pamAdminRoutes.get("/pam/grants", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const rows = await c.env.DB.prepare(`SELECT g.*, t.name AS target_name FROM pam_issued_grants g
    JOIN pam_server_targets t ON t.id = g.target_id WHERE g.expires_at > ? ORDER BY g.issued_at DESC, g.id DESC`)
    .bind(new Date().toISOString()).all<GrantRow>();
  await insertAuditEvent(c.env, auditEvent(c, "grants.list", admin.userId));
  return c.json({ grants: rows.results.map(publicGrant) });
});

pamAdminRoutes.post("/pam/grants/:id/revoke", async (c) => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  await ensurePamSchema(c.env);
  const grant = await c.env.DB.prepare(`UPDATE pam_issued_grants SET revoked_at = COALESCE(revoked_at, ?)
    WHERE id = ? RETURNING ${grantColumns}`).bind(new Date().toISOString(), c.req.param("id")).first<GrantRow>();
  if (!grant) return c.json({ error: "Grant not found" }, 404);
  await insertAuditEvent(c.env, auditEvent(c, "grant.revoke", admin.userId, { grantId: grant.id, protocol: grant.protocol }, grant.user_id));
  return c.json({ grant: publicGrant(grant) });
});

async function activeSession(c: PamContext) {
  const request = c.req.raw;
  const session = await createAuth(c.env).api.getSession({ headers: request.headers });
  if (!session || !await userIsActive(c.env, session.user.id).catch(() => false)) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  // Until the shared guard recognizes PAM paths, use its security namespace
  // while retaining the original request's edge-derived properties.
  const bindingRequest = isSessionBindingEnforcedPath(c.req.path) ? request : new Proxy(request, {
    get(target, property) {
      if (property === "url") return new URL(`/api/security${c.req.path.slice(4)}`, target.url).href;
      return Reflect.get(target, property, target);
    },
  });
  return await enforceAuthenticatedSessionGeoBinding(c.env, bindingRequest, session) ?? session;
}

// Privileged targets always require an explicit group assignment.
const groupAccess = (userId: "?" | "pam_issued_grants.user_id" = "?") => `EXISTS (
  SELECT 1 FROM directory_group_members AS m JOIN json_each(t.allowed_group_ids) AS g ON g.value = m.group_id
  WHERE m.user_id = ${userId}
)`;

pamUserAndBastionRoutes.get("/api/pam/targets", async (c) => {
  const session = await activeSession(c);
  if (session instanceof Response) return session;
  await ensurePamSchema(c.env);
  const rows = await c.env.DB.prepare(`SELECT t.* FROM pam_server_targets AS t WHERE t.enabled = 1 AND ${groupAccess()}
    ORDER BY t.name, t.slug`).bind(session.user.id).all<TargetRow>();
  return c.json({ targets: rows.results.map(publicTarget) });
});

async function issuanceTarget(c: PamContext, session: Session, input: Record<string, unknown>, protocol: Protocol) {
  const slug = input.targetSlug;
  if (typeof slug !== "string" || !slugPattern.test(slug)) return c.json({ error: "Invalid target" }, 400);
  const target = await c.env.DB.prepare(`SELECT t.* FROM pam_server_targets AS t
    WHERE t.slug = ? AND t.protocol = ? AND t.enabled = 1 AND ${groupAccess()}`).bind(slug, protocol, session.user.id).first<TargetRow>();
  if (!target) return c.json({ error: "Access to this target is forbidden" }, 403);
  if (target.require_mfa === 1 && !await sessionSatisfiesRequireMfa(c.env, session)) {
    return c.json({ error: "Additional verification is required" }, 403);
  }
  return target;
}

function allowedPrincipals(target: TargetRow, values: string[]) {
  const allowed = new Set(JSON.parse(target.allowed_principals) as string[]);
  return values.every((principal) => allowed.has(principal));
}

function randomSerial() {
  const words = crypto.getRandomValues(new Uint32Array(2));
  return ((words[0]! & 0x1fffff) * 0x1_0000_0000 + words[1]!) || 1;
}

async function sha256(value: Uint8Array<ArrayBuffer>) {
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", value)));
}

async function issueGrant(c: PamContext, target: TargetRow, session: Session, grant: {
  id: string; serial: number; principals: string[]; issuedAt: string; expiresAt: string;
  publicKeyHash?: string; ticketHash?: string; caPublicKey?: string;
}) {
  // A missing eligible snapshot produces a NULL target ID, aborting the D1 batch and its audit event.
  const statement = c.env.DB.prepare(`INSERT INTO pam_issued_grants
    (id, serial, user_id, user_email, target_id, protocol, principals_json, public_key_sha256, ticket_hash, issued_at, expires_at)
    VALUES (?, ?, ?, ?, (
      SELECT t.id FROM pam_server_targets t CROSS JOIN "user" u WHERE t.id = ? AND t.enabled = 1 AND t.updated_at = ?
        AND u.id = ? AND COALESCE(u.banned, 0) = 0 AND ${groupAccess()}
        AND (? IS NULL OR EXISTS (SELECT 1 FROM pam_ssh_ca WHERE openssh_public_key = ?))
    ), ?, ?, ?, ?, ?, ?)`)
    .bind(grant.id, grant.serial, session.user.id, session.user.email, target.id, target.updated_at,
      session.user.id, session.user.id, grant.caPublicKey ?? null, grant.caPublicKey ?? null, target.protocol,
      JSON.stringify(grant.principals), grant.publicKeyHash ?? null, grant.ticketHash ?? null, grant.issuedAt, grant.expiresAt);
  const event = target.protocol === "ssh" ? "ssh.certificate.issue" : "rdp.ticket.issue";
  try {
    await insertAuditEvent(c.env, auditEvent(c, event, session.user.id, { targetId: target.id, grantId: grant.id, serial: grant.serial }, session.user.id), [statement]);
    return true;
  } catch (error) {
    if (/NOT NULL constraint failed: pam_issued_grants\.target_id/.test(String(error))) return false;
    throw error;
  }
}

pamUserAndBastionRoutes.post("/api/pam/ssh/certificates", async (c) => {
  const session = await activeSession(c);
  if (session instanceof Response) return session;
  const originRejection = requireSameOrigin(c);
  if (originRejection) return originRejection;
  const input = await body(c);
  if (!input || typeof input.publicKey !== "string" || !validList(input.principals, principalPattern) ||
      (input.ttlSeconds !== undefined && (typeof input.ttlSeconds !== "number" || !Number.isSafeInteger(input.ttlSeconds) || input.ttlSeconds < 1))) {
    return c.json({ error: "Invalid certificate request" }, 400);
  }
  await ensurePamSchema(c.env);
  const target = await issuanceTarget(c, session, input, "ssh");
  if (target instanceof Response) return target;
  const principals = [...new Set(input.principals)];
  if (!principals.length || !allowedPrincipals(target, principals)) return c.json({ error: "Principal is not allowed" }, 403);
  const userPublicKey = await parseOpenSshEcdsaPublicKey(input.publicKey).catch(() => null);
  if (!userPublicKey) return c.json({ error: "Expected an OpenSSH ECDSA P-256 public key" }, 400);
  const ca = await getCa(c.env);
  const caPrivateJwk = JSON.parse(await unsealPamSecret(c.env, ca.private_jwk_encrypted, caPurpose)) as JsonWebKey;
  const validAfter = Math.floor(Date.now() / 1000);
  const ttl = Math.min(typeof input.ttlSeconds === "number" ? input.ttlSeconds : target.max_ttl_seconds, target.max_ttl_seconds);
  const validBefore = validAfter + ttl;
  const id = crypto.randomUUID();
  const serial = randomSerial();
  const certificate = await signOpenSshUserCert({ userPublicKey, caPrivateJwk, serial, keyId: `workpass:${target.slug}:${id}`, principals, validAfter, validBefore });
  const issued = await issueGrant(c, target, session, {
    id, serial, principals, issuedAt: new Date(validAfter * 1000).toISOString(), expiresAt: new Date(validBefore * 1000).toISOString(),
    publicKeyHash: await sha256(userPublicKey.blob), caPublicKey: ca.openssh_public_key,
  });
  if (!issued) return c.json({ error: "Access changed; retry the request" }, 403);
  c.header("Cache-Control", "no-store");
  return c.json({ certificate, serial, validAfter, validBefore, principals, caPublicKey: ca.openssh_public_key }, 201);
});

pamUserAndBastionRoutes.post("/api/pam/rdp/tickets", async (c) => {
  const session = await activeSession(c);
  if (session instanceof Response) return session;
  const originRejection = requireSameOrigin(c);
  if (originRejection) return originRejection;
  const input = await body(c);
  if (!input || typeof input.principal !== "string" || !principalPattern.test(input.principal)) return c.json({ error: "Invalid ticket request" }, 400);
  await ensurePamSchema(c.env);
  const target = await issuanceTarget(c, session, input, "rdp");
  if (target instanceof Response) return target;
  const principal = input.principal;
  if (!target.bastion_secret_encrypted || !allowedPrincipals(target, [principal])) return c.json({ error: "Access is forbidden" }, 403);
  const ticket = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const now = Date.now();
  const expiresAt = new Date(now + ticketTtlSeconds * 1000).toISOString();
  const id = crypto.randomUUID();
  const issued = await issueGrant(c, target, session, {
    id, serial: randomSerial(), principals: [principal], issuedAt: new Date(now).toISOString(), expiresAt,
    ticketHash: await sha256(encoder.encode(ticket)),
  });
  if (!issued) return c.json({ error: "Access changed; retry the request" }, 403);
  const rdpFileContent = `full address:s:${target.hostname}:${target.port}\nusername:s:${principal}\ngatewayaccesstoken:s:${ticket}\n`;
  c.header("Cache-Control", "no-store");
  return c.json({ ticket, expiresAt, rdpFileContent }, 201);
});

function unauthorizedBastion() {
  return Response.json({ allowed: false }, { status: 401, headers: { "Cache-Control": "no-store" } });
}

pamUserAndBastionRoutes.post("/api/pam/rdp/verify", async (c) => {
  const timestamp = c.req.header("X-Bastion-Timestamp");
  const signature = c.req.header("X-Bastion-Signature");
  if (!timestamp || !/^\d{1,12}$/.test(timestamp) || Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 60 ||
      !signature || !/^[a-f0-9]{64}$/i.test(signature)) return unauthorizedBastion();
  const rawBody = await limitedBody(c.req.raw, 4096).catch(() => null);
  if (!rawBody) return unauthorizedBastion();
  let input: Record<string, unknown> | null;
  try {
    input = jsonObject(JSON.parse(decoder.decode(rawBody)));
  } catch {
    return unauthorizedBastion();
  }
  const slug = input?.targetSlug;
  const ticket = input?.ticket;
  if ((slug !== undefined && (typeof slug !== "string" || !slugPattern.test(slug))) || typeof ticket !== "string" || !/^[\w-]{43}$/.test(ticket)) return unauthorizedBastion();
  await ensurePamSchema(c.env);
  const hash = await sha256(encoder.encode(ticket));
  const grant = await c.env.DB.prepare(`SELECT t.id AS target_id, t.hostname, t.port, t.updated_at,
      t.bastion_secret_encrypted, t.allowed_principals, g.id AS grant_id, g.user_id, g.user_email, g.principals_json
    FROM pam_issued_grants g JOIN pam_server_targets t ON t.id = g.target_id
    WHERE g.ticket_hash = ? AND g.protocol = 'rdp' AND g.consumed_at IS NULL AND g.revoked_at IS NULL
      AND g.expires_at > ? AND t.enabled = 1 AND (? IS NULL OR t.slug = ?)`)
    .bind(hash, new Date().toISOString(), slug ?? null, slug ?? null)
    .first<Pick<TargetRow, "hostname" | "port" | "updated_at" | "bastion_secret_encrypted" | "allowed_principals"> &
      Pick<GrantRow, "target_id" | "user_id" | "user_email" | "principals_json"> & { grant_id: string }>();
  if (!grant?.bastion_secret_encrypted) return unauthorizedBastion();
  const secret = await unsealPamSecret(c.env, grant.bastion_secret_encrypted, bastionPurpose(grant.target_id)).catch(() => null);
  if (!secret) return unauthorizedBastion();
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const signatureBytes = Uint8Array.from(signature.match(/../g)!, (hex) => Number.parseInt(hex, 16));
  if (!await crypto.subtle.verify("HMAC", key, signatureBytes, writeBytes(encoder.encode(`${timestamp}.`), rawBody))) return unauthorizedBastion();
  if (!await userIsActive(c.env, grant.user_id).catch(() => false)) return unauthorizedBastion();
  const [principal] = JSON.parse(grant.principals_json) as string[];
  if (!principal || !(JSON.parse(grant.allowed_principals) as string[]).includes(principal)) return unauthorizedBastion();
  return auditStandaloneOperation(c.env, "pam.rdp.ticket.redeem", c.req.path, async () => {
    const now = new Date().toISOString();
    const result = await c.env.DB.prepare(`UPDATE pam_issued_grants SET consumed_at = ?
       WHERE ticket_hash = ? AND target_id = ? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
        AND EXISTS (SELECT 1 FROM "user" u WHERE u.id = pam_issued_grants.user_id AND COALESCE(u.banned, 0) = 0)
        AND EXISTS (SELECT 1 FROM pam_server_targets t WHERE t.id = pam_issued_grants.target_id AND t.enabled = 1
          AND t.updated_at = ? AND ${groupAccess("pam_issued_grants.user_id")})`)
      .bind(now, hash, grant.target_id, now, grant.updated_at).run();
    const response = result.meta.changes === 1
      ? Response.json({ allowed: true, userId: grant.user_id, email: grant.user_email, hostname: grant.hostname, port: grant.port, principal },
        { headers: { "Cache-Control": "no-store" } })
      : unauthorizedBastion();
    return { response, targetUserId: grant.user_id };
  }, { targetId: grant.target_id, grantId: grant.grant_id });
});
