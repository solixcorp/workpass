import { Hono } from "hono";
import type { Env } from "../env";
import { assertOutboundHttpsUrl } from "../delivery/outbound";
import { sealString, unsealString } from "../crypto/sealed";
import { auditStandaloneOperation } from "../audit/store";
import { requireAdministrator } from "../security/authorization";
import { ensureSiemSchema } from "./schema";

export type SiemProvider = "splunk_hec" | "datadog" | "sentinel" | "https_jsonl";
export type SiemEvent = {
  id: string; occurred_at: string; actor_user_id: string | null; target_user_id: string | null;
  event_type: string; outcome: string; request_path: string; client_ip?: string | null;
  event_context?: string | Record<string, unknown> | null; log_pos?: number; content_hash?: string | null;
  hash_version?: number;
};
export type SiemFormattedPayload = { body: string; headers: Record<string, string> };

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function bytesToHex(bytes: Uint8Array): string { return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join(""); }
function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer { return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer; }
async function hmac(keyBytes: Uint8Array, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", bytesToArrayBuffer(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}
function base64Bytes(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export async function formatSiemPayload(provider: SiemProvider, events: SiemEvent[], creds: string, workspaceId: string | null, now = new Date()): Promise<SiemFormattedPayload> {
  if (provider === "splunk_hec") return {
    body: events.map((event) => JSON.stringify({ time: Math.floor(Date.parse(event.occurred_at) / 1000), host: "workpass", source: "workpass:audit", sourcetype: "_json", event })).join("\n"),
    headers: { Authorization: `Splunk ${creds}`, "Content-Type": "application/json" },
  };
  if (provider === "datadog") return {
    body: JSON.stringify(events.map((event) => ({ ddsource: "workpass", service: "workpass-idp", message: event.event_type, status: event.outcome === "success" ? "info" : "warn", timestamp: Date.parse(event.occurred_at), audit: event }))),
    headers: { "DD-API-KEY": creds, "Content-Type": "application/json" },
  };
  if (provider === "sentinel") {
    if (!workspaceId) throw new Error("Sentinel workspace ID is required");
    const date = now.toUTCString();
    const body = JSON.stringify(events);
    const byteLength = new TextEncoder().encode(body).byteLength;
    const stringToSign = `POST\n${byteLength}\napplication/json\nx-ms-date:${date}\n/api/logs`;
    const signature = bytesToBase64(await hmac(base64Bytes(creds), stringToSign));
    return { body, headers: { "Content-Type": "application/json", "Content-Length": String(byteLength), "x-ms-date": date, "Log-Type": "WorkPassAudit", Authorization: `SharedKey ${workspaceId}:${signature}` } };
  }
  const body = events.map((event) => JSON.stringify(event)).join("\n");
  return { body, headers: { Authorization: `Bearer ${creds}`, "Content-Type": "application/x-ndjson", "X-WorkPass-Signature": bytesToHex(await hmac(new TextEncoder().encode(creds), body)) } };
}

async function deriveFallbackKey(env: Env, slug: string, endpointUrl: string): Promise<Uint8Array> {
  if (!env.AUTH_SECRET) throw new Error("AUTH_SECRET is not configured");
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.AUTH_SECRET), "HKDF", false, ["deriveBits"]);
  const origin = new URL(endpointUrl).origin;
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("workpass:siem:" + slug + ":" + origin), info: new TextEncoder().encode("workpass:siem:credentials:v1") }, material, 256);
  return new Uint8Array(bits);
}
export async function encryptSiemCredential(env: Env, slug: string, endpointUrl: string, secret: string): Promise<string> {
  if (env.AEAD_SEALING_KEY) return `sealed:${await sealString(env, secret, `workpass:siem:${slug}`)}`;
  const key = await deriveFallbackKey(env, slug, endpointUrl);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const origin = new URL(endpointUrl).origin;
  const cryptoKey = await crypto.subtle.importKey("raw", bytesToArrayBuffer(key), "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: bytesToArrayBuffer(iv), additionalData: new TextEncoder().encode(origin) }, cryptoKey, new TextEncoder().encode(secret)));
  return `hkdf1.${bytesToBase64(iv)}.${bytesToBase64(ciphertext)}`;
}
export async function decryptSiemCredential(env: Env, slug: string, endpointUrl: string, envelope: string): Promise<string> {
  if (envelope.startsWith("sealed:")) return unsealString(env, envelope.slice(7), `workpass:siem:${slug}`);
  const [version, ivText, ciphertextText] = envelope.split(".");
  if (version !== "hkdf1" || !ivText || !ciphertextText) throw new Error("Credential envelope is invalid");
  const origin = new URL(endpointUrl).origin;
  const key = await deriveFallbackKey(env, slug, endpointUrl);
  const cryptoKey = await crypto.subtle.importKey("raw", bytesToArrayBuffer(key), "AES-GCM", false, ["decrypt"]);
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytesToArrayBuffer(base64Bytes(ivText)), additionalData: new TextEncoder().encode(origin) }, cryptoKey, bytesToArrayBuffer(base64Bytes(ciphertextText)));
  return new TextDecoder().decode(opened);
}

type StreamRow = { id: string; slug: string; name: string; provider: SiemProvider; endpoint_url: string; workspace_id: string | null; credentials_encrypted: string; event_types_json: string; cursor_occurred_at: string | null; cursor_event_id: string | null; delivered_count: number; failed_count: number; last_delivered_at: string | null; last_error: string | null; enabled: number; created_by: string; created_at: string; updated_at: string };
function publicStream(row: StreamRow) { const { credentials_encrypted: _secret, ...safe } = row; return { ...safe, enabled: row.enabled === 1, eventTypes: JSON.parse(row.event_types_json) as string[] }; }
function safeError(error: unknown): string { return (error instanceof Error ? error.message : "Delivery failed").replace(/(Bearer|Splunk|SharedKey)\s+\S+/gi, "$1 [redacted]").slice(0, 300); }

export async function flushSiemStreams(env: Env, opts: { slug?: string; batchSize?: number } = {}): Promise<{ streamsProcessed: number; eventsDelivered: number; errors: number }> {
  await ensureSiemSchema(env);
  const size = Math.min(Math.max(Math.floor(opts.batchSize ?? 100), 1), 1000);
  const rows = opts.slug
    ? await env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ? AND enabled = 1").bind(opts.slug).all<StreamRow>()
    : await env.DB.prepare("SELECT * FROM audit_siem_streams WHERE enabled = 1 ORDER BY created_at, id").all<StreamRow>();
  let streamsProcessed = 0, eventsDelivered = 0, errors = 0;
  for (const stream of rows.results) {
    streamsProcessed += 1;
    try {
      assertOutboundHttpsUrl(stream.endpoint_url, "SIEM endpoint");
      const cursorAt = stream.cursor_occurred_at ?? "";
      const cursorId = stream.cursor_event_id ?? "";
      const allowed = JSON.parse(stream.event_types_json) as unknown;
      const eventTypes = Array.isArray(allowed) ? allowed.filter((value): value is string => typeof value === "string") : [];
      const result = await env.DB.prepare(`SELECT id, occurred_at, actor_user_id, target_user_id, event_type, outcome, request_path, client_ip, event_context, log_pos, content_hash, COALESCE(hash_version, 1) AS hash_version
        FROM audit_events WHERE outcome != 'started' AND (occurred_at > ? OR (occurred_at = ? AND id > ?))
          AND (? = 0 OR event_type IN (SELECT value FROM json_each(?)))
        ORDER BY occurred_at ASC, id ASC LIMIT ?`).bind(cursorAt, cursorAt, cursorId, eventTypes.length ? 1 : 0, JSON.stringify(eventTypes), size).all<SiemEvent>();
      const batch = result.results;
      if (!batch.length) continue;
      const events = batch.map((event) => ({ ...event, event_context: typeof event.event_context === "string" ? JSON.parse(event.event_context) : event.event_context ?? null }));
      const creds = await decryptSiemCredential(env, stream.slug, stream.endpoint_url, stream.credentials_encrypted);
      const payload = await formatSiemPayload(stream.provider, events, creds, stream.workspace_id);
      const response = await fetch(stream.endpoint_url, { method: "POST", headers: payload.headers, body: payload.body, redirect: "manual", signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw new Error(`Receiver returned HTTP ${response.status}`);
      const last = batch.at(-1)!;
      const deliveredAt = new Date().toISOString();
      await env.DB.prepare("UPDATE audit_siem_streams SET cursor_occurred_at = ?, cursor_event_id = ?, delivered_count = delivered_count + ?, last_delivered_at = ?, last_error = NULL, updated_at = ? WHERE id = ?").bind(last.occurred_at, last.id, batch.length, deliveredAt, deliveredAt, stream.id).run();
      eventsDelivered += batch.length;
    } catch (error) {
      errors += 1;
      await env.DB.prepare("UPDATE audit_siem_streams SET failed_count = failed_count + 1, last_error = ?, updated_at = ? WHERE id = ?").bind(safeError(error), new Date().toISOString(), stream.id).run();
    }
  }
  return { streamsProcessed, eventsDelivered, errors };
}

export const siemAdminRoutes = new Hono<{ Bindings: Env }>();
siemAdminRoutes.get("/siem-streams", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureSiemSchema(c.env);
  const rows = await c.env.DB.prepare("SELECT * FROM audit_siem_streams ORDER BY name, slug").all<StreamRow>();
  return c.json({ streams: rows.results.map(publicStream) });
});
siemAdminRoutes.post("/siem-streams", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!body || typeof body.slug !== "string" || !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(body.slug) || typeof body.name !== "string" || !body.name.trim() || typeof body.provider !== "string" || !["splunk_hec", "datadog", "sentinel", "https_jsonl"].includes(body.provider) || typeof body.endpointUrl !== "string" || typeof body.secret !== "string" || !body.secret || (body.workspaceId !== undefined && typeof body.workspaceId !== "string") || (body.eventTypes !== undefined && (!Array.isArray(body.eventTypes) || !body.eventTypes.every((v) => typeof v === "string")))) return c.json({ error: "SIEM stream fields are invalid" }, 400);
  try { assertOutboundHttpsUrl(body.endpointUrl, "SIEM endpoint"); } catch { return c.json({ error: "SIEM endpoint must be a public HTTPS URL" }, 400); }
  await ensureSiemSchema(c.env);
  return auditStandaloneOperation(c.env, "siem.stream.create", c.req.path, async () => {
    const now = new Date().toISOString(), id = crypto.randomUUID();
    const encrypted = await encryptSiemCredential(c.env, body.slug as string, body.endpointUrl as string, body.secret as string);
    await c.env.DB.prepare("INSERT INTO audit_siem_streams (id, slug, name, provider, endpoint_url, workspace_id, credentials_encrypted, event_types_json, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(id, body.slug, (body.name as string).trim(), body.provider, body.endpointUrl, body.workspaceId ?? null, encrypted, JSON.stringify(body.eventTypes ?? []), body.enabled === true ? 1 : 0, admin.userId, now, now).run();
    return { response: Response.json({ stream: publicStream((await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE id = ?").bind(id).first<StreamRow>())!) }, { status: 201 }), actorUserId: admin.userId };
  });
});
siemAdminRoutes.put("/siem-streams/:slug", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  const current = await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ?").bind(c.req.param("slug")).first<StreamRow>();
  if (!current) return c.json({ error: "SIEM stream not found" }, 404);
  if (!body || typeof body.name !== "string" || !body.name.trim() || typeof body.provider !== "string" || !["splunk_hec", "datadog", "sentinel", "https_jsonl"].includes(body.provider) || typeof body.endpointUrl !== "string" || (body.secret !== undefined && typeof body.secret !== "string") || (body.eventTypes !== undefined && (!Array.isArray(body.eventTypes) || !body.eventTypes.every((v) => typeof v === "string")))) return c.json({ error: "SIEM stream fields are invalid" }, 400);
  try { assertOutboundHttpsUrl(body.endpointUrl, "SIEM endpoint"); } catch { return c.json({ error: "SIEM endpoint must be a public HTTPS URL" }, 400); }
  if (new URL(body.endpointUrl).origin !== new URL(current.endpoint_url).origin && (typeof body.secret !== "string" || !body.secret)) return c.json({ error: "A new secret is required when changing the endpoint origin" }, 400);
  if ((body.provider === "sentinel") && typeof (body.workspaceId ?? current.workspace_id) !== "string") return c.json({ error: "Sentinel workspace ID is required" }, 400);
  return auditStandaloneOperation(c.env, "siem.stream.update", c.req.path, async () => {
    const secret = typeof body.secret === "string" && body.secret ? body.secret : await decryptSiemCredential(c.env, current.slug, current.endpoint_url, current.credentials_encrypted);
    const encrypted = await encryptSiemCredential(c.env, current.slug, body.endpointUrl as string, secret);
    const now = new Date().toISOString();
    await c.env.DB.prepare("UPDATE audit_siem_streams SET name = ?, provider = ?, endpoint_url = ?, workspace_id = ?, credentials_encrypted = ?, event_types_json = ?, enabled = ?, updated_at = ? WHERE slug = ?").bind(body.name, body.provider, body.endpointUrl, body.workspaceId ?? current.workspace_id, encrypted, JSON.stringify(body.eventTypes ?? JSON.parse(current.event_types_json)), body.enabled === undefined ? current.enabled : body.enabled === true ? 1 : 0, now, current.slug).run();
    const updated = await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ?").bind(current.slug).first<StreamRow>();
    return { response: Response.json({ stream: publicStream(updated!) }), actorUserId: admin.userId };
  });
});
siemAdminRoutes.delete("/siem-streams/:slug", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const row = await c.env.DB.prepare("SELECT enabled FROM audit_siem_streams WHERE slug = ?").bind(c.req.param("slug")).first<{ enabled: number }>();
  if (!row) return c.json({ error: "SIEM stream not found" }, 404);
  if (row.enabled) return c.json({ error: "Disable the SIEM stream before deleting it" }, 409);
  return auditStandaloneOperation(c.env, "siem.stream.delete", c.req.path, async () => {
    await c.env.DB.prepare("DELETE FROM audit_siem_streams WHERE slug = ? AND enabled = 0").bind(c.req.param("slug")).run();
    return { response: c.json({ deleted: true }), actorUserId: admin.userId };
  });
});
for (const action of ["enable", "disable"] as const) siemAdminRoutes.post(`/siem-streams/:slug/${action}`, async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const row = await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ?").bind(c.req.param("slug")).first<StreamRow>();
  if (!row) return c.json({ error: "SIEM stream not found" }, 404);
  return auditStandaloneOperation(c.env, `siem.stream.${action}`, c.req.path, async () => {
    await c.env.DB.prepare("UPDATE audit_siem_streams SET enabled = ?, updated_at = ? WHERE slug = ?").bind(action === "enable" ? 1 : 0, new Date().toISOString(), row.slug).run();
    const updated = await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ?").bind(row.slug).first<StreamRow>();
    return { response: Response.json({ stream: publicStream(updated!) }), actorUserId: admin.userId };
  });
});
siemAdminRoutes.post("/siem-streams/:slug/flush", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  return auditStandaloneOperation(c.env, "siem.stream.flush", c.req.path, async () => ({ response: Response.json(await flushSiemStreams(c.env, { slug: c.req.param("slug") })), actorUserId: admin.userId }));
});
siemAdminRoutes.post("/siem-streams/:slug/test", async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const row = await c.env.DB.prepare("SELECT * FROM audit_siem_streams WHERE slug = ?").bind(c.req.param("slug")).first<StreamRow>();
  if (!row) return c.json({ error: "SIEM stream not found" }, 404);
  return auditStandaloneOperation(c.env, "siem.stream.test", c.req.path, async () => {
    try {
      assertOutboundHttpsUrl(row.endpoint_url, "SIEM endpoint");
      const now = new Date().toISOString();
      const event: SiemEvent = { id: crypto.randomUUID(), occurred_at: now, actor_user_id: admin.userId, target_user_id: null, event_type: "siem.stream.test", outcome: "success", request_path: c.req.path };
      const payload = await formatSiemPayload(row.provider, [event], await decryptSiemCredential(c.env, row.slug, row.endpoint_url, row.credentials_encrypted), row.workspace_id);
      const response = await fetch(row.endpoint_url, { method: "POST", headers: payload.headers, body: payload.body, redirect: "manual", signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw new Error(`Receiver returned HTTP ${response.status}`);
      return { response: Response.json({ success: true }), actorUserId: admin.userId };
    } catch (error) { return { response: Response.json({ error: safeError(error) }, { status: 502 }), actorUserId: admin.userId }; }
  });
});
