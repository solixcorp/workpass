import { Hono } from 'hono';
import type { Env } from '../env';
import { requireAdministrator } from '../security/authorization';
import { constantTimeTokenMatches } from '../security/tokens';
import { auditStandaloneOperation, insertAuditEvent } from '../audit/store';
import { noteAuditClient } from '../audit/request-context';
import { ensureOppSchema } from './schema';

export const oppAdminRoutes = new Hono<{ Bindings: Env }>();
export const oppAgentPollRoutes = new Hono<{ Bindings: Env }>();
const hash = async (token: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))), (x) => x.toString(16).padStart(2, '0')).join('');
const actions = ['create_user', 'update_user', 'deactivate_user', 'sync_group'];
const find = (env: Env, slug: string) => env.DB.prepare('SELECT id, slug, name, application_slug, enabled, last_poll_at, created_by, created_at FROM opp_agents WHERE slug = ?').bind(slug).first<{ id: string; slug: string; enabled: number }>();
oppAdminRoutes.use('*', async (c, next) => { const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; await ensureOppSchema(c.env); c.header('Cache-Control', 'no-store'); await next(); });
oppAdminRoutes.get('/opp-agents', async (c) => c.json({ agents: (await c.env.DB.prepare('SELECT id, slug, name, application_slug, enabled, last_poll_at, created_by, created_at FROM opp_agents ORDER BY created_at DESC').all()).results }));
oppAdminRoutes.post('/opp-agents', async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const body = await c.req.json().catch(() => null) as { slug?: unknown; name?: unknown; applicationSlug?: unknown } | null;
  if (typeof body?.slug !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(body.slug) || typeof body.name !== 'string' || !body.name.trim() || body.name.length > 200 || (body.applicationSlug != null && (typeof body.applicationSlug !== 'string' || body.applicationSlug.length > 128))) return c.json({ error: 'Invalid agent' }, 400);
  if (await find(c.env, body.slug)) return c.json({ error: 'Agent already exists' }, 409);
  const token = `opp_${Array.from(crypto.getRandomValues(new Uint8Array(32)), (v) => v.toString(16).padStart(2, '0')).join('')}`;
  const tokenHash = await hash(token); const id = crypto.randomUUID(); const now = new Date().toISOString();
  return auditStandaloneOperation(c.env, 'opp.agent.create', c.req.path, async () => {
    await c.env.DB.prepare('INSERT INTO opp_agents (id, slug, name, application_slug, token_hash, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(id, body.slug, (body.name as string).trim(), body.applicationSlug ?? null, tokenHash, admin.userId, now).run();
    return { response: Response.json({ agent: await find(c.env, body.slug as string), agentToken: token }, { status: 201 }), actorUserId: admin.userId, targetUserId: body.slug as string };
  });
});
for (const [operation, enabled] of [['enable', 1], ['disable', 0]] as const) oppAdminRoutes.post(`/opp-agents/:slug/${operation}`, async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const slug = c.req.param('slug'); if (!await find(c.env, slug)) return c.json({ error: 'Not found' }, 404);
  return auditStandaloneOperation(c.env, `opp.agent.${operation}`, c.req.path, async () => { await c.env.DB.prepare('UPDATE opp_agents SET enabled = ? WHERE slug = ?').bind(enabled, slug).run(); return { response: Response.json({ agent: await find(c.env, slug) }), actorUserId: admin.userId, targetUserId: slug }; });
});
oppAdminRoutes.delete('/opp-agents/:slug', async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const slug = c.req.param('slug'); const agent = await find(c.env, slug); if (!agent) return c.json({ error: 'Not found' }, 404); if (agent.enabled) return c.json({ error: 'Disable agent first' }, 409);
  return auditStandaloneOperation(c.env, 'opp.agent.delete', c.req.path, async () => { await c.env.DB.batch([c.env.DB.prepare('DELETE FROM opp_jobs WHERE agent_id = ?').bind(agent.id), c.env.DB.prepare('DELETE FROM opp_agents WHERE id = ? AND enabled = 0').bind(agent.id)]); return { response: Response.json({ deleted: true }), actorUserId: admin.userId, targetUserId: slug }; });
});
oppAdminRoutes.post('/opp-agents/:slug/enqueue', async (c) => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const slug = c.req.param('slug'); const agent = await find(c.env, slug); if (!agent) return c.json({ error: 'Not found' }, 404);
  const body = await c.req.json().catch(() => null) as { action?: unknown; payload?: unknown; targetExternalId?: unknown } | null;
  if (!body || typeof body.action !== 'string' || !actions.includes(body.action) || !body.payload || typeof body.payload !== 'object' || Array.isArray(body.payload) || (body.targetExternalId != null && (typeof body.targetExternalId !== 'string' || body.targetExternalId.length > 512))) return c.json({ error: 'Invalid job' }, 400);
  const payload = JSON.stringify(body.payload); if (payload.length > 65536) return c.json({ error: 'Job too large' }, 400);
  return auditStandaloneOperation(c.env, 'opp.job.enqueue', c.req.path, async () => { const id = crypto.randomUUID(); const now = new Date().toISOString(); await c.env.DB.prepare('INSERT INTO opp_jobs (id, agent_id, action, target_external_id, payload_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(id, agent.id, body.action, body.targetExternalId ?? null, payload, now, now).run(); return { response: Response.json({ id }, { status: 201 }), actorUserId: admin.userId, targetUserId: slug }; });
});
oppAdminRoutes.get('/opp-agents/:slug/jobs', async (c) => { const agent = await find(c.env, c.req.param('slug')); if (!agent) return c.json({ error: 'Not found' }, 404); return c.json({ jobs: (await c.env.DB.prepare('SELECT id, action, target_external_id, status, attempts, last_error, result_external_id, created_at, updated_at FROM opp_jobs WHERE agent_id = ? ORDER BY created_at DESC LIMIT 100').bind(agent.id).all()).results }); });
async function authenticate(env: Env, header: string | undefined) {
  const token = /^Bearer (opp_[0-9a-f]{64})$/.exec(header ?? '')?.[1]; if (!token) return null;
  const digest = await hash(token);
  const row = await env.DB.prepare('SELECT id, token_hash FROM opp_agents WHERE token_hash = ? AND enabled = 1').bind(digest).first<{ id: string; token_hash: string }>();
  return row && constantTimeTokenMatches(row.token_hash, digest) ? row : null;
}
oppAgentPollRoutes.use('*', async (c, next) => { await ensureOppSchema(c.env); c.header('Cache-Control', 'no-store'); await next(); });
oppAgentPollRoutes.post('/poll', async (c) => {
  const agent = await authenticate(c.env, c.req.header('Authorization')); if (!agent) return c.json({ error: 'Unauthorized' }, 401);
  const now = new Date().toISOString(); const lease = crypto.randomUUID(); const expires = new Date(Date.now() + 120_000).toISOString();
  const result = await c.env.DB.prepare(`UPDATE opp_jobs SET status = 'leased', lease_id = ?, lease_expires_at = ?, attempts = attempts + 1, updated_at = ? WHERE id IN (SELECT id FROM opp_jobs WHERE agent_id = ? AND (status = 'pending' OR (status = 'leased' AND lease_expires_at <= ?)) AND attempts < 3 ORDER BY created_at, id LIMIT 10) AND agent_id = ? RETURNING id, action, target_external_id, payload_json, lease_id, lease_expires_at, attempts`).bind(lease, expires, now, agent.id, now, agent.id).all<{ id: string; action: string; target_external_id: string | null; payload_json: string; lease_id: string; lease_expires_at: string; attempts: number }>();
  await c.env.DB.prepare("UPDATE opp_jobs SET status = 'failed', lease_id = NULL, lease_expires_at = NULL, last_error = 'Lease expired', updated_at = ? WHERE agent_id = ? AND status = 'leased' AND lease_expires_at <= ? AND attempts >= 3").bind(now, agent.id, now).run();
  await c.env.DB.prepare('UPDATE opp_agents SET last_poll_at = ? WHERE id = ? AND enabled = 1').bind(now, agent.id).run();
  return c.json({ jobs: result.results.map((job) => ({ id: job.id, action: job.action, targetExternalId: job.target_external_id, payload: JSON.parse(job.payload_json), leaseId: job.lease_id, leaseExpiresAt: job.lease_expires_at, attempts: job.attempts })) });
});
oppAgentPollRoutes.post('/jobs/:id/ack', async (c) => {
  const agent = await authenticate(c.env, c.req.header('Authorization')); if (!agent) return c.json({ error: 'Unauthorized' }, 401);
  noteAuditClient(agent.id, '프로비저닝 에이전트');
  const body = await c.req.json().catch(() => null) as { leaseId?: unknown; success?: unknown; externalId?: unknown; error?: unknown } | null;
  if (typeof body?.leaseId !== 'string' || typeof body.success !== 'boolean' || (body.externalId != null && (typeof body.externalId !== 'string' || body.externalId.length > 512)) || (body.error != null && (typeof body.error !== 'string' || body.error.length > 1024))) return c.json({ error: 'Invalid acknowledgement' }, 400);
  const now = new Date().toISOString(); const jobId = c.req.param('id');
  const changed = await c.env.DB.prepare(`UPDATE opp_jobs SET status = CASE WHEN ? = 1 THEN 'succeeded' WHEN attempts < 3 THEN 'pending' ELSE 'failed' END, result_external_id = ?, last_error = ?, lease_id = NULL, lease_expires_at = NULL, updated_at = ? WHERE id = ? AND agent_id = ? AND status = 'leased' AND lease_id = ? AND lease_expires_at > ? AND EXISTS (SELECT 1 FROM opp_agents WHERE id = ? AND enabled = 1)`).bind(Number(body.success), body.success ? body.externalId ?? null : null, body.success ? null : body.error ?? 'Agent failed', now, jobId, agent.id, body.leaseId, now, agent.id).run();
  if (!changed.meta.changes) return c.json({ error: 'Lease not found or expired' }, 409);
  await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: null, target_user_id: agent.id, event_type: 'opp.job.ack', outcome: body.success ? 'success' : 'failure', request_path: c.req.path, event_context: { jobId } });
  return c.json({ ok: true });
});
