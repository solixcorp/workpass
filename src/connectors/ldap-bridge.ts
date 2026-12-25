import { Hono } from 'hono';
import type { Env } from '../env';
import { requireAdministrator } from '../security/authorization';
import { auditStandaloneOperation } from '../audit/store';
import { noteAuditClient } from '../audit/request-context';
import { setObjectAttributes, parseAttributesInput } from '../objects/attributes';

export const directoryConnectorAdminRoutes = new Hono<{ Bindings: Env }>();
export const directoryConnectorAgentRoutes = new Hono<{ Bindings: Env }>();
type Connector = { id: string; slug: string; name: string; kind: string; token_hash: string; allowed_domains: string; sync_groups: number; enabled: number };
type User = { id: string; email: string; role: string | null };
const digest = async (value: string) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))].map(n => n.toString(16).padStart(2, '0')).join('');
const token = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), n => n.toString(16).padStart(2, '0')).join('');
const view = ({ token_hash: _tokenHash, ...rest }: Connector) => rest;
const validList = (value: unknown): value is string[] => Array.isArray(value) && value.length <= 100 && value.every(v => typeof v === 'string' && v.length > 0 && v.length <= 253);

directoryConnectorAdminRoutes.use('/directory-connectors', async (c, next) => { const result = await requireAdministrator(c); if (result instanceof Response) return result; await next(); });
directoryConnectorAdminRoutes.use('/directory-connectors/*', async (c, next) => { const result = await requireAdministrator(c); if (result instanceof Response) return result; await next(); });
directoryConnectorAdminRoutes.get('/directory-connectors', async c => {
  const rows = await c.env.DB.prepare('SELECT * FROM directory_connectors ORDER BY name').all<Connector>();
  return c.json({ connectors: rows.results.map(view) });
});
directoryConnectorAdminRoutes.post('/directory-connectors', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  const b = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!b || typeof b.name !== 'string' || !b.name.trim() || typeof b.slug !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(b.slug) || !['active_directory', 'openldap'].includes(String(b.kind)) || !validList(b.allowedDomains ?? [])) return c.json({ error: 'Invalid connector' }, 400);
  return auditStandaloneOperation(c.env, 'directory.connector.create', c.req.path, async () => {
    const id = crypto.randomUUID(), agentToken = token(), now = new Date().toISOString();
    await c.env.DB.prepare('INSERT INTO directory_connectors (id,slug,name,kind,token_hash,allowed_domains,sync_groups,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)').bind(id, b.slug, b.name, b.kind, await digest(agentToken), JSON.stringify((b.allowedDomains as string[] | undefined ?? []).map(d => d.toLowerCase())), b.syncGroups === false ? 0 : 1, actor.userId, now, now).run();
    return { response: c.json({ id, agentToken }, 201), actorUserId: actor.userId };
  });
});
directoryConnectorAdminRoutes.put('/directory-connectors/:slug', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  const b = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!b || typeof b.name !== 'string' || !b.name.trim() || !validList(b.allowedDomains) || typeof b.syncGroups !== 'boolean') return c.json({ error: 'Invalid connector' }, 400);
  return auditStandaloneOperation(c.env, 'directory.connector.update', c.req.path, async () => {
    const r = await c.env.DB.prepare('UPDATE directory_connectors SET name=?, allowed_domains=?, sync_groups=?, updated_at=? WHERE slug=?').bind(b.name, JSON.stringify((b.allowedDomains as string[]).map(d => d.toLowerCase())), b.syncGroups ? 1 : 0, new Date().toISOString(), c.req.param('slug')).run();
    return { response: r.meta.changes ? c.json({ updated: true }) : c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
  });
});
for (const action of ['enable', 'disable', 'rotate-token'] as const) directoryConnectorAdminRoutes.post(`/directory-connectors/:slug/${action}`, async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, `directory.connector.${action}`, c.req.path, async () => {
    const agentToken = action === 'rotate-token' ? token() : null;
    const result = action === 'rotate-token' ? await c.env.DB.prepare('UPDATE directory_connectors SET token_hash=?, updated_at=? WHERE slug=?').bind(await digest(agentToken!), new Date().toISOString(), c.req.param('slug')).run() : await c.env.DB.prepare('UPDATE directory_connectors SET enabled=?, updated_at=? WHERE slug=?').bind(action === 'enable' ? 1 : 0, new Date().toISOString(), c.req.param('slug')).run();
    return { response: result.meta.changes ? c.json(agentToken ? { agentToken } : { enabled: action === 'enable' }) : c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
  });
});
directoryConnectorAdminRoutes.delete('/directory-connectors/:slug', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, 'directory.connector.delete', c.req.path, async () => {
    const row = await c.env.DB.prepare('SELECT enabled FROM directory_connectors WHERE slug=?').bind(c.req.param('slug')).first<{ enabled: number }>();
    if (!row) return { response: c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
    if (row.enabled) return { response: c.json({ error: 'Disable first' }, 409), actorUserId: actor.userId };
    await c.env.DB.prepare('DELETE FROM directory_connectors WHERE slug=? AND enabled=0').bind(c.req.param('slug')).run();
    return { response: c.json({ deleted: true }), actorUserId: actor.userId };
  });
});

async function authenticate(env: Env, authorization: string): Promise<Connector | null> {
  const match = /^Bearer ([0-9a-f]{64})$/.exec(authorization); if (!match) return null;
  const hash = await digest(match[1]!);
  const rows = await env.DB.prepare('SELECT * FROM directory_connectors WHERE enabled=1').all<Connector>();
  let found: Connector | null = null;
  for (const row of rows.results) { let diff = hash.length ^ row.token_hash.length; for (let i = 0; i < hash.length; i++) diff |= hash.charCodeAt(i) ^ (row.token_hash.charCodeAt(i) || 0); if (diff === 0) found = row; }
  return found;
}
directoryConnectorAgentRoutes.post('/api/connectors/directory/heartbeat', async c => {
  const connector = await authenticate(c.env, c.req.header('authorization') ?? ''); if (!connector) return c.json({ error: 'Unauthorized' }, 401);
  await c.env.DB.prepare('UPDATE directory_connectors SET last_heartbeat_at=? WHERE id=?').bind(new Date().toISOString(), connector.id).run();
  return c.json({ ok: true });
});

async function deactivateDirectoryUser(env: Env, id: string, now: string): Promise<boolean> {
  const [deactivated] = await env.DB.batch([
    env.DB.prepare("UPDATE \"user\" SET banned=1,updatedAt=? WHERE id=? AND COALESCE(role, 'user') NOT LIKE '%admin%'").bind(now, id),
    env.DB.prepare(`DELETE FROM "session" WHERE "userId"=? AND changes() = 1`).bind(id),
  ]);
  return Boolean(deactivated?.meta.changes);
}

directoryConnectorAgentRoutes.post('/api/connectors/directory/sync', async c => {
  const connector = await authenticate(c.env, c.req.header('authorization') ?? ''); if (!connector) return c.json({ error: 'Unauthorized' }, 401);
  noteAuditClient(connector.id, connector.name);
  const body = await c.req.json().catch(() => null) as { users?: Array<{ externalId: string; email: string; name: string; active: boolean; attributes?: Record<string, string> }>; groups?: Array<{ name: string; memberExternalIds: string[] }> } | null;
  if (!body || !Array.isArray(body.users) || body.users.length > 200 || (body.groups !== undefined && (!Array.isArray(body.groups) || body.groups.length > 50))) return c.json({ error: 'Invalid batch' }, 400);
  const domains = JSON.parse(connector.allowed_domains) as string[];
  for (const u of body.users) {
    if (!u || typeof u.externalId !== 'string' || !u.externalId || u.externalId.length > 256 || typeof u.email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(u.email) || typeof u.name !== 'string' || !u.name.trim() || typeof u.active !== 'boolean' || (u.attributes !== undefined && (!parseAttributesInput(u.attributes).ok || Object.values(u.attributes).some(v => typeof v !== 'string')))) return c.json({ error: 'Invalid user' }, 400);
    if (domains.length && !domains.includes(u.email.split('@')[1]!.toLowerCase())) return c.json({ error: 'Email domain not allowed' }, 400);
  }
  for (const g of body.groups ?? []) if (!g || typeof g.name !== 'string' || !g.name.trim() || g.name.length > 128 || !validList(g.memberExternalIds)) return c.json({ error: 'Invalid group' }, 400);
  return auditStandaloneOperation(c.env, 'directory.connector.sync', c.req.path, async () => {
    const result = { created: 0, updated: 0, deactivated: 0, skipped: 0, groupsSynced: 0 }, now = new Date().toISOString();
    for (const u of body.users!) {
      const linked = await c.env.DB.prepare('SELECT u.id,u.email,u.role FROM directory_connector_links l JOIN "user" u ON u.id=l.user_id WHERE l.connector_id=? AND l.external_id=?').bind(connector.id, u.externalId).first<User>();
      if (!u.active && linked && await deactivateDirectoryUser(c.env, linked.id, now)) result.deactivated++;
      if (linked && linked.email.toLowerCase() !== u.email.toLowerCase()) { result.skipped++; continue; }
      const emailUser = await c.env.DB.prepare('SELECT id,email,role FROM "user" WHERE lower(email)=lower(?)').bind(u.email).first<User>();
      const user = linked ?? emailUser;
      if ((user?.role ?? '').split(',').some(r => r.trim() === 'admin') || (linked && emailUser && linked.id !== emailUser.id)) { result.skipped++; continue; }
      const id = user?.id ?? crypto.randomUUID();
      if (!user) {
        await c.env.DB.prepare('INSERT INTO "user" (id,name,email,emailVerified,createdAt,updatedAt,role,banned) VALUES (?,?,?,0,?,?,?,?)').bind(id, u.name, u.email, now, now, 'user', u.active ? 0 : 1).run(); result.created++;
      } else {
        // A directory may not lift bans owned by administrators or another system.
        const updated = await c.env.DB.prepare("UPDATE \"user\" SET name=?, email=?, updatedAt=? WHERE id=? AND lower(email)=lower(?) AND COALESCE(role, 'user') NOT LIKE '%admin%'").bind(u.name, u.email, now, id, u.email).run();
        if (updated.meta.changes !== 1) { result.skipped++; continue; }
        result.updated++;
      }
      const linkedResult = await c.env.DB.prepare("INSERT INTO directory_connector_links (connector_id,external_id,user_id,updated_at) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM \"user\" WHERE id=? AND COALESCE(role, 'user') NOT LIKE '%admin%') ON CONFLICT(connector_id,external_id) DO UPDATE SET user_id=excluded.user_id,updated_at=excluded.updated_at WHERE EXISTS (SELECT 1 FROM \"user\" WHERE id=excluded.user_id AND COALESCE(role, 'user') NOT LIKE '%admin%')").bind(connector.id, u.externalId, id, now, id).run();
      if (linkedResult.meta.changes !== 1) { result.skipped++; continue; }
      if (!u.active && !linked && await deactivateDirectoryUser(c.env, id, now)) result.deactivated++;
      if (u.attributes) { const parsed = parseAttributesInput(u.attributes); if (parsed.ok) await setObjectAttributes(c.env, 'user', id, parsed.attributes, null); }
    }
    if (connector.sync_groups) for (const g of body.groups ?? []) {
      // Only groups created by this connector are managed; never take over a local group by name.
      let group = await c.env.DB.prepare('SELECT id,created_by FROM directory_groups WHERE name=?').bind(g.name).first<{ id: string; created_by: string }>();
      if (group && group.created_by !== `directory:${connector.id}`) { result.skipped++; continue; }
      if (!group) { group = { id: crypto.randomUUID(), created_by: `directory:${connector.id}` }; await c.env.DB.prepare("INSERT INTO directory_groups (id,name,description,created_by,created_at,updated_at) VALUES (?,?,'',?,?,?)").bind(group.id,g.name,group.created_by,now,now).run(); }
      const stmts = [c.env.DB.prepare('DELETE FROM directory_group_members WHERE group_id=?').bind(group.id)];
       for (const externalId of new Set(g.memberExternalIds)) stmts.push(c.env.DB.prepare("INSERT OR IGNORE INTO directory_group_members (group_id,user_id,granted_by,granted_at) SELECT ?,l.user_id,?,? FROM directory_connector_links l JOIN \"user\" u ON u.id=l.user_id WHERE l.connector_id=? AND l.external_id=? AND COALESCE(u.role, 'user') NOT LIKE '%admin%'").bind(group.id,group.created_by,now,connector.id,externalId));
      await c.env.DB.batch(stmts); result.groupsSynced++;
    }
    await c.env.DB.prepare('UPDATE directory_connectors SET last_sync_at=?,last_sync_summary=? WHERE id=?').bind(now,JSON.stringify(result),connector.id).run();
    return { response: c.json(result), eventContext: { connectorId: connector.id, ...result } };
  });
});
