import { Hono } from 'hono';
import type { Env } from '../env';
import { requireAdministrator } from '../security/authorization';
import { auditStandaloneOperation } from '../audit/store';
import { sealString } from '../crypto/sealed';
import { listProviders, loadProvider, normalizeProvider, providerView, secretAad } from './store';

export const federationAdminRoutes = new Hono<{ Bindings: Env }>();
federationAdminRoutes.use('/identity-providers/*', async (c, next) => { c.header('Cache-Control', 'no-store'); await next(); });
federationAdminRoutes.use('/identity-providers', async (c, next) => { c.header('Cache-Control', 'no-store'); await next(); });
federationAdminRoutes.get('/identity-providers', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  return c.json({ providers: (await listProviders(c.env)).map(p => providerView(c.env, p)) });
});
federationAdminRoutes.get('/identity-providers/:slug', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const row = await loadProvider(c.env, c.req.param('slug')); return row ? c.json({ provider: providerView(c.env, row) }) : c.json({ error: 'Not found' }, 404);
});
async function save(c: import('hono').Context<{ Bindings: Env }>, create: boolean) {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const previous = create ? null : await loadProvider(c.env, c.req.param('slug'));
  if (!create && !previous) return c.json({ error: 'Not found' }, 404);
  const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!body || Array.isArray(body) || typeof body !== 'object') return c.json({ error: 'Invalid input' }, 400);
  let p: ReturnType<typeof normalizeProvider>;
  try { p = normalizeProvider(body, previous ?? undefined); } catch { return c.json({ error: 'Invalid input' }, 400); }
  if ((create && typeof body.clientSecret !== 'string') || (body.clientSecret !== undefined && (typeof body.clientSecret !== 'string' || !body.clientSecret.trim() || body.clientSecret.length > 4096))) return c.json({ error: 'Invalid input' }, 400);
  if (previous && body.clientSecret === undefined && new URL(previous.issuer).origin !== new URL(p.issuer).origin) return c.json({ error: 'A new client secret is required when changing the issuer origin' }, 400);
  if (create && await loadProvider(c.env, p.slug)) return c.json({ error: 'Provider already exists' }, 409);
  if (body.clientSecret !== undefined && !c.env.AEAD_SEALING_KEY) return c.json({ error: 'Sealing key is not configured' }, 409);
  let sealed = previous?.sealed_client_secret;
  if (typeof body.clientSecret === 'string') sealed = await sealString(c.env, body.clientSecret, secretAad(p.slug, p.issuer));
  return auditStandaloneOperation(c.env, create ? 'identity_provider.create' : 'identity_provider.update', c.req.path, async () => {
    const now = new Date().toISOString();
    if (create) {
      try { await c.env.DB.prepare(`INSERT INTO external_identity_providers (id,slug,name,kind,issuer,client_id,sealed_client_secret,scopes,email_domains,jit_provisioning,auto_link_by_email,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(crypto.randomUUID(),p.slug,p.name,p.kind,p.issuer,p.clientId,sealed,JSON.stringify(p.scopes),JSON.stringify(p.emailDomains),+p.jit,+p.link,+p.enabled,admin.userId,now,now).run(); }
      catch (e) { if (await loadProvider(c.env, p.slug)) return { response: Response.json({ error: 'Provider already exists' }, { status: 409 }), actorUserId: admin.userId }; throw e; }
    } else await c.env.DB.prepare(`UPDATE external_identity_providers SET name=?,kind=?,issuer=?,client_id=?,sealed_client_secret=?,scopes=?,email_domains=?,jit_provisioning=?,auto_link_by_email=?,enabled=?,updated_at=? WHERE slug=?`).bind(p.name,p.kind,p.issuer,p.clientId,sealed,JSON.stringify(p.scopes),JSON.stringify(p.emailDomains),+p.jit,+p.link,+p.enabled,now,p.slug).run();
    return { response: Response.json({ provider: providerView(c.env, (await loadProvider(c.env,p.slug)!)!) }, { status: create ? 201 : 200 }), actorUserId: admin.userId, targetUserId: p.slug };
  });
}
federationAdminRoutes.post('/identity-providers', c => save(c, true));
federationAdminRoutes.put('/identity-providers/:slug', c => save(c, false));
for (const action of ['enable', 'disable'] as const) federationAdminRoutes.post(`/identity-providers/:slug/${action}`, async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const slug = c.req.param('slug'); if (!await loadProvider(c.env, slug)) return c.json({ error: 'Not found' }, 404);
  return auditStandaloneOperation(c.env, `identity_provider.${action}`, c.req.path, async () => {
    await c.env.DB.prepare('UPDATE external_identity_providers SET enabled = ?, updated_at = ? WHERE slug = ?').bind(action === 'enable' ? 1 : 0,new Date().toISOString(),slug).run();
    return { response: Response.json({ provider: providerView(c.env, (await loadProvider(c.env,slug))!) }), actorUserId: admin.userId, targetUserId: slug };
  });
});
federationAdminRoutes.delete('/identity-providers/:slug', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const slug = c.req.param('slug'); const p = await loadProvider(c.env, slug); if (!p) return c.json({ error: 'Not found' }, 404);
  if (p.enabled) return c.json({ error: '비활성화한 뒤 삭제할 수 있습니다.' }, 409);
  return auditStandaloneOperation(c.env, 'identity_provider.delete', c.req.path, async () => {
    const result = await c.env.DB.prepare('DELETE FROM external_identity_providers WHERE slug = ? AND enabled = 0').bind(slug).run();
    return { response: result.meta.changes ? Response.json({ deleted: true }) : Response.json({ error: '비활성화한 뒤 삭제할 수 있습니다.' }, { status: 409 }), actorUserId: admin.userId, targetUserId: slug };
  });
});
