import { beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import worker from '../../src/index';
import type { Env } from '../../src/env';
import { oppAdminRoutes, oppAgentPollRoutes } from '../../src/opp/routes';
import { createTestD1 } from '../test-d1';

const origin = 'http://127.0.0.1:8787';
const execution = { waitUntil() {}, passThroughOnException() {} } as ExecutionContext;
describe('OAuth provisioning and on-prem agent', () => {
  const { db } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: origin, AUTH_SECRET: 'oauth-opp-auth-secret-0123456789abcdef', ENABLE_MIGRATIONS: 'true', MIGRATION_TOKEN: 'oauth-opp-migration-token-0123456789', ENABLE_ADMIN_BOOTSTRAP: 'true', ADMIN_BOOTSTRAP_TOKEN: 'oauth-opp-bootstrap-token-0123456789', ALLOW_PLAINTEXT_PASSWORD_LOGIN: 'true', AEAD_SEALING_KEY: btoa('x'.repeat(32)) } as Env;
  const router = new Hono<{ Bindings: Env }>(); router.route('/api/admin', oppAdminRoutes); router.route('/api/opp', oppAgentPollRoutes);
  const cookies = new Map<string, string>();
  async function call(path: string, method = 'GET', body?: unknown, agentToken?: string) {
    const headers = new Headers({ Origin: origin });
    if (cookies.size) headers.set('Cookie', [...cookies].map(([k, v]) => `${k}=${v}`).join('; '));
    if (body !== undefined) headers.set('Content-Type', 'application/json');
    if (agentToken) headers.set('Authorization', `Bearer ${agentToken}`);
    if (path === '/_internal/migrate') headers.set('Authorization', `Bearer ${env.MIGRATION_TOKEN}`);
    if (path === '/api/admin/bootstrap') headers.set('Authorization', `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`);
    const req = new Request(origin + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const response = path.startsWith('/api/opp/') || path.startsWith('/api/admin/opp-agents') ? await router.fetch(req, env, execution) : await worker.fetch(req, env, execution);
    for (const cookie of response.headers.getSetCookie()) { const pair = cookie.split(';')[0]!; const i = pair.indexOf('='); if (i > 0) cookies.set(pair.slice(0, i), pair.slice(i + 1)); }
    return response;
  }
  beforeAll(async () => {
    expect((await call('/_internal/migrate', 'POST')).status).toBe(200);
    const credentials = { username: 'oauthoppadmin', password: 'OauthOpp-7d9Kpw9zL2' };
    expect((await call('/api/admin/bootstrap', 'POST', { ...credentials, email: 'oauthopp@example.test', name: 'Admin' })).status).toBe(201);
    expect((await call('/api/auth/sign-in/username', 'POST', credentials)).status).toBe(200);
    await db.prepare("INSERT INTO applications (id, slug, name, protocol, launch_url, enabled, created_by, created_at, updated_at) VALUES ('oauthapp', 'oauthapp', 'OAuth', 'bookmark', 'https://app.example.test', 1, 'admin', '2026', '2026')").run();
  });
  test('client credentials are cached, used for test and sync, and bound to both origins', async () => {
    const path = '/api/admin/applications/oauthapp/provisioning';
    const settings = { baseUrl: 'https://scim.example.test/v2', authMode: 'oauth2', oauthTokenUrl: 'https://auth.example.test/token', oauthClientId: 'client', clientSecret: 'secret', oauthScope: 'users', enabled: true };
    expect((await call(path, 'PUT', settings)).status).toBe(200);
    const original = globalThis.fetch; let exchanges = 0; let scim = 0;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).startsWith('https://auth.example.test/')) { exchanges++; expect(new Headers(init?.headers).get('Authorization')).toBe(`Basic ${btoa('client:secret')}`); expect(String(init?.body)).toBe('grant_type=client_credentials&scope=users'); return Response.json({ access_token: 'access-token', token_type: 'Bearer', expires_in: 3600 }); }
      scim++; expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer access-token'); return init?.method === 'POST' ? Response.json({ id: 'remote' }, { status: 201 }) : new Response('{}');
    }) as typeof fetch;
    try {
      expect(await (await call(`${path}/test`, 'POST')).json()).toMatchObject({ ok: true });
      expect((await call(`${path}/sync`, 'POST')).status).toBe(200);
      expect(exchanges).toBe(1); expect(scim).toBeGreaterThan(0);
      const { clientSecret: _secret, ...withoutSecret } = settings;
      expect((await call(path, 'PUT', { ...withoutSecret, baseUrl: 'https://other.example.test/v2' })).status).toBe(400);
      expect((await call(path, 'PUT', { ...withoutSecret, oauthTokenUrl: 'https://other.example.test/token' })).status).toBe(400);
      await db.prepare("UPDATE app_provisioning_targets SET base_url = 'https://other.example.test/v2' WHERE slug = 'oauthapp'").run();
      expect(await (await call(`${path}/test`, 'POST')).json()).toMatchObject({ ok: false });
      expect(exchanges).toBe(1);
    } finally { globalThis.fetch = original; }
  });
  test('agent jobs require matching active lease and agent', async () => {
    const created = await call('/api/admin/opp-agents', 'POST', { slug: 'one', name: 'One' }); expect(created.status).toBe(201); const { agentToken } = await created.json() as { agentToken: string };
    const other = await call('/api/admin/opp-agents', 'POST', { slug: 'two', name: 'Two' }); const otherToken = (await other.json() as { agentToken: string }).agentToken;
    const job = await call('/api/admin/opp-agents/one/enqueue', 'POST', { action: 'create_user', payload: { userName: 'user' } }); expect(job.status).toBe(201);
    const polled = await call('/api/opp/poll', 'POST', {}, agentToken); const { jobs } = await polled.json() as { jobs: Array<{ id: string; leaseId: string }> }; expect(jobs).toHaveLength(1);
    expect((await (await call('/api/opp/poll', 'POST', {}, agentToken)).json() as { jobs: unknown[] }).jobs).toHaveLength(0);
    const path = `/api/opp/jobs/${jobs[0]!.id}/ack`;
    expect((await call(path, 'POST', { leaseId: jobs[0]!.leaseId, success: true }, otherToken)).status).toBe(409);
    expect((await call(path, 'POST', { leaseId: 'stale', success: true }, agentToken)).status).toBe(409);
    expect((await call(path, 'POST', { leaseId: jobs[0]!.leaseId, success: true, externalId: 'remote' }, agentToken)).status).toBe(200);
    expect((await call(path, 'POST', { leaseId: jobs[0]!.leaseId, success: true }, agentToken)).status).toBe(409);
    expect(await (await call('/api/admin/opp-agents/one/jobs')).json()).toMatchObject({ jobs: [{ status: 'succeeded', result_external_id: 'remote' }] });
    expect((await call('/api/admin/opp-agents/one', 'DELETE')).status).toBe(409);
  });
});
