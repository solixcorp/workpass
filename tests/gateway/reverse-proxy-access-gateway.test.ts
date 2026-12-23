import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import worker from '../../src/index';
import { accessGatewayAdminRoutes, accessGatewayPublicRoutes } from '../../src/gateway/proxy';
import { createTestD1 } from '../test-d1';
import type { Env } from '../../src/env';

const base = 'http://127.0.0.1:8787';
const secret = 'gateway-secret-at-least-32-characters-long';
const { db } = createTestD1();
const env = { DB: db, AUTH_SECRET: 'workpass-test-secret-0123456789abcdef-0123', AUTH_BASE_URL: base, ENABLE_MIGRATIONS: 'true', MIGRATION_TOKEN: 'migration-token-0123456789abcdef-0123456789', ENABLE_ADMIN_BOOTSTRAP: 'true', ADMIN_BOOTSTRAP_TOKEN: 'bootstrap-token-0123456789abcdef-0123456789', ALLOW_PLAINTEXT_PASSWORD_LOGIN: 'true' } as unknown as Env;
const app = new Hono<{ Bindings: Env }>();
app.route('/api/admin', accessGatewayAdminRoutes);
app.route('/', accessGatewayPublicRoutes);
let cookie = '';
const originalFetch = globalThis.fetch;
const call = (path: string, init: RequestInit = {}) => app.fetch(new Request(base + path, init), env);
const admin = (path: string, method = 'GET', body?: unknown) => call('/api/admin/access-gateway-apps' + path, { method, headers: { cookie, origin: base, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
const config = { slug: 'legacy', name: 'Legacy', upstream_origin: 'https://legacy.example.com', secret, allowed_group_ids: [], require_mfa: false };
beforeAll(async () => {
  const run = (path: string, init: RequestInit) => worker.fetch(new Request(base + path, init), env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  expect((await run('/_internal/migrate', { method: 'POST', headers: { authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  expect((await run('/api/admin/bootstrap', { method: 'POST', headers: { authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, origin: base, 'content-type': 'application/json' }, body: JSON.stringify({ email: 'admin@example.com', name: 'Admin', username: 'wpadmin', password: 'WorkPassOnly-7d9Kpw9zL2' }) })).status).toBe(201);
  const login = await run('/api/auth/sign-in/email', { method: 'POST', headers: { origin: base, 'content-type': 'application/json' }, body: JSON.stringify({ email: 'admin@example.com', password: 'WorkPassOnly-7d9Kpw9zL2' }) });
  expect(login.status).toBe(200); cookie = login.headers.getSetCookie().map(c => c.split(';')[0]).join('; ');
});
afterAll(() => { globalThis.fetch = originalFetch; });
describe('access gateway', () => {
  test('rejects private upstream and creates an encrypted app', async () => {
    expect((await admin('', 'POST', { ...config, upstream_origin: 'https://127.0.0.1' })).status).toBe(400);
    expect((await admin('', 'POST', config)).status).toBe(201);
    const row = await db.prepare('SELECT secret_encrypted FROM access_gateway_apps WHERE slug=?').bind('legacy').first<{ secret_encrypted: string }>();
    expect(row!.secret_encrypted).not.toContain(secret);
    expect((await admin('/legacy/enable', 'POST')).status).toBe(200);
  });
  test('forward auth supplies verified identity and a verifiable JWT', async () => {
    const response = await call('/api/gateway/forward-auth/legacy', { headers: { cookie } });
    expect(response.status).toBe(200); expect(response.headers.get('x-remote-email')).toBe('admin@example.com');
    const token = response.headers.get('x-workpass-gateway-token')!; const [header, payload, signature] = token.split('.');
    const decode = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
    const claims = JSON.parse(new TextDecoder().decode(decode(payload!))); expect(claims.email).toBe('admin@example.com'); expect(claims.aud).toBe(config.upstream_origin); expect(claims.exp - claims.iat).toBe(60);
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    expect(await crypto.subtle.verify('HMAC', key, decode(signature!), new TextEncoder().encode(`${header}.${payload}`))).toBe(true);
  });
  test('proxy strips attacker headers and session cookies before forwarding', async () => {
    let forwarded: Headers | undefined;
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => { forwarded = new Headers(init?.headers); return new Response('ok', { headers: { 'set-cookie': 'bad=1; Domain=example.com' } }); }) as typeof fetch;
    try {
      const response = await call('/api/gateway/proxy/legacy/hello?x=1', { headers: { cookie, 'x-remote-user': 'attacker@corp.com', authorization: 'Bearer bad' } });
      expect(response.status).toBe(200); expect(forwarded?.get('cookie')).toBeNull(); expect(forwarded?.get('authorization')).toBeNull(); expect(forwarded?.get('x-remote-user')).not.toBe('attacker@corp.com'); expect(forwarded?.get('x-remote-email')).toBe('admin@example.com'); expect(response.headers.get('set-cookie')).toBeNull();
    } finally { globalThis.fetch = originalFetch; }
  });
  test('redirects anonymous navigation and enforces group and MFA policies', async () => {
    const redirect = await call('/api/gateway/proxy/legacy/page?q=1', { headers: { accept: 'text/html' } });
    expect(redirect.status).toBe(302); expect(redirect.headers.get('location')).toBe('/auth/login?redirect=%2Fapi%2Fgateway%2Fproxy%2Flegacy%2Fpage%3Fq%3D1');
    expect((await admin('/legacy', 'PUT', { ...config, allowed_group_ids: ['other-group'], secret: undefined })).status).toBe(200);
    expect((await call('/api/gateway/forward-auth/legacy', { headers: { cookie } })).status).toBe(403);
    expect((await admin('/legacy', 'PUT', { ...config, allowed_group_ids: [], require_mfa: true, secret: undefined })).status).toBe(200);
    const response = await call('/api/gateway/forward-auth/legacy', { headers: { cookie } }); expect(response.status).toBe(403); expect(await response.json()).toEqual({ error: 'mfa_required' });
  });
});
