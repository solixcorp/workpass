import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import worker from '../../src/index';
import { accessGatewayAdminRoutes, accessGatewayPublicRoutes } from '../../src/gateway/proxy';
import { createTestD1 } from '../test-d1';
import type { Env } from '../../src/env';
import { DEFAULT_LOCATION_POLICY, saveLocationPolicy } from '../../src/security/location-policy';
import { auditRequestContext } from '../../src/audit/request-context';
import { openDisclosure } from '../../src/applications/disclosures';

const base = 'http://127.0.0.1:8787';
const secret = 'gateway-secret-at-least-32-characters-long';
const { db } = createTestD1();
const env = { DB: db, AUTH_SECRET: 'workpass-test-secret-0123456789abcdef-0123', AUTH_BASE_URL: base, ENABLE_MIGRATIONS: 'true', MIGRATION_TOKEN: 'migration-token-0123456789abcdef-0123456789', ENABLE_ADMIN_BOOTSTRAP: 'true', ADMIN_BOOTSTRAP_TOKEN: 'bootstrap-token-0123456789abcdef-0123456789', ALLOW_PLAINTEXT_PASSWORD_LOGIN: 'true' } as unknown as Env;
const app = new Hono<{ Bindings: Env }>();
env.AEAD_SEALING_KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
app.route('/api/admin', accessGatewayAdminRoutes);
app.route('/', accessGatewayPublicRoutes);
let cookie = '';
const originalFetch = globalThis.fetch;
const call = (path: string, init: RequestInit = {}) => app.fetch(new Request(base + path, init), env);
const hmac = async (key: string, data: string) => new Uint8Array(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), new TextEncoder().encode(data)));
const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
// The documented derivation: base64url(HMAC-SHA256(signing key, "workpass-forward-auth-v1")).
const proxyCredential = base64url(await hmac(secret, 'workpass-forward-auth-v1'));
const forwardAuth = () => call('/api/gateway/forward-auth/legacy', { headers: { cookie, 'X-WorkPass-Gateway-Secret': proxyCredential } });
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
    const pending: Promise<unknown>[] = [];
    const response = await auditRequestContext.run({ ip: null, geo: null, waitUntil: (work) => { pending.push(work); } }, forwardAuth);
    for (const work of pending) await work;
    expect(response.status).toBe(200); expect(response.headers.get('x-remote-email')).toBe('admin@example.com');
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    const token = response.headers.get('x-workpass-gateway-token')!; const [header, payload, signature] = token.split('.');
    const decode = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
    const claims = JSON.parse(new TextDecoder().decode(decode(payload!))); expect(claims.email).toBe('admin@example.com'); expect(claims.aud).toBe(config.upstream_origin); expect(claims.exp - claims.iat).toBe(60);
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    expect(await crypto.subtle.verify('HMAC', key, decode(signature!), new TextEncoder().encode(`${header}.${payload}`))).toBe(true);
    const journal = await db.prepare(`SELECT subject, user_id AS userId, channel, digest, sealed_values AS sealedValues
      FROM app_disclosures WHERE channel = 'gateway'`).first<Parameters<typeof openDisclosure>[1]>();
    expect(journal).not.toBeNull();
    const fields = await openDisclosure(env, journal!);
    expect(Object.fromEntries(Object.keys(fields).map((name) => [name, response.headers.get(name)]))).toEqual(fields);
    expect(Object.keys(fields).map((name) => name.toLowerCase()).sort()).toEqual(['x-remote-email', 'x-remote-groups', 'x-remote-name', 'x-remote-user']);
  });
  test('admins read the forward-auth header and value, which is not the signing key', async () => {
    const response = await admin('/legacy/forward-auth');
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await response.json()).toEqual({ header: 'X-WorkPass-Gateway-Secret', value: proxyCredential });
    expect(proxyCredential).not.toContain(secret);
    expect((await admin('/missing/forward-auth')).status).toBe(404);
    const audited = await db.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'gateway.app.forward_auth.read'").first<{ n: number }>();
    expect(audited?.n).toBe(1);
    expect((await call('/api/admin/access-gateway-apps/legacy/forward-auth', { headers: { origin: base } })).status).toBe(401);
  });
  test('a browser session, the signing key or an invalid proxy credential receives no forward-auth token', async () => {
    const signingKey = [secret, btoa(secret), btoa(secret).replace(/=+$/, '')];
    for (const headers of [{ cookie, 'Sec-Fetch-Site': 'same-origin' }, { cookie }, { cookie, 'X-WorkPass-Gateway-Secret': 'wrong' },
      ...signingKey.map(value => ({ cookie, 'X-WorkPass-Gateway-Secret': value }))]) {
      const response = await call('/api/gateway/forward-auth/legacy', { headers });
      expect(response.status).toBe(403);
      expect(await response.json()).toMatchObject({ error: 'proxy_authentication_required' });
      expect(response.headers.has('X-WorkPass-Gateway-Token')).toBe(false);
    }
  });
  test('proxy strips attacker headers and session cookies before forwarding', async () => {
    let forwarded: Headers | undefined;
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      forwarded = new Headers(init?.headers);
      return new Response('ok', { headers: { 'set-cookie': 'bad=1; Domain=example.com', 'X-WorkPass-Gateway-Token': 'upstream-response' } });
    }) as typeof fetch;
    try {
      const response = await call('/api/gateway/proxy/legacy/hello?x=1', { headers: { cookie, 'x-remote-user': 'attacker@corp.com', authorization: 'Bearer bad' } });
      expect(response.status).toBe(200); expect(forwarded?.get('cookie')).toBeNull(); expect(forwarded?.get('authorization')).toBeNull(); expect(forwarded?.get('x-remote-user')).not.toBe('attacker@corp.com'); expect(forwarded?.get('x-remote-email')).toBe('admin@example.com'); expect(response.headers.get('set-cookie')).toBeNull();
      expect(response.headers.get('X-WorkPass-Gateway-Token')).toBeNull();
    } finally { globalThis.fetch = originalFetch; }
  });
  test('background proxy requests and forward-auth recheck the current posture and location policies', async () => {
    const asset = () => call('/api/gateway/proxy/legacy/style.css', { headers: { cookie, 'Sec-Fetch-Mode': 'no-cors' } });
    globalThis.fetch = (async () => new Response('ok')) as typeof fetch;
    try {
      expect((await asset()).status).toBe(200);
      await db.prepare(`INSERT INTO device_posture_policies (subject, enforcement_mode, updated_by, updated_at)
        VALUES ('gateway:legacy', 'enforce', 'test', 'test')`).run();
      for (const response of [await asset(), await forwardAuth()]) {
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual({ state: 'denied', error: 'device_posture_denied', fix: 'missing_or_expired_report' });
      }
      await db.prepare("DELETE FROM device_posture_policies WHERE subject = 'gateway:legacy'").run();
      const now = new Date().toISOString();
      await db.prepare(`INSERT INTO location_places (id, name, latitude, longitude, radius_m, enabled, created_by, created_at, updated_at)
        VALUES ('gateway-office', 'Office', 37.5, 127, 200, 1, 'test', ?, ?)`).bind(now, now).run();
      await saveLocationPolicy(env, { ...DEFAULT_LOCATION_POLICY, mode: 'enforce', signal: 'network' }, 'test');
      for (const response of [await asset(), await forwardAuth()]) {
        expect(response.status).toBe(403);
        expect(await response.json()).toEqual({ state: 'denied', error: 'location_denied', fix: 'no_signal' });
      }
    } finally {
      globalThis.fetch = originalFetch;
      await db.prepare("DELETE FROM device_posture_policies WHERE subject = 'gateway:legacy'").run();
      await db.prepare("DELETE FROM location_places WHERE id = 'gateway-office'").run();
      await saveLocationPolicy(env, DEFAULT_LOCATION_POLICY, 'test');
    }
  });
  test('redirects anonymous navigation and enforces group and MFA policies', async () => {
    const redirect = await call('/api/gateway/proxy/legacy/page?q=1', { headers: { accept: 'text/html' } });
    expect(redirect.status).toBe(302); expect(redirect.headers.get('location')).toBe('/auth/login?redirect=%2Fapi%2Fgateway%2Fproxy%2Flegacy%2Fpage%3Fq%3D1');
    expect((await admin('/legacy', 'PUT', { ...config, allowed_group_ids: ['other-group'], secret: undefined })).status).toBe(200);
    expect((await forwardAuth()).status).toBe(403);
    expect((await admin('/legacy', 'PUT', { ...config, allowed_group_ids: [], require_mfa: true, secret: undefined })).status).toBe(200);
    const response = await forwardAuth(); expect(response.status).toBe(403); expect(await response.json()).toEqual({ error: 'mfa_required' });
  });
});
