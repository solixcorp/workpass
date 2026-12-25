import { Hono, type Context } from 'hono';
import { getCookie } from 'hono/cookie';
import type { Env } from '../env';
import { createAuth } from '../auth/config';
import { requireAdministrator } from '../security/authorization';
import { userIsActive, issuanceAllowed } from '../security/issuance-guard';
import { enforceAuthenticatedSessionGeoBinding, enforceSessionNetworkBinding, isSessionBindingEnforcedPath } from '../security/session-geo-binding';
import { acceptGatewayOpening, browserOpening, detachAppOpening, gateAppOpening, GATEWAY_OPENING_COOKIE, openingError, sessionSatisfiesAppMfa } from '../access/app-opening';
import { openingId } from '../access/app-opening-store';
import { validMfaMaxAge } from '../access/policies';
import { APP_MFA_METHODS, availableAppMfaMethods } from '../mfa/app-methods';
import { appMfaChallenge } from '../security/step-up';
import { fingerprintBlocksSignIn } from '../security/fingerprint';
import { isBrowserNavigation } from '../pages/sign-in';
import { evaluateDevicePostureGate } from '../posture/routes';
import { locationForApp } from '../security/location-gate';
import { constantTimeTokenMatches } from '../security/tokens';
import { assertOutboundHttpsUrl } from '../delivery/outbound';
import { sealString, unsealString } from '../crypto/sealed';
import { insertAuditEvent } from '../audit/store';
import { ensureAccessGatewaySchema } from './schema';
import { disclose } from '../applications/disclosures';
import { recordAppActivity } from '../applications/activity-store';

type App = { id: string; slug: string; name: string; upstream_origin: string; allowed_group_ids: string; require_mfa: number; mfa_methods: string; mfa_max_age_seconds: number | null; header_user: string; header_email: string; header_name: string; header_groups: string; secret_encrypted: string; enabled: number; created_by: string; created_at: string; updated_at: string };
type Ctx = Context<{ Bindings: Env }>;
const enc = new TextEncoder();
const defaults = ['X-Remote-User', 'X-Remote-Email', 'X-Remote-Name', 'X-Remote-Groups'];
const keys = ['header_user', 'header_email', 'header_name', 'header_groups'] as const;
const forwardAuthSecretHeader = 'X-WorkPass-Gateway-Secret';
const gatewayTokenHeader = 'X-WorkPass-Gateway-Token';
const b64 = (bytes: Uint8Array) => btoa(Array.from(bytes, b => String.fromCharCode(b)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
const aad = (slug: string, origin: string) => `workpass:gateway:${slug}:${origin}`;
/** What a reverse proxy sends to forward-auth: derived from the signing key, so a proxy cannot sign gateway tokens. */
async function forwardAuthCredential(secret: string) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('workpass-forward-auth-v1'))));
}
async function fallbackKey(env: Env, slug: string, origin: string) {
  if (!env.AUTH_SECRET) throw new Error('AUTH_SECRET is required');
  const key = await crypto.subtle.importKey('raw', enc.encode(env.AUTH_SECRET), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(aad(slug, origin)) }, key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(env: Env, value: string, slug: string, origin: string) {
  if (env.AEAD_SEALING_KEY) return sealString(env, value, aad(slug, origin));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: enc.encode(aad(slug, origin)) }, await fallbackKey(env, slug, origin), enc.encode(value));
  return `g1.${b64(nonce)}.${b64(new Uint8Array(ciphertext))}`;
}
async function unseal(env: Env, app: App) {
  if (!app.secret_encrypted.startsWith('g1.')) return unsealString(env, app.secret_encrypted, aad(app.slug, app.upstream_origin));
  const [, nonce, ciphertext] = app.secret_encrypted.split('.');
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(nonce!), additionalData: enc.encode(aad(app.slug, app.upstream_origin)) }, await fallbackKey(env, app.slug, app.upstream_origin), unb64(ciphertext!)));
}
function origin(raw: unknown) {
  if (typeof raw !== 'string' || !/^https:\/\/[^/?#]+\/?$/i.test(raw)) throw new Error('Invalid upstream origin');
  const url = assertOutboundHttpsUrl(raw, 'Upstream origin');
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error('Invalid upstream origin');
  return url.origin;
}
function serialize(app: App) {
  const { secret_encrypted: _, allowed_group_ids, require_mfa, mfa_methods, mfa_max_age_seconds, enabled, ...rest } = app;
  return { ...rest, allowed_group_ids: JSON.parse(allowed_group_ids), require_mfa: require_mfa === 1, mfaMethods: mfa_methods.split(',').filter(Boolean), mfaMaxAgeSeconds: mfa_max_age_seconds, enabled: enabled === 1 };
}
async function audit(c: Ctx, actor: string, event: string, slug: string, targetName?: string) {
  await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: actor, target_user_id: null, event_type: event, outcome: 'success', request_path: new URL(c.req.url).pathname, event_context: { slug, ...(targetName ? { targetName } : {}) } });
}
async function find(c: Ctx, slug: string) { return c.env.DB.prepare('SELECT * FROM access_gateway_apps WHERE slug = ?').bind(slug).first<App>(); }
export const accessGatewayAdminRoutes = new Hono<{ Bindings: Env }>();
accessGatewayAdminRoutes.use('*', async (c, next) => { const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; await next(); });
accessGatewayAdminRoutes.get('/access-gateway-apps', async c => {
  await ensureAccessGatewaySchema(c.env);
  const rows = await c.env.DB.prepare('SELECT * FROM access_gateway_apps ORDER BY name').all<App>();
  return c.json({ apps: rows.results.map(serialize), availableMfaMethods: await availableAppMfaMethods(c.env) });
});
async function save(c: Ctx, editing: boolean) {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureAccessGatewaySchema(c.env);
  let data: Record<string, unknown>;
  try { data = await c.req.json(); if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(); } catch { return c.json({ error: 'Invalid input' }, 400); }
  const old = editing ? await find(c, c.req.param('slug')!) : null;
  if (editing && !old) return c.json({ error: 'Not found' }, 404);
  try {
    const slug = old?.slug ?? data.slug;
    if (typeof slug !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug)) throw new Error('Invalid slug');
    const name = data.name; if (typeof name !== 'string' || !name.trim() || name.length > 200) throw new Error('Invalid name');
    const upstream = origin(data.upstream_origin);
    const groups = data.allowed_group_ids ?? []; if (!Array.isArray(groups) || groups.length > 100 || groups.some(x => typeof x !== 'string' || !x || x.length > 200)) throw new Error('Invalid groups');
    if (data.require_mfa !== undefined && typeof data.require_mfa !== 'boolean') throw new Error('Invalid MFA policy');
    const maxAge = data.mfaMaxAgeSeconds === undefined ? old?.mfa_max_age_seconds ?? null : data.mfaMaxAgeSeconds;
    if (!validMfaMaxAge(maxAge)) throw new Error('MFA maximum age must be null, 0, or 60 to 86400 seconds');
    const methods = data.mfaMethods === undefined ? old?.mfa_methods.split(',').filter(Boolean) ?? [] : data.mfaMethods;
    if (!Array.isArray(methods) || methods.some((method) => !(APP_MFA_METHODS as readonly string[]).includes(method))) throw new Error('알 수 없는 2차 인증 방식이에요.');
    if (data.require_mfa && methods.length) {
      const disabled = (await availableAppMfaMethods(c.env)).find((method) => methods.includes(method.id) && !method.enabledGlobally);
      if (disabled) throw new Error(`${disabled.label} 방식이 조직 설정에서 꺼져 있어요.`);
    }
    const mfaMethods = [...new Set(methods)].join(',');
    const headers = keys.map((key, i) => data[key] ?? defaults[i]);
    const reserved = [forwardAuthSecretHeader.toLowerCase(), gatewayTokenHeader.toLowerCase()];
    if (headers.some(x => typeof x !== 'string' || !/^X-[A-Za-z0-9-]{1,62}$/.test(x)) || new Set(headers.map(x => String(x).toLowerCase())).size !== 4 || headers.some(x => reserved.includes(String(x).toLowerCase()))) throw new Error('Invalid headers');
    const supplied = data.secret; if (supplied !== undefined && (typeof supplied !== 'string' || supplied.length < 32 || supplied.length > 4096)) throw new Error('Secret must be at least 32 characters');
    if (!old && !supplied) throw new Error('Secret is required');
    if (old && old.upstream_origin !== upstream && !supplied) throw new Error('A new secret is required when changing the upstream origin');
    const secret = supplied ? await seal(c.env, supplied as string, slug, upstream) : old!.secret_encrypted;
    const now = new Date().toISOString();
    if (old) {
      await c.env.DB.prepare('UPDATE access_gateway_apps SET name=?, upstream_origin=?, allowed_group_ids=?, require_mfa=?, mfa_max_age_seconds=?, mfa_methods=?, header_user=?, header_email=?, header_name=?, header_groups=?, secret_encrypted=?, updated_at=? WHERE slug=?').bind(name.trim(), upstream, JSON.stringify(groups), data.require_mfa ? 1 : 0, maxAge, mfaMethods, ...headers, secret, now, slug).run();
    } else {
      await c.env.DB.prepare('INSERT INTO access_gateway_apps (id,slug,name,upstream_origin,allowed_group_ids,require_mfa,mfa_max_age_seconds,mfa_methods,header_user,header_email,header_name,header_groups,secret_encrypted,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)').bind(crypto.randomUUID(), slug, name.trim(), upstream, JSON.stringify(groups), data.require_mfa ? 1 : 0, maxAge, mfaMethods, ...headers, secret, admin.userId, now, now).run();
    }
    await audit(c, admin.userId, editing ? 'gateway.app.update' : 'gateway.app.create', slug);
    return c.json({ app: serialize((await find(c, slug))!) }, editing ? 200 : 201);
  } catch (error) { return c.json({ error: error instanceof Error ? error.message : 'Invalid input' }, 400); }
}
accessGatewayAdminRoutes.post('/access-gateway-apps', c => save(c, false));
accessGatewayAdminRoutes.put('/access-gateway-apps/:slug', c => save(c, true));
accessGatewayAdminRoutes.get('/access-gateway-apps/:slug/forward-auth', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureAccessGatewaySchema(c.env); const app = await find(c, c.req.param('slug')); if (!app) return c.json({ error: 'Not found' }, 404);
  const value = await forwardAuthCredential(await unseal(c.env, app));
  await audit(c, admin.userId, 'gateway.app.forward_auth.read', app.slug);
  return c.json({ header: forwardAuthSecretHeader, value }, 200, { 'Cache-Control': 'no-store' });
});
accessGatewayAdminRoutes.post('/access-gateway-apps/:slug/:action', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  const action = c.req.param('action'); if (action !== 'enable' && action !== 'disable') return c.json({ error: 'Not found' }, 404);
  await ensureAccessGatewaySchema(c.env); const app = await find(c, c.req.param('slug')); if (!app) return c.json({ error: 'Not found' }, 404);
  await c.env.DB.prepare('UPDATE access_gateway_apps SET enabled=?, updated_at=? WHERE slug=?').bind(action === 'enable' ? 1 : 0, new Date().toISOString(), app.slug).run();
  await audit(c, admin.userId, `gateway.app.${action}`, app.slug); return c.json({ app: serialize((await find(c, app.slug))!) });
});
accessGatewayAdminRoutes.delete('/access-gateway-apps/:slug', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  await ensureAccessGatewaySchema(c.env); const app = await find(c, c.req.param('slug')); if (!app) return c.json({ error: 'Not found' }, 404);
  const result = await c.env.DB.prepare('DELETE FROM access_gateway_apps WHERE slug=? AND enabled=0').bind(app.slug).run();
  if (!result.meta.changes) return c.json({ error: 'Disable app before deleting' }, 409);
  await audit(c, admin.userId, 'gateway.app.delete', app.slug, app.name); return c.json({ deleted: true });
});
async function evaluate(c: Ctx, proxy = false) {
  const credential = proxy ? undefined : c.req.header(forwardAuthSecretHeader);
  if (!proxy && (!credential || credential.length > 16_384)) return { response: openingError('proxy_authentication_required', 403) };
  await ensureAccessGatewaySchema(c.env);
  const app = await find(c, c.req.param('slug')!); if (!app || app.enabled !== 1) return { response: c.json({ error: 'Not found' }, 404) };
  const proxySecret = credential ? await unseal(c.env, app) : undefined;
  if (credential && (!proxySecret || !constantTimeTokenMatches(credential, await forwardAuthCredential(proxySecret)))) {
    return { response: openingError('proxy_authentication_required', 403) };
  }
  const session = await createAuth(c.env).api.getSession({ headers: c.req.raw.headers });
  if (!session || !await userIsActive(c.env, session.user.id).catch(() => false)) return { response: c.json({ error: 'Unauthorized' }, 401) };
  const subject = `gateway:${app.slug}`;
  const policy = { requireMfa: app.require_mfa === 1, mfaMaxAgeSeconds: app.mfa_max_age_seconds, mfaMethods: app.mfa_methods.split(',').filter(Boolean) };
  const posture = await evaluateDevicePostureGate(c.env, { userId: session.user.id, userEmail: session.user.email, subject });
  if (!posture.allowed) return { response: openingError('device_posture_denied', 403, ['device_posture_denied', ...posture.reasons]) };
  const place = await locationForApp(c.env, { request: c.req.raw, userId: session.user.id, path: c.req.path, subject });
  const mode = c.req.header('sec-fetch-mode');
  const navigate = proxy && c.req.method === 'GET' && (mode === 'navigate' || (!mode && isBrowserNavigation(c.req.raw)));
  if (proxy) {
    const id = getCookie(c, GATEWAY_OPENING_COOKIE);
    const continued = place.allowed && id && openingId.test(id)
      && await acceptGatewayOpening(c.env, c.req.raw, session, subject, id, new Date(session.session.expiresAt).getTime());
    if (navigate && !continued) {
      const response = await gateAppOpening(c.env, c.req.raw, session, subject, { delivery: 'gateway' });
      if (response) return { response };
    }
    if (place.allowed && !continued && (fingerprintBlocksSignIn(c.env) || (browserOpening(c.req.raw) && policy.requireMfa && policy.mfaMaxAgeSeconds === 0))) {
      return { response: openingError('device_verification_required', 403) };
    }
  }
  if (!place.allowed) return { response: openingError('location_denied', 403, ['location_denied', ...(place.reason ? [place.reason] : [])]) };
  if (!await issuanceAllowed(c.env, session)) return { response: c.json({ error: 'Forbidden' }, 403) };
  const geo = await enforceAuthenticatedSessionGeoBinding(c.env, c.req.raw, session);
  if (geo) return { response: geo };
  if (!isSessionBindingEnforcedPath(new URL(c.req.url).pathname.replace(/\/+$/, ''))) {
    try {
      const bound = await enforceSessionNetworkBinding({ request: c.req.raw, env: c.env, sessionToken: session.session.token, userId: session.user.id, path: '/api/admin/gateway' });
      if (bound) return { response: bound };
    } catch { if (c.env.SESSION_BINDING_MODE === 'enforce') return { response: c.json({ error: 'Session binding verification is unavailable' }, 503) }; }
  }
  const groups = (await c.env.DB.prepare('SELECT group_id FROM directory_group_members WHERE user_id = ?').bind(session.user.id).all<{ group_id: string }>()).results.map(x => x.group_id);
  let allowed: unknown; try { allowed = JSON.parse(app.allowed_group_ids); } catch { return { response: c.json({ error: 'Forbidden' }, 403) }; }
  if (!Array.isArray(allowed) || allowed.some(x => typeof x !== 'string') || (allowed.length && !allowed.some(x => groups.includes(x)))) return { response: c.json({ error: 'Forbidden' }, 403) };
  if (!await sessionSatisfiesAppMfa(c.env, session, subject, policy, c.req.raw)) {
    // The passage no longer meets the rule (its MFA age ran out or the rule changed): a page load asks again.
    if (navigate) {
      detachAppOpening(c.req.raw);
      const response = await gateAppOpening(c.env, c.req.raw, session, subject, { delivery: 'gateway', required: true });
      if (response) return { response };
    }
    const response = policy.mfaMethods.length ? await appMfaChallenge(c.env, session.user.id, policy.mfaMethods, session.session.token) : c.json({ error: 'mfa_required' }, 403);
    return { response };
  }
  const secret = proxySecret ?? await unseal(c.env, app);
  const now = Math.floor(Date.now() / 1000);
  const unsigned = `${b64(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })))}.${b64(enc.encode(JSON.stringify({ iss: c.env.AUTH_BASE_URL, sub: session.user.id, email: session.user.email, aud: app.upstream_origin, groups, iat: now, exp: now + 60 })))}`;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const token = `${unsigned}.${b64(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(unsigned))))}`;
  const clean = (v: string) => v.replace(/[\r\n\0]/g, '');
  const headers = new Headers(); headers.set(app.header_user, clean(session.user.id)); headers.set(app.header_email, clean(session.user.email)); headers.set(app.header_name, clean(session.user.name ?? '')); headers.set(app.header_groups, clean(groups.join(','))); headers.set(gatewayTokenHeader, token);
  return { app, headers, userId: session.user.id, navigate };
}

function recordIdentity(env: Env, app: App, userId: string, headers: Headers) {
  const fields = Object.fromEntries(keys.map((key) => [app[key], headers.get(app[key])]));
  disclose(env, `gateway:${app.slug}`, userId, 'gateway', fields);
}

export const accessGatewayPublicRoutes = new Hono<{ Bindings: Env }>();
accessGatewayPublicRoutes.on(['GET', 'POST'], '/api/gateway/forward-auth/:slug', async c => {
  const result = await evaluate(c); if (result.response) return result.response;
  result.headers.set('Cache-Control', 'no-store');
  recordIdentity(c.env, result.app, result.userId, result.headers);
  return new Response(null, { status: 200, headers: result.headers });
});
const hop = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
async function proxy(c: Ctx) {
  const result = await evaluate(c, true);
  if (result.response) {
    if (result.response.status === 401 && c.req.method === 'GET' && (c.req.header('accept') ?? '').includes('text/html')) { const url = new URL(c.req.url); return c.redirect(`/auth/login?redirect=${encodeURIComponent(url.pathname + url.search)}`, 302); }
    return result.response;
  }
  const { app, headers: identity, userId } = result;
  try { origin(app.upstream_origin); } catch { return c.json({ error: 'Invalid upstream origin' }, 502); }
  const url = new URL(c.req.url); const prefix = `/api/gateway/proxy/${encodeURIComponent(app.slug)}`;
  const subpath = url.pathname.slice(prefix.length) || '/';
  if (!subpath.startsWith('/') || subpath.startsWith('//')) return c.json({ error: 'Invalid path' }, 400);
  const headers = new Headers(c.req.raw.headers);
  const connection = (headers.get('connection') ?? '').toLowerCase().split(',').map(x => x.trim());
  const requestNames: string[] = []; headers.forEach((_value, name) => requestNames.push(name));
  for (const name of requestNames) { const n = name.toLowerCase(); if (['cookie', 'authorization', 'host', 'x-real-ip'].includes(n) || hop.has(n) || connection.includes(n) || n.startsWith('cf-') || n.startsWith('x-forwarded-') || n.startsWith('x-remote-') || n.startsWith('x-workpass-') || keys.some(k => app[k].toLowerCase() === n)) headers.delete(name); }
  identity.forEach((value, name) => headers.set(name, value));
  try {
    await audit(c, userId, 'gateway.proxy.access', app.slug);
    const response = await fetch(`${app.upstream_origin}${subpath}${url.search}`, { method: c.req.method, headers, body: ['GET', 'HEAD'].includes(c.req.method) ? undefined : c.req.raw.body, redirect: 'manual', signal: AbortSignal.timeout(10000), ...(c.req.raw.body ? { duplex: 'half' } : {}) } as RequestInit);
    recordIdentity(c.env, app, userId, headers);
    if (result.navigate) recordAppActivity(c.env, { subject: `gateway:${app.slug}`, userId, kind: 'opening', method: 'gateway' });
    const output = new Headers(response.headers); const connectionHeaders = (output.get('connection') ?? '').toLowerCase().split(',').map(x => x.trim());
    const responseNames: string[] = []; output.forEach((_value, name) => responseNames.push(name));
    for (const name of responseNames) {
      const lower = name.toLowerCase();
      if (hop.has(lower) || connectionHeaders.includes(lower) || lower === 'set-cookie' ||
          lower === gatewayTokenHeader.toLowerCase() || lower === forwardAuthSecretHeader.toLowerCase()) output.delete(name);
    }
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers: output });
  } catch { return c.json({ error: 'Upstream unavailable' }, 502); }
}
accessGatewayPublicRoutes.all('/api/gateway/proxy/:slug', proxy);
accessGatewayPublicRoutes.all('/api/gateway/proxy/:slug/*', proxy);
