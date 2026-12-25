import { Hono, type Context } from 'hono';
import type { Env } from '../env';
import { assertOutboundHttpsUrl } from '../delivery/outbound';
import { createAuth } from '../auth/config';
import { safePath } from '../auth/workpass-routes';
import { evaluateOpaqueLoginGate } from '../auth/opaque-login';
import { locationGate } from '../security/location-gate';
import { loginRequiresSecondFactor, owedFactorReason } from '../mfa/policy';
import { evaluateAdaptiveMfaExemption, evaluatePreAuthNetworkGate, hasPrivilegedMfaRole, recordAdaptiveMfaExemption } from '../security/pre-auth-network-gate';
import { bindSessionNetwork } from '../security/session-geo-binding';
import { userIsActive } from '../security/issuance-guard';
import { consumeBudget, requestClientIp } from '../security/rate-budget';
import { insertAuditEvent } from '../audit/store';
import { noteAuditSession } from '../audit/request-context';
import { openStepUpChallenge, riskSecondFactors, usableSecondFactors } from '../security/step-up';
import { callbackUrl, listProviders, loadProvider, openSecret, publicProvider, type ProviderRow } from './store';

export const federationProtocolRoutes = new Hono<{ Bindings: Env }>();
const enc = new TextEncoder();
const b64 = (b: Uint8Array) => btoa(Array.from(b, x => String.fromCharCode(x)).join('')).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
const random = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const cookieAttrs = (env: Env, age: number) => `Path=/auth/federation; HttpOnly; SameSite=Lax; Max-Age=${age}${new URL(env.AUTH_BASE_URL).protocol === 'https:' ? '; Secure' : ''}`;
const key = (env: Env) => crypto.subtle.importKey('raw', enc.encode(env.AUTH_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign','verify']);

/**
 * The network rules a password sign-in meets before anyone is identified, for a browser on its way to or
 * back from an outside service. As there, the default address record counts at the start alone.
 */
export async function refusedByNetwork(c: Context<{ Bindings: Env }>, start: boolean, headers = new Headers({ 'Cache-Control': 'no-store' })): Promise<Response | null> {
  if ((await evaluatePreAuthNetworkGate(c.env, c.req.raw, { enforceDefaultIpReputation: start })).allowed) return null;
  headers.set('Location', '/login?error=denied');
  return new Response(null, { status: 302, headers });
}

export async function finishFederatedLogin(
  c: Context<{ Bindings: Env }>, userId: string, redirect: string, headers: Headers,
  markUsed: () => Promise<unknown>,
): Promise<Response> {
  const denied = () => {
    headers.set('Location', '/login?error=denied');
    return new Response(null, { status: 302, headers });
  };
  if (!await userIsActive(c.env, userId)) return denied();
  const gate = await evaluateOpaqueLoginGate(c.env, { userId, eventId: null, request: c.req.raw, contextPath: c.req.path });
  if ((!gate.allowed && gate.action !== 'step_up') ||
      !(await locationGate(c.env, { request: c.req.raw, userId, path: c.req.path })).allowed) return denied();

  const mfaContext = { request: c.req.raw, riskReasons: gate.reasons, riskAction: gate.action };
  const exemption = gate.action !== 'step_up' && await loginRequiresSecondFactor(c.env, userId)
    ? await evaluateAdaptiveMfaExemption(c.env, { userId, ...mfaContext }) : null;
  const reasons = gate.action === 'step_up' ? (gate.reasons ?? ['risk_step_up']) : exemption && !exemption.exempt ? [await owedFactorReason(c.env, userId)] : null;
  if (reasons && (await (gate.action === 'step_up' ? riskSecondFactors : usableSecondFactors)(c.env, userId)).length === 0) return denied();

  const auth = await createAuth(c.env).$context;
  const session = await auth.internalAdapter.createSession(userId, false, {
    ipAddress: requestClientIp(c.req.raw), userAgent: (c.req.header('user-agent') ?? '').slice(0, 512),
  });
  if (!session) return new Response('Authentication failed', { status: 503, headers });
  try {
    if (reasons && !await openStepUpChallenge({
      env: c.env, sessionToken: session.token, userId, reasons, requestPath: c.req.path,
    })) throw new Error('Could not open the federation step-up challenge');
    await bindSessionNetwork({ env: c.env, sessionToken: session.token, userId, request: c.req.raw });
    if (exemption?.exempt) await recordAdaptiveMfaExemption(c.env, session.token, userId, exemption);
    await markUsed();
    noteAuditSession({ id: userId }, session, true);
    const audit = (eventType: string) => insertAuditEvent(c.env, {
      id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId,
      event_type: eventType, outcome: 'success', request_path: c.req.path,
    });
    if (reasons) await audit('authentication.federation.step_up_required');
    await audit('authentication.federation.login');
    const signing = await crypto.subtle.importKey('raw', enc.encode(auth.secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', signing, enc.encode(session.token)));
    const signed = encodeURIComponent(`${session.token}.${btoa(String.fromCharCode(...sig))}`);
    const cookie = auth.authCookies.sessionToken.name;
    headers.set('Location', `${new URL(c.env.AUTH_BASE_URL).origin}${safePath(redirect)}`);
    headers.append('Set-Cookie', `${cookie}=${signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800${cookie.startsWith('__Secure-') ? '; Secure' : ''}`);
    return new Response(null, { status: 302, headers });
  } catch (error) {
    await c.env.DB.prepare('DELETE FROM "session" WHERE token = ?').bind(session.token).run().catch(() => {});
    throw error;
  }
}

interface Flow { p: string; s: string; v: string; n: string; r: string; exp: number }
async function signFlow(env: Env, flow: Flow) {
  const payload = b64(enc.encode(JSON.stringify(flow)));
  return `${payload}.${b64(new Uint8Array(await crypto.subtle.sign('HMAC', await key(env), enc.encode(`workpass:fed:cookie:v1:${payload}`))))}`;
}
async function readFlow(env: Env, header: string): Promise<Flow | null> {
  try {
    const value = header.split(';').map(p => p.trim()).find(p => p.startsWith('wp_fed='))?.slice(7) ?? '';
    if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(value) || value.length > 8192) return null;
    const [payload, sig] = value.split('.') as [string,string];
    if (b64(unb64(sig)) !== sig || !await crypto.subtle.verify('HMAC', await key(env), unb64(sig), enc.encode(`workpass:fed:cookie:v1:${payload}`))) return null;
    const f = JSON.parse(new TextDecoder().decode(unb64(payload))) as Flow;
    return typeof f.p === 'string' && typeof f.s === 'string' && typeof f.v === 'string' && typeof f.n === 'string' && typeof f.r === 'string' && typeof f.exp === 'number' && f.exp > Date.now() ? f : null;
  } catch { return null; }
}
function endpoint(raw: unknown): string {
  if (typeof raw !== 'string') throw new Error('Invalid endpoint');
  const url = assertOutboundHttpsUrl(raw, 'The endpoint URL');
  if (url.username || url.password || url.hash) throw new Error('Invalid endpoint');
  return url.toString();
}
async function jsonFetch(url: string, init: RequestInit = {}) {
  const res = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error('Provider request failed');
  return await res.json() as Record<string, any>;
}
async function discover(p: ProviderRow) {
  endpoint(p.issuer);
  const doc = await jsonFetch(`${p.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`);
  if (doc.issuer !== p.issuer) throw new Error('Issuer mismatch');
  return { authorization: endpoint(doc.authorization_endpoint), token: endpoint(doc.token_endpoint), jwks: endpoint(doc.jwks_uri) };
}
async function verifyToken(token: unknown, p: ProviderRow, nonce: string, jwks: string) {
  if (typeof token !== 'string' || token.length > 32768) throw new Error('Invalid token');
  const parts = token.split('.'); if (parts.length !== 3 || parts.some(x => !/^[A-Za-z0-9_-]+$/.test(x))) throw new Error('Invalid token');
  const head = JSON.parse(new TextDecoder().decode(unb64(parts[0]!)));
  const claims = JSON.parse(new TextDecoder().decode(unb64(parts[1]!)));
  if (!['RS256','ES256'].includes(head.alg) || typeof head.kid !== 'string') throw new Error('Invalid algorithm');
  const keys = (await jsonFetch(jwks)).keys;
  if (!Array.isArray(keys)) throw new Error('Invalid keys');
  const candidates = keys.filter((j: JsonWebKey & {kid?: string}) => j.kid === head.kid && (!j.alg || j.alg === head.alg) && (!j.use || j.use === 'sig') && (head.alg === 'RS256' ? j.kty === 'RSA' : j.kty === 'EC' && j.crv === 'P-256'));
  if (candidates.length !== 1) throw new Error('Invalid key');
  const algorithm = head.alg === 'RS256' ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : { name: 'ECDSA', namedCurve: 'P-256' };
  const imported = await crypto.subtle.importKey('jwk', candidates[0], algorithm, false, ['verify']);
  if (!await crypto.subtle.verify(head.alg === 'RS256' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'ECDSA', hash: 'SHA-256' }, imported, unb64(parts[2]!), enc.encode(`${parts[0]}.${parts[1]}`))) throw new Error('Invalid signature');
  const aud = typeof claims.aud === 'string' ? [claims.aud] : claims.aud;
  const now = Date.now() / 1000;
  if (claims.iss !== p.issuer || !Array.isArray(aud) || !aud.every((x: unknown) => typeof x === 'string') || !aud.includes(p.client_id) || (aud.length > 1 && claims.azp !== p.client_id) || (claims.azp !== undefined && claims.azp !== p.client_id) || claims.nonce !== nonce || typeof claims.exp !== 'number' || claims.exp <= now - 60 || typeof claims.iat !== 'number' || claims.iat > now + 60 || (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf > now + 60)) || typeof claims.sub !== 'string' || !claims.sub || typeof claims.email !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(claims.email) || claims.email_verified !== true) throw new Error('Invalid claims');
  return claims as { sub: string; email: string; name?: string };
}
federationProtocolRoutes.use('/api/federation/*', async (c, next) => { c.header('Cache-Control','no-store'); await next(); });
federationProtocolRoutes.use('/auth/federation/*', async (c, next) => { c.header('Cache-Control','no-store'); await next(); });
federationProtocolRoutes.get('/api/federation/providers', async c => c.json({ providers: (await listProviders(c.env)).filter(p => p.enabled).map(publicProvider) }));
/** One per address typed at a sign-in, and an office signs in from one address: wide enough for that, no wider. */
export async function lookupRefused(c: Context<{ Bindings: Env }>): Promise<Response | null> {
  const budget = await consumeBudget(c.env, `federation:lookup:${requestClientIp(c.req.raw)}`, 240, 60_000);
  return budget?.allowed ? null : c.json({ error: 'Too many requests' }, 429, { 'Retry-After': String(budget?.retryAfter ?? 60) });
}
federationProtocolRoutes.get('/api/federation/lookup', async c => {
  const refused = await lookupRefused(c); if (refused) return refused;
  const email = c.req.query('email')?.trim().toLowerCase() ?? '';
  const domain = /^[^@\s]+@([^@\s]+)$/.exec(email)?.[1];
  const p = domain && (await listProviders(c.env)).find(p => p.enabled && (JSON.parse(p.email_domains) as string[]).includes(domain));
  return c.json({ provider: p ? publicProvider(p) : null });
});
federationProtocolRoutes.get('/auth/federation/:slug/start', async c => {
  const budget = await consumeBudget(c.env, `federation:start:${requestClientIp(c.req.raw)}`, 30, 60_000);
  if (!budget?.allowed) return c.json({ error: 'Too many requests' }, 429);
  const refused = await refusedByNetwork(c, true); if (refused) return refused;
  const p = await loadProvider(c.env, c.req.param('slug')); if (!p?.enabled) return c.json({ error: 'Not found' }, 404);
  try {
    await openSecret(c.env, p);
    const doc = await discover(p);
    const flow: Flow = { p: p.slug, s: random(), v: random(), n: random(), r: safePath(c.req.query('redirect')), exp: Date.now() + 600_000 };
    const challenge = b64(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(flow.v))));
    const url = new URL(doc.authorization);
    for (const [k,v] of Object.entries({ response_type:'code', client_id:p.client_id, redirect_uri:callbackUrl(c.env,p.slug), scope:(JSON.parse(p.scopes) as string[]).join(' '), state:flow.s, nonce:flow.n, code_challenge:challenge, code_challenge_method:'S256' })) url.searchParams.set(k,v);
    return new Response(null, { status:302, headers: { Location:url.toString(), 'Cache-Control':'no-store', 'Set-Cookie':`wp_fed=${await signFlow(c.env,flow)}; ${cookieAttrs(c.env,600)}` } });
  } catch { return c.json({ error:'Provider unavailable' }, 502); }
});
federationProtocolRoutes.get('/auth/federation/:slug/callback', async c => {
  const headers = new Headers({ 'Cache-Control':'no-store', 'Set-Cookie':`wp_fed=; ${cookieAttrs(c.env,0)}` });
  const fail = (status = 400) => new Response('Authentication failed', { status, headers });
  const denied = () => { headers.set('Location','/login?error=denied'); return new Response(null,{status:302,headers}); };
  try {
    const refused = await refusedByNetwork(c, false, headers); if (refused) return refused;
    const flow = await readFlow(c.env,c.req.header('cookie') ?? '');
    const state = c.req.query('state') ?? '';
    // Use HMAC verification for the state comparison instead of string equality.
    const k = await key(c.env);
    if (!flow || flow.p !== c.req.param('slug') || !state || !await crypto.subtle.verify('HMAC', k, await crypto.subtle.sign('HMAC',k,enc.encode(flow.s)),enc.encode(state))) return fail();
    const code = c.req.query('code'); if (!code || code.length > 8192) return fail();
    const p = await loadProvider(c.env,flow.p); if (!p?.enabled) return fail(404);
    const doc = await discover(p);
    const body = new URLSearchParams({ grant_type:'authorization_code', code, redirect_uri:callbackUrl(c.env,p.slug), client_id:p.client_id, client_secret:await openSecret(c.env,p), code_verifier:flow.v });
    const tokens = await jsonFetch(doc.token, { method:'POST', headers:{ 'Content-Type':'application/x-www-form-urlencoded', Accept:'application/json' }, body });
    const claims = await verifyToken(tokens.id_token,p,flow.n,doc.jwks);
    const email = claims.email.trim().toLowerCase();
    const domain = email.slice(email.lastIndexOf('@')+1);
    if ((JSON.parse(p.email_domains) as string[]).length && !(JSON.parse(p.email_domains) as string[]).includes(domain)) return fail(403);
    let linked = await c.env.DB.prepare('SELECT user_id FROM federated_identities WHERE provider_id = ? AND subject = ?').bind(p.id,claims.sub).first<{user_id:string}>();
    let userId = linked?.user_id;
    if (!userId) {
      const existing = await c.env.DB.prepare('SELECT id, role, banned FROM "user" WHERE lower(email) = lower(?) LIMIT 1').bind(email).first<{id:string;role:string|null;banned:number|null}>();
      // A verified external email can never claim an administrator's account, a delegated one's included.
      if (existing && (!p.auto_link_by_email || hasPrivilegedMfaRole(existing.role?.toLowerCase()) || Number(existing.banned ?? 0) !== 0)) return denied();
      if (!existing && !p.jit_provisioning) return denied();
      userId = existing?.id ?? crypto.randomUUID();
      const now = new Date().toISOString();
      const statements = [];
      if (!existing) statements.push(c.env.DB.prepare('INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"createdAt","updatedAt") VALUES (?,?,?,?,?,?,?,?)').bind(userId,typeof claims.name === 'string' && claims.name.trim() ? claims.name.slice(0,200) : email,email,1,'user',0,now,now));
      statements.push(c.env.DB.prepare(`INSERT INTO federated_identities (id,provider_id,subject,user_id,email,created_at,last_used_at)
        SELECT ?, ?, ?, id, ?, ?, ? FROM "user" WHERE id = ? AND lower(email) = ? AND role IS ? AND COALESCE(banned, 0) = 0`)
        .bind(crypto.randomUUID(), p.id, claims.sub, email, now, now, userId, email, existing ? existing.role : "user"));
      if (!(await c.env.DB.batch(statements)).at(-1)?.meta.changes) return denied();
    }
    return await finishFederatedLogin(c, userId, flow.r, headers, () =>
      c.env.DB.prepare('UPDATE federated_identities SET last_used_at = ? WHERE provider_id = ? AND subject = ?')
        .bind(new Date().toISOString(), p.id, claims.sub).run());
  } catch { return fail(400); }
});
