import { beforeAll, afterAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import worker from '../../src/index';
import { createAuth } from '../../src/auth/config';
import { signedBrowserDigest } from '../../src/security/browser-device';
import { ensureFederationSchema } from '../../src/federation/schema';
import { federationAdminRoutes } from '../../src/federation/admin-routes';
import { federationProtocolRoutes } from '../../src/federation/protocol-routes';
import { createTestD1 } from '../test-d1';
import type { Env } from '../../src/env';

const origin = 'http://127.0.0.1:8787';
const issuer = 'https://idp.example.com';
const { db } = createTestD1();
const env = { DB:db, AUTH_SECRET:'workpass-test-secret-0123456789abcdef-0123', AUTH_BASE_URL:origin, ENABLE_MIGRATIONS:'true', MIGRATION_TOKEN:'migration-token-0123456789abcdef-0123456789', ENABLE_ADMIN_BOOTSTRAP:'true', ADMIN_BOOTSTRAP_TOKEN:'bootstrap-token-0123456789abcdef-0123456789', ALLOW_PLAINTEXT_PASSWORD_LOGIN:'true', AEAD_SEALING_KEY:btoa(String.fromCharCode(...new Uint8Array(32).fill(7))) } as unknown as Env;
const app = new Hono<{Bindings: Env}>();
app.route('/api/admin',federationAdminRoutes);
app.route('/',federationProtocolRoutes);
app.on(['GET','POST'],'/api/auth/*', c => createAuth(c.env).handler(c.req.raw));
const originalFetch = globalThis.fetch;
let privateKey: CryptoKey, jwk: JsonWebKey;
let adminCookie = '';
let tokenClaims: Record<string,unknown> = {};
const b64 = (data: Uint8Array) => btoa(Array.from(data,x=>String.fromCharCode(x)).join('')).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const json64 = (value: unknown) => b64(new TextEncoder().encode(JSON.stringify(value)));
async function call(path:string, init:RequestInit = {}) { return app.fetch(new Request(origin+path,init),env); }
async function admin(path:string, method = 'GET', body?: unknown) { return call('/api/admin/identity-providers'+path,{ method, headers:{ cookie:adminCookie, origin, 'content-type':'application/json' }, ...(body === undefined ? {} : {body:JSON.stringify(body)}) }); }
async function flow(claims:Record<string,unknown> = {}, changeCookie = false, browserCookie = '') {
  const start = await call('/auth/federation/test-idp/start?redirect=%2Fdashboard');
  expect(start.status).toBe(302);
  const auth = new URL(start.headers.get('location')!);
  tokenClaims = { sub:'new-sub',email:'new@partner.com',email_verified:true,name:'New Person',...claims, nonce: claims.nonce ?? auth.searchParams.get('nonce') };
  const cookie = start.headers.get('set-cookie')!.split(';')[0]!;
  const value = changeCookie ? cookie.slice(0,-1) + (cookie.endsWith('A') ? 'B' : 'A') : cookie;
  return call(`/auth/federation/test-idp/callback?code=abc&state=${encodeURIComponent(auth.searchParams.get('state')!)}`,{headers:{cookie: [value, browserCookie].filter(Boolean).join('; ')}});
}
beforeAll(async () => {
  const pair = await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  privateKey = pair.privateKey; jwk = await crypto.subtle.exportKey('jwk',pair.publicKey); Object.assign(jwk,{kid:'key1',alg:'RS256',use:'sig'});
  const run = (path:string,init:RequestInit) => worker.fetch(new Request(origin+path,init),env,{waitUntil:()=>{},passThroughOnException:()=>{}} as unknown as ExecutionContext);
  expect((await run('/_internal/migrate',{method:'POST',headers:{authorization:`Bearer ${env.MIGRATION_TOKEN}`}})).status).toBe(200);
  expect((await run('/api/admin/bootstrap',{method:'POST',headers:{authorization:`Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`,origin,'content-type':'application/json'},body:JSON.stringify({email:'admin@partner.com',name:'Admin',username:'wpadmin',password:'WorkPassOnly-7d9Kpw9zL2'})})).status).toBe(201);
  const signIn = await run('/api/auth/sign-in/email',{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({email:'admin@partner.com',password:'WorkPassOnly-7d9Kpw9zL2'})});
  expect(signIn.status).toBe(200);
  adminCookie = signIn.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
  await ensureFederationSchema(env);
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `${issuer}/.well-known/openid-configuration`) return Response.json({issuer,authorization_endpoint:`${issuer}/authorize`,token_endpoint:`${issuer}/token`,jwks_uri:`${issuer}/jwks`});
    if (url === `${issuer}/jwks`) return Response.json({keys:[jwk]});
    if (url === `${issuer}/token`) {
      expect(new URLSearchParams(init?.body as string).get('code_verifier')).toBeTruthy();
      const now = Math.floor(Date.now()/1000);
      const h = json64({alg:'RS256',kid:'key1'}), p = json64({iss:issuer,aud:'client',iat:now,exp:now+300,...tokenClaims});
      const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5',privateKey,new TextEncoder().encode(`${h}.${p}`));
      return Response.json({id_token:`${h}.${p}.${b64(new Uint8Array(sig))}`});
    }
    return originalFetch(input,init);
  }) as typeof fetch;
});
afterAll(() => { globalThis.fetch = originalFetch; });
describe('inbound OIDC federation', () => {
  test('administrator CRUD seals secrets and rejects private issuers', async () => {
    const input = {slug:'test-idp',name:'Partner',kind:'oidc',issuer,clientId:'client',clientSecret:'secret',emailDomains:['Partner.COM'],jitProvisioning:true,enabled:true};
    expect((await admin('', 'POST',{...input,issuer:'https://127.0.0.1'})).status).toBe(400);
    const noKey = { ...env, AEAD_SEALING_KEY: '' } as Env;
    const noKeyResponse = await app.fetch(new Request(origin+'/api/admin/identity-providers', {method:'POST',headers:{cookie:adminCookie,origin,'content-type':'application/json'},body:JSON.stringify(input)}), noKey);
    expect(noKeyResponse.status).toBe(409);
    const created = await admin('','POST',input); expect(created.status).toBe(201);
    expect(JSON.stringify(await created.json())).not.toContain('secret');
    const row = await db.prepare('SELECT sealed_client_secret FROM external_identity_providers WHERE slug = ?').bind('test-idp').first<{sealed_client_secret:string}>();
    expect(row!.sealed_client_secret).not.toBe('secret');
    expect((await admin('','POST',input)).status).toBe(409);
    expect((await admin('/test-idp','DELETE')).status).toBe(409);
    expect((await admin('/test-idp','PUT',{issuer:'https://other.example.com'})).status).toBe(400);
  });
  test('public discovery selects enabled provider by domain', async () => {
    expect((await (await call('/api/federation/providers')).json() as any).providers[0].slug).toBe('test-idp');
    expect((await (await call('/api/federation/lookup?email=Alice%40PARTNER.COM')).json() as any).provider.slug).toBe('test-idp');
    expect((await (await call('/api/federation/lookup?email=alice%40other.com')).json() as any).provider).toBeNull();
  });
  test('verified token provisions a user and creates a real session', async () => {
    const res = await flow(); expect(res.status).toBe(302); expect(res.headers.get('location')).toBe(origin+'/dashboard');
    const cookies = res.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
    const session = await call('/api/auth/get-session',{headers:{cookie:cookies}});
    const current = await session.json() as { user: { id: string; email: string }; session: { createdAt: string; expiresAt: string } };
    expect(current.user.email).toBe('new@partner.com');
    expect(Date.parse(current.session.expiresAt) - Date.parse(current.session.createdAt)).toBe(3 * 86_400_000);
    expect(res.headers.getSetCookie().find(line => line.includes('session_token='))).toMatch(/Max-Age=1209(?:599|600)/);
    const cookie = adminCookie.split('; ').find(line => line.startsWith('workpass-browser='))!;
    const digest = await signedBrowserDigest(env, current.user.id, new Request(origin, { headers: { cookie } }));
    const now = new Date();
    const until = new Date(now.getTime() + 20 * 86_400_000).toISOString();
    await db.prepare(`INSERT INTO trusted_devices (id,user_id,visitor_digest,label,created_at,last_seen_at,expires_at,browser_digest,mfa_verified)
      VALUES ('oidc-browser', ?, 'oidc', 'Browser', ?, ?, ?, ?, 0)`).bind(current.user.id, now.toISOString(), now.toISOString(), until, digest).run();
    try {
      const trusted = await flow({}, false, cookie);
      const issued = trusted.headers.getSetCookie().filter(line => line.startsWith('better-auth.'));
      expect(issued).toHaveLength(2);
      for (const header of issued) expect(Math.abs(Number(/Max-Age=(\d+)/i.exec(header)?.[1]) * 1000 - (Date.parse(until) - Date.now()))).toBeLessThan(1500);
      const active = await call('/api/auth/get-session', { headers: { cookie: issued.map(line => line.split(';')[0]).join('; ') } });
      expect(await active.json()).toMatchObject({ session: { expiresAt: until } });
    } finally {
      await db.prepare("DELETE FROM trusted_devices WHERE id = 'oidc-browser'").run();
    }
  });
  test('rejects administrator auto-link, unverified email, invalid nonce and cookie, and unauthorized domains', async () => {
    expect((await flow({sub:'admin-sub',email:'admin@partner.com'})).headers.get('location')).toBe('/login?error=denied');
    expect((await flow({sub:'unverified',email_verified:false})).status).toBe(400);
    expect((await flow({sub:'wrong-nonce',nonce:'wrong'})).status).toBe(400);
    expect((await flow({},true)).status).toBe(400);
    expect((await flow({sub:'bad-domain',email:'x@other.com'})).status).toBe(403);
  });
  test('links non-admin accounts and rejects banned accounts', async () => {
    const now = new Date().toISOString();
    for (const [id,email,banned] of [['existing','existing@partner.com',0],['banned','banned@partner.com',1]] as const) await db.prepare('INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"createdAt","updatedAt") VALUES (?,?,?,?,?,?,?,?)').bind(id,id,email,1,'user',banned,now,now).run();
    expect((await flow({sub:'existing-sub',email:'existing@partner.com'})).headers.get('location')).toBe(origin+'/dashboard');
    expect((await db.prepare('SELECT user_id FROM federated_identities WHERE subject = ?').bind('existing-sub').first<{user_id:string}>())?.user_id).toBe('existing');
    expect((await flow({sub:'banned-sub',email:'banned@partner.com'})).headers.get('location')).toBe('/login?error=denied');
    await db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind('existing').run();
    expect((await flow({sub:'existing-sub',email:'existing@partner.com'})).headers.get('location')).toBe('/login?error=denied');
  });
  test('an email never claims a delegated administrator, and a link made before stays', async () => {
    const now = new Date().toISOString();
    for (const role of ['auditor','helpdesk','app_admin','user,auditor']) {
      const id = `delegated-${role}`;
      await db.prepare('INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"createdAt","updatedAt") VALUES (?,?,?,?,?,?,?,?)').bind(id,id,`${id.replace(',','-')}@partner.com`,1,role,0,now,now).run();
      expect((await flow({sub:id,email:`${id.replace(',','-')}@partner.com`})).headers.get('location')).toBe('/login?error=denied');
      expect(await db.prepare('SELECT 1 FROM federated_identities WHERE user_id = ?').bind(id).first()).toBeNull();
    }
    await db.prepare('INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"createdAt","updatedAt") VALUES (?,?,?,?,?,?,?,?)').bind('promoted','P','promoted@partner.com',1,'user',0,now,now).run();
    expect((await flow({sub:'promoted-sub',email:'promoted@partner.com'})).headers.get('location')).toBe(origin+'/dashboard');
    await db.prepare(`UPDATE "user" SET role = 'helpdesk' WHERE id = 'promoted'`).run();
    expect((await flow({sub:'promoted-sub',email:'promoted@partner.com'})).headers.get('location')).toBe(origin+'/dashboard');
  });
  test('a refused network is stopped at the start and on the way back, in the sign-in page', async () => {
    const from = (path:string, cf:Record<string,unknown>, headers:Record<string,string> = {}) => {
      const request = new Request(origin+path,{headers:{'cf-connecting-ip':'198.51.100.9',...headers}});
      Object.defineProperty(request,'cf',{value:cf});
      return app.fetch(request,env);
    };
    const start = '/auth/federation/test-idp/start';
    const refused = await from(start,{country:'T1'});
    expect([refused.status,refused.headers.get('location'),refused.headers.getSetCookie()]).toEqual([302,'/login?error=denied',[]]);
    const rules = env as unknown as Record<string,unknown>;
    rules.PRE_AUTH_BLOCKED_COUNTRIES = 'KP';
    expect((await from(start,{country:'KP'})).headers.get('location')).toBe('/login?error=denied');
    // Begun at home, brought back from elsewhere: right in everything else, refused all the same.
    const begun = await from(start,{country:'KR'}), auth = new URL(begun.headers.get('location')!);
    expect(auth.origin).toBe(issuer);
    tokenClaims = { sub:'travel-sub',email:'travel@partner.com',email_verified:true,nonce:auth.searchParams.get('nonce') };
    const back = `/auth/federation/test-idp/callback?code=abc&state=${auth.searchParams.get('state')}`, cookie = begun.headers.get('set-cookie')!.split(';')[0]!;
    const denied = await from(back,{country:'KP'},{cookie});
    expect([denied.status,denied.headers.get('location')]).toEqual([302,'/login?error=denied']);
    expect(denied.headers.getSetCookie()[0]).toStartWith('wp_fed=;');
    expect(await db.prepare('SELECT 1 FROM "user" WHERE email = ?').bind('travel@partner.com').first()).toBeNull();
    // The address's own record closes the entry, not a sign-in under way.
    await db.prepare("INSERT INTO reputation_scores (kind, identifier, score, updated_at) VALUES ('ip', '198.51.100.9', -3, ?)").bind(new Date().toISOString()).run();
    expect((await from(start,{country:'KR'})).headers.get('location')).toBe('/login?error=denied');
    expect((await from(back,{country:'KR'},{cookie})).headers.get('location')).toBe(origin+'/');
    delete rules.PRE_AUTH_BLOCKED_COUNTRIES;
  });
  test('requires disabling before deletion', async () => {
    expect((await admin('/test-idp/disable','POST')).status).toBe(200);
    expect((await admin('/test-idp','DELETE')).status).toBe(200);
  });
});
