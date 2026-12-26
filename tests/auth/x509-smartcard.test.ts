import { beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import worker from '../../src/index';
import { createAuth } from '../../src/auth/config';
import { signedBrowserDigest } from '../../src/security/browser-device';
import { x509AdminRoutes, x509AuthRoutes } from '../../src/x509/routes';
import { verifyClientCertificateAgainstAnchor } from '../../src/x509/verify';
import { tlv, oid, asciiBytes, sha256RsaAlgorithm, derToPem, toUtcTime } from '../../src/saml/x509-certificate';
import { createTestD1 } from '../test-d1';
import type { Env } from '../../src/env';

const origin = 'http://127.0.0.1:8787';
const { db } = createTestD1();
const env = { DB:db, AUTH_SECRET:'workpass-test-secret-0123456789abcdef-0123', AUTH_BASE_URL:origin, ENABLE_MIGRATIONS:'true', MIGRATION_TOKEN:'migration-token-0123456789abcdef-0123456789', ENABLE_ADMIN_BOOTSTRAP:'true', ADMIN_BOOTSTRAP_TOKEN:'bootstrap-token-0123456789abcdef-0123456789', ALLOW_PLAINTEXT_PASSWORD_LOGIN:'true', MTLS_PROXY_SHARED_SECRET:'test-proxy-secret' } as unknown as Env;
const app = new Hono<{Bindings:Env}>(); app.route('/api/admin',x509AdminRoutes); app.route('/',x509AuthRoutes); app.on(['GET','POST'],'/api/auth/*',c=>createAuth(c.env).handler(c.req.raw));
const name = (cn:string,email?:string) => tlv(48,[...tlv(49,tlv(48,[...oid([0x55,4,3]),...tlv(12,asciiBytes(cn))])),...(email ? tlv(49,tlv(48,[...oid([0x2a,0x86,0x48,0x86,0xf7,0x0d,1,9,1]),...tlv(22,asciiBytes(email))])) : [])]);
let caPem = '', leafPem = '', expiredPem = '', otherLeaf = '', adminCookie = '', anchorId = '';
async function certificate(issuerKey:CryptoKey, publicKey:CryptoKey, subject:number[], issuer:number[], serial:number, isCa:boolean, expired = false) {
  const spki = Array.from(new Uint8Array(await crypto.subtle.exportKey('spki',publicKey)));
  const dates = tlv(48,[...tlv(23,asciiBytes(toUtcTime(new Date(Date.now()-86400000*10)))),...tlv(23,asciiBytes(toUtcTime(new Date(Date.now()+(expired ? -86400000 : 86400000)*2))))]);
  const extensions = tlv(163,tlv(48,tlv(48,[...oid([0x55,0x1d,0x13]),...tlv(1,[255]),...tlv(4,tlv(48,isCa ? tlv(1,[255]) : []))])));
  const tbs = tlv(48,[...tlv(160,tlv(2,[2])),...tlv(2,[serial]),...sha256RsaAlgorithm(),...issuer,...dates,...subject,...spki,...extensions]);
  const signature = Array.from(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',issuerKey,new Uint8Array(tbs))));
  return derToPem(tlv(48,[...tbs,...sha256RsaAlgorithm(),...tlv(3,[0,...signature])]));
}
async function proxy(pem:string, signature = true) {
  const value = encodeURIComponent(pem); const key = await crypto.subtle.importKey('raw',new TextEncoder().encode('test-proxy-secret'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(value)));
  return { 'X-Client-Cert-Pem':value, ...(signature ? {'X-Client-Cert-Sig':btoa(String.fromCharCode(...sig))} : {}) };
}
const call = (path:string,init:RequestInit = {}) => app.fetch(new Request(origin+path,init),env);
beforeAll(async () => {
  const run = (path:string,init:RequestInit) => worker.fetch(new Request(origin+path,init),env,{waitUntil:()=>{},passThroughOnException:()=>{}} as unknown as ExecutionContext);
  expect((await run('/_internal/migrate',{method:'POST',headers:{authorization:`Bearer ${env.MIGRATION_TOKEN}`}})).status).toBe(200);
  expect((await run('/api/admin/bootstrap',{method:'POST',headers:{authorization:`Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`,origin,'content-type':'application/json'},body:JSON.stringify({email:'admin@partner.com',name:'Admin',username:'wpadmin',password:'WorkPassOnly-7d9Kpw9zL2'})})).status).toBe(201);
  const signin = await run('/api/auth/sign-in/email',{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({email:'admin@partner.com',password:'WorkPassOnly-7d9Kpw9zL2'})}); adminCookie = signin.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
  const generate = () => crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const ca = await generate(), leaf = await generate(), other = await generate(); const issuer = name('Test CA');
  caPem = await certificate(ca.privateKey,ca.publicKey,issuer,issuer,1,true);
  leafPem = await certificate(ca.privateKey,leaf.publicKey,name('Alice','alice@partner.com'),issuer,2,false);
  expiredPem = await certificate(ca.privateKey,leaf.publicKey,name('Alice','alice@partner.com'),issuer,3,false,true);
  otherLeaf = await certificate(other.privateKey,leaf.publicKey,name('Alice','alice@partner.com'),issuer,4,false);
  const now = new Date().toISOString(); await db.prepare('INSERT INTO "user" (id,name,email,"emailVerified",role,banned,"createdAt","updatedAt") VALUES (?,?,?,?,?,?,?,?)').bind('alice','Alice','alice@partner.com',1,'user',0,now,now).run();
});
describe('X.509 smart card', () => {
  test('administrator registers CA and user obtains a real session', async () => {
    const res = await call('/api/admin/x509-trust-anchors',{method:'POST',headers:{cookie:adminCookie,origin,'content-type':'application/json'},body:JSON.stringify({name:'Test CA',certificatePem:caPem,allowedEmailDomains:['partner.com'],revokedSerials:[],enabled:true})}); expect(res.status).toBe(201); anchorId = ((await res.json()) as any).anchor.id;
    const login = await call('/auth/x509/start?redirect=%2Fdashboard',{headers:await proxy(leafPem)}); expect(login.status).toBe(302); expect(login.headers.get('location')).toBe('/dashboard');
    const cookie = login.headers.getSetCookie().map(c=>c.split(';')[0]).join('; '); const session = await call('/api/auth/get-session',{headers:{cookie}}); expect(((await session.json()) as any).user.email).toBe('alice@partner.com');
    const { session: current } = await (await call('/api/auth/get-session', { headers: { cookie } })).json() as { session: { createdAt: string; expiresAt: string } };
    expect(Date.parse(current.expiresAt) - Date.parse(current.createdAt)).toBe(3 * 86_400_000);
    expect(login.headers.getSetCookie().find(line => line.includes('session_token='))).toMatch(/Max-Age=1209(?:599|600)/);
  });
  test('a trusted browser gets a persistent smart-card session bounded by trust expiry', async () => {
    const cookie = adminCookie.split('; ').find(line => line.startsWith('workpass-browser='))!;
    const digest = await signedBrowserDigest(env, 'alice', new Request(origin, { headers: { cookie } }));
    const now = new Date();
    const until = new Date(now.getTime() + 20 * 86_400_000).toISOString();
    await db.prepare(`INSERT INTO trusted_devices (id,user_id,visitor_digest,label,created_at,last_seen_at,expires_at,browser_digest,mfa_verified)
      VALUES ('card', 'alice', 'card', 'Browser', ?, ?, ?, ?, 0)`).bind(now.toISOString(), now.toISOString(), until, digest).run();
    try {
      const response = await call('/auth/x509/start', { headers: { ...await proxy(leafPem), cookie } });
      expect(response.status).toBe(302);
      const issued = response.headers.getSetCookie();
      const ages = issued.map(line => Number(/Max-Age=(\d+)/i.exec(line)?.[1]));
      expect(ages).toHaveLength(2);
      expect(ages[0]).toBe(ages[1]);
      expect(Math.abs(ages[0]! * 1000 - (Date.parse(until) - Date.now()))).toBeLessThan(1500);
      const active = await call('/api/auth/get-session', { headers: { cookie: issued.map(line => line.split(';')[0]).join('; ') } });
      expect(await active.json()).toMatchObject({ session: { expiresAt: until } });
      await db.prepare("UPDATE trusted_devices SET expires_at = ? WHERE id = 'card'")
        .bind(new Date(Date.now() + 3600_000).toISOString()).run();
      const ordinary = await call('/auth/x509/start', { headers: { ...await proxy(leafPem), cookie } });
      const token = ordinary.headers.getSetCookie().find(line => line.includes('session_token='))!;
      expect(token).toMatch(/Max-Age=1209(?:599|600)/);
      const next = await call('/api/auth/get-session', { headers: { cookie: token.split(';')[0]! } });
      const latest = await next.json() as { session: { createdAt: string; expiresAt: string } };
      expect(Date.parse(latest.session.expiresAt) - Date.parse(latest.session.createdAt)).toBe(3 * 86_400_000);
    } finally {
      await db.prepare("DELETE FROM trusted_devices WHERE id = 'card'").run();
    }
  });
  test('a card seen for the first time never opens a delegated administrator account', async () => {
    const start = async () => (await call('/auth/x509/start',{headers:await proxy(leafPem)})).status;
    for (const role of ['auditor','helpdesk','app_admin']) {
      await db.prepare('DELETE FROM x509_user_bindings').run();
      await db.prepare(`UPDATE "user" SET role = ? WHERE id = 'alice'`).bind(role).run();
      expect(await start()).toBe(401);
      expect(await db.prepare('SELECT 1 FROM x509_user_bindings').first()).toBeNull();
    }
    // A card bound before keeps working when its holder is given a role.
    await db.prepare(`UPDATE "user" SET role = 'user' WHERE id = 'alice'`).run();
    expect(await start()).toBe(302);
    await db.prepare(`UPDATE "user" SET role = 'auditor' WHERE id = 'alice'`).run();
    expect(await start()).toBe(302);
    await db.prepare(`UPDATE "user" SET role = 'user' WHERE id = 'alice'`).run();
  });
  test('a refused network stops a good card, and a person who opened the address lands on the sign-in', async () => {
    const card = await proxy(leafPem);
    const from = (init:RequestInit,path = '/auth/x509/start') => { const request = new Request(origin+path,init); Object.defineProperty(request,'cf',{value:{country:'T1'}}); return app.fetch(request,env); };
    const page = await from({headers:{...card,accept:'text/html,*/*'}});
    expect([page.status,page.headers.get('location'),page.headers.getSetCookie()]).toEqual([302,'/login?error=denied',[]]);
    expect((await from({headers:card})).status).toBe(401);
    expect((await from({method:'POST',headers:{...card,accept:'text/html'}},'/api/auth/x509/authenticate')).status).toBe(401);
    expect((await call('/auth/x509/start',{headers:card})).status).toBe(302);
  });
  test('rejects revoked, expired, untrusted, and forged certificates', async () => {
    expect((await call('/auth/x509/start',{headers:await proxy(leafPem,false)})).status).toBe(401);
    expect((await call('/auth/x509/start',{headers:await proxy(expiredPem)})).status).toBe(401);
    expect((await call('/auth/x509/start',{headers:await proxy(otherLeaf)})).status).toBe(401);
    await db.prepare('UPDATE x509_trust_anchors SET revoked_serials=? WHERE id=?').bind('["02"]',anchorId).run();
    expect((await call('/auth/x509/start',{headers:await proxy(leafPem)})).status).toBe(401);
    await expect(verifyClientCertificateAgainstAnchor(leafPem,caPem,['02'])).rejects.toThrow('revoked');
  });
});
