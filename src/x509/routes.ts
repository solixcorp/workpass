import { Hono, type Context } from 'hono';
import type { Env } from '../env';
import { requireAdministrator } from '../security/authorization';
import { userIsActive } from '../security/issuance-guard';
import { locationGate } from '../security/location-gate';
import { bindSessionNetwork } from '../security/session-geo-binding';
import { evaluateOpaqueLoginGate } from '../auth/opaque-login';
import { loginRequiresSecondFactor } from '../mfa/policy';
import { evaluateAdaptiveMfaExemption, hasPrivilegedMfaRole, recordAdaptiveMfaExemption } from '../security/pre-auth-network-gate';
import { requestClientIp, consumeBudget } from '../security/rate-budget';
import { createAuth } from '../auth/config';
import { safePath } from '../auth/workpass-routes';
import { refusedByNetwork } from '../federation/protocol-routes';
import { isBrowserNavigation } from '../pages/sign-in';
import { insertAuditEvent } from '../audit/store';
import { noteAuditSession } from '../audit/request-context';
import { ensureX509Schema } from './schema';
import { extractPresentedClientCertPem, parseX509Certificate, verifyClientCertificateAgainstAnchor } from './verify';

type Anchor = { id:string; name:string; subject_dn:string; fingerprint_sha256:string; certificate_pem:string; allowed_email_domains:string; revoked_serials:string; enabled:number; created_by:string; created_at:string; updated_at:string };
const publicAnchor = (a: Anchor) => ({ id:a.id, name:a.name, subjectDn:a.subject_dn, fingerprintSha256:a.fingerprint_sha256, certificatePem:a.certificate_pem, allowedEmailDomains:JSON.parse(a.allowed_email_domains), revokedSerials:JSON.parse(a.revoked_serials), enabled:!!a.enabled, createdAt:a.created_at, updatedAt:a.updated_at });
const audit = (c: Context<{Bindings:Env}>, actor:string, type:string, statements:D1PreparedStatement[]) => insertAuditEvent(c.env,{id:crypto.randomUUID(),actor_user_id:actor,target_user_id:null,event_type:type,outcome:'success',request_path:c.req.path},statements);
async function validate(body: Record<string,unknown>) {
  if (typeof body.name !== 'string' || !body.name.trim() || body.name.length > 200 || typeof body.certificatePem !== 'string') throw new Error('Invalid certificate or name');
  const cert = parseX509Certificate(body.certificatePem);
  if (!cert.ca && (cert.basicPresent || cert.issuerDn !== cert.subjectDn)) throw new Error('Certificate is not a CA');
  if (cert.keyUsage !== undefined && !(cert.keyUsage & 4)) throw new Error('Certificate cannot sign certificates');
  const list = (v:unknown) => { if (!Array.isArray(v) || v.length > 10000 || v.some(x => typeof x !== 'string')) throw new Error('Invalid list'); return v as string[]; };
  const domains = list(body.allowedEmailDomains ?? []).map(x=>x.trim().toLowerCase());
  if (domains.some(x=>!/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x) || x.length > 253)) throw new Error('Invalid domain');
  const revoked = list(body.revokedSerials ?? []).map(x=>x.replace(/[:\s]/g,'').toUpperCase());
  if (revoked.some(x=>! /^[0-9A-F]+$/.test(x) || x.length > 80)) throw new Error('Invalid serial');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',new Uint8Array(cert.der)));
  return { name:body.name.trim(), pem:body.certificatePem, subject:cert.subjectDn, fingerprint:Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase(), domains:JSON.stringify([...new Set(domains)]), revoked:JSON.stringify([...new Set(revoked)]), enabled:body.enabled === true ? 1 : 0 };
}
export const x509AdminRoutes = new Hono<{Bindings:Env}>();
x509AdminRoutes.use('/x509-trust-anchors', async (c,next) => { const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; await ensureX509Schema(c.env); await next(); });
x509AdminRoutes.use('/x509-trust-anchors/*', async (c,next) => { const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; await ensureX509Schema(c.env); await next(); });
x509AdminRoutes.get('/x509-trust-anchors', async c => { const rows = await c.env.DB.prepare('SELECT * FROM x509_trust_anchors ORDER BY created_at DESC').all<Anchor>(); return c.json({anchors:rows.results.map(publicAnchor)}); });
x509AdminRoutes.post('/x509-trust-anchors', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin;
  try { const v = await validate(await c.req.json()); const id = crypto.randomUUID(); const now = new Date().toISOString();
    await audit(c,admin.userId,'x509.anchor.create',[c.env.DB.prepare('INSERT INTO x509_trust_anchors (id,name,subject_dn,fingerprint_sha256,certificate_pem,allowed_email_domains,revoked_serials,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind(id,v.name,v.subject,v.fingerprint,v.pem,v.domains,v.revoked,v.enabled,admin.userId,now,now)]);
    return c.json({anchor:publicAnchor((await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(id).first<Anchor>())!)},201);
  } catch { return c.json({error:'Invalid or duplicate certificate'},400); }
});
x509AdminRoutes.put('/x509-trust-anchors/:id', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const old = await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(c.req.param('id')).first<Anchor>(); if (!old) return c.json({error:'Not found'},404);
  try { const v = await validate(await c.req.json()); if (v.fingerprint !== old.fingerprint_sha256) return c.json({error:'Certificate cannot be replaced'},400);
    await audit(c,admin.userId,'x509.anchor.update',[c.env.DB.prepare('UPDATE x509_trust_anchors SET name=?,allowed_email_domains=?,revoked_serials=?,updated_at=? WHERE id=?').bind(v.name,v.domains,v.revoked,new Date().toISOString(),old.id)]);
    return c.json({anchor:publicAnchor((await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(old.id).first<Anchor>())!)});
  } catch { return c.json({error:'Invalid certificate'},400); }
});
for (const action of ['enable','disable'] as const) x509AdminRoutes.post(`/x509-trust-anchors/:id/${action}`, async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const row = await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(c.req.param('id')).first<Anchor>(); if (!row) return c.json({error:'Not found'},404);
  await audit(c,admin.userId,`x509.anchor.${action}`,[c.env.DB.prepare('UPDATE x509_trust_anchors SET enabled=?,updated_at=? WHERE id=?').bind(action === 'enable' ? 1 : 0,new Date().toISOString(),row.id)]);
  return c.json({anchor:publicAnchor((await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(row.id).first<Anchor>())!)});
});
x509AdminRoutes.delete('/x509-trust-anchors/:id', async c => {
  const admin = await requireAdministrator(c); if (admin instanceof Response) return admin; const row = await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE id = ?').bind(c.req.param('id')).first<Anchor>(); if (!row) return c.json({error:'Not found'},404); if (row.enabled) return c.json({error:'Disable before deletion'},409);
  await audit(c,admin.userId,'x509.anchor.delete',[c.env.DB.prepare('DELETE FROM x509_user_bindings WHERE anchor_id=? AND EXISTS (SELECT 1 FROM x509_trust_anchors WHERE id=? AND enabled=0)').bind(row.id,row.id),c.env.DB.prepare('DELETE FROM x509_trust_anchors WHERE id=? AND enabled=0').bind(row.id)]); return c.json({deleted:true});
});
export const x509AuthRoutes = new Hono<{Bindings:Env}>();
x509AuthRoutes.get('/api/x509/status', async c => { await ensureX509Schema(c.env); const row = await c.env.DB.prepare('SELECT id FROM x509_trust_anchors WHERE enabled=1 LIMIT 1').first(); return c.json({enabled:!!row}); });
async function authenticate(c: Context<{Bindings:Env}>) {
  const fail = (status = 401) => c.json({error:'Authentication failed'},status as 401);
  try {
    c.header('Cache-Control','no-store'); await ensureX509Schema(c.env);
    const budget = await consumeBudget(c.env,`x509:login:${requestClientIp(c.req.raw)}`,30,60_000); if (!budget?.allowed) return fail(429);
    // A person who opened the address goes back to the sign-in; the page that asked in the background says it itself.
    const refused = await refusedByNetwork(c, true); if (refused) return c.req.method === 'GET' && isBrowserNavigation(c.req.raw) ? refused : fail();
    const pem = await extractPresentedClientCertPem(c.req.raw,(c.env as unknown as Record<string,string | undefined>).MTLS_PROXY_SHARED_SECRET); if (!pem) return fail();
    const rows = await c.env.DB.prepare('SELECT * FROM x509_trust_anchors WHERE enabled=1').all<Anchor>();
    let verified: Awaited<ReturnType<typeof verifyClientCertificateAgainstAnchor>> | undefined; let anchor: Anchor | undefined;
    for (const row of rows.results) { try { const cert = await verifyClientCertificateAgainstAnchor(pem,row.certificate_pem,JSON.parse(row.revoked_serials)); const domains = JSON.parse(row.allowed_email_domains) as string[]; if (domains.length && !domains.includes(cert.email.split('@')[1]!)) continue; verified = cert; anchor = row; break; } catch { /* Try the next anchor. */ } }
    if (!verified || !anchor) return fail();
    const binding = await c.env.DB.prepare('SELECT user_id,anchor_id FROM x509_user_bindings WHERE fingerprint_sha256=?').bind(verified.fingerprintSha256).first<{user_id:string;anchor_id:string}>();
    let userId = binding?.user_id;
    if (binding && binding.anchor_id !== anchor.id) return fail();
    if (!userId) {
      const user = await c.env.DB.prepare('SELECT id,role,banned FROM "user" WHERE lower(email)=lower(?) LIMIT 1').bind(verified.email).first<{id:string;role:string|null;banned:number|null}>();
      if (!user || Number(user.banned ?? 0) || hasPrivilegedMfaRole(user.role?.toLowerCase())) return fail();
      userId = user.id;
    }
    if (!await userIsActive(c.env,userId)) return fail();
    const gate = await evaluateOpaqueLoginGate(c.env,{userId,eventId:null,request:c.req.raw,contextPath:c.req.path});
    const mfaContext = { request: c.req.raw, riskReasons: gate.reasons, riskAction: gate.action };
    if (!gate.allowed || gate.action !== 'allow') return fail();
    const exemption = await loginRequiresSecondFactor(c.env, userId) ? await evaluateAdaptiveMfaExemption(c.env, { userId, ...mfaContext }) : null;
    if ((exemption && !exemption.exempt) || !(await locationGate(c.env,{request:c.req.raw,userId,path:c.req.path})).allowed) return fail();
    const auth = await (createAuth(c.env) as unknown as { $context:Promise<{secret:string;authCookies:{sessionToken:{name:string}};internalAdapter:{createSession:(id:string,remember:boolean,device:Record<string,string>)=>Promise<{token:string}|null>}}> }).$context;
    const session = await auth.internalAdapter.createSession(userId,false,{ipAddress:requestClientIp(c.req.raw),userAgent:(c.req.header('user-agent') ?? '').slice(0,512)}); if (!session) return fail(503);
    try {
      await bindSessionNetwork({env:c.env,sessionToken:session.token,userId,request:c.req.raw});
      if (exemption?.exempt) await recordAdaptiveMfaExemption(c.env, session.token, userId, exemption);
      const now = new Date().toISOString();
      const stmt = binding
        ? c.env.DB.prepare('UPDATE x509_user_bindings SET last_used_at=? WHERE fingerprint_sha256=? AND user_id=?').bind(now, verified.fingerprintSha256, userId)
        : c.env.DB.prepare(`INSERT INTO x509_user_bindings (id,user_id,anchor_id,serial_hex,fingerprint_sha256,subject_email,created_at,last_used_at)
          SELECT ?, id, ?, ?, ?, ?, ?, ? FROM "user" WHERE id = ? AND lower(email) = lower(?) AND COALESCE(banned, 0) = 0`)
          .bind(crypto.randomUUID(), anchor.id, verified.serialHex, verified.fingerprintSha256, verified.email, now, now, userId, verified.email);
      noteAuditSession({ id: userId }, session, true);
      const [saved] = await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId,
        event_type: 'authentication.x509.login', outcome: 'success', request_path: c.req.path }, [stmt], { sql: "changes() = 1" });
      if (!saved?.meta.changes) throw new Error("Certificate account changed during sign-in");
      const key = await crypto.subtle.importKey('raw',new TextEncoder().encode(auth.secret),{name:'HMAC',hash:'SHA-256'},false,['sign']); const sig = new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(session.token)));
      const signed = encodeURIComponent(`${session.token}.${btoa(Array.from(sig,x=>String.fromCharCode(x)).join(''))}`); c.header('Set-Cookie',`${auth.authCookies.sessionToken.name}=${signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800${auth.authCookies.sessionToken.name.startsWith('__Secure-') ? '; Secure' : ''}`);
      const redirectTo = safePath(c.req.query('redirect')); return c.req.method === 'POST' ? c.json({redirectTo}) : c.redirect(redirectTo,302);
    } catch (e) { await c.env.DB.prepare('DELETE FROM "session" WHERE token=?').bind(session.token).run().catch(()=>{}); throw e; }
  } catch { return fail(); }
}
x509AuthRoutes.get('/auth/x509/start',authenticate);
x509AuthRoutes.post('/api/auth/x509/authenticate',authenticate);
