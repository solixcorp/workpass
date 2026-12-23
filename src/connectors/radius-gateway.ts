import { Hono } from 'hono';
import type { Env } from '../env';
import { auditStandaloneOperation } from '../audit/store';
import { sealString, unsealString } from '../crypto/sealed';
import { hotpVerify } from '../mfa/hotp';
import { requireAdministrator } from '../security/authorization';
import { userIsActive } from '../security/issuance-guard';
import { consumeBudget, requestClientIp } from '../security/rate-budget';

type RadiusClient = {
  id: string; name: string; nas_identifier: string; secret_encrypted: string;
  allowed_ips: string; allowed_group_ids: string; require_otp: number; enabled: number;
  last_auth_at: string | null; created_by: string; created_at: string; updated_at: string;
};
const aad = (nas: string) => `workpass:radius:${nas}`;
const jsonList = (value: string): string[] => { try { const parsed: unknown = JSON.parse(value); return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === 'string') : []; } catch { return []; } };
const publicClient = ({ secret_encrypted: _secret, require_otp: _flag, ...client }: RadiusClient) => ({ ...client, allowedIps: jsonList(client.allowed_ips), allowedGroupIds: jsonList(client.allowed_group_ids), requireOtp: true, enabled: client.enabled === 1 });
const validList = (value: unknown): value is string[] => Array.isArray(value) && value.length <= 100 && value.every(item => typeof item === 'string' && item.length > 0 && item.length <= 253);
// The password is never checked here, so the code is the only proof there is. The stored flag is ignored:
// rows from when it could be turned off are held to the code too.
const otpProblem = (value: unknown) => value === undefined || value === true ? null : '인증 코드 확인은 끌 수 없어요. 인증 앱이나 OTP 기기의 코드가 항상 필요해요.';
const now = () => new Date().toISOString();
const encoder = new TextEncoder();
const b64url = (bytes: Uint8Array) => btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
const fromB64url = (value: string) => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=')), char => char.charCodeAt(0));

async function fallbackKey(env: Env, nas: string, usage: KeyUsage): Promise<CryptoKey> {
  if (!env.AUTH_SECRET) throw new Error('AUTH_SECRET is required');
  const root = await crypto.subtle.importKey('raw', encoder.encode(env.AUTH_SECRET), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode(aad(nas)) }, root, { name: 'AES-GCM', length: 256 }, false, [usage]);
}
async function encryptSecret(env: Env, nas: string, secret: string): Promise<string> {
  if (env.AEAD_SEALING_KEY) return sealString(env, secret, aad(nas));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(aad(nas)) }, await fallbackKey(env, nas, 'encrypt'), encoder.encode(secret));
  return `hkdf1.${b64url(iv)}.${b64url(new Uint8Array(encrypted))}`;
}
async function decryptSecret(env: Env, row: RadiusClient): Promise<string> {
  if (!row.secret_encrypted.startsWith('hkdf1.')) return unsealString(env, row.secret_encrypted, aad(row.nas_identifier));
  const parts = row.secret_encrypted.split('.');
  if (parts.length !== 3) throw new Error('Invalid RADIUS secret');
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64url(parts[1]!), additionalData: encoder.encode(aad(row.nas_identifier)) }, await fallbackKey(env, row.nas_identifier, 'decrypt'), fromB64url(parts[2]!));
  return new TextDecoder().decode(plain);
}
const secretToken = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, '0')).join('');
const constantTimeEqual = (left: string, right: string) => {
  const a = encoder.encode(left), b = encoder.encode(right);
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
};

export const radiusAdminRoutes = new Hono<{ Bindings: Env }>();
radiusAdminRoutes.use('/radius-clients', async (c, next) => { const actor = await requireAdministrator(c); if (actor instanceof Response) return actor; await next(); });
radiusAdminRoutes.use('/radius-clients/*', async (c, next) => { const actor = await requireAdministrator(c); if (actor instanceof Response) return actor; await next(); });
radiusAdminRoutes.get('/radius-clients', async c => {
  const rows = await c.env.DB.prepare('SELECT * FROM radius_clients ORDER BY name').all<RadiusClient>();
  return c.json({ clients: rows.results.map(publicClient) });
});
radiusAdminRoutes.post('/radius-clients', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!body || typeof body.name !== 'string' || !body.name.trim() || typeof body.nasIdentifier !== 'string' || !/^[\w.-]{1,128}$/.test(body.nasIdentifier) || (body.sharedSecret !== undefined && (typeof body.sharedSecret !== 'string' || body.sharedSecret.length < 16 || body.sharedSecret.length > 512)) || !validList(body.allowedIps ?? []) || !validList(body.allowedGroupIds ?? [])) return c.json({ error: 'Invalid RADIUS client' }, 400);
  const problem = otpProblem(body.requireOtp); if (problem) return c.json({ error: problem }, 400);
  const name = body.name as string, nasIdentifier = body.nasIdentifier as string;
  return auditStandaloneOperation(c.env, 'radius.client.create', c.req.path, async () => {
    const id = crypto.randomUUID(), secret = typeof body.sharedSecret === 'string' && body.sharedSecret ? body.sharedSecret : secretToken(), timestamp = now();
    await c.env.DB.prepare('INSERT INTO radius_clients (id,name,nas_identifier,secret_encrypted,allowed_ips,allowed_group_ids,require_otp,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind(id, name.trim(), nasIdentifier, await encryptSecret(c.env, nasIdentifier, secret), JSON.stringify(body.allowedIps ?? []), JSON.stringify(body.allowedGroupIds ?? []), 1, body.enabled === false ? 0 : 1, actor.userId, timestamp, timestamp).run();
    return { response: c.json({ id, sharedSecret: secret }, 201), actorUserId: actor.userId };
  });
});
radiusAdminRoutes.put('/radius-clients/:id', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  const body = await c.req.json().catch(() => null) as Record<string, unknown> | null;
  if (!body || typeof body.name !== 'string' || !body.name.trim() || typeof body.nasIdentifier !== 'string' || !/^[\w.-]{1,128}$/.test(body.nasIdentifier) || !validList(body.allowedIps) || !validList(body.allowedGroupIds) || (body.sharedSecret !== undefined && (typeof body.sharedSecret !== 'string' || body.sharedSecret.length < 16 || body.sharedSecret.length > 512))) return c.json({ error: 'Invalid RADIUS client' }, 400);
  const problem = otpProblem(body.requireOtp); if (problem) return c.json({ error: problem }, 400);
  const name = body.name as string, nasIdentifier = body.nasIdentifier as string;
  return auditStandaloneOperation(c.env, 'radius.client.update', c.req.path, async () => {
    const row = await c.env.DB.prepare('SELECT * FROM radius_clients WHERE id=?').bind(c.req.param('id')).first<RadiusClient>();
    if (!row) return { response: c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
    const sealed = typeof body.sharedSecret === 'string' && body.sharedSecret ? await encryptSecret(c.env, nasIdentifier, body.sharedSecret) : nasIdentifier === row.nas_identifier ? row.secret_encrypted : await encryptSecret(c.env, nasIdentifier, await decryptSecret(c.env, row));
    const result = await c.env.DB.prepare('UPDATE radius_clients SET name=?,nas_identifier=?,secret_encrypted=?,allowed_ips=?,allowed_group_ids=?,require_otp=1,updated_at=? WHERE id=?').bind(name.trim(), nasIdentifier, sealed, JSON.stringify(body.allowedIps), JSON.stringify(body.allowedGroupIds), now(), row.id).run();
    return { response: result.meta.changes ? c.json({ updated: true }) : c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
  });
});
for (const action of ['enable', 'disable'] as const) radiusAdminRoutes.post(`/radius-clients/:id/${action}`, async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, `radius.client.${action}`, c.req.path, async () => {
    const result = await c.env.DB.prepare('UPDATE radius_clients SET enabled=?,updated_at=? WHERE id=?').bind(action === 'enable' ? 1 : 0, now(), c.req.param('id')).run();
    return { response: result.meta.changes ? c.json({ enabled: action === 'enable' }) : c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
  });
});
radiusAdminRoutes.delete('/radius-clients/:id', async c => {
  const actor = await requireAdministrator(c); if (actor instanceof Response) return actor;
  return auditStandaloneOperation(c.env, 'radius.client.delete', c.req.path, async () => {
    const row = await c.env.DB.prepare('SELECT enabled FROM radius_clients WHERE id=?').bind(c.req.param('id')).first<{ enabled: number }>();
    if (!row) return { response: c.json({ error: 'Not found' }, 404), actorUserId: actor.userId };
    if (row.enabled) return { response: c.json({ error: 'Disable first' }, 409), actorUserId: actor.userId };
    await c.env.DB.prepare('DELETE FROM radius_clients WHERE id=? AND enabled=0').bind(c.req.param('id')).run();
    return { response: c.json({ deleted: true }), actorUserId: actor.userId };
  });
});

function base32(value: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, accumulator = 0; const output: number[] = [];
  for (const char of value.replace(/=+$/g, '').toUpperCase()) { const digit = alphabet.indexOf(char); if (digit < 0) throw new Error('Invalid Base32'); accumulator = (accumulator << 5) | digit; bits += 5; if (bits >= 8) { output.push((accumulator >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(output);
}
async function totpMatches(secret: string, code: string, nowMs = Date.now()): Promise<boolean> {
  if (!/^\d{6}$/.test(code)) return false;
  let keyBytes: Uint8Array; try { keyBytes = base32(secret); } catch { return false; }
  const keyBuffer = new Uint8Array(keyBytes).buffer as ArrayBuffer;
  const key = await crypto.subtle.importKey('raw', keyBuffer, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  for (const offset of [-1, 0, 1]) {
    const counter = Math.floor(nowMs / 30_000) + offset, bytes = new Uint8Array(8); new DataView(bytes.buffer).setBigUint64(0, BigInt(counter));
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, bytes)), index = mac[mac.length - 1]! & 15;
    const number = ((mac[index]! & 127) << 24) | (mac[index + 1]! << 16) | (mac[index + 2]! << 8) | mac[index + 3]!;
    if (String(number % 1_000_000).padStart(6, '0') === code) return true;
  }
  return false;
}

export const radiusAuthRoutes = new Hono<{ Bindings: Env }>();
radiusAuthRoutes.post('/api/radius/authenticate', async c => {
  const ip = requestClientIp(c.req.raw), budget = await consumeBudget(c.env, `radius_auth:${ip}`, 60, 60_000);
  if (!budget?.allowed) return c.json({ decision: 'Access-Reject', replyMessage: 'Authentication failed' }, 429);
  const ts = c.req.header('x-radius-timestamp') ?? '', nonce = c.req.header('x-radius-nonce') ?? '', nas = c.req.header('x-radius-nas') ?? '', signature = c.req.header('x-radius-signature') ?? '';
  const rawBody = await c.req.text();
  const reject = () => c.json({ decision: 'Access-Reject', replyMessage: 'Authentication failed' }, 401);
  if (!nas || nas.length > 128 || !/^[\w.-]+$/.test(nas) || !/^\d{1,13}$/.test(ts) || !/^[\w-]{16,128}$/.test(nonce) || !/^[a-f\d]{64}$/i.test(signature) || Math.abs(Date.now() - Number(ts) * (Number(ts) < 1e12 ? 1000 : 1)) > 60_000) return reject();
  const row = await c.env.DB.prepare('SELECT * FROM radius_clients WHERE nas_identifier=? AND enabled=1 LIMIT 1').bind(nas).first<RadiusClient>();
  if (!row) return reject();
  const ips = jsonList(row.allowed_ips); if (ips.length && !ips.includes(ip)) return reject();
  let secret: string; try { secret = await decryptSecret(c.env, row); } catch { return reject(); }
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expected = [...new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(`${ts}.${nonce}.${rawBody}`)))].map(byte => byte.toString(16).padStart(2, '0')).join('');
  if (!constantTimeEqual(expected.toLowerCase(), signature.toLowerCase())) return reject();
  try { await c.env.DB.prepare('INSERT INTO radius_request_nonces (nas_identifier,nonce,expires_at) VALUES (?,?,?)').bind(nas, nonce, new Date(Date.now() + 60_000).toISOString()).run(); } catch { return reject(); }
  const body = JSON.parse(rawBody) as { username?: unknown; passcode?: unknown };
  if (typeof body.username !== 'string' || body.username.length > 320 || typeof body.passcode !== 'string' || body.passcode.length > 512) return reject();
  const username = body.username as string, passcode = body.passcode as string;
  return auditStandaloneOperation(c.env, 'authentication.radius.verify', c.req.path, async () => {
    const user = await c.env.DB.prepare('SELECT id,email FROM "user" WHERE lower(email)=lower(?) LIMIT 1').bind(username).first<{ id: string; email: string }>();
    let groups: string[] = [];
    if (user && await userIsActive(c.env, user.id).catch(() => false)) {
      groups = (await c.env.DB.prepare('SELECT group_id FROM directory_group_members WHERE user_id=?').bind(user.id).all<{ group_id: string }>()).results.map(group => group.group_id);
      const allowedGroups = jsonList(row.allowed_group_ids), groupOk = allowedGroups.length === 0 || allowedGroups.some(group => groups.includes(group));
      const otp = passcode.includes(',') ? passcode.slice(passcode.lastIndexOf(',') + 1) : passcode;
      let otpOk = false;
      if (groupOk) {
        otpOk = (await hotpVerify(c.env, user.id, otp).catch(() => ({ verified: false, tokenId: null }))).verified;
        if (!otpOk) {
          const totp = await c.env.DB.prepare('SELECT secret FROM "twoFactor" WHERE userId=? AND COALESCE(verified,1)<>0 LIMIT 1').bind(user.id).first<{ secret: string }>().catch(() => null);
          if (totp) { let totpSecret = totp.secret; try { if (totpSecret.startsWith('v1.') || totpSecret.startsWith('v2.')) totpSecret = await unsealString(c.env, totpSecret, `twoFactor:${user.id}`); } catch { totpSecret = ''; } otpOk = await totpMatches(totpSecret, otp); }
        }
      }
      const accepted = groupOk && otpOk;
      if (accepted) {
        await c.env.DB.prepare('UPDATE radius_clients SET last_auth_at=? WHERE id=?').bind(now(), row.id).run();
        return { response: c.json({ decision: 'Access-Accept', userId: user.id, email: user.email, groups, replyMessage: 'Authenticated' }), targetUserId: user.id, eventContext: { nasIdentifier: nas, accepted: true } };
      }
    }
    return { response: c.json({ decision: 'Access-Reject', replyMessage: 'Authentication failed' }, 401), targetUserId: user?.id ?? null, eventContext: { nasIdentifier: nas, accepted: false } };
  }, { nasIdentifier: nas });
});
