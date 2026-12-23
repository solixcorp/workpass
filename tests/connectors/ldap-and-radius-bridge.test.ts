import { expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { createHmac } from 'node:crypto';
import { Hono } from 'hono';
import { TestD1 } from '../helpers/test-d1';
import type { Env } from '../../src/env';
import { ensureConnectorsSchema } from '../../src/connectors/schema';
import { directoryConnectorAgentRoutes } from '../../src/connectors/ldap-bridge';
import { radiusAdminRoutes, radiusAuthRoutes } from '../../src/connectors/radius-gateway';
import { harness } from '../security/hardening-harness';
import { parseLdifEntries } from '../../scripts/connectors/ldap-sync-agent';
import { parseRadiusAccessRequest, decryptRadiusPapPassword, buildRadiusResponsePacket } from '../../scripts/connectors/radius-agent';

test('LDIF user and group sync protects admins and revokes sessions', async () => {
  const db = new TestD1();
  db.exec(`CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT, email TEXT UNIQUE, emailVerified INTEGER, createdAt TEXT, updatedAt TEXT, role TEXT, banned INTEGER DEFAULT 0);
    CREATE TABLE "session" ("userId" TEXT);
    CREATE TABLE directory_groups (id TEXT PRIMARY KEY, name TEXT UNIQUE, description TEXT, created_by TEXT, created_at TEXT, updated_at TEXT);
    CREATE TABLE directory_group_members (group_id TEXT, user_id TEXT, granted_by TEXT, granted_at TEXT, PRIMARY KEY(group_id,user_id));
    CREATE TABLE audit_events (id TEXT PRIMARY KEY, occurred_at TEXT, actor_user_id TEXT, target_user_id TEXT, event_type TEXT, outcome TEXT, request_path TEXT, client_ip TEXT, event_context TEXT, hash_version INTEGER, log_pos INTEGER, content_hash TEXT);`);
  const env = { DB: db, AUTH_SECRET: 'test-secret-test-secret-test-secret', AUTH_BASE_URL: 'https://example.test' } as unknown as Env;
  await ensureConnectorsSchema(env);
  const token = 'ab'.repeat(32), hash = createHash('sha256').update(token).digest('hex');
  await db.prepare("INSERT INTO directory_connectors (id,slug,name,kind,token_hash,created_by,created_at,updated_at) VALUES ('c','ldap','LDAP','openldap',?,'admin','now','now')").bind(hash).run();
  await db.prepare("INSERT INTO \"user\" VALUES ('admin','Admin','admin@example.test',1,'now','now','user,admin',0)").run();
  const data = parseLdifEntries('dn: cn=Alice,dc=example\nentryUUID: alice\nmail: alice@example.test\ncn: Alice\nuserAccountControl: 512\n\ndn: cn=Admin,dc=example\nentryUUID: admin-external\nmail: admin@example.test\ncn: Intruder\nuserAccountControl: 514\n\ndn: cn=Staff,dc=example\nobjectClass: groupOfNames\ncn: Staff\nmember: cn=Alice,dc=example\n');
  const app = new Hono<{ Bindings: Env }>().route('/', directoryConnectorAgentRoutes);
  const sync = (body: unknown) => app.request('/api/connectors/directory/sync', { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) }, env);
  const first = await sync(data); expect(first.status).toBe(200);
  expect(await first.json()).toMatchObject({ created: 1, skipped: 1, groupsSynced: 1 });
  const user = await db.prepare('SELECT id FROM "user" WHERE email=?').bind('alice@example.test').first<{ id: string }>();
  expect(await db.prepare('SELECT user_id FROM directory_group_members').first()).toEqual({ user_id: user!.id });
  await db.prepare('INSERT INTO "session" ("userId") VALUES (?)').bind(user!.id).run();
  const disabled = parseLdifEntries('dn: cn=Alice,dc=example\nentryUUID: alice\nmail: alice@example.test\ncn: Alice\nuserAccountControl: 514\n');
  expect(disabled.users[0]?.active).toBe(false);
  expect((await sync(disabled)).status).toBe(200);
  expect(await db.prepare('SELECT banned FROM "user" WHERE id=?').bind(user!.id).first()).toEqual({ banned: 1 });
  expect(await db.prepare('SELECT * FROM "session"').first()).toBeNull();
  expect(await db.prepare('SELECT name,banned FROM "user" WHERE id=?').bind('admin').first()).toEqual({ name: 'Admin', banned: 0 });
});

test('RADIUS PAP and response authenticators use RFC framing', () => {
  const secret = 'shared-secret', authenticator = Buffer.alloc(16, 3), password = Buffer.alloc(16); password.write('123456');
  const mask = createHash('md5').update(secret).update(authenticator).digest();
  const encrypted = Buffer.from(password.map((b, i) => b ^ mask[i]!));
  const user = Buffer.from('alice@example.test');
  const attributes = Buffer.concat([Buffer.from([1, user.length + 2]), user, Buffer.from([2, 18]), encrypted]);
  const header = Buffer.alloc(4); header[0] = 1; header[1] = 42; header.writeUInt16BE(20 + attributes.length, 2);
  const request = parseRadiusAccessRequest(Buffer.concat([header, authenticator, attributes]));
  expect(decryptRadiusPapPassword(request.attributes[1]!.value, secret, request.authenticator)).toBe('123456');
  const response = buildRadiusResponsePacket(request, secret, true, 'Authenticated');
  expect(response[0]).toBe(2);
  const expected = createHash('md5').update(response.subarray(0, 4)).update(authenticator).update(response.subarray(20)).update(secret).digest();
  expect(response.subarray(4, 20)).toEqual(expected);
});

test('RADIUS gateway accepts signed HOTP and rejects replays, invalid OTPs and unauthorized groups', async () => {
  const db = new TestD1();
  db.exec(`CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT UNIQUE, banned INTEGER DEFAULT 0);
    CREATE TABLE directory_group_members (group_id TEXT, user_id TEXT, granted_by TEXT, granted_at TEXT, PRIMARY KEY(group_id,user_id));
    CREATE TABLE mfa_hotp_tokens (id TEXT PRIMARY KEY, user_id TEXT, secret_base32 TEXT, counter INTEGER, verified INTEGER, created_at TEXT);
    CREATE TABLE audit_events (id TEXT PRIMARY KEY, occurred_at TEXT, actor_user_id TEXT, target_user_id TEXT, event_type TEXT, outcome TEXT, request_path TEXT, client_ip TEXT, event_context TEXT, hash_version INTEGER, log_pos INTEGER, content_hash TEXT);
    CREATE TABLE fingerprint_lookup_limits (budget_key TEXT PRIMARY KEY, window_start INTEGER, request_count INTEGER);`);
  const secret = 'JBSWY3DPEHPK3PXP', sharedSecret = 'radius-test-shared-secret-123';
  const env = { DB: db, AUTH_SECRET: 'test-secret-test-secret-test-secret' } as unknown as Env;
  await ensureConnectorsSchema(env);
  await db.prepare('INSERT INTO "user" (id,email,banned) VALUES (?,?,0)').bind('u1', 'alice@example.test').run();
  await db.prepare('INSERT INTO directory_group_members (group_id,user_id) VALUES (?,?)').bind('staff', 'u1').run();
  await db.prepare('INSERT INTO mfa_hotp_tokens (id,user_id,secret_base32,counter,verified,created_at) VALUES (?,?,?,?,1,?)').bind('hotp', 'u1', secret, 0, 'now').run();
  await db.prepare('INSERT INTO radius_clients (id,name,nas_identifier,secret_encrypted,allowed_ips,allowed_group_ids,require_otp,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)').bind('radius', 'Test NAS', 'nas-test', await (async () => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const root = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.AUTH_SECRET), 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('workpass:radius:nas-test') }, root, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('workpass:radius:nas-test') }, key, new TextEncoder().encode(sharedSecret));
    const encode = (bytes: Uint8Array) => btoa(Array.from(bytes, value => String.fromCharCode(value)).join('')).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    return `hkdf1.${encode(iv)}.${encode(new Uint8Array(cipher))}`;
  })(), '[]', '[]', 1, 1, 'admin', 'now', 'now').run();
  const app = new Hono<{ Bindings: Env }>().route('/', radiusAuthRoutes);
  const hotpBytes = new TextEncoder().encode(secret);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let accumulator = 0, bits = 0; const raw: number[] = [];
  for (const char of secret) { accumulator = (accumulator << 5) | alphabet.indexOf(char); bits += 5; if (bits >= 8) { raw.push((accumulator >>> (bits - 8)) & 255); bits -= 8; } }
  const key = await crypto.subtle.importKey('raw', new Uint8Array(raw), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const counter = new Uint8Array(8); const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counter)); const offset = mac[mac.length - 1]! & 15;
  const otp = String(((((mac[offset]! & 127) << 24) | (mac[offset + 1]! << 16) | (mac[offset + 2]! << 8) | mac[offset + 3]!) >>> 0) % 1_000_000).padStart(6, '0');
  expect(hotpBytes.length).toBeGreaterThan(0);
  const call = async (passcode: string, nonce: string, username = 'alice@example.test') => {
    const body = JSON.stringify({ username, passcode }); const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = createHmac('sha256', sharedSecret).update(`${timestamp}.${nonce}.${body}`).digest('hex');
    return app.request('/api/radius/authenticate', { method: 'POST', headers: { 'content-type': 'application/json', 'x-radius-nas': 'nas-test', 'x-radius-timestamp': timestamp, 'x-radius-nonce': nonce, 'x-radius-signature': signature }, body }, env);
  };
  const accepted = await call(`password,${otp}`, 'nonce-accepted-001');
  expect(accepted.status).toBe(200);
  expect(await accepted.json()).toMatchObject({ decision: 'Access-Accept', userId: 'u1', email: 'alice@example.test', groups: ['staff'] });
  expect((await call(`password,${otp}`, 'nonce-accepted-001')).status).toBe(401);
  expect((await call('password,000000', 'nonce-invalidotp-001')).status).toBe(401);
  // A row saved while the code could still be turned off is held to it as well.
  await db.prepare('UPDATE radius_clients SET require_otp=0 WHERE id=?').bind('radius').run();
  expect((await call('', 'nonce-emailonly-0001')).status).toBe(401);
  expect((await call('password,000000', 'nonce-flagoff-wrong1')).status).toBe(401);
  await db.prepare('UPDATE mfa_hotp_tokens SET counter=0').run();
  expect((await call(`password,${otp}`, 'nonce-flagoff-right1')).status).toBe(200);
  await db.prepare('UPDATE mfa_hotp_tokens SET counter=0').run();
  await db.prepare('UPDATE radius_clients SET allowed_group_ids=? WHERE id=?').bind('["admins"]', 'radius').run();
  expect((await call(`password,${otp}`, 'nonce-groupreject-001')).status).toBe(401);
});

test('RADIUS clients cannot be saved without the code', async () => {
  const h = harness(); await h.setup();
  const app = new Hono<{ Bindings: Env }>().route('/api/admin', radiusAdminRoutes);
  const cookie = [...h.admin.jar].map(([key, value]) => `${key}=${value}`).join('; ');
  const send = (method: string, path: string, body?: unknown) => app.request(`${h.env.AUTH_BASE_URL}/api/admin${path}`, {
    method, headers: { cookie, origin: h.env.AUTH_BASE_URL, 'content-type': 'application/json' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }, h.env);
  const client = { name: 'VPN', nasIdentifier: 'vpn', allowedIps: [], allowedGroupIds: [] };
  const refused = await send('POST', '/radius-clients', { ...client, requireOtp: false });
  expect(refused.status).toBe(400);
  expect((await refused.json() as { error: string }).error).toContain('인증 코드');
  expect((await send('POST', '/radius-clients', { ...client, nasIdentifier: 'vpn-2', requireOtp: true })).status).toBe(201);
  const created = await send('POST', '/radius-clients', client);
  expect(created.status).toBe(201);
  const { id } = await created.json() as { id: string };
  await h.db.prepare('UPDATE radius_clients SET require_otp=0 WHERE id=?').bind(id).run();
  expect((await send('PUT', `/radius-clients/${id}`, { ...client, requireOtp: false })).status).toBe(400);
  expect((await send('PUT', `/radius-clients/${id}`, { ...client, requireOtp: 'no' })).status).toBe(400);
  expect((await send('PUT', `/radius-clients/${id}`, { ...client, requireOtp: true })).status).toBe(200);
  expect((await send('PUT', `/radius-clients/${id}`, client)).status).toBe(200);
  expect(await h.db.prepare('SELECT require_otp FROM radius_clients WHERE id=?').bind(id).first()).toEqual({ require_otp: 1 });
});
