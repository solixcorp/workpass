import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { Hono } from 'hono';
import { SignedXml } from 'xml-crypto';
import { buildSignedSamlResponse } from '../../src/saml/assertion';
import { parseSamlXml } from '../../src/saml/sp-metadata-parser';
import { cleanupInboundSamlRequests, ensureInboundSamlFederationSchema, inboundSamlAdminRoutes, inboundSamlProtocolRoutes } from '../../src/federation/saml-inbound';
import { recordSessionMfaProof } from '../../src/mfa/second-factor';
import { getStepUpChallenge } from '../../src/security/step-up';
import { browserCookieName, signedBrowserDigest } from '../../src/security/browser-device';
import type { Env } from '../../src/env';
import { ORIGIN, startApp } from '../oidc/oidc-harness';
import { ASSERTION_NS, IDP_ENTITY_ID, SSO_URL, base64, createIdp, type Idp } from '../saml/signature-verifier';

const adminPath = '/api/admin/saml-identity-providers';
const samlPath = '/auth/federation/saml/partner';
const entityId = `${ORIGIN}${samlPath}/metadata`;
const acsUrl = `${ORIGIN}${samlPath}/acs`;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const cookiePairs = (response: Response) => response.headers.getSetCookie().map(cookie => cookie.split(';')[0]).join('; ');
const urlBase64 = (bytes: Uint8Array) => base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const jsonBase64 = (value: unknown) => urlBase64(encoder.encode(JSON.stringify(value)));

let app: Awaited<ReturnType<typeof startApp>>;
let idp: Idp;
const saml = new Hono<{ Bindings: Env }>();
saml.route('/api/admin', inboundSamlAdminRoutes);
saml.route('/', inboundSamlProtocolRoutes);

const callSaml = (path: string, init?: RequestInit) => saml.fetch(new Request(`${ORIGIN}${path}`, init), app.env);
function samlAdmin(path: string, method: string, body?: unknown) {
  const cookie = [...app.jar].map(([name, value]) => `${name}=${value}`).join('; ');
  return callSaml(`${adminPath}${path}`, { method, headers: { cookie, origin: ORIGIN, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

beforeAll(async () => {
  app = await startApp();
  idp = await createIdp();
  await ensureInboundSamlFederationSchema(app.env);
});

afterAll(() => app?.sqlite.close());

async function samlFlow(redirect = '/dashboard', browserCookie = '') {
  const start = await callSaml(`${samlPath}/start?${new URLSearchParams({ redirect })}`, { headers: { cookie: browserCookie } });
  expect(start.status).toBe(302);
  expect(start.headers.get('set-cookie')).toContain('HttpOnly');
  const location = new URL(start.headers.get('location')!);
  expect(`${location.origin}${location.pathname}`).toBe(SSO_URL);
  const compressed = Uint8Array.from(atob(location.searchParams.get('SAMLRequest')!), char => char.charCodeAt(0));
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const request = parseSamlXml(await new Response(stream).text(), 8192);
  expect(request.name).toBe('AuthnRequest');
  expect(request.attributes.get('AssertionConsumerServiceURL')).toBe(acsUrl);
  expect(request.children[0]?.text).toBe(entityId);
  return { id: request.attributes.get('ID')!, cookie: cookiePairs(start) };
}

async function samlResponse(requestId: string, email: string, attributes?: Array<{ name: string; value: string }>) {
  const response = await buildSignedSamlResponse({
    requestId, acsUrl, serviceProviderEntityId: entityId, relayState: null, signing: idp.signing, attributes,
    subject: { nameId: email, sessionId: crypto.randomUUID(), authenticatedAt: new Date() },
  });
  return decoder.decode(Uint8Array.from(atob(response.samlResponse), character => character.charCodeAt(0)));
}

function submitSaml(xml: string, cookie: string) {
  return callSaml(`${samlPath}/acs`, {
    method: 'POST', headers: { cookie, origin: new URL(SSO_URL).origin },
    body: new URLSearchParams({ SAMLResponse: base64(encoder.encode(xml)), RelayState: 'https://ignored.example.test' }),
  });
}

function signXml(raw: string, name: 'Assertion' | 'Response') {
  const exclusive = 'http://www.w3.org/2001/10/xml-exc-c14n#';
  const signer = new SignedXml({
    privateKey: idp.privateKeyPem, signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    canonicalizationAlgorithm: exclusive,
  });
  const xpath = `//*[local-name()='${name}']`;
  signer.addReference({ xpath, transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', exclusive], digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' });
  signer.computeSignature(raw, { prefix: 'sig', location: { reference: xpath, action: 'append' } });
  return signer.getSignedXml();
}

describe('inbound SAML federation', () => {
  test('registers an IdP, publishes metadata and discovers enabled providers by email domain', async () => {
    const input = {
      slug: 'partner', name: 'Partner', ssoUrl: SSO_URL, idpEntityId: IDP_ENTITY_ID,
      idpCertificate: idp.signing.certificate, emailDomains: ['PARTNER.TEST', 'handoff.test'], jitProvisioning: true,
    };
    expect((await samlAdmin('', 'POST', { ...input, ssoUrl: 'https://127.0.0.1/sso' })).status).toBe(400);
    expect((await samlAdmin('', 'POST', { ...input, idpCertificate: 'invalid' })).status).toBe(400);
    const created = await samlAdmin('', 'POST', input);
    expect(created.status).toBe(201);
    expect(await created.json()).toMatchObject({ provider: { spEntityId: entityId, spAcsUrl: acsUrl, spMetadataUrl: entityId, enabled: false } });
    const disabled = await callSaml('/api/federation/saml/providers');
    expect(await disabled.json()).toEqual({ providers: [] });
    expect((await samlAdmin('/partner/enable', 'POST')).status).toBe(200);
    expect((await samlAdmin('/partner', 'DELETE')).status).toBe(409);
    const metadata = await callSaml(`${samlPath}/metadata`);
    expect(metadata.headers.get('content-type')).toContain('application/samlmetadata+xml');
    const root = parseSamlXml(await metadata.text(), 8192);
    expect(root.attributes.get('entityID')).toBe(entityId);
    expect(root.children[0]?.attributes.get('WantAssertionsSigned')).toBe('true');
    expect(root.children[0]?.children[0]?.attributes.get('Location')).toBe(acsUrl);
    const lookup = await callSaml('/api/federation/saml/lookup?email=user%40PARTNER.TEST');
    expect(await lookup.json()).toMatchObject({ provider: { kind: 'saml', loginUrl: `${samlPath}/start` } });
  });

  test('exchanges a signed SAML response for a session and atomically spends the request', async () => {
    const flow = await samlFlow();
    const xml = await samlResponse(flow.id, 'signed-in@partner.test', [{ name: 'email', value: 'signed-in@partner.test' }]);
    const replies = await Promise.all([submitSaml(xml, flow.cookie), submitSaml(xml, flow.cookie)]);
    expect(replies.map(response => response.status).sort()).toEqual([302, 400]);
    const success = replies.find(response => response.status === 302)!;
    expect(success.headers.get('location')).toBe(`${ORIGIN}/dashboard`);
    const session = await app.call('/api/auth/get-session', undefined, { Cookie: cookiePairs(success) });
    expect(await session.json()).toMatchObject({ user: { email: 'signed-in@partner.test' } });
  });

  test('trusted lifetime survives the IdP POST without the regular browser cookie', async () => {
    const name = browserCookieName(app.env);
    const cookie = `${name}=${app.jar.get(name)}`;
    const email = 'signed-in@partner.test';
    const { id } = app.sqlite.query<{ id: string }, [string]>('SELECT id FROM "user" WHERE email = ?').get(email)!;
    const digest = await signedBrowserDigest(app.env, id, new Request(ORIGIN, { headers: { cookie } }));
    expect(digest).toBeString();
    const now = new Date();
    const until = new Date(now.getTime() + 10 * 86_400_000).toISOString();
    await app.env.DB.prepare(`INSERT INTO trusted_devices (id,user_id,visitor_digest,label,created_at,last_seen_at,expires_at,browser_digest,mfa_verified)
      VALUES ('saml-browser', ?, 'saml', 'Browser', ?, ?, ?, ?, 0)`).bind(id, now.toISOString(), now.toISOString(), until, digest).run();
    try {
      const flow = await samlFlow('/dashboard', cookie);
      const xml = await samlResponse(flow.id, email, [{ name: 'email', value: email }]);
      const response = await submitSaml(xml, flow.cookie);
      expect(response.status).toBe(302);
      expect(response.headers.getSetCookie().find(line => line.includes('session_token='))).toContain('Max-Age=');
      const session = await app.call('/api/auth/get-session', undefined, { Cookie: cookiePairs(response) });
      expect(await session.json()).toMatchObject({ session: { expiresAt: until } });
    } finally {
      await app.env.DB.prepare("DELETE FROM trusted_devices WHERE id = 'saml-browser'").run();
    }
  });

  test('rejects changed signed data, malformed XML and responses containing more than one Assertion', async () => {
    const flow = await samlFlow();
    const xml = await samlResponse(flow.id, 'verified@partner.test');
    const malformed = [
      xml.replace('verified@partner.test', 'changed@partner.test'),
      `<!DOCTYPE Response>${xml}`,
      xml.replace('</samlp:Response>', `<Assertion xmlns="${ASSERTION_NS}" /></samlp:Response>`),
    ];
    for (const response of malformed) {
      const rejected = await submitSaml(response, flow.cookie);
      expect(rejected.status).toBe(400);
      expect(cookiePairs(rejected)).toBe('wp_saml_fed=');
    }
    expect((await submitSaml(xml, flow.cookie)).status).toBe(302);
  });

  test('accepts an independently signed assertion with inherited namespaces and whitespace', async () => {
    const flow = await samlFlow('//unsafe.example.test');
    const raw = (await samlResponse(flow.id, 'interop@partner.test'))
      .replace(/<Signature\b[\s\S]*?<\/Signature>/, '')
      .replace(/<ds:Signature\b[\s\S]*?<\/ds:Signature>/, '')
      .replace('<samlp:Response ', `<samlp:Response xmlns:saml="${ASSERTION_NS}" `)
      .replace(`<saml:Assertion xmlns:saml="${ASSERTION_NS}"`, '<saml:Assertion')
      .replace(/></g, '>\n  <');
    const result = await submitSaml(signXml(raw, 'Assertion'), flow.cookie);
    expect(result.status).toBe(302);
    expect(result.headers.get('location')).toBe(`${ORIGIN}/`);
  });

  test('denies automatic linking to a platform administrator', async () => {
    const flow = await samlFlow();
    const xml = await samlResponse(flow.id, 'admin@handoff.test');
    const denied = await submitSaml(xml, flow.cookie);
    expect(denied.headers.get('location')).toBe('/login?error=denied');
    expect(cookiePairs(denied)).toBe('wp_saml_fed=');
    expect(app.sqlite.query('SELECT id FROM federated_saml_identities WHERE user_id = ?').get(app.adminId)).toBeNull();
  });

  test('denies automatic linking to a delegated administrator, and keeps a link made before', async () => {
    const now = new Date().toISOString();
    const add = (id: string, role: string) => app.sqlite.query(`INSERT INTO "user" (id, name, email, emailVerified, role, banned, createdAt, updatedAt) VALUES (?, ?, ?, 1, ?, 0, ?, ?)`).run(id, id, `${id}@partner.test`, role, now, now);
    const sign = async (id: string) => { const flow = await samlFlow(); return submitSaml(await samlResponse(flow.id, `${id}@partner.test`), flow.cookie); };
    for (const role of ['auditor', 'helpdesk', 'app_admin']) {
      const id = `saml-${role.replace('_', '-')}`;
      add(id, role);
      expect((await sign(id)).headers.get('location')).toBe('/login?error=denied');
      expect(app.sqlite.query('SELECT id FROM federated_saml_identities WHERE user_id = ?').get(id)).toBeNull();
    }
    add('saml-promoted', 'user');
    expect((await sign('saml-promoted')).headers.get('location')).toBe(`${ORIGIN}/dashboard`);
    app.sqlite.query(`UPDATE "user" SET role = 'auditor' WHERE id = 'saml-promoted'`).run();
    expect((await sign('saml-promoted')).headers.get('location')).toBe(`${ORIGIN}/dashboard`);
  });

  test('a refused network is stopped at the start and at the answer, in the sign-in page', async () => {
    const rules = app.env as unknown as Record<string, unknown>;
    const from = (path: string, country: string, init: RequestInit = {}) => {
      const request = new Request(`${ORIGIN}${path}`, init);
      Object.defineProperty(request, 'cf', { value: { country } });
      return saml.fetch(request, app.env);
    };
    const flow = await samlFlow();
    const xml = await samlResponse(flow.id, 'saml-travel@partner.test');
    rules.PRE_AUTH_BLOCKED_COUNTRIES = 'KP';
    try {
      const start = await from(`${samlPath}/start`, 'KP');
      expect([start.status, start.headers.get('location'), start.headers.getSetCookie()]).toEqual([302, '/login?error=denied', []]);
      const answer = { method: 'POST', headers: { cookie: flow.cookie }, body: new URLSearchParams({ SAMLResponse: base64(encoder.encode(xml)) }) };
      const denied = await from(`${samlPath}/acs`, 'KP', answer);
      expect([denied.status, denied.headers.get('location'), cookiePairs(denied)]).toEqual([302, '/login?error=denied', 'wp_saml_fed=']);
      expect(app.sqlite.query('SELECT 1 FROM "user" WHERE email = ?').get('saml-travel@partner.test')).toBeNull();
      expect((await from(`${samlPath}/acs`, 'KR', answer)).headers.get('location')).toBe(`${ORIGIN}/dashboard`);
    } finally {
      delete rules.PRE_AUTH_BLOCKED_COUNTRIES;
    }
  });

  test('opens a local MFA challenge when a SAML user has an enrolled factor', async () => {
    const email = 'saml-mfa@partner.test';
    const now = new Date().toISOString();
    app.sqlite.query(`INSERT INTO "user" (id, name, email, emailVerified, role, banned, twoFactorEnabled, createdAt, updatedAt)
      VALUES ('saml-mfa', 'SAML MFA Member', ?, 1, 'user', 0, 1, ?, ?)`).run(email, now, now);
    const flow = await samlFlow();
    const result = await submitSaml(await samlResponse(flow.id, email), flow.cookie);
    expect(result.headers.get('location')).toBe(`${ORIGIN}/dashboard`);
    const session = app.sqlite.query<{ token: string }, []>(`SELECT token FROM "session" WHERE userId = 'saml-mfa'`).get();
    expect(session).not.toBeNull();
    expect(await getStepUpChallenge(app.env, session!.token)).toMatchObject({ state: 'pending', reasons: ['mfa_enrolled'] });
  });

  test('accepts a response-level signature when the IdP allows it and cleans up expired requests', async () => {
    const flow = await samlFlow();
    const raw = (await samlResponse(flow.id, 'response-signed@partner.test'))
      .replace(/<Signature\b[\s\S]*?<\/Signature>/, '')
      .replace(/<ds:Signature\b[\s\S]*?<\/ds:Signature>/, '');
    const xml = signXml(raw, 'Response');
    expect((await submitSaml(xml, flow.cookie)).status).toBe(400);
    expect((await samlAdmin('/partner', 'PUT', { wantAssertionsSigned: false })).status).toBe(200);
    expect((await submitSaml(xml, flow.cookie)).status).toBe(302);
    await cleanupInboundSamlRequests(app.env, new Date(Date.now() + 600_001));
    expect(app.sqlite.query('SELECT request_id FROM saml_inbound_authn_requests WHERE request_id = ?').get(flow.id)).toBeNull();
    expect((await samlAdmin('/partner/disable', 'POST')).status).toBe(200);
    expect((await samlAdmin('/partner', 'DELETE')).status).toBe(200);
  });
});

test('an inbound OIDC session with an enrolled factor cannot authorize until its own MFA challenge is satisfied', async () => {
  const issuer = 'https://oidc-federation.example.test';
  const member = { id: 'federated-member', email: 'mfa@partner.test' };
  const instant = new Date().toISOString();
  app.sqlite.query(`INSERT INTO "user" (id, name, email, emailVerified, role, banned, twoFactorEnabled, createdAt, updatedAt)
    VALUES (?, 'Member', ?, 1, 'user', 0, 1, ?, ?)`).run(member.id, member.email, instant, instant);
  expect((await app.call('/api/admin/identity-providers', {
    slug: 'mfa-partner', name: 'MFA Partner', kind: 'oidc', issuer, clientId: 'upstream-client',
    clientSecret: 'test-only-secret', emailDomains: ['partner.test'], enabled: true,
  })).status).toBe(201);
  const redirectUri = 'https://client.example.test/callback';
  const { clientId, clientSecret } = await app.makeApp('fed-mfa', redirectUri, { tokenEndpointAuthMethod: 'client_secret_post' });
  app.sqlite.query('UPDATE "oauthClient" SET skipConsent = 1 WHERE clientId = ?').run(clientId);
  app.jar.clear();
  const verifier = 'abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz';
  const authorizePath = `/api/auth/oauth2/authorize?${new URLSearchParams({
    client_id: clientId, redirect_uri: redirectUri, response_type: 'code', scope: 'openid', state: 'session-state',
    code_challenge: urlBase64(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(verifier)))), code_challenge_method: 'S256',
  })}`;
  const anonymous = await app.call(authorizePath);
  const signIn = await app.call(anonymous.headers.get('location')!);
  const oauthQuery = new URL(signIn.headers.get('location')!, ORIGIN).searchParams.get('oq');
  expect(oauthQuery).toBeTruthy();

  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify'],
  );
  const jwk = { ...await crypto.subtle.exportKey('jwk', pair.publicKey), kid: 'fixture', alg: 'RS256' };
  const fetchBefore = globalThis.fetch;
  let nonce: string | null = null;
  try {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === `${issuer}/.well-known/openid-configuration`) {
        return Response.json({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` });
      }
      if (String(input) === `${issuer}/jwks`) return Response.json({ keys: [jwk] });
      if (String(input) === `${issuer}/token`) {
        const now = Math.floor(Date.now() / 1000);
        const head = jsonBase64({ alg: 'RS256', kid: jwk.kid });
        const claims = jsonBase64({ iss: issuer, aud: 'upstream-client', sub: member.id, email: member.email, email_verified: true, iat: now, exp: now + 60, nonce });
        const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, encoder.encode(`${head}.${claims}`));
        return Response.json({ id_token: `${head}.${claims}.${urlBase64(new Uint8Array(sig))}` });
      }
      return fetchBefore(input, init);
    }) as typeof fetch;
    const start = await app.call(`/auth/federation/mfa-partner/start?${new URLSearchParams({ redirect: authorizePath })}`);
    expect(start.status).toBe(302);
    const upstream = new URL(start.headers.get('location')!);
    nonce = upstream.searchParams.get('nonce');
    const callback = await app.call(`/auth/federation/mfa-partner/callback?code=fixture&state=${upstream.searchParams.get('state')}`);
    expect(callback.headers.get('location')).toBe(`${ORIGIN}${authorizePath}`);
  } finally {
    globalThis.fetch = fetchBefore;
  }

  const session = app.sqlite.query<{ token: string }, [string]>('SELECT token FROM "session" WHERE userId = ?').get(member.id);
  expect(session).not.toBeNull();
  const token = session!.token;
  expect(await getStepUpChallenge(app.env, token)).toMatchObject({ state: 'pending', reasons: ['mfa_enrolled'] });
  const status = await app.call('/api/security/step-up/challenge');
  expect(await status.json()).toMatchObject({ required: true, ui: { methods: [{ key: 'email' }] } });
  expect(app.sqlite.query(`SELECT event_type FROM audit_events WHERE target_user_id = ? AND event_type LIKE 'authentication.federation.%' ORDER BY event_type`).all(member.id)).toEqual([
    { event_type: 'authentication.federation.login' }, { event_type: 'authentication.federation.step_up_required' },
  ]);

  const continueAuthorization = () => app.call('/api/auth/oauth2/continue', { postLogin: true, oauth_query: oauthQuery });
  for (const response of [await app.call(authorizePath), await continueAuthorization()]) {
    expect(response.status).toBe(403);
    expect(response.headers.get('location')).toBeNull();
    expect(await response.json()).toMatchObject({ error: 'access_denied' });
  }
  expect(await recordSessionMfaProof(app.env, 'different-session', member.id, 'email')).toBe(true);
  expect((await continueAuthorization()).status).toBe(403);
  expect(await recordSessionMfaProof(app.env, token, member.id, 'email')).toBe(true);
  expect(await getStepUpChallenge(app.env, token)).toMatchObject({ state: 'satisfied' });
  const continued = await continueAuthorization();
  expect(continued.status).toBe(200);
  const { url } = await continued.json() as { url: string };
  const code = new URL(url).searchParams.get('code');
  expect(code).toBeTruthy();
  const grant = new URLSearchParams({
    client_id: clientId, client_secret: clientSecret!, grant_type: 'authorization_code', code: code!,
    redirect_uri: redirectUri, code_verifier: verifier,
  });
  const issued = await app.call('/api/auth/oauth2/token', grant.toString(), { 'Content-Type': 'application/x-www-form-urlencoded' });
  expect(issued.status).toBe(200);
  expect(await issued.json()).toMatchObject({ id_token: expect.any(String), access_token: expect.any(String) });
  const authorized = await app.call(authorizePath);
  expect(authorized.status).toBe(302);
  expect(new URL(authorized.headers.get('location')!).searchParams.get('code')).toBeTruthy();
});
