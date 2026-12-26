import { Hono, type Context } from 'hono';
import { auditStandaloneOperation } from '../audit/store';
import { safePath } from '../auth/workpass-routes';
import { assertOutboundHttpsUrl } from '../delivery/outbound';
import type { Env } from '../env';
import { importSamlServiceProviderTrustedKey } from '../saml/certificates';
import { escapeSamlAttribute, escapeSamlText } from '../saml/request-binding';
import { parseSamlXml } from '../saml/sp-metadata-parser';
import { requireAdministrator } from '../security/authorization';
import { hasPrivilegedMfaRole } from '../security/pre-auth-network-gate';
import { consumeBudget, requestClientIp } from '../security/rate-budget';
import { finishFederatedLogin, lookupRefused, refusedByNetwork } from './protocol-routes';
import { requestBrowserId } from '../security/browser-device';

const PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
const ASSERTION = 'urn:oasis:names:tc:SAML:2.0:assertion';
const METADATA = 'urn:oasis:names:tc:SAML:2.0:metadata';
const POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
const BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
const EMAIL_NAME_ID = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress';
const DS = 'http://www.w3.org/2000/09/xmldsig#';
const EXCLUSIVE = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = `${DS}enveloped-signature`;
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
const XML = 'http://www.w3.org/XML/1998/namespace';
const MAX_XML = 256 * 1024;
const MAX_FORM = 4 * Math.ceil(MAX_XML / 3) * 3 + 4096;
const FLOW_AGE = 600;
const SKEW = 60_000;
const COOKIE = 'wp_saml_fed';
const PATH = '/auth/federation/saml';
const ADMIN = '/saml-identity-providers';
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const emailPattern = /^[^@\s]+@([^@\s]+)$/;

type Bindings = { Bindings: Env };
type SamlElement = ReturnType<typeof parseSamlXml>;
interface Provider {
  id: string; slug: string; name: string; idp_entity_id: string; sso_url: string; idp_certificate: string;
  email_domains: string; jit_provisioning: number; auto_link_by_email: number;
  want_assertions_signed: number; enabled: number; created_by: string; created_at: string; updated_at: string;
}

export async function ensureInboundSamlFederationSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS external_saml_identity_providers (
      id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL, idp_entity_id TEXT NOT NULL,
      sso_url TEXT NOT NULL, idp_certificate TEXT NOT NULL, email_domains TEXT NOT NULL DEFAULT '[]',
      jit_provisioning INTEGER NOT NULL DEFAULT 0, auto_link_by_email INTEGER NOT NULL DEFAULT 1,
      want_assertions_signed INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS federated_saml_identities (
      id TEXT PRIMARY KEY, provider_id TEXT NOT NULL REFERENCES external_saml_identity_providers(id) ON DELETE CASCADE,
      name_id TEXT NOT NULL, user_id TEXT NOT NULL, email TEXT NOT NULL, created_at TEXT NOT NULL,
      last_used_at TEXT NOT NULL, UNIQUE (provider_id, name_id)
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS saml_inbound_authn_requests (
      request_id TEXT PRIMARY KEY, provider_slug TEXT NOT NULL, redirect_path TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
    )`),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS saml_inbound_authn_requests_expiry_idx ON saml_inbound_authn_requests (expires_at)'),
  ]);
}

export async function cleanupInboundSamlRequests(env: Env, now = new Date()): Promise<void> {
  await env.DB.prepare('DELETE FROM saml_inbound_authn_requests WHERE expires_at <= ?').bind(now.toISOString()).run();
}

function loadProvider(env: Env, slug: string) {
  return env.DB.prepare('SELECT * FROM external_saml_identity_providers WHERE slug = ?').bind(slug).first<Provider>();
}

async function listProviders(env: Env, enabledOnly = false) {
  const query = enabledOnly ? 'WHERE enabled = 1' : '';
  return (await env.DB.prepare(`SELECT * FROM external_saml_identity_providers ${query} ORDER BY created_at, slug`).all<Provider>()).results;
}

function endpoints(env: Env, slug: string) {
  const base = `${new URL(env.AUTH_BASE_URL).origin}${PATH}/${encodeURIComponent(slug)}`;
  return { spEntityId: `${base}/metadata`, spMetadataUrl: `${base}/metadata`, spAcsUrl: `${base}/acs` };
}

const emailDomains = (row: Provider): string[] => JSON.parse(row.email_domains);
function providerView(env: Env, row: Provider) {
  return {
    id: row.id, slug: row.slug, name: row.name, idpEntityId: row.idp_entity_id, ssoUrl: row.sso_url,
    idpCertificate: row.idp_certificate, emailDomains: emailDomains(row), jitProvisioning: !!row.jit_provisioning,
    autoLinkByEmail: !!row.auto_link_by_email, wantAssertionsSigned: !!row.want_assertions_signed,
    enabled: !!row.enabled, createdBy: row.created_by, createdAt: row.created_at, updatedAt: row.updated_at,
    ...endpoints(env, row.slug),
  };
}

function publicProvider(row: Provider) {
  return { slug: row.slug, name: row.name, kind: 'saml', loginUrl: `${PATH}/${encodeURIComponent(row.slug)}/start` };
}

function ssoEndpoint(raw: string) {
  const url = assertOutboundHttpsUrl(raw, 'The SAML SSO URL');
  if (url.username || url.password || url.hash) throw new Error('Invalid SSO URL');
  return url;
}

async function providerInput(input: Record<string, unknown>, previous: Provider | null) {
  const slug = input.slug ?? previous?.slug;
  const name = input.name ?? previous?.name;
  const entityId = input.idpEntityId ?? previous?.idp_entity_id;
  const ssoUrl = input.ssoUrl ?? previous?.sso_url;
  const cert = input.idpCertificate ?? previous?.idp_certificate;
  const domains = input.emailDomains ?? (previous ? emailDomains(previous) : []);
  const jit = input.jitProvisioning ?? (previous ? !!previous.jit_provisioning : false);
  const link = input.autoLinkByEmail ?? (previous ? !!previous.auto_link_by_email : true);
  const wantSigned = input.wantAssertionsSigned ?? (previous ? !!previous.want_assertions_signed : true);
  const enabled = input.enabled ?? (previous ? !!previous.enabled : false);
  if (typeof slug !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug) || (previous && slug !== previous.slug) ||
      typeof name !== 'string' || !name.trim() || name.length > 200 ||
      typeof entityId !== 'string' || !entityId.trim() || entityId.length > 2048 || /[\u0000-\u001f\u007f]/.test(entityId) ||
      typeof ssoUrl !== 'string' || ssoUrl.length > 2048 || typeof cert !== 'string' ||
      !Array.isArray(domains) || domains.length > 50 ||
      typeof jit !== 'boolean' || typeof link !== 'boolean' || typeof wantSigned !== 'boolean' || typeof enabled !== 'boolean') {
    throw new Error('Invalid provider');
  }
  const url = ssoEndpoint(ssoUrl);
  const normalizedDomains = domains.map((domain: unknown) => {
    if (typeof domain !== 'string') throw new Error('Invalid domain');
    const value = domain.trim().toLowerCase();
    if (value.length > 253 || !value.includes('.') || !value.split('.').every(label => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))) {
      throw new Error('Invalid domain');
    }
    return value;
  });
  // Allow other settings to be saved while an expired certificate is being replaced.
  await importSamlServiceProviderTrustedKey(cert, { now: enabled || !previous || cert !== previous.idp_certificate ? new Date() : null });
  return {
    slug, enabled: +enabled,
    fields: [name.trim(), entityId.trim(), url.toString(), cert.trim(), JSON.stringify([...new Set(normalizedDomains)]), +jit, +link, +wantSigned],
  };
}

export const inboundSamlAdminRoutes = new Hono<Bindings>();
inboundSamlAdminRoutes.use(ADMIN, noStore);
inboundSamlAdminRoutes.use(`${ADMIN}/*`, noStore);
inboundSamlAdminRoutes.get(ADMIN, async c => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  return c.json({ providers: (await listProviders(c.env)).map(row => providerView(c.env, row)) });
});
inboundSamlAdminRoutes.get(`${ADMIN}/:slug`, async c => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  const row = await loadProvider(c.env, c.req.param('slug'));
  return row ? c.json({ provider: providerView(c.env, row) }) : c.json({ error: 'Not found' }, 404);
});

async function saveProvider(c: Context<Bindings>, create: boolean) {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  const previous = create ? null : await loadProvider(c.env, c.req.param('slug')!);
  if (!create && !previous) return c.json({ error: 'Not found' }, 404);
  const input: unknown = await c.req.json().catch(() => null);
  if (!input || typeof input !== 'object' || Array.isArray(input)) return c.json({ error: 'Invalid input' }, 400);
  let provider: Awaited<ReturnType<typeof providerInput>>;
  try { provider = await providerInput(input as Record<string, unknown>, previous); }
  catch { return c.json({ error: 'Invalid input' }, 400); }

  return auditStandaloneOperation(c.env, `saml_identity_provider.${create ? 'create' : 'update'}`, c.req.path, async () => {
    const now = new Date().toISOString();
    const { slug, fields, enabled } = provider;
    const response = (error: string, status: number) => ({ response: Response.json({ error }, { status }), actorUserId: admin.userId });
    if (!previous) {
      const result = await c.env.DB.prepare(`INSERT INTO external_saml_identity_providers
        (id, slug, name, idp_entity_id, sso_url, idp_certificate, email_domains, jit_provisioning,
         auto_link_by_email, want_assertions_signed, enabled, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING`)
        .bind(crypto.randomUUID(), slug, ...fields, enabled, admin.userId, now, now).run();
      if (result.meta.changes !== 1) return response('Provider already exists', 409);
    } else {
      const result = await c.env.DB.prepare(`UPDATE external_saml_identity_providers SET name = ?, idp_entity_id = ?,
        sso_url = ?, idp_certificate = ?, email_domains = ?, jit_provisioning = ?, auto_link_by_email = ?,
        want_assertions_signed = ?, enabled = ?, updated_at = ? WHERE id = ? AND updated_at = ? AND enabled = ?`)
        .bind(...fields, enabled, now, previous.id, previous.updated_at, previous.enabled).run();
      if (result.meta.changes !== 1) return response('Provider changed', 409);
    }
    const row = await loadProvider(c.env, slug);
    if (!row) return response('Not found', 404);
    return { response: Response.json({ provider: providerView(c.env, row) }, { status: create ? 201 : 200 }), actorUserId: admin.userId };
  });
}

inboundSamlAdminRoutes.post(ADMIN, c => saveProvider(c, true));
inboundSamlAdminRoutes.put(`${ADMIN}/:slug`, c => saveProvider(c, false));
for (const action of ['enable', 'disable'] as const) {
  inboundSamlAdminRoutes.post(`${ADMIN}/:slug/${action}`, async c => {
    const admin = await requireAdministrator(c);
    if (admin instanceof Response) return admin;
    const row = await loadProvider(c.env, c.req.param('slug'));
    if (!row) return c.json({ error: 'Not found' }, 404);
    if (action === 'enable') {
      try { await importSamlServiceProviderTrustedKey(row.idp_certificate); }
      catch { return c.json({ error: 'Invalid signing certificate' }, 400); }
    }
    return auditStandaloneOperation(c.env, `saml_identity_provider.${action}`, c.req.path, async () => {
      const updated = await c.env.DB.prepare(`UPDATE external_saml_identity_providers SET enabled = ?, updated_at = ?
        WHERE id = ? AND idp_certificate = ? RETURNING *`)
        .bind(action === 'enable' ? 1 : 0, new Date().toISOString(), row.id, row.idp_certificate).first<Provider>();
      return {
        response: updated ? Response.json({ provider: providerView(c.env, updated) })
          : Response.json({ error: 'Provider changed' }, { status: 409 }),
        actorUserId: admin.userId,
      };
    });
  });
}

inboundSamlAdminRoutes.delete(`${ADMIN}/:slug`, async c => {
  const admin = await requireAdministrator(c);
  if (admin instanceof Response) return admin;
  const row = await loadProvider(c.env, c.req.param('slug'));
  if (!row) return c.json({ error: 'Not found' }, 404);
  return auditStandaloneOperation(c.env, 'saml_identity_provider.delete', c.req.path, async () => {
    const result = await c.env.DB.prepare('DELETE FROM external_saml_identity_providers WHERE id = ? AND enabled = 0').bind(row.id).run();
    return {
      response: result.meta.changes > 0 ? Response.json({ deleted: true })
        : Response.json({ error: 'Disable the provider before deleting it' }, { status: 409 }),
      actorUserId: admin.userId,
    };
  });
});

async function noStore(c: Context<Bindings>, next: () => Promise<void>) {
  c.header('Cache-Control', 'no-store');
  await next();
}

function invalid(): never { throw new Error('Invalid SAML response'); }

function base64(bytes: Uint8Array): string {
  let binary = '';
  for (let index = 0; index < bytes.length; index += 8192) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 8192));
  }
  return btoa(binary);
}

function unbase64(value: string) {
  if (value.length % 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) invalid();
  return Uint8Array.from(atob(value), char => char.charCodeAt(0));
}

const base64url = (bytes: Uint8Array) => base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unbase64url = (value: string) => unbase64(value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '='));
const flowKey = (env: Env) => crypto.subtle.importKey('raw', encoder.encode(env.AUTH_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const flowMessage = (payload: string) => encoder.encode(`workpass:saml-fed:cookie:v1:${payload}`);
const requestIdPattern = /^_[a-f0-9]{64}$/;
interface Flow { p: string; id: string; r: string; exp: number; browser?: string }

function flowCookie(env: Env, value: string, age: number) {
  const secure = new URL(env.AUTH_BASE_URL).protocol === 'https:';
  return `${COOKIE}=${value}; Path=${PATH}; HttpOnly; Max-Age=${age}; ${secure ? 'SameSite=None; Secure' : 'SameSite=Lax'}`;
}

async function signFlow(env: Env, flow: Flow) {
  const payload = base64url(encoder.encode(JSON.stringify(flow)));
  const signature = await crypto.subtle.sign('HMAC', await flowKey(env), flowMessage(payload));
  return `${payload}.${base64url(new Uint8Array(signature))}`;
}

async function readFlow(env: Env, slug: string, cookie: string, now: number): Promise<Flow> {
  const cookies = cookie.split(';').map(part => part.trim()).filter(part => part.startsWith(`${COOKIE}=`));
  const value = cookies.length === 1 ? cookies[0]!.slice(COOKIE.length + 1) : '';
  const match = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(value);
  if (!match || value.length > 8192) invalid();
  const payload = match[1]!;
  const signature = match[2]!;
  const bytes = unbase64url(signature);
  if (base64url(bytes) !== signature || !await crypto.subtle.verify('HMAC', await flowKey(env), bytes, flowMessage(payload))) invalid();
  const flow = JSON.parse(decoder.decode(unbase64url(payload))) as Flow;
  if (!flow || flow.p !== slug || typeof flow.id !== 'string' || !requestIdPattern.test(flow.id) ||
      typeof flow.r !== 'string' || typeof flow.exp !== 'number' || !Number.isFinite(flow.exp) || flow.exp <= now ||
      (flow.browser !== undefined && (typeof flow.browser !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(flow.browser)))) invalid();
  return flow;
}

export const inboundSamlProtocolRoutes = new Hono<Bindings>();
inboundSamlProtocolRoutes.use('/api/federation/saml/*', noStore);
inboundSamlProtocolRoutes.use(`${PATH}/*`, noStore);
inboundSamlProtocolRoutes.get('/api/federation/saml/providers', async c =>
  c.json({ providers: (await listProviders(c.env, true)).map(publicProvider) }));
inboundSamlProtocolRoutes.get('/api/federation/saml/lookup', async c => {
  const refused = await lookupRefused(c);
  if (refused) return refused;
  const domain = emailPattern.exec(c.req.query('email')?.trim().toLowerCase() ?? '')?.[1];
  const row = domain && (await listProviders(c.env, true)).find(provider => emailDomains(provider).includes(domain));
  return c.json({ provider: row ? publicProvider(row) : null });
});

inboundSamlProtocolRoutes.get(`${PATH}/:slug/metadata`, async c => {
  const row = await loadProvider(c.env, c.req.param('slug'));
  if (!row) return c.json({ error: 'Not found' }, 404);
  const { spEntityId, spAcsUrl } = endpoints(c.env, row.slug);
  return c.body(`<md:EntityDescriptor xmlns:md="${METADATA}" entityID="${escapeSamlAttribute(spEntityId)}">` +
    `<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="${!!row.want_assertions_signed}" protocolSupportEnumeration="${PROTOCOL}">` +
    `<md:AssertionConsumerService Binding="${POST}" Location="${escapeSamlAttribute(spAcsUrl)}" index="0" isDefault="true"/>` +
    '</md:SPSSODescriptor></md:EntityDescriptor>', 200, { 'Content-Type': 'application/samlmetadata+xml; charset=utf-8' });
});

inboundSamlProtocolRoutes.get(`${PATH}/:slug/start`, async c => {
  const budget = await consumeBudget(c.env, `saml-federation:start:${requestClientIp(c.req.raw)}`, 30, 60_000);
  if (!budget?.allowed) return c.json({ error: 'Too many requests' }, 429);
  const refused = await refusedByNetwork(c, true);
  if (refused) return refused;
  const provider = await loadProvider(c.env, c.req.param('slug'));
  if (!provider?.enabled) return c.json({ error: 'Not found' }, 404);
  try {
    const url = ssoEndpoint(provider.sso_url);
    const now = new Date();
    const id = `_${Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, '0')).join('')}`;
    // The regular browser cookie is SameSite=Lax. Carry the verified id in the
    // short-lived, signed flow cookie so it survives the IdP's cross-site POST.
    const browser = await requestBrowserId(c.env, c.req.raw);
    const flow: Flow = { p: provider.slug, id, r: safePath(c.req.query('redirect')), exp: now.getTime() + FLOW_AGE * 1000, ...(browser ? { browser } : {}) };
    const { spEntityId, spAcsUrl } = endpoints(c.env, provider.slug);
    const xml = `<saml2p:AuthnRequest xmlns:saml2p="${PROTOCOL}" ID="${id}" Version="2.0" IssueInstant="${now.toISOString()}"` +
      ` Destination="${escapeSamlAttribute(url.toString())}" AssertionConsumerServiceURL="${escapeSamlAttribute(spAcsUrl)}" ProtocolBinding="${POST}">` +
      `<saml2:Issuer xmlns:saml2="${ASSERTION}">${escapeSamlText(spEntityId)}</saml2:Issuer></saml2p:AuthnRequest>`;
    const compressed = new Blob([xml]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    for (const key of ['SAMLResponse', 'RelayState', 'SigAlg', 'Signature']) url.searchParams.delete(key);
    url.searchParams.set('SAMLRequest', base64(new Uint8Array(await new Response(compressed).arrayBuffer())));
    const cookie = flowCookie(c.env, await signFlow(c.env, flow), FLOW_AGE);
    await c.env.DB.prepare(`INSERT INTO saml_inbound_authn_requests
      (request_id, provider_slug, redirect_path, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`)
      .bind(id, provider.slug, flow.r, now.toISOString(), new Date(flow.exp).toISOString()).run();
    return new Response(null, { status: 302, headers: { Location: url.toString(), 'Set-Cookie': cookie, 'Cache-Control': 'no-store' } });
  } catch {
    return c.json({ error: 'Provider unavailable' }, 502);
  }
});

interface XmlSource {
  tag: string;
  namespaces: Map<string, string>;
  content: Array<string | SamlElement>;
}

const xmlPrefix = (name: string) => name.includes(':') ? name.slice(0, name.indexOf(':')) : '';
const declaration = (name: string) => name === 'xmlns' || name.startsWith('xmlns:');
const xmlId = /^[A-Za-z_][\w.-]{0,255}$/;
const compareText = (left: string, right: string) => left < right ? -1 : left > right ? 1 : 0;

/** Keep the validated tree as the authority for element and attribute values.
 * The source index only adds qualified names, namespace scope and mixed text
 * order, which the shared SAML parser doesn't retain for canonicalization. */
function parseSignedXml(input: string) {
  const xml = input.replace(/\r\n?/g, '\n');
  const root = parseSamlXml(xml, MAX_XML);
  const document = xml.trim().replace(/^<\?xml[^?]*\?>\s*/, '');
  const source = new Map<SamlElement, XmlSource>();
  const ids = new Set<string>();
  const stack: Array<{ node: SamlElement; next: number }> = [];
  let offset = 0;
  const tokens = /<\/?([A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?)(?:[^"'<>]|"[^"]*"|'[^']*')*>|[^<]+/g;
  for (const match of document.matchAll(tokens)) {
    if (match.index !== offset) invalid();
    const [token, tag] = match;
    offset += token.length;
    const parent = stack.at(-1);
    if (!tag) {
      if (!parent) invalid();
      source.get(parent.node)!.content.push(token);
      continue;
    }
    if (token.startsWith('</')) {
      if (!parent || source.get(parent.node)!.tag !== tag || parent.next !== parent.node.children.length) invalid();
      stack.pop();
      continue;
    }
    const node = parent ? parent.node.children[parent.next++] : root;
    if (!node || node.name !== tag.slice(tag.indexOf(':') + 1) || source.has(node)) invalid();
    const parentSource = parent && source.get(parent.node)!;
    const namespaces = new Map(parentSource ? parentSource.namespaces : [['xml', XML]]);
    for (const [name, raw] of node.attributes) {
      const value = raw.replace(/[\t\n]/g, ' ');
      node.attributes.set(name, value);
      if (declaration(name)) {
        if ((value && !/^[a-z][a-z\d+.-]*:[^\s]*$/i.test(value)) || value === XML || value === 'http://www.w3.org/2000/xmlns/') invalid();
        namespaces.set(name === 'xmlns' ? '' : name.slice(6), value);
      }
    }
    if ((namespaces.get(xmlPrefix(tag)) ?? '') !== node.namespace) invalid();
    const qualifiedAttributes = new Set<string>();
    for (const [name, value] of node.attributes) {
      if (declaration(name)) continue;
      const prefix = xmlPrefix(name);
      const local = name.slice(name.indexOf(':') + 1);
      const qualified = `${prefix ? namespaces.get(prefix) : ''}\0${local}`;
      if (qualifiedAttributes.has(qualified)) invalid();
      qualifiedAttributes.add(qualified);
      if (local.toLowerCase() === 'id') {
        if (ids.has(value)) invalid();
        ids.add(value);
      }
    }
    source.set(node, { tag, namespaces, content: [] });
    parentSource?.content.push(node);
    if (!token.endsWith('/>')) stack.push({ node, next: 0 });
  }
  if (offset !== document.length || stack.length || !source.has(root)) invalid();
  return { root, source };
}

/** Exclusive XML Canonicalization 1.0 without comments for the restricted XML
 * accepted above. The enveloped transform skips just the verifying signature. */
function canonicalize(source: Map<SamlElement, XmlSource>, root: SamlElement, inclusive: string[], omit?: SamlElement) {
  const parts: string[] = [];
  let length = 0;
  function append(value: string) {
    length += value.length;
    if (length > MAX_XML * 8) invalid();
    parts.push(value);
  }
  function render(node: SamlElement, rendered: Map<string, string>) {
    if (node === omit) return;
    const { tag, namespaces, content } = source.get(node)!;
    const attributes = [...node.attributes].filter(([name]) => !declaration(name)).map(([name, value]) => {
      const prefix = xmlPrefix(name);
      return { name, value, prefix, namespace: prefix ? namespaces.get(prefix)! : '', local: name.slice(name.indexOf(':') + 1) };
    });
    const visible = new Set([xmlPrefix(tag), ...inclusive]);
    for (const { prefix } of attributes) if (prefix) visible.add(prefix);
    const next = new Map(rendered);
    append(`<${tag}`);
    for (const prefix of [...visible].sort(compareText)) {
      if (prefix === 'xml') continue;
      const value = namespaces.get(prefix) ?? (prefix ? undefined : '');
      if (value === undefined || value === (rendered.get(prefix) ?? '')) continue;
      append(` ${prefix ? `xmlns:${prefix}` : 'xmlns'}="${escapeSamlAttribute(value)}"`);
      next.set(prefix, value);
    }
    for (const { name, value } of attributes.sort((a, b) => compareText(a.namespace, b.namespace) || compareText(a.local, b.local))) {
      append(` ${name}="${escapeSamlAttribute(value)}"`);
    }
    append('>');
    for (const item of content) {
      // The shared XML parser admits only the five predefined entities.
      if (typeof item === 'string') append(item.replace(/&quot;|&apos;|>/g, entity => entity === '>' ? '&gt;' : entity === '&quot;' ? '"' : "'"));
      else render(item, next);
    }
    append(`</${tag}>`);
  }
  render(root, new Map());
  return encoder.encode(parts.join(''));
}

function children(node: SamlElement, namespace: string, name: string) {
  return node.children.filter(child => child.namespace === namespace && child.name === name);
}

function child(node: SamlElement, namespace: string, name: string): SamlElement {
  const found = children(node, namespace, name);
  return found.length === 1 ? found[0]! : invalid();
}

function text(node: SamlElement) {
  if (node.children.length) invalid();
  return node.text;
}

function algorithm(node: SamlElement, uri: string) {
  if (node.attributes.get('Algorithm') !== uri || node.text) invalid();
}

function inclusivePrefixes(node: SamlElement) {
  algorithm(node, EXCLUSIVE);
  if (!node.children.length) return [];
  const prefixes = child(node, EXCLUSIVE, 'InclusiveNamespaces');
  if (node.children.length !== 1 || prefixes.children.length || prefixes.text) invalid();
  const list = prefixes.attributes.get('PrefixList')?.trim().split(/\s+/).filter(Boolean) ?? invalid();
  if (list.length > 128 || list.some(prefix => prefix !== '#default' && !/^[A-Za-z_][\w.-]*$/.test(prefix))) invalid();
  return list.map(prefix => prefix === '#default' ? '' : prefix);
}

async function verifySignature(target: SamlElement, signature: SamlElement, source: Map<SamlElement, XmlSource>, key: CryptoKey) {
  const info = child(signature, DS, 'SignedInfo');
  const method = child(info, DS, 'SignatureMethod');
  algorithm(method, RSA_SHA256);
  const reference = child(info, DS, 'Reference');
  if (info.children.length !== 3 || method.children.length || reference.attributes.get('URI') !== `#${target.attributes.get('ID')}`) invalid();

  const transforms = child(reference, DS, 'Transforms');
  const [enveloped, exclusive] = children(transforms, DS, 'Transform');
  const digestMethod = child(reference, DS, 'DigestMethod');
  algorithm(digestMethod, SHA256);
  if (reference.children.length !== 3 || transforms.children.length !== 2 || !enveloped || !exclusive ||
      enveloped.children.length || digestMethod.children.length) invalid();
  algorithm(enveloped, ENVELOPED);

  const canonicalInfo = canonicalize(source, info, inclusivePrefixes(child(info, DS, 'CanonicalizationMethod')));
  const signed = unbase64(text(child(signature, DS, 'SignatureValue')).replace(/[\t\n ]/g, ''));
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signed, canonicalInfo)) invalid();
  const signedTarget = canonicalize(source, target, inclusivePrefixes(exclusive), signature);
  const digest = await crypto.subtle.digest('SHA-256', signedTarget);
  if (base64(new Uint8Array(digest)) !== text(child(reference, DS, 'DigestValue')).replace(/[\t\n ]/g, '')) invalid();
}

function samlTime(raw: string | undefined) {
  if (!raw || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(raw)) return NaN;
  const value = Date.parse(raw);
  return Number.isFinite(value) && new Date(value).toISOString().slice(0, 19) === raw.slice(0, 19) ? value : NaN;
}

function withinWindow(node: SamlElement, now: number) {
  const from = node.attributes.get('NotBefore');
  const start = from === undefined ? -Infinity : samlTime(from);
  const end = samlTime(node.attributes.get('NotOnOrAfter'));
  return start < end && start <= now + SKEW && end > now - SKEW;
}

const emailAttributes = new Set(['email', 'emailaddress', 'mail', 'urn:oid:0.9.2342.19200300.100.1.3', 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress']);

async function verifiedIdentity(env: Env, provider: Provider, xml: string, flow: Flow, now: number) {
  const { root, source } = parseSignedXml(xml);
  const { spAcsUrl, spEntityId } = endpoints(env, provider.slug);
  if (root.namespace !== PROTOCOL || root.name !== 'Response' || root.attributes.get('Version') !== '2.0' ||
      root.attributes.get('InResponseTo') !== flow.id || root.attributes.get('Destination') !== spAcsUrl ||
      text(child(root, ASSERTION, 'Issuer')) !== provider.idp_entity_id ||
      child(child(root, PROTOCOL, 'Status'), PROTOCOL, 'StatusCode').attributes.get('Value') !== SUCCESS) invalid();
  const assertion = child(root, ASSERTION, 'Assertion');
  if (assertion.attributes.get('Version') !== '2.0' || text(child(assertion, ASSERTION, 'Issuer')) !== provider.idp_entity_id ||
      !xmlId.test(root.attributes.get('ID') ?? '') || !xmlId.test(assertion.attributes.get('ID') ?? '')) invalid();

  const responseSignatures = children(root, DS, 'Signature');
  const assertionSignatures = children(assertion, DS, 'Signature');
  if (responseSignatures.length > 1 || assertionSignatures.length > 1 ||
      (!assertionSignatures.length && (provider.want_assertions_signed || !responseSignatures.length))) invalid();
  for (const node of source.keys()) {
    if (node.namespace === ASSERTION && (node.name === 'EncryptedAssertion' || (node.name === 'Assertion' && node !== assertion))) invalid();
    if (node.namespace === DS && node.name === 'Signature' && node !== responseSignatures[0] && node !== assertionSignatures[0]) invalid();
  }
  const key = await importSamlServiceProviderTrustedKey(provider.idp_certificate, { now: new Date(now) });
  if (responseSignatures[0]) await verifySignature(root, responseSignatures[0], source, key);
  if (assertionSignatures[0]) await verifySignature(assertion, assertionSignatures[0], source, key);

  const conditions = child(assertion, ASSERTION, 'Conditions');
  const audiences = children(conditions, ASSERTION, 'AudienceRestriction');
  if (!withinWindow(conditions, now) || !audiences.length ||
      conditions.children.some(node => node.namespace !== ASSERTION || !['AudienceRestriction', 'OneTimeUse'].includes(node.name)) ||
      !audiences.every(restriction => children(restriction, ASSERTION, 'Audience').some(audience => text(audience) === spEntityId))) invalid();

  const subject = child(assertion, ASSERTION, 'Subject');
  const name = child(subject, ASSERTION, 'NameID');
  const nameId = text(name);
  if (!nameId || nameId.length > 2048) invalid();
  const confirmed = children(subject, ASSERTION, 'SubjectConfirmation').some(confirmation => {
    if (confirmation.attributes.get('Method') !== BEARER) return false;
    const data = child(confirmation, ASSERTION, 'SubjectConfirmationData');
    return data.attributes.get('Recipient') === spAcsUrl && data.attributes.get('InResponseTo') === flow.id && withinWindow(data, now);
  });
  if (!confirmed) invalid();

  const emails = new Set<string>();
  for (const statement of children(assertion, ASSERTION, 'AttributeStatement')) {
    for (const attribute of children(statement, ASSERTION, 'Attribute')) {
      if (!emailAttributes.has(attribute.attributes.get('Name')?.toLowerCase() ?? '')) continue;
      emails.add(text(child(attribute, ASSERTION, 'AttributeValue')).toLowerCase());
    }
  }
  if (emails.size > 1) invalid();
  const format = name.attributes.get('Format');
  const email = [...emails][0] ?? ((!format || format === EMAIL_NAME_ID) ? nameId.toLowerCase() : '');
  if (email.length > 320 || !emailPattern.test(email)) invalid();
  return { nameId, email };
}

async function readSamlForm(request: Request) {
  if (request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/x-www-form-urlencoded' ||
      Number(request.headers.get('content-length')) > MAX_FORM || !request.body) invalid();
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_FORM) {
        await reader.cancel();
        invalid();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const body = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  const form = new URLSearchParams(decoder.decode(body));
  const responses = form.getAll('SAMLResponse');
  const encoded = responses.length === 1 ? responses[0]!.replace(/[\r\n\t ]/g, '') : '';
  if (encoded.length > 4 * Math.ceil(MAX_XML / 3)) invalid();
  const bytes = unbase64(encoded);
  if (bytes.length > MAX_XML) invalid();
  return decoder.decode(bytes);
}

async function linkIdentity(env: Env, provider: Provider, identity: { nameId: string; email: string }, now: string) {
  const lookup = () => env.DB.prepare('SELECT user_id FROM federated_saml_identities WHERE provider_id = ? AND name_id = ?')
    .bind(provider.id, identity.nameId).first<{ user_id: string }>();
  const linked = await lookup();
  if (linked) return linked.user_id;

  const existing = await env.DB.prepare('SELECT id, role, banned FROM "user" WHERE lower(email) = ? LIMIT 1')
    .bind(identity.email).first<{ id: string; role: string | null; banned: number | null }>();
  if (existing && (!provider.auto_link_by_email || Number(existing.banned ?? 0) !== 0 ||
      hasPrivilegedMfaRole(existing.role?.toLowerCase()))) return null;
  if (!existing && !provider.jit_provisioning) return null;

  const userId = existing?.id ?? crypto.randomUUID();
  const statements = [];
  if (!existing) {
    statements.push(env.DB.prepare(`INSERT INTO "user" (id, name, email, "emailVerified", role, banned, "createdAt", "updatedAt")
      VALUES (?, ?, ?, 1, 'user', 0, ?, ?)`)
      .bind(userId, identity.email.slice(0, 200), identity.email, now, now));
  }
  // An administrator promotion racing an email-based link must also fail closed.
  statements.push(env.DB.prepare(`INSERT INTO federated_saml_identities (id, provider_id, name_id, user_id, email, created_at, last_used_at)
    SELECT ?, ?, ?, id, ?, ?, ? FROM "user" WHERE id = ? AND COALESCE(banned, 0) = 0 AND role IS ? AND lower(email) = ?`)
    .bind(crypto.randomUUID(), provider.id, identity.nameId, identity.email, now, now, userId, existing ? existing.role : 'user', identity.email));
  try {
    const results = await env.DB.batch(statements);
    return results.at(-1)?.meta.changes === 1 ? userId : null;
  } catch (error) {
    // Another request may finish linking the same subject first. D1 rolls back
    // the batch, including any new user from the losing request.
    const concurrent = await lookup();
    if (concurrent) return concurrent.user_id;
    throw error;
  }
}

inboundSamlProtocolRoutes.post(`${PATH}/:slug/acs`, async c => {
  const headers = new Headers({ 'Cache-Control': 'no-store', 'Set-Cookie': flowCookie(c.env, '', 0) });
  const fail = (status: number) => new Response('Authentication failed', { status, headers });
  try {
    const refused = await refusedByNetwork(c, false, headers);
    if (refused) return refused;
    const slug = c.req.param('slug');
    const flow = await readFlow(c.env, slug, c.req.header('cookie') ?? '', Date.now());
    const provider = await loadProvider(c.env, slug);
    if (!provider?.enabled) return fail(404);
    const xml = await readSamlForm(c.req.raw);
    const identity = await verifiedIdentity(c.env, provider, xml, flow, Date.now());
    const domain = emailPattern.exec(identity.email)![1]!;
    const domains = emailDomains(provider);
    if (domains.length && !domains.includes(domain)) return fail(403);

    const consumedAt = new Date().toISOString();
    const spent = await c.env.DB.prepare(`UPDATE saml_inbound_authn_requests SET consumed_at = ?
      WHERE request_id = ? AND provider_slug = ? AND redirect_path = ? AND consumed_at IS NULL AND expires_at > ?
        AND EXISTS (SELECT 1 FROM external_saml_identity_providers WHERE id = ? AND enabled = 1 AND updated_at = ?)`)
      .bind(consumedAt, flow.id, slug, flow.r, consumedAt, provider.id, provider.updated_at).run();
    if (spent.meta.changes !== 1) return fail(400);

    const userId = await linkIdentity(c.env, provider, identity, consumedAt);
    if (!userId) {
      headers.set('Location', '/login?error=denied');
      return new Response(null, { status: 302, headers });
    }
    return await finishFederatedLogin(c, userId, flow.r, headers, () =>
      c.env.DB.prepare('UPDATE federated_saml_identities SET last_used_at = ? WHERE provider_id = ? AND name_id = ?')
        .bind(new Date().toISOString(), provider.id, identity.nameId).run(), flow.browser);
  } catch {
    return fail(400);
  }
});
