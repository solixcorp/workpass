import type { Env } from "../env";
import { assertOutboundHttpsUrl } from "../delivery/outbound";
import { unsealString } from "../crypto/sealed";

export interface ProviderRow {
  id: string; slug: string; name: string; kind: string; issuer: string; client_id: string;
  sealed_client_secret: string; scopes: string; email_domains: string; jit_provisioning: number;
  auto_link_by_email: number; enabled: number; created_by: string; created_at: string; updated_at: string;
}
export const loadProvider = (env: Env, slug: string) => env.DB.prepare('SELECT * FROM external_identity_providers WHERE slug = ?').bind(slug).first<ProviderRow>();
export async function listProviders(env: Env): Promise<ProviderRow[]> {
  return (await env.DB.prepare('SELECT * FROM external_identity_providers ORDER BY created_at, slug').all<ProviderRow>()).results;
}
export const secretAad = (slug: string, issuer: string) => `idp:${slug}:${new URL(issuer).origin}`;
export const openSecret = (env: Env, provider: ProviderRow) => unsealString(env, provider.sealed_client_secret, secretAad(provider.slug, provider.issuer));
export const callbackUrl = (env: Env, slug: string) => `${new URL(env.AUTH_BASE_URL).origin}/auth/federation/${encodeURIComponent(slug)}/callback`;
export function providerView(env: Env, p: ProviderRow) {
  return { id: p.id, slug: p.slug, name: p.name, kind: p.kind, issuer: p.issuer, clientId: p.client_id,
    hasClientSecret: !!p.sealed_client_secret, scopes: JSON.parse(p.scopes) as string[], emailDomains: JSON.parse(p.email_domains) as string[],
    jitProvisioning: !!p.jit_provisioning, autoLinkByEmail: !!p.auto_link_by_email, enabled: !!p.enabled,
    callbackUrl: callbackUrl(env, p.slug), createdBy: p.created_by, createdAt: p.created_at, updatedAt: p.updated_at };
}
export function publicProvider(p: ProviderRow) { return { slug: p.slug, name: p.name, kind: p.kind, loginUrl: `/auth/federation/${encodeURIComponent(p.slug)}/start` }; }
export function normalizeProvider(input: Record<string, unknown>, previous?: ProviderRow) {
  const slug = input.slug ?? previous?.slug;
  const name = input.name ?? previous?.name;
  const kind = input.kind ?? previous?.kind;
  const rawIssuer = input.issuer ?? previous?.issuer;
  const clientId = input.clientId ?? previous?.client_id;
  const scopes = input.scopes ?? (previous ? JSON.parse(previous.scopes) : ["openid", "profile", "email"]);
  const domains = input.emailDomains ?? (previous ? JSON.parse(previous.email_domains) : []);
  const jit = input.jitProvisioning ?? (previous ? !!previous.jit_provisioning : false);
  const link = input.autoLinkByEmail ?? (previous ? !!previous.auto_link_by_email : true);
  const enabled = input.enabled ?? (previous ? !!previous.enabled : false);
  if (typeof slug !== 'string' || !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(slug) || (previous && slug !== previous.slug) ||
    typeof name !== 'string' || !name.trim() || name.length > 200 || !['google','microsoft','okta','oidc'].includes(kind as string) ||
    typeof rawIssuer !== 'string' || rawIssuer.length > 2048 || typeof clientId !== 'string' || !clientId.trim() || clientId.length > 1024 ||
    !Array.isArray(scopes) || scopes.length > 50 || scopes.some(s => typeof s !== 'string' || !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(s)) ||
    !Array.isArray(domains) || domains.length > 50 || typeof jit !== 'boolean' || typeof link !== 'boolean' || typeof enabled !== 'boolean') throw new Error('Invalid input');
  const url = assertOutboundHttpsUrl(rawIssuer, 'The issuer URL');
  if (url.username || url.password || url.search || url.hash) throw new Error('Invalid issuer');
  const issuer = url.toString().replace(/\/+$/, '');
  const emailDomains = domains.map((domain: unknown) => {
    if (typeof domain !== 'string') throw new Error('Invalid domain');
    const d = domain.trim().toLowerCase();
    if (d.length > 253 || !d.includes('.') || !d.split('.').every(label => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))) throw new Error('Invalid domain');
    return d;
  });
  return { slug, name: name.trim(), kind: kind as string, issuer, clientId: clientId.trim(), scopes: [...new Set([...scopes, 'openid', 'email'])] as string[], emailDomains: [...new Set(emailDomains)], jit, link, enabled };
}
