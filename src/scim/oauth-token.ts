import type { Env } from '../env';
import { sealString, unsealString } from '../crypto/sealed';
import { validScimTargetUrl } from './client';

export interface ProvisioningCredentialTarget {
  base_url: string; sealed_token: string; auth_mode?: string;
  oauth_token_url?: string | null; oauth_client_id?: string | null; oauth_sealed_secret?: string | null;
  oauth_scope?: string | null; oauth_cached_token_sealed?: string | null; oauth_token_expires_at?: string | null;
}
export const oauthAad = (slug: string, baseUrl: string, tokenUrl: string) => `provisioning-oauth:${slug}:${new URL(baseUrl).origin}:${new URL(tokenUrl).origin}`;
export async function ensureScimOauthSchema(env: Env): Promise<void> {
  const columns = ["auth_mode TEXT NOT NULL DEFAULT 'bearer' CHECK (auth_mode IN ('bearer','oauth2'))", 'oauth_token_url TEXT', 'oauth_client_id TEXT', 'oauth_sealed_secret TEXT', 'oauth_scope TEXT', 'oauth_cached_token_sealed TEXT', 'oauth_token_expires_at TEXT'];
  const existing = await env.DB.prepare('PRAGMA table_info(app_provisioning_targets)').all<{ name: string }>();
  for (const column of columns) {
    if (existing.results.some((entry) => entry.name === column.split(' ')[0])) continue;
    try { await env.DB.prepare(`ALTER TABLE app_provisioning_targets ADD COLUMN ${column}`).run(); }
    catch (error) {
      const current = await env.DB.prepare('PRAGMA table_info(app_provisioning_targets)').all<{ name: string }>();
      if (!current.results.some((entry) => entry.name === column.split(' ')[0])) throw error;
    }
  }
}
export async function resolveProvisioningBearerToken(env: Env, slug: string, target: ProvisioningCredentialTarget, allowLoopbackHttp = false): Promise<string> {
  if (target.auth_mode !== 'oauth2') {
    try { return await unsealString(env, target.sealed_token, `provisioning:${slug}:${new URL(target.base_url).origin}`); }
    catch { return unsealString(env, target.sealed_token, `provisioning:${slug}`); }
  }
  const { oauth_token_url: url, oauth_client_id: clientId, oauth_sealed_secret: secret } = target;
  if (!url || !clientId || !secret || !validScimTargetUrl(url, allowLoopbackHttp) || !validScimTargetUrl(target.base_url, allowLoopbackHttp)) throw new Error('Invalid OAuth configuration');
  const aad = oauthAad(slug, target.base_url, url);
  // Open the secret even on cache hits so a modified destination fails closed.
  const clientSecret = await unsealString(env, secret, aad);
  if (target.oauth_cached_token_sealed && target.oauth_token_expires_at && Date.parse(target.oauth_token_expires_at) > Date.now() + 30_000) {
    try { return await unsealString(env, target.oauth_cached_token_sealed, `${aad}:token`); } catch { /* refresh */ }
  }
  const form = new URLSearchParams({ grant_type: 'client_credentials' });
  if (target.oauth_scope) form.set('scope', target.oauth_scope);
  const basic = btoa(`${encodeURIComponent(clientId).replace(/%20/g, '+')}:${encodeURIComponent(clientSecret).replace(/%20/g, '+')}`);
  const response = await fetch(url, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: form.toString() });
  if (!response.ok) throw new Error('OAuth token request failed');
  const data = await response.json() as { access_token?: unknown; expires_in?: unknown; token_type?: unknown };
  if (typeof data.access_token !== 'string' || !data.access_token || /[\u0000-\u0020\u007f]/.test(data.access_token) || (data.token_type !== undefined && (typeof data.token_type !== 'string' || data.token_type.toLowerCase() !== 'bearer'))) throw new Error('Invalid OAuth token response');
  const ttl = typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) ? Math.max(0, Math.min(data.expires_in, 3600)) : 0;
  const sealed = await sealString(env, data.access_token, `${aad}:token`);
  await env.DB.prepare(`UPDATE app_provisioning_targets SET oauth_cached_token_sealed = ?, oauth_token_expires_at = ? WHERE slug = ? AND auth_mode = 'oauth2' AND base_url = ? AND oauth_token_url = ? AND oauth_client_id = ? AND oauth_sealed_secret = ? AND oauth_scope IS ?`).bind(sealed, new Date(Date.now() + ttl * 1000).toISOString(), slug, target.base_url, url, clientId, secret, target.oauth_scope ?? null).run();
  return data.access_token;
}
