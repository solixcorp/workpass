/**
 * Direct oauthClient row access for the grant routers (device authorization,
 * CIBA backchannel). The provider's own endpoints own the oauthClient table;
 * these reads mirror its storage conventions: array columns are JSON strings,
 * client secrets are stored hashed (SHA-256, base64url, no padding — the
 * provider's defaultHasher), and rows carry their registration state.
 */

import type { Env } from "../env";
import { constantTimeTokenMatches } from "../security/tokens";

export interface RegisteredClient {
  clientId: string;
  name: string;
  disabled: boolean;
  scopes: string[] | null;
  grantTypes: string[] | null;
  tokenEndpointAuthMethod: string | null;
  clientSecretHash: string | null;
}

export function clientAllowsGrant(grantTypes: string[] | null, grantType: string): boolean {
  const allowed = grantTypes && grantTypes.length > 0 ? grantTypes : ["authorization_code"];
  return allowed.includes(grantType);
}

function parseArray(value: unknown): string[] | null {
  if (typeof value !== "string" || value.length === 0) return null;
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed) && parsed.every((entry) => typeof entry === "string")
      ? (parsed as string[])
      : null;
  } catch {
    return null;
  }
}

export async function loadRegisteredClient(env: Env, clientId: string): Promise<RegisteredClient | null> {
  const raw = await env.DB.prepare(
    `SELECT clientId, name, disabled, scopes, grantTypes, tokenEndpointAuthMethod, clientSecret
     FROM oauthClient WHERE clientId = ? LIMIT 1`,
  ).bind(clientId).first<{
    clientId: string;
    name: string | null;
    disabled: number | null;
    scopes: unknown;
    grantTypes: unknown;
    tokenEndpointAuthMethod: string | null;
    clientSecret: string | null;
  }>();
  if (!raw) return null;
  return {
    clientId: raw.clientId,
    name: raw.name ?? raw.clientId,
    disabled: raw.disabled === 1,
    scopes: parseArray(raw.scopes),
    grantTypes: parseArray(raw.grantTypes),
    tokenEndpointAuthMethod: raw.tokenEndpointAuthMethod,
    clientSecretHash: raw.clientSecret,
  };
}

/**
 * Server-side client-secret verification over the provider's stored hash
 * (SHA-256 → base64url unpadded). Only meaningful for hashed-secret storage —
 * the deployment default (storeClientSecret defaults to "hashed" while the JWT
 * plugin is enabled).
 */
export async function matchesStoredClientSecret(presented: string, stored: string | null): Promise<boolean> {
  if (!stored) return false;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(presented));
  const encoded = btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  return constantTimeTokenMatches(encoded, stored);
}

export interface ClientCredentials {
  clientId: string;
  secret: string | undefined;
  /** Which channel the credentials arrived on. */
  method: "client_secret_basic" | "client_secret_post";
}

/**
 * client_secret_basic / client_secret_post extraction. A Basic header that
 * does not decode yields no client (the caller answers invalid_client), never
 * an exception.
 */
export function readClientCredentials(authorization: string | undefined, form: Record<string, unknown>): ClientCredentials {
  const header = authorization ?? "";
  if (header.startsWith("Basic ")) {
    try {
      const decoded = atob(header.slice(6).trim());
      const separator = decoded.indexOf(":");
      if (separator > 0) {
        return {
          clientId: decodeURIComponent(decoded.slice(0, separator).replaceAll("%20", " ")),
          secret: decodeURIComponent(decoded.slice(separator + 1).replaceAll("%20", " ")),
          method: "client_secret_basic",
        };
      }
    } catch {
      // Not base64, or not percent-encoding: no credentials.
    }
    return { clientId: "", secret: undefined, method: "client_secret_basic" };
  }
  if (typeof form.client_id === "string") {
    return {
      clientId: form.client_id,
      secret: typeof form.client_secret === "string" ? form.client_secret : undefined,
      method: form.client_secret !== undefined ? "client_secret_post" : "client_secret_basic",
    };
  }
  return { clientId: "", secret: undefined, method: "client_secret_post" };
}

/**
 * The token endpoint's secret check for one registered client: the channel
 * must match the registered method (absent means client_secret_basic, as the
 * provider reads it) and the secret its stored digest. Assertion methods are
 * not honored outside the token endpoint.
 */
export async function authenticateClientSecret(client: RegisteredClient, credentials: ClientCredentials): Promise<boolean> {
  const registered = client.tokenEndpointAuthMethod ?? "client_secret_basic";
  if (registered !== "client_secret_basic" && registered !== "client_secret_post") return false;
  if (!client.clientSecretHash || !credentials.secret || credentials.clientId !== client.clientId) return false;
  const matches = await matchesStoredClientSecret(credentials.secret, client.clientSecretHash);
  return matches && credentials.method === registered;
}
