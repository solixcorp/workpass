import type { Env } from "../env";

export interface OidcSecurityProfile {
  client_id: string;
  require_par: number;
  mtls_auth_method: "none" | "tls_client_auth" | "self_signed_tls_client_auth";
  mtls_subject_dn: string | null;
  mtls_cert_thumbprint_s256: string | null;
  certificate_bound_access_tokens: number;
  id_token_encrypted_response_alg: "RSA-OAEP-256" | null;
  id_token_encrypted_response_enc: "A256GCM" | null;
  id_token_encryption_jwk: string | null;
  updated_at: string;
}

export function loadOidcSecurityProfile(env: Env, clientId: string): Promise<OidcSecurityProfile | null> {
  return env.DB.prepare("SELECT * FROM oauth_client_security_profiles WHERE client_id = ?")
    .bind(clientId).first<OidcSecurityProfile>();
}

export async function ensureAdvancedOidcSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS oauth_par_requests (
      request_uri TEXT PRIMARY KEY, client_id TEXT NOT NULL, params_json TEXT NOT NULL,
      cert_thumbprint TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS oauth_client_security_profiles (
      client_id TEXT PRIMARY KEY, require_par INTEGER NOT NULL DEFAULT 0 CHECK (require_par IN (0, 1)),
      mtls_auth_method TEXT NOT NULL DEFAULT 'none'
        CHECK (mtls_auth_method IN ('none','tls_client_auth','self_signed_tls_client_auth')),
      mtls_subject_dn TEXT, mtls_cert_thumbprint_s256 TEXT,
      certificate_bound_access_tokens INTEGER NOT NULL DEFAULT 0 CHECK (certificate_bound_access_tokens IN (0, 1)),
      id_token_encrypted_response_alg TEXT CHECK (id_token_encrypted_response_alg IN ('RSA-OAEP-256')),
      id_token_encrypted_response_enc TEXT CHECK (id_token_encrypted_response_enc IN ('A256GCM')),
      id_token_encryption_jwk TEXT, updated_at TEXT NOT NULL
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS oauth_token_cert_bindings (
      token_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, x5t_s256 TEXT NOT NULL, expires_at TEXT NOT NULL
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS oauth_par_requests_expiry_idx ON oauth_par_requests (expires_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS oauth_token_cert_bindings_expiry_idx ON oauth_token_cert_bindings (expires_at)"),
  ]);
}

export async function cleanupAdvancedOidcState(env: Env, now = new Date()): Promise<void> {
  const cutoff = now.toISOString();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM oauth_par_requests WHERE expires_at <= ?").bind(cutoff),
    env.DB.prepare("DELETE FROM oauth_token_cert_bindings WHERE expires_at <= ?").bind(cutoff),
  ]);
}
