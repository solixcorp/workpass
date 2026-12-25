import type { Env } from "../env";

export const OPENING_TTL_MS = 5 * 60_000;
export const OPENING_HEADER = "X-WorkPass-App-Opening";
export const openingId = /^[0-9a-f-]{36}$/;

export async function ensureAppOpeningSchema(env: Env): Promise<void> {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_openings (
    id TEXT PRIMARY KEY NOT NULL,
    session_token TEXT NOT NULL,
    user_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    destination TEXT NOT NULL,
    method TEXT NOT NULL,
    content_type TEXT,
    body TEXT,
    body_sealed INTEGER NOT NULL DEFAULT 0,
    delivery TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    reasons TEXT NOT NULL DEFAULT '[]',
    offered_methods TEXT NOT NULL DEFAULT '',
    verified_method TEXT,
    factor_use TEXT,
    factor_use_until INTEGER,
    expires_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS app_openings_expiry_idx ON app_openings (expires_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS app_openings_session_idx ON app_openings (session_token, expires_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS app_openings_signin_expiry_idx ON app_openings (expires_at) WHERE state = 'signin'").run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_opening_totp_uses (
    digest TEXT PRIMARY KEY NOT NULL,
    expires_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS app_opening_totp_uses_expiry_idx ON app_opening_totp_uses (expires_at)").run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS app_opening_passkeys (
    opening_id TEXT PRIMARY KEY NOT NULL REFERENCES app_openings (id) ON DELETE CASCADE,
    challenge TEXT NOT NULL
  )`).run();
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS session_mfa_method_proofs (
    session_token TEXT NOT NULL,
    user_id TEXT NOT NULL,
    method TEXT NOT NULL,
    verified_at INTEGER NOT NULL,
    PRIMARY KEY (session_token, method)
  )`).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS session_mfa_method_proofs_expiry_idx ON session_mfa_method_proofs (verified_at)").run();
}

export async function cleanupAppOpenings(env: Env, now: number): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM app_openings WHERE expires_at <= ? AND (factor_use_until IS NULL OR factor_use_until <= ?)").bind(now, now),
    env.DB.prepare("UPDATE app_openings SET factor_use = NULL, factor_use_until = NULL WHERE factor_use_until <= ?").bind(now),
    env.DB.prepare("DELETE FROM session_mfa_method_proofs WHERE verified_at <= ?").bind(now - 86_400_000),
    env.DB.prepare("DELETE FROM app_opening_totp_uses WHERE expires_at <= ?").bind(now),
  ]);
}

export function writeMfaMethodProof(env: Env, token: string, userId: string, method: string, now: number): D1PreparedStatement {
  return env.DB.prepare(`INSERT INTO session_mfa_method_proofs (session_token, user_id, method, verified_at)
    VALUES (?, ?, ?, ?) ON CONFLICT(session_token, method) DO UPDATE SET
    user_id = excluded.user_id, verified_at = max(session_mfa_method_proofs.verified_at, excluded.verified_at)`)
    .bind(token, userId, method, now);
}

async function totpUseDigest(env: Env, userId: string, code: string, purpose = "app-opening-totp"): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, encoder.encode(JSON.stringify([purpose, userId, code])));
  return btoa(String.fromCharCode(...new Uint8Array(mac)));
}

function writeTotpUse(env: Env, digest: string, now: number): D1PreparedStatement {
  return env.DB.prepare(`INSERT INTO app_opening_totp_uses (digest, expires_at) VALUES (?, ?)
    ON CONFLICT(digest) DO UPDATE SET expires_at = max(expires_at, excluded.expires_at)`).bind(digest, now + 90_000);
}

export async function recordAcceptedTotp(env: Env, userId: string, code: string): Promise<void> {
  const digest = await totpUseDigest(env, userId, code);
  await writeTotpUse(env, digest, Date.now()).run();
}

/** The name one authenticator code of one account is kept under once it opened a sign-in; apart from the uses above. */
export const totpOnceKey = (env: Env, userId: string, code: string): Promise<string> => totpUseDigest(env, userId, code, "totp-once");

/** Whether that code already opened a sign-in in the 90 seconds it can count. */
export async function totpSpent(env: Env, key: string): Promise<boolean> {
  return await env.DB.prepare("SELECT 1 AS spent FROM app_opening_totp_uses WHERE digest = ? AND expires_at > ?").bind(key, Date.now()).first() !== null;
}

/**
 * Spends an authenticator code, so one code opens one sign-in (RFC 6238, 5.2), also when two arrive
 * together. False when it was spent before. Whoever spends it before knowing that it counts gives it
 * back with `releaseTotp` when it did not.
 */
export async function spendTotp(env: Env, key: string): Promise<boolean> {
  const now = Date.now();
  const taken = await env.DB.prepare(`INSERT INTO app_opening_totp_uses (digest, expires_at) VALUES (?, ?)
    ON CONFLICT(digest) DO UPDATE SET expires_at = excluded.expires_at WHERE app_opening_totp_uses.expires_at <= ?`)
    .bind(key, now + 90_000, now).run();
  return taken.meta.changes === 1;
}

export async function releaseTotp(env: Env, key: string): Promise<void> {
  await env.DB.prepare("DELETE FROM app_opening_totp_uses WHERE digest = ?").bind(key).run();
}

/** Called only by successful factor verifiers, with the opening selected before verification. */
export async function recordOpeningFactor(
  env: Env, request: Request, token: string, userId: string, method: string,
  options: { previousToken?: string; code?: string } = {},
): Promise<boolean> {
  const id = request.headers.get(OPENING_HEADER);
  const code = method === "totp" ? options.code : undefined;
  if (method === "totp" && !code) return false;
  if (id === null || !openingId.test(id) || request.headers.get("origin") !== new URL(env.AUTH_BASE_URL).origin) {
    if (code) await recordAcceptedTotp(env, userId, code);
    return id === null;
  }
  const now = Date.now();
  const digest = code ? await totpUseDigest(env, userId, code) : null;
  // Old workers may still have recorded a use on an opening before rollout.
  const unused = digest ? `AND NOT EXISTS (SELECT 1 FROM app_opening_totp_uses WHERE digest = ? AND expires_at > ?)
    AND NOT EXISTS (SELECT 1 FROM app_openings WHERE factor_use = ? AND factor_use_until > ?)` : "";
  const update = env.DB.prepare(`UPDATE app_openings SET verified_method = ?, session_token = ?
    WHERE id = ? AND session_token = ? AND user_id = ? AND state = 'checked'
      AND instr(',' || offered_methods || ',', ',' || ? || ',') > 0
      AND verified_method IS NULL AND expires_at > ? ${unused}`)
    .bind(method, token, id, options.previousToken ?? token, userId, method, now, ...(digest ? [digest, now, digest, now] : []));
  const result = digest ? (await env.DB.batch([update, writeTotpUse(env, digest, now)]))[0] : await update.run();
  return result?.meta.changes === 1;
}
