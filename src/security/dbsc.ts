import { Hono, type Context } from "hono";
import type { Env } from "../env";
import { createAuth } from "../auth/config";
import { requireSameOrigin } from "./authorization";

export const dbscRoutes = new Hono<{ Bindings: Env }>();
type Session = { user: { id: string }; session?: { token?: unknown } | null };
type Binding = { key_thumbprint: string; public_key_jwk: string; alg: "ES256" | "RS256"; proof_token_hash: string; proof_expires_at: string };
const encoder = new TextEncoder();
function buffer(view: Uint8Array): ArrayBuffer { return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer; }
function b64url(bytes: Uint8Array): string { let raw = ""; for (const byte of bytes) raw += String.fromCharCode(byte); return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, ""); }
function decode(value: string): Uint8Array { const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")); return Uint8Array.from(raw, (char) => char.charCodeAt(0)); }
async function hash(value: string): Promise<string> { return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", buffer(encoder.encode(value))))); }
function equal(a: string, b: string): boolean { let diff = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return diff === 0; }
export async function ensureDbscSchema(env: Env): Promise<void> {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS session_hardware_bindings (session_token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,key_thumbprint TEXT NOT NULL,public_key_jwk TEXT NOT NULL,alg TEXT NOT NULL CHECK (alg IN ('ES256','RS256')),proof_token_hash TEXT NOT NULL,proof_expires_at TEXT NOT NULL,bound_at TEXT NOT NULL,last_refreshed_at TEXT NOT NULL)`),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS dbsc_challenges (session_token_hash TEXT PRIMARY KEY,challenge TEXT NOT NULL,expires_at TEXT NOT NULL)"),
  ]);
}
export async function cleanupDbscChallenges(env: Env, now = new Date()): Promise<void> { await env.DB.prepare("DELETE FROM dbsc_challenges WHERE expires_at <= ?").bind(now.toISOString()).run(); }
async function sessionFor(env: Env, request: Request): Promise<Session | null> { return createAuth(env).api.getSession({ headers: request.headers }) as Promise<Session | null>; }
async function tokenFor(session: Session | null): Promise<string | null> { const token = session?.session?.token; return typeof token === "string" && token.length > 0 && token.length <= 512 ? token : null; }
async function bindingFor(env: Env, token: string): Promise<Binding | null> { return env.DB.prepare("SELECT key_thumbprint,public_key_jwk,alg,proof_token_hash,proof_expires_at FROM session_hardware_bindings WHERE session_token_hash = ?").bind(await hash(token)).first<Binding>(); }
function cookieValue(request: Request, name: string): string | null { for (const part of (request.headers.get("cookie") ?? "").split(";")) { const i = part.indexOf("="); if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim()); } return null; }
async function verifyProof(token: string, expectedAlg: string, expectedJwk: JsonWebKey | null, challenge: string, origin: string): Promise<{ jwk: JsonWebKey; alg: "ES256" | "RS256"; thumbprint: string } | null> {
  const parts = token.split("."); if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(decode(parts[0]!))) as Record<string, unknown>;
    const payload = JSON.parse(new TextDecoder().decode(decode(parts[1]!))) as Record<string, unknown>;
    if (header.typ !== "dbsc+jwt" || (header.alg !== "ES256" && header.alg !== "RS256") || header.alg !== expectedAlg || payload.jti !== challenge || payload.aud !== origin || typeof payload.iat !== "number" || Math.abs(Date.now() / 1000 - payload.iat) > 60) return null;
    const jwk = (header.jwk ?? expectedJwk) as JsonWebKey | undefined;
    if (!jwk || (jwk as JsonWebKey & { d?: string; p?: string; q?: string; dp?: string; dq?: string; qi?: string }).d ||
      (jwk as JsonWebKey & { p?: string; q?: string; dp?: string; dq?: string; qi?: string }).p ||
      (jwk as JsonWebKey & { q?: string; dp?: string; dq?: string; qi?: string }).q ||
      (jwk as JsonWebKey & { dp?: string; dq?: string; qi?: string }).dp ||
      (jwk as JsonWebKey & { dq?: string; qi?: string }).dq || (jwk as JsonWebKey & { qi?: string }).qi ||
      (expectedJwk && JSON.stringify(jwk) !== JSON.stringify(expectedJwk))) return null;
    const key = header.alg === "ES256"
      ? await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"])
      : await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify(header.alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" }, key, buffer(decode(parts[2]!)), buffer(encoder.encode(`${parts[0]}.${parts[1]}`)));
    if (!valid) return null;
    const thumbprintFields = jwk.kty === "EC"
      ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
      : jwk.kty === "RSA" ? { e: jwk.e, kty: jwk.kty, n: jwk.n } : null;
    if (!thumbprintFields || Object.values(thumbprintFields).some((value) => typeof value !== "string")) return null;
    return { jwk, alg: header.alg, thumbprint: await hash(JSON.stringify(thumbprintFields)) };
  } catch { return null; }
}
async function authenticated(c: Context<{ Bindings: Env }>): Promise<{ session: Session; token: string } | Response> {
  try { const session = await sessionFor(c.env, c.req.raw); const token = await tokenFor(session); return session && token ? { session, token } : c.json({ error: "Unauthorized" }, 401); }
  catch { return c.json({ error: "Unauthorized" }, 401); }
}
function proofCookie(value: string, expires: Date): string { return `__wp_dbsc=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Secure; Expires=${expires.toUTCString()}`; }

dbscRoutes.get("/dbsc/status", async (c) => {
  const auth = await authenticated(c); if (auth instanceof Response) return auth;
  await ensureDbscSchema(c.env); const binding = await bindingFor(c.env, auth.token);
  return c.json(binding ? { bound: true, keyThumbprint: binding.key_thumbprint, proofExpiresAt: binding.proof_expires_at } : { bound: false });
});
dbscRoutes.post("/dbsc/challenge", async (c) => {
  const auth = await authenticated(c); if (auth instanceof Response) return auth;
  const sameOrigin = requireSameOrigin(c); if (sameOrigin) return sameOrigin;
  await ensureDbscSchema(c.env); const challenge = b64url(crypto.getRandomValues(new Uint8Array(32))); const expiresAt = new Date(Date.now() + 120_000).toISOString();
  await c.env.DB.prepare("INSERT INTO dbsc_challenges (session_token_hash,challenge,expires_at) VALUES (?,?,?) ON CONFLICT(session_token_hash) DO UPDATE SET challenge=excluded.challenge,expires_at=excluded.expires_at").bind(await hash(auth.token), challenge, expiresAt).run();
  c.header("Sec-Session-Challenge", challenge); return c.json({ challenge, expiresAt });
});
async function bindOrRefresh(c: Context<{ Bindings: Env }>, registering: boolean): Promise<Response> {
  const auth = await authenticated(c); if (auth instanceof Response) return auth;
  const sameOrigin = requireSameOrigin(c); if (sameOrigin) return sameOrigin;
  await ensureDbscSchema(c.env);
  let body: unknown; try { body = await c.req.json(); } catch { return c.json({ error: "Invalid JSON body" }, 400); }
  if (!body || typeof body !== "object" || typeof (body as Record<string, unknown>).proof !== "string") return c.json({ error: "Invalid proof" }, 400);
  const row = await c.env.DB.prepare("SELECT challenge,expires_at FROM dbsc_challenges WHERE session_token_hash = ?").bind(await hash(auth.token)).first<{ challenge: string; expires_at: string }>();
  if (!row || row.expires_at <= new Date().toISOString()) return c.json({ error: "Challenge expired" }, 400);
  const existing = await bindingFor(c.env, auth.token);
  if (registering && existing) return c.json({ error: "Session is already bound" }, 409);
  if (!registering && !existing) return c.json({ error: "No hardware binding" }, 404);
  const compact = (body as { proof: string }).proof;
  let header: Record<string, unknown>;
  try { header = JSON.parse(new TextDecoder().decode(decode(compact.split(".")[0]!))) as Record<string, unknown>; }
  catch { return c.json({ error: "Invalid proof" }, 401); }
  if (registering && !header.jwk) return c.json({ error: "Registration proof must include a public key" }, 401);
  const proof = await verifyProof(compact, registering ? String(header.alg) : existing!.alg, registering ? null : JSON.parse(existing!.public_key_jwk) as JsonWebKey, row.challenge, new URL(c.req.url).origin);
  if (!proof) return c.json({ error: "Invalid proof" }, 401);
  const consumed = await c.env.DB.prepare("DELETE FROM dbsc_challenges WHERE session_token_hash = ? AND challenge = ? AND expires_at > ?").bind(await hash(auth.token), row.challenge, new Date().toISOString()).run();
  if (!consumed.meta.changes) return c.json({ error: "Challenge already used" }, 409);
  const now = new Date(); const expires = new Date(now.getTime() + 600_000); const raw = b64url(crypto.getRandomValues(new Uint8Array(32))); const tokenHash = await hash(raw); const sessionHash = await hash(auth.token);
  if (registering) await c.env.DB.prepare("INSERT INTO session_hardware_bindings (session_token_hash,user_id,key_thumbprint,public_key_jwk,alg,proof_token_hash,proof_expires_at,bound_at,last_refreshed_at) VALUES (?,?,?,?,?,?,?,?,?)").bind(sessionHash, auth.session.user.id, proof.thumbprint, JSON.stringify(proof.jwk), proof.alg, tokenHash, expires.toISOString(), now.toISOString(), now.toISOString()).run();
  else await c.env.DB.prepare("UPDATE session_hardware_bindings SET proof_token_hash = ?,proof_expires_at = ?,last_refreshed_at = ? WHERE session_token_hash = ?").bind(tokenHash, expires.toISOString(), now.toISOString(), sessionHash).run();
  return c.json({ bound: true, keyThumbprint: proof.thumbprint, proofExpiresAt: expires.toISOString() }, 200, { "Set-Cookie": proofCookie(raw, expires) });
}
dbscRoutes.post("/dbsc/register", (c) => bindOrRefresh(c, true));
dbscRoutes.post("/dbsc/refresh", (c) => bindOrRefresh(c, false));
dbscRoutes.delete("/dbsc/binding", async (c) => {
  const auth = await authenticated(c); if (auth instanceof Response) return auth;
  const sameOrigin = requireSameOrigin(c); if (sameOrigin) return sameOrigin;
  await ensureDbscSchema(c.env); await c.env.DB.prepare("DELETE FROM session_hardware_bindings WHERE session_token_hash = ?").bind(await hash(auth.token)).run();
  return c.json({ bound: false }, 200, { "Set-Cookie": "__wp_dbsc=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0" });
});

export async function enforceHardwareBoundSession(env: Env, request: Request, sessionToken: string): Promise<Response | null> {
  try {
    const row = await bindingFor(env, sessionToken);
    if (!row && (env as Env & { DBSC_REQUIRED?: string }).DBSC_REQUIRED !== "true") return null;
    const supplied = cookieValue(request, "__wp_dbsc");
    if (row && supplied && row.proof_expires_at > new Date().toISOString() && equal(await hash(supplied), row.proof_token_hash)) return null;
    const response = Response.json({ error: "dbsc_refresh_required" }, { status: 401 }); response.headers.set("Sec-Session-Challenge", "refresh"); return response;
  } catch {
    if ((env as Env & { DBSC_REQUIRED?: string }).DBSC_REQUIRED !== "true") return null;
    return Response.json({ error: "dbsc_refresh_required" }, { status: 401, headers: { "Sec-Session-Challenge": "refresh" } });
  }
}
