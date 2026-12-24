import { beforeAll, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { ensureAccountLifecycleGuards } from "../../src/db/account-lifecycle";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { recordAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { createTestD1 } from "../test-d1";
import { buildCertificateDer, derToPem, fromBase64Url } from "./saml-x509";
import { createIdp } from "./signature-verifier";

/**
 * Issuance hardening shared by SAML, WS-Federation and SWA: the POST pages
 * run only their nonce'd script, WS-Fed escapes wctx for the attribute it
 * sits in, an open step-up challenge or a deactivated account gets nothing
 * (even with a session row that outlived the ban), and WS-Fed sign-out ends
 * the session only after a same-origin confirmation.
 */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Issuance-7d9Kpw9zL2xQ";
const SP = { id: "sp-guard", entity: "https://guard.sp.test/metadata", acs: "https://guard.sp.test/acs" };
const REALM = "urn:guard:rp";
const REPLY = "https://guard.rp.test/wsfed";
const SWA_ORIGIN = "https://guard.swa.test";
type Jar = "admin" | "user" | "anon";

const { db } = createTestD1();
const env = {
  DB: db, AUTH_SECRET: "issuance-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
  ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
  AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
} as unknown as Env;
const jars: Record<Jar, Map<string, string>> = { admin: new Map(), user: new Map(), anon: new Map() };
let spKey: CryptoKeyPair;
let userId = "";

async function call(path: string, init: { method?: string; body?: BodyInit | object; as?: Jar; headers?: Record<string, string> } = {}): Promise<Response> {
  const jar = jars[init.as ?? "user"];
  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  if (init.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
  let body: BodyInit | undefined;
  if (init.body instanceof URLSearchParams || typeof init.body === "string") body = init.body;
  else if (init.body !== undefined) { body = JSON.stringify(init.body); headers["Content-Type"] = "application/json"; }
  const response = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body, redirect: "manual" }),
    env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0]!; const at = pair.indexOf("=");
    if (at <= 0) continue;
    const value = pair.slice(at + 1);
    if (value === "") jar.delete(pair.slice(0, at)); else jar.set(pair.slice(0, at), value);
  }
  return response;
}

async function ssoPath(): Promise<string> {
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_g-${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ORIGIN}/saml/sso" AssertionConsumerServiceURL="${SP.acs}"><saml:Issuer>${SP.entity}</saml:Issuer></samlp:AuthnRequest>`;
  const compressed = new Uint8Array(await new Response(new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
  const signed = `SAMLRequest=${encodeURIComponent(btoa(String.fromCharCode(...compressed)))}&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", spKey.privateKey, new TextEncoder().encode(signed)));
  return `/saml/sso?${signed}&Signature=${encodeURIComponent(btoa(String.fromCharCode(...signature)))}`;
}
const wsfedPath = (wctx?: string) =>
  `/wsfed/signin?wa=wsignin1.0&wtrealm=${encodeURIComponent(REALM)}${wctx === undefined ? "" : `&wctx=${encodeURIComponent(wctx)}`}`;
const swaGrant = () => call("/api/swa/grants", { method: "POST", body: { origin: SWA_ORIGIN } });
async function userSessionToken(): Promise<string> {
  return (await db.prepare('SELECT token FROM "session" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT 1').bind(userId).first<{ token: string }>())!.token;
}
async function signInUser(): Promise<void> {
  jars.user.clear();
  expect((await call("/api/auth/sign-in/email", { method: "POST", body: { email: "ana@guard.test", password: PASSWORD } })).status).toBe(200);
}

function nonceOf(response: Response): string {
  const csp = response.headers.get("Content-Security-Policy") ?? "";
  const match = /script-src 'nonce-([^']+)'/.exec(csp);
  expect(match).not.toBeNull();
  expect(csp).not.toContain("unsafe-inline");
  return match![1]!;
}

beforeAll(async () => {
  const idp = await createIdp();
  spKey = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"]) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", spKey.publicKey);
  const spCertificate = derToPem(buildCertificateDer(fromBase64Url(jwk.n!), fromBase64Url(jwk.e!)));
  Object.assign(env, {
    SAML_IDP_ENTITY_ID: `${ORIGIN}/saml/metadata`,
    SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate,
    SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem,
  });
  expect((await call("/_internal/migrate", { method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  const adminId = ((await (await call("/api/admin/bootstrap", {
    method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
    body: { email: "admin@guard.test", name: "Admin", username: "guardadmin", password: PASSWORD },
  })).json()) as any).user.id;
  expect((await call("/api/auth/sign-in/username", { method: "POST", as: "admin", body: { username: "guardadmin", password: PASSWORD } })).status).toBe(200);
  const created = await call("/api/auth/admin/create-user", { method: "POST", as: "admin", body: { email: "ana@guard.test", name: "Ana", password: PASSWORD } });
  userId = ((await created.json()) as any).user.id;
  await db.prepare("INSERT INTO saml_service_providers (id, entity_id, acs_url, signing_certificate, enabled) VALUES (?, ?, ?, ?, 1)")
    .bind(SP.id, SP.entity, SP.acs, spCertificate).run();
  await db.prepare("INSERT INTO wsfed_relying_parties (id, realm, reply_url, enabled, created_by, created_at) VALUES ('rp-guard', ?, ?, 1, ?, ?)")
    .bind(REALM, REPLY, adminId, new Date().toISOString()).run();
  await db.prepare("INSERT INTO swa_applications (id, name, origin, enabled, created_by, created_at) VALUES ('swa-guard', 'Guard', ?, 1, ?, ?)")
    .bind(SWA_ORIGIN, adminId, new Date().toISOString()).run();
  await signInUser();
});

describe("POST binding pages", () => {
  test("SAML runs only a nonce'd prototype submit", async () => {
    const response = await call(await ssoPath());
    expect(response.status).toBe(200);
    const nonce = nonceOf(response);
    const html = await response.text();
    expect(html).toContain(`<script nonce="${nonce}">HTMLFormElement.prototype.submit.call(document.forms[0]);</script>`);
    expect(html).not.toContain("onload");
  });

  test("WS-Fed escapes wctx for the attribute and cannot be shadowed by an injected control", async () => {
    const wctx = `x" id="submit" autofocus onfocus="alert(1)`;
    const response = await call(wsfedPath(wctx));
    expect(response.status).toBe(200);
    const nonce = nonceOf(response);
    const html = await response.text();
    expect(html).toContain('name="wctx" value="x&quot; id=&quot;submit&quot; autofocus onfocus=&quot;alert(1)"');
    expect(html).not.toContain('id="submit"');
    expect(html).not.toContain("onload");
    expect(html).toContain(`<script nonce="${nonce}">HTMLFormElement.prototype.submit.call(document.forms[0]);</script>`);
  });
});

describe("issuance withheld", () => {
  test("SWA waits for a factor the person holds, or for what takes its place", async () => {
    await db.prepare("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('guard', ?, 'key', 'x', 1, 'x')").bind(userId).run();
    const token = await userSessionToken();
    try {
      expect((await swaGrant()).status).toBe(403);
      const now = new Date().toISOString();
      await db.prepare("INSERT INTO trusted_devices (id, user_id, visitor_digest, label, created_at, last_seen_at, expires_at) VALUES ('guard', ?, 'd', 'Laptop', ?, ?, '2099-01-01')").bind(userId, now, now).run();
      expect(await recordAdaptiveMfaExemption(env, token, userId, { reason: "trusted_device", sourceId: "guard" })).toBeTrue();
      expect((await swaGrant()).status).toBe(201);
      await db.prepare("UPDATE trusted_devices SET revoked_at = ?").bind(now).run();
      expect((await swaGrant()).status).toBe(403);
      expect(await recordSessionMfaProof(env, token, userId, "hotp")).toBeTrue();
      expect((await swaGrant()).status).toBe(201);
    } finally {
      for (const table of ["mfa_hotp_tokens", "trusted_devices", "session_mfa_proofs", "session_step_up_requirements", "session_adaptive_mfa_exemptions"]) await db.prepare(`DELETE FROM ${table}`).run();
    }
  });

  test("a person who owes a second factor is taken to where it is asked and back, a program is refused", async () => {
    const page = { accept: "text/html,*/*;q=0.8" };
    await db.prepare("INSERT INTO mfa_hotp_tokens (id, user_id, label, secret_base32, verified, created_at) VALUES ('guard', ?, 'key', 'x', 1, 'x')").bind(userId).run();
    try {
      // The first visit finds no challenge yet, the second one an open one.
      for (const path of [await ssoPath(), wsfedPath("ctx"), await ssoPath(), wsfedPath()]) {
        const asked = await call(path, { headers: page });
        const to = new URL(asked.headers.get("location")!, ORIGIN);
        expect([asked.status, to.pathname, to.searchParams.get("redirect")]).toEqual([302, "/auth/login", path]);
        expect((await call(path)).status).toBeGreaterThanOrEqual(400);
      }
      const authorize = await call((await call("/auth/login?redirect=%2F")).headers.get("location")!.slice(ORIGIN.length), { headers: page });
      expect(new URL(authorize.headers.get("location")!).pathname).toBe("/verify-device");
      expect((await call("/api/auth/get-session")).status).toBe(200);
    } finally {
      await db.prepare("DELETE FROM mfa_hotp_tokens WHERE id = 'guard'").run();
      await db.prepare("DELETE FROM session_step_up_requirements").run();
    }
    expect((await call(wsfedPath())).status).toBe(200);
  });

  test("an open step-up challenge blocks SAML, WS-Fed and SWA until it is satisfied", async () => {
    const token = await userSessionToken();
    const now = Date.now();
    await db.prepare(
      `INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at, satisfied_at, satisfied_method)
       VALUES (?, ?, '["new_device"]', '/api/auth/sign-in/email', ?, ?, NULL, NULL)`,
    ).bind(token, userId, new Date(now).toISOString(), new Date(now + 600_000).toISOString()).run();
    expect((await call(await ssoPath())).status).toBe(400);
    expect((await call(wsfedPath())).status).toBe(400);
    expect((await swaGrant()).status).toBe(403);

    // An expired, never-satisfied challenge still withholds.
    await db.prepare("UPDATE session_step_up_requirements SET challenge_expires_at = ? WHERE session_token = ?")
      .bind(new Date(now - 1000).toISOString(), token).run();
    expect((await call(await ssoPath())).status).toBe(400);

    await db.prepare("UPDATE session_step_up_requirements SET satisfied_at = ?, satisfied_method = 'mfa_proof' WHERE session_token = ?")
      .bind(new Date().toISOString(), token).run();
    expect((await call(await ssoPath())).status).toBe(200);
    expect((await call(wsfedPath())).status).toBe(200);
    expect((await swaGrant()).status).toBe(201);
  });

  test("a session row that outlived a ban gets no assertion, token, grant or admin access", async () => {
    await db.prepare('UPDATE "user" SET role = ? WHERE id = ?').bind("user,admin", userId).run();
    expect((await call("/api/admin/wsfed-relying-parties")).status).toBe(200);
    // Simulate a deployment whose migration has not installed the trigger yet.
    await db.prepare("DROP TRIGGER user_ban_ends_sign_in_state").run();
    try {
      await db.prepare('UPDATE "user" SET banned = 1 WHERE id = ?').bind(userId).run();
      expect(await userSessionToken()).toBeTruthy();
      expect((await call(await ssoPath())).status).toBe(400);
      expect((await call(wsfedPath())).status).toBe(400);
      expect((await swaGrant()).status).toBe(403);
      expect((await call("/api/admin/wsfed-relying-parties")).status).toBe(401);
    } finally {
      await ensureAccountLifecycleGuards(env);
      await db.prepare('UPDATE "user" SET banned = 0, role = ? WHERE id = ?').bind("user", userId).run();
    }
  });
});

describe("WS-Fed sign-out", () => {
  test("asks first, then ends the session on a same-origin POST bound to it", async () => {
    await signInUser();
    for (const wa of ["wsignout1.0", "wsignoutcleanup1.0"]) {
      const page = await call(`/wsfed/signin?wa=${wa}`);
      expect(page.status).toBe(200);
      expect(page.headers.get("Content-Security-Policy")).toContain("form-action 'self'");
      expect(await page.text()).toContain('action="/wsfed/signout"');
    }
    // The GET alone signs nobody out.
    expect(await (await call("/api/auth/get-session")).json()).not.toBeNull();
    const html = await (await call("/wsfed/signin?wa=wsignout1.0")).text();
    const csrf = /name="csrf" value="([^"]+)"/.exec(html)![1]!;
    const form = (value: string) => new URLSearchParams({ csrf: value });
    const formHeaders = { "Content-Type": "application/x-www-form-urlencoded" };

    expect((await call("/wsfed/signout", { method: "POST", body: form(csrf), headers: { ...formHeaders, Origin: "https://evil.test" } })).status).toBe(403);
    expect((await call("/wsfed/signout", { method: "POST", body: form("0".repeat(64)), headers: formHeaders })).status).toBe(403);
    expect(await (await call("/api/auth/get-session")).json()).not.toBeNull();

    const before = await userSessionToken();
    const ended = await call("/wsfed/signout", { method: "POST", body: form(csrf), headers: formHeaders });
    expect(ended.status).toBe(200);
    expect(await ended.text()).toContain("로그아웃했어요");
    const left = await db.prepare('SELECT COUNT(*) AS n FROM "session" WHERE token = ?').bind(before).first<{ n: number }>();
    expect(left!.n).toBe(0);
    expect(await (await call("/api/auth/get-session")).json()).toBeNull();
  });
});
