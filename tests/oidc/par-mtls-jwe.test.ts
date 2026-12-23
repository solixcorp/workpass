import { describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { cleanupAdvancedOidcState, ensureAdvancedOidcSchema } from "../../src/oauth/advanced-oidc-schema";
import { decryptIdTokenJwe, encryptIdTokenJwe, maybeEncryptTokenResponseIdToken } from "../../src/oauth/id-token-jwe";
import { bindAccessTokenToCertIfConfigured, enforceCertBoundAccessToken, verifyMtlsClientAuth } from "../../src/oauth/mtls";
import { expandOrEnforceParRequest, oidcSecurityProfileAdminRoutes, parRoutes } from "../../src/oauth/par";
import { buildSelfSignedCertificate } from "../../src/saml/x509-certificate";
import { TestD1 } from "../helpers/test-d1";
import { generatePKCEPair } from "./oidc-crypto";
import { startApp } from "./oidc-harness";

const ORIGIN = "https://issuer.example";
const PAR = "/api/auth/oauth2/par";
const AUTHORIZE = "/api/auth/oauth2/authorize";
const REDIRECT = "https://app.example/callback";
const encoder = new TextEncoder();

async function fixture() {
  const db = new TestD1();
  const env = { DB: db as unknown as D1Database, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "unused by standalone routes" };
  db.exec(`CREATE TABLE "oauthClient" (
    clientId TEXT PRIMARY KEY, name TEXT, disabled INTEGER DEFAULT 0, scopes TEXT, grantTypes TEXT,
    tokenEndpointAuthMethod TEXT, clientSecret TEXT, redirectUris TEXT, requirePKCE INTEGER DEFAULT 0
  ); CREATE TABLE applications (protocol TEXT, binding TEXT, enabled INTEGER);`);
  await ensureAdvancedOidcSchema(env);
  async function register(id: string, method = "none", secret?: string) {
    const digest = secret ? Buffer.from(await crypto.subtle.digest("SHA-256", encoder.encode(secret))).toString("base64url") : null;
    db.inner.query(`INSERT INTO "oauthClient" (clientId, tokenEndpointAuthMethod, clientSecret, redirectUris, scopes)
      VALUES (?, ?, ?, ?, ?)`).run(id, method, digest, JSON.stringify([REDIRECT]), '["openid","email"]');
    db.inner.query("INSERT INTO applications VALUES ('oidc', ?, 1)").run(id);
  }
  function post(params: URLSearchParams, authorization?: string, tls?: Record<string, string>) {
    const headers = new Headers({ "Content-Type": "application/x-www-form-urlencoded" });
    if (authorization) headers.set("Authorization", authorization);
    const request = new Request(ORIGIN + PAR, { method: "POST", body: params, headers });
    if (tls) setTls(request, tls);
    return parRoutes.request(request, undefined, env);
  }
  return { db, env, post, register };
}

async function parParams(clientId: string) {
  return new URLSearchParams({
    client_id: clientId, redirect_uri: REDIRECT, response_type: "code", scope: "openid",
    state: "pushed-state", code_challenge_method: "S256", code_challenge: (await generatePKCEPair()).challenge,
  });
}

function authorize(clientId: string, requestUri?: string) {
  const url = new URL(AUTHORIZE, ORIGIN);
  url.searchParams.set("client_id", clientId);
  if (requestUri !== undefined) url.searchParams.set("request_uri", requestUri);
  url.searchParams.set("state", "front-channel-state");
  return new Request(url, { headers: { Cookie: "session=test" } });
}

function setTls(request: Request, tls: Record<string, string>) {
  Object.defineProperty(request, "cf", { value: { country: "KR", tlsClientAuth: tls }, enumerable: true });
  return request;
}

function tlsCertificate(byte: number, certVerified = "FAILED:self signed certificate") {
  return { certPresented: "1", certVerified, certRevoked: "0", certSubjectDNRFC2253: "CN=client.example",
    certFingerprintSHA256: Buffer.alloc(32, byte).toString("hex") };
}

describe("pushed authorization requests", () => {
  test("creates a 60-second handle and consumes it once across concurrent authorize requests", async () => {
    const { env, post, register } = await fixture();
    await register("public");
    const params = await parParams("public");
    params.append("resource", "https://one.example");
    params.append("resource", "https://two.example");
    const response = await post(params);
    expect(response.status).toBe(201);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    const { request_uri: handle, expires_in } = await response.json();
    expect(handle).toMatch(/^urn:ietf:params:oauth:request_uri:[A-Za-z0-9_-]{43}$/);
    expect(expires_in).toBe(60);

    const request = setTls(authorize("public", handle), tlsCertificate(42));
    const outcomes = await Promise.all([expandOrEnforceParRequest(request, env), expandOrEnforceParRequest(request, env)]);
    const expanded = outcomes.filter((item) => item instanceof Request);
    expect(expanded).toHaveLength(1);
    expect(new URL(expanded[0].url).searchParams.toString()).toBe(params.toString());
    expect(expanded[0].headers.get("Cookie")).toBe("session=test");
    expect(expanded[0].cf).toEqual(request.cf);
    const rejected = outcomes.find((item) => item instanceof Response)!;
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toEqual({ error: "invalid_request_uri" });
  });

  test("enforces the profile and rejects mismatched, expired, and unknown handles", async () => {
    const { db, env, post, register } = await fixture();
    await register("public");
    db.inner.query("INSERT INTO oauth_client_security_profiles (client_id, require_par, updated_at) VALUES (?, 1, ?)")
      .run("public", new Date().toISOString());
    const direct = await expandOrEnforceParRequest(authorize("public"), env) as Response;
    expect(direct.status).toBe(400);
    expect(await direct.json()).toEqual({ error: "invalid_request", error_description: "Pushed authorization request is required" });

    const { request_uri: handle } = await (await post(await parParams("public"))).json();
    const wrongClient = await expandOrEnforceParRequest(authorize("other", handle), env) as Response;
    expect(wrongClient.status).toBe(400);
    expect(await wrongClient.json()).toEqual({ error: "invalid_request_uri" });
    expect(db.inner.query("SELECT consumed_at FROM oauth_par_requests WHERE request_uri = ?").get(handle)).toEqual({ consumed_at: null });
    const expiry = new Date(Date.now() - 1000);
    db.inner.query("UPDATE oauth_par_requests SET expires_at = ?").run(expiry.toISOString());
    expect((await expandOrEnforceParRequest(authorize("public", handle), env) as Response).status).toBe(400);
    await cleanupAdvancedOidcState(env, expiry);
    expect(db.inner.query("SELECT request_uri FROM oauth_par_requests").all()).toEqual([]);
    const unknown = await expandOrEnforceParRequest(authorize("public", handle), env) as Response;
    expect(await unknown.json()).toEqual({ error: "invalid_request_uri" });
  });

  test("authenticates the registered secret method and excludes credentials from storage", async () => {
    const { db, post, register } = await fixture();
    await register("basic", "client_secret_basic", "shared-secret");
    await register("post", "client_secret_post", "shared-secret");
    const basic = await parParams("basic");
    const unauthenticated = await post(basic);
    expect(unauthenticated.status).toBe(401);
    expect(await unauthenticated.json()).toEqual({ error: "invalid_client" });
    expect((await post(basic, `Basic ${btoa("basic:shared-secret")}`)).status).toBe(201);
    const form = await parParams("post");
    form.set("client_secret", "shared-secret");
    expect((await post(form, `Basic ${btoa("post:shared-secret")}`)).status).toBe(401);
    expect((await post(form)).status).toBe(201);
    expect(JSON.stringify(db.inner.query("SELECT params_json FROM oauth_par_requests").all())).not.toContain("shared-secret");
  });

  test("validates redirect URI, required PKCE, form parameters, and application status", async () => {
    const { db, post, register } = await fixture();
    await register("public");
    const params = await parParams("public");
    params.set("redirect_uri", `${REDIRECT}?added=true`);
    expect((await post(params)).status).toBe(400);
    params.set("redirect_uri", REDIRECT);
    params.set("code_challenge_method", "plain");
    expect((await post(params)).status).toBe(400);
    params.set("code_challenge_method", "S256");
    params.set("request_uri", "urn:example:recursive");
    expect(await (await post(params)).json()).toEqual({ error: "invalid_request" });
    params.delete("request_uri");
    db.exec("UPDATE applications SET enabled = 0");
    expect(await (await post(params)).json()).toEqual({ error: "unauthorized_client" });
  });
});

describe("mutual TLS client authentication and certificate-bound access tokens", () => {
  test("authenticates a pinned self-signed client and binds the access token to that exact certificate", async () => {
    const { db, env, post, register } = await fixture();
    await register("mtls", "client_secret_basic", "unused-secret");
    const thumbprint = Buffer.alloc(32, 42).toString("base64url");
    db.inner.query(`INSERT INTO oauth_client_security_profiles
      (client_id, mtls_auth_method, mtls_cert_thumbprint_s256, certificate_bound_access_tokens, updated_at)
      VALUES ('mtls', 'self_signed_tls_client_auth', ?, 1, ?)`)
      .run(thumbprint, new Date().toISOString());
    const presented = setTls(new Request(ORIGIN), tlsCertificate(42));
    const different = setTls(new Request(ORIGIN), tlsCertificate(43));
    expect(await verifyMtlsClientAuth(presented, env, "mtls")).toEqual({ ok: true, thumbprint });
    expect(await verifyMtlsClientAuth(different, env, "mtls")).toEqual({ ok: false });
    expect((await post(await parParams("mtls"), undefined, tlsCertificate(42))).status).toBe(201);
    expect((await post(await parParams("mtls"), `Basic ${btoa("mtls:unused-secret")}`)).status).toBe(401);
    expect(db.inner.query("SELECT cert_thumbprint FROM oauth_par_requests").get()).toEqual({ cert_thumbprint: thumbprint });

    const token = "example-access-token";
    const binding = { ok: true, cnf: { "x5t#S256": thumbprint } };
    expect(await bindAccessTokenToCertIfConfigured(env, "mtls", token, thumbprint)).toEqual(binding);
    expect(await enforceCertBoundAccessToken(presented, env, token)).toEqual(binding);
    for (const request of [different, new Request(ORIGIN)]) {
      const rejected = await enforceCertBoundAccessToken(request, env, token);
      expect(rejected.ok).toBe(false);
      if (rejected.ok) throw new Error("Certificate mismatch accepted");
      expect(rejected.response.status).toBe(401);
      expect(await rejected.response.json()).toEqual({ error: "invalid_token" });
    }
  });

  test("requires Cloudflare chain verification and the registered subject for tls_client_auth", async () => {
    const { db, env } = await fixture();
    db.inner.query(`INSERT INTO oauth_client_security_profiles (client_id, mtls_auth_method, mtls_subject_dn, updated_at)
      VALUES ('mtls', 'tls_client_auth', 'CN=client.example', ?)`).run(new Date().toISOString());
    const verified = tlsCertificate(42, "SUCCESS");
    expect((await verifyMtlsClientAuth(setTls(new Request(ORIGIN), verified), env, "mtls")).ok).toBe(true);
    const wrongSubject = { ...verified, certSubjectDNRFC2253: "CN=other.example" };
    expect((await verifyMtlsClientAuth(setTls(new Request(ORIGIN), wrongSubject), env, "mtls")).ok).toBe(false);
    expect((await verifyMtlsClientAuth(setTls(new Request(ORIGIN), tlsCertificate(42)), env, "mtls")).ok).toBe(false);
  });

  test("verifies the proxy HMAC over the leaf DER before accepting a certificate", async () => {
    const { db, env } = await fixture();
    const pair = await crypto.subtle.generateKey({
      name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]),
    }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const certificate = await buildSelfSignedCertificate({
      modulus: Buffer.from(jwk.n!, "base64url"), exponent: Buffer.from(jwk.e!, "base64url"), privateKey: pair.privateKey,
      commonName: "client.example", notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + 60_000),
    });
    const der = Uint8Array.from(certificate.der);
    const thumbprint = Buffer.from(await crypto.subtle.digest("SHA-256", der)).toString("base64url");
    db.inner.query(`INSERT INTO oauth_client_security_profiles (client_id, mtls_auth_method, mtls_cert_thumbprint_s256, updated_at)
      VALUES ('mtls', 'self_signed_tls_client_auth', ?, ?)`).run(thumbprint, new Date().toISOString());
    const proxyEnv = { ...env, MTLS_PROXY_SHARED_SECRET: "test-proxy-secret" };
    const key = await crypto.subtle.importKey("raw", encoder.encode(proxyEnv.MTLS_PROXY_SHARED_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const signature = Buffer.from(await crypto.subtle.sign("HMAC", key, der)).toString("base64url");
    const headers = { "X-Client-Cert-Der-B64": Buffer.from(der).toString("base64"), "X-Client-Cert-Sig": signature };
    expect(await verifyMtlsClientAuth(new Request(ORIGIN, { headers }), proxyEnv, "mtls")).toEqual({ ok: true, thumbprint });
    const edgeRequest = setTls(new Request(ORIGIN), {
      certPresented: "1", certVerified: "FAILED:self signed certificate", certRFC9440: `:${headers["X-Client-Cert-Der-B64"]}:`,
    });
    expect(await verifyMtlsClientAuth(edgeRequest, env, "mtls")).toEqual({ ok: true, thumbprint });
    headers["X-Client-Cert-Sig"] = Buffer.alloc(32, 42).toString("base64url");
    expect(await verifyMtlsClientAuth(new Request(ORIGIN, { headers }), proxyEnv, "mtls")).toEqual({ ok: false });
  });
});

test("security profile management requires an administrator and validates PUT settings", async () => {
  const { env, jar, makeApp } = await startApp();
  await ensureAdvancedOidcSchema(env);
  const { clientId } = await makeApp("security-profile-test", REDIRECT);
  const path = `/oauth-client-security/${clientId}`;
  const call = (settings?: object, authenticated = true) => oidcSecurityProfileAdminRoutes.request(path, {
    method: settings ? "PUT" : "GET",
    headers: {
      ...(authenticated ? { Cookie: [...jar].map(([key, value]) => `${key}=${value}`).join("; ") } : {}),
      Origin: env.AUTH_BASE_URL, "Content-Type": "application/json",
    },
    body: settings && JSON.stringify(settings),
  }, env);
  expect((await call(undefined, false)).status).toBe(401);
  expect((await call({ require_par: true }, false)).status).toBe(401);
  expect((await (await call()).json()).profile.require_par).toBe(false);
  expect((await call({ mtls_auth_method: "self_signed_tls_client_auth" })).status).toBe(400);
  expect((await call({ require_par: true })).status).toBe(200);
  expect((await (await call()).json()).profile.require_par).toBe(true);
});

test("ID token compact JWE authenticates its protected header and recovers the exact signed JWT", async () => {
  const { db, env } = await fixture();
  const pair = await crypto.subtle.generateKey({
    name: "RSA-OAEP", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]),
  }, true, ["encrypt", "decrypt"]);
  const jwk = { ...await crypto.subtle.exportKey("jwk", pair.publicKey), kid: "recipient-1" };
  const sigKey = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(56),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signingInput = [JSON.stringify({ alg: "HS256" }), JSON.stringify({ iss: ORIGIN, sub: "user", aud: "client" })]
    .map((part) => Buffer.from(part).toString("base64url")).join(".");
  const signature = await crypto.subtle.sign("HMAC", sigKey, encoder.encode(signingInput));
  const jwt = `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
  const encrypted = await encryptIdTokenJwe(jwt, jwk);
  const parts = encrypted.split(".");
  expect(parts).toHaveLength(5);
  expect(JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"))).toEqual({
    alg: "RSA-OAEP-256", enc: "A256GCM", cty: "JWT", kid: "recipient-1",
  });
  expect(Buffer.from(parts[2], "base64url")).toHaveLength(12);
  expect(Buffer.from(parts[4], "base64url")).toHaveLength(16);
  expect(await decryptIdTokenJwe(encrypted, pair.privateKey)).toBe(jwt);
  const changedHeader = Buffer.from(JSON.stringify({ alg: "RSA-OAEP-256", enc: "A256GCM", cty: "JWT", kid: "other" })).toString("base64url");
  await expect(decryptIdTokenJwe([changedHeader, ...parts.slice(1)].join("."), pair.privateKey)).rejects.toThrow();
  const tag = Buffer.from(parts[4], "base64url");
  tag[0] ^= 1;
  parts[4] = tag.toString("base64url");
  await expect(decryptIdTokenJwe(parts.join("."), pair.privateKey)).rejects.toThrow();

  db.inner.query(`INSERT INTO oauth_client_security_profiles (client_id, id_token_encrypted_response_alg,
    id_token_encrypted_response_enc, id_token_encryption_jwk, updated_at) VALUES ('client', 'RSA-OAEP-256', 'A256GCM', ?, ?)`)
    .run(JSON.stringify(jwk), new Date().toISOString());
  const response = Response.json({ access_token: "access-token", id_token: jwt });
  expect(await maybeEncryptTokenResponseIdToken(response, "other", env)).toBe(response);
  const transformed = await maybeEncryptTokenResponseIdToken(response, "client", env);
  expect(transformed.headers.get("Cache-Control")).toBe("no-store");
  const body = await transformed.json();
  expect(body.access_token).toBe("access-token");
  expect(await decryptIdTokenJwe(body.id_token, pair.privateKey)).toBe(jwt);
  db.exec("UPDATE oauth_client_security_profiles SET id_token_encryption_jwk = NULL");
  const failed = await maybeEncryptTokenResponseIdToken(response, "client", env);
  expect(failed.status).toBe(500);
  expect(await failed.json()).toEqual({ error: "server_error" });
});
