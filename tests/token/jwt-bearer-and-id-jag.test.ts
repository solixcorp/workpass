import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { getMigrations } from "better-auth/db/migration";
import { createAuth, oidcIssuer } from "../../src/auth/config";
import { unsealString } from "../../src/crypto/sealed";
import { ensureApplicationTables } from "../../src/db/schema";
import type { Env } from "../../src/env";
import { ACCESS_TOKEN_TYPE } from "../../src/token/exchange-authorization";
import {
  cleanupJwtBearerReplay, ensureJwtBearerSchema, ID_JAG_TOKEN_TYPE, JWT_BEARER_GRANT,
  jwtBearerAdminRoutes, jwtBearerProtocolRoutes,
} from "../../src/token/jwt-bearer-jag";
import { createTestD1 } from "../test-d1";

const ORIGIN = "https://login.cross-app.test";
const TOKEN_URL = `${ORIGIN}/api/oauth2/jwt-bearer/token`;
const JWKS_URL = `${ORIGIN}/api/oauth2/jwt-bearer/jwks`;
const RESOURCE = "https://api.cross-app.test/tasks";
const CLIENT_ID = "workload";
const ISSUER = "https://agent.cross-app.test";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function base64url(bytes: Uint8Array) {
  return Buffer.from(bytes).toString("base64url");
}

function encode(value: unknown) {
  return base64url(encoder.encode(JSON.stringify(value)));
}

async function ecKeys() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
}

interface TokenResponse {
  access_token: string;
  issued_token_type: string;
  token_type: string;
  expires_in: number;
  scope: string;
}

describe("JWT bearer and ID-JAG", () => {
  const { db, sqlite } = createTestD1();
  const env = { DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "jwt-bearer-test-auth-secret-0123456789abcdef" } as Env;
  let keys: CryptoKeyPair;
  let publicJwk: JsonWebKey;

  function addGrant(clientId = CLIENT_ID, issuer = ISSUER, key = publicJwk, allowedSubject: string | null = null) {
    return db.prepare(`INSERT INTO jwt_bearer_trust_grants
      (id, name, client_id, issuer, allowed_subject, public_key_jwk, allowed_resources, allowed_scopes,
       allow_user_delegation, created_by, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'admin-user', ?, ?)`)
      .bind(crypto.randomUUID(), clientId, clientId, issuer, allowedSubject, JSON.stringify(key), JSON.stringify([RESOURCE]),
        JSON.stringify(["tasks.read"]), new Date().toISOString(), new Date().toISOString()).run();
  }

  beforeAll(async () => {
    await (await getMigrations(createAuth(env).options, { throwOnUnsafe: false })).runMigrations();
    await ensureApplicationTables(env);
    await ensureJwtBearerSchema(env);
    keys = await ecKeys();
    publicJwk = { ...await crypto.subtle.exportKey("jwk", keys.publicKey), alg: "ES256" };
    await addGrant();
    for (const [id, role, banned] of [["member", "user", 0], ["admin-user", "user, admin", 0], ["banned", "user", 1]] as const) {
      await db.prepare('INSERT INTO "user" (id, name, email, emailVerified, role, banned, createdAt, updatedAt) VALUES (?, ?, ?, 1, ?, ?, ?, ?)')
        .bind(id, id, `${id}@cross-app.test`, role, banned, new Date().toISOString(), new Date().toISOString()).run();
    }
  });

  afterAll(() => sqlite.close());

  async function assertion(overrides: Record<string, unknown> = {}, key = keys.privateKey, alg = "ES256") {
    const now = Math.floor(Date.now() / 1000);
    const header = encode({ alg, typ: "JWT" });
    const claims = encode({ iss: ISSUER, sub: CLIENT_ID, aud: TOKEN_URL, iat: now, exp: now + 180, jti: crypto.randomUUID(), ...overrides });
    const message = `${header}.${claims}`;
    const algorithm = alg === "RS256" ? "RSASSA-PKCS1-v1_5" : { name: "ECDSA", hash: "SHA-256" };
    const signature = alg === "none" ? "" : base64url(new Uint8Array(await crypto.subtle.sign(algorithm, key, encoder.encode(message))));
    return `${message}.${signature}`;
  }

  function exchange(jwt: string, params: Record<string, string> = {}, authorization?: string, bindings = env) {
    const body = new URLSearchParams({ grant_type: JWT_BEARER_GRANT, assertion: jwt, resource: RESOURCE, scope: "tasks.read", ...params });
    return jwtBearerProtocolRoutes.request(TOKEN_URL, { method: "POST", body, headers: authorization ? { authorization } : undefined }, bindings);
  }

  async function expectError(response: Response, error: string, status = 400) {
    expect(response.status).toBe(status);
    expect(await response.json()).toEqual({ error });
    expect(response.headers.get("cache-control")).toBe("no-store");
  }

  async function verifiedToken(response: Response, bindings = env) {
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const body = await response.json() as TokenResponse;
    const [header, payload, signature] = body.access_token.split(".") as [string, string, string];
    const protectedHeader = JSON.parse(decoder.decode(Buffer.from(header, "base64url")));
    const reply = await jwtBearerProtocolRoutes.request(JWKS_URL, {}, bindings);
    expect(reply.status).toBe(200);
    const jwks = await reply.json() as { keys: Array<JsonWebKey & { kid: string }> };
    const jwk = jwks.keys.find((entry) => entry.kid === protectedHeader.kid);
    expect(jwk?.alg).toBe("ES256");
    expect(jwk).not.toHaveProperty("d");
    const verifier = await crypto.subtle.importKey("jwk", jwk!, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifier,
      Uint8Array.from(Buffer.from(signature, "base64url")), encoder.encode(`${header}.${payload}`))).toBe(true);
    return { body, header: protectedHeader, claims: JSON.parse(decoder.decode(Buffer.from(payload, "base64url"))) };
  }

  test("issues an ES256 access token for the workload and audits issuance", async () => {
    const jwt = await assertion({ aud: ["https://other.cross-app.test", `${oidcIssuer(env)}/oauth2/token`] });
    const { body, header, claims } = await verifiedToken(await exchange(jwt));
    expect(header).toMatchObject({ alg: "ES256", typ: "at+jwt" });
    expect(body).toMatchObject({ issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", expires_in: 900, scope: "tasks.read" });
    expect(claims).toMatchObject({ iss: oidcIssuer(env), sub: CLIENT_ID, aud: RESOURCE, client_id: CLIENT_ID, scope: "tasks.read" });
    expect(claims.exp - claims.iat).toBe(900);
    expect(claims).not.toHaveProperty("act");
    const audit = await db.prepare("SELECT event_context FROM audit_events WHERE event_type = 'oauth.jwt_bearer.issue' ORDER BY log_pos DESC LIMIT 1")
      .first<{ event_context: string }>();
    expect(JSON.parse(audit!.event_context)).toMatchObject({ clientId: CLIENT_ID, resource: RESOURCE });
    const signingRow = await db.prepare("SELECT private_jwk_sealed FROM jwt_bearer_signing_key WHERE id = 'active'")
      .first<{ private_jwk_sealed: string }>();
    expect(signingRow?.private_jwk_sealed).toStartWith("auth.v2.");
  });

  test("issues a delegated ID-JAG for an AI agent and identifies the actor", async () => {
    const jwt = await assertion({ sub: "member" });
    const { body, header, claims } = await verifiedToken(await exchange(jwt, { client_id: CLIENT_ID, requested_token_type: ID_JAG_TOKEN_TYPE }));
    expect(header.typ).toBe("oauth-id-jag+jwt");
    expect(body.issued_token_type).toBe(ID_JAG_TOKEN_TYPE);
    expect(claims).toMatchObject({ sub: "member", aud: RESOURCE, act: { sub: CLIENT_ID } });
  });

  test("publishes one stable key and seals it with the configured AEAD key", async () => {
    const separate = createTestD1();
    const bindings = { ...env, DB: separate.db, AEAD_SEALING_KEY: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", SEALED_STORAGE_CIPHER: "aes256gcm" } as Env;
    try {
      await ensureJwtBearerSchema(bindings);
      const responses = await Promise.all([{}, {}].map((init) => jwtBearerProtocolRoutes.request(JWKS_URL, init, bindings)));
      const [first, second] = await Promise.all(responses.map((response) => response.json()));
      expect(first).toEqual(second);
      const row = await separate.db.prepare("SELECT kid, private_jwk_sealed FROM jwt_bearer_signing_key WHERE id = 'active'")
        .first<{ kid: string; private_jwk_sealed: string }>();
      expect(row!.private_jwk_sealed).toStartWith("v2.");
      const opened = await unsealString(bindings, row!.private_jwk_sealed, `workpass:jwt-bearer:${row!.kid}`);
      expect(JSON.parse(opened)).toMatchObject({ kty: "EC", crv: "P-256", d: expect.any(String) });
    } finally {
      separate.sqlite.close();
    }
  });

  test("accepts a pinned RS256 assertion and authenticates registered confidential clients", async () => {
    const rsa = await crypto.subtle.generateKey({
      name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256",
    }, true, ["sign", "verify"]);
    const rsaJwk = { ...await crypto.subtle.exportKey("jwk", rsa.publicKey), alg: "RS256" };
    const secret = "test-secret:+basic";
    const hash = base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(secret))));
    for (const method of ["client_secret_basic", "client_secret_post"] as const) {
      const clientId = `registered-${method}`;
      const issuer = `${ISSUER}/${method}`;
      await addGrant(clientId, issuer, rsaJwk);
      await db.prepare(`INSERT INTO "oauthClient" (id, clientId, clientSecret, redirectUris, tokenEndpointAuthMethod, disabled)
        VALUES (?, ?, ?, '[]', ?, 0)`).bind(clientId, clientId, hash, method).run();
      const jwt = await assertion({ sub: clientId, iss: issuer }, rsa.privateKey, "RS256");
      await expectError(await exchange(jwt, { client_id: clientId }), "invalid_client");
      const params = method === "client_secret_post" ? { client_id: clientId, client_secret: secret } : {};
      const basic = method === "client_secret_basic" ? `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`)}` : undefined;
      const { claims } = await verifiedToken(await exchange(jwt, params, basic));
      expect(claims.sub).toBe(clientId);
    }
  });

  test("rejects concurrent reuse and keeps a replay reservation through expiry skew", async () => {
    const now = Math.floor(Date.now() / 1000);
    const jwt = await assertion({ iat: now - 60, exp: now - 1 });
    const results = await Promise.all([exchange(jwt), exchange(jwt)]);
    expect(results.map((result) => result.status).sort()).toEqual([200, 400]);
    await expectError(results.find((result) => result.status === 400)!, "invalid_grant");
    await cleanupJwtBearerReplay(env);
    await expectError(await exchange(jwt), "invalid_grant");
    await db.prepare("INSERT INTO jwt_bearer_jti_cache (issuer, jti, expires_at) VALUES (?, 'old', ?)")
      .bind(ISSUER, new Date(0).toISOString()).run();
    await cleanupJwtBearerReplay(env);
    expect(await db.prepare("SELECT 1 FROM jwt_bearer_jti_cache WHERE jti = 'old'").first()).toBeNull();
  });

  test("rejects delegated administrator, banned, and missing user accounts", async () => {
    for (const sub of ["admin-user", "banned", "unknown"]) {
      await expectError(await exchange(await assertion({ sub }), { requested_token_type: ID_JAG_TOKEN_TYPE }), "invalid_grant");
    }
  });

  test("rejects unsigned, untrusted, and invalid claims", async () => {
    const otherKeys = await ecKeys();
    for (const jwt of [
      await assertion({}, keys.privateKey, "none"),
      await assertion({}, otherKeys.privateKey),
      await assertion({ jti: "" }),
      await assertion({ aud: `${ORIGIN}/wrong` }),
      await assertion({ exp: Math.floor(Date.now() / 1000) + 301 }),
      await assertion({ iat: Math.floor(Date.now() / 1000) - 60, exp: Math.floor(Date.now() / 1000) - 31 }),
    ]) {
      await expectError(await exchange(jwt), "invalid_grant");
    }
  });

  test("rejects unauthorized resources, scopes, and delegated subjects", async () => {
    const jwt = await assertion();
    await expectError(await exchange(jwt, { resource: "https://untrusted.cross-app.test" }), "invalid_target");
    await expectError(await exchange(jwt, { scope: "tasks.read tasks.write" }), "invalid_scope");
    const issuer = `${ISSUER}/restricted`;
    await addGrant(CLIENT_ID, issuer, publicJwk, "restricted-user");
    await expectError(await exchange(await assertion({ iss: issuer, sub: "member" })), "invalid_grant");
    expect((await exchange(jwt)).status).toBe(200);
  });

  test("rejects a client with a disabled bound application", async () => {
    const clientId = "disabled-bound-client";
    const issuer = `${ISSUER}/disabled`;
    await addGrant(clientId, issuer);
    const now = new Date().toISOString();
    await db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
      VALUES (?, ?, ?, 'oidc', ?, 0, 'admin-user', ?, ?)`)
      .bind(clientId, clientId, clientId, clientId, now, now).run();
    await expectError(await exchange(await assertion({ iss: issuer, sub: clientId })), "invalid_client");
  });

  test("requires administrator authorization for management routes", async () => {
    for (const [method, path] of [
      ["GET", "/cross-app-grants"], ["POST", "/cross-app-grants"], ["PUT", "/cross-app-grants/id"],
      ["DELETE", "/cross-app-grants/id"], ["POST", "/cross-app-grants/id/enable"], ["POST", "/cross-app-grants/id/disable"],
    ]) {
      const response = await jwtBearerAdminRoutes.request(`${ORIGIN}${path}`, { method }, env);
      expect(response.status).toBe(401);
    }
  });
});
