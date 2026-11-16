import { expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { buildCertificateDer, derToPem, fromBase64Url } from "../saml/saml-x509";

test("administrators configure external organizations and all sign-in protocols enforce the allowed apps", async () => {
  const { db: DB } = createTestD1();
  const base = "http://127.0.0.1:8787";
  const password = "TestOnly-7d9Kpw9zL2";
  const env = { DB, AUTH_BASE_URL: base, AUTH_SECRET: "integration-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-012345",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-012345",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true" } as Env;
  const adminCookies = new Map<string, string>();
  const guestCookies = new Map<string, string>();
  let jar = adminCookies;
  async function call(path: string, method = "GET", body?: unknown, headers: Record<string, string> = {}) {
    const h: Record<string, string> = { Origin: base, ...headers };
    if (jar.size) h.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
    if (body !== undefined) h["Content-Type"] = "application/json";
    const response = await worker.fetch(new Request(base + path, { method, headers: h, redirect: "manual", body: body === undefined ? undefined : JSON.stringify(body) }), env, {} as ExecutionContext);
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(";")[0]!, at = pair.indexOf("=");
      if (at > 0) jar.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  }
  const json = async (response: Response) => await response.json() as any;
  const signing = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", signing.publicKey);
  const certificate = derToPem(buildCertificateDer(fromBase64Url(jwk.n!), fromBase64Url(jwk.e!)));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", signing.privateKey));
  const encoded = btoa(String.fromCharCode(...pkcs8));
  Object.assign(env, { SAML_IDP_ENTITY_ID: `${base}/saml/metadata`, SAML_IDP_SIGNING_CERTIFICATE: certificate, SAML_IDP_SIGNING_PRIVATE_KEY: `-----BEGIN PRIVATE KEY-----\n${encoded.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n` });
  expect((await call("/_internal/migrate", "POST", undefined, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
  const bootstrap = await call("/api/admin/bootstrap", "POST", { username: "orgadmin", email: "admin@org.test", name: "Admin", password }, { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` });
  expect(bootstrap.status).toBe(201);
  const ownerId = (await json(bootstrap)).user.id;
  expect((await call("/api/auth/sign-in/username", "POST", { username: "orgadmin", password })).status).toBe(200);
  const createdUser = await call("/api/auth/admin/create-user", "POST", { email: "guest@org.test", name: "Guest", password });
  expect(createdUser.status).toBe(200);
  const guestId = (await json(createdUser)).user.id;
  const callback = "https://wiki.org.test/callback";
  const client = await call("/api/admin/oidc-clients", "POST", { name: "Partner Wiki", applicationType: "web", redirectUris: [callback] });
  expect(client.status).toBe(201);
  const clientId = (await json(client)).client.clientId;
  const entity = "https://files.org.test/metadata";
  const acs = "https://files.org.test/acs";
  const realm = "urn:partner:fed";
  const origin = "https://legacy.org.test";
  await DB.prepare("INSERT INTO saml_service_providers (id, entity_id, acs_url, signing_certificate, enabled) VALUES ('partner-sp', ?, ?, ?, 1)").bind(entity, acs, certificate).run();
  await DB.prepare("INSERT INTO wsfed_relying_parties (id, realm, reply_url, enabled, created_by, created_at) VALUES ('partner-fed', ?, 'https://fed.org.test/reply', 1, ?, ?)").bind(realm, ownerId, new Date().toISOString()).run();
  const swa = await call("/api/admin/swa-applications", "POST", { origin, name: "partner-legacy" });
  expect(swa.status).toBe(201);
  const swaId = (await json(swa)).application.id;
  expect((await call(`/api/admin/swa-applications/${swaId}/enable`, "POST")).status).toBe(200);
  const apps = ["partner-wiki", "partner-files", "partner-fed", "partner-legacy"];
  for (const [id, protocol, binding] of [[apps[0], "oidc", clientId], [apps[1], "saml", entity], [apps[2], "wsfed", realm], [apps[3], "swa", origin]]) {
    await DB.prepare("INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?, '2026-01-01', '2026-01-01')")
      .bind(id, id, id, protocol, binding, ownerId).run();
  }
  expect((await call("/api/admin/accounts", "POST", { name: "invalid", kind: "unknown" })).status).toBe(400);
  expect((await call("/api/admin/accounts", "POST", { name: "invalid", kind: "external", applicationIds: ["unknown"] })).status).toBe(400);
  const organizationResponse = await call("/api/admin/accounts", "POST", { name: "partner", kind: "external", applicationIds: [] });
  expect(organizationResponse.status).toBe(201);
  const account = (await json(organizationResponse)).account;
  expect(account.kind).toBe("external");
  const path = `/api/admin/accounts/${account.id}`;
  expect((await call(path, "PATCH", { kind: "internal" })).status).toBe(400);
  expect((await call(path + "/members", "POST", { userId: guestId, role: "member" })).status).toBe(201);
  expect((await call(path + "/applications", "PUT", { applicationIds: apps }, { Origin: "https://evil.test" })).status).toBe(403);
  expect((await call(path + "/applications", "PUT", { applicationIds: ["unknown"] })).status).toBe(400);
  expect((await json(await call(path))).applicationIds).toEqual([]);
  const internal = (await json(await call("/api/admin/accounts", "POST", { name: "internal" }))).account;
  expect((await call(`/api/admin/accounts/${internal.id}/applications`, "PUT", { applicationIds: apps })).status).toBe(400);

  jar = guestCookies;
  expect((await call("/api/auth/sign-in/email", "POST", { email: "guest@org.test", password })).status).toBe(200);
  expect((await call(path + "/applications", "PUT", { applicationIds: apps })).status).toBe(403);
  const authorize = `/api/auth/oauth2/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: callback, response_type: "code", scope: "openid", state: "s", code_challenge: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", code_challenge_method: "S256" })}`;
  async function samlPath() {
    const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_external-${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${base}/saml/sso" AssertionConsumerServiceURL="${acs}"><saml:Issuer>${entity}</saml:Issuer></samlp:AuthnRequest>`;
    const compressed = new Uint8Array(await new Response(new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
    const signed = `SAMLRequest=${encodeURIComponent(btoa(String.fromCharCode(...compressed)))}&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
    const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signing.privateKey, new TextEncoder().encode(signed)));
    return `/saml/sso?${signed}&Signature=${encodeURIComponent(btoa(String.fromCharCode(...signature)))}`;
  }
  const fedPath = `/wsfed/signin?${new URLSearchParams({ wa: "wsignin1.0", wtrealm: realm })}`;
  async function expectDenied() {
    const oidc = await call(authorize);
    expect(oidc.status).toBe(403);
    expect(await oidc.json()).toMatchObject({ reason: "external_organization_restricted" });
    for (const url of [await samlPath(), fedPath]) {
      const response = await call(url);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ error: expect.any(String) });
    }
    expect((await call("/api/swa/grants", "POST", { origin })).status).toBe(403);
  }
  await expectDenied();
  jar = adminCookies;
  expect((await call(path + "/applications", "PUT", { applicationIds: apps })).status).toBe(200);
  expect((await json(await call(path))).applicationIds.sort()).toEqual([...apps].sort());
  expect(await DB.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'account.applications.update' AND outcome = 'success'").first()).toEqual({ n: 1 });
  jar = guestCookies;
  const oidcAllowed = await call(authorize);
  expect(oidcAllowed.status).toBe(302);
  expect(oidcAllowed.headers.get("location")).not.toContain("access_denied");
  const samlAllowed = await call(await samlPath());
  expect(samlAllowed.status).toBe(200);
  expect(await samlAllowed.text()).toContain('name="SAMLResponse"');
  const fedAllowed = await call(fedPath);
  expect(fedAllowed.status).toBe(200);
  expect(await fedAllowed.text()).toContain('name="wresult"');
  expect((await call("/api/swa/grants", "POST", { origin })).status).toBe(201);
  jar = adminCookies;
  expect((await call(path + `/members/${guestId}`, "DELETE")).status).toBe(200);
  jar = guestCookies;
  await expectDenied();
});
