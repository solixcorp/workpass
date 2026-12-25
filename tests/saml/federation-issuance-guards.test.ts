import { beforeAll, describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { ensureAccountLifecycleGuards } from "../../src/db/account-lifecycle";
import { recordSessionMfaProof } from "../../src/mfa/second-factor";
import { recordAdaptiveMfaExemption } from "../../src/security/pre-auth-network-gate";
import { PROOF_COOKIE, recordLocationProof } from "../../src/security/location-policy";
import { createTestD1 } from "../test-d1";
import { addApprovalDevice } from "../oauth/ciba-device";
import { buildCertificateDer, derToPem, fromBase64Url } from "./saml-x509";
import { createIdp } from "./signature-verifier";
import { openDisclosure, type DisclosureChannel } from "../../src/applications/disclosures";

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

async function call(path: string, init: { method?: string; body?: BodyInit | object; as?: Jar; headers?: Record<string, string>; waitForWork?: boolean } = {}): Promise<Response> {
  const jar = jars[init.as ?? "user"];
  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  if (init.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
  let body: BodyInit | undefined;
  if (init.body instanceof URLSearchParams || typeof init.body === "string") body = init.body;
  else if (init.body !== undefined) { body = JSON.stringify(init.body); headers["Content-Type"] = "application/json"; }
  const pending: Promise<unknown>[] = [];
  const response = await worker.fetch(new Request(`${ORIGIN}${path}`, { method: init.method ?? "GET", headers, body, redirect: "manual" }),
    env, { waitUntil: (work: Promise<unknown>) => { if (init.waitForWork) pending.push(work); }, passThroughOnException: () => {} } as unknown as ExecutionContext);
  for (const work of pending) await work;
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0]!; const at = pair.indexOf("=");
    if (at <= 0) continue;
    const value = pair.slice(at + 1);
    if (value === "") jar.delete(pair.slice(0, at)); else jar.set(pair.slice(0, at), value);
  }
  return response;
}

function authnRequest(passive = false): string {
  return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_g-${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ORIGIN}/saml/sso" AssertionConsumerServiceURL="${SP.acs}"${passive ? ' IsPassive="true"' : ""}><saml:Issuer>${SP.entity}</saml:Issuer></samlp:AuthnRequest>`;
}

async function ssoPath(passive = false): Promise<string> {
  const xml = authnRequest(passive);
  const compressed = new Uint8Array(await new Response(new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
  const signed = `SAMLRequest=${encodeURIComponent(btoa(String.fromCharCode(...compressed)))}&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", spKey.privateKey, new TextEncoder().encode(signed)));
  return `/saml/sso?${signed}&Signature=${encodeURIComponent(btoa(String.fromCharCode(...signature)))}`;
}
const wsfedPath = (wctx?: string) =>
  `/wsfed/signin?wa=wsignin1.0&wtrealm=${encodeURIComponent(REALM)}${wctx === undefined ? "" : `&wctx=${encodeURIComponent(wctx)}`}`;
const swaGrant = () => call("/api/swa/grants", { method: "POST", body: { origin: SWA_ORIGIN } });
const documentHeaders = { Accept: "text/html", "Sec-Fetch-Mode": "navigate" };

function openingPath(response: Response): string {
  expect(response.status).toBe(303);
  const target = new URL(response.headers.get("location")!, ORIGIN);
  expect(target.pathname).toBe("/verify-device");
  expect([...target.searchParams.keys()]).toEqual(["opening"]);
  return `/api/security/app-openings/${target.searchParams.get("opening")}`;
}

const checkOpening = (path: string) => call(path, { method: "POST", body: {} });
const resumeOpening = (path: string) => call(`${path}/resume`, { headers: documentHeaders });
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

async function releasedFields(subject: string, channel: DisclosureChannel) {
  const row = await db.prepare(`SELECT subject, user_id AS userId, channel, digest, sealed_values AS sealedValues
    FROM app_disclosures WHERE subject = ? AND user_id = ? AND channel = ?`).bind(subject, userId, channel)
    .first<Parameters<typeof openDisclosure>[1]>();
  expect(row).not.toBeNull();
  return openDisclosure(env, row!);
}

describe("POST binding pages", () => {
  test("SAML runs only a nonce'd prototype submit", async () => {
    const response = await call(await ssoPath(), { waitForWork: true });
    expect(response.status).toBe(200);
    const nonce = nonceOf(response);
    const html = await response.text();
    expect(html).toContain(`<script nonce="${nonce}">HTMLFormElement.prototype.submit.call(document.forms[0]);</script>`);
    expect(html).not.toContain("onload");
    const assertion = atob(/name="SAMLResponse" value="([^"]+)"/.exec(html)![1]!);
    const nameId = /<saml:NameID[^>]*>([^<]+)<\/saml:NameID>/.exec(assertion)![1];
    expect(await releasedFields(`saml:${SP.entity}`, "saml")).toEqual({ NameID: nameId });
  });

  test("WS-Fed escapes wctx for the attribute and cannot be shadowed by an injected control", async () => {
    const wctx = `x" id="submit" autofocus onfocus="alert(1)`;
    const response = await call(wsfedPath(wctx), { waitForWork: true });
    expect(response.status).toBe(200);
    const nonce = nonceOf(response);
    const html = await response.text();
    expect(html).toContain('name="wctx" value="x&quot; id=&quot;submit&quot; autofocus onfocus=&quot;alert(1)"');
    expect(html).not.toContain('id="submit"');
    expect(html).not.toContain("onload");
    expect(html).toContain(`<script nonce="${nonce}">HTMLFormElement.prototype.submit.call(document.forms[0]);</script>`);
    const nameId = /&lt;saml:NameIdentifier[^&]*(?:&quot;[^&]*)*&gt;([^&]+)&lt;\/saml:NameIdentifier&gt;/.exec(html)?.[1];
    expect(nameId).toBe("ana@guard.test");
    expect(await releasedFields(`wsfed:${REALM}`, "wsfed")).toEqual({ NameIdentifier: nameId });
  });
});

describe("browser application openings", () => {
  test("SAML signed Redirect and IdP menus go through the check while IsPassive does not", async () => {
    await db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, enabled, created_by, created_at, updated_at)
      VALUES ('checked-saml', 'checked-saml', 'Checked SAML', 'saml', ?, 1, 'test', 'test', 'test')`).bind(SP.entity).run();
    const signed = await ssoPath();
    for (const target of [signed, "/saml/login/checked-saml"]) {
      const path = openingPath(await call(target, { headers: documentHeaders }));
      expect((await resumeOpening(path)).status).toBe(409);
      expect((await call(path, { as: "admin" })).status).toBe(410);
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
      const issued = await resumeOpening(path);
      expect(issued.status).toBe(200);
      expect(await issued.text()).toContain('name="SAMLResponse"');
      expect((await resumeOpening(path)).status).toBe(410);
    }
    const passive = await ssoPath(true);
    expect((await call(passive, { headers: documentHeaders })).status).toBe(200);
    const anonymous = await call(await ssoPath(true), { headers: documentHeaders, as: "anon" });
    expect(anonymous.status).toBe(400);
    expect(anonymous.headers.has("location")).toBe(false);
  });

  test("a recent authenticator answer allows a signed passive SAML request under Fingerprint enforcement", async () => {
    const token = await userSessionToken();
    env.FINGERPRINT_SERVER_API_KEY = "test";
    env.FINGERPRINT_BLOCK_SIGN_IN = "true";
    try {
      const refused = await call(await ssoPath(true), { headers: documentHeaders });
      expect(refused.status).toBe(403);
      expect(refused.headers.has("location")).toBe(false);
      expect(await recordSessionMfaProof(env, token, userId, "totp")).toBe(true);
      const accepted = await call(await ssoPath(true), { headers: documentHeaders });
      expect(accepted.status).toBe(200);
      expect(await accepted.text()).toContain('name="SAMLResponse"');
    } finally {
      delete env.FINGERPRINT_SERVER_API_KEY;
      delete env.FINGERPRINT_BLOCK_SIGN_IN;
      await db.batch([
        db.prepare("DELETE FROM session_mfa_proofs WHERE session_token = ?").bind(token),
        db.prepare("DELETE FROM session_mfa_method_proofs WHERE session_token = ?").bind(token),
      ]);
    }
  });

  test("a cross-site SAML POST survives sign-in, device verification and resumption with the original RelayState", async () => {
    await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 0 WHERE id = ?").bind(SP.id).run();
    try {
      const fields = { SAMLRequest: btoa(authnRequest()), RelayState: "space + /" };
      const body = new URLSearchParams({ ...fields, ignored: "ignored input" });
      const response = await call("/saml/sso?extra=ignored", { method: "POST", body, as: "anon", headers: documentHeaders });
      expect(response.status).toBe(303);
      const signIn = new URL(response.headers.get("location")!, ORIGIN);
      const returnTo = signIn.searchParams.get("redirect")!;
      expect(signIn.pathname).toBe("/auth/login");
      const id = returnTo.split("/")[4]!;
      expect(await db.prepare("SELECT COUNT(*) AS n FROM app_openings WHERE id = ?").bind(id).first()).toEqual({ n: 0 });
      const handoff = [...jars.anon].filter(([name]) => name.startsWith(`workpass_saml_${id}_`));
      expect(handoff.map(([name]) => name)).toEqual([`workpass_saml_${id}_0`]);
      expect(handoff[0]![1]).not.toContain("space");
      expect(response.headers.getSetCookie()[0]).toContain(`Path=${returnTo}; Max-Age=300; SameSite=Lax; HttpOnly`);
      expect((await call(returnTo, { headers: documentHeaders })).status).toBe(410);
      for (const [name, value] of handoff) jars.user.set(name, value);
      const taken = await call(returnTo, { headers: documentHeaders });
      expect(taken.headers.getSetCookie()).toContain(`workpass_saml_${id}_0=; Path=${returnTo}; Max-Age=0; SameSite=Lax; HttpOnly`);
      const path = openingPath(taken);
      // The handoff is spent: the same cookies a second time open nothing.
      for (const [name, value] of handoff) jars.user.set(name, value);
      expect((await call(returnTo, { headers: documentHeaders })).status).toBe(410);
      expect(jars.user.has(`workpass_saml_${id}_0`)).toBe(false);
      expect((await resumeOpening(path)).status).toBe(409);
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
      const issued = await resumeOpening(path);
      expect(issued.status).toBe(200);
      expect(await issued.text()).toContain('name="RelayState" value="space + /"');
      expect((await resumeOpening(path)).status).toBe(410);
    } finally {
      await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 1 WHERE id = ?").bind(SP.id).run();
      jars.anon.clear();
    }
  });

  test("anonymous SAML handoffs enforce the form and IPv6 prefix limits and store nothing", async () => {
    await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 0 WHERE id = ?").bind(SP.id).run();
    const post = (ip: string, extra = "") => call("/saml/sso", {
      method: "POST", as: "anon", headers: { ...documentHeaders, "CF-Connecting-IP": ip },
      body: new URLSearchParams({ SAMLRequest: btoa(authnRequest()), extra }),
    });
    try {
      const before = await db.prepare("SELECT COUNT(*) AS n FROM app_openings").first<{ n: number }>();
      expect((await post("2001:db8:1::1", "a".repeat(16 * 1024))).status).toBe(400);
      expect((await post("2001:db8:1::1")).status).toBe(303);
      await db.prepare("UPDATE fingerprint_lookup_limits SET request_count = 30 WHERE budget_key LIKE 'saml_signin_handoff:%/64'").run();
      const prefixLimited = await post("2001:0db8:0001:0000::2");
      expect(prefixLimited.status).toBe(429);
      expect(Number(prefixLimited.headers.get("Retry-After"))).toBeGreaterThan(0);
      // Busy networks never use up anything shared: other addresses still get through.
      for (let network = 2; network < 12; network += 1) {
        for (let index = 0; index < 30; index += 1) expect((await post(`2001:db8:${network}::1`)).status).toBe(303);
        expect((await post(`2001:db8:${network}::2`)).status).toBe(429);
      }
      expect((await post("203.0.113.50")).status).toBe(303);
      expect(await db.prepare("SELECT COUNT(*) AS n FROM app_openings").first()).toEqual(before);
    } finally {
      await db.prepare("DELETE FROM fingerprint_lookup_limits WHERE budget_key LIKE 'saml_signin_handoff:%'").run();
      await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 1 WHERE id = ?").bind(SP.id).run();
      jars.anon.clear();
    }
  });

  test("a SAML handoff cookie opens only its own, untampered, unexpired handoff", async () => {
    await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 0 WHERE id = ?").bind(SP.id).run();
    const hold = async () => {
      jars.anon.clear();
      const response = await call("/saml/sso", { method: "POST", as: "anon", headers: documentHeaders, body: new URLSearchParams({ SAMLRequest: btoa(authnRequest()) }) });
      const returnTo = new URL(response.headers.get("location")!, ORIGIN).searchParams.get("redirect")!;
      const id = returnTo.split("/")[4]!;
      return { returnTo, id, value: jars.anon.get(`workpass_saml_${id}_0`)! };
    };
    const attempt = async (returnTo: string, cookies: Record<string, string>) => {
      for (const [name, value] of Object.entries(cookies)) jars.user.set(name, value);
      const response = await call(returnTo, { headers: documentHeaders });
      for (const name of Object.keys(cookies)) jars.user.delete(name);
      return response.status;
    };
    try {
      const first = await hold();
      const second = await hold();
      // Another handoff's cookie, renamed for this one, does not open.
      expect(await attempt(first.returnTo, { [`workpass_saml_${first.id}_0`]: second.value })).toBe(410);
      const flipped = first.value.slice(0, -2) + (first.value.at(-2) === "A" ? "B" : "A") + first.value.at(-1);
      expect(await attempt(first.returnTo, { [`workpass_saml_${first.id}_0`]: flipped })).toBe(410);
      expect(await attempt(first.returnTo, { [`workpass_saml_${first.id}_0`]: first.value.slice(0, 200) })).toBe(410);
      const realNow = Date.now;
      Date.now = () => realNow() + 301_000;
      try {
        expect(await attempt(second.returnTo, { [`workpass_saml_${second.id}_0`]: second.value })).toBe(410);
      } finally {
        Date.now = realNow;
      }
      expect(await attempt(first.returnTo, { [`workpass_saml_${first.id}_0`]: first.value })).toBe(303);
    } finally {
      await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 1 WHERE id = ?").bind(SP.id).run();
      jars.anon.clear();
    }
  });

  test("a large SAML POST is split over several sealed cookies and comes back whole", async () => {
    await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 0 WHERE id = ?").bind(SP.id).run();
    try {
      jars.anon.clear();
      // Like a signed request carrying its certificate: random base64 that hardly compresses.
      const blob = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(8000))));
      const xml = authnRequest().replace("</samlp:AuthnRequest>", `<samlp:Extensions>${blob.match(/.{1,4000}/g)!.map((part) => `<x:Blob xmlns:x="urn:test:blob">${part}</x:Blob>`).join("")}</samlp:Extensions></samlp:AuthnRequest>`);
      const relayState = "large request + /";
      const body = new URLSearchParams({ SAMLRequest: btoa(xml), RelayState: relayState });
      expect(body.toString().length).toBeGreaterThan(14_000);
      expect(body.toString().length).toBeLessThan(16 * 1024);
      const response = await call("/saml/sso", { method: "POST", as: "anon", headers: documentHeaders, body });
      expect(response.status).toBe(303);
      const returnTo = new URL(response.headers.get("location")!, ORIGIN).searchParams.get("redirect")!;
      const handoff = [...jars.anon].filter(([name]) => name.startsWith("workpass_saml_"));
      expect(handoff.length).toBeGreaterThan(1);
      for (const [name, value] of handoff) {
        expect(name.length + value.length).toBeLessThan(4096);
        jars.user.set(name, value);
      }
      const path = openingPath(await call(returnTo, { headers: documentHeaders }));
      expect(handoff.every(([name]) => !jars.user.has(name))).toBe(true);
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
      const issued = await resumeOpening(path);
      expect(issued.status).toBe(200);
      expect(await issued.text()).toContain('name="RelayState" value="large request + /"');
    } finally {
      await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 1 WHERE id = ?").bind(SP.id).run();
      jars.anon.clear();
    }
  });

  test("WS-Fed and SWA issue only after their own opening has been checked", async () => {
    const federated = openingPath(await call(wsfedPath("round trip"), { headers: documentHeaders }));
    expect((await resumeOpening(federated)).status).toBe(409);
    expect(await (await checkOpening(federated)).json()).toMatchObject({ state: "ready" });
    expect(await (await resumeOpening(federated)).text()).toContain('name="wctx" value="round trip"');
    expect((await resumeOpening(federated)).status).toBe(410);

    await db.prepare(`INSERT INTO applications (id, slug, name, protocol, binding, launch_url, enabled, created_by, created_at, updated_at)
      VALUES ('checked-swa', 'checked-swa', 'Checked SWA', 'swa', ?, ?, 1, 'test', 'test', 'test')`)
      .bind(SWA_ORIGIN, `${SWA_ORIGIN}/login`).run();
    const swa = openingPath(await call("/api/swa/launch/checked-swa", { headers: documentHeaders }));
    expect((await resumeOpening(swa)).status).toBe(409);
    expect(await (await checkOpening(swa)).json()).toMatchObject({ state: "ready" });
    const issued = await resumeOpening(swa);
    expect(issued.status).toBe(303);
    expect(issued.headers.get("location")).toStartWith(`${SWA_ORIGIN}/login#wp_swa_grant=`);
    expect((await resumeOpening(swa)).status).toBe(410);
  });
});

describe("application location proof on resuming a browser sign-in", () => {
  const allowedPlace = { name: "Synthetic A", latitude: 0, longitude: -141, radiusM: 500 };
  const otherPlace = { name: "Synthetic B", latitude: 0, longitude: -142, radiusM: 500 };
  const locationAdmin = "/api/admin/location";
  const rulePath = (binding: string, slug?: string) => `${locationAdmin}/apps/${encodeURIComponent(binding)}${slug ? `?app=${slug}` : ""}`;
  const setRule = (binding: string, ids: string[], mode = "enforce", slug?: string) =>
    call(rulePath(binding, slug), { method: "PUT", as: "admin", body: { placeIds: ids, mode } });
  const adminApp = (slug: string, protocol: string, binding: string, launchUrl?: string) =>
    call("/api/admin/applications", { method: "POST", as: "admin", body: { slug, name: slug, protocol, binding, launchUrl } });
  const adminView = async () => (await call(locationAdmin, { as: "admin" })).json<{
    applications: Array<{ subject: string; name: string; slug: string }>;
    appRules: Array<{ subject: string; mode: string; placeIds: string[] }>;
  }>();

  async function browserProof(place = allowedPlace) {
    const proof = await recordLocationProof(env, { request: new Request(ORIGIN), userId, accuracyM: 20, ...place });
    if (!proof.ok) throw new Error("Test place proof was rejected");
    jars.user.set(PROOF_COOKIE, proof.token);
  }

  async function withPlaces(testPlaces: (id: string) => Promise<void>) {
    try {
      const policy = await call(`${locationAdmin}/policy`, { method: "PUT", as: "admin", body: { mode: "off", signal: "browser", networkMarginKm: 0, maxAccuracyM: 1000, exemptGroups: [] } });
      expect(policy.status).toBe(200);
      const ids = [];
      for (const place of [allowedPlace, otherPlace]) {
        const response = await call(`${locationAdmin}/places`, { method: "POST", as: "admin", body: place });
        expect(response.status).toBe(201);
        ids.push((await response.json<{ place: { id: string } }>()).place.id);
      }
      await testPlaces(ids[0]!);
    } finally {
      jars.user.delete(PROOF_COOKIE);
      for (const table of ["location_app_rules", "location_proofs", "location_places", "location_policy"]) {
        await db.prepare(`DELETE FROM ${table}`).run();
      }
    }
  }

  async function expectNewProof(path: string) {
    const offered = await resumeOpening(path);
    expect(offered.status).toBe(303);
    const url = new URL(offered.headers.get("location")!, ORIGIN);
    expect(url.pathname).toBe("/location");
    expect(url.searchParams.get("redirect")).toBe(`/verify-device?opening=${path.split("/").at(-1)}`);
    expect((await resumeOpening(path)).status).toBe(409);
  }

  test("SAML POST preserves its form, waits for renewed proof, and issues only once", () => withPlaces(async (id) => {
    expect((await adminApp("location-saml", "saml", SP.entity)).status).toBe(201);
    expect((await setRule(`saml:${SP.entity}`, [id])).status).toBe(200);
    await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 0 WHERE id = ?").bind(SP.id).run();
    try {
      const submit = (passive = false) => call("/saml/sso", { method: "POST", headers: documentHeaders,
        body: new URLSearchParams({ SAMLRequest: btoa(authnRequest(passive)), RelayState: "synthetic + / state" }) });
      const passive = await submit(true);
      expect(passive.status).toBe(403);
      expect(passive.headers.get("location")).toBeNull();
      const path = openingPath(await submit());
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "location_required" });
      await browserProof();
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
      await db.prepare("UPDATE location_proofs SET expires_at = '2000-01-01'").run();
      await expectNewProof(path);
      await browserProof();
      expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
      const issued = await resumeOpening(path);
      expect(issued.status).toBe(200);
      expect(await issued.text()).toContain('name="RelayState" value="synthetic + / state"');
      expect((await resumeOpening(path)).status).toBe(410);
    } finally {
      await db.prepare("UPDATE saml_service_providers SET want_authn_requests_signed = 1 WHERE id = ?").bind(SP.id).run();
    }
  }));

  test("WS-Fed withholds the token if the replacement proof is for another place", () => withPlaces(async (id) => {
    expect((await adminApp("location-wsfed", "wsfed", REALM)).status).toBe(201);
    expect((await setRule(`wsfed:${REALM}`, [id])).status).toBe(200);
    const signedOut = await call(wsfedPath(), { headers: documentHeaders, as: "anon" });
    expect(new URL(signedOut.headers.get("location")!, ORIGIN).pathname).toBe("/auth/login");
    await browserProof();
    const path = openingPath(await call(wsfedPath("synthetic context"), { headers: documentHeaders }));
    expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
    jars.user.delete(PROOF_COOKIE);
    await expectNewProof(path);
    await browserProof(otherPlace);
    const denied = await checkOpening(path);
    expect(denied.status).toBe(403);
    expect(await denied.json()).toMatchObject({ error: "location_denied" });
    expect((await resumeOpening(path)).status).toBe(403);

    await browserProof();
    const next = openingPath(await call(wsfedPath("synthetic context"), { headers: documentHeaders }));
    expect(await (await checkOpening(next)).json()).toMatchObject({ state: "ready" });
    expect(await (await resumeOpening(next)).text()).toContain('name="wctx" value="synthetic context"');
  }));

  test("SWA observes or blocks by exact origin and resumes its launch after renewing proof", () => withPlaces(async (id) => {
    const slug = "location-swa";
    const launch = `${SWA_ORIGIN}/login`;
    const subject = `swa:${SWA_ORIGIN}`;
    expect((await adminApp(slug, "swa", SWA_ORIGIN, launch)).status).toBe(201);
    expect((await call(`/api/admin/applications/${slug}/enable`, { method: "POST", as: "admin" })).status).toBe(200);
    expect((await adminView()).applications).toContainEqual({ subject, name: slug, slug });
    expect((await setRule(subject, [id], "observe", slug)).status).toBe(200);
    expect((await swaGrant()).status).toBe(201);
    expect((await setRule(subject, [id], "enforce", slug)).status).toBe(200);
    expect((await adminView()).appRules).toContainEqual(expect.objectContaining({ subject, placeIds: [id], mode: "enforce" }));
    expect((await swaGrant()).status).toBe(403);
    await browserProof();
    const path = openingPath(await call(`/api/swa/launch/${slug}`, { headers: documentHeaders }));
    expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
    jars.user.delete(PROOF_COOKIE);
    await expectNewProof(path);
    await browserProof();
    expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
    const issued = await resumeOpening(path);
    expect(issued.status).toBe(303);
    expect(issued.headers.get("location")).toStartWith(`${launch}#wp_swa_grant=`);
    expect((await resumeOpening(path)).status).toBe(410);

    const grant = await call("/api/swa/grants", { method: "POST", body: { origin: SWA_ORIGIN }, headers: { "Sec-Fetch-Mode": "cors" } });
    expect(grant.status).toBe(428);
    const { openingId } = await grant.json<{ openingId: string }>();
    const jsonPath = `/api/security/app-openings/${openingId}`;
    expect(await (await checkOpening(jsonPath)).json()).toMatchObject({ state: "ready", delivery: "json" });
    jars.user.delete(PROOF_COOKIE);
    const resumeGrant = () => call(`${jsonPath}/resume`, { method: "POST", body: {} });
    const verify = await resumeGrant();
    expect(verify.status).toBe(428);
    expect(await verify.json()).toMatchObject({ state: "location_required", verificationUrl: `/location?redirect=%2Fverify-device%3Fopening%3D${openingId}` });
    await browserProof();
    expect(await (await checkOpening(jsonPath)).json()).toMatchObject({ state: "ready" });
    expect((await resumeGrant()).status).toBe(201);
  }));

  test("an app-scoped write refuses stale SWA bindings even when another app shares the old origin", () => withPlaces(async (id) => {
    const old = `swa:${SWA_ORIGIN}`;
    const slug = "bound-swa";
    const nextOrigin = "https://other.swa.test";
    const next = `swa:${nextOrigin}`;
    const update = (body: object) => call(`/api/admin/applications/${slug}`, { method: "PATCH", as: "admin", body });
    expect((await call("/api/admin/swa-applications", { method: "POST", as: "admin", body: { name: "Other", origin: nextOrigin } })).status).toBe(201);
    const provider = await db.prepare("SELECT id FROM swa_applications WHERE origin = ?").bind(nextOrigin).first<{ id: string }>();
    expect((await adminApp(slug, "swa", SWA_ORIGIN)).status).toBe(201);
    expect((await adminApp("shared-swa-location", "swa", SWA_ORIGIN)).status).toBe(201);
    expect((await setRule(old, [id], "enforce", slug)).status).toBe(200);
    expect((await update({ name: "Renamed" })).status).toBe(200);
    expect((await adminView()).applications).toContainEqual({ slug, subject: old, name: "Renamed" });
    expect((await update({ binding: nextOrigin })).status).toBe(200);
    expect((await adminView()).applications).toContainEqual({ slug, subject: next, name: "Renamed" });
    expect((await setRule(old, [id], "observe", slug)).status).toBe(404);
    expect((await call(rulePath(old, slug), { method: "DELETE", as: "admin" })).status).toBe(404);
    expect((await adminView()).appRules).toContainEqual(expect.objectContaining({ subject: old, mode: "enforce" }));
    expect((await setRule(next, [id], "observe", slug)).status).toBe(200);
    expect((await call(rulePath(next, slug), { method: "DELETE", as: "admin" })).status).toBe(200);
    expect((await call(`/api/admin/swa-applications/${provider!.id}`, { method: "DELETE", as: "admin" })).status).toBe(200);
    expect((await adminView()).applications.some((app) => app.slug === slug)).toBe(false);
    expect((await setRule(next, [id], "observe", slug)).status).toBe(404);
    expect((await call(`/api/admin/applications/${slug}`, { method: "DELETE", as: "admin" })).status).toBe(200);
    expect((await setRule(next, [id], "observe", slug)).status).toBe(404);
  }));

  test("OIDC resumes the original authorize request after renewed proof", () => withPlaces(async (id) => {
    const callback = "https://oidc.guard.test/callback";
    const created = await call("/api/admin/oidc-clients", { method: "POST", as: "admin", body: { name: "Location OIDC", applicationType: "web", redirectUris: [callback] } });
    expect(created.status).toBe(201);
    const { client } = await created.json<{ client: { clientId: string } }>();
    const slug = "location-oidc";
    expect((await adminApp(slug, "oidc", client.clientId)).status).toBe(201);
    expect((await call(`/api/admin/applications/${slug}/enable`, { method: "POST", as: "admin" })).status).toBe(200);
    expect((await setRule(`oidc:${client.clientId}`, [id])).status).toBe(200);
    await browserProof();
    const authorize = `/api/auth/oauth2/authorize?${new URLSearchParams({ client_id: client.clientId, redirect_uri: callback,
      scope: "openid", response_type: "code", state: "synthetic-state", code_challenge: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq", code_challenge_method: "S256" })}`;
    const path = openingPath(await call(authorize, { headers: documentHeaders }));
    expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
    jars.user.delete(PROOF_COOKIE);
    await expectNewProof(path);
    await browserProof();
    expect(await (await checkOpening(path)).json()).toMatchObject({ state: "ready" });
    const issued = await resumeOpening(path);
    expect(issued.status).toBe(302);
    expect(new URL(issued.headers.get("location")!, ORIGIN).pathname).toBe("/consent");
  }));
});

describe("issuance withheld", () => {
  test("SAML, WS-Fed and SWA offer push under the same three freshness settings", async () => {
    const token = await userSessionToken();
    const device = await addApprovalDevice(env, userId);
    const doors = [
      { subject: `saml:${SP.entity}`, open: async () => openingPath(await call(await ssoPath(), { headers: documentHeaders })) },
      { subject: `wsfed:${REALM}`, open: async () => openingPath(await call(wsfedPath(), { headers: documentHeaders })) },
      { subject: `swa:${SWA_ORIGIN}`, open: async () => {
        const response = await call("/api/swa/grants", { method: "POST", body: { origin: SWA_ORIGIN }, headers: { "Sec-Fetch-Mode": "cors" } });
        expect(response.status).toBe(428);
        const { openingId } = await response.json() as { openingId: string };
        return `/api/security/app-openings/${openingId}`;
      } },
    ];
    const clearProof = () => db.batch([
      db.prepare("DELETE FROM session_mfa_proofs WHERE session_token = ?").bind(token),
      db.prepare("DELETE FROM session_mfa_method_proofs WHERE session_token = ?").bind(token),
    ]);
    try {
      for (const { subject, open } of doors) {
        for (const age of [null, 0, 120]) {
          await clearProof();
          await db.prepare(`INSERT INTO app_access_policies (subject, require_mfa, mfa_methods, mfa_max_age_seconds, updated_by, updated_at)
            VALUES (?, 1, 'push', ?, 'test', 'test') ON CONFLICT(subject) DO UPDATE SET mfa_max_age_seconds = excluded.mfa_max_age_seconds`)
            .bind(subject, age).run();
          expect(await recordSessionMfaProof(env, token, userId, "totp")).toBe(true);
          const path = await open();
          expect(await (await checkOpening(path)).json()).toMatchObject({ state: "mfa_required", methods: ["push"], bindFactor: age === 0 });
          await recordSessionMfaProof(env, token, userId, "push");
          if (age === 0) {
            expect(await (await call(path)).json()).toMatchObject({ state: "mfa_required" });
            await db.prepare("UPDATE app_openings SET verified_method = 'push' WHERE id = ?").bind(path.split("/").at(-1)).run();
          }
          expect(await (await call(path)).json()).toMatchObject({ state: "ready" });
        }
      }
    } finally {
      await clearProof();
      await device.revoke();
      for (const { subject } of doors) await db.prepare("DELETE FROM app_access_policies WHERE subject = ?").bind(subject).run();
    }
  });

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
        const asked = openingPath(await call(path, { headers: page }));
        expect(await (await checkOpening(asked)).json()).toMatchObject({ state: "mfa_required", methods: ["hotp"], bindFactor: false });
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
