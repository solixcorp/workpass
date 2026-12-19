import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { upsertClaimReleasePolicy } from "../../src/claims/release-policy";
import { setObjectAttributes } from "../../src/objects/attributes";
import { createTestD1 } from "../test-d1";
import { buildCertificateDer, derToPem, fromBase64Url } from "./saml-x509";
import { ASSERTION_NS, createIdp, verifyAsServiceProvider, type Idp } from "./signature-verifier";

/**
 * Per-application SAML attribute mapping, end to end: the administrator routes
 * write the mapping, /saml/sso issues a real signed Response, and every
 * released Assertion is verified by the same exclusive-C14N verifier the
 * interop test uses (never by byte comparison).
 */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Mapping-7d9Kpw9zL2xQ";
const ATTRIBUTE_FORMAT_URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
const ATTRIBUTE_FORMAT_BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
const MISSING_TABLE = "D1_ERROR: no such table: saml_attribute_mappings: SQLITE_ERROR";
const TEAM_CLAIM = `${ORIGIN}/claims/attributes/team`;

type Jar = "admin" | "user" | "anon";
interface ReleasedAttribute { name: string; nameFormat: string | null; values: string[] }

const { db, sqlite } = createTestD1();
const env = {
  DB: db, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
  ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
  ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
  ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
  AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
} as unknown as Env;
const jars: Record<Jar, Map<string, string>> = { admin: new Map(), user: new Map(), anon: new Map() };
const realDb = db;

let idp: Idp;
let spKey: CryptoKeyPair;
let spCertificate = "";
let adminId = "";
let userId = "";

async function call(path: string, init?: { method?: string; body?: unknown; as?: Jar; headers?: Record<string, string> }): Promise<Response> {
  const jar = jars[init?.as ?? "admin"];
  const headers: Record<string, string> = { ...(init?.headers ?? {}) };
  if (jar.size) headers.Cookie = [...jar].map(([key, value]) => `${key}=${value}`).join("; ");
  if (init?.method && init.method !== "GET" && !headers.Origin) headers.Origin = ORIGIN;
  if (init?.body !== undefined) headers["Content-Type"] = "application/json";
  const response = await worker.fetch(new Request(`${ORIGIN}${path}`, {
    method: init?.method ?? "GET", headers, redirect: "manual",
    body: init?.body === undefined ? undefined : JSON.stringify(init.body),
  }), env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
  for (const cookie of response.headers.getSetCookie()) {
    const pair = cookie.split(";")[0]!;
    const at = pair.indexOf("=");
    if (at <= 0) continue;
    const value = pair.slice(at + 1);
    if (value === "") jar.delete(pair.slice(0, at)); else jar.set(pair.slice(0, at), value);
  }
  return response;
}
const json = async (response: Response) => (await response.json()) as any;

async function addProvider(id: string, entityId: string, enabled = 1): Promise<void> {
  await realDb.prepare("INSERT INTO saml_service_providers (id, entity_id, acs_url, signing_certificate, enabled) VALUES (?, ?, ?, ?, ?)")
    .bind(id, entityId, `${entityId.replace("/metadata", "")}/acs`, spCertificate, enabled).run();
}
async function addApplication(slug: string, binding: string | null, protocol = "saml"): Promise<void> {
  await realDb.prepare("INSERT INTO applications (id, slug, name, protocol, binding, launch_url, enabled, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, '2026-01-01', '2026-01-01')")
    .bind(slug, slug, `Name of ${slug}`, protocol, binding, protocol === "bookmark" ? "https://bookmark.example.test/" : null, adminId).run();
}
async function insertRow(providerId: string, position: number, source: string, name: string): Promise<void> {
  await realDb.prepare("INSERT INTO saml_attribute_mappings (provider_id, position, source, attribute_name, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(providerId, position, source, name, adminId, "2026-01-01T00:00:00Z").run();
}
const rowsOf = async (providerId: string) => (await realDb.prepare(
  "SELECT position, source, attribute_name AS name FROM saml_attribute_mappings WHERE provider_id = ? ORDER BY position",
).bind(providerId).all<{ position: number; source: string; name: string }>()).results;
const putMapping = (slug: string, mappings: unknown, as: Jar = "admin") =>
  call(`/api/admin/applications/${slug}/saml-attributes`, { method: "PUT", body: { mappings }, as });

const A = { id: "sp-a", entity: "https://a.sp.test/metadata", acs: "https://a.sp.test/acs", slug: "app-a" };
const B = { id: "sp-b", entity: "https://b.sp.test/metadata", acs: "https://b.sp.test/acs", slug: "app-b" };

async function ssoPath(entity: string, acs: string): Promise<string> {
  const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_map-${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ORIGIN}/saml/sso" AssertionConsumerServiceURL="${acs}"><saml:Issuer>${entity}</saml:Issuer></samlp:AuthnRequest>`;
  const compressed = new Uint8Array(await new Response(new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
  const signed = `SAMLRequest=${encodeURIComponent(btoa(String.fromCharCode(...compressed)))}&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
  const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", spKey.privateKey, new TextEncoder().encode(signed)));
  return `/saml/sso?${signed}&Signature=${encodeURIComponent(btoa(String.fromCharCode(...signature)))}`;
}

function releasedAttributes(signedAssertion: string): ReleasedAttribute[] {
  const doc = new DOMParser().parseFromString(signedAssertion, "text/xml");
  const nodes = doc.getElementsByTagNameNS(ASSERTION_NS, "Attribute");
  const out: ReleasedAttribute[] = [];
  for (let index = 0; index < nodes.length; index += 1) {
    const node = nodes[index]!;
    const values = node.getElementsByTagNameNS(ASSERTION_NS, "AttributeValue");
    out.push({
      name: node.getAttribute("Name")!,
      nameFormat: node.getAttribute("NameFormat"),
      values: Array.from({ length: values.length }, (_, at) => values[at]!.textContent ?? ""),
    });
  }
  return out;
}

interface Issued { xml: string; signed: string; attributes: ReleasedAttribute[]; hasStatement: boolean }

/** Signs in through /saml/sso and requires the Assertion to verify against the configured IdP certificate. */
async function issue(sp: { entity: string; acs: string }): Promise<Issued> {
  const response = await call(await ssoPath(sp.entity, sp.acs), { as: "user" });
  const html = await response.text();
  const match = /name="SAMLResponse" value="([^"]+)"/.exec(html);
  expect({ status: response.status, issued: match !== null }).toEqual({ status: 200, issued: true });
  const xml = new TextDecoder().decode(Uint8Array.from(atob(match![1]!), (char) => char.charCodeAt(0)));
  const verified = verifyAsServiceProvider(xml, env.SAML_IDP_SIGNING_CERTIFICATE as string);
  expect(verified.reason).toBe("ok");
  expect(verified.accepted).toBe(true);
  expect(verified.referenceUris).toEqual([`#${verified.assertionId}`]);
  const signed = verified.signedXml!;
  return { xml, signed, attributes: releasedAttributes(signed), hasStatement: signed.includes("<saml:AttributeStatement") };
}
const attributesOf = async (sp: { entity: string; acs: string }) => (await issue(sp)).attributes;

interface DbHooks {
  log?: string[];
  fail?: (sql: string) => Error | null;
  rewrite?: (sql: string, row: Record<string, unknown>) => Record<string, unknown>;
}

/** Swaps env.DB for a wrapper that records statements, injects errors or rewrites rows. */
async function withDb<T>(hooks: DbHooks, run: () => Promise<T>): Promise<T> {
  const wrapStatement = (statement: any, sql: string): any => new Proxy(statement, {
    get(target, property) {
      if (property === "bind") return (...args: unknown[]) => wrapStatement(target.bind(...args), sql);
      if (property === "first" || property === "all" || property === "run" || property === "raw") {
        return async (...args: unknown[]) => {
          const error = hooks.fail?.(sql);
          if (error) throw error;
          const result = await target[property](...args);
          if (!hooks.rewrite || (property !== "first" && property !== "all")) return result;
          if (property === "first") return result && !args.length ? hooks.rewrite(sql, result) : result;
          return { ...result, results: result.results.map((row: Record<string, unknown>) => hooks.rewrite!(sql, row)) };
        };
      }
      const value = target[property];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const wrapped = {
    prepare: (sql: string) => { hooks.log?.push(sql); return wrapStatement(realDb.prepare(sql), sql); },
    batch: (statements: unknown[]) => realDb.batch(statements as never),
    exec: (sql: string) => realDb.exec(sql),
  } as unknown as D1Database;
  (env as { DB: D1Database }).DB = wrapped;
  try { return await run(); } finally { (env as { DB: D1Database }).DB = realDb; }
}
const missingTable = (message = MISSING_TABLE): DbHooks["fail"] =>
  (sql) => (/saml_attribute_mappings/.test(sql) ? new Error(message) : null);

function setFlags(on: boolean): void {
  Object.assign(env, { ENABLE_ATTRIBUTE_CLAIMS: on ? "true" : undefined, ENABLE_ACCOUNT_CLAIMS: on ? "true" : undefined });
}

const FULL = [
  { source: "name", name: "displayName" },
  { source: "phoneNumber", name: "mobile" },
  { source: "telegramUsername", name: "telegramUsername" },
];

beforeAll(async () => {
  idp = await createIdp();
  spKey = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"]) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", spKey.publicKey);
  spCertificate = derToPem(buildCertificateDer(fromBase64Url(jwk.n!), fromBase64Url(jwk.e!)));
  Object.assign(env, {
    SAML_IDP_ENTITY_ID: `${ORIGIN}/saml/metadata`,
    SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate,
    SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem,
  });
  expect((await call("/_internal/migrate", { method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
  adminId = (await json(await call("/api/admin/bootstrap", {
    method: "POST", as: "anon", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
    body: { email: "admin@map.test", name: "Admin", username: "mapadmin", password: PASSWORD },
  }))).user.id;
  expect((await call("/api/auth/sign-in/username", { method: "POST", body: { username: "mapadmin", password: PASSWORD } })).status).toBe(200);
  const created = await call("/api/auth/admin/create-user", { method: "POST", body: { email: "ana@map.test", name: "Ana", password: PASSWORD } });
  expect(created.status).toBe(200);
  userId = (await json(created)).user.id;
  expect((await call("/api/auth/sign-in/email", { method: "POST", as: "user", body: { email: "ana@map.test", password: PASSWORD } })).status).toBe(200);
  await addProvider(A.id, A.entity);
  await addProvider(B.id, B.entity);
  await addApplication(A.slug, A.entity);
  await addApplication(B.slug, B.entity);
});

afterAll(() => setFlags(false));

beforeEach(async () => {
  setFlags(false);
  await realDb.prepare("DELETE FROM saml_attribute_mappings").run().catch(() => {});
  await realDb.prepare("DELETE FROM claim_release_policies").run();
  await realDb.prepare('UPDATE "user" SET name = ?, "phoneNumber" = ?, "phoneNumberVerified" = 0, telegramUsername = ? WHERE id = ?')
    .bind("김솔릭스", "01012345678", "Solix_dev", userId).run();
});

describe("released attributes", () => {
  test("21. a mapped name, phone and Telegram username go out under exactly those Names with the basic NameFormat", async () => {
    expect((await putMapping(A.slug, FULL)).status).toBe(200);
    const issued = await issue(A);
    expect(issued.attributes).toEqual([
      { name: "displayName", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["김솔릭스"] },
      { name: "mobile", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["+821012345678"] },
      { name: "telegramUsername", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["Solix_dev"] },
    ]);
  });

  test("21. only the mapped sources are released", async () => {
    await putMapping(A.slug, [{ source: "telegramUsername", name: "tg" }]);
    const issued = await issue(A);
    expect(issued.attributes).toEqual([{ name: "tg", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["Solix_dev"] }]);
    expect(issued.xml).not.toContain("+8210");
    expect(issued.xml).not.toContain("김솔릭스");
  });

  test("22. a uri-shaped Name gets the uri NameFormat, a bare one the basic format, in one statement", async () => {
    await putMapping(A.slug, [
      { source: "name", name: "urn:oid:2.5.4.42" },
      { source: "email", name: "urn:oid:0.9.2342.19200300.100.1.3" },
      { source: "email", name: "mail" },
      { source: "name", name: "https://sp.example.test/attrs/full-name" },
    ]);
    const attributes = await attributesOf(A);
    const byName = Object.fromEntries(attributes.map((attribute) => [attribute.name, attribute]));
    expect(attributes).toHaveLength(4);
    expect(byName["urn:oid:2.5.4.42"]).toEqual({ name: "urn:oid:2.5.4.42", nameFormat: ATTRIBUTE_FORMAT_URI, values: ["김솔릭스"] });
    expect(byName["urn:oid:0.9.2342.19200300.100.1.3"]!.nameFormat).toBe(ATTRIBUTE_FORMAT_URI);
    expect(byName["urn:oid:0.9.2342.19200300.100.1.3"]!.values).toEqual(["ana@map.test"]);
    expect(byName["https://sp.example.test/attrs/full-name"]!.nameFormat).toBe(ATTRIBUTE_FORMAT_URI);
    expect(byName.mail).toEqual({ name: "mail", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["ana@map.test"] });
  });

  test("23. without mapping rows and with the flags unset the assertion has no AttributeStatement", async () => {
    const issued = await issue(A);
    expect(issued.hasStatement).toBe(false);
    expect(issued.xml).not.toContain("AttributeStatement");
  });

  async function releaseWithFlagsAndPolicy(): Promise<ReleasedAttribute[]> {
    setFlags(true);
    await setObjectAttributes(env, "user", userId, { team: "R&D <core>" }, adminId);
    await upsertClaimReleasePolicy(env, { subject: `saml:${A.entity}`, allowAccountClaims: true, allowUserAttributes: true, attributeAllowlist: ["team"] }, adminId);
    return await attributesOf(A);
  }

  test("24. without mapping rows, flags and a policy row release the same Names, NameFormats and values as before", async () => {
    const expected = [{ name: TEAM_CLAIM, nameFormat: ATTRIBUTE_FORMAT_URI, values: ["R&D <core>"] }];
    expect(await releaseWithFlagsAndPolicy()).toEqual(expected);
  });

  test("24. a mapping on another registration changes nothing for a registration without one", async () => {
    const expected = await releaseWithFlagsAndPolicy();
    expect((await putMapping(B.slug, FULL)).status).toBe(200);
    expect(await attributesOf(A)).toEqual(expected);
    // B has no policy row, so the flags release the team claim to it as they always did.
    expect((await attributesOf(B)).map((attribute) => attribute.name)).toEqual(["displayName", TEAM_CLAIM, "mobile", "telegramUsername"]);
  });

  test("25. with saml_attribute_mappings absent the AttributeStatement equals the previous output and user is not read", async () => {
    const expected = await releaseWithFlagsAndPolicy();
    expect(expected).toHaveLength(1);
    for (const message of [MISSING_TABLE, "no such table: saml_attribute_mappings", "D1_ERROR: no such table: main.saml_attribute_mappings: SQLITE_ERROR"]) {
      const log: string[] = [];
      const absent = await withDb({ log, fail: missingTable(message) }, () => attributesOf(A));
      expect(absent).toEqual(expected);
      expect(log.some((sql) => /saml_attribute_mappings/.test(sql))).toBe(true);
      expect(log.filter((sql) => /telegramUsername/.test(sql))).toEqual([]);
    }
    setFlags(false);
    const log: string[] = [];
    const bare = await withDb({ log, fail: missingTable() }, () => issue(A));
    expect(bare.hasStatement).toBe(false);
    expect(log.filter((sql) => /telegramUsername/.test(sql))).toEqual([]);
  });

  test("25. with the table present and empty, the user row is not read for the mapping either", async () => {
    const log: string[] = [];
    const issued = await withDb({ log }, () => issue(A));
    expect(issued.hasStatement).toBe(false);
    expect(log.filter((sql) => /telegramUsername/.test(sql))).toEqual([]);
  });

  test("25. any other read error stops the issue and no assertion leaves", async () => {
    await putMapping(A.slug, FULL);
    for (const message of [
      "D1_ERROR: database disk image is malformed: SQLITE_CORRUPT",
      "D1_ERROR: no such table: saml_attribute_mappings_old: SQLITE_ERROR",
      "D1_ERROR: no such table: other.saml_attribute_mappings: SQLITE_ERROR",
      "something failed: no such table: saml_attribute_mappings",
    ]) {
      const response = await withDb({ fail: missingTable(message) }, async () => call(await ssoPath(A.entity, A.acs), { as: "user" }));
      expect(response.status).toBe(500);
      expect(await response.text()).not.toContain("SAMLResponse");
    }
    const userRead = await withDb({ fail: (sql) => (/telegramUsername FROM "user"/.test(sql) ? new Error("D1_ERROR: database is locked") : null) }, async () => call(await ssoPath(A.entity, A.acs), { as: "user" }));
    expect(userRead.status).toBe(500);
    expect(await userRead.text()).not.toContain("SAMLResponse");
  });

  test("26. a stored 010 number goes out as +82, verified or not", async () => {
    await putMapping(A.slug, [{ source: "phoneNumber", name: "mobile" }]);
    for (const verified of [0, 1]) {
      await realDb.prepare('UPDATE "user" SET "phoneNumberVerified" = ? WHERE id = ?').bind(verified, userId).run();
      expect(await attributesOf(A)).toEqual([{ name: "mobile", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["+821012345678"] }]);
    }
  });

  test("26. a stored number that is not 010 plus eight digits releases no phone attribute", async () => {
    await putMapping(A.slug, [{ source: "phoneNumber", name: "mobile" }, { source: "name", name: "displayName" }]);
    for (const stored of ["+821012345678", "0212345678", "010-1234-5678", "010123456789", "01112345678", " 01012345678"]) {
      await realDb.prepare('UPDATE "user" SET "phoneNumber" = ? WHERE id = ?').bind(stored, userId).run();
      expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["displayName"]);
    }
  });

  test("27. null and blank values produce no Attribute and no empty AttributeValue", async () => {
    await realDb.prepare('UPDATE "user" SET "phoneNumber" = NULL, telegramUsername = NULL WHERE id = ?').bind(userId).run();
    await putMapping(A.slug, FULL);
    const issued = await issue(A);
    expect(issued.attributes.map((attribute) => attribute.name)).toEqual(["displayName"]);
    expect(issued.signed.match(/<saml:AttributeValue/g)).toHaveLength(1);
    expect(issued.signed).not.toMatch(/<saml:AttributeValue[^>]*><\/saml:AttributeValue>/);
    expect(issued.signed).not.toMatch(/<saml:AttributeValue[^>]*\/>/);

    for (const blank of ["", "   ", "\t\n "]) {
      await realDb.prepare('UPDATE "user" SET name = ?, telegramUsername = ? WHERE id = ?').bind(blank, blank, userId).run();
      const none = await issue(A);
      expect(none.hasStatement).toBe(false);
      expect(none.xml).not.toContain("AttributeStatement");
    }
  });

  test("28. mapped attributes go out with the flags unset and with a deny-all policy row", async () => {
    await putMapping(A.slug, FULL);
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["displayName", "mobile", "telegramUsername"]);

    setFlags(true);
    await setObjectAttributes(env, "user", userId, { team: "core" }, adminId);
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["displayName", "mobile", TEAM_CLAIM, "telegramUsername"].sort((a, b) => a.localeCompare(b)));
    await upsertClaimReleasePolicy(env, {
      subject: `saml:${A.entity}`, allowAccountClaims: false, allowUserAttributes: false, attributeAllowlist: [],
      allowAccountAttributes: false, allowGroupAttributes: false,
    }, adminId);
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["displayName", "mobile", "telegramUsername"]);
  });

  test("29. a name with a carriage return, a control character or a non-character is omitted and the assertion still verifies", async () => {
    await putMapping(A.slug, [{ source: "name", name: "displayName" }, { source: "telegramUsername", name: "telegramUsername" }]);
    for (const bad of ["Kim\rLee", "Kim\r\nLee", "Kim\u0001Lee", "Kim\u000bLee", "Kim\uFFFELee", "Kim\uFFFFLee", "Kim\u0085Lee", "Kim\u2028Lee"]) {
      await realDb.prepare('UPDATE "user" SET name = ? WHERE id = ?').bind(bad, userId).run();
      expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["telegramUsername"]);
    }
  });

  test("29. a name with an unpaired surrogate is omitted and the assertion still verifies", async () => {
    await putMapping(A.slug, [{ source: "name", name: "displayName" }, { source: "telegramUsername", name: "telegramUsername" }]);
    // SQLite text cannot hold a lone surrogate, so the row is rewritten on the way out of the database.
    for (const bad of ["Kim\uD800Lee", "Kim\uDC00Lee", "Lee\uD83D"]) {
      const rewrite: DbHooks["rewrite"] = (sql, row) => (/telegramUsername FROM "user"/.test(sql) && "name" in row ? { ...row, name: bad } : row);
      const released = await withDb({ rewrite }, () => attributesOf(A));
      expect(released.map((attribute) => attribute.name)).toEqual(["telegramUsername"]);
    }
    const paired = await withDb({ rewrite: (sql, row) => (/telegramUsername FROM "user"/.test(sql) && "name" in row ? { ...row, name: "Kim 😀" } : row) }, () => attributesOf(A));
    expect(paired.find((attribute) => attribute.name === "displayName")!.values).toEqual(["Kim 😀"]);
  });

  test("29. values with markup, quotes, tabs, newlines and Korean text arrive intact in the verified assertion", async () => {
    await putMapping(A.slug, [{ source: "name", name: "displayName" }]);
    for (const value of ["R&D <core> \"q\" 'z' ]]> &amp;", "Kim\tLee\nPark", " 김 솔릭스 ", "𠮷野家 😀", "\u007f\u2029\u00a0end"]) {
      await realDb.prepare('UPDATE "user" SET name = ? WHERE id = ?').bind(value, userId).run();
      expect(await attributesOf(A)).toEqual([{ name: "displayName", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: [value] }]);
    }
  });

  test("30. a row with a Name the existing release already uses leaves only the existing attribute", async () => {
    setFlags(true);
    await setObjectAttributes(env, "user", userId, { team: "core" }, adminId);
    await insertRow(A.id, 0, "name", TEAM_CLAIM);
    await insertRow(A.id, 1, "telegramUsername", "tg");
    const attributes = await attributesOf(A);
    expect(attributes).toEqual([
      { name: TEAM_CLAIM, nameFormat: ATTRIBUTE_FORMAT_URI, values: ["core"] },
      { name: "tg", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["Solix_dev"] },
    ]);
  });

  test("30. a Name that only looks like an existing one is dropped, and system Names are never taken without the flags", async () => {
    setFlags(true);
    await setObjectAttributes(env, "user", userId, { team: "core" }, adminId);
    await insertRow(A.id, 0, "name", TEAM_CLAIM.replace("127.0.0.1", "127.0.0.1\u200b"));
    await insertRow(A.id, 1, "email", "tg");
    expect((await attributesOf(A)).map((attribute) => attribute.name).sort()).toEqual(["tg", TEAM_CLAIM].sort());
    setFlags(false);
    await realDb.prepare("DELETE FROM saml_attribute_mappings").run();
    await insertRow(A.id, 0, "name", "entitlements");
    await insertRow(A.id, 1, "name", `${ORIGIN}/claims/active-account-name`);
    await insertRow(A.id, 2, "telegramUsername", "tg");
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["tg"]);
  });

  test("31. a mapping on one registration leaves the assertion for another registration unchanged", async () => {
    await putMapping(A.slug, FULL);
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["displayName", "mobile", "telegramUsername"]);
    const other = await issue(B);
    expect(other.hasStatement).toBe(false);
    expect(other.xml).not.toContain("+8210");
    expect(other.xml).not.toContain("Solix_dev");
    expect(other.xml).not.toContain("김솔릭스");
  });

  test("32. rows whose stored Name breaks the Name rule are skipped", async () => {
    const bad = ["a b", " lead", "trail ", "x".repeat(257), "a\u0001b", "a\u007fb", "a\uFFFEb", "a\uFFFFb", "a:b\u0085c", "a:b\u2028c", "1abc", "-abc", "a:", "a\nb", "a<b c", "héllo"];
    for (const [position, name] of bad.entries()) await insertRow(A.id, position, "name", name);
    await insertRow(A.id, bad.length, "phoneNumber", "ok_name");
    await insertRow(A.id, bad.length + 1, "avatar", "from.avatar");
    expect(await attributesOf(A)).toEqual([{ name: "ok_name", nameFormat: ATTRIBUTE_FORMAT_BASIC, values: ["+821012345678"] }]);
  });

  test("32. a stored source outside the enum is skipped and a source may repeat under different names", async () => {
    await insertRow(A.id, 0, "email", "mail");
    await insertRow(A.id, 1, "email", "urn:oid:0.9.2342.19200300.100.1.3");
    await insertRow(A.id, 2, "avatar", "photo");
    expect((await attributesOf(A)).map((attribute) => attribute.name)).toEqual(["mail", "urn:oid:0.9.2342.19200300.100.1.3"]);
  });
});

describe("administrator routes", () => {
  test("GET lists the sources and the mappings in position order, PUT replaces and clears", async () => {
    const empty = await json(await call(`/api/admin/applications/${A.slug}/saml-attributes`));
    expect(empty).toEqual({ sources: ["name", "email", "phoneNumber", "telegramUsername", "picture"], mappings: [], sharedWith: [] });
    const put = await putMapping(A.slug, [
      { source: "telegramUsername", name: "tg" },
      { source: "name", name: " displayName " },
      { source: "name", name: "urn:oid:2.5.4.42" },
    ]);
    expect(put.status).toBe(200);
    const expected = {
      sources: ["name", "email", "phoneNumber", "telegramUsername", "picture"],
      mappings: [{ source: "telegramUsername", name: "tg" }, { source: "name", name: "displayName" }, { source: "name", name: "urn:oid:2.5.4.42" }],
      sharedWith: [],
    };
    expect(await json(put)).toEqual(expected);
    expect(await json(await call(`/api/admin/applications/${A.slug}/saml-attributes`))).toEqual(expected);
    expect((await rowsOf(A.id)).map((row) => [row.position, row.source, row.name])).toEqual([[0, "telegramUsername", "tg"], [1, "name", "displayName"], [2, "name", "urn:oid:2.5.4.42"]]);
    expect((await json(await putMapping(A.slug, [{ source: "email", name: "mail" }]))).mappings).toEqual([{ source: "email", name: "mail" }]);
    expect(await rowsOf(A.id)).toHaveLength(1);
    expect((await json(await putMapping(A.slug, []))).mappings).toEqual([]);
    expect(await rowsOf(A.id)).toEqual([]);
  });

  test("GET and PUT answer 404 for an unknown app, 409 for a non-SAML app and 404 for a missing provider", async () => {
    await addApplication("bookmark-x", null, "bookmark");
    await addApplication("orphan-x", "https://nobody.sp.test/metadata");
    for (const [slug, status, error] of [
      ["no-such-app", 404, "앱을 찾을 수 없습니다."],
      ["bookmark-x", 409, "SAML 앱이 아닙니다."],
      ["orphan-x", 404, "SAML 서비스 제공자를 찾을 수 없습니다."],
    ] as const) {
      const read = await call(`/api/admin/applications/${slug}/saml-attributes`);
      expect([read.status, (await json(read)).error]).toEqual([status, error]);
      const write = await putMapping(slug, FULL);
      expect([write.status, (await json(write)).error]).toEqual([status, error]);
    }
  });

  const nameOf = (index: number) => ({ source: "name", name: `n${index}` });
  const REJECTIONS: Array<{ title: string; mappings: unknown; reason: string; error: string; index?: number }> = [
    { title: "a duplicate Name", mappings: [{ source: "name", name: "displayName" }, { source: "email", name: "displayName" }], reason: "duplicate_name", error: "같은 속성 이름이 두 번 있습니다.", index: 1 },
    { title: "entitlements", mappings: [{ source: "name", name: "ok" }, { source: "name", name: "entitlements" }], reason: "reserved_name", error: "이 속성 이름은 시스템이 이미 씁니다.", index: 1 },
    { title: "a Name under the claim namespace", mappings: [{ source: "name", name: `${ORIGIN}/claims/x` }], reason: "reserved_name", error: "이 속성 이름은 시스템이 이미 씁니다.", index: 0 },
    { title: "a source outside the enum", mappings: [{ source: "avatar", name: "photo" }], reason: "unknown_source", error: "알 수 없는 원본 항목입니다.", index: 0 },
    { title: "a control character", mappings: [{ source: "name", name: "a\u0001b" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "a tab inside the Name", mappings: [{ source: "name", name: "a\tb" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "U+FFFE", mappings: [{ source: "name", name: "a\uFFFEb" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "U+0085", mappings: [{ source: "name", name: "urn:a:b\u0085c" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "U+2028", mappings: [{ source: "name", name: "urn:a:b\u2028c" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "U+FFFF", mappings: [{ source: "name", name: "a\uFFFFb" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "an unpaired high surrogate", mappings: [{ source: "name", name: "a\uD800b" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "an unpaired low surrogate", mappings: [{ source: "name", name: "urn:a:\uDC00" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "a Name with a space", mappings: [{ source: "name", name: "display name" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "257 characters", mappings: [{ source: "name", name: "a".repeat(257) }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "an empty Name", mappings: [{ source: "name", name: "   " }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "a Name starting with a digit", mappings: [{ source: "name", name: "1abc" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "a scheme with nothing after the colon", mappings: [{ source: "name", name: "urn:" }], reason: "invalid_name", error: "속성 이름이 올바르지 않습니다.", index: 0 },
    { title: "a Name that is not a string", mappings: [{ source: "name", name: 5 }], reason: "invalid_body", error: "요청 형식이 올바르지 않습니다.", index: 0 },
    { title: "a source that is not a string", mappings: [{ source: 1, name: "a" }], reason: "invalid_body", error: "요청 형식이 올바르지 않습니다.", index: 0 },
    { title: "an entry that is not an object", mappings: [{ source: "name", name: "a" }, "name"], reason: "invalid_body", error: "요청 형식이 올바르지 않습니다.", index: 1 },
    { title: "mappings that is not an array", mappings: { source: "name", name: "a" }, reason: "invalid_body", error: "요청 형식이 올바르지 않습니다." },
    { title: "33 entries", mappings: Array.from({ length: 33 }, (_, index) => nameOf(index)), reason: "too_many", error: "속성은 32개까지 보낼 수 있습니다." },
  ];
  for (const rejection of REJECTIONS) {
    test(`33. ${rejection.title} gets 400 ${rejection.reason} and stores nothing`, async () => {
      await insertRow(A.id, 0, "email", "keep");
      const response = await putMapping(A.slug, rejection.mappings);
      expect(response.status).toBe(400);
      expect(await json(response)).toEqual({ error: rejection.error, reason: rejection.reason, ...(rejection.index === undefined ? {} : { index: rejection.index }) });
      expect(await rowsOf(A.id)).toEqual([{ position: 0, source: "email", name: "keep" }]);
    });
  }

  test("33. a body that is not an object is invalid_body, and the accepted edges are accepted", async () => {
    for (const body of [null, [], "x", { mapping: [] }]) {
      const response = await call(`/api/admin/applications/${A.slug}/saml-attributes`, { method: "PUT", body });
      expect([response.status, (await json(response)).reason]).toEqual([400, "invalid_body"]);
    }
    const thirtyTwo = Array.from({ length: 32 }, (_, index) => nameOf(index));
    expect((await putMapping(A.slug, thirtyTwo)).status).toBe(200);
    expect(await rowsOf(A.id)).toHaveLength(32);
    const edges = [
      { source: "name", name: "a".repeat(256) },
      { source: "name", name: `urn:${"b".repeat(252)}` },
      { source: "email", name: "_x.y-z9" },
      { source: "email", name: "Name" },
      { source: "email", name: "name" },
      { source: "name", name: "https://sp.example.test/a b".replace(" ", "%20") },
    ];
    const accepted = await putMapping(A.slug, edges);
    expect(accepted.status).toBe(200);
    expect((await json(accepted)).mappings).toEqual(edges);
  });

  test("34. a save is audited with the provider as target, and only administrators may read or write", async () => {
    expect((await putMapping(A.slug, FULL)).status).toBe(200);
    const event = await realDb.prepare(
      "SELECT actor_user_id AS actor, target_user_id AS target, outcome, event_context AS context FROM audit_events WHERE event_type = 'saml.service_provider.attribute_mapping.update' ORDER BY log_pos DESC LIMIT 1",
    ).first<{ actor: string; target: string; outcome: string; context: string }>();
    expect(event).toMatchObject({ actor: adminId, target: A.id, outcome: "success" });
    expect(JSON.parse(event!.context)).toMatchObject({ slug: A.slug, mappings: FULL });

    const before = await rowsOf(A.id);
    const denied = await realDb.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'saml.service_provider.attribute_mapping.update'").first<{ n: number }>();
    for (const as of ["user", "anon"] as const) {
      const write = await putMapping(A.slug, [], as);
      expect(as === "user" ? [403] : [401]).toContain(write.status);
      const read = await call(`/api/admin/applications/${A.slug}/saml-attributes`, { as });
      expect(as === "user" ? [403] : [401]).toContain(read.status);
    }
    const crossSite = await call(`/api/admin/applications/${A.slug}/saml-attributes`, { method: "PUT", body: { mappings: [] }, headers: { Origin: "https://evil.test" } });
    expect(crossSite.status).toBe(403);
    expect(await rowsOf(A.id)).toEqual(before);
    expect(await realDb.prepare("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'saml.service_provider.attribute_mapping.update'").first()).toEqual(denied);
  });
});

describe("registration scope", () => {
  async function newRegistration(tag: string) {
    const entity = `https://${tag}.sp.test/metadata`;
    await addProvider(`sp-${tag}`, entity);
    return { id: `sp-${tag}`, entity, acs: `https://${tag}.sp.test/acs` };
  }
  const rebind = (slug: string, binding: string) => call(`/api/admin/applications/${slug}`, { method: "PATCH", body: { binding } });
  const bindingOf = async (slug: string) => (await realDb.prepare("SELECT binding FROM applications WHERE slug = ?").bind(slug).first<{ binding: string }>())!.binding;

  test("31. rebinding the only application removes its rows, and another application keeps them and shows in sharedWith", async () => {
    const c = await newRegistration("c");
    const d = await newRegistration("d");
    await addApplication("app-c1", c.entity);
    await addApplication("app-c2", c.entity);
    await putMapping("app-c1", FULL);
    await insertRow(d.id, 0, "email", "mail");

    const shared = await json(await call("/api/admin/applications/app-c1/saml-attributes"));
    expect(shared.mappings).toEqual(FULL);
    expect(shared.sharedWith).toEqual([{ slug: "app-c2", name: "Name of app-c2" }]);
    expect((await json(await call("/api/admin/applications/app-c2/saml-attributes"))).sharedWith).toEqual([{ slug: "app-c1", name: "Name of app-c1" }]);
    expect((await json(await call(`/api/admin/applications/${A.slug}/saml-attributes`))).sharedWith).toEqual([]);

    // Same binding again is not a change.
    expect((await rebind("app-c1", c.entity)).status).toBe(200);
    expect(await rowsOf(c.id)).toHaveLength(3);

    expect((await rebind("app-c1", d.entity)).status).toBe(200);
    expect(await bindingOf("app-c1")).toBe(d.entity);
    expect(await rowsOf(c.id)).toHaveLength(3);
    expect((await json(await call("/api/admin/applications/app-c2/saml-attributes"))).sharedWith).toEqual([]);

    expect((await rebind("app-c2", d.entity)).status).toBe(200);
    expect(await rowsOf(c.id)).toEqual([]);
    expect(await rowsOf(d.id)).toEqual([{ position: 0, source: "email", name: "mail" }]);
    expect((await json(await call("/api/admin/applications/app-c1/saml-attributes"))).mappings).toEqual([{ source: "email", name: "mail" }]);
  });

  test("31. a non-binding edit of the only application keeps its rows", async () => {
    const e = await newRegistration("e");
    await addApplication("app-e1", e.entity);
    await putMapping("app-e1", FULL);
    expect((await call("/api/admin/applications/app-e1", { method: "PATCH", body: { name: "Renamed" } })).status).toBe(200);
    expect(await rowsOf(e.id)).toHaveLength(3);
  });

  test("31. rebinding still works on a database without the mapping table, and any other failure leaves the binding alone", async () => {
    const f = await newRegistration("f");
    const g = await newRegistration("g");
    await addApplication("app-f1", f.entity);
    const log: string[] = [];
    const absent = await withDb({ log, fail: (sql) => (/DELETE FROM saml_attribute_mappings/.test(sql) ? new Error(MISSING_TABLE) : null) }, () => rebind("app-f1", g.entity));
    expect(absent.status).toBe(200);
    expect(await bindingOf("app-f1")).toBe(g.entity);
    expect(log.some((sql) => /DELETE FROM saml_attribute_mappings/.test(sql))).toBe(true);

    const broken = await withDb({ fail: (sql) => (/DELETE FROM saml_attribute_mappings/.test(sql) ? new Error("D1_ERROR: database is locked: SQLITE_BUSY") : null) }, () => rebind("app-f1", f.entity));
    expect(broken.status).toBeGreaterThanOrEqual(400);
    expect(await bindingOf("app-f1")).toBe(g.entity);
  });

  test("35. deleting the application with its unshared provider removes the rows, and a shared provider keeps them", async () => {
    const h = await newRegistration("h");
    const i = await newRegistration("i");
    await addApplication("app-h1", h.entity);
    await addApplication("app-i1", i.entity);
    await addApplication("app-i2", i.entity);
    await putMapping("app-h1", FULL);
    await putMapping("app-i1", FULL);
    expect((await call("/api/admin/applications/app-h1", { method: "DELETE" })).status).toBe(200);
    expect(await rowsOf(h.id)).toEqual([]);
    expect(await realDb.prepare("SELECT id FROM saml_service_providers WHERE id = ?").bind(h.id).first()).toBeNull();
    expect((await call("/api/admin/applications/app-i1", { method: "DELETE" })).status).toBe(200);
    expect(await rowsOf(i.id)).toHaveLength(3);
    expect((await call("/api/admin/applications/app-i2", { method: "DELETE" })).status).toBe(200);
    expect(await rowsOf(i.id)).toEqual([]);
  });

  test("35. deleting a disabled provider that has mapping rows reports success, audits success and leaves no rows", async () => {
    await addProvider("sp-k", "https://k.sp.test/metadata", 0);
    await insertRow("sp-k", 0, "name", "displayName");
    await insertRow("sp-k", 1, "phoneNumber", "mobile");
    const response = await call("/api/admin/saml-service-providers/sp-k", { method: "DELETE" });
    expect(response.status).toBe(200);
    expect(await json(response)).toEqual({ deleted: true });
    expect(await rowsOf("sp-k")).toEqual([]);
    expect(await realDb.prepare("SELECT id FROM saml_service_providers WHERE id = 'sp-k'").first()).toBeNull();
    const audit = await realDb.prepare("SELECT outcome FROM audit_events WHERE event_type = 'saml.service_provider.delete' AND target_user_id = 'sp-k'").all<{ outcome: string }>();
    expect(audit.results).toEqual([{ outcome: "success" }]);
  });

  test("35. deleting the provider itself removes its rows and no other provider's", async () => {
    await addProvider("sp-j", "https://j.sp.test/metadata", 0);
    await insertRow("sp-j", 0, "name", "displayName");
    await insertRow(A.id, 0, "name", "displayName");
    expect((await call("/api/admin/saml-service-providers/sp-j", { method: "DELETE" })).status).toBe(200);
    expect(await rowsOf("sp-j")).toEqual([]);
    expect(await rowsOf(A.id)).toHaveLength(1);
    expect(sqlite.query("PRAGMA foreign_keys").get()).toEqual({ foreign_keys: 1 });
  });
});
