/**
 * POST /_internal/saml/reissue-certificate issues a well-formed self-signed
 * certificate over the configured SAML signing key, for a deployment whose
 * stored certificate was made by the old, malformed saml:keygen output. The
 * results are checked with parsers that are not workpass's own: node:crypto
 * (OpenSSL) and xml-crypto through the service provider verifier.
 */

import { afterEach, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { X509Certificate, createHash } from "node:crypto";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { buildSignedSamlResponse } from "../../src/saml/assertion";
import * as certificates from "../../src/saml/certificates";
import { buildSamlIdpMetadata } from "../../src/saml/metadata";
import { loadSamlIdpSigningMaterial } from "../../src/saml/protocol-routes";
import { createTestD1 } from "../test-d1";
import { LEGACY_CERTIFICATE_CN, LEGACY_CERTIFICATE_PEM, buildLegacyCertificatePem } from "./legacy-certificate";
import { verifyAsServiceProvider } from "./signature-verifier";

const ORIGIN = "https://auth.example.test";
const ENTITY_ID = `${ORIGIN}/saml/metadata`;
const MIGRATION_TOKEN = "migration-token-0123456789abcdef-0123456789";
const PATH = "/_internal/saml/reissue-certificate";
const DAY_MS = 24 * 60 * 60_000;
const UNAVAILABLE = { error: "SAML single sign-on is not available" };

const { db } = createTestD1();
let baseEnv: Env;
let privateKeyPem = "";
let keyBody = "";
let publicJwkN = "";
let legacyPem = "";

function pemOf(pkcs8: Uint8Array): string {
  let binary = "";
  for (const byte of pkcs8) binary += String.fromCharCode(byte);
  return `-----BEGIN PRIVATE KEY-----\n${(btoa(binary).match(/.{1,64}/g) ?? []).join("\n")}\n-----END PRIVATE KEY-----\n`;
}

async function call(path: string, env: Env, method = "POST", headers: Record<string, string> = {}): Promise<Response> {
  return worker.fetch(new Request(ORIGIN + path, { method, headers: { Origin: ORIGIN, ...headers } }), env, {
    waitUntil: () => {},
    passThroughOnException: () => {},
  } as unknown as ExecutionContext);
}

const authorized = { Authorization: `Bearer ${MIGRATION_TOKEN}` };

interface Reissued {
  certificate: string;
  sha256: string;
  subject: string;
  notBefore: string;
  notAfter: string;
}

async function reissue(env: Env = baseEnv): Promise<Reissued> {
  const response = await call(PATH, env, "POST", authorized);
  expect(response.status).toBe(200);
  return (await response.json()) as Reissued;
}

const captured: string[] = [];
const realConsole = { error: console.error, log: console.log, warn: console.warn, info: console.info, debug: console.debug };
function captureConsole() {
  for (const level of Object.keys(realConsole) as Array<keyof typeof realConsole>) {
    console[level] = (...args: unknown[]) => {
      captured.push(args.map((arg) => (typeof arg === "string" ? arg : JSON.stringify(arg))).join(" "));
    };
  }
}
function restoreConsole() {
  Object.assign(console, realConsole);
}

afterEach(() => {
  restoreConsole();
  setSystemTime();
});

beforeAll(async () => {
  const keyPair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["sign", "verify"],
  );
  privateKeyPem = pemOf(new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)));
  keyBody = privateKeyPem.replace(/-----[A-Z ]+-----|\s+/g, "");
  publicJwkN = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)).n!;
  legacyPem = await buildLegacyCertificatePem(keyPair, LEGACY_CERTIFICATE_CN);
  baseEnv = {
    DB: db,
    AUTH_SECRET: "reissue-secret-0123456789abcdef-0123456789abc",
    AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true",
    MIGRATION_TOKEN,
    SAML_IDP_ENTITY_ID: ENTITY_ID,
    SAML_IDP_SIGNING_CERTIFICATE: legacyPem,
    SAML_IDP_SIGNING_PRIVATE_KEY: privateKeyPem,
  } as unknown as Env;
  expect((await call("/_internal/migrate", baseEnv, "POST", authorized)).status).toBe(200);
}, 60_000);

describe("gate", () => {
  const cases: Array<{ title: string; env: () => Env; headers: Record<string, string> }> = [
    { title: "the flag is off", env: () => ({ ...baseEnv, ENABLE_MIGRATIONS: "false" }) as Env, headers: authorized },
    { title: "the flag is unset", env: () => ({ ...baseEnv, ENABLE_MIGRATIONS: undefined }) as Env, headers: authorized },
    { title: "the token is unset", env: () => ({ ...baseEnv, MIGRATION_TOKEN: undefined }) as Env, headers: authorized },
    { title: "the token is wrong", env: () => baseEnv, headers: { Authorization: "Bearer not-the-token" } },
    { title: "no authorization header is sent", env: () => baseEnv, headers: {} },
  ];
  for (const item of cases) {
    test(`answers as /_internal/migrate does when ${item.title}`, async () => {
      const expected = await call("/_internal/migrate", item.env(), "POST", item.headers);
      const actual = await call(PATH, item.env(), "POST", item.headers);
      expect([404, 401]).toContain(expected.status);
      expect(actual.status).toBe(expected.status);
      expect(await actual.text()).toBe(await expected.text());
    });
  }
});

describe("reissue over a configured key whose certificate is malformed", () => {
  test("the stored certificate is rejected by node:crypto, which is the premise", () => {
    expect(() => new X509Certificate(legacyPem)).toThrow();
  });

  test("answers the documented body with a certificate OpenSSL parses and that belongs to the key", async () => {
    const body = await reissue();
    expect(Object.keys(body).sort()).toEqual(["certificate", "notAfter", "notBefore", "sha256", "subject"]);
    const certificate = new X509Certificate(body.certificate);
    expect(certificate.publicKey.export({ format: "jwk" }).n).toBe(publicJwkN);
    expect(certificate.verify(certificate.publicKey)).toBe(true);
    expect(certificate.subject).toBe(`CN=${LEGACY_CERTIFICATE_CN}`);
    expect(certificate.issuer).toBe(certificate.subject);
    expect(body.subject).toBe(LEGACY_CERTIFICATE_CN);
    expect(body.sha256).toBe(createHash("sha256").update(certificate.raw).digest("hex"));
    expect(body.notBefore).toBe(new Date(certificate.validFrom).toISOString());
    expect(body.notAfter).toBe(new Date(certificate.validTo).toISOString());
  });

  test("starts five minutes ago and lasts 1095 days", async () => {
    const before = Date.now();
    const body = await reissue();
    const notBefore = Date.parse(body.notBefore);
    const notAfter = Date.parse(body.notAfter);
    expect(before - notBefore).toBeGreaterThanOrEqual(5 * 60_000 - 1000);
    expect(before - notBefore).toBeLessThan(5 * 60_000 + 10_000);
    expect(notAfter - notBefore).toBe((1095 * 24 * 60 + 5) * 60_000);
    expect(notAfter - Date.now()).toBeGreaterThan(1094 * DAY_MS);
  });

  test("an assertion signed with the configured key verifies with the returned certificate", async () => {
    const body = await reissue();
    const signing = await buildSignedSamlResponse({
      requestId: "_authn-reissue",
      acsUrl: "https://sp.example.com/acs",
      serviceProviderEntityId: "https://sp.example.com/metadata",
      relayState: null,
      subject: { nameId: "user@example.com", sessionId: "sess-reissue", authenticatedAt: new Date(Date.now() - 60_000) },
      signing: { entityId: ENTITY_ID, certificate: body.certificate, privateKey: await certificates.importSamlIdpPrivateKey(privateKeyPem) },
    });
    const xml = new TextDecoder().decode(Uint8Array.from(atob(signing.samlResponse), (char) => char.charCodeAt(0)));
    const result = verifyAsServiceProvider(xml, body.certificate);
    expect(result.reason).toBe("ok");
    expect(result.accepted).toBe(true);
  });

  test("in place of the old certificate it is published in the metadata and passes the pairing check", async () => {
    const body = await reissue();
    const replaced = { ...baseEnv, SAML_IDP_SIGNING_CERTIFICATE: body.certificate } as Env;
    const material = await loadSamlIdpSigningMaterial(replaced);
    expect(material).not.toBeNull();
    const metadata = buildSamlIdpMetadata({ entityId: ENTITY_ID, certificate: material!.certificate, ssoUrl: `${ORIGIN}/saml/sso` });
    expect(metadata).toContain(certificates.pemCertificateDerBase64(body.certificate));

    const served = await call("/saml/metadata", replaced, "GET");
    expect(served.status).toBe(200);
    const published = (await served.text()).split("<ds:X509Certificate>")[1]!.split("</ds:X509Certificate>")[0]!;
    const publishedPem = `-----BEGIN CERTIFICATE-----\n${(published.match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`;
    expect(new X509Certificate(publishedPem).fingerprint256.replace(/:/g, "").toLowerCase()).toBe(body.sha256);
  });

  test("two calls return different serials and both certificates verify", async () => {
    const first = new X509Certificate((await reissue()).certificate);
    const second = new X509Certificate((await reissue()).certificate);
    expect(first.serialNumber).not.toBe(second.serialNumber);
    expect(first.verify(first.publicKey)).toBe(true);
    expect(second.verify(second.publicKey)).toBe(true);
    expect(first.serialNumber.length).toBeLessThanOrEqual(16);
    expect(first.serialNumber.startsWith("00")).toBe(false);
  });

  test("neither the response nor anything logged carries the private key", async () => {
    captureConsole();
    const response = await call(PATH, baseEnv, "POST", authorized);
    const text = await response.text();
    restoreConsole();
    expect(response.status).toBe(200);
    for (const output of [text, ...captured]) {
      expect(output).not.toContain("PRIVATE KEY");
      expect(output).not.toContain(keyBody.slice(0, 64));
      expect(output).not.toContain(keyBody.slice(-64));
    }
  });

  test("changes no configuration and records one audit event without key material", async () => {
    const env = { ...baseEnv } as Env;
    const before = JSON.stringify(env);
    const rows = async () => (await db.prepare(
      "SELECT event_type, outcome, request_path, actor_user_id, event_context FROM audit_events WHERE event_type = 'admin.saml_certificate.reissued'",
    ).all<Record<string, unknown>>()).results;
    const existing = (await rows()).length;
    const body = await reissue(env);
    expect(JSON.stringify(env)).toBe(before);
    const added = (await rows()).slice(existing);
    expect(added).toHaveLength(1);
    expect(added[0]).toMatchObject({ outcome: "success", request_path: PATH, actor_user_id: null });
    expect(JSON.stringify(added[0])).not.toContain("PRIVATE KEY");
    expect(JSON.stringify(added[0])).not.toContain(keyBody.slice(0, 64));
    expect(JSON.stringify(added[0])).toContain(body.sha256);
  });
});

describe("subject", () => {
  test("falls back to the host of AUTH_BASE_URL when the configured certificate has no readable CN", async () => {
    const keyPair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ["sign", "verify"],
    );
    const pem = pemOf(new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey)));
    const env = {
      ...baseEnv,
      SAML_IDP_SIGNING_CERTIFICATE: await buildLegacyCertificatePem(keyPair, null),
      SAML_IDP_SIGNING_PRIVATE_KEY: pem,
    } as Env;
    const body = await reissue(env);
    expect(body.subject).toBe("auth.example.test");
    expect(new X509Certificate(body.certificate).subject).toBe("CN=auth.example.test");
  });

  test("reads the CN of a certificate the old script printed, which OpenSSL rejects", () => {
    expect(() => new X509Certificate(LEGACY_CERTIFICATE_PEM)).toThrow();
    expect(certificates.extractCertificateCommonName(LEGACY_CERTIFICATE_PEM)).toBe(LEGACY_CERTIFICATE_CN);
  });
});

describe("refusals", () => {
  test("answers what the other SAML endpoints answer when the signing secrets are unset", async () => {
    for (const unset of ["SAML_IDP_SIGNING_PRIVATE_KEY", "SAML_IDP_SIGNING_CERTIFICATE", "SAML_IDP_ENTITY_ID"] as const) {
      const env = { ...baseEnv, [unset]: undefined } as Env;
      captureConsole();
      const response = await call(PATH, env, "POST", authorized);
      const metadata = await call("/saml/metadata", env, "GET");
      restoreConsole();
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual(UNAVAILABLE);
      expect(metadata.status).toBe(503);
      expect(await metadata.json()).toEqual(UNAVAILABLE);
    }
  });

  test("answers 500 without a certificate when the validity would reach 2050", async () => {
    setSystemTime(new Date("2047-06-01T00:00:00Z"));
    captureConsole();
    const response = await call(PATH, baseEnv, "POST", authorized);
    const text = await response.text();
    restoreConsole();
    expect(response.status).toBe(500);
    expect(text).not.toContain("BEGIN CERTIFICATE");
    expect(JSON.parse(text)).toHaveProperty("error");
  });
});
