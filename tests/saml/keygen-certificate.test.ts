/**
 * The certificate printed by `bun run saml:keygen` goes into the IdP metadata
 * and is what a service provider verifies assertion signatures with. These
 * tests run the script itself and check its output with parsers that are not
 * workpass's own: node's X509Certificate (OpenSSL) and xml-crypto.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { X509Certificate, createPrivateKey } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSignedSamlResponse } from "../../src/saml/assertion";
import { importSamlIdpPrivateKey, importSamlServiceProviderTrustedKey } from "../../src/saml/certificates";
import { buildSamlIdpMetadata } from "../../src/saml/metadata";
import { buildCertificateDer, derToPem, fromBase64Url } from "./saml-x509";
import { IDP_ENTITY_ID, SSO_URL, verifyAsServiceProvider } from "./signature-verifier";

const DAY_MS = 24 * 60 * 60_000;
const KEYGEN_DAYS = 30;

let workDir = "";
let certificatePem = "";
let privateKeyPem = "";
let stdout = "";

beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), "workpass-keygen-"));
  const run = Bun.spawn(
    [process.execPath, "scripts/generate-saml-key.ts", "--days", String(KEYGEN_DAYS), "--out", join(workDir, "out")],
    { stdout: "pipe", stderr: "pipe" },
  );
  const [out, err, code] = await Promise.all([new Response(run.stdout).text(), new Response(run.stderr).text(), run.exited]);
  if (code !== 0) throw new Error(`keygen exited ${code}: ${err}`);
  stdout = out;
  certificatePem = readFileSync(join(workDir, "out", "saml-idp-certificate.pem"), "utf8");
  privateKeyPem = readFileSync(join(workDir, "out", "saml-idp-private-key.pem"), "utf8");
}, 60_000);

afterAll(() => {
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

describe("certificate produced by the keygen script", () => {
  test("is parsed by node:crypto and belongs to the generated private key", () => {
    const certificate = new X509Certificate(certificatePem);
    const privateKey = createPrivateKey(privateKeyPem);
    expect(certificate.checkPrivateKey(privateKey)).toBe(true);
    expect(certificate.publicKey.asymmetricKeyType).toBe("rsa");
    expect(certificate.verify(certificate.publicKey)).toBe(true);
    expect(certificate.subject).toBe(certificate.issuer);
    expect(certificate.subject).toContain("CN=");
  });

  test("has a validity window that starts now and lasts the requested days", () => {
    const certificate = new X509Certificate(certificatePem);
    const notBefore = new Date(certificate.validFrom).getTime();
    const notAfter = new Date(certificate.validTo).getTime();
    const now = Date.now();
    expect(notBefore).toBeLessThanOrEqual(now);
    expect(now - notBefore).toBeLessThan(DAY_MS);
    expect(notAfter).toBeGreaterThan(now);
    expect(Math.round((notAfter - notBefore) / DAY_MS)).toBe(KEYGEN_DAYS);
  });

  test("verifies an assertion signed with the generated key, as published in the metadata", async () => {
    const metadata = buildSamlIdpMetadata({ entityId: IDP_ENTITY_ID, certificate: certificatePem, ssoUrl: SSO_URL });
    const published = metadata.split("<ds:X509Certificate>")[1]!.split("</ds:X509Certificate>")[0]!;
    const publishedPem = `-----BEGIN CERTIFICATE-----\n${(published.match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`;

    const issued = await buildSignedSamlResponse({
      requestId: "_authn-keygen",
      acsUrl: "https://sp.example.com/acs",
      serviceProviderEntityId: "https://sp.example.com/metadata",
      relayState: null,
      subject: { nameId: "user@example.com", sessionId: "sess-keygen", authenticatedAt: new Date(Date.now() - 60_000) },
      signing: { entityId: IDP_ENTITY_ID, certificate: certificatePem, privateKey: await importSamlIdpPrivateKey(privateKeyPem) },
    });
    const responseXml = new TextDecoder().decode(Uint8Array.from(atob(issued.samlResponse), (char) => char.charCodeAt(0)));

    const result = verifyAsServiceProvider(responseXml, publishedPem);
    expect(result.reason).toBe("ok");
    expect(result.accepted).toBe(true);
  });

  test("is the certificate the script prints for SAML_IDP_SIGNING_CERTIFICATE", () => {
    expect(stdout).toContain("SAML_IDP_SIGNING_CERTIFICATE:");
    expect(stdout).toContain(certificatePem.trim());
  });
});

/**
 * Produced by the script before the encoding fix (issuer and subject without
 * the outer SEQUENCE, no NULL algorithm parameters, a UTCTime that is not a
 * UTCTime, a signature over UTF-8 mangled bytes). A deployed instance may
 * still be configured with such a certificate until its operator rotates it.
 */
const LEGACY_CERTIFICATE_PEM = `-----BEGIN CERTIFICATE-----
MIICujCCAaSgAwIBAgIIARwxM3MmVngwCwYJKoZIhvcNAQELMR8wHQYDVQQDDBZp
bnRlcm5hbC1hdXRoIFNBTUwgSWRQMCAXDjI2MTIxOFQxMTM2MjhaFw4yOTEyMTdU
MTE0MTI4WjEfMB0GA1UEAwwWaW50ZXJuYWwtYXV0aCBTQU1MIElkUDCCASAwCwYJ
KoZIhvcNAQEBA4IBDwAwggEKAoIBAQDU/Th43d9MOlHcGHq3fdjerQfB1UTw6J2i
RUTXKd6eTXuYYL8jIHFfW2n49ovdvvwHISKNisa2kLUtGXckd+ji+sn7lpkFgZ50
w15PVgSjSRSTCswgm6pQja39M9lsyp0UsjoUM2UypQ7jTHN9yuiZIUy0Aq6ne4XL
BdQp2RdIvXCCuIH1fQGpTaAcoYXi4HDjj2ijvqGZoHVA3VC9c8oYgT+ZKy6q8YbQ
X8wyFEvlkoUl0YAQjYy6W8IA+I0i6PXlTVnlcfnDYUyNiNchRJAtqK8yS4x/XWz3
VjmLpSUkl1SbumndJcoCB5xM1N/RTd2kw7X29ePSrQcxP8/4QpMzAgMBAAEwCwYJ
KoZIhvcNAQELA4IBAQCR8JdyczDauHaBU7+ZsUvTcZVnvz5KXnPmRylAgq8VriH3
o5KRAmpAc6xc0x98SAb+XGWE6NgztO7Fg0rkMWGDeF3srBfg0u4oT9dE7GPFSruZ
QOQZvtLWNbT+ZSGAXYaRxcSUiXLoE5RcPT+WbRpxobH6RUHLrotIq8ua37ohw77d
HjA16hHBkJl7o6B9/NlfY3JvG/7WGzlr49AMz6y0zstxCwPVwPBq3ZXxDiUPFDcf
wVyw2262AhUrfBJVGWHej+fRrgqu2dK0kYcBic6VroVhp/jfJPwHa5K+6wSujSME
Malq5SW7RBKEpZsJpRE9R4HUvbNIYeSdg2eebSGu
-----END CERTIFICATE-----
`;

describe("certificate produced by the script before the fix", () => {
  test("is still accepted by workpass's own parser and is rejected by node:crypto", async () => {
    const key = await importSamlServiceProviderTrustedKey(LEGACY_CERTIFICATE_PEM);
    expect(key.type).toBe("public");
    expect(buildSamlIdpMetadata({ entityId: IDP_ENTITY_ID, certificate: LEGACY_CERTIFICATE_PEM, ssoUrl: SSO_URL })).toContain("<ds:X509Certificate>");
    expect(() => new X509Certificate(LEGACY_CERTIFICATE_PEM)).toThrow();
  });
});

describe("certificate fixture in saml-x509.ts", () => {
  test("is parsed by node:crypto around a supplied public key", async () => {
    const keyPair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
      true,
      ["sign", "verify"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const pem = derToPem(buildCertificateDer(fromBase64Url(jwk.n!), fromBase64Url(jwk.e!)));
    const certificate = new X509Certificate(pem);
    expect(certificate.publicKey.export({ format: "jwk" }).n).toBe(jwk.n);
    await importSamlServiceProviderTrustedKey(pem);
  });
});
