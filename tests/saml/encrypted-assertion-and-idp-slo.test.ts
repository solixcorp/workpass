import { describe, expect, test } from "bun:test";
import { DOMParser, XMLSerializer } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import type { Env } from "../../src/env";
import { buildEncryptedSamlResponseXml, decryptSamlAssertionXml, ensureSamlExtendedSchema } from "../../src/saml/encryption";
import { fanOutSamlIdpLogoutForUser, recordSamlSpSession } from "../../src/saml/idp-slo";
import { importSamlServiceProviderTrustedKey } from "../../src/saml/certificates";
import { verifySamlRedirectSignature } from "../../src/saml/redirect-signature";
import { inflateSamlMessage } from "../../src/saml/request-binding";
import { parseSamlLogoutRequest } from "../../src/saml/slo";
import { createTestD1 } from "../test-d1";
import { createIdp, DS_NS, verifyAsServiceProvider } from "./signature-verifier";

describe("encrypted assertions and IdP logout", () => {
  test("both response and decrypted assertion signatures verify", async () => {
    const idp = await createIdp();
    const sp = await createIdp();
    const pkcs8 = Uint8Array.from(atob(sp.privateKeyPem.replace(/-----[^-]+-----|\s/g, "")), c => c.charCodeAt(0));
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]);
    const xml = await buildEncryptedSamlResponseXml({ acsUrl: "https://sp.example/acs", serviceProviderEntityId: "https://sp.example", relayState: null, subject: { nameId: "user@example.com", sessionId: "session", authenticatedAt: new Date() }, signing: idp.signing }, sp.publishedCertificatePem);
    const doc = new DOMParser().parseFromString(xml, "text/xml");
    const signature = doc.getElementsByTagNameNS(DS_NS, "Signature")[0]!;
    const verifier = new SignedXml({ publicCert: idp.publishedCertificatePem, getCertFromKeyInfo: () => null });
    verifier.loadSignature(signature);
    expect(verifier.checkSignature(xml)).toBe(true);
    const encrypted = doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:assertion", "EncryptedAssertion")[0]!;
    const decrypted = await decryptSamlAssertionXml(new XMLSerializer().serializeToString(encrypted), privateKey);
    expect(verifyAsServiceProvider(decrypted, idp.publishedCertificatePem).accepted).toBe(true);
    expect(decrypted).toContain("user@example.com");
  });

  test("records sessions and sends signed logout requests once", async () => {
    const idp = await createIdp();
    const { db, sqlite } = createTestD1();
    sqlite.exec("CREATE TABLE saml_service_providers (id TEXT PRIMARY KEY)");
    const env = { DB: db, AUTH_SECRET: "test", AUTH_BASE_URL: "https://idp.example.com", SAML_IDP_ENTITY_ID: idp.signing.entityId, SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem } as Env;
    await ensureSamlExtendedSchema(env);
    await ensureSamlExtendedSchema(env);
    for (const i of [1, 2]) await recordSamlSpSession(env, { userId: "user", sessionToken: "secret", spId: `sp${i}`, entityId: `https://sp${i}.example`, nameId: "user@example.com", nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", sessionIndex: `index${i}`, sloUrl: `https://sp${i}.example/slo` });
    const targets = await fanOutSamlIdpLogoutForUser(env, "user", "secret");
    expect(targets).toHaveLength(2);
    const key = await importSamlServiceProviderTrustedKey(idp.publishedCertificatePem);
    for (const [index, target] of targets.entries()) {
      const verified = await verifySamlRedirectSignature(target.redirectUrl, key);
      expect(verified).not.toBeNull();
      const request = parseSamlLogoutRequest(await inflateSamlMessage(verified!.samlRequest));
      expect(request.issuer).toBe(idp.signing.entityId);
      expect(request.destination).toBe(target.sloUrl);
      expect(request.nameId).toBe("user@example.com");
      expect(request.sessionIndex).toBe(`index${index + 1}`);
    }
    expect(await fanOutSamlIdpLogoutForUser(env, "user", "secret")).toHaveLength(0);
  });
});
