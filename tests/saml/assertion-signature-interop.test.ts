/**
 * Interop check for the signed Assertion. The signature is verified by
 * xml-crypto, an independent XML-DSig implementation that really canonicalizes
 * the document, using only the certificate the IdP metadata publishes. The
 * repository's own byte comparison cannot see canonicalization drift, so none
 * is used here.
 */

import { describe, expect, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import { buildSignedSamlResponse, type SamlSigningMaterial } from "../../src/saml/assertion";
import { importSamlIdpPrivateKey } from "../../src/saml/certificates";
import { buildSamlIdpMetadata } from "../../src/saml/metadata";
import { COMMON_NAME_OID, SHA256_RSA_OID, derToPem, oid, tlv } from "./saml-x509";

const SP_ENTITY_ID = "https://sp.example.com/metadata";
const IDP_ENTITY_ID = "https://idp.example.com/metadata";
const SSO_URL = "https://idp.example.com/saml/sso";
const ACS_URL = "https://sp.example.com/acs";
const NOW = new Date("2026-11-09T12:00:00Z");

const ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
const DS_NS = "http://www.w3.org/2000/09/xmldsig#";
const XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";
const XS_NS = "http://www.w3.org/2001/XMLSchema";
const EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

interface Idp {
  signing: SamlSigningMaterial;
  privateKeyPem: string;
  /** PEM of the certificate as published in the IdP metadata. */
  publishedCertificatePem: string;
}

/**
 * A well-formed self-signed X.509 certificate (a real verifier parses it with
 * OpenSSL, which the structural fixture in saml-x509.ts does not satisfy).
 */
async function selfSignedCertificatePem(keyPair: CryptoKeyPair): Promise<string> {
  const spki = Array.from(new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey)));
  const algorithm = tlv(0x30, [...oid(SHA256_RSA_OID), 0x05, 0x00]);
  const name = tlv(0x30, tlv(0x31, tlv(0x30, [
    ...oid(COMMON_NAME_OID),
    ...tlv(0x0c, Array.from("workpass-test-idp", (char) => char.charCodeAt(0))),
  ])));
  const time = (value: string) => tlv(0x17, Array.from(value, (char) => char.charCodeAt(0)));
  const tbs = tlv(0x30, [
    ...tlv(0xa0, tlv(0x02, [0x02])),
    ...tlv(0x02, [0x01]),
    ...algorithm,
    ...name,
    ...tlv(0x30, [...time("250101000000Z"), ...time("350101000000Z")]),
    ...name,
    ...spki,
  ]);
  const signature = Array.from(new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, keyPair.privateKey, new Uint8Array(tbs)),
  ));
  return derToPem(tlv(0x30, [...tbs, ...algorithm, ...tlv(0x03, [0, ...signature])]));
}

async function createIdp(): Promise<Idp> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["sign", "verify"],
  );
  const certificate = await selfSignedCertificatePem(keyPair);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
  const privateKeyPem = `-----BEGIN PRIVATE KEY-----\n${(base64(pkcs8).match(/.{1,64}/g) ?? []).join("\n")}\n-----END PRIVATE KEY-----\n`;

  const metadata = buildSamlIdpMetadata({ entityId: IDP_ENTITY_ID, certificate, ssoUrl: SSO_URL });
  const published = metadata.split("<ds:X509Certificate>")[1]!.split("</ds:X509Certificate>")[0]!;
  return {
    signing: { entityId: IDP_ENTITY_ID, certificate, privateKey: await importSamlIdpPrivateKey(privateKeyPem) },
    privateKeyPem,
    publishedCertificatePem: `-----BEGIN CERTIFICATE-----\n${(published.match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`,
  };
}

async function issue(idp: Idp, attributes?: Array<{ name: string; value: string }>): Promise<string> {
  const issued = await buildSignedSamlResponse({
    requestId: "_authn-1",
    acsUrl: ACS_URL,
    serviceProviderEntityId: SP_ENTITY_ID,
    relayState: null,
    subject: { nameId: "user@example.com", sessionId: "sess-1", authenticatedAt: new Date(NOW.getTime() - 60_000) },
    signing: idp.signing,
    now: NOW,
    attributes,
  });
  return new TextDecoder().decode(Uint8Array.from(atob(issued.samlResponse), (char) => char.charCodeAt(0)));
}

interface SpResult {
  accepted: boolean;
  reason: string;
  assertionId?: string;
  referenceUris?: string[];
  /** Canonical form of the element the signature covers, as the verifier computed it. */
  signedXml?: string;
}

/**
 * A service provider that only trusts a signature made over the Assertion:
 * exactly one Assertion, a Signature that is its direct child, a single
 * reference to the Assertion's own ID, verified with the published certificate.
 */
function verifyAsServiceProvider(responseXml: string, publishedCertificatePem: string): SpResult {
  const doc = new DOMParser().parseFromString(responseXml, "text/xml");
  const assertions = doc.getElementsByTagNameNS(ASSERTION_NS, "Assertion");
  if (assertions.length !== 1) return { accepted: false, reason: `expected one Assertion, found ${assertions.length}` };
  const assertion = assertions[0]!;
  const assertionId = assertion.getAttribute("ID");
  let signatureNode: Node | null = null;
  for (let child = assertion.firstChild; child; child = child.nextSibling) {
    if (child.nodeType === 1 && child.namespaceURI === DS_NS && child.localName === "Signature") signatureNode = child;
  }
  if (!signatureNode) return { accepted: false, reason: "Assertion carries no signature", assertionId: assertionId ?? undefined };

  const verifier = new SignedXml({ publicCert: publishedCertificatePem, getCertFromKeyInfo: () => null });
  verifier.loadSignature(signatureNode);
  const referenceUris = verifier.getReferences().map((reference) => reference.uri);
  let valid = false;
  try {
    valid = verifier.checkSignature(responseXml);
  } catch (error) {
    return { accepted: false, reason: String(error), assertionId: assertionId ?? undefined, referenceUris };
  }
  if (!valid) {
    return {
      accepted: false,
      reason: "invalid signature",
      assertionId: assertionId ?? undefined,
      referenceUris,
    };
  }
  return {
    accepted: true,
    reason: "ok",
    assertionId: assertionId ?? undefined,
    referenceUris,
    signedXml: verifier.getSignedReferences()[0],
  };
}

/** Every prefix used in the canonical form, and every QName in xsi:type, must be declared there. */
function undeclaredPrefixes(canonicalXml: string): string[] {
  const doc = new DOMParser({ errorHandler: () => {} }).parseFromString(canonicalXml, "text/xml");
  const missing: string[] = [];
  const walk = (element: Element) => {
    const check = (prefix: string | null, where: string) => {
      if (prefix && !element.lookupNamespaceURI(prefix)) missing.push(`${prefix} (${where})`);
    };
    check(element.prefix, `element ${element.nodeName}`);
    for (let index = 0; index < element.attributes.length; index += 1) {
      const attribute = element.attributes.item(index)!;
      if (attribute.prefix && attribute.prefix !== "xmlns") check(attribute.prefix, `attribute ${attribute.name}`);
      if (attribute.namespaceURI === XSI_NS && attribute.localName === "type" && attribute.value.includes(":")) {
        check(attribute.value.split(":")[0]!, `QName ${attribute.value}`);
      }
    }
    for (let child = element.firstChild; child; child = child.nextSibling) {
      if (child.nodeType === 1) walk(child as Element);
    }
  };
  walk(doc.documentElement);
  return missing;
}

const ATTRIBUTE_CASES: Array<{ title: string; attributes: Array<{ name: string; value: string }> }> = [
  {
    title: "a single attribute",
    attributes: [{ name: "https://auth.example.test/claims/active-account-id", value: "acc-1" }],
  },
  {
    title: "several attributes with an XML-escaped value, a Korean value and a multi-valued attribute",
    attributes: [
      { name: "https://auth.example.test/claims/attributes/team", value: "R&D <core> \"quoted\" 'q'" },
      { name: "https://auth.example.test/claims/active-account-name", value: "솔릭스 주식회사" },
      { name: "https://auth.example.test/claims/attributes/roles", value: "admin" },
      { name: "https://auth.example.test/claims/attributes/roles", value: "auditor & reviewer" },
      { name: "z-last", value: "2" },
    ],
  },
];

describe("Assertion signature verified by an independent XML-DSig implementation", () => {
  test("the Response without attributes verifies against the published certificate", async () => {
    const idp = await createIdp();
    const responseXml = await issue(idp);
    const result = verifyAsServiceProvider(responseXml, idp.publishedCertificatePem);
    expect(result.reason).toBe("ok");
    expect(result.accepted).toBe(true);
    expect(result.referenceUris).toEqual([`#${result.assertionId}`]);
    expect(result.signedXml!.startsWith("<saml:Assertion")).toBe(true);
    expect(result.signedXml).toContain(`ID="${result.assertionId}"`);
    expect(undeclaredPrefixes(result.signedXml!)).toEqual([]);
  });

  for (const { title, attributes } of ATTRIBUTE_CASES) {
    test(`the Response with ${title} verifies against the published certificate`, async () => {
      const idp = await createIdp();
      const responseXml = await issue(idp, attributes);
      expect(responseXml).toContain("<saml:AttributeStatement");
      const result = verifyAsServiceProvider(responseXml, idp.publishedCertificatePem);
      expect(result.reason).toBe("ok");
      expect(result.accepted).toBe(true);
      expect(result.referenceUris).toEqual([`#${result.assertionId}`]);
      expect(result.signedXml!.startsWith("<saml:Assertion")).toBe(true);
      expect(result.signedXml).toContain(`ID="${result.assertionId}"`);
      expect(result.signedXml).toContain("<saml:AttributeStatement");
    });

    test(`the canonical form of the Response with ${title} is namespace-well-formed`, async () => {
      const idp = await createIdp();
      const result = verifyAsServiceProvider(await issue(idp, attributes), idp.publishedCertificatePem);
      expect(result.accepted).toBe(true);
      expect(undeclaredPrefixes(result.signedXml!)).toEqual([]);
      // The xsi:type QName still resolves to the XML Schema namespace.
      const doc = new DOMParser().parseFromString(result.signedXml!, "text/xml");
      const values = doc.getElementsByTagNameNS(ASSERTION_NS, "AttributeValue");
      expect(values.length).toBe(attributes.length);
      for (let index = 0; index < values.length; index += 1) {
        const value = values[index]!;
        expect(value.getAttributeNS(XSI_NS, "type")).toBe("xs:string");
        expect(value.lookupNamespaceURI("xs")).toBe(XS_NS);
      }
    });
  }

  test("released values arrive intact in the verified Assertion", async () => {
    const idp = await createIdp();
    const result = verifyAsServiceProvider(await issue(idp, ATTRIBUTE_CASES[1]!.attributes), idp.publishedCertificatePem);
    expect(result.accepted).toBe(true);
    const doc = new DOMParser().parseFromString(result.signedXml!, "text/xml");
    const received = new Map<string, string[]>();
    const attributeNodes = doc.getElementsByTagNameNS(ASSERTION_NS, "Attribute");
    for (let index = 0; index < attributeNodes.length; index += 1) {
      const node = attributeNodes[index]!;
      const values = node.getElementsByTagNameNS(ASSERTION_NS, "AttributeValue");
      received.set(node.getAttribute("Name")!, Array.from({ length: values.length }, (_, at) => values[at]!.textContent ?? ""));
    }
    expect(received.get("https://auth.example.test/claims/attributes/team")).toEqual(["R&D <core> \"quoted\" 'q'"]);
    expect(received.get("https://auth.example.test/claims/active-account-name")).toEqual(["솔릭스 주식회사"]);
    expect(received.get("https://auth.example.test/claims/attributes/roles")).toEqual(["admin", "auditor & reviewer"]);
  });

  test("the service provider rejects a Response that is signed only at the Response level", async () => {
    const idp = await createIdp();
    const issuedXml = await issue(idp, ATTRIBUTE_CASES[0]!.attributes);
    const unsignedAssertion = issuedXml.replace(/<ds:Signature[\s\S]*<\/ds:Signature>/, "");
    expect(unsignedAssertion).not.toContain("<ds:Signature");

    const signer = new SignedXml({
      privateKey: idp.privateKeyPem,
      signatureAlgorithm: RSA_SHA256,
      canonicalizationAlgorithm: EXC_C14N,
    });
    signer.addReference({
      xpath: `/*[local-name()='Response' and namespace-uri()='${PROTOCOL_NS}']`,
      transforms: [ENVELOPED, EXC_C14N],
      digestAlgorithm: SHA256,
    });
    signer.computeSignature(unsignedAssertion, {
      location: { reference: `/*[local-name()='Response']/*[local-name()='Issuer']`, action: "after" },
    });
    const responseOnly = signer.getSignedXml();

    const result = verifyAsServiceProvider(responseOnly, idp.publishedCertificatePem);
    expect(result.accepted).toBe(false);
    expect(result.reason).toBe("Assertion carries no signature");
  });

  test("the verifier notices a changed attribute value", async () => {
    const idp = await createIdp();
    const responseXml = await issue(idp, ATTRIBUTE_CASES[0]!.attributes);
    const tampered = responseXml.replace(">acc-1<", ">acc-2<");
    expect(tampered).not.toBe(responseXml);
    expect(verifyAsServiceProvider(tampered, idp.publishedCertificatePem).accepted).toBe(false);
  });

  test("the verifier rejects the Response under a different certificate", async () => {
    const idp = await createIdp();
    const other = await createIdp();
    const responseXml = await issue(idp, ATTRIBUTE_CASES[0]!.attributes);
    expect(verifyAsServiceProvider(responseXml, other.publishedCertificatePem).accepted).toBe(false);
  });
});
