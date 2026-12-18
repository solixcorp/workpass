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
import { buildSignedSamlResponse } from "../../src/saml/assertion";
import { ASSERTION_NS, createIdp, verifyAsServiceProvider, type Idp } from "./signature-verifier";

const SP_ENTITY_ID = "https://sp.example.com/metadata";
const ACS_URL = "https://sp.example.com/acs";
const NOW = new Date("2026-11-09T12:00:00Z");

const PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
const XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";
const XS_NS = "http://www.w3.org/2001/XMLSchema";
const EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

async function issue(idp: Idp, attributes?: Array<{ name: string; value: string; nameFormat?: string }>): Promise<string> {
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

  test("attributes with the basic and uri NameFormats verify together and keep their formats", async () => {
    const idp = await createIdp();
    const attributes = [
      { name: "displayName", value: "솔릭스 <R&D>", nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" },
      { name: "mobile", value: "+821012345678", nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" },
      { name: "urn:oid:2.5.4.42", value: "Kim", nameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:uri" },
      { name: "https://auth.example.test/claims/attributes/team", value: "core" },
    ];
    const result = verifyAsServiceProvider(await issue(idp, attributes), idp.publishedCertificatePem);
    expect(result.reason).toBe("ok");
    expect(result.accepted).toBe(true);
    expect(undeclaredPrefixes(result.signedXml!)).toEqual([]);
    const doc = new DOMParser().parseFromString(result.signedXml!, "text/xml");
    const formats = new Map<string, string>();
    const nodes = doc.getElementsByTagNameNS(ASSERTION_NS, "Attribute");
    for (let index = 0; index < nodes.length; index += 1) formats.set(nodes[index]!.getAttribute("Name")!, nodes[index]!.getAttribute("NameFormat")!);
    expect(Object.fromEntries(formats)).toEqual({
      displayName: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      mobile: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
      "urn:oid:2.5.4.42": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
      "https://auth.example.test/claims/attributes/team": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
    });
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
