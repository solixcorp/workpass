import { describe, expect, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import { buildWsfedSignInResult } from "../../src/wsfed/token";
import {
  importSamlIdpPrivateKey,
  importSamlServiceProviderTrustedKey,
} from "../../src/saml/certificates";
import { COMMON_NAME_OID, SHA256_RSA_OID, derToPem, oid, tlv } from "../saml/saml-x509";

const REALM = "https://rp.example.test/";
const IDP_ENTITY_ID = "https://idp.example.test/metadata";
const NOW = new Date("2026-11-09T12:00:00Z");
const DS_NS = "http://www.w3.org/2000/09/xmldsig#";
const SAML11_NS = "urn:oasis:names:tc:SAML:1.0:assertion";

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function unescapeHtmlAttribute(value: string): string {
  return value
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#xD;/g, "\r")
    .replace(/&amp;/g, "&");
}

async function createSelfSignedCertificatePem(keyPair: CryptoKeyPair): Promise<string> {
  const spki = Array.from(new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey)));
  const algorithm = tlv(0x30, [...oid(SHA256_RSA_OID), 0x05, 0x00]);
  const name = tlv(0x30, tlv(0x31, tlv(0x30, [
    ...oid(COMMON_NAME_OID),
    ...tlv(0x0c, Array.from("wsfed-test-idp", (char) => char.charCodeAt(0))),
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

async function createIdpSigning() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
  const pkcs8Pem = `-----BEGIN PRIVATE KEY-----\n${(base64(pkcs8).match(/.{1,64}/g) ?? []).join("\n")}\n-----END PRIVATE KEY-----\n`;
  const certificate = await createSelfSignedCertificatePem(keyPair);
  return {
    entityId: IDP_ENTITY_ID,
    certificate,
    privateKey: await importSamlIdpPrivateKey(pkcs8Pem),
  };
}

function extract(xml: string, opening: string, closing: string): string {
  const start = xml.indexOf(opening);
  const end = xml.indexOf(closing, start) + closing.length;
  return xml.slice(start, end);
}

function verifyWithXmlCrypto(wresult: string, certificatePem: string): boolean {
  const doc = new DOMParser().parseFromString(wresult, "text/xml");
  const assertions = doc.getElementsByTagNameNS(SAML11_NS, "Assertion");
  expect(assertions.length).toBe(1);
  const signatures = assertions[0]!.getElementsByTagNameNS(DS_NS, "Signature");
  expect(signatures.length).toBe(1);
  const verifier = new SignedXml({
    publicCert: certificatePem,
    getCertFromKeyInfo: () => null,
    // xml-crypto prepends this SAML 1.1 identifier to its built-in Id, ID and id list.
    idAttribute: "AssertionID",
  });
  verifier.loadSignature(signatures[0]!);
  expect(verifier.getReferences().map((ref) => ref.uri)).toEqual([`#${assertions[0]!.getAttribute("AssertionID")}`]);
  if (!verifier.checkSignature(wresult)) return false;
  const assertion = extract(wresult, "<saml:Assertion", "</saml:Assertion>");
  const signature = extract(assertion, "<ds:Signature", "</ds:Signature>");
  expect(verifier.getSignedReferences()).toEqual([assertion.replace(signature, "")]);
  return true;
}

async function issue(attributeRelease?: { namespace: string; attributes: Array<{ name: string; value: string }> }) {
  const signing = await createIdpSigning();
  const issued = await buildWsfedSignInResult({
    wctx: "ctx-1",
    realm: REALM,
    replyUrl: "https://rp.example.test/reply",
    identity: { nameId: "user@example.test" },
    signing,
    now: NOW,
    attributeRelease,
  });
  // Per WS-Fed 1.2 §13.2.2, the POST form carries wa="wsignin1.0" and HTML-attribute-escaped raw XML in wresult.
  expect(issued.postPage).toContain('<input type="hidden" name="wa" value="wsignin1.0"/>');
  const escaped = issued.postPage.split('name="wresult" value="')[1]!.split('"')[0]!;
  const wresult = unescapeHtmlAttribute(escaped);
  expect(wresult).toBe(issued.wresult);
  expect(wresult.startsWith("<t:RequestSecurityTokenResponse")).toBe(true);
  return { signing, wresult, postPage: issued.postPage };
}

describe("WS-Fed released attributes and WS-Fed 1.2 §13.2.2 interop", () => {
  test("no statement is emitted when release is absent or empty, and xml-crypto verifies", async () => {
    const bare = await issue(undefined);
    expect(bare.wresult).not.toContain("AttributeStatement");
    expect(verifyWithXmlCrypto(bare.wresult, bare.signing.certificate)).toBe(true);
    const empty = await issue({ namespace: "https://auth.example.test/claims", attributes: [] });
    expect(empty.wresult).not.toContain("AttributeStatement");
    expect(verifyWithXmlCrypto(empty.wresult, empty.signing.certificate)).toBe(true);
  });

  test("released attributes land in a SAML 1.1 statement with namespaced names", async () => {
    const { signing, wresult } = await issue({
      namespace: "https://auth.example.test/claims",
      attributes: [
        { name: "active-account-name", value: "platform" },
        { name: "active-account-id", value: "acc-1" },
      ],
    });
    const statement = extract(wresult, "<saml:AttributeStatement>", "</saml:AttributeStatement>");
    // Sorted by name regardless of input order, namespace on every attribute.
    expect(statement.indexOf("active-account-id")).toBeGreaterThan(-1);
    expect(statement.indexOf("active-account-id")).toBeLessThan(statement.indexOf("active-account-name"));
    expect(statement.match(/AttributeNamespace="https:\/\/auth\.example\.test\/claims"/g)?.length).toBe(2);
    expect(statement).toContain("platform");
    expect(verifyWithXmlCrypto(wresult, signing.certificate)).toBe(true);
  });

  test("the signature verifies in both WebCrypto and xml-crypto and the digest covers released attributes", async () => {
    const { signing, wresult } = await issue({
      namespace: "https://auth.example.test/claims",
      attributes: [{ name: "attributes/team", value: "core <R&D>" }],
    });
    expect(verifyWithXmlCrypto(wresult, signing.certificate)).toBe(true);
    // Tampering with an attribute breaks xml-crypto verification.
    expect(verifyWithXmlCrypto(wresult.replace("core &lt;R&amp;D&gt;", "tampered"), signing.certificate)).toBe(false);

    const signedInfo = extract(wresult, "<ds:SignedInfo", "</ds:SignedInfo>");
    expect(signedInfo).not.toContain("/>");
    const signatureValue = extract(wresult, "<ds:SignatureValue>", "</ds:SignatureValue>")
      .replace("<ds:SignatureValue>", "")
      .replace("</ds:SignatureValue>", "");
    const signatureBytes = Uint8Array.from(atob(signatureValue), (char) => char.charCodeAt(0));
    const trustedKey = await importSamlServiceProviderTrustedKey(signing.certificate);
    const verified = await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      trustedKey,
      signatureBytes,
      new TextEncoder().encode(signedInfo),
    );
    expect(verified).toBe(true);
    const assertion = extract(wresult, "<saml:Assertion", "</saml:Assertion>");
    const signatureElement = extract(wresult, "<ds:Signature", "</ds:Signature>");
    const coreAssertion = assertion.replace(signatureElement, "");
    const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(coreAssertion));
    expect(base64(new Uint8Array(digestBytes))).toBe(
      extract(wresult, "<ds:DigestValue>", "</ds:DigestValue>")
        .replace("<ds:DigestValue>", "")
        .replace("</ds:DigestValue>", ""),
    );
    expect(signedInfo).toContain(`URI="#`);
  });
});
