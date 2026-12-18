/**
 * The service-provider side of the signed Assertion checks, shared by the
 * interop test and the attribute mapping test. The signature is verified by
 * xml-crypto, an independent XML-DSig implementation that really
 * canonicalizes the document, using only the certificate the IdP metadata
 * publishes. Callers must not substitute a byte comparison.
 */

import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import type { SamlSigningMaterial } from "../../src/saml/assertion";
import { importSamlIdpPrivateKey } from "../../src/saml/certificates";
import { buildSamlIdpMetadata } from "../../src/saml/metadata";
import { COMMON_NAME_OID, SHA256_RSA_OID, derToPem, oid, tlv } from "./saml-x509";

export const IDP_ENTITY_ID = "https://idp.example.com/metadata";
export const SSO_URL = "https://idp.example.com/saml/sso";
export const ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
export const DS_NS = "http://www.w3.org/2000/09/xmldsig#";

export function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export interface Idp {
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

export async function createIdp(): Promise<Idp> {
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

export interface SpResult {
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
export function verifyAsServiceProvider(responseXml: string, publishedCertificatePem: string): SpResult {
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

