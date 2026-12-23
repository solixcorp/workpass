/**
 * WS-Federation passive sign-in for the profile documented in
 * docs/design/wsfed-profile.md: a bearer SAML 1.1 token wrapped in a
 * WS-Trust RequestSecurityTokenResponse, posted to the registered reply URL
 * as raw XML in `wresult` alongside `wa=wsignin1.0` per WS-Federation 1.2
 * §13.2.2. The XML is produced canonically by construction with the same rules
 * as the SAML 2.0 response builder, using the shared identity-provider signing
 * pair.
 */

import { escapeSamlAttribute, escapeSamlText, escapeSamlXml } from "../saml/request-binding";
import { autoSubmitScript, postPageNonce } from "../saml/post-page";
import { pemCertificateDerBase64 } from "../saml/certificates";

const SAML11_URN = "urn:oasis:names:tc:SAML:1.0:assertion";
const DS_URN = "http://www.w3.org/2000/09/xmldsig#";
const C14N_URN = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED_TRANSFORM_URN = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256_DIGEST_URN = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256_URN = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const TRUST_URN = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
const ISSUE_REQUEST_URN = "http://schemas.xmlsoap.org/ws/2005/02/trust/Issue";
const BEARER_KEY_URN = "http://schemas.xmlsoap.org/ws/2005/02/trust/BearerKey";
const ADDRESSING_URN = "http://www.w3.org/2005/08/addressing";
const PASSWORD_METHOD_URN = "urn:oasis:names:tc:SAML:1.0:am:password";
const NAMEID_EMAIL_URN = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

export interface WsfedSigningMaterial {
  entityId: string;
  certificate: string;
  privateKey: CryptoKey;
}

export interface WsfedSignInParams {
  /** Echoed back bounded and unverified: WS-Federation's wctx is opaque. */
  wctx: string | null;
  /** The registered realm (wtrealm) that the token audience must match. */
  realm: string;
  /** The registered reply URL the token is delivered to. */
  replyUrl: string;
  identity: { nameId: string };
  signing: WsfedSigningMaterial;
  now?: Date;
  /** Per-application token lifetime override in seconds (defaults to 300s). */
  lifetimeSeconds?: number;
  /**
   * Attribute release (active account, custom user attributes), built with
   * `samlAttributeRelease` and delivered in a SAML 1.1 AttributeStatement.
   * The namespace prefixes every attribute name; values are simple strings.
   * Omitted when claim release is disabled or nothing matches.
   */
  attributeRelease?: { namespace: string; attributes: Array<{ name: string; value: string }> };
}

function formatSaml11Instant(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function generateId(prefix: string): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let value = prefix;
  for (const byte of bytes) value += byte.toString(16).padStart(2, "0");
  return value;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Build the SAML 1.1 attribute statement for released claims. Every
 * attribute lives in the release namespace and carries an escaped simple
 * string value; attributes and XML attributes (`AttributeName` before
 * `AttributeNamespace`) are emitted in canonical code-unit order.
 */
function buildAttributeStatement(release: NonNullable<WsfedSignInParams["attributeRelease"]>): string {
  if (release.attributes.length === 0) return "";
  const entries = [...release.attributes].sort((left, right) => compareCodeUnits(left.name, right.name));
  return (
    `<saml:AttributeStatement>` +
    `<saml:Subject>` +
    `<saml:SubjectConfirmation><saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod></saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    entries
      .filter((attribute, index) => index === 0 || entries[index - 1]!.name !== attribute.name)
      .map((attribute) =>
        `<saml:Attribute AttributeName="${escapeSamlAttribute(attribute.name)}" AttributeNamespace="${escapeSamlAttribute(release.namespace)}">` +
        entries.filter((entry) => entry.name === attribute.name).map((entry) =>
          `<saml:AttributeValue>${escapeSamlText(entry.value)}</saml:AttributeValue>`).join("") +
        `</saml:Attribute>`,
      )
      .join("") +
    `</saml:AttributeStatement>`
  );
}

/**
 * Build and sign the complete RequestSecurityTokenResponse (wresult). The
 * assertion carries the enveloped signature over the assertion minus the
 * Signature element, with expanded non-self-closing elements inside SignedInfo
 * so Exclusive XML Canonicalization verifies in xml-crypto and WS-Fed RPs.
 */
export async function buildWsfedSignInResult(params: WsfedSignInParams): Promise<{ wresult: string; postPage: string; scriptNonce: string }> {
  const now = params.now ?? new Date();
  const lifetimeSeconds = params.lifetimeSeconds ?? 5 * 60;
  const issueInstant = formatSaml11Instant(now);
  const notBefore = formatSaml11Instant(new Date(now.getTime() - 30_000));
  const notOnOrAfter = formatSaml11Instant(new Date(now.getTime() + lifetimeSeconds * 1000));
  const assertionId = generateId("id");
  const attributeStatement = params.attributeRelease ? buildAttributeStatement(params.attributeRelease) : "";

  // SAML 1.1 places Signature last. Use the same canonical bytes on both
  // sides of that insertion when hashing and when emitting the assertion.
  const assertionContent =
    `<saml:Assertion xmlns:saml="${SAML11_URN}" AssertionID="${assertionId}" IssueInstant="${issueInstant}" Issuer="${escapeSamlAttribute(params.signing.entityId)}" MajorVersion="1" MinorVersion="1">` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">` +
    `<saml:AudienceRestrictionCondition><saml:Audience>${escapeSamlText(params.realm)}</saml:Audience></saml:AudienceRestrictionCondition>` +
    `</saml:Conditions>` +
    attributeStatement +
    `<saml:AuthenticationStatement AuthenticationInstant="${issueInstant}" AuthenticationMethod="${PASSWORD_METHOD_URN}">` +
    `<saml:Subject>` +
    `<saml:NameIdentifier Format="${NAMEID_EMAIL_URN}">${escapeSamlText(params.identity.nameId)}</saml:NameIdentifier>` +
    `<saml:SubjectConfirmation><saml:ConfirmationMethod>urn:oasis:names:tc:SAML:1.0:cm:bearer</saml:ConfirmationMethod></saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `</saml:AuthenticationStatement>`;
  const assertionEnd = `</saml:Assertion>`;
  const coreAssertion = assertionContent + assertionEnd;

  const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(coreAssertion));
  let digestBinary = "";
  for (const byte of new Uint8Array(digestBytes)) digestBinary += String.fromCharCode(byte);
  const digestValue = btoa(digestBinary);

  const signedInfo =
    `<ds:SignedInfo xmlns:ds="${DS_URN}">` +
    `<ds:CanonicalizationMethod Algorithm="${C14N_URN}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="${RSA_SHA256_URN}"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${assertionId}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="${ENVELOPED_TRANSFORM_URN}"></ds:Transform>` +
    `<ds:Transform Algorithm="${C14N_URN}"></ds:Transform>` +
    `</ds:Transforms>` +
    `<ds:DigestMethod Algorithm="${SHA256_DIGEST_URN}"></ds:DigestMethod>` +
    `<ds:DigestValue>${digestValue}</ds:DigestValue>` +
    `</ds:Reference>` +
    `</ds:SignedInfo>`;

  const signatureBytes = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    params.signing.privateKey,
    new TextEncoder().encode(signedInfo),
  );
  let signatureBinary = "";
  for (const byte of new Uint8Array(signatureBytes)) signatureBinary += String.fromCharCode(byte);
  const signatureValue = btoa(signatureBinary);
  const certificateBase64 = pemCertificateDerBase64(params.signing.certificate);

  const signature =
    `<ds:Signature xmlns:ds="${DS_URN}">` +
    signedInfo +
    `<ds:SignatureValue>${signatureValue}</ds:SignatureValue>` +
    `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certificateBase64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
    `</ds:Signature>`;

  // The enveloped-signature transform removes exactly this element, so the
  // relying party recomputes the digest over coreAssertion's canonical form.
  const signedAssertion = assertionContent + signature + assertionEnd;

  const wresult =
    `<t:RequestSecurityTokenResponse xmlns:t="${TRUST_URN}">` +
    `<t:Lifetime>` +
    `<wsu:Created xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">${notBefore}</wsu:Created>` +
    `<wsu:Expires xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">${notOnOrAfter}</wsu:Expires>` +
    `</t:Lifetime>` +
    `<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/policy">` +
    `<wsa:EndpointReference xmlns:wsa="${ADDRESSING_URN}"><wsa:Address>${escapeSamlText(params.realm)}</wsa:Address></wsa:EndpointReference>` +
    `</wsp:AppliesTo>` +
    `<t:RequestedSecurityToken>${signedAssertion}</t:RequestedSecurityToken>` +
    `<t:TokenType>${SAML11_URN}</t:TokenType>` +
    `<t:RequestType>${ISSUE_REQUEST_URN}</t:RequestType>` +
    `<t:KeyType>${BEARER_KEY_URN}</t:KeyType>` +
    `</t:RequestSecurityTokenResponse>`;

  const scriptNonce = postPageNonce();
  return { wresult, postPage: buildSignInPostPage(params, wresult, scriptNonce), scriptNonce };
}

function buildSignInPostPage(params: WsfedSignInParams, wresult: string, nonce: string): string {
  // HTML attribute context: quotes must be escaped too (wctx is caller-chosen).
  const reply = escapeSamlXml(params.replyUrl);
  const ctx = params.wctx === null
    ? ""
    : `<input type="hidden" name="wctx" value="${escapeSamlXml(params.wctx)}"/>`;
  return [
    "<!DOCTYPE html>",
    '<html lang="en"><head><meta charset="utf-8"/><title>Continue to your application</title>',
    "</head><body>",
    `<form method="post" action="${reply}">`,
    '<input type="hidden" name="wa" value="wsignin1.0"/>',
    `<input type="hidden" name="wresult" value="${escapeSamlXml(wresult)}"/>`,
    ctx,
    "<noscript><button type=\"submit\">Continue</button></noscript>",
    "</form>",
    autoSubmitScript(nonce),
    "</body></html>",
  ].join("");
}
