/**
 * SAML Response/Assertion construction and signing for the POST binding.
 * Both the outer <samlp:Response> and the inner <saml:Assertion> carry
 * enveloped RSA-SHA256 XML-DSig signatures under Exclusive XML Canonicalization
 * (xml-exc-c14n#). Attributes are emitted in canonical code-unit order,
 * namespaces are declared where first visibly utilized, and no self-closing
 * tags appear inside signed subtrees.
 */

import { escapeSamlAttribute, escapeSamlText, escapeSamlXml } from "./request-binding";
import { pemCertificateDerBase64 } from "./certificates";
import { autoSubmitScript, postPageNonce } from "./post-page";
import { NAME_ID_FORMATS, type SamlNameIdFormat } from "./service-providers";

const ASSERTION_URN = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL_URN = "urn:oasis:names:tc:SAML:2.0:protocol";
const DS_URN = "http://www.w3.org/2000/09/xmldsig#";
const C14N_URN = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED_TRANSFORM_URN = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256_DIGEST_URN = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256_URN = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER_URN = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const UNSPECIFIED_AUTHN_CONTEXT = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";
export const ATTRIBUTE_NAME_FORMAT_URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
export const ATTRIBUTE_NAME_FORMAT_BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
const XSI_URN = "http://www.w3.org/2001/XMLSchema-instance";
const XS_URN = "http://www.w3.org/2001/XMLSchema";
const ATTRIBUTE_VALUE_TYPE = "xs:string";
/** The prefix of the xsi:type QName value, which canonicalization cannot see as used. */
const XS_INCLUSIVE_PREFIXES = "xs";
const MAX_BEARER_WINDOW_SECONDS = 300;

export interface SamlSigningMaterial {
  entityId: string;
  /** PEM certificate matching the private key, for ds:KeyInfo. */
  certificate: string;
  /** RSA private key imported with RSASSA-PKCS1-v1_5 / SHA-256 sign usage. */
  privateKey: CryptoKey;
  /** Published during a rotation overlap window; verifies both key pairs. */
  previousCertificate?: string;
}

export interface SamlResponseSubject {
  /** NameID value, typically the verified account email address. */
  nameId: string;
  nameIdFormat?: SamlNameIdFormat;
  sessionIndex?: string;
  sessionId: string;
  authenticatedAt: Date;
}

export interface SamlResponseParams {
  /** SP AuthnRequest ID, or null/undefined for IdP-initiated unsolicited SSO. */
  requestId?: string | null;
  /** Assertion consumer destination copied from the verified registration. */
  acsUrl: string;
  /** SP entity id used as the valid Audience. */
  serviceProviderEntityId: string;
  relayState: string | null;
  subject: SamlResponseSubject;
  signing: SamlSigningMaterial;
  /** Default sign-in method class; overridable once MFA policy is decided. */
  authnClass?: string;
  now?: Date;
  /** Per-application session lifetime override (clamped by the caller). */
  lifetimeSeconds?: number;
  /**
   * Attribute release (active account, custom user attributes, groups); simple
   * string values, sorted by code-unit order for canonical construction.
   * Omitted when claim release is disabled or nothing matches. `nameFormat`
   * defaults to the `uri` format.
   */
  attributes?: Array<{ name: string; value: string; nameFormat?: string }>;
}

export interface IssuedSamlResponse {
  samlResponse: string;
  postPage: string;
  /** The page's only script; the response CSP must allow exactly this nonce. */
  scriptNonce: string;
}

function formatSamlInstant(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function generateXmlId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let value = "id";
  for (const byte of bytes) value += byte.toString(16).padStart(2, "0");
  return value;
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Build the attribute statement for released claims. An attribute without a
 * `nameFormat` uses the SAML `uri` NameFormat. Exclusive canonicalization
 * renders `xmlns:xsi` on each `AttributeValue` that uses it and drops
 * `xmlns:xs`, which only appears inside the `xsi:type` QName. So `xmlns:xsi`
 * is declared on the values, and `xmlns:xs` stays on the statement and is
 * named in the reference's InclusiveNamespaces PrefixList (see
 * XS_INCLUSIVE_PREFIXES) so it survives canonicalization. Entries are sorted
 * by code-unit order so the built bytes stay canonical across locales.
 */
function buildAttributeStatement(
  attributes: NonNullable<SamlResponseParams["attributes"]>,
): string {
  const entries = [...attributes].sort((left, right) => compareCodeUnits(left.name, right.name));
  if (entries.length === 0) return "";
  return (
    `<saml:AttributeStatement xmlns:xs="${XS_URN}">` +
    entries
      .filter((attribute, index) => index === 0 || entries[index - 1]!.name !== attribute.name)
      .map((attribute) =>
        `<saml:Attribute Name="${escapeSamlAttribute(attribute.name)}" NameFormat="${escapeSamlAttribute(attribute.nameFormat ?? ATTRIBUTE_NAME_FORMAT_URI)}">` +
        entries.filter((entry) => entry.name === attribute.name).map((entry) =>
          `<saml:AttributeValue xmlns:xsi="${XSI_URN}" xsi:type="${ATTRIBUTE_VALUE_TYPE}">${escapeSamlText(entry.value)}</saml:AttributeValue>`).join("") +
        `</saml:Attribute>`,
      )
      .join("") +
    `</saml:AttributeStatement>`
  );
}

/**
 * Build the full signed Response with enveloped RSA-SHA256 signatures over BOTH
 * the inner <saml:Assertion> and the outer <samlp:Response>.
 */
export async function buildSignedSamlResponse(
  params: SamlResponseParams,
): Promise<IssuedSamlResponse> {
  const now = params.now ?? new Date();
  const issueInstant = formatSamlInstant(now);
  const notBefore = formatSamlInstant(new Date(now.getTime() - 30_000));
  const lifetimeSeconds = params.lifetimeSeconds ?? MAX_BEARER_WINDOW_SECONDS;
  const bearerSeconds = Math.min(lifetimeSeconds, MAX_BEARER_WINDOW_SECONDS);
  const bearerNotOnOrAfter = formatSamlInstant(new Date(now.getTime() + bearerSeconds * 1000));
  const sessionNotOnOrAfter = formatSamlInstant(new Date(now.getTime() + lifetimeSeconds * 1000));
  const assertionId = generateXmlId();
  const authnClass = params.authnClass ?? UNSPECIFIED_AUTHN_CONTEXT;
  const attributeStatement = params.attributes ? buildAttributeStatement(params.attributes) : "";
  const requestId = params.requestId && params.requestId.length > 0 ? params.requestId : null;
  const inResponseToAttr = requestId !== null ? `InResponseTo="${escapeSamlAttribute(requestId)}" ` : "";

  const coreAssertion =
    `<saml:Assertion xmlns:saml="${ASSERTION_URN}" ID="${assertionId}" IssueInstant="${issueInstant}" Version="2.0">` +
    `<saml:Issuer>${escapeSamlText(params.signing.entityId)}</saml:Issuer>` +
    `<saml:Subject>` +
    `<saml:NameID Format="${NAME_ID_FORMATS[params.subject.nameIdFormat ?? "emailAddress"]}">${escapeSamlText(params.subject.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="${BEARER_URN}">` +
    `<saml:SubjectConfirmationData ${inResponseToAttr}NotOnOrAfter="${bearerNotOnOrAfter}" Recipient="${escapeSamlAttribute(params.acsUrl)}"></saml:SubjectConfirmationData>` +
    `</saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${sessionNotOnOrAfter}">` +
    `<saml:AudienceRestriction><saml:Audience>${escapeSamlText(params.serviceProviderEntityId)}</saml:Audience></saml:AudienceRestriction>` +
    `</saml:Conditions>` +
    attributeStatement +
    `<saml:AuthnStatement AuthnInstant="${formatSamlInstant(params.subject.authenticatedAt)}" SessionIndex="${escapeSamlAttribute(params.subject.sessionIndex ?? assertionId)}" SessionNotOnOrAfter="${sessionNotOnOrAfter}">` +
    `<saml:AuthnContext><saml:AuthnContextClassRef>${escapeSamlText(authnClass)}</saml:AuthnContextClassRef></saml:AuthnContext>` +
    `</saml:AuthnStatement>` +
    `</saml:Assertion>`;

  const inclusiveNamespaces = attributeStatement
    ? `<ec:InclusiveNamespaces xmlns:ec="${C14N_URN}" PrefixList="${XS_INCLUSIVE_PREFIXES}"></ec:InclusiveNamespaces>`
    : "";

  const digestBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(coreAssertion));
  const digestValue = bytesToBase64(new Uint8Array(digestBytes));
  const signedInfo =
    `<ds:SignedInfo xmlns:ds="${DS_URN}">` +
    `<ds:CanonicalizationMethod Algorithm="${C14N_URN}"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="${RSA_SHA256_URN}"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${assertionId}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="${ENVELOPED_TRANSFORM_URN}"></ds:Transform>` +
    `<ds:Transform Algorithm="${C14N_URN}">${inclusiveNamespaces}</ds:Transform>` +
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
  const signatureValue = bytesToBase64(new Uint8Array(signatureBytes));
  const certificateBase64 = pemCertificateDerBase64(params.signing.certificate);
  const assertionSignature =
    `<ds:Signature xmlns:ds="${DS_URN}">` +
    signedInfo +
    `<ds:SignatureValue>${signatureValue}</ds:SignatureValue>` +
    `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certificateBase64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
    `</ds:Signature>`;

  const signedAssertion = coreAssertion.replace(
    "</saml:Issuer>",
    `</saml:Issuer>${assertionSignature}`,
  );

  // When Exclusive C14N canonicalizes <samlp:Response>, <ds:Signature> already
  // declares xmlns:ds, so the redundant xmlns:ds on child <ds:SignedInfo> is
  // omitted in the canonical byte stream of <samlp:Response>.
  const canonicalSignedAssertion = signedAssertion.replace(
    `<ds:SignedInfo xmlns:ds="${DS_URN}">`,
    "<ds:SignedInfo>",
  );

  return signedPostResponse({
    kind: "Response", destination: params.acsUrl, requestId, signing: params.signing,
    relayState: params.relayState, issueInstant, signedAssertion, canonicalSignedAssertion, inclusiveNamespaces,
  });
}

export function buildSignedLogoutResponse(params: {
  destination: string; requestId: string; signing: SamlSigningMaterial; relayState: string | null;
}): Promise<IssuedSamlResponse> {
  return signedPostResponse({ ...params, kind: "LogoutResponse", issueInstant: formatSamlInstant(new Date()) });
}

/** Both SAML status response types use the same enveloped signature and POST binding. */
async function signedPostResponse(params: {
  kind: "Response" | "LogoutResponse"; destination: string; requestId: string | null;
  signing: SamlSigningMaterial; relayState: string | null; issueInstant: string;
  signedAssertion?: string; canonicalSignedAssertion?: string; inclusiveNamespaces?: string;
}): Promise<IssuedSamlResponse> {
  const { kind, issueInstant, signedAssertion = "", canonicalSignedAssertion = "", inclusiveNamespaces = "" } = params;
  const responseId = generateXmlId();
  const certificateBase64 = pemCertificateDerBase64(params.signing.certificate);
  const inResponseToAttr = params.requestId ? `InResponseTo="${escapeSamlAttribute(params.requestId)}" ` : "";
  const responsePrefix =
    `<samlp:${kind} xmlns:samlp="${PROTOCOL_URN}" ` +
    `Destination="${escapeSamlAttribute(params.destination)}" ID="${responseId}" ` +
    `${inResponseToAttr}IssueInstant="${issueInstant}" Version="2.0">` +
    `<saml:Issuer xmlns:saml="${ASSERTION_URN}">${escapeSamlText(params.signing.entityId)}</saml:Issuer>`;
  const responseStatus =
    `<samlp:Status><samlp:StatusCode Value="${STATUS_SUCCESS}"></samlp:StatusCode></samlp:Status>`;
  const canonicalCoreResponse =
    responsePrefix + responseStatus + canonicalSignedAssertion + `</samlp:${kind}>`;

  const responseDigestBytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalCoreResponse),
  );
  const responseDigestValue = bytesToBase64(new Uint8Array(responseDigestBytes));
  const responseSignedInfoBody =
    `<CanonicalizationMethod Algorithm="${C14N_URN}"></CanonicalizationMethod>` +
    `<SignatureMethod Algorithm="${RSA_SHA256_URN}"></SignatureMethod>` +
    `<Reference URI="#${responseId}">` +
    `<Transforms>` +
    `<Transform Algorithm="${ENVELOPED_TRANSFORM_URN}"></Transform>` +
    `<Transform Algorithm="${C14N_URN}">${inclusiveNamespaces}</Transform>` +
    `</Transforms>` +
    `<DigestMethod Algorithm="${SHA256_DIGEST_URN}"></DigestMethod>` +
    `<DigestValue>${responseDigestValue}</DigestValue>` +
    `</Reference>`;
  const canonicalResponseSignedInfo = `<SignedInfo xmlns="${DS_URN}">${responseSignedInfoBody}</SignedInfo>`;
  const responseSigBytes = await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    params.signing.privateKey,
    new TextEncoder().encode(canonicalResponseSignedInfo),
  );
  const responseSignatureValue = bytesToBase64(new Uint8Array(responseSigBytes));
  const responseSignature =
    `<Signature xmlns="${DS_URN}">` +
    `<SignedInfo>${responseSignedInfoBody}</SignedInfo>` +
    `<SignatureValue>${responseSignatureValue}</SignatureValue>` +
    `<KeyInfo><X509Data><X509Certificate>${certificateBase64}</X509Certificate></X509Data></KeyInfo>` +
    `</Signature>`;

  const response =
    responsePrefix + responseSignature + responseStatus + signedAssertion + `</samlp:${kind}>`;
  const scriptNonce = postPageNonce();
  const samlResponse = encodeUtf8Base64(response);
  return {
    samlResponse,
    postPage: buildPostBindingPage(params, samlResponse, scriptNonce),
    scriptNonce,
  };
}

function encodeUtf8Base64(value: string): string {
  return bytesToBase64(new TextEncoder().encode(value));
}

function buildPostBindingPage(params: { destination: string; relayState: string | null }, samlResponse: string, nonce: string): string {
  const acs = escapeSamlXml(params.destination);
  const relay = params.relayState === null
    ? ""
    : `<input type="hidden" name="RelayState" value="${escapeSamlXml(params.relayState)}"/>`;
  return [
    "<!DOCTYPE html>",
    '<html lang="en"><head><meta charset="utf-8"/>',
    '<title>Continue to your application</title>',
    "</head><body>",
    `<form method="post" action="${acs}">`,
    `<input type="hidden" name="SAMLResponse" value="${samlResponse}"/>`,
    relay,
    "<noscript><button type=\"submit\">Continue</button></noscript>",
    "</form>",
    autoSubmitScript(nonce),
    "</body></html>",
  ].join("");
}
