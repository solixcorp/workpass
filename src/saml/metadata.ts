/**
 * SAML 2.0 metadata document for this identity provider. The document is
 * public, unsigned protocol metadata: the entity ID, the signing certificate,
 * and the single sign-on endpoints (HTTP-Redirect and HTTP-POST). It is
 * published only for service provider configuration and contains no private
 * material.
 */

import { pemCertificateDerBase64 } from "./certificates";
import { NAME_ID_FORMATS } from "./service-providers";

const MD_URN = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS_URN = "http://www.w3.org/2000/09/xmldsig#";
const PROTOCOL_URN = "urn:oasis:names:tc:SAML:2.0:protocol";
const REDIRECT_BINDING_URN = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const POST_BINDING_URN = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

export function buildSamlIdpMetadata(options: {
  entityId: string;
  certificate: string;
  ssoUrl: string;
  /** Published during a rotation overlap window. */
  previousCertificate?: string;
}): string {
  const certificateBase64 = pemCertificateDerBase64(options.certificate);
  const entityId = xmlEscape(options.entityId);
  const ssoUrl = xmlEscape(options.ssoUrl);
  const sloUrl = xmlEscape(`${new URL(options.ssoUrl).origin}/saml/slo`);
  return (
    `<md:EntityDescriptor xmlns:md="${MD_URN}" entityID="${entityId}">` +
    `<md:IDPSSODescriptor protocolSupportEnumeration="${PROTOCOL_URN}" WantAuthnRequestsSigned="true">` +
    `<md:KeyDescriptor use="signing">` +
    `<ds:KeyInfo xmlns:ds="${DS_URN}">` +
    `<ds:X509Data><ds:X509Certificate>${certificateBase64}</ds:X509Certificate></ds:X509Data>` +
    `</ds:KeyInfo>` +
    `</md:KeyDescriptor>` +
    `${options.previousCertificate
      ? `<md:KeyDescriptor use="signing">` +
        `<ds:KeyInfo xmlns:ds="${DS_URN}">` +
        `<ds:X509Data><ds:X509Certificate>${pemCertificateDerBase64(options.previousCertificate)}</ds:X509Certificate></ds:X509Data>` +
        `</ds:KeyInfo>` +
        `</md:KeyDescriptor>`
      : ""}` +
    `<md:SingleLogoutService Binding="${REDIRECT_BINDING_URN}" Location="${sloUrl}"/>` +
    `<md:SingleLogoutService Binding="${POST_BINDING_URN}" Location="${sloUrl}"/>` +
    Object.values(NAME_ID_FORMATS).map((format) => `<md:NameIDFormat>${format}</md:NameIDFormat>`).join("") +
    `<md:SingleSignOnService Binding="${REDIRECT_BINDING_URN}" Location="${ssoUrl}"/>` +
    `<md:SingleSignOnService Location="${ssoUrl}" Binding="${POST_BINDING_URN}"/>` +
    `</md:IDPSSODescriptor>` +
    `</md:EntityDescriptor>`
  );
}

function xmlEscape(value: string): string {
  return value.replace(/[&<>"']/g, (char) => {
    switch (char) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case ">": return "&gt;";
      case '"': return "&quot;";
      default: return "&apos;";
    }
  });
}
