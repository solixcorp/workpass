/**
 * Test and tooling support: the certificate encoder itself lives in
 * src/saml/x509-certificate.ts (shared with the saml:keygen script and the
 * reissue route) and is re-exported here; this file adds the structural
 * fixture certificate around a supplied RSA public key and base64url helpers.
 */

import {
  COMMON_NAME_OID,
  asciiBytes,
  rsaSubjectPublicKeyInfo,
  sha256RsaAlgorithm,
  tlv,
} from "../../src/saml/x509-certificate";

export {
  COMMON_NAME_OID,
  RSA_ENCRYPTION_OID,
  SHA256_RSA_OID,
  buildTbsCertificateDer,
  derToPem,
  finalizeCertificateDer,
  oid,
  tlv,
} from "../../src/saml/x509-certificate";

function commonName(cn: string = "sp"): number[] {
  const attributeType = tlv(0x06, COMMON_NAME_OID);
  const value = tlv(0x0c, asciiBytes(cn));
  const attribute = tlv(0x30, [...attributeType, ...value]);
  return tlv(0x30, tlv(0x31, attribute));
}

/** Structural certificate around the key with a placeholder signature: well-formed, but not signed. */
export function buildCertificateDer(modulus: Uint8Array, exponent: Uint8Array): number[] {
  const validity = tlv(0x30, [
    ...tlv(0x17, asciiBytes("250101000000Z")),
    ...tlv(0x17, asciiBytes("350101000000Z")),
  ]);
  const tbs = tlv(0x30, [
    ...tlv(0xa0, tlv(0x02, [0x02])),
    ...tlv(0x02, [0x01]),
    ...sha256RsaAlgorithm(),
    ...commonName(),
    ...validity,
    ...commonName(),
    ...rsaSubjectPublicKeyInfo(modulus, exponent),
  ]);
  return tlv(0x30, [
    ...tbs,
    ...sha256RsaAlgorithm(),
    ...tlv(0x03, [0, 0, 0]),
  ]);
}

/** Standard unpadded base64url over UTF-8 or raw bytes. */
export function toBase64Url(value: string | Uint8Array): string {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

/** Unpadded base64url decoder; tolerates trailing '=' and corrects pad length. */
export function fromBase64Url(value: string): Uint8Array {
  const base64 = value.replace(/=+$/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}
