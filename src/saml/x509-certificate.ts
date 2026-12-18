/**
 * DER encoder for the self-signed X.509 certificate of the SAML identity
 * provider. Shared by the saml:keygen script and the certificate reissue
 * route, so both emit the same bytes. Web Crypto only: the signature is made
 * by the caller's CryptoKey, which never needs to be extractable.
 */

export const RSA_ENCRYPTION_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
export const SHA256_RSA_OID = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
export const COMMON_NAME_OID = [0x55, 0x04, 0x03];

export function tlv(tag: number, content: number[]): number[] {
  if (content.length < 0x80) return [tag, content.length, ...content];
  const lengthBytes: number[] = [];
  let length = content.length;
  while (length > 0) {
    lengthBytes.unshift(length & 0xff);
    length >>= 8;
  }
  return [tag, 0x80 + lengthBytes.length, ...lengthBytes, ...content];
}

export function oid(value: number[]): number[] {
  return tlv(0x06, value);
}

/** AlgorithmIdentifier for rsaEncryption; the NULL parameters are required by RFC 3279. */
export function rsaEncryptionAlgorithm(): number[] {
  return tlv(0x30, [...oid(RSA_ENCRYPTION_OID), 0x05, 0x00]);
}

/** AlgorithmIdentifier for sha256WithRSAEncryption; RFC 4055 requires the explicit NULL parameters. */
export function sha256RsaAlgorithm(): number[] {
  return tlv(0x30, [...oid(SHA256_RSA_OID), 0x05, 0x00]);
}

/** Minimal positive DER INTEGER content: no redundant leading zeros, a 0x00 pad when the top bit is set. */
export function positiveIntegerContent(bytes: number[]): number[] {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
  const trimmed = bytes.slice(start);
  return trimmed[0]! >= 0x80 ? [0, ...trimmed] : trimmed;
}

export function asciiBytes(value: string): number[] {
  return Array.from(value, (char) => char.charCodeAt(0));
}

/** SubjectPublicKeyInfo around an RSA modulus and exponent. */
export function rsaSubjectPublicKeyInfo(modulus: Uint8Array, exponent: Uint8Array): number[] {
  const modulusBytes = Array.from(modulus, (byte) => byte & 0xff);
  const exponentBytes = Array.from(exponent, (byte) => byte & 0xff);
  const modulusInteger = modulusBytes[0]! >= 0x80
    ? tlv(0x02, [0, ...modulusBytes])
    : tlv(0x02, modulusBytes);
  const rsaPublicKey = tlv(0x30, [...modulusInteger, ...tlv(0x02, exponentBytes)]);
  return tlv(0x30, [
    ...rsaEncryptionAlgorithm(),
    ...tlv(0x03, [0, ...rsaPublicKey]),
  ]);
}

/** DER of the TBSCertificate for a self-signed certificate around the key. */
export function buildTbsCertificateDer(options: {
  modulus: Uint8Array;
  exponent: Uint8Array;
  commonName: string;
  notBeforeUtc: string;
  notAfterUtc: string;
  serial: number[];
}): number[] {
  const name = tlv(0x30, tlv(0x31, tlv(0x30, [
    ...tlv(0x06, COMMON_NAME_OID),
    ...tlv(0x0c, Array.from(new TextEncoder().encode(options.commonName))),
  ])));
  const validity = tlv(0x30, [
    ...tlv(0x17, asciiBytes(options.notBeforeUtc)),
    ...tlv(0x17, asciiBytes(options.notAfterUtc)),
  ]);
  return tlv(0x30, [
    ...tlv(0xa0, tlv(0x02, [0x02])),
    ...tlv(0x02, positiveIntegerContent(options.serial)),
    ...sha256RsaAlgorithm(),
    ...name,
    ...validity,
    ...name,
    ...rsaSubjectPublicKeyInfo(options.modulus, options.exponent),
  ]);
}

/** Certificate DER from TBSCertificate bytes and the caller's RSA signature. */
export function finalizeCertificateDer(tbs: number[], signature: number[]): number[] {
  return tlv(0x30, [
    ...tbs,
    ...sha256RsaAlgorithm(),
    ...tlv(0x03, [0, ...signature]),
  ]);
}

export function derToPem(der: number[]): string {
  let binary = "";
  for (const byte of der) binary += String.fromCharCode(byte);
  const lines = (btoa(binary).match(/.{1,64}/g) ?? []).join("\n");
  return `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`;
}

/** UTCTime content, YYMMDDHHMMSSZ. Only years 1950 to 2049 are representable. */
export function toUtcTime(date: Date): string {
  const year = date.getUTCFullYear();
  if (!(year >= 1950 && year < 2050)) throw new Error("A UTCTime cannot encode years outside 1950-2049");
  return `${date.toISOString().slice(2, 19).replace(/[-:T]/g, "")}Z`;
}

/** 8 random bytes as a DER-safe positive serial: top bit clear, leading byte never zero. */
export function randomCertificateSerial(): number[] {
  const serial = Array.from(crypto.getRandomValues(new Uint8Array(8)), (byte) => byte & 0x7f);
  serial[0] = serial[0]! || 1;
  return serial;
}

export interface SelfSignedCertificate {
  der: number[];
  pem: string;
  tbs: number[];
  signature: Uint8Array;
}

/**
 * Build and sign a self-signed RSA SHA-256 certificate. `privateKey` must be
 * the RSASSA-PKCS1-v1_5 / SHA-256 signing key that belongs to `modulus` and
 * `exponent`; the caller checks that pairing.
 */
export async function buildSelfSignedCertificate(options: {
  modulus: Uint8Array;
  exponent: Uint8Array;
  privateKey: CryptoKey;
  commonName: string;
  notBefore: Date;
  notAfter: Date;
  serial?: number[];
}): Promise<SelfSignedCertificate> {
  const tbs = buildTbsCertificateDer({
    modulus: options.modulus,
    exponent: options.exponent,
    commonName: options.commonName,
    notBeforeUtc: toUtcTime(options.notBefore),
    notAfterUtc: toUtcTime(options.notAfter),
    serial: options.serial ?? randomCertificateSerial(),
  });
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, options.privateKey, new Uint8Array(tbs)),
  );
  const der = finalizeCertificateDer(tbs, Array.from(signature));
  return { der, pem: derToPem(der), tbs, signature };
}
