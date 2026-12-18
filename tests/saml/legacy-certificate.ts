/**
 * Certificates in the shape the saml:keygen script produced before its DER
 * encoding was fixed: issuer and subject without the outer SEQUENCE, no NULL
 * algorithm parameters, a validity that is not UTCTime, and a signature over
 * UTF-8 re-encoded bytes. OpenSSL rejects them; workpass's own parser accepts
 * them. A deployed instance may be configured with one until it is reissued.
 */

import { derToPem } from "./saml-x509";

/** A certificate printed by the old script (CN "internal-auth SAML IdP"). Its private key was never kept. */
export const LEGACY_CERTIFICATE_PEM = `-----BEGIN CERTIFICATE-----
MIICujCCAaSgAwIBAgIIARwxM3MmVngwCwYJKoZIhvcNAQELMR8wHQYDVQQDDBZp
bnRlcm5hbC1hdXRoIFNBTUwgSWRQMCAXDjI2MTIxOFQxMTM2MjhaFw4yOTEyMTdU
MTE0MTI4WjEfMB0GA1UEAwwWaW50ZXJuYWwtYXV0aCBTQU1MIElkUDCCASAwCwYJ
KoZIhvcNAQEBA4IBDwAwggEKAoIBAQDU/Th43d9MOlHcGHq3fdjerQfB1UTw6J2i
RUTXKd6eTXuYYL8jIHFfW2n49ovdvvwHISKNisa2kLUtGXckd+ji+sn7lpkFgZ50
w15PVgSjSRSTCswgm6pQja39M9lsyp0UsjoUM2UypQ7jTHN9yuiZIUy0Aq6ne4XL
BdQp2RdIvXCCuIH1fQGpTaAcoYXi4HDjj2ijvqGZoHVA3VC9c8oYgT+ZKy6q8YbQ
X8wyFEvlkoUl0YAQjYy6W8IA+I0i6PXlTVnlcfnDYUyNiNchRJAtqK8yS4x/XWz3
VjmLpSUkl1SbumndJcoCB5xM1N/RTd2kw7X29ePSrQcxP8/4QpMzAgMBAAEwCwYJ
KoZIhvcNAQELA4IBAQCR8JdyczDauHaBU7+ZsUvTcZVnvz5KXnPmRylAgq8VriH3
o5KRAmpAc6xc0x98SAb+XGWE6NgztO7Fg0rkMWGDeF3srBfg0u4oT9dE7GPFSruZ
QOQZvtLWNbT+ZSGAXYaRxcSUiXLoE5RcPT+WbRpxobH6RUHLrotIq8ua37ohw77d
HjA16hHBkJl7o6B9/NlfY3JvG/7WGzlr49AMz6y0zstxCwPVwPBq3ZXxDiUPFDcf
wVyw2262AhUrfBJVGWHej+fRrgqu2dK0kYcBic6VroVhp/jfJPwHa5K+6wSujSME
Malq5SW7RBKEpZsJpRE9R4HUvbNIYeSdg2eebSGu
-----END CERTIFICATE-----
`;

export const LEGACY_CERTIFICATE_CN = "internal-auth SAML IdP";

function tlv(tag: number, content: number[]): number[] {
  if (content.length < 0x80) return [tag, content.length, ...content];
  const lengthBytes: number[] = [];
  for (let length = content.length; length > 0; length >>= 8) lengthBytes.unshift(length & 0xff);
  return [tag, 0x80 + lengthBytes.length, ...lengthBytes, ...content];
}

const ascii = (value: string) => Array.from(value, (char) => char.charCodeAt(0));

/** A legacy-shaped certificate around a real key pair; `commonName` null leaves the name empty. */
export async function buildLegacyCertificatePem(keyPair: CryptoKeyPair, commonName: string | null): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const decode = (value: string) => Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
  const modulus = decode(jwk.n!);
  const algorithm = tlv(0x30, tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
  const rsaAlgorithm = tlv(0x30, tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]));
  const rsaKey = tlv(0x30, [...tlv(0x02, [0, ...modulus]), ...tlv(0x02, decode(jwk.e!))]);
  const spki = tlv(0x30, [...rsaAlgorithm, ...tlv(0x03, [0, ...rsaKey])]);
  const name = commonName === null
    ? tlv(0x31, [])
    : tlv(0x31, tlv(0x30, [...tlv(0x06, [0x55, 0x04, 0x03]), ...tlv(0x0c, Array.from(new TextEncoder().encode(commonName)))]));
  const validity = tlv(0x30, [...tlv(0x17, ascii("261218T100000")), ...tlv(0x17, ascii("291217T100000"))]);
  const tbs = tlv(0x30, [
    ...tlv(0xa0, tlv(0x02, [0x02])),
    ...tlv(0x02, [0x01, 0x1c, 0x31, 0x33, 0x73, 0x26, 0x56, 0x78]),
    ...algorithm,
    ...name,
    ...validity,
    ...name,
    ...spki,
  ]);
  const signature = Array.from(new Uint8Array(await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    keyPair.privateKey,
    new TextEncoder().encode(String.fromCharCode(...tbs)),
  )));
  return derToPem(tlv(0x30, [...tbs, ...algorithm, ...tlv(0x03, [0, ...signature])]));
}
