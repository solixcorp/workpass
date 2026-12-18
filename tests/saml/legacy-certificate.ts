/**
 * THROWAWAY TEST KEY. The private key below was generated only for this
 * fixture, by scripts/generate-saml-key.ts as it was at commit 606e889 (before
 * its DER encoding was fixed), run in scratch space. It protects nothing, is
 * configured nowhere and must never be used outside tests.
 *
 * Certificates in the shape the saml:keygen script produced before its DER
 * encoding was fixed: issuer and subject without the outer SEQUENCE, no NULL
 * algorithm parameters, a validity that is not UTCTime, and a signature over
 * UTF-8 re-encoded bytes. OpenSSL rejects them; workpass's own parser accepts
 * them. A deployed instance may be configured with one until it is reissued.
 */

import { derToPem } from "./saml-x509";

/** A genuine certificate printed by the old generator, and the key it belongs to (CN "internal-auth SAML IdP"). */
export const LEGACY_CERTIFICATE_PEM = `-----BEGIN CERTIFICATE-----
MIICujCCAaSgAwIBAgIIDUQSQk8NCHgwCwYJKoZIhvcNAQELMR8wHQYDVQQDDBZp
bnRlcm5hbC1hdXRoIFNBTUwgSWRQMCAXDjI2MTIxOFQxNDMyMThaFw4yOTEyMTdU
MTQzNzE4WjEfMB0GA1UEAwwWaW50ZXJuYWwtYXV0aCBTQU1MIElkUDCCASAwCwYJ
KoZIhvcNAQEBA4IBDwAwggEKAoIBAQDEa58VTLx2peRQwL510V5GPsQX6kSVk3PO
aCnGMMDY8/gf1T5VGBOpNhI9C/VeQccuOU77cAJytHJq55ZHg2cC0/0VQ5YuBMQD
QrQOhIlvFgTuRk+rjBUIuBHQszM8V1tN5SSuyeLQqghHUWK1Vosq2oJrmKcD63tR
vOIlQhPw058Mskp3TgzRfO9dkUxbza5cGAauyld+k0I67xnNAp9oStSTcjJkJZSZ
AqduTYE5iiOZlBht2xCrlAsCdyDIIjMeUaPgwyXpl/vTL/7I67gA3NGfZonfDcSf
Da7QBINSJ4IrynbFOon0SAdKxMJHe61WEy9LaU15C0V8DPFebkz/AgMBAAEwCwYJ
KoZIhvcNAQELA4IBAQC5AVdGmK9f2jVkb0/9s+nX2fL7Co/4e+zOeJKx9cJ6Unup
RCgpk/hJx4rMv/hEHYmQYi/sDK5UeHxyVrTO2qO0qUnll9pQRzjZne6ir59r5nqO
v6LQM0hKVNH+cH8u0bw0G3ed16CfZmspaI2SfB2buDzKtnfEqIhdja8cInIviIiK
0v877WI44Pi51MKo+3pr0c2MLzy8rT/+/G7qHI4JUOLRdDuN60u/K1x2Ke4QMpDk
QAwToZYR1A6hOZ8edc5GOm7PAxyX3tVvWT2Mbeo7ykrxEtJEUXULAWkbtURNTsn4
LTysdhrtxDViUzciJGonOCogrdbHly0nIZYL08wF
-----END CERTIFICATE-----
`;

export const LEGACY_PRIVATE_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDEa58VTLx2peRQ
wL510V5GPsQX6kSVk3POaCnGMMDY8/gf1T5VGBOpNhI9C/VeQccuOU77cAJytHJq
55ZHg2cC0/0VQ5YuBMQDQrQOhIlvFgTuRk+rjBUIuBHQszM8V1tN5SSuyeLQqghH
UWK1Vosq2oJrmKcD63tRvOIlQhPw058Mskp3TgzRfO9dkUxbza5cGAauyld+k0I6
7xnNAp9oStSTcjJkJZSZAqduTYE5iiOZlBht2xCrlAsCdyDIIjMeUaPgwyXpl/vT
L/7I67gA3NGfZonfDcSfDa7QBINSJ4IrynbFOon0SAdKxMJHe61WEy9LaU15C0V8
DPFebkz/AgMBAAECggEACICghPnRFkSHFhT9CZ+T0gmcgzm0v1H//mxu4BfmX5EF
nOcmFbJMA5Q5UbAtuzQXIA6caldTNWdPPqAIvTUlPxX+S66k/Rf5HitqHOjEaqBM
e739nxWz9JbEAQ5vLNdnnRixFlBB6iA6HINoePFAM/PI5BYNc/N8RctqpKWjTfAS
9XTo2MvLo7f0toCcWDTlmheZKQZBhRXRqTo9N06mrwvt7wOTGjotgrcVYxDBPyUY
bLyGy/5KEBX+B/j0YJATpHsbBG/N2MwU7AxcHHMpfoNf8/XamrDCmoKxY/k9QR9R
zPB/yajXbb0zoLLwkT/MCAFfMUTZlx9NU3CbGV5jSQKBgQDiRySg2ZmFULeymtYb
HaiEiDB6/9fphO/5pOWAz5M4HxXayOR7HGjwcAJqBl8Qs/C7GBXkeb4jUYCvrJUw
uWGy7nZ9Ae+UU1v5h1cBOnW0hyqiWXF2B1muipMPNUi+/RCAYXzQzopv0Tq5ni1X
wDkL+2cCb2S4CfVKY8npX8sXOQKBgQDeOHwsgfiHzK4iG5Qo26LbZIfzS02haGmC
FRgvdbx3+v7MPlbEiUU9/ec1ED33ZMQxhSbt8a/Snb26JOSWFmGfYvH7iJ5toFkA
Sk5goR/5tGZHQ8XeEvCVT6PmGjiOb5YkpPZZKiYVA1kgIV02/BG9iSVCMobLM3cl
bmkU5rUN9wKBgBfbpHMJPnSeBCBizvxg7im7KlFttFg82giaaFBikoUyUd2VnPGW
F0JyrO586X0bW+B+M6C5bWDP8R+UtM5EXZa+KeQYVihveZ0ftf69KTf1oHsprxrg
v4X1une6CIeKqzi+Dqj9ff84Mlbr5KAB9oHa6guJrzbwZdqIFvvyS7mRAoGBALSH
+wlFhZz9gbIf6ZvP41yNLY1P7f9lDeIqNP3JjpWCiaFwO5lrU59rOHx5d34WlPUO
EXRZVteqYspo0nPENwb/oUsR0HOLQwLjWw1RmOKJ1lWrD4K8rEsA6kwznSLKMJYQ
ljoV7d5AXBWoRUw4OElcs7I1ziAi7XaxXhkm3Iw9AoGAYLJS1aPzzQx872fXHn+d
i/ww0dRCeScMwewc3YjbJOcy5D1cff9IvUWkeZ1Q6hV6EgSHvz8rLQ7IKfDfOXJv
B4NmEnONOoS5PAOwPUWlGfPBHFv2mTJHbZH07aRfQt1J77bbsDYMYclXt8oi+vSx
QfSyvrb66RmLe3dqMOlEjTk=
-----END PRIVATE KEY-----
`;

export const LEGACY_CERTIFICATE_CN = "internal-auth SAML IdP";

function tlv(tag: number, content: number[]): number[] {
  if (content.length < 0x80) return [tag, content.length, ...content];
  const lengthBytes: number[] = [];
  for (let length = content.length; length > 0; length >>= 8) lengthBytes.unshift(length & 0xff);
  return [tag, 0x80 + lengthBytes.length, ...lengthBytes, ...content];
}

const ascii = (value: string) => Array.from(value, (char) => char.charCodeAt(0));

/**
 * A synthetic certificate around a real key pair, for the shapes the genuine
 * pair cannot show. `legacy` is the old malformed shape (bare SET names);
 * `standard` wraps each name in a SEQUENCE as RFC 5280 requires. A null name
 * leaves that name empty.
 */
export async function buildLegacyCertificatePem(
  keyPair: CryptoKeyPair,
  names: string | null | { issuer: string | null; subject: string | null },
  shape: "legacy" | "standard" = "legacy",
): Promise<string> {
  const { issuer, subject } = typeof names === "object" && names !== null ? names : { issuer: names, subject: names };
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const decode = (value: string) => Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
  const modulus = decode(jwk.n!);
  const nullParams = shape === "standard" ? [0x05, 0x00] : [];
  const algorithm = tlv(0x30, [...tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]), ...nullParams]);
  const rsaAlgorithm = tlv(0x30, [...tlv(0x06, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), ...nullParams]);
  const rsaKey = tlv(0x30, [...tlv(0x02, [0, ...modulus]), ...tlv(0x02, decode(jwk.e!))]);
  const spki = tlv(0x30, [...rsaAlgorithm, ...tlv(0x03, [0, ...rsaKey])]);
  const name = (commonName: string | null) => {
    const set = commonName === null
      ? tlv(0x31, [])
      : tlv(0x31, tlv(0x30, [...tlv(0x06, [0x55, 0x04, 0x03]), ...tlv(0x0c, Array.from(new TextEncoder().encode(commonName)))]));
    return shape === "standard" ? tlv(0x30, set) : set;
  };
  const validity = shape === "standard"
    ? tlv(0x30, [...tlv(0x17, ascii("261218100000Z")), ...tlv(0x17, ascii("291217100000Z"))])
    : tlv(0x30, [...tlv(0x17, ascii("261218T100000")), ...tlv(0x17, ascii("291217T100000"))]);
  const tbs = tlv(0x30, [
    ...tlv(0xa0, tlv(0x02, [0x02])),
    ...tlv(0x02, [0x01, 0x1c, 0x31, 0x33, 0x73, 0x26, 0x56, 0x78]),
    ...algorithm,
    ...name(issuer),
    ...validity,
    ...name(subject),
    ...spki,
  ]);
  const signature = Array.from(new Uint8Array(await crypto.subtle.sign(
    { name: "RSASSA-PKCS1-v1_5" },
    keyPair.privateKey,
    new Uint8Array(tbs),
  )));
  return derToPem(tlv(0x30, [...tbs, ...algorithm, ...tlv(0x03, [0, ...signature])]));
}
