import type { Env } from "../env";
import { buildSignedSamlResponse, type SamlResponseParams } from "./assertion";
import { importSamlServiceProviderTrustedKey, pemCertificateDerBase64 } from "./certificates";
import { parseSamlXml } from "./sp-metadata-parser";
import { escapeSamlAttribute, escapeSamlText } from "./request-binding";

const SAML = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
const XENC = "http://www.w3.org/2001/04/xmlenc#";
const XENC11 = "http://www.w3.org/2009/xmlenc11#";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SHA256 = `${XENC}sha256`;
const b64 = (bytes: Uint8Array) => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s); };
const bytes = (value: string) => Uint8Array.from(atob(value), c => c.charCodeAt(0));

export async function ensureSamlExtendedSchema(env: Env): Promise<void> {
  const columns = await env.DB.prepare("PRAGMA table_info(saml_service_providers)").all<{ name: string }>();
  for (const [name, definition] of [["encrypt_assertions", "INTEGER NOT NULL DEFAULT 0"], ["encryption_certificate", "TEXT NOT NULL DEFAULT ''"]]) {
    if (!columns.results.some(column => column.name === name)) {
      try { await env.DB.prepare(`ALTER TABLE saml_service_providers ADD COLUMN ${name} ${definition}`).run(); }
      catch (error) {
        const current = await env.DB.prepare("PRAGMA table_info(saml_service_providers)").all<{ name: string }>();
        if (!current.results.some(column => column.name === name)) throw error;
      }
    }
  }
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS saml_active_sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_token TEXT NOT NULL, sp_id TEXT NOT NULL,
    entity_id TEXT NOT NULL, name_id TEXT NOT NULL, name_id_format TEXT NOT NULL, session_index TEXT NOT NULL,
    slo_url TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, logged_out_at TEXT
  )`).run();
}

export async function encryptSamlAssertionXml(signedAssertionXml: string, spEncryptionCertPem: string): Promise<string> {
  // Reuse certificate validation, including validity and minimum RSA key size.
  const verifyKey = await importSamlServiceProviderTrustedKey(spEncryptionCertPem);
  // The trusted key is deliberately non-extractable; obtain the public components
  // from the certificate's RSA key and import them through the existing parser.
  const { extractRsaSubjectPublicKeyInfo } = await import("./certificates");
  const { rsaEncryptionAlgorithm, tlv } = await import("./x509-certificate");
  const rsa = extractRsaSubjectPublicKeyInfo(spEncryptionCertPem);
  const spki = new Uint8Array(tlv(0x30, [...rsaEncryptionAlgorithm(), ...tlv(0x03, [0, ...rsa])]));
  void verifyKey;
  const publicKey = await crypto.subtle.importKey("spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, new TextEncoder().encode(signedAssertionXml)));
  const content = new Uint8Array(iv.length + ciphertext.length); content.set(iv); content.set(ciphertext, iv.length);
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, await crypto.subtle.exportKey("raw", key)));
  return `<saml2:EncryptedAssertion xmlns:saml2="${SAML}"><xenc:EncryptedData xmlns:xenc="${XENC}" Type="${XENC}Element">` +
    `<xenc:EncryptionMethod Algorithm="${XENC11}aes256-gcm"></xenc:EncryptionMethod>` +
    `<ds:KeyInfo xmlns:ds="${DS}"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="${XENC11}rsa-oaep">` +
    `<ds:DigestMethod Algorithm="${SHA256}"></ds:DigestMethod><xenc11:MGF xmlns:xenc11="${XENC11}" Algorithm="${XENC11}mgf1sha256"></xenc11:MGF>` +
    `</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>${b64(wrapped)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>` +
    `<xenc:CipherData><xenc:CipherValue>${b64(content)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml2:EncryptedAssertion>`;
}

export async function decryptSamlAssertionXml(encryptedAssertionXml: string, spPrivateKey: CryptoKey): Promise<string> {
  const root = parseSamlXml(encryptedAssertionXml, 1_000_000);
  const child = (node: typeof root, ns: string, name: string) => {
    const found = node.children.filter(item => item.namespace === ns && item.name === name);
    if (found.length !== 1) throw new Error("Invalid encrypted assertion");
    return found[0]!;
  };
  if (root.namespace !== SAML || root.name !== "EncryptedAssertion") throw new Error("Invalid encrypted assertion");
  const data = child(root, XENC, "EncryptedData");
  if (data.attributes.get("Type") !== `${XENC}Element` || child(data, XENC, "EncryptionMethod").attributes.get("Algorithm") !== `${XENC11}aes256-gcm`) throw new Error("Unsupported encryption");
  const encryptedKey = child(child(data, DS, "KeyInfo"), XENC, "EncryptedKey");
  const method = child(encryptedKey, XENC, "EncryptionMethod");
  if (method.attributes.get("Algorithm") !== `${XENC11}rsa-oaep` || child(method, DS, "DigestMethod").attributes.get("Algorithm") !== SHA256 || child(method, XENC11, "MGF").attributes.get("Algorithm") !== `${XENC11}mgf1sha256`) throw new Error("Unsupported key encryption");
  const cipher = (node: typeof root) => bytes(child(child(node, XENC, "CipherData"), XENC, "CipherValue").text);
  const rawKey = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, spPrivateKey, cipher(encryptedKey));
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
  const content = cipher(data);
  if (content.length < 28) throw new Error("Invalid encrypted assertion");
  return new TextDecoder("utf-8", { fatal: true }).decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: content.slice(0, 12), tagLength: 128 }, key, content.slice(12)));
}

/** Build a signed response containing an independently signed, encrypted assertion. */
export async function buildEncryptedSamlResponseXml(params: SamlResponseParams, spEncryptionCertPem: string): Promise<string> {
  const issued = await buildSignedSamlResponse(params);
  const response = new TextDecoder().decode(bytes(issued.samlResponse));
  const assertion = response.match(/<saml:Assertion\b[\s\S]*?<\/saml:Assertion>/)?.[0];
  if (!assertion) throw new Error("Signed assertion missing");
  const encrypted = await encryptSamlAssertionXml(assertion, spEncryptionCertPem);
  const id = `id${crypto.randomUUID().replace(/-/g, "")}`;
  const instant = (params.now ?? new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
  const request = params.requestId ? `InResponseTo="${escapeSamlAttribute(params.requestId)}" ` : "";
  const prefix = `<samlp:Response xmlns:samlp="${PROTOCOL}" Destination="${escapeSamlAttribute(params.acsUrl)}" ID="${id}" ${request}IssueInstant="${instant}" Version="2.0"><saml:Issuer xmlns:saml="${SAML}">${escapeSamlText(params.signing.entityId)}</saml:Issuer>`;
  const rest = `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>${encrypted}</samlp:Response>`;
  const digest = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(prefix + rest))));
  const body = `<CanonicalizationMethod Algorithm="${C14N}"></CanonicalizationMethod><SignatureMethod Algorithm="${RSA_SHA256}"></SignatureMethod><Reference URI="#${id}"><Transforms><Transform Algorithm="${DS}enveloped-signature"></Transform><Transform Algorithm="${C14N}"></Transform></Transforms><DigestMethod Algorithm="${SHA256}"></DigestMethod><DigestValue>${digest}</DigestValue></Reference>`;
  const signedInfo = `<SignedInfo xmlns="${DS}">${body}</SignedInfo>`;
  const signature = b64(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", params.signing.privateKey, new TextEncoder().encode(signedInfo))));
  return `${prefix}<Signature xmlns="${DS}"><SignedInfo>${body}</SignedInfo><SignatureValue>${signature}</SignatureValue><KeyInfo><X509Data><X509Certificate>${pemCertificateDerBase64(params.signing.certificate)}</X509Certificate></X509Data></KeyInfo></Signature>${rest}`;
}
