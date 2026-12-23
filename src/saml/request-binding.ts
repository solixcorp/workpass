/**
 * HTTP-Redirect / HTTP-POST binding message decoding and strict AuthnRequest
 * parsing. Decoding and parsing never trust the content: everything is
 * allowlisted and bounded, and the extracted values are only treated as
 * verified after the caller confirms the binding signature or explicit SP
 * configuration.
 */

const MAX_ENCODED_LENGTH = 32_768;
const MAX_XML_LENGTH = 65_536;
const MAX_NESTING_DEPTH = 6;
const MAX_SKIPPED_ELEMENTS = 64;
const SAML_PROTOCOL_URN = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML_ASSERTION_URN = "urn:oasis:names:tc:SAML:2.0:assertion";
const POST_BINDING_URN = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const XML_NAMESPACE_URN = "http://www.w3.org/XML/1998/namespace";

const XML_ENTITY_ESCAPES: Record<string, string> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&apos;": "'",
};

const NCNAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const ID_PATTERN = /^[A-Za-z_][A-Za-z0-9_.-]{0,255}$/;
const TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const XML_DECLARATION_PATTERN = /^\uFEFF?\s*(?:<\?xml[^?]{0,256}\?>\s*)?/;

const ALLOWED_ROOT_ATTRIBUTES = new Set([
  "ID",
  "Version",
  "IssueInstant",
  "Destination",
  "AssertionConsumerServiceURL",
  "AssertionConsumerServiceIndex",
  "ProtocolBinding",
  "IsPassive",
  "ForceAuthn",
  "ProviderName",
  "Consent",
]);

const ALLOWED_ISSUER_FORMATS = new Set([
  "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
  "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
]);

const ALLOWED_NAMEID_FORMATS = new Set([
  "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
  "urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress",
  "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified",
  "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
]);

export interface ParsedSamlAuthnRequest {
  /** MUST be passed to the one-time claim before an assertion is issued. */
  id: string;
  issuer: string;
  issueInstant: Date;
  destination: string | null;
  acsUrl: string | null;
  protocolBinding: string | null;
  forceAuthn: boolean;
  isPassive: boolean;
}

/** Every rejection is deliberately generic so senders learn nothing. */
class SamlRequestError extends Error {
  constructor() {
    super("Invalid SAML authentication request");
  }
}

/** Copy into a standalone ArrayBuffer so the value types as BlobPart. */
function toArrayBufferStrict(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

/** Inflate a base64 encoded SAML message with a hard output bound. */
export async function inflateSamlMessage(encoded: string): Promise<string> {
  if (encoded.length === 0 || encoded.length > MAX_ENCODED_LENGTH) throw new SamlRequestError();
  // Accept padding-less base64url as well as standard base64 with padding.
  const base64 = encoded.replace(/=+$/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new SamlRequestError();
  }
  if (binary.length === 0 || binary.length > MAX_ENCODED_LENGTH) throw new SamlRequestError();
  const compressed = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  const xml = await inflateBounded(compressed);
  if (xml.length === 0 || xml.length > MAX_XML_LENGTH) throw new SamlRequestError();
  return xml;
}

/** Decode an uncompressed Base64 SAMLRequest from an HTTP-POST binding form (<= 64KB). */
export function decodePostSamlMessage(encoded: string): string {
  const normalized = encoded.replace(/\s+/g, "");
  if (normalized.length === 0 || normalized.length > MAX_XML_LENGTH) throw new SamlRequestError();
  const base64 = normalized.replace(/=+$/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]+$/.test(base64) || base64.length % 4 === 1) throw new SamlRequestError();
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new SamlRequestError();
  }
  if (binary.length === 0 || binary.length > MAX_XML_LENGTH) throw new SamlRequestError();
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  let xml: string;
  try {
    xml = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new SamlRequestError();
  }
  if (xml.length === 0 || xml.length > MAX_XML_LENGTH) throw new SamlRequestError();
  return xml;
}

async function inflateBounded(compressed: Uint8Array): Promise<string> {
  // The SAML binding de facto standard is raw DEFLATE; some senders use zlib.
  const formats: CompressionFormat[] = ["deflate-raw", "deflate"];
  for (const format of formats) {
    try {
      return await inflateWithFormat(compressed, format);
    } catch {
      // Try the next framing; the final failure throws below.
    }
  }
  throw new SamlRequestError();
}

async function inflateWithFormat(compressed: Uint8Array, format: CompressionFormat): Promise<string> {
  let stream: ReadableStream<Uint8Array>;
  try {
    const body = new Response(new Blob([toArrayBufferStrict(compressed)])).body;
    if (!body) throw new SamlRequestError();
    stream = body.pipeThrough(new DecompressionStream(format));
  } catch {
    throw new SamlRequestError();
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    let read: ReadableStreamReadResult<Uint8Array>;
    try {
      read = await reader.read();
    } catch {
      await reader.cancel().catch(() => undefined);
      throw new SamlRequestError();
    }
    if (read.done) break;
    total += read.value.byteLength;
    if (total > MAX_XML_LENGTH) {
      await reader.cancel().catch(() => undefined);
      throw new SamlRequestError();
    }
    chunks.push(read.value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(merged);
  } catch {
    throw new SamlRequestError();
  }
}

/** Unescape only the five predefined XML entities; everything else rejects. */
function unescapeXmlText(value: string): string {
  let result = "";
  let cursor = 0;
  while (cursor < value.length) {
    const ampersand = value.indexOf("&", cursor);
    if (ampersand < 0) {
      result += value.slice(cursor);
      break;
    }
    const semicolon = value.indexOf(";", ampersand);
    if (semicolon < 0 || semicolon > ampersand + 6) throw new SamlRequestError();
    const replacement = XML_ENTITY_ESCAPES[value.slice(ampersand, semicolon + 1)];
    if (replacement === undefined) throw new SamlRequestError();
    result += value.slice(cursor, ampersand) + replacement;
    cursor = semicolon + 1;
  }
  return result;
}

interface StartTag {
  name: string;
  attributes: Map<string, string>;
  selfClosing: boolean;
  /** Index of the first byte after the '>' of this start tag. */
  end: number;
}

type NamespaceMap = ReadonlyMap<string, string>;

function splitQName(qname: string): { prefix: string; localName: string } {
  const colon = qname.indexOf(":");
  if (colon < 0) {
    if (!NCNAME_PATTERN.test(qname) || qname === "xmlns") throw new SamlRequestError();
    return { prefix: "", localName: qname };
  }
  const prefix = qname.slice(0, colon);
  const localName = qname.slice(colon + 1);
  if (
    localName.includes(":") ||
    !NCNAME_PATTERN.test(prefix) ||
    !NCNAME_PATTERN.test(localName) ||
    prefix === "xmlns"
  ) {
    throw new SamlRequestError();
  }
  return { prefix, localName };
}

function isXmlnsAttribute(name: string): boolean {
  return name === "xmlns" || name.startsWith("xmlns:");
}

function extractNamespaces(attributes: Map<string, string>, parent: NamespaceMap): Map<string, string> {
  const next = new Map(parent);
  for (const [name, value] of attributes) {
    if (name === "xmlns") {
      if (value.length > 2048 || /[\u0000-\u0020\u007f]/.test(value)) throw new SamlRequestError();
      if (value === "") next.delete("");
      else next.set("", value);
      continue;
    }
    if (name.startsWith("xmlns:")) {
      const prefix = name.slice(6);
      if (
        !NCNAME_PATTERN.test(prefix) ||
        prefix === "xml" ||
        prefix === "xmlns" ||
        value.length === 0 ||
        value.length > 2048 ||
        /[\u0000-\u0020\u007f]/.test(value)
      ) {
        throw new SamlRequestError();
      }
      next.set(prefix, value);
    }
  }
  return next;
}

function resolveElementName(qname: string, namespaces: NamespaceMap): { namespaceUri: string; localName: string } {
  const { prefix, localName } = splitQName(qname);
  const namespaceUri = namespaces.get(prefix);
  if (prefix !== "" && !namespaceUri) throw new SamlRequestError();
  return { namespaceUri: namespaceUri ?? "", localName };
}

function scanStartTag(xml: string, position: number): StartTag {
  if (xml[position] !== "<" || xml[position + 1] === "/" || xml[position + 1] === "!" || xml[position + 1] === "?") {
    throw new SamlRequestError();
  }
  let cursor = position + 1;
  const tagNameStart = cursor;
  while (cursor < xml.length && /[A-Za-z0-9_.:-]/.test(xml[cursor]!)) cursor += 1;
  if (cursor === tagNameStart) throw new SamlRequestError();
  const name = xml.slice(tagNameStart, cursor);
  splitQName(name);
  const attributes = new Map<string, string>();
  for (;;) {
    while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;
    if (cursor >= xml.length) throw new SamlRequestError();
    const char = xml[cursor]!;
    if (char === ">") return { name, attributes, selfClosing: false, end: cursor + 1 };
    if (char === "/") {
      if (xml[cursor + 1] !== ">") throw new SamlRequestError();
      return { name, attributes, selfClosing: true, end: cursor + 2 };
    }
    const attrStart = cursor;
    while (cursor < xml.length && /[A-Za-z0-9_.:-]/.test(xml[cursor]!)) cursor += 1;
    const attributeName = xml.slice(attrStart, cursor);
    if (!attributeName) throw new SamlRequestError();
    if (!isXmlnsAttribute(attributeName)) {
      splitQName(attributeName);
    }
    while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;
    if (xml[cursor] !== "=") throw new SamlRequestError();
    cursor += 1;
    while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;
    const quote = xml[cursor];
    if (quote !== '"' && quote !== "'") throw new SamlRequestError();
    const valueEnd = xml.indexOf(quote, cursor + 1);
    if (valueEnd < 0) throw new SamlRequestError();
    const rawValue = xml.slice(cursor + 1, valueEnd);
    if (/[<>]/.test(rawValue)) throw new SamlRequestError();
    if (attributes.has(attributeName)) throw new SamlRequestError();
    attributes.set(attributeName, unescapeXmlText(rawValue));
    cursor = valueEnd + 1;
  }
}

function scanCloseTag(xml: string, position: number, expectedName: string): number {
  if (!xml.startsWith("</", position)) throw new SamlRequestError();
  let cursor = position + 2;
  const start = cursor;
  while (cursor < xml.length && /[A-Za-z0-9_.:-]/.test(xml[cursor]!)) cursor += 1;
  if (xml.slice(start, cursor) !== expectedName) throw new SamlRequestError();
  while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;
  if (xml[cursor] !== ">") throw new SamlRequestError();
  return cursor + 1;
}

function skipBoundedElement(
  xml: string,
  open: StartTag,
  parentNamespaces: NamespaceMap,
  depth: number,
  counter: { elements: number },
): { next: number; childElements: number } {
  if (depth > MAX_NESTING_DEPTH) throw new SamlRequestError();
  counter.elements += 1;
  if (counter.elements > MAX_SKIPPED_ELEMENTS) throw new SamlRequestError();

  const namespaces = extractNamespaces(open.attributes, parentNamespaces);
  resolveElementName(open.name, namespaces);
  for (const attrName of open.attributes.keys()) {
    if (isXmlnsAttribute(attrName)) continue;
    const { prefix } = splitQName(attrName);
    if (prefix !== "" && !namespaces.has(prefix)) throw new SamlRequestError();
  }

  if (open.selfClosing) return { next: open.end, childElements: 0 };

  let cursor = open.end;
  let childElements = 0;
  for (;;) {
    const nextLt = xml.indexOf("<", cursor);
    if (nextLt < 0 || nextLt - cursor > 4096) throw new SamlRequestError();
    const textChunk = xml.slice(cursor, nextLt);
    if (textChunk.length > 0) unescapeXmlText(textChunk);
    cursor = nextLt;
    if (xml.startsWith("</", cursor)) {
      return { next: scanCloseTag(xml, cursor, open.name), childElements };
    }
    const childOpen = scanStartTag(xml, cursor);
    const skipped = skipBoundedElement(xml, childOpen, namespaces, depth + 1, counter);
    childElements += 1;
    cursor = skipped.next;
  }
}

function parseTimestamp(value: string): Date {
  if (!TIMESTAMP_PATTERN.test(value)) throw new SamlRequestError();
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) throw new SamlRequestError();
  return parsed;
}

function readBoolean(value: string | undefined): boolean {
  if (value === undefined || value === "false" || value === "0") return false;
  if (value === "true" || value === "1") return true;
  throw new SamlRequestError();
}

/**
 * Parse a SAML 2.0 AuthnRequest with strict XXE/DTD/entity/structure validation
 * while supporting standard external SP variations (default or prefixed SAML
 * namespaces, Issuer-scoped assertion namespace, standard root attributes, and
 * bounded standard child elements).
 */
export function parseSamlAuthnRequest(input: string): ParsedSamlAuthnRequest {
  if (input.length === 0 || input.length > MAX_XML_LENGTH) throw new SamlRequestError();
  if (input.includes("<!")) throw new SamlRequestError();
  const xml = input.replace(XML_DECLARATION_PATTERN, "");
  if (xml.length === 0 || xml.includes("<?")) throw new SamlRequestError();

  const baseNamespaces = new Map<string, string>([["xml", XML_NAMESPACE_URN]]);
  const root = scanStartTag(xml, 0);
  if (root.selfClosing) throw new SamlRequestError();
  const rootNamespaces = extractNamespaces(root.attributes, baseNamespaces);
  const rootResolved = resolveElementName(root.name, rootNamespaces);
  if (rootResolved.localName !== "AuthnRequest" || rootResolved.namespaceUri !== SAML_PROTOCOL_URN) {
    throw new SamlRequestError();
  }

  for (const name of root.attributes.keys()) {
    if (isXmlnsAttribute(name)) continue;
    if (!ALLOWED_ROOT_ATTRIBUTES.has(name)) throw new SamlRequestError();
  }

  const id = root.attributes.get("ID") ?? "";
  if (!ID_PATTERN.test(id) || root.attributes.get("Version") !== "2.0") throw new SamlRequestError();
  const issueInstant = parseTimestamp(root.attributes.get("IssueInstant") ?? "");
  const protocolBinding = root.attributes.get("ProtocolBinding") ?? null;
  if (protocolBinding !== null && protocolBinding !== POST_BINDING_URN) throw new SamlRequestError();

  const destination = root.attributes.get("Destination") ?? null;
  const acsUrl = root.attributes.get("AssertionConsumerServiceURL") ?? null;
  if (destination !== null && (destination.length === 0 || destination.length > 2048 || /[\u0000-\u0020\u007f]/.test(destination))) {
    throw new SamlRequestError();
  }
  if (acsUrl !== null && (acsUrl.length === 0 || acsUrl.length > 2048 || /[\u0000-\u0020\u007f]/.test(acsUrl))) {
    throw new SamlRequestError();
  }
  const acsIndex = root.attributes.get("AssertionConsumerServiceIndex");
  if (acsIndex !== undefined && (!/^\d{1,5}$/.test(acsIndex) || Number(acsIndex) > 65_535)) {
    throw new SamlRequestError();
  }
  const providerName = root.attributes.get("ProviderName");
  if (providerName !== undefined && (providerName.length > 512 || /[\u0000-\u001f\u007f]/.test(providerName))) {
    throw new SamlRequestError();
  }
  const consent = root.attributes.get("Consent");
  if (consent !== undefined && (consent.length === 0 || consent.length > 512 || /[\u0000-\u0020\u007f]/.test(consent))) {
    throw new SamlRequestError();
  }
  const forceAuthn = readBoolean(root.attributes.get("ForceAuthn"));
  const isPassive = readBoolean(root.attributes.get("IsPassive"));

  let cursor = root.end;
  while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;

  // <Issuer> in the SAML 2.0 assertion namespace is mandatory and comes first.
  const issuerOpen = scanStartTag(xml, cursor);
  if (issuerOpen.selfClosing) throw new SamlRequestError();
  const issuerNamespaces = extractNamespaces(issuerOpen.attributes, rootNamespaces);
  const issuerResolved = resolveElementName(issuerOpen.name, issuerNamespaces);
  if (issuerResolved.localName !== "Issuer" || issuerResolved.namespaceUri !== SAML_ASSERTION_URN) {
    throw new SamlRequestError();
  }
  for (const attrName of issuerOpen.attributes.keys()) {
    if (isXmlnsAttribute(attrName)) continue;
    if (attrName !== "Format") throw new SamlRequestError();
    const formatValue = issuerOpen.attributes.get("Format")!;
    if (!ALLOWED_ISSUER_FORMATS.has(formatValue)) throw new SamlRequestError();
  }
  const issuerCloseLt = xml.indexOf("<", issuerOpen.end);
  if (issuerCloseLt < 0 || issuerCloseLt - issuerOpen.end > 2048) throw new SamlRequestError();
  const issuerValue = unescapeXmlText(xml.slice(issuerOpen.end, issuerCloseLt)).trim();
  if (issuerValue.length === 0 || issuerValue.length > 2048 || /[\u0000-\u001f\u007f]/.test(issuerValue)) {
    throw new SamlRequestError();
  }
  cursor = scanCloseTag(xml, issuerCloseLt, issuerOpen.name);

  const seenChildren = new Set<string>();
  const skipCounter = { elements: 0 };

  for (;;) {
    while (cursor < xml.length && /\s/.test(xml[cursor]!)) cursor += 1;
    if (cursor >= xml.length) throw new SamlRequestError();
    if (xml.startsWith("</", cursor)) {
      const rootCloseEnd = scanCloseTag(xml, cursor, root.name);
      if (/\S/.test(xml.slice(rootCloseEnd))) throw new SamlRequestError();
      return {
        id,
        issuer: issuerValue,
        issueInstant,
        destination,
        acsUrl,
        protocolBinding,
        forceAuthn,
        isPassive,
      };
    }

    const childOpen = scanStartTag(xml, cursor);
    const childNamespaces = extractNamespaces(childOpen.attributes, rootNamespaces);
    const childResolved = resolveElementName(childOpen.name, childNamespaces);
    if (seenChildren.has(childResolved.localName)) throw new SamlRequestError();
    seenChildren.add(childResolved.localName);

    if (childResolved.localName === "NameIDPolicy") {
      if (childResolved.namespaceUri !== SAML_PROTOCOL_URN) throw new SamlRequestError();
      for (const name of childOpen.attributes.keys()) {
        if (isXmlnsAttribute(name)) continue;
        if (!["AllowCreate", "Format", "SPNameQualifier"].includes(name)) throw new SamlRequestError();
      }
      const format = childOpen.attributes.get("Format");
      if (format !== undefined && !ALLOWED_NAMEID_FORMATS.has(format)) throw new SamlRequestError();
      const spNameQualifier = childOpen.attributes.get("SPNameQualifier");
      if (
        spNameQualifier !== undefined &&
        (spNameQualifier.length === 0 || spNameQualifier.length > 2048 || /[\u0000-\u001f\u007f]/.test(spNameQualifier))
      ) {
        throw new SamlRequestError();
      }
      readBoolean(childOpen.attributes.get("AllowCreate"));
      if (childOpen.selfClosing) {
        cursor = childOpen.end;
      } else {
        let inner = childOpen.end;
        while (inner < xml.length && /\s/.test(xml[inner]!)) inner += 1;
        cursor = scanCloseTag(xml, inner, childOpen.name);
      }
      continue;
    }

    if (
      childResolved.localName === "RequestedAuthnContext" ||
      childResolved.localName === "Scoping" ||
      childResolved.localName === "Extensions"
    ) {
      if (childResolved.namespaceUri !== SAML_PROTOCOL_URN) throw new SamlRequestError();
      const skipped = skipBoundedElement(xml, childOpen, rootNamespaces, 1, skipCounter);
      // SAML 2.0 Core §3.2.1 ExtensionsType requires minOccurs="1" child element.
      if (childResolved.localName === "Extensions" && skipped.childElements === 0) {
        throw new SamlRequestError();
      }
      cursor = skipped.next;
      continue;
    }

    if (childResolved.localName === "Conditions") {
      if (childResolved.namespaceUri !== SAML_ASSERTION_URN && childResolved.namespaceUri !== SAML_PROTOCOL_URN) {
        throw new SamlRequestError();
      }
      const skipped = skipBoundedElement(xml, childOpen, rootNamespaces, 1, skipCounter);
      cursor = skipped.next;
      continue;
    }

    throw new SamlRequestError();
  }
}

/** Escape for element text, matching exclusive C14N (& < > and CR as &#xD;). */
export function escapeSamlText(value: string): string {
  return value.replace(/[&<>\r]/g, (char) => {
    switch (char) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case "\r": return "&#xD;";
      default: return "&gt;";
    }
  });
}

/**
 * Escape for attribute values, matching exclusive C14N (&, <, ", \t, \n, \r).
 */
export function escapeSamlAttribute(value: string): string {
  return value.replace(/[&<"\t\n\r]/g, (char) => {
    switch (char) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case '"': return "&quot;";
      case "\t": return "&#x9;";
      case "\n": return "&#xA;";
      default: return "&#xD;";
    }
  });
}

/** Escape for HTML attributes in the POST binding page (forms are unsigned). */
export function escapeSamlXml(value: string): string {
  return value.replace(/[&<>"'\r]/g, (char) => {
    switch (char) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case ">": return "&gt;";
      case '"': return "&quot;";
      case "\r": return "&#xD;";
      default: return "&apos;";
    }
  });
}
