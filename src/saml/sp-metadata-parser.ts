import { NAME_ID_FORMATS, samlEndpoint, samlProviderSettings, type SamlNameIdFormat } from "./service-providers";

const METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

interface XmlElement {
  name: string;
  namespace: string;
  attributes: Map<string, string>;
  text: string;
  children: XmlElement[];
}

function invalid(): never { throw new Error("Invalid SAML XML"); }

const entities = new Map(Object.entries({ amp: "&", lt: "<", gt: ">", apos: "'", quot: '"' }));
function unescapeXml(raw: string): string {
  return raw.replace(/&(?:([a-z]+);)?/g, (_, name) => entities.get(name) ?? invalid());
}

/** Restricted XML for metadata and logout. Consume the entire document, resolving
 * names at each element. No DTD, comments, CDATA, PI or user-defined entities. */
export function parseSamlXml(input: string, maxBytes: number): XmlElement {
  if (!input || input.length > maxBytes || new TextEncoder().encode(input).length > maxBytes ||
      /<!|\]\]>|[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/.test(input)) invalid();
  const xml = input.trim().replace(/^<\?xml\s+version\s*=\s*(['"])1\.0\1(?:\s+encoding\s*=\s*(['"])[Uu][Tt][Ff]-8\2)?(?:\s+standalone\s*=\s*(['"])(?:yes|no)\3)?\s*\?>\s*/, "");
  if (xml.includes("<?")) invalid();
  let cursor = 0;
  let count = 0;
  const take = (pattern: RegExp) => {
    pattern.lastIndex = cursor;
    const match = pattern.exec(xml);
    if (match) cursor = pattern.lastIndex;
    return match;
  };
  function element(parent: Map<string, string>, depth: number): XmlElement {
    if (depth > 32 || ++count > 4096) invalid();
    const tag = take(/<([A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?)/y)?.[1] ?? invalid();
    const attributes = new Map<string, string>();
    let namespaces = parent;
    for (;;) {
      const attr = take(/\s+([A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/y);
      if (!attr) break;
      const key = attr[1];
      if (attributes.has(key) || attributes.size >= 128) invalid();
      const value = unescapeXml(attr[2] ?? attr[3]);
      attributes.set(key, value);
      if (key === "xmlns" || key.startsWith("xmlns:")) {
        if (namespaces === parent) namespaces = new Map(parent);
        const prefix = key === "xmlns" ? "" : key.slice(6);
        if (prefix === "xmlns" || prefix === "xml" || (prefix && !value)) invalid();
        namespaces.set(prefix, value);
      }
    }
    const end = take(/\s*(\/?)>/y) ?? invalid();
    for (const key of attributes.keys()) {
      const separator = key.indexOf(":");
      if (separator < 0 || key.startsWith("xmlns:") || key.startsWith("xml:")) continue;
      if (!namespaces.has(key.slice(0, separator))) invalid();
    }
    const colon = tag.indexOf(":");
    const namespace = colon < 0 ? namespaces.get("") ?? "" : namespaces.get(tag.slice(0, colon)) ?? invalid();
    const node: XmlElement = { name: tag.slice(colon + 1), namespace, attributes, text: "", children: [] };
    if (end[1]) return node;
    for (;;) {
      const next = xml.indexOf("<", cursor);
      if (next < 0) invalid();
      node.text += unescapeXml(xml.slice(cursor, next));
      cursor = next;
      if (xml.startsWith("</", cursor)) {
        if (take(/<\/([\w.:-]+)\s*>/y)?.[1] !== tag) invalid();
        node.text = node.text.trim();
        return node;
      }
      node.children.push(element(namespaces, depth + 1));
    }
  }
  const root = element(new Map(), 0);
  if (cursor !== xml.length) invalid();
  return root;
}

function metadataChildren(node: XmlElement, name: string) {
  return node.children.filter((child) => child.namespace === METADATA && child.name === name);
}

function certificateIn(node: XmlElement): string {
  if (node.namespace === DS && node.name === "X509Certificate") {
    const data = node.text.replace(/\s/g, "");
    if (node.children.length || data.length > 16_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(data)) invalid();
    return `-----BEGIN CERTIFICATE-----\n${data.match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----`;
  }
  for (const child of node.children) {
    const pem = certificateIn(child);
    if (pem) return pem;
  }
  return "";
}

function location(node: XmlElement) {
  try { return samlEndpoint(node.attributes.get("Location")); } catch { return null; }
}

export function parseSpMetadata(xml: string) {
  const root = parseSamlXml(xml, 262_144);
  const entityId = root.attributes.get("entityID")?.trim();
  const descriptors = metadataChildren(root, "SPSSODescriptor");
  if (root.namespace !== METADATA || root.name !== "EntityDescriptor" || descriptors.length !== 1 ||
      !entityId || entityId.length > 2048 || /[\u0000-\u001f\u007f"']/.test(entityId)) invalid();
  const sp = descriptors[0];
  const acsUrls = metadataChildren(sp, "AssertionConsumerService").map((node) => {
    const index = node.attributes.get("index") ?? "";
    return {
      url: location(node), post: node.attributes.get("Binding") === POST,
      primary: ["true", "1"].includes(node.attributes.get("isDefault") ?? ""),
      index: /^\d{1,5}$/.test(index) ? Number(index) : 65536,
    };
  }).sort((a, b) => Number(b.post) - Number(a.post) || Number(b.primary) - Number(a.primary) || a.index - b.index)
    .flatMap(({ url }) => url ? [url] : []);
  const sloUrl = metadataChildren(sp, "SingleLogoutService")
    .filter((node) => [REDIRECT, POST].includes(node.attributes.get("Binding") ?? ""))
    .map(location).find(Boolean) ?? null;
  const urn = metadataChildren(sp, "NameIDFormat")[0]?.text;
  const nameIdFormat = (Object.keys(NAME_ID_FORMATS) as SamlNameIdFormat[]).find((key) => NAME_ID_FORMATS[key] === urn);
  const signed = sp.attributes.get("AuthnRequestsSigned") ?? "false";
  if (!["true", "1", "false", "0"].includes(signed)) invalid();
  let signingCertificate = "";
  for (const key of metadataChildren(sp, "KeyDescriptor")) {
    if ((key.attributes.get("use") ?? "signing") !== "signing") continue;
    signingCertificate = certificateIn(key);
    if (signingCertificate) break;
  }
  return {
    entityId, signingCertificate,
    ...samlProviderSettings({ acsUrl: acsUrls[0], acsUrls, sloUrl, nameIdFormat,
      wantAuthnRequestsSigned: signed === "true" || signed === "1" }),
  };
}
