import { afterEach, beforeAll, beforeEach, expect, setSystemTime, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import { ORIGIN, startApp } from "../oidc/oidc-harness";
import { ASSERTION_NS, DS_NS, base64, createIdp, type Idp } from "./signature-verifier";
import { SESSION_USE_PATH } from "../../src/security/session-trust-contract";

const ENTITY = "urn:corp:service";
const ACS = "https://sp.example.test/acs";
const OTHER = "https://secondary.example.test/acs";
const SLO = "https://sp.example.test/logout";
const METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
const PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
const BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-";
const PARSE = "/api/admin/saml/parse-metadata";
const INTEGRATION = "/api/admin/applications/enterprise/integration";
const EMAIL = "admin@handoff.test";
let app: Awaited<ReturnType<typeof startApp>>;
let idp: Idp;
let sp: Idp;

beforeAll(async () => { [idp, sp] = await Promise.all([createIdp(), createIdp()]); });
beforeEach(async () => {
  app = await startApp({
    SAML_IDP_ENTITY_ID: `${ORIGIN}/saml/metadata`, SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate,
    SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem, MFA_REQUIRE: "off",
  });
});
afterEach(() => app?.sqlite.close());

const unsigned = `<EntityDescriptor xmlns="${METADATA}" entityID="${ENTITY}"><SPSSODescriptor>
  <AssertionConsumerService Binding="${BINDING}POST" Location="${ACS}" index="0"/>
</SPSSODescriptor></EntityDescriptor>`;

test("metadata import selects signing keys, orders HTTPS endpoints and supports default namespaces", async () => {
  const cert = sp.signing.certificate.trim();
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
    <saml2md:EntityDescriptor xmlns:saml2md="${METADATA}" xmlns:md="${METADATA}" xmlns:ds="${DS_NS}" entityID="${ENTITY}">
      <md:SPSSODescriptor AuthnRequestsSigned="1">
        <md:KeyDescriptor use="encryption"><ds:X509Certificate>AAAA</ds:X509Certificate></md:KeyDescriptor>
        <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
          ${cert.split("\n").slice(1, -1).join("\n")}
        </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
        <md:SingleLogoutService Binding="${BINDING}POST" Location="http://invalid.test/"/>
        <md:SingleLogoutService Binding="${BINDING}Redirect" Location="${SLO}"/>
        <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
        <md:AssertionConsumerService Binding="${BINDING}Redirect" Location="${ACS}/redirect" index="0"/>
        <md:AssertionConsumerService Binding="${BINDING}POST" Location="${OTHER}?a=1&amp;b=2" index="2"/>
        <md:AssertionConsumerService Binding="${BINDING}POST" Location="${ACS}" index="3" isDefault="true"/>
        <md:AssertionConsumerService Binding="${BINDING}POST" Location="${OTHER}" index="1"/>
      </md:SPSSODescriptor>
    </saml2md:EntityDescriptor>`;
  const imported = await app.call(PARSE, { xml });
  expect(imported.status).toBe(200);
  expect(await imported.json()).toEqual({
    entityId: ENTITY, acsUrl: ACS, acsUrls: [ACS, OTHER, `${OTHER}?a=1&b=2`, `${ACS}/redirect`],
    sloUrl: SLO, nameIdFormat: "persistent", wantAuthnRequestsSigned: true, signingCertificate: cert,
  });
  expect(await (await app.call(PARSE, { xml: unsigned })).json()).toEqual({
    entityId: ENTITY, acsUrl: ACS, acsUrls: [ACS], sloUrl: null, nameIdFormat: "emailAddress",
    wantAuthnRequestsSigned: false, signingCertificate: "",
  });
  const metadata = await (await app.call("/saml/metadata")).text();
  for (const binding of ["Redirect", "POST"]) {
    expect(metadata).toContain(`<md:SingleLogoutService Binding="${BINDING}${binding}" Location="${ORIGIN}/saml/slo"/>`);
  }
  expect([...metadata.matchAll(/<md:NameIDFormat>[^<]+:([\w]+)<\/md:NameIDFormat>/g)].map((m) => m[1]))
    .toEqual(["emailAddress", "persistent", "transient", "unspecified"]);
});

test("metadata import rejects malformed, unsafe, oversized and cross-origin input", async () => {
  expect((await app.call(PARSE, { xml: unsigned.padEnd(262_144) })).status).toBe(200);
  for (const xml of [undefined, "", `<!DOCTYPE foo [<!ENTITY x SYSTEM 'file:///invalid'>]>${unsigned}`,
    `<?xml version="1.0"?><?extra?>${unsigned}`, unsigned + unsigned, unsigned.replace(ACS, "http://invalid.test"),
    unsigned.replace(ENTITY, "&unknown;"), unsigned.replace("<SPSSODescriptor>", `<SPSSODescriptor label="${"한".repeat(90_000)}">`),
    unsigned.replace("</SPSSODescriptor>", "")]) {
    const response = await app.call(PARSE, { xml });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "유효한 SAML 서비스 제공자 메타데이터 XML이 아닙니다." });
  }
  expect((await app.call(PARSE, { xml: unsigned }, { Origin: "https://other.test" })).status).toBe(403);
  app.jar.clear();
  expect((await app.call(PARSE, { xml: unsigned })).status).toBe(401);
});

async function enableProvider(settings: Record<string, unknown> = {}) {
  expect((await app.call("/api/admin/saml-service-providers", {
    entityId: ENTITY, acsUrl: ACS, wantAuthnRequestsSigned: false, ...settings,
  })).status).toBe(201);
  expect((await app.call("/api/admin/applications", {
    slug: "enterprise", name: "Enterprise", protocol: "saml", binding: ENTITY,
  })).status).toBe(201);
  expect((await app.call("/api/admin/applications/enterprise/enable", {})).status).toBe(200);
}

const update = (body: Record<string, unknown>) => app.call(INTEGRATION, body, {}, "PUT");

test("unsigned apps launch from the dashboard and support validated integration changes", async () => {
  await enableProvider();
  const login = `${ORIGIN}/saml/login/enterprise`;
  const visible = await (await app.call("/api/applications")).json() as { applications: { slug: string }[] };
  expect(visible.applications.find((a) => a.slug === "enterprise")).toMatchObject({ launchUrl: login, launchInitiatesLogin: true });
  expect(await (await app.call(INTEGRATION)).json()).toMatchObject({
    saml: { entityId: ENTITY, acsUrl: ACS, acsUrls: [ACS], sloUrl: null, nameIdFormat: "emailAddress",
      wantAuthnRequestsSigned: false, signingCertificate: "" },
    endpoints: { metadata: `${ORIGIN}/saml/metadata`, sso: `${ORIGIN}/saml/sso`, slo: `${ORIGIN}/saml/slo`, login },
  });
  for (const invalid of [{ wantAuthnRequestsSigned: true }, { wantAuthnRequestsSigned: "false" }, { nameIdFormat: "other" },
    { acsUrls: ["https://user@sp.test/"] }, { sloUrl: `${SLO}#` }, { acsUrls: ["http://sp.test/"] },
    { acsUrls: Array.from({ length: 10 }, (_, i) => `${ACS}/${i}`) }]) {
    expect((await update(invalid)).status).toBe(400);
  }
  const changes = { acsUrls: [OTHER, ACS, OTHER], sloUrl: SLO, nameIdFormat: "persistent",
    wantAuthnRequestsSigned: true, signingCertificate: sp.signing.certificate.trim() };
  expect((await update(changes)).status).toBe(200);
  expect(await (await app.call(INTEGRATION)).json()).toMatchObject({ saml: { ...changes, acsUrls: [ACS, OTHER] } });
  expect((await update({ acsUrl: OTHER, sloUrl: null, wantAuthnRequestsSigned: false, signingCertificate: "" })).status).toBe(200);
  expect(await (await app.call(INTEGRATION)).json()).toMatchObject({ saml: { acsUrl: OTHER, acsUrls: [OTHER], sloUrl: null, wantAuthnRequestsSigned: false } });
});

function message(kind: "LogoutRequest" | "AuthnRequest", nameId = EMAIL, index?: string, acs = OTHER) {
  const id = `_${crypto.randomUUID()}`;
  const logout = kind === "LogoutRequest";
  const xml = `<p:${kind} xmlns:p="${PROTOCOL}" xmlns:s="${ASSERTION_NS}" ID="${id}" Version="2.0"
    Destination="${ORIGIN}/saml/${logout ? "slo" : "sso"}" IssueInstant="${new Date().toISOString()}"
    ${logout ? "" : `AssertionConsumerServiceURL="${acs}"`}><s:Issuer>${ENTITY}</s:Issuer>
    ${logout ? `<s:NameID>${nameId}</s:NameID>` : ""}${index ? `<p:SessionIndex>${index}</p:SessionIndex>` : ""}</p:${kind}>`;
  return { id, xml };
}

async function redirect(xml: string, signed = false) {
  const stream = new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  const encoded = base64(new Uint8Array(await new Response(stream).arrayBuffer()));
  let query = `SAMLRequest=${encodeURIComponent(encoded)}&RelayState=enterprise`;
  if (signed) {
    query += `&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
    const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", sp.signing.privateKey, new TextEncoder().encode(query));
    query += `&Signature=${encodeURIComponent(base64(new Uint8Array(sig)))}`;
  }
  return `/saml/${xml.includes("LogoutRequest") ? "slo" : "sso"}?${query}`;
}

function post(xml: string) {
  const body = new URLSearchParams({ SAMLRequest: base64(new TextEncoder().encode(xml)), RelayState: "enterprise" });
  return app.call(xml.includes("LogoutRequest") ? "/saml/slo" : "/saml/sso", body.toString(), {
    "Content-Type": "application/x-www-form-urlencoded", Origin: new URL(ACS).origin,
  });
}

async function verified(response: Response, destination: string) {
  expect(response.status).toBe(200);
  expect(response.headers.get("Content-Security-Policy")).toContain(`form-action ${new URL(destination).origin}`);
  const html = await response.text();
  expect(html).toContain(`action="${destination}"`);
  expect(html).toContain('name="RelayState" value="enterprise"');
  const xml = atob(/name="SAMLResponse" value="([^"]+)"/.exec(html)![1]!);
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const root = doc.documentElement;
  expect(root.namespaceURI).toBe(PROTOCOL);
  expect(root.getAttribute("Destination")).toBe(destination);
  const signature = doc.getElementsByTagNameNS(DS_NS, "Signature")[0]!;
  expect(signature.parentNode).toBe(root);
  const verifier = new SignedXml({ publicCert: idp.publishedCertificatePem, getCertFromKeyInfo: () => null });
  verifier.loadSignature(signature);
  expect(verifier.checkSignature(xml)).toBe(true);
  expect(verifier.getReferences().map((ref) => ref.uri)).toEqual([`#${root.getAttribute("ID")}`]);
  return root;
}

test("Redirect and POST select a registered ACS and issue persistent and transient subjects", async () => {
  await enableProvider({ acsUrls: [OTHER], nameIdFormat: "persistent", sloUrl: SLO });
  for (const send of [post, async (xml: string) => app.call(await redirect(xml))]) {
    expect((await send(message("AuthnRequest", EMAIL, undefined, `${OTHER}/other`).xml)).status).toBe(400);
    const root = await verified(await send(message("AuthnRequest").xml), OTHER);
    expect(root.getElementsByTagNameNS(ASSERTION_NS, "SubjectConfirmationData")[0]!.getAttribute("Recipient")).toBe(OTHER);
    const name = root.getElementsByTagNameNS(ASSERTION_NS, "NameID")[0]!;
    expect(name.getAttribute("Format")).toBe("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
    expect(name.textContent).toBe(app.adminId);
  }
  expect((await update({ nameIdFormat: "unspecified" })).status).toBe(200);
  const unspecified = await verified(await post(message("AuthnRequest").xml), OTHER);
  const email = unspecified.getElementsByTagNameNS(ASSERTION_NS, "NameID")[0]!;
  expect(email.getAttribute("Format")).toBe("urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified");
  expect(email.textContent).toBe(EMAIL);
  expect((await update({ nameIdFormat: "transient" })).status).toBe(200);
  const transient = async () => {
    const root = await verified(await app.call("/saml/login/enterprise?RelayState=enterprise"), ACS);
    const name = root.getElementsByTagNameNS(ASSERTION_NS, "NameID")[0]!;
    expect(name.getAttribute("Format")).toBe("urn:oasis:names:tc:SAML:2.0:nameid-format:transient");
    expect(name.textContent).toMatch(/^tr_[a-f0-9]{32}$/);
    return name.textContent!;
  };
  const name = await transient();
  expect(await transient()).not.toBe(name);
  expect((await post(message("LogoutRequest", `${name}x`).xml)).status).toBe(400);
  const original = Date.now();
  try {
    setSystemTime(new Date(original + 2 * 86_400_000));
    expect((await app.call(SESSION_USE_PATH, undefined, { Origin: ORIGIN }, "POST")).status).toBe(204);
    setSystemTime(new Date(original + 4 * 86_400_000));
    await verified(await post(message("LogoutRequest", name).xml), SLO);
    expect((await app.call("/api/applications")).status).toBe(401);
  } finally {
    setSystemTime();
  }
});

test("signed Redirect logout checks session, destination, freshness, signature and replay before revocation", async () => {
  await enableProvider({ sloUrl: SLO, wantAuthnRequestsSigned: true, signingCertificate: sp.signing.certificate });
  const assertion = await verified(await app.call("/saml/login/enterprise?RelayState=enterprise"), ACS);
  const index = assertion.getElementsByTagNameNS(ASSERTION_NS, "AuthnStatement")[0]!.getAttribute("SessionIndex")!;
  const { xml, id } = message("LogoutRequest", EMAIL, index);
  for (const invalid of [message("LogoutRequest", "other@test", index).xml, message("LogoutRequest", EMAIL, "unknown").xml,
    xml.replace("/saml/slo", "/saml/sso"), xml.replace(/IssueInstant="[^"]+"/, 'IssueInstant="2020-01-01T00:00:00Z"'),
    `<!DOCTYPE test>${xml}`, `<?extra?>${xml}`, xml.replace("</p:LogoutRequest>", "<s:NameID>other</s:NameID></p:LogoutRequest>")]) {
    expect((await app.call(await redirect(invalid, true))).status).toBe(400);
  }
  const path = await redirect(xml, true);
  expect((await app.call(await redirect(xml))).status).toBe(400);
  expect((await post(xml)).status).toBe(400);
  expect((await app.call(path.replace("enterprise", "tampered"))).status).toBe(400);
  expect((await app.call("/api/applications")).status).toBe(200);
  const oldCookie = [...app.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const root = await verified(await app.call(path), SLO);
  expect(root.localName).toBe("LogoutResponse");
  expect(root.getAttribute("InResponseTo")).toBe(id);
  expect(root.getElementsByTagNameNS(PROTOCOL, "StatusCode")[0]!.getAttribute("Value")).toBe("urn:oasis:names:tc:SAML:2.0:status:Success");
  expect((await app.call("/api/applications", undefined, { Cookie: oldCookie })).status).toBe(401);
  expect((await app.call(path)).status).toBe(400);
  expect(app.sqlite.query("SELECT actor_user_id FROM audit_events WHERE event_type = 'saml.slo.completed' AND outcome = 'success'").get())
    .toEqual({ actor_user_id: app.adminId });
});

test("unsigned Redirect logout needs a configured destination and rejects unverifiable signatures", async () => {
  await enableProvider();
  const { xml } = message("LogoutRequest");
  const path = await redirect(xml);
  expect((await app.call(path)).status).toBe(400);
  expect((await update({ sloUrl: SLO })).status).toBe(200);
  expect((await app.call(await redirect(xml, true))).status).toBe(400);
  await verified(await app.call(path), SLO);
  expect((await app.call("/api/applications")).status).toBe(401);
});
