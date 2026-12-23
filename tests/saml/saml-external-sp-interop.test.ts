import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import { SignedXml } from "xml-crypto";
import { upsertAppAccessPolicy } from "../../src/access/policies";
import { ORIGIN, PASSWORD, startApp } from "../oidc/oidc-harness";
import { ASSERTION_NS, DS_NS, base64, createIdp, type Idp } from "./signature-verifier";

const PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
const SIGNED = "https://passport.example.test/metadata";
const UNSIGNED = "https://workspace.example.test/metadata";
const REALM = "urn:interop:rp";
const WSFED = `/wsfed/signin?wa=wsignin1.0&wtrealm=${encodeURIComponent(REALM)}`;
const acs = (entity: string) => new URL("/acs", entity).href;
let app: Awaited<ReturnType<typeof startApp>>;
let idp: Idp;
let sp: Idp;
let userId: string;

beforeAll(async () => {
  [idp, sp] = await Promise.all([createIdp(), createIdp()]);
  app = await startApp({
    SAML_IDP_ENTITY_ID: `${ORIGIN}/saml/metadata`,
    SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate,
    SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem,
    MFA_REQUIRE: "off",
  });
  const { call, sqlite, adminId } = app;
  for (const entityId of [SIGNED, UNSIGNED]) {
    const created = await call("/api/admin/saml-service-providers", {
      entityId, acsUrl: acs(entityId), wantAuthnRequestsSigned: entityId === SIGNED,
      signingCertificate: entityId === SIGNED ? sp.signing.certificate : undefined,
    });
    expect(created.status).toBe(201);
    const { provider } = await created.json() as { provider: { id: string } };
    expect((await call(`/api/admin/saml-service-providers/${provider.id}/enable`, {})).status).toBe(200);
  }
  sqlite.query(`INSERT INTO applications (id, slug, name, protocol, binding, created_by, created_at, updated_at)
    VALUES ('interop', 'interop', 'Interop', 'saml', ?, ?, '2026-01-01', '2026-01-01')`).run(UNSIGNED, adminId);
  const mapping = await call("/api/admin/applications/interop/saml-attributes", {
    mappings: [{ source: "groups", name: "memberOf" }, { source: "userId", name: "uid" }],
  }, {}, "PUT");
  expect(mapping.status).toBe(200);
  await upsertAppAccessPolicy(app.env, {
    subject: `saml:${SIGNED}`, sessionTtlSeconds: 3600, allowedMethods: "password", bypassWindowSeconds: 0,
    enforcementMode: "enforce", requireMfa: false, groups: [], requiredAccount: null,
  }, adminId);
  sqlite.query(`INSERT INTO wsfed_relying_parties (id, realm, reply_url, enabled, created_by, created_at)
    VALUES ('interop', ?, 'https://rp.example.test/reply', 1, ?, '2026-01-01')`).run(REALM, adminId);

  const email = "member@interop.test";
  const created = await call("/api/auth/admin/create-user", { email, name: "Member", password: PASSWORD });
  userId = (await created.json() as { user: { id: string } }).user.id;
  for (const name of ["Support", "R&D"]) {
    sqlite.query(`INSERT INTO directory_groups (id, name, description, created_by, created_at, updated_at)
      VALUES (?, ?, '', ?, '2026-01-01', '2026-01-01')`).run(name, name, adminId);
    sqlite.query(`INSERT INTO directory_group_members (group_id, user_id, granted_by, granted_at)
      VALUES (?, ?, ?, '2026-01-01')`).run(name, userId, adminId);
  }
  app.jar.clear();
  expect((await call("/api/auth/sign-in/email", { email, password: PASSWORD })).status).toBe(200);
});

afterAll(() => app?.sqlite.close());

function authnRequest(entity: string, destination: string | null = `${ORIGIN}/saml/sso`) {
  const id = `_${crypto.randomUUID()}`;
  const attrs = `ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}"` +
    (destination === null ? "" : ` Destination="${destination}"`) +
    ` AssertionConsumerServiceURL="${acs(entity)}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"`;
  const xml = entity === SIGNED
    ? `<samlp:AuthnRequest xmlns:samlp="${PROTOCOL_NS}" ${attrs}>
        <saml:Issuer xmlns:saml="${ASSERTION_NS}">${entity}</saml:Issuer>
        <samlp:RequestedAuthnContext Comparison="exact">
          <saml:AuthnContextClassRef xmlns:saml="${ASSERTION_NS}">urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
        </samlp:RequestedAuthnContext>
      </samlp:AuthnRequest>`
    : `<AuthnRequest xmlns="${PROTOCOL_NS}" ${attrs} ProviderName="Google" Consent="urn:oasis:names:tc:SAML:2.0:consent:unspecified">
        <Issuer xmlns="${ASSERTION_NS}">${entity}</Issuer>
        <NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/>
      </AuthnRequest>`;
  return { xml, id };
}

async function redirect(xml: string, sign = false) {
  const compressed = new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"));
  const encoded = base64(new Uint8Array(await new Response(compressed).arrayBuffer()));
  let query = `SAMLRequest=${encodeURIComponent(encoded)}&RelayState=interop`;
  if (sign) {
    query += `&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
    const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", sp.signing.privateKey, new TextEncoder().encode(query));
    query += `&Signature=${encodeURIComponent(base64(new Uint8Array(signature)))}`;
  }
  return app.call(`/saml/sso?${query}`);
}

function post(xml: string, entity = UNSIGNED) {
  const body = new URLSearchParams({ SAMLRequest: base64(new TextEncoder().encode(xml)), RelayState: "interop" });
  return app.call("/saml/sso", body.toString(), { "Content-Type": "application/x-www-form-urlencoded", Origin: new URL(entity).origin });
}

async function verifiedResponse(response: Response, entity: string, requestId: string | null) {
  expect(response.status).toBe(200);
  const html = await response.text();
  expect(html).toContain(`action="${acs(entity)}"`);
  expect(html).toContain('name="RelayState" value="interop"');
  const encoded = /name="SAMLResponse" value="([^"]+)"/.exec(html)![1]!;
  const xml = new TextDecoder().decode(Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0)));
  const doc = new DOMParser().parseFromString(xml, "text/xml");
  const root = doc.documentElement;
  expect(root.namespaceURI).toBe(PROTOCOL_NS);
  expect(root.localName).toBe("Response");
  expect(root.getAttribute("Destination")).toBe(acs(entity));
  const assertions = doc.getElementsByTagNameNS(ASSERTION_NS, "Assertion");
  expect(assertions.length).toBe(1);
  const assertion = assertions[0]!;
  expect(assertion.parentNode).toBe(root);
  const signatures = Array.from(doc.getElementsByTagNameNS(DS_NS, "Signature"));
  expect(signatures).toHaveLength(2);
  for (const element of [root, assertion]) {
    const signature = signatures.find((node) => node.parentNode === element);
    expect(signature).toBeDefined();
    const verifier = new SignedXml({ publicCert: idp.publishedCertificatePem, getCertFromKeyInfo: () => null });
    verifier.loadSignature(signature!);
    expect(verifier.checkSignature(xml)).toBe(true);
    expect(verifier.getReferences().map((ref) => ref.uri)).toEqual([`#${element.getAttribute("ID")}`]);
  }
  const confirmation = assertion.getElementsByTagNameNS(ASSERTION_NS, "SubjectConfirmationData")[0]!;
  expect(confirmation.getAttribute("Recipient")).toBe(acs(entity));
  for (const element of [root, confirmation]) {
    if (requestId === null) expect(element.hasAttribute("InResponseTo")).toBe(false);
    else expect(element.getAttribute("InResponseTo")).toBe(requestId);
  }
  expect(assertion.getElementsByTagNameNS(ASSERTION_NS, "Audience")[0]!.textContent).toBe(entity);
  return { assertion, confirmation };
}

describe("external SAML service providers", () => {
  test("passport-saml signed Redirect verifies both signatures and limits the bearer window to 300s", async () => {
    const { id, xml } = authnRequest(SIGNED);
    const { assertion, confirmation } = await verifiedResponse(await redirect(xml, true), SIGNED, id);
    const issued = Date.parse(assertion.getAttribute("IssueInstant")!);
    const statement = assertion.getElementsByTagNameNS(ASSERTION_NS, "AuthnStatement")[0]!;
    expect(Date.parse(confirmation.getAttribute("NotOnOrAfter")!) - issued).toBe(300_000);
    expect(Date.parse(statement.getAttribute("SessionNotOnOrAfter")!) - issued).toBe(3_600_000);
  });

  test("a signed Redirect needs Destination and a strict SP rejects both unsigned bindings", async () => {
    expect((await redirect(authnRequest(SIGNED, null).xml, true)).status).toBe(400);
    expect((await redirect(authnRequest(SIGNED).xml)).status).toBe(400);
    expect((await post(authnRequest(SIGNED).xml, SIGNED)).status).toBe(400);
  });

  test("unsigned Redirect and POST accept default namespaces and Google request attributes", async () => {
    for (const send of [redirect, post]) {
      const { id, xml } = authnRequest(UNSIGNED, null);
      const { assertion } = await verifiedResponse(await send(xml), UNSIGNED, id);
      const attributes = Array.from(assertion.getElementsByTagNameNS(ASSERTION_NS, "Attribute"));
      expect(attributes.map((attr) => ({
        name: attr.getAttribute("Name"),
        values: Array.from(attr.getElementsByTagNameNS(ASSERTION_NS, "AttributeValue"), (value) => value.textContent),
      }))).toEqual([{ name: "memberOf", values: ["R&D", "Support"] }, { name: "uid", values: [userId] }]);
    }
  });

  for (const prefix of ['<!DOCTYPE AuthnRequest [<!ENTITY external SYSTEM "urn:interop:external">]>', "<!--comment-->", "<?foo?>"]) {
    test(`rejects ${prefix} before issuance`, async () => {
      expect((await post(prefix + authnRequest(UNSIGNED).xml)).status).toBe(400);
    });
  }

  test("IdP initiation requires an enabled application and omits both InResponseTo attributes", async () => {
    const path = "/saml/login/interop?RelayState=interop";
    expect((await app.call(path)).status).toBe(404);
    const toggle = app.sqlite.query("UPDATE applications SET enabled = ? WHERE slug = 'interop'");
    toggle.run(1);
    try {
      await verifiedResponse(await app.call(path), UNSIGNED, null);
    } finally {
      toggle.run(0);
    }
  });
});

test("WS-Fed posts a signed SAML 1.1 assertion with the relying party's policy lifetime", async () => {
  const subject = `wsfed:${REALM}`;
  await upsertAppAccessPolicy(app.env, {
    subject, sessionTtlSeconds: 900, allowedMethods: "password", bypassWindowSeconds: 0,
    enforcementMode: "enforce", requireMfa: false, groups: [], requiredAccount: null,
  }, app.adminId);
  try {
    const response = await app.call(WSFED);
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain('action="https://rp.example.test/reply"');
    expect(html).toContain('name="wa" value="wsignin1.0"');
    const input = /<input [^>]*name="wresult"[^>]*\/>/.exec(html)![0];
    const parser = new DOMParser();
    const xml = parser.parseFromString(input, "text/xml").documentElement.getAttribute("value")!;
    const doc = parser.parseFromString(xml, "text/xml");
    const ns = "urn:oasis:names:tc:SAML:1.0:assertion";
    const assertion = doc.getElementsByTagNameNS(ns, "Assertion")[0]!;
    const verifier = new SignedXml({ idAttribute: "AssertionID", publicCert: idp.publishedCertificatePem, getCertFromKeyInfo: () => null });
    verifier.loadSignature(assertion.getElementsByTagNameNS(DS_NS, "Signature")[0]!);
    expect(verifier.checkSignature(xml)).toBe(true);
    expect(verifier.getReferences().map((ref) => ref.uri)).toEqual([`#${assertion.getAttribute("AssertionID")}`]);
    expect(assertion.getElementsByTagNameNS(ns, "Audience")[0]!.textContent).toBe(REALM);
    const expiry = assertion.getElementsByTagNameNS(ns, "Conditions")[0]!.getAttribute("NotOnOrAfter")!;
    expect(Date.parse(expiry) - Date.parse(assertion.getAttribute("IssueInstant")!)).toBe(900_000);
  } finally {
    app.sqlite.query("DELETE FROM app_access_policies WHERE subject = ?").run(subject);
  }
});

describe("SAML and WS-Federation issuance gates", () => {
  const protocols = [
    { subject: `saml:${UNSIGNED}`, send: () => redirect(authnRequest(UNSIGNED).xml), field: "SAMLResponse" },
    { subject: `wsfed:${REALM}`, send: () => app.call(WSFED), field: "wresult" },
  ];

  for (const { subject, send, field } of protocols) {
    test(`${subject} enforces policy bindings without an app_access_policies row`, async () => {
      const { sqlite, adminId } = app;
      expect(sqlite.query("SELECT 1 FROM app_access_policies WHERE subject = ?").get(subject)).toBeNull();
      sqlite.query(`INSERT INTO policy_bindings (id, target, target_ref, bind_user_id, negate, created_by, created_at)
        VALUES (?, 'application', ?, ?, 1, ?, '2026-01-01')`).run(subject, subject, userId, adminId);
      try {
        expect((await send()).status).toBe(400);
      } finally {
        sqlite.query("DELETE FROM policy_bindings WHERE id = ?").run(subject);
      }
      expect(await (await send()).text()).toContain(`name="${field}"`);
    });

    test(`${subject} withholds issuance after self-enrollment on a password-only session`, async () => {
      const enrollment = app.sqlite.query('UPDATE "user" SET "twoFactorEnabled" = ? WHERE id = ?');
      enrollment.run(1, userId);
      try {
        expect((await send()).status).toBe(400);
      } finally {
        enrollment.run(0, userId);
      }
      expect(await (await send()).text()).toContain(`name="${field}"`);
    });
  }
});
