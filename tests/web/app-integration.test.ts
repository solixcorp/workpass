import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { importIdTokenEncryptionKey } from "../../src/oauth/id-token-jwe";
import { CERT_THUMBPRINT_PATTERN } from "../../src/oauth/mtls";
import {
  certificateThumbprint,
  normalizeThumbprint,
  oidcSecurityBody,
  oidcSecurityDraft,
  OidcSecurityError,
  oidcSecurityOptions,
  parseEncryptionJwk,
  type OidcSecurityProfile,
} from "../../web/src/lib/oidc-security";
import { provisioningBody, provisioningDraft, secretNeeded, type ProvisioningView } from "../../web/src/lib/provisioning";
import { SWA_DEFAULT_SELECTORS, swaSignInPage, swaVaultBody, swaVaultDraft, SwaVaultError, type SwaVault } from "../../web/src/lib/swa-vault";

const off: OidcSecurityProfile = {
  client_id: "c1",
  require_par: false,
  mtls_auth_method: "none",
  mtls_subject_dn: null,
  mtls_cert_thumbprint_s256: null,
  certificate_bound_access_tokens: false,
  id_token_encrypted_response_alg: null,
  id_token_encrypted_response_enc: null,
  id_token_encryption_jwk: null,
  updated_at: null,
};
const { client_id: _id, updated_at: _at, ...offBody } = off;
const rsa = (bits: number) => generateKeyPairSync("rsa", { modulusLength: bits });
const pair = rsa(2048);
const publicJwk = pair.publicKey.export({ format: "jwk" });

describe("OIDC client security", () => {
  test("an untouched profile is sent back as it is", () => {
    expect(oidcSecurityBody(oidcSecurityDraft(off))).toEqual(offBody);
    const on = {
      ...off,
      require_par: true,
      mtls_auth_method: "tls_client_auth" as const,
      mtls_subject_dn: "CN=app,O=Example",
      certificate_bound_access_tokens: true,
      id_token_encrypted_response_alg: "RSA-OAEP-256" as const,
      id_token_encrypted_response_enc: "A256GCM" as const,
      id_token_encryption_jwk: parseEncryptionJwk(JSON.stringify({ ...publicJwk, kid: "k1", use: "enc" })),
    };
    const { client_id: _c, updated_at: _u, ...body } = on;
    expect(oidcSecurityBody(oidcSecurityDraft(on))).toEqual(body);
  });

  test("only the chosen certificate method keeps its value", () => {
    const thumbprint = createHash("sha256").update("x").digest("base64url");
    const draft = { ...oidcSecurityDraft(off), subjectDn: " CN=app ", thumbprint, encryptionJwk: "not json" };
    expect(oidcSecurityBody(draft)).toEqual(offBody);
    expect(oidcSecurityBody({ ...draft, mtlsMethod: "tls_client_auth" })).toMatchObject({ mtls_subject_dn: "CN=app", mtls_cert_thumbprint_s256: null });
    expect(oidcSecurityBody({ ...draft, mtlsMethod: "self_signed_tls_client_auth" })).toMatchObject({ mtls_subject_dn: null, mtls_cert_thumbprint_s256: thumbprint });
    expect(() => oidcSecurityBody({ ...draft, mtlsMethod: "tls_client_auth", subjectDn: " " })).toThrow(OidcSecurityError);
    expect(() => oidcSecurityBody({ ...draft, mtlsMethod: "self_signed_tls_client_auth", thumbprint: "short" })).toThrow(OidcSecurityError);
    expect(() => oidcSecurityBody({ ...draft, encryptIdToken: true, encryptionJwk: " " })).toThrow(OidcSecurityError);
  });

  test("the encryption key takes what the server takes", async () => {
    const jwk = parseEncryptionJwk(JSON.stringify({ ...publicJwk, use: "enc", alg: "RSA-OAEP-256", kid: "k1", key_ops: ["wrapKey"], x5c: ["…"] }));
    expect(Object.keys(jwk).sort()).toEqual(["alg", "e", "kid", "kty", "n", "use"]);
    await importIdTokenEncryptionKey(jwk);
  });

  test("a private key is refused and the reason names it", () => {
    expect(() => parseEncryptionJwk(JSON.stringify(pair.privateKey.export({ format: "jwk" })))).toThrow(/개인 키/);
  });

  test("other keys the server cannot use are refused", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" });
    for (const value of [ec, { keys: [publicJwk] }, [publicJwk], null, { ...publicJwk, use: "sig" }, { ...publicJwk, alg: "RS256" }, { ...publicJwk, kid: "" }, rsa(1024).publicKey.export({ format: "jwk" })]) {
      expect(() => parseEncryptionJwk(JSON.stringify(value))).toThrow(OidcSecurityError);
    }
    expect(() => parseEncryptionJwk("-----BEGIN PUBLIC KEY-----")).toThrow(OidcSecurityError);
  });

  test("a certificate gives the SHA-256 of its DER, however it was pasted", async () => {
    const der = Buffer.concat([Buffer.from([0x30, 0x82, 0x01, 0x00]), Buffer.alloc(256, 7)]);
    const pem = `-----BEGIN CERTIFICATE-----\r\n${der.toString("base64").match(/.{1,64}/g)!.join("\r\n")}\r\n-----END CERTIFICATE-----\n`;
    const digest = createHash("sha256").update(der);
    const expected = digest.copy().digest("base64url");
    expect(await certificateThumbprint(`Bag Attributes\n${pem}`)).toBe(expected);
    expect(expected).toMatch(CERT_THUMBPRINT_PATTERN);
    expect(normalizeThumbprint(digest.digest("hex").toUpperCase().match(/../g)!.join(":"))).toBe(expected);
    await expect(certificateThumbprint(pem + pem)).rejects.toThrow(OidcSecurityError);
    await expect(certificateThumbprint(`${pem}-----BEGIN PRIVATE KEY-----`)).rejects.toThrow(/개인 키/);
    for (const text of ["", "MIIB", "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----"]) await expect(certificateThumbprint(text)).rejects.toThrow(OidcSecurityError);
  });

  test("each kind of app is offered what can work for it, and what is already on", () => {
    const none = { par: false, mtls: false, certificateBound: false, encryption: false };
    expect(oidcSecurityOptions({ applicationType: "web", grants: ["authorization_code"] }, off)).toEqual({ par: true, mtls: true, certificateBound: true, encryption: true });
    expect(oidcSecurityOptions({ applicationType: "web", grants: ["device_code"] }, off).par).toBeFalse();
    expect(oidcSecurityOptions({ applicationType: "service", grants: ["client_credentials"] }, off)).toEqual({ ...none, mtls: true, certificateBound: true });
    expect(oidcSecurityOptions({ applicationType: "native", grants: ["authorization_code"] }, off)).toEqual({ ...none, par: true });
    expect(oidcSecurityOptions({ applicationType: "spa", grants: ["authorization_code"] }, off)).toEqual(none);
    expect(oidcSecurityOptions({ applicationType: "spa", grants: ["authorization_code"] }, { ...off, require_par: true })).toEqual({ ...none, par: true });
  });
});

describe("the shared account of a SWA app", () => {
  const empty: SwaVault = { configured: false, username: "", hasPassword: false, ...SWA_DEFAULT_SELECTORS, allowUserOverride: true, updatedAt: null };
  const stored: SwaVault = { ...empty, configured: true, username: "team", hasPassword: true, submitSelector: "#go" };

  test("the default selectors are the server's", async () => {
    const source = await Bun.file(new URL("../../src/swa/vault.ts", import.meta.url)).text();
    for (const selector of Object.values(SWA_DEFAULT_SELECTORS)) expect(source).toContain(`= '${selector}'`);
  });

  test("the first save needs a password, a later one leaves it out", () => {
    expect(() => swaVaultBody({ ...swaVaultDraft(empty), username: "team" }, empty)).toThrow(SwaVaultError);
    expect(swaVaultBody({ ...swaVaultDraft(empty), username: " team ", password: " p " }, empty)).toEqual({ username: "team", password: " p ", allowUserOverride: true });
    const body = swaVaultBody({ ...swaVaultDraft(stored), allowUserOverride: false }, stored);
    expect(body).toEqual({ username: "team", allowUserOverride: false });
    expect("password" in body).toBeFalse();
    expect(() => swaVaultBody({ ...swaVaultDraft(stored), username: " " }, stored)).toThrow(SwaVaultError);
  });

  test("selectors are sent when they change, and clearing one brings the default back", () => {
    const draft = swaVaultDraft(stored);
    expect(draft).toMatchObject({ usernameSelector: "", submitSelector: "#go" });
    expect(swaVaultBody({ ...draft, submitSelector: " ", usernameSelector: "#id" }, stored)).toMatchObject({ submitSelector: SWA_DEFAULT_SELECTORS.submitSelector, usernameSelector: "#id" });
    expect(() => swaVaultBody({ ...draft, usernameSelector: "##" }, stored, () => false)).toThrow(SwaVaultError);
  });

  test("one address gives the site the server binds and the page the portal opens", () => {
    expect(swaSignInPage(" https://Legacy.example.com/login?a=1 ")).toEqual({ origin: "https://legacy.example.com", address: "https://legacy.example.com/login?a=1" });
    for (const text of ["", "legacy.example.com", "http://legacy.example.com", "https://a:b@legacy.example.com", "https://legacy.example.com/#x"]) expect(() => swaSignInPage(text)).toThrow(SwaVaultError);
  });
});

describe("provisioning credentials", () => {
  const view = {
    configured: true, enabled: false, baseUrl: "https://app.example.com/scim", tokenSet: true, authMode: "bearer",
    oauthTokenUrl: null, oauthClientId: null, oauthSecretSet: false, oauthScope: null, syncGroups: false,
  } as unknown as ProvisioningView;
  const oauth = { ...view, authMode: "oauth2", tokenSet: false, oauthTokenUrl: "https://auth.example.com/token", oauthClientId: "id", oauthSecretSet: true } as ProvisioningView;

  test("a stored secret that did not change is not in the body", () => {
    expect("bearerToken" in provisioningBody(view, { ...provisioningDraft(view), baseUrl: "https://app.example.com/v2", enabled: true })).toBeFalse();
    expect("clientSecret" in provisioningBody(oauth, provisioningDraft(oauth))).toBeFalse();
    expect(provisioningBody(view, { ...provisioningDraft(view), bearerToken: " t " })).toMatchObject({ bearerToken: "t" });
  });

  test("another server or another way to sign in needs its own secret", () => {
    const draft = { ...provisioningDraft(view), baseUrl: "https://other.example.com/scim" };
    expect(secretNeeded(view, draft)).toBe("moved");
    expect(() => provisioningBody(view, draft)).toThrow(/다시 입력/);
    expect(provisioningBody(view, { ...draft, bearerToken: "new" })).toMatchObject({ bearerToken: "new" });
    expect(() => provisioningBody(oauth, { ...provisioningDraft(oauth), oauthTokenUrl: "https://evil.example.com/token" })).toThrow(/다시 입력/);
    expect(secretNeeded(view, { ...provisioningDraft(view), authMode: "oauth2" })).toBe("missing");
    expect(() => provisioningBody(view, { ...provisioningDraft(view), baseUrl: "app.example.com" })).toThrow();
  });
});
