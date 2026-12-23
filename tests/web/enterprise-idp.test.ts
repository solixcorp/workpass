import { afterEach, describe, expect, test } from "bun:test";
import { ApiError } from "../../web/src/lib/api";
import { checkFederationStart, federationDenied, federationFor, federationStart, rememberReturn, takeDenied } from "../../web/src/lib/federation";
import { emptyProviderDraft, opensToAnyone, providerBody, providerDraftFrom, providerDraftProblem, providerFailure, withKind, type IdentityProvider } from "../../web/src/lib/identity-providers";
import { recommendedMethod, type MethodKind } from "../../web/src/lib/recommend";
import { draftWithMetadata, emptySamlDraft, samlBody, samlDraftProblem, type SamlSettings } from "../../web/src/lib/saml-draft";

const PEM = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----";
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });
const answer = (run: (url: string, init?: RequestInit) => Response | Promise<Response>) => {
  globalThis.fetch = ((url: string, init?: RequestInit) => Promise.resolve(run(url, init))) as typeof fetch;
};

describe("SAML settings form", () => {
  const filled = { ...emptySamlDraft(), entityId: "urn:app", acsUrls: ["https://app.test/acs"] };

  test("a certificate is needed only when requests must be signed, and is checked whenever there is one", () => {
    expect(emptySamlDraft().wantAuthnRequestsSigned).toBe(true);
    expect(samlDraftProblem(filled)).toContain("서명 인증서");
    expect(samlDraftProblem({ ...filled, wantAuthnRequestsSigned: false })).toBeNull();
    expect(samlDraftProblem({ ...filled, wantAuthnRequestsSigned: false, signingCertificate: "nope" })).toContain("PEM");
    expect(samlDraftProblem({ ...filled, signingCertificate: `${PEM}\n` })).toBeNull();
  });

  test("addresses must be https; the first is the default, empty rows and repeats are dropped", () => {
    expect(samlDraftProblem({ ...filled, acsUrls: ["http://app.test/acs"], signingCertificate: PEM })).toContain("https");
    expect(samlDraftProblem({ ...filled, sloUrl: "app.test/slo", signingCertificate: PEM })).toContain("https");
    expect(samlDraftProblem({ ...filled, acsUrls: ["", " "] })).toContain("ACS");
    expect(samlBody({ ...filled, acsUrls: ["", " https://a.test/1", "https://a.test/2", "https://a.test/1"], sloUrl: " " }))
      .toMatchObject({ acsUrl: "https://a.test/1", acsUrls: ["https://a.test/1", "https://a.test/2"], sloUrl: null, signingCertificate: "" });
  });

  const metadata: SamlSettings = { entityId: "urn:app", acsUrl: "https://a.test/1", acsUrls: ["https://a.test/1", "https://a.test/2"], sloUrl: null, nameIdFormat: "persistent", wantAuthnRequestsSigned: false, signingCertificate: "" };

  test("metadata fills the form and says when it allows unsigned requests", () => {
    const result = draftWithMetadata({ ...emptySamlDraft(), signingCertificate: PEM }, metadata);
    expect(result.draft).toEqual({ entityId: "urn:app", acsUrls: metadata.acsUrls, sloUrl: "", nameIdFormat: "persistent", wantAuthnRequestsSigned: false, signingCertificate: PEM });
    expect(result.text).toContain("ACS 주소 2개");
    expect(result.text).toContain("껐어요");
  });

  test("metadata of another app never changes a registered one", () => {
    expect(draftWithMetadata(filled, metadata, "urn:other").draft).toBeNull();
    expect(draftWithMetadata(filled, metadata, "urn:app").draft).not.toBeNull();
  });
});

describe("identity provider form", () => {
  const saved: IdentityProvider = {
    id: "1", slug: "okta", name: "Okta", kind: "okta", issuer: "https://corp.okta.com", clientId: "id", hasClientSecret: true, scopes: ["openid", "email"],
    emailDomains: ["corp.com"], jitProvisioning: false, autoLinkByEmail: true, enabled: true, callbackUrl: "https://w.test/auth/federation/okta/callback", createdAt: "", updatedAt: "",
  };

  test("an empty secret keeps the stored one, unless the issuer moves to another server", () => {
    const draft = providerDraftFrom(saved);
    expect(providerDraftProblem(draft, saved)).toBeNull();
    expect(providerBody(draft, false)).not.toHaveProperty("clientSecret");
    expect(providerBody(draft, false)).not.toHaveProperty("slug");
    expect(providerDraftProblem({ ...draft, issuer: "https://evil.test" }, saved)).toContain("비밀키");
    expect(providerDraftProblem({ ...draft, issuer: "https://evil.test", clientSecret: "new" }, saved)).toBeNull();
    expect(providerDraftProblem({ ...draft, clientSecret: "" }, null)).toContain("비밀키");
  });

  test("domains are cleaned, wrong ones named, and open sign-up is pointed out", () => {
    const draft = { ...providerDraftFrom(saved), emailDomains: [" @Corp.com", "", "corp.com"] };
    expect(providerBody(draft, false).emailDomains).toEqual(["corp.com"]);
    expect(providerDraftProblem({ ...draft, emailDomains: ["corp"] }, saved)).toContain("corp");
    expect(opensToAnyone({ ...draft, jitProvisioning: true })).toBe(false);
    expect(opensToAnyone({ ...draft, jitProvisioning: true, emailDomains: [""] })).toBe(true);
  });

  test("a change of kind replaces only what the last kind filled in", () => {
    const start = emptyProviderDraft();
    expect(start).toMatchObject({ slug: "google", issuer: "https://accounts.google.com", autoLinkByEmail: true, jitProvisioning: false });
    expect(withKind(start, "okta", true)).toMatchObject({ kind: "okta", name: "Okta", slug: "okta", issuer: "" });
    expect(withKind({ ...start, name: "Partner", slug: "partner" }, "okta", true)).toMatchObject({ name: "Partner", slug: "partner" });
    expect(withKind(providerDraftFrom(saved), "oidc", false)).toMatchObject({ name: "Okta", slug: "okta", issuer: "https://corp.okta.com" });
    expect(providerDraftProblem({ ...start, kind: "microsoft", issuer: "https://login.microsoftonline.com/common/v2.0", clientId: "a", clientSecret: "b" }, null)).toContain("테넌트");
  });

  test("the server's English answers are read in Korean", () => {
    for (const message of ["Invalid input", "Provider already exists", "Sealing key is not configured", "Not found"]) {
      expect(providerFailure(new ApiError(409, message, null), "-")).toMatch(/[가-힣]/);
    }
    expect(providerFailure(new ApiError(409, "비활성화한 뒤 삭제할 수 있습니다.", null), "-")).toContain("먼저 끄세요");
    expect(providerFailure(new ApiError(500, "boom", null), "저장하지 못했어요.")).toBe("저장하지 못했어요.");
  });
});

describe("signing in with an outside account", () => {
  const provider = { slug: "okta", name: "Okta", kind: "okta", loginUrl: "/auth/federation/okta/start" };

  test("the service of the address's domain is recommended, until it was tried", () => {
    const pick = (passkeyWorked: boolean, passed: MethodKind[] = []) =>
      recommendedMethod((["password", "federation", "passkey"] as const).map((kind) => ({ kind })), { passkeyWorked, passedOver: new Set(passed) })?.kind;
    expect(pick(false)).toBe("federation");
    expect(pick(true)).toBe("federation");
    expect(pick(false, ["federation"])).toBe("password");
    expect(pick(true, ["federation"])).toBe("passkey");
  });

  test("a lookup that fails, or names an address elsewhere, is the same as none", async () => {
    answer(() => Response.json({ provider }));
    expect(await federationFor("a@corp.com")).toEqual(provider);
    answer(() => Response.json({ provider: { ...provider, loginUrl: "https://evil.test/" } }));
    expect(await federationFor("a@corp.com")).toBeNull();
    answer(() => Response.json({ error: "x" }, { status: 500 }));
    expect(await federationFor("a@corp.com")).toBeNull();
    answer(() => { throw new TypeError("offline"); });
    expect(await federationFor("a@corp.com")).toBeNull();
  });

  test("the address keeps where the person was going, and is opened only if it leads on", async () => {
    const address = federationStart(provider, "/oauth2/v1/authorize?client_id=a&scope=openid%20email");
    expect(new URL(address, "https://w.test").searchParams.get("redirect")).toBe("/oauth2/v1/authorize?client_id=a&scope=openid%20email");
    answer((_, init) => {
      expect(init?.redirect).toBe("manual");
      return Object.defineProperty(new Response(null), "type", { value: "opaqueredirect" });
    });
    await checkFederationStart(address, new AbortController().signal);
    answer(() => Response.json({ error: "Provider unavailable" }, { status: 502 }));
    expect(checkFederationStart(address, new AbortController().signal)).rejects.toMatchObject({ status: 502 });
  });

  test("a refused account returns to the same sign-in, which says so once", () => {
    const kept = new Map<string, string>();
    const store = () => ({ getItem: (key: string) => kept.get(key) ?? null, setItem: (key: string, value: string) => void kept.set(key, value), removeItem: (key: string) => void kept.delete(key) });
    expect(takeDenied(store, 0)).toBe(false);
    rememberReturn("/oauth2/v1/authorize?client_id=a", store, 0);
    expect(federationDenied(store, 1000)).toBe("/oauth2/v1/authorize?client_id=a");
    expect(federationDenied(store, 1000)).toBeNull();
    expect(takeDenied(store, 2000)).toBe(true);
    expect(takeDenied(store, 2000)).toBe(false);
    federationDenied(store, 0);
    expect(takeDenied(store, 11 * 60_000)).toBe(false);
  });
});
