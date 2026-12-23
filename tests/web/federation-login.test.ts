import { describe, expect, mock, test } from "bun:test";
import {
  consumeStashedLoginError,
  federationStartAddress,
  fetchFederationProviders,
  lookupFederationProvider,
  stashLoginError,
  type FederationRequester,
} from "../../web/src/lib/federation";

const loginUrl = "/auth/federation/acme_OIDC-1/start";

describe("federation start address", () => {
  test("resumes the authorization request represented by the signed query", () => {
    const authorize = "/oauth2/v1/authorize?client_id=workpass&redirect_uri=https%3A%2F%2Frp.example%2Fcallback&response_type=code&state=a%26b&scope=openid%20profile";
    const oq = "scope=openid%20profile&sig=example-signature&exp=123&state=a%26b&client_id=workpass&response_type=code&redirect_uri=https%3A%2F%2Frp.example%2Fcallback";
    expect(federationStartAddress(loginUrl, oq)).toBe(`${loginUrl}?redirect=${encodeURIComponent(authorize)}`);
  });

  test("starts WorkPass sign-in when the query has no authorization request", () => {
    for (const oq of [undefined, "", "sig=example-signature"]) {
      expect(federationStartAddress(loginUrl, oq)).toBe(`${loginUrl}?redirect=%2Fauth%2Flogin`);
    }
  });

  test("accepts only a local federation start path with a valid slug", () => {
    for (const invalid of [
      `https://example.com${loginUrl}`,
      `//example.com${loginUrl}`,
      `${loginUrl}?extra=1`,
      `${loginUrl}#fragment`,
      `${loginUrl}\n`,
      "/auth/federation/acme/callback",
      "/auth/federation/acme%2Fother/start",
      `/auth/federation/${"a".repeat(65)}/start`,
    ]) {
      expect(() => federationStartAddress(invalid, undefined)).toThrow("Invalid federation login URL");
    }
  });
});

describe("public federation providers", () => {
  const provider = { slug: "acme_OIDC-1", name: "Acme", kind: "oidc", loginUrl };
  const invalid = { ...provider, loginUrl: `https://example.com${loginUrl}` };

  test("filters malformed providers from the optional list", async () => {
    const send = mock(async () => ({
      providers: [provider, invalid, null, { ...provider, slug: 12 }, { ...provider, name: {} }],
    }));
    await expect(fetchFederationProviders(undefined, send as unknown as FederationRequester)).resolves.toEqual([provider]);
    expect(send.mock.calls[0]?.[0]).toBe("/api/federation/providers");
  });

  test("looks up a valid address, treating absent and malformed providers as no match", async () => {
    const responses: Array<{ provider: unknown }> = [
      { provider },
      { provider: null },
      { provider: invalid },
    ];
    const send = mock(async () => responses.shift() ?? { provider: null });
    const requester = send as unknown as FederationRequester;

    await expect(lookupFederationProvider("person", undefined, requester)).resolves.toBeNull();
    await expect(lookupFederationProvider("person@", undefined, requester)).resolves.toBeNull();
    expect(send).toHaveBeenCalledTimes(0);

    const email = "person+test@example.com";
    await expect(lookupFederationProvider(email, undefined, requester)).resolves.toEqual(provider);
    await expect(lookupFederationProvider(email, undefined, requester)).resolves.toBeNull();
    await expect(lookupFederationProvider(email, undefined, requester)).resolves.toBeNull();
    expect(send.mock.calls[0]?.[0]).toBe("/api/federation/lookup?email=person%2Btest%40example.com");
  });
});

describe("login redirect errors", () => {
  const key = "workpass:login-error";

  function tabStorage() {
    const values = new Map<string, string>();
    return {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => { values.set(key, value); },
      removeItem: (key: string) => { values.delete(key); },
    };
  }

  test("each recognized error is consumed once", () => {
    const storage = tabStorage();
    for (const error of ["denied", "oauth"] as const) {
      stashLoginError(error, storage);
      expect(storage.getItem(key)).toBe(error);
      expect(consumeStashedLoginError(storage)).toBe(error);
      expect(consumeStashedLoginError(storage)).toBeNull();
    }
  });

  test("unknown codes are ignored on write and removed on read", () => {
    const storage = tabStorage();
    stashLoginError("unknown", storage);
    expect(storage.getItem(key)).toBeNull();
    storage.setItem(key, "unknown");
    expect(consumeStashedLoginError(storage)).toBeNull();
    expect(storage.getItem(key)).toBeNull();
  });

  test("storage failures do not stop sign-in", () => {
    const unavailable = () => { throw new Error("Storage unavailable"); };
    const storage = { setItem: unavailable, getItem: unavailable, removeItem: unavailable };
    expect(() => stashLoginError("denied", storage)).not.toThrow();
    expect(consumeStashedLoginError(storage)).toBeNull();
  });
});
