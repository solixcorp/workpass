import { afterEach, describe, expect, test } from "bun:test";
import { checkFederationStart, federationFor, federationProvidersQuery, federationStart, rememberReturn, signInExtrasQuery, signInRefused, takeRefused } from "../../web/src/lib/federation";
import { recommendedMethod, type MethodKind } from "../../web/src/lib/recommend";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });
const answer = (run: (url: string, init?: RequestInit) => Response | Promise<Response>) => {
  globalThis.fetch = ((url: string, init?: RequestInit) => Promise.resolve(run(url, init))) as typeof fetch;
};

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

  const saml = { slug: "corp", name: "Corp", kind: "saml", loginUrl: "/auth/federation/saml/corp/start" };
  const read = <T,>(query: { queryFn?: unknown }) => (query.queryFn as () => Promise<T>)();

  test("both kinds of service are one list; one that cannot be read does not take the other away", async () => {
    answer((url) => Response.json({ providers: url.includes("/saml/") ? [saml] : [provider, null, { ...provider, name: {} }] }));
    expect(await read<unknown>(federationProvidersQuery)).toEqual([provider, saml]);
    answer((url) => (url.includes("/saml/") ? Response.json({ providers: [saml] }) : Response.json({ error: "x" }, { status: 500 })));
    expect(await read<unknown>(federationProvidersQuery)).toEqual([saml]);
  });

  test("only a start address of this site is offered", async () => {
    for (const loginUrl of [`https://evil.test${provider.loginUrl}`, `//evil.test${provider.loginUrl}`, `${provider.loginUrl}?a=1`, `${provider.loginUrl}\n`, "/auth/federation/okta/callback", "/auth/federation/a%2Fb/start", `/auth/federation/${"a".repeat(65)}/start`]) {
      answer(() => Response.json({ providers: [{ ...provider, loginUrl }] }));
      expect(await read<unknown>(federationProvidersQuery)).toEqual([]);
    }
  });

  test("a domain of either kind is found, with the address escaped", async () => {
    const asked: string[] = [];
    answer((url) => { asked.push(url); return Response.json({ provider: url.includes("/saml/") ? saml : null }); });
    expect(await federationFor("a+b@corp.com")).toEqual(saml);
    expect(asked).toEqual(["/api/federation/lookup?email=a%2Bb%40corp.com", "/api/federation/saml/lookup?email=a%2Bb%40corp.com"]);
  });

  test("the smart card and making an account are offered only when the server says they are on", async () => {
    answer((url) => (url.includes("x509") ? Response.json({ enabled: true }) : Response.json({ error: "x" }, { status: 500 })));
    expect(await read<unknown>(signInExtrasQuery)).toEqual({ smartCard: true, registration: false });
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
    // A refusal keeps what the server said, so the screen can say why.
    answer(() => Response.json({ error: "이 브라우저를 알아볼 수 없어서 로그인할 수 없어요.", code: "client_unidentified" }, { status: 403 }));
    await expect(checkFederationStart(address, new AbortController().signal)).rejects.toMatchObject({
      status: 403, message: "이 브라우저를 알아볼 수 없어서 로그인할 수 없어요.", body: { code: "client_unidentified" },
    });
  });

  test("a refused account returns to the same sign-in, which says so once", () => {
    const kept = new Map<string, string>();
    const store = () => ({ getItem: (key: string) => kept.get(key) ?? null, setItem: (key: string, value: string) => void kept.set(key, value), removeItem: (key: string) => void kept.delete(key) });
    expect(takeRefused(store, 0)).toBeNull();
    rememberReturn("/oauth2/v1/authorize?client_id=a", store, 0);
    expect(signInRefused("denied", store, 1000)).toBe("/oauth2/v1/authorize?client_id=a");
    expect(signInRefused("oauth", store, 1000)).toBeNull();
    expect(takeRefused(store, 2000)).toBe("oauth");
    expect(takeRefused(store, 2000)).toBeNull();
    signInRefused("denied", store, 0);
    expect(takeRefused(store, 11 * 60_000)).toBeNull();
    kept.set("wp.federation.denied", JSON.stringify({ value: "else", at: 0 }));
    expect(takeRefused(store, 0)).toBeNull();
  });
});
