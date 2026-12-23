import { beforeAll, describe, expect, test } from "bun:test";
import { getOpaqueConfig, OpaqueClient, OpaqueID, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { recommendedMethod } from "../../web/src/lib/recommend";

/**
 * Nothing before a proven credential may tell a known address from an unknown one, and the page a
 * broken sign-in ends on may not repeat what the address says.
 */

const ORIGIN = "http://127.0.0.1:8787";
const KNOWN = "admin@workpass.test";

describe("sign-in privacy", () => {
  const { db } = createTestD1();
  const env = {
    DB: db, AUTH_SECRET: "sign-in-privacy-secret-0123456789abcdef-01", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
    OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  } as unknown as Env;
  const pending: Promise<unknown>[] = [];
  let ip = 0;

  async function call(path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> {
    ip += 1;
    const response = await mod.fetch(new Request(`${ORIGIN}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { "cf-connecting-ip": `203.0.113.${ip % 250}`, ...(body === undefined ? {} : { "Content-Type": "application/json", Origin: ORIGIN }), ...headers },
      redirect: "manual",
      body: body === undefined ? undefined : JSON.stringify(body),
    }), env, { waitUntil: (work: Promise<unknown>) => { pending.push(work); }, passThroughOnException: () => {} } as unknown as ExecutionContext);
    await Promise.all(pending.splice(0));
    return response;
  }
  const json = async (path: string, body: unknown) => await (await call(path, body)).json() as any;

  beforeAll(async () => {
    expect((await call("/_internal/migrate", {}, { Authorization: `Bearer ${env.MIGRATION_TOKEN}` })).status).toBe(200);
    expect((await call("/api/admin/bootstrap", { email: KNOWN, name: "Admin", username: "wpadmin", password: "WorkPassOnly-7d9Kpw9zL2" },
      { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` })).status).toBe(201);
  });

  /** The answer without what differs in every answer: handles, times and the address itself. */
  const plain = (value: unknown, address: string) =>
    JSON.parse(JSON.stringify(value).replaceAll(address, "<address>"), (key, entry) =>
      key === "stateHandle" || key === "expiresAt" ? "<fresh>"
        : entry && typeof entry === "object" && (entry as { name?: unknown }).name === "stateHandle" ? { ...entry, value: "<fresh>" } : entry);

  const identify = async (address: string) => {
    const { stateHandle } = await json("/idp/idx/introspect", {});
    return json("/idp/idx/identify", { identifier: address, stateHandle });
  };

  async function through(address: string) {
    const identified = await identify(address);
    const list = await json("/idp/idx/challenge", { stateHandle: identified.stateHandle });
    const password = await json("/idp/idx/challenge", { stateHandle: list.stateHandle, authenticator: { id: list.authenticators.value.find((entry: any) => entry.key === "password").id } });
    const client = new OpaqueClient(getOpaqueConfig(OpaqueID.OPAQUE_P256), ScryptMemHardFn);
    const ke1 = await client.authInit("not-the-password");
    if (ke1 instanceof Error) throw ke1;
    const start = await call("/api/opaque/auth/start", { username: address, ke1: btoa(String.fromCharCode(...ke1.serialize())) });
    const started = await start.json() as Record<string, string>;
    const end = await call("/api/opaque/auth/finish", { username: address, ke3: "AAAA", transcriptId: started.transcriptId });
    const link = await call("/idp/idx/request-link", { stateHandle: password.stateHandle });
    return {
      answers: plain({ identified, list, password }, address),
      recommended: [true, false].map((passkeyWorked) =>
        recommendedMethod((list.remediation.value[0].ui.options as Array<{ icon: "password" | "passkey"; id: string }>).map((option) => ({ ...option, kind: option.icon })), { passkeyWorked, passedOver: new Set() })),
      start: [start.status, Object.fromEntries(Object.entries(started).map(([key, value]) => [key, value === address ? "<address>" : key === "serverIdentity" ? value : value.length]))],
      end: [end.status, await end.json(), [...end.headers.keys()].sort()],
      link: [link.status, await link.json(), [...link.headers.keys()].sort()],
    };
  }

  test("a known and an unknown address get the same answers at every step", async () => {
    // An unknown address is offered a passkey or not by a hash of itself: take one of each kind.
    for (const passkey of [false, true]) {
      if (passkey) {
        const user = await db.prepare('SELECT id FROM "user" WHERE email = ?').bind(KNOWN).first<{ id: string }>();
        await db.prepare('INSERT INTO "passkey" (id, name, "publicKey", "userId", "credentialID", counter, "deviceType", "backedUp", "createdAt") VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?)')
          .bind("pk", "key", "AAAA", user!.id, "cred", "singleDevice", new Date().toISOString()).run();
      }
      let unknown = "";
      for (let i = 0; !unknown; i += 1) {
        const address = `nobody${i}@workpass.test`;
        const keys = (await identify(address)).authenticators.value.map((entry: any) => entry.key);
        if (keys.includes("webauthn") === passkey) unknown = address;
      }
      const known = await through(KNOWN);
      expect(known.answers.list.authenticators.value.map((entry: any) => entry.key).includes("webauthn")).toBe(passkey);
      expect(await through(unknown)).toEqual(known);
    }
  });

  test("no message before a proven credential blames only the password or says whether an account exists", async () => {
    const { messages } = (await json("/idp/idx/introspect", {})).remediation.value[0].ui as { messages: Record<string, string> };
    expect(messages.invalid_credentials).toBe("로그인 정보가 맞지 않아요. 이메일과 비밀번호를 다시 확인해 주세요.");
    expect(messages.link_sent).toStartWith("이 이메일로 등록된 계정이 있으면 ");
    // These three are only ever shown after the credential was right.
    const { denied: _denied, forbidden_app: _app, location_denied: _place, ...before } = messages;
    const { answers } = await through(KNOWN);
    const page = await Promise.all(["features/auth/login-page.tsx", "features/auth/attempt-controls.tsx"].map((path) =>
      Bun.file(new URL(`../../web/src/${path}`, import.meta.url)).text()));
    const shown = [...Object.values(before), ...JSON.stringify(plain(answers, KNOWN), (key, value) => key === "messages" ? undefined : value).match(/"[^"]*[가-힣][^"]*"/g)!,
      ...page.flatMap((code) => code.replace(/\/\*[\s\S]*?\*\//g, "").match(/['"`>][^'"`<>\n]*[가-힣][^'"`<>\n]*/g) ?? [])];
    expect(shown.length).toBeGreaterThan(30);
    for (const text of shown) {
      expect(text).not.toMatch(/비밀번호(가|를)?\s*(맞지|틀|잘못|올바르지)/);
      expect(text).not.toMatch(/(계정|이메일|사용자|회원)(이|가|은|는|을|를)?\s*(없|있어요|있습니다|존재|찾을 수 없|등록되(어 있|지))/);
    }
  });

  describe("broken requests", () => {
    const html = { Accept: "text/html,application/xhtml+xml,*/*;q=0.8" };
    const to = async (path: string) => {
      const response = await call(path, undefined, html);
      expect(response.status).toBe(302);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(response.headers.get("referrer-policy")).toBe("no-referrer");
      // The one thing added to the kind is the code of this very response, never one from the address.
      const target = new URL(response.headers.get("location")!);
      if (target.pathname === "/error") {
        expect(target.searchParams.get("trace")).toBe(response.headers.get("X-Trace-Id"));
        target.searchParams.delete("trace");
      }
      return target.toString();
    };

    async function signedRequest(): Promise<string> {
      const login = await call("/auth/login");
      const address = new URL(login.headers.get("location")!);
      const authorize = await call(`${address.pathname}${address.search}`, undefined, html);
      return new URL(authorize.headers.get("location")!, ORIGIN).search;
    }

    test("a browser at /sign-in without a usable request lands on the error page", async () => {
      expect(await to("/sign-in")).toBe(`${ORIGIN}/error?code=invalid_request`);
      const search = await signedRequest();
      expect(await to(`/sign-in${search}`)).toStartWith(`${ORIGIN}/login?oq=`);
      expect(await to(`/sign-in${search}&scope=openid+more`)).toBe(`${ORIGIN}/error?code=invalid_request`);
      expect(await to(`/sign-in${search.replace(/([?&])exp=\d+/, "$1exp=1700000000")}`)).toBe(`${ORIGIN}/error?code=request_expired`);
    });

    test("a program at /sign-in keeps its answer", async () => {
      for (const headers of [{}, { Accept: "application/json" }, { Accept: "*/*" }]) {
        const response = await call("/sign-in?client_id=x&exp=5&sig=y", undefined, headers);
        expect(response.status).toBe(400);
        expect(await response.json()).toEqual({ error: "Sign-in must be started by an application" });
      }
    });

    test("the provider's errors become one of a few kinds, and nothing else of the address goes along", async () => {
      const kinds: Record<string, string> = {
        invalid_client: "app_misconfigured", invalid_redirect: "app_misconfigured", client_disabled: "app_misconfigured",
        access_denied: "access_denied", server_error: "server_error", request_expired: "request_expired", something_new: "invalid_request", "": "invalid_request",
      };
      for (const [code, kind] of Object.entries(kinds)) {
        expect(await to(`/api/auth/error?error=${code}&error_description=Call+0800+EVIL&redirect_uri=https://evil.test&client_id=secret-app&trace=WP-0000-0000-0000`))
          .toBe(`${ORIGIN}/error?code=${kind}`);
      }
      const program = await call("/api/auth/error?error=invalid_client", undefined, { Accept: "application/json" });
      expect(program.status).toBe(200);
      expect(program.headers.get("location")).toBeNull();
    });

    test("an unknown app and an unregistered address cannot be told apart", async () => {
      const registered = new URLSearchParams(await signedRequest()).get("client_id")!;
      const query = (client: string) => `response_type=code&scope=openid&state=s&client_id=${client}&redirect_uri=${encodeURIComponent("https://other.test/cb")}`;
      const ends = await Promise.all(["unknown-client", registered].map(async (client) => {
        const response = await call(`/oauth2/v1/authorize?${query(client)}`, undefined, html);
        const error = new URL(response.headers.get("location")!, ORIGIN);
        expect(error.origin).toBe(ORIGIN);
        return to(`${error.pathname}${error.search}`);
      }));
      expect(ends).toEqual([`${ORIGIN}/error?code=app_misconfigured`, `${ORIGIN}/error?code=app_misconfigured`]);
    });
  });
});
