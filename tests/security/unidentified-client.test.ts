import { describe, expect, test } from "bun:test";
import worker from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { describeDevice } from "../../src/users/device";
import { startsSignIn, unidentifiedClientReason, UNIDENTIFIED_CLIENT_MESSAGE } from "../../src/security/unidentified-client";

/** Current browsers as they send their User-Agent, December 2026 (reduced forms included). */
const BROWSERS: Record<string, [string, string]> = {
  "Chrome Windows": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Windows Chrome"],
  "Chrome macOS": ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Mac OS X Chrome"],
  "Chrome Linux": ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Linux Chrome"],
  "Chrome Android reduced": ["Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36", "Android Chrome"],
  "ChromeOS": ["Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Linux Chrome"],
  "Edge Windows": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0", "Windows Edge"],
  "Edge Android": ["Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 EdgA/143.0.0.0", "Android Chrome"],
  "Safari macOS": ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Safari/605.1.15", "Mac OS X Safari"],
  "iPadOS desktop UA": ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Safari/605.1.15", "Mac OS X Safari"],
  "Safari iPhone": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1", "iOS Safari"],
  "Chrome iOS (CriOS)": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.7499.92 Mobile/15E148 Safari/604.1", "iOS Safari"],
  "Firefox iOS (FxiOS)": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/146.0 Mobile/15E148 Safari/605.1.15", "iOS Safari"],
  "Edge iOS (EdgiOS)": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 EdgiOS/143.0.3650.70 Mobile/15E148 Safari/605.1.15", "iOS Safari"],
  "Firefox Windows": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0", "Windows Firefox"],
  "Firefox Android": ["Mozilla/5.0 (Android 15; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0", "Android Firefox"],
  "Samsung Internet": ["Mozilla/5.0 (Linux; Android 15; SM-S938N) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/136.0.0.0 Mobile Safari/537.36", "Android Chrome"],
  "Whale": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Whale/4.34.340.12 Safari/537.36", "Windows Chrome"],
  "Opera": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 OPR/125.0.0.0", "Windows Opera"],
  "Android WebView": ["Mozilla/5.0 (Linux; Android 15; SM-S938N Build/AP3A.240905.015.A2; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/143.0.7499.34 Mobile Safari/537.36", "Android Chrome"],
  "KakaoTalk Android": ["Mozilla/5.0 (Linux; Android 15; SM-S938N Build/AP3A.240905.015.A2; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/143.0.7499.34 Mobile Safari/537.36;KAKAOTALK 2511200", "Android Chrome"],
  "KakaoTalk iOS": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 KAKAOTALK 25.11.0", "iOS 카카오톡"],
  "NAVER app iOS": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 NAVER(inapp; search; 2100; 12.12.3; 16PRO)", "iOS 네이버 앱"],
  "NAVER app Android": ["Mozilla/5.0 (Linux; Android 15; SM-S938N Build/AP3A.240905.015.A2; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/143.0.7499.34 Mobile Safari/537.36 NAVER(inapp; search; 2100; 12.12.3)", "Android Chrome"],
  "LINE iOS": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari Line/15.19.0", "iOS LINE"],
  "Instagram iOS": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 400.0.0.27.73 (iPhone16,2; iOS 18_7; ko_KR; ko)", "iOS 앱 내 브라우저"],
  "iOS WKWebView": ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", "iOS 앱 내 브라우저"],
  "macOS WKWebView": ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)", "Mac OS X 앱 내 브라우저"],
  "HarmonyOS": ["Mozilla/5.0 (Phone; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1 Mobile", "HarmonyOS Chrome"],
  "Electron app": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Slack/4.47.65 Chrome/140.0.7339.80 Electron/38.1.2 Safari/537.36", "Windows Chrome"],
  "Phone model with BOT in it": ["Mozilla/5.0 (Linux; Android 13; CUBOT KINGKONG 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36", "Android Chrome"],
};

const REFUSED: Record<string, [string | null, "missing" | "automation" | "unreadable"]> = {
  "no header": [null, "missing"],
  blank: ["   ", "missing"],
  curl: ["curl/8.11.1", "automation"],
  wget: ["Wget/1.25.0", "automation"],
  "python-requests": ["python-requests/2.32.3", "automation"],
  "python-urllib": ["Python-urllib/3.12", "automation"],
  "Go-http-client": ["Go-http-client/2.0", "automation"],
  okhttp: ["okhttp/4.12.0", "automation"],
  Postman: ["PostmanRuntime/7.43.0", "automation"],
  Bun: ["Bun/1.3.4", "automation"],
  node: ["node", "automation"],
  axios: ["axios/1.7.9", "automation"],
  Java: ["Java/21.0.5", "automation"],
  HeadlessChrome: ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36", "automation"],
  PhantomJS: ["Mozilla/5.0 (Unknown; Linux x86_64) AppleWebKit/538.1 (KHTML, like Gecko) PhantomJS/2.1.1 Safari/538.1", "automation"],
  Selenium: ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Selenium/4.27", "automation"],
  Googlebot: ["Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "automation"],
  bingbot: ["Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "automation"],
  Yeti: ["Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)", "automation"],
  Slackbot: ["Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "automation"],
  "Google-InspectionTool": ["Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 (compatible; Google-InspectionTool/1.0;)", "automation"],
  "bare Mozilla": ["Mozilla/5.0", "unreadable"],
  "made-up": ["MyCompanyClient/1.0", "unreadable"],
  "OS without a browser": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "unreadable"],
  "PowerShell": ["Mozilla/5.0 (Windows NT; Windows NT 10.0; ko-KR) WindowsPowerShell/5.1.26100.2161", "unreadable"],
  "Android native HTTP": ["Dalvik/2.1.0 (Linux; U; Android 15; SM-S938N Build/AP3A.240905.015.A2)", "unreadable"],
  "iOS native HTTP": ["WorkPassHelper/1 CFNetwork/1568.200.51 Darwin/24.1.0", "unreadable"],
};

describe("which User-Agents may start a sign-in", () => {
  test.each(Object.entries(BROWSERS))("%s passes with its existing label", (_, [ua, label]) => {
    expect(unidentifiedClientReason(ua)).toBeNull();
    expect(describeDevice(ua).label).toBe(label);
  });
  test.each(Object.entries(REFUSED))("%s is refused", (_, [ua, reason]) => {
    expect(unidentifiedClientReason(ua)).toBe(reason);
  });
});

describe("which requests start a sign-in", () => {
  test.each([
    ["POST", "/api/opaque/auth/start"], ["POST", "/api/opaque/auth/finish/"], ["POST", "/api/auth/sign-in/email"], ["POST", "/api/auth/sign-in/username"],
    ["GET", "/api/auth/passkey/generate-authenticate-options"], ["POST", "/api/auth/passkey/verify-authentication"],
    ["POST", "/idp/idx/identify"], ["POST", "/idp/idx/challenge"], ["POST", "/idp/idx/code/send"], ["POST", "/idp/idx/code/verify"], ["POST", "/idp/idx/request-link"],
    ["GET", "/auth/federation/acme/start"], ["GET", "/auth/federation/acme/callback"], ["GET", "/auth/federation/saml/acme/start"], ["POST", "/auth/federation/saml/acme/acs"],
    ["GET", "/auth/x509/start"], ["POST", "/api/auth/x509/authenticate"], ["POST", "/api/auth/two-factor/verify-totp"],
  ])("%s %s", (method, path) => expect(startsSignIn(method, path, null)).toBe(true));

  test.each([
    ["POST", "/api/auth/oauth2/token"], ["POST", "/api/auth/oauth2/introspect"], ["POST", "/api/auth/oauth2/device-authorization"], ["POST", "/api/auth/oauth2/bc-authorize"],
    ["GET", "/scim/v2/Users"], ["GET", "/health"], ["POST", "/_internal/migrate"], ["GET", "/auth/federation/saml/acme/metadata"], ["GET", "/.well-known/openid-configuration"],
    ["POST", "/idp/idx/introspect"], ["GET", "/api/config/login"], ["POST", "/api/auth/sign-out"], ["GET", "/api/auth/get-session"], ["POST", "/api/connectors/ldap/poll"],
  ])("not %s %s", (method, path) => expect(startsSignIn(method, path, null)).toBe(false));

  test("a second factor answered by a signed-in session is not a sign-in", () => {
    expect(startsSignIn("POST", "/api/auth/two-factor/verify-totp", "a=1; better-auth.session_token=abc.def")).toBe(false);
    expect(startsSignIn("POST", "/api/auth/two-factor/verify-otp", "__Secure-better-auth.session_token=abc.def")).toBe(false);
  });
});

const CHROME = BROWSERS["Chrome Windows"]![0];

async function setup(extra: Record<string, string> = {}) {
  const { db, sqlite } = createTestD1();
  const base = "http://127.0.0.1:8787";
  const env = { DB: db, AUTH_BASE_URL: base, AUTH_SECRET: "integration-secret-0123456789abcdef",
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-012345",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-012345",
    LOGIN_BLOCK_UNIDENTIFIED_CLIENT: "on", ...extra } as unknown as Env;
  const call = (path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}) =>
    worker.fetch(new Request(base + path, { method: init.method ?? "GET", headers: { Origin: base, ...(init.body === undefined ? {} : { "Content-Type": "application/json" }), ...init.headers },
      body: init.body === undefined ? undefined : JSON.stringify(init.body) }), env, {} as ExecutionContext);
  expect((await call("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}`, "User-Agent": CHROME } })).status).toBe(200);
  expect((await call("/api/admin/bootstrap", { method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}`, "User-Agent": CHROME },
    body: { username: "uaadmin", email: "admin@ua.test", name: "Admin", password: "UaOnly-7d9Kpw9zL2xx" } })).status).toBe(201);
  const refusals = () => sqlite.query("SELECT request_path, event_context FROM audit_events WHERE event_type = 'authentication.unidentified_client_refused'").all() as Array<{ request_path: string; event_context: string }>;
  return { env, sqlite, call, refusals };
}

describe("the refusal", () => {
  test("is the same for an account that exists and one that does not, and tells or counts nothing", async () => {
    const { call, sqlite, refusals } = await setup();
    const budgetsBefore = (sqlite.query("SELECT COUNT(*) AS n FROM fingerprint_lookup_limits").get() as { n: number }).n;
    const answers = [];
    for (const username of ["admin@ua.test", "nobody@ua.test"]) {
      const response = await call("/api/opaque/auth/start", { method: "POST", headers: { "User-Agent": "curl/8.11.1" }, body: { username, ke1: "AAAA" } });
      answers.push({ status: response.status, body: await response.json() });
    }
    expect(answers[0]).toEqual({ status: 403, body: { error: UNIDENTIFIED_CLIENT_MESSAGE, code: "client_unidentified" } });
    expect(answers[1]).toEqual(answers[0]!);
    // Only the two audit budgets moved, nothing keyed by an account.
    const keys = (sqlite.query("SELECT budget_key FROM fingerprint_lookup_limits").all() as Array<{ budget_key: string }>).map((row) => row.budget_key);
    expect(keys.filter((key) => !key.startsWith("unidentified_client:audit")).length).toBe(budgetsBefore);
    expect(sqlite.query("SELECT COUNT(*) AS n FROM audit_events WHERE target_user_id IS NOT NULL AND event_type != 'identity.admin.bootstrap'").get()).toEqual({ n: 0 });
    const logged = refusals();
    expect(logged.length).toBe(2);
    expect(logged[0]!.request_path).toBe("/api/opaque/auth/start");
    expect(JSON.parse(logged[0]!.event_context)).toMatchObject({ reason: "automation", userAgent: "curl/8.11.1" });
  });

  test("the legacy password sign-in, the passkey and the identify step refuse a missing User-Agent", async () => {
    const { call } = await setup({ ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true" });
    for (const [method, path, body] of [["POST", "/api/auth/sign-in/username", { username: "uaadmin", password: "UaOnly-7d9Kpw9zL2xx" }],
      ["GET", "/api/auth/passkey/generate-authenticate-options", undefined], ["POST", "/idp/idx/identify", { stateHandle: "x", identifier: "admin@ua.test" }]] as const) {
      const response = await call(path, { method, body });
      expect(response.status).toBe(403);
      expect(((await response.json()) as { code: string }).code).toBe("client_unidentified");
    }
  });

  test("a real browser signs in, also with the check on", async () => {
    const { call } = await setup({ ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true" });
    const response = await call("/api/auth/sign-in/username", { method: "POST", headers: { "User-Agent": CHROME }, body: { username: "uaadmin", password: "UaOnly-7d9Kpw9zL2xx" } });
    expect(response.status).toBe(200);
  });

  test("turned off, an unreadable client gets as far as before", async () => {
    const { call, refusals } = await setup({ ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", LOGIN_BLOCK_UNIDENTIFIED_CLIENT: "off" });
    const response = await call("/api/auth/sign-in/username", { method: "POST", headers: { "User-Agent": "curl/8.11.1" }, body: { username: "uaadmin", password: "UaOnly-7d9Kpw9zL2xx" } });
    expect(response.status).toBe(200);
    expect(refusals().length).toBe(0);
  });

  test("the administrator's setting turns it off and on", async () => {
    const { env, call, sqlite } = await setup({ ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true", LOGIN_BLOCK_UNIDENTIFIED_CLIENT: "" });
    const signIn = () => call("/api/auth/sign-in/username", { method: "POST", headers: { "User-Agent": "python-requests/2.32.3" }, body: { username: "uaadmin", password: "UaOnly-7d9Kpw9zL2xx" } });
    expect((await signIn()).status).toBe(403);
    sqlite.query("INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES ('login.block_unidentified_client', 'off', 'test', ?)").run(new Date().toISOString());
    const { invalidateSettings } = await import("../../src/settings/store");
    invalidateSettings(env);
    expect((await signIn()).status).toBe(200);
  });

  test("a browser coming back from an outside service sees the error page, not JSON", async () => {
    const { call } = await setup();
    for (const [method, path] of [["GET", "/auth/federation/acme/callback?code=a&state=b"], ["POST", "/auth/federation/saml/acme/acs"], ["GET", "/auth/x509/start"]] as const) {
      const response = await call(path, { method, headers: { Accept: "text/html,application/xhtml+xml", "User-Agent": "Mozilla/5.0" } });
      expect(response.status).toBe(302);
      expect(new URL(response.headers.get("location")!).pathname).toBe("/error");
      expect(new URL(response.headers.get("location")!).searchParams.get("code")).toBe("client_unidentified");
    }
  });

  test("is written down at most five times per address in ten minutes", async () => {
    const { call, refusals } = await setup();
    for (let index = 0; index < 8; index += 1) {
      expect((await call("/idp/idx/identify", { method: "POST", headers: { "User-Agent": "Go-http-client/2.0" }, body: {} })).status).toBe(403);
    }
    expect(refusals().length).toBe(5);
  });

  test("machine interfaces and existing sessions are left alone", async () => {
    const { call } = await setup();
    expect((await call("/health")).status).toBe(200);
    expect((await call("/.well-known/openid-configuration")).status).toBe(200);
    expect((await call("/api/auth/oauth2/token", { method: "POST", body: { grant_type: "client_credentials" } })).status).not.toBe(403);
    expect((await call("/api/auth/get-session")).status).toBe(200);
  });
});
