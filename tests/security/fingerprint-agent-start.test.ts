import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test";

// The browser agent is third-party code on the sign-in page: it must load only
// from the pinned custom subdomain and only when an event id is actually needed.
const starts: Array<Record<string, unknown>> = [];
const WITHOUT_DEFAULT = Symbol("withoutDefault");

mock.module("@fingerprint/agent", () => ({
  default: {
    start: (options: Record<string, unknown>) => {
      starts.push(options);
      return {
        get: async ({ tags }: { tags?: { action?: string } } = {}) => {
          // The agent's error when Fingerprint refuses for plan reasons.
          if (tags?.action === "refused") throw Object.assign(new Error("Subscription not active"), { name: "FingerprintError", code: "subscription_not_active" });
          return { event_id: `event-${starts.length}` };
        },
      };
    },
  },
  withoutDefault: (value: unknown) => ({ [WITHOUT_DEFAULT]: true, value }),
}));
// The open-source library, for the fallback: bundled, loaded on first use, its statistics request off.
const openLoads: Array<Record<string, unknown>> = [];
mock.module("@fingerprintjs/fingerprintjs", () => ({
  load: async (options: Record<string, unknown>) => {
    openLoads.push(options);
    return { get: async () => ({ visitorId: "0123456789abcdef0123456789abcdef" }) };
  },
}));
const posted: Array<{ path: string; body: unknown }> = [];
// Module mocks are process-wide in bun: keep every real export so other test
// files that import these modules in the same run still find them.
const realApi = await import("../../web/src/lib/api");
const untouchedApi = { ...realApi };
mock.module("@/lib/api", () => ({ ...realApi, apiFetch: async (path: string, init: RequestInit = {}) => {
  if (init.method === "POST") posted.push({ path, body: JSON.parse(String(init.body)) });
  return {};
} }));
// A module mock outlives its file: later files need the real one.
afterAll(() => { mock.module("@/lib/api", () => untouchedApi); });
mock.module("@tanstack/react-query", () => ({ queryOptions: (options: unknown) => options }));

const config = { publicKey: "public-key", region: "us" as const, endpoint: "https://risksecurity.workpass.solixllc.com" };

describe("fingerprint agent start", () => {
  beforeEach(() => {
    starts.length = 0;
  });

  test("importing the module loads nothing", async () => {
    await import("../../web/src/lib/fingerprint");
    expect(starts).toHaveLength(0);
  });

  test("no custom endpoint: the agent never starts and no event id is sent", async () => {
    const { fingerprintEventId } = await import("../../web/src/lib/fingerprint");
    expect(await fingerprintEventId({ ...config, endpoint: null }, "login.password")).toBeNull();
    expect(starts).toHaveLength(0);
  });

  test("first use starts it once, pinned to the endpoint without the default fallback", async () => {
    const { fingerprintEventId } = await import("../../web/src/lib/fingerprint");
    expect(await fingerprintEventId(config, "login.password", "someone@example.com")).toBe("event-1");
    expect(await fingerprintEventId(config, "login.passkey")).toBe("event-1");
    expect(starts).toHaveLength(1);
    const endpoints = starts[0]!.endpoints as Record<PropertyKey, unknown>;
    expect(endpoints[WITHOUT_DEFAULT]).toBe(true);
    expect(endpoints.value).toEqual([config.endpoint]);
  }, 10_000);

  test("a refusal for plan reasons is told to the server once, and changes nothing here", async () => {
    const { fingerprintEventId } = await import("../../web/src/lib/fingerprint");
    expect(await fingerprintEventId(config, "refused")).toBeNull();
    expect(await fingerprintEventId(config, "refused")).toBeNull();
    expect(posted).toEqual([{ path: "/api/config/login/device-check-refused", body: { code: "subscription_not_active" } }]);
  });

  test("in the server's fallback: no identification, the open-source id instead, loaded once with its statistics off", async () => {
    const { deviceProof, fingerprintEventId, openBrowserId } = await import("../../web/src/lib/fingerprint");
    const fallback = { ...config, fallback: true };
    expect(await fingerprintEventId(fallback, "trust.device")).toBeNull();
    expect(await deviceProof(fallback, "login.password")).toEqual({ browser_id: "0123456789abcdef0123456789abcdef" });
    expect(await openBrowserId()).toBe("0123456789abcdef0123456789abcdef");
    expect(starts).toHaveLength(0);
    expect(openLoads).toEqual([{ monitoring: false }]);
    // Without the fallback the same call is a Fingerprint event, and never the open-source id.
    expect(await deviceProof(config, "login.password")).toEqual({ event_id: expect.stringMatching(/^event-/) });
  });
});

describe("sign-in page", () => {
  test("does not start the agent when the screen opens", async () => {
    const source = await Bun.file(new URL("../../web/src/features/auth/login-page.tsx", import.meta.url)).text();
    expect(source).not.toContain("startFingerprint");
    // The password is cleared from the form before the first event id is requested.
    // Only tryPassword asks for one with a password, and the step calls it after emptying the form.
    expect(source.split("'login.password'")).toHaveLength(2);
    const exchange = source.slice(source.indexOf("async function tryPassword"), source.indexOf("function refusePassword"));
    expect(exchange).toContain("deviceEvent(attempt, 'login.password'");
    const handler = source.slice(source.indexOf("action === 'opaque-password'"), source.indexOf("action === 'authenticator-code'"));
    expect(handler.indexOf("setValues({})")).toBeGreaterThan(-1);
    expect(handler.indexOf("setValues({})")).toBeLessThan(handler.indexOf("tryPassword("));
    expect(handler).not.toContain("deviceEvent(");
  });

  test("identifies only once the credential is in hand: after the password proved right, after the passkey dialog", async () => {
    const source = await Bun.file(new URL("../../web/src/features/auth/login-page.tsx", import.meta.url)).text();
    const exchange = source.slice(source.indexOf("async function tryPassword"), source.indexOf("function refusePassword"));
    // Handed over as a function: the exchange calls it.
    expect(exchange).toContain("const device = () => deviceEvent(attempt, 'login.password'");
    expect(exchange).toContain("deviceProof: device");
    const opaque = await Bun.file(new URL("../../web/src/lib/opaque.ts", import.meta.url)).text();
    const signIn = opaque.slice(opaque.indexOf("export async function opaqueSignIn"), opaque.indexOf("export type PasswordConfirmResult"));
    expect(signIn.indexOf("deviceProof()")).toBeGreaterThan(signIn.indexOf("if (finished instanceof Error) return { status: 'invalid_credentials' }"));
    expect(signIn.indexOf("deviceProof()")).toBeLessThan(signIn.indexOf("'/api/opaque/auth/finish'"));
    expect(signIn.slice(0, signIn.indexOf("'/api/opaque/auth/finish'"))).not.toContain("fingerprint:");
    const passkey = source.slice(source.indexOf("const passkey: Task"), source.indexOf("/** On to an outside service."));
    // The agent is only loaded (free) while the dialog is open; the identification follows the dialog.
    expect(passkey.indexOf("prepareDeviceCheck(")).toBeGreaterThan(passkey.indexOf("generate-authenticate-options"));
    expect(passkey.indexOf("deviceEvent(attempt, 'login.passkey')")).toBeGreaterThan(passkey.indexOf("startAuthentication("));
  });

  test("the authorize page after a second factor makes no identification: nothing reads it there", async () => {
    const source = await Bun.file(new URL("../../web/src/features/auth/verify-device-page.tsx", import.meta.url)).text();
    const legacy = source.slice(source.indexOf("function LegacyDeviceCheck"));
    expect(legacy).not.toContain("fingerprintEventId(");
    expect(legacy).not.toContain("fingerprint_event_id");
  });
});
