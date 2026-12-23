import { afterAll, beforeEach, describe, expect, mock, test } from "bun:test";

// The browser agent is third-party code on the sign-in page: it must load only
// from the pinned custom subdomain and only when an event id is actually needed.
const starts: Array<Record<string, unknown>> = [];
const WITHOUT_DEFAULT = Symbol("withoutDefault");

mock.module("@fingerprint/agent", () => ({
  default: {
    start: (options: Record<string, unknown>) => {
      starts.push(options);
      return { get: async () => ({ event_id: `event-${starts.length}` }) };
    },
  },
  withoutDefault: (value: unknown) => ({ [WITHOUT_DEFAULT]: true, value }),
}));
// Module mocks are process-wide in bun: keep every real export so other test
// files that import these modules in the same run still find them.
const realApi = await import("../../web/src/lib/api");
const untouchedApi = { ...realApi };
mock.module("@/lib/api", () => ({ ...realApi, apiFetch: async () => ({}) }));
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
});
