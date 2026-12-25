import { describe, expect, test } from "bun:test";
import { appPreviewOn, PREVIEW_MS, previewConfirmer, type AppResult } from "../../web/src/features/auth/app-preview/app-method";
import { ERROR_KINDS, errorKind } from "../../web/src/lib/error-kind";
import { recommendedMethod, recommendedSecond, type MethodKind } from "../../web/src/lib/recommend";
import { reportLine, traceFrom } from "../../web/src/lib/trace";

const source = (path: string) => Bun.file(new URL(`../../web/src/${path}`, import.meta.url)).text();
const list = (...kinds: MethodKind[]) => kinds.map((kind) => ({ kind }));

describe("recommended method", () => {
  const pick = (kinds: MethodKind[], passkeyWorked = false, passed: MethodKind[] = []) =>
    recommendedMethod(list(...kinds), { passkeyWorked, passedOver: new Set(passed) })?.kind;

  test("app preview, then a passkey that worked here before, then the password", () => {
    expect(pick(["app", "password", "passkey"], true)).toBe("app");
    expect(pick(["password", "passkey"], true)).toBe("passkey");
    expect(pick(["passkey", "password"])).toBe("password");
    expect(pick(["passkey"])).toBe("passkey");
    expect(pick([])).toBeUndefined();
  });

  test("after one failed the next is recommended, and never nothing", () => {
    expect(pick(["app", "password", "passkey"], true, ["app"])).toBe("passkey");
    expect(pick(["password", "passkey"], false, ["password"])).toBe("passkey");
    expect(pick(["password", "passkey"], false, ["password", "passkey"])).toBe("password");
  });

  test("the browser remembers only that a passkey worked", async () => {
    const code = await source("lib/recommend.ts");
    expect(code.match(/setItem\([^)]*\)/g)).toEqual(["setItem(PASSKEY_WORKED, '1')", "setItem(SECOND_WORKED, key)"]);
    // Nothing about the address goes into the choice.
    const call = (await source("features/auth/login-page.tsx")).match(/const recommended = recommendedMethod<.*>\((.*)\)\n/)![1]!;
    expect(call).toBe("methods, { passkeyWorked, passedOver }");
  });
});

describe("recommended second factor", () => {
  const all = ["totp", "backup_code", "sms", "email", "passkey", "hotp"] as const;
  const pick = (keys: readonly (typeof all)[number][], worked: string | null = null, passed: (typeof all)[number][] = []) =>
    recommendedSecond(keys, { worked, passedOver: new Set(passed) });

  test("passkey, authenticator, text message, email, in that order", () => {
    expect(pick(all)).toBe("passkey");
    expect(pick(all, null, ["passkey"])).toBe("totp");
    expect(pick(all, null, ["passkey", "totp"])).toBe("sms");
    expect(pick(all, null, ["passkey", "totp", "sms"])).toBe("email");
    expect(pick(["backup_code", "totp"])).toBe("totp");
  });

  test("what last worked here goes first, unless it was given up or the account does not have it", () => {
    expect(pick(all, "sms")).toBe("sms");
    expect(pick(all, "sms", ["sms"])).toBe("passkey");
    expect(pick(["totp", "email"], "sms")).toBe("totp");
    expect(pick(["totp"], null, ["totp"])).toBe("totp");
    expect(pick([])).toBeUndefined();
  });
});

describe("app confirmation preview", () => {
  const page = (search: string, kept: Record<string, string> = {}) => ({
    search,
    storage: {
      getItem: (key: string) => kept[key] ?? null,
      setItem: (key: string, value: string) => { kept[key] = value; },
      removeItem: (key: string) => { delete kept[key]; },
    },
  });

  test("needs its switch, which lasts for the tab", () => {
    const kept: Record<string, string> = {};
    expect(appPreviewOn(page("?redirect=/x", kept))).toBeFalse();
    expect(appPreviewOn(page("?preview=else", kept))).toBeFalse();
    expect(appPreviewOn(page("?preview=app", kept))).toBeTrue();
    expect(appPreviewOn(page("", kept))).toBeTrue();
    expect(appPreviewOn(page("?preview=off", kept))).toBeFalse();
    expect(appPreviewOn(page("", kept))).toBeFalse();
  });

  test("the sign-in reaches it only in a development build", async () => {
    const code = await source("features/auth/login-page.tsx");
    expect(code).toContain("const appPreview = import.meta.env.DEV && appPreviewOn()");
    expect(code).toContain("import.meta.env.DEV ? lazy(() => import('./app-preview/app-preview')) : null");
    expect(code).toContain("import.meta.env.DEV && appPreview && offered.length > 0");
  });

  test("gives the chosen outcome after its time, and nothing once cancelled", async () => {
    for (const outcome of ["confirmed", "not_opened"] as AppResult[]) {
      const timers = new Map<number, { run: () => void; ms: number }>();
      let id = 0;
      const confirmer = previewConfirmer(() => outcome, {
        set: (run, ms) => { timers.set(++id, { run, ms }); return id; },
        clear: (timer) => { timers.delete(timer as number); },
      });
      const first = confirmer.open();
      expect([...timers.values()].map((timer) => timer.ms)).toEqual([PREVIEW_MS[outcome]]);
      timers.get(1)!.run();
      expect(await first.result).toBe(outcome);
      timers.clear();

      const second = confirmer.open();
      second.cancel();
      expect(timers.size).toBe(0);
      expect(await Promise.race([second.result, Promise.resolve("nothing")])).toBe("nothing");
    }
  });

  test("sends nothing, opens nothing and goes nowhere", async () => {
    for (const file of ["app-method.ts", "app-preview.tsx"]) {
      const code = (await source(`features/auth/app-preview/${file}`)).replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, "");
      expect(code).not.toMatch(/fetch|\/api\/|oauth2|location\.(assign|replace|href)|window\.open|:\/\/|<a\b|href=|<iframe/);
    }
  });
});

describe("public error page", () => {
  test("any other code reads as an invalid request, and nothing from the address is shown", async () => {
    expect(errorKind("access_denied")).toBe("access_denied");
    for (const code of ["nope", "", undefined, 5, "constructor", "__proto__", "<b>x</b>"]) expect(errorKind(code)).toBe("invalid_request");
    expect(Object.keys(ERROR_KINDS)).toEqual(["invalid_request", "request_expired", "app_misconfigured", "access_denied", "server_error", "client_unidentified"]);
    const route = (await source("router.tsx")).match(/const errorRoute = [\s\S]*?\n\}\)/)![0];
    expect([...route.matchAll(/search\.(\w+)/g)].map((match) => match[1])).toEqual(["trace", "code"]);
    expect(await source("features/auth/error-page.tsx")).not.toMatch(/location\.search|description=\{[^t]|dangerouslySetInnerHTML/);
  });

  test("a trace code needs its exact form", () => {
    expect(traceFrom("WP-7K3Q-9FXM-2BTR")).toBe("WP-7K3Q-9FXM-2BTR");
    for (const value of ["WP-7K3Q-9FXM", "wp-7k3q-9fxm-2btr", "WP-7K3Q-9FXM-2BTI", "WP-7K3Q-9FXM-2BTR\n", " WP-7K3Q-9FXM-2BTR", 7, null]) expect(traceFrom(value)).toBeNull();
    expect(reportLine("access_denied", "WP-7K3Q-9FXM-2BTR", new Date(2026, 11, 23, 16, 48).getTime())).toBe("access_denied WP-7K3Q-9FXM-2BTR 2026-12-23 16:48");
    expect(reportLine("access_denied", null, new Date(2026, 0, 2, 3, 4).getTime())).toBe("access_denied 2026-01-02 03:04");
  });
});
