import { describe, expect, test } from "bun:test";

// web/public/_headers is the only CSP the SPA gets. The Fingerprint agent runs
// on the sign-in page, so the policy names its one custom subdomain exactly.
const FINGERPRINT_ORIGIN = "https://risksecurity.workpass.solixllc.com";

async function rootHeaders(): Promise<Map<string, string>> {
  const text = await Bun.file(new URL("../../web/public/_headers", import.meta.url)).text();
  const headers = new Map<string, string>();
  let inRoot = false;
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    if (!/^\s/.test(line)) {
      inRoot = line.trim() === "/*";
      continue;
    }
    if (!inRoot) continue;
    const separator = line.indexOf(":");
    headers.set(line.slice(0, separator).trim().toLowerCase(), line.slice(separator + 1).trim());
  }
  return headers;
}

async function cspDirectives(): Promise<Map<string, string[]>> {
  const csp = (await rootHeaders()).get("content-security-policy") ?? "";
  const directives = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) directives.set(name, sources);
  }
  return directives;
}

describe("web/public/_headers", () => {
  test("script-src allows exactly the app, the Fingerprint custom subdomain and Cloudflare analytics", async () => {
    const directives = await cspDirectives();
    expect(directives.get("script-src")).toEqual(["'self'", FINGERPRINT_ORIGIN, "https://static.cloudflareinsights.com"]);
  });

  test("connect-src allows exactly the app, the Fingerprint custom subdomain and Cloudflare analytics", async () => {
    const directives = await cspDirectives();
    expect(directives.get("connect-src")).toEqual(["'self'", FINGERPRINT_ORIGIN, "https://cloudflareinsights.com"]);
  });

  test("no wildcard host and no Fingerprint-owned host may run or receive scripts", async () => {
    const directives = await cspDirectives();
    for (const name of ["script-src", "connect-src", "default-src", "worker-src"]) {
      for (const source of directives.get(name) ?? []) {
        expect(source).not.toContain("*");
        expect(source).not.toMatch(/fpnpmcdn\.net|fpjs\.io|fpcdn\.io/);
        expect(source).not.toMatch(/'unsafe-(inline|eval)'/);
      }
    }
  });

  test("the pinned host is the one wrangler.jsonc configures as FINGERPRINT_ENDPOINT", async () => {
    const wrangler = await Bun.file(new URL("../../wrangler.jsonc", import.meta.url)).text();
    const endpoint = wrangler.match(/"FINGERPRINT_ENDPOINT"\s*:\s*"([^"]+)"/)?.[1];
    expect(endpoint).toBeDefined();
    expect(new URL(endpoint!).origin).toBe(FINGERPRINT_ORIGIN);
  });

  test("the app itself may ask for the browser position; camera, microphone and payment stay off", async () => {
    const policy = ((await rootHeaders()).get("permissions-policy") ?? "").split(",").map((item) => item.trim());
    expect(policy).toContain("geolocation=(self)");
    expect(policy).toContain("camera=(self)");
    expect(policy).toContain("microphone=()");
    expect(policy).toContain("payment=()");
  });
});
