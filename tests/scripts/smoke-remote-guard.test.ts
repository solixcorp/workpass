import { describe, expect, test } from "bun:test";

import {
  DEFAULT_SMOKE_BASE,
  isLoopbackUrl,
  resolveSmokeTarget,
  SmokeGuardError,
  smokeOption,
} from "../../scripts/smoke-guard";

const noEnv = {};
const credentials = ["username", "password"] as const;

describe("smoke target guard", () => {
  test("defaults to the local dev worker", () => {
    expect(resolveSmokeTarget([], { credentials, env: noEnv })).toEqual({ base: new URL(DEFAULT_SMOKE_BASE).origin, remote: false });
  });

  test("loopback bases run with the built-in development credentials", () => {
    for (const base of ["http://127.0.0.1:8787", "http://localhost:8799/", "http://127.1.2.3", "http://[::1]:8787", "http://app.localhost"]) {
      expect(resolveSmokeTarget(["--base", base], { credentials, env: noEnv }).remote).toBe(false);
    }
  });

  test("a remote base is refused without --allow-remote", () => {
    for (const base of ["https://remote.invalid", "http://10.0.0.5:8787", "http://0.0.0.0:8787", "http://127.0.0.1.example.com"]) {
      expect(() => resolveSmokeTarget(["--base", base, "--username", "u", "--password", "p"], { credentials, env: noEnv })).toThrow(SmokeGuardError);
    }
  });

  test("--allow-remote still needs every credential named explicitly", () => {
    const args = ["--base", "https://remote.invalid", "--allow-remote", "--username", "operator"];
    expect(() => resolveSmokeTarget(args, { credentials, env: noEnv })).toThrow(/--password/);
    expect(resolveSmokeTarget([...args, "--password", "secret"], { credentials, env: noEnv })).toEqual({
      base: "https://remote.invalid",
      remote: true,
    });
  });

  test("credentials may come from SMOKE_* variables instead of the command line", () => {
    const env = { SMOKE_USERNAME: "operator", SMOKE_PASSWORD: "secret", SMOKE_DCR_TOKEN: "token" };
    const args = ["--base", "https://remote.invalid", "--allow-remote"];
    expect(resolveSmokeTarget(args, { credentials: [...credentials, "dcr-token"], env }).remote).toBe(true);
    expect(smokeOption(["--password", "flag"], "password", env)).toBe("flag");
    expect(smokeOption([], "dcr-token", env)).toBe("token");
    expect(smokeOption([], "email", env)).toBeNull();
  });

  test("SMOKE_BASE pointing at a shared instance is refused like --base", () => {
    expect(() => resolveSmokeTarget([], { env: { SMOKE_BASE: "https://remote.invalid" } })).toThrow(/--allow-remote/);
  });

  test("a local-only smoke never runs remotely, even with --allow-remote", () => {
    expect(() =>
      resolveSmokeTarget(["--base", "https://staging.example", "--allow-remote"], { localOnly: true, env: noEnv }),
    ).toThrow(SmokeGuardError);
  });

  test("malformed and non-http bases are rejected", () => {
    expect(() => resolveSmokeTarget(["--base", "not a url"], { env: noEnv })).toThrow(SmokeGuardError);
    expect(() => resolveSmokeTarget(["--base", "file:///etc/passwd"], { env: noEnv })).toThrow(SmokeGuardError);
  });

  test("isLoopbackUrl only admits loopback hosts", () => {
    expect(isLoopbackUrl(new URL("http://127.0.0.1"))).toBe(true);
    expect(isLoopbackUrl(new URL("http://localhost.example.com"))).toBe(false);
    expect(isLoopbackUrl(new URL("http://192.168.0.10"))).toBe(false);
  });
});

describe("every smoke goes through the guard", () => {
  const scripts = new URL("../../scripts/", import.meta.url);

  test("each *-smoke.ts and the runner call guardSmoke before using a base", async () => {
    const glob = new Bun.Glob("*-smoke.ts");
    const files = [...glob.scanSync(scripts.pathname), "run-all-smokes.ts"];
    expect(files.length).toBeGreaterThan(10);
    for (const file of files) {
      const source = await Bun.file(new URL(file, scripts)).text();
      expect({ file, guarded: source.includes("guardSmoke(") }).toEqual({ file, guarded: true });
      expect({ file, ownBaseDefault: source.includes('readOption("base") ?? "http') }).toEqual({ file, ownBaseDefault: false });
    }
  });

  test("the runner refuses a remote base before starting any smoke and forwards --allow-remote", () => {
    const run = (args: string[]) =>
      Bun.spawnSync(["bun", "run", new URL("run-all-smokes.ts", scripts).pathname, ...args], {
        env: { PATH: process.env.PATH ?? "" },
        stdout: "pipe",
        stderr: "pipe",
      });
    const refused = run(["--base", "https://remote.invalid"]);
    expect(refused.exitCode).toBe(2);
    expect(refused.stdout.toString()).not.toContain("===");
    const missing = run(["--base", "https://remote.invalid", "--allow-remote", "--username", "u"]);
    expect(missing.exitCode).toBe(2);
    expect(missing.stderr.toString()).toContain("--password");
  });

  test("a single smoke refuses a remote base on its own", () => {
    const result = Bun.spawnSync(
      ["bun", "run", new URL("oidc-smoke.ts", scripts).pathname, "--base", "https://remote.invalid", "--allow-remote"],
      { env: { PATH: process.env.PATH ?? "" }, stdout: "pipe", stderr: "pipe" },
    );
    expect(result.exitCode).toBe(2);
    expect(result.stderr.toString()).toMatch(/--username.*--password.*--dcr-token/);
  });

  test("the production OPAQUE check needs only the account's email and OPAQUE password", () => {
    const result = Bun.spawnSync(
      ["bun", "run", new URL("opaque-smoke.ts", scripts).pathname, "--login-only", "--base", "https://remote.invalid", "--allow-remote"],
      { env: { PATH: process.env.PATH ?? "" }, stdout: "pipe", stderr: "pipe" },
    );
    expect(result.exitCode).toBe(2);
    const message = result.stderr.toString();
    expect(message).toMatch(/--email.*--opaque-password/);
    expect(message).not.toContain("--username");
  });
});
