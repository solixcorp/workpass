import { afterAll, expect, test } from "bun:test";
import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createBackend } from "../../scripts/rollout/backend";
import { DEFAULT_TIMING } from "../../scripts/rollout/context";
import { HEAD, OTHER_BRANCH } from "./fake-production";
import { rolloutText, setup, TOKEN } from "./harness";

const directories: string[] = [];
async function make(options?: Parameters<typeof setup>[0]) {
  const scenario = await setup(options);
  directories.push(scenario.cwd);
  return scenario;
}
afterAll(() => {
  for (const directory of directories) rmSync(directory, { recursive: true, force: true });
});

test("unknown rollout arguments are rejected without reaching the backend", async () => {
  for (const args of [["run", "--dry-run"], ["plan", "extra"], ["snapshot", "--migrate"], ["compare", "a", "b", "--out", "x"]]) {
    const s = await make();
    expect(await s.run(args), args.join(" ")).toBe(2);
    expect(s.fake.events).toEqual([]);
  }
});

test("every Worker or D1 call uses the reviewed config", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  expect(await s.run(["run"])).toBe(0);
  const calls = s.fake.events.filter((event) => /^bunx wrangler (deploy|versions|secret|d1)/.test(event.what));
  expect(calls.length).toBeGreaterThan(10);
  for (const { what } of calls) expect(what).toContain(" --config wrangler.jsonc");
});

async function childEnv(inherited: Record<string, string>): Promise<Record<string, string>> {
  const s = await make();
  await Bun.write(join(s.cwd, ".env"), "WRANGLER_CI_OVERRIDE_NAME=dotenv-worker\n");
  const previous = Object.fromEntries(Object.keys(inherited).map((name) => [name, process.env[name]]));
  try {
    Object.assign(process.env, inherited);
    const result = await createBackend({ cwd: s.cwd }).spawn([process.execPath, "-e", `console.log(JSON.stringify(Object.fromEntries(${JSON.stringify(Object.keys(inherited))}.map(name => [name, process.env[name]]))))`], {});
    expect(result.code).toBe(0);
    return JSON.parse(result.stdout);
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

test("child environment drops target overrides and preserves authentication", async () => {
  expect(await childEnv({
    WRANGLER_CI_OVERRIDE_NAME: "other-worker",
    CLOUDFLARE_ACCOUNT_ID: "other-account",
    CF_ACCOUNT_ID: "legacy-account",
    CLOUDFLARE_ENV: "staging",
    CLOUDFLARE_CONFIG_FILE: "other.jsonc",
    CLOUDFLARE_API_BASE_URL: "https://other.example.test",
    CLOUDFLARE_API_TOKEN: "fake-api-token",
  })).toEqual({ CLOUDFLARE_API_TOKEN: "fake-api-token" });
});

test("recovery is printed before the flag-on deploy", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  let recoveryWasPrinted = false;
  s.fake.onEvent = (event) => {
    if (event.what.startsWith("bunx wrangler deploy") && event.what.includes("--var")) {
      recoveryWasPrinted = s.out.some((line) => line.includes("FLAG MAY STILL BE ON") && line.includes("Turn it off"));
    }
  };
  expect(await s.run(["run"])).toBe(0);
  expect(recoveryWasPrinted).toBe(true);
});

test("a local marker is reported before an authentication failure", async () => {
  const s = await make();
  await Bun.write(join(s.cwd, ".rollout", "flag-window.json"), "{}\n");
  s.fake.loggedIn = false;
  let reportedBeforeNetwork = false;
  s.fake.onEvent = (event) => {
    if (event.what === "git fetch origin main") reportedBeforeNetwork = s.out.some((line) => line.includes("flag-window.json"));
  };
  expect(await s.run(["plan"])).toBe(1);
  expect(reportedBeforeNetwork).toBe(true);
  expect(s.out.join("\n")).toContain("not authenticated");
});

test("another flag-off version does not prove closure even if probes answer 404", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.onEvent = (event) => {
    if (event.what.startsWith("bunx wrangler deploy") && !event.what.includes("--var")) {
      s.fake.newVersion(false, "concurrent", "version_upload", `rollout commit=${HEAD} flag=off`);
    }
  };
  expect(await s.run(["run"])).toBe(3);
  expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(true);
  expect(s.out.at(-1)).toStartWith("FLAG MAY STILL BE ON");
});

test("a split flag-off deployment does not prove closure", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.afterDeploy = (flagOn) => { if (!flagOn) s.fake.gradual = true; };
  expect(await s.run(["run"])).toBe(3);
  expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(true);
  expect(s.out.at(-1)).toStartWith("FLAG MAY STILL BE ON");
});

test("the after snapshot must still report the exact flag-off version", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.onEvent = (event) => {
    if (event.what.startsWith("bunx wrangler whoami") && s.sleeps.includes(DEFAULT_TIMING.settleMs)) {
      s.fake.newVersion(false, "concurrent", "version_upload", `rollout commit=${HEAD} flag=off`);
    }
  };
  expect(await s.run(["run"])).toBe(3);
  expect(s.out.join("\n")).toContain("after snapshot did not confirm flag-off version");
  expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(true);
});

test("a 404 streak before settlement cannot hide a reopened flag", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.onEvent = (event) => {
    if (s.sleeps.includes(DEFAULT_TIMING.settleMs)) s.fake.servedFlag = true;
  };
  expect(await s.run(["run"])).toBe(3);
  expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(true);
  expect(s.out.at(-1)).toStartWith("FLAG MAY STILL BE ON");
});

test("the active mark wins even when history cannot be read", async () => {
  const s = await make();
  s.fake.deploymentsListFails = true;
  s.fake.active.message = `rollout commit=${OTHER_BRANCH} flag=off`;
  expect(await s.run(["run", "--accept-live-version", s.fake.active.id])).toBe(1);
  expect(s.out.join("\n")).toContain("not in HEAD's history");
  expect(s.fake.writes).toEqual([]);
});

test("a mark on the active secret version cannot be bypassed", async () => {
  const s = await make();
  const active = s.fake.newVersion(false, "secret", "secret", `rollout commit=${OTHER_BRANCH} flag=off`);
  expect(await s.run(["plan", "--accept-live-version", active.id])).toBe(1);
  expect(s.out.join("\n")).toContain("not in HEAD's history");
});

test("acceptance cannot override unreadable metadata behind a secret change", async () => {
  const s = await make();
  const codeId = s.fake.active.id;
  const active = s.fake.newVersion(false, "secret", "secret", null);
  s.fake.failExec.push({ match: (argv) => argv.includes("view") && argv.includes(codeId), times: 99 });
  expect(await s.run(["run", "--accept-live-version", active.id])).toBe(1);
  expect(s.out.join("\n")).toContain("cannot read lineage");
  expect(s.fake.writes).toEqual([]);
});

test("child environment forces Wrangler logging to redact and skip disk", async () => {
  expect(await childEnv({ WRANGLER_LOG_SANITIZE: "false", WRANGLER_WRITE_LOGS: "true", WRANGLER_LOG_PATH: "somewhere.log" })).toEqual({
    WRANGLER_LOG_SANITIZE: "true", WRANGLER_WRITE_LOGS: "false",
  });
});

test("a token crossing the command detail limit is redacted in output, summary and note", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.failExec.push({ match: (argv) => argv.includes("--var"), times: 1, stderr: `${"x".repeat(185)} ${TOKEN.slice(0, 18)}\x1b[31m${TOKEN.slice(18)} echoed` });
  expect(await s.run(["run"])).toBe(1);
  for (const text of [s.out.join("\n"), rolloutText(s.cwd), s.fake.notes.join("\n")]) {
    expect(text.includes(TOKEN.slice(0, 14))).toBe(false);
    expect(text).toContain("***");
  }
});

test("a token crossing the migration error limit is redacted before truncation", async () => {
  const s = await make({ missing: [{ table: "audit_checkpoints" }] });
  s.fake.onEvent = (event) => {
    if (event.authorized) throw new Error(`${"x".repeat(85)} ${TOKEN} echoed`);
  };
  expect(await s.run(["run"])).toBe(1);
  for (const text of [s.out.join("\n"), rolloutText(s.cwd), s.fake.notes.join("\n")]) {
    expect(text.includes(TOKEN.slice(0, 14))).toBe(false);
    expect(text).toContain("***");
  }
});

test("OAuth row losses fail rollout and name the daily cleanup", async () => {
  const s = await make();
  const tables = ["oauthAccessToken", "oauthRefreshToken", "oauthConsent", "oauth1_access_tokens"];
  s.fake.schema.tables.oauth1_access_tokens = ["token", "consumer_key"];
  for (const table of tables) s.fake.rows[table] = 2;
  s.fake.afterDeploy = () => { for (const table of tables) s.fake.rows[table] = 1; };
  expect(await s.run(["run"])).toBe(1);
  for (const table of tables) {
    const line = s.out.find((entry) => entry.startsWith(`FAIL rows-decreased: ${table} (`));
    expect(line).toContain(table === "oauth1_access_tokens" ? "cleanupOAuth1Temporaries" : "cleanupAccessRequests");
    expect(line).toContain("04:17 UTC");
  }
});
