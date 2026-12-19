/**
 * bun run rollout <command>
 *
 *   snapshot [--out file]               read-only: record production to a JSON file
 *   compare <before> <after>            read-only: fail if anything was lost
 *             [--allow-certificate-change]
 *   plan [--migrate]                    read-only: what `run` would do, or why it would refuse
 *   run [--migrate]                     deploy main, migrate when the schema needs it, prove nothing was lost
 *
 * Exit status: 0 ok, 1 refused or failed, 2 usage, 3 failed and the migration flag may still be on.
 */

import { randomBytes } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createBackend } from "./backend";
import { compareSnapshots, formatComparison } from "./compare";
import { parseRolloutConfig } from "./config";
import { DEFAULT_TIMING, Interrupted, type Context } from "./context";
import { Gate, type Backend } from "./gate";
import { plan, run } from "./run";
import { readSnapshot, rolloutDirectory, snapshotFileName, takeSnapshot, writeSnapshot } from "./snapshot";
import type { SchemaShape } from "./schema";
import type { SourceFile } from "./live-data";

export interface CliDeps {
  cwd: string;
  backend: Backend;
  out: (line: string) => void;
  now: () => Date;
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  randomToken: () => string;
  expectedSchema: () => Promise<SchemaShape>;
  readSourceFiles: () => SourceFile[];
  readAcknowledged: () => string;
  timing: typeof DEFAULT_TIMING;
  signal?: AbortSignal;
}

const USAGE = [
  "usage: bun run rollout <command>",
  "  snapshot [--out file]                          record production (read-only)",
  "  compare <before> <after> [--allow-certificate-change]   fail if anything was lost (read-only)",
  "  plan [--migrate] [--accept-live-version <id>]  what run would do (read-only)",
  "  run [--migrate] [--accept-live-version <id>]   deploy, migrate if needed, verify",
];

export async function main(argv: string[], overrides: Partial<CliDeps> = {}): Promise<number> {
  const deps = withDefaults(overrides);
  const [command, ...rest] = argv;
  const accept = flagValue(rest, "--accept-live-version");
  const words = accept === null ? rest : rest.filter((word, index) => !(word === "--accept-live-version" || rest[index - 1] === "--accept-live-version"));
  const flags = new Set(words.filter((word) => word.startsWith("--")));
  const positional = words.filter((word) => !word.startsWith("--"));
  const usage = (): number => {
    for (const line of USAGE) deps.out(line);
    return 2;
  };

  try {
    if (command === "compare") {
      if (positional.length !== 2) return usage();
      const comparison = compareSnapshots(readSnapshot(positional[0]!), readSnapshot(positional[1]!), {
        allowCertificateChange: flags.has("--allow-certificate-change"),
      });
      for (const line of formatComparison(comparison)) deps.out(line);
      return comparison.failures.length === 0 ? 0 : 1;
    }

    if (command !== "snapshot" && command !== "plan" && command !== "run") return usage();
    if (rest.includes("--accept-live-version") && (accept === null || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(accept) || command === "snapshot")) {
      deps.out("error: --accept-live-version takes the full version id (plan and run only)");
      return 2;
    }
    const config = parseRolloutConfig(readFileSync(join(deps.cwd, "wrangler.jsonc"), "utf8"));
    const gate = new Gate(deps.backend, { d1Name: config.d1Name, origin: config.origin }, command === "run" ? "read-write" : "read-only");
    const ctx: Context = {
      gate,
      config,
      cwd: deps.cwd,
      now: deps.now,
      sleep: deps.sleep,
      randomToken: deps.randomToken,
      expectedSchema: deps.expectedSchema,
      readSourceFiles: deps.readSourceFiles,
      readAcknowledged: deps.readAcknowledged,
      out: (line) => deps.out(gate.scrub(line)),
      timing: deps.timing,
      ...(deps.signal ? { signal: deps.signal } : {}),
    };

    if (command === "snapshot") {
      const out = flagValue(rest, "--out");
      const started = deps.now().getTime();
      const snapshot = await takeSnapshot(ctx);
      const path = out ? resolve(deps.cwd, out) : join(rolloutDirectory(deps.cwd), snapshotFileName("snapshot", snapshot.commit, deps.now()));
      writeSnapshot(path, snapshot);
      const rows = Object.values(snapshot.rows).reduce((total, count) => total + count, 0);
      ctx.out(`snapshot: ${path} (${Object.keys(snapshot.schema.tables).length} tables, ${rows} rows, ${snapshot.secrets.length} secrets, ${snapshot.rollbackTargets.length} rollback targets, version ${snapshot.active.versionId.slice(0, 8)}, ${Math.round((deps.now().getTime() - started) / 1000)}s)`);
      for (const probe of snapshot.probes) if (probe.status !== 200) ctx.out(`warning: GET ${probe.path} -> ${probe.status ?? probe.error}`);
      for (const bucket of snapshot.buckets) if (bucket.exists !== true) ctx.out(`warning: bucket ${bucket.name} ${bucket.exists === null ? `unknown (${bucket.error})` : "does not exist"}`);
      return 0;
    }
    const options = { forceMigrate: flags.has("--migrate"), acceptLiveVersion: accept };
    return command === "plan" ? await plan(ctx, options) : await run(ctx, options);
  } catch (error) {
    deps.out(`error: ${error instanceof Error ? error.message : String(error)}`.slice(0, 400));
    return 1;
  }
}

function readSourceFiles(directory: string): SourceFile[] {
  const files: SourceFile[] = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) files.push(...readSourceFiles(path));
    else if (path.endsWith(".ts")) files.push({ path, text: readFileSync(path, "utf8") });
  }
  return files;
}

function flagValue(words: string[], name: string): string | null {
  const index = words.indexOf(name);
  return index >= 0 && index + 1 < words.length ? words[index + 1]! : null;
}

function withDefaults(overrides: Partial<CliDeps>): CliDeps {
  const cwd = overrides.cwd ?? resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
  return {
    cwd,
    backend: overrides.backend ?? createBackend({ cwd }),
    out: overrides.out ?? ((line) => console.log(line)),
    now: overrides.now ?? (() => new Date()),
    sleep: overrides.sleep ?? realSleep,
    randomToken: overrides.randomToken ?? (() => randomBytes(32).toString("base64url")),
    expectedSchema: overrides.expectedSchema ?? (async () => (await import("./expected-schema")).computeExpectedSchema()),
    readSourceFiles: overrides.readSourceFiles ?? (() => readSourceFiles(join(cwd, "src"))),
    readAcknowledged: overrides.readAcknowledged ?? (() => readFileSync(join(cwd, "scripts", "rollout", "acknowledged-live-data.txt"), "utf8")),
    timing: overrides.timing ?? DEFAULT_TIMING,
    ...(overrides.signal ? { signal: overrides.signal } : {}),
  };
}

function realSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolveSleep, reject) => {
    if (signal?.aborted) return reject(new Interrupted());
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolveSleep();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new Interrupted());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

if (import.meta.main) {
  const controller = new AbortController();
  for (const name of ["SIGINT", "SIGTERM", "SIGHUP"] as const) {
    process.on(name, () => {
      if (controller.signal.aborted) {
        console.log(`${name} again: ignored. If the migration flag is on it is being closed first; wait for the last line.`);
        return;
      }
      console.log(`${name} received: stopping after the current step; the migration flag will be closed first if it may be on.`);
      controller.abort();
    });
  }
  process.exitCode = await main(process.argv.slice(2), { signal: controller.signal });
}
