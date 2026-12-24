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
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createBackend } from "./backend";
import { compareSnapshots, formatComparison } from "./compare";
import { parseRolloutConfig } from "./config";
import { DEFAULT_TIMING, Interrupted, type Context } from "./context";
import { Gate, WRANGLER_CONFIG, type Backend } from "./gate";
import { ADDITIONS_MARKER, closeFlagInstruction, WINDOW_MARKER } from "./preflight";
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
  additions: (definitions: readonly string[]) => Promise<string[]>;
  readSourceFiles: () => SourceFile[];
  readAcknowledged: () => string;
  timing: typeof DEFAULT_TIMING;
  signal?: AbortSignal;
}

const USAGE = [
  "usage: bun run rollout <command>",
  "  snapshot [--out file]                          record production (read-only)",
  "  compare <before> <after> [--allow-certificate-change]   fail if anything was lost (read-only)",
  "  plan [--migrate] [--accept-live-version <id>] [--change-vars A,B]  what run would do (read-only)",
  "  run [--migrate] [--accept-live-version <id>] [--change-vars A,B]   deploy, migrate if needed, verify",
];

export async function main(argv: string[], overrides: Partial<CliDeps> = {}): Promise<number> {
  const deps = withDefaults(overrides);
  const [command, ...rest] = argv;
  const usage = (): number => {
    for (const line of USAGE) deps.out(line);
    return 2;
  };
  if (command !== "compare" && command !== "snapshot" && command !== "plan" && command !== "run") return usage();
  const args = parseArguments(command, rest);
  if (!args) return usage();
  const accept = args.values.get("--accept-live-version") ?? null;
  if (accept !== null && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(accept)) return usage();
  const changeVars = args.values.get("--change-vars")?.split(",") ?? [];
  if (changeVars.some((name) => !/^[A-Z][A-Z0-9_]*$/.test(name))) return usage();
  let gate: Gate | undefined;
  let ctx: Context | undefined;
  const markerPath = join(rolloutDirectory(deps.cwd), WINDOW_MARKER);

  try {
    if (command === "compare") {
      const comparison = compareSnapshots(readSnapshot(args.positional[0]!), readSnapshot(args.positional[1]!), {
        allowCertificateChange: args.values.has("--allow-certificate-change"),
      });
      for (const line of formatComparison(comparison)) deps.out(line);
      return comparison.failures.length === 0 ? 0 : 1;
    }

    const config = parseRolloutConfig(readFileSync(join(deps.cwd, WRANGLER_CONFIG), "utf8"));
    const commandGate = new Gate(deps.backend, { d1Name: config.d1Name, origin: config.origin }, command === "run" ? "read-write" : "read-only");
    gate = commandGate;
    for (const name of ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY", "CF_API_KEY", "CLOUDFLARE_API_USER_SERVICE_KEY", "CLOUDFLARE_ACCESS_CLIENT_SECRET", "WRANGLER_CF_AUTHORIZATION_TOKEN"]) {
      commandGate.protect(process.env[name] ?? "");
    }
    ctx = {
      gate: commandGate,
      config,
      cwd: deps.cwd,
      now: deps.now,
      sleep: deps.sleep,
      randomToken: deps.randomToken,
      expectedSchema: deps.expectedSchema,
      additions: deps.additions,
      readSourceFiles: deps.readSourceFiles,
      readAcknowledged: deps.readAcknowledged,
      out: (line) => deps.out(commandGate.scrub(line)),
      timing: deps.timing,
      ...(deps.signal ? { signal: deps.signal } : {}),
    };
    const hasWindowMarker = existsSync(markerPath);
    if (hasWindowMarker) {
      ctx.out(`warning: ${markerPath} is left over from an interrupted run`);
      ctx.out(closeFlagInstruction(ctx));
    }

    if (command === "snapshot") {
      const out = args.values.get("--out");
      const started = deps.now().getTime();
      const { snapshot } = await takeSnapshot(ctx);
      const path = out ? resolve(deps.cwd, out) : join(rolloutDirectory(deps.cwd), snapshotFileName("snapshot", snapshot.commit, deps.now()));
      writeSnapshot(path, snapshot);
      const rows = Object.values(snapshot.rows).reduce((total, count) => total + count, 0);
      ctx.out(`snapshot: ${path} (${Object.keys(snapshot.schema.tables).length} tables, ${rows} rows, ${snapshot.secrets.length} secrets, ${snapshot.rollbackTargets.length} rollback targets, version ${snapshot.active.versionId.slice(0, 8)}, ${Math.round((deps.now().getTime() - started) / 1000)}s)`);
      for (const probe of snapshot.probes) if (probe.status !== 200) ctx.out(`warning: GET ${probe.path} -> ${probe.status ?? probe.error}`);
      for (const bucket of snapshot.buckets) if (bucket.exists !== true) ctx.out(`warning: bucket ${bucket.name} ${bucket.exists === null ? `unknown (${bucket.error})` : "does not exist"}`);
      return 0;
    }
    // The schema may be complete already while the data part of that migration never ran.
    const unfinished = existsSync(join(rolloutDirectory(deps.cwd), ADDITIONS_MARKER));
    if (unfinished) ctx.out("an earlier run added to the schema and stopped before the migration finished; it runs again");
    const options = { forceMigrate: args.values.has("--migrate") || unfinished, acceptLiveVersion: accept, changeVars };
    return command === "plan" ? await plan(ctx, options) : await run(ctx, options, hasWindowMarker);
  } catch (error) {
    const detail = `error: ${error instanceof Error ? error.message : String(error)}`;
    deps.out((gate?.scrub(detail) ?? detail).slice(0, 400));
    if (command === "run" && ctx && existsSync(markerPath)) {
      ctx.out("RESULT: FAILED, flag closure unverified");
      ctx.out(closeFlagInstruction(ctx));
      return 3;
    }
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

function parseArguments(command: "compare" | "snapshot" | "plan" | "run", words: string[]) {
  const allowed = command === "compare" ? ["--allow-certificate-change"]
    : command === "snapshot" ? ["--out"] : ["--migrate", "--accept-live-version", "--change-vars"];
  const positional: string[] = [];
  const values = new Map<string, string>();
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index]!;
    if (!word) return null;
    if (!word.startsWith("-")) {
      positional.push(word);
      continue;
    }
    if (!allowed.includes(word) || values.has(word)) return null;
    if (word === "--out" || word === "--accept-live-version" || word === "--change-vars") {
      const value = words[++index];
      if (!value || value.startsWith("-")) return null;
      values.set(word, value);
    } else {
      values.set(word, "");
    }
  }
  return positional.length === (command === "compare" ? 2 : 0) ? { positional, values } : null;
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
    additions: overrides.additions ?? (async (definitions) => (await import("./additions")).computeAdditions(definitions)),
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
