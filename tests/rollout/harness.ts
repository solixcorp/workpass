import { copyFileSync, mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_TIMING, Interrupted, type Timing } from "../../scripts/rollout/context";
import { main } from "../../scripts/rollout/cli";
import { computeExpectedSchema } from "../../scripts/rollout/expected-schema";
import type { SchemaShape } from "../../scripts/rollout/schema";
import { FakeProduction } from "./fake-production";

export const TOKEN = "T0KEN-7f3a9c1e5b2d4a6c8e0f1a2b3c4d5e6f7a8b9c0d";

let expectedPromise: Promise<SchemaShape> | null = null;
/** The schema the real migration code produces, computed once per test file. */
export function expectedSchema(): Promise<SchemaShape> {
  expectedPromise ??= computeExpectedSchema();
  return expectedPromise;
}

export interface Missing {
  table?: string;
  column?: [table: string, column: string];
  index?: string;
}

export interface Setup {
  cwd: string;
  fake: FakeProduction;
  expected: SchemaShape;
  out: string[];
  controller: AbortController;
  clock: { time: number };
  sleeps: number[];
  run: (argv: string[], extra?: { timing?: Partial<Timing> }) => Promise<number>;
}

/** A production whose schema is the expected one, minus what `missing` removes, plus a table the migration does not create. */
export async function setup(options: { missing?: Missing[]; lag?: number } = {}): Promise<Setup> {
  const expected = await expectedSchema();
  const cwd = mkdtempSync(join(tmpdir(), "rollout-test-"));
  copyFileSync("wrangler.jsonc", join(cwd, "wrangler.jsonc"));
  const live = structuredClone(expected);
  live.tables.oauth1_consumers = ["consumer_key", "name"];
  live.indexes.oauth1_nonce_expiry_idx = "oauth1_consumers";
  for (const missing of options.missing ?? []) {
    if (missing.table) delete live.tables[missing.table];
    if (missing.column) live.tables[missing.column[0]] = live.tables[missing.column[0]]!.filter((column) => column !== missing.column![1]);
    if (missing.index) delete live.indexes[missing.index];
  }
  const fake = new FakeProduction({ cwd, schema: live, migrated: expected, lag: options.lag ?? 0 });
  const out: string[] = [];
  const clock = { time: Date.parse("2026-12-19T05:00:00Z") };
  const sleeps: number[] = [];
  const controller = new AbortController();
  const run = (argv: string[], extra: { timing?: Partial<Timing> } = {}): Promise<number> =>
    main(argv, {
      cwd,
      backend: fake,
      out: (line) => out.push(line),
      now: () => new Date(clock.time),
      sleep: async (ms, signal) => {
        sleeps.push(ms);
        clock.time += ms;
        if (signal?.aborted) throw new Interrupted();
      },
      randomToken: () => TOKEN,
      expectedSchema: async () => expected,
      timing: { ...DEFAULT_TIMING, ...extra.timing },
      signal: controller.signal,
    });
  return { cwd, fake, expected, out, controller, clock, sleeps, run };
}

export function rolloutFiles(cwd: string): string[] {
  try {
    return readdirSync(join(cwd, ".rollout")).sort();
  } catch {
    return [];
  }
}

/** Every byte the tool left on disk under .rollout, as text. */
export function rolloutText(cwd: string): string {
  return rolloutFiles(cwd).map((name) => readFileSync(join(cwd, ".rollout", name), "utf8")).join("\n");
}

export function modeOf(path: string): number {
  return statSync(path).mode & 0o777;
}
