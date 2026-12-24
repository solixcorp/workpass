import { copyFileSync, mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import type { SourceFile } from "../../scripts/rollout/live-data";
import { parseAcknowledged } from "../../scripts/rollout/live-data";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DEFAULT_TIMING, Interrupted, type Timing } from "../../scripts/rollout/context";
import { main } from "../../scripts/rollout/cli";
import { computeExpectedSchema } from "../../scripts/rollout/expected-schema";
import { schemaGaps, type SchemaShape } from "../../scripts/rollout/schema";
import { FakeProduction } from "./fake-production";

export const TOKEN = "T0KEN-7f3a9c1e5b2d4a6c8e0f1a2b3c4d5e6f7a8b9c0d";

let expectedPromise: Promise<SchemaShape> | null = null;
/** The schema the real migration code produces, computed once per test file. */
export function expectedSchema(): Promise<SchemaShape> {
  expectedPromise ??= computeExpectedSchema();
  return expectedPromise;
}

let sourceFiles: SourceFile[] | null = null;
/** The repository's own src/, which the tool reads to tell tables made by this code from the rest. */
export function repoSourceFiles(): SourceFile[] {
  if (!sourceFiles) {
    sourceFiles = [];
    const walk = (directory: string): void => {
      for (const entry of readdirSync(directory)) {
        const path = join(directory, entry);
        if (statSync(path).isDirectory()) walk(path);
        else if (path.endsWith(".ts")) sourceFiles!.push({ path, text: readFileSync(path, "utf8") });
      }
    };
    walk("src");
  }
  return sourceFiles;
}

export const ACKNOWLEDGED_TEXT = readFileSync("scripts/rollout/acknowledged-live-data.txt", "utf8");

export interface Missing {
  table?: string;
  column?: [table: string, column: string];
  index?: string;
  trigger?: string;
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

/** The fake keeps names only, so its additions are made from names; upgrade.test.ts makes the real ones. */
function fakeAdditions(expected: SchemaShape, live: SchemaShape): string[] {
  const gaps = schemaGaps(expected, live);
  return [
    ...gaps.tables.map((name) => `CREATE TABLE "${name}" (${expected.tables[name]!.map((column) => `"${column}"`).join(", ")})`),
    ...gaps.columns.map((key) => `ALTER TABLE "${key.split(".")[0]}" ADD COLUMN "${key.split(".")[1]}" TEXT`),
    ...gaps.indexes.map((name) => `CREATE INDEX "${name}" ON "${expected.indexes[name]}" ("id")`),
    ...gaps.triggers.map((name) => `CREATE TRIGGER "${name}" AFTER INSERT ON "${expected.triggers[name]}" BEGIN SELECT 1; END`),
  ];
}

/** A production whose schema is the expected one, minus what `missing` removes, plus a table the migration does not create. */
export async function setup(options: { missing?: Missing[]; lag?: number; acknowledged?: string } = {}): Promise<Setup> {
  const expected = await expectedSchema();
  const cwd = mkdtempSync(join(tmpdir(), "rollout-test-"));
  copyFileSync("wrangler.jsonc", join(cwd, "wrangler.jsonc"));
  const live = structuredClone(expected);
  live.tables.oauth1_consumers = ["consumer_key", "consumer_name", "sealed_secret", "disabled", "created_at"];
  live.indexes.oauth1_nonce_expiry_idx = "oauth1_consumers";
  // What production holds today and the acknowledged list names: tables and columns that no code in this tree creates.
  const acknowledged = parseAcknowledged(ACKNOWLEDGED_TEXT);
  for (const table of acknowledged.tables.keys()) live.tables[table] = ["id", "data"];
  for (const key of acknowledged.columns.keys()) {
    const [table, column] = key.split(".") as [string, string];
    live.tables[table] = [...(live.tables[table] ?? []), column];
  }
  for (const missing of options.missing ?? []) {
    if (missing.table) delete live.tables[missing.table];
    if (missing.column) live.tables[missing.column[0]] = live.tables[missing.column[0]]!.filter((column) => column !== missing.column![1]);
    if (missing.index) delete live.indexes[missing.index];
    if (missing.trigger) delete live.triggers[missing.trigger];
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
      additions: async ([live]) => fakeAdditions(expected, JSON.parse(live!) as SchemaShape),
      readSourceFiles: repoSourceFiles,
      readAcknowledged: () => options.acknowledged ?? ACKNOWLEDGED_TEXT,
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
