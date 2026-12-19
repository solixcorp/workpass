/**
 * Preflight: everything that must hold before a rollout may change anything,
 * and the decision whether the schema migration is needed. Reads only.
 *
 * Static checks (git, login) run first and stop at once; then the before
 * snapshot is taken (and saved when asked) and the checks that need production
 * facts run on it. Every refusal names its reason.
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Context } from "./context";
import { flagAnswer } from "./flag";
import { hasGaps, schemaGaps, type SchemaGaps } from "./schema";
import { rolloutDirectory, snapshotFileName, takeSnapshot, writeSnapshot } from "./snapshot";
import type { Snapshot } from "./types";
import { failureDetail, whoami } from "./wrangler";

export interface MigrationNeed {
  needed: boolean;
  forced: boolean;
  gaps: SchemaGaps;
  expected: { tables: number; columns: number; indexes: number; triggers: number };
}

export interface Assessment {
  /** Why the run would refuse. Empty when it may proceed. */
  reasons: string[];
  snapshot: Snapshot | null;
  snapshotPath: string | null;
  migration: MigrationNeed | null;
  headline: string;
}

export const WINDOW_MARKER = "flag-window.json";

export function closeFlagInstruction(ctx: Context): string {
  const probe = `curl -s -o /dev/null -w "%{http_code}" -X POST ${ctx.config.origin}/_internal/migrate`;
  return (
    `FLAG MAY STILL BE ON: ENABLE_MIGRATIONS may be true in production. Turn it off with: bunx wrangler deploy (in ${ctx.cwd}, on a clean checkout; wrangler.jsonc has it "false"), ` +
    `then run '${probe}' until it prints 404 several times in a row (401 means a flag-on version is still serving).`
  );
}

export async function assess(ctx: Context, options: { forceMigrate: boolean; save: boolean }): Promise<Assessment> {
  const { gate, config } = ctx;
  const reasons: string[] = [];
  const empty = (headline: string): Assessment => ({ reasons, snapshot: null, snapshotPath: null, migration: null, headline });

  // 1. Git: a clean tree at origin/main.
  const status = await gate.exec(["git", "status", "--porcelain"]);
  if (status.code !== 0) reasons.push(`cannot read the git status: ${failureDetail(status)}`);
  else if (status.stdout.trim() !== "") reasons.push(`the working tree is not clean (${status.stdout.trim().split("\n").length} path(s) changed or untracked)`);
  const fetch = await gate.exec(["git", "fetch", "origin", "main"]);
  const head = await gate.exec(["git", "rev-parse", "HEAD"]);
  const remote = await gate.exec(["git", "rev-parse", "origin/main"]);
  const headSha = head.stdout.trim();
  if (fetch.code !== 0) reasons.push(`git fetch origin main failed: ${failureDetail(fetch)}`);
  else if (head.code !== 0 || remote.code !== 0) reasons.push("cannot resolve HEAD or origin/main");
  else if (headSha !== remote.stdout.trim()) reasons.push(`HEAD ${headSha.slice(0, 7)} is not origin/main ${remote.stdout.trim().slice(0, 7)}`);

  // 2. Login: authenticated, and exactly one account so wrangler never has to ask.
  const who = await whoami(gate);
  if (!who.loggedIn) reasons.push(`wrangler is not authenticated (${who.problem ?? "no login"})`);
  else if (who.accounts.length !== 1) {
    reasons.push(`the login sees ${who.accounts.length} accounts; wrangler would have to ask which one (set CLOUDFLARE_ACCOUNT_ID)`);
  }
  if (reasons.length > 0) return empty("static checks failed");

  // 3. Read production and keep the before snapshot.
  let snapshot: Snapshot;
  try {
    snapshot = await takeSnapshot(ctx);
  } catch (error) {
    reasons.push(`cannot read production: ${(error as Error).message.slice(0, 240)}`);
    return empty("production unreadable");
  }
  let snapshotPath: string | null = null;
  if (options.save) {
    snapshotPath = join(rolloutDirectory(ctx.cwd), snapshotFileName("before", snapshot.commit, ctx.now()));
    writeSnapshot(snapshotPath, snapshot);
  }

  // 4. Checks on what production looks like now.
  for (const name of Object.keys(snapshot.active.plainTextVars).sort()) {
    const live = snapshot.active.plainTextVars[name]!;
    if (!(name in config.vars)) reasons.push(`live variable ${name} is not in wrangler.jsonc; a deploy would delete it`);
    else if (config.vars[name] !== live) reasons.push(`live variable ${name} differs from wrangler.jsonc; a deploy would change it`);
  }
  if (snapshot.active.versions.length !== 1 || snapshot.active.versions[0]!.percentage !== 100) {
    reasons.push("the active deployment is split between versions (gradual rollout in progress)");
  }
  for (const probe of snapshot.probes) {
    if (probe.status !== 200) reasons.push(`production already fails GET ${probe.path} (${probe.status ?? probe.error ?? "no answer"})`);
  }
  if (config.d1Id && snapshot.d1.id !== config.d1Id) {
    reasons.push(`the database id in wrangler.jsonc (${config.d1Id.slice(0, 8)}...) is not the one wrangler found (${snapshot.d1.id.slice(0, 8)}...)`);
  }
  for (const bucket of snapshot.buckets) {
    if (bucket.exists === null) {
      reasons.push(`cannot read R2 buckets with this login (${(bucket.error ?? "unknown error").slice(0, 120)}); the bucket step would fail`);
      break;
    }
  }
  const flag = await flagAnswer(ctx);
  const markerPath = join(rolloutDirectory(ctx.cwd), WINDOW_MARKER);
  if (flag.answer === "on") {
    reasons.push("the migration flag is already on in production (POST /_internal/migrate answered 401)");
    reasons.push(closeFlagInstruction(ctx));
  } else if (flag.answer === "unknown") {
    reasons.push(`cannot tell whether the migration flag is off (POST /_internal/migrate answered ${flag.status ?? "nothing"})`);
  } else if (existsSync(markerPath)) {
    ctx.out(`note: ${markerPath} is left over from an interrupted run, and the flag is off now; it will be cleared`);
  }

  // 5. Is the migration needed? Computed from the code at HEAD against what production has.
  let migration: MigrationNeed | null = null;
  try {
    const expected = await ctx.expectedSchema();
    const gaps = schemaGaps(expected, snapshot.schema);
    migration = {
      needed: options.forceMigrate || hasGaps(gaps),
      forced: options.forceMigrate,
      gaps,
      expected: {
        tables: Object.keys(expected.tables).length,
        columns: Object.values(expected.tables).reduce((sum, columns) => sum + columns.length, 0),
        indexes: Object.keys(expected.indexes).length,
        triggers: Object.keys(expected.triggers).length,
      },
    };
  } catch (error) {
    reasons.push(`cannot compute the expected schema: ${(error as Error).message.slice(0, 200)}`);
  }

  const account = snapshot.account.names[0] ?? "unknown account";
  return {
    reasons,
    snapshot,
    snapshotPath,
    migration,
    headline: `clean tree, HEAD ${headSha.slice(0, 7)} = origin/main, account ${account}, active version ${snapshot.active.versionId.slice(0, 8)}`,
  };
}

export function describeGaps(gaps: SchemaGaps, limit = 8): string {
  const parts: string[] = [];
  const add = (label: string, items: string[]): void => {
    if (items.length === 0) return;
    parts.push(`${items.length} ${label}${items.length === 1 ? "" : "s"} (${items.slice(0, limit).join(", ")}${items.length > limit ? ", ..." : ""})`);
  };
  add("table", gaps.tables);
  add("column", gaps.columns);
  add("index", gaps.indexes);
  add("trigger", gaps.triggers);
  return parts.join(", ");
}
