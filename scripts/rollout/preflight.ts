/**
 * Preflight: everything that must hold before a rollout may change anything,
 * and the decision whether the schema migration is needed. Reads only.
 *
 * Static checks (git, login) run first and stop at once; then the before
 * snapshot is taken (and saved when asked) and the checks that need production
 * facts run on it. Every refusal names its reason.
 */

import { join } from "node:path";
import type { Context } from "./context";
import { flagAnswer } from "./flag";
import { MARK_PATTERN, resolveLineage, type Lineage, type VersionFacts } from "./lineage";
import { buildSourceIndex, describeUnknown, findUnknownLiveData, parseAcknowledged, type UnknownLiveData } from "./live-data";
import { halfPairs, needed } from "./secrets";
import { DEFINITIONS_SQL, hasGaps, schemaGaps, type SchemaGaps } from "./schema";
import { rolloutDirectory, snapshotFileName, takeSnapshot, writeSnapshot } from "./snapshot";
import type { Snapshot } from "./types";
import { d1Select, deploymentsList, failureDetail, versionView, whoami, type VersionView } from "./wrangler";

export interface MigrationNeed {
  needed: boolean;
  forced: boolean;
  gaps: SchemaGaps;
  /** how many statements run before the first deploy */
  additions: number;
  expected: { tables: number; columns: number; indexes: number; triggers: number };
}

export interface LineageDecision {
  /** one line for plan and run output */
  line: string;
  /** the commit named in the mark of the code now serving, if any */
  markCommit: string | null;
  codeVersionId: string | null;
  /** the version id accepted with --accept-live-version, when the run depends on it */
  accepted: string | null;
}

export interface Assessment {
  /** Why the run would refuse. Empty when it may proceed. */
  reasons: string[];
  snapshot: Snapshot | null;
  snapshotPath: string | null;
  migration: MigrationNeed | null;
  lineage: LineageDecision | null;
  unknownData: UnknownLiveData | null;
  /** one line on live data this tree does not contain */
  liveDataLine: string | null;
  headline: string;
}

export const WINDOW_MARKER = "flag-window.json";
/** Exists from the first schema addition until the migration has answered 200. */
export const ADDITIONS_MARKER = "schema-additions.json";

export function closeFlagInstruction(ctx: Context): string {
  const probe = `curl -s -o /dev/null -w "%{http_code}" -X POST ${ctx.config.origin}/_internal/migrate`;
  return (
    `FLAG MAY STILL BE ON: ENABLE_MIGRATIONS may be true in production. Turn it off with: BUN_OPTIONS=--no-env-file bunx wrangler deploy --config wrangler.jsonc --env-file /dev/null (in ${ctx.cwd}, on a clean checkout with the production account and no Wrangler target overrides), ` +
    `then run '${probe}' until it prints 404 several times in a row (401 means a flag-on version is still serving).`
  );
}

/** What production's schema lacks now, as statements in the order the migration runs them. */
export async function pendingAdditions(ctx: Context): Promise<string[]> {
  const rows = await d1Select(ctx.gate, ctx.config.d1Name, DEFINITIONS_SQL);
  return ctx.additions(rows.map((row) => String(row.sql)));
}

export interface AssessOptions {
  forceMigrate: boolean;
  save: boolean;
  /** --accept-live-version: the exact id of a code version with no lineage mark that may be replaced */
  acceptLiveVersion: string | null;
  /** variables whose live value this deployment is meant to change */
  changeVars: readonly string[];
}

export async function assess(ctx: Context, options: AssessOptions): Promise<Assessment> {
  const { gate, config } = ctx;
  const reasons: string[] = [];
  const empty = (headline: string): Assessment => ({
    reasons, snapshot: null, snapshotPath: null, migration: null, lineage: null, unknownData: null, liveDataLine: null, headline,
  });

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
  else if (!/^[0-9a-f]{40}$/.test(headSha)) reasons.push("HEAD is not a 40-character commit id, so deploys could not carry the lineage mark");

  // 2. Login: authenticated, and exactly one account so wrangler never has to ask.
  const who = await whoami(gate);
  if (!who.loggedIn) reasons.push(`wrangler is not authenticated (${who.problem ?? "no login"})`);
  else if (who.accounts.length !== 1) {
    reasons.push(`the login sees ${who.accounts.length} accounts; use credentials with access to one account`);
  }
  if (reasons.length > 0) return empty("static checks failed");

  // 3. Read production and keep the before snapshot.
  let production: Awaited<ReturnType<typeof takeSnapshot>>;
  try {
    production = await takeSnapshot(ctx);
  } catch (error) {
    reasons.push(`cannot read production: ${gate.scrub((error as Error).message).slice(0, 240)}`);
    return empty("production unreadable");
  }
  const { snapshot, view } = production;
  let snapshotPath: string | null = null;
  if (options.save) {
    snapshotPath = join(rolloutDirectory(ctx.cwd), snapshotFileName("before", snapshot.commit, ctx.now()));
    writeSnapshot(snapshotPath, snapshot);
  }

  // 4. Checks on what production looks like now.
  for (const name of Object.keys(snapshot.active.plainTextVars).sort()) {
    const live = snapshot.active.plainTextVars[name]!;
    if (!(name in config.vars)) reasons.push(`live variable ${name} is not in wrangler.jsonc; a deploy would delete it`);
    else if (config.vars[name] !== live && !options.changeVars.includes(name)) reasons.push(`live variable ${name} differs from wrangler.jsonc; a deploy would change it (meant: --change-vars ${name})`);
  }
  const liveSecrets = new Set(snapshot.secrets);
  for (const name of needed(config.vars)) if (!liveSecrets.has(name)) reasons.push(`secret ${name} is missing in production and wrangler.jsonc needs it (bun run env:push)`);
  // Optional, but half a pair means someone meant to turn it on and it stays off.
  for (const problem of halfPairs((name) => liveSecrets.has(name))) reasons.push(`secret ${problem}`);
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
      reasons.push(`cannot read R2 buckets with this login (${gate.scrub(bucket.error ?? "unknown error").slice(0, 120)}); the bucket step would fail`);
      break;
    }
  }
  const flag = await flagAnswer(ctx);
  if (flag.answer === "on") {
    reasons.push("the migration flag is already on in production (POST /_internal/migrate answered 401)");
    reasons.push(closeFlagInstruction(ctx));
  } else if (flag.answer === "unknown") {
    reasons.push(`cannot tell whether the migration flag is off (POST /_internal/migrate answered ${flag.status ?? "nothing"})`);
  }

  // 5. Lineage: production must run nothing that HEAD does not contain.
  const lineageCheck = await checkLineage(ctx, view, options.acceptLiveVersion);
  reasons.push(...lineageCheck.reasons);

  // 6. Is the migration needed, and does production hold data this tree does not know?
  //    Both are computed from the code at HEAD against what production has.
  let migration: MigrationNeed | null = null;
  let unknownData: UnknownLiveData | null = null;
  let liveDataLine: string | null = null;
  try {
    const expected = await ctx.expectedSchema();
    const gaps = schemaGaps(expected, snapshot.schema);
    const missing = hasGaps(gaps);
    let additions = 0;
    if (missing) {
      // Rehearse the migration on a copy of production's schema before anything is touched.
      try {
        additions = (await pendingAdditions(ctx)).length;
      } catch (error) {
        reasons.push(`the migration does not work on a copy of production's schema: ${gate.scrub((error as Error).message).slice(0, 200)}`);
      }
    }
    migration = {
      needed: options.forceMigrate || missing,
      forced: options.forceMigrate,
      gaps,
      additions,
      expected: {
        tables: Object.keys(expected.tables).length,
        columns: Object.values(expected.tables).reduce((sum, columns) => sum + columns.length, 0),
        indexes: Object.keys(expected.indexes).length,
        triggers: Object.keys(expected.triggers).length,
      },
    };
    try {
      const acknowledged = parseAcknowledged(ctx.readAcknowledged());
      unknownData = findUnknownLiveData(expected, snapshot.schema, snapshot.rows, acknowledged, buildSourceIndex(ctx.readSourceFiles()));
      if (unknownData.tables.length + unknownData.columns.length > 0) {
        reasons.push(
          `production holds data written by code this tree does not contain: ${describeUnknown(unknownData)}. ` +
          "Review it, then list each in scripts/rollout/acknowledged-live-data.txt (name | reason | date)",
        );
      } else {
        liveDataLine = `no unknown tables or columns (${acknowledged.tables.size} tables and ${acknowledged.columns.size} columns acknowledged)`;
      }
    } catch (error) {
      reasons.push(`cannot check live data against the code: ${gate.scrub((error as Error).message).slice(0, 200)}`);
    }
  } catch (error) {
    reasons.push(`cannot compute the expected schema: ${gate.scrub((error as Error).message).slice(0, 200)}`);
  }

  const account = snapshot.account.names[0] ?? "unknown account";
  return {
    reasons,
    snapshot,
    snapshotPath,
    migration,
    lineage: lineageCheck.decision,
    unknownData,
    liveDataLine,
    headline: `clean tree, HEAD ${headSha.slice(0, 7)} = origin/main, account ${account}, active version ${snapshot.active.versionId.slice(0, 8)}`,
  };
}

/**
 * Which commit built the code now serving, and may a deploy of HEAD replace it?
 * With a mark: the commit must exist here and be an ancestor of HEAD. Without
 * one: only an exact --accept-live-version for the known code version lets
 * the run go on. A gap in the evidence refuses either way.
 */
async function checkLineage(
  ctx: Context,
  active: VersionView,
  accept: string | null,
): Promise<{ reasons: string[]; decision: LineageDecision }> {
  const activeId = active.id;
  const decide = (reasons: string[], line: string, markCommit: string | null, codeVersionId: string | null, accepted: string | null) => ({
    reasons,
    decision: { line, markCommit, codeVersionId, accepted },
  });

  let lineage: Lineage;
  try {
    const deployments = active.trigger === "secret" && !MARK_PATTERN.test(active.message ?? "") ? await deploymentsList(ctx.gate) : [];
    lineage = await resolveLineage(activeId, deployments, async (id): Promise<VersionFacts | null> => {
      const view = id === activeId ? active : await versionView(ctx.gate, id);
      return { id: view.id, number: view.number, createdAt: view.uploadedAt, author: view.author, trigger: view.trigger ?? "unknown", message: view.message };
    });
  } catch (error) {
    return decide([`cannot read lineage for active version ${activeId}: ${ctx.gate.scrub((error as Error).message).slice(0, 120)}`], "", null, null, null);
  }
  if (!lineage.code) return decide([`cannot tell which version holds the code now serving (${lineage.how})`], "", null, null, null);

  if (lineage.mark) {
    const mark = lineage.mark;
    const where = `commit ${mark.slice(0, 7)} (code version ${lineage.codeVersionId})`;
    const exists = await ctx.gate.exec(["git", "cat-file", "-e", `${mark}^{commit}`]);
    if (exists.code !== 0) {
      return decide([`production runs ${where}, which is not in this repository (${mark})`], "", mark, lineage.codeVersionId, null);
    }
    const ancestor = await ctx.gate.exec(["git", "merge-base", "--is-ancestor", mark, "HEAD"]);
    if (ancestor.code === 1) {
      return decide([`production runs ${where}, which is not in HEAD's history; deploying HEAD would drop what that commit added`], "", mark, lineage.codeVersionId, null);
    }
    if (ancestor.code !== 0) {
      return decide([`cannot tell whether commit ${mark.slice(0, 7)} is in HEAD's history: ${failureDetail(ancestor)}`], "", mark, lineage.codeVersionId, null);
    }
    const unused = accept ? " (--accept-live-version is not needed)" : "";
    return decide([], `lineage: production runs ${mark.slice(0, 7)} (code version ${lineage.codeVersionId!.slice(0, 8)}, ${lineage.how}), an ancestor of HEAD${unused}`, mark, lineage.codeVersionId, null);
  }

  const acceptable = lineage.code.id;
  const who = `code version ${acceptable}, created ${lineage.code.createdAt ?? "at an unknown time"} by ${lineage.code.author ?? "an unknown author"}`;
  const state = `production runs a version with no lineage mark, so it was deployed outside this tool and its source is unknown: ${who}`;
  if (accept === null) {
    return decide([`${state}. To replace it anyway, pass --accept-live-version ${acceptable}`], "", null, lineage.codeVersionId, null);
  }
  if (accept !== acceptable) {
    return decide([`--accept-live-version ${accept} does not match the version that would be replaced (${acceptable}). ${state}`], "", null, lineage.codeVersionId, null);
  }
  return decide([], `lineage: ACCEPTED live version ${acceptable} without a lineage mark (${who})`, null, lineage.codeVersionId, acceptable);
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
