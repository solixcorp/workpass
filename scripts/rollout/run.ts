/**
 * `plan` and `run`.
 *
 * Order of a run: preflight and the before snapshot (reads); the web build and
 * the bucket step; when a migration is needed, a fresh MIGRATION_TOKEN and a
 * flag-on deploy, observed with tokenless requests, then the one authorized
 * migrate call; the flag-off deploy, observed the same way; the after snapshot
 * and the comparison. Once the flag may be on, the run always ends by
 * deploying with it off and observing that, whatever failed in between.
 */

import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { compareSnapshots, formatComparison, type Comparison } from "./compare";
import { Interrupted, throwIfInterrupted, type Context } from "./context";
import { sendMigration, waitForFlag } from "./flag";
import { rolloutMessage } from "./lineage";
import { assess, closeFlagInstruction, describeGaps, WINDOW_MARKER, type Assessment } from "./preflight";
import { hasGaps, schemaGaps } from "./schema";
import { rolloutDirectory, snapshotFileName, takeSnapshot, writeSnapshot } from "./snapshot";
import type { Snapshot } from "./types";
import { failureDetail } from "./wrangler";

export interface RunOptions {
  /** Run the migrate cycle even when nothing is missing. */
  forceMigrate: boolean;
  /** --accept-live-version: the exact id of a code version without a lineage mark that this run may replace. */
  acceptLiveVersion: string | null;
}

export class StepFailed extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StepFailed";
  }
}

const BUCKET_STEP = ["bun", "run", "scripts/ensure-audit-backup-bucket.ts"];
const WEB_BUILD = ["bun", "run", "web:build"];

export async function plan(ctx: Context, options: RunOptions): Promise<number> {
  const assessment = await assess(ctx, { forceMigrate: options.forceMigrate, save: false, acceptLiveVersion: options.acceptLiveVersion });
  if (assessment.reasons.length > 0) {
    for (const reason of assessment.reasons) ctx.out(`plan: WOULD REFUSE: ${reason}`);
    return 1;
  }
  const migration = assessment.migration!;
  const snapshot = assessment.snapshot!;
  ctx.out(`plan: preflight ok (${assessment.headline})`);
  ctx.out(`plan: ${assessment.lineage!.line}`);
  ctx.out(`plan: live data: ${assessment.liveDataLine}`);
  ctx.out(`plan: migration ${migrationSentence(migration, assessment)}`);
  const creating = snapshot.buckets.filter((bucket) => bucket.exists === false).map((bucket) => bucket.name);
  const steps = [
    "snapshot before -> .rollout/before-<time>-<commit>.json",
    "bun run web:build",
    `bun run scripts/ensure-audit-backup-bucket.ts (${snapshot.buckets.length} bucket(s); ${creating.length > 0 ? `creates ${creating.join(", ")}` : "none to create"})`,
    ...(migration.needed
      ? [
        "wrangler secret put MIGRATION_TOKEN (fresh random token, through stdin)",
        "wrangler deploy --var ENABLE_MIGRATIONS:true",
        `observe the flag on: tokenless POST /_internal/migrate answers 401 ${ctx.timing.flagConsecutive} times in a row`,
        "POST /_internal/migrate with the token, once (retried only on 404)",
      ]
      : []),
    "wrangler deploy (flag off, as wrangler.jsonc has it; every deploy carries the mark rollout commit=<HEAD> flag=on|off)",
    `observe the flag off: tokenless POST answers 404 ${ctx.timing.flagConsecutive} times in a row, then wait ${Math.round(ctx.timing.settleMs / 1000)}s`,
    "snapshot after, compare with before, write the summary and a git note on HEAD",
  ];
  steps.forEach((step, index) => ctx.out(`plan: ${index + 1}. ${step}`));
  return 0;
}

function migrationSentence(migration: NonNullable<Assessment["migration"]>, assessment: Assessment): string {
  if (migration.needed) {
    const missing = hasGaps(migration.gaps) ? describeGaps(migration.gaps) : "nothing is missing";
    return `NEEDED${migration.forced ? " (forced by --migrate)" : ""}: production lacks ${missing}`;
  }
  const live = assessment.snapshot!.schema;
  return `not needed: production has all ${migration.expected.tables} tables, ${migration.expected.columns} columns, ${migration.expected.indexes} indexes and ${migration.expected.triggers} triggers the code creates (it has ${Object.keys(live.tables).length} tables in all)`;
}

interface RunState {
  flagMayBeOn: boolean;
  offDeployed: boolean;
  anyDeploy: boolean;
  migrationStatus: "skipped" | "ran" | "failed";
}

export async function run(ctx: Context, options: RunOptions): Promise<number> {
  const startedAt = ctx.now();
  mkdirSync(rolloutDirectory(ctx.cwd), { recursive: true, mode: 0o700 });
  const assessment = await assess(ctx, { forceMigrate: options.forceMigrate, save: true, acceptLiveVersion: options.acceptLiveVersion });
  if (assessment.reasons.length > 0) {
    for (const reason of assessment.reasons) ctx.out(`refused: ${reason}`);
    ctx.out("run: nothing was changed");
    return 1;
  }
  const before = assessment.snapshot!;
  const migration = assessment.migration!;
  ctx.out(`preflight: ok (${assessment.headline})`);
  ctx.out(assessment.lineage!.line);
  ctx.out(`live data: ${assessment.liveDataLine}`);
  ctx.out(`snapshot before: ${relative(ctx.cwd, assessment.snapshotPath!)} (${Object.keys(before.schema.tables).length} tables, ${sum(before.rows)} rows, ${before.secrets.length} secrets, ${before.rollbackTargets.length} rollback targets)`);
  ctx.out(`D1 restore point (Time Travel bookmark): ${before.d1.bookmark}`);
  ctx.out(`migration: ${migrationSentence(migration, assessment)}`);

  const state: RunState = { flagMayBeOn: false, offDeployed: false, anyDeploy: false, migrationStatus: "skipped" };
  const commit7 = before.commit.slice(0, 7);
  const accepted = assessment.lineage!.accepted;
  let failure: Error | null = null;

  try {
    throwIfInterrupted(ctx.signal);
    await command(ctx, WEB_BUILD, "web build");
    ctx.out("web build: ok");
    throwIfInterrupted(ctx.signal);
    await command(ctx, BUCKET_STEP, "bucket step");
    ctx.out(`bucket step: ok (${before.buckets.map((bucket) => bucket.name).join(", ") || "no buckets"})`);

    if (migration.needed) {
      const token = ctx.randomToken();
      ctx.gate.protect(token);
      throwIfInterrupted(ctx.signal);
      await command(ctx, ["bunx", "wrangler", "secret", "put", "MIGRATION_TOKEN"], "secret put", token);
      ctx.out("secret put MIGRATION_TOKEN: ok (a new random token, kept in memory only)");

      // From here on the flag may be on, even if the deploy command fails half way.
      writeFileSync(
        join(rolloutDirectory(ctx.cwd), WINDOW_MARKER),
        `${JSON.stringify({ since: ctx.now().toISOString(), commit: before.commit, note: "ENABLE_MIGRATIONS may be on" })}\n`,
        { mode: 0o600 },
      );
      state.flagMayBeOn = true;
      await deploy(ctx, true, before.commit, state);
      ctx.out("deploy flag on: ok");
      const onPolls = await waitForFlag(ctx, "on", ctx.signal);
      ctx.out(`flag on observed: 401 x${ctx.timing.flagConsecutive} (${onPolls} polls, no token sent)`);

      throwIfInterrupted(ctx.signal);
      state.migrationStatus = "failed";
      const sent = await sendMigration(ctx, token, ctx.signal);
      state.migrationStatus = "ran";
      ctx.out(`migrate: 200 (attempt ${sent.attempts})`);
    }

    throwIfInterrupted(ctx.signal);
    await deploy(ctx, false, before.commit, state);
    state.offDeployed = true;
    ctx.out("deploy flag off: ok");
    const offPolls = await waitForFlag(ctx, "off", ctx.signal);
    state.flagMayBeOn = false;
    clearMarker(ctx);
    ctx.out(`flag off observed: 404 x${ctx.timing.flagConsecutive} (${offPolls} polls, no token sent)`);
  } catch (error) {
    failure = error as Error;
    ctx.out(`FAILED: ${describeError(failure)}`);
  }

  // Whatever happened: if the flag may be on, close it. Signals are ignored from here on.
  if (state.flagMayBeOn) {
    ctx.out("closing the migration window: deploy with the flag off, then observe it");
    try {
      if (!state.offDeployed) {
        await deploy(ctx, false, before.commit, state);
        state.offDeployed = true;
      }
      await waitForFlag(ctx, "off");
      state.flagMayBeOn = false;
      clearMarker(ctx);
      ctx.out(`flag off observed: 404 x${ctx.timing.flagConsecutive}`);
    } catch (error) {
      ctx.out(`could not close the migration window: ${describeError(error as Error)}`);
    }
  }

  let after: Snapshot | null = null;
  let comparison: Comparison | null = null;
  let verifyProblem: string | null = null;
  if (!state.flagMayBeOn && state.anyDeploy && !(failure instanceof Interrupted)) {
    try {
      if (failure === null) await ctx.sleep(ctx.timing.settleMs, ctx.signal);
      after = await takeSnapshot(ctx);
      const afterPath = join(rolloutDirectory(ctx.cwd), snapshotFileName("after", after.commit, ctx.now()));
      writeSnapshot(afterPath, after);
      comparison = compareSnapshots(before, after);
      const problems: string[] = [];
      if (after.active.versionId === before.active.versionId) problems.push("the active version did not change");
      const gaps = schemaGaps(await ctx.expectedSchema(), after.schema);
      if (hasGaps(gaps)) problems.push(`production still lacks ${describeGaps(gaps)}`);
      if (after.active.plainTextVars.ENABLE_MIGRATIONS !== "false") problems.push("ENABLE_MIGRATIONS is not \"false\" in the active version");
      verifyProblem = problems.length > 0 ? problems.join("; ") : null;
      ctx.out(`snapshot after: ${relative(ctx.cwd, afterPath)} (version ${after.active.versionId.slice(0, 8)})`);
      for (const line of formatComparison(comparison)) ctx.out(line);
      if (verifyProblem) ctx.out(`FAILED: ${verifyProblem}`);
    } catch (error) {
      verifyProblem = `the after snapshot could not be taken or compared: ${describeError(error as Error)}`;
      ctx.out(`FAILED: ${verifyProblem}`);
    }
  }

  const ok = failure === null && verifyProblem === null && comparison !== null && comparison.failures.length === 0 && !state.flagMayBeOn;
  const lines = summaryLines({ ctx, before, after, state, migration, comparison, ok, failure, verifyProblem, startedAt, accepted, markCommit: assessment.lineage!.markCommit }).map((line) => ctx.gate.scrub(line));
  writeSummary(ctx, lines, before.commit);
  await appendNote(ctx, lines);

  if (!ok && state.anyDeploy) {
    ctx.out(`rollback (not run): bunx wrangler rollback ${before.active.versionId} --message "rollback after rollout ${commit7}" --yes`);
  }
  ctx.out(ok
    ? `RESULT: ok, version ${before.active.versionId.slice(0, 8)} -> ${after!.active.versionId.slice(0, 8)}, migration ${state.migrationStatus}`
    : `RESULT: FAILED, migration ${state.migrationStatus}`);
  if (state.flagMayBeOn) {
    ctx.out(closeFlagInstruction(ctx));
    return 3;
  }
  return ok ? 0 : 1;
}

async function command(ctx: Context, argv: string[], what: string, stdin?: string): Promise<void> {
  const result = await ctx.gate.exec(argv, stdin === undefined ? {} : { stdin });
  if (result.code !== 0) throw new StepFailed(`${what} failed (exit ${result.code}): ${failureDetail(result)}`);
}

async function deploy(ctx: Context, flagOn: boolean, commit: string, state: RunState): Promise<void> {
  state.anyDeploy = true;
  const argv = ["bunx", "wrangler", "deploy", ...(flagOn ? ["--var", "ENABLE_MIGRATIONS:true"] : []), "--message", rolloutMessage(commit, flagOn)];
  await command(ctx, argv, `deploy (flag ${flagOn ? "on" : "off"})`);
}

function clearMarker(ctx: Context): void {
  rmSync(join(rolloutDirectory(ctx.cwd), WINDOW_MARKER), { force: true });
}

function describeError(error: Error): string {
  return `${error.name === "Error" ? "" : `${error.name}: `}${error.message}`.slice(0, 300);
}

function sum(rows: Record<string, number>): number {
  return Object.values(rows).reduce((total, count) => total + count, 0);
}

function summaryLines(input: {
  ctx: Context;
  before: Snapshot;
  after: Snapshot | null;
  state: RunState;
  migration: NonNullable<Assessment["migration"]>;
  comparison: Comparison | null;
  ok: boolean;
  failure: Error | null;
  verifyProblem: string | null;
  startedAt: Date;
  accepted: string | null;
  markCommit: string | null;
}): string[] {
  const { before, after, state, migration, comparison } = input;
  return [
    `rollout ${input.ok ? "ok" : "FAILED"} ${input.startedAt.toISOString()} .. ${input.ctx.now().toISOString()}`,
    `commit ${before.commit}`,
    `version before ${before.active.versionId} (deployed ${before.active.deployedAt})`,
    input.markCommit ? `lineage: production ran commit ${input.markCommit}, an ancestor of HEAD` : "lineage: no mark on the code that was replaced",
    ...(input.accepted ? [`accepted live version ${input.accepted} (no lineage mark; replaced on request with --accept-live-version)`] : []),
    `version after ${after ? after.active.versionId : "unknown"}`,
    `d1 bookmark before ${before.d1.bookmark} read ${before.d1.bookmarkReadAt}`,
    `migration ${state.migrationStatus}${migration.needed ? "" : " (not needed)"}${migration.forced ? " (forced)" : ""}`,
    `compare ${comparison ? (comparison.failures.length === 0 ? "ok" : `${comparison.failures.length} failure(s)`) : "not done"}`,
    ...(input.failure ? [`failure ${describeError(input.failure)}`] : []),
    ...(input.verifyProblem ? [`verification ${input.verifyProblem}`] : []),
    ...(state.flagMayBeOn ? ["FLAG MAY STILL BE ON"] : []),
  ];
}

function writeSummary(ctx: Context, lines: string[], commit: string): void {
  try {
    const path = join(rolloutDirectory(ctx.cwd), snapshotFileName("summary", commit, ctx.now()).replace(/\.json$/, ".txt"));
    writeFileSync(path, `${lines.join("\n")}\n`, { mode: 0o600 });
  } catch {
    // the git note and the printed result still carry it
  }
}

async function appendNote(ctx: Context, lines: string[]): Promise<void> {
  try {
    const result = await ctx.gate.exec(["git", "notes", "append", "-m", lines.join("\n"), "HEAD"]);
    ctx.out(result.code === 0 ? "git note: appended to HEAD" : `git note: not written (${failureDetail(result)})`);
  } catch (error) {
    ctx.out(`git note: not written (${(error as Error).message.slice(0, 100)})`);
  }
}
