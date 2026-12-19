/**
 * The migration flag, observed and used.
 *
 * A request to POST /_internal/migrate with NO credentials is the only
 * observation: a version with the flag on answers 401, a version with it off
 * answers 404. The valid token is sent only by sendMigration, only after the
 * flag was observed on, and never again once an attempt answered 200.
 */

import type { Context } from "./context";
import { throwIfInterrupted } from "./context";

export type FlagAnswer = "on" | "off" | "unknown";

export class FlagTimeout extends Error {
  constructor(want: "on" | "off", detail: string) {
    super(`timed out waiting to observe the migration flag ${want} (${detail})`);
    this.name = "FlagTimeout";
  }
}

export class MigrationFailed extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MigrationFailed";
  }
}

export async function flagAnswer(ctx: Context): Promise<{ answer: FlagAnswer; status: number | null }> {
  try {
    const response = await ctx.gate.http(`${ctx.config.origin}/_internal/migrate`, { method: "POST" });
    if (response.status === 401) return { answer: "on", status: 401 };
    if (response.status === 404) return { answer: "off", status: 404 };
    return { answer: "unknown", status: response.status };
  } catch {
    return { answer: "unknown", status: null };
  }
}

/**
 * Poll until `flagConsecutive` answers in a row say `want`. Any other answer
 * restarts the count. Pass no signal to make the wait uninterruptible.
 */
export async function waitForFlag(ctx: Context, want: "on" | "off", signal?: AbortSignal): Promise<number> {
  const deadline = ctx.now().getTime() + ctx.timing.flagTimeoutMs;
  let streak = 0;
  let polls = 0;
  let last = "no answer yet";
  for (;;) {
    throwIfInterrupted(signal);
    const { answer, status } = await flagAnswer(ctx);
    polls += 1;
    last = `last answer ${status ?? "none"}`;
    streak = answer === want ? streak + 1 : 0;
    if (streak >= ctx.timing.flagConsecutive) return polls;
    if (ctx.now().getTime() + ctx.timing.flagIntervalMs > deadline) throw new FlagTimeout(want, `${polls} polls, ${last}`);
    await ctx.sleep(ctx.timing.flagIntervalMs, signal);
  }
}

/**
 * The one authorized migrate call. Retried only on 404 (an isolate that does
 * not have the flag yet, so nothing ran). Any other answer, or no answer, ends
 * it: after a 200 it must never be sent again, and after an unanswered request
 * it is unknown whether the migration ran.
 */
export async function sendMigration(ctx: Context, token: string, signal?: AbortSignal): Promise<{ attempts: number }> {
  for (let attempt = 1; attempt <= ctx.timing.migrateMaxAttempts; attempt += 1) {
    throwIfInterrupted(signal);
    let status: number;
    try {
      const response = await ctx.gate.http(`${ctx.config.origin}/_internal/migrate`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      status = response.status;
    } catch (error) {
      throw new MigrationFailed(
        `the migrate request got no answer (${(error as Error).message.slice(0, 100)}); the migration may have run, so it was not sent again`,
      );
    }
    if (status === 200) return { attempts: attempt };
    if (status !== 404) {
      const hint = status === 401 ? " (the token was not accepted)" : status === 409 ? " (unsafe schema changes need a reviewed plan)" : "";
      throw new MigrationFailed(`POST /_internal/migrate answered ${status}${hint}; it was not sent again`);
    }
    await ctx.sleep(ctx.timing.migrateRetryMs, signal);
  }
  throw new MigrationFailed(`POST /_internal/migrate still answered 404 after ${ctx.timing.migrateMaxAttempts} attempts`);
}
