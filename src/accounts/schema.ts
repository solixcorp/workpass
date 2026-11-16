import type { Env } from "../env";

/** Add a display label without changing organization IDs or existing bindings. */
export async function ensureAccountDisplayNames(env: Env): Promise<void> {
  const columns = await env.DB.prepare("PRAGMA table_info(accounts)").all<{ name: string }>();
  if (!columns.results.some((column) => column.name === "display_name")) {
    await env.DB.prepare("ALTER TABLE accounts ADD COLUMN display_name TEXT NOT NULL DEFAULT ''").run();
  }
  // Also completes a migration interrupted between the ALTER and backfill.
  await env.DB.prepare("UPDATE accounts SET display_name = name WHERE display_name = ''").run();
}
