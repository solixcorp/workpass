import type { Context } from "hono";
import type { Env } from "../env";
import { constantTimeTokenMatches } from "../security/tokens";

/**
 * The gate of the operator routes under /_internal: absent (404) unless
 * ENABLE_MIGRATIONS=true and MIGRATION_TOKEN is set, then 401 without the
 * matching bearer token. Returns the refusal, or null when the caller may go on.
 */
export async function rejectUnlessMigrationAuthorized(context: Context<{ Bindings: Env }>): Promise<Response | null> {
  const { ENABLE_MIGRATIONS, MIGRATION_TOKEN } = context.env;
  if (ENABLE_MIGRATIONS !== "true" || !MIGRATION_TOKEN) {
    return await context.notFound();
  }

  const authorization = context.req.header("authorization") ?? "";
  const providedToken = authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length)
    : "";
  if (!constantTimeTokenMatches(providedToken, MIGRATION_TOKEN)) {
    return context.json({ error: "Unauthorized" }, 401);
  }
  return null;
}
