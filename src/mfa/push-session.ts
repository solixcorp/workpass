import type { Context } from "hono";
import { createAuth } from "../auth/config";
import type { Env } from "../env";
import { userIsActive } from "../security/issuance-guard";
import { enforceAuthenticatedSessionGeoBinding } from "../security/session-geo-binding";

export type PushContext = Context<{ Bindings: Env }>;

export async function authenticatePush(c: PushContext) {
  const unauthorized = () => Response.json({ error: "Unauthorized", reason: "unauthorized" }, { status: 401 });
  const session = await createAuth(c.env).api.getSession({ headers: c.req.raw.headers });
  if (!session || !await userIsActive(c.env, session.user.id).catch(() => false)) return unauthorized();
  const violation = await enforceAuthenticatedSessionGeoBinding(c.env, c.req.raw, session);
  if (violation) return violation;
  const token = session.session?.token;
  if (typeof token !== "string" || !token || token.length > 512) return unauthorized();
  return { session, token, userId: session.user.id };
}

export async function pushBody(c: PushContext): Promise<Record<string, unknown> | null> {
  try {
    const value: unknown = await c.req.json();
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
  } catch { return null; }
}

export const touchPoints = (value: unknown) => (typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 64 ? value : 0);
