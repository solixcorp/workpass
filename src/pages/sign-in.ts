/**
 * OIDC login handoff: the authorization endpoint redirects unauthenticated
 * users here with a signed query. The query's signature and expiry are
 * verified, then the browser continues to the SPA sign-in screen with the
 * signed query carried as one opaque `oq` value. After sign-in the SPA posts
 * it back to /oauth2/continue, which re-verifies the signature, so nothing
 * here can be forged or swapped.
 */

import { Hono } from "hono";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { signInBrandForClient } from "../applications/sign-in-brand";

export const oidcSignInRoutes = new Hono<{ Bindings: Env }>();

/** The four things the public error page (web, /error) can say. */
type ErrorKind = "invalid_request" | "request_expired" | "app_misconfigured" | "access_denied";

/**
 * The provider's error codes behind each kind. An unknown client and an
 * unregistered redirect address share one, so the page is not a way to find out
 * which client ids exist. Everything not listed is an invalid request.
 */
const ERROR_KINDS: ReadonlyMap<string, ErrorKind> = new Map([
  ["invalid_client", "app_misconfigured"],
  ["client_disabled", "app_misconfigured"],
  ["unauthorized_client", "app_misconfigured"],
  ["unsupported_response_type", "app_misconfigured"],
  ["invalid_redirect", "app_misconfigured"],
  ["invalid_redirect_uri", "app_misconfigured"],
  ["redirect_uri_mismatch", "app_misconfigured"],
  ["request_expired", "request_expired"],
  ["expired_token", "request_expired"],
  ["access_denied", "access_denied"],
]);

export function errorKind(code: string | null): ErrorKind {
  return ERROR_KINDS.get(code ?? "") ?? "invalid_request";
}

/** A person opening an address in a browser, not a program calling it. */
export function isBrowserNavigation(request: Request): boolean {
  return (request.headers.get("Accept") ?? "").toLowerCase().includes("text/html");
}

/**
 * The code an administrator can look this response up with. Nothing hands one
 * out yet: once the request context does, return it here and both ways to the
 * error page carry it. The page shows it only in the form WP-XXXX-XXXX-XXXX.
 */
function traceCode(): string | null {
  return null;
}

/** Sends the browser to the error page with the kind alone: no description, client or address goes along. */
export function errorPageRedirect(env: Env, kind: ErrorKind): Response {
  const target = new URL("/error", env.AUTH_BASE_URL);
  target.searchParams.set("code", kind);
  const trace = traceCode();
  if (trace) target.searchParams.set("trace", trace);
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" },
  });
}

oidcSignInRoutes.get("/sign-in", async (context) => {
  const oauthQuery = new URL(context.req.url).searchParams.toString();
  const params = new URLSearchParams(oauthQuery);
  if (
    oauthQuery.length === 0 ||
    oauthQuery.length > 16384 ||
    !params.get("client_id") ||
    !(await verifyOAuthQueryParams(oauthQuery, context.env.AUTH_SECRET))
  ) {
    // A bare or tampered /sign-in visit is not a startable flow: the
    // authorization endpoint must originate it.
    if (isBrowserNavigation(context.req.raw)) {
      const expires = Number(params.get("exp")) * 1000;
      return errorPageRedirect(context.env, expires > 0 && expires < Date.now() ? "request_expired" : "invalid_request");
    }
    return context.json({ error: "Sign-in must be started by an application" }, 400);
  }
  const origin = new URL(context.env.AUTH_BASE_URL).origin;
  return new Response(null, {
    status: 302,
    headers: {
      Location: `${origin}/login?${new URLSearchParams({ oq: oauthQuery }).toString()}`,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    },
  });
});

/**
 * Which application is asking, for the sign-in card. Only a request whose
 * signature verifies is answered, so a client id alone reveals nothing.
 */
oidcSignInRoutes.post("/api/config/login/app", async (context) => {
  const body = (await context.req.json().catch(() => null)) as { oq?: unknown } | null;
  const oauthQuery = typeof body?.oq === "string" ? body.oq : "";
  context.header("Cache-Control", "no-store");
  if (!oauthQuery || oauthQuery.length > 16384) return context.json({ app: null });
  const verified = await verifyOAuthQueryParams(oauthQuery, context.env.AUTH_SECRET).catch(() => false);
  const clientId = new URLSearchParams(oauthQuery).get("client_id");
  if (!verified || !clientId) return context.json({ app: null });
  return context.json({ app: await signInBrandForClient(context.env, clientId) });
});
