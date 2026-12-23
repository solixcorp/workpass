import type { Env } from "../env";

/**
 * Did a web page of another site send this? Browsers name the page in Origin
 * on every POST that crosses sites and a page cannot leave it out, so a request
 * without the header comes from a program, never from somebody's open browser
 * tab. Sign-in requests from another site are refused outright: were they only
 * left uncounted, a guesser could dodge the count by naming a foreign origin.
 */
export function sentByAnotherSite(env: Env, headers: Headers | undefined): boolean {
  if (headers?.get("sec-fetch-site") === "cross-site") return true;
  const origin = headers?.get("origin") ?? null;
  return origin !== null && origin !== new URL(env.AUTH_BASE_URL).origin;
}

/** Sent by one of our own pages, and it says so. */
export function sentByOwnPage(env: Env, headers: Headers): boolean {
  return headers.get("origin") === new URL(env.AUTH_BASE_URL).origin && !sentByAnotherSite(env, headers);
}
