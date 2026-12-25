/**
 * A sign-in starts only from a client that says what it is: a User-Agent in
 * which both an operating system and a browser can be read
 * (src/users/device.ts), and that does not call itself a tool, a headless
 * browser or a bot. Anything else is refused before the request is looked at
 * any further, so the answer is the same whether the account exists or not,
 * and nothing is counted against an account or sent to anyone.
 *
 * A User-Agent is whatever the sender writes. This stops careless scripts and
 * clients that cannot be read; it is no proof of a device. Telling one device
 * from another is the Fingerprint check's job (src/security/fingerprint.ts).
 *
 * Only the ways a person gets a WorkPass session are covered (`startsSignIn`).
 * Machine interfaces (OAuth token, introspection, device and CIBA back
 * channel, SCIM, webhooks, metadata, connector agents) and requests of an
 * existing session are not, and no session is ended here. The setting
 * `login.block_unidentified_client` (LOGIN_BLOCK_UNIDENTIFIED_CLIENT) turns it
 * off; every current browser passes either way.
 */

import type { MiddlewareHandler } from "hono";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { describeDevice } from "../users/device";
import { errorPageRedirect, isBrowserNavigation } from "../pages/sign-in";
import { consumeBudgets, requestClientIp } from "./rate-budget";

export const UNIDENTIFIED_CLIENT_CODE = "client_unidentified";
export const UNIDENTIFIED_CLIENT_MESSAGE =
  "이 브라우저를 알아볼 수 없어서 로그인할 수 없어요. Chrome, Edge, Safari 같은 최신 브라우저로 다시 시도하세요.";
export const UNIDENTIFIED_CLIENT_EVENT = "authentication.unidentified_client_refused";

export type UnidentifiedReason = "missing" | "automation" | "unreadable";

/** Programs that name themselves: HTTP libraries and tools at the start, automation and crawlers anywhere. */
const TOOL = /^(?:curl|wget|libcurl|python|aiohttp|httpx|go-http-client|okhttp|postmanruntime|insomnia|bun|deno|node|undici|axios|got|java|apache-httpclient|libwww-perl|lwp|php|guzzlehttp|ruby|faraday|dart|reqwest|httpie|restsharp|scrapy|k6|jmeter|wrk|apachebench)\b/i;
const AUTOMATION = /HeadlessChrome|PhantomJS|SlimerJS|HtmlUnit|Selenium|WebDriver|Puppeteer|Playwright|Cypress\/|Lighthouse|Google-InspectionTool|python-requests|python-urllib|Go-http-client|okhttp|PostmanRuntime|node-fetch|\bcurl\/|\bWget\//i;
const CRAWLER = /\b[\w-]*(?:bot|spider|crawler)\/|\b(?:bot|spider|crawler)\b|Bytespider|facebookexternalhit|Slurp|\+https?:\/\//i;

/** Why this User-Agent may not start a sign-in; null when it may. */
export function unidentifiedClientReason(userAgent: string | null | undefined): UnidentifiedReason | null {
  const ua = (userAgent ?? "").trim();
  if (!ua) return "missing";
  if (TOOL.test(ua) || AUTOMATION.test(ua) || CRAWLER.test(ua)) return "automation";
  const { os, browser } = describeDevice(ua);
  return os === "알 수 없는 기기" || !browser ? "unreadable" : null;
}

const SIGN_IN_POSTS = new Set([
  // Password (OPAQUE) and the legacy plaintext routes below under /api/auth/sign-in/.
  "/api/opaque/auth/start",
  "/api/opaque/auth/finish",
  // Passkey.
  "/api/auth/passkey/verify-authentication",
  "/api/auth/passkey/authenticate",
  // The identify-first sign-in: the email, its methods, a code by mail or text, a password link.
  "/idp/idx/identify",
  "/idp/idx/challenge",
  "/idp/idx/code/send",
  "/idp/idx/code/verify",
  "/idp/idx/request-link",
  // Smart card.
  "/api/auth/x509/authenticate",
]);
const SIGN_IN_GETS = new Set(["/api/auth/passkey/generate-authenticate-options", "/auth/x509/start"]);
/** Outside services (OIDC and SAML): the way out and the way back. */
const FEDERATION_GET = /^\/auth\/federation\/(?:saml\/)?[^/]+\/(?:start|callback)$/;
const FEDERATION_POST = /^\/auth\/federation\/saml\/[^/]+\/acs$/;
/** These finish a sign-in only without a session (Better Auth's pending second factor); with one they answer a challenge. */
const SECOND_FACTOR = new Set([
  "/api/auth/two-factor/verify-totp",
  "/api/auth/two-factor/verify-otp",
  "/api/auth/two-factor/verify-backup-code",
  "/api/auth/two-factor/send-otp",
]);
const SESSION_COOKIE = /(?:^|;)\s*(?:__Secure-)?better-auth\.session_token=[^;\s]/;

/** Does this request start or finish a sign-in that gives a WorkPass session? */
export function startsSignIn(method: string, rawPath: string, cookie: string | null): boolean {
  const path = rawPath.replace(/\/+$/, "") || "/";
  if (method === "GET" || method === "HEAD") return SIGN_IN_GETS.has(path) || FEDERATION_GET.test(path);
  if (method !== "POST") return false;
  if (SIGN_IN_POSTS.has(path) || FEDERATION_POST.test(path) || path.startsWith("/api/auth/sign-in/")) return true;
  return SECOND_FACTOR.has(path) && !SESSION_COOKIE.test(cookie ?? "");
}

export const blocksUnidentifiedClients = (env: Env) => env.LOGIN_BLOCK_UNIDENTIFIED_CLIENT?.trim().toLowerCase() !== "off";

/** At most this many refusals are written down: per address, and for everyone together. */
const AUDIT_PER_ADDRESS: [number, number] = [5, 10 * 60_000];
const AUDIT_OVERALL: [number, number] = [100, 60 * 60_000];

async function recordRefusal(env: Env, request: Request, path: string, reason: UnidentifiedReason): Promise<void> {
  const ip = requestClientIp(request);
  const budget = await consumeBudgets(env, [
    [`unidentified_client:audit:${ip}`, ...AUDIT_PER_ADDRESS],
    ["unidentified_client:audit", ...AUDIT_OVERALL],
  ]);
  if (!budget?.allowed) return;
  // eslint-disable-next-line no-control-regex
  const userAgent = (request.headers.get("user-agent") ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 160);
  await insertAuditEvent(env, {
    id: crypto.randomUUID(), actor_user_id: null, target_user_id: null, event_type: UNIDENTIFIED_CLIENT_EVENT,
    outcome: "failure", request_path: path.slice(0, 200), event_context: { reason, userAgent: userAgent || null },
  }).catch(() => undefined);
}

/** Refuses a sign-in from a client that does not say what it is. One place for every sign-in route. */
export const refuseUnidentifiedClient: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
  const { raw } = c.req;
  if (!startsSignIn(raw.method, c.req.path, raw.headers.get("cookie")) || !blocksUnidentifiedClients(c.env)) return next();
  const reason = unidentifiedClientReason(raw.headers.get("user-agent"));
  if (!reason) return next();
  await recordRefusal(c.env, raw, c.req.path, reason);
  // A browser that arrived here by itself (back from an outside service) gets the error page, a page script the answer.
  if (isBrowserNavigation(raw)) return errorPageRedirect(c.env, UNIDENTIFIED_CLIENT_CODE);
  return c.json({ error: UNIDENTIFIED_CLIENT_MESSAGE, code: UNIDENTIFIED_CLIENT_CODE }, 403, { "Cache-Control": "no-store" });
};
