/**
 * Asking "trust this device?" right after a sign-in, on the apps page. A trusted browser keeps its sign-in longer.
 *
 * GET  answers SessionTrust for the current session.
 * POST `{ "trust": true }` answers SessionTrustAccepted; 409 `{ code: "not_offered" }` when it cannot be asked any
 * more (too long after the sign-in, or no device check of it); 403 `{ code: "device_risk" }`.
 */
export const SESSION_TRUST_PATH = "/api/security/session-trust";

export type SessionTrust = {
  /** Ask now: a fresh sign-in on a browser that can be trusted and is not yet. */
  offer: boolean;
  /** This browser is already trusted, so this sign-in has the long lifetime. */
  trusted: boolean;
  /** A trusted browser's sign-in ends after this many days without use, */
  trustedIdleDays: number;
  /** and at the latest this many days after it was made. */
  trustedDays: number;
  /** When this session ends if it is not used again (ISO 8601). */
  expiresAt: string;
};

export type SessionTrustAccepted = { trusted: true; trustedIdleDays: number; trustedDays: number; expiresAt: string };

/**
 * The installed app (home screen, dock) keeps a sign-in longer, without asking. The server cannot see how a page is
 * shown, so the page says it, right after the sign-in. POST `{}` answers SessionApp (also when the sign-in already
 * lasts that long); 409 `{ code: "not_offered" }` for a sign-in that cannot be lengthened this way (more than ten
 * minutes old, still owing a factor, impersonated).
 */
export const SESSION_APP_PATH = "/api/security/session-app";

export type SessionApp = { expiresAt: string };

/**
 * The admin screens ask for a recent sign-in: an admin API answers 403 `{ error, code: ADMIN_REAUTH_CODE }` when this
 * session was signed in more than ADMIN_REAUTH_HOURS ago. The page sends the person to sign in again and back.
 */
export const ADMIN_REAUTH_CODE = "admin_reauth_required";
export const ADMIN_REAUTH_HOURS = 12;

/**
 * The page says the person is using it: the only thing from the web app that lengthens a sign-in, so that nothing it
 * polls by itself does. Sent on a real tap or key press, at most every few minutes, never on a timer. POST with no
 * body, same origin: 204 for a live session, 401 once it has ended.
 */
export const SESSION_USE_PATH = "/api/security/session-use";
