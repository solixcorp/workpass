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
  /** How long a sign-in on a trusted browser lasts, in days. */
  trustedDays: number;
  /** When this session ends (ISO 8601). */
  expiresAt: string;
};

export type SessionTrustAccepted = { trusted: true; trustedDays: number; expiresAt: string };

/**
 * The installed app (home screen, dock) keeps a sign-in longer, without asking. The server cannot see how a page is
 * shown, so the page says it, right after the sign-in. POST `{}` answers SessionApp (also when the sign-in already
 * lasts that long); 409 `{ code: "not_offered" }` for a sign-in that cannot be lengthened this way (more than ten
 * minutes old, still owing a factor, impersonated).
 */
export const SESSION_APP_PATH = "/api/security/session-app";

export type SessionApp = { expiresAt: string };
