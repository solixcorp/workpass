import { betterAuth } from "better-auth";
import { createAuthEndpoint, isAPIError } from "better-auth/api";
import { deleteSessionCookie } from "better-auth/cookies";
import { jwt, phoneNumber, twoFactor, username } from "better-auth/plugins";
import { createJwk, type Jwk } from "better-auth/plugins/jwt";
import { admin } from "better-auth/plugins/admin";
import { adminAc, userAc } from "better-auth/plugins/admin/access";
import { passkey } from "@better-auth/passkey";
import { oauthProvider } from "@better-auth/oauth-provider";
import { createPasswordPolicyHooks } from "../policies/auth-hooks";
import type { OAuthResourceInput } from "@better-auth/oauth-provider";
import type { Env } from "../env";
import { verifyPassword, hashPassword } from "./password";
import { constantTimeTokenMatches } from "../security/tokens";
import { validateFingerprintConfig } from "../security/fingerprint";
import { revokeTrustedDevices } from "../security/trusted-device-store";
import { bindSessionNetwork, validateSessionBindingConfig } from "../security/session-geo-binding";
import { validateStepUpConfig } from "../security/step-up";
import { tokenExchangeExtension } from "../token/grant";
import { deviceFlowExtension, cibaExtension } from "../oauth/extended-grants";
import { backchannelFailureEvent } from "../oidc/logout-logging";
import { jwtPayloadRelease } from "../claims/protocol-claims";
import { claimReleaseExtension } from "../claims/extension";
import { STANDARD_SCOPES, WORKPASS_SCOPES } from "./workpass";
import { OTP_CHANNEL_HEADER } from "../mfa/otp-destination";
import { auditRequestContext, reportRequestFailure } from "../audit/request-context";
import { isPlaintextLogin, isSessionRotation, isShortSession, loginSessionPlugin, PASSKEY_CHALLENGE_COOKIE, PASSKEY_LOGIN_PATH, shortSessionExpiry } from "./login-session";

export type AuthInstance = ReturnType<typeof createAuth>;

export function oidcIssuer(env: Env): string {
  return `${new URL(env.AUTH_BASE_URL).origin}/api/auth`;
}

export const advertisedMetadata = {
  scopes_supported: [...STANDARD_SCOPES],
  token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
  claims_supported: [
    "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "sid", "email", "email_verified",
    "name", "given_name", "family_name", "picture", "phone_number", "phone_number_verified", "groups", "entitlements",
  ],
};

export function createAuth(env: Env, passkeyRememberMe = false) {
  validateAuthEnvironment(env);
  const authBaseUrl = new URL(env.AUTH_BASE_URL);
  const baseURL = authBaseUrl.origin;

  return betterAuth({
    appName: "Internal Auth",
    baseURL,
    basePath: "/api/auth",
    secret: env.AUTH_SECRET,
    onAPIError: {
      onError(error) {
        if ((!isAPIError(error) || error.statusCode >= 500) && !auditRequestContext.getStore()?.failure) {
          reportRequestFailure(error, "auth_handler_failed");
        }
      },
    },
    logger: {
      level: "warn",
      log(level, message, ...args) {
        const failure = backchannelFailureEvent(message);
        if (failure) {
          console.error(failure);
          return;
        }
        if (level === "error") console.error("Better Auth:", message, ...args);
        else if (level === "warn") console.warn("Better Auth:", message, ...args);
      },
    },
    database: env.DB,
    // Plaintext password sign-in (/sign-in/email, /sign-in/username) fails
    // CLOSED: OPAQUE (/api/opaque/auth/*, RFC 9807) is the only password
    // login path, and the wire must carry zero password material. The routes
    // 404 here unless the operator explicitly opts back in via deployment
    // env (dev-only escape hatch; see ALLOW_PLAINTEXT_PASSWORD_LOGIN).
    // /update-user is closed too: it skips validateProfile and the self-service
    // audit, and the SPA edits the profile through /api/me/profile.
    disabledPaths: [
      "/token",
      "/update-user",
      "/oauth2/create-client",
      "/oauth2/update-client",
      "/oauth2/delete-client",
      "/oauth2/get-client",
      "/oauth2/get-clients",
      "/oauth2/client/rotate-secret",
      "/oauth2/client/rotate-keys",
      ...(env.ALLOW_PLAINTEXT_PASSWORD_LOGIN === "true"
        ? []
        : ["/sign-in/email", "/sign-in/username"]),
    ],
    // Session network/GeoIP binding: every freshly created session is bound to
    // the edge-derived network/location it was created in (best-effort; see
    // src/security/session-geo-binding.ts). Rotation on 2FA verification re-binds.
    databaseHooks: {
      session: {
        create: {
          before: async (session, context) => {
            const path = context?.path;
            if ((path === PASSKEY_LOGIN_PATH && !passkeyRememberMe) ||
                (isPlaintextLogin(path) && context?.body?.rememberMe === false)) {
              return { data: { expiresAt: shortSessionExpiry(session.createdAt) } };
            }
            if (isSessionRotation(path) && context) {
              const prior = context.context.session?.session;
              if (prior?.userId === session.userId && isShortSession(prior)) {
                return { data: { createdAt: prior.createdAt, expiresAt: prior.expiresAt } };
              }
              const { dontRememberToken } = context.context.authCookies;
              if (!prior && await context.getSignedCookie(dontRememberToken.name, context.context.secret)) {
                return { data: { expiresAt: shortSessionExpiry(session.createdAt) } };
              }
            }
          },
          after: async (session, context) => {            try {
              const sessionToken = (session as { token?: unknown }).token;
              const sessionUserId = (session as { userId?: unknown }).userId;
              if (
                typeof sessionToken !== "string" ||
                typeof sessionUserId !== "string" ||
                sessionToken.length === 0 ||
                sessionUserId.length === 0
              ) {
                return;
              }
              await bindSessionNetwork({
                env,
                sessionToken,
                userId: sessionUserId,
                request: (context?.request as Request | undefined) ?? null,
              });
            } catch (error) {
              console.warn("Session network binding hook failed", {
                name: error instanceof Error ? error.name : "UnknownError",
              });
            }
          },
        },
        update: {
          before: async (update, context) => {
            const current = context?.context.session?.session;
            // get-session skips refresh with the signed dont_remember cookie.
            // Reject the refresh if only the short session token was restored.
            if (update.expiresAt && current && isShortSession(current)) return false;
          },
        },
      },
    },
    trustedOrigins: [baseURL],
    // Policy framework bridge: password-entry policies run before better-auth
    // accepts a password write; unusable/expired passwords deny sign-in; and
    // successful writes record their metadata and reuse history.
    hooks: createPasswordPolicyHooks(env),
    advanced: {
      // The schema is owned by src/db/schema.ts and applied by /_internal/migrate.
      // The runtime check re-introspects every table (100+ PRAGMA queries) on
      // each request because createAuth builds a new adapter per request, and
      // each query is a round trip to D1.
      database: { validateSchema: false },
      useSecureCookies: authBaseUrl.protocol === "https:",
      defaultCookieAttributes: {
        sameSite: "lax",
        httpOnly: true,
        secure: authBaseUrl.protocol === "https:",
      },
    },
    rateLimit: {
      storage: "database",
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/email": { window: 60, max: 5 },
        "/sign-in/username": { window: 60, max: 5 },
        "/passkey/verify-authentication": { window: 60, max: 10 },
        "/passkey/verify-registration": { window: 60, max: 5 },
        "/oauth2/token": { window: 60, max: 30 },
        "/oauth2/authorize": { window: 60, max: 30 },
        "/verify-password": { window: 60, max: 5 },
        "/oauth2/register": { window: 60, max: 3 },
        "/admin/create-user": { window: 60, max: 10 },
      },
    },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      password: { hash: hashPassword, verify: verifyPassword },
      revokeSessionsOnPasswordReset: true,
      onPasswordReset: async ({ user }) => {
        await revokeTrustedDevices(env, user.id);
      },
    },
    plugins: [
      username(),
      admin({
        adminRoles: ["admin"],
        roles: { admin: adminAc, user: userAc },
      }),
      jwt({
        disableSettingJwtHeader: true,
        jwt: {
          issuer: oidcIssuer(env),
          // The plugin replaces the payload wholesale: keep the built-in
          // entire-user-object behavior and add the released claims
          // (active account, user attributes) on top. Fails closed on flags.
          definePayload: async ({ user, session }) =>
            await jwtPayloadRelease(env, { user, session } as { user: { id: string } } & Record<string, unknown>),
        },
        // `jwks` is a top-level jwt-plugin option (sibling of `jwt:`) —
        // nesting it inside `jwt:` silently falls back to EdDSA signing.
        jwks: { keyPairConfig: { alg: "ES256" }, keyPairConfigs: [{ alg: "RS256" }] },
        adapter: {
          async createJwk(data, ctx) {
            // If a pinned resource is the first token issued, 1.7 otherwise
            // falls back to its RSA key for every subsequent unpinned ID token.
            const adapter = ctx.context.adapter;
            if (data.alg === "RS256" && !await adapter.findOne({ model: "jwks", where: [{ field: "alg", value: "ES256" }] })) {
              await createJwk(ctx, { jwks: { keyPairConfig: { alg: "ES256" } } });
            }
            return adapter.create<Jwk>({ model: "jwks", data });
          },
        },
      }),
      {
        id: "workpass-logout",
        endpoints: {
          // Run inside Better Auth's endpoint context so the provider's session
          // delete hooks revoke tokens and notify RPs even without a browser cookie.
          endHintedSession: createAuthEndpoint.serverOnly({
            method: "POST",
            requireHeaders: true,
            metadata: { $Infer: { body: {} as { token: string } } },
          }, async (ctx) => {
            const current = await ctx.getSignedCookie(ctx.context.authCookies.sessionToken.name, ctx.context.secret);
            await ctx.context.internalAdapter.deleteSession(ctx.body.token);
            if (current === ctx.body.token) deleteSessionCookie(ctx);
            return ctx.json({ success: true });
          }),
        },
      },
      passkey({ rpID: authBaseUrl.hostname, rpName: "Internal Auth", advanced: { webAuthnChallengeCookie: PASSKEY_CHALLENGE_COOKIE }, authenticatorSelection: { userVerification: "required" } }),
      phoneNumber({
        // sms OTP delivery: the dev/mock webhook records the code; production
        // gateways are wired through env credentials per deployment decision.
        sendOTP: async ({ phoneNumber, code }, ctx) => {
          const { sendSmsCode } = await import("../mfa/otp-senders");
          await sendSmsCode(env, { to: phoneNumber, code });
        },
        phoneNumberValidator: (phoneNumber) => /^010\d{8}$/.test(phoneNumber.trim()),
      }),
      twoFactor({
        issuer: authBaseUrl.hostname,
        // Accounts sign in with OPAQUE and hold no server-side password, so the
        // plugin cannot ask for one. A live session is the re-confirmation; the
        // /api/auth/two-factor/* policy gate (src/mfa/policy.ts) applies on top.
        allowPasswordless: true,
        otpOptions: {
          async sendOTP({ user, otp }, ctx) {
            // The channel the person chose and confirmed. Without one, a verified phone number receives the passcode by
            // SMS (Duo-free alternative is not used for SMS; this is our own
            // gateway), otherwise the code goes to the account email.
            const { sendOtpWithFallback } = await import("../mfa/otp-senders");
            const channel = ctx?.headers?.get(OTP_CHANNEL_HEADER);
            await sendOtpWithFallback(env, { userId: user.id, email: user.email, otp }, channel === "sms" || channel === "email" ? channel : undefined);
          },
        },
      }),
      loginSessionPlugin(env, passkeyRememberMe),
      oauthProvider({
        // /sign-in verifies the signed query, then hands the browser to the SPA
        // sign-in screen (web/src/features/auth/login-page.tsx).
        loginPage: "/sign-in",
        consentPage: "/consent",
        // "phone" releases phone_number/phone_number_verified from the
        // phoneNumber plugin; "groups" releases directory group names. Both
        // flow only when the client requests the scope (consented); groups
        // additionally rides the group-attribute release gate. See
        // src/claims/protocol-claims.ts (scopeClaimsForSubject). No "address"
        // scope: the user model has no address source.
        scopes: [...STANDARD_SCOPES, ...WORKPASS_SCOPES],
        // WorkPass scopes are first-party only: keep them out of public discovery.
        advertisedMetadata,
        clientPrivileges: async () => false,
        resourcePrivileges: async () => false,
        // The provider hands the standard profile claims out at UserInfo only.
        // Relying parties that never call UserInfo (Cloudflare Access reads the
        // ID token alone) need them in the ID token, so the scopes the user
        // consented to also release them there.
        customIdTokenClaims: ({ user, scopes }) => idTokenProfileClaims(user, scopes),
        rateLimit: { register: { window: 60, max: 3 } },
        allowDynamicClientRegistration:
          env.ENABLE_DYNAMIC_CLIENT_REGISTRATION === "true",
        clientRegistrationDefaultScopes: ["openid", "profile", "email"],
        clientRegistrationAllowedScopes: ["offline_access"],
        clientRegistrationRequirePKCE: true,
        validateInitialAccessToken: async ({ initialAccessToken }) => {
          const expectedToken = env.CLIENT_REGISTRATION_TOKEN;
          if (
            env.ENABLE_DYNAMIC_CLIENT_REGISTRATION !== "true" ||
            !expectedToken ||
            !constantTimeTokenMatches(initialAccessToken, expectedToken)
          ) {
            return false;
          }
          return { referenceId: "operator-provisioned" };
        },
        resources: parseResourceSeed(env.OAUTH_RESOURCES),
        clientRegistrationAllowedResources: resourceSeedIdentifiers(parseResourceSeed(env.OAUTH_RESOURCES)),
        // RFC 8693 token exchange is opt-in; the extension enforces an explicit
        // client→resource allowlist and denies everything by default.
        // The claim-release extension is registered always; its helpers fail
        // closed on the operator flags.
        extensions: [
          ...(env.ENABLE_TOKEN_EXCHANGE === "true" ? [tokenExchangeExtension(env)] : []),
          // Extended grant family: RFC 8628 device flow and CIBA poll mode
          // (docs/design/device-flow.md, docs/design/ciba.md). Both fail
          // closed when their flags are unset; the discovery advertisement,
          // the user approval routes, and the token grant share the flag.
          ...(env.ENABLE_DEVICE_FLOW === "true" ? [deviceFlowExtension(env)] : []),
          ...(env.ENABLE_CIBA === "true" ? [cibaExtension(env)] : []),
          claimReleaseExtension(env),
        ],
      }),
    ],
  });
}

/** Standard claims for the ID token, limited to the scopes that were granted. */
export function idTokenProfileClaims(
  user: { name?: unknown; email?: unknown; emailVerified?: unknown; image?: unknown },
  scopes: readonly string[],
): Record<string, unknown> {
  const claims: Record<string, unknown> = {};
  if (scopes.includes("email") && typeof user.email === "string" && user.email) {
    claims.email = user.email;
    claims.email_verified = user.emailVerified === true;
  }
  if (scopes.includes("profile")) {
    if (typeof user.name === "string" && user.name) claims.name = user.name;
    if (typeof user.image === "string" && user.image) claims.picture = user.image;
  }
  return claims;
}

/** Parse the RFC 8707 resource seed. Failing closed on malformed
 * configuration beats silently issuing tokens for an unknown audience map. */
function parseResourceSeed(raw: string | undefined): Array<string | OAuthResourceInput> | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  if (raw.length > 16384) throw new Error("OAUTH_RESOURCES must be at most 16384 characters");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("OAUTH_RESOURCES must be valid JSON");
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > 100) {
    throw new Error("OAUTH_RESOURCES must be a non-empty JSON array");
  }
  return parsed.map((entry) => {
    if (typeof entry === "string") {
      const identifier = entry.trim();
      const url = new URL(identifier);
      if (url.protocol !== "https:" || url.username || url.password || url.hash) {
        throw new Error(`OAUTH_RESOURCES identifier must be a https URL without credentials or fragment: ${identifier}`);
      }
      if (identifier.length > 2048) throw new Error("OAUTH_RESOURCES identifier must be at most 2048 characters");
      return identifier;
    }
    if (
      typeof entry !== "object" || Array.isArray(entry) || typeof (entry as { identifier?: unknown }).identifier !== "string"
    ) {
      throw new Error("OAUTH_RESOURCES entries must be strings or objects with identifier");
    }
    return entry as OAuthResourceInput;
  });
}

/** Identifiers an operator-provisioned dynamic registration may link a client
 * to — equal to the seeded set, since every seed entry is an approved audience. */
function resourceSeedIdentifiers(seed: Array<string | OAuthResourceInput> | undefined): string[] | undefined {
  if (seed === undefined) return undefined;
  return seed.map((entry) => (typeof entry === "string" ? entry : entry.identifier));
}

function validateAuthEnvironment(env: Env): void {
  validateFingerprintConfig(env);
  validateSessionBindingConfig(env);
  validateStepUpConfig(env);
  if (!env.AUTH_SECRET || !env.AUTH_BASE_URL) {
    throw new Error("AUTH_SECRET and AUTH_BASE_URL must be configured");
  }
  if (new TextEncoder().encode(env.AUTH_SECRET).byteLength < 32) {
    throw new Error("AUTH_SECRET must contain at least 32 bytes");
  }

  for (const [enabled, token, name] of [
    [env.ENABLE_DYNAMIC_CLIENT_REGISTRATION, env.CLIENT_REGISTRATION_TOKEN, "CLIENT_REGISTRATION_TOKEN"],
    [env.ENABLE_ADMIN_BOOTSTRAP, env.ADMIN_BOOTSTRAP_TOKEN, "ADMIN_BOOTSTRAP_TOKEN"],
    [env.ENABLE_MIGRATIONS, env.MIGRATION_TOKEN, "MIGRATION_TOKEN"],
    [env.ENABLE_OAUTH1, env.OAUTH1_MANAGEMENT_TOKEN, "OAUTH1_MANAGEMENT_TOKEN"],
    [env.ENABLE_SSF_RECEIVER, env.SSF_MANAGEMENT_TOKEN, "SSF_MANAGEMENT_TOKEN"],
    [env.ENABLE_SSF_SENDER, env.SSF_MANAGEMENT_TOKEN, "SSF_MANAGEMENT_TOKEN"],
  ] as const) {
    if (enabled === "true" && (!token || new TextEncoder().encode(token).byteLength < 32)) {
      throw new Error(`${name} must be at least 32 bytes when its feature is enabled`);
    }
  }

  const authBaseUrl = new URL(env.AUTH_BASE_URL);
  const isLocalHttp = authBaseUrl.protocol === "http:" &&
    (authBaseUrl.hostname === "localhost" || authBaseUrl.hostname === "127.0.0.1");
  if (
    (authBaseUrl.protocol !== "https:" && !isLocalHttp) ||
    authBaseUrl.username !== "" ||
    authBaseUrl.password !== ""
  ) {
    throw new Error("AUTH_BASE_URL must use HTTPS outside local development and contain no credentials");
  }
  if (authBaseUrl.pathname !== "/" || authBaseUrl.search || authBaseUrl.hash) {
    throw new Error("AUTH_BASE_URL must be an origin without path, query, or fragment");
  }
}
