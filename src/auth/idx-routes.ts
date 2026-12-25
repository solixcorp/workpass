/**
 * Remediation-driven identification for the WorkPass sign-in screen.
 *
 *   POST /api/v1/internal/device/nonce   -> { nonce, expiresAt }
 *   POST /idp/idx/introspect             -> stateHandle + identify remediation
 *   POST /idp/idx/identify               -> stateHandle + authenticator remediation
 *   POST /idp/idx/challenge              -> stateHandle + challenge for one authenticator
 *   POST /idp/idx/code/send              -> sends a sign-in code; stateHandle + the step that takes it
 *   POST /idp/idx/code/verify            -> the session (the step-up challenge when a second factor is owed)
 *   POST /idp/idx/cancel                 -> restart
 *
 * Every response is a state machine step: `remediation` names what the client
 * must do next (identify, select-authenticator-authenticate,
 * challenge-authenticator) and the sign-in screen renders from it.
 *   GET  /api/config/login               -> public, non-secret browser config
 *
 * The stateHandle is a sealed (AEAD) blob, so the flow state lives in the
 * client and the server stays stateless (no D1 writes on the free plan).
 *
 * Authenticator lists come from the admin policy for the WorkPass client
 * (`oidc:workpass` allowed_methods) intersected with what the account has
 * enrolled. Account existence must not be observable: an unknown identifier
 * receives a deterministic, plausible list derived from an HMAC of the
 * identifier, and `password` is offered to everyone because the OPAQUE
 * handshake already answers identically for known and unknown accounts.
 * The password step itself is OPAQUE (/api/opaque/*); it never travels here.
 * Codes by email or text message appear only when an administrator turned them
 * on (login-codes.ts). `challenge` never sends one: clients repeat that request.
 */

import { evaluateLocation, loadLocationPolicy } from "../security/location-policy";
import { evaluatePreAuthNetworkGate } from "../security/pre-auth-network-gate";
import { Hono } from "hono";
import type { Context, MiddlewareHandler } from "hono";
import type { Env } from "../env";
import { edgeClientIp } from "../security/cidr";
import { consumeBudget, requestClientIp, resetBudget } from "../security/rate-budget";
import { sealString, unsealString } from "../crypto/sealed";
import { loadAppAccessPolicy } from "../access/policies";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { fingerprintMode } from "../security/fingerprint";
import { fallbackState, QUOTA_CODES, RATE_CODES, recordRefusal } from "../security/device-check-usage";
import { keepSignedInAllowed } from "./login-session";
import { afterAnswer, secondsToNextMinute } from "./opaque-routes";
import { deliverLoginCode, identifierKey, loginCodeBudget, loginCodeChannels, matchLoginPhone, redeemLoginCode } from "./login-codes";
import { LAST4_TRIES, last4Missed, TOO_MANY_LAST4 } from "../mfa/otp-destination";
import { beginCodeCheck, codeLock } from "../security/code-attempts";
import { evaluateOpaqueLoginGate } from "./opaque-login";
import { issueLogin } from "./issue-login";
import { authenticatorAllowed } from "../mfa/authenticator-code";
import type { OtpChannel } from "../mfa/otp-destination";
import { policyClientIp } from "../policies/password-entry";
import { recordReputationOutcome } from "../policies/reputation";
import { WORKPASS_CLIENT_NAME, WORKPASS_SCOPES, WORKPASS_SLUG, workpassClientId } from "./workpass";
import { passkeyAllowed } from "../mfa/policy";
import { organizationName } from "../settings/registry";
import { organizationLogo } from "../settings/organization-logo";
import { getApplication } from "../applications/store";
import { iconDisplayPath } from "../applications/icons";
import { issueActivationLink, activationUrl, linkMinutes, markActivationDelivered } from "../security/account-activation";
import { passwordLinkMail } from "../mail/messages";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { insertAuditEvent } from "../audit/store";

export const idxRoutes = new Hono<{ Bindings: Env }>();

const STATE_TTL_MS = 10 * 60 * 1000;
const NONCE_TTL_MS = 5 * 60 * 1000;
const MAX_IDENTIFIER_LENGTH = 256;
const ION = "application/ion+json; version=1.0.0";
const ACCEPTS = "application/json; version=1.0.0";

type AuthenticatorKey = "password" | "webauthn" | "sms" | "email";

type MethodIcon = "password" | "passkey" | "sms" | "email";

interface AuthenticatorDefinition {
  key: AuthenticatorKey;
  type: "password" | "security_key" | "phone" | "email";
  displayName: string;
  description?: string;
  icon: MethodIcon;
  id: string;
  methodType: string;
}

const CATALOG: Record<AuthenticatorKey, AuthenticatorDefinition> = {
  password: { key: "password", type: "password", displayName: "비밀번호", description: "계정 비밀번호 입력", icon: "password", id: "autPasswordWorkPass0001", methodType: "password" },
  webauthn: { key: "webauthn", type: "security_key", displayName: "패스키", description: "기기 잠금 또는 보안 키 사용", icon: "passkey", id: "autWebauthnWorkPass0002", methodType: "webauthn" },
  sms: { key: "sms", type: "phone", displayName: "문자로 코드 받기", description: "등록된 휴대폰으로 코드를 보내요", icon: "sms", id: "autSmsWorkPass0003", methodType: "sms" },
  email: { key: "email", type: "email", displayName: "이메일로 코드 받기", description: "이 이메일로 코드를 보내요", icon: "email", id: "autEmailWorkPass0004", methodType: "email" },
};

/** The one-time code step after a password that needs more. Never listed: the client asks for it when the password step says so. */
const AFTER_PASSWORD_ID = "autPasswordAppWorkPass0005";

/**
 * Copy for outcomes that resolve on other endpoints (OPAQUE, WebAuthn).
 * An unknown address reaches the same steps as a known one, so nothing shown
 * before a proven credential may say that an account exists, or that only the
 * password was wrong.
 */
const OUTCOME_MESSAGES = {
  invalid_credentials: "로그인 정보가 맞지 않아요. 이메일과 비밀번호를 다시 확인해 주세요.",
  invalid_pair: "비밀번호나 인증 앱 코드가 맞지 않아요. 비밀번호부터 다시 입력해 주세요.",
  authenticator_invalid: "코드가 맞지 않거나 시간이 지났어요. 다시 입력해 주세요.",
  code_sent_again: "새 코드를 요청했어요. 마지막에 받은 코드를 입력하세요.",
  code_invalid: "코드가 맞지 않거나 시간이 지났어요. 다시 입력하거나 새 코드를 받아 주세요.",
  passkey_failed: "패스키 확인이 취소됐거나 실패했어요.",
  rate_limited: "시도가 너무 많아요. 잠시 후 다시 시도하세요.",
  denied: "이 계정으로는 로그인할 수 없어요. 관리자에게 문의하세요.",
  unavailable: "지금은 로그인할 수 없어요. 잠시 후 다시 시도하세요.",
  forbidden_app: "이 앱을 쓸 권한이 없어요. 관리자에게 문의하세요.",
  incomplete: "로그인을 끝내지 못했어요. 다시 시도하세요.",
  link_sent: "이 이메일로 등록된 계정이 있으면 비밀번호를 설정할 수 있는 링크를 보냈어요. 메일함을 확인하세요.",
  link_unavailable: "지금은 링크를 보낼 수 없어요. 잠시 후 다시 시도하세요.",
  location_denied: "허용된 장소 밖에서는 로그인할 수 없어요. 지정된 장소 근처에서 다시 시도하세요.",
  // One sentence for "outside" and "inaccurate": telling them apart lets a
  // caller search coordinates until the policy answers yes.
  location_outside: "지금 위치를 확인하지 못했어요. 지정된 장소 근처에서 위치 서비스를 켜고 다시 시도하세요.",
  location_inaccurate: "지금 위치를 확인하지 못했어요. 지정된 장소 근처에서 위치 서비스를 켜고 다시 시도하세요.",
  location_blocked: "브라우저가 위치 공유를 막았어요. 주소창에서 위치 권한을 허용한 뒤 다시 시도하세요.",
} as const;

const POLICY_METHOD_TO_KEY: Record<string, AuthenticatorKey> = {
  password: "password",
  passkey: "webauthn",
};

interface StatePayload {
  v: 1;
  exp: number;
  /** Names this sign-in from its first screen on, so that its wrong phone digits are counted together. */
  sid?: string;
  identifier?: string;
  /** A code that was asked for, whether or not one went out. */
  code?: { id: string; channel: OtpChannel; last4?: string };
}

const encoder = new TextEncoder();

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function hmac(env: Env, label: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(label)));
}

async function withinRateLimit(context: Context<{ Bindings: Env }>): Promise<boolean> {
  const nowMinute = Math.floor(Date.now() / 60_000);
  const row = await context.env.DB.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE WHEN fingerprint_lookup_limits.window_start = excluded.window_start
                            THEN fingerprint_lookup_limits.request_count + 1 ELSE 1 END,
       window_start = excluded.window_start
     RETURNING request_count`,
  ).bind(`idx:${requestClientIp(context.req.raw)}`, nowMinute).first<{ request_count: number }>().catch(() => null);
  const allowed = (row?.request_count ?? Number.POSITIVE_INFINITY) <= 60;
  if (!allowed) context.header("Retry-After", secondsToNextMinute());
  return allowed;
}

function errorBody(summary: string, status: 400 | 401 | 403 | 429) {
  return {
    status,
    body: {
      errorSummary: summary,
      messages: { type: "array", value: [{ message: summary, class: "ERROR" }] },
    },
  };
}

async function sealState(env: Env, payload: Omit<StatePayload, "v" | "exp">): Promise<{ handle: string; expiresAt: string }> {
  const exp = Date.now() + STATE_TTL_MS;
  const sealed = await sealString(env, JSON.stringify({ v: 1, exp, ...payload } satisfies StatePayload), "idx:state");
  return { handle: `02.id.${sealed}`, expiresAt: new Date(exp).toISOString() };
}

async function openState(env: Env, handle: unknown): Promise<StatePayload | null> {
  if (typeof handle !== "string" || !handle.startsWith("02.id.") || handle.length > 2048) return null;
  try {
    const parsed = JSON.parse(await unsealString(env, handle.slice("02.id.".length), "idx:state")) as StatePayload;
    if (parsed.v !== 1 || typeof parsed.exp !== "number" || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

async function policyAuthenticators(env: Env): Promise<AuthenticatorKey[]> {
  const policy = await loadAppAccessPolicy(env, `oidc:${await workpassClientId(env)}`).catch(() => null);
  const configured = (policy?.allowedMethods ?? "password,passkey")
    .split(",")
    .map((method) => POLICY_METHOD_TO_KEY[method.trim()])
    .filter((key): key is AuthenticatorKey => key !== undefined);
  const unique = [...new Set(configured)].filter((key) => key !== "webauthn" || passkeyAllowed(env));
  const methods = unique.length > 0 ? unique : (["password"] as AuthenticatorKey[]);
  // A code replaces the password, so it is no way around a policy that stopped accepting one.
  return methods.includes("password") ? [...methods, ...loginCodeChannels(env)] : methods;
}

async function authenticatorsFor(env: Env, identifier: string): Promise<AuthenticatorKey[]> {
  const allowed = await policyAuthenticators(env);
  // Mail and SMS sign-in codes, and recovery links, use the current email.
  if (!identifier.includes("@")) return allowed.filter((key) => key === "password" || key === "webauthn");
  const user = await env.DB.prepare('SELECT id, "phoneNumber" IS NOT NULL AND "phoneNumberVerified" = 1 AS phone FROM "user" WHERE lower(email) = ? LIMIT 1')
    .bind(identifier).first<{ id: string; phone: number }>().catch(() => null);

  let hasPasskey: boolean;
  let hasPhone: boolean;
  if (user) {
    const passkeys = await env.DB.prepare('SELECT COUNT(*) AS count FROM "passkey" WHERE userId = ?')
      .bind(user.id).first<{ count: number }>().catch(() => null);
    hasPasskey = (passkeys?.count ?? 0) > 0;
    hasPhone = Boolean(user.phone);
  } else {
    const fake = await hmac(env, `idx-fake:${identifier}`);
    hasPasskey = (fake[0]! & 1) === 1;
    hasPhone = (fake[1]! & 1) === 1;
  }

  const result = allowed.filter((key) => key === "webauthn" ? hasPasskey : key === "sms" ? hasPhone : true);
  return result.length > 0 ? result : [allowed[0]!];
}

function formField(name: string, extra: Record<string, unknown> = {}) {
  return { name, ...extra };
}

function stateHandleField(handle: string) {
  return formField("stateHandle", { required: true, value: handle, visible: false, mutable: false });
}

function authenticatorView(definition: AuthenticatorDefinition) {
  return {
    displayName: definition.displayName,
    type: definition.type,
    key: definition.key,
    id: definition.id,
    methods: [{ type: definition.methodType }],
  };
}

function enrollmentView(definition: AuthenticatorDefinition, index: number) {
  return {
    ...authenticatorView(definition),
    profile: undefined,
    relatesTo: `$.authenticatorEnrollments.value[${index}]`,
  };
}

const REQUEST_KEYS = [
  "scope", "response_type", "redirect_uri", "state", "code_challenge_method",
  "code_challenge", "nonce", "prompt", "max_age",
] as const;

/** The authorization request this transaction belongs to, from a verified signed query. */
async function authorizationRequest(env: Env, oauthQuery: unknown): Promise<Record<string, string> | null> {
  if (typeof oauthQuery !== "string" || oauthQuery.length === 0 || oauthQuery.length > 16384) return null;
  if (!(await verifyOAuthQueryParams(oauthQuery, env.AUTH_SECRET).catch(() => false))) return null;
  const params = new URLSearchParams(oauthQuery);
  if (params.get("client_id") !== (await workpassClientId(env))) return null;
  const request: Record<string, string> = {};
  for (const key of REQUEST_KEYS) {
    const value = params.get(key);
    if (value) request[key] = value;
  }
  return request;
}

/**
 * What the sign-in screen shows for one remediation. The client renders this
 * as-is: it owns no titles, labels, fields or button text. `action` names the
 * protocol step the primary button performs; the client only implements the
 * protocols themselves (OPAQUE, WebAuthn) and posts to the hrefs given here.
 */
type UiAction = "identify" | "select-authenticator" | "send-code" | "verify-code" | "authenticator-code" | "opaque-password" | "passkey" | "share-location" | "request-link";

interface RemediationUi {
  title: string;
  description?: string;
  badge?: MethodIcon;
  fields: Array<{
    name: string;
    /** code: six digits; last4: the last four digits of a phone number. */
    kind: "email" | "identifier" | "password" | "code" | "last4";
    label: string;
    hint?: string;
    autocomplete: string;
    required: boolean;
  }>;
  options: Array<{ id: string; label: string; description?: string; icon: MethodIcon }>;
  submit?: { label: string };
  action: UiAction;
  alternatives: Array<{
    label: string;
    icon?: "passkey";
    action: "passkey" | "switch-method" | "resend-code" | "cancel" | "skip-location" | "request-link";
    placement: "before" | "after";
    variant: "outline" | "link";
  }>;
  separator?: string;
  messages: typeof OUTCOME_MESSAGES;
}

function ui(partial: Omit<RemediationUi, "fields" | "options" | "alternatives" | "messages"> & Partial<RemediationUi>): RemediationUi {
  return { fields: [], options: [], alternatives: [], messages: OUTCOME_MESSAGES, ...partial };
}

const CANCEL_ALTERNATIVE = {
  label: "로그인 화면으로 돌아가기",
  action: "cancel" as const,
  placement: "after" as const,
  variant: "link" as const,
};

async function baseEnvelope(env: Env, handle: string, expiresAt: string, request?: Record<string, string> | null) {
  const clientId = await workpassClientId(env);
  const origin = new URL(env.AUTH_BASE_URL).origin;
  return {
    version: "1.0.0",
    stateHandle: handle,
    expiresAt,
    intent: "LOGIN",
    cancel: {
      rel: ["create-form"],
      name: "cancel",
      href: `${origin}/idp/idx/cancel`,
      method: "POST",
      produces: ION,
      value: [stateHandleField(handle)],
      accepts: ACCEPTS,
    },
    app: {
      type: "object",
      value: { name: "workpass", label: WORKPASS_CLIENT_NAME, id: clientId },
    },
    authentication: {
      type: "object",
      value: {
        protocol: "OAUTH2.0",
        issuer: { name: organizationName(env), uri: origin },
        request: request ?? { scope: ["openid", "profile", "email", ...WORKPASS_SCOPES].join(" "), response_type: "code" },
      },
    },
  };
}

async function identifyResponse(env: Env, handle: string, expiresAt: string, request?: Record<string, string> | null) {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  // The passkey shortcut exists only while the admin policy allows passkeys.
  const passkeyAllowed = (await policyAuthenticators(env)).includes("webauthn");
  return {
    ...(await baseEnvelope(env, handle, expiresAt, request)),
    remediation: {
      type: "array",
      value: [{
        rel: ["create-form"],
        name: "identify",
        href: `${origin}/idp/idx/identify`,
        method: "POST",
        produces: ION,
        value: [
          formField("identifier", { label: "이메일 또는 로그인 이름", required: true }),
          stateHandleField(handle),
        ],
        accepts: ACCEPTS,
        ui: ui({
          title: "이메일 또는 로그인 이름을 입력하세요",
          action: "identify",
          fields: [{ name: "identifier", kind: "identifier", label: "이메일 또는 로그인 이름", autocomplete: "username webauthn", required: true }],
          submit: { label: "다음" },
          alternatives: passkeyAllowed
            ? [{ label: "패스키로 로그인", icon: "passkey", action: "passkey", placement: "before", variant: "outline" }]
            : [],
          separator: passkeyAllowed ? "또는" : undefined,
        }),
      }],
    },
  };
}

/** Asks the browser to share where it is, when the organization limits sign-in to certain places. */
async function locationResponse(env: Env, handle: string, expiresAt: string, request?: Record<string, string> | null) {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  return {
    ...(await baseEnvelope(env, handle, expiresAt, request)),
    remediation: {
      type: "array",
      value: [{
        rel: ["create-form"],
        name: "verify-location",
        href: `${origin}/api/location/proof`,
        method: "POST",
        produces: ION,
        value: [stateHandleField(handle)],
        accepts: ACCEPTS,
        ui: ui({
          title: "위치를 확인하세요",
          // Read after "<app>에 로그인하려면", as every later step is.
          description: "지정된 장소 근처에 있어야 해요. 위치는 저장하지 않고, 허용된 장소 안인지만 확인해요.",
          action: "share-location",
          submit: { label: "내 위치 공유" },
          alternatives: [{ label: "지금은 건너뛰기", action: "skip-location", placement: "after", variant: "link" }],
        }),
      }],
    },
  };
}

function challengeRemediation(
  origin: string,
  handle: string,
  definition: AuthenticatorDefinition,
  identifier: string,
  canSwitch: boolean,
  withApp = false,
) {
  const switchAlternative = canSwitch
    ? [{ label: "다른 방법으로 확인", action: "switch-method" as const, placement: "after" as const, variant: "link" as const }]
    : [];
  const common = {
    rel: ["create-form"],
    name: "challenge-authenticator",
    relatesTo: ["$.currentAuthenticatorEnrollment"],
    method: "POST",
    produces: ION,
    accepts: ACCEPTS,
  };
  if (definition.key === "webauthn") {
    return {
      ...common,
      href: `${origin}/api/auth/passkey/verify-authentication`,
      value: [
        formField("credentials", { type: "object", required: true, form: { value: [formField("response", { required: true })] } }),
        stateHandleField(handle),
      ],
      ui: ui({
        title: "패스키로 확인",
        description: "등록한 패스키를 사용하세요",
        badge: "passkey",
        action: "passkey",
        submit: { label: "패스키 사용" },
      alternatives: [...switchAlternative, CANCEL_ALTERNATIVE],
      }),
    };
  }
  if (definition.key === "sms" || definition.key === "email") {
    const sms = definition.key === "sms";
    return {
      ...common,
      href: `${origin}/idp/idx/code/send`,
      value: [
        formField("channel", { value: definition.key, visible: false, mutable: false }),
        ...(sms ? [formField("last4", { label: "휴대폰 번호 뒷자리 4자리", required: true })] : []),
        stateHandleField(handle),
      ],
      ui: ui({
        title: definition.displayName,
        // Read after "<app>에 로그인하려면", as every later step is.
        description: sms ? "등록된 휴대폰 번호의 뒷자리를 먼저 입력하세요" : "위의 이메일로 받은 6자리 코드가 필요해요",
        badge: definition.icon,
        action: "send-code",
        fields: sms ? [{ name: "last4", kind: "last4", label: "휴대폰 번호 뒷자리 4자리", autocomplete: "off", required: true }] : [],
        submit: { label: "코드 보내기" },
        alternatives: [...switchAlternative, CANCEL_ALTERNATIVE],
      }),
    };
  }
  // The code goes with the password of the step before, in the same OPAQUE exchange. Whether that
  // password was right is not said here, and every address gets this step alike.
  if (withApp) {
    return {
      ...common,
      href: `${origin}/api/opaque/auth/start`,
      protocol: "opaque",
      value: [formField("authenticatorCode", { label: "6자리 코드", required: true }), stateHandleField(handle)],
      ui: ui({
        title: "추가 인증",
        description: "인증 앱의 6자리 코드를 입력하세요",
        action: "authenticator-code",
        fields: [{
          name: "authenticatorCode", kind: "code", label: "인증 앱의 6자리 코드", autocomplete: "one-time-code", required: true,
          hint: "인증 앱이 없으면 다른 방법을 쓰거나 15분 뒤에 다시 하세요.",
        }],
        submit: { label: "확인" },
        alternatives: [...switchAlternative, CANCEL_ALTERNATIVE],
      }),
    };
  }
  // The password is never sent: the client runs the OPAQUE exchange against
  // this endpoint, which carries protocol messages only.
  return {
    ...common,
    href: `${origin}/api/opaque/auth/start`,
    protocol: "opaque",
    value: [
      formField("identifier", { value: identifier, visible: false, mutable: false }),
      formField("credentials", { type: "object", required: true, form: { value: [formField("passcode", { label: definition.displayName, secret: true })] } }),
      stateHandleField(handle),
    ],
    ui: ui({
      title: "비밀번호 입력",
      description: "계정 비밀번호를 입력하세요",
      badge: "password",
      action: "opaque-password",
      fields: [{ name: "passcode", kind: "password", label: "비밀번호", autocomplete: "current-password", required: true }],
      submit: { label: "확인" },
      alternatives: [
        ...switchAlternative,
        ...(identifier.includes("@") ? [{ label: "비밀번호 설정·재설정 링크 받기", action: "request-link" as const, placement: "after" as const, variant: "link" as const }] : []),
        CANCEL_ALTERNATIVE,
      ],
    }),
  };
}

async function authenticatorResponse(
  env: Env,
  handle: string,
  expiresAt: string,
  identifier: string,
  keys: AuthenticatorKey[],
  options: { selected?: AuthenticatorKey; withApp?: boolean; forceSelect?: boolean; request?: Record<string, string> | null } = {},
) {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const definitions = keys.map((key) => CATALOG[key]);
  const enrollments = definitions.map(enrollmentView);
  const base = await baseEnvelope(env, handle, expiresAt, options.request);

  // One available method needs no choice: go straight to its challenge.
  const currentIndex = options.forceSelect
    ? -1
    : options.selected
      ? definitions.findIndex((definition) => definition.key === options.selected)
      : definitions.length === 1 ? 0 : -1;

  const selectRemediation = {
    rel: ["create-form"],
    name: "select-authenticator-authenticate",
    href: `${origin}/idp/idx/challenge`,
    method: "POST",
    produces: ION,
    value: [
      formField("authenticator", {
        type: "object",
        options: definitions.map((definition, index) => ({
          label: definition.displayName,
          value: {
            form: {
              value: [
                formField("id", { required: true, value: definition.id, mutable: false }),
                formField("methodType", { required: false, value: definition.methodType, mutable: false }),
              ],
            },
          },
          relatesTo: `$.authenticatorEnrollments.value[${index}]`,
        })),
      }),
      stateHandleField(handle),
    ],
    accepts: ACCEPTS,
    ui: ui({
      title: "본인 확인",
      description: "확인 방법을 선택하세요",
      action: "select-authenticator",
      options: definitions.map((definition) => ({
        id: definition.id,
        label: definition.displayName,
        description: definition.description,
        icon: definition.icon,
      })),
      alternatives: [CANCEL_ALTERNATIVE],
    }),
  };

  const remediation = currentIndex >= 0
    ? [challengeRemediation(origin, handle, definitions[currentIndex]!, identifier, definitions.length > 1, options.withApp)]
    : [selectRemediation];

  return {
    ...base,
    remediation: { type: "array", value: remediation },
    ...(currentIndex >= 0
      ? { currentAuthenticatorEnrollment: { type: "object", value: enrollments[currentIndex] } }
      : {}),
    authenticators: { type: "array", value: definitions.map(authenticatorView) },
    authenticatorEnrollments: { type: "array", value: enrollments },
    user: { type: "object", value: { identifier } },
  };
}

function normalizeIdentifier(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const identifier = value.trim().toLowerCase();
  return identifier.length > 0 && identifier.length <= MAX_IDENTIFIER_LENGTH ? identifier : null;
}

async function jsonBody(context: Context<{ Bindings: Env }>): Promise<Record<string, unknown>> {
  try {
    const body = await context.req.json();
    return body && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : {};
  } catch {
    return {};
  }
}

idxRoutes.use("/idp/idx/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});
idxRoutes.use("/api/v1/internal/device/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

idxRoutes.post("/api/v1/internal/device/nonce", async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const expires = Date.now() + NONCE_TTL_MS;
  const random = base64Url(crypto.getRandomValues(new Uint8Array(15)));
  const signature = base64Url((await hmac(context.env, `idx-nonce:${random}:${expires}`)).slice(0, 12));
  return context.json({
    nonce: `${random}.${expires.toString(36)}.${signature}`,
    expiresAt: new Date(expires).toISOString(),
  });
});

const enforceNetwork = (enforceDefaultIpReputation: boolean): MiddlewareHandler<{ Bindings: Env }> => async (context, next) => {
  const pre = await evaluatePreAuthNetworkGate(context.env, context.req.raw, { enforceDefaultIpReputation });
  if (!pre.allowed) {
    const failure = errorBody("접속하신 네트워크에서는 로그인을 진행할 수 없습니다.", 403);
    return context.json(failure.body, failure.status);
  }
  await next();
};
const enforceEntryNetwork = enforceNetwork(true);
/** For a proof under way, as with the password: its own limits count the wrong tries, not the address's record. */
const enforceProofNetwork = enforceNetwork(false);

idxRoutes.post("/idp/idx/introspect", enforceEntryNetwork, async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const body = await jsonBody(context);
  const request = await authorizationRequest(context.env, body.oauthQuery);
  const { handle, expiresAt } = await sealState(context.env, { sid: crypto.randomUUID() });
  // The same for everyone (nothing here depends on an account), so it reveals nothing about one.
  if (body.skipLocation !== true) {
    const policy = await loadLocationPolicy(context.env);
    if (policy.mode === "enforce" && policy.signal !== "network" &&
      !(await evaluateLocation(context.env, { request: context.req.raw, userId: null })).pass) {
      return context.json(await locationResponse(context.env, handle, expiresAt, request));
    }
  }
  return context.json(await identifyResponse(context.env, handle, expiresAt, request));
});

idxRoutes.post("/idp/idx/cancel", async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const { handle, expiresAt } = await sealState(context.env, { sid: crypto.randomUUID() });
  return context.json(await identifyResponse(context.env, handle, expiresAt));
});

idxRoutes.post("/idp/idx/identify", enforceEntryNetwork, async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const body = await jsonBody(context);
  const state = await openState(context.env, body.stateHandle);
  if (!state) {
    const failure = errorBody("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
    return context.json(failure.body, failure.status);
  }
  const identifier = normalizeIdentifier(body.identifier);
  if (!identifier) {
    const failure = errorBody("이메일을 입력하세요.", 400);
    return context.json(failure.body, failure.status);
  }
  const keys = await authenticatorsFor(context.env, identifier);
  const next = await sealState(context.env, { sid: state.sid, identifier });
  return context.json(await authenticatorResponse(context.env, next.handle, next.expiresAt, identifier, keys));
});

idxRoutes.post("/idp/idx/challenge", enforceEntryNetwork, async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const body = await jsonBody(context);
  const state = await openState(context.env, body.stateHandle);
  if (!state?.identifier) {
    const failure = errorBody("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
    return context.json(failure.body, failure.status);
  }
  const keys = await authenticatorsFor(context.env, state.identifier);
  const next = await sealState(context.env, { sid: state.sid, identifier: state.identifier });

  // No authenticator chosen: present the choice again ("try another way").
  const chosen = body.authenticator && typeof body.authenticator === "object"
    ? (body.authenticator as { id?: unknown }).id
    : undefined;
  if (chosen === undefined) {
    return context.json(await authenticatorResponse(context.env, next.handle, next.expiresAt, state.identifier, keys, { forceSelect: true }));
  }
  const withApp = chosen === AFTER_PASSWORD_ID && authenticatorAllowed(context.env);
  const selected = keys.find((key) => CATALOG[key].id === chosen || (withApp && key === "password"));
  if (!selected) {
    const failure = errorBody("사용할 수 없는 로그인 방법입니다.", 400);
    return context.json(failure.body, failure.status);
  }
  return context.json(await authenticatorResponse(context.env, next.handle, next.expiresAt, state.identifier, keys, { selected, withApp }));
});

/** The step that takes a code. For an email address it says the same whether or not one is on its way. */
async function codeResponse(env: Env, sid: string | undefined, identifier: string, code: NonNullable<StatePayload["code"]>) {
  const { handle, expiresAt } = await sealState(env, { sid, identifier, code });
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const sms = code.channel === "sms";
  return {
    ...(await baseEnvelope(env, handle, expiresAt)),
    remediation: {
      type: "array",
      value: [{
        rel: ["create-form"],
        name: "challenge-authenticator",
        href: `${origin}/idp/idx/code/verify`,
        method: "POST",
        produces: ION,
        value: [formField("code", { label: "6자리 코드", required: true }), stateHandleField(handle)],
        accepts: ACCEPTS,
        ui: ui({
          title: "코드 입력",
          description: sms ? "문자로 받은 6자리 코드를 입력하세요" : "이메일로 받은 6자리 코드를 입력하세요",
          badge: code.channel,
          action: "verify-code",
          fields: [{
            name: "code", kind: "code", label: "6자리 코드", autocomplete: "one-time-code", required: true,
            hint: sms ? "문자를 보냈어요. 3분 안에 입력하세요." : "등록된 이메일이면 코드가 가요. 3분 안에 입력하세요.",
          }],
          submit: { label: "확인" },
          alternatives: [
            { label: "코드 다시 받기", action: "resend-code", placement: "after", variant: "link" },
            { label: "다른 방법으로 확인", action: "switch-method", placement: "after", variant: "link" },
            CANCEL_ALTERNATIVE,
          ],
        }),
      }],
    },
    user: { type: "object", value: { identifier } },
  };
}

const sameOrigin = (context: Context<{ Bindings: Env }>) => context.req.header("origin") === new URL(context.env.AUTH_BASE_URL).origin;

idxRoutes.post("/idp/idx/code/send", enforceProofNetwork, async (context) => {
  const { env } = context;
  const refuse = (summary: string, status: 400 | 401 | 429) => {
    const failure = errorBody(summary, status);
    return context.json(failure.body, failure.status);
  };
  if (!sameOrigin(context)) return context.json({ error: "Invalid origin" }, 403);
  if (!(await withinRateLimit(context))) return refuse(OUTCOME_MESSAGES.rate_limited, 429);
  const body = await jsonBody(context);
  const state = await openState(env, body.stateHandle);
  if (!state?.identifier) return refuse("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
  const { identifier } = state;
  // "Send again" repeats the last request; what was typed for it travels in the sealed state.
  const channel = body.channel === undefined ? state.code?.channel : body.channel;
  const last4 = body.channel === undefined ? state.code?.last4 : body.last4;
  if ((channel !== "sms" && channel !== "email") || !(await policyAuthenticators(env)).includes(channel)) {
    return refuse("사용할 수 없는 로그인 방법입니다.", 400);
  }
  if (channel === "sms" && (typeof last4 !== "string" || !/^\d{4}$/.test(last4))) return refuse("휴대폰 번호 뒷자리 4자리를 입력하세요.", 400);
  const locked = await codeLock(env, await identifierKey(env, "login_verify", identifier));
  if (locked) return locked;
  const budget = await loginCodeBudget(env, identifier, requestClientIp(context.req.raw));
  if (!budget) return context.json({ error: OUTCOME_MESSAGES.unavailable }, 503);
  if (!budget.allowed) {
    context.header("Retry-After", String(budget.retryAfter));
    return refuse("코드를 너무 많이 요청했어요. 잠시 후 다시 시도하거나 다른 방법으로 로그인하세요.", 429);
  }

  // The digits must be right to go on. An address without an account, or without a phone, gets the same no, so only
  // someone who knows the digits learns anything; the budget above caps the guesses for one address.
  if (channel === "sms" && body.channel !== undefined) {
    const key = `login_last4:${state.sid}`;
    // Counted before comparing, so that guesses sent at the same time all count.
    const tries = state.sid ? await consumeBudget(env, key, LAST4_TRIES, STATE_TTL_MS * 6) : null;
    if (!tries) return state.sid ? context.json({ error: OUTCOME_MESSAGES.unavailable }, 503) : refuse("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
    const over = () => context.json({ ...errorBody(TOO_MANY_LAST4, 401).body, code: "too_many_misses" }, 401);
    if (!tries.allowed) return over();
    const target = await matchLoginPhone(env, identifier, last4 as string);
    if (!target.matches) {
      await afterAnswer(context, insertAuditEvent(env, {
        id: crypto.randomUUID(), actor_user_id: null, target_user_id: target.userId, event_type: "authentication.code.requested",
        outcome: "failure", request_path: "/idp/idx/code/send", client_ip: edgeClientIp(context.req.raw.headers), event_context: { method: channel, reason: "destination_mismatch" },
      }).catch(() => undefined));
      if (tries.count >= LAST4_TRIES) return over();
      return context.json({ ...errorBody(last4Missed(tries.count), 400).body, code: "last4_mismatch" }, 400);
    }
    await resetBudget(env, key);
  }

  const code = { id: crypto.randomUUID(), channel, ...(channel === "sms" ? { last4: last4 as string } : {}) } satisfies StatePayload["code"];
  await afterAnswer(context, deliverLoginCode(env, { ...code, identifier })
    .catch((error: unknown) => {
      // The person cannot be told; the log and the administrator can.
      console.error("Sign-in code was not delivered", error instanceof Error ? error.message : "unknown error");
      return { userId: null, sent: false };
    })
    .then(({ userId, sent }) => insertAuditEvent(env, {
      id: crypto.randomUUID(), actor_user_id: null, target_user_id: userId, event_type: "authentication.code.requested",
      outcome: sent ? "success" : "failure", request_path: "/idp/idx/code/send", client_ip: edgeClientIp(context.req.raw.headers), event_context: { method: channel },
    })).catch(() => undefined));
  return context.json(await codeResponse(env, state.sid, identifier, code));
});

idxRoutes.post("/idp/idx/code/verify", enforceProofNetwork, async (context) => {
  const { env } = context;
  const refuse = (summary: string, status: 400 | 401 | 429) => {
    const failure = errorBody(summary, status);
    return context.json(failure.body, failure.status);
  };
  if (!sameOrigin(context)) return context.json({ error: "Invalid origin" }, 403);
  if (!(await withinRateLimit(context))) return refuse(OUTCOME_MESSAGES.rate_limited, 429);
  const body = await jsonBody(context);
  const state = await openState(env, body.stateHandle);
  if (!state?.identifier || !state.code) return refuse("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
  const { channel, id } = state.code;
  if (!(await policyAuthenticators(env)).includes(channel)) return refuse("사용할 수 없는 로그인 방법입니다.", 400);
  const code = typeof body.code === "string" ? body.code.trim() : "";
  // Count every well-formed public guess, even for a nonexistent mailbox. A
  // different lock response for an unknown account would disclose membership.
  const check = /^\d{6}$/.test(code) ? await beginCodeCheck(env, await identifierKey(env, "login_verify", state.identifier)) : null;
  if (check instanceof Response) return check;
  const result = check ? await redeemLoginCode(env, { id, identifier: state.identifier, channel, code }) : { ok: false, userId: null };
  if (!result.ok || !result.userId) {
    const locked = await check?.wrong(undefined, result.userId);
    await recordReputationOutcome(env, policyClientIp(context.req.raw), result.userId, false).catch(() => undefined);
    if (locked) return locked;
    return context.json({ ...errorBody(OUTCOME_MESSAGES.code_invalid, 400).body, code: "code_invalid" }, 400);
  }
  await check?.success();

  const { userId } = result;
  const requestPath = "/idp/idx/code/verify";
  const eventType = "authentication.code.login";
  const proof = body.fingerprint as { event_id?: unknown; browser_id?: unknown } | undefined;
  const eventId = proof?.event_id;
  const gate = await evaluateOpaqueLoginGate(env, {
    userId,
    eventId: typeof eventId === "string" && eventId.length > 0 && eventId.length <= 256 ? eventId : null,
    browserId: proof && typeof proof === "object" ? proof.browser_id : undefined,
    request: context.req.raw,
    contextPath: requestPath,
    method: channel,
  });
  if (!gate.allowed) {
    await insertAuditEvent(env, {
      id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId, event_type: eventType,
      outcome: "failure", request_path: requestPath, client_ip: edgeClientIp(context.req.raw.headers), event_context: { method: channel },
    }).catch(() => undefined);
    return context.json({ error: OUTCOME_MESSAGES.denied, code: "denied" }, 403);
  }
  return issueLogin(context, {
    userId, method: channel, gate, rememberMe: body.rememberMe, requestPath, eventType,
    unavailable: () => context.json({ error: OUTCOME_MESSAGES.unavailable }, 503),
  });
});

idxRoutes.post("/idp/idx/request-link", enforceProofNetwork, async (context) => {
  if (!(await withinRateLimit(context))) {
    const failure = errorBody(OUTCOME_MESSAGES.rate_limited, 429);
    return context.json(failure.body, failure.status);
  }
  const body = await jsonBody(context);
  const state = await openState(context.env, body.stateHandle);
  if (!state?.identifier) {
    const failure = errorBody("세션이 만료되었습니다. 처음부터 다시 시도하세요.", 401);
    return context.json(failure.body, failure.status);
  }

  // Account lookup, link issuance and delivery are deferred where Workers
  // provide waitUntil so response behavior does not depend on account state.
  const work = async () => {
    const db = context.env.DB;
    const account = await db.prepare(
      'SELECT id, email, name, COALESCE(banned, 0) AS banned FROM "user" WHERE lower(email) = ? LIMIT 1',
    ).bind(state.identifier).first<{ id: string; email: string; name: string; banned: number }>().catch(() => null);
    try {
      if (account && account.banned !== 1) {
        const locked = await db.prepare(
          "SELECT 1 AS present FROM account_lockdowns WHERE user_id = ? AND lifted_at IS NULL LIMIT 1",
        ).bind(account.id).first<{ present: number }>().catch(() => null);
        // An address a provisioning system wrote and nobody confirmed is not a
        // place to send a password link: whoever controls the provisioning
        // token would otherwise own the account. An administrator's link
        // re-confirms it. Unreadable state counts as unconfirmed.
        const unconfirmed = await db.prepare(
          "SELECT 1 AS present FROM unconfirmed_email_changes WHERE user_id = ? LIMIT 1",
        ).bind(account.id).first<{ present: number }>().catch(() => ({ present: 1 }));
        if (!locked && !unconfirmed && await linkRequestBudget(db, account.id) && transactionEmailAvailable(context.env)) {
          const link = await issueActivationLink({ env: context.env, userId: account.id, actorUserId: account.id, deliveredTo: account.email });
          await sendTransactionEmail(context.env, {
            to: account.email,
            ...passwordLinkMail(context.env, { url: activationUrl(context.env, link.token), minutes: linkMinutes(link), asked: true }),
          });
          await markActivationDelivered(context.env, link.token);
        }
      }
    } catch {
      // Delivery and issuance failures are deliberately indistinguishable to the requester.
    }
    await insertAuditEvent(context.env, {
      id: crypto.randomUUID(), actor_user_id: null, target_user_id: account?.id ?? null,
      event_type: "identity.user.link_requested", outcome: "success",
      request_path: "/idp/idx/request-link", client_ip: edgeClientIp(context.req.raw.headers),
    }).catch(() => undefined);
  };
  const execution = (context as unknown as { executionCtx?: { waitUntil?: (promise: Promise<unknown>) => void } }).executionCtx;
  if (execution?.waitUntil) execution.waitUntil(work());
  else await work();
  return context.json({ sent: true });
});

/** One link per account per hour window, with the first three requests allowed. */
async function linkRequestBudget(db: Env["DB"], userId: string): Promise<boolean> {
  const hour = Math.floor(Date.now() / 3_600_000);
  const row = await db.prepare(
    `INSERT INTO fingerprint_lookup_limits (budget_key, window_start, request_count)
     VALUES (?, ?, 1)
     ON CONFLICT(budget_key) DO UPDATE SET
       request_count = CASE WHEN fingerprint_lookup_limits.window_start = excluded.window_start
                            THEN fingerprint_lookup_limits.request_count + 1 ELSE 1 END,
       window_start = excluded.window_start
     RETURNING request_count`,
  ).bind(`idx:link:${userId}`, hour).first<{ request_count: number }>().catch(() => null);
  return (row?.request_count ?? Number.POSITIVE_INFINITY) <= 3;
}

/** The Fingerprint custom subdomain the browser agent should talk to (https origin only). */
function fingerprintEndpoint(env: Env): string | null {
  const raw = env.FINGERPRINT_ENDPOINT?.trim();
  if (!raw) return null;
  try {
    const url = new URL(raw);
    return url.protocol === "https:" && !url.username && !url.password ? url.origin : null;
  } catch {
    return null;
  }
}

/** Public, non-secret configuration the sign-in screen needs before login. */
idxRoutes.get("/api/config/login", async (context) => {
  let mode: ReturnType<typeof fingerprintMode> = "disabled";
  try {
    mode = fingerprintMode(context.env);
  } catch {
    mode = "disabled";
  }
  const publicKey = context.env.FINGERPRINT_PUBLIC_API_KEY?.trim();
  context.header("Cache-Control", "no-store");
  const [row, logo, fallback] = await Promise.all([
    getApplication(context.env, WORKPASS_SLUG).catch(() => null),
    organizationLogo(context.env),
    mode !== "disabled" && publicKey ? fallbackState(context.env).then((state) => state.active, () => false) : false,
  ]);
  return context.json({
    app: {
      id: await workpassClientId(context.env),
      name: WORKPASS_CLIENT_NAME,
      signInTitle: `${WORKPASS_CLIENT_NAME}에 로그인`,
      icon: (row ? iconDisplayPath(row) : null) ?? "/workpass.svg",
    },
    organization: { name: organizationName(context.env), logo },
    login: { passkey: passkeyAllowed(context.env), keepSignedIn: keepSignedInAllowed(context.env) },
    fingerprint: mode !== "disabled" && publicKey
      ? {
          publicKey, region: context.env.FINGERPRINT_REGION ?? "us", endpoint: fingerprintEndpoint(context.env),
          // The month's allowance is used up by the server's own count, or an administrator said so.
          ...(fallback ? { fallback: true } : {}),
        }
      : null,
  });
});

/**
 * The page tells that Fingerprint refused an identification for plan or rate
 * reasons. Only counted, for the administrators: it never switches the
 * fallback on, since whoever wants to skip the check would say just this.
 */
idxRoutes.post("/api/config/login/device-check-refused", async (context) => {
  context.header("Cache-Control", "no-store");
  if (!sameOrigin(context)) return context.json({ error: "Invalid origin" }, 403);
  if (fingerprintMode(context.env) === "disabled") return context.body(null, 204);
  const body = await context.req.json<{ code?: unknown }>().catch(() => null);
  const code = typeof body?.code === "string" ? body.code : "";
  const kind = QUOTA_CODES.has(code) ? "quota" : RATE_CODES.has(code) ? "rate" : null;
  if (!kind) return context.json({ error: "Unknown code" }, 400);
  const budget = await consumeBudget(context.env, `device_check_refused:${edgeClientIp(context.req.raw.headers) ?? "local"}`, 3, 60 * 60_000);
  if (budget?.allowed) await recordRefusal(context.env, kind).catch(() => undefined);
  return context.body(null, 204);
});
