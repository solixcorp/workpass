import type { Env } from "../env";
import { organizationName } from "../settings/registry";
import { normalizePhoneNumber } from "../users/profile";

const VERIFICATIONS_URL = "https://api.koreaaitel.com/v2/verifications";
const ACCOUNTS_URL = "https://api.koreaaitel.com/v1/accounts";
/** What an account ID looks like: it becomes part of an address. */
export const KOREAAITEL_ACCOUNT_ID = /^[a-z0-9_-]{1,64}$/i;
const REQUEST_TIMEOUT_MS = 5_000;
const EXPIRY_CLOCK_SKEW_MS = 5_000;
const VERIFICATION_ID = /^[a-z0-9_-]{1,128}$/i;
const DATE_TIME = /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/i;

export class KoreaAiTelError extends Error {
  /** `code` is the provider's own machine-readable reason, where it gave one. */
  constructor(message: string, public readonly code?: string) {
    super(message);
    this.name = "KoreaAiTelError";
  }
}

export class KoreaAiTelRateLimitError extends KoreaAiTelError {
  constructor(public readonly retryAfterSeconds?: number) {
    super("KoreaAiTel rate limit reached");
  }

  get headers() {
    return this.retryAfterSeconds === undefined ? undefined : { "Retry-After": String(this.retryAfterSeconds) };
  }
}

function domesticMobile(value: unknown): string | undefined {
  const number = normalizePhoneNumber(value);
  if (!number) return undefined;
  const local = number.startsWith("+82") ? `0${number.slice(3)}` : number;
  return /^010\d{8}$/.test(local) ? local : undefined;
}

function parseExpiry(value: unknown): number {
  const date = typeof value === "string" ? DATE_TIME.exec(value) : null;
  if (!date) return NaN;

  // Date.parse can normalize impossible calendar dates into the next month.
  const [, year, month, day] = date;
  if (Number(day) > new Date(Date.UTC(Number(year), Number(month), 0)).getUTCDate()) return NaN;
  return Date.parse(date[0]);
}

async function post(env: Env, url: string, body: Record<string, unknown>): Promise<Response> {
  const configuredKey = env.KAT_API_KEY;
  const key = typeof configuredKey === "string" ? configuredKey.trim() : "";
  if (!/^[a-z0-9._~+/-]+=*$/i.test(key)) throw new KoreaAiTelError("KoreaAiTel API key is missing or invalid");

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new KoreaAiTelError("KoreaAiTel request failed");
  }

  if (response.status === 429) {
    const header = response.headers.get("Retry-After");
    const delay = header && /^\d+$/.test(header) ? Number(header) : NaN;
    throw new KoreaAiTelRateLimitError(Number.isSafeInteger(delay) ? delay : undefined);
  }
  return response;
}

async function readResponse(response: Response): Promise<Record<string, unknown>> {
  const body: unknown = await response.json().catch(() => null);
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new KoreaAiTelError("Invalid KoreaAiTel response");
  }
  return body as Record<string, unknown>;
}

export async function createKoreaAiTelVerification(
  env: Env,
  to: string,
  ttlSeconds: number,
): Promise<{ verificationId: string; expiresAt: number }> {
  const number = domesticMobile(to);
  if (!number) throw new KoreaAiTelError("Invalid KoreaAiTel recipient");
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 60 || ttlSeconds > 600) {
    throw new KoreaAiTelError("Invalid KoreaAiTel verification TTL");
  }

  const configuredFrom = env.KAT_VERIFY_FROM;
  if (configuredFrom !== undefined && typeof configuredFrom !== "string") {
    throw new KoreaAiTelError("Invalid KoreaAiTel sender configuration");
  }
  const from = configuredFrom?.trim();
  const response = await post(env, VERIFICATIONS_URL, {
    to: number,
    channel: "sms",
    codeLength: 6,
    ttlSeconds,
    templateVariables: { "서비스명": organizationName(env) },
    ...(from ? { from } : {}),
  });
  if (response.status !== 201) throw new KoreaAiTelError(`KoreaAiTel create failed (HTTP ${response.status})`);

  const result = await readResponse(response);
  const { verificationId } = result;
  const expiresAt = parseExpiry(result.expiresAt);
  const now = Date.now();
  if (
    typeof verificationId !== "string" || !VERIFICATION_ID.test(verificationId) ||
    result.status !== "pending" || result.channel !== "sms" || domesticMobile(result.to) !== number ||
    (result.codeLength !== undefined && result.codeLength !== 6) ||
    !Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > now + ttlSeconds * 1_000 + EXPIRY_CLOCK_SKEW_MS
  ) {
    throw new KoreaAiTelError("Invalid KoreaAiTel create response");
  }
  return { verificationId, expiresAt };
}

export async function checkKoreaAiTelVerification(
  env: Env,
  verificationId: string,
  code: string,
): Promise<"verified" | "wrong" | "expired" | "exhausted"> {
  if (typeof verificationId !== "string" || !VERIFICATION_ID.test(verificationId)) {
    throw new KoreaAiTelError("Invalid KoreaAiTel verification ID");
  }
  const digits = typeof code === "string" ? code.replace(/[\s-]/g, "") : "";
  if (!/^\d{6}$/.test(digits)) throw new KoreaAiTelError("Invalid KoreaAiTel verification code");

  const response = await post(env, `${VERIFICATIONS_URL}/${verificationId}/check`, { code: digits });
  if (response.status === 404) return "expired";
  if (response.status === 422) {
    const result = await readResponse(response);
    if (result.code === "max_attempts_reached") return "exhausted";
    if (result.code === "verification_expired" || result.code === "already_verified") return "expired";
  }
  if (response.status !== 200) throw new KoreaAiTelError(`KoreaAiTel check failed (HTTP ${response.status})`);

  const result = await readResponse(response);
  if (result.verificationId === verificationId) {
    if (result.valid === true && result.status === "verified") return "verified";
    if (result.valid === false && result.status === "pending") return "wrong";
  }
  throw new KoreaAiTelError("Invalid KoreaAiTel check response");
}

/**
 * One general message (an alert, a test). The type is left out, so a text over 90 bytes goes as LMS instead of
 * being refused. https://platform.koreaaitel.com/docs/api/messages/sendMessage
 */
export async function sendKoreaAiTelMessage(env: Env, to: string, text: string): Promise<void> {
  const number = domesticMobile(to);
  if (!number) throw new KoreaAiTelError("Invalid KoreaAiTel recipient");
  const account = env.KAT_ACCOUNT_ID?.trim() ?? "";
  if (!KOREAAITEL_ACCOUNT_ID.test(account)) throw new KoreaAiTelError("KoreaAiTel account ID is missing or invalid");
  const from = (env.SMS_FROM ?? "").replace(/[\s-]/g, "");
  const response = await post(env, `${ACCOUNTS_URL}/${account}/messages`, { To: number, From: from, Body: text });
  const body = (await response.json().catch(() => null)) as { status?: unknown; code?: unknown; failureCode?: unknown } | null;
  const reason = response.status === 201 ? body?.failureCode : body?.code;
  const code = typeof reason === "string" && /^[a-z0-9_]{1,64}$/i.test(reason) ? reason : undefined;
  if (response.status !== 201) throw new KoreaAiTelError(`KoreaAiTel message failed with status ${response.status}`, code);
  if (body?.status !== "queued" && body?.status !== "sent") throw new KoreaAiTelError("KoreaAiTel message was not accepted", code);
}
