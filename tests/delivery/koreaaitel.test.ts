import { afterEach, beforeEach, describe, expect, mock, spyOn, test } from "bun:test";
import type { Env } from "../../src/env";
import {
  checkKoreaAiTelVerification,
  createKoreaAiTelVerification,
  KoreaAiTelError,
} from "../../src/sms/koreaaitel";

const URL = "https://api.koreaaitel.com/v2/verifications";
const RECIPIENT = "01012345678";
const VERIFICATION_ID = "VE1a2b3c4d5e6f7a8b";
const CODE = "012345";
const API_KEY = "unit-test-key";
const ENV = { KAT_API_KEY: API_KEY, ORGANIZATION_NAME: "테스트 조직" } as Env;
const TTL_SECONDS = 180;

const realFetch = globalThis.fetch;
const fetchMock = mock((_input: string, _init: RequestInit): Promise<Response> => {
  throw new Error("Unexpected fetch");
});

beforeEach(() => {
  fetchMock.mockClear();
  globalThis.fetch = fetchMock as unknown as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
});

function reply(status: number, body: unknown, headers?: HeadersInit): void {
  fetchMock.mockResolvedValueOnce(Response.json(body, { status, headers }));
}

function pending() {
  return {
    verificationId: VERIFICATION_ID,
    channel: "sms",
    status: "pending",
    to: RECIPIENT,
    codeLength: 6,
    expiresAt: new Date(Date.now() + TTL_SECONDS * 1_000).toISOString(),
  };
}

function create(to = RECIPIENT, ttlSeconds = TTL_SECONDS, env = ENV) {
  return createKoreaAiTelVerification(env, to, ttlSeconds);
}

function check(verificationId = VERIFICATION_ID, code = CODE, env = ENV) {
  return checkKoreaAiTelVerification(env, verificationId, code);
}

describe("KoreaAiTel verification creation", () => {
  test("sends the expected request with a normalized recipient and optional sender", async () => {
    const result = { ...pending(), to: "+82 10-1234-5678" };
    reply(201, result);
    const env = { ...ENV, KAT_VERIFY_FROM: " 07052358010 " };

    await expect(create(" +82 10-1234-5678 ", TTL_SECONDS, env)).resolves.toEqual({
      verificationId: VERIFICATION_ID,
      expiresAt: Date.parse(result.expiresAt),
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(URL);
    expect(init.method).toBe("POST");
    expect(init.redirect).toBe("manual");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    expect(new Headers(init.headers).get("Authorization")).toBe(`Bearer ${API_KEY}`);
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(JSON.parse(String(init.body))).toEqual({
      to: RECIPIENT,
      channel: "sms",
      codeLength: 6,
      ttlSeconds: TTL_SECONDS,
      templateVariables: { "서비스명": "테스트 조직" },
      from: "07052358010",
    });
  });

  test("accepts domestic formatting and an expiry with a UTC offset", async () => {
    const expiresAt = Date.now() + TTL_SECONDS * 1_000;
    const offsetDate = new Date(expiresAt + 9 * 60 * 60 * 1_000).toISOString().replace("Z", "+09:00");
    reply(201, { ...pending(), expiresAt: offsetDate });

    await expect(create("010-1234-5678")).resolves.toEqual({ verificationId: VERIFICATION_ID, expiresAt });
    expect(JSON.parse(String(fetchMock.mock.calls[0]![1].body))).not.toHaveProperty("from");
  });

  test("rejects malformed and mismatched creation responses", async () => {
    for (const overrides of [
      { verificationId: undefined },
      { verificationId: "../wrong" },
      { status: "failed" },
      { channel: "call" },
      { to: "+821087654321" },
      { codeLength: 4 },
      { expiresAt: undefined },
      { expiresAt: Date.now() + 60_000 },
      { expiresAt: "not a timestamp" },
      { expiresAt: new Date(Date.now() - 1_000).toISOString() },
      { expiresAt: new Date(Date.now() + 600_000).toISOString() },
    ]) {
      reply(201, { ...pending(), ...overrides });
      await expect(create()).rejects.toThrow(KoreaAiTelError);
    }

    for (const status of [200, 302, 502]) {
      reply(status, pending());
      await expect(create()).rejects.toThrow(`HTTP ${status}`);
    }
  });
});

describe("KoreaAiTel code checking", () => {
  test("checks the specific verification and preserves leading zeroes", async () => {
    reply(200, { verificationId: VERIFICATION_ID, valid: true, status: "verified" });

    await expect(check(VERIFICATION_ID, "012-345")).resolves.toBe("verified");
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${URL}/${VERIFICATION_ID}/check`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ code: CODE });
  });

  test("reports wrong and terminal results from the documented responses", async () => {
    reply(200, { verificationId: VERIFICATION_ID, valid: false, status: "pending" });
    await expect(check()).resolves.toBe("wrong");

    reply(404, { code: "verification_not_found" });
    await expect(check()).resolves.toBe("expired");

    for (const code of ["verification_expired", "already_verified"]) {
      reply(422, { code });
      await expect(check()).resolves.toBe("expired");
    }

    reply(422, { code: "max_attempts_reached" });
    await expect(check()).resolves.toBe("exhausted");
  });

  test("rejects malformed, contradictory and mismatched checking responses", async () => {
    for (const body of [
      null,
      [],
      { valid: true, status: "verified" },
      { verificationId: "VEwrong", valid: true, status: "verified" },
      { verificationId: "VEwrong", valid: false, status: "pending" },
      { verificationId: VERIFICATION_ID, valid: "true", status: "verified" },
      { verificationId: VERIFICATION_ID, valid: false, status: "verified" },
      { verificationId: VERIFICATION_ID, valid: true, status: "pending" },
    ]) {
      reply(200, body);
      await expect(check()).rejects.toThrow(KoreaAiTelError);
    }

    reply(201, { verificationId: VERIFICATION_ID, valid: true, status: "verified" });
    await expect(check()).rejects.toThrow("HTTP 201");

    reply(422, { code: "check_not_supported" });
    await expect(check()).rejects.toThrow("HTTP 422");
  });
});

describe("KoreaAiTel request failures", () => {
  test("rejects invalid configuration and inputs before fetch", async () => {
    for (const env of [{} as Env, { ...ENV, KAT_API_KEY: " " }, { ...ENV, KAT_API_KEY: "bad\r\nkey" }]) {
      await expect(create(RECIPIENT, TTL_SECONDS, env)).rejects.toThrow("API key is missing or invalid");
      await expect(check(VERIFICATION_ID, CODE, env)).rejects.toThrow("API key is missing or invalid");
    }
    for (const number of ["+1 212-555-0123", "07052358010", "+8201012345678", "01012345678#123"]) {
      await expect(create(number)).rejects.toThrow("recipient");
    }
    for (const ttl of [59, 601, 60.5, NaN]) {
      await expect(create(RECIPIENT, ttl)).rejects.toThrow("TTL");
    }
    await expect(check("../other", CODE)).rejects.toThrow("verification ID");
    await expect(check(VERIFICATION_ID, "12345")).rejects.toThrow("verification code");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test("reports the cooldown on 429 without retrying or trusting arbitrary header text", async () => {
    reply(429, { error: API_KEY }, { "Retry-After": "42" });
    await expect(create()).rejects.toMatchObject({ name: "KoreaAiTelError", retryAfterSeconds: 42 });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    for (const headers of [undefined, { "Retry-After": "-1" }, { "Retry-After": "1e3" }, { "Retry-After": API_KEY }]) {
      reply(429, { error: CODE }, headers);
      await expect(check()).rejects.toMatchObject({ name: "KoreaAiTelError", retryAfterSeconds: undefined });
    }
    expect(fetchMock).toHaveBeenCalledTimes(5);
  });

  test("sanitizes HTTP, transport and JSON failures", async () => {
    const sensitive = `${API_KEY} ${RECIPIENT} ${VERIFICATION_ID} ${CODE}`;
    const assertSanitized = async (request: Promise<unknown>, message: string) => {
      await expect(request).rejects.toThrow(KoreaAiTelError);
      const error = await request.catch((reason: unknown) => reason) as Error;
      expect(error.message).toBe(message);
      expect(error.cause).toBeUndefined();
    };

    reply(401, { error: sensitive });
    await assertSanitized(check(), "KoreaAiTel check failed (HTTP 401)");

    fetchMock.mockRejectedValueOnce(new Error(sensitive));
    await assertSanitized(create(), "KoreaAiTel request failed");

    fetchMock.mockResolvedValueOnce(new Response(sensitive, { status: 201 }));
    await assertSanitized(create(), "Invalid KoreaAiTel response");
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  test("uses a five-second abort timeout and sanitizes the resulting error", async () => {
    const controller = new AbortController();
    const timeout = spyOn(AbortSignal, "timeout").mockReturnValue(controller.signal);
    try {
      fetchMock.mockImplementationOnce((_url, init) => new Promise((_resolve, reject) => {
        init.signal!.addEventListener("abort", () => reject(init.signal!.reason), { once: true });
      }));
      const request = create();
      controller.abort(new Error(API_KEY));
      await expect(request).rejects.toThrow("KoreaAiTel request failed");
      expect(timeout).toHaveBeenCalledWith(5_000);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      timeout.mockRestore();
    }
  });
});
