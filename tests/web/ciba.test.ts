import { afterEach, describe, expect, test } from "bun:test";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import { approval, approvalText, askedBy, cibaSearch, ENDED, endedBy, failedBy, fetchPending, roughlyLeft, secondsLeft, sendDecision, TROUBLE } from "../../web/src/features/approvals/ciba";
import { answerText, MissingKey, type KeyStore } from "../../web/src/lib/push-device";
import { cibaApprovalMessage } from "../../src/oauth/ciba";
import { decodeBase64url } from "../../src/mfa/push-store";

const ID = "a1".repeat(32);
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

function answering(status: number, body: unknown) {
  const calls: Array<{ path: string; method: string; body: unknown }> = [];
  globalThis.fetch = (async (path: string, init: RequestInit = {}) => {
    calls.push({ path, method: init.method ?? "GET", body: init.body ? JSON.parse(String(init.body)) : null });
    return Response.json(body, { status });
  }) as unknown as typeof fetch;
  return calls;
}

describe("the request in the address", () => {
  test("only a whole id counts; anything else shows every request", () => {
    expect(cibaSearch({ request: ID, other: "x" })).toEqual({ request: ID });
    for (const request of [undefined, 47, "", ID.slice(1), `${ID}0`, ID.toUpperCase(), `${ID}\n`, "g".repeat(64), [ID]]) expect(cibaSearch({ request })).toEqual({});
  });
});

describe("the approval", () => {
  const keysWith = (id: string, key: CryptoKey): KeyStore => ({
    get: async (asked) => (asked === id ? key : undefined), put: async () => {}, remove: async () => {}, ids: async () => [id],
  });

  test("signs what the server checks, and nothing the sign-in push answer could stand for", () => {
    expect(approvalText(ID, "47")).toBe(cibaApprovalMessage(ID, "47"));
    expect(approvalText(ID, "47")).toBe(`workpass:ciba:v1:${ID}:approve:47`);
    expect(answerText({ id: ID, nonce: "n" }, 47)).not.toBe(approvalText(ID, "47"));
    expect(answerText({ id: ID, nonce: "n" }, 47).startsWith("workpass:ciba:")).toBe(false);
  });

  test("is this device's signature of the request and the number tapped", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const decision = await approval(ID, "47", "phone", keysWith("phone", pair.privateKey));
    expect(decision).toMatchObject({ decision: "approve", number: "47", deviceId: "phone" });
    if (decision.decision !== "approve") throw new Error("not an approval");
    const signature = decodeBase64url(decision.signature)!;
    expect(signature).toHaveLength(64);
    const verify = (text: string) => crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pair.publicKey, signature as BufferSource, new TextEncoder().encode(text));
    expect(await verify(cibaApprovalMessage(ID, "47"))).toBe(true);
    expect(await verify(cibaApprovalMessage(ID, "48"))).toBe(false);
  });

  test("a browser without the device's key cannot approve, and is told so", async () => {
    const error = await approval(ID, "47", "elsewhere", { get: async () => undefined, put: async () => {}, remove: async () => {}, ids: async () => [] }).catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(MissingKey);
    expect(failedBy(error)).toEqual({ trouble: "device" });
  });
});

describe("answers", () => {
  test("approving sends the number tapped with the device's signature, rejecting sends neither", async () => {
    const calls = answering(200, { status: "approved" });
    expect(endedBy(await sendDecision(ID, { decision: "approve", number: "47", deviceId: "phone", signature: "sig" }))).toBe("approved");
    await sendDecision(ID, { decision: "deny" });
    expect(calls).toEqual([
      { path: "/api/ciba/decide", method: "POST", body: { request: ID, decision: "approve", number: "47", deviceId: "phone", signature: "sig" } },
      { path: "/api/ciba/decide", method: "POST", body: { request: ID, decision: "deny" } },
    ]);
  });

  test("a wrong number is told apart from a rejection, and neither says that someone was signed in", () => {
    expect(endedBy({ status: "denied", reason: "wrong_number" })).toBe("wrong_number");
    expect(endedBy({ status: "denied" })).toBe("denied");
    for (const how of ["denied", "wrong_number"] as const) expect(ENDED[how].text).toContain("로그인되지 않았어요");
    // The request needs only the address, so the password is not said to be known.
    expect(ENDED.denied.text).not.toContain("비밀번호");
  });

  test("only 409 ends the request; every other failure leaves it open and says why", async () => {
    const failure = async (status: number, body: unknown) => {
      answering(status, body);
      return failedBy(await sendDecision(ID, { decision: "approve", number: "47", deviceId: "phone", signature: "sig" }).catch((error: unknown) => error));
    };
    expect(await failure(409, { error: "invalid_request" })).toEqual({ ended: "gone" });
    expect(await failure(400, { error: "invalid_request" })).toEqual({ trouble: "number" });
    expect(await failure(401, { error: "invalid_request" })).toEqual({ trouble: "signed_out" });
    expect(await failure(403, { error: "access_denied", reason: "mfa_required" })).toEqual({ trouble: "mfa" });
    expect(await failure(403, { error: "access_denied", reason: "step_up_required" })).toEqual({ trouble: "mfa" });
    expect(await failure(403, { error: "access_denied", reason: "approval_device_required" })).toEqual({ trouble: "device" });
    expect(await failure(403, { error: "access_denied", reason: "invalid_device_signature" })).toEqual({ trouble: "device" });
    expect(await failure(403, { error: "access_denied" })).toEqual({ trouble: "refused" });
    expect(await failure(403, "blocked")).toEqual({ trouble: "refused" });
    expect(await failure(503, null)).toEqual({ trouble: "unavailable" });
    expect(failedBy(new NetworkError("down"))).toEqual({ trouble: "offline" });
    expect(failedBy(new Error("odd"))).toEqual({ trouble: "unavailable" });
  });

  test("the feature being off is a 404", async () => {
    answering(404, "404 Not Found");
    const error = await fetchPending().catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(404);
  });
});

describe("the time left", () => {
  const request = { expiresAt: 1_000_000 };
  test("counts down to zero and stays there", () => {
    const since = 1_000_000 - 200_000;
    expect([0, 500, 1_000, 199_001, 200_000, 260_000].map((passed) => secondsLeft(request, since, since + passed))).toEqual([200, 200, 199, 1, 0, 0]);
  });

  test("a clock that cannot be right shows no countdown", () => {
    expect(secondsLeft(request, 1_000_000 + 60_000, 1_000_000 + 60_000)).toBeNull();
    expect(secondsLeft(request, 1_000_000 - 900_000, 1_000_000 - 900_000)).toBeNull();
    expect(secondsLeft({ expiresAt: NaN }, 0, 0)).toBeNull();
    // A few seconds behind the server is ordinary.
    expect(secondsLeft(request, 1_000_000 - 303_000, 1_000_000 - 303_000)).toBe(300);
  });

  test("is told roughly to a screen reader", () => {
    expect([300, 170, 60, 59, 0].map(roughlyLeft)).toEqual(["약 5분 남음", "약 3분 남음", "약 1분 남음", "1분 안에 끝나요", "1분 안에 끝나요"]);
  });
});

test("the texts follow the house style", () => {
  expect(askedBy("Stripe")).toBe("Stripe가 로그인 승인을 요청했어요");
  expect(askedBy("매장 단말")).toBe("매장 단말이 로그인 승인을 요청했어요");
  for (const { title, text } of [...Object.values(ENDED), ...Object.values(TROUBLE)]) {
    expect(`${title} ${text}`).not.toMatch(/[!！]|습니다/);
    expect(title).toMatch(/요$/);
  }
});
