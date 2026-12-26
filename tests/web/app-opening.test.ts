import { describe, expect, test } from "bun:test";
import { AnswerFailed, appOpeningFrom, appOpeningPage, CheckStuck, openingLeft, openingRefusal, passOpening, sameFactor, throughCheck, type FactorStage, type Steps } from "../../web/src/lib/app-opening";
import { ApiError, NetworkError } from "../../web/src/lib/api";

const id = "0b0c4a3e-1111-4222-8333-444455556666";
const path = `/api/security/app-openings/${id}`;
const refuse = (status: number, body: unknown) => new ApiError(status, "raw", body);
const factor = (over: Partial<FactorStage> = {}) =>
  ({ state: "mfa_required", bindFactor: true, expiresAt: "", ui: {}, ...over }) as FactorStage;

/** The server's answers, in order; an error is thrown. Everything the walk does is written down. */
function server(...answers: unknown[]) {
  const did: string[] = [];
  let now = 0;
  const steps: Steps = {
    call: async (address, init) => {
      did.push(`${init?.method ?? "GET"} ${address.replace(path, "")}${init?.body ? ` ${init.body as string}` : ""}`.trim());
      const answer = answers.length > 1 ? answers.shift() : answers[0];
      if (answer instanceof Error) throw answer;
      return answer as never;
    },
    event: async () => (did.push("event"), "event-1"),
    openId: async () => (did.push("open id"), "0123456789abcdef0123456789abcdef"),
    go: (address) => void did.push(`go ${address}`),
    wait: async (ms) => void (now += ms),
    now: () => now,
  };
  return { did, walk: (signal = new AbortController().signal) => passOpening(id, signal, steps) };
}
const ready = { state: "ready", delivery: "navigate", resumeUrl: `${path}/resume` };

describe("passing through to an app", () => {
  test("the check is submitted once and the browser goes on once", async () => {
    const { did, walk } = server({ state: "device_required", fingerprint: false }, ready);
    expect(await walk()).toEqual({ at: "leaving" });
    expect(did).toEqual(["GET", 'POST  {"fingerprintEventId":null}', `go ${path}/resume`]);
  });

  test("a device event is made only when the server wants one", async () => {
    const { did, walk } = server({ state: "device_required", fingerprint: true }, ready);
    await walk();
    expect(did).toEqual(["GET", "event", 'POST  {"fingerprintEventId":"event-1"}', `go ${path}/resume`]);
  });

  test("in the server's fallback the open-source id is sent instead, and no event is made", async () => {
    const { did, walk } = server({ state: "device_required", fingerprint: false, openSource: true }, ready);
    await walk();
    expect(did).toEqual(["GET", "open id", 'POST  {"fingerprintEventId":null,"browserId":"0123456789abcdef0123456789abcdef"}', `go ${path}/resume`]);
  });

  test("a check that runs elsewhere is waited for, but not for ever", async () => {
    const busy = refuse(409, { state: "checking" });
    const { did, walk } = server({ state: "device_required", fingerprint: false }, busy, busy, ready);
    expect(await walk()).toEqual({ at: "leaving" });
    expect(did.filter((step) => step.startsWith("POST"))).toHaveLength(1);
    await expect(server(busy).walk()).rejects.toBeInstanceOf(CheckStuck);
  });

  test("a server that keeps asking for the check does not get it twice", async () => {
    const { did, walk } = server({ state: "device_required", fingerprint: false });
    await expect(walk()).rejects.toBeInstanceOf(CheckStuck);
    expect(did.filter((step) => step.startsWith("POST"))).toHaveLength(1);
  });

  test("a used-up lookup budget is waited out and the check sent again, not refused", async () => {
    const busy = (seconds: string) =>
      new ApiError(429, "raw", { state: "device_required", error: "device_check_rate_limited", fingerprint: true }, new Headers({ "Retry-After": seconds }));
    const first = { state: "device_required", fingerprint: true };
    const { did, walk } = server(first, busy("7"), first, ready);
    expect(await walk()).toEqual({ at: "leaving" });
    expect(did).toEqual(["GET", "event", 'POST  {"fingerprintEventId":"event-1"}', "GET", "event", 'POST  {"fingerprintEventId":"event-1"}', `go ${path}/resume`]);
    // A wait longer than the screen can sensibly hold, or one that keeps coming back, ends as a retry.
    await expect(server(first, busy("120")).walk()).rejects.toBeInstanceOf(ApiError);
    const again = server(first, busy("5"));
    await expect(again.walk()).rejects.toBeInstanceOf(ApiError);
    expect(again.did.length).toBeLessThanOrEqual(2 + 3 + 1);
    const refusal = openingRefusal(busy("30"));
    expect(refusal.way).toBe("retry");
    expect(refusal.wait).toBe(30);
  });

  test("the place is asked for on its own page, the factor on this one", async () => {
    const place = server({ state: "device_required", fingerprint: false }, { state: "location_required", verificationUrl: `/location?redirect=x` });
    expect(await place.walk()).toEqual({ at: "leaving" });
    expect(place.did.at(-1)).toBe("go /location?redirect=x");
    const stage = factor();
    expect(await server(stage).walk()).toEqual({ at: "factor", stage });
  });

  test("an approval is sent once, and its failure is not one of the check", async () => {
    const json = { ...ready, delivery: "json" };
    const { did, walk } = server(json, { status: "approved" });
    expect(await walk()).toEqual({ at: "answered", answer: { status: "approved" } });
    expect(did).toEqual(["GET", "POST /resume {}"]);
    await expect(server(json, refuse(409, {})).walk()).rejects.toBeInstanceOf(AnswerFailed);
  });

  test("a held JSON submission can ask for location again without having issued an answer", async () => {
    const verificationUrl = `/location?${new URLSearchParams({ redirect: `/verify-device?opening=${id}` })}`;
    const { did, walk } = server({ ...ready, delivery: "json" }, refuse(428, { state: "location_required", verificationUrl }));
    expect(await walk()).toEqual({ at: "leaving" });
    expect(did).toEqual(["GET", "POST /resume {}", `go ${verificationUrl}`]);
  });

  test("a page that is gone sends nothing more, and no other site is ever opened", async () => {
    const gone = new AbortController();
    gone.abort();
    const { did, walk } = server({ state: "device_required", fingerprint: false }, ready);
    await expect(walk(gone.signal)).rejects.toThrow();
    expect(did).toEqual(["GET"]);
    for (const resumeUrl of ["https://evil.example/", "//evil.example/", "/\\evil.example"]) {
      await expect(server({ ...ready, resumeUrl }).walk()).rejects.toThrow("Unexpected address");
    }
  });

  test("the same question after an answer is told from the next one", () => {
    const session = factor({ bindFactor: false, session: true });
    expect(sameFactor(session, session)).toBe(true);
    expect(sameFactor(session, factor({ bindFactor: false }))).toBe(false);
    expect(sameFactor(factor({ bindFactor: false }), factor())).toBe(false);
  });

  test("a wrong clock does not end the opening early", () => {
    const now = Date.parse("2026-12-24T10:00:00Z");
    expect(openingLeft("2026-12-24T10:02:00Z", now)).toBe(120_000);
    expect(openingLeft("2026-12-24T09:00:00Z", now)).toBe(300_000);
    expect(openingLeft("2026-12-24T12:00:00Z", now)).toBe(300_000);
  });
});

describe("what a refusal says", () => {
  const denied = (error: string, fix?: string) => openingRefusal(refuse(403, { state: "denied", error, fix }));
  const CODES = ["invalid_request", "session_required", "session_network_changed", "invalid_origin", "opening_mismatch", "mfa_unavailable", "location_denied", "device_posture_denied",
    "device_risk_denied", "interaction_required", "opening_incomplete", "opening_policy_changed", "opening_expired", "device_verification_required", "too_many_openings", "verification_unavailable", "something_new"];

  test("every code reads as a Korean sentence, never as the code", () => {
    for (const code of CODES) {
      const { title, text } = denied(code);
      expect(title).toMatch(/[가-힣]/);
      expect(`${title} ${text}`).not.toMatch(/_|undefined|raw/);
    }
  });

  test("the signal that was found decides what to do about it", () => {
    expect(denied("location_denied", "outside").text).toContain("회사 네트워크");
    expect(denied("location_denied", "needs_browser").text).toContain("위치 권한");
    expect(denied("location_denied", "no_places").text).toContain("관리자");
    expect(denied("device_posture_denied", "disk_not_encrypted").text).toContain("디스크 암호화");
    expect(denied("device_posture_denied", "device_not_managed").text).toContain("등록된 기기가 아니에요");
    expect(denied("device_risk_denied").text).toContain("VPN이나 프록시를 끄고 일반 창에서");
    expect(denied("device_risk_denied", "unchecked")).toMatchObject({ title: "기기를 확인하지 못했어요", way: "apps", text: expect.stringContaining("광고 차단 프로그램") });
    expect(denied("device_risk_denied", "developer_tools_detected")).toEqual(denied("device_risk_denied"));
    expect(denied("device_risk_denied", "bot_detected").text).not.toMatch(/봇|bot/);
    // A signal of another check means nothing here.
    expect(denied("location_denied", "vpn_detected").text).toBe(denied("location_denied").text);
  });

  test("only what can go on offers a retry", () => {
    expect(openingRefusal(new NetworkError(new Error("x"))).way).toBe("retry");
    expect(openingRefusal(refuse(503, { error: "verification_unavailable" })).way).toBe("retry");
    expect(openingRefusal(new CheckStuck()).way).toBe("retry");
    expect(denied("device_risk_denied").way).toBe("apps");
    expect(denied("opening_expired").way).toBe("apps");
    // Evicted by later openings, the server says the same: start again at the app.
    expect(openingRefusal(refuse(410, { error: "opening_expired" })).way).toBe("apps");
    expect(openingRefusal(refuse(410, { error: "opening_expired" })).wait ?? null).toBeNull();
    expect(denied("session_network_changed").way).toBe("sign-in");
    expect(openingRefusal(refuse(403, { error: "mfa_unavailable", message: "x" })).way).toBe("security");
    expect(denied("approval_device_required")).toMatchObject({ way: "security", text: "이 앱은 휴대폰 승인이 필요해요. 휴대폰에서 WorkPass를 열고 보안에서 승인 기기로 등록하세요." });
    expect(openingRefusal(new AnswerFailed(new NetworkError(new Error("x")))).way).toBe("apps");
  });
});

describe("a request that has to pass the check first", () => {
  test("only the check's own page is followed", () => {
    const page = `/verify-device?opening=${id}`;
    expect(appOpeningFrom(refuse(428, { error: "device_verification_required", verificationUrl: page }))).toBe(page);
    expect(appOpeningFrom(refuse(403, { error: "device_verification_required", verificationUrl: page }))).toBeNull();
    expect(appOpeningPage(`https://evil.example${page}`)).toBeNull();
    expect(appOpeningPage(`${page}&next=//evil.example`)).toBeNull();
  });

  test("on the way to the check the request stays open, every other failure is told", async () => {
    const page = `/verify-device?opening=${id}`;
    const went: string[] = [];
    const go = (address: string) => void went.push(address);
    const held = throughCheck(Promise.reject(refuse(428, { error: "device_verification_required", verificationUrl: page })), go);
    expect(await Promise.race([held.then(() => "settled", () => "settled"), Bun.sleep(5).then(() => "open")])).toBe("open");
    expect(went).toEqual([page]);
    await expect(throughCheck(Promise.reject(refuse(403, {})), go)).rejects.toBeInstanceOf(ApiError);
    expect(await throughCheck(Promise.resolve(1), go)).toBe(1);
  });
});
