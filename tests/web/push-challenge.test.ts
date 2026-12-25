import { afterEach, describe, expect, test } from "bun:test";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import {
  browserLabel, clockText, EXPIRY_GRACE, lifetimeOf, POLL_EVERY, POLL_HIDDEN, POLL_LIMIT, PUSH_LIFETIME, PUSH_METHOD, watchPush, withPush, type PushStatus,
} from "../../web/src/lib/push-challenge";
import { answerRequest, answerText, enrollThisBrowser, migrateKeys, MissingKey, OLD_PREFIX, type KeyStore } from "../../web/src/lib/push-device";
import type { StepUpUi } from "../../web/src/lib/step-up";

/** A clock that only moves when told to, and a tab that can be hidden. */
function setup(lifetime = PUSH_LIFETIME) {
  let now = 1_000;
  let timers: Array<{ at: number; run: () => void }> = [];
  let hidden = false;
  const shown = new Set<() => void>();
  const flush = async () => { for (let i = 0; i < 20; i += 1) await Promise.resolve(); };
  const pass = async (ms: number) => {
    const until = now + ms;
    await flush();
    for (;;) {
      const next = timers.filter((timer) => timer.at <= until).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      now = next.at;
      timers = timers.filter((timer) => timer !== next);
      next.run();
      await flush();
    }
    now = until;
    await flush();
  };
  const calls: number[] = [];
  let answer: (signal: AbortSignal) => Promise<{ status: PushStatus }> = async () => ({ status: "pending" });
  const ended: string[] = [];
  const trouble: boolean[] = [];
  const stop = watchPush({
    poll: (signal) => { calls.push(now - 1_000); return answer(signal); },
    lifetime,
    onEnd: (status) => ended.push(status),
    onTrouble: (value) => trouble.push(value),
    timer: {
      now: () => now,
      set: (run, ms) => { const timer = { at: now + ms, run }; timers.push(timer); return timer; },
      clear: (timer) => { timers = timers.filter((entry) => entry !== timer); },
    },
    page: { hidden: () => hidden, onShown: (run) => { shown.add(run); return () => shown.delete(run); } },
  });
  return {
    pass, calls, ended, trouble, stop, open: () => timers.length, watching: () => shown.size,
    answers: (next: typeof answer) => { answer = next; },
    hide: () => { hidden = true; },
    show: async () => { hidden = false; shown.forEach((run) => run()); await flush(); },
  };
}

describe("waiting for an approval", () => {
  test("asks every two seconds, one question at a time, until it is decided", async () => {
    const { pass, calls, ended, answers, open, watching } = setup();
    await pass(POLL_EVERY * 3);
    expect(calls).toEqual([2_000, 4_000, 6_000]);
    let decide: (value: { status: PushStatus }) => void = () => undefined;
    answers(() => new Promise((resolve) => { decide = resolve; }));
    await pass(POLL_EVERY * 3);
    expect(calls).toHaveLength(4);
    decide({ status: "approved" });
    await pass(60_000);
    expect(ended).toEqual(["approved"]);
    expect(calls).toHaveLength(4);
    expect(open()).toBe(0);
    expect(watching()).toBe(0);
  });

  test("a refusal and the end of its time are passed on as they are", async () => {
    for (const status of ["denied", "expired"] as const) {
      const { pass, ended, answers } = setup();
      answers(async () => ({ status }));
      await pass(POLL_EVERY);
      expect(ended).toEqual([status]);
    }
  });

  test("leaving stops everything, and an answer still on its way does nothing", async () => {
    const { pass, calls, ended, answers, stop, open, watching } = setup();
    let signal: AbortSignal | undefined;
    let decide: (value: { status: PushStatus }) => void = () => undefined;
    answers((given) => { signal = given; return new Promise((resolve) => { decide = resolve; }); });
    await pass(POLL_EVERY);
    stop();
    expect(signal!.aborted).toBeTrue();
    decide({ status: "approved" });
    await pass(60_000);
    expect(ended).toEqual([]);
    expect(calls).toHaveLength(1);
    expect(open()).toBe(0);
    expect(watching()).toBe(0);
  });

  test("a hidden tab asks less often, and at once when it is shown again", async () => {
    const { pass, calls, hide, show } = setup();
    hide();
    await pass(POLL_EVERY + POLL_HIDDEN * 2);
    expect(calls).toEqual([2_000, 12_000, 22_000]);
    await pass(1_000);
    await show();
    expect(calls.at(-1)).toBe(23_000);
    await pass(POLL_EVERY);
    expect(calls.at(-1)).toBe(25_000);
  });

  test("failed questions are asked again, later each time, and said only from the second on", async () => {
    const { pass, calls, ended, trouble, answers } = setup();
    answers(async () => { throw new NetworkError(new Error("offline")); });
    await pass(POLL_EVERY);
    expect(trouble).toEqual([]);
    await pass(28_000);
    expect(calls).toEqual([2_000, 4_000, 8_000, 16_000, 24_000]);
    expect(trouble).toEqual([true]);
    answers(async () => ({ status: "pending" }));
    await pass(2_000);
    expect(trouble).toEqual([true, false]);
    answers(async () => ({ status: "approved" }));
    await pass(POLL_EVERY);
    expect(ended).toEqual(["approved"]);
  });

  test("a question without an answer is given up, and a busy server is left alone as long as it asks", async () => {
    const { pass, calls, answers } = setup();
    answers((signal) => new Promise((_, reject) => signal.addEventListener("abort", () => reject(new DOMException("", "AbortError")))));
    await pass(POLL_EVERY + POLL_LIMIT);
    answers(async () => { throw new ApiError(429, "", null, new Headers({ "Retry-After": "20" })); });
    await pass(POLL_EVERY);
    expect(calls).toEqual([2_000, 14_000]);
    await pass(19_000);
    expect(calls).toHaveLength(2);
    await pass(1_000);
    expect(calls).toHaveLength(3);
  });

  test("a session or a request that is gone ends it", async () => {
    for (const status of [401, 403, 404]) {
      const { pass, ended, answers } = setup();
      answers(async () => { throw new ApiError(status, "", null); });
      await pass(POLL_EVERY);
      expect(ended).toEqual(["expired"]);
    }
  });

  test("asks right at the end of its time, and does not wait for ever for the server to say so", async () => {
    const { pass, calls, ended, answers } = setup(5_000);
    await pass(5_000);
    expect(calls).toEqual([2_000, 4_000, 5_000]);
    answers(async () => { throw new NetworkError(new Error("offline")); });
    await pass(EXPIRY_GRACE + 10_000);
    expect(ended).toEqual(["expired"]);
  });
});

describe("offering the approval", () => {
  const ui = { methods: [{ key: "totp", label: "", fieldLabel: "", input: "otp6" }] } as unknown as StepUpUi;

  const line = "내 휴대폰으로 문자를 보내요";

  test("last, once, and only where it can count", () => {
    expect(withPush(ui, { line }).methods.map((method) => method.key)).toEqual(["totp", "workpass_push"]);
    expect(withPush(withPush(ui, { line }), { line }).methods).toHaveLength(2);
    expect(withPush({ ...ui, methods: [] }, { line: "" }).methods).toEqual([PUSH_METHOD]);
    expect(withPush({ ...ui, push: false }, { line }).methods).toHaveLength(1);
  });

  test("named for a phone or tablet, with where the request goes", () => {
    const [, method] = withPush(ui, { line }).methods;
    expect(method).toMatchObject({ label: "휴대폰이나 태블릿에서 숫자 누르기", description: line });
    expect(method!.send?.hint).toStartWith(line);
    expect(method!.unavailable).toBeUndefined();
  });

  test("no phone or tablet registered: no row at all", () => {
    expect(withPush(ui, null)).toBe(ui);
  });

  test("a device that cannot be used now stays on the list, dimmed, with the reason", () => {
    const reason = "지금 쓰는 이 기기가 승인 기기라서 여기서는 승인할 수 없어요. 다른 방법을 고르세요.";
    const methods = withPush(ui, { line: "", unavailable: reason }).methods;
    expect(methods).toHaveLength(2);
    expect(methods[1]).toMatchObject({ key: "workpass_push", unavailable: reason });
  });

  test("the time left survives a clock that is wrong", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(lifetimeOf("2026-01-01T00:02:41Z", now)).toBe(161_000);
    expect(lifetimeOf("2025-12-31T23:50:00Z", now)).toBe(PUSH_LIFETIME);
    expect(lifetimeOf("2026-01-01T00:30:00Z", now)).toBe(PUSH_LIFETIME);
    expect(clockText(161)).toBe("2:41");
    expect(clockText(5)).toBe("0:05");
  });

  test("the browser is named like the signed-in devices", () => {
    expect(browserLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Edg/140.0")).toBe("Windows Edge");
    expect(browserLabel("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile Safari/604.1")).toBe("iOS Safari");
    expect(browserLabel("")).toBe("알 수 없는 기기");
  });
});

describe("the key of this browser", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => { globalThis.fetch = realFetch; });

  function store(): KeyStore & { kept: Map<string, CryptoKey> } {
    const kept = new Map<string, CryptoKey>();
    return {
      kept,
      get: async (id) => kept.get(id),
      put: async (id, key) => void kept.set(id, key),
      remove: async (id) => void kept.delete(id),
      ids: async () => [...kept.keys()],
    };
  }
  function storage(entries: Record<string, string>) {
    const map = new Map(Object.entries(entries));
    return { map, get length() { return map.size; }, key: (index: number) => [...map.keys()][index] ?? null, getItem: (name: string) => map.get(name) ?? null, removeItem: (name: string) => void map.delete(name) };
  }
  const verify = (publicKey: CryptoKey, signature: string, text: string) =>
    crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, Buffer.from(signature, "base64url"), new TextEncoder().encode(text));

  test("a readable old key moves over, still signs, and can no longer be read", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const old = storage({ theme: "dark", [`${OLD_PREFIX}one`]: JSON.stringify(await crypto.subtle.exportKey("jwk", pair.privateKey)), [`${OLD_PREFIX}broken`]: "{" });
    const keys = store();
    await migrateKeys(old, keys);
    expect([...old.map.keys()]).toEqual(["theme"]);
    expect([...keys.kept.keys()]).toEqual(["one"]);
    const moved = keys.kept.get("one")!;
    expect(moved.extractable).toBeFalse();
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, moved, new TextEncoder().encode("x"));
    expect(await verify(pair.publicKey, Buffer.from(signature).toString("base64url"), "x")).toBeTrue();
  });

  test("the old copy stays when the new one cannot be stored", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const old = storage({ [`${OLD_PREFIX}one`]: JSON.stringify(await crypto.subtle.exportKey("jwk", pair.privateKey)) });
    await expect(migrateKeys(old, { ...store(), put: async () => { throw new Error("full"); } })).rejects.toThrow("full");
    expect(old.map.size).toBe(1);
  });

  test("a registration whose key cannot be kept is taken back", async () => {
    const sent: string[] = [];
    globalThis.fetch = (async (path: string, init: RequestInit) => {
      sent.push(`${init.method} ${path}`);
      return Response.json({ device: { id: "d1" } });
    }) as unknown as typeof fetch;
    await expect(enrollThisBrowser("Mac", { ...store(), put: async () => { throw new Error("full"); } })).rejects.toThrow("full");
    expect(sent).toEqual(["POST /api/mfa/push/devices", "DELETE /api/mfa/push/devices/d1"]);
  });

  test("an answer signs exactly what the server checks", async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const keys = store();
    keys.kept.set("d1", pair.privateKey);
    const request = { id: "c1", nonce: "n", options: [11, 42, 73], contextLabel: "", createdAt: "", expiresAt: "" };
    expect(answerText(request, 42)).toBe("workpass:push:v1:c1:approve:42:n");
    expect(answerText(request, null)).toBe("workpass:push:v1:c1:deny:deny:n");
    // The server builds the same text.
    expect(await Bun.file(new URL("../../src/mfa/push-routes.ts", import.meta.url)).text()).toContain(
      'const message = `workpass:push:v1:${challenge.id}:${input.action}:${input.action === "approve" ? input.selectedNumber : "deny"}:${challenge.challenge_nonce}`;',
    );
    const bodies: Array<Record<string, unknown>> = [];
    globalThis.fetch = (async (_: string, init: RequestInit) => {
      bodies.push(JSON.parse(init.body as string));
      return Response.json({ status: "approved" });
    }) as unknown as typeof fetch;
    expect(await answerRequest("d1", request, 42, keys)).toBe("approved");
    await answerRequest("d1", request, null, keys);
    expect(bodies[0]).toMatchObject({ deviceId: "d1", action: "approve", selectedNumber: 42 });
    expect(bodies[1]).not.toHaveProperty("selectedNumber");
    expect(await verify(pair.publicKey, bodies[0]!.signature as string, answerText(request, 42))).toBeTrue();
    await expect(answerRequest("gone", request, 42, keys)).rejects.toBeInstanceOf(MissingKey);
  });
});
