import { describe, expect, test } from "bun:test";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import {
  Abandoned, Attempts, CONFIRMED, FILL, isBusy, MINIMUM, Refusal, RETRY_AFTER, SLOW_AFTER, STUCK_AFTER, troubleOf, type Clock, type Task,
} from "../../web/src/lib/attempt";

/** A clock that only moves when told to. */
function fakeClock() {
  let now = 1_000;
  let timers: Array<{ at: number; run: () => void }> = [];
  const clock: Clock = {
    now: () => now,
    set: (run, ms) => { const timer = { at: now + ms, run }; timers.push(timer); return timer; },
    clear: (timer) => { timers = timers.filter((entry) => entry !== timer); },
  };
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
  return { clock, pass, open: () => timers.length };
}

/** A request answered by hand, any number of times. */
function server<T = string>() {
  const calls: Array<{ signal: AbortSignal; answer: (value: T) => void; fail: (error: unknown) => void }> = [];
  const send = (signal: AbortSignal) => new Promise<T>((answer, fail) => calls.push({ signal, answer, fail }));
  return { calls, send };
}

function setup() {
  const time = fakeClock();
  const attempts = new Attempts(time.clock);
  const moved: string[] = [];
  const api = server();
  const step = (options?: { repeat?: boolean }): Task => async (attempt) => {
    const answer = await attempt.request(api.send, options);
    await attempt.answered();
    moved.push(answer);
  };
  return { ...time, attempts, moved, api, step, state: () => attempts.snapshot() };
}

describe("sign-in attempts", () => {
  test("a quick answer still takes the minimum, with the dots filling inside it", async () => {
    const { attempts, api, step, pass, moved, state } = setup();
    attempts.start("submit", step());
    expect(state().stage).toBe("running");
    expect(isBusy(state())).toBeTrue();
    await pass(50);
    api.calls[0]!.answer("next");
    await pass(MINIMUM - FILL - 51);
    expect(state().stage).toBe("running");
    await pass(1);
    expect(state().stage).toBe("answered");
    await pass(FILL - 1);
    expect(moved).toEqual([]);
    await pass(1);
    expect(moved).toEqual(["next"]);
    expect(state()).toMatchObject({ stage: "idle", key: null });
  });

  test("slow, then waiting with the request still running; a late answer still moves on", async () => {
    const { attempts, api, step, pass, moved, state } = setup();
    attempts.start("submit", step());
    await pass(SLOW_AFTER - 1);
    expect(state().stage).toBe("running");
    await pass(1);
    expect(state().stage).toBe("slow");
    await pass(RETRY_AFTER - SLOW_AFTER);
    expect(state()).toMatchObject({ stage: "waiting", key: "submit" });
    expect(isBusy(state())).toBeFalse();
    expect(api.calls).toHaveLength(1);
    expect(api.calls[0]!.signal.aborted).toBeFalse();
    api.calls[0]!.answer("late");
    await pass(FILL);
    expect(moved).toEqual(["late"]);
  });

  test("a retry gives up the first request, whose late answer then does nothing", async () => {
    const { attempts, api, step, pass, moved, state } = setup();
    attempts.start("submit", step());
    await pass(RETRY_AFTER);
    let fresh = 0;
    attempts.press("submit", () => { fresh += 1; });
    expect(fresh).toBe(0);
    expect(state()).toMatchObject({ stage: "running", retried: true });
    expect(api.calls).toHaveLength(2);
    expect(api.calls[0]!.signal.aborted).toBeTrue();
    api.calls[0]!.answer("old");
    await pass(1000);
    expect(moved).toEqual([]);
    api.calls[1]!.answer("new");
    await pass(1000);
    expect(moved).toEqual(["new"]);
  });

  test("a safe request is repeated once when it turns slow; the first answer wins", async () => {
    const { attempts, api, step, pass, moved } = setup();
    attempts.start("submit", step({ repeat: true }));
    await pass(SLOW_AFTER);
    expect(api.calls).toHaveLength(2);
    api.calls[1]!.answer("second");
    await pass(FILL);
    api.calls[0]!.answer("first");
    await pass(10_000);
    expect(moved).toEqual(["second"]);
    expect(api.calls[0]!.signal.aborted).toBeTrue();
    expect(api.calls).toHaveLength(2);
  });

  test("a broken copy waits for the other one, a refusal does not", async () => {
    const one = setup();
    one.attempts.start("submit", one.step({ repeat: true }));
    await one.pass(SLOW_AFTER);
    one.api.calls[0]!.fail(new NetworkError(null));
    await one.pass(1);
    expect(one.state().stage).toBe("slow");
    one.api.calls[1]!.answer("fine");
    await one.pass(FILL);
    expect(one.moved).toEqual(["fine"]);

    const two = setup();
    two.attempts.start("submit", two.step({ repeat: true }));
    await two.pass(SLOW_AFTER);
    two.api.calls[0]!.fail(new ApiError(429, "limited", null));
    await two.pass(1);
    expect(two.state()).toMatchObject({ stage: "idle", refusal: { text: "limited" } });
  });

  test("failures are told apart, counted in a row, and forgotten after an answer", async () => {
    const { attempts, api, step, pass, state } = setup();
    attempts.start("submit", step());
    api.calls[0]!.fail(new NetworkError(new TypeError("Failed to fetch")));
    await pass(0);
    expect(state()).toMatchObject({ stage: "failed", trouble: "offline", failures: 1, trace: null });
    attempts.retry();
    api.calls[1]!.fail(new ApiError(503, "", null, new Headers({ "X-Trace-Id": "WP-7K3Q-9FXM-2BTR", "cf-ray": "ray" })));
    await pass(0);
    expect(state()).toMatchObject({ stage: "failed", trouble: "server", failures: 2, trace: "WP-7K3Q-9FXM-2BTR" });
    attempts.retry();
    api.calls[2]!.answer("ok");
    await pass(1000);
    expect(state().failures).toBe(0);
    expect(troubleOf(new Error("unreadable"))).toBe("server");
    expect(troubleOf(new ApiError(401, "", null))).toBeNull();
    expect(troubleOf(new Abandoned())).toBeNull();
  });

  test("a refusal shows at once, without a retry, and counts down when the server says how long", async () => {
    const { attempts, pass, state } = setup();
    const refuse: Task = async () => { throw new Refusal({ text: "잠시 후", place: "box", wait: 3 }); };
    attempts.start("submit", refuse);
    await pass(0);
    expect(state()).toMatchObject({ stage: "idle", key: null, cooldown: { key: "submit", seconds: 3 }, refusal: { text: "잠시 후" } });
    let pressed = 0;
    attempts.press("submit", () => { pressed += 1; });
    expect(pressed).toBe(0);
    await pass(1000);
    expect(state().cooldown?.seconds).toBe(2);
    await pass(2000);
    expect(state()).toMatchObject({ cooldown: null, refusal: null });
    attempts.press("submit", () => { pressed += 1; });
    expect(pressed).toBe(1);
  });

  test("time in a browser dialog is not slowness, and going another way ends the attempt", async () => {
    const { attempts, api, pass, moved, state } = setup();
    let close: (value: string) => void = () => undefined;
    let released = 0;
    attempts.start("passkey", async (attempt) => {
      moved.push(await attempt.untimed(() => new Promise<string>((resolve) => { close = resolve; }), "checking"));
      moved.push(await attempt.request(api.send));
    }, () => { released += 1; });
    await pass(60_000);
    expect(state()).toMatchObject({ stage: "running", note: "checking" });
    close("dialog");
    await pass(RETRY_AFTER);
    expect(state()).toMatchObject({ stage: "waiting", note: null });
    expect(released).toBe(0);
    attempts.abandon();
    expect(released).toBe(1);
    expect(state().stage).toBe("idle");
    api.calls[0]!.answer("late");
    await pass(1000);
    expect(moved).toEqual(["dialog"]);
  });

  test("a retry after the proof repeats only what came after it, and the secret is let go", async () => {
    const { attempts, pass, state } = setup();
    const ran: string[] = [];
    let released = 0;
    const finish = server();
    attempts.start("submit", async (attempt) => {
      ran.push("password");
      return attempt.next(async (next) => {
        ran.push("finish");
        await next.request(finish.send);
      });
    }, () => { released += 1; });
    await pass(0);
    expect(released).toBe(1);
    finish.calls[0]!.fail(new NetworkError(null));
    await pass(0);
    expect(state()).toMatchObject({ stage: "failed", key: "submit" });
    attempts.retry();
    await pass(0);
    expect(ran).toEqual(["password", "finish", "finish"]);
  });

  test("a finished sign-in is shown for a moment, then goes on, and offers a way when the browser stays", async () => {
    const { attempts, pass, state, open } = setup();
    let shown = 0;
    let navigated = 0;
    const go = () => { navigated += 1; };
    attempts.start("submit", async (attempt) => attempt.leaving(() => { shown += 1; }, go));
    await pass(MINIMUM);
    expect([state().stage, shown, navigated]).toEqual(["done", 1, 0]);
    await pass(CONFIRMED - 1);
    expect(navigated).toBe(0);
    await pass(1);
    expect(navigated).toBe(1);
    await pass(STUCK_AFTER);
    expect(state().stage).toBe("stuck");
    attempts.dispose();
    expect(open()).toBe(0);
  });

  test("a browser that was signed in already is not held up", async () => {
    const { attempts, pass } = setup();
    let navigated = 0;
    attempts.start("load", async (attempt) => attempt.leaving(() => undefined, () => { navigated += 1; }, { atOnce: true }));
    await pass(0);
    expect(navigated).toBe(1);
    await pass(MINIMUM + CONFIRMED + STUCK_AFTER);
    expect(navigated).toBe(1);
  });
});
