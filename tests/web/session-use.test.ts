import { describe, expect, test } from "bun:test";
import { ApiError, NetworkError } from "../../web/src/lib/api";
import { USED_KEY, USE_EVERY_MS, dueNow, sessionUseListener } from "../../web/src/lib/session-use";

const memory = () => {
  const data = new Map<string, string>();
  return { getItem: (key: string) => data.get(key) ?? null, setItem: (key: string, value: string) => void data.set(key, value) };
};
const real = { isTrusted: true } as Event;
const script = { isTrusted: false } as Event;
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

function setup(over: { signedIn?: boolean; send?: () => Promise<unknown>; store?: ReturnType<typeof memory> | null } = {}) {
  let now = 1_000_000;
  const sent: number[] = [];
  const ended: number[] = [];
  const listener = sessionUseListener({
    signedIn: () => over.signedIn ?? true,
    send: over.send ?? (async () => { sent.push(now); }),
    ended: () => ended.push(now),
    now: () => now,
    store: over.store === undefined ? memory() : over.store,
  });
  return { listener, sent, ended, advance: (ms: number) => { now += ms; } };
}

describe("telling the server that the page is used", () => {
  test("a real tap is told once, then not again for five minutes", async () => {
    const run = setup();
    run.listener(real);
    await tick();
    run.advance(USE_EVERY_MS - 1);
    run.listener(real);
    run.listener(real);
    await tick();
    expect(run.sent).toHaveLength(1);
    run.advance(1);
    run.listener(real);
    await tick();
    expect(run.sent).toHaveLength(2);
  });

  test("an event that a script made sends nothing, and does not start the five minutes", async () => {
    const run = setup();
    run.listener(script);
    run.listener(real);
    await tick();
    expect(run.sent).toHaveLength(1);
  });

  test("a page that is not signed in sends nothing", async () => {
    const run = setup({ signedIn: false });
    run.listener(real);
    await tick();
    expect(run.sent).toHaveLength(0);
  });

  test("another tab's tell counts, and so does one before a reload", () => {
    const store = memory();
    store.setItem(USED_KEY, "999000");
    expect(dueNow(1_000_000, store, { at: null })).toBeFalse();
    expect(dueNow(999_000 + USE_EVERY_MS, store, { at: null })).toBeTrue();
    expect(store.getItem(USED_KEY)).toBe(String(999_000 + USE_EVERY_MS));
  });

  test("storage that is missing or broken only means this page keeps the time", () => {
    const broken = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
    for (const store of [null, broken]) {
      const held = { at: null as number | null };
      expect(dueNow(5_000_000, store, held)).toBeTrue();
      expect(dueNow(5_000_001, store, held)).toBeFalse();
    }
    expect(dueNow(1, memory(), { at: 9_999_999 })).toBeTrue();
  });

  test("one request at a time", async () => {
    let finish = () => {};
    let calls = 0;
    const run = setup({ send: () => { calls += 1; return new Promise<void>((resolve) => { finish = resolve; }); }, store: null });
    run.listener(real);
    run.advance(USE_EVERY_MS);
    run.listener(real);
    expect(calls).toBe(1);
    finish();
    await tick();
  });

  test("a 401 ends the sign-in the way the app does; any other failure is silent", async () => {
    const ended = setup({ send: async () => { throw new ApiError(401, "x", null); } });
    ended.listener(real);
    await tick();
    expect(ended.ended).toHaveLength(1);
    for (const failure of [new NetworkError("offline"), new ApiError(500, "x", null), new ApiError(403, "x", null)]) {
      const run = setup({ send: async () => { throw failure; } });
      run.listener(real);
      await tick();
      expect(run.ended).toHaveLength(0);
    }
  });
});
