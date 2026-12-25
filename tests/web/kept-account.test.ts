import { afterAll, beforeEach, expect, test } from "bun:test";
import { keepAccount, keptAccount } from "../../web/src/lib/kept-account";

const before = Object.getOwnPropertyDescriptor(globalThis, "window");
const store = new Map<string, string>();
const put = (localStorage: unknown) => Object.defineProperty(globalThis, "window", { configurable: true, value: { localStorage } });
beforeEach(() => {
  store.clear();
  put({ getItem: (key: string) => store.get(key) ?? null, setItem: (key: string, value: string) => store.set(key, value), removeItem: (key: string) => store.delete(key) });
});
afterAll(() => { if (before) Object.defineProperty(globalThis, "window", before); else delete (globalThis as { window?: unknown }).window; });

test("this browser keeps one address, and forgets it on request", () => {
  expect(keptAccount()).toBeNull();
  keepAccount("a@test.dev");
  keepAccount("b@test.dev");
  expect(keptAccount()).toBe("b@test.dev");
  // Nothing but the address.
  expect([...store.values()]).toEqual(["b@test.dev"]);
  keepAccount(null);
  expect(keptAccount()).toBeNull();
  expect(store.size).toBe(0);
});

test("a broken or closed storage only means typing the email", () => {
  for (const value of ["", "   ", "x".repeat(255)]) {
    store.set("workpass:kept-account", value);
    expect(keptAccount()).toBeNull();
  }
  const closed = () => { throw new Error("closed"); };
  put({ getItem: closed, setItem: closed, removeItem: closed });
  expect(keptAccount()).toBeNull();
  expect(() => { keepAccount("a@test.dev"); keepAccount(null); }).not.toThrow();
});
