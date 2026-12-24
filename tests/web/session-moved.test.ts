import { afterEach, expect, test } from "bun:test";
import { apiFetch, noticeRefusal, onSessionEnded } from "../../web/src/lib/api";
import { signInRefused, takeRefused } from "../../web/src/lib/federation";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; onSessionEnded(() => undefined); });

test("the server ending a session over a new network or place is noticed on any address, nothing else is", async () => {
  // The words are the server's own.
  const words = (await Bun.file(new URL("../../src/security/session-geo-binding.ts", import.meta.url)).text()).match(/error: "(Session was terminated[^"]+)"/)![1]!;
  let times = 0;
  onSessionEnded(() => { times += 1; });
  const ask = async (body: unknown, status: number) => {
    globalThis.fetch = (async () => Response.json(body, { status })) as unknown as typeof fetch;
    await apiFetch("/api/me/profile").catch(() => undefined);
    return times;
  };
  expect(await ask({ error: "Unauthorized" }, 401)).toBe(0);
  expect(await ask({ error: words }, 403)).toBe(0);
  expect(await ask(null, 401)).toBe(0);
  expect(await ask({ error: words }, 401)).toBe(1);
});

test("only a terminated challenge returns to sign-in, not a code cooldown", () => {
  const reasons: string[] = [];
  onSessionEnded((why) => reasons.push(why));
  noticeRefusal(429, { code: "code_locked" });
  noticeRefusal(400, { code: "challenge_terminated" });
  noticeRefusal(429, { code: "challenge_terminated" });
  expect(reasons).toEqual(["challenge_terminated"]);
});

test("requests that do not use apiFetch notice it too", async () => {
  for (const file of ["lib/auth-client.ts", "features/admin/settings/general-section.tsx", "components/profile-picture-editor.tsx"]) {
    expect(await Bun.file(new URL(`../../web/src/${file}`, import.meta.url)).text()).toMatch(/noticeRefusal\((error\.|response\.)?status, /);
  }
});

test("the sign-in says it word for word", async () => {
  expect(await Bun.file(new URL("../../web/src/features/auth/login-page.tsx", import.meta.url)).text())
    .toContain("'접속 네트워크 또는 위치가 변경되어 보안을 위해 세션이 종료되었어요. 다시 로그인해 주세요.'");
});

test("the reason is kept for the next sign-in and said once", () => {
  const kept = new Map<string, string>();
  const store = () => ({ getItem: (key: string) => kept.get(key) ?? null, setItem: (key: string, value: string) => void kept.set(key, value), removeItem: (key: string) => void kept.delete(key) });
  signInRefused("moved", store, 0);
  expect(takeRefused(store, 1000)).toBe("moved");
  expect(takeRefused(store, 1000)).toBeNull();
  signInRefused("challenge_terminated", store, 2000);
  expect(takeRefused(store, 3000)).toBe("challenge_terminated");
  expect(takeRefused(store, 3000)).toBeNull();
});
