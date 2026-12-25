/**
 * web/public/sw.js in a stand-in for the service worker's global scope: what a push shows, and where a tap on it
 * leads. The headers it is served with, and the manifest that lets an iPhone add WorkPass to the home screen.
 */
import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";

const source = readFileSync(new URL("../../web/public/sw.js", import.meta.url), "utf8");
const ORIGIN = "https://auth.solixllc.com";

type Listener = (event: { waitUntil(work: Promise<unknown>): void; data?: { json(): unknown }; notification?: { data: unknown; close(): void } }) => void;

function worker(windows: Array<{ url: string }> = []) {
  const listeners: Record<string, Listener> = {};
  const shown: Array<{ title: string; options: Record<string, unknown> }> = [];
  const opened: string[] = [];
  const focused: string[] = [];
  const self = {
    location: { origin: ORIGIN },
    addEventListener: (type: string, listener: Listener) => { listeners[type] = listener; },
    skipWaiting: () => undefined,
    registration: { showNotification: async (title: string, options: Record<string, unknown>) => { shown.push({ title, options }); } },
    clients: {
      claim: async () => undefined,
      matchAll: async () => windows.map((client) => ({ ...client, focus: async () => { focused.push(client.url); } })),
      openWindow: async (url: string) => { opened.push(url); },
    },
  };
  new Function("self", source)(self);
  const fire = async (type: string, event: Record<string, unknown>) => {
    const work: Promise<unknown>[] = [];
    listeners[type]!({ waitUntil: (promise) => work.push(promise), ...event } as never);
    await Promise.all(work);
  };
  const push = (payload: unknown) => fire("push", { data: { json: () => payload } });
  const tap = (data: unknown) => fire("notificationclick", { notification: { data, close: () => undefined } });
  return { listeners, shown, opened, focused, push, tap };
}

describe("the service worker", () => {
  test("caches nothing and sees no request: it only shows and opens", () => {
    const { listeners } = worker();
    expect(Object.keys(listeners).sort()).toEqual(["activate", "install", "notificationclick", "push"]);
    expect(source).not.toMatch(/caches|fetch\(|importScripts/);
  });

  test("a request: what is asked, no number, no button that approves, one per kind of request", async () => {
    const { shown, push } = worker();
    await push({ v: 1, kind: "sign_in", title: "로그인 승인 요청", body: "Windows Chrome · Seoul, 대한민국\n본인이 아니면 거절하세요.", url: "/a", tag: "workpass-sign_in", expiresAt: Date.now() + 60_000 });
    expect(shown).toHaveLength(1);
    expect(shown[0]!.title).toBe("로그인 승인 요청");
    expect(shown[0]!.options).toMatchObject({ body: "Windows Chrome · Seoul, 대한민국\n본인이 아니면 거절하세요.", tag: "workpass-sign_in", renotify: true, data: { url: "/a" } });
    expect(shown[0]!.options.actions).toBeUndefined();
  });

  test("one held back past its time says so; one it cannot read is still shown", async () => {
    const { shown, push, listeners } = worker();
    await push({ title: "로그인 승인 요청", body: "Windows Chrome", tag: "workpass-sign_in", expiresAt: Date.now() - 1000, url: "/a" });
    expect(shown[0]!.options).toMatchObject({ body: "이 요청은 시간이 지났어요.", renotify: false });
    const work: Promise<unknown>[] = [];
    listeners.push!({ waitUntil: (promise) => work.push(promise), data: { json: () => { throw new SyntaxError("bad"); } } });
    await Promise.all(work);
    expect(shown[1]!.title).toBe("WorkPass");
  });

  test("a tap brings the open page forward or opens it; only paths of this origin", async () => {
    const open = worker([{ url: `${ORIGIN}/a` }, { url: `${ORIGIN}/admin/users` }]);
    await open.tap({ url: "/a" });
    expect(open.focused).toEqual([`${ORIGIN}/a`]);
    expect(open.opened).toEqual([]);
    // Another WorkPass tab is left as it is: a form in it is not lost.
    await open.tap({ url: "/ciba?request=abc" });
    expect(open.opened).toEqual([`${ORIGIN}/ciba?request=abc`]);
    const fresh = worker();
    for (const url of ["//evil.example/x", "https://evil.example/x", "javascript:alert(1)", "/\\evil.example", 42]) await fresh.tap({ url });
    expect(fresh.opened).toEqual(Array(5).fill(`${ORIGIN}/a`));
  });
});

describe("how it is served, and the home-screen app", () => {
  const headers = readFileSync(new URL("../../web/public/_headers", import.meta.url), "utf8");

  test("the worker is checked for a new version every time, under the same CSP as the pages", () => {
    expect(headers).toMatch(/^\/sw\.js\n {2}Cache-Control: no-cache$/m);
    // Same-origin worker scripts are allowed as before, and nothing was loosened for it.
    expect(headers).toContain("worker-src 'self' blob:");
    expect(headers).not.toContain("Service-Worker-Allowed");
  });

  test("a manifest with a standalone display and real icons, linked from the page", () => {
    const manifest = JSON.parse(readFileSync(new URL("../../web/public/manifest.webmanifest", import.meta.url), "utf8")) as { display: string; icons: Array<{ src: string; sizes: string }>; start_url: string };
    expect(manifest.display).toBe("standalone");
    expect(manifest.start_url).toBe("/");
    for (const icon of manifest.icons) expect(existsSync(new URL(`../../web/public${icon.src}`, import.meta.url))).toBeTrue();
    expect(manifest.icons.map((icon) => icon.sizes)).toEqual(expect.arrayContaining(["192x192", "512x512"]));
    const page = readFileSync(new URL("../../web/index.html", import.meta.url), "utf8");
    expect(page).toContain('<link rel="manifest" href="/manifest.webmanifest" />');
    expect(page).toContain('<link rel="apple-touch-icon" href="/apple-touch-icon.png" />');
    expect(existsSync(new URL("../../web/public/apple-touch-icon.png", import.meta.url))).toBeTrue();
  });
});
