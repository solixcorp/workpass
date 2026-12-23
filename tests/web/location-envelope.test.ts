import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type { Env } from "../../src/env";
import { issueLocationProofChallenge, openLocationProofEnvelope } from "../../src/security/location-envelope";
import { sealPosition, type Position } from "../../web/src/lib/location-envelope";
import { sendPosition } from "../../web/src/lib/location";
import { createTestD1 } from "../test-d1";

const ORIGIN = "https://workpass.test";
const { db } = createTestD1();
const env = { DB: db, AUTH_BASE_URL: ORIGIN, AUTH_SECRET: "location-envelope-secret-0123456789abcdef" } satisfies Env;
const request = new Request(`${ORIGIN}/api/location/proof`, { headers: { "cf-connecting-ip": "198.51.100.10" } });
const NOW = Date.now();
const full: Position = { timestamp: NOW - 1000, coords: { latitude: -37.5665, longitude: 126.978, accuracy: 12.5, altitude: 44, altitudeAccuracy: 9, heading: 359, speed: 1.5 } };
const bare: Position = { timestamp: NOW, coords: { latitude: 37.5665, longitude: 126.978, accuracy: 20, altitude: null, altitudeAccuracy: null, heading: null, speed: null } };

const issue = (now = Date.now()) => issueLocationProofChallenge(env, { request, userId: null, now });
const open = (packet: Uint8Array, now = Date.now()) => openLocationProofEnvelope(env, { packet, request, userId: null, now });

describe("the packet the browser seals is the one the server opens", () => {
  test.each([
    ["everything known, with an event id", full, "1767000000000.AbC-9"],
    ["everything known, without an event id", full, null],
    ["no altitude, heading or speed", bare, null],
    ["a browser that leaves the unknown ones out", { timestamp: NOW, coords: { latitude: 0, longitude: 0, accuracy: 0 } }, "event-1"],
    ["a heading that is not a number, standing still", { ...full, coords: { ...full.coords, heading: NaN, speed: 0 } }, null],
    ["numbers that cannot be right, which the server would refuse", { timestamp: NaN, coords: { ...full.coords, altitudeAccuracy: -1, heading: 361, speed: -1 } }, null],
    ["the longest event id", bare, "e".repeat(256)],
  ] as [string, Position, string | null][])("%s", async (_name, position, fingerprintEventId) => {
    const packet = await sealPosition({ position, fingerprintEventId, origin: ORIGIN, challenge: await issue(), now: NOW });
    const { latitude, longitude, accuracy } = position.coords;
    expect(await open(packet)).toEqual({ latitude, longitude, accuracyM: accuracy, fingerprintEventId });
    expect(await open(packet)).toBeNull();
  });

  test("two packets of one position share nothing but the version and the challenge", async () => {
    const input = { position: full, fingerprintEventId: null, origin: ORIGIN, challenge: await issue(), now: NOW };
    const [first, second] = await Promise.all([sealPosition(input), sealPosition(input)]);
    const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
    expect(hex(first.subarray(0, 17))).toBe(hex(second.subarray(0, 17)));
    expect(hex(first.subarray(17, 82))).not.toBe(hex(second.subarray(17, 82)));
    expect(hex(first.subarray(82, 94))).not.toBe(hex(second.subarray(82, 94)));
    expect(hex(first.subarray(94, 157))).not.toBe(hex(second.subarray(94, 157)));
  });

  test("the size differs from one to the next, always within the server's limits", async () => {
    const challenge = await issue();
    const sizes = await Promise.all(Array.from({ length: 40 }, async () => (await sealPosition({ position: bare, fingerprintEventId: null, origin: ORIGIN, challenge, now: NOW })).length));
    expect(new Set(sizes).size).toBeGreaterThan(1);
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(190);
    expect(Math.max(...sizes)).toBeLessThanOrEqual(238);
  });

  test("another origin, a program behind the browser and a wrong clock are refused", async () => {
    const input = { position: bare, fingerprintEventId: null, origin: ORIGIN, now: NOW };
    expect(await open(await sealPosition({ ...input, challenge: await issue(), origin: "https://evil.test" }))).toBeNull();
    expect(await open(await sealPosition({ ...input, challenge: await issue(), source: { webdriver: true } }))).toBeNull();
    expect(await open(await sealPosition({ ...input, challenge: await issue(), source: { synthetic: true } }))).toBeNull();
    expect(await open(await sealPosition({ ...input, challenge: await issue(), now: NOW - 120_000 }))).toBeNull();
    expect(sealPosition({ ...input, challenge: { challengeId: "abcd", publicKey: "abcd" } })).rejects.toThrow("Invalid location challenge");
  });
});

describe("sending it", () => {
  const real = { fetch: globalThis.fetch, window: Object.getOwnPropertyDescriptor(globalThis, "window") };
  let asked: { path: string; init: RequestInit }[];
  let answer: (path: string, init: RequestInit) => Response | Promise<Response>;
  const refused = () => Response.json({ ok: false, reason: "not_verified" });
  beforeEach(() => {
    asked = [];
    Object.defineProperty(globalThis, "window", { configurable: true, value: { location: { origin: ORIGIN } } });
    globalThis.fetch = (async (path: string, init: RequestInit) => { asked.push({ path, init }); return answer(path, init); }) as unknown as typeof fetch;
  });
  afterEach(() => {
    globalThis.fetch = real.fetch;
    if (real.window) Object.defineProperty(globalThis, "window", real.window);
    else delete (globalThis as { window?: unknown }).window;
  });
  const position = bare as GeolocationPosition;
  const server = async (path: string, init: RequestInit) =>
    path.endsWith("/challenge") ? Response.json(await issue()) : (await open(init.body as Uint8Array)) ? Response.json({ ok: true }) : refused();

  test("every try takes its own challenge and sends bytes", async () => {
    answer = server;
    expect(await sendPosition(position, "event-1")).toBe("ok");
    expect(await sendPosition(position, null)).toBe("ok");
    expect(asked.map(({ path, init }) => `${init.method} ${path}`)).toEqual(["POST /api/location/challenge", "POST /api/location/proof", "POST /api/location/challenge", "POST /api/location/proof"]);
    expect(new Headers(asked[1]!.init.headers).get("Content-Type")).toBe("application/octet-stream");
    expect(asked[1]!.init.body).toBeInstanceOf(Uint8Array);
  });

  test("too many tries read the same at either step", async () => {
    const limited = () => Response.json({ ok: false, reason: "rate_limited" }, { status: 429 });
    answer = limited;
    expect(await sendPosition(position, null)).toBe("rate_limited");
    expect(asked).toHaveLength(1);
    answer = (path, init) => (path.endsWith("/proof") ? limited() : server(path, init));
    expect(await sendPosition(position, null)).toBe("rate_limited");
  });

  test("a refusal means outside, unless this device's clock is what is wrong", async () => {
    answer = (path, init) => (path.endsWith("/proof") ? refused() : server(path, init));
    expect(await sendPosition(position, null)).toBe("outside");
    answer = async (path) => (path.endsWith("/proof") ? refused() : Response.json(await issue(Date.now() + 5 * 60_000)));
    expect(await sendPosition(position, null)).toBe("clock");
    answer = () => Response.json({ ok: false, reason: "unavailable" }, { status: 403 });
    expect(await sendPosition(position, null)).toBe("unavailable");
  });

  test("no connection, a broken server and a request given up are thrown at either step", async () => {
    for (const step of ["/challenge", "/proof"]) {
      const at = (fail: () => Response) => { answer = (path, init) => (path.endsWith(step) ? fail() : server(path, init)); };
      at(() => { throw new TypeError("offline"); });
      expect(sendPosition(position, null)).rejects.toMatchObject({ name: "NetworkError" });
      at(() => new Response(null, { status: 503 }));
      expect(sendPosition(position, null)).rejects.toMatchObject({ status: 503 });
      at(() => { throw new DOMException("Aborted", "AbortError"); });
      await expect(sendPosition(position, null, new AbortController().signal)).rejects.toMatchObject({ name: "AbortError" });
    }
  });
});
