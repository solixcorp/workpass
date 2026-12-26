import { afterEach, describe, expect, test } from "bun:test";
import { pairingQrUrl, type PairingStatus } from "../../src/mfa/pairing-contract";
import { SCANNED, cameraText, phoneFailure, qrCameraText } from "../../web/src/features/security/pairing/messages";
import { initialPhonePairing, phonePhase, reducePhonePairing } from "../../web/src/lib/pairing/state";
import { judgeScan, loadDecoder, readFrame } from "../../web/src/lib/pairing/qr-scan";
import { SETTINGS_SECTIONS, sectionOf } from "../../web/src/lib/admin-settings";

const ID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const OTHER = "ffffffff-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const QR = "A".repeat(42) + "_";
const status = (over: Partial<PairingStatus>): PairingStatus => ({
  id: ID, mode: "qr", state: "waiting_phone", attempt: 1, round: 1, now: 0, expiresAt: 900_000, roundExpiresAt: null, phone: null, reason: null, ...over,
});

describe("a scanned code", () => {
  test("is taken on only when it is this pairing's", () => {
    const origin = "https://workpass.example";
    expect(judgeScan(pairingQrUrl(origin, ID, QR), ID)).toEqual({ kind: "ours", qr: QR });
    expect(judgeScan(pairingQrUrl(origin, OTHER, QR), ID)).toEqual({ kind: "stale" });
    for (const text of ["", "https://workpass.example/phone", "hello", `https://workpass.example/phone#pair=${ID}.short`, `https://workpass.example/phone#pair=${ID}.${QR}x`]) {
      expect(judgeScan(text, ID)).toEqual({ kind: "foreign" });
    }
  });

  test("has a short plain sentence for each way it can be wrong", () => {
    for (const sentence of Object.values(SCANNED)) expect(sentence).toMatch(/QR 코드/);
    expect(phoneFailure("invalid_qr").title).toBe("이 QR 코드는 맞지 않아요");
    expect(qrCameraText("no_camera", true).text).not.toMatch(/앞면/);
    expect(qrCameraText("denied", true)).toEqual(cameraText("denied", true));
  });
});

describe("the phone in QR mode", () => {
  test("scans while the pairing waits, and goes straight to the end once the code is taken", () => {
    const found = reducePhonePairing(initialPhonePairing, { type: "status", value: status({}) });
    expect(phonePhase(found)).toBe("scan_qr");
    expect(phonePhase(reducePhonePairing(found, { type: "claiming" }))).toBe("scan_qr");
    const taken = reducePhonePairing(found, { type: "claimed", value: { status: status({ state: "verified", now: 500 }), notifications: { publicKey: "k" } } });
    expect(phonePhase(taken)).toBe("finish");
    expect(taken.notifications).toEqual({ publicKey: "k" });
    // A late poll that still says waiting changes nothing.
    expect(reducePhonePairing(taken, { type: "status", value: status({ now: 100 }) })).toBe(taken);
  });

  test("keeps today's steps in colour mode", () => {
    const found = reducePhonePairing(initialPhonePairing, { type: "status", value: status({ mode: "colour" }) });
    expect(phonePhase(found)).toBe("enable_camera");
  });
});

describe("the decoder", () => {
  test("loads once and finds nothing in a picture without a code", async () => {
    const decode = await loadDecoder();
    expect(await loadDecoder()).toBe(decode);
    const blank = new Uint8ClampedArray(64 * 64 * 4).fill(255);
    expect(decode(blank, 64, 64)).toBeNull();
    const drawn: number[] = [];
    const canvas = {
      width: 0, height: 0,
      getContext: () => ({ drawImage: (_v: unknown, _x: number, _y: number, w: number, h: number) => drawn.push(w, h), getImageData: (_x: number, _y: number, w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4).fill(255) }) }),
    };
    // A big picture is scaled down to 640 on its longest side before it is looked at.
    expect(readFrame(decode, { videoWidth: 1920, videoHeight: 1080 } as HTMLVideoElement, canvas as unknown as HTMLCanvasElement)).toBeNull();
    expect(drawn).toEqual([640, 360]);
  });
});

describe("the setting", () => {
  test("sits in the section of the second check", () => {
    expect(sectionOf("mfa.push_colour_check")?.value).toBe("mfa");
    expect(SETTINGS_SECTIONS.filter(({ keys }) => (keys as readonly string[]).includes("mfa.push_colour_check"))).toHaveLength(1);
  });
});

describe("the address of the phone page", () => {
  const saved = { window: (globalThis as { window?: unknown }).window, storage: (globalThis as { sessionStorage?: unknown }).sessionStorage };
  afterEach(() => {
    (globalThis as { window?: unknown }).window = saved.window;
    (globalThis as { sessionStorage?: unknown }).sessionStorage = saved.storage;
  });

  async function page(hash: string) {
    const replaced: string[] = [];
    const store = new Map<string, string>();
    (globalThis as { window?: unknown }).window = {
      location: { hash, pathname: "/phone", search: "?a=1" },
      history: { state: { index: 1 }, replaceState: (_state: unknown, _title: string, url: string) => replaced.push(url) },
    };
    (globalThis as { sessionStorage?: unknown }).sessionStorage = {
      getItem: (key: string) => store.get(key) ?? null, setItem: (key: string, value: string) => store.set(key, value), removeItem: (key: string) => store.delete(key),
    };
    // Each page load is its own module.
    const link = await import(`../../web/src/lib/pairing/qr-link?${Math.random()}`) as typeof import("../../web/src/lib/pairing/qr-link");
    return { link, replaced, store };
  }

  test("is read once and taken out of the address bar", async () => {
    const { link, replaced, store } = await page(`#pair=${ID}.${QR}`);
    expect(link.takePairingFragment()).toEqual({ id: ID, qr: QR });
    expect(link.takePairingFragment()).toEqual({ id: ID, qr: QR });
    expect(replaced).toEqual(["/phone?a=1"]);
    // Nothing is kept unless the page asks for it.
    expect(store.size).toBe(0);
  });

  test("is kept only in the tab's session storage, and only as asked", async () => {
    const { link, store } = await page(`#pair=${ID}.${QR}`);
    link.holdPairing(link.takePairingFragment()!);
    expect([...store.keys()]).toEqual(["workpass:pair"]);
    expect(link.heldPairing()).toEqual({ id: ID, qr: QR });
    link.dropPairing();
    expect(link.heldPairing()).toBeNull();
    expect(store.size).toBe(0);
  });

  test("ignores anything that is not a pairing, and leaves the rest of the address alone", async () => {
    const { link, replaced } = await page("#something");
    expect(link.takePairingFragment()).toBeNull();
    expect(replaced).toEqual(["/phone?a=1"]);
    const plain = await page("");
    expect(plain.link.takePairingFragment()).toBeNull();
    expect(plain.replaced).toEqual([]);
  });
});
