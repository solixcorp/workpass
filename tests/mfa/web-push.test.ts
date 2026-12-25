import { afterEach, describe, expect, spyOn, test } from "bun:test";
import type { Env } from "../../src/env";
import { base64url, decodeBase64url } from "../../src/mfa/push-store";
import { browserSubscription, decryptPush } from "./push-helpers";
import {
  contentKeys, encryptPayload, generateVapidKeys, pushEndpoint, sendWebPush, subscriptionKeys, vapidAuthorization, vapidKeys, vapidSubject,
} from "../../src/mfa/web-push";

const d = (value: string) => new Uint8Array(decodeBase64url(value.replace(/\s/g, ""))!);
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

/** RFC 8291, section 5 and Appendix A. */
const RFC = {
  plaintext: "When I grow up, I want to be a watermelon",
  asPublic: "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  asPrivate: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
  uaPublic: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
  uaPrivate: "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94",
  salt: "DGv6ra1nlYgDCS1FRnbzlw",
  auth: "BTBZMqHH6r4Tts7J_aSIgg",
  ecdhSecret: "kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs",
  prkKey: "Snr3JMxaHVDXHWJn5wdC52WjpCtd2EIEGBykDcZW32k",
  ikm: "S4lYMb_L0FxCeq0WhDx813KgSYqU26kOyzWUdsXYyrg",
  prk: "09_eUZGrsvxChDCGRCdkLiDXrReGOEVeSCdCcPBSJSc",
  cek: "oIhVW04MRdy2XN9CiKLxTg",
  nonce: "4h_95klXJ5E_qnoN",
  ciphertext: "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ",
  body: "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
};

const privateFrom = (publicKey: string, scalar: string, use: KeyUsage[], algorithm: EcKeyImportParams) => {
  const point = d(publicKey);
  return crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: base64url(point.slice(1, 33)), y: base64url(point.slice(33)), d: scalar }, algorithm, false, use);
};

describe("aes128gcm push encryption (RFC 8291)", () => {
  test("the appendix example, byte for byte", async () => {
    const sender = { privateKey: await privateFrom(RFC.asPublic, RFC.asPrivate, ["deriveBits"], ECDH), publicKey: d(RFC.asPublic) };
    const body = await encryptPayload(new TextEncoder().encode(RFC.plaintext), { p256dh: RFC.uaPublic, auth: RFC.auth }, { salt: d(RFC.salt), sender });
    expect(base64url(body)).toBe(RFC.body);
    expect(base64url(body.slice(86))).toBe(RFC.ciphertext);
    // 16-octet salt, record size 4096, a 65-octet key id: the 86-octet header.
    expect(body.slice(16, 21)).toEqual(new Uint8Array([0, 0, 0x10, 0, 65]));
  });

  test("the intermediate values of the appendix", async () => {
    const keys = await contentKeys({ ecdhSecret: d(RFC.ecdhSecret), authSecret: d(RFC.auth), uaPublic: d(RFC.uaPublic), asPublic: d(RFC.asPublic), salt: d(RFC.salt) });
    expect(base64url(keys.prkKey)).toBe(RFC.prkKey);
    expect(base64url(keys.ikm)).toBe(RFC.ikm);
    expect(base64url(keys.prk)).toBe(RFC.prk);
    expect(base64url(keys.cek)).toBe(RFC.cek);
    expect(base64url(keys.nonce)).toBe(RFC.nonce);
  });

  test("the receiver of the example reads it, and a fresh message each time", async () => {
    const receiver = { privateKey: await privateFrom(RFC.uaPublic, RFC.uaPrivate, ["deriveBits"], ECDH), publicKey: d(RFC.uaPublic), auth: d(RFC.auth) };
    expect(await decryptPush(d(RFC.body), receiver)).toBe(RFC.plaintext);
    const once = await encryptPayload(new TextEncoder().encode("same"), { p256dh: RFC.uaPublic, auth: RFC.auth });
    const twice = await encryptPayload(new TextEncoder().encode("same"), { p256dh: RFC.uaPublic, auth: RFC.auth });
    expect(base64url(once)).not.toBe(base64url(twice));
    expect(await decryptPush(once, receiver)).toBe("same");
    await expect(encryptPayload(new Uint8Array(3994), { p256dh: RFC.uaPublic, auth: RFC.auth })).rejects.toThrow();
  });
});

describe("the endpoint a browser sends is attacker-controlled", () => {
  test("only https on the push services' own hosts", () => {
    for (const ok of [
      "https://fcm.googleapis.com/fcm/send/abc:APA91b",
      "https://jmt17.google.com/fcm/send/abc",
      "https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
      "https://web.push.apple.com/QGuQyavXutnMH",
      "https://api.push.apple.com/x",
      "https://wns2-par02p.notify.windows.com/w/?token=BQYAAAB",
    ]) expect(pushEndpoint(ok)).toBe(ok);
    for (const bad of [
      "http://fcm.googleapis.com/fcm/send/abc", "https://fcm.googleapis.com:8443/fcm/send/abc", "https://user:pw@fcm.googleapis.com/x",
      "https://fcm.googleapis.com/x#y", "https://fcm.googleapis.com.evil.example/x", "https://evil-fcm.googleapis.com/x", "https://x.fcm.googleapis.com/x",
      "https://notify.windows.com/x", "https://a.b.notify.windows.com/x", "https://push.apple.com/x", "https://a.b.push.apple.com/x",
      "https://169.254.169.254/latest", "https://127.0.0.1/x", "https://[::1]/x", "https://localhost/x", "https://fcm.googleapis.com./x",
      "https://fcm.googleapis.com/x y", "https://fcm.googleapis.com/x\n", `https://fcm.googleapis.com/${"a".repeat(2048)}`, "ftp://fcm.googleapis.com/x",
      "", 42, null, "not a url",
    ]) expect(pushEndpoint(bad)).toBeNull();
    expect(pushEndpoint("https://FCM.googleapis.com/fcm/send/abc")).toBe("https://fcm.googleapis.com/fcm/send/abc");
  });

  test("its keys: a P-256 point on the curve and a 16-octet secret", async () => {
    const good = await browserSubscription();
    expect(await subscriptionKeys(good.p256dh, good.auth)).toEqual({ p256dh: good.p256dh, auth: good.auth });
    const offCurve = new Uint8Array(65).fill(7);
    offCurve[0] = 4;
    expect(await subscriptionKeys(base64url(offCurve), good.auth)).toBeNull();
    expect(await subscriptionKeys(good.p256dh, base64url(new Uint8Array(15)))).toBeNull();
    expect(await subscriptionKeys(base64url(new Uint8Array(33)), good.auth)).toBeNull();
    expect(await subscriptionKeys(`${good.p256dh}=`, good.auth)).toBeNull();
    expect(await subscriptionKeys(undefined, good.auth)).toBeNull();
  });
});

describe("VAPID (RFC 8292)", () => {
  test("off without both keys, with a malformed one, or with keys that are not a pair", async () => {
    const one = await generateVapidKeys();
    const other = await generateVapidKeys();
    expect(await vapidKeys({})).toBeNull();
    expect(await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: one.publicKey })).toBeNull();
    expect(await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: one.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: "short" })).toBeNull();
    expect(await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: one.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: other.privateKey })).toBeNull();
    expect((await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: one.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: one.privateKey }))?.publicKey).toBe(one.publicKey);
  });

  test("an ES256 token for the push service's origin, for at most a day, from our https origin", async () => {
    const pair = await generateVapidKeys();
    const vapid = (await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: pair.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: pair.privateKey }))!;
    const now = Date.parse("2026-12-25T00:00:00Z");
    const subject = vapidSubject({ AUTH_BASE_URL: "https://auth.solixllc.com/some/path" });
    expect(subject).toBe("https://auth.solixllc.com");
    expect(vapidSubject({ AUTH_BASE_URL: "http://localhost:5173" })).toBeNull();
    const header = await vapidAuthorization(vapid, "https://web.push.apple.com", subject, now);
    const [, token, key] = header.match(/^vapid t=([^,]+), k=(.+)$/)!;
    expect(key).toBe(pair.publicKey);
    const [head, claims, signature] = token!.split(".");
    expect(JSON.parse(new TextDecoder().decode(d(head!)))).toEqual({ typ: "JWT", alg: "ES256" });
    const body = JSON.parse(new TextDecoder().decode(d(claims!))) as { aud: string; exp: number; sub: string };
    expect(body.aud).toBe("https://web.push.apple.com");
    expect(body.sub).toBe("https://auth.solixllc.com");
    expect(body.exp * 1000 - now).toBeLessThanOrEqual(24 * 3600_000);
    expect(body.exp * 1000).toBeGreaterThan(now);
    const verifyKey = await crypto.subtle.importKey("raw", d(pair.publicKey), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, verifyKey, d(signature!), new TextEncoder().encode(`${head}.${claims}`))).toBeTrue();
    // Reused within the hour (Apple asks not to sign more often), and never a mail address.
    expect(await vapidAuthorization(vapid, "https://web.push.apple.com", subject, now + 30 * 60_000)).toBe(header);
    expect(header).not.toContain("mailto");
  });
});

describe("sending one message", () => {
  const errors: unknown[][] = [];
  afterEach(() => { errors.length = 0; });

  async function setup(answer: (url: string, init: RequestInit) => Response | Promise<Response>) {
    const pair = await generateVapidKeys();
    const env = { AUTH_BASE_URL: "https://auth.solixllc.com", WEB_PUSH_VAPID_PUBLIC_KEY: pair.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: pair.privateKey } as unknown as Env;
    const subscription = await browserSubscription();
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const send = (async (url: string, init: RequestInit) => { calls.push({ url, init }); return answer(url, init); }) as unknown as typeof fetch;
    spyOn(console, "error").mockImplementation((...args: unknown[]) => { errors.push(args); });
    return { env, subscription, calls, send };
  }
  const message = { payload: { title: "로그인 승인 요청", body: "Windows Chrome" }, ttl: 170, topic: "signin", urgency: "high" as const };

  test("POSTs the encrypted message with TTL, topic and urgency, and no redirect is followed", async () => {
    const { env, subscription, calls, send } = await setup(() => new Response(null, { status: 201 }));
    expect(await sendWebPush(env, subscription, message, send)).toBe("sent");
    const [{ url, init }] = calls as [{ url: string; init: RequestInit }];
    expect(url).toBe(subscription.endpoint);
    expect(init.method).toBe("POST");
    expect(init.redirect).toBe("manual");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    const headers = init.headers as Record<string, string>;
    expect(headers).toMatchObject({ TTL: "170", Topic: "signin", Urgency: "high", "Content-Encoding": "aes128gcm" });
    expect(headers.Authorization).toStartWith("vapid t=");
    expect(JSON.parse(await decryptPush(init.body as Uint8Array, subscription.receiver))).toEqual(message.payload);
  });

  test("404 and 410 mean the subscription is gone; anything else, a redirect or no answer is a failure", async () => {
    for (const [status, result] of [[404, "gone"], [410, "gone"], [500, "failed"], [301, "failed"], [429, "failed"]] as const) {
      const { env, subscription, send } = await setup(() => new Response(null, { status, headers: status === 301 ? { Location: "https://evil.example/" } : {} }));
      expect(await sendWebPush(env, subscription, message, send)).toBe(result);
    }
    const { env, subscription, send } = await setup(() => { throw new DOMException("timed out", "TimeoutError"); });
    expect(await sendWebPush(env, subscription, message, send)).toBe("failed");
    // The endpoint is a secret: no log line holds it.
    expect(JSON.stringify(errors)).not.toContain("test-endpoint");
    expect(JSON.stringify(errors)).not.toContain("APA91b");
  });

  test("a stored endpoint off the list is never sent to, nor without the keys, nor for a request that is over", async () => {
    const { env, subscription, calls, send } = await setup(() => new Response(null, { status: 201 }));
    expect(await sendWebPush(env, { ...subscription, endpoint: "https://evil.example/push" }, message, send)).toBe("gone");
    expect(await sendWebPush({ ...env, WEB_PUSH_VAPID_PRIVATE_KEY: undefined } as Env, subscription, message, send)).toBe("failed");
    expect(await sendWebPush(env, subscription, { ...message, ttl: 0 }, send)).toBe("failed");
    expect(calls).toHaveLength(0);
  });
});
