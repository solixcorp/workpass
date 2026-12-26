import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { getOpaqueConfig, OpaqueClient, OpaqueID, RegistrationResponse, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { isTrustableChallenge, openStepUpChallenge, satisfyPendingStepUpChallenges } from "../../src/security/step-up";
import { fromWire, opaqueSignIn, toWire } from "../../web/src/lib/opaque";
import { mayOfferTrust, trustThisBrowser } from "../../web/src/lib/trust-browser";
import { harness, ORIGIN } from "../security/hardening-harness";

const fingerprint = { publicKey: "public", region: "us" as const, endpoint: "https://fp.test" };

describe("offering to trust this browser", () => {
  const offer = (over: Partial<Parameters<typeof mayOfferTrust>[0]> = {}) =>
    mayOfferTrust({ trustable: true, fingerprint, passwordHeld: true, administrator: false, ...over });

  test("only where the second factor is an ordinary one", () => {
    expect(offer()).toBeTrue();
    expect(isTrustableChallenge(["untrusted_device"])).toBeTrue();
    expect(isTrustableChallenge(["untrusted_device", "mfa_required"])).toBeTrue();
    expect(isTrustableChallenge(["mfa_enrolled"])).toBeTrue();
    for (const risk of ["vpn_detected", "proxy_detected", "low_identification_confidence", "impossible_travel", "something_new", ""]) {
      expect(isTrustableChallenge([risk])).toBeFalse();
      expect(isTrustableChallenge(["mfa_required", risk])).toBeFalse();
    }
    // An app asks: a trusted browser would not change that.
    expect(offer({ trustable: undefined })).toBeFalse();
    expect(offer({ trustable: false })).toBeFalse();
    expect(isTrustableChallenge([])).toBeFalse();
  });

  test("only where it could be done, and would bring something", () => {
    expect(offer({ fingerprint: null })).toBeFalse();
    expect(offer({ fingerprint: { ...fingerprint, endpoint: null } })).toBeFalse();
    expect(offer({ passwordHeld: false })).toBeFalse();
    expect(offer({ administrator: true })).toBeFalse();
  });
});

describe("registering it with the server", () => {
  const EMAIL = "trust@harden.test";
  const PASSWORD = "Trust-7d9Kpw9zL2xQ";
  const h = harness({
    OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    FINGERPRINT_SERVER_API_KEY: "test", FINGERPRINT_PUBLIC_API_KEY: "public",
  });
  const person = h.browser();
  const realFetch = globalThis.fetch;
  let asked: string[] = [];
  /** What the page's own requests are answered with instead of the worker's answer. */
  let instead: ((path: string, init: RequestInit) => Promise<Response> | null) = () => null;

  const devices = async () => ((await (await person.call("/api/security/trusted-devices")).json()) as { devices: Array<{ label: string; revoked_at: string | null }> }).devices;
  const run = (over: Partial<Parameters<typeof trustThisBrowser>[0]> = {}) =>
    trustThisBrowser({ password: PASSWORD, eventId: async () => crypto.randomUUID(), signal: new AbortController().signal, ...over });

  beforeAll(async () => {
    await h.setup("trustadmin");
    const created = await (await h.admin.call("/api/admin/users", { method: "POST", body: { email: EMAIL, name: "Trust", sendEmail: false } })).json() as any;
    const token = new URL(created.activation.activationUrl).hash.slice(1);
    const config = getOpaqueConfig(OpaqueID.OPAQUE_P256);
    const client = new OpaqueClient(config, ScryptMemHardFn);
    const initial = await client.registerInit(PASSWORD);
    if (initial instanceof Error) throw initial;
    const start = await (await person.call("/api/activation/register/start", { method: "POST", body: { token, registrationRequest: toWire(initial.serialize()) } })).json() as any;
    const finish = await client.registerFinish(RegistrationResponse.deserialize(config, fromWire(start.registrationResponse)), start.serverIdentity, start.credentialIdentifier);
    if (finish instanceof Error) throw finish;
    expect((await person.call("/api/activation/register/finish", { method: "POST", body: { token, record: toWire(finish.record.serialize()) } })).status).toBe(200);
    person.jar.clear();

    globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const url = String(input);
      if (url.startsWith("https://api.fpjs.io/")) {
        return Response.json({ event_id: url.split("/").at(-1), timestamp: Date.now(), url: `${ORIGIN}/login`, identification: { visitor_id: "visitor", confidence: { score: 0.99 } }, bot: "not_detected" });
      }
      if (!url.startsWith("/")) return realFetch(input, init);
      asked.push(url);
      return (await instead(url, init)) ?? person.call(url, { method: init.method, ...(init.body ? { body: JSON.parse(String(init.body)) } : {}), headers: { "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/140.0 Safari/537.36" } });
    }) as typeof fetch;
    const signedIn = await opaqueSignIn(EMAIL, PASSWORD, { send: (request) => request(new AbortController().signal) });
    expect(signedIn.status).toBe("ok");
  });
  afterEach(() => { instead = () => null; asked = []; });
  afterAll(() => { globalThis.fetch = realFetch; });

  test("a wrong password, no device event or a refusal registers nothing and is no error", async () => {
    expect(await run({ password: "Wrong-7d9Kpw9zL2xQ" })).toBeFalse();
    expect(await run({ eventId: async () => null })).toBeFalse();
    expect(await run({ eventId: async () => { throw new Error("blocked"); } })).toBeFalse();
    instead = (path) => (path === "/api/security/trusted-devices" ? Promise.resolve(Response.json({ error: "no" }, { status: 403 })) : null);
    expect(await run()).toBeFalse();
    instead = () => Promise.reject(new TypeError("offline"));
    expect(await run()).toBeFalse();
    instead = () => null;
    expect(await devices()).toHaveLength(0);
  });

  test("a slow answer is not waited for, and what was running is stopped", async () => {
    let open = 0;
    // Never answers; like the real one it ends only with its signal, also when that is over before it starts.
    instead = (_path, init) => new Promise((_, reject) => {
      open += 1;
      const stop = () => { open -= 1; reject(new DOMException("Aborted", "AbortError")); };
      if (init.signal?.aborted) stop();
      else init.signal?.addEventListener("abort", stop, { once: true });
    });
    const began = Date.now();
    expect(await run({ limit: 50 })).toBeFalse();
    expect(Date.now() - began).toBeLessThan(1000);
    const leaving = new AbortController();
    const given = run({ signal: leaving.signal });
    setTimeout(() => leaving.abort(), 20);
    expect(await given).toBeFalse();
    expect(await run({ signal: leaving.signal })).toBeFalse();
    await Bun.sleep(100);
    expect(asked).toContain("/api/mfa/gate/password/start");
    expect(open).toBe(0);
    expect(asked).not.toContain("/api/security/trusted-devices");
  });

  test("while the second factor is still owed the account's role can be read, and nothing can be trusted", async () => {
    const { user } = await (await person.call("/api/auth/get-session")).json() as { user: { id: string } };
    expect(await openStepUpChallenge({ env: h.env, sessionToken: person.token(), userId: user.id, reasons: ["mfa_required"], requestPath: "/api/opaque/auth/finish" })).toBeTrue();
    const session = await (await person.call("/api/auth/get-session")).json() as { user: { role: string } };
    expect(session.user.role).toBe("user");
    expect(await run()).toBeFalse();
    expect(await devices()).toHaveLength(0);
    await satisfyPendingStepUpChallenges(h.env, user.id, person.token());
  });

  test("the device is trusted, under the name the sessions have", async () => {
    expect(await run()).toBeTrue();
    expect(await devices()).toMatchObject([{ label: "Mac · Chrome 140", revoked_at: null }]);
  });
});

test("the sign-in empties the kept password before it is used, when leaving and when the page is left", async () => {
  const login = await Bun.file(new URL("../../web/src/features/auth/login-page.tsx", import.meta.url)).text();
  const between = (from: string, to: string) => login.slice(login.indexOf(from), login.indexOf(to, login.indexOf(from)));
  const after = between("const afterSecond: Task", "return attempt.next(finish)");
  expect(after.indexOf("drop()")).toBeGreaterThan(-1);
  expect(after.indexOf("drop()")).toBeLessThan(after.indexOf("trustThisBrowser("));
  expect(between("const leave: Task", "signOut(")).toContain("drop()");
  expect(login).toContain("window.addEventListener('pagehide', drop)");
  // Kept only when trust was offered, or the sign-in's other names wait for the second factor.
  expect(between("async function letIn", "return attempt.next(afterSignIn)")).toMatch(/if \(password && \(offered \|\| names\)\) \{\s+hold\(password, true\)/);
  expect(after.indexOf("drop()")).toBeLessThan(after.indexOf("kept.names!(kept.password)"));
});
