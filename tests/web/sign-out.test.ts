import { describe, expect, test } from "bun:test";

// auth-client.ts reads the address of the page when it is loaded.
(globalThis as { window?: unknown }).window ??= { location: { origin: "http://localhost" } };
const { signOutEverywhere } = await import("../../web/src/lib/sign-out");
type Steps = Parameters<typeof signOutEverywhere>[0];

const never = () => new Promise<never>(() => undefined);

/** Every step noted in order; a limit that is set runs out at once when `impatient`. */
function setup(steps: Partial<Steps> = {}, impatient = false) {
  const log: string[] = [];
  const noted = (name: string, own: ((...args: never[]) => Promise<unknown>) | undefined, answer: unknown) => async (...args: never[]) => {
    log.push(name);
    return own ? own(...args) : answer;
  };
  const all = {
    samlApps: noted("samlApps", steps.samlApps, true),
    oidcAppsSignedIn: noted("oidc", steps.oidcAppsSignedIn, false),
    endForSaml: noted("saml", steps.endForSaml, ["https://a.test/slo", "https://b.test/slo"]),
    end: noted("end", steps.end, undefined),
    tell: async (address: string) => { log.push(address); return steps.tell?.(address); },
  } as Steps;
  const timer = {
    set: (run: () => void) => (impatient ? setTimeout(run, 5) : 0),
    clear: (id: unknown) => clearTimeout(id as ReturnType<typeof setTimeout>),
  };
  return { log, run: () => signOutEverywhere(all, timer) };
}

describe("signing out", () => {
  test("SAML apps get their logout address, then the ordinary sign-out cleans up", async () => {
    const { log, run } = setup();
    await run();
    expect(log).toEqual(["samlApps", "oidc", "saml", "https://a.test/slo", "https://b.test/slo", "end"]);
  });

  test("without a SAML app it is the ordinary sign-out alone", async () => {
    const { log, run } = setup({ samlApps: async () => false });
    await run();
    expect(log).toEqual(["samlApps", "end"]);
  });

  test("an OIDC app that is signed in keeps its own logout notice", async () => {
    const { log, run } = setup({ oidcAppsSignedIn: async () => true });
    await run();
    expect(log).toEqual(["samlApps", "oidc", "end"]);
  });

  test("not being able to look, or a broken SAML step, still signs out", async () => {
    const blind = setup({ samlApps: async () => { throw new Error("offline"); } });
    await blind.run();
    expect(blind.log).toEqual(["samlApps", "end"]);
    const broken = setup({ endForSaml: async () => { throw new Error("500"); } });
    await broken.run();
    expect(broken.log.at(-1)).toBe("end");
  });

  test("nothing that does not answer holds it up", async () => {
    for (const steps of [{ samlApps: never }, { oidcAppsSignedIn: never }, { endForSaml: never }, { tell: never }] as Partial<Steps>[]) {
      const { log, run } = setup(steps, true);
      await run();
      expect(log).toContain("end");
    }
  });

  test("it fails only when the session may still be there", async () => {
    const broken = async () => { throw new Error("offline"); };
    await expect(setup({ samlApps: async () => false, end: broken }).run()).rejects.toThrow("offline");
    await expect(setup({ samlApps: async () => false, end: never }, true).run()).rejects.toThrow("Timed out");
    await expect(setup({ endForSaml: broken, end: broken }).run()).rejects.toThrow("offline");
    // The SAML step had already ended it.
    await setup({ end: broken }).run();
    await setup({ endForSaml: async () => [], end: broken }).run();
  });

  test("the page's policy lets the apps be called the way it is done", async () => {
    const headers = await Bun.file(new URL("../../web/public/_headers", import.meta.url)).text();
    expect(headers).toMatch(/img-src [^;]*\bhttps:/);
    expect(await Bun.file(new URL("../../web/src/lib/sign-out.ts", import.meta.url)).text()).toContain("new Image()");
  });
});
