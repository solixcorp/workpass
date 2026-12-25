import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { planEnv, workerNames } from "../scripts/env";
import { halfPairs, needed } from "../scripts/rollout/secrets";
import { vapidKeys } from "../src/mfa/web-push";

const known = workerNames(readFileSync("src/env.ts", "utf8"));
const vars = { SMS_OTP_PROVIDER: "koreaaitel", SMS_PROVIDER: "solapi", MAIL_PROVIDER: "cloudflare" };
const plan = (text: string, live: string[] = []) => planEnv(text, { vars, known, live: new Set(live) });

describe("the file of production secrets", () => {
  test("sends what is filled in and never blanks a live secret", () => {
    expect(plan("KAT_API_KEY=abc\nSMS_FROM=\n# DUO_IKEY=x\n", ["SMS_FROM"]).send).toEqual({ KAT_API_KEY: "abc" });
  });

  test("a live key that stored data depends on is not replaced", () => {
    expect(plan("OPAQUE_MASTER_KEY=new\nAUTH_SECRET=new", ["OPAQUE_MASTER_KEY"])).toMatchObject({ send: { AUTH_SECRET: "new" }, kept: ["OPAQUE_MASTER_KEY"] });
  });

  test("refuses settings, window tokens and names nobody reads", () => {
    const { send, problems } = plan("MAIL_PROVIDER=resend\nMIGRATION_TOKEN=x\nKAT_APIKEY=x");
    expect(send).toEqual({});
    expect(problems).toHaveLength(3);
    expect(plan("SSF_MANAGEMENT_TOKEN=short").problems).toHaveLength(1);
    expect(problems.join()).not.toContain("resend");
  });

  test("names what the chosen providers still need", () => {
    expect(plan("", needed(vars).filter((name) => name !== "KAT_API_KEY")).missing).toEqual(["KAT_API_KEY"]);
    expect(needed({ ...vars, SMS_OTP_PROVIDER: "delivery" })).not.toContain("KAT_API_KEY");
    expect(needed({ ...vars, MAIL_PROVIDER: "resend" })).toContain("MAIL_RESEND_API_KEY");
    expect(needed({ ...vars, ENABLE_SSF_SENDER: "true", ENABLE_SSF_RECEIVER: "true" }).filter((name) => name === "SSF_MANAGEMENT_TOKEN")).toHaveLength(1);
    expect(needed({ ...vars, ENABLE_OAUTH1: "false" })).not.toContain("OAUTH1_MANAGEMENT_TOKEN");
  });

  test("the notification pair: needed, only together, and a live pair is kept", () => {
    const pair = "WEB_PUSH_VAPID_PUBLIC_KEY=pub\nWEB_PUSH_VAPID_PRIVATE_KEY=priv\n";
    expect(needed({ ...vars })).toEqual(expect.arrayContaining(["WEB_PUSH_VAPID_PUBLIC_KEY", "WEB_PUSH_VAPID_PRIVATE_KEY"]));
    expect(plan("")).toMatchObject({ problems: [] });
    expect(plan(pair).send).toMatchObject({ WEB_PUSH_VAPID_PUBLIC_KEY: "pub", WEB_PUSH_VAPID_PRIVATE_KEY: "priv" });
    // Every browser's notifications are tied to the live key: a new pair would turn them all off.
    expect(plan(pair, ["WEB_PUSH_VAPID_PUBLIC_KEY", "WEB_PUSH_VAPID_PRIVATE_KEY"])).toMatchObject({ send: {}, kept: ["WEB_PUSH_VAPID_PUBLIC_KEY", "WEB_PUSH_VAPID_PRIVATE_KEY"] });
    // Half of an old pair is not kept beside half of a new one.
    expect(plan(pair, ["WEB_PUSH_VAPID_PUBLIC_KEY"]).send).toMatchObject({ WEB_PUSH_VAPID_PUBLIC_KEY: "pub", WEB_PUSH_VAPID_PRIVATE_KEY: "priv" });
    expect(plan("WEB_PUSH_VAPID_PUBLIC_KEY=pub\n").problems).toEqual([expect.stringContaining("WEB_PUSH_VAPID_PRIVATE_KEY is missing")]);
    expect(plan("", ["WEB_PUSH_VAPID_PRIVATE_KEY"]).problems).toEqual([expect.stringContaining("WEB_PUSH_VAPID_PUBLIC_KEY is missing")]);
    expect(halfPairs((name) => name === "WEB_PUSH_VAPID_PUBLIC_KEY")).toHaveLength(1);
    expect(halfPairs(() => false)).toEqual([]);
  });

  test("bun run webpush:keygen prints a pair that passes the Worker's check, and nothing else", async () => {
    const child = Bun.spawn(["bun", "run", "scripts/generate-vapid-keys.ts"], { stdout: "pipe", stderr: "pipe" });
    const [out, code] = await Promise.all([new Response(child.stdout).text(), child.exited]);
    expect(code).toBe(0);
    const lines = out.trim().split("\n");
    expect(lines.map((line) => line.split("=")[0])).toEqual(["WEB_PUSH_VAPID_PUBLIC_KEY", "WEB_PUSH_VAPID_PRIVATE_KEY"]);
    const env = Object.fromEntries(lines.map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]));
    expect(await vapidKeys(env)).not.toBeNull();
  });

  test("the example names only what the Worker reads, without values", () => {
    const names = [...readFileSync(".env.prod.example", "utf8").matchAll(/^([A-Z_]+)=(.*)$/gm)];
    expect(names.length).toBeGreaterThan(10);
    for (const [, name, value] of names) {
      expect(known.has(name!)).toBe(true);
      expect(value).toBe("");
    }
  });
});
