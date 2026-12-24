import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { needed, planEnv, workerNames } from "../scripts/env";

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
    expect(problems.join()).not.toContain("resend");
  });

  test("names what the chosen providers still need", () => {
    expect(plan("", needed(vars).filter((name) => name !== "KAT_API_KEY")).missing).toEqual(["KAT_API_KEY"]);
    expect(needed({ ...vars, SMS_OTP_PROVIDER: "delivery" })).not.toContain("KAT_API_KEY");
    expect(needed({ ...vars, MAIL_PROVIDER: "resend" })).toContain("MAIL_RESEND_API_KEY");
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
