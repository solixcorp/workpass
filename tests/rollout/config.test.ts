import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parseJsonc, parseRolloutConfig } from "../../scripts/rollout/config";
import { extractJson } from "../../scripts/rollout/wrangler";

describe("wrangler.jsonc", () => {
  test("parses comments, trailing commas and urls inside strings", () => {
    const parsed = parseJsonc(`{
      // line comment with "quotes" and a trailing comma below
      "a": "https://example.test/x", /* block */ "b": [1, 2,],
      "c": "// not a comment",
    }`) as Record<string, unknown>;
    expect(parsed).toEqual({ a: "https://example.test/x", b: [1, 2], c: "// not a comment" });
  });

  test("the repository's file yields the production target", () => {
    const config = parseRolloutConfig(readFileSync("wrangler.jsonc", "utf8"));
    expect(config.workerName).toBe("internal-auth");
    expect(config.d1Name).toBe("internal-auth");
    expect(config.origin).toBe("https://auth.solixllc.com");
    expect(config.vars.ENABLE_MIGRATIONS).toBe("false");
    expect(config.buckets).toEqual([
      { binding: "AUDIT_BACKUP", name: "internal-auth-audit-backup" },
      { binding: "APPLICATION_ICONS", name: "internal-auth-application-icons" },
      { binding: "PROFILE_PICTURES", name: "internal-auth-profile-pictures" },
    ]);
  });

  test("a config without a database, origin or worker name is refused", () => {
    expect(() => parseRolloutConfig(`{ "vars": { "AUTH_BASE_URL": "https://a.test" }, "name": "x" }`)).toThrow(/d1_databases/);
    expect(() => parseRolloutConfig(`{ "name": "x", "d1_databases": [{ "binding": "DB", "database_name": "d" }] }`)).toThrow(/AUTH_BASE_URL/);
    expect(() => parseRolloutConfig(`{ "d1_databases": [{ "binding": "DB", "database_name": "d" }], "vars": { "AUTH_BASE_URL": "https://a.test" } }`)).toThrow(/name/);
  });

  test("named environments are refused, because a deploy would not reach them", () => {
    expect(() => parseRolloutConfig(`{ "name": "x", "env": { "staging": {} }, "d1_databases": [{ "binding": "DB", "database_name": "d" }], "vars": { "AUTH_BASE_URL": "https://a.test" } }`)).toThrow(/env/);
  });
});

describe("wrangler output", () => {
  test("extractJson skips the banner and warnings in front of and the log line behind the JSON", () => {
    const text = "\n ⛅️ wrangler 4.158.0\n[WARNING] Unexpected fields found in observability field: \"storage\"\n[\n  {\n    \"results\": [{\"n\": 1}]\n  }\n]\n\n🪵  Logs were written to \"x\"\n";
    expect(extractJson(text)).toEqual([{ results: [{ n: 1 }] }]);
  });

  test("extractJson reads an object", () => {
    expect(extractJson("banner\n{\n  \"a\": [\n    1\n  ]\n}\nfooter")).toEqual({ a: [1] });
  });

  test("extractJson fails loudly when there is no JSON", () => {
    expect(() => extractJson("You are not authenticated.")).toThrow(/JSON/);
  });
});
