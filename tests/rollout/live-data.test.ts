import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { buildSourceIndex, findUnknownLiveData, parseAcknowledged } from "../../scripts/rollout/live-data";
import type { SchemaShape } from "../../scripts/rollout/schema";

const shape = (tables: Record<string, string[]>): SchemaShape => ({ tables, indexes: {}, triggers: {} });
const REASON = "written by a production version (before 2026-12-18) whose source is in no commit; data retained; see the git note on a036064";

describe("the acknowledged list", () => {
  test("one entry per line: name | reason | date; comments and blank lines are skipped", () => {
    const ack = parseAcknowledged(`# header\n\nlogin_method_limits | ${REASON} | 2026-12-19\napp_grant_events.visitor_digest | ${REASON} | 2026-12-19\n`);
    expect([...ack.tables.keys()]).toEqual(["login_method_limits"]);
    expect([...ack.columns.keys()]).toEqual(["app_grant_events.visitor_digest"]);
    expect(ack.tables.get("login_method_limits")).toEqual({ reason: REASON, date: "2026-12-19" });
  });

  const bad: Array<[string, string]> = [
    ["a missing reason", "login_method_limits | | 2026-12-19"],
    ["a missing date", `login_method_limits | ${REASON}`],
    ["a date that is not a date", `login_method_limits | ${REASON} | yesterday`],
    ["a name with spaces", `login method | ${REASON} | 2026-12-19`],
    ["a name with two dots", `a.b.c | ${REASON} | 2026-12-19`],
    ["a duplicate", `a | ${REASON} | 2026-12-19\na | ${REASON} | 2026-12-19`],
  ];
  for (const [name, text] of bad) {
    test(`refuses ${name}`, () => {
      expect(() => parseAcknowledged(text)).toThrow();
    });
  }

  test("the seed holds exactly the eleven tables and three columns found in production on 2026-12-19", () => {
    const ack = parseAcknowledged(readFileSync("scripts/rollout/acknowledged-live-data.txt", "utf8"));
    expect([...ack.tables.keys()].sort()).toEqual([
      "account_activation_codes", "account_security_requirements", "invitation_places", "invitation_user_applications",
      "login_method_challenges", "login_method_limits", "login_method_sessions", "mfa_disabled_methods",
      "public_invitation_uses", "public_invitations", "user_required_security",
    ]);
    expect([...ack.columns.keys()].sort()).toEqual([
      "account_activation_tokens.source_method", "app_grant_events.session_token_hash", "app_grant_events.visitor_digest",
    ]);
    for (const entry of [...ack.tables.values(), ...ack.columns.values()]) expect(entry.reason).toBe(REASON);
  });

  test("nothing in the seed is a table or column the code in src/ knows about", () => {
    const source = buildSourceIndex(readTypeScript("src"));
    const ack = parseAcknowledged(readFileSync("scripts/rollout/acknowledged-live-data.txt", "utf8"));
    for (const table of ack.tables.keys()) expect(source.mentions(table), table).toBe(false);
    for (const key of ack.columns.keys()) {
      const [table, column] = key.split(".") as [string, string];
      expect(source.addsColumn(table, column), key).toBe(false);
    }
  });
});

describe("unknown live data", () => {
  const expected = shape({ user: ["id", "email"], app_grant_events: ["id", "kind"] });
  const source = buildSourceIndex([
    { path: "a.ts", text: 'CREATE TABLE IF NOT EXISTS lazy_table (id TEXT, token TEXT, secret_value TEXT); const lazyUse = "lazy_table";' },
    { path: "b.ts", text: 'await db.prepare("ALTER TABLE user ADD COLUMN telegram TEXT").run(); const x = "visitor_digest"; // app_grant_events' },
    { path: "c.ts", text: 'await db.prepare("ALTER TABLE app_grant_events ADD COLUMN risk_note TEXT").run();' },
  ]);
  const none = parseAcknowledged("");
  const find = (live: SchemaShape, rows: Record<string, number>, ack = none) => findUnknownLiveData(expected, live, rows, ack, source);

  test("a live table the expected schema lacks, with rows, is unknown unless the code names it", () => {
    const unknown = find(shape({ ...expected.tables, mystery: ["a"] }), { mystery: 7 });
    expect(unknown.tables).toEqual([{ name: "mystery", rows: 7 }]);
    expect(unknown.columns).toEqual([]);
  });

  test("an unknown table is reported with and without rows", () => {
    const unknown = find(shape({ ...expected.tables, empty_one: ["a"], full_one: ["a"] }), { empty_one: 0, full_one: 12 });
    expect(unknown.tables).toEqual([{ name: "empty_one", rows: 0 }, { name: "full_one", rows: 12 }]);
  });

  test("an unknown column of a known table is reported with the table's row count", () => {
    const unknown = find(shape({ user: ["id", "email", "avatar"], app_grant_events: ["id", "kind"] }), { user: 5 });
    expect(unknown.columns).toEqual([{ table: "user", column: "avatar", rows: 5 }]);
  });

  test("a column whose name occurs in the code for another table is still unknown", () => {
    const unknown = find(shape({ user: ["id", "email"], app_grant_events: ["id", "kind", "visitor_digest"] }), { app_grant_events: 3 });
    expect(unknown.columns).toEqual([{ table: "app_grant_events", column: "visitor_digest", rows: 3 }]);
  });

  test("a column the code adds with ALTER TABLE is known", () => {
    const unknown = find(shape({ user: ["id", "email", "telegram"], app_grant_events: ["id", "kind", "risk_note"] }), {});
    expect(unknown.columns).toEqual([]);
  });

  test("a live-only table whose name occurs in src/ is known, and so are its columns that the code names beside it", () => {
    const unknown = find(shape({ ...expected.tables, lazy_table: ["id", "token"] }), { lazy_table: 2 });
    expect(unknown.tables).toEqual([]);
    expect(unknown.columns).toEqual([]);
  });

  test("a column of a known live-only table that no file names beside the table is unknown", () => {
    const unknown = find(shape({ ...expected.tables, lazy_table: ["id", "foreign_column"] }), { lazy_table: 2 });
    expect(unknown.columns).toEqual([{ table: "lazy_table", column: "foreign_column", rows: 2 }]);
  });

  test("an acknowledged table and an acknowledged column are not unknown", () => {
    const ack = parseAcknowledged(`mystery | ${REASON} | 2026-12-19\nuser.avatar | ${REASON} | 2026-12-19`);
    const unknown = find(shape({ user: ["id", "email", "avatar"], app_grant_events: ["id", "kind"], mystery: ["a", "b"] }), { user: 5, mystery: 1 }, ack);
    expect(unknown).toEqual({ tables: [], columns: [] });
  });

  test("an unknown table does not also list its own columns", () => {
    const unknown = find(shape({ ...expected.tables, mystery: ["a", "b"] }), { mystery: 1 });
    expect(unknown.columns).toEqual([]);
  });

  test("names are matched as whole words", () => {
    const unknown = find(shape({ ...expected.tables, lazy: ["a"], lazy_table_x: ["a"] }), {});
    expect(unknown.tables.map((entry) => entry.name)).toEqual(["lazy", "lazy_table_x"]);
  });
});

function readTypeScript(directory: string): Array<{ path: string; text: string }> {
  const files: Array<{ path: string; text: string }> = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) files.push(...readTypeScript(path));
    else if (path.endsWith(".ts")) files.push({ path, text: readFileSync(path, "utf8") });
  }
  return files;
}
