import { describe, expect, test } from "bun:test";
import { Gate, CallRefused, WriteRefused, type Backend } from "../../scripts/rollout/gate";

const TARGET = { d1Name: "internal-auth", origin: "https://auth.example.test" };
const VERSION = "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0";
const SHA = "0123456789abcdef0123456789abcdef01234567";
const MARK_OFF = `rollout commit=${SHA} flag=off`;
const MARK_ON = `rollout commit=${SHA} flag=on`;
const wrangler = (...words: string[]) => ["bunx", "wrangler", ...words, "--config", "wrangler.jsonc", "--env-file", "/dev/null"];

function recordingBackend(): Backend & { spawned: string[][]; fetched: string[] } {
  const spawned: string[][] = [];
  const fetched: string[] = [];
  return {
    spawned,
    fetched,
    async spawn(argv) {
      spawned.push(argv);
      return { code: 0, stdout: "", stderr: "" };
    },
    async fetch(url, init) {
      fetched.push(`${init.method ?? "GET"} ${url}`);
      return { status: 200, body: "" };
    },
  };
}

/** Every call the tool may make that changes state, with the input that makes it. */
const WRITES: Array<{ name: string; run: (gate: Gate) => Promise<unknown> }> = [
  { name: "bucket step", run: (gate) => gate.exec(["bun", "run", "scripts/ensure-audit-backup-bucket.ts", "--rollout"]) },
  { name: "web build", run: (gate) => gate.exec(["bun", "run", "web:build"]) },
  { name: "secret put", run: (gate) => gate.exec(wrangler("secret", "put", "MIGRATION_TOKEN"), { stdin: "value" }) },
  { name: "deploy", run: (gate) => gate.exec(wrangler("deploy", "--message", MARK_OFF)) },
  { name: "deploy flag on", run: (gate) => gate.exec(wrangler("deploy", "--var", "ENABLE_MIGRATIONS:true", "--message", MARK_ON)) },
  { name: "migrate", run: (gate) => gate.http(`${TARGET.origin}/_internal/migrate`, { method: "POST", headers: { Authorization: "Bearer abc" } }) },
  { name: "git note", run: (gate) => gate.exec(["git", "notes", "append", "-m", "summary", "HEAD"]) },
];

describe("read-only gate", () => {
  for (const write of WRITES) {
    test(`refuses ${write.name} and never reaches the backend`, async () => {
      const backend = recordingBackend();
      const gate = new Gate(backend, TARGET, "read-only");
      await expect(write.run(gate)).rejects.toBeInstanceOf(WriteRefused);
      expect(backend.spawned).toEqual([]);
      expect(backend.fetched).toEqual([]);
    });
  }

  test("the same writes pass in read-write mode and are recorded as writes", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    for (const write of WRITES) await write.run(gate);
    expect(gate.calls.map((call) => call.class)).toEqual(WRITES.map(() => "write"));
    expect(gate.calls.map((call) => call.name)).toEqual([
      "bucket-step", "web-build", "secret-put-migration-token", "deploy", "deploy", "migrate", "git-note",
    ]);
  });
});

describe("read calls", () => {
  const reads: string[][] = [
    wrangler("whoami", "--json"),
    wrangler("secret", "list"),
    wrangler("deployments", "status", "--json"),
    wrangler("deployments", "list", "--json"),
    wrangler("versions", "list", "--json"),
    wrangler("versions", "view", VERSION, "--json"),
    wrangler("d1", "info", "internal-auth", "--json"),
    wrangler("d1", "time-travel", "info", "internal-auth"),
    wrangler("d1", "execute", "internal-auth", "--remote", "--json", "--command", "SELECT count(*) AS n FROM sqlite_master"),
    wrangler("r2", "bucket", "list"),
    ["git", "status", "--porcelain"],
    ["git", "fetch", "origin", "main"],
    ["git", "rev-parse", "HEAD"],
    ["git", "rev-parse", "origin/main"],
    ["git", "cat-file", "-e", `${SHA}^{commit}`],
    ["git", "merge-base", "--is-ancestor", SHA, "HEAD"],
  ];
  for (const argv of reads) {
    test(`allows ${argv.slice(0, 5).join(" ")}`, async () => {
      const backend = recordingBackend();
      const gate = new Gate(backend, TARGET, "read-only");
      await gate.exec(argv);
      expect(backend.spawned).toEqual([argv]);
      expect(gate.calls[0]!.class).toBe("read");
    });
  }

  test("allows the public probes and the tokenless flag probe", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-only");
    for (const path of ["/", "/health", "/.well-known/openid-configuration", "/saml/metadata?cb=123456"]) {
      await gate.http(`${TARGET.origin}${path}`);
    }
    await gate.http(`${TARGET.origin}/_internal/migrate`, { method: "POST" });
    expect(backend.fetched).toHaveLength(5);
    expect(gate.calls.every((call) => call.class === "read" && !call.authorization)).toBe(true);
  });
});

describe("everything outside the known set is refused, in either mode", () => {
  const refusedExec: Array<[string, string[], { stdin?: string }?]> = [
    ["rollback", ["bunx", "wrangler", "rollback", VERSION]],
    ["secret delete", ["bunx", "wrangler", "secret", "delete", "MIGRATION_TOKEN"]],
    ["secret put of another name", ["bunx", "wrangler", "secret", "put", "AUTH_SECRET"], { stdin: "x" }],
    ["secret bulk", ["bunx", "wrangler", "secret", "bulk", "file.json"]],
    ["d1 export", ["bunx", "wrangler", "d1", "export", "internal-auth", "--remote", "--output", "x.sql"]],
    ["d1 migrations", ["bunx", "wrangler", "d1", "migrations", "apply", "internal-auth", "--remote"]],
    ["d1 time-travel restore", ["bunx", "wrangler", "d1", "time-travel", "restore", "internal-auth", "--bookmark=x"]],
    ["d1 execute --file", ["bunx", "wrangler", "d1", "execute", "internal-auth", "--remote", "--json", "--file", "x.sql"]],
    ["d1 execute without --remote", ["bunx", "wrangler", "d1", "execute", "internal-auth", "--json", "--command", "SELECT 1"]],
    ["d1 execute of another database", ["bunx", "wrangler", "d1", "execute", "other-db", "--remote", "--json", "--command", "SELECT 1"]],
    ["r2 bucket create", ["bunx", "wrangler", "r2", "bucket", "create", "x"]],
    ["r2 object put", ["bunx", "wrangler", "r2", "object", "put", "b/k", "--file", "x"]],
    ["deploy with another var", ["bunx", "wrangler", "deploy", "--var", "ENABLE_ADMIN_BOOTSTRAP:true", "--message", MARK_OFF]],
    ["deploy to an environment", ["bunx", "wrangler", "deploy", "--env", "staging", "--message", MARK_OFF]],
    ["deploy without the lineage mark", ["bunx", "wrangler", "deploy"]],
    ["deploy with a short commit in the mark", ["bunx", "wrangler", "deploy", "--message", "rollout commit=9751052 flag=off"]],
    ["deploy with an uppercase commit in the mark", ["bunx", "wrangler", "deploy", "--message", `rollout commit=${SHA.toUpperCase()} flag=off`]],
    ["deploy with a free-text message", ["bunx", "wrangler", "deploy", "--message", `hand deploy of ${SHA}`]],
    ["deploy whose mark says flag off but sets the flag on", ["bunx", "wrangler", "deploy", "--var", "ENABLE_MIGRATIONS:true", "--message", MARK_OFF]],
    ["deploy whose mark says flag on but does not set it", ["bunx", "wrangler", "deploy", "--message", MARK_ON]],
    ["a commit check on something that is not a full commit id", ["git", "cat-file", "-e", "main^{commit}"]],
    ["an ancestor check against another commit", ["git", "merge-base", "--is-ancestor", SHA, "origin/main"]],
    ["git cat-file with a path", ["git", "cat-file", "-p", SHA]],
    ["versions deploy", ["bunx", "wrangler", "versions", "deploy", "--yes"]],
    ["login", ["bunx", "wrangler", "login"]],
    ["rm", ["rm", "-rf", "."]],
    ["curl", ["curl", "-X", "POST", "https://auth.example.test/_internal/migrate"]],
    ["git push", ["git", "push", "origin", "main"]],
    ["git reset", ["git", "reset", "--hard"]],
    ["git notes on another ref", ["git", "notes", "--ref", "x", "append", "-m", "m", "HEAD"]],
    ["stdin on a command that takes none", ["bunx", "wrangler", "deploy", "--message", MARK_OFF], { stdin: "token" }],
    ["secret put without a value", ["bunx", "wrangler", "secret", "put", "MIGRATION_TOKEN"]],
  ];
  for (const mode of ["read-only", "read-write"] as const) {
    for (const [name, argv, options] of refusedExec) {
      test(`${mode}: refuses ${name}`, async () => {
        const backend = recordingBackend();
        const gate = new Gate(backend, TARGET, mode);
        await expect(gate.exec(argv[0] === "bunx" ? wrangler(...argv.slice(2)) : argv, options)).rejects.toBeInstanceOf(Error);
        expect(backend.spawned).toEqual([]);
      });
    }
  }

  test("refuses missing, substituted, or duplicate config and dotenv arguments", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    for (const argv of [
      ["bunx", "wrangler", "deploy", "--message", MARK_OFF],
      ["bunx", "wrangler", "secret", "list", "--config", "other.jsonc", "--env-file", "/dev/null"],
      ["bunx", "wrangler", "secret", "list", "--config", "wrangler.jsonc", "--env-file", ".env"],
      wrangler("deploy", "--message", MARK_OFF, "--config", "other.jsonc"),
      wrangler("d1", "info", "internal-auth", "--json", "--env-file", ".env"),
    ]) {
      await expect(gate.exec(argv)).rejects.toBeInstanceOf(CallRefused);
    }
    expect(backend.spawned).toEqual([]);
  });

  const refusedHttp: Array<[string, string, { method?: string; headers?: Record<string, string>; body?: string }]> = [
    ["bootstrap", "https://auth.example.test/api/admin/bootstrap", { method: "POST" }],
    ["reissue", "https://auth.example.test/_internal/saml/reissue-certificate", { method: "POST", headers: { Authorization: "Bearer x" } }],
    ["GET on the migrate route", "https://auth.example.test/_internal/migrate", {}],
    ["migrate with a body", "https://auth.example.test/_internal/migrate", { method: "POST", headers: { Authorization: "Bearer x" }, body: "{}" }],
    ["migrate on another origin", "https://evil.example.test/_internal/migrate", { method: "POST", headers: { Authorization: "Bearer x" } }],
    ["migrate with a query", "https://auth.example.test/_internal/migrate?x=1", { method: "POST", headers: { Authorization: "Bearer x" } }],
    ["a probe that carries credentials", "https://auth.example.test/health", { headers: { Authorization: "Bearer x" } }],
    ["a probe with a cookie", "https://auth.example.test/health", { headers: { Cookie: "a=b" } }],
    ["DELETE", "https://auth.example.test/health", { method: "DELETE" }],
    ["an unknown path", "https://auth.example.test/api/auth/sign-in/username", {}],
    ["the tokenless flag probe with another header", "https://auth.example.test/_internal/migrate", { method: "POST", headers: { "X-Forwarded-For": "1.1.1.1" } }],
    ["a non-bearer migrate", "https://auth.example.test/_internal/migrate", { method: "POST", headers: { Authorization: "Basic abc" } }],
  ];
  for (const mode of ["read-only", "read-write"] as const) {
    for (const [name, url, init] of refusedHttp) {
      test(`${mode}: refuses ${name}`, async () => {
        const backend = recordingBackend();
        const gate = new Gate(backend, TARGET, mode);
        await expect(gate.http(url, init)).rejects.toBeInstanceOf(Error);
        expect(backend.fetched).toEqual([]);
      });
    }
  }
});

describe("d1 execute", () => {
  const run = (sql: string) => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    return { backend, result: gate.exec(wrangler("d1", "execute", "internal-auth", "--remote", "--json", "--command", sql)) };
  };

  test("accepts one SELECT, with leading space and any case", async () => {
    const { backend, result } = run("  select name from sqlite_master");
    await result;
    expect(backend.spawned).toHaveLength(1);
  });

  const refused: Array<[string, string]> = [
    ["an INSERT", "INSERT INTO user (id) VALUES ('x')"],
    ["an UPDATE", "UPDATE \"user\" SET role = 'admin'"],
    ["a DELETE", "DELETE FROM session"],
    ["a DROP", "DROP TABLE session"],
    ["an ALTER that renames", "ALTER TABLE \"user\" RENAME COLUMN email TO mail"],
    ["an ALTER that drops a column", "ALTER TABLE \"user\" DROP COLUMN email"],
    ["an addition with a second statement", "ALTER TABLE \"user\" ADD COLUMN x TEXT; DROP TABLE session"],
    ["a CREATE with a second statement", "CREATE TABLE t (a); DELETE FROM session"],
    ["a CREATE TABLE AS", "CREATE TABLE t AS SELECT * FROM session"],
    ["a CREATE VIEW", "CREATE VIEW v AS SELECT 1"],
    ["a trigger with a statement behind it", "CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END; DROP TABLE session; SELECT 1; END"],
    ["an addition with a comment", "CREATE TABLE t (a) -- x"],
    ["a PRAGMA", "PRAGMA writable_schema = 1"],
    ["a WITH statement", "WITH x AS (SELECT 1) SELECT * FROM x"],
    ["two statements", "SELECT 1; DELETE FROM session"],
    ["a trailing semicolon", "SELECT 1;"],
    ["a line comment", "SELECT 1 -- ; x"],
    ["a block comment", "SELECT /* x */ 1"],
    ["an empty statement", "   "],
    ["ATTACH", "SELECT 1 FROM x WHERE y IN (ATTACH)"],
    ["load_extension", "SELECT load_extension('x')"],
    ["a statement that is not a SELECT but contains one", "EXPLAIN SELECT 1"],
  ];
  for (const [name, sql] of refused) {
    test(`refuses ${name}`, async () => {
      const { backend, result } = run(sql);
      await expect(result).rejects.toBeInstanceOf(CallRefused);
      expect(backend.spawned).toEqual([]);
    });
  }

  test("one addition to the schema is a write: allowed in a run, refused in a read-only command", async () => {
    for (const sql of [
      "CREATE TABLE IF NOT EXISTS t (a TEXT)", 'create table "t" ("a" text)', "CREATE UNIQUE INDEX i ON t(a) WHERE a = 'x'",
      "ALTER TABLE t ADD COLUMN b TEXT", "CREATE TRIGGER g AFTER INSERT ON t BEGIN SELECT CASE WHEN 1 THEN 2 END; END",
    ]) {
      const { backend, result } = run(sql);
      await result;
      expect(backend.spawned).toHaveLength(1);
      const reader = recordingBackend();
      await expect(new Gate(reader, TARGET, "read-only").exec(wrangler("d1", "execute", "internal-auth", "--remote", "--json", "--command", sql))).rejects.toBeInstanceOf(WriteRefused);
      expect(reader.spawned).toEqual([]);
    }
  });

  test("refuses extra arguments after the command", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    await expect(
      gate.exec(wrangler("d1", "execute", "internal-auth", "--remote", "--json", "--command", "SELECT 1", "--file", "x.sql")),
    ).rejects.toBeInstanceOf(CallRefused);
  });
});

describe("secrets never travel in argv or URLs", () => {
  test("a protected value in argv, URL or probe is refused before the backend", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    gate.protect("s3cr3t-token-value");
    await expect(gate.exec(["git", "notes", "append", "-m", "token s3cr3t-token-value", "HEAD"])).rejects.toBeInstanceOf(Error);
    await expect(gate.http(`${TARGET.origin}/saml/metadata?cb=s3cr3t-token-value`)).rejects.toBeInstanceOf(Error);
    expect(backend.spawned).toEqual([]);
    expect(backend.fetched).toEqual([]);
  });

  test("the secret put value and the Authorization header reach the backend but are not recorded", async () => {
    const backend = recordingBackend();
    const gate = new Gate(backend, TARGET, "read-write");
    gate.protect("s3cr3t-token-value");
    await gate.exec(wrangler("secret", "put", "MIGRATION_TOKEN"), { stdin: "s3cr3t-token-value" });
    await gate.http(`${TARGET.origin}/_internal/migrate`, { method: "POST", headers: { Authorization: "Bearer s3cr3t-token-value" } });
    expect(JSON.stringify(gate.calls)).not.toContain("s3cr3t-token-value");
    expect(gate.calls.map((call) => [call.stdin, call.authorization])).toEqual([[true, false], [false, true]]);
  });
});
