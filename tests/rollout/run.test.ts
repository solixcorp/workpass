import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_TIMING } from "../../scripts/rollout/context";
import { OBJECTS_SQL, COLUMNS_SQL } from "../../scripts/rollout/schema";
import { HEAD, ORIGIN, type Event, type FakeProduction } from "./fake-production";
import { expectedSchema, modeOf, rolloutFiles, rolloutText, setup, TOKEN, type Setup } from "./harness";

const created: string[] = [];
async function make(options: Parameters<typeof setup>[0] = {}): Promise<Setup> {
  const s = await setup(options);
  created.push(s.cwd);
  return s;
}
afterAll(() => {
  for (const dir of created) rmSync(dir, { recursive: true, force: true });
});

const FAKE_BEFORE_VERSION = "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0";

/** What a write event was, in the tool's own words. */
function kind(event: Event): string {
  if (event.what === "bun run web:build") return "build";
  if (event.what.startsWith("bun run scripts/ensure-audit-backup-bucket")) return "bucket";
  if (event.what.startsWith("bunx wrangler secret put")) return "secret-put";
  if (event.what.startsWith("bunx wrangler deploy")) return event.what.includes("--var ENABLE_MIGRATIONS:true") ? "deploy-on" : "deploy-off";
  if (event.what.startsWith("git notes")) return "note";
  if (event.what.includes(" d1 execute ")) return "add";
  if (event.what.startsWith("POST /_internal/migrate")) return "migrate";
  return event.what;
}
const writes = (fake: FakeProduction): string[] => fake.writes.map(kind);
const migrateEvents = (fake: FakeProduction): Event[] => fake.events.filter((event) => event.what === "POST /_internal/migrate");
const authorized = (fake: FakeProduction): Event[] => migrateEvents(fake).filter((event) => event.authorized);

async function needing(): Promise<Setup> {
  const expected = await expectedSchema();
  return make({ missing: [{ table: "saml_attribute_mappings" }, { column: ["user", "telegramUsername"] }, { index: Object.keys(expected.indexes)[0]! }] });
}

describe("snapshot, compare and plan cannot write", () => {
  test("snapshot records production in a 0600 file, with a handful of wrangler calls and no row contents", async () => {
    const s = await make();
    expect(await s.run(["snapshot"])).toBe(0);
    expect(s.fake.writes).toEqual([]);
    const files = rolloutFiles(s.cwd);
    expect(files).toHaveLength(1);
    expect(modeOf(join(s.cwd, ".rollout", files[0]!))).toBe(0o600);
    expect(modeOf(join(s.cwd, ".rollout"))).toBe(0o700);
    expect(s.out).toHaveLength(1);

    const sql = s.fake.events.filter((event) => event.what.includes("d1 execute")).map((event) => event.what.split("--command ")[1]!.split(" --config ")[0]!);
    expect(sql.length).toBeGreaterThan(0);
    expect(sql.length).toBeLessThanOrEqual(6);
    for (const statement of sql) {
      const allowed = statement === OBJECTS_SQL || statement === COLUMNS_SQL || /^SELECT (\(SELECT count\(\*\) FROM "[A-Za-z0-9_]+"\) AS c\d+(, )?)+$/.test(statement);
      expect(allowed, statement).toBe(true);
    }
  });

  test("snapshot content: names of secrets, variables, bindings, schema, counts, buckets, probes", async () => {
    const s = await make();
    await s.run(["snapshot", "--out", "out/snap.json"]);
    const snapshot = JSON.parse(readFileSync(join(s.cwd, "out", "snap.json"), "utf8"));
    expect(snapshot.format).toBe(1);
    expect(snapshot.commit).toBe(HEAD);
    expect(snapshot.account).toEqual({ names: ["Solix Corporation"], idSuffixes: ["0c68b0d74".slice(-6)], authType: "OAuth Token" });
    expect(snapshot.secrets).toContain("MIGRATION_TOKEN");
    expect(snapshot.active.versionId).toBe(FAKE_BEFORE_VERSION);
    expect(Object.keys(snapshot.active.plainTextVars)).toContain("ENABLE_MIGRATIONS");
    expect(snapshot.active.bindings.map((binding: { name: string }) => binding.name)).toContain("DB");
    expect(snapshot.active.bindings).toContainEqual({ name: "PROFILE_PICTURES", type: "r2_bucket", detail: { bucket_name: "internal-auth-profile-pictures" } });
    expect(snapshot.active.bindings.map((binding: { name: string }) => binding.name)).not.toContain("ENABLE_MIGRATIONS");
    expect(snapshot.rollbackTargets.map((target: { id: string }) => target.id)).toEqual(["d985ef6a-7891-4bb2-b270-4c1d9323adc1"]);
    expect(snapshot.d1.bookmark).toMatch(/^0000/);
    expect(snapshot.schema.tables.user).toContain("email");
    expect(snapshot.rows.audit_events).toBe(3262);
    expect(snapshot.buckets).toEqual([
      { binding: "AUDIT_BACKUP", name: "internal-auth-audit-backup", exists: true },
      { binding: "APPLICATION_ICONS", name: "internal-auth-application-icons", exists: true },
      { binding: "PROFILE_PICTURES", name: "internal-auth-profile-pictures", exists: true },
    ]);
    expect(snapshot.probes.map((probe: { status: number }) => probe.status)).toEqual([200, 200, 200, 200]);
    expect(snapshot.probes[3].certificates).toHaveLength(1);
    expect(snapshot.probes[3].entityId).toBe(`${ORIGIN}/saml/metadata`);
  });

  test("two snapshots compare clean", async () => {
    const s = await make();
    await s.run(["snapshot", "--out", "a.json"]);
    await s.run(["snapshot", "--out", "b.json"]);
    s.out.length = 0;
    expect(await s.run(["compare", join(s.cwd, "a.json"), join(s.cwd, "b.json")])).toBe(0);
    expect(s.out[0]).toContain("compare: ok");
    expect(s.fake.writes).toEqual([]);
  });

  test("compare exits 1 and names what was lost", async () => {
    const s = await make();
    await s.run(["snapshot", "--out", "a.json"]);
    s.fake.secrets.delete("OPAQUE_MASTER_KEY");
    s.fake.rows.audit_events = 10;
    await s.run(["snapshot", "--out", "b.json"]);
    s.out.length = 0;
    expect(await s.run(["compare", join(s.cwd, "a.json"), join(s.cwd, "b.json")])).toBe(1);
    expect(s.out.join("\n")).toContain("FAIL secret-gone: OPAQUE_MASTER_KEY");
    expect(s.out.join("\n")).toContain("FAIL rows-decreased: audit_events");
  });

  test("plan on a production that needs the migration issues no write and leaves no file", async () => {
    const s = await needing();
    expect(await s.run(["plan"])).toBe(0);
    expect(s.fake.writes).toEqual([]);
    expect(rolloutFiles(s.cwd)).toEqual([]);
    const text = s.out.join("\n");
    expect(text).toContain("migration NEEDED");
    expect(text).toContain("saml_attribute_mappings");
    expect(text).toContain("user.telegramUsername");
    expect(text).toContain("secret put MIGRATION_TOKEN");
  });
});

describe("snapshot and plan, other cases", () => {
  test("snapshot without a login stops with the reason and writes nothing", async () => {
    const s = await make();
    s.fake.loggedIn = false;
    expect(await s.run(["snapshot"])).toBe(1);
    expect(s.out.join("\n")).toContain("not authenticated");
    expect(rolloutFiles(s.cwd)).toEqual([]);
  });

  test("plan names the buckets the bucket step would create", async () => {
    const s = await make();
    s.fake.buckets = [];
    expect(await s.run(["plan"])).toBe(0);
    expect(s.out).toContain("plan: 3. bun run scripts/ensure-audit-backup-bucket.ts --rollout (3 bucket(s); creates internal-auth-audit-backup, internal-auth-application-icons, internal-auth-profile-pictures)");
    expect(s.fake.writes).toEqual([]);
  });

  test("a snapshot counts every table with a few queries", async () => {
    const s = await make();
    await s.run(["snapshot", "--out", "x.json"]);
    const snapshot = JSON.parse(readFileSync(join(s.cwd, "x.json"), "utf8"));
    expect(Object.keys(snapshot.rows).sort()).toEqual(Object.keys(snapshot.schema.tables).sort());
    expect(Object.keys(snapshot.rows).length).toBeGreaterThan(50);
    expect(s.fake.events.filter((event) => event.what.includes("count(*)")).length).toBe(Math.ceil(Object.keys(snapshot.schema.tables).length / 50));
  });
});

describe("whether a migration is needed is computed", () => {
  test("plan detects the security migration's missing schema and skips migration once applied", async () => {
    // The schema from before the account-lifecycle, audit and grant-expiry changes.
    const s = await make({ missing: [
      { table: "audit_checkpoints" },
      { table: "scim_deactivations" },
      { table: "unconfirmed_email_changes" },
      { column: ["app_temporal_grants", "access_withdrawn_at"] },
      { column: ["location_proofs", "user_id"] },
      { index: "audit_events_started_idx" },
      { trigger: "scim_deactivation_ownership" },
      { trigger: "user_ban_ends_sign_in_state" },
    ] });
    const oldCommit = "5affada76c13234f1bad35ed36c2fc1400d08264";
    s.fake.active.message = `rollout commit=${oldCommit} flag=off`;
    s.fake.knownCommits.add(oldCommit);
    s.fake.ancestors.add(oldCommit);
    expect(await s.run(["plan"])).toBe(0);
    expect(s.out.join("\n")).toContain("production runs 5affada");
    expect(s.out).toContain("plan: migration NEEDED: production lacks 3 tables (audit_checkpoints, scim_deactivations, unconfirmed_email_changes), 2 columns (app_temporal_grants.access_withdrawn_at, location_proofs.user_id), 1 index (audit_events_started_idx), 2 triggers (scim_deactivation_ownership, user_ban_ends_sign_in_state)");
    expect(s.fake.writes).toEqual([]);
    expect(await s.run(["run"])).toBe(0);
    expect(s.fake.migrationRuns).toBe(1);
    s.out.length = 0;
    expect(await s.run(["plan"])).toBe(0);
    expect(s.out.join("\n")).toContain("plan: migration not needed");
  });

  test("a live schema missing a table, a column and an index needs it, and the run fixes exactly that", async () => {
    const s = await make({ missing: [
      { table: "saml_attribute_mappings" },
      { column: ["user", "telegramUsername"] },
      { index: "audit_events_trace_idx" },
    ] });
    expect(await s.run(["run"])).toBe(0);
    expect(s.fake.migrationRuns).toBe(1);
    expect(s.fake.schema.tables.saml_attribute_mappings).toBeDefined();
    expect(s.fake.schema.tables.user).toContain("telegramUsername");
    expect(s.fake.schema.indexes.audit_events_trace_idx).toBe("audit_events");
  });

  test("nothing missing: the cycle is skipped and the flag is never turned on", async () => {
    const s = await make();
    s.out.length = 0;
    expect(await s.run(["plan"])).toBe(0);
    expect(s.out.join("\n")).toContain("migration not needed");
    expect(await s.run(["run"])).toBe(0);
    expect(writes(s.fake)).toEqual(["build", "bucket", "deploy-off", "note"]);
    expect(s.fake.migrationRuns).toBe(0);
    expect(s.fake.token).toBeNull();
    expect(s.fake.versions.some((version) => version.flag)).toBe(false);
    expect(authorized(s.fake)).toEqual([]);
  });

  test("--migrate forces the cycle even when nothing is missing", async () => {
    const s = await make();
    expect(await s.run(["run", "--migrate"])).toBe(0);
    expect(writes(s.fake)).toEqual(["build", "bucket", "secret-put", "deploy-on", "migrate", "deploy-off", "note"]);
    expect(s.out.join("\n")).toContain("forced by --migrate");
  });

  test("objects only production has are ignored when this tree's code or the acknowledged list knows them", async () => {
    const s = await make();
    s.fake.schema.tables.ssf_inbox = ["stream_id", "issuer", "jti", "token_hash", "token", "state", "received_at"];
    expect(await s.run(["plan"])).toBe(0);
    expect(s.out.join("\n")).toContain("migration not needed");
  });

  test("after the cycle the live schema must hold everything expected, or the run fails", async () => {
    const s = await needing();
    s.fake.migrationIsNoop = true;
    s.fake.afterDeploy = () => { delete s.fake.schema.tables.saml_attribute_mappings; };
    expect(await s.run(["run"])).toBe(1);
    expect(s.out.join("\n")).toContain("production still lacks");
    expect(s.out.join("\n")).toContain("saml_attribute_mappings");
  });
});

describe("a complete run with a migration", () => {
  test("goes in the intended order, proves nothing was lost and records itself", async () => {
    const s = await needing();
    expect(await s.run(["run"])).toBe(0);
    expect(writes(s.fake)).toEqual(["build", "bucket", "add", "add", "add", "secret-put", "deploy-on", "migrate", "deploy-off", "note"]);
    expect(s.fake.beforeSnapshotAtFirstWrite).toBe(true);
    expect(s.fake.servedFlag).toBe(false);
    expect(s.fake.active.flag).toBe(false);
    expect(s.fake.migrationRuns).toBe(1);
    expect(s.out.length).toBeLessThanOrEqual(40);
    expect(s.out[s.out.length - 1]).toMatch(/^RESULT: ok, version e36c9ddf -> /);
    const files = rolloutFiles(s.cwd);
    expect(files.some((name) => name.startsWith("before-"))).toBe(true);
    expect(files.some((name) => name.startsWith("after-"))).toBe(true);
    expect(files.some((name) => name.startsWith("summary-"))).toBe(true);
    expect(files).not.toContain("flag-window.json");
    expect(s.fake.notes).toHaveLength(1);
    expect(s.fake.notes[0]).toContain(`version before ${FAKE_BEFORE_VERSION}`);
    expect(s.fake.notes[0]).toContain("migration ran");
    expect(s.fake.notes[0]).toContain("d1 bookmark before 0000");
    expect(s.out.join("\n")).toContain("compare: ok");
  });

  test("the deploys carry the commit, and only the first one carries the flag", async () => {
    const s = await needing();
    await s.run(["run"]);
    const deploys = s.fake.writes.filter((event) => event.what.includes("wrangler deploy")).map((event) => event.what);
    expect(deploys).toEqual([
      `bunx wrangler deploy --var ENABLE_MIGRATIONS:true --message rollout commit=${HEAD} flag=on --config wrangler.jsonc --env-file /dev/null`,
      `bunx wrangler deploy --message rollout commit=${HEAD} flag=off --config wrangler.jsonc --env-file /dev/null`,
    ]);
  });
});

describe("the schema is complete before new code takes a request", () => {
  const adding = (argv: string[]): boolean => argv[2] === "d1" && /^(CREATE|ALTER)/.test(argv[8] ?? "");

  test("everything is there when the first deploy happens", async () => {
    const s = await needing();
    let atDeploy: string[] | null = null;
    s.fake.afterDeploy = () => { atDeploy ??= Object.keys(s.fake.schema.tables); };
    expect(await s.run(["run"])).toBe(0);
    expect(atDeploy!).toContain("saml_attribute_mappings");
  });

  test("a statement that fails, or whose answer is lost, is made up for from the live schema", async () => {
    for (const how of ["failExec", "failAfterEffect"] as const) {
      const s = await needing();
      s.fake[how].push({ match: (argv) => adding(argv) && argv[8]!.startsWith("ALTER"), times: 1 });
      expect(await s.run(["run"])).toBe(0);
      expect(s.fake.schema.tables.user!.filter((column) => column === "telegramUsername")).toHaveLength(1);
    }
  });

  test("when it cannot be completed nothing is deployed, and the next run still does the whole migration", async () => {
    const s = await needing();
    s.fake.failExec.push({ match: (argv) => adding(argv) && argv[8]!.startsWith("CREATE INDEX"), times: 3 });
    expect(await s.run(["run"])).toBe(1);
    expect(s.out.join("\n")).toContain("nothing was deployed");
    expect(s.fake.versions).toHaveLength(2);
    expect(rolloutFiles(s.cwd)).toContain("schema-additions.json");
    expect(await s.run(["run"])).toBe(0);
    expect(s.fake.migrationRuns).toBe(1);
    expect(rolloutFiles(s.cwd)).not.toContain("schema-additions.json");
  });

  test("a migration that failed after the additions runs again, though the schema looks complete", async () => {
    const s = await needing();
    s.fake.authorizedOverride = 500;
    expect(await s.run(["run"])).toBe(1);
    s.fake.authorizedOverride = null;
    s.fake.ancestors.add(HEAD);
    expect(await s.run(["run"])).toBe(0);
    expect(s.fake.migrationRuns).toBe(1);
  });

  test("a signal between two statements stops before any deploy", async () => {
    const s = await needing();
    s.fake.onEvent = (event) => { if (event.what.includes("CREATE TABLE")) s.controller.abort(); };
    expect(await s.run(["run"])).toBe(1);
    expect(writes(s.fake).slice(0, 3)).toEqual(["build", "bucket", "add"]);
    expect(s.fake.versions).toHaveLength(2);
  });
});

describe("the migration token", () => {
  test("is only in the stdin of secret put and in one Authorization header, never in argv, output, files or the note", async () => {
    const s = await needing();
    expect(await s.run(["run"])).toBe(0);
    expect(s.fake.token).toBe(TOKEN);
    for (const event of s.fake.events) expect(event.what).not.toContain(TOKEN);
    expect(s.fake.events.filter((event) => event.stdin !== undefined).map((event) => [kind(event), event.stdin])).toEqual([["secret-put", TOKEN]]);
    expect(s.out.join("\n")).not.toContain(TOKEN);
    expect(rolloutText(s.cwd)).not.toContain(TOKEN);
    expect(s.fake.notes.join("\n")).not.toContain(TOKEN);
    expect(authorized(s.fake)).toHaveLength(1);
  });

  test("a token that leaks into an error message is masked in the output", async () => {
    const s = await needing();
    s.fake.failExec.push({ match: (argv) => argv.includes("--var"), times: 1, stderr: `boom: ${TOKEN} appeared` });
    await s.run(["run"]);
    expect(s.out.join("\n")).not.toContain(TOKEN);
    expect(s.out.join("\n")).toContain("***");
    expect(rolloutText(s.cwd)).not.toContain(TOKEN);
    expect(s.fake.notes.join("\n")).not.toContain(TOKEN);
  });

  test("is fresh in each run: the secret holds what this run generated", async () => {
    const s = await needing();
    s.fake.token = "old-token-from-an-earlier-rollout";
    await s.run(["run"]);
    expect(s.fake.token).toBe(TOKEN);
  });
});

describe("the flag is observed without the token", () => {
  test("every tokenless request precedes the authorized one, with a full streak of 401 right before it", async () => {
    const s = await needing();
    await s.run(["run"]);
    const events = migrateEvents(s.fake);
    const at = events.findIndex((event) => event.authorized);
    expect(at).toBeGreaterThanOrEqual(DEFAULT_TIMING.flagConsecutive);
    const before = events.slice(0, at);
    expect(before.every((event) => !event.authorized)).toBe(true);
    expect(before.slice(-DEFAULT_TIMING.flagConsecutive).map((event) => event.result)).toEqual(Array(DEFAULT_TIMING.flagConsecutive).fill(401));
    const after = events.slice(at + 1);
    expect(after.length).toBeGreaterThanOrEqual(DEFAULT_TIMING.flagConsecutive);
    expect(after.every((event) => !event.authorized)).toBe(true);
    expect(after.slice(-DEFAULT_TIMING.flagConsecutive).map((event) => event.result)).toEqual(Array(DEFAULT_TIMING.flagConsecutive).fill(404));
  });

  test("a deploy that has not reached every isolate yet does not fool the observation", async () => {
    // Three probes after each deploy still see the old flag; the streak counts only answers of the new one.
    const lagged = await make({ lag: 3, missing: [{ table: "saml_attribute_mappings" }] });
    expect(await lagged.run(["run"])).toBe(0);
    const events = migrateEvents(lagged.fake);
    const first = events.findIndex((event) => event.authorized);
    // event 0 is the preflight probe; the next three answers still come from the old version
    expect(events.slice(0, 4).map((event) => event.result)).toEqual([404, 404, 404, 404]);
    expect(first).toBe(1 + 3 + DEFAULT_TIMING.flagConsecutive);
    expect(events[first]!.result).toBe(200);
  });

  test("the valid token is retried only on 404 and never sent again after a 200", async () => {
    const s = await needing();
    s.fake.authorizedStale404 = 2;
    expect(await s.run(["run"])).toBe(0);
    expect(authorized(s.fake).map((event) => event.result)).toEqual([404, 404, 200]);
    expect(s.fake.migrationRuns).toBe(1);
  });

  for (const [name, setting] of [["500", 500], ["401", 401], ["409", 409], ["no answer", "throw"]] as const) {
    test(`an authorized call that gets ${name} is not repeated, and the flag is still closed`, async () => {
      const s = await needing();
      s.fake.authorizedOverride = setting;
      expect(await s.run(["run"])).toBe(1);
      expect(authorized(s.fake)).toHaveLength(1);
      expect(s.fake.servedFlag).toBe(false);
    });
  }

  test("still 404 after the attempts: gives up, closes the flag", async () => {
    const s = await needing();
    s.fake.authorizedStale404 = 999;
    expect(await s.run(["run"])).toBe(1);
    expect(authorized(s.fake)).toHaveLength(DEFAULT_TIMING.migrateMaxAttempts);
    expect(s.fake.servedFlag).toBe(false);
  });
});

describe("once the flag may be on, the run ends with it off", () => {
  const injections: Array<[string, (s: Setup) => void]> = [
    ["the flag-on deploy command fails", (s) => s.fake.failExec.push({ match: (argv) => argv.includes("--var"), times: 1 })],
    ["the flag-on deploy takes effect but its answer is lost", (s) => s.fake.failAfterEffect.push({ match: (argv) => argv.includes("--var"), times: 1 })],
    ["the flag is never observed on", (s) => { s.fake.neverPropagates = true; }],
    ["the migrate call answers 500", (s) => { s.fake.authorizedOverride = 500; }],
    ["the migrate call answers 401", (s) => { s.fake.authorizedOverride = 401; }],
    ["the migrate call gets no answer", (s) => { s.fake.authorizedOverride = "throw"; }],
    ["the migrate call keeps answering 404", (s) => { s.fake.authorizedStale404 = 999; }],
    ["a signal arrives while the flag is being observed on", (s) => {
      s.fake.onEvent = (event) => {
        if (event.what === "POST /_internal/migrate" && event.result === 401) s.controller.abort();
      };
    }],
    ["a signal arrives right after the migration", (s) => {
      s.fake.onEvent = (event) => {
        if (event.authorized && event.result === 200) s.controller.abort();
      };
    }],
    ["the flag-off deploy fails the first time", (s) => s.fake.failExec.push({ match: (argv) => argv[2] === "deploy" && !argv.includes("--var"), times: 1 })],
    ["a signal arrives right after the flag-off deploy", (s) => {
      s.fake.onEvent = (event) => {
        if (event.what.startsWith("bunx wrangler deploy --message")) s.controller.abort();
      };
    }],
  ];
  for (const [name, inject] of injections) {
    test(`${name}`, async () => {
      const s = await needing();
      inject(s);
      const code = await s.run(["run"]);
      expect(code).toBe(1);
      const deploys = s.fake.writes.filter((event) => event.what.includes("wrangler deploy"));
      const last = deploys[deploys.length - 1]!;
      expect(last.what).not.toContain("--var");
      expect(last.result).toBe(0);
      expect(s.fake.servedFlag).toBe(false);
      expect(s.fake.vars.ENABLE_MIGRATIONS).toBe("false");
      expect(s.fake.active.flag).toBe(false);
      // flag-off observed after the last deploy: a full streak of 404 without a token
      const afterLast = s.fake.events.filter((event) => event.seq > last.seq && event.what === "POST /_internal/migrate");
      expect(afterLast.slice(-DEFAULT_TIMING.flagConsecutive).map((event) => [event.result, event.authorized])).toEqual(
        Array(DEFAULT_TIMING.flagConsecutive).fill([404, false]),
      );
      expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(false);
      expect(s.out.at(-1)).not.toContain("FLAG MAY STILL BE ON");
      expect(s.out.join("\n")).toContain("rollback (not run): bunx wrangler rollback");
    });
  }

  test("when the flag-off deploy cannot be made, the last line says the flag may still be on and how to turn it off", async () => {
    const s = await needing();
    s.fake.failExec.push({ match: (argv) => argv[2] === "deploy" && !argv.includes("--var"), times: 99 });
    const code = await s.run(["run"]);
    expect(code).toBe(3);
    const last = s.out[s.out.length - 1]!;
    expect(last).toStartWith("FLAG MAY STILL BE ON");
    expect(last).toContain("bunx wrangler deploy");
    expect(last).toContain(`${ORIGIN}/_internal/migrate`);
    expect(s.fake.servedFlag).toBe(true);
    expect(existsSync(join(s.cwd, ".rollout", "flag-window.json"))).toBe(true);
  });

  test("when the flag-off deploy was made but never observed, the same last line", async () => {
    const s = await needing();
    s.fake.onEvent = (event) => {
      if (event.authorized && event.result === 200) s.fake.neverPropagates = true;
    };
    const code = await s.run(["run"]);
    expect(code).toBe(3);
    expect(s.out[s.out.length - 1]).toStartWith("FLAG MAY STILL BE ON");
    expect(s.out.join("\n")).toContain("could not close the migration window");
  });

  test("a marker left by an interrupted run blocks the next one while the flag is on, and is cleared when it is off", async () => {
    const stuck = await needing();
    stuck.fake.failExec.push({ match: (argv) => argv[2] === "deploy" && !argv.includes("--var"), times: 99 });
    await stuck.run(["run"]);
    stuck.out.length = 0;
    expect(await stuck.run(["plan"])).toBe(1);
    expect(stuck.out.join("\n")).toContain("the migration flag is already on");
    expect(stuck.out.join("\n")).toContain("FLAG MAY STILL BE ON");

    const fixed = await make();
    await Bun.write(join(fixed.cwd, ".rollout", "flag-window.json"), "{}\n");
    expect(await fixed.run(["run"])).toBe(0);
    expect(fixed.out.join("\n")).toContain("left over from an interrupted run");
    expect(existsSync(join(fixed.cwd, ".rollout", "flag-window.json"))).toBe(false);
  });
});

describe("compare after the final deploy", () => {
  test("a secret that vanished fails the run and prints the rollback command without running it", async () => {
    const s = await make();
    s.fake.afterDeploy = (flagOn) => {
      if (!flagOn) s.fake.secrets.delete("OPAQUE_MASTER_KEY");
    };
    expect(await s.run(["run"])).toBe(1);
    const text = s.out.join("\n");
    expect(text).toContain("FAIL secret-gone: OPAQUE_MASTER_KEY");
    expect(text).toContain(`rollback (not run): bunx wrangler rollback ${FAKE_BEFORE_VERSION}`);
    expect(s.out[s.out.length - 1]).toStartWith("RESULT: FAILED");
    expect(s.fake.events.some((event) => event.what.includes(" rollback"))).toBe(false);
  });

  test("a table that shrank, a variable that changed and a certificate that changed each fail it", async () => {
    const s = await make();
    s.fake.afterDeploy = (flagOn) => {
      if (flagOn) return;
      s.fake.rows.user = 2;
      s.fake.vars.MAIL_PROVIDER = "other";
    };
    expect(await s.run(["run"])).toBe(1);
    expect(s.out.join("\n")).toContain("FAIL rows-decreased: user");
    expect(s.out.join("\n")).toContain("FAIL var-changed: MAIL_PROVIDER");
  });

  test("a volatile table may shrink", async () => {
    const s = await make();
    s.fake.afterDeploy = (flagOn) => {
      if (!flagOn) s.fake.rows.session = 0;
    };
    expect(await s.run(["run"])).toBe(0);
  });

  test("a probe that is not 200 afterwards fails it", async () => {
    const s = await make();
    s.fake.afterDeploy = (flagOn) => {
      if (!flagOn) s.fake.probeStatus["/health"] = 503;
    };
    expect(await s.run(["run"])).toBe(1);
    expect(s.out.join("\n")).toContain("FAIL probe-not-200: /health");
  });

  test("a failed step before any deploy leaves the live service alone and prints no rollback", async () => {
    const s = await make();
    s.fake.failExec.push({ match: (argv) => argv.join(" ") === "bun run web:build", times: 1 });
    expect(await s.run(["run"])).toBe(1);
    expect(writes(s.fake)).toEqual(["build", "note"]);
    expect(s.out.join("\n")).not.toContain("rollback (not run)");
    expect(s.fake.versions).toHaveLength(2);
  });
});

test("--change-vars lets the named variable change and no other", async () => {
  const s = await needing();
  s.fake.vars.MAIL_PROVIDER = "resend";
  expect(await s.run(["plan", "--change-vars", "MAIL_PROVIDER"])).toBe(0);
  s.fake.vars.SMS_PROVIDER = "twilio";
  expect(await s.run(["plan", "--change-vars", "MAIL_PROVIDER"])).toBe(1);
  expect(s.out.join("\n")).toContain("SMS_PROVIDER differs");
  expect(await s.run(["plan", "--change-vars", "MAIL_PROVIDER,x"])).toBe(2);
});

describe("preflight refuses before anything changes", () => {
  const refusals: Array<[string, (s: Setup) => void, string]> = [
    ["a dirty tree", (s) => { s.fake.dirty = true; }, "working tree is not clean"],
    ["HEAD not at origin/main", (s) => { s.fake.originMain = "1".repeat(40); }, "is not origin/main"],
    ["a fetch that fails", (s) => { s.fake.fetchFails = true; }, "git fetch origin main failed"],
    ["no login", (s) => { s.fake.loggedIn = false; }, "not authenticated"],
    ["two accounts", (s) => { s.fake.accounts.push({ id: "1".repeat(32), name: "Other" }); }, "2 accounts"],
    ["a live variable that is not in wrangler.jsonc", (s) => { s.fake.vars.EXTRA_FLAG = "1"; }, "EXTRA_FLAG is not in wrangler.jsonc"],
    ["a live variable with another value", (s) => { s.fake.vars.MAIL_PROVIDER = "ses"; }, "MAIL_PROVIDER differs"],
    ["a secret that an enabled feature needs", (s) => { s.fake.secrets.delete("OAUTH1_MANAGEMENT_TOKEN"); }, "secret OAUTH1_MANAGEMENT_TOKEN is missing"],
    ["a probe that fails", (s) => { s.fake.probeStatus["/"] = 500; }, "production already fails GET /"],
    ["a flag that is already on", (s) => { s.fake.servedFlag = true; }, "flag is already on"],
    ["R2 that the login cannot read", (s) => { s.fake.r2Readable = false; }, "cannot read R2 buckets"],
    ["a split deployment", (s) => { s.fake.gradual = true; }, "split between versions"],
    ["another database id", (s) => { s.fake.d1Uuid = "0".repeat(8) + "-0000-4000-8000-000000000000"; }, "database id in wrangler.jsonc"],
    ["a Worker that cannot be read", (s) => { s.fake.versionsListFails = true; }, "cannot read production"],
  ];
  for (const [name, arrange, reason] of refusals) {
    test(`refuses ${name}`, async () => {
      const s = await needing();
      arrange(s);
      expect(await s.run(["run"])).toBe(1);
      expect(s.out.join("\n")).toContain(reason);
      expect(s.fake.writes).toEqual([]);
      expect(s.fake.versions).toHaveLength(2);
      expect(s.out[s.out.length - 1]).toBe("run: nothing was changed");
    });

    test(`plan reports the same refusal for ${name}`, async () => {
      const s = await needing();
      arrange(s);
      expect(await s.run(["plan"])).toBe(1);
      expect(s.out.join("\n")).toContain(`plan: WOULD REFUSE`);
      expect(s.out.join("\n")).toContain(reason);
      expect(s.fake.writes).toEqual([]);
    });
  }

  test("a refusal that comes from production still leaves the before snapshot on disk", async () => {
    const s = await needing();
    s.fake.vars.EXTRA_FLAG = "1";
    await s.run(["run"]);
    expect(rolloutFiles(s.cwd).some((name) => name.startsWith("before-"))).toBe(true);
  });

  test("a refusal from the static checks takes no snapshot of production", async () => {
    const s = await needing();
    s.fake.dirty = true;
    await s.run(["run"]);
    expect(s.fake.events.some((event) => event.what.includes("secret list"))).toBe(false);
  });

  test("an unknown command prints the usage and exits 2", async () => {
    const s = await make();
    expect(await s.run([])).toBe(2);
    expect(await s.run(["deploy"])).toBe(2);
    expect(await s.run(["compare", "only-one"])).toBe(2);
    expect(s.out.join("\n")).toContain("usage: bun run rollout");
  });
});

describe("the tool's own source", () => {
  test("lists no write that is not in the agreed set", () => {
    const gate = readFileSync("scripts/rollout/gate.ts", "utf8");
    const writeNames = [...gate.matchAll(/class: "write", name: "([a-z-]+)"/g)].map((match) => match[1]);
    expect(writeNames.sort()).toEqual(["bucket-step", "deploy", "git-note", "migrate", "secret-put-migration-token", "web-build"]);
    for (const forbidden of ["rollback", "secret delete", "secret bulk", "export", "migrations", "r2 bucket create", "r2 object"]) {
      expect(readdirSync("scripts/rollout").filter((name) => name.endsWith(".ts")).map((name) => readFileSync(join("scripts/rollout", name), "utf8").replace(/rollback \(not run\)[^\n]*|bunx wrangler rollback[^\n]*|--message "rollback[^\n]*|\/\*\*[\s\S]*?\*\/|\/\/[^\n]*/g, "")).join("\n")).not.toContain(`"${forbidden}"`);
    }
  });
});
