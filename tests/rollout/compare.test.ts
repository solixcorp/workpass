import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { compareSnapshots, formatComparison, type Comparison } from "../../scripts/rollout/compare";
import { SCHEDULED_ROW_DELETIONS, VOLATILE_TABLES } from "../../scripts/rollout/volatile";
import { computeExpectedSchema } from "../../scripts/rollout/expected-schema";
import type { Snapshot } from "../../scripts/rollout/types";
import { baseSnapshot } from "./fixtures";

function after(change: (snapshot: Snapshot) => void): Snapshot {
  const snapshot = structuredClone(baseSnapshot());
  change(snapshot);
  return snapshot;
}

const kinds = (comparison: Comparison): string[] => comparison.failures.map((failure) => failure.kind);

describe("compare: nothing lost", () => {
  test("identical snapshots pass without findings", () => {
    const comparison = compareSnapshots(baseSnapshot(), baseSnapshot());
    expect(comparison.failures).toEqual([]);
    expect(formatComparison(comparison)[0]).toContain("ok");
  });

  test("additions and increases are listed and do not fail", () => {
    const comparison = compareSnapshots(baseSnapshot(), after((s) => {
      s.secrets.push("NEW_SECRET");
      s.active.plainTextVars.NEW_VAR = "1";
      s.active.bindings.push({ name: "ICONS", type: "r2_bucket", detail: { bucket_name: "icons" } });
      s.schema.tables.saml_attribute_mappings = ["provider_id"];
      s.schema.tables.user!.push("telegramUsername");
      s.schema.indexes.new_idx = "user";
      s.schema.triggers.new_trigger = "user";
      s.rows.audit_events = 3270;
      s.rows.saml_attribute_mappings = 0;
      s.active.versionId = "5c624bec-23c8-439a-8f0e-a0364650607d";
    }));
    expect(comparison.failures).toEqual([]);
    const text = comparison.notes.map((note) => `${note.kind}:${note.subject}`).join("\n");
    for (const expected of [
      "secret-added:NEW_SECRET", "var-added:NEW_VAR", "binding-added:ICONS", "table-added:saml_attribute_mappings",
      "column-added:user.telegramUsername", "index-added:new_idx", "trigger-added:new_trigger", "rows-increased:audit_events",
    ]) {
      expect(text).toContain(expected);
    }
  });

  test("changes of runtime settings are noted, not failed", () => {
    const comparison = compareSnapshots(baseSnapshot(), after((s) => {
      s.active.runtime.compatibilityDate = "2026-12-01";
      s.active.runtime.assets = "def";
    }));
    expect(comparison.failures).toEqual([]);
    expect(comparison.notes.map((note) => note.kind)).toContain("runtime-changed");
  });

  test("a probe that was not 200 before and is 200 now passes", () => {
    const before = after((s) => { s.probes[1]!.status = 503; });
    expect(compareSnapshots(before, baseSnapshot()).failures).toEqual([]);
  });
});

describe("compare: every failure class", () => {
  const cases: Array<[string, string, (s: Snapshot) => void]> = [
    ["a secret name is gone", "secret-gone", (s) => { s.secrets = s.secrets.filter((name) => name !== "MIGRATION_TOKEN"); }],
    ["a plain-text variable is gone", "var-gone", (s) => { delete s.active.plainTextVars.AUTH_BASE_URL; }],
    ["a plain-text variable changed", "var-changed", (s) => { s.active.plainTextVars.AUTH_BASE_URL = "https://other.example.test"; }],
    ["a binding is gone", "binding-gone", (s) => { s.active.bindings = s.active.bindings.filter((binding) => binding.name !== "DB"); }],
    ["a binding changed type", "binding-changed", (s) => { s.active.bindings[0]!.type = "kv_namespace"; }],
    ["a binding points elsewhere", "binding-changed", (s) => { s.active.bindings[1]!.detail.bucket_name = "other"; }],
    ["a table is gone", "table-gone", (s) => { delete s.schema.tables.user; delete s.rows.user; }],
    ["a column is gone", "column-gone", (s) => { s.schema.tables.user = ["id"]; }],
    ["an index is gone", "index-gone", (s) => { s.schema.indexes = {}; }],
    ["a trigger is gone", "trigger-gone", (s) => { s.schema.triggers = {}; }],
    ["a row count goes down in a table that must keep its rows", "rows-decreased", (s) => { s.rows.audit_events = 3000; }],
    ["a probe is not 200", "probe-not-200", (s) => { s.probes[0]!.status = 502; }],
    ["a probe did not answer", "probe-not-200", (s) => { s.probes[2] = { path: "/.well-known/openid-configuration", status: null, error: "timeout" }; }],
    ["a probe is missing", "probe-not-200", (s) => { s.probes = s.probes.slice(1); }],
    ["the SAML entityID changed", "saml-entity-changed", (s) => { s.probes[3]!.entityId = "https://auth.example.test/other"; }],
    ["the SAML certificate changed", "saml-certificate-changed", (s) => { s.probes[3]!.certificates = ["bb22"]; }],
    ["a SAML certificate was added", "saml-certificate-changed", (s) => { s.probes[3]!.certificates = ["aa11", "bb22"]; }],
    ["a bound bucket no longer exists", "bucket-gone", (s) => { s.buckets[0]!.exists = false; }],
  ];
  for (const [name, kind, change] of cases) {
    test(`fails when ${name}`, () => {
      const comparison = compareSnapshots(baseSnapshot(), after(change));
      expect(kinds(comparison)).toContain(kind);
      expect(formatComparison(comparison).join("\n")).toContain("FAIL");
    });
  }

  test("a table that is gone is not reported a second time as a row decrease", () => {
    const comparison = compareSnapshots(baseSnapshot(), after((s) => { delete s.schema.tables.user; delete s.rows.user; }));
    expect(kinds(comparison)).toEqual(["table-gone"]);
  });

  test("--allow-certificate-change accepts a new certificate but never a new entityID", () => {
    const changed = after((s) => { s.probes[3]!.certificates = ["bb22"]; });
    expect(compareSnapshots(baseSnapshot(), changed, { allowCertificateChange: true }).failures).toEqual([]);
    const entity = after((s) => { s.probes[3]!.certificates = ["bb22"]; s.probes[3]!.entityId = "https://x.example.test/m"; });
    expect(kinds(compareSnapshots(baseSnapshot(), entity, { allowCertificateChange: true }))).toEqual(["saml-entity-changed"]);
  });

  test("unknown bucket state on either side is not a failure", () => {
    const unknown = after((s) => { s.buckets[0]!.exists = null; });
    expect(compareSnapshots(baseSnapshot(), unknown).failures).toEqual([]);
    expect(compareSnapshots(unknown, baseSnapshot()).failures).toEqual([]);
  });

  test("reports every instance, not just the first", () => {
    const comparison = compareSnapshots(baseSnapshot(), after((s) => {
      s.secrets = [];
      s.schema.tables.user = [];
    }));
    expect(comparison.failures.filter((failure) => failure.kind === "secret-gone")).toHaveLength(3);
    expect(comparison.failures.filter((failure) => failure.kind === "column-gone")).toHaveLength(2);
  });

  test("refuses snapshots of another format", () => {
    const other = { ...baseSnapshot(), format: 2 } as unknown as Snapshot;
    expect(() => compareSnapshots(other, baseSnapshot())).toThrow(/format/);
  });
});

describe("compare: the volatile list", () => {
  test("a decrease in a volatile table passes and is noted", () => {
    const comparison = compareSnapshots(baseSnapshot(), after((s) => { s.rows.session = 0; }));
    expect(comparison.failures).toEqual([]);
    expect(comparison.notes.map((note) => `${note.kind}:${note.subject}`)).toContain("volatile-decreased:session");
  });

  test("scheduled OAuth expiry is named without excusing the decrease", () => {
    const expiring = ["oauth1_access_tokens", "oauthAccessToken", "oauthRefreshToken", "oauthConsent"];
    const before = after((s) => {
      for (const table of expiring) s.rows[table] = 2;
    });
    const next = structuredClone(before);
    for (const table of expiring) next.rows[table] = 1;
    next.rows.audit_events = before.rows.audit_events! - 1;
    const comparison = compareSnapshots(before, next);
    expect(comparison.notes).toEqual([]);
    expect(comparison.failures).toEqual([
      { kind: "rows-decreased", subject: "audit_events", detail: "3262 -> 3261" },
      ...expiring.map((subject) => ({ kind: "rows-decreased", subject, detail: `2 -> 1. Check whether scheduled ${subject === "oauth1_access_tokens" ? "cleanupOAuth1Temporaries" : "cleanupAccessRequests"} (daily, 04:17 UTC) accounts for the decrease` })),
    ]);
  });

  test("a decrease in a table the list has never heard of fails, whether or not the schema knows it", () => {
    const comparison = compareSnapshots(
      after((s) => { s.rows.brand_new_table = 10; }),
      after((s) => { s.rows.brand_new_table = 3; }),
    );
    expect(kinds(comparison)).toEqual(["rows-decreased"]);
  });

  test("tables that hold administrators' and users' data are not volatile", () => {
    for (const table of ["user", "account", "audit_events", "audit_checkpoints", "applications", "app_temporal_grants", "saml_service_providers", "user_profiles", "object_attributes", "app_settings", "directory_groups", "policies", "oauthClient", "oauthConsent", "twoFactor", "passkey", "opaque_credential_records", "scim_deactivations", "unconfirmed_email_changes", ...Object.keys(SCHEDULED_ROW_DELETIONS)]) {
      expect(VOLATILE_TABLES[table]).toBeUndefined();
    }
  });

  test("every volatile table has a reason", () => {
    for (const [table, reason] of Object.entries(VOLATILE_TABLES)) expect(reason.length, table).toBeGreaterThan(10);
  });

  test("scheduled cleanup deletes only from declared tables", () => {
    const deleted = new Map<string, Set<string>>();
    for (const file of listTypeScript("src")) {
      const text = readFileSync(file, "utf8");
      for (const match of text.matchAll(/(?:export\s+)?(?:async\s+)?function\s+(cleanup\w+)\s*\(/g)) {
        const rest = text.slice(match.index! + match[0].length);
        const next = rest.search(/\n(?:export\s+)?(?:async\s+)?function\s|\nexport\s|\nconst\s+\w+\s*=/);
        const body = rest.slice(0, next < 0 ? rest.length : next);
        for (const statement of body.matchAll(/DELETE FROM\s+"?(\w+)"?/g)) {
          const set = deleted.get(statement[1]!) ?? new Set<string>();
          set.add(match[1]!);
          deleted.set(statement[1]!, set);
        }
      }
    }
    const grants = readFileSync("src/access/requests.ts", "utf8");
    const offboarding = readFileSync("src/db/oidc-offboarding.ts", "utf8");
    expect(grants).toMatch(/function cleanupAccessRequests[\s\S]*?await withdrawExpiredGrantAccess\(env, cutoff\)/);
    expect(grants).toMatch(/function withdrawExpiredGrantAccess[\s\S]*?oidcAccessWithdrawalStatements\(env, clientId, grant.userId\)/);
    const withdrawnTables = /function oidcAccessWithdrawalStatements[\s\S]*?return \[([^\]]+)\]\.map\(\(table\)/.exec(offboarding);
    expect(withdrawnTables).not.toBeNull();
    for (const [, table] of withdrawnTables![1]!.matchAll(/"(\w+)"/g)) deleted.set(table!, new Set([...(deleted.get(table!) ?? []), "cleanupAccessRequests"]));
    expect(deleted.size).toBeGreaterThan(20);
    const missing = [...deleted.entries()].filter(([table, jobs]) => !Object.hasOwn(VOLATILE_TABLES, table) && [...jobs].some((job) => SCHEDULED_ROW_DELETIONS[table] !== job)).map(([table, by]) => `${table} (${[...by].join(", ")})`);
    expect(missing).toEqual([]);
    for (const [table, job] of Object.entries(SCHEDULED_ROW_DELETIONS)) expect(deleted.get(table)).toContain(job);
  });

  test("every volatile table name occurs in the code that creates or uses it", () => {
    const source = listTypeScript("src").map((file) => readFileSync(file, "utf8")).join("\n");
    const unknown = Object.keys(VOLATILE_TABLES).filter((table) => !source.includes(table));
    expect(unknown).toEqual([]);
  });

  test("tables the migration creates and the volatile list names exist in the expected schema, except those created lazily", async () => {
    const expected = await computeExpectedSchema();
    // These tables are created on first use by their modules (src/oauth1, src/ssf).
    const lazy = new Set(["oauth1_temporary_tokens", "oauth1_nonce_claims", "ssf_inbox", "ssf_deliveries"]);
    const absent = Object.keys(VOLATILE_TABLES).filter((table) => !(table in expected.tables) && !lazy.has(table));
    // A name here is a typo or a table that moved: check it before extending `lazy`.
    expect(absent).toEqual([]);
  });
});

function listTypeScript(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) files.push(...listTypeScript(path));
    else if (path.endsWith(".ts")) files.push(path);
  }
  return files;
}

test("a variable the deployment was meant to change is a note, any other a failure", () => {
  const before = baseSnapshot();
  const after = structuredClone(before);
  after.active.plainTextVars.AUTH_BASE_URL = "https://other.example.test";
  expect(compareSnapshots(before, after, { changedVars: ["AUTH_BASE_URL"] }).failures).toEqual([]);
  expect(compareSnapshots(before, after, { changedVars: ["MAIL_PROVIDER"] }).failures.map((finding) => finding.kind)).toEqual(["var-changed"]);
});
