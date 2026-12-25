import type { Backend, ExecResult, HttpInit, HttpResult } from "../../scripts/rollout/gate";
import { additionRefusal } from "../../scripts/rollout/addition-sql";
import { COLUMNS_SQL, DEFINITIONS_SQL, OBJECTS_SQL, type SchemaShape } from "../../scripts/rollout/schema";
import { parseRolloutConfig } from "../../scripts/rollout/config";
import { needed } from "../../scripts/rollout/secrets";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const ORIGIN = "https://auth.solixllc.com";
export const HEAD = "9751052abcdef0123456789abcdef0123456789a";
/** A commit that is in HEAD's history, the one production's code was built from by default. */
export const PARENT = "0f1e2d3c4b5a69788796a5b4c3d2e1f001122334";
/** A commit that exists in the repository but is not an ancestor of HEAD (another branch). */
export const OTHER_BRANCH = "abcabcabcabcabcabcabcabcabcabcabcabcabca";
export const CERT_DER = Buffer.from("fake certificate der bytes").toString("base64");
export const CERT_SHA = createHash("sha256").update(Buffer.from(CERT_DER, "base64")).digest("hex");

export interface FakeVersion {
  id: string;
  number: number;
  flag: boolean;
  tag: string;
  createdAt: string;
  /** workers/triggered_by */
  trigger: string;
  /** workers/message */
  message: string | null;
  author: string;
}

export interface FakeDeployment {
  id: string;
  createdAt: string;
  versions: Array<{ version_id: string; percentage: number }>;
}

export interface Event {
  seq: number;
  kind: "exec" | "http";
  /** argv joined, or "METHOD path" */
  what: string;
  write: boolean;
  /** HTTP status or exit code */
  result: number;
  authorized?: boolean;
  stdin?: string;
}

export interface FakeOptions {
  cwd: string;
  /** live schema; the fake starts from this */
  schema: SchemaShape;
  /** the schema the migration route produces; applied on the first successful migrate */
  migrated: SchemaShape;
  rows?: Record<string, number>;
  /** how many flag probes still see the old flag after a deploy */
  lag?: number;
}

const BANNER = "\n ⛅️ wrangler 4.158.0 (update available 4.176.0)\n───────────────────────────────────────────────\n[WARNING] Processing wrangler.jsonc configuration:\n\n    - Unexpected fields found in observability field: \"storage\"\n\n";

/** A scriptable stand-in for production: wrangler, git, the build and the public site. */
export class FakeProduction implements Backend {
  readonly events: Event[] = [];
  readonly notes: string[] = [];
  readonly versions: FakeVersion[] = [];
  readonly deployments: FakeDeployment[] = [];
  /** commits that exist in the fake repository */
  knownCommits = new Set([HEAD, PARENT, OTHER_BRANCH]);
  /** commits that are ancestors of HEAD (HEAD itself always is) */
  ancestors = new Set([PARENT]);
  secrets = new Set(["ADMIN_BOOTSTRAP_TOKEN", "MIGRATION_TOKEN", ...needed(parseRolloutConfig(readFileSync("wrangler.jsonc", "utf8")).vars)]);
  vars: Record<string, string> = {
    AUTH_BASE_URL: ORIGIN,
    ENABLE_ADMIN_BOOTSTRAP: "false",
    ENABLE_DYNAMIC_CLIENT_REGISTRATION: "true",
    ENABLE_MIGRATIONS: "false",
    FINGERPRINT_ALLOWED_ORIGINS: ORIGIN,
    FINGERPRINT_ENDPOINT: "https://risksecurity.workpass.solixllc.com",
    FINGERPRINT_REGION: "us",
    MAIL_FROM: "noreply@auth.solixllc.com",
    MAIL_PROVIDER: "cloudflare",
    OIDC_EMAIL_DOMAIN: "auth.solixllc.com",
    SMS_PROVIDER: "koreaaitel",
    SMS_CONSOLE_SINCE: "2026-12-25T00:00:00.000Z",
    SMS_OTP_PROVIDER: "koreaaitel",
  };
  schema: SchemaShape;
  migrated: SchemaShape;
  rows: Record<string, number>;
  token: string | null = null;
  migrationRuns = 0;
  buckets = ["internal-auth-audit-backup", "internal-auth-application-icons", "internal-auth-profile-pictures"];

  // scenario switches
  dirty = false;
  originMain = HEAD;
  fetchFails = false;
  loggedIn = true;
  accounts = [{ id: "61126f805c27a67144cfef60c68b0d74", name: "Solix Corporation" }];
  r2Readable = true;
  versionsListFails = false;
  deploymentsListFails = false;
  gradual = false;
  d1Uuid = "16a9f10f-4deb-4c56-9b55-0332c0a8f75e";
  probeStatus: Record<string, number> = {};
  /** the flag the isolates serve once a deploy has propagated */
  servedFlag = false;
  /** a deploy never reaches the isolates */
  neverPropagates = false;
  /** the first N authorized migrate calls answer 404 even though tokenless probes saw the flag on */
  authorizedStale404 = 0;
  authorizedOverride: number | "throw" | null = null;
  /** the migrate route answers 200 but changes nothing */
  migrationIsNoop = false;
  failExec: Array<{ match: (argv: string[]) => boolean; times: number; code?: number; stderr?: string }> = [];
  /** the command takes effect, then reports failure (a deploy whose answer was lost) */
  failAfterEffect: Array<{ match: (argv: string[]) => boolean; times: number }> = [];
  onEvent: (event: Event) => void = () => {};
  /** runs after a deploy has been accepted, before it propagates */
  afterDeploy: (flagOn: boolean) => void = () => {};

  private staleFlag = false;
  private staleCount = 0;
  private lag: number;
  private seq = 0;
  private bookmark = 0x26b;

  constructor(private readonly options: FakeOptions) {
    this.schema = structuredClone(options.schema);
    this.migrated = structuredClone(options.migrated);
    this.rows = { ...(options.rows ?? defaultRows(options.schema)) };
    this.lag = options.lag ?? 0;
    const mark = `rollout commit=${PARENT} flag=off`;
    this.versions.push({ id: "d985ef6a-7891-4bb2-b270-4c1d9323adc1", number: 28, flag: false, tag: "older", createdAt: "2026-11-20T02:01:42.547185Z", trigger: "version_upload", message: mark, author: "ops@example.test" });
    this.versions.push({ id: "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0", number: 29, flag: false, tag: "before", createdAt: "2026-11-20T02:05:54.654450Z", trigger: "version_upload", message: mark, author: "ops@example.test" });
    for (const version of this.versions) this.deployments.push(deploymentOf(version));
  }

  /** Make the serving code a version deployed outside the tool (no mark). */
  removeMarks(): void {
    for (const version of this.versions) version.message = null;
  }

  get active(): FakeVersion {
    return this.versions[this.versions.length - 1]!;
  }

  get writes(): Event[] {
    return this.events.filter((event) => event.write);
  }

  get flagServedNow(): boolean {
    return this.servedFlag;
  }

  // ---- Backend ----

  async spawn(argv: string[], options: { stdin?: string }): Promise<ExecResult> {
    const key = argv.join(" ");
    const write = this.isWrite(argv);
    const injected = this.failExec.find((entry) => entry.times > 0 && entry.match(argv));
    let result: ExecResult;
    if (injected) {
      injected.times -= 1;
      result = { code: injected.code ?? 1, stdout: "", stderr: injected.stderr ?? "boom: injected failure" };
    } else {
      result = this.dispatch(argv, options.stdin);
      const late = this.failAfterEffect.find((entry) => entry.times > 0 && entry.match(argv));
      if (late) {
        late.times -= 1;
        result = { code: 1, stdout: "", stderr: "✘ [ERROR] the connection was lost after the request was sent" };
      }
    }
    this.record({ kind: "exec", what: key, write, result: result.code, ...(options.stdin !== undefined ? { stdin: options.stdin } : {}) });
    return result;
  }

  async fetch(url: string, init: HttpInit): Promise<HttpResult> {
    const parsed = new URL(url);
    const method = (init.method ?? "GET").toUpperCase();
    const authorized = Object.keys(init.headers ?? {}).some((name) => name.toLowerCase() === "authorization");
    const write = method === "POST" && authorized;
    let status = 200;
    let body = "";
    let thrown: Error | null = null;
    if (parsed.pathname === "/_internal/migrate") {
      if (authorized) {
        if (this.authorizedOverride === "throw") thrown = new Error("network down");
        else if (this.authorizedOverride !== null) status = this.authorizedOverride;
        else if (this.authorizedStale404 > 0) {
          this.authorizedStale404 -= 1;
          status = 404;
        } else status = this.migrateAuthorized(init.headers!);
      } else {
        status = this.flagNow() ? 401 : 404;
      }
    } else {
      status = this.probeStatus[parsed.pathname] ?? 200;
      if (parsed.pathname === "/saml/metadata") {
        body = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${ORIGIN}/saml/metadata"><md:IDPSSODescriptor><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${CERT_DER}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>`;
      } else body = "<html></html>";
    }
    this.record({ kind: "http", what: `${method} ${parsed.pathname}${parsed.search}`, write, result: thrown ? 0 : status, authorized });
    if (thrown) throw thrown;
    return { status, body };
  }

  // ---- state ----

  private flagNow(): boolean {
    if (this.staleCount > 0) {
      this.staleCount -= 1;
      return this.staleFlag;
    }
    return this.servedFlag;
  }

  private migrateAuthorized(headers: Record<string, string>): number {
    const header = Object.entries(headers).find(([name]) => name.toLowerCase() === "authorization")![1];
    if (!this.flagNow()) return 404;
    if (header !== `Bearer ${this.token}`) return 401;
    this.migrationRuns += 1;
    if (!this.migrationIsNoop) {
      // Additive, like the real migration: whatever production already has stays.
      for (const [table, columns] of Object.entries(this.migrated.tables)) {
        this.schema.tables[table] = [...new Set([...(this.schema.tables[table] ?? []), ...columns])];
      }
      Object.assign(this.schema.indexes, this.migrated.indexes);
      Object.assign(this.schema.triggers, this.migrated.triggers);
    }
    for (const table of Object.keys(this.schema.tables)) this.rows[table] ??= 0;
    this.rows.audit_events = (this.rows.audit_events ?? 0) + 1;
    return 200;
  }

  newVersion(flag: boolean, tag: string, trigger = "version_upload", message: string | null = null): FakeVersion {
    const number = Math.max(...this.versions.map((version) => version.number)) + 1;
    const id = `${number.toString(16).padStart(8, "0")}-0000-4000-8000-${(number * 7919).toString(16).padStart(12, "0")}`;
    const version = { id, number, flag, tag, createdAt: `2026-12-19T05:${String(number).padStart(2, "0")}:00.000000Z`, trigger, message, author: "ops@example.test" };
    this.versions.push(version);
    this.deployments.push(deploymentOf(version));
    return version;
  }

  private deploy(flag: boolean, message: string | null): void {
    this.newVersion(flag, flag ? "flag-on" : "flag-off", "version_upload", message);
    this.vars.ENABLE_MIGRATIONS = String(flag);
    if (!this.neverPropagates) {
      this.staleFlag = this.servedFlag;
      this.staleCount = this.lag;
      this.servedFlag = flag;
    }
    this.afterDeploy(flag);
  }

  private isWrite(argv: string[]): boolean {
    const key = argv.join(" ");
    return /^bun run (web:build|scripts\/ensure-audit-backup-bucket\.ts --rollout)$/.test(key) || /^bunx wrangler (deploy( |$)|secret put)/.test(key) || (argv[2] === "d1" && additionRefusal(argv[8] ?? "") === null) || key.startsWith("git notes");
  }

  /** whether a before snapshot was on disk when the first write happened (null until then) */
  beforeSnapshotAtFirstWrite: boolean | null = null;

  private record(event: Omit<Event, "seq">): void {
    if (event.write && this.beforeSnapshotAtFirstWrite === null) this.beforeSnapshotAtFirstWrite = this.beforeSnapshotExists();
    const full = { seq: (this.seq += 1), ...event };
    this.events.push(full);
    this.onEvent(full);
  }

  // ---- commands ----

  private dispatch(argv: string[], stdin: string | undefined): ExecResult {
    const key = argv.join(" ");
    const ok = (stdout: string): ExecResult => ({ code: 0, stdout, stderr: "" });
    if (key === "git status --porcelain") return ok(this.dirty ? " M src/index.ts\n?? stray.txt\n" : "");
    if (key === "git fetch origin main") return this.fetchFails ? { code: 128, stdout: "", stderr: "fatal: could not read from remote repository" } : ok("");
    if (key === "git rev-parse HEAD") return ok(`${HEAD}\n`);
    if (key === "git rev-parse origin/main") return ok(`${this.originMain}\n`);
    const exists = /^git cat-file -e ([0-9a-f]{40})\^\{commit\}$/.exec(key);
    if (exists) return this.knownCommits.has(exists[1]!) ? ok("") : { code: 128, stdout: "", stderr: "fatal: Not a valid object name" };
    const ancestor = /^git merge-base --is-ancestor ([0-9a-f]{40}) HEAD$/.exec(key);
    if (ancestor) return ancestor[1] === HEAD || this.ancestors.has(ancestor[1]!) ? ok("") : { code: 1, stdout: "", stderr: "" };
    if (key.startsWith("git notes append")) {
      this.notes.push(argv[4]!);
      return ok("");
    }
    if (key === "bun run web:build") return ok("built\n");
    if (key === "bun run scripts/ensure-audit-backup-bucket.ts --rollout") return ok("=== ensuring R2 bucket\n");
    if (!key.startsWith("bunx wrangler ")) return { code: 127, stdout: "", stderr: `unknown command ${key}` };
    const words = argv.slice(2, key.endsWith(" --config wrangler.jsonc --env-file /dev/null") ? -4 : undefined);
    const sub = words.join(" ");
    if (sub === "whoami --json") {
      if (!this.loggedIn) return { code: 1, stdout: `${BANNER}\nYou are not authenticated. Please run \`wrangler login\`.\n`, stderr: "" };
      return ok(`${BANNER}${JSON.stringify({ loggedIn: true, authType: "OAuth Token", email: "ops@example.test", accounts: this.accounts, tokenPermissions: ["workers (write)"] }, null, 2)}\n`);
    }
    if (sub === "secret list") return ok(`${BANNER}${JSON.stringify([...this.secrets].sort().map((name) => ({ name, type: "secret_text" })), null, 2)}\n`);
    if (sub === "deployments status --json") {
      const last = this.deployments[this.deployments.length - 1]!;
      const versions = this.gradual
        ? [{ version_id: last.versions[0]!.version_id, percentage: 60 }, { version_id: this.versions[0]!.id, percentage: 40 }]
        : last.versions;
      return ok(`${BANNER}${JSON.stringify({ id: last.id, source: "wrangler", author_email: "ops@example.test", versions, created_on: last.createdAt }, null, 2)}\n`);
    }
    if (sub === "deployments list --json") {
      if (this.deploymentsListFails) return { code: 1, stdout: "", stderr: "✘ [ERROR] A request to the Cloudflare API failed.\n  No access to the specified resource.\n" };
      return ok(`${BANNER}${JSON.stringify(this.deployments.map((entry) => ({ id: entry.id, source: "wrangler", author_email: "ops@example.test", versions: entry.versions, created_on: entry.createdAt })), null, 2)}\n`);
    }
    if (sub === "versions list --json") {
      if (this.versionsListFails) return { code: 1, stdout: "", stderr: "✘ [ERROR] A request to the Cloudflare API failed.\n  No access to the specified resource.\n" };
      return ok(`${BANNER}${JSON.stringify(this.versions.map((version) => ({ id: version.id, number: version.number, metadata: { created_on: version.createdAt } })), null, 2)}\n`);
    }
    if (words[0] === "versions" && words[1] === "view") {
      const version = this.versions.find((candidate) => candidate.id === words[2]);
      if (!version) return { code: 1, stdout: "", stderr: "version not found" };
      return ok(`${BANNER}${JSON.stringify(this.viewOf(version), null, 2)}\n`);
    }
    if (sub === "d1 info internal-auth --json") {
      return ok(`${BANNER}${JSON.stringify({ uuid: this.d1Uuid, name: "internal-auth", num_tables: Object.keys(this.schema.tables).length + 1, database_size: 3801088 }, null, 2)}\n`);
    }
    if (sub === "d1 time-travel info internal-auth") {
      this.bookmark += 1;
      return ok(`Resource location: remote \n🚧 Time Traveling...\n⚠️ The current bookmark is '0000${this.bookmark.toString(16)}-00000000-00005145-207c0d4c3ae0979bb78d5de839642e56'\n⚡️ To restore to this specific bookmark, run:\n \`wrangler d1 time-travel restore internal-auth --bookmark=x\`\n`);
    }
    if (words[0] === "d1" && words[1] === "execute") return this.select(words[6]!);
    if (sub === "r2 bucket list") {
      if (!this.r2Readable) return { code: 1, stdout: "", stderr: "✘ [ERROR] A request to the Cloudflare API (/accounts/x/r2/buckets) failed.\n  Authentication error [code: 10000]\n" };
      return ok(`Listing buckets...\n${this.buckets.map((name) => `name:           ${name}\ncreation_date:  2026-11-14T05:43:46.639Z`).join("\n\n")}\n`);
    }
    if (sub === "secret put MIGRATION_TOKEN") {
      this.token = stdin ?? null;
      this.secrets.add("MIGRATION_TOKEN");
      this.newVersion(this.servedFlag, "secret", "secret", null);
      return ok("🌀 Creating the secret for the Worker \"internal-auth\"\n✨ Success! Uploaded secret MIGRATION_TOKEN\n");
    }
    if (words[0] === "deploy") {
      const flagOn = words.includes("--var") && words[words.indexOf("--var") + 1] === "ENABLE_MIGRATIONS:true";
      this.deploy(flagOn, words.includes("--message") ? words[words.indexOf("--message") + 1]! : null);
      return ok(`Uploaded internal-auth\nDeployed internal-auth triggers\nCurrent Version ID: ${this.versions[this.versions.length - 1]!.id}\n`);
    }
    return { code: 1, stdout: "", stderr: `fake: unhandled ${key}` };
  }

  private select(sql: string): ExecResult {
    const rows = (results: unknown[]): ExecResult => ({
      code: 0,
      stdout: `${BANNER}${JSON.stringify([{ results, success: true, meta: { served_by: "v3-prod", changed_db: false, changes: 0 } }], null, 2)}\n`,
      stderr: "",
    });
    if (sql === OBJECTS_SQL) {
      return rows([
        ...Object.keys(this.schema.tables).map((name) => ({ type: "table", name, tbl_name: name })),
        ...Object.entries(this.schema.indexes).map(([name, table]) => ({ type: "index", name, tbl_name: table })),
        ...Object.entries(this.schema.triggers).map(([name, table]) => ({ type: "trigger", name, tbl_name: table })),
      ]);
    }
    if (sql === DEFINITIONS_SQL) return rows([{ sql: JSON.stringify(this.schema) }]);
    if (additionRefusal(sql) === null) {
      const [, kind, name, on] = /^(CREATE \w+|ALTER TABLE) "(\w+)"(?: ON "(\w+)")?/.exec(sql.replace(" AFTER INSERT ON", " ON"))!;
      if (kind === "CREATE TABLE") this.schema.tables[name!] = [...sql.matchAll(/[(,] ?"(\w+)"/g)].map((match) => match[1]!);
      else if (kind === "CREATE INDEX") this.schema.indexes[name!] = on!;
      else if (kind === "CREATE TRIGGER") this.schema.triggers[name!] = on!;
      else this.schema.tables[name!]!.push(/ADD COLUMN "(\w+)"/.exec(sql)![1]!);
      if (kind === "CREATE TABLE") this.rows[name!] = 0;
      return rows([]);
    }
    if (sql === COLUMNS_SQL) {
      return rows(Object.entries(this.schema.tables).flatMap(([t, columns]) => columns.map((c) => ({ t, c }))));
    }
    const counts = [...sql.matchAll(/\(SELECT count\(\*\) FROM "([^"]+)"\) AS c(\d+)/g)];
    if (counts.length > 0) {
      const row: Record<string, number> = {};
      for (const match of counts) row[`c${match[2]}`] = this.rows[match[1]!] ?? 0;
      return rows([row]);
    }
    return { code: 1, stdout: JSON.stringify({ error: { text: "fake: unexpected query", notes: [{ text: sql.slice(0, 80) }] } }), stderr: "" };
  }

  private viewOf(version: FakeVersion): unknown {
    const vars = { ...this.vars, ENABLE_MIGRATIONS: String(version.flag) };
    return {
      id: version.id,
      number: version.number,
      metadata: { created_on: version.createdAt, author_email: version.author },
      annotations: { "workers/triggered_by": version.trigger, ...(version.message ? { "workers/message": version.message } : {}) },
      resources: {
        script: { handlers: ["fetch", "scheduled"], placement_mode: "targeted", placement: { mode: "targeted", target: [{ region: "aws:ap-northeast-2", type: "region" }] }, etag: "x" },
        script_runtime: { compatibility_date: "2026-11-09", compatibility_flags: ["nodejs_als"], assets: { not_found_handling: "single-page-application" }, usage_model: "standard" },
        bindings: [
          { name: "EMAIL", type: "send_email" },
          ...[...this.secrets].sort().map((name) => ({ name, type: "secret_text" })),
          { name: "DB", type: "d1", database_id: this.d1Uuid, id: this.d1Uuid },
          { name: "AUDIT_BACKUP", type: "r2_bucket", bucket_name: "internal-auth-audit-backup" },
          { name: "APPLICATION_ICONS", type: "r2_bucket", bucket_name: "internal-auth-application-icons" },
          { name: "PROFILE_PICTURES", type: "r2_bucket", bucket_name: "internal-auth-profile-pictures" },
          ...Object.entries(vars).map(([name, text]) => ({ name, type: "plain_text", text })),
        ],
      },
    };
  }

  // ---- assertions' helpers ----

  beforeSnapshotExists(): boolean {
    const dir = join(this.options.cwd, ".rollout");
    return existsSync(dir) && readdirSync(dir).some((name) => name.startsWith("before-"));
  }
}

export function defaultRows(schema: SchemaShape): Record<string, number> {
  const rows: Record<string, number> = {};
  for (const table of Object.keys(schema.tables)) rows[table] = 1;
  rows.user = 5;
  rows.audit_events = 3262;
  rows.session = 12;
  return rows;
}

function deploymentOf(version: FakeVersion): FakeDeployment {
  return { id: `dep-${version.number}`, createdAt: version.createdAt, versions: [{ version_id: version.id, percentage: 100 }] };
}
