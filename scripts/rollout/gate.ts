/**
 * The single choke point for everything the rollout tool does outside its own
 * process: every external command and every HTTP request goes through a Gate,
 * which classifies the call as read or write before it reaches the backend.
 *
 * - A call that is not in the known set below is refused in every mode. That
 *   is how "nothing else that changes state exists in the tool" is enforced:
 *   there is no rollback, no secret delete, no other secret, no d1 export, no
 *   R2 object operation, because none of them can be classified.
 * - A read-only gate (snapshot, compare, plan) refuses every write.
 * - A protected value (the migration token) is refused in any argv or URL.
 *   It may travel only as the stdin of `secret put` and as the Authorization
 *   header of the migrate request, and neither is recorded.
 */

import { additionRefusal } from "./addition-sql";
import { MARK_PATTERN } from "./lineage";

export type CallClass = "read" | "write";
export type GateMode = "read-only" | "read-write";

export interface GateTarget {
  /** database_name from wrangler.jsonc */
  d1Name: string;
  /** AUTH_BASE_URL from wrangler.jsonc */
  origin: string;
}

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface HttpInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

export interface HttpResult {
  status: number;
  body: string;
}

export interface Backend {
  spawn(argv: string[], options: { stdin?: string }): Promise<ExecResult>;
  fetch(url: string, init: HttpInit): Promise<HttpResult>;
}

export interface CallRecord {
  seq: number;
  kind: "exec" | "http";
  class: CallClass;
  name: string;
  /** argv joined by spaces, or "METHOD url". Never contains stdin or header values. */
  description: string;
  stdin: boolean;
  authorization: boolean;
}

export class CallRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CallRefused";
  }
}

export class WriteRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WriteRefused";
  }
}

export interface Classification {
  class: CallClass;
  name: string;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PROBE_PATHS = new Set(["/", "/health", "/.well-known/openid-configuration", "/saml/metadata"]);
const CACHE_BUST = /^\?[A-Za-z0-9=_.-]{1,40}$/;
const FORBIDDEN_SQL_WORDS = /\b(pragma|attach|detach|vacuum|reindex|load_extension|writable_schema)\b/i;
export const WRANGLER_CONFIG = "wrangler.jsonc";
const WRANGLER_OPTIONS = ["--config", WRANGLER_CONFIG, "--env-file", "/dev/null"];

export function wranglerCommand(...words: string[]): string[] {
  return ["bunx", "wrangler", ...words, ...WRANGLER_OPTIONS];
}

/** A single SELECT without a semicolon, comment or schema-changing keyword. */
export function selectRefusal(sql: string): string | null {
  const text = sql.trim();
  if (text.length === 0) return "the statement is empty";
  if (!/^select\b/i.test(text)) return "the statement does not start with SELECT";
  if (text.includes(";")) return "the statement contains a semicolon";
  if (text.includes("--") || text.includes("/*")) return "the statement contains a comment";
  const word = FORBIDDEN_SQL_WORDS.exec(text);
  if (word) return `the statement contains ${word[1]!.toUpperCase()}`;
  return null;
}

export function classifyExec(argv: string[], target: GateTarget, hasStdin: boolean): Classification {
  const key = argv.join(" ");
  const refuse = (why: string): never => {
    throw new CallRefused(`refused: ${why}: ${truncate(key, 160)}`);
  };
  const noStdin = (): void => {
    if (hasStdin) refuse("this command takes no stdin");
  };

  const [program, second, ...rest] = argv;
  if (program === "git") return classifyGit(argv, noStdin, refuse);
  if (program === "bun") {
    noStdin();
    if (argv.length === 4 && second === "run" && rest[0] === "scripts/ensure-audit-backup-bucket.ts" && rest[1] === "--rollout") {
      return { class: "write", name: "bucket-step" };
    }
    if (argv.length === 3 && second === "run" && rest[0] === "web:build") {
      return { class: "write", name: "web-build" };
    }
    return refuse("unknown bun command");
  }
  if (program !== "bunx" || second !== "wrangler") return refuse("unknown program");

  const end = rest.length - WRANGLER_OPTIONS.length;
  if (end < 0 || !WRANGLER_OPTIONS.every((word, index) => rest[end + index] === word)) {
    return refuse("wrangler must use the reviewed config and an empty env file");
  }
  const words = rest.slice(0, end);
  const is = (...expected: string[]): boolean =>
    words.length === expected.length && expected.every((word, index) => word === words[index]);

  if (is("whoami", "--json")) return (noStdin(), { class: "read", name: "whoami" });
  if (is("secret", "list")) return (noStdin(), { class: "read", name: "secret-list" });
  if (is("deployments", "status", "--json") || is("deployments", "list", "--json")) {
    return (noStdin(), { class: "read", name: "deployments" });
  }
  if (is("versions", "list", "--json")) return (noStdin(), { class: "read", name: "versions-list" });
  if (words.length === 4 && words[0] === "versions" && words[1] === "view" && UUID.test(words[2]!) && words[3] === "--json") {
    return (noStdin(), { class: "read", name: "versions-view" });
  }
  if (is("d1", "info", target.d1Name, "--json")) return (noStdin(), { class: "read", name: "d1-info" });
  if (is("d1", "time-travel", "info", target.d1Name)) return (noStdin(), { class: "read", name: "d1-time-travel-info" });
  if (words[0] === "d1" && words[1] === "execute") {
    noStdin();
    if (
      words.length !== 7 || words[2] !== target.d1Name || words[3] !== "--remote" || words[4] !== "--json" || words[5] !== "--command"
    ) {
      return refuse("d1 execute is allowed only as: d1 execute <database> --remote --json --command <statement>");
    }
    // One CREATE TABLE, INDEX or TRIGGER, or one ADD COLUMN: nothing that touches what is already there.
    if (additionRefusal(words[6]!) === null) return { class: "write", name: "d1-add" };
    const why = selectRefusal(words[6]!);
    if (why) throw new CallRefused(`refused d1 execute: ${why}`);
    return { class: "read", name: "d1-select" };
  }
  if (is("r2", "bucket", "list")) return (noStdin(), { class: "read", name: "r2-bucket-list" });

  if (is("secret", "put", "MIGRATION_TOKEN")) {
    if (!hasStdin) return refuse("the secret value must come through stdin");
    return { class: "write", name: "secret-put-migration-token" };
  }
  if (words[0] === "deploy") {
    noStdin();
    const options = words.slice(1);
    let index = 0;
    let flagOn = false;
    if (options[index] === "--var") {
      if (options[index + 1] !== "ENABLE_MIGRATIONS:true") return refuse("deploy may only override ENABLE_MIGRATIONS:true");
      flagOn = true;
      index += 2;
    }
    // Every deploy carries the commit it was built from, so the next run can tell what production is running.
    if (options[index] !== "--message") return refuse("a deploy must carry the lineage mark in --message");
    const mark = MARK_PATTERN.exec(options[index + 1] ?? "");
    if (!mark) return refuse("the deploy message is not the lineage mark: rollout commit=<40 hex> flag=on|off");
    if ((mark[2] === "on") !== flagOn) return refuse("the flag in the lineage mark does not match --var");
    index += 2;
    if (index !== options.length) return refuse("unknown deploy option");
    return { class: "write", name: "deploy" };
  }
  return refuse("unknown wrangler command");
}

function classifyGit(argv: string[], noStdin: () => void, refuse: (why: string) => never): Classification {
  noStdin();
  const key = argv.slice(1).join(" ");
  if (key === "status --porcelain") return { class: "read", name: "git-status" };
  if (key === "rev-parse HEAD" || key === "rev-parse origin/main") return { class: "read", name: "git-rev-parse" };
  // Lineage: does the commit named in a deployed version's mark exist here, and is it in HEAD's history?
  const exists = /^cat-file -e ([0-9a-f]{40})\^\{commit\}$/.exec(key);
  if (exists) return { class: "read", name: "git-lineage" };
  const ancestor = /^merge-base --is-ancestor ([0-9a-f]{40}) HEAD$/.exec(key);
  if (ancestor) return { class: "read", name: "git-lineage" };
  // Updates only the remote-tracking ref origin/main; the working tree and branches stay as they are.
  if (key === "fetch origin main") return { class: "read", name: "git-fetch" };
  if (argv.length === 6 && argv[1] === "notes" && argv[2] === "append" && argv[3] === "-m" && argv[5] === "HEAD") {
    return { class: "write", name: "git-note" };
  }
  return refuse("unknown git command");
}

export function classifyHttp(url: string, init: HttpInit, target: GateTarget): Classification {
  const refuse = (why: string): never => {
    throw new CallRefused(`refused: ${why}: ${init.method ?? "GET"} ${truncate(url, 120)}`);
  };
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return refuse("not a URL");
  }
  if (parsed.origin !== new URL(target.origin).origin) return refuse("not the production origin");
  if (parsed.hash || parsed.username || parsed.password) return refuse("unexpected URL parts");
  const method = (init.method ?? "GET").toUpperCase();
  const headerNames = Object.keys(init.headers ?? {}).map((name) => name.toLowerCase());
  const authorization = (init.headers ?? {})[Object.keys(init.headers ?? {}).find((name) => name.toLowerCase() === "authorization") ?? ""];

  if (parsed.pathname === "/_internal/migrate") {
    if (method !== "POST" || parsed.search !== "" || init.body !== undefined) return refuse("the migrate route takes a bare POST");
    if (headerNames.length === 0) return { class: "read", name: "flag-probe" };
    if (headerNames.length === 1 && headerNames[0] === "authorization" && authorization !== undefined && /^Bearer \S+$/.test(authorization)) {
      return { class: "write", name: "migrate" };
    }
    return refuse("the migrate route is called either with no headers (flag probe) or with one Bearer Authorization header");
  }
  if (method !== "GET" || headerNames.length > 0 || init.body !== undefined) return refuse("probes are bare GET requests");
  if (!PROBE_PATHS.has(parsed.pathname)) return refuse("not a probe path");
  if (parsed.search !== "" && !(parsed.pathname === "/saml/metadata" && CACHE_BUST.test(parsed.search))) {
    return refuse("only /saml/metadata takes a cache-busting query");
  }
  return { class: "read", name: "probe" };
}

export class Gate {
  readonly calls: CallRecord[] = [];
  private protectedValues: string[] = [];

  constructor(
    private readonly backend: Backend,
    private readonly target: GateTarget,
    readonly mode: GateMode,
  ) {}

  /** From now on this value is refused in any argv or URL, and masked in any text passed through scrub(). */
  protect(value: string): void {
    if (value.length > 0) this.protectedValues.push(value);
  }

  /** Belt and braces for output: mask protected values that reached a message by accident. */
  scrub(text: string): string {
    let result = text.replace(/\u001b\[[0-9;]*m/g, "");
    for (const value of this.protectedValues) result = result.split(value).join("***");
    return result;
  }

  async exec(argv: string[], options: { stdin?: string } = {}): Promise<ExecResult> {
    const hasStdin = options.stdin !== undefined;
    this.assertNoProtectedValue(argv.join("\u0000"));
    const classification = classifyExec(argv, this.target, hasStdin);
    this.admit(classification, argv.join(" "));
    this.record("exec", classification, argv.join(" "), hasStdin, false);
    try {
      const result = await this.backend.spawn(argv, hasStdin ? { stdin: options.stdin } : {});
      return { code: result.code, stdout: this.scrub(result.stdout), stderr: this.scrub(result.stderr) };
    } catch (error) {
      throw new Error(this.scrub(error instanceof Error ? error.message : String(error)));
    }
  }

  async http(url: string, init: HttpInit = {}): Promise<HttpResult> {
    this.assertNoProtectedValue(`${init.method ?? "GET"} ${url}`);
    const classification = classifyHttp(url, init, this.target);
    this.admit(classification, `${init.method ?? "GET"} ${url}`);
    const authorization = Object.keys(init.headers ?? {}).some((name) => name.toLowerCase() === "authorization");
    this.record("http", classification, `${(init.method ?? "GET").toUpperCase()} ${url}`, false, authorization);
    try {
      return await this.backend.fetch(url, init);
    } catch (error) {
      throw new Error(this.scrub(error instanceof Error ? error.message : String(error)));
    }
  }

  private admit(classification: Classification, description: string): void {
    if (classification.class === "write" && this.mode === "read-only") {
      throw new WriteRefused(`refused: this command may not change state (${classification.name}): ${truncate(description, 120)}`);
    }
  }

  private assertNoProtectedValue(text: string): void {
    for (const value of this.protectedValues) {
      if (text.includes(value)) throw new CallRefused("refused: a protected value would appear in a command line or URL");
    }
  }

  private record(kind: "exec" | "http", classification: Classification, description: string, stdin: boolean, authorization: boolean): void {
    this.calls.push({
      seq: this.calls.length + 1,
      kind,
      class: classification.class,
      name: classification.name,
      description,
      stdin,
      authorization,
    });
  }
}

function truncate(text: string, length: number): string {
  return text.length > length ? `${text.slice(0, length)}...` : text;
}
