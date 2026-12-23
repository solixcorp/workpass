/**
 * Typed wrappers over the read-only wrangler commands, and the parsers for
 * their output. Every call goes through the Gate.
 */

import { wranglerCommand, type ExecResult, type Gate } from "./gate";

const ANSI = /\u001b\[[0-9;]*m/g;

export class CommandFailed extends Error {
  constructor(what: string, readonly code: number, detail: string) {
    super(`${what} failed (exit ${code}): ${detail}`);
    this.name = "CommandFailed";
  }
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI, "");
}

/** First useful line of a failed command's output, for one-line error messages. */
export function failureDetail(result: ExecResult): string {
  const lines = stripAnsi(`${result.stderr}\n${result.stdout}`)
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !/^(▲|⛅|─|🪵|There is a newer version|\[?WARNING|- Unexpected fields)/.test(line) && !/wrangler \d/.test(line));
  const picked = lines.find((line) => /error|not authenticated|no access|unable|failed|authorized/i.test(line)) ?? lines[0] ?? "no output";
  return picked.length > 200 ? `${picked.slice(0, 200)}...` : picked;
}

/** The JSON document in wrangler output: it starts on a line holding only `[` or `{` and ends on a matching closing line. */
export function extractJson(text: string): unknown {
  const plain = stripAnsi(text);
  const start = /^[[{]\s*$/m.exec(plain);
  if (!start) throw new Error("wrangler printed no JSON");
  const body = plain.slice(start.index);
  const close = start[0].trim() === "[" ? "\n]" : "\n}";
  let at = body.indexOf(close);
  while (at >= 0) {
    try {
      return JSON.parse(body.slice(0, at + close.length));
    } catch {
      at = body.indexOf(close, at + 1);
    }
  }
  throw new Error("wrangler printed unreadable JSON");
}

function ensureOk(result: ExecResult, what: string): void {
  if (result.code !== 0) throw new CommandFailed(what, result.code, failureDetail(result));
}

export interface WhoAmI {
  loggedIn: boolean;
  authType: string;
  accounts: Array<{ name: string; id: string }>;
  problem?: string;
}

export async function whoami(gate: Gate): Promise<WhoAmI> {
  const result = await gate.exec(wranglerCommand("whoami", "--json"));
  let parsed: { loggedIn?: boolean; authType?: string; accounts?: Array<{ name: string; id: string }> };
  try {
    parsed = extractJson(result.stdout + result.stderr) as typeof parsed;
  } catch {
    return { loggedIn: false, authType: "none", accounts: [], problem: failureDetail(result) };
  }
  if (result.code !== 0 || parsed.loggedIn === false) {
    return { loggedIn: false, authType: "none", accounts: [], problem: "wrangler is not authenticated" };
  }
  return { loggedIn: true, authType: parsed.authType ?? "unknown", accounts: (parsed.accounts ?? []).map((a) => ({ name: a.name, id: a.id })) };
}

export async function secretNames(gate: Gate): Promise<string[]> {
  const result = await gate.exec(wranglerCommand("secret", "list"));
  ensureOk(result, "secret list");
  const list = extractJson(result.stdout) as Array<{ name: string }>;
  return list.map((entry) => entry.name).sort();
}

export interface DeploymentStatus {
  id: string;
  createdOn: string;
  author: string | null;
  versions: Array<{ versionId: string; percentage: number }>;
}

export async function deploymentStatus(gate: Gate): Promise<DeploymentStatus> {
  const result = await gate.exec(wranglerCommand("deployments", "status", "--json"));
  ensureOk(result, "deployments status");
  const parsed = extractJson(result.stdout) as {
    id: string;
    created_on: string;
    author_email?: string;
    versions: Array<{ version_id: string; percentage: number }>;
  };
  return {
    id: parsed.id,
    createdOn: parsed.created_on,
    author: parsed.author_email ?? null,
    versions: parsed.versions.map((entry) => ({ versionId: entry.version_id, percentage: entry.percentage })),
  };
}

/** The deployment history, newest last. */
export async function deploymentsList(gate: Gate): Promise<Array<{ id: string; createdAt: string; versions: Array<{ versionId: string; percentage: number }> }>> {
  const result = await gate.exec(wranglerCommand("deployments", "list", "--json"));
  ensureOk(result, "deployments list");
  const parsed = extractJson(result.stdout) as Array<{ id: string; created_on: string; versions: Array<{ version_id: string; percentage: number }> }>;
  return parsed
    .map((entry) => ({
      id: entry.id,
      createdAt: entry.created_on,
      versions: entry.versions.map((version) => ({ versionId: version.version_id, percentage: version.percentage })),
    }))
    .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
}

export interface VersionSummary {
  id: string;
  number: number | null;
  createdAt: string | null;
}

export async function versionsList(gate: Gate): Promise<VersionSummary[]> {
  const result = await gate.exec(wranglerCommand("versions", "list", "--json"));
  ensureOk(result, "versions list");
  const parsed = extractJson(result.stdout) as Array<{ id: string; number?: number; metadata?: { created_on?: string } }>;
  return parsed
    .map((entry) => ({ id: entry.id, number: entry.number ?? null, createdAt: entry.metadata?.created_on ?? null }))
    .sort((a, b) => (b.number ?? 0) - (a.number ?? 0));
}

export interface VersionView {
  id: string;
  number: number | null;
  uploadedAt: string | null;
  author: string | null;
  /** `workers/triggered_by` ("version_upload", "secret", ...) */
  trigger: string | null;
  /** `workers/message` */
  message: string | null;
  bindings: Array<Record<string, unknown> & { name: string; type: string }>;
  runtime: Record<string, unknown>;
  script: Record<string, unknown>;
}

export async function versionView(gate: Gate, id: string): Promise<VersionView> {
  const result = await gate.exec(wranglerCommand("versions", "view", id, "--json"));
  ensureOk(result, "versions view");
  const parsed = extractJson(result.stdout) as {
    id: string;
    number?: number;
    metadata?: { created_on?: string; author_email?: string };
    annotations?: Record<string, string | undefined>;
    resources?: { bindings?: VersionView["bindings"]; script_runtime?: Record<string, unknown>; script?: Record<string, unknown> };
  };
  if (parsed.id !== id || !parsed.metadata || typeof parsed.metadata !== "object" || Array.isArray(parsed.metadata) ||
      (parsed.annotations !== undefined && (!parsed.annotations || typeof parsed.annotations !== "object" || Array.isArray(parsed.annotations))) ||
      (parsed.annotations?.["workers/message"] != null && typeof parsed.annotations["workers/message"] !== "string") ||
      (parsed.annotations?.["workers/triggered_by"] != null && typeof parsed.annotations["workers/triggered_by"] !== "string")) {
    throw new Error("wrangler printed incomplete or mismatched version metadata");
  }
  return {
    id: parsed.id,
    number: parsed.number ?? null,
    uploadedAt: parsed.metadata?.created_on ?? null,
    author: parsed.metadata?.author_email ?? null,
    trigger: parsed.annotations?.["workers/triggered_by"] ?? null,
    message: parsed.annotations?.["workers/message"] ?? null,
    bindings: parsed.resources?.bindings ?? [],
    runtime: parsed.resources?.script_runtime ?? {},
    script: parsed.resources?.script ?? {},
  };
}

export interface D1Info {
  id: string;
  name: string;
  sizeBytes: number | null;
  numTables: number | null;
}

export async function d1Info(gate: Gate, name: string): Promise<D1Info> {
  const result = await gate.exec(wranglerCommand("d1", "info", name, "--json"));
  ensureOk(result, "d1 info");
  const parsed = extractJson(result.stdout) as { uuid: string; name: string; database_size?: number; num_tables?: number };
  return { id: parsed.uuid, name: parsed.name, sizeBytes: parsed.database_size ?? null, numTables: parsed.num_tables ?? null };
}

export async function timeTravelBookmark(gate: Gate, name: string): Promise<string> {
  const result = await gate.exec(wranglerCommand("d1", "time-travel", "info", name));
  ensureOk(result, "d1 time-travel info");
  const match = /bookmark is '([^']+)'/.exec(stripAnsi(result.stdout + result.stderr));
  if (!match) throw new Error("d1 time-travel info printed no bookmark");
  return match[1]!;
}

/** One SELECT against the remote database; returns its rows. */
export async function d1Select(gate: Gate, name: string, sql: string): Promise<Array<Record<string, unknown>>> {
  const result = await gate.exec(wranglerCommand("d1", "execute", name, "--remote", "--json", "--command", sql));
  let parsed: unknown;
  try {
    parsed = extractJson(result.stdout + result.stderr);
  } catch (error) {
    throw new CommandFailed("d1 execute", result.code, failureDetail(result) || (error as Error).message);
  }
  if (!Array.isArray(parsed)) {
    const notes = ((parsed as { error?: { text?: string; notes?: Array<{ text?: string }> } }).error?.notes ?? []).map((note) => note.text).join("; ");
    throw new CommandFailed("d1 execute", result.code, notes || "the database refused the query");
  }
  if (result.code !== 0) throw new CommandFailed("d1 execute", result.code, failureDetail(result));
  const first = parsed[0] as { results?: Array<Record<string, unknown>>; success?: boolean } | undefined;
  if (!first || first.success === false || !Array.isArray(first.results)) throw new Error("d1 execute returned no result set");
  return first.results;
}

/** Names of the buckets in the account (default jurisdiction). Throws when the login cannot read R2. */
export async function r2BucketNames(gate: Gate): Promise<string[]> {
  const result = await gate.exec(wranglerCommand("r2", "bucket", "list"));
  ensureOk(result, "r2 bucket list");
  const names: string[] = [];
  for (const line of stripAnsi(result.stdout).split("\n")) {
    const match = /^\s*name:\s+(\S+)\s*$/.exec(line);
    if (match) names.push(match[1]!);
  }
  return names;
}
