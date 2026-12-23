/**
 * Take, save and load the snapshot of production that `compare` checks a
 * rollout against. Everything here is a read: the gate it is given may be
 * read-only. Row contents of users, accounts, sessions, secrets and tokens are
 * never read: only sqlite_master, pragma_table_info and count(*).
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Gate } from "./gate";
import type { RolloutConfig } from "./config";
import { buildShape, COLUMNS_SQL, OBJECTS_SQL, type ColumnRow, type ObjectRow } from "./schema";
import type { ActiveVersion, Binding, BucketInfo, Probe, RollbackTarget, Snapshot } from "./types";
import {
  d1Info,
  d1Select,
  deploymentStatus,
  r2BucketNames,
  secretNames,
  timeTravelBookmark,
  versionView,
  versionsList,
  whoami,
  type VersionView,
} from "./wrangler";

export const PROBE_PATHS = ["/", "/health", "/.well-known/openid-configuration", "/saml/metadata"] as const;
const COUNT_CHUNK = 50;

export interface SnapshotDeps {
  gate: Gate;
  config: RolloutConfig;
  now: () => Date;
}

export async function takeSnapshot(deps: SnapshotDeps): Promise<{ snapshot: Snapshot; view: VersionView }> {
  const { gate, config } = deps;
  const readAt = deps.now().toISOString();

  const [who, secrets, deployment, versions, d1, bookmark, bucketNames, commit, status, probes, objects, columns] = await Promise.all([
    whoami(gate),
    secretNames(gate),
    deploymentStatus(gate),
    versionsList(gate),
    d1Info(gate, config.d1Name),
    timeTravelBookmark(gate, config.d1Name),
    r2BucketNames(gate).then((names) => ({ names }), (error: Error) => ({ error: error.message })),
    gate.exec(["git", "rev-parse", "HEAD"]),
    gate.exec(["git", "status", "--porcelain"]),
    runProbes(gate, config.origin, deps.now),
    d1Select(gate, config.d1Name, OBJECTS_SQL),
    d1Select(gate, config.d1Name, COLUMNS_SQL),
  ]);
  if (!who.loggedIn) throw new Error(who.problem ?? "wrangler is not authenticated");

  const schema = buildShape(objects as unknown as ObjectRow[], columns as unknown as ColumnRow[]);
  const rows = await countRows(gate, config.d1Name, Object.keys(schema.tables).sort());

  const activeId = deployment.versions[0]?.versionId;
  if (!activeId) throw new Error("the active deployment lists no version");
  const view = await versionView(gate, activeId);
  const active = describeActive(deployment, view);

  const rollbackTargets: RollbackTarget[] = versions
    .filter((version) => !deployment.versions.some((entry) => entry.versionId === version.id))
    .map((version) => ({ id: version.id, number: version.number, createdAt: version.createdAt }));

  const snapshot: Snapshot = {
    format: 1,
    takenAt: deps.now().toISOString(),
    commit: commit.stdout.trim(),
    dirty: status.stdout.trim() !== "",
    account: {
      names: who.accounts.map((account) => account.name),
      idSuffixes: who.accounts.map((account) => account.id.slice(-6)),
      authType: who.authType,
    },
    secrets,
    active,
    rollbackTargets,
    d1: { name: d1.name, id: d1.id, sizeBytes: d1.sizeBytes, numTables: d1.numTables, bookmark, bookmarkReadAt: readAt },
    schema,
    rows,
    buckets: describeBuckets(config, active.bindings, bucketNames),
    probes,
  };
  return { snapshot, view };
}

function describeActive(deployment: Awaited<ReturnType<typeof deploymentStatus>>, view: VersionView): ActiveVersion {
  const plainTextVars: Record<string, string> = {};
  const bindings: Binding[] = [];
  for (const binding of view.bindings) {
    if (binding.type === "plain_text") {
      plainTextVars[binding.name] = String(binding.text ?? "");
    } else if (binding.type === "json") {
      plainTextVars[binding.name] = JSON.stringify(binding.json ?? null);
    } else {
      const detail: Record<string, string> = {};
      for (const [key, value] of Object.entries(binding)) {
        if (["name", "type", "text", "json", "value"].includes(key)) continue;
        if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") detail[key] = String(value);
      }
      bindings.push({ name: binding.name, type: binding.type, detail });
    }
  }
  bindings.sort((a, b) => a.name.localeCompare(b.name));
  const runtime = view.runtime as { compatibility_date?: string; compatibility_flags?: string[]; assets?: unknown };
  const placement = view.script.placement as { mode?: string; target?: Array<{ region?: string }> } | undefined;
  return {
    deploymentId: deployment.id,
    deployedAt: deployment.createdOn,
    author: deployment.author,
    versionId: view.id,
    versionNumber: view.number,
    uploadedAt: view.uploadedAt,
    versions: deployment.versions,
    plainTextVars,
    bindings,
    runtime: {
      compatibilityDate: runtime.compatibility_date ?? null,
      compatibilityFlags: runtime.compatibility_flags ?? [],
      placement: placement ? `${placement.mode ?? "default"}${placement.target?.[0]?.region ? `:${placement.target[0].region}` : ""}` : null,
      assets: runtime.assets ? createHash("sha256").update(JSON.stringify(runtime.assets)).digest("hex") : null,
    },
  };
}

function describeBuckets(
  config: RolloutConfig,
  bindings: Binding[],
  listing: { names: string[] } | { error: string },
): BucketInfo[] {
  const wanted = new Map<string, string | null>();
  for (const bucket of config.buckets) wanted.set(bucket.name, bucket.binding || null);
  for (const binding of bindings) {
    const name = binding.detail.bucket_name;
    if (binding.type === "r2_bucket" && name && !wanted.has(name)) wanted.set(name, binding.name);
  }
  return [...wanted.entries()].map(([name, binding]) => {
    if ("error" in listing) return { name, binding, exists: null, error: listing.error };
    return { name, binding, exists: listing.names.includes(name) };
  });
}

/** Row counts with a few statements: one scalar subquery per table, in chunks that fit D1's column limit. */
export async function countRows(gate: Gate, database: string, tables: string[]): Promise<Record<string, number>> {
  const chunks: string[][] = [];
  for (let index = 0; index < tables.length; index += COUNT_CHUNK) chunks.push(tables.slice(index, index + COUNT_CHUNK));
  const results = await Promise.all(
    chunks.map(async (chunk) => {
      const sql = `SELECT ${chunk.map((table, index) => `(SELECT count(*) FROM "${table.replaceAll('"', '""')}") AS c${index}`).join(", ")}`;
      const [row] = await d1Select(gate, database, sql);
      if (!row) throw new Error("a row count query returned no row");
      return chunk.map((table, index) => [table, Number(row[`c${index}`])] as const);
    }),
  );
  const rows: Record<string, number> = {};
  for (const [table, count] of results.flat()) {
    if (!Number.isFinite(count)) throw new Error(`row count of ${table} is not a number`);
    rows[table] = count;
  }
  return rows;
}

export async function runProbes(gate: Gate, origin: string, now: () => Date): Promise<Probe[]> {
  return Promise.all(
    PROBE_PATHS.map(async (path): Promise<Probe> => {
      const query = path === "/saml/metadata" ? `?cb=${now().getTime()}${Math.floor(Math.random() * 1000)}` : "";
      try {
        const response = await gate.http(`${origin}${path}${query}`);
        const probe: Probe = { path, status: response.status };
        if (path === "/saml/metadata" && response.status === 200) Object.assign(probe, describeMetadata(response.body));
        return probe;
      } catch (error) {
        return { path, status: null, error: gate.scrub((error as Error).message).slice(0, 160) };
      }
    }),
  );
}

export function describeMetadata(xml: string): { entityId: string | null; certificates: string[] } {
  const entity = /entityID="([^"]*)"/.exec(xml);
  const certificates: string[] = [];
  for (const match of xml.matchAll(/<(?:\w+:)?X509Certificate>([^<]*)<\/(?:\w+:)?X509Certificate>/g)) {
    const der = Buffer.from(match[1]!.replace(/\s+/g, ""), "base64");
    certificates.push(createHash("sha256").update(der).digest("hex"));
  }
  return { entityId: entity ? entity[1]! : null, certificates };
}

export function snapshotFileName(label: string, commit: string, at: Date): string {
  const stamp = at.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  return `${label}-${stamp}-${commit.slice(0, 7) || "unknown"}.json`;
}

export function writeSnapshot(path: string, snapshot: Snapshot): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, `${JSON.stringify(snapshot, null, 1)}\n`, { mode: 0o600 });
}

export function readSnapshot(path: string): Snapshot {
  let parsed: Snapshot;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8")) as Snapshot;
  } catch (error) {
    throw new Error(`cannot read snapshot ${path}: ${(error as Error).message}`);
  }
  if (parsed.format !== 1) throw new Error(`${path} is not a format 1 snapshot`);
  return parsed;
}

export function rolloutDirectory(cwd: string): string {
  return join(cwd, ".rollout");
}
