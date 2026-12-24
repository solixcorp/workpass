/**
 * Compare two snapshots. Anything that existed before and is gone or changed
 * now is a failure; additions and increases are listed and do not fail.
 */

import type { Binding, Snapshot } from "./types";
import { SCHEDULED_ROW_DELETIONS, VOLATILE_TABLES } from "./volatile";

export interface Finding {
  kind: string;
  subject: string;
  detail?: string;
}

export interface Comparison {
  failures: Finding[];
  notes: Finding[];
}

export interface CompareOptions {
  /** Accept a changed SAML signing certificate. The entityID may never change. */
  allowCertificateChange?: boolean;
  /** Variables the deployment was meant to change (`--change-vars`). */
  changedVars?: readonly string[];
}

export function compareSnapshots(before: Snapshot, after: Snapshot, options: CompareOptions = {}): Comparison {
  for (const [label, snapshot] of [["before", before], ["after", after]] as const) {
    if (snapshot.format !== 1) throw new Error(`the ${label} snapshot has format ${String(snapshot.format)}; this tool reads format 1`);
  }
  const failures: Finding[] = [];
  const notes: Finding[] = [];
  const fail = (kind: string, subject: string, detail?: string): void => void failures.push({ kind, subject, ...(detail ? { detail } : {}) });
  const note = (kind: string, subject: string, detail?: string): void => void notes.push({ kind, subject, ...(detail ? { detail } : {}) });

  // Secrets: names only.
  const secretsAfter = new Set(after.secrets);
  for (const name of before.secrets) if (!secretsAfter.has(name)) fail("secret-gone", name);
  const secretsBefore = new Set(before.secrets);
  for (const name of after.secrets) if (!secretsBefore.has(name)) note("secret-added", name);

  // Plain-text variables.
  for (const [name, value] of Object.entries(before.active.plainTextVars)) {
    const now = after.active.plainTextVars[name];
    if (now === undefined) fail("var-gone", name, `was ${show(name, value)}`);
    else if (now !== value && options.changedVars?.includes(name)) note("var-changed", name, `${show(name, value)} -> ${show(name, now)} (meant)`);
    else if (now !== value) fail("var-changed", name, `${show(name, value)} -> ${show(name, now)}`);
  }
  for (const name of Object.keys(after.active.plainTextVars)) {
    if (!(name in before.active.plainTextVars)) note("var-added", name);
  }

  // Bindings. Secrets are compared by name above; their bindings would only report the same loss twice.
  const bindingsAfter = new Map(after.active.bindings.filter(notSecret).map((binding) => [binding.name, binding]));
  for (const binding of before.active.bindings.filter(notSecret)) {
    const now = bindingsAfter.get(binding.name);
    if (!now) fail("binding-gone", binding.name, binding.type);
    else if (bindingKey(now) !== bindingKey(binding)) fail("binding-changed", binding.name, `${bindingKey(binding)} -> ${bindingKey(now)}`);
  }
  const bindingsBefore = new Set(before.active.bindings.filter(notSecret).map((binding) => binding.name));
  for (const binding of after.active.bindings.filter(notSecret)) if (!bindingsBefore.has(binding.name)) note("binding-added", binding.name, binding.type);

  // Schema.
  for (const [table, columns] of Object.entries(before.schema.tables)) {
    const now = after.schema.tables[table];
    if (!now) {
      fail("table-gone", table);
      continue;
    }
    const have = new Set(now);
    for (const column of columns) if (!have.has(column)) fail("column-gone", `${table}.${column}`);
  }
  for (const [table, columns] of Object.entries(after.schema.tables)) {
    const was = before.schema.tables[table];
    if (!was) {
      note("table-added", table);
      continue;
    }
    const had = new Set(was);
    for (const column of columns) if (!had.has(column)) note("column-added", `${table}.${column}`);
  }
  for (const index of Object.keys(before.schema.indexes)) if (!(index in after.schema.indexes)) fail("index-gone", index);
  for (const index of Object.keys(after.schema.indexes)) if (!(index in before.schema.indexes)) note("index-added", index);
  for (const trigger of Object.keys(before.schema.triggers)) if (!(trigger in after.schema.triggers)) fail("trigger-gone", trigger);
  for (const trigger of Object.keys(after.schema.triggers)) if (!(trigger in before.schema.triggers)) note("trigger-added", trigger);

  // Row counts. A table that is gone was reported above.
  for (const [table, was] of Object.entries(before.rows)) {
    const now = after.rows[table];
    if (now === undefined) {
      if (after.schema.tables[table] !== undefined) fail("rows-unreadable", table, "the table exists but has no row count");
      continue;
    }
    if (now < was) {
      if (table in VOLATILE_TABLES) note("volatile-decreased", table, `${was} -> ${now}`);
      else {
        const cleanup = Object.hasOwn(SCHEDULED_ROW_DELETIONS, table) ? SCHEDULED_ROW_DELETIONS[table] : undefined;
        const hint = cleanup ? `. Check whether scheduled ${cleanup} (daily, 04:17 UTC) accounts for the decrease` : "";
        fail("rows-decreased", table, `${was} -> ${now}${hint}`);
      }
    } else if (now > was) {
      note("rows-increased", table, `${was} -> ${now}`);
    }
  }

  // Probes.
  for (const probe of after.probes) {
    if (probe.status !== 200) fail("probe-not-200", probe.path, probe.status === null ? `no answer: ${probe.error ?? "unknown"}` : `status ${probe.status}`);
  }
  for (const probe of before.probes) {
    if (!after.probes.some((candidate) => candidate.path === probe.path)) fail("probe-not-200", probe.path, "not probed after");
  }

  // SAML metadata.
  const metadataBefore = before.probes.find((probe) => probe.path === "/saml/metadata");
  const metadataAfter = after.probes.find((probe) => probe.path === "/saml/metadata");
  if (metadataBefore && metadataAfter && metadataBefore.status === 200 && metadataAfter.status === 200) {
    if ((metadataBefore.entityId ?? null) !== (metadataAfter.entityId ?? null)) {
      fail("saml-entity-changed", "/saml/metadata", `${metadataBefore.entityId ?? "none"} -> ${metadataAfter.entityId ?? "none"}`);
    }
    const certificatesBefore = (metadataBefore.certificates ?? []).join(",");
    const certificatesAfter = (metadataAfter.certificates ?? []).join(",");
    if (certificatesBefore !== certificatesAfter) {
      const detail = `${short(metadataBefore.certificates)} -> ${short(metadataAfter.certificates)}`;
      if (options.allowCertificateChange) note("saml-certificate-changed", "/saml/metadata", `${detail} (allowed)`);
      else fail("saml-certificate-changed", "/saml/metadata", detail);
    }
  }

  // Buckets: unknown (null) on either side is not a failure.
  const bucketsAfter = new Map(after.buckets.map((bucket) => [bucket.name, bucket]));
  for (const bucket of before.buckets) {
    const now = bucketsAfter.get(bucket.name);
    if (bucket.exists === true && now && now.exists === false) fail("bucket-gone", bucket.name);
  }

  // Runtime settings: noted, because a deliberate change to wrangler.jsonc changes them.
  for (const key of ["compatibilityDate", "placement", "assets"] as const) {
    if (before.active.runtime[key] !== after.active.runtime[key]) {
      note("runtime-changed", key, `${before.active.runtime[key] ?? "none"} -> ${after.active.runtime[key] ?? "none"}`);
    }
  }
  if (before.active.runtime.compatibilityFlags.join(",") !== after.active.runtime.compatibilityFlags.join(",")) {
    note("runtime-changed", "compatibilityFlags", `${before.active.runtime.compatibilityFlags.join(",")} -> ${after.active.runtime.compatibilityFlags.join(",")}`);
  }
  if (before.active.versionId !== after.active.versionId) {
    note("version-changed", "active", `${before.active.versionId} -> ${after.active.versionId}`);
  }
  return { failures, notes };
}

/** One line per failure, then a short line for what was added or decreased. */
export function formatComparison(comparison: Comparison, maxListed = 12): string[] {
  const lines: string[] = [];
  for (const failure of comparison.failures) {
    lines.push(`FAIL ${failure.kind}: ${failure.subject}${failure.detail ? ` (${failure.detail})` : ""}`);
  }
  const groups = new Map<string, string[]>();
  for (const note of comparison.notes) {
    const list = groups.get(note.kind) ?? [];
    list.push(note.detail && note.kind !== "version-changed" ? `${note.subject} ${note.detail}` : note.subject);
    groups.set(note.kind, list);
  }
  const noteLines: string[] = [];
  for (const [kind, subjects] of groups) {
    if (kind === "version-changed") continue;
    const shown = subjects.slice(0, maxListed).join(", ");
    noteLines.push(`${kind} x${subjects.length}: ${shown}${subjects.length > maxListed ? ", ..." : ""}`);
  }
  if (comparison.failures.length === 0) {
    lines.unshift(`compare: ok, nothing lost${noteLines.length ? "" : ", nothing added"}`);
  } else {
    lines.push(`compare: ${comparison.failures.length} failure(s)`);
  }
  for (const line of noteLines) lines.push(`  ${line}`);
  return lines;
}

function notSecret(binding: Binding): boolean {
  return binding.type !== "secret_text";
}

function bindingKey(binding: Binding): string {
  const detail = Object.entries(binding.detail).sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join(",");
  return `${binding.type}${detail ? `{${detail}}` : ""}`;
}

/** Values of variables are shown only for flags and the like, never for anything that could be a credential. */
function show(name: string, value: string): string {
  return /^(ENABLE_|ALLOW_|.*_MODE$|.*_PROVIDER$|.*_REGION$)/.test(name) ? JSON.stringify(value) : "<value>";
}

function short(hashes: string[] | undefined): string {
  if (!hashes || hashes.length === 0) return "none";
  return hashes.map((hash) => hash.slice(0, 16)).join("+");
}
