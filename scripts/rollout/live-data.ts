/**
 * Data in production that this tree's code does not know.
 *
 * The expected schema is what the migration route creates. A live table or
 * column outside it is either made on first use by code in src/ (known), or it
 * was written by something else: an earlier production version whose source is
 * in no commit of this repository (unknown). Unknown data stops a run until a
 * person has written it into acknowledged-live-data.txt.
 *
 * Tables are known when their name occurs in src/ as a whole word. Columns need
 * more, because a column name such as visitor_digest occurs in src/ for other
 * tables: a column of a table the migration creates is known only when src/ has
 * an `ALTER TABLE <table> ADD COLUMN <column>`; a column of a live-only table
 * that src/ knows is known when a file names both.
 */

import type { SchemaShape } from "./schema";

export interface AcknowledgedEntry {
  reason: string;
  date: string;
}

export interface Acknowledged {
  tables: Map<string, AcknowledgedEntry>;
  columns: Map<string, AcknowledgedEntry>;
}

export interface UnknownLiveData {
  tables: Array<{ name: string; rows: number }>;
  columns: Array<{ table: string; column: string; rows: number }>;
}

export interface SourceFile {
  path: string;
  text: string;
}

export interface SourceIndex {
  /** the name occurs as a whole word in some file */
  mentions(name: string): boolean;
  /** some file names both, as whole words */
  namesBoth(table: string, column: string): boolean;
  /** some file has ALTER TABLE <table> ADD COLUMN <column> */
  addsColumn(table: string, column: string): boolean;
}

const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;

export function parseAcknowledged(text: string): Acknowledged {
  const result: Acknowledged = { tables: new Map(), columns: new Map() };
  text.split("\n").forEach((raw, index) => {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) return;
    const where = `acknowledged list, line ${index + 1}`;
    const parts = line.split("|").map((part) => part.trim());
    if (parts.length !== 3) throw new Error(`${where}: expected "name | reason | date"`);
    const [name, reason, date] = parts as [string, string, string];
    const pieces = name.split(".");
    if (pieces.length > 2 || !pieces.every((piece) => NAME.test(piece))) throw new Error(`${where}: "${name}" is not a table or table.column name`);
    if (reason === "") throw new Error(`${where}: the reason is empty`);
    if (!DATE.test(date) || Number.isNaN(Date.parse(date))) throw new Error(`${where}: "${date}" is not a date (YYYY-MM-DD)`);
    const target = pieces.length === 2 ? result.columns : result.tables;
    if (target.has(name)) throw new Error(`${where}: ${name} is listed twice`);
    target.set(name, { reason, date });
  });
  return result;
}

export function buildSourceIndex(files: SourceFile[]): SourceIndex {
  const word = (name: string): RegExp => new RegExp(`(?<![A-Za-z0-9_])${escape(name)}(?![A-Za-z0-9_])`);
  const mentionCache = new Map<string, boolean>();
  return {
    mentions(name) {
      let found = mentionCache.get(name);
      if (found === undefined) {
        const pattern = word(name);
        found = files.some((file) => pattern.test(file.text));
        mentionCache.set(name, found);
      }
      return found;
    },
    namesBoth(table, column) {
      const a = word(table);
      const b = word(column);
      return files.some((file) => a.test(file.text) && b.test(file.text));
    },
    addsColumn(table, column) {
      const pattern = new RegExp(`ALTER\\s+TABLE\\s+"?${escape(table)}"?\\s+ADD\\s+COLUMN\\s+"?${escape(column)}"?(?![A-Za-z0-9_])`, "i");
      return files.some((file) => pattern.test(file.text));
    },
  };
}

export function findUnknownLiveData(
  expected: SchemaShape,
  live: SchemaShape,
  rows: Record<string, number>,
  acknowledged: Acknowledged,
  source: SourceIndex,
): UnknownLiveData {
  const unknown: UnknownLiveData = { tables: [], columns: [] };
  for (const [table, columns] of Object.entries(live.tables).sort(([a], [b]) => a.localeCompare(b))) {
    const expectedColumns = expected.tables[table];
    if (expectedColumns) {
      const have = new Set(expectedColumns);
      for (const column of columns) {
        if (have.has(column) || acknowledged.columns.has(`${table}.${column}`) || source.addsColumn(table, column)) continue;
        unknown.columns.push({ table, column, rows: rows[table] ?? 0 });
      }
      continue;
    }
    if (acknowledged.tables.has(table)) continue;
    if (!source.mentions(table)) {
      unknown.tables.push({ name: table, rows: rows[table] ?? 0 });
      continue;
    }
    for (const column of columns) {
      if (acknowledged.columns.has(`${table}.${column}`) || source.namesBoth(table, column)) continue;
      unknown.columns.push({ table, column, rows: rows[table] ?? 0 });
    }
  }
  return unknown;
}

export function describeUnknown(unknown: UnknownLiveData, limit = 20): string {
  const items = [
    ...unknown.tables.map((entry) => `table ${entry.name} (${entry.rows} row${entry.rows === 1 ? "" : "s"})`),
    ...unknown.columns.map((entry) => `column ${entry.table}.${entry.column} (${entry.rows} row${entry.rows === 1 ? "" : "s"} in the table)`),
  ];
  return items.slice(0, limit).join(", ") + (items.length > limit ? `, and ${items.length - limit} more` : "");
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
