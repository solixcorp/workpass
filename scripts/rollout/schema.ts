/**
 * The schema facts the rollout tool tracks: tables with their column names,
 * index names and trigger names. The same three SELECT statements read the
 * live D1 database and the in-memory database built by the migration code, so
 * both sides are described identically.
 */

export interface SchemaShape {
  /** table name -> column names (order is not significant) */
  tables: Record<string, string[]>;
  /** index name -> table it belongs to */
  indexes: Record<string, string>;
  /** trigger name -> table it belongs to */
  triggers: Record<string, string>;
}

const USER_OBJECTS = "substr(name, 1, 7) <> 'sqlite_' AND substr(name, 1, 4) <> '_cf_'";

/** Tables, indexes and triggers. Implicit sqlite_* objects and Cloudflare's _cf_* tables are not ours. */
export const OBJECTS_SQL =
  `SELECT type, name, tbl_name FROM sqlite_master WHERE type IN ('table', 'index', 'trigger') AND ${USER_OBJECTS} ORDER BY type, name`;

/** One row per column of every table. */
export const COLUMNS_SQL =
  "SELECT m.name AS t, p.name AS c FROM sqlite_master m, pragma_table_info(m.name) p " +
  "WHERE m.type = 'table' AND substr(m.name, 1, 7) <> 'sqlite_' AND substr(m.name, 1, 4) <> '_cf_' ORDER BY m.name, p.cid";

/** `sql` of everything in the live database, tables before what is built on them. */
export const DEFINITIONS_SQL =
  "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND substr(name, 1, 7) <> 'sqlite_' AND substr(name, 1, 4) <> '_cf_' " +
  "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name";

export interface ObjectRow { type: string; name: string; tbl_name: string }
export interface ColumnRow { t: string; c: string }

export function buildShape(objects: ObjectRow[], columns: ColumnRow[]): SchemaShape {
  const shape: SchemaShape = { tables: {}, indexes: {}, triggers: {} };
  for (const row of objects) {
    if (row.type === "table") shape.tables[row.name] = [];
    else if (row.type === "index") shape.indexes[row.name] = row.tbl_name;
    else if (row.type === "trigger") shape.triggers[row.name] = row.tbl_name;
  }
  for (const row of columns) {
    if (shape.tables[row.t]) shape.tables[row.t]!.push(row.c);
  }
  return shape;
}

export interface SchemaGaps {
  tables: string[];
  /** "table.column" */
  columns: string[];
  indexes: string[];
  triggers: string[];
}

/** Everything `expected` has that `live` lacks. Extra live objects are ignored. */
export function schemaGaps(expected: SchemaShape, live: SchemaShape): SchemaGaps {
  const gaps: SchemaGaps = { tables: [], columns: [], indexes: [], triggers: [] };
  for (const [table, columns] of Object.entries(expected.tables)) {
    const liveColumns = live.tables[table];
    if (!liveColumns) {
      gaps.tables.push(table);
      continue;
    }
    const have = new Set(liveColumns);
    for (const column of columns) if (!have.has(column)) gaps.columns.push(`${table}.${column}`);
  }
  for (const name of Object.keys(expected.indexes)) if (!(name in live.indexes)) gaps.indexes.push(name);
  for (const name of Object.keys(expected.triggers)) if (!(name in live.triggers)) gaps.triggers.push(name);
  return gaps;
}

export function hasGaps(gaps: SchemaGaps): boolean {
  return gaps.tables.length + gaps.columns.length + gaps.indexes.length + gaps.triggers.length > 0;
}
