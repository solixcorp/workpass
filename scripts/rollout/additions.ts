/**
 * What the code at HEAD adds to production's schema, as statements that can run
 * while the old version is still serving.
 *
 * New code reads tables and columns that only exist after the migration, so
 * deploying first would break sign-in until the migration has run. The list is
 * not written by hand: the real migration runs against an in-memory copy of
 * production's schema, and the statements that changed that copy are kept.
 */

import type { Database } from "bun:sqlite";
import { createTestD1 } from "../../tests/test-d1";
import { additionRefusal } from "./addition-sql";
import { migrateInMemory } from "./expected-schema";
import { buildShape, COLUMNS_SQL, OBJECTS_SQL, type ColumnRow, type ObjectRow } from "./schema";

function copyOf(definitions: readonly string[]): ReturnType<typeof createTestD1> {
  const copy = createTestD1();
  for (const sql of definitions) copy.sqlite.exec(sql);
  return copy;
}

const shapeOf = (sqlite: Database): string => {
  const shape = buildShape(sqlite.query(OBJECTS_SQL).all() as ObjectRow[], sqlite.query(COLUMNS_SQL).all() as ColumnRow[]);
  for (const columns of Object.values(shape.tables)) columns.sort();
  return JSON.stringify(shape);
};

export async function computeAdditions(definitions: readonly string[]): Promise<string[]> {
  const migrated = copyOf(definitions);
  const executed: string[] = [];
  const prepare = migrated.sqlite.prepare.bind(migrated.sqlite);
  migrated.sqlite.prepare = ((sql: string) => {
    if (/^(create|alter|drop)\b/i.test(sql)) executed.push(sql.trim());
    return prepare(sql);
  }) as typeof migrated.sqlite.prepare;
  await migrateInMemory(migrated.db);

  // Run them again on a second copy and keep those that change it: most are IF NOT EXISTS for what is already there.
  const { sqlite } = copyOf(definitions);
  const version = (): number => (sqlite.query("PRAGMA schema_version").get() as { schema_version: number }).schema_version;
  const additions: string[] = [];
  for (const sql of executed) {
    const before = version();
    try {
      sqlite.exec(sql);
    } catch {
      continue; // it failed the first time too (a column that is already there); the comparison below decides
    }
    if (version() === before) continue;
    const why = additionRefusal(sql);
    if (why) throw new Error(`the migration changes the schema in a way that cannot run ahead (${why}): ${sql.slice(0, 80)}`);
    additions.push(sql);
  }
  if (shapeOf(sqlite) !== shapeOf(migrated.sqlite)) throw new Error("the additions do not give the schema the migration gives");
  return additions;
}
