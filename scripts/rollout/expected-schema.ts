/**
 * The schema `POST /_internal/migrate` produces on an empty database, obtained
 * by running that route (the real Worker router) against an in-memory database
 * dressed as D1 (tests/test-d1.ts). Nothing here is remembered from earlier
 * runs: it is recomputed from the code at HEAD.
 */

import mod from "../../src/index";
import type { Env } from "../../src/env";
import { createTestD1 } from "../../tests/test-d1";
import { buildShape, COLUMNS_SQL, OBJECTS_SQL, type ColumnRow, type ObjectRow, type SchemaShape } from "./schema";

const ORIGIN = "http://127.0.0.1:8787";
const TOKEN = "expected-schema-token-0123456789abcdef-0123456789";

/** Runs the migration route of the code at HEAD on an in-memory database. */
export async function migrateInMemory(db: D1Database): Promise<void> {
  const env = {
    DB: db,
    AUTH_SECRET: "expected-schema-secret-0123456789abcdef-0123",
    AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true",
    MIGRATION_TOKEN: TOKEN,
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))),
  } as unknown as Env;
  const context = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const response = await mod.fetch(
    new Request(`${ORIGIN}/_internal/migrate`, { method: "POST", headers: { Authorization: `Bearer ${TOKEN}` } }),
    env,
    context,
  );
  if (response.status !== 200) {
    throw new Error(`the in-memory migration answered ${response.status}`);
  }
}

export async function computeExpectedSchema(): Promise<SchemaShape> {
  const { db, sqlite } = createTestD1();
  await migrateInMemory(db);
  const objects = sqlite.query(OBJECTS_SQL).all() as ObjectRow[];
  const columns = sqlite.query(COLUMNS_SQL).all() as ColumnRow[];
  return buildShape(objects, columns);
}
