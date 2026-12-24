/** Which statements only add to a schema. The gate lets these, and no other write, reach the database. */

const NAME = String.raw`(?:"[A-Za-z0-9_]+"|[A-Za-z0-9_]+)`;
const TABLE = new RegExp(String.raw`^CREATE TABLE (?:IF NOT EXISTS )?${NAME}\s*\(`, "i");
const INDEX = new RegExp(String.raw`^CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?${NAME}\s+ON\s+${NAME}\s*\(`, "i");
const COLUMN = new RegExp(String.raw`^ALTER TABLE ${NAME} ADD COLUMN ${NAME}(?:\s|$)`, "i");
const TRIGGER = new RegExp(String.raw`^CREATE TRIGGER (?:IF NOT EXISTS )?${NAME}\s[\s\S]*\bBEGIN\b[\s\S]*;\s*END$`, "i");

/** Why a statement is not a single CREATE TABLE, CREATE INDEX, CREATE TRIGGER or ADD COLUMN; null when it is one. */
export function additionRefusal(sql: string): string | null {
  const text = sql.trim();
  if (text.includes("--") || text.includes("/*")) return "the statement contains a comment";
  // Only the END of the trigger itself follows a semicolon; the END of a CASE does not.
  if (TRIGGER.test(text)) return /;\s*END\s*;/i.test(text) ? "the statement goes on after the trigger" : null;
  if (text.includes(";")) return "the statement contains a semicolon";
  return TABLE.test(text) || INDEX.test(text) || COLUMN.test(text) ? null : "the statement does not only add to the schema";
}
