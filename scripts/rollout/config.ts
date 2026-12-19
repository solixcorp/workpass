/**
 * Target facts, read from wrangler.jsonc: the Worker, the database, the buckets,
 * the public origin and the plain-text variables. Nothing is hard-coded.
 */

export interface RolloutConfig {
  workerName: string;
  d1Name: string;
  d1Id: string | null;
  /** AUTH_BASE_URL, an origin without a path */
  origin: string;
  buckets: Array<{ binding: string; name: string }>;
  /** `vars` of wrangler.jsonc, every value as a string */
  vars: Record<string, string>;
}

/** JSON with comments and trailing commas, as wrangler.jsonc is written. */
export function parseJsonc(text: string): unknown {
  return JSON.parse(removeTrailingCommas(stripComments(text)));
}

function stripComments(text: string): string {
  let out = "";
  let index = 0;
  while (index < text.length) {
    const char = text[index]!;
    const next = text[index + 1];
    if (char === '"') {
      let end = index + 1;
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      out += text.slice(index, end + 1);
      index = end + 1;
    } else if (char === "/" && next === "/") {
      while (index < text.length && text[index] !== "\n") index += 1;
    } else if (char === "/" && next === "*") {
      const end = text.indexOf("*/", index + 2);
      index = end < 0 ? text.length : end + 2;
    } else {
      out += char;
      index += 1;
    }
  }
  return out;
}

function removeTrailingCommas(text: string): string {
  let out = "";
  let index = 0;
  while (index < text.length) {
    const char = text[index]!;
    if (char === '"') {
      let end = index + 1;
      while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      out += text.slice(index, end + 1);
      index = end + 1;
    } else if (char === ",") {
      let look = index + 1;
      while (look < text.length && /\s/.test(text[look]!)) look += 1;
      if (text[look] !== "]" && text[look] !== "}") out += char;
      index += 1;
    } else {
      out += char;
      index += 1;
    }
  }
  return out;
}

export function parseRolloutConfig(text: string): RolloutConfig {
  const raw = parseJsonc(text) as Record<string, unknown>;
  const workerName = raw.name;
  if (typeof workerName !== "string" || workerName === "") throw new Error("wrangler.jsonc has no Worker name");
  if (raw.env && typeof raw.env === "object" && Object.keys(raw.env as object).length > 0) {
    throw new Error("wrangler.jsonc defines named environments (env); this tool deploys the top-level Worker only");
  }
  const databases = Array.isArray(raw.d1_databases) ? (raw.d1_databases as Array<Record<string, unknown>>) : [];
  const database = databases.find((entry) => entry.binding === "DB") ?? databases[0];
  if (!database || typeof database.database_name !== "string") throw new Error("wrangler.jsonc has no d1_databases entry");
  const vars: Record<string, string> = {};
  for (const [key, value] of Object.entries((raw.vars ?? {}) as Record<string, unknown>)) {
    vars[key] = typeof value === "string" ? value : JSON.stringify(value);
  }
  const origin = vars.AUTH_BASE_URL;
  if (!origin) throw new Error("wrangler.jsonc vars has no AUTH_BASE_URL");
  const buckets = (Array.isArray(raw.r2_buckets) ? (raw.r2_buckets as Array<Record<string, unknown>>) : [])
    .filter((entry) => typeof entry.bucket_name === "string")
    .map((entry) => ({ binding: String(entry.binding ?? ""), name: String(entry.bucket_name) }));
  return {
    workerName,
    d1Name: database.database_name,
    d1Id: typeof database.database_id === "string" ? database.database_id : null,
    origin: new URL(origin).origin,
    buckets,
    vars,
  };
}
