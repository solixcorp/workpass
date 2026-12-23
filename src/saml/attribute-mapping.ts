/**
 * Per-registration SAML attribute mapping: an administrator names which user
 * fields a service provider receives and under which attribute Name. The rows
 * belong to the SAML service provider registration (and so to every
 * application bound to its entity id), and release adds to what the claim
 * release already produced without ever changing it.
 *
 * Everything that leaves here goes into a signed assertion, which is built
 * byte for byte as canonical XML. A value or Name that exclusive
 * canonicalization would render differently (a carriage return, a character
 * outside XML 1.0 `Char`) is therefore never released.
 */

import type { Env } from "../env";
import { claimNamespace, type SamlReleasedAttribute } from "../claims/protocol-claims";
import { recognizedPicture } from "../users/picture";
import { ATTRIBUTE_NAME_FORMAT_BASIC, ATTRIBUTE_NAME_FORMAT_URI } from "./assertion";

export const MAPPING_SOURCES = [
  "name",
  "email",
  "phoneNumber",
  "telegramUsername",
  "picture",
  "groups",
  "userId",
] as const;
export type MappingSource = (typeof MAPPING_SOURCES)[number];

export interface MappingEntry {
  source: string;
  name: string;
}

export const MAX_MAPPINGS = 32;
const MAX_NAME_LENGTH = 256;

const URI_NAME = /^[A-Za-z][A-Za-z0-9+.-]*:\S+$/;
const BASIC_NAME = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
const CONTROL = /[\u0000-\u001f\u007f]/;
const UNPAIRED_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const XML_CHARACTERS = /^[\t\n\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]*$/u;
// NEL and LINE SEPARATOR are XML 1.0 characters, but the independent
// exclusive-C14N verifier in tests/saml/signature-verifier.ts normalizes them
// as line ends, so an assertion carrying them in text no longer verifies.
const LINE_END_VARIANTS = /[\u0085\u2028]/;
const STORED_PHONE = /^010\d{8}$/;
const MISSING_MAPPING_TABLE = /^(?:D1_ERROR: )?no such table: (?:main\.)?saml_attribute_mappings(?:: SQLITE_ERROR)?$/;

/** Exactly the missing-table error counts: an older database has no rows to read or delete. */
export function isMissingMappingTable(error: unknown): boolean {
  return error instanceof Error && MISSING_MAPPING_TABLE.test(error.message);
}

/** The Name rule for a name that is already trimmed (stored names are checked as they are). */
export function isValidMappingName(name: unknown): name is string {
  return typeof name === "string" &&
    name.length >= 1 && name.length <= MAX_NAME_LENGTH &&
    !CONTROL.test(name) && !UNPAIRED_SURROGATE.test(name) && !/[\uFFFE\uFFFF\u0085]/.test(name) &&
    (URI_NAME.test(name) || BASIC_NAME.test(name));
}

/** `entitlements` and everything under the claim namespace belong to the existing release. */
export function isReservedMappingName(env: Env, name: string): boolean {
  return name === "entitlements" || name.startsWith(`${claimNamespace(env)}/`);
}

export function nameFormatFor(name: string): string {
  return URI_NAME.test(name) ? ATTRIBUTE_NAME_FORMAT_URI : ATTRIBUTE_NAME_FORMAT_BASIC;
}

export type MappingRejectionReason =
  | "invalid_body" | "too_many" | "unknown_source" | "invalid_name" | "duplicate_name" | "reserved_name";

export interface MappingRejection {
  error: string;
  reason: MappingRejectionReason;
  index?: number;
}

const REJECTION_MESSAGES: Record<MappingRejectionReason, string> = {
  invalid_body: "요청 형식이 올바르지 않습니다.",
  too_many: "속성은 32개까지 보낼 수 있습니다.",
  unknown_source: "알 수 없는 원본 항목입니다.",
  invalid_name: "속성 이름이 올바르지 않습니다.",
  duplicate_name: "같은 속성 이름이 두 번 있습니다.",
  reserved_name: "이 속성 이름은 시스템이 이미 씁니다.",
};

function reject(reason: MappingRejectionReason, index?: number): MappingRejection {
  return index === undefined
    ? { error: REJECTION_MESSAGES[reason], reason }
    : { error: REJECTION_MESSAGES[reason], reason, index };
}

/** Checks a PUT body; `index` names the first offending entry. Names are stored trimmed. */
export function validateMappingBody(env: Env, body: unknown): { mappings: MappingEntry[] } | MappingRejection {
  if (!body || typeof body !== "object" || Array.isArray(body)) return reject("invalid_body");
  const list = (body as { mappings?: unknown }).mappings;
  if (!Array.isArray(list)) return reject("invalid_body");
  if (list.length > MAX_MAPPINGS) return reject("too_many");
  const mappings: MappingEntry[] = [];
  const seen = new Set<string>();
  for (const [index, entry] of list.entries()) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return reject("invalid_body", index);
    const { source, name } = entry as { source?: unknown; name?: unknown };
    if (typeof source !== "string" || typeof name !== "string") return reject("invalid_body", index);
    if (!(MAPPING_SOURCES as readonly string[]).includes(source)) return reject("unknown_source", index);
    const trimmed = name.trim();
    if (!isValidMappingName(trimmed)) return reject("invalid_name", index);
    if (isReservedMappingName(env, trimmed)) return reject("reserved_name", index);
    if (seen.has(trimmed)) return reject("duplicate_name", index);
    seen.add(trimmed);
    mappings.push({ source, name: trimmed });
  }
  return { mappings };
}

/** The provider's rows in `position` order. A database without the table has none. */
export async function readMappings(env: Env, providerId: string): Promise<MappingEntry[]> {
  try {
    const result = await env.DB.prepare(
      "SELECT source, attribute_name AS name FROM saml_attribute_mappings WHERE provider_id = ? ORDER BY position ASC, attribute_name ASC",
    ).bind(providerId).all<MappingEntry>();
    return result.results;
  } catch (error) {
    if (isMissingMappingTable(error)) return [];
    throw error;
  }
}

/** One batch's statements: the provider's rows are replaced by `mappings`, position = index. */
export function replaceMappingStatements(env: Env, providerId: string, mappings: MappingEntry[], actorId: string): D1PreparedStatement[] {
  const now = new Date().toISOString();
  return [
    env.DB.prepare("DELETE FROM saml_attribute_mappings WHERE provider_id = ?").bind(providerId),
    ...mappings.map((mapping, position) => env.DB.prepare(
      "INSERT INTO saml_attribute_mappings (provider_id, position, source, attribute_name, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(providerId, position, mapping.source, mapping.name, actorId, now)),
  ];
}

/** A value is released as stored, unless it is blank or the signed XML could not carry it faithfully. */
function releasableText(value: unknown): string | null {
  if (typeof value !== "string" || value.trim() === "") return null;
  return XML_CHARACTERS.test(value) && !LINE_END_VARIANTS.test(value) ? value : null;
}

/** Only a stored Korean 010 mobile number is released, in E.164 form. */
function releasablePhone(value: unknown): string | null {
  return typeof value === "string" && STORED_PHONE.test(value) ? `+82${value.slice(1)}` : null;
}

/**
 * Returns `existing` followed by the attributes the provider's mapping adds
 * for the user. With no rows it returns `existing` itself and reads nothing
 * else, so a registration without a mapping is released exactly as before.
 * A read error other than the missing table propagates, so no assertion is
 * issued from a state that could not be read.
 */
export async function mappedSamlAttributes(
  env: Env,
  providerId: string,
  userId: string,
  existing: SamlReleasedAttribute[],
): Promise<SamlReleasedAttribute[]> {
  const rows = (await readMappings(env, providerId)).filter((row) =>
    (MAPPING_SOURCES as readonly string[]).includes(row.source) &&
    isValidMappingName(row.name) && !isReservedMappingName(env, row.name));
  if (rows.length === 0) return existing;

  // The column is named without quotes: a double-quoted name that matches no
  // column is read as a string literal, which would release the column name.
  const user = await env.DB.prepare(
    'SELECT name, email, "phoneNumber", image, telegramUsername FROM "user" WHERE id = ?',
  ).bind(userId).first<{ name: unknown; email: unknown; phoneNumber: unknown; image: unknown; telegramUsername: unknown }>();
  if (!user) return existing;

  let groupValues: string[] = [];
  if (rows.some((row) => row.source === "groups")) {
    const groupRows = await env.DB.prepare(
      `SELECT g.name AS name
       FROM directory_group_members m
       JOIN directory_groups g ON g.id = m.group_id
       WHERE m.user_id = ?
       ORDER BY g.name ASC`,
    ).bind(userId).all<{ name: unknown }>();
    groupValues = groupRows.results
      .map((entry) => releasableText(entry.name))
      .filter((name): name is string => name !== null);
  }

  const scalarValues: Record<Exclude<MappingSource, "groups">, string | null> = {
    name: releasableText(user.name),
    email: releasableText(user.email),
    phoneNumber: releasablePhone(user.phoneNumber),
    telegramUsername: releasableText(user.telegramUsername),
    picture: releasableText(recognizedPicture(env, user.image)),
    userId: releasableText(userId),
  };

  const added: SamlReleasedAttribute[] = [];
  const used = new Set<string>();
  for (const row of rows) {
    if (used.has(row.name)) continue;
    // The existing release wins. A Name the attribute statement's sort cannot
    // tell apart from an existing one (localeCompare ignores some characters)
    // could be interleaved into that attribute's values, so it is dropped too.
    if (existing.some((attribute) => attribute.name === row.name || attribute.name.localeCompare(row.name) === 0)) continue;

    if (row.source === "groups") {
      if (groupValues.length === 0) continue;
      used.add(row.name);
      const format = nameFormatFor(row.name);
      for (const groupName of groupValues) {
        added.push({ name: row.name, value: groupName, nameFormat: format });
      }
      continue;
    }

    const value = scalarValues[row.source as Exclude<MappingSource, "groups">];
    if (value === null) continue;
    used.add(row.name);
    added.push({ name: row.name, value, nameFormat: nameFormatFor(row.name) });
  }
  return added.length === 0 ? existing : [...existing, ...added];
}
