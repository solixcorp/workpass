import { afterResponse } from "../audit/request-context";
import { sealString, unsealString } from "../crypto/sealed";
import type { Env } from "../env";
import { hmacSha256 } from "../hooks/inline-hooks";

export const APP_RECORD_RETENTION_MS = 180 * 86_400_000;
const WRITE_INTERVAL_MS = 3_600_000;

export type DisclosureChannel = "id_token" | "userinfo" | "access_token" | "introspection" |
  "saml" | "wsfed" | "swa" | "oauth1" | "scim" | "gateway";

const technicalClaims = new Set([
  "iss", "aud", "iat", "exp", "nbf", "jti", "sid", "azp", "cnf", "act", "at_hash", "c_hash", "s_hash",
  "client_id", "scope", "scp", "gty", "auth_time", "amr", "acr", "token_type", "schemas",
  "state", "relaystate", "samlrequest", "samlresponse", "code_challenge", "code_verifier", "alg", "kid", "typ",
]);

// Protocol primitives are removed here as a backstop. Callers supply personal
// claims or fields only, never the response envelope or authorization headers.
function safeName(name: string): boolean {
  const leaf = (name.split(/[/:.#]/).at(-1) ?? "").toLowerCase();
  const compact = leaf.replace(/[^a-z0-9]/g, "");
  return !!name.trim() && name.length <= 512 && !technicalClaims.has(leaf) &&
    !/[\u0000-\u001f\u007f]/.test(name) &&
    !/(password|passwd|passphrase|secret|credential|nonce|signature|cookie|privatekey|apikey|authtoken|sessiontoken|refreshtoken|accesstoken|idtoken|authorization|otpcode|verificationcode|recoverycode|securitycode|devicecode|usercode|^code$|^pin$|^pwd$|^token$|^otp$)/.test(compact);
}

function safeValue(value: unknown, depth = 0): unknown {
  if (depth > 12) return undefined;
  if (typeof value === "string") {
    if (/^(?:Bearer|Basic|DPoP)\s/i.test(value) || /(?:^|\s)eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,4}(?:\s|$)/.test(value)) return undefined;
    if (/^https?:\/\//i.test(value)) {
      const url = URL.parse(value);
      if (url) {
        let unsafe = Boolean(url.username || url.password);
        url.searchParams.forEach((_value, key) => { unsafe ||= !safeName(key); });
        if (unsafe) return undefined;
      }
    }
    return value;
  }
  if (value === null || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) return value;
  if (Array.isArray(value)) return value.map((entry) => safeValue(entry, depth + 1)).filter((entry) => entry !== undefined);
  if (typeof value !== "object" || !value) return undefined;
  return Object.fromEntries(Object.keys(value).sort().flatMap((name) => {
    if (!safeName(name)) return [];
    const entry = safeValue((value as Record<string, unknown>)[name], depth + 1);
    return entry === undefined ? [] : [[name, entry]];
  }));
}

export function assertionFields(nameId: string, attributes: readonly { name: string; value: string }[], identifier = "NameID"): Record<string, unknown> {
  const grouped = new Map<string, string[]>();
  for (const { name, value } of attributes) {
    const field = name === identifier ? `Attribute:${name}` : name;
    const previous = grouped.get(field);
    if (previous) previous.push(value);
    else grouped.set(field, [value]);
  }
  return { ...Object.fromEntries([...grouped].map(([name, values]) => [name, values.length === 1 ? values[0] : values])), [identifier]: nameId };
}

type DisclosureIdentity = { subject: string; userId: string; channel: DisclosureChannel; digest: string };
const binding = ({ subject, userId, channel, digest }: DisclosureIdentity) =>
  JSON.stringify(["workpass:app-disclosure:seal:v1", subject, userId, channel, digest]);

export async function openDisclosure(env: Env, row: DisclosureIdentity & { sealedValues: string }): Promise<Record<string, unknown>> {
  return JSON.parse(await unsealString(env, row.sealedValues, binding(row)));
}

export async function recordDisclosure(
  env: Env, source: Omit<DisclosureIdentity, "digest">, fields: Record<string, unknown>, at = Date.now(),
): Promise<void> {
  const cleaned = safeValue(fields) as Record<string, unknown>;
  const values = Object.fromEntries(Object.entries(cleaned).flatMap(([name, value]) =>
    name.endsWith("/claims/attributes") && value && typeof value === "object" && !Array.isArray(value)
      ? Object.entries(value).map(([attribute, entry]) => [`${name}:${attribute}`, entry])
      : [[name, value]]));
  const names = Object.keys(values);
  if (!names.length) return;
  const payload = JSON.stringify(values);
  // D1 limits row size. Skip unusually large records instead of changing any value.
  if (new TextEncoder().encode(payload).length > 256_000) return;
  const mac = new Uint8Array(await hmacSha256(env.AUTH_SECRET,
    JSON.stringify(["workpass:app-disclosure:digest:v1", source.subject, source.userId, source.channel, payload])));
  const digest = Array.from(mac, (byte) => byte.toString(16).padStart(2, "0")).join("");
  const db = env.DB;
  const key = [source.subject, source.userId, source.channel, digest] as const;
  const previous = await db.prepare(`SELECT last_at FROM app_disclosures WHERE subject = ? AND user_id = ? AND channel = ? AND digest = ?`)
    .bind(...key).first<{ last_at: number }>();
  if (previous && previous.last_at > at - WRITE_INTERVAL_MS) return;
  if (previous) {
    await db.prepare(`UPDATE app_disclosures SET last_at = ?5, count = count + 1
      WHERE subject = ?1 AND user_id = ?2 AND channel = ?3 AND digest = ?4 AND last_at <= ?6`)
      .bind(...key, at, at - WRITE_INTERVAL_MS).run();
    return;
  }
  const sealed = await sealString(env, payload, binding({ ...source, digest }));
  await db.prepare(`INSERT INTO app_disclosures (subject, user_id, channel, digest, fields, sealed_values, first_at, last_at, count)
    SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1 WHERE EXISTS (SELECT 1 FROM "user" WHERE id = ?2)
      AND (${appActivityTargetExists(source.subject)})
    ON CONFLICT(subject, user_id, channel, digest) DO UPDATE SET
      last_at = excluded.last_at, count = app_disclosures.count + 1
    WHERE excluded.last_at >= app_disclosures.last_at + ${WRITE_INTERVAL_MS}`)
    .bind(...key, JSON.stringify(names), sealed, at).run();
}

const subjectTables = new Map([
  ["app", ["applications", "id"]], ["oidc", ['"oauthClient"', "clientId"]],
  ["oauth1", ["oauth1_consumers", "consumer_key"]], ["gateway", ["access_gateway_apps", "slug"]],
  ["saml", ["saml_service_providers", "entity_id"]], ["wsfed", ["wsfed_relying_parties", "realm"]],
  ["swa", ["swa_applications", "origin"]],
]);

export function appActivityTargetExists(subject: string): string {
  const namespace = subject.split(":", 1)[0] ?? "";
  if (namespace === "scim") return "1"; // A global provisioning target comes from deployment configuration.
  const target = subjectTables.get(namespace);
  return target ? `EXISTS (SELECT 1 FROM ${target[0]} WHERE ${target[1]} = substr(?1, ${namespace.length + 2}))` : "0";
}

export function disclose(env: Env, subject: string, userId: string, channel: DisclosureChannel, fields: Record<string, unknown>): void {
  const at = Date.now();
  void afterResponse(() => recordDisclosure(env, { subject, userId, channel }, fields, at));
}
