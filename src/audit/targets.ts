/**
 * What an audit event was about, when that is not a person: the group, app,
 * organization, sign-in place or policy. The log keeps only ids, each event
 * type in its own place (the target column, the request path or the context),
 * so this reads the reference out of the event and looks the names up in one
 * query per kind of table. It only reads: rows and their hashes stay as written.
 */

import type { Env } from "../env";
import { canAccessAdminSurface } from "../security/delegated-rbac";

export type AuditResourceKind = "group" | "app" | "organization" | "place" | "policy";

export interface AuditResource {
  kind: AuditResourceKind;
  id: string | null;
  /** null when the thing is gone and the event recorded no name. */
  name: string | null;
}

export interface ResourceEvent {
  id: string;
  event_type: string;
  target_user_id: string | null;
  request_path: string;
  event_context: string | null;
}

/** Where a name for an id is looked up; each source is queried once, with every id wanted from it. */
const SOURCES = {
  group: "SELECT id AS key, name FROM directory_groups WHERE id IN (SELECT value FROM json_each(?))",
  organization: "SELECT id AS key, COALESCE(NULLIF(display_name, ''), name) AS name FROM accounts WHERE id IN (SELECT value FROM json_each(?))",
  appSlug: "SELECT slug AS key, name FROM applications WHERE slug IN (SELECT value FROM json_each(?))",
  appOidc: "SELECT binding AS key, name FROM applications WHERE protocol = 'oidc' AND binding IN (SELECT value FROM json_each(?))",
  appSaml: "SELECT binding AS key, name FROM applications WHERE protocol = 'saml' AND binding IN (SELECT value FROM json_each(?))",
  appWsfed: "SELECT binding AS key, name FROM applications WHERE protocol = 'wsfed' AND binding IN (SELECT value FROM json_each(?))",
  oauthClient: 'SELECT clientId AS key, name FROM "oauthClient" WHERE clientId IN (SELECT value FROM json_each(?))',
  samlProvider: `SELECT p.id AS key, COALESCE(a.name, p.entity_id) AS name FROM saml_service_providers p
    LEFT JOIN applications a ON a.protocol = 'saml' AND a.binding = p.entity_id WHERE p.id IN (SELECT value FROM json_each(?))`,
  wsfedParty: `SELECT p.id AS key, COALESCE(a.name, p.realm) AS name FROM wsfed_relying_parties p
    LEFT JOIN applications a ON a.protocol = 'wsfed' AND a.binding = p.realm WHERE p.id IN (SELECT value FROM json_each(?))`,
  swaApp: "SELECT id AS key, name FROM swa_applications WHERE id IN (SELECT value FROM json_each(?))",
  swaOrigin: "SELECT origin AS key, name FROM swa_applications WHERE origin IN (SELECT value FROM json_each(?))",
  gatewayApp: "SELECT slug AS key, name FROM access_gateway_apps WHERE slug IN (SELECT value FROM json_each(?))",
  place: "SELECT id AS key, name FROM location_places WHERE id IN (SELECT value FROM json_each(?))",
  policy: "SELECT id AS key, name FROM policies WHERE id IN (SELECT value FROM json_each(?))",
  policyBinding: `SELECT b.id AS key, p.name FROM policy_bindings b JOIN policies p ON p.id = b.policy_id
    WHERE b.id IN (SELECT value FROM json_each(?))`,
} as const;

type Source = keyof typeof SOURCES;

interface Reference {
  kind: AuditResourceKind;
  id: string | null;
  /** The sources to ask, in order of preference. */
  lookup: Source[];
  /** A name the event itself carries. */
  name: string | null;
}

function parseContext(raw: string | null): Record<string, unknown> {
  if (!raw) return {};
  try {
    const value: unknown = JSON.parse(raw);
    return value && typeof value === "object" ? value as Record<string, unknown> : {};
  } catch {
    return {};
  }
}

/** The path segment following `collection`, decoded. */
function segment(path: string, collection: string): string | null {
  const parts = path.split("/");
  const at = parts.indexOf(collection);
  const value = at < 0 ? undefined : parts[at + 1];
  if (!value) return null;
  try { return decodeURIComponent(value); } catch { return value; }
}

/** A policy subject (`oidc:<client>`, `app:<slug>`, …) names the application it gates. */
function subjectReference(subject: string): Pick<Reference, "id" | "lookup"> | null {
  const match = /^(app|oidc|saml|wsfed|swa):(.+)$/s.exec(subject);
  if (!match) return null;
  const sources: Record<string, Source[]> = {
    app: ["appSlug"], oidc: ["appOidc", "oauthClient"], saml: ["appSaml"], wsfed: ["appWsfed"], swa: ["swaOrigin"],
  };
  return { id: match[2]!, lookup: sources[match[1]!]! };
}

function reference(event: ResourceEvent): Reference | null {
  const { event_type: type, target_user_id: target, request_path: path } = event;
  const context = parseContext(event.event_context);
  const recorded = typeof context.targetName === "string" && context.targetName ? context.targetName : null;
  const details = typeof context.details === "object" && context.details !== null ? context.details as Record<string, unknown> : null;
  const appName = [details?.appName, context.appName].find((name): name is string => typeof name === "string" && !!name.trim());
  const make = (kind: AuditResourceKind, id: string | null, ...lookup: Source[]): Reference | null => {
    const name = (kind === "app" ? appName : null) ?? recorded;
    return id || name ? { kind, id: id || null, lookup, name } : null;
  };

  if (/^directory\.group\.(create|delete)$/.test(type)) return make("group", target ?? segment(path, "directory-groups"), "group");
  if (/^scim\.inbound\.group\./.test(type)) return make("group", target ?? segment(path, "Groups"), "group");
  if (/^directory\.member\./.test(type)) return make("group", segment(path, "directory-groups"), "group");
  if (/^attributes\./.test(type)) {
    const object = segment(path, "attributes");
    const id = object ? segment(path, object) : null;
    if (object === "group") return make("group", id, "group");
    return object === "account" ? make("organization", id, "organization") : null;
  }
  if (/^location\.group_rule\./.test(type)) return make("group", segment(path, "groups"), "group");

  if (/^account\.(member|invitation)\./.test(type)) {
    // The target here is a person or the organization; only the path says which organization.
    return make("organization", segment(path, "accounts") ?? (type.startsWith("account.invitation.") ? target : null), "organization");
  }
  if (/^account\./.test(type)) return make("organization", target ?? segment(path, "accounts"), "organization");

  if (type === "app.access_granted") {
    const subject = [details?.subject, context.subject].find((value): value is string => typeof value === "string" && !!value);
    const found = subject ? subjectReference(subject) : null;
    return found ? make("app", found.id, ...found.lookup) : make("app", segment(path, "applications"), "appSlug");
  }
  if (/^app\./.test(type)) return make("app", segment(path, "applications") ?? target, "appSlug");
  if (/^oauth\.client\./.test(type)) return make("app", target ?? segment(path, "oidc-clients"), "appOidc", "oauthClient");
  if (/^saml\.(service_provider\.|assertion\.)/.test(type)) return make("app", target ?? segment(path, "saml-service-providers"), "samlProvider");
  if (/^wsfed\.(relying_party\.|token\.)/.test(type)) return make("app", target ?? segment(path, "wsfed-relying-parties"), "wsfedParty");
  if (/^swa\.(application|vault|grant)\./.test(type)) return make("app", target ?? segment(path, "swa-applications"), "swaApp");
  if (/^gateway\.app\./.test(type)) {
    return make("app", typeof context.slug === "string" ? context.slug : segment(path, "access-gateway-apps"), "gatewayApp");
  }
  if (type === "location.app_rule.update" || type === "location.app_rule.delete") {
    const subject = segment(path, "apps");
    const found = subject ? subjectReference(subject) : null;
    return found ? make("app", found.id, ...found.lookup) : null;
  }
  if (/^(access\.policy|claim\.policy|security\.posture\.policy|access\.request_binding|access_request)\./.test(type)) {
    const subject = [target, segment(path, "app-access-policies"), segment(path, "claim-release-policies"), segment(path, "device-posture-policies")]
      .find((value) => value && subjectReference(value));
    const found = subject ? subjectReference(subject) : null;
    return found ? make("app", found.id, ...found.lookup) : null;
  }

  if (/^location\.place\./.test(type)) return make("place", segment(path, "places"), "place");

  // A policy's create and update events hold its name as the target; its delete holds the id.
  if (type === "policy.create" || type === "policy.update") {
    const name = recorded ?? target;
    return name ? { kind: "policy", id: null, lookup: [], name } : null;
  }
  if (type === "policy.delete") return make("policy", target ?? segment(path, "policies"), "policy");
  if (type === "policy.bind" && !recorded) {
    const found = target ? subjectReference(target) : null;
    return found ? make("app", found.id, ...found.lookup) : null;
  }
  if (type === "policy.bind") return make("policy", null);
  if (type === "policy.unbind" || type === "policy.bind.update") {
    return make("policy", target ?? segment(path, "policy-bindings"), "policyBinding");
  }
  return null;
}

/** The list each kind of name is read from, for saying who may already see it. */
const LISTED_AT: Record<AuditResourceKind, string> = {
  group: "directory-groups", app: "applications", organization: "accounts", place: "location", policy: "policies",
};

/**
 * Whether someone with these roles may be told the name of a thing of this
 * kind: whoever reads the audit log reads every name in it, anyone else only
 * the kinds they can already list.
 */
export function maySeeResource(roles: readonly string[], kind: AuditResourceKind): boolean {
  return canAccessAdminSurface(roles, "GET", "/api/admin/audit-events")
    || canAccessAdminSurface(roles, "GET", `/api/admin/${LISTED_AT[kind]}`);
}

/** What each of these events was about, by event id; events about nothing of these kinds are absent. */
export async function resolveAuditResources(env: Env, events: readonly ResourceEvent[]): Promise<Map<string, AuditResource>> {
  const references = events.flatMap((event) => {
    const found = reference(event);
    return found ? [{ eventId: event.id, ...found }] : [];
  });
  const wanted = new Map<Source, Set<string>>();
  for (const entry of references) {
    if (entry.name !== null || entry.id === null) continue;
    for (const source of entry.lookup) {
      const ids = wanted.get(source) ?? new Set<string>();
      ids.add(entry.id);
      wanted.set(source, ids);
    }
  }
  const names = new Map<Source, Map<string, string>>(await Promise.all([...wanted].map(async ([source, ids]) => {
    // A table an installation never created has nothing to name.
    const rows = await env.DB.prepare(SOURCES[source]).bind(JSON.stringify([...ids]))
      .all<{ key: string; name: string | null }>().then((result) => result.results).catch(() => []);
    return [source, new Map(rows.flatMap((row) => (row.name ? [[row.key, row.name] as const] : [])))] as const;
  })));
  return new Map(references.map((entry) => [entry.eventId, {
    kind: entry.kind,
    id: entry.id,
    name: entry.name ?? entry.lookup.map((source) => (entry.id === null ? undefined : names.get(source)?.get(entry.id))).find(Boolean) ?? null,
  }]));
}
