import { assertOutboundHttpsUrl } from "../delivery/outbound";

/** Minimal outbound SCIM 2.0 transport. Credentials and target selection stay with the caller. */
export interface ScimTarget {
  baseUrl: string;
  bearerToken: string;
  /**
   * Development-only: permits an http://127.0.0.1 or http://localhost target so
   * the transport can be verified against a local mock before production.
   * Never honored for any other host, and production deployments leave this off.
   */
  allowLoopbackHttp?: boolean;
  /** Called when a server returned an HTTP response to the person payload. */
  observeUserFields?: (fields: Record<string, unknown>) => void;
}

export interface ScimUserInput {
  externalId: string;
  userName: string;
  displayName?: string;
  email?: string;
  active: boolean;
  /**
   * Custom object attributes carried as the
   * `urn:solixcorp:scim:1.0:CustomAttributes` extension. Callers gate the
   * release on the operator flag; an undefined extension is omitted.
   */
  customAttributes?: Record<string, unknown>;
}

export interface ScimUserReference {
  id: string;
  externalId?: string;
}

export interface ScimGroupInput {
  externalId: string;
  displayName: string;
  members: Array<{ value: string; display: string }>;
}

export type ScimResult<T> =
  | { ok: true; value: T }
  | { ok: false; kind: "invalid_configuration" | "remote_error" | "invalid_response" | "outcome_unknown"; status?: number };

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/** Custom object attributes extension shared with the inbound SCIM server. */
export const CUSTOM_ATTRIBUTES_URN = "urn:solixcorp:scim:1.0:CustomAttributes";

function isLoopbackHost(hostname: string): boolean {
  return hostname === "127.0.0.1" || hostname === "localhost";
}

export function validScimTargetUrl(value: string, allowLoopbackHttp = false): boolean {
  try {
    const url = new URL(value);
    if (url.username || url.password || url.search || url.hash) return false;
    if (allowLoopbackHttp && url.protocol === "http:" && isLoopbackHost(url.hostname)) return true;
    assertOutboundHttpsUrl(value, "SCIM target");
    return true;
  } catch { return false; }
}

function resourceUrl(target: ScimTarget, resource: "Users" | "Groups"): URL | null {
  try {
    const base = new URL(target.baseUrl);
    if (!validScimTargetUrl(target.baseUrl, target.allowLoopbackHttp) || !target.bearerToken.trim()) {
      return null;
    }
    base.pathname = `${base.pathname.replace(/\/+$/, "")}/${resource}`;
    return base;
  } catch {
    return null;
  }
}

function parseReference(value: unknown): ScimUserReference | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const resource = value as Record<string, unknown>;
  if (typeof resource.id !== "string" || !resource.id || resource.id.length > 512) return null;
  if (resource.externalId !== undefined && typeof resource.externalId !== "string") return null;
  return { id: resource.id, ...(typeof resource.externalId === "string" ? { externalId: resource.externalId } : {}) };
}

async function send(
  target: ScimTarget, url: URL, method: "POST" | "PATCH" | "PUT", body: unknown, timeoutMs = 10_000,
): Promise<ScimResult<Response>> {
  try {
    const response = await fetch(url, {
      method,
      redirect: "manual",
      headers: {
        Authorization: `Bearer ${target.bearerToken}`,
        Accept: "application/scim+json",
        "Content-Type": "application/scim+json",
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      // A server error may follow a committed mutation; do not blindly retry it.
      return {
        ok: false,
        kind: response.status >= 500 || response.status === 408 || response.status === 409
          ? "outcome_unknown"
          : "remote_error",
        status: response.status,
      };
    }
    return { ok: true, value: response };
  } catch {
    // A network failure can occur after the service has applied a mutation.
    return { ok: false, kind: "outcome_unknown" };
  }
}

function observeUserFields(target: ScimTarget, result: ScimResult<Response>, fields: Record<string, unknown>) {
  if (result.ok || result.status !== undefined) {
    try { target.observeUserFields?.(fields); } catch { /* A journal failure cannot change delivery. */ }
  }
}

/** Create requests are deliberately not retried: an uncertain response needs reconciliation. */
export async function createScimUser(target: ScimTarget, user: ScimUserInput): Promise<ScimResult<ScimUserReference>> {
  const url = resourceUrl(target, "Users");
  if (!url || !user.externalId || !user.userName) return { ok: false, kind: "invalid_configuration" };
  const custom = user.customAttributes && Object.keys(user.customAttributes).length ? user.customAttributes : undefined;
  const fields = {
    externalId: user.externalId,
    userName: user.userName,
    ...(user.displayName !== undefined ? { displayName: user.displayName } : {}),
    ...(user.email !== undefined ? { emails: [{ value: user.email, primary: true }] } : {}),
    active: user.active,
  };
  const response = await send(target, url, "POST", {
    schemas: [USER_SCHEMA, ...(custom ? [CUSTOM_ATTRIBUTES_URN] : [])], ...fields,
    ...(custom ? { [CUSTOM_ATTRIBUTES_URN]: custom } : {}),
  });
  observeUserFields(target, response, { ...fields, ...scimExtensionFields(custom) });
  if (!response.ok) return response;
  if (response.value.status !== 201) return { ok: false, kind: "invalid_response", status: response.value.status };
  try {
    const created = parseReference(await response.value.json());
    if (!created || (created.externalId !== undefined && created.externalId !== user.externalId)) {
      return { ok: false, kind: "invalid_response", status: response.value.status };
    }
    return { ok: true, value: created };
  } catch {
    return { ok: false, kind: "invalid_response", status: response.value.status };
  }
}

/** Replace supported user attributes or deactivate a previously mapped external user. */
export async function patchScimUser(
  target: ScimTarget,
  externalUserId: string,
  changes: { userName?: string; displayName?: string; email?: string; active?: boolean; customAttributes?: Record<string, unknown> },
): Promise<ScimResult<void>> {
  const url = resourceUrl(target, "Users");
  if (
    !url || !externalUserId || externalUserId.length > 512 ||
    externalUserId === "." || externalUserId === ".." || /[\/\\%\u0000-\u001f\u007f]/.test(externalUserId)
  ) {
    return { ok: false, kind: "invalid_configuration" };
  }
  url.pathname = `${url.pathname}/${encodeURIComponent(externalUserId)}`;
  const value = {
    ...(changes.userName !== undefined ? { userName: changes.userName } : {}),
    ...(changes.displayName !== undefined ? { displayName: changes.displayName } : {}),
    ...(changes.email !== undefined ? { emails: [{ value: changes.email, primary: true }] } : {}),
    ...(changes.active !== undefined ? { active: changes.active } : {}),
  };
  const operations: Array<Record<string, unknown>> = [{ op: "replace", value }];
  if (changes.customAttributes && Object.keys(changes.customAttributes).length > 0) {
    // The extension is replaced as its own path-scoped operation: core SCIM
    // attributes and custom attributes move independently.
    operations.push({
      op: "replace",
      path: CUSTOM_ATTRIBUTES_URN,
      value: changes.customAttributes,
    });
  }
  if (Object.keys(value).length === 0 && operations.length === 1) {
    return { ok: false, kind: "invalid_configuration" };
  }
  const response = await send(target, url, "PATCH", {
    schemas: [PATCH_SCHEMA],
    Operations: operations,
  });
  observeUserFields(target, response, { id: externalUserId, ...value, ...scimExtensionFields(changes.customAttributes) });
  if (!response.ok) return response;
  if (response.value.status !== 200 && response.value.status !== 204) {
    return { ok: false, kind: "invalid_response", status: response.value.status };
  }
  return { ok: true, value: undefined };
}

function scimExtensionFields(attributes: Record<string, unknown> | undefined): Record<string, unknown> {
  return Object.fromEntries(Object.entries(attributes ?? {}).map(([name, value]) => [`${CUSTOM_ATTRIBUTES_URN}:${name}`, value]));
}

/** Replace a mapped group, creating it if the downstream group is missing. */
export async function upsertScimGroup(
  target: ScimTarget, group: ScimGroupInput, externalGroupId: string | null,
): Promise<ScimResult<string>> {
  const url = resourceUrl(target, "Groups");
  if (!url || !group.externalId || !group.displayName.trim()) return { ok: false, kind: "invalid_configuration" };
  const body = { schemas: [GROUP_SCHEMA], ...group };
  if (externalGroupId !== null) {
    const resourcePath = scimGroupIdSegment(externalGroupId);
    if (resourcePath === null) return { ok: false, kind: "invalid_configuration" };
    const groupUrl = new URL(url);
    groupUrl.pathname = `${url.pathname}/${resourcePath}`;
    const response = await send(target, groupUrl, "PUT", body, 8_000);
    if (response.ok) {
      if (response.value.status !== 200 && response.value.status !== 204) {
        return { ok: false, kind: "invalid_response", status: response.value.status };
      }
      return { ok: true, value: externalGroupId };
    }
    if (response.status !== 404) return response;
  }

  const response = await send(target, url, "POST", body, 8_000);
  if (!response.ok) return response;
  if (response.value.status !== 201) return { ok: false, kind: "invalid_response", status: response.value.status };
  const created = parseReference(await response.value.json().catch(() => null));
  if (!created || scimGroupIdSegment(created.id) === null || (created.externalId !== undefined && created.externalId !== group.externalId)) {
    return { ok: false, kind: "invalid_response", status: response.value.status };
  }
  return { ok: true, value: created.id };
}

function scimGroupIdSegment(id: string): string | null {
  if (!id || id.length > 512 || id === "." || id === ".." || /[\u0000-\u001f\u007f]/.test(id)) return null;
  try { return encodeURIComponent(id); } catch { return null; }
}
