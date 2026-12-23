import { iconsBucket, sniffImageType } from "../applications/icons";
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";

export const ORGANIZATION_LOGO_PATH = "/api/config/organization/logo";
const ADMIN_LOGO_PATH = "/api/admin/organization/logo";
// Internal metadata. The generic settings registry has no definition for it.
const LOGO_SETTING = "organization.logo";
const LOGO_TYPES = new Set(["image/png", "image/jpeg", "image/webp", "image/svg+xml"]);

interface Logo {
  id: string;
  version: string;
  contentType: string;
}

function logoRow(env: Env): D1PreparedStatement {
  return env.DB.prepare("SELECT value FROM app_settings WHERE key = ?").bind(LOGO_SETTING);
}

function parseLogo(value: string | undefined): Logo | null {
  if (!value) return null;
  try {
    const logo: Partial<Logo> | null = JSON.parse(value);
    return logo && typeof logo.id === "string" && /^[0-9a-f-]{36}$/.test(logo.id) &&
      typeof logo.version === "string" && /^[0-9a-f]{24}$/.test(logo.version) &&
      typeof logo.contentType === "string" && LOGO_TYPES.has(logo.contentType)
      ? { id: logo.id, version: logo.version, contentType: logo.contentType }
      : null;
  } catch {
    return null;
  }
}

async function loadLogo(env: Env): Promise<Logo | null> {
  const row = await logoRow(env).first<{ value: string }>();
  return parseLogo(row?.value);
}

function objectKey(logo: Logo): string {
  return `organization/logo/${logo.id}`;
}

function logoPath(logo: Logo): string {
  return `${ORGANIZATION_LOGO_PATH}?v=${logo.version}`;
}

export function organizationLogoType(bytes: Uint8Array): string | null {
  const sniffed = sniffImageType(bytes);
  return sniffed && LOGO_TYPES.has(sniffed.contentType) ? sniffed.contentType : null;
}

export async function organizationLogo(env: Env): Promise<string | null> {
  const bucket = iconsBucket(env);
  if (!bucket) return null;
  try {
    const logo = await loadLogo(env);
    if (!logo) return null;
    return await bucket.head(objectKey(logo)) ? logoPath(logo) : null;
  } catch {
    return null;
  }
}

export async function organizationLogoImage(env: Env, version?: string): Promise<{ body: ReadableStream; contentType: string } | null> {
  const bucket = iconsBucket(env);
  if (!bucket) return null;
  const logo = await loadLogo(env).catch(() => null);
  if (!logo || (version !== undefined && version !== logo.version)) return null;
  const object = await bucket.get(objectKey(logo));
  return object ? { body: object.body, contentType: logo.contentType } : null;
}

export async function updateOrganizationLogo(
  env: Env,
  bucket: R2Bucket,
  actorUserId: string,
  upload: { bytes: Uint8Array<ArrayBuffer>; contentType: string } | null,
): Promise<string | null> {
  const event = {
    id: crypto.randomUUID(),
    actor_user_id: actorUserId,
    target_user_id: LOGO_SETTING,
    event_type: upload ? "admin.organization.logo.updated" : "admin.organization.logo.deleted",
    request_path: ADMIN_LOGO_PATH,
  };
  let logo: Logo | null = null;
  let previous: Logo | null;
  try {
    if (upload) {
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", upload.bytes));
      const version = Array.from(digest.subarray(0, 12), (byte) => byte.toString(16).padStart(2, "0")).join("");
      logo = { id: crypto.randomUUID(), version, contentType: upload.contentType };
      const object = await bucket.put(objectKey(logo), upload.bytes, { httpMetadata: { contentType: logo.contentType } });
      if (!object) throw new Error("Organization logo object was not stored");
    }

    const change = logo
      ? env.DB.prepare(
        `INSERT INTO app_settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
      ).bind(LOGO_SETTING, JSON.stringify(logo), actorUserId, new Date().toISOString())
      : env.DB.prepare("DELETE FROM app_settings WHERE key = ?").bind(LOGO_SETTING);
    // The batch captures the exact object displaced by this write, even when
    // administrators replace or remove the logo concurrently.
    const [old] = await insertAuditEvent<{ value: string }>(env, { ...event, outcome: "success" }, [logoRow(env), change]);
    previous = parseLogo(old.results[0]?.value);
  } catch (error) {
    // If a D1 response was lost after commit, the new object may be live.
    await insertAuditEvent(env, { ...event, outcome: "failure" }).catch(() => {});
    throw error;
  }

  if (previous) {
    await bucket.delete(objectKey(previous)).catch(() => console.warn("Could not remove the previous organization logo object"));
  }
  return logo && logoPath(logo);
}
