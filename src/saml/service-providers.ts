import type { Env } from "../env";

export const NAME_ID_FORMATS = {
  emailAddress: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  persistent: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  transient: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
  unspecified: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
} as const;
export type SamlNameIdFormat = keyof typeof NAME_ID_FORMATS;

/** Registration data. Enablement is a deliberate administrator action, never automatic. */
export interface SamlServiceProvider {
  id: string;
  entityId: string;
  acsUrl: string;
  acsUrls?: string[];
  sloUrl?: string | null;
  nameIdFormat?: SamlNameIdFormat;
  signingCertificate: string;
  enabled: boolean;
  /** Default true (signed AuthnRequest required). Admin may set false for unsigned external SPs. */
  wantAuthnRequestsSigned?: boolean;
}

export function samlEndpoint(value: unknown): string {
  if (typeof value !== "string") throw new Error("Invalid SAML endpoint");
  const text = value.trim();
  if (text.length > 2048 || !/^https:\/\/[^/?#@]+(?:[/?]|$)/i.test(text) || /[\u0000-\u0020\u007f#\\]/.test(text)) {
    throw new Error("Invalid SAML endpoint");
  }
  const url = new URL(text);
  if (url.username || url.password || url.href.length > 2048) throw new Error("Invalid SAML endpoint");
  return url.href;
}

interface SamlSettingsInput {
  acsUrl: unknown; acsUrls?: unknown; sloUrl?: unknown; nameIdFormat?: unknown; wantAuthnRequestsSigned?: unknown;
}

/** Normalize both admin input and legacy rows whose secondary ACS list is empty. */
export function samlProviderSettings(input: SamlSettingsInput) {
  const { acsUrls = [], nameIdFormat = "emailAddress", wantAuthnRequestsSigned = true } = input;
  if (!Array.isArray(acsUrls) || typeof nameIdFormat !== "string" || !Object.hasOwn(NAME_ID_FORMATS, nameIdFormat) ||
      typeof wantAuthnRequestsSigned !== "boolean") throw new Error("Invalid SAML settings");
  const acsUrl = samlEndpoint(input.acsUrl);
  const urls = new Set([acsUrl]);
  for (const value of acsUrls) {
    urls.add(samlEndpoint(value));
    if (urls.size > 10) throw new Error("Too many assertion consumer URLs");
  }
  return {
    acsUrl, acsUrls: [...urls], sloUrl: input.sloUrl == null ? null : samlEndpoint(input.sloUrl),
    nameIdFormat: nameIdFormat as SamlNameIdFormat, wantAuthnRequestsSigned,
  };
}

export function validateSamlServiceProvider(input: SamlSettingsInput & Pick<SamlServiceProvider, "id" | "entityId" | "enabled" | "signingCertificate">) {
  if (
    !input.id || input.id.length > 128 || !input.entityId ||
    input.entityId.length > 2048 || /[\u0000-\u001f\u007f"']/.test(input.entityId)
  ) {
    throw new Error("Invalid SAML service provider identifier");
  }
  const wantSigned = input.wantAuthnRequestsSigned !== false;
  if (wantSigned || input.signingCertificate !== "") {
    if (
      input.signingCertificate.length > 16_384 ||
      !/^-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*$/.test(input.signingCertificate)
    ) {
      throw new Error("SAML signing certificate must be PEM encoded");
    }
  }
  return { ...input, ...samlProviderSettings(input) };
}

interface SamlServiceProviderRow {
  id: string;
  entity_id: string;
  acs_url: string;
  acs_urls: string;
  slo_url: string | null;
  name_id_format: SamlNameIdFormat;
  signing_certificate: string;
  enabled: number;
  want_authn_requests_signed?: number;
}

function mapProviderRow(row: SamlServiceProviderRow): SamlServiceProvider {
  return {
    id: row.id,
    entityId: row.entity_id,
    ...samlProviderSettings({
      acsUrl: row.acs_url, acsUrls: JSON.parse(row.acs_urls ?? "[]"),
      sloUrl: row.slo_url, nameIdFormat: row.name_id_format,
      wantAuthnRequestsSigned: row.want_authn_requests_signed !== 0,
    }),
    signingCertificate: row.signing_certificate,
    enabled: row.enabled === 1,
  };
}

/** Read registration by immutable local ID; callers must independently enforce authorization. */
export async function getSamlServiceProvider(env: Env, id: string): Promise<SamlServiceProvider | null> {
  const row = await env.DB.prepare(
    `SELECT id, entity_id, acs_url, acs_urls, slo_url, name_id_format, signing_certificate, enabled, want_authn_requests_signed
     FROM saml_service_providers WHERE id = ?`,
  ).bind(id).first<SamlServiceProviderRow>();
  if (!row) return null;
  return mapProviderRow(row);
}

/** Look up an enabled registration by its SAML entity ID (untrusted input). */
export async function getEnabledSamlServiceProviderByEntityId(
  env: Env,
  entityId: string,
): Promise<SamlServiceProvider | null> {
  if (!entityId || entityId.length > 2048) return null;
  const row = await env.DB.prepare(
    `SELECT id, entity_id, acs_url, acs_urls, slo_url, name_id_format, signing_certificate, enabled, want_authn_requests_signed
     FROM saml_service_providers WHERE entity_id = ? AND enabled = 1`,
  ).bind(entityId).first<SamlServiceProviderRow>();
  if (!row) return null;
  return mapProviderRow(row);
}

/** Registrations are always created disabled until the protocol implementation is ready. */
/** A duplicate insert returns false; any other constraint failure throws. */
export async function createSamlServiceProvider(
  env: Env,
  input: Omit<SamlServiceProvider, "enabled" | "signingCertificate"> & { signingCertificate?: string },
): Promise<boolean> {
  const signingCertificate = input.signingCertificate ?? "";
  const provider = validateSamlServiceProvider({
    ...input,
    signingCertificate,
    enabled: false,
  });
  let changes: number;
  try {
    const result = await env.DB.prepare(
      `INSERT INTO saml_service_providers
       (id, entity_id, acs_url, acs_urls, slo_url, name_id_format, signing_certificate, enabled, want_authn_requests_signed)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`,
    ).bind(input.id, input.entityId, provider.acsUrl, JSON.stringify(provider.acsUrls), provider.sloUrl,
      provider.nameIdFormat, signingCertificate, provider.wantAuthnRequestsSigned ? 1 : 0).run();
    changes = result.meta.changes;
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (!message.includes("UNIQUE constraint failed")) throw error;
    changes = 0;
  }
  return changes === 1;
}

/** Set the enabled flag. Returns false when the registration does not exist. */
export async function setSamlServiceProviderEnabled(
  env: Env,
  id: string,
  enabled: boolean,
): Promise<boolean> {
  if (!id || id.length > 128) return false;
  const result = await env.DB.prepare(
    "UPDATE saml_service_providers SET enabled = ? WHERE id = ?",
  ).bind(enabled ? 1 : 0, id).run();
  return result.meta.changes === 1;
}
