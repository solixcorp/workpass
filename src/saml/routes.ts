import { Hono } from "hono";
import type { Context } from "hono";
import type { Env } from "../env";
import { auditStandaloneOperation } from "../audit/store";
import {
  createSamlServiceProvider,
  getSamlServiceProvider,
  samlProviderSettings,
  setSamlServiceProviderEnabled,
  validateSamlServiceProvider,
} from "./service-providers";
import { importSamlServiceProviderTrustedKey } from "./certificates";
import { parseSpMetadata } from "./sp-metadata-parser";
import { requireAdministrator } from "../security/authorization";

export const samlAdminRoutes = new Hono<{ Bindings: Env }>();

export async function loadSamlEncryptionSettings(env: Env, id: string) {
  try {
    const row = await env.DB.prepare("SELECT encrypt_assertions, encryption_certificate FROM saml_service_providers WHERE id = ?")
      .bind(id).first<{ encrypt_assertions: number; encryption_certificate: string }>();
    return row && { encryptAssertions: row.encrypt_assertions === 1, encryptionCertificate: row.encryption_certificate };
  } catch (error) {
    if (error instanceof Error && /no such column: (encrypt_assertions|encryption_certificate)\b/i.test(error.message)) return null;
    throw error;
  }
}

export async function validateSamlEncryptionSettings(encryptAssertions: unknown, certificate: unknown) {
  if (typeof encryptAssertions !== "boolean" || typeof certificate !== "string" || certificate.length > 16_384) {
    throw new Error("Invalid SAML encryption settings");
  }
  const encryptionCertificate = certificate.trim();
  if (encryptAssertions && !encryptionCertificate) throw new Error("An encryption certificate is required");
  if (encryptionCertificate) await importSamlServiceProviderTrustedKey(encryptionCertificate);
  return { encryptAssertions, encryptionCertificate };
}

samlAdminRoutes.post("/saml/parse-metadata", async (context) => {
  context.header("Cache-Control", "no-store");
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  try {
    const body = await context.req.json<{ xml?: unknown }>();
    if (typeof body?.xml !== "string") throw new Error("Missing XML");
    return context.json(parseSpMetadata(body.xml));
  } catch {
    return context.json({ error: "유효한 SAML 서비스 제공자 메타데이터 XML이 아닙니다." }, 400);
  }
});

samlAdminRoutes.use("/saml-service-providers/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

samlAdminRoutes.use("/saml-service-providers", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

samlAdminRoutes.get("/saml-service-providers", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  const query = new URL(context.req.url).searchParams;
  const rawLimit = query.get("limit");
  if (rawLimit !== null && (!/^[0-9]+$/.test(rawLimit) || Number(rawLimit) < 1 || Number(rawLimit) > 100)) {
    return context.json({ error: "limit must be an integer between 1 and 100" }, 400);
  }
  const cursor = query.get("cursor");
  if (cursor !== null && (!cursor || cursor.length > 128)) return context.json({ error: "Invalid cursor" }, 400);
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  const result = await context.env.DB.prepare(
    `SELECT id, entity_id, acs_url, acs_urls, slo_url, name_id_format, enabled, want_authn_requests_signed FROM saml_service_providers
     WHERE (? IS NULL OR id > ?) ORDER BY id ASC LIMIT ?`,
  ).bind(cursor, cursor, limit + 1).all<{
    id: string;
    entity_id: string;
    acs_url: string;
    acs_urls: string;
    slo_url: string | null;
    name_id_format: string;
    enabled: number;
    want_authn_requests_signed: number;
  }>();
  const rows = result.results.slice(0, limit);
  return context.json({
    providers: rows.map((row) => ({
      id: row.id,
      entityId: row.entity_id,
      ...samlProviderSettings({
        acsUrl: row.acs_url, acsUrls: JSON.parse(row.acs_urls), sloUrl: row.slo_url,
        nameIdFormat: row.name_id_format, wantAuthnRequestsSigned: row.want_authn_requests_signed !== 0,
      }),
      enabled: row.enabled === 1,
    })),
    nextCursor: result.results.length > limit ? rows.at(-1)?.id ?? null : null,
  });
});

samlAdminRoutes.get("/saml-service-providers/:id", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  const provider = await getSamlServiceProvider(context.env, context.req.param("id"));
  if (!provider) return context.json({ error: "Service provider not found" }, 404);
  return context.json({ provider });
});

samlAdminRoutes.post("/saml-service-providers/:id/enable", async (context) => {
  return setProviderEnabled(context, true, "saml.service_provider.enable");
});

samlAdminRoutes.post("/saml-service-providers/:id/disable", async (context) => {
  return setProviderEnabled(context, false, "saml.service_provider.disable");
});

samlAdminRoutes.delete("/saml-service-providers/:id", async (context) => {
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid service provider" }, 400);
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  return auditStandaloneOperation(context.env, "saml.service_provider.delete", `/api/admin/saml-service-providers/${id}/delete`, async () => {
    // A disabled registration can be removed outright; an enabled one must be
    // disabled first so its retirement is a deliberate two-step action.
    const provider = await getSamlServiceProvider(context.env, id);
    if (!provider) return { response: Response.json({ error: "Service provider not found" }, { status: 404 }), actorUserId: adminSession.userId };
    if (provider.enabled) {
      return { response: Response.json({ error: "Disable the service provider before deleting it" }, { status: 409 }), actorUserId: adminSession.userId, targetUserId: id };
    }
    const removed = await context.env.DB.prepare(
      "DELETE FROM saml_service_providers WHERE id = ? AND enabled = 0",
    ).bind(id).run();
    // On D1 the rows removed by ON DELETE CASCADE are added to meta.changes.
    return {
      response: removed.meta.changes >= 1
        ? Response.json({ deleted: true })
        : Response.json({ error: "Service provider not found or enabled" }, { status: 409 }),
      actorUserId: adminSession.userId,
      targetUserId: id,
      eventContext: { targetName: provider.entityId },
    };
  });
});

samlAdminRoutes.post("/saml-service-providers", async (context) => {
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  let body: unknown;
  try { body = await context.req.json(); } catch { return context.json({ error: "Invalid JSON" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return context.json({ error: "Invalid request" }, 400);
  const value = body as Record<string, unknown>;
  if (value.wantAuthnRequestsSigned !== undefined && typeof value.wantAuthnRequestsSigned !== "boolean") {
    return context.json({ error: "Invalid request" }, 400);
  }
  const wantAuthnRequestsSigned = value.wantAuthnRequestsSigned !== false;
  if (typeof value.entityId !== "string" || typeof value.acsUrl !== "string") {
    return context.json({ error: "entityId, acsUrl and signingCertificate are required" }, 400);
  }
  if (wantAuthnRequestsSigned && typeof value.signingCertificate !== "string") {
    return context.json({ error: "entityId, acsUrl and signingCertificate are required" }, 400);
  }
  if (!wantAuthnRequestsSigned && value.signingCertificate !== undefined && typeof value.signingCertificate !== "string") {
    return context.json({ error: "Invalid request" }, 400);
  }
  const signingCertificate = typeof value.signingCertificate === "string"
    ? (wantAuthnRequestsSigned ? value.signingCertificate : value.signingCertificate.trim())
    : "";
  let provider;
  try {
    provider = validateSamlServiceProvider({
      id: crypto.randomUUID(), enabled: false, entityId: value.entityId,
      acsUrl: value.acsUrl, acsUrls: value.acsUrls, sloUrl: value.sloUrl, nameIdFormat: value.nameIdFormat,
      signingCertificate, wantAuthnRequestsSigned,
    });
  } catch {
    return context.json({ error: "Invalid service provider" }, 400);
  }
  // When a certificate is required with verifyCertificate, or whenever an
  // optional certificate is supplied on an unsigned SP with verifyCertificate,
  // prove it imports into a usable trusted RSA public key now.
  if (provider.signingCertificate !== "" && (value.verifyCertificate === true || !wantAuthnRequestsSigned)) {
    try {
      await importSamlServiceProviderTrustedKey(provider.signingCertificate);
    } catch {
      return context.json({ error: "서명 인증서를 쓸 수 없습니다. RSA 인증서(PEM)가 맞는지 확인하세요." }, 400);
    }
  }
  let encryption: Awaited<ReturnType<typeof validateSamlEncryptionSettings>> | undefined;
  if (value.encryptAssertions !== undefined || value.encryptionCertificate !== undefined) {
    try {
      encryption = await validateSamlEncryptionSettings(
        value.encryptAssertions === undefined ? false : value.encryptAssertions,
        value.encryptionCertificate === undefined ? "" : value.encryptionCertificate,
      );
    } catch {
      return context.json({ error: "Invalid SAML assertion encryption settings" }, 400);
    }
    const columns = await context.env.DB.prepare("PRAGMA table_info(saml_service_providers)").all<{ name: string }>();
    if (!["encrypt_assertions", "encryption_certificate"].every((name) => columns.results.some((column) => column.name === name))) {
      if (encryption.encryptAssertions || encryption.encryptionCertificate) {
        return context.json({ error: "SAML assertion encryption is unavailable" }, 409);
      }
      encryption = undefined;
    }
  }
  return auditStandaloneOperation(context.env, "saml.service_provider.create", "/api/admin/saml-service-providers", async () => {
    const inserted = encryption
      ? (await context.env.DB.prepare(`INSERT INTO saml_service_providers
          (id, entity_id, acs_url, acs_urls, slo_url, name_id_format, signing_certificate, enabled,
           want_authn_requests_signed, encrypt_assertions, encryption_certificate)
          VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?) ON CONFLICT DO NOTHING`)
        .bind(provider.id, provider.entityId, provider.acsUrl, JSON.stringify(provider.acsUrls), provider.sloUrl,
          provider.nameIdFormat, provider.signingCertificate, Number(provider.wantAuthnRequestsSigned),
          Number(encryption.encryptAssertions), encryption.encryptionCertificate).run()).meta.changes === 1
      : await createSamlServiceProvider(context.env, provider);
    return {
      response: inserted
        ? Response.json({ provider: { ...provider, ...encryption } }, { status: 201 })
        : Response.json({ error: "Service provider already exists" }, { status: 409 }),
      actorUserId: adminSession.userId,
    };
  });
});

/**
 * Enablement flips the flag only after any stored/required certificate imports
 * into a usable verify key; disabling is always allowed. Bound SAML
 * applications are kept in sync in the same operation.
 */
async function setProviderEnabled(
  context: Context<{ Bindings: Env }>,
  enabled: boolean,
  eventType: string,
): Promise<Response> {
  const id = context.req.param("id");
  if (!id || id.length > 128) return context.json({ error: "Invalid service provider" }, 400);
  const adminSession = await requireAdministrator(context);
  if (adminSession instanceof Response) return adminSession;
  const provider = await getSamlServiceProvider(context.env, id);
  if (!provider) return context.json({ error: "Service provider not found" }, 404);
  if (enabled && (provider.wantAuthnRequestsSigned !== false || provider.signingCertificate !== "")) {
    try {
      await importSamlServiceProviderTrustedKey(provider.signingCertificate);
    } catch {
      return context.json(
        { error: "The stored signing certificate is not a usable RSA certificate" },
        400,
      );
    }
  }
  return auditStandaloneOperation(context.env, eventType, `/api/admin/saml-service-providers/${id}/${enabled ? "enable" : "disable"}`, async () => {
    const changed = await setSamlServiceProviderEnabled(context.env, id, enabled);
    if (changed) {
      await context.env.DB.prepare(
        "UPDATE applications SET enabled = ?, updated_at = ? WHERE protocol = 'saml' AND binding = ?",
      ).bind(enabled ? 1 : 0, new Date().toISOString(), provider.entityId).run();
    }
    return {
      response: changed
        ? Response.json({
            provider: {
              id: provider.id,
              entityId: provider.entityId,
              enabled,
              wantAuthnRequestsSigned: provider.wantAuthnRequestsSigned !== false,
            },
          })
        : Response.json({ error: "Service provider not found" }, { status: 404 }),
      actorUserId: adminSession.userId,
      targetUserId: id,
    };
  });
}
