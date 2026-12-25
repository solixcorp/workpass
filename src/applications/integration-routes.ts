/**
 * What sits behind an application and who may open it: the protocol provider
 * (OIDC client, SAML service provider, WS-Federation relying party, SWA
 * origin) and the group assignment. Kept next to the application registry so
 * the console can show and change one app in one place.
 */

import { appAudience, notifyUsers } from "../users/notifications";
import { Hono } from "hono";
import type { Context } from "hono";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { auditStandaloneOperation } from "../audit/store";
import { getApplication, type ApplicationRow } from "./store";
import { loadOidcClient } from "./oidc-clients";
import { workpassClientId } from "../auth/workpass";
import { oidcIssuer } from "../auth/config";
import { loadAppAccessPolicy, upsertAppAccessPolicy, validMfaMaxAge } from "../access/policies";
import {
  getSamlServiceProvider,
  setSamlServiceProviderEnabled,
  validateSamlServiceProvider,
} from "../saml/service-providers";
import { importSamlServiceProviderTrustedKey } from "../saml/certificates";
import { loadSamlEncryptionSettings, validateSamlEncryptionSettings } from "../saml/routes";
import { MAPPING_SOURCES, readMappings, replaceMappingStatements, validateMappingBody } from "../saml/attribute-mapping";
import { setWsfedRelyingPartyEnabled, validateWsfedRelyingParty } from "../wsfed/relying-parties";
import { setSwaApplicationEnabled } from "../swa/applications";
import { withdrawOidcAccess } from "../db/oidc-offboarding";

export const integrationRoutes = new Hono<{ Bindings: Env }>();

integrationRoutes.use("/applications/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

/** The subject the protocol's own access gate reads, if the app has a provider. */
export function protocolSubject(app: Pick<ApplicationRow, "protocol" | "binding">): string | null {
  if (!app.binding || app.protocol === "bookmark") return null;
  return `${app.protocol}:${app.binding}`;
}

async function samlByEntity(env: Env, entityId: string) {
  const row = await env.DB.prepare("SELECT id FROM saml_service_providers WHERE entity_id = ?").bind(entityId).first<{ id: string }>();
  return row ? getSamlServiceProvider(env, row.id) : null;
}

/** Turn the provider behind an app on or off with the app. Returns an error message, or null. */
export async function syncProvider(env: Env, app: ApplicationRow, enabled: boolean): Promise<string | null> {
  if (!app.binding) return null;
  if (app.protocol === "oidc") {
    if (enabled === false && app.binding === (await workpassClientId(env))) return null;
    await env.DB.prepare('UPDATE "oauthClient" SET disabled = ?, updatedAt = ? WHERE clientId = ?')
      .bind(enabled ? 0 : 1, new Date().toISOString(), app.binding).run();
    return null;
  }
  if (app.protocol === "saml") {
    const provider = await samlByEntity(env, app.binding);
    if (!provider) return "SAML 서비스 제공자를 찾을 수 없습니다.";
    if (enabled && (provider.wantAuthnRequestsSigned !== false || provider.signingCertificate !== "")) {
      try {
        await importSamlServiceProviderTrustedKey(provider.signingCertificate);
      } catch {
        return "저장된 서명 인증서를 쓸 수 없습니다. RSA 인증서(PEM)를 다시 넣으세요.";
      }
    }
    await setSamlServiceProviderEnabled(env, provider.id, enabled);
    return null;
  }
  if (app.protocol === "wsfed") {
    const row = await env.DB.prepare("SELECT id FROM wsfed_relying_parties WHERE realm = ?").bind(app.binding).first<{ id: string }>();
    if (!row) return "WS-Fed 신뢰 당사자를 찾을 수 없습니다.";
    await setWsfedRelyingPartyEnabled(env, row.id, enabled);
    return null;
  }
  if (app.protocol === "swa") {
    const row = await env.DB.prepare("SELECT id FROM swa_applications WHERE origin = ?").bind(app.binding).first<{ id: string }>();
    if (!row) return "SWA 앱을 찾을 수 없습니다.";
    await setSwaApplicationEnabled(env, row.id, enabled);
  }
  return null;
}

/** Remove the provider an app owned. The default dashboard client is never touched. */
export async function removeProvider(env: Env, app: ApplicationRow): Promise<{ providerRemoved: boolean; providerKind: "oidc" | "saml" | "wsfed" | "swa" | null; providerShared: boolean }> {
  const providerKind = app.binding && app.protocol !== "bookmark" ? app.protocol : null;
  if (!app.binding || !providerKind) return { providerRemoved: false, providerKind: null, providerShared: false };
  const shared = await env.DB.prepare("SELECT slug FROM applications WHERE protocol = ? AND binding = ? AND slug != ? LIMIT 1")
    .bind(app.protocol, app.binding, app.slug).first();
  if (shared) return { providerRemoved: false, providerKind, providerShared: true };
  const statements: D1PreparedStatement[] = [];
  if (app.protocol === "oidc") {
    if (app.binding === (await workpassClientId(env))) return { providerRemoved: false, providerKind, providerShared: false };
    // Some installations may not have optional OAuth tables yet. Delete all
    // client-bound credentials and pending grants in the same transaction.
    for (const [table, column] of [
      ["oauthAccessToken", "clientId"], ["oauthRefreshToken", "clientId"],
      ["oauthConsent", "clientId"], ["oauthClientResource", "clientId"],
      ["oauth_device_grants", "client_id"], ["oauth_ciba_requests", "client_id"],
    ] as const) {
      const exists = await env.DB.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").bind(table).first();
      if (exists) statements.push(env.DB.prepare(`DELETE FROM "${table}" WHERE "${column}" = ?`).bind(app.binding));
    }
    statements.push(env.DB.prepare('DELETE FROM "oauthClient" WHERE clientId = ?').bind(app.binding));
  } else if (app.protocol === "saml") {
    statements.push(env.DB.prepare("DELETE FROM saml_service_providers WHERE entity_id = ?").bind(app.binding));
  } else if (app.protocol === "wsfed") {
    statements.push(env.DB.prepare("DELETE FROM wsfed_relying_parties WHERE realm = ?").bind(app.binding));
  } else if (app.protocol === "swa") {
    statements.push(env.DB.prepare("DELETE FROM swa_applications WHERE origin = ?").bind(app.binding));
  }
  const providerIndex = statements.length - 1;
  const subject = protocolSubject(app);
  if (subject) {
    statements.push(env.DB.prepare("DELETE FROM app_policy_groups WHERE subject = ?").bind(subject));
    statements.push(env.DB.prepare("DELETE FROM app_access_policies WHERE subject = ?").bind(subject));
  }
  const results = await env.DB.batch(statements);
  return { providerRemoved: results[providerIndex].meta.changes > 0, providerKind, providerShared: false };
}

integrationRoutes.get("/applications/:slug/integration", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const app = await getApplication(context.env, context.req.param("slug"));
  if (!app) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
  const origin = new URL(context.env.AUTH_BASE_URL).origin;
  const base = { protocol: app.protocol, binding: app.binding, issuer: origin };

  if (app.protocol === "oidc") {
    const issuer = oidcIssuer(context.env);
    return context.json({ ...base, issuer, discoveryUrl: `${issuer}/.well-known/openid-configuration`,
      oidc: app.binding ? await loadOidcClient(context.env, app.binding) : null });
  }
  if (app.protocol === "saml") {
    const provider = app.binding ? await samlByEntity(context.env, app.binding) : null;
    return context.json({
      ...base,
      saml: provider && {
        entityId: provider.entityId,
        acsUrl: provider.acsUrl,
        acsUrls: provider.acsUrls ?? [provider.acsUrl],
        sloUrl: provider.sloUrl ?? null,
        nameIdFormat: provider.nameIdFormat ?? "emailAddress",
        wantAuthnRequestsSigned: provider.wantAuthnRequestsSigned !== false,
        signingCertificate: provider.signingCertificate,
        ...await loadSamlEncryptionSettings(context.env, provider.id),
      },
      endpoints: {
        metadata: `${origin}/saml/metadata`, sso: `${origin}/saml/sso`,
        slo: `${origin}/saml/slo`, login: `${origin}/saml/login/${encodeURIComponent(app.slug)}`,
      },
    });
  }
  if (app.protocol === "wsfed" && app.binding) {
    const row = await context.env.DB.prepare("SELECT realm, reply_url AS replyUrl FROM wsfed_relying_parties WHERE realm = ?")
      .bind(app.binding).first<{ realm: string; replyUrl: string }>();
    return context.json({ ...base, wsfed: row, endpoints: { metadata: `${origin}/wsfed/metadata`, signin: `${origin}/wsfed/signin` } });
  }
  if (app.protocol === "swa" && app.binding) {
    const row = await context.env.DB.prepare("SELECT name, origin FROM swa_applications WHERE origin = ?")
      .bind(app.binding).first<{ name: string; origin: string }>();
    return context.json({ ...base, swa: row });
  }
  return context.json(base);
});

/** Change the provider settings that can change in place. Other changes mean a new registration. */
integrationRoutes.put("/applications/:slug/integration", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const app = await getApplication(context.env, context.req.param("slug"));
  if (!app || !app.binding) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
  const body = (await context.req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!body || typeof body !== "object") return context.json({ error: "요청 형식이 올바르지 않습니다." }, 400);

  if (app.protocol === "saml") {
    const provider = await samlByEntity(context.env, app.binding);
    if (!provider) return context.json({ error: "SAML 서비스 제공자를 찾을 수 없습니다." }, 404);
    if (Array.isArray(body) || (body.signingCertificate !== undefined && typeof body.signingCertificate !== "string")) {
      return context.json({ error: "요청 형식이 올바르지 않습니다." }, 400);
    }
    let next;
    try {
      next = validateSamlServiceProvider({
        ...provider,
        acsUrl: body.acsUrl === undefined ? provider.acsUrl : body.acsUrl,
        // Replacing the primary must not leave the retired endpoint authorized.
        acsUrls: body.acsUrls === undefined ? provider.acsUrls?.slice(1) : body.acsUrls,
        sloUrl: body.sloUrl === undefined ? provider.sloUrl : body.sloUrl,
        nameIdFormat: body.nameIdFormat === undefined ? provider.nameIdFormat : body.nameIdFormat,
        wantAuthnRequestsSigned: body.wantAuthnRequestsSigned === undefined ? provider.wantAuthnRequestsSigned : body.wantAuthnRequestsSigned,
        signingCertificate: body.signingCertificate?.trim() ?? provider.signingCertificate,
      });
      if (next.wantAuthnRequestsSigned !== false || next.signingCertificate !== "") {
        await importSamlServiceProviderTrustedKey(next.signingCertificate);
      }
    } catch {
      return context.json({ error: "ACS 및 SLO 주소, NameID 형식과 서명 인증서(PEM)를 확인하세요." }, 400);
    }
    const changeEncryption = body.encryptAssertions !== undefined || body.encryptionCertificate !== undefined;
    const currentEncryption = changeEncryption ? await loadSamlEncryptionSettings(context.env, provider.id) : null;
    let encryption: Awaited<ReturnType<typeof validateSamlEncryptionSettings>> | undefined;
    if (changeEncryption) {
      try {
        encryption = await validateSamlEncryptionSettings(
          body.encryptAssertions === undefined ? currentEncryption?.encryptAssertions ?? false : body.encryptAssertions,
          body.encryptionCertificate === undefined ? currentEncryption?.encryptionCertificate ?? "" : body.encryptionCertificate,
        );
      } catch {
        return context.json({ error: "Invalid SAML assertion encryption settings" }, 400);
      }
      if (!currentEncryption && (encryption.encryptAssertions || encryption.encryptionCertificate)) {
        return context.json({ error: "SAML assertion encryption is unavailable" }, 409);
      }
    }
    return auditStandaloneOperation(context.env, "saml.service_provider.update", context.req.path, async () => {
      const values = [next.acsUrl, JSON.stringify(next.acsUrls), next.sloUrl, next.nameIdFormat,
        Number(next.wantAuthnRequestsSigned), next.signingCertificate];
      const update = `UPDATE saml_service_providers SET acs_url = ?, acs_urls = ?, slo_url = ?,
        name_id_format = ?, want_authn_requests_signed = ?, signing_certificate = ?`;
      let response: Response;
      if (encryption && currentEncryption) {
        const result = await context.env.DB.prepare(`${update}, encrypt_assertions = ?, encryption_certificate = ?
          WHERE id = ? AND encrypt_assertions = ? AND encryption_certificate = ?`)
          .bind(...values, Number(encryption.encryptAssertions), encryption.encryptionCertificate, provider.id,
            Number(currentEncryption.encryptAssertions), currentEncryption.encryptionCertificate).run();
        response = result.meta.changes > 0
          ? Response.json({ updated: true, ...encryption })
          : Response.json({ error: "SAML assertion encryption settings changed concurrently" }, { status: 409 });
      } else {
        await context.env.DB.prepare(`${update} WHERE id = ?`).bind(...values, provider.id).run();
        response = Response.json({ updated: true });
      }
      return { response, actorUserId: admin.userId, targetUserId: provider.id };
    });
  }
  if (app.protocol === "wsfed") {
    const row = await context.env.DB.prepare("SELECT id, realm FROM wsfed_relying_parties WHERE realm = ?")
      .bind(app.binding).first<{ id: string; realm: string }>();
    if (!row) return context.json({ error: "WS-Fed 신뢰 당사자를 찾을 수 없습니다." }, 404);
    const replyUrl = typeof body.replyUrl === "string" ? body.replyUrl.trim() : "";
    try {
      validateWsfedRelyingParty({ id: row.id, realm: row.realm, replyUrl, enabled: false });
    } catch {
      return context.json({ error: "회신 주소는 https 주소여야 합니다." }, 400);
    }
    return auditStandaloneOperation(context.env, "wsfed.relying_party.update", context.req.path, async () => {
      await context.env.DB.prepare("UPDATE wsfed_relying_parties SET reply_url = ? WHERE id = ?").bind(replyUrl, row.id).run();
      return { response: Response.json({ updated: true }), actorUserId: admin.userId, targetUserId: row.id };
    });
  }
  return context.json({ error: "이 방식은 여기서 바꿀 수 있는 설정이 없습니다." }, 409);
});

/** The SAML registration behind a SAML app, or the error the attribute routes answer with. */
async function samlRegistrationOf(context: Context<{ Bindings: Env }>, slug: string) {
  const app = await getApplication(context.env, slug);
  if (!app) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
  if (app.protocol !== "saml") return context.json({ error: "SAML 앱이 아닙니다." }, 409);
  const provider = app.binding ? await samlByEntity(context.env, app.binding) : null;
  if (!provider) return context.json({ error: "SAML 서비스 제공자를 찾을 수 없습니다." }, 404);
  return { app, provider };
}

/** The mapping belongs to the registration, so every app bound to the same entity id shares it. */
async function samlAttributesBody(env: Env, app: ApplicationRow, providerId: string) {
  const shared = await env.DB.prepare(
    "SELECT slug, name FROM applications WHERE protocol = 'saml' AND binding = ? AND slug != ? ORDER BY name ASC, slug ASC",
  ).bind(app.binding, app.slug).all<{ slug: string; name: string }>();
  return {
    sources: [...MAPPING_SOURCES],
    mappings: await readMappings(env, providerId),
    sharedWith: shared.results,
  };
}

/** Which user fields the app's SAML registration releases, and under which attribute Names. */
integrationRoutes.get("/applications/:slug/saml-attributes", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const found = await samlRegistrationOf(context, context.req.param("slug"));
  if (found instanceof Response) return found;
  return context.json(await samlAttributesBody(context.env, found.app, found.provider.id));
});

integrationRoutes.put("/applications/:slug/saml-attributes", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const found = await samlRegistrationOf(context, context.req.param("slug"));
  if (found instanceof Response) return found;
  const checked = validateMappingBody(context.env, await context.req.json().catch(() => null));
  if ("reason" in checked) return context.json(checked, 400);
  const { app, provider } = found;
  return auditStandaloneOperation(context.env, "saml.service_provider.attribute_mapping.update", context.req.path, async () => {
    await context.env.DB.batch(replaceMappingStatements(context.env, provider.id, checked.mappings, admin.userId));
    return {
      response: Response.json(await samlAttributesBody(context.env, app, provider.id)),
      actorUserId: admin.userId,
      targetUserId: provider.id,
      eventContext: { slug: app.slug, mappings: checked.mappings },
    };
  });
});

/** Who gets the app: everyone who signs in, or members of chosen groups. */
integrationRoutes.get("/applications/:slug/assignment", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const app = await getApplication(context.env, context.req.param("slug"));
  if (!app) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
  const policy = await loadAppAccessPolicy(context.env, `app:${app.slug}`).catch(() => null);
  const binding = protocolSubject(app);
  const mfaPolicy = binding ? await loadAppAccessPolicy(context.env, binding) : policy;
  const groupIds = policy?.groups ?? [];
  const groups = groupIds.length
    ? (await context.env.DB.prepare(
        `SELECT id, name FROM directory_groups WHERE id IN (${groupIds.map(() => "?").join(",")}) ORDER BY name ASC`,
      ).bind(...groupIds).all<{ id: string; name: string }>()).results
    : [];
  return context.json({ mode: groupIds.length ? "groups" : "everyone", groups,
    requireMfa: mfaPolicy?.requireMfa ?? false, mfaMethods: mfaPolicy?.mfaMethods ?? [], mfaMaxAgeSeconds: mfaPolicy?.mfaMaxAgeSeconds ?? null });
});

integrationRoutes.put("/applications/:slug/assignment", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const app = await getApplication(context.env, context.req.param("slug"));
  if (!app) return context.json({ error: "앱을 찾을 수 없습니다." }, 404);
  const body = (await context.req.json().catch(() => null)) as { mode?: unknown; groups?: unknown; mfaMaxAgeSeconds?: unknown } | null;
  const mode = body?.mode === "groups" ? "groups" : body?.mode === "everyone" ? "everyone" : null;
  if (!mode) return context.json({ error: "mode는 everyone 또는 groups여야 합니다." }, 400);
  const maxAge = body?.mfaMaxAgeSeconds;
  if (maxAge !== undefined && !validMfaMaxAge(maxAge)) {
    return context.json({ error: "MFA maximum age must be null, 0, or 60 to 86400 seconds" }, 400);
  }
  const groups = mode === "groups" && Array.isArray(body?.groups)
    ? [...new Set((body!.groups as unknown[]).filter((g): g is string => typeof g === "string" && g.length <= 128))]
    : [];
  if (mode === "groups" && groups.length === 0) {
    return context.json({ error: "그룹을 하나 이상 고르세요. 아무도 열지 못하게 하려면 앱을 끄세요." }, 400);
  }
  if (groups.length) {
    const found = await context.env.DB.prepare(`SELECT id FROM directory_groups WHERE id IN (${groups.map(() => "?").join(",")})`)
      .bind(...groups).all<{ id: string }>();
    if (found.results.length !== groups.length) return context.json({ error: "없는 그룹이 있습니다." }, 400);
  }
  const before = new Set(await appAudience(context.env, app.slug));
  return auditStandaloneOperation(context.env, "app.assignment.update", context.req.path, async () => {
    // A protocol subject may be shared by multiple dashboard apps. Revoke by
    // the actual provider binding, conservatively including still-entitled users,
    // and forget stored consent so nobody gets a new code without asking.
    // Do this before the policy rewrite so an error cannot leave old grants.
    if (app.protocol === "oidc" && app.binding) await withdrawOidcAccess(context.env, app.binding);
    // The dashboard card and the protocol's own gate read different subjects;
    // both follow the same groups so an assignment cannot be bypassed by a direct link.
    const binding = protocolSubject(app);
    const dashboard = `app:${app.slug}`;
    for (const subject of [dashboard, binding]) {
      if (!subject) continue;
      const existing = await loadAppAccessPolicy(context.env, subject);
      await upsertAppAccessPolicy(context.env, {
        subject,
        allowedMethods: existing?.allowedMethods ?? "password,passkey",
        sessionTtlSeconds: existing?.sessionTtlSeconds ?? null,
        bypassWindowSeconds: existing?.bypassWindowSeconds ?? 28800,
        enforcementMode: existing?.enforcementMode ?? "enforce",
        requireMfa: existing?.requireMfa ?? false,
        mfaMaxAgeSeconds: maxAge,
        mfaMethods: existing?.mfaMethods ?? [],
        groups,
        requiredAccount: existing?.requiredAccount ?? null,
      }, admin.userId);
    }
    if (app.enabled) {
      const gained = (await appAudience(context.env, app.slug)).filter((id) => !before.has(id));
      await notifyUsers(context.env, gained, { kind: "app_assigned", title: "새 앱이 할당되었습니다", body: `${app.name}을(를) 이제 열 수 있습니다.`, link: "/" });
    }
    const mfaMaxAgeSeconds = (await loadAppAccessPolicy(context.env, binding ?? dashboard))?.mfaMaxAgeSeconds ?? null;
    return { response: Response.json({ mode, groups, mfaMaxAgeSeconds }), actorUserId: admin.userId, targetUserId: app.slug };
  });
});
