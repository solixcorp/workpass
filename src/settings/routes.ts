/**
 * Administrator routes for runtime settings. The response carries the whole
 * screen definition (groups, labels, ranges, options) so the admin console
 * renders from it and holds no setting knowledge of its own.
 */

import { Hono } from "hono";
import { iconImageResponse, iconsBucket, readIconBytes } from "../applications/icons";
import type { Env } from "../env";
import { requireAdministrator } from "../security/authorization";
import { auditStandaloneOperation } from "../audit/store";
import { SETTING_GROUPS, normalizeSettingValue, settingDefinition } from "./registry";
import { clearSetting, resolveSettings, saveSetting } from "./store";
import { ORGANIZATION_LOGO_PATH, organizationLogoImage, organizationLogoType, updateOrganizationLogo } from "./organization-logo";

export const settingsRoutes = new Hono<{ Bindings: Env }>();
export const organizationLogoRoutes = new Hono<{ Bindings: Env }>();

organizationLogoRoutes.get(ORGANIZATION_LOGO_PATH, async (context) => {
  context.header("Cache-Control", "no-store");
  const image = await organizationLogoImage(context.env, context.req.query("v"));
  return image ? iconImageResponse(image.body, image.contentType, "no-store") : context.json({ error: "Not found" }, 404);
});

settingsRoutes.use("/settings*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

settingsRoutes.get("/settings", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const resolved = await resolveSettings(context.env);
  return context.json({
    groups: Object.entries(SETTING_GROUPS).map(([id, group]) => ({ id, ...group })),
    settings: resolved.map(({ definition, value, source, updatedBy, updatedAt }) => ({
      key: definition.key,
      group: definition.group,
      label: definition.label,
      description: definition.description,
      type: definition.type,
      options: definition.type === "enum" || definition.type === "number" ? definition.options : undefined,
      min: definition.type === "int" || definition.type === "number" ? definition.min : undefined,
      max: definition.type === "int" || definition.type === "number" ? definition.max : undefined,
      maxLength: definition.type === "text" ? definition.maxLength : undefined,
      step: definition.type === "number" ? definition.step : undefined,
      unit: definition.type === "int" ? definition.unit : undefined,
      default: definition.default,
      value,
      source,
      updatedBy,
      updatedAt,
    })),
  });
});

settingsRoutes.put("/settings/:key", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const key = context.req.param("key");
  const definition = settingDefinition(key);
  if (!definition) return context.json({ error: "알 수 없는 설정입니다." }, 404);

  let body: unknown;
  try {
    body = await context.req.json();
  } catch {
    return context.json({ error: "요청을 읽을 수 없습니다." }, 400);
  }
  let value: string;
  try {
    value = normalizeSettingValue(definition, (body as { value?: unknown } | null)?.value);
  } catch (error) {
    return context.json({ error: error instanceof Error ? error.message : "잘못된 값입니다." }, 400);
  }

  return auditStandaloneOperation(context.env, "admin.setting.updated", `/api/admin/settings/${key}`, async () => {
    await saveSetting(context.env, key, value, actor.userId);
    return { response: context.json({ key, value }), actorUserId: actor.userId, targetUserId: key };
  });
});

settingsRoutes.delete("/settings/:key", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const key = context.req.param("key");
  if (!settingDefinition(key)) return context.json({ error: "알 수 없는 설정입니다." }, 404);
  return auditStandaloneOperation(context.env, "admin.setting.reset", `/api/admin/settings/${key}`, async () => {
    await clearSetting(context.env, key);
    return { response: context.json({ key, reset: true }), actorUserId: actor.userId, targetUserId: key };
  });
});

settingsRoutes.use("/organization/logo", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

settingsRoutes.put("/organization/logo", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const bucket = iconsBucket(context.env);
  if (!bucket) return context.json({ error: "조직 로고 저장소를 사용할 수 없습니다." }, 503);

  const form = await context.req.formData().catch(() => null);
  const file = form?.get("file");
  if (!(file instanceof File) || file.size === 0) {
    return context.json({ error: "로고 이미지 파일을 선택하세요." }, 400);
  }
  const bytes = await readIconBytes(file);
  if (!bytes) return context.json({ error: "로고 파일은 1 MiB 이하여야 합니다." }, 400);
  const contentType = organizationLogoType(bytes);
  if (!contentType) return context.json({ error: "PNG, JPEG, WebP 또는 SVG 이미지 파일을 선택하세요." }, 400);

  const logo = await updateOrganizationLogo(context.env, bucket, actor.userId, { bytes, contentType });
  return context.json({ logo });
});

settingsRoutes.delete("/organization/logo", async (context) => {
  const actor = await requireAdministrator(context);
  if (actor instanceof Response) return actor;
  const bucket = iconsBucket(context.env);
  if (!bucket) return context.json({ error: "조직 로고 저장소를 사용할 수 없습니다." }, 503);

  await updateOrganizationLogo(context.env, bucket, actor.userId, null);
  return context.json({ logo: null });
});
