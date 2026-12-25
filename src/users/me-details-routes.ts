/**
 * What is kept about the signed-in person beyond the basics, for the portal to show read-only: every filled
 * profile field and the person's own custom attributes. Group and account attributes are not part of it.
 */

import { Hono } from "hono";
import type { Env } from "../env";
import type { AttributeValue } from "../objects/attributes";
import { requireMe } from "./me-routes";
import { PROFILE_FIELDS } from "./profile";

export const meDetailsRoutes = new Hono<{ Bindings: Env }>();

/** Another person's identifier, for the systems that receive it. The person reads their manager's name in `manager`. */
const NOT_SHOWN = new Set(["managerId"]);

/**
 * A stored flat object, empty when there is no row. A row that cannot be read throws, unlike the shared readers,
 * so that it is answered as a failure and not as "nothing there".
 */
function storedObject(json: string | undefined): Record<string, unknown> {
  if (json === undefined) return {};
  const parsed: unknown = JSON.parse(json);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Not an object");
  return parsed as Record<string, unknown>;
}

const isAttributeValue = (value: unknown): value is AttributeValue =>
  value === null || typeof value === "boolean" || typeof value === "number" || (typeof value === "string" && value !== "");

meDetailsRoutes.get("/api/me/details", async (context) => {
  context.header("Cache-Control", "no-store");
  const me = await requireMe(context);
  if (me instanceof Response) return me;
  try {
    const [profileRow, attributeRow] = await Promise.all([
      context.env.DB.prepare("SELECT data FROM user_profiles WHERE user_id = ?").bind(me.userId).first<{ data: string }>(),
      context.env.DB.prepare("SELECT attributes FROM object_attributes WHERE object_type = 'user' AND object_id = ?")
        .bind(me.userId).first<{ attributes: string }>(),
    ]);
    const profile = storedObject(profileRow?.data);
    const attributes = storedObject(attributeRow?.attributes);
    return context.json({
      // In the order the profile defines them; a key it does not define stays in the database.
      fields: PROFILE_FIELDS.flatMap(({ key, label, group }) => {
        const value = profile[key];
        return !NOT_SHOWN.has(key) && typeof value === "string" && value !== "" ? [{ key, label, group, value }] : [];
      }),
      attributes: Object.keys(attributes).sort().flatMap((key) => {
        const value = attributes[key];
        return isAttributeValue(value) ? [{ key, value }] : [];
      }),
    });
  } catch (error) {
    console.error("Reading a person's details failed", error);
    return context.json({ error: "정보를 불러오지 못했어요. 잠시 후 다시 시도하세요." }, 503);
  }
});
