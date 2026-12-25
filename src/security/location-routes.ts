/** Administrator control of the places and the policy, and the public endpoint a browser reports its position to. */

import { Hono, type Context } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { requireAdministrator } from "./authorization";
import {
  currentPlaceName, evaluateLocation, listPlaces, loadLocationPolicy, networkPoint, parsePlaceIds, proofClientIp, proofCookie, recordLocationProof, saveLocationPolicy,
  PROOF_ATTEMPT_LIMIT, PROOF_ATTEMPT_WINDOW_MS,
  type LocationCandidate, type LocationMode, type LocationPolicy, type LocationSignal, type LocationVerdict, type Place,
} from "./location-policy";
import { consumeBudget } from "./rate-budget";
import { createAuth } from "../auth/config";
import { WORKPASS_SLUG, workpassClientId } from "../auth/workpass";
import { edgeClientIp, isLoopbackIp, normalizeCidr, parseAsnNumber } from "./cidr";
import { issueLocationProofChallenge, openLocationProofEnvelope } from "./location-envelope";
import { keptSessionCheck } from "./device-check-history";
import { fingerprintMode } from "./fingerprint";

export const locationAdminRoutes = new Hono<{ Bindings: Env }>();
export const locationPublicRoutes = new Hono<{ Bindings: Env }>();

locationAdminRoutes.use("/location/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

const MAX_PLACES = 100;

const LOCATION_APPLICATIONS = `SELECT a.slug, a.name, a.binding, a.protocol || ':' || a.binding AS subject
  FROM applications a
  WHERE (a.protocol = 'oidc' AND EXISTS (
    SELECT 1 FROM "oauthClient" c WHERE c.clientId = a.binding
      AND NOT EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(c.grantTypes) THEN c.grantTypes ELSE '[]' END) WHERE value = 'client_credentials')
  )) OR (a.protocol = 'saml' AND EXISTS (SELECT 1 FROM saml_service_providers WHERE entity_id = a.binding))
     OR (a.protocol = 'wsfed' AND EXISTS (SELECT 1 FROM wsfed_relying_parties WHERE realm = a.binding))
     OR (a.protocol = 'swa' AND EXISTS (SELECT 1 FROM swa_applications WHERE origin = a.binding))`;

async function locationApplications(env: Env) {
  const rows = await env.DB.prepare(`${LOCATION_APPLICATIONS} ORDER BY a.name, a.slug`).all<{ slug: string; name: string; subject: string; binding: string }>();
  return rows.results.flatMap(({ subject, slug, name, binding }) => {
    const supported = subject.startsWith("swa:") ? binding.length <= 256 : /^[A-Za-z0-9_.:\/-]{1,2000}$/.test(binding);
    return supported ? [{ subject, slug, name }] : [];
  });
}

// A dialog edits the subject it opened for this app. A second app can still use the old subject after rebinding.
const LOCATION_APP_MATCH = `SELECT 1 FROM (${LOCATION_APPLICATIONS}) WHERE subject = ? AND (? IS NULL OR slug = ?)`;
const missingLocationApp = () => Response.json({ error: "앱이나 로그인 연결이 바뀌었어요. 새로 고친 뒤 다시 골라 주세요." }, { status: 404 });

const REMEDY = {
  policy: "이대로 바꾸면 나도 로그인할 수 없게 돼요. 지금 접속한 곳이 들어가는 장소를 먼저 추가하거나, 내 그룹을 예외로 정하거나, 로그인 제한을 끈 뒤에 다시 해 주세요.",
  // This rule holds with the policy off, too.
  dashboard: "이대로 바꾸면 나도 WorkPass에 로그인할 수 없게 돼요. WorkPass Dashboard 앱의 규칙에 지금 접속한 곳이 들어가는 장소를 넣거나, 막지 않고 기록만 하도록 정해 주세요.",
};

/**
 * Why a change that is not written yet must not be made: it would leave no
 * place to sign in from, or shut out the administrator who makes it. Somebody
 * who is shut out already may change anything, to put it right.
 *
 * WorkPass's own sign-in runs through the authorization endpoint like any
 * app's, so besides the organization's policy it answers to the app rule of
 * the dashboard client, which holds whatever the policy's mode is. No other
 * app's rule can keep anybody out of the console.
 */
async function lockout(
  context: Context<{ Bindings: Env }>, userId: string,
  change: { places?: { before: Place[]; after: Place[] }; groupOverride?: { groupId: string; placeIds: string[] }; appRule?: { subject: string; rule: LocationCandidate["appRule"] } },
): Promise<{ error: string; code: string } | null> {
  const { env } = context;
  const policy = await loadLocationPolicy(env, true);
  if (policy.mode === "enforce" && change.places?.before.some((place) => place.enabled) && !change.places.after.some((place) => place.enabled)) {
    return { error: "로그인 제한을 적용하는 동안에는 켜 둔 장소가 하나는 있어야 해요. 다른 장소를 먼저 켜거나 로그인 제한을 꺼 주세요.", code: "no_places" };
  }
  const dashboard = `oidc:${await workpassClientId(env)}`;
  const refusal = async (changed: boolean): Promise<{ verdict: LocationVerdict; by: keyof typeof REMEDY } | null> => {
    for (const subject of [undefined, dashboard]) {
      const verdict = await evaluateLocation(env, {
        request: context.req.raw, userId, policy, subject,
        ...(changed ? { groupOverride: change.groupOverride, candidate: { places: change.places?.after, ...(subject && change.appRule?.subject === subject ? { appRule: change.appRule.rule } : {}) } } : {}),
      });
      if (!verdict.allowed) return { verdict, by: subject ? "dashboard" : "policy" };
    }
    return null;
  };
  const after = await refusal(true);
  if (!after || await refusal(false)) return null;
  return { error: REMEDY[after.by], code: after.verdict.needsBrowser ? "needs_browser" : "outside" };
}

/** Changes whenever any place does. */
const PLACES_VERSION = "(SELECT COALESCE(GROUP_CONCAT(id || ' ' || enabled || ' ' || updated_at), '') FROM location_places)";

/**
 * Writes a change to one place once it is known to shut nobody out. The
 * console changes several places at once, and each of those requests would see
 * the others' places still there, so `write` must hold `PLACES_VERSION` to the
 * version that was judged; when it has moved on, the change is judged again.
 */
async function changePlace(
  context: Context<{ Bindings: Env }>, userId: string, id: string, next: Omit<Place, "id"> | null,
  write: (version: string) => Promise<D1Result>,
): Promise<{ response: Response | null; name: string | null }> {
  for (let attempt = 0; attempt < 12; attempt += 1) {
    const { version } = (await context.env.DB.prepare(`SELECT ${PLACES_VERSION} AS version`).first<{ version: string }>())!;
    const before = await listPlaces(context.env, false, true);
    const current = before.find((place) => place.id === id);
    if (!current) return { response: Response.json({ error: "장소를 찾을 수 없어요. 이미 삭제된 장소일 수 있어요." }, { status: 404 }), name: null };
    const after = before.flatMap((place) => place.id !== id ? [place] : next ? [{ id, ...next }] : []);
    const refused = await lockout(context, userId, { places: { before, after } });
    if (refused) return { response: Response.json(refused, { status: 409 }), name: current.name };
    if (((await write(version)).meta?.changes ?? 0) > 0) return { response: null, name: current.name };
  }
  return { response: Response.json({ error: "다른 장소가 함께 바뀌고 있어서 저장하지 않았어요. 잠시 후 다시 해 주세요.", code: "busy" }, { status: 409 }), name: null };
}

locationAdminRoutes.get("/location", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  context.header("Cache-Control", "no-store");
  const [policy, places, self] = await Promise.all([
    loadLocationPolicy(context.env),
    listPlaces(context.env),
    evaluateLocation(context.env, { request: context.req.raw, userId: admin.userId }),
  ]);
  const edge = networkPoint(context.req.raw);
  const ip = edgeClientIp(context.req.raw.headers);
  const cf = context.req.raw.cf;
  const groups = await context.env.DB.prepare("SELECT id, name FROM directory_groups ORDER BY name ASC LIMIT 200")
    .all<{ id: string; name: string }>().then((r) => r.results).catch(() => []);
  const [applications, groupRows, appRows] = await Promise.all([
    locationApplications(context.env),
    context.env.DB.prepare("SELECT group_id, place_ids FROM location_group_rules ORDER BY group_id").all<{ group_id: string; place_ids: string }>(),
    context.env.DB.prepare("SELECT subject, place_ids, mode FROM location_app_rules ORDER BY subject").all<{ subject: string; place_ids: string; mode: string }>(),
  ]);
  const groupRules = groupRows.results.map((row) => ({ groupId: row.group_id, groupName: groups.find((g) => g.id === row.group_id)?.name ?? null, placeIds: parsePlaceIds(row.place_ids) }));
  const appRules = appRows.results.map((row) => { const app = applications.find((a) => a.subject === row.subject); return { subject: row.subject, applicationName: app?.name ?? null, applicationSlug: app?.slug ?? null, placeIds: parsePlaceIds(row.place_ids), mode: row.mode }; });
  return context.json({
    policy, places, groups, groupRules, appRules, applications,
    edge: {
      available: edge !== null, country: edge?.country ?? null, city: edge?.city ?? null,
      ip, loopback: isLoopbackIp(ip), asn: parseAsnNumber(cf?.asn),
    },
    // How this administrator's own connection fares against the policy right now.
    self,
  });
});

function validPlace(body: unknown): { name: string; latitude: number; longitude: number; radiusM: number; enabled: boolean; allowedCidrs: string[]; allowedAsns: number[] } | { error: string } {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "요청을 읽지 못했어요. 새로 고친 뒤 다시 해 주세요." };
  const value = body as Record<string, unknown>;
  const name = typeof value.name === "string" ? value.name.trim() : "";
  if (!name || name.length > 80 || /[\u0000-\u001f\u007f]/.test(name)) return { error: "장소 이름은 1자에서 80자 사이로 입력해 주세요." };
  const latitude = Number(value.latitude);
  const longitude = Number(value.longitude);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) return { error: "위도는 -90에서 90 사이여야 해요." };
  if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) return { error: "경도는 -180에서 180 사이여야 해요." };
  const radiusM = Math.round(Number(value.radiusM));
  if (!Number.isFinite(radiusM) || radiusM < 50 || radiusM > 500_000) return { error: "반경은 50m에서 500km 사이로 입력해 주세요." };
  const rawCidrs = value.allowedCidrs === undefined ? [] : value.allowedCidrs;
  if (!Array.isArray(rawCidrs) || rawCidrs.length > 50) return { error: "회사 인터넷의 IP는 203.0.113.0/24처럼 50개까지 입력해 주세요." };
  const allowedCidrs: string[] = [];
  for (const item of rawCidrs) {
    const normalized = normalizeCidr(item);
    if (!normalized) return { error: "회사 인터넷의 IP는 203.0.113.0/24처럼 50개까지 입력해 주세요." };
    if (!allowedCidrs.includes(normalized)) allowedCidrs.push(normalized);
  }
  const rawAsns = value.allowedAsns === undefined ? [] : value.allowedAsns;
  if (!Array.isArray(rawAsns) || rawAsns.length > 50) return { error: "통신망 번호(ASN)는 AS64496처럼 50개까지 입력해 주세요." };
  const allowedAsns: number[] = [];
  for (const item of rawAsns) {
    const asn = parseAsnNumber(item);
    if (asn === null) return { error: "통신망 번호(ASN)는 AS64496처럼 50개까지 입력해 주세요." };
    if (!allowedAsns.includes(asn)) allowedAsns.push(asn);
  }
  return { name, latitude, longitude, radiusM, enabled: value.enabled !== false, allowedCidrs, allowedAsns };
}

locationAdminRoutes.post("/location/places", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const place = validPlace(await context.req.json().catch(() => null));
  if ("error" in place) return context.json({ error: place.error }, 400);
  const before = await listPlaces(context.env, false, true);
  if (before.length >= MAX_PLACES) return context.json({ error: `장소는 ${MAX_PLACES}개까지 만들 수 있어요.` }, 409);
  const id = crypto.randomUUID();
  // The first place that is on ends "no places, so anywhere".
  const refused = await lockout(context, admin.userId, { places: { before, after: [...before, { id, ...place }] } });
  if (refused) return context.json(refused, 409);
  return auditStandaloneOperation(context.env, "location.place.create", context.req.path, async () => {
    const now = new Date().toISOString();
    await context.env.DB.prepare(
      "INSERT INTO location_places (id, name, latitude, longitude, radius_m, enabled, allowed_cidrs, allowed_asns, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(id, place.name, place.latitude, place.longitude, place.radiusM, place.enabled ? 1 : 0, JSON.stringify(place.allowedCidrs), JSON.stringify(place.allowedAsns), admin.userId, now, now).run();
    return { response: Response.json({ place: { id, ...place } }, { status: 201 }), actorUserId: admin.userId, targetUserId: null, eventContext: { targetName: place.name } };
  });
});

locationAdminRoutes.put("/location/places/:id", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  const place = validPlace(await context.req.json().catch(() => null));
  if ("error" in place) return context.json({ error: place.error }, 400);
  return auditStandaloneOperation(context.env, "location.place.update", context.req.path, async () => {
    const { response } = await changePlace(context, admin.userId, id, place, (version) => context.env.DB.prepare(
      `UPDATE location_places SET name = ?, latitude = ?, longitude = ?, radius_m = ?, enabled = ?, allowed_cidrs = ?, allowed_asns = ?, updated_at = ? WHERE id = ? AND ${PLACES_VERSION} = ?`,
    ).bind(place.name, place.latitude, place.longitude, place.radiusM, place.enabled ? 1 : 0, JSON.stringify(place.allowedCidrs), JSON.stringify(place.allowedAsns), new Date().toISOString(), id, version).run());
    return { response: response ?? Response.json({ place: { id, ...place } }), actorUserId: admin.userId, targetUserId: null, ...(response?.status === 404 ? {} : { eventContext: { targetName: place.name } }) };
  });
});

locationAdminRoutes.delete("/location/places/:id", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const id = context.req.param("id");
  return auditStandaloneOperation(context.env, "location.place.delete", context.req.path, async () => {
    // The name goes with the row, so the event keeps it.
    const { response, name } = await changePlace(context, admin.userId, id, null, (version) =>
      context.env.DB.prepare(`DELETE FROM location_places WHERE id = ? AND ${PLACES_VERSION} = ?`).bind(id, version).run());
    const eventContext = name ? { eventContext: { targetName: name } } : {};
    if (response) return { response, actorUserId: admin.userId, targetUserId: null, ...eventContext };
    await context.env.DB.prepare("DELETE FROM location_proofs WHERE place_id = ?").bind(id).run().catch(() => null);
    for (const [table, key] of [["location_group_rules", "group_id"], ["location_app_rules", "subject"]] as const) {
      const rows = await context.env.DB.prepare(`SELECT ${key} AS id, place_ids FROM ${table}`).all<{ id: string; place_ids: string }>();
      for (const row of rows.results) {
        const ids = parsePlaceIds(row.place_ids).filter((placeId) => placeId !== id);
        if (ids.length) await context.env.DB.prepare(`UPDATE ${table} SET place_ids = ? WHERE ${key} = ?`).bind(JSON.stringify(ids), row.id).run();
        else await context.env.DB.prepare(`DELETE FROM ${table} WHERE ${key} = ?`).bind(row.id).run();
      }
    }
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId, targetUserId: null, ...eventContext };
  });
});

async function checkedPlaceIds(env: Env, body: Record<string, unknown> | null): Promise<string[] | null> {
  if (!body || !Array.isArray(body.placeIds) || body.placeIds.length > MAX_PLACES || !body.placeIds.every((id) => typeof id === "string" && id.length > 0)) return null;
  const ids = [...new Set(body.placeIds as string[])];
  const places = await listPlaces(env);
  return ids.every((id) => places.some((place) => place.id === id)) ? ids : null;
}

locationAdminRoutes.put("/location/groups/:groupId", async (context) => {
  const admin = await requireAdministrator(context); if (admin instanceof Response) return admin;
  const groupId = context.req.param("groupId");
  const group = await context.env.DB.prepare("SELECT id FROM directory_groups WHERE id = ?").bind(groupId).first();
  if (!group) return context.json({ error: "그룹을 찾을 수 없어요. 새로 고친 뒤 다시 골라 주세요." }, 404);
  const ids = await checkedPlaceIds(context.env, await context.req.json().catch(() => null));
  if (!ids) return context.json({ error: "고른 장소 중에 없는 장소가 있어요. 새로 고친 뒤 다시 골라 주세요." }, 400);
  const refused = await lockout(context, admin.userId, { groupOverride: { groupId, placeIds: ids } });
  if (refused) return context.json(refused, 409);
  return auditStandaloneOperation(context.env, "location.group_rule.update", context.req.path, async () => {
    if (ids.length) await context.env.DB.prepare("INSERT INTO location_group_rules (group_id, place_ids) VALUES (?, ?) ON CONFLICT(group_id) DO UPDATE SET place_ids = excluded.place_ids").bind(groupId, JSON.stringify(ids)).run();
    else await context.env.DB.prepare("DELETE FROM location_group_rules WHERE group_id = ?").bind(groupId).run();
    return { response: Response.json({ groupId, placeIds: ids }), actorUserId: admin.userId, targetUserId: null };
  });
});

locationAdminRoutes.delete("/location/groups/:groupId", async (context) => {
  const admin = await requireAdministrator(context); if (admin instanceof Response) return admin;
  // Without its rule a group goes back to everybody's places, which can be elsewhere.
  const refused = await lockout(context, admin.userId, { groupOverride: { groupId: context.req.param("groupId"), placeIds: [] } });
  if (refused) return context.json(refused, 409);
  return auditStandaloneOperation(context.env, "location.group_rule.delete", context.req.path, async () => {
    await context.env.DB.prepare("DELETE FROM location_group_rules WHERE group_id = ?").bind(context.req.param("groupId")).run();
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId, targetUserId: null };
  });
});

locationAdminRoutes.put("/location/apps/:encodedSubject", async (context) => {
  const admin = await requireAdministrator(context); if (admin instanceof Response) return admin;
  const subject = context.req.param("encodedSubject");
  const slug = context.req.query("app") ?? null;
  if (slug === WORKPASS_SLUG || !(await locationApplications(context.env)).some((app) => app.subject === subject && (slug === null || app.slug === slug))) return missingLocationApp();
  const body = await context.req.json().catch(() => null) as Record<string, unknown> | null;
  const ids = await checkedPlaceIds(context.env, body);
  if (!ids?.length || !["observe", "enforce"].includes(body?.mode as string)) return context.json({ error: "장소를 하나 이상 고르고, 장소 밖에서 열 때 어떻게 할지 정해 주세요." }, 400);
  const refused = await lockout(context, admin.userId, { appRule: { subject, rule: { placeIds: ids, mode: body!.mode as "observe" | "enforce" } } });
  if (refused) return context.json(refused, 409);
  return auditStandaloneOperation(context.env, "location.app_rule.update", context.req.path, async () => {
    const written = await context.env.DB.prepare(`INSERT INTO location_app_rules (subject, place_ids, mode)
      SELECT ?, ?, ? WHERE EXISTS (${LOCATION_APP_MATCH})
      ON CONFLICT(subject) DO UPDATE SET place_ids = excluded.place_ids, mode = excluded.mode`)
      .bind(subject, JSON.stringify(ids), body!.mode, subject, slug, slug).run();
    return { response: written.meta.changes ? Response.json({ subject, placeIds: ids, mode: body!.mode }) : missingLocationApp(), actorUserId: admin.userId, targetUserId: null };
  });
});

locationAdminRoutes.delete("/location/apps/:encodedSubject", async (context) => {
  const admin = await requireAdministrator(context); if (admin instanceof Response) return admin;
  const subject = context.req.param("encodedSubject");
  const slug = context.req.query("app");
  if (slug === WORKPASS_SLUG) return missingLocationApp();
  return auditStandaloneOperation(context.env, "location.app_rule.delete", context.req.path, async () => {
    const db = context.env.DB;
    if (slug === undefined) {
      await db.prepare("DELETE FROM location_app_rules WHERE subject = ?").bind(subject).run();
    } else {
      const [match] = await db.batch([
        db.prepare(LOCATION_APP_MATCH).bind(subject, slug, slug),
        db.prepare(`DELETE FROM location_app_rules WHERE subject = ? AND EXISTS (${LOCATION_APP_MATCH})`).bind(subject, subject, slug, slug),
      ]);
      if (!match.results.length) return { response: missingLocationApp(), actorUserId: admin.userId, targetUserId: null };
    }
    return { response: Response.json({ deleted: true }), actorUserId: admin.userId, targetUserId: null };
  });
});

locationAdminRoutes.put("/location/policy", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const body = (await context.req.json().catch(() => null)) as Record<string, unknown> | null;
  if (!body || typeof body !== "object") return context.json({ error: "요청을 읽지 못했어요. 새로 고친 뒤 다시 해 주세요." }, 400);
  if (!["off", "observe", "enforce"].includes(body.mode as string)) return context.json({ error: "끔, 기록만, 적용 중에서 골라 주세요." }, 400);
  if (!["network", "browser", "network_or_browser"].includes(body.signal as string)) return context.json({ error: "위치를 확인하는 방법을 다시 골라 주세요." }, 400);
  const margin = Math.round(Number(body.networkMarginKm));
  const accuracy = Math.round(Number(body.maxAccuracyM));
  const existingPolicy = body.corroborationKm === undefined ? await loadLocationPolicy(context.env) : null;
  const corroborationKm = body.corroborationKm === undefined ? existingPolicy?.corroborationKm ?? 40 : Number(body.corroborationKm);
  if (!Number.isFinite(margin) || margin < 0 || margin > 500) return context.json({ error: "연결 위치의 여유는 0km에서 500km 사이로 입력해 주세요." }, 400);
  if (!Number.isFinite(accuracy) || accuracy < 20 || accuracy > 50_000) return context.json({ error: "브라우저 위치의 최대 오차는 20m에서 50km 사이로 입력해 주세요." }, 400);
  if (!Number.isInteger(corroborationKm) || corroborationKm < 1 || corroborationKm > 500) return context.json({ error: "두 위치의 최대 거리는 1km에서 500km 사이로 입력해 주세요." }, 400);
  const exemptGroups = Array.isArray(body.exemptGroups) ? [...new Set((body.exemptGroups as unknown[]).filter((id): id is string => typeof id === "string" && id.length <= 128))].slice(0, 50) : [];
  if (exemptGroups.length) {
    const found = await context.env.DB.prepare(`SELECT id FROM directory_groups WHERE id IN (${exemptGroups.map(() => "?").join(",")})`).bind(...exemptGroups).all<{ id: string }>();
    if (found.results.length !== exemptGroups.length) return context.json({ error: "고른 그룹 중에 없는 그룹이 있어요. 새로 고친 뒤 다시 골라 주세요." }, 400);
  }
  const policy: LocationPolicy = { mode: body.mode as LocationMode, signal: body.signal as LocationSignal, networkMarginKm: margin, maxAccuracyM: accuracy, corroborationKm, exemptGroups };

  // Never lock the person who is saving out of their own organization.
  if (policy.mode === "enforce") {
    if ((await listPlaces(context.env, true)).length === 0) return context.json({ error: "켜 둔 장소가 하나도 없어요. 장소를 먼저 추가하거나 켜 주세요.", code: "no_places" }, 409);
    const self = await evaluateLocation(context.env, { request: context.req.raw, userId: admin.userId, policy });
    if (!self.pass) {
      return context.json({
        error: "이 접속이 허용한 장소 안인지 확인되지 않아서, 적용하면 나도 로그인할 수 없게 돼요. 장소 안에서 브라우저의 위치를 확인하거나, 내 그룹을 예외로 정한 뒤 다시 해 주세요.",
        code: self.needsBrowser ? "needs_browser" : "outside",
      }, 409);
    }
  }
  return auditStandaloneOperation(context.env, "location.policy.update", context.req.path, async () => {
    await saveLocationPolicy(context.env, policy, admin.userId);
    return { response: Response.json({ policy }), actorUserId: admin.userId, targetUserId: null };
  });
});

/** What a sign-in screen may know without an account: is a place check in force, and is this browser already cleared. */
locationPublicRoutes.get("/api/location/status", async (context) => {
  context.header("Cache-Control", "no-store");
  const policy = await loadLocationPolicy(context.env);
  const verdict = await evaluateLocation(context.env, { request: context.req.raw, userId: null });
  return context.json({ enforced: policy.mode === "enforce", satisfied: verdict.pass, canShareLocation: policy.signal !== "network" });
});

async function locationProofUserId(env: Env, request: Request): Promise<string | null> {
  const session = await createAuth(env).api.getSession({ headers: request.headers }).catch(() => null);
  return session?.user?.id ?? null;
}

/** The registered place this signed-in browser is connecting from, by name, for the sidebar. */
locationPublicRoutes.get("/api/me/place", async (context) => {
  context.header("Cache-Control", "no-store");
  const userId = await locationProofUserId(context.env, context.req.raw);
  if (!userId) return context.json({ error: "로그인이 필요합니다." }, 401);
  return context.json({ place: await currentPlaceName(context.env, context.req.raw, userId) });
});

locationPublicRoutes.post("/api/location/challenge", async (context) => {
  context.header("Cache-Control", "no-store");
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) return context.json({ ok: false, reason: "unavailable" }, 403);
  const request = context.req.raw;
  const budget = await consumeBudget(context.env, `location_challenge:${proofClientIp(request)}`, 60, PROOF_ATTEMPT_WINDOW_MS);
  if (!budget?.allowed) return context.json({ ok: false, reason: "rate_limited" }, 429);
  const session = await createAuth(context.env).api.getSession({ headers: request.headers }).catch(() => null);
  const userId = session?.user?.id ?? null;
  // Signed in minutes ago from this browser: the proof is judged by that sign-in's verified check
  // (hasDisqualifyingLocationSignals), so the page need not identify again.
  const kept = session && fingerprintMode(context.env) !== "disabled"
    ? await keptSessionCheck(context.env, { sessionToken: session.session.token, userId: session.user.id, request })
    : null;
  return context.json({ ...await issueLocationProofChallenge(context.env, { request, userId }), ...(kept ? { deviceCheck: "kept" } : {}) });
});

/**
 * The browser reports where it is; inside a place, it gets a short-lived
 * cookie that says so. Every attempt counts against the caller's address (and
 * account, when signed in) before anything is evaluated, and every refusal
 * looks the same, so the endpoint is a slow and blunt oracle for where the
 * places are. A proof minted in a session is bound to that account.
 */
locationPublicRoutes.post("/api/location/proof", async (context) => {
  context.header("Cache-Control", "no-store");
  if (context.req.header("origin") !== new URL(context.env.AUTH_BASE_URL).origin) return context.json({ ok: false, reason: "unavailable" }, 403);
  const rejected = () => context.json({ ok: false, reason: "not_verified" });
  const limited = () => context.json({ ok: false, reason: "rate_limited" }, 429);
  const request = context.req.raw;
  const byAddress = await consumeBudget(context.env, `location_proof:${proofClientIp(request)}`, PROOF_ATTEMPT_LIMIT, PROOF_ATTEMPT_WINDOW_MS);
  if (!byAddress?.allowed) return limited();
  const userId = await locationProofUserId(context.env, request);
  if (userId) {
    const byAccount = await consumeBudget(context.env, `location_proof_user:${userId}`, PROOF_ATTEMPT_LIMIT, PROOF_ATTEMPT_WINDOW_MS);
    if (!byAccount?.allowed) return limited();
  }
  const contentType = context.req.header("content-type")?.toLowerCase().split(";")[0]?.trim();
  let proof: Awaited<ReturnType<typeof openLocationProofEnvelope>>;
  if (contentType === "application/octet-stream") {
    const body = await context.req.arrayBuffer().catch(() => null);
    if (!body) return rejected();
    proof = await openLocationProofEnvelope(context.env, { packet: new Uint8Array(body), request, userId });
    if (!proof) return rejected();
  } else {
    if (context.env.LOCATION_PROOF_ALLOW_LEGACY_JSON !== "true") return rejected();
    const body = (await context.req.json().catch(() => null)) as { latitude?: unknown; longitude?: unknown; accuracy?: unknown; fingerprintEventId?: unknown; fingerprint?: { event_id?: unknown } } | null;
    const latitude = Number(body?.latitude);
    const longitude = Number(body?.longitude);
    const accuracyM = Number(body?.accuracy);
    if (!Number.isFinite(latitude) || !Number.isFinite(longitude) || Math.abs(latitude) > 90 || Math.abs(longitude) > 180 || !Number.isFinite(accuracyM) || accuracyM < 0) {
      return rejected();
    }
    const fingerprintEventId = typeof body?.fingerprintEventId === "string" ? body.fingerprintEventId : typeof body?.fingerprint?.event_id === "string" ? body.fingerprint.event_id : null;
    proof = { latitude, longitude, accuracyM, fingerprintEventId };
  }
  const result = await recordLocationProof(context.env, { request, userId, ...proof });
  if (!result.ok) return result.reason === "unavailable" ? context.json({ ok: false, reason: "unavailable" }) : rejected();
  context.header("Set-Cookie", proofCookie(context.env, result.token));
  return context.json({ ok: true });
});
