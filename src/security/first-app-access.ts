import { insertAuditEvent } from "../audit/store";
import { LEGACY_WORKPASS_CLIENT_ID, workpassClientId } from "../auth/workpass";
import type { Env } from "../env";

type Protocol = "oidc" | "saml" | "wsfed" | "oauth1";
const createdMillis = `CASE
  WHEN typeof(createdAt) IN ('integer', 'real') AND createdAt < 100000000000 THEN createdAt * 1000
  WHEN typeof(createdAt) IN ('integer', 'real') THEN createdAt ELSE unixepoch(createdAt) * 1000 END`;

interface AppAccess {
  userId: string;
  protocol: Protocol;
  binding: string;
  path: string;
  /** For OAuth, captured before accepting consent or issuing a token. */
  startedAt?: number;
  serverRequest?: boolean;
}

/** The first grant and its audit event commit together. Retained legacy evidence suppresses the event. */
export async function recordFirstAppAccess(env: Env, { userId, protocol, binding, path, startedAt = Date.now(), serverRequest = false }: AppAccess) {
  try {
    if (protocol === "oidc" && (binding === LEGACY_WORKPASS_CLIENT_ID || binding === await workpassClientId(env))) return;
    const db = env.DB;
    const subject = `${protocol}:${binding}`;
    if (await db.prepare("SELECT 1 FROM first_app_access WHERE user_id = ? AND subject = ? AND (event_id IS NOT NULL OR observed_at <= ?)")
      .bind(userId, subject, startedAt).first()) return;

    const registry = await db.prepare("SELECT name FROM applications WHERE protocol = ? AND binding = ? ORDER BY enabled DESC, id LIMIT 1")
      .bind(protocol, binding).first<{ name: string }>();
    const name = registry ?? (protocol === "oidc"
      ? await db.prepare('SELECT name FROM "oauthClient" WHERE clientId = ?').bind(binding).first<{ name: string | null }>()
      : protocol === "oauth1"
        ? await db.prepare("SELECT consumer_name AS name FROM oauth1_consumers WHERE consumer_key = ?").bind(binding).first<{ name: string }>()
        : null);

    // Better Auth writes token creation times at second precision. The current response must not
    // count as evidence of a pre-existing grant, even when its storage writes have already committed.
    const cutoff = Math.floor(startedAt / 1000) * 1000;
    const previous = protocol === "oidc" ? `
      OR EXISTS (SELECT 1 FROM "oauthConsent" WHERE userId = ?1 AND clientId = ?5
        AND (${createdMillis}) < ?6)
      OR EXISTS (SELECT 1 FROM "oauthAccessToken" WHERE userId = ?1 AND clientId = ?5
        AND (${createdMillis}) < ?6)
      OR EXISTS (SELECT 1 FROM "oauthRefreshToken" WHERE userId = ?1 AND clientId = ?5
        AND (${createdMillis}) < ?6)
      OR EXISTS (SELECT 1 FROM custom_auth_codes WHERE user_id = ?1 AND client_id = ?5 AND consumed_at < ?7)
      OR EXISTS (SELECT 1 FROM audit_events WHERE target_user_id = ?1 AND event_type = 'oauth.jwt_bearer.issue'
        AND outcome = 'success' AND occurred_at < ?7 AND json_valid(event_context)
        AND json_extract(event_context, '$.clientId') = ?5)`
      : protocol === "oauth1" ? `OR EXISTS (SELECT 1 FROM oauth1_access_tokens WHERE user_id = ?1 AND consumer_key = ?5)` : "";
    const historicalParams = protocol === "oidc" ? [binding, cutoff, new Date(startedAt).toISOString()] : protocol === "oauth1" ? [binding] : [];
    const eventId = crypto.randomUUID();
    // A later request can observe a token produced by a request still in flight. Only
    // an earlier request with no evidence predating itself can replace that suppression.
    const mark = db.prepare(`INSERT INTO first_app_access (user_id, subject, event_id, observed_at)
      SELECT ?1, ?2, CASE WHEN
        EXISTS (SELECT 1 FROM app_grant_events WHERE user_id = ?1 AND subject = ?2 AND authorization_only = 0)
        OR EXISTS (SELECT 1 FROM app_issuance_history WHERE user_id = ?1 AND subject = ?2)
        ${previous}
      THEN NULL ELSE ?3 END, ?4
      ON CONFLICT(user_id, subject) DO UPDATE SET event_id = excluded.event_id, observed_at = excluded.observed_at
      WHERE first_app_access.event_id IS NULL AND excluded.event_id IS NOT NULL AND excluded.observed_at < first_app_access.observed_at`)
      .bind(userId, subject, eventId, startedAt, ...historicalParams);
    await insertAuditEvent(env, {
      id: eventId, actor_user_id: userId, target_user_id: userId, event_type: "app.access_granted",
      outcome: "success", request_path: path,
      ...(serverRequest ? { origin: { kind: "client" as const, id: binding.slice(0, 160), ...(name?.name ? { name: name.name.slice(0, 120) } : {}) } } : {}),
      event_context: { appName: name?.name?.trim() || binding, subject, ...(serverRequest ? { serverRequest } : {}) },
    }, [mark], { sql: "EXISTS (SELECT 1 FROM first_app_access WHERE user_id = ? AND subject = ? AND event_id = ?)", params: [userId, subject, eventId] });
  } catch (error) {
    // The supporting history is observational. Preserve the protocol's existing audit and response.
    console.error("app access activity could not be recorded", error instanceof Error ? error.name : "UnknownError");
  }
}
