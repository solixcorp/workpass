import { APP_RECORD_RETENTION_MS } from "./disclosures";

const textTime = (column: string) => `CASE
  WHEN typeof(${column}) IN ('integer', 'real') OR ${column} GLOB '[0-9][0-9][0-9][0-9][0-9]*' AND instr(${column}, '-') = 0
    THEN strftime('%Y-%m-%dT%H:%M:%fZ', CAST(${column} AS INTEGER) / 1000.0, 'unixepoch')
  ELSE strftime('%Y-%m-%dT%H:%M:%fZ', ${column}) END`;

// ?1 subjects, ?2 creation time, ?3 optional person, ?4 native OIDC client.
// The grant and issuance journals historically recorded the same SAML/WS-Fed
// response. Prefer the new event, then the issuance journal, then the grant.
const auditContext = "CASE WHEN json_valid(j.event_context) THEN j.event_context END";
const auditSubject = `json_extract(${auditContext}, '$.subject')`;
const auditUser = "coalesce(j.target_user_id, j.actor_user_id)";
const eventCte = `WITH subjects AS (SELECT value FROM json_each(?1)), events AS (
  SELECT id, subject, user_id, kind, method, reason, occurred_at AS at, ip, country, region, city, device
  FROM app_activity_events
  WHERE subject IN subjects AND occurred_at >= ?2 AND (?3 IS NULL OR user_id = ?3)
  UNION ALL
  SELECT 'issuance:' || h.user_id || ':' || h.issued_at, h.subject, h.user_id, 'issuance', h.method,
    NULL, h.issued_at, NULL, NULL, NULL, NULL, NULL
  FROM app_issuance_history h
  WHERE h.subject IN subjects AND h.issued_at >= ?2 AND (?3 IS NULL OR h.user_id = ?3)
    AND NOT EXISTS (SELECT 1 FROM app_activity_events a WHERE a.subject = h.subject AND a.user_id = h.user_id
      AND (a.kind = 'issuance' OR (h.method = 'swa' AND a.kind = 'authorization')) AND a.reason IS NULL
      AND a.occurred_at BETWEEN h.issued_at AND strftime('%Y-%m-%dT%H:%M:%fZ', h.issued_at, '+5 seconds'))
  UNION ALL
  SELECT g.id, g.subject, g.user_id,
    CASE WHEN g.subject LIKE 'oidc:%' THEN 'authorization' ELSE 'issuance' END,
    coalesce(g.method, substr(g.subject, 1, instr(g.subject, ':') - 1)), NULL, g.occurred_at,
    NULL, g.country_code, NULL, NULL, NULL
  FROM app_grant_events g
  WHERE g.subject IN subjects AND g.occurred_at >= ?2 AND (?3 IS NULL OR g.user_id = ?3)
    AND NOT EXISTS (SELECT 1 FROM app_issuance_history h WHERE h.subject = g.subject AND h.user_id = g.user_id
      AND h.issued_at BETWEEN strftime('%Y-%m-%dT%H:%M:%fZ', g.occurred_at, '-5 seconds') AND g.occurred_at)
    AND NOT EXISTS (SELECT 1 FROM app_activity_events a WHERE a.subject = g.subject AND a.user_id = g.user_id
      AND a.reason IS NULL AND a.kind IN ('authorization', 'issuance')
      AND a.occurred_at BETWEEN strftime('%Y-%m-%dT%H:%M:%fZ', g.occurred_at, '-5 seconds')
        AND strftime('%Y-%m-%dT%H:%M:%fZ', g.occurred_at, '+5 seconds'))
  UNION ALL
  SELECT j.id, ${auditSubject}, ${auditUser}, 'opening', substr(${auditSubject}, 1, instr(${auditSubject}, ':') - 1),
    CASE WHEN j.event_type = 'authentication.location.denied' THEN 'location-denied' ELSE 'device_risk_denied' END,
    j.occurred_at, j.client_ip, json_extract(${auditContext}, '$.geo.country'), json_extract(${auditContext}, '$.geo.region'),
    json_extract(${auditContext}, '$.geo.city'), json_extract(${auditContext}, '$.device')
  FROM audit_events j WHERE j.event_type IN ('authentication.location.denied', 'authentication.fingerprint.risk_deny')
    AND j.outcome = 'failure' AND ${auditSubject} IN subjects AND j.occurred_at >= ?2 AND (?3 IS NULL OR ${auditUser} = ?3)
    AND NOT EXISTS (SELECT 1 FROM app_activity_events a WHERE a.subject = ${auditSubject} AND a.user_id = ${auditUser}
      AND a.reason IN ('location-denied', 'location_denied', 'device_risk_denied')
      AND a.occurred_at BETWEEN strftime('%Y-%m-%dT%H:%M:%fZ', j.occurred_at, '-5 seconds')
        AND strftime('%Y-%m-%dT%H:%M:%fZ', j.occurred_at, '+5 seconds'))
), token_times AS (
  SELECT userId AS user_id, ${textTime("createdAt")} AS at FROM "oauthAccessToken"
    WHERE clientId = ?4 AND userId IS NOT NULL AND (?3 IS NULL OR userId = ?3)
  UNION
  SELECT userId, ${textTime("createdAt")} FROM "oauthRefreshToken"
    WHERE clientId = ?4 AND (?3 IS NULL OR userId = ?3)
), use_times AS (
  SELECT e.user_id, e.at, e.kind, e.method, e.ip, e.country, e.region, e.city, e.device
    FROM events e WHERE e.reason IS NULL
  UNION ALL
  SELECT user_id, at, 'token', NULL, NULL, NULL, NULL, NULL, NULL FROM token_times WHERE at >= ?2
  UNION ALL
  SELECT user_id, strftime('%Y-%m-%dT%H:%M:%fZ', observed_at / 1000.0, 'unixepoch'), 'first', NULL, NULL, NULL, NULL, NULL, NULL
    FROM first_app_access WHERE subject IN subjects AND event_id IS NOT NULL AND (?3 IS NULL OR user_id = ?3)
    AND strftime('%Y-%m-%dT%H:%M:%fZ', observed_at / 1000.0, 'unixepoch') >= ?2
), people_uses AS (
  SELECT t.* FROM use_times t JOIN "user" u ON u.id = t.user_id
), confirmed AS (
  SELECT * FROM people_uses WHERE kind IN ('opening', 'issuance', 'autofill', 'token')
), counted AS (
  SELECT * FROM confirmed WHERE kind <> 'token'
)`;

export const appTotalsSql = `${eventCte}
  SELECT COUNT(DISTINCT CASE WHEN at >= ?5 THEN user_id END) AS people7,
    COUNT(DISTINCT CASE WHEN at >= ?6 THEN user_id END) AS people30,
    (SELECT COUNT(*) FROM counted WHERE at >= ?6 AND kind IN ('issuance', 'autofill')) AS signIns30,
    (SELECT COUNT(*) FROM counted WHERE at >= ?6 AND kind = 'opening') AS openings30,
    MAX(at) AS lastAt FROM confirmed`;

export const appPeopleSql = `${eventCte}, people_with_records AS (
  SELECT user_id FROM people_uses
  UNION SELECT user_id FROM app_disclosures WHERE subject IN subjects AND (?3 IS NULL OR user_id = ?3)
    AND last_at >= max(coalesce(unixepoch(?2), 0) * 1000, unixepoch() * 1000 - ${APP_RECORD_RETENTION_MS})
), use_range AS (
  SELECT user_id, min(at) AS firstAt, max(at) AS lastAt FROM confirmed GROUP BY user_id
), matching AS (
  SELECT u.id, u.name, u.email, p.firstAt, p.lastAt, count(*) OVER () AS total
  FROM people_with_records r JOIN "user" u ON u.id = r.user_id LEFT JOIN use_range p ON p.user_id = r.user_id
  WHERE (?5 = '' OR instr(lower(u.name), ?5) > 0 OR instr(lower(u.email), ?5) > 0)
  ORDER BY lastAt DESC, u.id LIMIT ?6 OFFSET ?7
), use_count AS (
  SELECT c.user_id, count(*) AS count FROM counted c JOIN matching m ON m.id = c.user_id GROUP BY c.user_id
), methods AS (
  SELECT p.user_id, p.method, row_number() OVER (PARTITION BY p.user_id ORDER BY p.at DESC) AS pos
  FROM people_uses p JOIN matching m ON m.id = p.user_id WHERE p.method IS NOT NULL
), places AS (
  SELECT p.user_id, p.ip, p.country, p.region, p.city, p.device,
    row_number() OVER (PARTITION BY p.user_id ORDER BY (p.ip IS NOT NULL OR p.device IS NOT NULL) DESC, p.at DESC) AS pos
  FROM people_uses p JOIN matching m ON m.id = p.user_id
  WHERE p.ip IS NOT NULL OR p.country IS NOT NULL OR p.device IS NOT NULL
)
SELECT m.*, coalesce(c.count, 0) AS count, methods.method, places.ip, places.country, places.region, places.city, places.device
FROM matching m LEFT JOIN use_count c ON c.user_id = m.id
LEFT JOIN places ON places.user_id = m.id AND places.pos = 1
LEFT JOIN methods ON methods.user_id = m.id AND methods.pos = 1
ORDER BY m.lastAt DESC, m.id`;

export const appEventsSql = `${eventCte}
  SELECT e.id, e.user_id AS userId, u.name, u.email, e.kind, e.method, e.reason, e.at,
    e.ip, e.country, e.region, e.city, e.device
  FROM events e JOIN "user" u ON u.id = e.user_id
  ORDER BY e.at DESC, e.id DESC LIMIT 30`;

/** ?5 a name or email, ?6 a kind ("refused" is any with a reason), then the page. `total` counts them all. */
export const appLogSql = `${eventCte}
  SELECT e.id, e.user_id AS userId, u.name, u.email, e.kind, e.method, e.reason, e.at,
    e.ip, e.country, e.region, e.city, e.device, count(*) OVER () AS total
  FROM events e JOIN "user" u ON u.id = e.user_id
  WHERE (?5 = '' OR instr(lower(u.name), ?5) > 0 OR instr(lower(u.email), ?5) > 0)
    AND (?6 = '' OR (?6 = 'refused' AND e.reason IS NOT NULL) OR (e.kind = ?6 AND e.reason IS NULL))
  ORDER BY e.at DESC, e.id DESC LIMIT ?7 OFFSET ?8`;

// One indexed lookup for the current page, including installations with
// numeric expiration times and installations with earlier ISO dates.
export const appOpenAccessSql = `WITH people AS (SELECT value FROM json_each(?1)), access AS (
    SELECT userId AS id, 'token' AS kind, NULL AS grantId FROM "oauthAccessToken"
      WHERE clientId = ?2 AND userId IN people AND revoked IS NULL AND ${textTime("expiresAt")} > ?3
    UNION ALL SELECT userId, 'token', NULL FROM "oauthRefreshToken"
      WHERE clientId = ?2 AND userId IN people AND revoked IS NULL AND ${textTime("expiresAt")} > ?3
    UNION ALL SELECT DISTINCT userId, 'consent', NULL FROM "oauthConsent" WHERE clientId = ?2 AND userId IN people
    UNION ALL SELECT user_id, 'grant', request_id FROM app_temporal_grants
      WHERE user_id IN people AND subject IN (SELECT value FROM json_each(?4)) AND revoked_at IS NULL AND expires_at > ?3
    UNION ALL SELECT user_id, 'session', NULL FROM saml_active_sessions
      WHERE entity_id = ?5 AND user_id IN people AND logged_out_at IS NULL AND expires_at > ?3
  ) SELECT id, kind, count(*) AS count, json_group_array(grantId) FILTER (WHERE grantId IS NOT NULL) AS grantIds
    FROM access GROUP BY id, kind`;
