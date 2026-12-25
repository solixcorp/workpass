import type { Env } from "../env";
import { edgeClientIp, parseAsnNumber } from "../security/cidr";
import { describeDevice } from "./device";
import { requestDevice } from "./device-model";
import { noteSignIn } from "../network/ip-intel";
import { notifySecurity } from "./notifications";

interface Located {
  headers: { get(name: string): string | null };
  cf?: unknown;
}

export async function hashSessionToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** The network a sign-in came through, beside its address, and the device by its model (src/users/device-model.ts). Additive, for the sign-in history and what a person confirmed. */
export async function ensureLoginDetails(env: Env): Promise<void> {
  const columns = await env.DB.prepare("PRAGMA table_info(login_history)").all<{ name: string }>();
  for (const [name, type] of [["asn", "INTEGER"], ["as_organization", "TEXT"], ["device_name", "TEXT"]] as const) {
    if (!columns.results.some((column) => column.name === name)) await env.DB.prepare(`ALTER TABLE login_history ADD COLUMN ${name} ${type}`).run();
  }
  // "Yes, that was me": an entry of the person's own activity (a sign-in or an audit event) they looked at.
  await env.DB.prepare(
    `CREATE TABLE IF NOT EXISTS confirmed_activity (
      user_id TEXT NOT NULL,
      activity_id TEXT NOT NULL,
      confirmed_at TEXT NOT NULL,
      PRIMARY KEY (user_id, activity_id)
    )`,
  ).run();
}

/** Record a successful sign-in with where it came from. `told`: its owner was just alerted to it, so not as a new device too. Never throws. */
export async function recordLogin(env: Env, request: Located, userId: string, method: string, sessionToken?: string, visitorDigest: string | null = null, told = false): Promise<string | null> {
  try {
    const cf = (request.cf ?? {}) as { country?: string; region?: string; city?: string; asn?: unknown; asOrganization?: unknown };
    const id = crypto.randomUUID();
    const device = requestDevice(request.headers);
    try {
      const cutoff = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString();
      const previous = await env.DB.prepare(
        `SELECT user_agent, country, occurred_at, visitor_digest AS visitorDigest FROM login_history WHERE user_id = ? AND
         (occurred_at >= ? OR occurred_at = (SELECT MIN(occurred_at) FROM login_history WHERE user_id = ?))`,
      ).bind(userId, cutoff, userId).all<{ user_agent: string | null; country: string | null; occurred_at: string; visitorDigest: string | null }>();
      const label = describeDevice(request.headers.get("user-agent")).label;
      const known = previous.results.some((row) => row.occurred_at >= cutoff && ((visitorDigest !== null && row.visitorDigest === visitorDigest) || (row.country === (cf.country ?? null) && describeDevice(row.user_agent).label === label)));
      if (previous.results.length && !known && !told) {
        await notifySecurity(env, userId, { kind: "security_new_device", title: "새 기기에서 로그인했습니다", body: `${device.label} · ${cf.country ?? "위치 알 수 없음"}`, link: "/activity", mail: { change: "new_device", visitorDigest } });
      }
    } catch {
      // A history lookup must not prevent recording the sign-in.
    }
    await env.DB.prepare(
      `INSERT INTO login_history (id, user_id, occurred_at, ip, user_agent, country, region, city, method, session_token_hash, visitor_digest)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      id, userId, new Date().toISOString(),
      edgeClientIp(request.headers),
      (request.headers.get("user-agent") ?? "").slice(0, 512) || null,
      cf.country ?? null, cf.region ?? null, cf.city ?? null, method, sessionToken ? await hashSessionToken(sessionToken) : null, visitorDigest,
    ).run();
    // On its own: between a deployment and its migration the sign-in itself must still be kept.
    await env.DB.prepare("UPDATE login_history SET asn = ?, as_organization = ?, device_name = ? WHERE id = ?")
      .bind(parseAsnNumber(cf.asn), typeof cf.asOrganization === "string" ? cf.asOrganization.slice(0, 120) || null : null, device.model, id).run().catch(() => undefined);
    // For administrators only, behind the response: the sign-in neither waits for it nor depends on it.
    noteSignIn(env, request, id, edgeClientIp(request.headers));
    return id;
  } catch {
    return null;
  }
}
