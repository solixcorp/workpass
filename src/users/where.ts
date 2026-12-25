/** How a security mail names the network and the device a request came from. */

import type { Env } from "../env";
import { parseAsnNumber } from "../security/cidr";
import { hashSessionToken } from "./login-history";

/** One line of plain text: names come from networks and people, and a line break would forge a line of the mail. */
export function oneLine(value: string, max: number): string {
  const text = value.replace(/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]/gu, "").trim();
  return [...text].slice(0, max).join("").trimEnd();
}

/** `203.0.113.24 (AS4766, Korea Telecom)`, with what is known of it. */
export function networkLabel(ip: string | null, asn: unknown, organization: unknown): string | null {
  if (!ip) return null;
  const number = parseAsnNumber(asn);
  const network = [number === null ? "" : `AS${number}`, typeof organization === "string" ? oneLine(organization, 60) : ""].filter(Boolean).join(", ");
  return network ? `${ip} (${network})` : ip;
}

const macName = (value: string): string => value.replace("Mac OS X", "macOS");

/** A registered device by its name, any other by the rough description. Without a digest nobody can say which it is. */
export async function deviceName(env: Env, userId: string, visitorDigest: string | null | undefined, rough: string): Promise<string> {
  const described = macName(rough);
  if (!visitorDigest) return described;
  try {
    const now = Date.now();
    // A password change or a risky sign-in revokes the device in the same request, just before the mail is written.
    const row = await env.DB.prepare(
      `SELECT label FROM trusted_devices WHERE user_id = ? AND visitor_digest = ? AND expires_at > ?
       AND (revoked_at IS NULL OR revoked_at >= ?) LIMIT 1`,
    ).bind(userId, visitorDigest, new Date(now).toISOString(), new Date(now - 60_000).toISOString()).first<{ label: string }>();
    const [state, name] = row ? ["등록된 기기", macName(oneLine(row.label, 80))] : ["등록되지 않은 기기", described];
    return name ? `${state} · ${name}` : state;
  } catch {
    return described;
  }
}

/** The browser a session was opened in. The token may be an unchecked cookie, so it only counts together with its user. */
export async function sessionVisitorDigest(env: Env, userId: string, sessionToken: string | null | undefined): Promise<string | null> {
  if (!sessionToken) return null;
  const bound = await env.DB.prepare("SELECT visitor_digest AS digest FROM session_network_bindings WHERE session_token = ? AND user_id = ? LIMIT 1")
    .bind(sessionToken, userId).first<{ digest: string | null }>().catch(() => null);
  if (bound?.digest) return bound.digest;
  try {
    const login = await env.DB.prepare(
      `SELECT visitor_digest AS digest FROM login_history WHERE user_id = ? AND session_token_hash = ? AND visitor_digest IS NOT NULL
       ORDER BY occurred_at DESC LIMIT 1`,
    ).bind(userId, await hashSessionToken(sessionToken)).first<{ digest: string }>();
    return login?.digest ?? null;
  } catch {
    return null;
  }
}
