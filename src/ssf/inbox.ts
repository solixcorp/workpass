import type { Inbox } from "./push";
import type { SetClaims } from "./set";

/** Each row is both the replay record and durable pending processing job. */
export async function ensureSsfInboxTable(db: D1Database): Promise<void> {
  await db.prepare(`CREATE TABLE IF NOT EXISTS ssf_inbox (
    stream_id TEXT NOT NULL, issuer TEXT NOT NULL, jti TEXT NOT NULL,
    token_hash TEXT NOT NULL, token TEXT NOT NULL, state TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (stream_id, issuer, jti)
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS ssf_inbox_pending_idx ON ssf_inbox (state, received_at)").run();
}

async function digest(token: string): Promise<string> {
  const value = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function createSsfInbox(db: D1Database): Inbox {
  return {
    async persist(streamId: string, claims: SetClaims, token: string) {
      if (!streamId || !claims.iss || !claims.jti) throw new Error("Invalid event identity");
      const hash = await digest(token);
      const result = await db.prepare(`INSERT INTO ssf_inbox
        (stream_id, issuer, jti, token_hash, token, state, received_at)
        VALUES (?, ?, ?, ?, ?, 'pending', ?) ON CONFLICT DO NOTHING`)
        .bind(streamId, claims.iss, claims.jti, hash, token, Math.floor(Date.now() / 1000)).run();
      if (!result.success || typeof result.meta?.changes !== "number") throw new Error("Inbox storage failed");
      if (result.meta.changes !== 1) {
        const existing = await db.prepare("SELECT token_hash, state FROM ssf_inbox WHERE stream_id = ? AND issuer = ? AND jti = ?")
          .bind(streamId, claims.iss, claims.jti).first<{ token_hash: string; state: string }>();
        if (!existing || existing.token_hash !== hash) throw new Error("Event identifier conflict");
        if (existing.state !== "pending") return "duplicate";
      }
      const eventType = Object.keys(claims.events)[0];
      if (eventType === "https://schemas.openid.net/secevent/caep/event-type/session-revoked" ||
          eventType === "https://schemas.openid.net/secevent/caep/event-type/credential-change") {
        const subject = claims.sub_id;
        const nested = subject.user && typeof subject.user === "object" ? subject.user as Record<string, unknown> : subject;
        const id = typeof nested.user_id === "string" ? nested.user_id : typeof nested.id === "string" ? nested.id : null;
        const email = typeof nested.email === "string" ? nested.email : null;
        if (id || email) {
          await db.batch([
            db.prepare('DELETE FROM "session" WHERE "userId" IN (SELECT id FROM "user" WHERE (? IS NOT NULL AND id = ?) OR (? IS NOT NULL AND lower(email) = lower(?))) AND EXISTS (SELECT 1 FROM ssf_inbox WHERE stream_id = ? AND issuer = ? AND jti = ? AND state = \'pending\')').bind(id, id, email, email, streamId, claims.iss, claims.jti),
            db.prepare("UPDATE ssf_inbox SET state = 'processed' WHERE stream_id = ? AND issuer = ? AND jti = ? AND state = 'pending'").bind(streamId, claims.iss, claims.jti),
          ]);
        }
      }
      return result.meta.changes === 1 ? "inserted" : "duplicate";
    },
  };
}

/** Prune processed rows past the retention window; pending rows are kept for
 * the (future) processing pipeline. */
export async function cleanupSsfInbox(db: D1Database, nowMs: number): Promise<void> {
  if (!Number.isSafeInteger(nowMs)) throw new Error("Invalid cleanup time");
  const horizon = Math.floor(nowMs / 1000) - 7 * 24 * 3600;
  await db.prepare("DELETE FROM ssf_inbox WHERE state != 'pending' AND received_at < ?").bind(horizon).run();
}
