import { afterResponse, auditRequestContext } from "../audit/request-context";
import type { Env } from "../env";
import { APP_RECORD_RETENTION_MS, appActivityTargetExists } from "./disclosures";

export type AppActivity = {
  userId: string;
  subject: string;
  kind: "opening" | "authorization" | "issuance" | "autofill";
  method: string;
  reason?: string;
  serverRequest?: boolean;
  registrySlug?: boolean;
};

export function recordAppActivity(env: Env, activity: AppActivity): void {
  const request = auditRequestContext.getStore();
  const at = new Date().toISOString();
  const { userId, kind, method, reason, serverRequest } = activity;
  void afterResponse(async () => {
    let subject = activity.subject;
    if (activity.registrySlug) {
      const app = await env.DB.prepare("SELECT id FROM applications WHERE slug = ?").bind(subject.slice(4)).first<{ id: string }>();
      if (!app) return;
      subject = `app:${app.id}`;
    }
    await env.DB.prepare(`INSERT INTO app_activity_events
      (id, subject, user_id, kind, method, reason, occurred_at, ip, country, region, city, device)
      SELECT ?2, ?1, id, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM "user" WHERE id = ? AND (${appActivityTargetExists(subject)})`)
      .bind(subject, crypto.randomUUID(), kind, method, reason ?? null, at,
        serverRequest ? null : request?.ip ?? null, serverRequest ? null : request?.geo?.country ?? null,
        serverRequest ? null : request?.geo?.region ?? null, serverRequest ? null : request?.geo?.city ?? null,
        serverRequest ? null : request?.device ?? null, userId).run();
  });
}

export async function cleanupAppActivity(env: Env, now: number): Promise<void> {
  const cutoff = now - APP_RECORD_RETENTION_MS;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM app_disclosures WHERE last_at <= ?").bind(cutoff),
    env.DB.prepare("DELETE FROM app_activity_events WHERE occurred_at < ?").bind(new Date(cutoff).toISOString()),
  ]);
}
