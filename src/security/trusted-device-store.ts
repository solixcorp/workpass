import type { Env } from "../env";

export async function revokeTrustedDevices(
  env: Env,
  userId: string,
): Promise<number> {
  const result = await env.DB.prepare(
    `UPDATE trusted_devices SET revoked_at = ?
     WHERE user_id = ? AND revoked_at IS NULL RETURNING id`,
  )
    .bind(new Date().toISOString(), userId)
    .all();
  return result.results.length;
}

export async function revokeTrustedDevice(
  env: Env,
  userId: string,
  deviceId: string,
): Promise<boolean> {
  const result = await env.DB.prepare(
    `UPDATE trusted_devices SET revoked_at = ?
     WHERE id = ? AND user_id = ? AND revoked_at IS NULL RETURNING id`,
  )
    .bind(new Date().toISOString(), deviceId, userId)
    .first();
  return result !== null;
}

export async function revokeTrustedDeviceByDigest(
  env: Env,
  userId: string,
  visitorDigest: string,
): Promise<string | null> {
  const row = await env.DB.prepare(
    `SELECT id FROM trusted_devices
     WHERE user_id = ? AND visitor_digest = ? AND revoked_at IS NULL LIMIT 1`,
  ).bind(userId, visitorDigest).first<{ id: string }>();
  if (!row) return null;
  return await revokeTrustedDevice(env, userId, row.id) ? row.id : null;
}
