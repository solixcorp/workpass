import { Hono } from "hono";
import { insertAuditEvent } from "../audit/store";
import type { Env } from "../env";
import { hmacSha256 } from "../hooks/inline-hooks";
import { requireSameOrigin } from "../security/authorization";
import { consumeBudgets, requestClientIp } from "../security/rate-budget";
import { deviceDetails } from "../users/device";
import { deviceModel, hintOf, parseHint } from "../users/device-model";
import { hashSessionToken } from "../users/login-history";
import { pretending, usable } from "./device-kind";
import {
  PAIRING_ATTEMPTS, PAIRING_CODE_BYTES, PAIRING_FINISH_MS, PAIRING_ROUND_MS, PAIRING_TTL_MS,
  pairingCode, pairingReadMessage,
  type PairingClaim, type PairingPhone, type PairingPlayback, type PairingRetryReason, type PairingStart, type ScreenSize,
} from "./pairing-contract";
import {
  changePairing, findPairing, LIVE, mayPairHere, PAIRING_COLUMNS, PAIRING_DUE,
  pairingError, roundOf, samePhone, sameRound, sameSecret, statusOf, terminalError, type PairingRow,
} from "./pairing-store";
import { authenticatePush, pushBody, touchPoints, type PushContext } from "./push-session";
import { base64url, publicKey, validDeviceSignature } from "./push-store";
import { mayEnrollFactor } from "./second-factor";
import { vapidKeys } from "./web-push";

const path = "/mfa/push/pairings";
export const pushPairingRoutes = new Hono<{ Bindings: Env }>();

pushPairingRoutes.use(`${path}/*`, async (c, next) => {
  c.header("Cache-Control", "no-store");
  await next();
});

async function gate(c: PushContext) {
  if (c.req.method !== "GET" && requireSameOrigin(c)) return pairingError("invalid_origin", 403);
  const auth = await authenticatePush(c);
  if (auth instanceof Response) return auth;
  return { ...auth, hash: await hashSessionToken(auth.token) };
}

async function budget(c: PushContext, action: string, userId: string, perUser: number, perIp: number, windowMs: number): Promise<Response | null> {
  const result = await consumeBudgets(c.env, [
    [`push_pairing:${action}:user:${userId}`, perUser, windowMs],
    [`push_pairing:${action}:ip:${requestClientIp(c.req.raw)}`, perIp, windowMs],
  ]);
  if (!result) return pairingError("unavailable", 503);
  return result.allowed ? null : pairingError("limit", 429, { "Retry-After": String(result.retryAfter) });
}

function audit(c: PushContext, userId: string, action: string, statements: D1PreparedStatement[],
  outcome: "success" | "failure" = "success") {
  return insertAuditEvent(c.env, {
    id: crypto.randomUUID(), actor_user_id: userId, target_user_id: userId,
    event_type: `mfa.push.pairing.${action}`, outcome, request_path: `/api${path}`,
  }, statements, { sql: "changes() = 1" });
}

// Only the starting session can resume and redraw the same QR. D1 holds the public id and mode.
async function qrFor(env: Env, id: string) {
  return base64url(new Uint8Array(await hmacSha256(env.AUTH_SECRET, `workpass:push-pairing-qr:v1:${id}`)));
}

async function startReply(env: Env, row: PairingRow): Promise<PairingStart> {
  const status = statusOf(row);
  return row.mode === "qr" ? { status, qr: await qrFor(env, row.id) } : { status };
}

function phoneOn(c: PushContext, touch: unknown) {
  const details = deviceDetails(c.req.header("user-agent"), { touchPoints: touchPoints(touch) });
  return usable(details.kind) && details.os && !pretending(c.req.raw.headers) ? details : null;
}

function screenOf(value: unknown): ScreenSize | null {
  const screen = value as Partial<ScreenSize> | null | undefined;
  const dimension = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value) && value >= 100 && value <= 4096;
  if (!dimension(screen?.width) || !dimension(screen?.height) || typeof screen.pixelRatio !== "number"
    || !Number.isFinite(screen.pixelRatio) || screen.pixelRatio < 0.5 || screen.pixelRatio > 8) return null;
  return { width: Math.min(screen.width, screen.height), height: Math.max(screen.width, screen.height), pixelRatio: screen.pixelRatio };
}

async function read(c: PushContext, userId: string): Promise<PairingRow | Response> {
  const row = await findPairing(c.env, c.req.param("id"));
  if (!row) return pairingError("not_found", 404);
  return row.user_id === userId ? row : pairingError("wrong_account", 403);
}

async function updated(c: PushContext, row: PairingRow, changes: number) {
  const current = await findPairing(c.env, row.id);
  if (!current) return pairingError("not_found", 404);
  return changes === 1 ? c.json(statusOf(current)) : terminalError(current) ?? pairingError("out_of_order", 409);
}

pushPairingRoutes.post(path, async (c) => {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const input = await pushBody(c);
  const details = deviceDetails(c.req.header("user-agent"), { touchPoints: touchPoints(input?.touchPoints) });
  // `pretending` is for the phone's side: here it would refuse Chrome on a Mac, which is a computer and says so.
  if (details.kind !== "computer" || !details.os) return pairingError("computer_only", 403);
  const limited = await budget(c, "start", auth.userId, 8, 90, 15 * 60_000); if (limited) return limited;
  if (!await mayEnrollFactor(c.env, auth.session)) return pairingError("mfa_required", 403);
  const mode = c.env.MFA_PUSH_COLOUR_CHECK === "on" ? "colour" : "qr";
  const now = Date.now(), id = crypto.randomUUID();
  const [, inserted] = await audit(c, auth.userId, "start", [
    c.env.DB.prepare(`UPDATE mfa_push_pairings SET state = 'expired', code = NULL
      WHERE user_id = ? AND ${PAIRING_DUE}`).bind(auth.userId, now, now),
    c.env.DB.prepare(`INSERT INTO mfa_push_pairings (id, user_id, pc_hash, mode, state, expires_at)
      SELECT ?, ?, ?, ?, 'waiting_phone', ? WHERE NOT EXISTS (SELECT 1 FROM mfa_push_pairings WHERE user_id = ? AND state IN (${LIVE}))`)
      .bind(id, auth.userId, auth.hash, mode, now + PAIRING_TTL_MS, auth.userId),
  ]);
  if (inserted?.meta.changes !== 1) {
    const mine = await c.env.DB.prepare(`SELECT ${PAIRING_COLUMNS} FROM mfa_push_pairings WHERE user_id = ? AND pc_hash = ? AND state IN (${LIVE})`)
      .bind(auth.userId, auth.hash).first<PairingRow>();
    return mine ? c.json(await startReply(c.env, mine)) : pairingError("live_pairing", 409);
  }
  return c.json(await startReply(c.env, (await findPairing(c.env, id))!), 201);
});

pushPairingRoutes.get(`${path}/current`, async (c) => {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const standalone = c.req.query("standalone") === "1";
  const phone = phoneOn(c, Number(c.req.query("touchPoints")));
  if (!standalone && (c.req.query("standalone") !== "0" || phone?.os !== "android")) return pairingError("standalone_required", 403);
  if (!phone) return pairingError("phone_only", 403);
  const now = Date.now();
  const row = await c.env.DB.prepare(`SELECT ${PAIRING_COLUMNS} FROM mfa_push_pairings WHERE user_id = ? AND pc_hash <> ?
    AND expires_at > ? AND (finish_expires_at IS NULL OR finish_expires_at > ?)
    AND state IN (${LIVE}, 'complete') AND (? = 1 OR mode = 'qr')
    AND (state = 'waiting_phone' OR (app_hash = ? AND phone_kind = ? AND phone_os = ?))
    ORDER BY CASE state WHEN 'complete' THEN 2 WHEN 'waiting_phone' THEN 1 ELSE 0 END, expires_at DESC LIMIT 1`)
    .bind(auth.userId, auth.hash, now, now, standalone ? 1 : 0, auth.hash, phone.kind, phone.os).first<PairingRow>();
  return c.json(row ? statusOf(row) : null);
});

pushPairingRoutes.post(`${path}/:id/claim`, async (c) => {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const input = await pushBody(c);
  if (!input) return pairingError("standalone_required", 403);
  const phone = phoneOn(c, input.touchPoints);
  if (!phone) return pairingError("phone_only", 403);
  let row = await read(c, auth.userId); if (row instanceof Response) return row;
  if (!mayPairHere(row.mode, phone, input.standalone)) return pairingError("standalone_required", 403);
  if (row.pc_hash === auth.hash || (row.app_hash && row.app_hash !== auth.hash)) return pairingError("wrong_session", 403);
  const terminal = terminalError(row); if (terminal) return terminal;
  if (row.app_hash && !samePhone(row, phone)) return pairingError("wrong_device", 403);
  const limited = await budget(c, "claim", auth.userId, 20, 150, 15 * 60_000); if (limited) return limited;
  if (row.mode === "qr" && (typeof input.qr !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(input.qr)
    || !sameSecret(await qrFor(c.env, row.id), input.qr))) {
    await insertAuditEvent(c.env, {
      id: crypto.randomUUID(), actor_user_id: auth.userId, target_user_id: auth.userId,
      event_type: "mfa.push.pairing.invalid_qr", outcome: "failure", request_path: `/api${path}`,
    });
    return pairingError("invalid_qr", 403);
  }
  const screen = screenOf(input.screen);
  const key = await publicKey(input.publicKeyJwk);
  if (!screen || !key) return pairingError("invalid_request", 400);
  if (!row.app_hash) {
    if (row.state !== "waiting_phone") return pairingError("out_of_order", 409);
    const phoneInfo: PairingPhone = {
      ...screen, kind: phone.kind as PairingPhone["kind"], os: phone.os!,
      model: deviceModel(c.req.header("user-agent"), {
        picked: phone.os === "ios" ? hintOf(c.req.raw.headers).picked : undefined,
        model: typeof input.model === "string" ? parseHint(encodeURIComponent(JSON.stringify({ model: input.model.slice(0, 40) }))).model : undefined,
        touch: touchPoints(input.touchPoints), screen: [screen.width, screen.height, screen.pixelRatio],
      }),
    };
    const now = Date.now(), isQr = row.mode === "qr";
    await audit(c, auth.userId, "claim", [changePairing(c.env, row, now,
      "state = ?, finish_expires_at = ?, phone_kind = ?, phone_os = ?, app_hash = ?, app_jwk = ?, app_thumbprint = ?, phone_json = ?",
      [isQr ? "verified" : "position", isQr ? now + PAIRING_FINISH_MS : null,
        phone.kind, phone.os, auth.hash, JSON.stringify(key.jwk), key.thumbprint, JSON.stringify(phoneInfo)])]);
    const current = await findPairing(c.env, row.id);
    if (!current) return pairingError("not_found", 404);
    if (current.app_hash && current.app_hash !== auth.hash) return pairingError("wrong_session", 403);
    const ended = terminalError(current); if (ended) return ended;
    if (!current.app_hash) return pairingError("out_of_order", 409);
    row = current;
  }
  if (key.thumbprint !== row.app_thumbprint || !samePhone(row, phone)) return pairingError("wrong_device", 403);
  const vapid = await vapidKeys(c.env);
  return c.json({ status: statusOf(row), notifications: vapid ? { publicKey: vapid.publicKey } : null } satisfies PairingClaim);
});

pushPairingRoutes.get(`${path}/:id`, async (c) => {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const row = await read(c, auth.userId); if (row instanceof Response) return row;
  if (row.pc_hash !== auth.hash && row.app_hash !== auth.hash) return pairingError("wrong_session", 403);
  return c.json(statusOf(row));
});

async function roundGate(c: PushContext, side: "pc" | "app" | "retry") {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const row = await read(c, auth.userId); if (row instanceof Response) return row;
  const pc = row.pc_hash === auth.hash;
  const app = row.app_hash === auth.hash;
  if (!(side === "retry" ? pc || app : side === "pc" ? pc : app)) return pairingError("wrong_session", 403);
  const terminal = terminalError(row); if (terminal) return terminal;
  if (row.mode !== "colour") return pairingError("out_of_order", 409);
  const input = await pushBody(c);
  const round = roundOf(input);
  if (!round) return pairingError("invalid_request", 400);
  if (!sameRound(row, round)) return pairingError("out_of_order", 409);
  return { row, round, input: input!, pc };
}

pushPairingRoutes.post(`${path}/:id/ready`, async (c) => {
  const gated = await roundGate(c, "app"); if (gated instanceof Response) return gated;
  const { row } = gated;
  if (row.state === "ready") return c.json(statusOf(row));
  if (row.state !== "position") return pairingError("out_of_order", 409);
  const changed = await changePairing(c.env, row, Date.now(), "state = 'ready'", []).run();
  return updated(c, row, changed.meta.changes);
});

pushPairingRoutes.post(`${path}/:id/play`, async (c) => {
  const gated = await roundGate(c, "pc"); if (gated instanceof Response) return gated;
  const { row, round } = gated;
  if (row.state !== "ready") return pairingError("out_of_order", 409);
  const now = Date.now(), roundExpiresAt = Math.min(now + PAIRING_ROUND_MS, row.expires_at);
  const bytes = crypto.getRandomValues(new Uint8Array(PAIRING_CODE_BYTES));
  // The three-bit tag wraps after four attempts. The signature binds the full attempt and round.
  const tag = ((round.attempt - 1) % 4) * 2 + round.round - 1;
  bytes[0] = (bytes[0]! & 0x1f) | (tag << 5);
  const code = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  const changed = await changePairing(c.env, row, now, "state = 'reading', code = ?, round_expires_at = ?", [code, roundExpiresAt]).run();
  if (changed.meta.changes !== 1) return updated(c, row, 0);
  return c.json({ ...round, code, now, roundExpiresAt } satisfies PairingPlayback);
});

async function failedRound(c: PushContext, row: PairingRow, reason: PairingRetryReason, now: number) {
  const exhausted = row.attempt >= PAIRING_ATTEMPTS;
  const [changed] = await audit(c, row.user_id, reason, [changePairing(c.env, row, now,
    "state = ?, attempt = ?, round = 1, round_expires_at = NULL, code = NULL, reason = ?",
    [exhausted ? "failed" : "position", exhausted ? row.attempt : row.attempt + 1, reason], reason === "moved")], "failure");
  return updated(c, row, changed!.meta.changes);
}

pushPairingRoutes.post(`${path}/:id/read`, async (c) => {
  const gated = await roundGate(c, "app"); if (gated instanceof Response) return gated;
  const { row, round, input } = gated;
  if (row.state !== "reading" || !row.round_expires_at || !row.app_jwk) return pairingError("out_of_order", 409);
  if (typeof input.code !== "string" || !pairingCode.test(input.code)) return pairingError("invalid_request", 400);
  const limited = await budget(c, "read", row.user_id, 25, 180, 15 * 60_000); if (limited) return limited;
  if (!await validDeviceSignature(JSON.parse(row.app_jwk), input.signature, pairingReadMessage(row.id, round, input.code))) {
    return pairingError("invalid_signature", 403);
  }
  const now = Date.now();
  if (now >= row.round_expires_at) return failedRound(c, row, "round_expired", now);
  if (!row.code) return pairingError("out_of_order", 409);
  if (!sameSecret(row.code, input.code)) return failedRound(c, row, "wrong_colours", now);
  if (row.round === 1) {
    const changed = await changePairing(c.env, row, now, "state = 'ready', round = 2, round_expires_at = NULL, code = NULL, reason = NULL", []).run();
    return updated(c, row, changed.meta.changes);
  }
  const [changed] = await audit(c, row.user_id, "verify", [changePairing(c.env, row, now,
    "state = 'verified', finish_expires_at = ?, round_expires_at = NULL, code = NULL, reason = NULL", [now + PAIRING_FINISH_MS])]);
  return updated(c, row, changed!.meta.changes);
});

pushPairingRoutes.post(`${path}/:id/retry`, async (c) => {
  const gated = await roundGate(c, "retry"); if (gated instanceof Response) return gated;
  const { row, input, pc } = gated;
  if ((input.reason !== undefined && input.reason !== "moved" && input.reason !== "unreadable")
    || (input.unreadable !== undefined && typeof input.unreadable !== "boolean")
    || (input.reason !== undefined && input.unreadable === true)) return pairingError("invalid_request", 400);
  const reason = input.reason ?? (input.unreadable ? "unreadable" : undefined);
  if (pc && reason !== "moved") return pairingError("wrong_session", 403);
  if (row.state !== "ready" && row.state !== "reading") return pairingError("out_of_order", 409);
  const now = Date.now();
  const timedOut = row.state === "reading" && row.round_expires_at !== null && now >= row.round_expires_at;
  if (!timedOut && !reason) return pairingError("out_of_order", 409);
  return failedRound(c, row, timedOut ? "round_expired" : reason === "moved" ? "moved" : "unreadable", now);
});

pushPairingRoutes.post(`${path}/:id/cancel`, async (c) => {
  const auth = await gate(c); if (auth instanceof Response) return auth;
  const row = await read(c, auth.userId); if (row instanceof Response) return row;
  if (row.pc_hash !== auth.hash && row.app_hash !== auth.hash) return pairingError("wrong_session", 403);
  if (row.state === "cancelled") return c.json(statusOf(row));
  const terminal = terminalError(row); if (terminal) return terminal;
  const now = Date.now();
  const [changed] = await audit(c, auth.userId, "cancel", [c.env.DB.prepare(`UPDATE mfa_push_pairings
    SET state = 'cancelled', code = NULL, round_expires_at = NULL
    WHERE id = ? AND state IN (${LIVE}) AND expires_at > ? AND (finish_expires_at IS NULL OR finish_expires_at > ?)`)
    .bind(row.id, now, now)]);
  return updated(c, row, changed!.meta.changes);
});
