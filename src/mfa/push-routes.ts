import { Hono } from "hono";
import type { Env } from "../env";
import { insertAuditEvent } from "../audit/store";
import { requireSameOrigin } from "../security/authorization";
import { satisfyPendingStepUpChallenges, sessionChallengeBlocks } from "../security/step-up";
import { deviceDetails } from "../users/device";
import { deviceLabel } from "../users/device-model";
import { notifySecurity } from "../users/notifications";
import { factorAdded, factorRemoved } from "../users/security-notices";
import { loginRequiresSecondFactor } from "./policy";
import { APPROVAL_DEVICE_REQUIRED } from "./app-methods";
import { sessionSatisfiesRequireMfa, type MfaCheckedSession } from "./second-factor";
import { base64url, decodeBase64url, findChallenge, provenDeviceKind, publicKey, randomNumber, verifyDeviceSignature } from "./push-store";
import { OPENING_HEADER, openingId } from "../access/app-opening-store";
import {
  deliverApprovalRequest, offerLine, placeOf, pushTo, requestsLeft, signInNotice, signInTarget, storedDeliveries, takeRequest,
  textablePhone, textsNeeded, usableDevices, usualVia, withinBudget, type ApprovalNotice,
} from "./approval-delivery";
import { answeringFrom, kindOf, mayApprove, mayApproveSql, pretending, usable } from "./device-kind";
import { pushEndpoint, subscriptionKeys, vapidKeys, type SubscriptionKeys } from "./web-push";
import { endOlderRequests, wasReplaced } from "./one-request";
import { hashSessionToken } from "../users/login-history";
import { authenticatePush as authenticate, pushBody as body, touchPoints, type PushContext as Ctx } from "./push-session";
import { pushPairingRoutes } from "./pairing-routes";
import { findPairing, mayPairHere, pairingError, samePhone, terminalError } from "./pairing-store";

export const pushMfaRoutes = new Hono<{ Bindings: Env }>();
pushMfaRoutes.route("/", pushPairingRoutes);
/**
 * Whether a session was opened by the password alone and still has to pass a second factor. The challenge
 * row is not enough: some sign-ins only get one when the client asks, and the daily cleanup removes lapsed ones.
 */
export async function owesSecondFactor(env: Env, session: MfaCheckedSession, token: string): Promise<boolean> {
  return await sessionChallengeBlocks(env, token) ||
    (await loginRequiresSecondFactor(env, session.user.id) && !await sessionSatisfiesRequireMfa(env, session));
}
const fail = (message: string, status: number) => Response.json({ error: message }, { status });
/** A computer, or a browser that says it is one: only phones and tablets approve (src/mfa/device-kind.ts). */
const phoneOnly = (message: string) => Response.json({ error: message, reason: "phone_only" }, { status: 403 });
/** Device names and where requests went are for a session past its own second factor. */
const owed = () => Response.json({ error: "Additional verification is required", reason: "mfa_required" }, { status: 403 });

interface DeviceListRow {
  id: string; label: string; createdAt: string; lastUsedAt: string | null;
  device_kind: string | null; device_os: string | null; device_browser: string | null; device_standalone: number | null; push: number;
}

/** A device as the pages see it: how it is told and where its key lives, never its endpoint. */
function shownDevice(row: DeviceListRow, sms: boolean) {
  const kind = kindOf(row);
  const push = row.push === 1 && usable(kind);
  return {
    id: row.id, label: row.label, createdAt: row.createdAt, lastUsedAt: row.lastUsedAt,
    kind, usable: usable(kind), os: row.device_os, browser: row.device_browser, standalone: row.device_standalone === 1,
    push, via: usualVia(kind, push, sms),
  };
}

const DEVICE_COLUMNS = `id, label, created_at AS createdAt, last_used_at AS lastUsedAt, device_kind, device_os, device_browser, device_standalone,
  (push_endpoint IS NOT NULL) AS push`;

pushMfaRoutes.get("/mfa/push/devices", async (c) => {
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  // The sign-in screen asks POST /mfa/push/offer instead, which names the devices only for that sign-in.
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return owed();
  const [rows, vapid, phone] = await Promise.all([
    c.env.DB.prepare(`SELECT ${DEVICE_COLUMNS} FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`).bind(auth.userId).all<DeviceListRow>(),
    vapidKeys(c.env),
    textablePhone(c.env, auth.userId).catch(() => null),
  ]);
  // Without the pair nothing is offered; `now` lets a browser with a wrong clock sign a time the server accepts.
  const devices = rows.results.map((row) => ({ ...row, push: vapid ? row.push : 0 }));
  const texts = phone !== null && textsNeeded(devices.map((row) => ({ kind: kindOf(row), push: row.push === 1 })));
  return c.json({
    devices: devices.map((row) => shownDevice(row, texts)),
    notifications: vapid ? { publicKey: vapid.publicKey } : null,
    now: new Date().toISOString(),
  });
});

/** What a browser subscribed with (`PushSubscription.toJSON()`), checked, or null. `said`: the endpoint as it spelled it. */
async function subscriptionOf(value: unknown): Promise<({ endpoint: string; said: string } & SubscriptionKeys) | null> {
  const input = value && typeof value === "object" ? value as Record<string, unknown> : null;
  const keys = input?.keys && typeof input.keys === "object" ? input.keys as Record<string, unknown> : null;
  const endpoint = pushEndpoint(input?.endpoint);
  const held = endpoint && keys ? await subscriptionKeys(keys.p256dh, keys.auth) : null;
  return endpoint && held ? { endpoint, said: input!.endpoint as string, ...held } : null;
}

/** One browser, one recipient: whoever turned it on last on this browser gets its notifications. */
const freeEndpoint = (env: Env, endpoint: string, keep: string) =>
  env.DB.prepare("UPDATE mfa_push_devices SET push_endpoint = NULL, push_p256dh = NULL, push_auth = NULL, push_saved_at = NULL WHERE push_endpoint = ? AND id <> ? AND EXISTS (SELECT 1 FROM mfa_push_devices WHERE id = ?)")
    .bind(endpoint, keep, keep);

/**
 * Registers this phone or tablet. Requests reach it as notifications, so while the server sends them a device comes
 * with its subscription, which a browser gives only once the person has allowed them: without one nothing is stored.
 */
pushMfaRoutes.post("/mfa/push/devices", async (c) => {
  if (requireSameOrigin(c)) return pairingError("invalid_origin", 403);
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c);
  // An iPad reads as a Mac; the touch points it reports tell it apart (a Mac has none).
  const details = deviceDetails(c.req.header("user-agent"), { touchPoints: touchPoints(input?.touchPoints) });
  // A Mac that reports touch points is taken for an iPad; one that sends client hints is not.
  if (!usable(details.kind) || pretending(c.req.raw.headers)) return phoneOnly("Only a phone or a tablet can be an approval device");
  const pairing = await findPairing(c.env, input?.pairingId);
  if (!pairing) return pairingError("pairing_required", 403);
  if (pairing.user_id !== auth.userId) return pairingError("wrong_account", 403);
  const sessionHash = await hashSessionToken(auth.token);
  if (pairing.app_hash !== sessionHash) return pairingError("wrong_session", 403);
  const terminal = terminalError(pairing); if (terminal) return terminal;
  if (pairing.state !== "verified") return pairingError("pairing_required", 403);
  if (!input || !mayPairHere(pairing.mode, details, input.standalone)) return pairingError("standalone_required", 403);
  const label = typeof input.label === "string" ? input.label.trim() : "";
  const key = await publicKey(input.publicKeyJwk);
  if (!label || label.length > 64 || !key) return pairingError("invalid_device", 400);
  if (!samePhone(pairing, details) || pairing.app_thumbprint !== key.thumbprint) return pairingError("wrong_device", 403);
  const told = await vapidKeys(c.env) ? await subscriptionOf(input?.subscription) : undefined;
  if (told === null) return pairingError("notifications_required", 400);
  // Added to an iPhone's home screen, WorkPass keeps storage apart from Safari's: a key there is that app's alone.
  const standalone = input.standalone ? 1 : 0;
  const id = pairing.id, now = Date.now(), createdAt = new Date(now).toISOString();
  try {
    const results = await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: auth.userId, target_user_id: auth.userId, event_type: "mfa.push.device.enroll", outcome: "success", request_path: "/api/mfa/push/devices", event_context: { approvalDeviceId: id } }, [
      c.env.DB.prepare(`INSERT INTO mfa_push_devices (id, user_id, label, public_key_jwk, key_thumbprint, created_at, device_kind, device_os, device_browser, device_standalone, push_endpoint, push_p256dh, push_auth, push_saved_at)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM mfa_push_devices WHERE user_id = ? AND revoked_at IS NULL) < 10
        AND EXISTS (SELECT 1 FROM mfa_push_pairings WHERE id = ? AND user_id = ? AND app_hash = ? AND app_thumbprint = ?
          AND state = 'verified' AND expires_at > ? AND finish_expires_at > ?) ON CONFLICT(key_thumbprint) DO NOTHING`)
        .bind(id, auth.userId, label, JSON.stringify(key.jwk), key.thumbprint, createdAt, details.kind, details.os, details.browser, standalone,
          told?.endpoint ?? null, told?.p256dh ?? null, told?.auth ?? null, told ? createdAt : null, auth.userId,
          id, auth.userId, sessionHash, key.thumbprint, now, now),
      c.env.DB.prepare("UPDATE mfa_push_pairings SET state = 'complete', app_jwk = NULL, finish_expires_at = NULL WHERE id = ? AND changes() = 1").bind(id),
    ], { sql: "changes() = 1" });
    if (!results[0]?.meta.changes) {
      const current = await findPairing(c.env, id);
      const terminal = current && terminalError(current); if (terminal) return terminal;
      if (!current || current.state !== "verified") return pairingError("pairing_required", 403);
      const duplicate = await c.env.DB.prepare("SELECT 1 FROM mfa_push_devices WHERE key_thumbprint = ?").bind(key.thumbprint).first();
      return pairingError(duplicate ? "device_key_exists" : "device_limit", 409);
    }
  } catch { return pairingError("unavailable", 503); }
  // It is registered either way: an older device left with the same endpoint is told twice at worst.
  if (told) await freeEndpoint(c.env, told.endpoint, id).run().catch(() => undefined);
  await notifySecurity(c.env, auth.userId, factorAdded(`승인 기기 · ${label}`));
  const phone = await textablePhone(c.env, auth.userId).catch(() => null);
  return c.json({ device: shownDevice({ id, label, createdAt, lastUsedAt: null, device_kind: details.kind, device_os: details.os, device_browser: details.browser, device_standalone: standalone, push: told ? 1 : 0 }, phone !== null) }, 201);
});

/** What a device signs to turn its notifications on again: its own, at a time within ten minutes of the server's. */
export const notificationsMessage = (deviceId: string, signedAt: number, subscription: { endpoint: string; p256dh: string; auth: string }): string =>
  `workpass:push-notify:v1:${deviceId}:on:${signedAt}:${subscription.endpoint}:${subscription.p256dh}:${subscription.auth}`;
/** What a device enrolled before its kind was kept signs to say what it is. */
export const detailsMessage = (deviceId: string, signedAt: number): string => `workpass:push-details:v1:${deviceId}:${signedAt}`;
const SIGNED_WITHIN_MS = 10 * 60_000;

/** The time a device signed, when it is close enough to now. */
function signedTime(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && Math.abs(Date.now() - value) <= SIGNED_WITHIN_MS ? value : null;
}

/** The checks routes about one's own device share: the page's own origin and a session that owes no second factor. */
async function ownDeviceGate(c: Ctx) {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return fail("Additional verification is required", 403);
  return auth;
}

/** The same, for notifications, which also need the VAPID pair. */
async function notificationsGate(c: Ctx) {
  const auth = await ownDeviceGate(c); if (auth instanceof Response) return auth;
  if (!await vapidKeys(c.env)) return fail("Notifications are not available", 404);
  return auth;
}

/**
 * A device enrolled before its kind, system and browser were kept fills them in once, from the browser that holds
 * its key: the "last known" of it. What is stored already is never replaced.
 */
pushMfaRoutes.post("/mfa/push/devices/:id/details", async (c) => {
  const auth = await ownDeviceGate(c); if (auth instanceof Response) return auth;
  const deviceId = c.req.param("id");
  const input = await body(c);
  const signedAt = signedTime(input?.signedAt);
  if (signedAt === null) return fail("Signed at another time", 400);
  const proof = await verifyDeviceSignature(c.env, auth.userId, deviceId, input?.signature, detailsMessage(deviceId, signedAt));
  if (proof === "no_device") return fail("Not found", 404);
  if (proof !== "valid") return fail("Invalid signature", 403);
  const details = deviceDetails(c.req.header("user-agent"), { touchPoints: touchPoints(input?.touchPoints) });
  const row = await c.env.DB.prepare(`UPDATE mfa_push_devices SET device_kind = COALESCE(device_kind, ?), device_os = COALESCE(device_os, ?),
      device_browser = COALESCE(device_browser, ?), device_standalone = COALESCE(device_standalone, ?)
    WHERE id = ? AND user_id = ? AND revoked_at IS NULL RETURNING ${DEVICE_COLUMNS}`)
    .bind(details.kind, details.os, details.browser, input?.standalone === true ? 1 : 0, deviceId, auth.userId).first<DeviceListRow>();
  if (!row) return fail("Not found", 404);
  const phone = await textablePhone(c.env, auth.userId).catch(() => null);
  return c.json({ device: shownDevice(row, phone !== null) });
});

pushMfaRoutes.put("/mfa/push/devices/:id/notifications", async (c) => {
  const auth = await notificationsGate(c); if (auth instanceof Response) return auth;
  const deviceId = c.req.param("id");
  const input = await body(c);
  const subscription = await subscriptionOf(input);
  const signedAt = signedTime(input?.signedAt);
  if (!subscription) return fail("Invalid subscription", 400);
  if (signedAt === null) return fail("Signed at another time", 400);
  const device = await c.env.DB.prepare("SELECT label, device_kind FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(deviceId, auth.userId).first<{ label: string; device_kind: string | null }>();
  if (!device) return fail("Not found", 404);
  // A computer approves nothing, so it is told nothing either.
  if (!usable(kindOf(device))) return phoneOnly("Only a phone or a tablet gets approval notifications");
  // The browser's own endpoint is the one signed: what the URL parser made of it may differ in spelling.
  const signed = notificationsMessage(deviceId, signedAt, { ...subscription, endpoint: subscription.said });
  const proof = await verifyDeviceSignature(c.env, auth.userId, deviceId, input?.signature, signed);
  if (proof === "no_device") return fail("Not found", 404);
  if (proof !== "valid") return fail("Invalid signature", 403);
  const now = new Date().toISOString();
  const [, saved] = await c.env.DB.batch([
    freeEndpoint(c.env, subscription.endpoint, deviceId),
    c.env.DB.prepare("UPDATE mfa_push_devices SET push_endpoint = ?, push_p256dh = ?, push_auth = ?, push_saved_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
      .bind(subscription.endpoint, subscription.p256dh, subscription.auth, now, deviceId, auth.userId),
  ]);
  if (!saved?.meta.changes) return fail("Not found", 404);
  return c.json({ push: true });
});

/** A notification that asks nothing, to see that it arrives. Counts against the same limit as the real ones. */
pushMfaRoutes.post("/mfa/push/devices/:id/notifications/test", async (c) => {
  const auth = await notificationsGate(c); if (auth instanceof Response) return auth;
  const device = await c.env.DB.prepare("SELECT id, push_endpoint, push_p256dh, push_auth FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(c.req.param("id"), auth.userId).first<{ id: string; push_endpoint: string | null; push_p256dh: string | null; push_auth: string | null }>();
  if (!device) return fail("Not found", 404);
  if (!device.push_endpoint) return c.json({ error: "Notifications are off for this device", reason: "off" }, 409);
  if (!await withinBudget(c.env, "push", auth.userId)) return c.json({ error: "Too many notifications", reason: "limit" }, 429);
  const result = await pushTo(c.env, device, {
    kind: "test", title: "WorkPass 알림이 켜져 있어요", body: "로그인 승인 요청이 오면 이렇게 알려 드려요.", url: "/security?view=push", expiresAt: null,
  }, 300);
  if (result === "sent") return c.json({ result });
  return c.json({ error: "The notification was not delivered", reason: result }, result === "gone" ? 410 : 502);
});

pushMfaRoutes.delete("/mfa/push/devices/:id", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  // What takes the place of the factor for sign-in does not do so here.
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return fail("Additional verification is required", 403);
  // Its notifications end with it.
  const result = await c.env.DB.prepare(`UPDATE mfa_push_devices SET revoked_at = ?, push_endpoint = NULL, push_p256dh = NULL, push_auth = NULL, push_saved_at = NULL
    WHERE id = ? AND user_id = ? AND revoked_at IS NULL RETURNING label`).bind(new Date().toISOString(), c.req.param("id"), auth.userId).first<{ label: string }>();
  if (!result) return fail("Not found", 404);
  await insertAuditEvent(c.env, { id: crypto.randomUUID(), actor_user_id: auth.userId, target_user_id: auth.userId, event_type: "mfa.push.device.revoke", outcome: "success", request_path: "/api/mfa/push/devices/:id" });
  await notifySecurity(c.env, auth.userId, factorRemoved(`승인 기기 · ${result.label}`));
  return c.json({ success: true });
});

/** The devices whose keys the asking browser holds: it cannot answer its own request, so they are not told. */
function heldHere(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((id): id is string => typeof id === "string" && id.length <= 64).slice(0, 10) : [];
}

/** "3분": a wait, rounded up to whole minutes. */
const minutes = (seconds: number) => `${Math.max(1, Math.ceil(seconds / 60))}분`;

/**
 * The method on this sign-in's own second-factor screen: whether there is one (no phone or tablet: none), where it
 * would go, and why it cannot be used just now. The only place a session still owing its second factor sees the
 * names of the devices, besides its own waiting screen.
 */
const SAME_APPROVAL_DEVICE = "요청을 보낸 기기에서는 승인할 수 없어요. 다른 등록 기기에서 승인하거나, 승인 기기가 한 대뿐이면 다른 기기에서 앱을 여세요.";

pushMfaRoutes.post("/mfa/push/offer", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c);
  const devices = await usableDevices(c.env, auth.userId);
  if (!devices.length) return c.json({ offer: null });
  const here = heldHere(input?.here);
  const others = devices.filter((device) => !here.includes(device.id));
  if (!others.length) return c.json({ offer: { line: "", unavailable: SAME_APPROVAL_DEVICE } });
  const [phone, vapid, wait] = await Promise.all([
    others.some((device) => kindOf(device) === "phone") ? textablePhone(c.env, auth.userId).catch(() => null) : null,
    vapidKeys(c.env),
    requestsLeft(c.env, auth.userId),
  ]);
  const told = others.map((device) => ({ label: device.label, kind: kindOf(device), push: vapid !== null && !!device.push_endpoint }));
  const texts = phone !== null && textsNeeded(told);
  const line = offerLine(told.map(({ label, kind, push }) => ({ label, via: usualVia(kind, push, texts) })));
  // Each by name, so the screen can send to the one in the person's hand.
  const choices = others.map((device) => ({ id: device.id, label: device.label, kind: kindOf(device) }));
  return c.json({ offer: { line, devices: choices, ...(wait > 0 ? { unavailable: `요청을 너무 많이 보냈어요. ${minutes(wait)} 뒤에 다시 쓸 수 있어요.` } : {}) } });
});

pushMfaRoutes.post("/mfa/push/challenges", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c); if (!input) return fail("Invalid request", 400);
  const contextLabel = typeof input.contextLabel === "string" ? input.contextLabel.trim().slice(0, 128) : "";
  // A computer enrolled before only phones and tablets could approve does not count.
  const devices = await usableDevices(c.env, auth.userId);
  if (!devices.length) return c.json({ error: APPROVAL_DEVICE_REQUIRED.message, reason: APPROVAL_DEVICE_REQUIRED.code }, 409);
  const here = heldHere(input.here);
  if (devices.every((device) => here.includes(device.id))) return c.json({ error: SAME_APPROVAL_DEVICE, reason: "same_approval_device" }, 409);
  // The one device the person chose to be told, when they chose. Any of theirs may still answer, as before.
  const chosen = typeof input.deviceId === "string" ? input.deviceId : undefined;
  if (chosen !== undefined && !devices.some((device) => device.id === chosen && !here.includes(device.id))) {
    return c.json({ error: "그 기기로는 보낼 수 없어요. 화면을 새로 고쳐 다시 고르세요.", reason: "device_unavailable" }, 409);
  }
  const opening = c.req.header(OPENING_HEADER);
  if (opening !== undefined && !openingId.test(opening)) return fail("Invalid app opening", 400);
  // Each request may text a phone: an account starts only so many.
  const wait = await takeRequest(c.env, auth.userId);
  if (wait > 0) return c.json({ error: "Too many requests", reason: "limit" }, 429, { "Retry-After": String(wait) });
  const options = new Set<number>(); while (options.size < 3) options.add(10 + randomNumber(90));
  const values = [...options], number = values[0]!;
  for (let i = values.length - 1; i > 0; i--) { const j = randomNumber(i + 1); [values[i], values[j]] = [values[j]!, values[i]!]; }
  const id = crypto.randomUUID(), createdAt = new Date().toISOString(), expiresAt = new Date(Date.now() + 180000).toISOString();
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const replaced = endOlderRequests(c.env, auth.userId, { signIn: id }, Date.parse(createdAt));
  if (opening !== undefined) {
    const [started] = await c.env.DB.batch([c.env.DB.prepare(`INSERT INTO mfa_push_challenges
      (id, user_id, session_token, correct_number, options_json, challenge_nonce, context_label, status, created_at, expires_at, app_opening_id)
      SELECT ?, user_id, session_token, ?, ?, ?, ?, 'pending', ?, ?, id FROM app_openings
      WHERE id = ? AND user_id = ? AND session_token = ? AND state = 'checked' AND expires_at > ?
        AND verified_method IS NULL AND instr(',' || offered_methods || ',', ',push,') > 0`)
      .bind(id, number, JSON.stringify(values), nonce, contextLabel, createdAt, expiresAt, opening, auth.userId, auth.token, Date.now()), ...replaced]);
    if (started!.meta.changes !== 1) return fail("Invalid app opening", 409);
  } else {
    await c.env.DB.batch([c.env.DB.prepare("INSERT INTO mfa_push_challenges (id, user_id, session_token, correct_number, options_json, challenge_nonce, context_label, status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)").bind(id, auth.userId, auth.token, number, JSON.stringify(values), nonce, contextLabel, createdAt, expiresAt), ...replaced]);
  }
  // The number stays on this screen. The devices are told only that a sign-in waits, and which one.
  const deliveries = await deliverApprovalRequest(c.env, { userId: auth.userId, notice: signInNotice(c.req.raw), target: signInTarget(c.env, id), skip: here, only: chosen });
  return c.json({ challengeId: id, number, expiresAt, deliveries }, 201);
});

interface PendingRow { id: string; options_json: string; challenge_nonce: string; context_label: string; created_at: string; expires_at: string; session_token: string; deliveries: string | null }
interface SignInRow { session_token_hash: string; user_agent: string | null; device_name: string | null; city: string | null; region: string | null; country: string | null }

/** Where each of these sign-ins comes from, as the sign-in history has it (recorded when its password was proven). */
async function signInsOf(env: Env, userId: string, tokens: string[]): Promise<Array<SignInRow | undefined>> {
  const hashes = await Promise.all(tokens.map((token) => hashSessionToken(token)));
  const history = await env.DB.prepare(`SELECT session_token_hash, user_agent, device_name, city, region, country FROM login_history
    WHERE user_id = ? AND session_token_hash IN (SELECT value FROM json_each(?)) ORDER BY occurred_at ASC`)
    .bind(userId, JSON.stringify(hashes)).all<SignInRow>().catch(() => ({ results: [] as SignInRow[] }));
  const byHash = new Map(history.results.map((entry) => [entry.session_token_hash, entry]));
  return hashes.map((hash) => byHash.get(hash));
}

pushMfaRoutes.get("/mfa/push/challenges/pending", async (c) => {
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const rows = await c.env.DB.prepare("SELECT id, options_json, challenge_nonce, context_label, created_at, expires_at, session_token, deliveries FROM mfa_push_challenges WHERE user_id = ? AND session_token <> ? AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 1").bind(auth.userId, auth.token, new Date().toISOString()).all<PendingRow>();
  // Where another sign-in comes from, and where it was sent, only for a session that is past its own second factor.
  const told = rows.results.length > 0 && !await owesSecondFactor(c.env, auth.session, auth.token);
  const origins = told ? await signInsOf(c.env, auth.userId, rows.results.map((row) => row.session_token)) : [];
  return c.json({ challenges: rows.results.map((r, index) => {
    const from = origins[index];
    return {
      id: r.id, options: JSON.parse(r.options_json), nonce: r.challenge_nonce, contextLabel: r.context_label, createdAt: r.created_at, expiresAt: r.expires_at,
      ...(told ? {
        origin: from ? { device: from.user_agent ? deviceLabel(from.user_agent, from.device_name) : null, location: { city: from.city, region: from.region, country: from.country } } : null,
        deliveries: storedDeliveries(r.deliveries),
      } : {}),
    };
  }) });
});

/**
 * Tell the devices again, from a browser that cannot approve ("다시 보내기"): under the same limits as the first
 * time, so a text goes out at most once a minute.
 */
pushMfaRoutes.post("/mfa/push/challenges/:id/resend", async (c) => {
  const auth = await ownDeviceGate(c); if (auth instanceof Response) return auth;
  const challenge = await findChallenge(c.env, c.req.param("id"), auth.userId);
  if (!challenge || challenge.session_token === auth.token) return fail("Not found", 404);
  if (challenge.status !== "pending" || challenge.expires_at <= new Date().toISOString()) return fail("Challenge unavailable", 409);
  const [from] = await signInsOf(c.env, auth.userId, [challenge.session_token]);
  const where = [from?.user_agent ? deviceLabel(from.user_agent, from.device_name) : "", placeOf(from)].filter(Boolean).join(" · ");
  const notice: ApprovalNotice = { ...signInNotice(c.req.raw), body: `${where || "다른 기기"}\n본인이 아니면 거절하세요.` };
  const deliveries = await deliverApprovalRequest(c.env, { userId: auth.userId, notice, target: signInTarget(c.env, challenge.id) });
  return c.json({ deliveries });
});

pushMfaRoutes.post("/mfa/push/challenges/:id/respond", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const input = await body(c);
  const signed = typeof input?.deviceId === "string" || typeof input?.signature === "string";
  if (!input || (input.action !== "approve" && input.action !== "deny")
    || (signed && (typeof input.deviceId !== "string" || typeof input.signature !== "string"))
    // Approving always takes the device's signature; turning down a sign-in does not.
    || (input.action === "approve" && (!signed || !Number.isInteger(input.selectedNumber) || (input.selectedNumber as number) < 10 || (input.selectedNumber as number) > 99))) return fail("Invalid response", 400);
  const challenge = await findChallenge(c.env, c.req.param("id"), auth.userId);
  if (!challenge) return fail("Not found", 404);
  if (challenge.session_token === auth.token) return fail("로그인을 요청한 기기에서는 답할 수 없어요. 이미 로그인한 다른 기기에서 답해 주세요.", 403);
  if (await owesSecondFactor(c.env, auth.session, auth.token)) return fail("이 기기에서 추가 인증을 먼저 마쳐야 답할 수 있어요.", 403);
  if (challenge.status !== "pending" || challenge.expires_at <= new Date().toISOString()) return fail("Challenge unavailable", 409);
  const deviceId = signed ? input.deviceId as string : null;
  const answering = answeringFrom(c.req.raw.headers);
  if (deviceId) {
    const device = await c.env.DB.prepare("SELECT public_key_jwk FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
      .bind(deviceId, auth.userId).first<{ public_key_jwk: string }>();
    if (!device) return fail("Not found", 404);
    const signature = decodeBase64url(input.signature as string);
    if (!signature || signature.length !== 64) return fail("Invalid signature", 403);
    let valid = false;
    try {
      const key = await crypto.subtle.importKey("jwk", JSON.parse(device.public_key_jwk), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const message = `workpass:push:v1:${challenge.id}:${input.action}:${input.action === "approve" ? input.selectedNumber : "deny"}:${challenge.challenge_nonce}`;
      valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(signature), new TextEncoder().encode(message));
    } catch { /* Invalid key or signature. */ }
    if (!valid) return fail("Invalid signature", 403);
    if (input.action === "approve") {
      const kind = await provenDeviceKind(c.env, auth.userId, deviceId, c.req.header("user-agent"));
      if (!kind) return fail("Not found", 404);
      if (!mayApprove(kind, answering)) return phoneOnly("휴대폰이나 태블릿에서만 승인할 수 있어요. 이 기기로는 거절만 할 수 있어요.");
    }
  }
  const status = input.action === "approve" && input.selectedNumber === challenge.correct_number ? "approved" : "denied";
  const now = new Date().toISOString();
  // Both refusals above are repeated here: the answer and the state it depends on are one statement. An approval
  // (a wrong number too) needs a phone or tablet answering from a browser that says it is one.
  const device = input.action === "approve"
    ? { sql: ` AND EXISTS (SELECT 1 FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND ${mayApproveSql("?")})`, args: [deviceId, auth.userId, answering, answering] }
    : deviceId ? { sql: " AND EXISTS (SELECT 1 FROM mfa_push_devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL)", args: [deviceId, auth.userId] }
      : { sql: "", args: [] };
  const statements = [c.env.DB.prepare(`UPDATE mfa_push_challenges SET status = ?, approved_device_id = ?, decided_at = ? WHERE id = ? AND user_id = ? AND status = 'pending' AND expires_at > ?${device.sql}
      AND session_token <> ? AND NOT EXISTS (SELECT 1 FROM session_step_up_requirements WHERE session_token = ? AND satisfied_at IS NULL)`)
    .bind(status, status === "approved" ? deviceId : null, now, challenge.id, auth.userId, now, ...device.args, auth.token, auth.token)];
  if (status === "approved") statements.push(c.env.DB.prepare(`INSERT INTO session_mfa_proofs (session_token, user_id, verified_at, methods)
    SELECT ?, ?, ?, 'push' WHERE changes() = 1
    ON CONFLICT (session_token) DO UPDATE SET methods = CASE WHEN session_mfa_proofs.user_id != excluded.user_id THEN excluded.methods WHEN instr(',' || session_mfa_proofs.methods || ',', ',push,') > 0 THEN session_mfa_proofs.methods ELSE session_mfa_proofs.methods || ',push' END, user_id = excluded.user_id, verified_at = excluded.verified_at`).bind(challenge.session_token, auth.userId, now),
    c.env.DB.prepare(`INSERT INTO session_mfa_method_proofs (session_token, user_id, method, verified_at)
      SELECT ?, ?, 'push', ? WHERE changes() = 1 ON CONFLICT(session_token, method) DO UPDATE SET
      user_id = excluded.user_id, verified_at = max(verified_at, excluded.verified_at)`).bind(challenge.session_token, auth.userId, Date.parse(now)),
    c.env.DB.prepare(`UPDATE app_openings SET verified_method = 'push' WHERE changes() = 1
      AND id = (SELECT app_opening_id FROM mfa_push_challenges WHERE id = ?) AND user_id = ? AND session_token = ?
      AND state = 'checked' AND expires_at > ? AND verified_method IS NULL AND instr(',' || offered_methods || ',', ',push,') > 0`)
      .bind(challenge.id, auth.userId, challenge.session_token, Date.parse(now)));
  const results = await c.env.DB.batch(statements);
  if (!results[0]?.meta.changes) return fail("Challenge unavailable", 409);
  if (status === "approved") {
    await satisfyPendingStepUpChallenges(c.env, auth.userId, challenge.session_token);
    await c.env.DB.prepare("UPDATE mfa_push_devices SET last_used_at = ? WHERE id = ? AND user_id = ?").bind(now, deviceId, auth.userId).run();
  }
  return c.json({ status });
});

pushMfaRoutes.post("/mfa/push/challenges/:id/poll", async (c) => {
  const origin = requireSameOrigin(c); if (origin) return origin;
  const auth = await authenticate(c); if (auth instanceof Response) return auth;
  const challenge = await findChallenge(c.env, c.req.param("id"), auth.userId);
  if (!challenge || challenge.session_token !== auth.token) return fail("Not found", 404);
  const status = challenge.status === "pending" && challenge.expires_at <= new Date().toISOString() ? "expired" : challenge.status;
  if (status === "approved") await satisfyPendingStepUpChallenges(c.env, auth.userId, auth.token);
  // Corrected once a provider has answered: a text or notification that did not go out is no longer claimed.
  const deliveries = storedDeliveries(challenge.deliveries);
  return c.json({ status, ...(wasReplaced(challenge) ? { replaced: true } : {}), ...(deliveries ? { deliveries } : {}) });
});
