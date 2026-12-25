/**
 * Profile pictures in R2. A picture is an object under a random key; the
 * user's `"user"."image"` holds its absolute URL under this Worker's origin
 * (docs/design/profile-picture.md). Only the recognized URL shape is ever
 * served, released or deleted on a user's behalf: a value in `image` that does
 * not have it belongs to someone else and is left alone.
 *
 * Nothing here lists a bucket, deletes by prefix or deletes in bulk. Every
 * delete is `bucket.delete(<one key>)`.
 */

import type { Env } from "../env";

export const PICTURE_MAX_BYTES = 1_048_576;
/** The upload body limit: the picture plus room for the multipart framing. */
export const PICTURE_BODY_LIMIT = PICTURE_MAX_BYTES + 64 * 1024;

export type PictureType = "image/png" | "image/jpeg" | "image/webp";
export const PICTURE_TYPES: readonly string[] = ["image/png", "image/jpeg", "image/webp"];

export type PictureFailure = "invalid_body" | "empty" | "too_large" | "unsupported_type" | "not_found" | "conflict" | "storage_failed" | "storage_unavailable";

/** The status and message of each failure; a route adds the `reason` and any extra keys. */
export const PICTURE_ERRORS: Record<PictureFailure, { status: number; error: string }> = {
  invalid_body: { status: 400, error: "사진 파일을 보내 주세요." },
  empty: { status: 400, error: "빈 파일입니다." },
  too_large: { status: 413, error: "사진은 1MB 이하여야 합니다." },
  unsupported_type: { status: 400, error: "JPEG, PNG, WebP 사진만 올릴 수 있습니다." },
  not_found: { status: 404, error: "사용자를 찾을 수 없습니다." },
  conflict: { status: 409, error: "다른 변경과 겹쳤습니다. 다시 시도하세요." },
  storage_failed: { status: 500, error: "사진을 저장하지 못했습니다. 잠시 후 다시 시도하세요." },
  storage_unavailable: { status: 503, error: "사진 저장소가 설정되어 있지 않습니다." },
};

export function pictureFailure(reason: PictureFailure): Response {
  const { status, error } = PICTURE_ERRORS[reason];
  return Response.json({ error, reason }, { status });
}

/** The type of the leading bytes, or null. The declared type and file name are never read. */
export function sniffPictureType(bytes: Uint8Array): PictureType | null {
  const startsWith = (signature: number[]) => bytes.length >= signature.length && signature.every((byte, index) => bytes[index] === byte);
  if (startsWith([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return "image/png";
  if (startsWith([0xff, 0xd8, 0xff])) return "image/jpeg";
  if (bytes.length >= 12 && startsWith([0x52, 0x49, 0x46, 0x46]) && [0x57, 0x45, 0x42, 0x50].every((byte, index) => bytes[index + 8] === byte)) return "image/webp";
  return null;
}

const KEY = /^[0-9a-f]{32}$/;
const PATH = /^\/profile-picture\/([0-9a-f]{32})$/;

export const isPictureKey = (value: string): boolean => KEY.test(value);

/** The object key a stored value points at, whatever its origin, or null for any other value. */
export function pictureKeyOf(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let url: URL;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.username || url.password || url.search || url.hash) return null;
  return PATH.exec(url.pathname)?.[1] ?? null;
}

export function pictureUrl(env: Env, key: string): string {
  return `${new URL(env.AUTH_BASE_URL).origin}/profile-picture/${key}`;
}

/** The current-origin URL of a stored value that has the recognized shape, else null. */
export function recognizedPicture(env: Env, value: unknown): string | null {
  const key = pictureKeyOf(value);
  return key ? pictureUrl(env, key) : null;
}

const randomKey = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
};

/** Reads at most PICTURE_BODY_LIMIT bytes of the request body, stopping as soon as it is exceeded. */
async function readLimited(request: Request): Promise<Uint8Array<ArrayBuffer> | "too_large" | null> {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > PICTURE_BODY_LIMIT) {
      await reader.cancel().catch(() => {});
      return "too_large";
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return bytes;
}

/** Reads the `file` part of a multipart upload and checks it, returning the bytes and the sniffed type or the failure. */
export async function readPictureUpload(request: Request): Promise<{ bytes: Uint8Array; contentType: PictureType } | { failure: PictureFailure }> {
  const requestType = request.headers.get("content-type") ?? "";
  const collected = await readLimited(request);
  if (collected === "too_large") return { failure: "too_large" };
  if (!collected || !/^multipart\/form-data/i.test(requestType)) return { failure: "invalid_body" };
  const form = await new Response(collected, { headers: { "content-type": requestType } }).formData().catch(() => null);
  const file = form?.get("file");
  if (!(file instanceof File)) return { failure: "invalid_body" };
  if (file.size === 0) return { failure: "empty" };
  if (file.size > PICTURE_MAX_BYTES) return { failure: "too_large" };
  const bytes = new Uint8Array(await file.arrayBuffer());
  const contentType = sniffPictureType(bytes);
  return contentType ? { bytes, contentType } : { failure: "unsupported_type" };
}

const skipped = (key: string, reason: string) => console.warn("Profile picture cleanup skipped", { key, reason });

/** Deletes the object a previous value pointed at, only when this user uploaded it. A failure is logged and never fails the request. */
async function retire(bucket: R2Bucket, userId: string, previous: string | null): Promise<void> {
  const key = pictureKeyOf(previous);
  if (!key) return;
  let owner: string | undefined;
  try {
    const head = await bucket.head(key);
    if (!head) return;
    owner = head.customMetadata?.owner;
  } catch {
    return skipped(key, "head_failed");
  }
  if (owner !== userId) return skipped(key, "owner_mismatch");
  try {
    await bucket.delete(key);
  } catch {
    skipped(key, "delete_failed");
  }
}

async function discard(bucket: R2Bucket, key: string): Promise<void> {
  try { await bucket.delete(key); } catch { skipped(key, "delete_failed"); }
}

type StoreResult = { ok: true; picture: string } | { ok: false; reason: PictureFailure };

/** Stores a new picture for the user and retires the previous one. */
export async function storePicture(env: Env, userId: string, bytes: Uint8Array, contentType: PictureType): Promise<StoreResult> {
  const bucket = env.PROFILE_PICTURES;
  if (!bucket) return { ok: false, reason: "storage_unavailable" };
  const row = await env.DB.prepare('SELECT image FROM "user" WHERE id = ?').bind(userId).first<{ image: string | null }>();
  if (!row) return { ok: false, reason: "not_found" };
  const previous = row.image ?? null;
  const key = randomKey();
  try {
    await bucket.put(key, bytes, { httpMetadata: { contentType }, customMetadata: { owner: userId, uploadedAt: new Date().toISOString() } });
  } catch {
    return { ok: false, reason: "storage_failed" };
  }
  const url = pictureUrl(env, key);
  let changes: number;
  try {
    const result = await env.DB.prepare('UPDATE "user" SET image = ?, "updatedAt" = ? WHERE id = ? AND image IS ?')
      .bind(url, new Date().toISOString(), userId, previous).run();
    changes = result.meta.changes;
  } catch {
    // The write may or may not have landed; the row says which.
    let current: { image: string | null } | null;
    try {
      current = await env.DB.prepare('SELECT image FROM "user" WHERE id = ?').bind(userId).first<{ image: string | null }>();
    } catch {
      skipped(key, "ambiguous_write");
      return { ok: false, reason: "storage_failed" };
    }
    if (pictureKeyOf(current?.image) === key) {
      await retire(bucket, userId, previous);
      return { ok: true, picture: url };
    }
    await discard(bucket, key);
    return { ok: false, reason: "storage_failed" };
  }
  if (changes === 0) {
    await discard(bucket, key);
    return { ok: false, reason: "conflict" };
  }
  await retire(bucket, userId, previous);
  return { ok: true, picture: url };
}

/** For an account that is gone: the object goes too, if it is that user's. */
export async function discardPicture(env: Env, userId: string, previous: string | null): Promise<void> {
  if (env.PROFILE_PICTURES) await retire(env.PROFILE_PICTURES, userId, previous);
}

/** Clears the user's picture and retires the object it pointed at. Succeeds when there was none. */
export async function removePicture(env: Env, userId: string): Promise<{ ok: true } | { ok: false; reason: PictureFailure }> {
  const bucket = env.PROFILE_PICTURES;
  if (!bucket) return { ok: false, reason: "storage_unavailable" };
  const row = await env.DB.prepare('SELECT image FROM "user" WHERE id = ?').bind(userId).first<{ image: string | null }>();
  if (!row) return { ok: false, reason: "not_found" };
  const previous = row.image ?? null;
  if (previous === null) return { ok: true };
  let changes: number;
  try {
    const result = await env.DB.prepare('UPDATE "user" SET image = NULL, "updatedAt" = ? WHERE id = ? AND image IS ?')
      .bind(new Date().toISOString(), userId, previous).run();
    changes = result.meta.changes;
  } catch {
    return { ok: false, reason: "storage_failed" };
  }
  if (changes === 0) return { ok: false, reason: "conflict" };
  await retire(bucket, userId, previous);
  return { ok: true };
}
