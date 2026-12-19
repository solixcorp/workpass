/**
 * Public profile picture serving: `GET /profile-picture/{key}`. The key is
 * 32 random hex characters and the only thing the path carries; no session is
 * read and nothing about the owner is sent. Whatever the object claims to be,
 * only PNG, JPEG and WebP are served, with headers that keep a browser from
 * treating the body as anything but an image.
 */

import { Hono } from "hono";
import type { Env } from "../env";
import { PICTURE_TYPES, isPictureKey } from "./picture";

export const pictureRoutes = new Hono<{ Bindings: Env }>();

pictureRoutes.get("/profile-picture/:key", async (context) => {
  const notFound = () => new Response(JSON.stringify({ error: "Not found" }), {
    status: 404,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
  const key = context.req.param("key");
  const bucket = context.env.PROFILE_PICTURES;
  if (!key || !isPictureKey(key) || !bucket) return notFound();
  const object = await bucket.get(key);
  const contentType = object?.httpMetadata?.contentType;
  if (!object || !contentType || !PICTURE_TYPES.includes(contentType)) {
    await object?.body?.cancel().catch(() => {});
    return notFound();
  }
  return new Response(object.body, {
    status: 200,
    headers: {
      "Content-Type": contentType,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "public, max-age=31536000, immutable",
      "Cross-Origin-Resource-Policy": "cross-origin",
    },
  });
});
