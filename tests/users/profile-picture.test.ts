import { afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { DOMParser } from "@xmldom/xmldom";
import mod from "../../src/index";
import type { Env } from "../../src/env";
import { invalidateSettings } from "../../src/settings/store";
import { createTestD1 } from "../test-d1";
import { TestR2 } from "../helpers/test-r2";
import { buildCertificateDer, derToPem, fromBase64Url } from "../saml/saml-x509";
import { ASSERTION_NS, createIdp, verifyAsServiceProvider } from "../saml/signature-verifier";

/** Profile pictures: upload, serving, replace and remove, the self-service lock, and release to SAML. */

const ORIGIN = "http://127.0.0.1:8787";
const PASSWORD = "Picture-7d9Kpw9zL2xQ";
const LOCK_KEY = "profile.self_edit_picture";
const KEY_PATTERN = /^[0-9a-f]{32}$/;
const URL_PATTERN = new RegExp(`^${ORIGIN}/profile-picture/[0-9a-f]{32}$`);
const MESSAGES = {
  invalid_body: "사진 파일을 보내 주세요.",
  empty: "빈 파일입니다.",
  too_large: "사진은 1MB 이하여야 합니다.",
  unsupported_type: "JPEG, PNG, WebP 사진만 올릴 수 있습니다.",
  conflict: "다른 변경과 겹쳤습니다. 다시 시도하세요.",
  storage_failed: "사진을 저장하지 못했습니다. 잠시 후 다시 시도하세요.",
  storage_unavailable: "사진 저장소가 설정되어 있지 않습니다.",
  field_locked: "프로필 사진은 관리자가 관리하므로 직접 바꿀 수 없습니다.",
  settings_unavailable: "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.",
};

const padded = (head: number[], total = 64) => { const out = new Uint8Array(total); out.set(head); for (let i = head.length; i < total; i++) out[i] = (i * 7) & 0xff; return out; };
const PNG_HEAD = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const JPEG_HEAD = [0xff, 0xd8, 0xff, 0xe0];
const WEBP_HEAD = [0x52, 0x49, 0x46, 0x46, 0x24, 0, 0, 0, 0x57, 0x45, 0x42, 0x50];
const PNG = padded(PNG_HEAD);
const JPEG = padded(JPEG_HEAD);
const WEBP = padded(WEBP_HEAD);
const GIF = padded([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]);
const SVG = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>');
const TEXT = new TextEncoder().encode("this is not a picture at all");

const form = (bytes: Uint8Array, type = "image/png", name = "photo.png") => {
  const data = new FormData();
  data.set("file", new File([bytes], name, { type }));
  return data;
};

interface Hooks {
  log: string[];
  failSettingsRead: boolean;
  imageUpdate: "ok" | "throw_before" | "commit_then_throw";
  rereadFailsAfterThrow: boolean;
  beforeImageUpdate: (() => void) | null;
  updateThrown: boolean;
}

function harness(label: string, options: { bucket?: TestR2 | null; extra?: Record<string, unknown> } = {}) {
  const { db, sqlite } = createTestD1();
  const bucket = options.bucket === undefined ? new TestR2() : options.bucket;
  const hooks: Hooks = { log: [], failSettingsRead: false, imageUpdate: "ok", rereadFailsAfterThrow: false, beforeImageUpdate: null, updateThrown: false };
  const wrap = (statement: any, sql: string): any => new Proxy(statement, {
    get(target, key) {
      if (key === "bind") return (...args: unknown[]) => wrap(target.bind(...args), sql);
      if (key === "run" || key === "first" || key === "all" || key === "raw") {
        return async (...args: unknown[]) => {
          hooks.log.push(sql);
          if (hooks.failSettingsRead && /FROM app_settings WHERE key IN/.test(sql)) throw new Error("D1_ERROR: database is locked");
          if (hooks.updateThrown && hooks.rereadFailsAfterThrow && /^SELECT image FROM "user"/.test(sql)) throw new Error("D1_ERROR: database is locked");
          if (/^UPDATE "user" SET image = /.test(sql)) {
            hooks.beforeImageUpdate?.();
            if (hooks.imageUpdate === "throw_before") { hooks.updateThrown = true; throw new Error("D1_ERROR: network connection lost"); }
            const result = await target[key](...args);
            if (hooks.imageUpdate === "commit_then_throw") { hooks.updateThrown = true; throw new Error("D1_ERROR: network connection lost"); }
            return result;
          }
          return target[key](...args);
        };
      }
      const value = target[key];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const guarded = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql);
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  }) as D1Database;
  const env = {
    DB: guarded, AUTH_SECRET: "detail-secret-0123456789abcdef-0123456789abc", AUTH_BASE_URL: ORIGIN,
    ENABLE_MIGRATIONS: "true", MIGRATION_TOKEN: "migration-token-0123456789abcdef-0123456789",
    ENABLE_ADMIN_BOOTSTRAP: "true", ADMIN_BOOTSTRAP_TOKEN: "bootstrap-token-0123456789abcdef-0123456789",
    ALLOW_PLAINTEXT_PASSWORD_LOGIN: "true",
    AEAD_SEALING_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))),
    ...(bucket ? { PROFILE_PICTURES: bucket.asBucket() } : {}),
    ...(options.extra ?? {}),
  } as unknown as Env;

  type Init = { method?: string; body?: unknown; form?: FormData; raw?: BodyInit; headers?: Record<string, string>; origin?: string | null; anonymous?: boolean };
  function client() {
    const jar = new Map<string, string>();
    return async function call(path: string, init: Init = {}) {
      const headers: Record<string, string> = { ...(init.headers ?? {}) };
      if (jar.size && !init.anonymous) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
      const method = init.method ?? "GET";
      if (method !== "GET" && method !== "HEAD" && init.origin !== null) headers.Origin = init.origin ?? ORIGIN;
      if (init.body !== undefined) headers["Content-Type"] = "application/json";
      const body = init.form ?? init.raw ?? (init.body === undefined ? undefined : JSON.stringify(init.body));
      const response = await mod.fetch(new Request(`${ORIGIN}${path}`, { method, headers, redirect: "manual", body, ...(init.raw ? { duplex: "half" } : {}) } as RequestInit),
        env, { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext);
      for (const cookie of response.headers.getSetCookie()) {
        const pair = cookie.split(";")[0]!; const i = pair.indexOf("=");
        if (i <= 0) continue;
        const value = pair.slice(i + 1);
        if (value === "") jar.delete(pair.slice(0, i)); else jar.set(pair.slice(0, i), value);
      }
      return response;
    };
  }
  const json = async (response: Response) => (await response.json()) as any;
  const admin = client();
  const ana = client();
  const ids = { admin: "", ana: "" };
  async function bootstrap() {
    expect((await admin("/_internal/migrate", { method: "POST", headers: { Authorization: `Bearer ${env.MIGRATION_TOKEN}` } })).status).toBe(200);
    ids.admin = (await json(await admin("/api/admin/bootstrap", {
      method: "POST", headers: { Authorization: `Bearer ${env.ADMIN_BOOTSTRAP_TOKEN}` },
      body: { email: `admin@${label}.test`, name: "Admin", username: `${label}admin`, password: PASSWORD },
    }))).user.id;
    expect((await admin("/api/auth/sign-in/username", { method: "POST", body: { username: `${label}admin`, password: PASSWORD } })).status).toBe(200);
    const created = await admin("/api/auth/admin/create-user", { method: "POST", body: { email: `ana@${label}.test`, name: "Ana", password: PASSWORD } });
    expect(created.status).toBe(200);
    ids.ana = (await json(created)).user.id;
    expect((await ana("/api/auth/sign-in/email", { method: "POST", body: { email: `ana@${label}.test`, password: PASSWORD } })).status).toBe(200);
  }
  const imageOf = async (id: string) => (await db.prepare('SELECT image FROM "user" WHERE id = ?').bind(id).first<{ image: string | null }>())!.image;
  const setImage = (id: string, image: string | null) => db.prepare('UPDATE "user" SET image = ? WHERE id = ?').bind(image, id).run();
  const selfPost = (bytes: Uint8Array, type?: string, name?: string) => ana("/api/me/picture", { method: "POST", form: form(bytes, type, name) });
  const adminPost = (id: string, bytes: Uint8Array, type?: string, name?: string) => admin(`/api/admin/users/${id}/picture`, { method: "POST", form: form(bytes, type, name) });
  const setting = (value: string) => admin(`/api/admin/settings/${LOCK_KEY}`, { method: "PUT", body: { value } });
  const resetSetting = async () => { await admin(`/api/admin/settings/${LOCK_KEY}`, { method: "DELETE" }); invalidateSettings(env); };
  const auditRows = (type: string) => db.prepare("SELECT outcome, actor_user_id AS actor, target_user_id AS target, event_context AS context FROM audit_events WHERE event_type = ? AND outcome != 'started' ORDER BY log_pos").bind(type).all<{ outcome: string; actor: string; target: string; context: string | null }>().then((r) => r.results);
  return { db, sqlite, env, bucket, hooks, client, admin, ana, ids, json, bootstrap, imageOf, setImage, selfPost, adminPost, setting, resetSetting, auditRows };
}

const keyOf = (url: string) => url.slice(url.lastIndexOf("/") + 1);
const objectsOf = (bucket: TestR2) => [...bucket.objects.keys()].sort();

describe("profile pictures", () => {
  const h = harness("pic");
  const { bucket, hooks, json, ids, imageOf, setImage, selfPost, adminPost } = h;
  const b = bucket!;
  let warn: ReturnType<typeof spyOn>;

  beforeAll(async () => { await h.bootstrap(); });
  afterEach(async () => {
    warn?.mockRestore();
    hooks.imageUpdate = "ok"; hooks.rereadFailsAfterThrow = false; hooks.updateThrown = false; hooks.beforeImageUpdate = null;
    b.failPut = false; b.failHead = false; b.failDelete = false;
    await h.resetSetting();
    await setImage(ids.ana, null);
    b.objects.clear(); b.calls.length = 0; hooks.log.length = 0;
  });
  const watchWarnings = () => { warn = spyOn(console, "warn").mockImplementation(() => {}); return warn; };
  const cleanupWarnings = () => warn.mock.calls.filter((call: unknown[]) => call[0] === "Profile picture cleanup skipped");

  test("1. a JPEG, a PNG and a WebP each upload with 200; the object holds the exact bytes, type, owner and time, and the row holds the URL", async () => {
    for (const [bytes, type] of [[JPEG, "image/jpeg"], [PNG, "image/png"], [WEBP, "image/webp"]] as const) {
      const response = await selfPost(bytes, type, "x");
      expect(response.status).toBe(200);
      const { picture } = await json(response);
      expect(picture).toMatch(URL_PATTERN);
      expect(await imageOf(ids.ana)).toBe(picture);
      const stored = b.objects.get(keyOf(picture))!;
      expect([...stored.bytes]).toEqual([...bytes]);
      expect(stored.httpMetadata.contentType).toBe(type);
      expect(stored.customMetadata.owner).toBe(ids.ana);
      expect(new Date(stored.customMetadata.uploadedAt!).toISOString()).toBe(stored.customMetadata.uploadedAt!);
      expect(Object.keys(stored.customMetadata).sort()).toEqual(["owner", "uploadedAt"]);
    }
    // One object at a time: each upload retired the one before.
    expect(b.objects.size).toBe(1);
    // The administrator route stores the same way, for another user, and audits type and size but never the key.
    const response = await adminPost(ids.admin, PNG);
    expect(response.status).toBe(200);
    const { picture } = await json(response);
    expect(await imageOf(ids.admin)).toBe(picture);
    expect(b.objects.get(keyOf(picture))!.customMetadata.owner).toBe(ids.admin);
    const audited = await h.auditRows("identity.user.picture_update");
    expect(audited.at(-1)).toMatchObject({ outcome: "success", actor: ids.admin, target: ids.admin });
    expect(JSON.parse(audited.at(-1)!.context!)).toMatchObject({ contentType: "image/png", size: PNG.length });
    expect(audited.at(-1)!.context).not.toContain(keyOf(picture));
    const own = await h.auditRows("identity.user.self_picture_update");
    expect(own.length).toBe(3);
    expect(own[0]).toMatchObject({ outcome: "success", actor: ids.ana, target: ids.ana });
    await adminPost(ids.admin, PNG).then(() => h.admin(`/api/admin/users/${ids.admin}/picture`, { method: "DELETE" }));
    b.objects.clear();
  });

  test("1. a file of exactly 1 MiB is accepted", async () => {
    expect((await selfPost(padded(PNG_HEAD, 1_048_576))).status).toBe(200);
  });

  test("2. PNG bytes declared image/jpeg with the name a.jpg are stored as image/png", async () => {
    const { picture } = await json(await selfPost(PNG, "image/jpeg", "a.jpg"));
    expect(b.objects.get(keyOf(picture))!.httpMetadata.contentType).toBe("image/png");
  });

  test("3. text declared image/png, an SVG and a GIF each get 400 unsupported_type and store nothing", async () => {
    for (const [bytes, type, name] of [[TEXT, "image/png", "a.png"], [SVG, "image/svg+xml", "a.svg"], [GIF, "image/gif", "a.gif"], [padded([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x41, 0x56, 0x45]), "image/webp", "a.webp"], [padded([0x89, 0x50]).slice(0, 5), "image/png", "short.png"]] as const) {
      for (const response of [await selfPost(bytes, type, name), await adminPost(ids.ana, bytes, type, name)]) {
        expect(response.status).toBe(400);
        expect(await json(response)).toEqual({ error: MESSAGES.unsupported_type, reason: "unsupported_type" });
      }
    }
    expect(b.objects.size).toBe(0);
    expect(await imageOf(ids.ana)).toBeNull();
  });

  test("4. sizes and shapes: 1 MiB + 1 is 413, an unbounded stream is cut off, an empty file and a missing file are 400", async () => {
    const tooLarge = await selfPost(padded(PNG_HEAD, 1_048_577));
    expect(tooLarge.status).toBe(413);
    expect(await json(tooLarge)).toEqual({ error: MESSAGES.too_large, reason: "too_large" });
    expect((await h.admin(`/api/admin/users/${ids.ana}/picture`, { method: "POST", form: form(padded(PNG_HEAD, 1_048_577)) })).status).toBe(413);

    const stream = (pulls: { n: number }, total = 64 * 1024 * 1024) => {
      let sent = 0;
      return new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sent >= total) return controller.close();
          sent += 65_536; pulls.n += 1;
          controller.enqueue(new Uint8Array(65_536));
        },
      }, { highWaterMark: 0 });
    };
    const type = "multipart/form-data; boundary=----x";
    const noLength = { n: 0 };
    const unbounded = await h.ana("/api/me/picture", { method: "POST", raw: stream(noLength), headers: { "Content-Type": type } });
    expect(unbounded.status).toBe(413);
    expect((await json(unbounded)).reason).toBe("too_large");
    // 1,114,112 bytes are 17 chunks of 64 KiB; the reader stops right after the limit is crossed.
    expect(noLength.n).toBeLessThanOrEqual(20);
    const lying = { n: 0 };
    const falseLength = await h.ana("/api/me/picture", { method: "POST", raw: stream(lying), headers: { "Content-Type": type, "Content-Length": "100" } });
    expect(falseLength.status).toBe(413);
    expect(lying.n).toBeLessThanOrEqual(20);
    expect(b.objects.size).toBe(0);

    const empty = await selfPost(new Uint8Array(0));
    expect(empty.status).toBe(400);
    expect(await json(empty)).toEqual({ error: MESSAGES.empty, reason: "empty" });
    const noFile = new FormData(); noFile.set("other", "x");
    const missing = await h.ana("/api/me/picture", { method: "POST", form: noFile });
    expect(missing.status).toBe(400);
    expect(await json(missing)).toEqual({ error: MESSAGES.invalid_body, reason: "invalid_body" });
    const asText = new FormData(); asText.set("file", "not a file");
    expect((await json(await h.ana("/api/me/picture", { method: "POST", form: asText }))).reason).toBe("invalid_body");
    const asJson = await h.ana("/api/me/picture", { method: "POST", body: { file: "x" } });
    expect(asJson.status).toBe(400);
    expect((await json(asJson)).reason).toBe("invalid_body");
    expect((await json(await h.ana("/api/me/picture", { method: "POST", raw: "plain", headers: { "Content-Type": "text/plain" } }))).reason).toBe("invalid_body");
    const garbled = await h.ana("/api/me/picture", { method: "POST", raw: "--nothing", headers: { "Content-Type": type } });
    expect(garbled.status).toBe(400);
    expect(b.objects.size).toBe(0);
    expect(await imageOf(ids.ana)).toBeNull();
  });

  test("5. the public GET serves the bytes with the picture headers and nothing that names the owner; HEAD has the same headers", async () => {
    const { picture } = await json(await selfPost(PNG, "image/jpeg", "a.jpg"));
    const path = `/profile-picture/${keyOf(picture)}`;
    const anonymous = h.client();
    const got = await anonymous(path);
    expect(got.status).toBe(200);
    expect([...new Uint8Array(await got.arrayBuffer())]).toEqual([...PNG]);
    expect(got.headers.get("content-type")).toBe("image/png");
    expect(got.headers.get("x-content-type-options")).toBe("nosniff");
    expect(got.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");
    expect(got.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
    expect(got.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    expect(got.headers.get("x-frame-options")).toBe("DENY");
    const names = (response: Response) => [...response.headers.keys()].filter((name) => name !== "content-length").sort();
    expect(names(got)).toEqual([
      "cache-control", "content-security-policy", "content-type", "cross-origin-resource-policy", "referrer-policy",
      "strict-transport-security", "x-content-type-options", "x-frame-options", "x-robots-tag", "x-trace-id", "x-xss-protection",
    ]);
    for (const [name, value] of got.headers) {
      expect(value).not.toContain(ids.ana);
      expect(name).not.toMatch(/etag|set-cookie|last-modified/);
    }
    const head = await anonymous(path, { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(names(head)).toEqual(names(got));
    for (const name of names(got).filter((name) => name !== "x-trace-id")) expect(head.headers.get(name)).toBe(got.headers.get(name));
    expect(head.headers.get("x-trace-id")).not.toBe(got.headers.get("x-trace-id"));
    expect((await head.arrayBuffer()).byteLength).toBe(0);
  });

  test("6. an unknown key, a malformed key and an object stored as text/html each get 404", async () => {
    const anonymous = h.client();
    b.objects.set("a".repeat(32), { bytes: new TextEncoder().encode("<script>alert(1)</script>"), httpMetadata: { contentType: "text/html" }, customMetadata: { owner: ids.ana } });
    b.objects.set("b".repeat(32), { bytes: PNG, httpMetadata: { contentType: undefined }, customMetadata: { owner: ids.ana } });
    b.objects.set("c".repeat(32), { bytes: SVG, httpMetadata: { contentType: "image/svg+xml" }, customMetadata: { owner: ids.ana } });
    for (const key of ["f".repeat(32), "A".repeat(32), "f".repeat(31), "f".repeat(33), "..%2Fx", "applications", "g".repeat(32), "a".repeat(32), "b".repeat(32), "c".repeat(32)]) {
      const response = await anonymous(`/profile-picture/${key}`);
      expect(response.status).toBe(404);
      expect(await json(response)).toEqual({ error: "Not found" });
      expect(response.headers.get("cache-control")).toBe("no-store");
    }
    expect((await anonymous("/profile-picture/")).status).not.toBe(200);
    expect(b.calls.filter((call) => call === "list")).toEqual([]);
  });

  test("7. replace: the row holds the new URL, the old object is gone, the new one exists", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    const second = (await json(await selfPost(JPEG, "image/jpeg"))).picture as string;
    expect(second).not.toBe(first);
    expect(await imageOf(ids.ana)).toBe(second);
    expect(objectsOf(b)).toEqual([keyOf(second)]);
  });

  test("8. replace with a failing delete, a failing head, or an old object of another owner: 200, the old object is kept, a log line has no user id", async () => {
    for (const mode of ["failDelete", "failHead", "otherOwner"] as const) {
      b.objects.clear();
      await setImage(ids.ana, null);
      const first = (await json(await selfPost(PNG))).picture as string;
      if (mode === "otherOwner") b.objects.get(keyOf(first))!.customMetadata.owner = ids.admin;
      else b[mode] = true;
      const log = watchWarnings();
      const response = await selfPost(JPEG, "image/jpeg");
      b[mode as "failDelete" | "failHead"] = false;
      expect(response.status).toBe(200);
      const second = (await json(response)).picture as string;
      expect(await imageOf(ids.ana)).toBe(second);
      expect(b.objects.has(keyOf(first))).toBe(true);
      expect(b.objects.has(keyOf(second))).toBe(true);
      const lines = cleanupWarnings();
      expect(lines.length).toBe(1);
      expect(lines[0]![1]).toMatchObject({ key: keyOf(first) });
      expect(JSON.stringify(lines)).not.toContain(ids.ana);
      expect(JSON.stringify(lines)).not.toContain(ids.admin);
      log.mockRestore();
    }
  });

  test("9. a failing put gives 500 storage_failed with the row and the old object unchanged", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    b.failPut = true;
    const response = await selfPost(JPEG, "image/jpeg");
    expect(response.status).toBe(500);
    expect(await json(response)).toEqual({ error: MESSAGES.storage_failed, reason: "storage_failed", traceId: response.headers.get("X-Trace-Id") });
    expect(await imageOf(ids.ana)).toBe(first);
    expect(objectsOf(b)).toEqual([keyOf(first)]);
  });

  test("9. an update that commits and then throws is a success", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    hooks.imageUpdate = "commit_then_throw";
    const response = await selfPost(JPEG, "image/jpeg");
    expect(response.status).toBe(200);
    const second = (await json(response)).picture as string;
    expect(await imageOf(ids.ana)).toBe(second);
    expect(objectsOf(b)).toEqual([keyOf(second)]);
    expect(b.objects.has(keyOf(first))).toBe(false);
  });

  test("9. an update that throws without committing deletes the new object and gives 500", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    hooks.imageUpdate = "throw_before";
    const response = await selfPost(JPEG, "image/jpeg");
    expect(response.status).toBe(500);
    expect(await json(response)).toEqual({ error: MESSAGES.storage_failed, reason: "storage_failed", traceId: response.headers.get("X-Trace-Id") });
    expect(await imageOf(ids.ana)).toBe(first);
    expect(objectsOf(b)).toEqual([keyOf(first)]);
  });

  test("9. a throwing update whose re-read also fails keeps the new object, logs ambiguous_write and gives 500", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    hooks.imageUpdate = "throw_before";
    hooks.rereadFailsAfterThrow = true;
    const log = watchWarnings();
    const response = await selfPost(JPEG, "image/jpeg");
    expect(response.status).toBe(500);
    expect((await json(response)).reason).toBe("storage_failed");
    expect(await imageOf(ids.ana)).toBe(first);
    expect(b.objects.size).toBe(2);
    const lines = cleanupWarnings();
    expect(lines.length).toBe(1);
    expect(lines[0]![1]).toMatchObject({ reason: "ambiguous_write" });
    expect(JSON.stringify(lines)).not.toContain(ids.ana);
    log.mockRestore();
  });

  test("10. a row changed between the read and the update gives 409 and the new object is deleted", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    const other = `${ORIGIN}/profile-picture/${"d".repeat(32)}`;
    hooks.beforeImageUpdate = () => { h.sqlite.exec(`UPDATE "user" SET image = '${other}' WHERE id = '${ids.ana}'`); };
    const response = await selfPost(JPEG, "image/jpeg");
    expect(response.status).toBe(409);
    expect(await json(response)).toEqual({ error: MESSAGES.conflict, reason: "conflict" });
    expect(await imageOf(ids.ana)).toBe(other);
    expect(objectsOf(b)).toEqual([keyOf(first)]);
    // The same compare-and-set guards a remove.
    hooks.beforeImageUpdate = () => { h.sqlite.exec(`UPDATE "user" SET image = '${first}' WHERE id = '${ids.ana}'`); };
    const removal = await h.ana("/api/me/picture", { method: "DELETE" });
    expect(removal.status).toBe(409);
    expect((await json(removal)).reason).toBe("conflict");
    expect(await imageOf(ids.ana)).toBe(first);
    expect(b.objects.has(keyOf(first))).toBe(true);
  });

  test("11. remove: the row is NULL and the object gone; a second remove gives 200", async () => {
    const first = (await json(await selfPost(PNG))).picture as string;
    const removed = await h.ana("/api/me/picture", { method: "DELETE" });
    expect(removed.status).toBe(200);
    expect(await json(removed)).toEqual({ deleted: true });
    expect(await imageOf(ids.ana)).toBeNull();
    expect(b.objects.has(keyOf(first))).toBe(false);
    expect(await json(await h.ana("/api/me/picture", { method: "DELETE" }))).toEqual({ deleted: true });
    await adminPost(ids.ana, PNG);
    expect((await h.admin(`/api/admin/users/${ids.ana}/picture`, { method: "DELETE" })).status).toBe(200);
    expect(await imageOf(ids.ana)).toBeNull();
    expect(b.objects.size).toBe(0);
    expect((await h.auditRows("identity.user.self_picture_remove")).at(-1)).toMatchObject({ outcome: "success", actor: ids.ana, target: ids.ana });
    expect((await h.auditRows("identity.user.picture_remove")).at(-1)).toMatchObject({ outcome: "success", actor: ids.admin, target: ids.ana });
    // An administrator reaches a user who does not exist with 404 on both routes.
    for (const response of [await adminPost("nobody", PNG), await h.admin("/api/admin/users/nobody/picture", { method: "DELETE" })]) {
      expect(response.status).toBe(404);
      expect(await json(response)).toEqual({ error: "사용자를 찾을 수 없습니다.", reason: "not_found" });
    }
  });

  test("12. foreign values read as null, are never deleted, and are replaced or cleared in the row", async () => {
    const key = "e".repeat(32);
    const foreign = ["https://elsewhere.test/a.png", `${ORIGIN}/profile-picture/${key}?x=1`, `${ORIGIN}/profile-picture/${"e".repeat(31)}`, `${ORIGIN}/profile-picture/${key}/more`, `ftp://x.test/profile-picture/${key}`, `https://u:p@x.test/profile-picture/${key}`, "not a url", `${ORIGIN}/profile-picture/${key.toUpperCase()}`];
    for (const value of foreign) {
      b.objects.set(key, { bytes: PNG, httpMetadata: { contentType: "image/png" }, customMetadata: { owner: ids.ana } });
      await setImage(ids.ana, value);
      expect((await json(await h.ana("/api/me/profile"))).picture).toBeNull();
      expect((await json(await h.admin(`/api/admin/users/${ids.ana}/profile`))).picture).toBeNull();
      expect((await json(await h.admin(`/api/admin/users/${ids.ana}/detail`))).user.picture).toBeNull();
      const replaced = await selfPost(JPEG, "image/jpeg");
      expect(replaced.status).toBe(200);
      expect(await imageOf(ids.ana)).toBe((await json(replaced)).picture);
      expect(b.objects.has(key)).toBe(true);
      await setImage(ids.ana, value);
      expect((await h.ana("/api/me/picture", { method: "DELETE" })).status).toBe(200);
      expect(await imageOf(ids.ana)).toBeNull();
      expect(b.objects.has(key)).toBe(true);
      b.objects.clear();
    }
  });

  test("13. a URL on another origin, or ending in a bare ? or #, is recognized and returned as the clean current-origin URL", async () => {
    const key = "1234567890abcdef1234567890abcdef";
    const clean = `${ORIGIN}/profile-picture/${key}`;
    for (const stored of [`https://old.example.test/profile-picture/${key}`, `${clean}?`, `${clean}#`, `http://other.test:8080/profile-picture/${key}`, clean]) {
      await setImage(ids.ana, stored);
      expect((await json(await h.ana("/api/me/profile"))).picture).toBe(clean);
      expect((await json(await h.admin(`/api/admin/users/${ids.ana}/profile`))).picture).toBe(clean);
      expect((await json(await h.admin(`/api/admin/users/${ids.ana}/detail`))).user.picture).toBe(clean);
    }
  });

  test("14. with the field closed, self upload and self remove get 403 field_locked and write nothing; the administrator and the lock-blind admin routes still work", async () => {
    const own = (await json(await selfPost(PNG))).picture as string;
    expect((await h.setting("off")).status).toBe(200);
    b.calls.length = 0; hooks.log.length = 0;
    const pulls = { n: 0 };
    const stream = new ReadableStream<Uint8Array>({ pull(controller) { pulls.n += 1; controller.enqueue(new Uint8Array(1024)); } }, { highWaterMark: 0 });
    const blockedStream = await h.ana("/api/me/picture", { method: "POST", raw: stream, headers: { "Content-Type": "multipart/form-data; boundary=----x" } });
    expect(blockedStream.status).toBe(403);
    expect(pulls.n).toBe(0);
    const locked = { error: MESSAGES.field_locked, reason: "field_locked", field: "picture" };
    for (const response of [await selfPost(JPEG, "image/jpeg"), await h.ana("/api/me/picture", { method: "DELETE" })]) {
      expect(response.status).toBe(403);
      expect(await json(response)).toEqual(locked);
    }
    expect(b.calls).toEqual([]);
    expect(hooks.log.filter((sql) => /^UPDATE "user"/.test(sql))).toEqual([]);
    expect(await imageOf(ids.ana)).toBe(own);
    expect((await json(await h.ana("/api/me/profile"))).editable.picture).toBe(false);
    // Impersonation uses the self routes and obeys the lock.
    const boss = h.client();
    expect((await boss("/api/auth/sign-in/username", { method: "POST", body: { username: "picadmin", password: PASSWORD } })).status).toBe(200);
    expect((await boss("/api/auth/admin/impersonate-user", { method: "POST", body: { userId: ids.ana } })).status).toBe(200);
    expect((await json(await boss("/api/me/profile"))).name).toBe("Ana");
    for (const response of [await boss("/api/me/picture", { method: "POST", form: form(PNG) }), await boss("/api/me/picture", { method: "DELETE" })]) {
      expect(response.status).toBe(403);
      expect(await json(response)).toEqual(locked);
    }
    expect(await imageOf(ids.ana)).toBe(own);
    // Administrator routes never read the lock.
    const byAdmin = await adminPost(ids.ana, JPEG, "image/jpeg");
    expect(byAdmin.status).toBe(200);
    expect(await imageOf(ids.ana)).toBe((await json(byAdmin)).picture);
    expect((await h.admin(`/api/admin/users/${ids.ana}/picture`, { method: "DELETE" })).status).toBe(200);
    expect(await imageOf(ids.ana)).toBeNull();
    // A reset reopens it on the next request.
    await h.resetSetting();
    expect((await selfPost(PNG)).status).toBe(200);
  });

  test("15. a self remove with no picture while closed gives 200 with no write; a failing settings read gives 500 settings_unavailable", async () => {
    expect((await h.setting("off")).status).toBe(200);
    b.calls.length = 0; hooks.log.length = 0;
    const removed = await h.ana("/api/me/picture", { method: "DELETE" });
    expect(removed.status).toBe(200);
    expect(await json(removed)).toEqual({ deleted: true });
    expect(b.calls).toEqual([]);
    expect(hooks.log.filter((sql) => /^UPDATE "user"/.test(sql))).toEqual([]);
    // A foreign value reads as no picture, so a closed field does not block clearing nothing.
    await setImage(ids.ana, "https://elsewhere.test/a.png");
    expect((await h.ana("/api/me/picture", { method: "DELETE" })).status).toBe(200);
    expect(await imageOf(ids.ana)).toBe("https://elsewhere.test/a.png");
    await h.resetSetting();
    await setImage(ids.ana, null);

    hooks.failSettingsRead = true;
    try {
      for (const response of [await selfPost(PNG), await h.ana("/api/me/picture", { method: "DELETE" })]) {
        expect(response.status).toBe(500);
        expect(await json(response)).toEqual({ error: MESSAGES.settings_unavailable, reason: "settings_unavailable", traceId: response.headers.get("X-Trace-Id") });
      }
    } finally { hooks.failSettingsRead = false; }
    expect(b.objects.size).toBe(0);
    expect(await imageOf(ids.ana)).toBeNull();
  });

  test("16. editable.picture follows the setting and is true with nothing stored", async () => {
    expect((await json(await h.ana("/api/me/profile"))).editable).toEqual({ name: true, phoneNumber: true, telegramUsername: true, picture: true, email: false, username: false });
    expect((await h.setting("off")).status).toBe(200);
    invalidateSettings(h.env);
    expect((await json(await h.ana("/api/me/profile"))).editable.picture).toBe(false);
    await h.resetSetting();
    expect((await json(await h.ana("/api/me/profile"))).editable.picture).toBe(true);
  });

  test("18. a picture key in either profile PUT leaves image unchanged, open or closed; uploads need the exact Origin", async () => {
    const own = (await json(await selfPost(PNG))).picture as string;
    for (const closed of [false, true]) {
      if (closed) { await h.setting("off"); invalidateSettings(h.env); }
      const self = await h.ana("/api/me/profile", { method: "PUT", body: { name: "Ana", picture: "https://evil.test/x.png", image: "https://evil.test/y.png" } });
      expect(self.status).toBe(200);
      expect(await imageOf(ids.ana)).toBe(own);
      expect((await h.admin(`/api/admin/users/${ids.ana}/profile`, { method: "PUT", body: { picture: "https://evil.test/x.png", image: "https://evil.test/y.png" } })).status).toBe(200);
      expect(await imageOf(ids.ana)).toBe(own);
    }
    await h.resetSetting();
    b.calls.length = 0;
    for (const origin of [null, "https://evil.example"]) {
      const responses = [
        await h.ana("/api/me/picture", { method: "POST", form: form(JPEG, "image/jpeg"), origin }),
        await h.admin(`/api/admin/users/${ids.ana}/picture`, { method: "POST", form: form(JPEG, "image/jpeg"), origin }),
        await h.ana("/api/me/picture", { method: "DELETE", origin }),
        await h.admin(`/api/admin/users/${ids.ana}/picture`, { method: "DELETE", origin }),
      ];
      for (const response of responses) expect(response.status).toBe(403);
    }
    expect(b.calls).toEqual([]);
    expect(await imageOf(ids.ana)).toBe(own);
    // Not signed in: 401.
    expect((await h.ana("/api/me/picture", { method: "POST", form: form(JPEG, "image/jpeg"), anonymous: true })).status).toBe(401);
    expect((await h.ana(`/api/admin/users/${ids.ana}/picture`, { method: "POST", form: form(JPEG, "image/jpeg"), anonymous: true })).status).toBe(401);
    // A signed-in user who is not an administrator is refused on the admin route.
    expect((await h.ana(`/api/admin/users/${ids.admin}/picture`, { method: "POST", form: form(JPEG, "image/jpeg") })).status).toBe(403);
    expect(b.calls).toEqual([]);
  });

  test("19. user removal is closed, and the row and the object remain; enabling either path must delete the picture object", async () => {
    // Obligation: if /api/auth/admin/remove-user or /api/auth/delete-user is ever enabled,
    // the same change must delete the user's picture object (src/users/picture.ts removePicture).
    const own = (await json(await selfPost(PNG))).picture as string;
    const remove = await h.admin("/api/auth/admin/remove-user", { method: "POST", body: { userId: ids.ana } });
    expect(remove.status).toBe(503);
    const destroy = await h.ana("/api/auth/delete-user", { method: "POST", body: {} });
    expect(destroy.status).toBe(404);
    expect(await imageOf(ids.ana)).toBe(own);
    expect(b.objects.has(keyOf(own))).toBe(true);
    expect(await h.db.prepare('SELECT id FROM "user" WHERE id = ?').bind(ids.ana).first()).not.toBeNull();
    expect(b.calls.filter((call) => call.startsWith("delete"))).toEqual([]);
  });

  test("21. a user without a picture reads null with no bucket call, and no lock row means open", async () => {
    b.calls.length = 0;
    const me = await json(await h.ana("/api/me/profile"));
    expect(me.picture).toBeNull();
    expect(me.editable.picture).toBe(true);
    expect((await json(await h.admin(`/api/admin/users/${ids.ana}/profile`))).picture).toBeNull();
    expect((await json(await h.admin(`/api/admin/users/${ids.ana}/detail`))).user.picture).toBeNull();
    expect(Object.keys(me).sort()).toEqual(["editable", "email", "fields", "login", "name", "phoneNumber", "phoneVerified", "picture", "smsAvailable", "telegramUsername", "twoFactorEnabled"]);
    expect(Object.keys((await json(await h.admin(`/api/admin/users/${ids.ana}/profile`)))).sort()).toEqual(["email", "fields", "login", "name", "phoneNumber", "phoneVerified", "picture", "schema", "self", "telegramUsername", "username"]);
    expect(b.calls).toEqual([]);
  });
});

describe("profile pictures without the binding", () => {
  test("20. upload gives 503 storage_unavailable, remove gives 503, and the public GET gives 404", async () => {
    const h = harness("nob", { bucket: null });
    await h.bootstrap();
    for (const response of [await h.selfPost(PNG), await h.adminPost(h.ids.ana, PNG), await h.ana("/api/me/picture", { method: "DELETE" }), await h.admin(`/api/admin/users/${h.ids.ana}/picture`, { method: "DELETE" })]) {
      expect(response.status).toBe(503);
      expect(await h.json(response)).toEqual({ error: MESSAGES.storage_unavailable, reason: "storage_unavailable", traceId: response.headers.get("X-Trace-Id") });
    }
    expect(await h.imageOf(h.ids.ana)).toBeNull();
    const got = await h.client()(`/profile-picture/${"a".repeat(32)}`);
    expect(got.status).toBe(404);
    expect(await h.json(got)).toEqual({ error: "Not found" });
    // Reads never need the bucket.
    expect((await h.json(await h.ana("/api/me/profile"))).picture).toBeNull();
  });
});

describe("profile pictures closed by the deployment variable", () => {
  test("16. PROFILE_SELF_EDIT_PICTURE=yes with no stored row closes the field", async () => {
    const h = harness("env", { extra: { PROFILE_SELF_EDIT_PICTURE: "yes" } });
    await h.bootstrap();
    expect((await h.json(await h.ana("/api/me/profile"))).editable.picture).toBe(false);
    const response = await h.selfPost(PNG);
    expect(response.status).toBe(403);
    expect(await h.json(response)).toEqual({ error: MESSAGES.field_locked, reason: "field_locked", field: "picture" });
    expect(h.bucket!.objects.size).toBe(0);
    expect((await h.adminPost(h.ids.ana, PNG)).status).toBe(200);
  });
});

describe("profile pictures released to a SAML service provider", () => {
  const ENTITY = "https://pic.sp.test/metadata";
  const ACS = "https://pic.sp.test/acs";
  const BASIC = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
  const h = harness("saml");

  async function ssoPath(spKey: CryptoKeyPair): Promise<string> {
    const xml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_pic-${crypto.randomUUID()}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${ORIGIN}/saml/sso" AssertionConsumerServiceURL="${ACS}"><saml:Issuer>${ENTITY}</saml:Issuer></samlp:AuthnRequest>`;
    const compressed = new Uint8Array(await new Response(new Blob([xml]).stream().pipeThrough(new CompressionStream("deflate-raw"))).arrayBuffer());
    const signed = `SAMLRequest=${encodeURIComponent(btoa(String.fromCharCode(...compressed)))}&SigAlg=${encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")}`;
    const signature = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", spKey.privateKey, new TextEncoder().encode(signed)));
    return `/saml/sso?${signed}&Signature=${encodeURIComponent(btoa(String.fromCharCode(...signature)))}`;
  }

  let spKey: CryptoKeyPair;
  async function issue() {
    const response = await h.ana(await ssoPath(spKey));
    const html = await response.text();
    const match = /name="SAMLResponse" value="([^"]+)"/.exec(html);
    expect({ status: response.status, issued: match !== null }).toEqual({ status: 200, issued: true });
    const xml = new TextDecoder().decode(Uint8Array.from(atob(match![1]!), (char) => char.charCodeAt(0)));
    const verified = verifyAsServiceProvider(xml, h.env.SAML_IDP_SIGNING_CERTIFICATE as string);
    expect(verified.reason).toBe("ok");
    expect(verified.accepted).toBe(true);
    const doc = new DOMParser().parseFromString(verified.signedXml!, "text/xml");
    const nodes = doc.getElementsByTagNameNS(ASSERTION_NS, "Attribute");
    return Array.from({ length: nodes.length }, (_, i) => {
      const node = nodes[i]!;
      const values = node.getElementsByTagNameNS(ASSERTION_NS, "AttributeValue");
      return { name: node.getAttribute("Name")!, nameFormat: node.getAttribute("NameFormat"), values: Array.from({ length: values.length }, (_, at) => values[at]!.textContent ?? "") };
    });
  }
  const putMapping = (mappings: unknown) => h.admin("/api/admin/applications/pic-app/saml-attributes", { method: "PUT", body: { mappings } });

  beforeAll(async () => {
    const idp = await createIdp();
    spKey = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ["sign", "verify"]) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", spKey.publicKey);
    const certificate = derToPem(buildCertificateDer(fromBase64Url(jwk.n!), fromBase64Url(jwk.e!)));
    Object.assign(h.env, { SAML_IDP_ENTITY_ID: `${ORIGIN}/saml/metadata`, SAML_IDP_SIGNING_CERTIFICATE: idp.signing.certificate, SAML_IDP_SIGNING_PRIVATE_KEY: idp.privateKeyPem });
    await h.bootstrap();
    await h.db.prepare("INSERT INTO saml_service_providers (id, entity_id, acs_url, signing_certificate, enabled) VALUES ('sp-pic', ?, ?, ?, 1)").bind(ENTITY, ACS, certificate).run();
    await h.db.prepare("INSERT INTO applications (id, slug, name, protocol, binding, launch_url, enabled, created_by, created_at, updated_at) VALUES ('pic-app', 'pic-app', 'Pic', 'saml', ?, NULL, 1, ?, '2026-01-01', '2026-01-01')").bind(ENTITY, h.ids.admin).run();
  });

  test("17. a mapping picture to picture releases the current-origin URL with the basic NameFormat; a foreign value releases nothing", async () => {
    expect((await putMapping([{ source: "picture", name: "picture" }])).status).toBe(200);
    expect((await h.json(await h.admin("/api/admin/applications/pic-app/saml-attributes"))).sources).toContain("picture");
    const { picture } = await h.json(await h.selfPost(PNG));
    expect(await issue()).toEqual([{ name: "picture", nameFormat: BASIC, values: [picture] }]);
    // A stored URL on another origin is released on the current one.
    await h.setImage(h.ids.ana, `https://old.example.test/profile-picture/${keyOf(picture)}?`);
    expect(await issue()).toEqual([{ name: "picture", nameFormat: BASIC, values: [picture] }]);
    for (const foreign of ["https://elsewhere.test/a.png", `${ORIGIN}/profile-picture/${keyOf(picture)}?x=1`, "", null]) {
      await h.setImage(h.ids.ana, foreign);
      expect(await issue()).toEqual([]);
    }
  });

  test("21. mappings that do not name the picture release exactly what they did", async () => {
    await h.setImage(h.ids.ana, `${ORIGIN}/profile-picture/${"c".repeat(32)}`);
    expect((await putMapping([{ source: "name", name: "displayName" }, { source: "email", name: "mail" }])).status).toBe(200);
    expect(await issue()).toEqual([
      { name: "displayName", nameFormat: BASIC, values: ["Ana"] },
      { name: "mail", nameFormat: BASIC, values: ["ana@saml.test"] },
    ]);
  });
});
