# Profile pictures

**Status:** design contract; not implemented. Base: main 9751052. Reviewed once (d5a876d). "Chosen here" marks choices the code forced.

## Purpose

An administrator or the user picks an image, crops it to a square in the browser and uploads it. The Worker stores it in R2 and serves it publicly under an unguessable key.
`"user"."image"` holds the picture's absolute URL. Workpass shows the picture, and a SAML service provider receives its URL under a mapped Name such as `picture`.
The rollout is additive and unattended. Rolling it out or back changes no existing data.

## P12–P14. Rollout shape and safety in both directions

- **Additive only.** No D1 schema change, no `/_internal/migrate`, no new secret, no variable that must be set (`PROFILE_SELF_EDIT_PICTURE` is optional), no backfill or clean-up. New: one R2 binding, a fourth settings key that needs no row, a mapping source, routes and one public path.
- **New code on existing data.** NULL `image` gives `picture: null` with no R2 call. No `profile.self_edit_picture` row means open, like the other three keys. Existing mapping rows release exactly as today, and an empty bucket is never listed. Production today: 5 users, no non-empty `image`.
- **Old code (9751052) on new data.** Nothing in it deletes or overwrites pictures, rows or objects, so rolling forward again shows the same pictures.
  - (a) A mapping row with source `picture` is skipped at release (rows outside `MAPPING_SOURCES` are filtered, src/saml/attribute-mapping.ts:158). `GET …/saml-attributes` lists it, and the panel shows it with the raw label (web/src/features/admin/integration/saml-attributes-panel.tsx:122). Pinned at 9751052 by tests/saml/saml-attribute-mapping.test.ts:425 (a `picture` row skipped) and :433 (a source outside the enum skipped).
  - Known effect (a), accepted: the old `PUT …/saml-attributes` refuses the resubmitted row with 400 `unknown_source` (`validateMappingBody`), so saving that provider's mapping is refused until the row is removed. Nothing is lost by the rollback itself.
  - (b) An `app_settings` row `profile.self_edit_picture` is dropped by `readRows`, which keeps only registered keys (src/settings/store.ts:36). `GET /api/admin/settings` lists only `SETTINGS`, `selfEditLocks` reads three keys, and `PUT`/`DELETE /api/admin/settings/profile.self_edit_picture` answer 404 and leave the row. No test pins this at 9751052; check 23 adds one so later versions keep it.
  - (c) `"user"."image"` with a picture URL is written by no old route except admin-only `/api/auth/admin/update-user`, as today. OIDC releases it (P9). Known effect: the old wrangler.jsonc:36 does not route `/profile-picture/*` to the Worker, so the URL gets the SPA fallback, 200 `text/html` (`not_found_handling: single-page-application`), neither an image nor a 404.
  - (d) Bucket objects: the old config has no `PROFILE_PICTURES` binding, so no code reaches them. The old predeploy script only creates and lists its own two buckets. The objects stay.

## P1. Storage

- Binding `PROFILE_PICTURES`, bucket `internal-auth-profile-pictures`: in wrangler.jsonc `r2_buckets` after `APPLICATION_ICONS`, and `PROFILE_PICTURES?: R2Bucket` in `Env` (next to src/env.ts:185). Tests pass an in-memory bucket (see Acceptance). Object key: 32 lowercase hex (16 bytes from `crypto.getRandomValues`), new on every upload, no prefix, no user identifier. The URL path segment is the object key.
- Each `put` sets `httpMetadata.contentType` (the sniffed type) and private `customMetadata: {owner: <userId>, uploadedAt: <ISO 8601>}` (P16), which the public GET never exposes. Nothing here reconciles the bucket with `user`.
- `"user"."image"` = `${new URL(env.AUTH_BASE_URL).origin}/profile-picture/<key>`, or NULL. No schema change.
- New src/users/picture.ts holds `PICTURE_MAX_BYTES = 1_048_576`, `sniffPictureType`, `pictureKeyOf`, `pictureUrl`, `recognizedPicture`, `storePicture` and `removePicture`. Chosen here: "1 MB" read as 1 MiB, the bound of `ICON_MAX_BYTES` (src/applications/icons.ts:17).

## P2. Serving

- `GET /profile-picture/:key`, in new src/users/picture-public-routes.ts, mounted in src/index.ts next to `applicationIconRoutes`. Chosen here: a top-level segment like `/application/{slug}/icon`, carrying only the key. `/profile-picture/*` joins `assets.run_worker_first` (wrangler.jsonc:36), and `'/profile-picture'` joins `BACKEND_PATHS` (web/vite.config.ts:8).
- 404 `{error: "Not found"}` with `Cache-Control: no-store` when the key fails `^[0-9a-f]{32}$`, the binding or object is absent, or the stored type is not one of the three. There is no listing route.
- 200 streams the body with the stored, re-checked `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cache-Control: public, max-age=31536000, immutable` and `Cross-Origin-Resource-Policy: cross-origin` (Chosen here: relying parties embed the image from another origin). The global middleware (src/index.ts:67) adds `X-Frame-Options: DENY` and the rest. No session is read, and no ETag or custom metadata is sent. `HEAD` gets the same status and headers with no body (Hono answers `HEAD` from the `GET` route).

## P3. Accepted upload

- `multipart/form-data` with one `file` field, like the icon upload (src/applications/admin.ts:153).
- `sniffPictureType` accepts PNG (`89 50 4E 47 0D 0A 1A 0A`), JPEG (`FF D8 FF`) and WebP (`RIFF` at 0, `WEBP` at 8, at least 12 bytes). Everything else is refused, SVG and GIF included. The declared part type and file name are never read.
- Before parsing, the handler reads `request.body` through a byte counter that stops with 413 `too_large` once 1,114,112 bytes (`PICTURE_MAX_BYTES` + 64 KiB multipart allowance) are exceeded, whatever `Content-Length` says or whether it is present. Only the collected bytes are parsed, as `new Response(bytes, {headers: {"content-type": <request type>}}).formData()`.
- Then, in order: not multipart, unparsable, or no `File` → 400 `invalid_body`; size 0 → 400 `empty`; over `PICTURE_MAX_BYTES` → 413 `too_large`; sniff fails → 400 `unsupported_type`. Bytes are stored unchanged.

## P4. Routes (complete shapes for the web commit)

Errors are `{error: string, reason: string}` plus the keys shown. 401/403 from `requireAdministrator`/`requireMe` (session, role, MFA, exact Origin) are unchanged.

- `POST /api/admin/users/:id/picture` and `POST /api/me/picture`, multipart `file` → 200 `{picture: string}` (absolute URL).
- `DELETE /api/admin/users/:id/picture` and `DELETE /api/me/picture` → 200 `{deleted: true}`, also when nothing was there.
- Errors: 400 `invalid_body` `"사진 파일을 보내 주세요."`; 400 `empty` `"빈 파일입니다."`; 413 `too_large` `"사진은 1MB 이하여야 합니다."`; 400 `unsupported_type` `"JPEG, PNG, WebP 사진만 올릴 수 있습니다."`.
  - Admin only: 404 `not_found` `"사용자를 찾을 수 없습니다."`. Self only: 403 `field_locked` with `field: "picture"`, `"프로필 사진은 관리자가 관리하므로 직접 바꿀 수 없습니다."`; 500 `settings_unavailable` (as at src/users/me-routes.ts:172).
  - 409 `conflict` `"다른 변경과 겹쳤습니다. 다시 시도하세요."`; 500 `storage_failed` `"사진을 저장하지 못했습니다. 잠시 후 다시 시도하세요."`; 503 `storage_unavailable` `"사진 저장소가 설정되어 있지 않습니다."`.
- Audit, through `auditStandaloneOperation`: `identity.user.picture_update` and `identity.user.picture_remove` (admin; target = user), and `identity.user.self_picture_update` and `identity.user.self_picture_remove` (actor = target). Uploads carry `eventContext: {contentType, size}`; keys are never audited.
- Reads return `recognizedPicture` or `null`. Both profile GETs add `picture: string|null`, and `GET /api/me/profile` `editable` adds `picture: boolean`. `GET /api/admin/users/:id/detail` adds `user.picture`. The users list keeps reading better-auth `list-users`; the web app derives its display path from the raw `image` (P10, `picturePath`).
- Admin handlers go in src/users/admin-routes.ts (`userRow` also selects `image`), self handlers in src/users/me-routes.ts.

## P5. Lock

- src/settings/registry.ts `profile` group: `profile.self_edit_picture`, envName `PROFILE_SELF_EDIT_PICTURE` (src/env.ts), label `프로필 사진`, description `관리자만으로 두면 사용자는 프로필 사진을 바꾸거나 지울 수 없습니다.`. Options and default match the other three.
- src/users/profile-lock.ts: `LockableField` and `LOCKABLE_FIELDS` gain `picture`, and `LOCK_SETTING_KEYS`, `LOCKED_FIELD_MESSAGES`, `locksFromEnv` and `selfEditLocks` (four keys, uncached) cover it. `lockedChange` keeps its own three-field list (`name`, `phoneNumber`, `telegramUsername`), not `LOCKABLE_FIELDS`, so a `picture` key in a `PUT /api/me/profile` body never reaches a normalizer and is ignored, as unknown keys are today.
- Self `POST`: inside the audited unit, `selfEditLocks` runs first (an error gives 500), and a closed field gets 403 before the body is read. Self `DELETE` while closed: 200 with no write when `recognizedPicture` is null, otherwise 403. Admin routes never read the lock. Impersonation uses `/api/me/*`, so it obeys the lock.

## P6, P17. Replace, remove and every delete

`storePicture`: (1) read `prev = image` (no row → 404); (2) `put(newKey)`, an error gives 500 `storage_failed` with nothing changed; (3) `UPDATE "user" SET image = ?, "updatedAt" = ? WHERE id = ? AND image IS ?prev`, where zero changes deletes `newKey` and gives 409; (4) retire `prev`. If step 3 throws, the outcome is ambiguous: re-read `image`. If the re-read shows `newKey`, answer 200 as a success (then step 4). If the re-read succeeds with another value, delete `newKey` and answer 500 `storage_failed`. If the re-read fails, keep `newKey`, log `Profile picture cleanup skipped` with reason `ambiguous_write`, and answer 500 `storage_failed`. `removePicture` sets `image = NULL` with the same compare-and-set (zero changes gives 409), then retires `prev`. Chosen here: the compare-and-set means two concurrent writes to one user cannot orphan each other's object. A copied URL is not protected: when its owner replaces or removes the picture, the copy reads as a 404 image until it is replaced or cleared.

Retiring deletes only when `pictureKeyOf(prev)` yields a key and `head(key).customMetadata.owner === userId`. A failed head or delete, or an owner mismatch, logs `console.warn("Profile picture cleanup skipped", {key, reason})` with no user id, and the request still succeeds. The only deletes: (1) `prev` on replace, (2) `prev` on remove, both guarded by the P7 shape and the owner match; (3) `newKey` after a zero-change step 3, or after a throwing step 3 whose re-read shows another value, written in the same request for this user. Every delete is `bucket.delete(<one key>)`; no code calls `list`, deletes by prefix, or deletes in bulk.

User removal: no code path deletes a user, so this feature adds no removal delete and no unused helper. `POST /api/auth/admin/remove-user` answers 503 (src/audit/auth-middleware.ts:255) and `POST /api/auth/delete-user` answers 404 (`deleteUser` not enabled; better-auth dist/api/routes/update-user.mjs:283). Check 19 pins both and states the obligation: enabling either path must delete the user's picture object.

## P7, P15. Recognition and origin

- `pictureKeyOf(value)` returns a key only when `value` parses with `new URL`, the protocol is `https:` or `http:`, `username`, `password`, `search` and `hash` are empty, and `pathname` matches `^/profile-picture/[0-9a-f]{32}$`. The origin is ignored. A bare trailing `?` or `#` parses to an empty `search` or `hash`, so it is accepted, and the URL returned or released is rebuilt without it. The web app's `picturePath` (P10) applies exactly this rule.
- `recognizedPicture(env, value)` returns `pictureUrl(env, key)`, built from the current `AUTH_BASE_URL`, or `null`. Any other value is foreign. It is never deleted from R2, an upload replaces it, a remove clears it, and it reads as `null` everywhere this contract adds.
- Chosen here: recognition reads no object, so an administrator who copies another user's URL into `image` through `admin/update-user` makes that picture show and release for this user. Its object is never deleted on this user's behalf, because the owner check fails; the copy breaks when the owner replaces or removes the picture (P6).
- After a public-origin change, the profile GETs, the UI and the SAML mapping return URLs on the new origin without any data change. The unchanged OIDC path keeps releasing the stored URL on the old origin until the user's next upload rewrites it. That URL works only while the old host still reaches this Worker.

## P8. SAML mapping

src/saml/attribute-mapping.ts: `MAPPING_SOURCES` gains `"picture"`, and `mappedSamlAttributes` selects `image` with the other columns. The value is `recognizedPicture(env, image)` passed through `releasableText`. Name rules, NameFormat (`picture` → `basic`), collisions and existing rows are unchanged.

## P9. OIDC and WS-Fed

No code change. Accepted consequence: the ID token `picture` (`idTokenProfileClaims`, src/auth/config.ts:255) and the UserInfo `picture` (@better-auth/oauth-provider dist/authorize-BzDrbYtI.mjs:166) read `"user"."image"` under the `profile` scope, so OIDC clients receive the URL once a user has a picture. WS-Fed releases no user fields.
Both OIDC paths read the raw value, so they also release foreign values, unlike P7. Accepted and unchanged.

## P10. Browser crop tool

- New web/src/components/profile-picture-editor.tsx (dialog: choose a file, crop square with pan and zoom, confirm, upload) and web/src/lib/crop-image.ts (decode with `createImageBitmap(file)`, draw onto a white-filled 512×512 canvas, `toBlob('image/jpeg', 0.9)`). Chosen here: quality 0.9, far under 1 MiB.
- The production CSP (web/public/_headers) allows `img-src 'self' data: https:` and not `blob:`, so the editor hands the crop component a `data:` URL from `FileReader.readAsDataURL`. No code calls `URL.createObjectURL`.
- `react-easy-crop`: the web commit chooses the version when it installs it and pins it exactly in web/package.json. If its peer range excludes React 19.3.1, a hand-written canvas cropper replaces it.
- Upload uses `fetch` with `FormData`, as web/src/features/admin/application-edit-dialog.tsx:91 does, because `apiFetch` forces JSON. A file over 15 MiB shows `"15MB 이하의 사진을 고르세요."`; an undecodable file shows `"이 파일은 사진으로 열 수 없습니다."`. Neither sends anything.
- Used on web/src/features/me/my-account-page.tsx (self routes; a closed field shows the picture read-only with `관리자가 관리하는 항목입니다.`) and web/src/features/admin/user-detail/profile-tab.tsx (admin routes). Buttons: `사진 바꾸기`, `사진 지우기`.
- New web/src/lib/picture.ts `picturePath(image)` applies the P7 rule and returns `/profile-picture/<key>` or `null`.
- `AvatarImage` over the existing initials at web/src/components/app-shell.tsx:178 (`myProfileQuery`, web/src/lib/me.ts), web/src/features/admin/users-page.tsx:155 (`picturePath` of the `image` the existing user list returns) and web/src/features/admin/user-detail-page.tsx:99 (`user.picture`).
- The mapping panel labels the source `프로필 사진 (주소)`. web/src/lib/audit-labels.ts gains `프로필 사진 변경`, `프로필 사진 삭제`, `프로필 사진 직접 변경`, `프로필 사진 직접 삭제` for the four event types. UI strings are Korean; code, comments, docs and commits English (P11).

## Every read and write of `"user"."image"` after this change

1. **Writes:** the new admin routes (no lock) and self routes (lock) are the only writers of the recognized form. `POST /api/auth/update-user` is 404 via `disabledPaths` (src/auth/config.ts:57).
   - `/api/auth/admin/update-user` and `/admin/create-user` (`data.image`) are admin-only, accept any string and ignore the lock. The result is foreign unless it has the shape, and an owner mismatch prevents any delete. A `picture` key in `PUT /api/me/profile` or the admin profile PUT writes nothing.
   - Never written by: inbound SCIM (src/scim/server.ts:240, :282), admin creation (src/auth/activation-routes.ts:250), social sign-in (no `socialProviders`), and user removal (closed, check 19).
2. **Reads through P7:** the profile GETs, `detail`, the SAML mapping, and in the browser `picturePath` on the user list.
3. **Raw reads, unchanged:** OIDC (P9); better-auth `get-session` and its `set-auth-jwt` payload (`jwtPayloadRelease`, src/claims/protocol-claims.ts:335), to the user themself; `admin/list-users`, to an administrator.

## Abuse and safety

- The claim is limited. P3 identifies the type by its leading bytes and stores the upload unchanged, so arbitrary bytes after a valid signature can be hosted, including trailing data and metadata such as EXIF GPS. No container-end parsing is added; the browser path drops metadata by re-encoding.
- What holds: nothing served from this route is run by a browser or rendered as anything but an image. It is always `image/jpeg|png|webp` with `nosniff` and a sandboxing CSP (P2): no HTML, SVG, script, form, cookie access or navigation in the origin. Only a signed-in user can store an object, one per user at a time (the previous one is retired), of at most 1 MiB. A user cannot choose the key, overwrite another user's object, list the bucket, or reach the bucket outside the Worker.
- Removal does not recall copies already cached by browsers or relying parties. Rate limit: none. The profile routes and the icon upload have none (better-auth `rateLimit` covers `/api/auth/*` only), so none is added. Every upload is audited.

## Acceptance checks (backend, one test each)

Tests stand in for R2 with an in-memory class, as `TestR2` in tests/application-icons.test.ts:18. The backend commit adds tests/helpers/test-r2.ts (put/get/head/delete with `httpMetadata` and `customMetadata`, switches `failPut`/`failHead`/`failDelete`, a `list` that throws) and tests/users/profile-picture.test.ts. SAML checks use `verifyAsServiceProvider` (tests/saml/signature-verifier.ts).

1. A JPEG, a PNG and a WebP each upload with 200; the object holds the exact bytes, the type, `owner` and `uploadedAt`, and the row holds the returned URL.
2. PNG bytes declared `image/jpeg` with the name `a.jpg` are stored as `image/png`.
3. Text bytes declared `image/png`, an SVG and a GIF each get 400 `unsupported_type`, and nothing is stored.
4. 1,048,577 bytes → 413 `too_large`; a body over 1,114,112 bytes with no `Content-Length` (and one with a false small `Content-Length`) → 413 with nothing stored; an empty file → 400 `empty`; no `file` field, or a JSON body → 400 `invalid_body`.
5. `GET /profile-picture/<key>` without a cookie returns the bytes with the P2 headers plus only the global baseline headers (src/index.ts:67); no header carries the owner or the upload time. `HEAD` returns the same headers and no body.
6. A well-formed unknown key, a malformed key, and an object stored as `text/html` each get 404.
7. Replace: the row holds the new URL, the old object is gone, the new one exists.
8. Replace with `failDelete`, with `failHead`, or with an old object of another `owner`: 200 with the new URL, the old object kept, and a log line without a user id.
9. Replace with `failPut`: 500 `storage_failed`, the row and the old object unchanged. An update that commits and then throws: 200, the row keeps the new URL and the new object exists; a throwing update whose re-read also fails: 500, the new object kept, an `ambiguous_write` log line.
10. A row changed between read and update gives 409, and the new object is deleted.
11. Remove: the row is NULL and the object gone; a second remove gives 200.
12. Foreign values (an outside URL, `/profile-picture/<key>?x=1`, a key of the wrong length) read as `picture: null`, are not deleted on replace or remove, and are replaced or cleared in the row.
13. A stored URL on another origin, and one ending in a bare `?`, are recognized and returned as the clean current-origin URL.
14. With `profile.self_edit_picture=off`, self upload and self remove get 403 `field_locked` `field: "picture"` and write nothing; admin upload and remove succeed; impersonation gets 403.
15. A self remove with no picture while closed gives 200 with no write; a failing settings read gives 500 `settings_unavailable`.
16. `editable.picture` follows the setting; `PROFILE_SELF_EDIT_PICTURE=yes` with no stored row closes it.
17. A mapping `picture → picture` releases the current-origin URL with NameFormat `basic` in an assertion that verifies; a foreign value releases nothing.
18. `PUT /api/me/profile` with a `picture` key leaves `image` unchanged, with the field open and closed. A multipart POST to each upload route with no `Origin` or a foreign `Origin` gets 403 and stores nothing.
19. `POST /api/auth/admin/remove-user` answers 503 and `POST /api/auth/delete-user` answers 404, and the row and the object remain after both. The test states the obligation: enabling either path must delete the picture object.
20. With the binding absent, upload gives 503 `storage_unavailable` and GET gives 404.
21. New code on existing data: NULL `image` gives `picture: null` with zero bucket calls; no `profile.self_edit_picture` row means `editable.picture` is true; existing mapping outputs are unchanged.
22. A mapping row with a source outside the enum is still skipped at release. Keep :433, the rollback pin for (a).
23. An `app_settings` row with an unregistered key is ignored by `applySettings`, `GET /api/admin/settings` and `selfEditLocks`; `PUT`/`DELETE` on that key give 404 and the row remains. This new test in tests/settings/settings.test.ts is the pin for (b).
24. Provisioning against the real wrangler.jsonc lists first, creates only the missing `internal-auth-profile-pictures`, then lists again. A failing first list creates nothing; a second run with every bucket listed creates nothing; a list containing only `internal-auth-profile-pictures-old` does not count as listing `internal-auth-profile-pictures`.

Browser checks (a person or a browser run), made against the production build served with the headers of web/public/_headers, because the dev server sends no CSP: B1 the crop dialog pans and zooms, fixed to a square. B2 confirming sends one 512×512 JPEG, and the picture appears on the page and in the sidebar. B3 a transparent PNG gets a white background. B4 a 16 MiB file and a non-image file each show the Korean error and send nothing. B5 a closed field shows the picture without buttons, with the note. B6 the admin tab, users list and detail header show the picture, initials otherwise. B7 the mapping panel offers `프로필 사진 (주소)`. B8 the crop dialog shows the image with no CSP violation in the console, and no `blob:` URL is created. B9 the audit page shows the Korean labels for the four new events.

## Deployment (unattended, in order)

1. Run `bun run deploy`. Its existing `predeploy` hook runs scripts/ensure-audit-backup-bucket.ts, which the backend commit changes to: list first (a failure exits non-zero before any create); create each wrangler.jsonc bucket the list lacks (today only `internal-auth-profile-pictures`); list again and exit non-zero unless all are visible. A bucket counts as listed only when an output line, trimmed and stripped of an optional `name:` prefix, equals its name exactly, never by substring (today's `list.output.includes(bucket)` is replaced). Then the web build and `wrangler deploy` run. A second run lists every bucket, creates nothing and redeploys the same version. A deploy that fails after the create leaves an empty private bucket, which the next run treats as existing. Root package.json is unchanged, because `predeploy` and `provision:r2` already call this script. `wrangler deploy` (4.158) itself creates a missing R2 bucket named in the configuration, so this step is a safeguard that fails early and visibly, not the only path to the bucket.
2. Nothing else is needed: no migrate, no secret, no variable. The bucket stays private (no r2.dev URL, no custom domain), which is R2's default.
3. Check that `GET /profile-picture/00000000000000000000000000000000` returns the Worker's JSON 404, not the SPA. Repeating the check gives the same result.

Rollback is a deploy of the previous commit. Its predeploy ignores the new bucket, and nothing is deleted.

## Commits (built in parallel, no shared file)

1. `feat(users): profile pictures stored in R2` (checks 1–24): wrangler.jsonc, src/env.ts, scripts/ensure-audit-backup-bucket.ts, src/index.ts, src/users/picture.ts (new), src/users/picture-public-routes.ts (new), src/users/admin-routes.ts, src/users/me-routes.ts, src/users/profile-lock.ts, src/settings/registry.ts, src/saml/attribute-mapping.ts, tests/helpers/test-r2.ts (new), tests/users/profile-picture.test.ts (new; includes check 19), tests/users/profile-lock.test.ts and tests/users/profile-telegram.test.ts (response key lists), tests/saml/saml-attribute-mapping.test.ts (`picture` is now a source, so :429 and :485 use another unknown source), tests/settings/settings.test.ts, tests/audit/bucket-provisioning.test.ts.
2. `feat(web): profile picture crop and display` (checks B1–B9): web/package.json, bun.lock, web/vite.config.ts, web/src/components/profile-picture-editor.tsx (new), web/src/lib/crop-image.ts (new), web/src/lib/picture.ts (new), web/src/lib/me.ts, web/src/lib/audit-labels.ts, web/src/components/app-shell.tsx, web/src/features/me/my-account-page.tsx, web/src/features/admin/user-detail/profile-tab.tsx, web/src/features/admin/user-detail-page.tsx, web/src/features/admin/users-page.tsx, web/src/features/admin/integration/saml-attributes-panel.tsx, docs/api/backend-api-v1.md (routes and index line), docs/design/user-removal.md (picture cleanup), docs/design/profile-attribute-release.md (check 33: `picture` is a source).

## Out of scope

- Server-side image processing or metadata stripping.
- Animated images.
- Multiple sizes or thumbnails.
- Moderation.
- WS-Fed.
- Any migration or clean-up of existing `"user"."image"` values or orphaned objects.
- Reconciling the bucket with the `user` table; P16 only makes it possible.
- Changes on the relying party's side.
