# Profile fields and per-application SAML attribute release

**Status:** design contract, reviewed once; not implemented. Base: main 606e889 (includes the exclusive-C14N fix to `buildAttributeStatement`). "Chosen here" marks choices the code forced.

## Purpose

A SAML application reads `displayName`, `mobile` and `telegramUsername` by exact attribute Name. Administrators set name, phone and Telegram username for any user and decide, per field, whether users may edit it themselves.
This note fixes storage, routes, JSON shapes, enforcement points and release rules for four commits.

## Corrections to the survey

- Existing SAML release (`samlAttributeRelease`, src/claims/protocol-claims.ts:266) also emits `entitlements` (bare Name, multi-valued) and `<origin>/claims/active-account-{id,name,role}`, `.../attributes-account/<key>`, `.../attributes-group/<groupId>/<key>`. Every one gets NameFormat `uri` (src/saml/assertion.ts:105).
- Phone input has spaces and hyphens removed before `^010\d{8}$` is checked (src/users/profile.ts:71).
- `/api/auth/phone-number/*` and `/api/auth/sign-in/phone-number` already answer 404 (src/audit/auth-middleware.ts:100). `/api/auth/update-user` is live and skips `validateProfile` and the self-service audit.
- The admin tab sends back the whole `fields` object it received (web/src/features/admin/user-detail/profile-tab.tsx:46). `user_profiles` rows outlive the user.

## D1. Telegram username storage

- Column `"user"."telegramUsername" TEXT NULL` (no default, no index). In `ensureApplicationTables` (src/db/schema.ts), using the `PRAGMA table_info("user")` result read at :8: when the table has `id` and lacks `telegramUsername`, run `ALTER TABLE "user" ADD COLUMN "telegramUsername" TEXT`. No backfill. better-auth's migration treats the extra column as safe; only required columns are refused (better-auth dist/db/get-migration.mjs:600).
- Chosen here: a column, not a `user_profiles.data` key. It shares the user row's lifecycle and is read with `name`/`phoneNumber`. It stays out of the `fields` object the admin tab round-trips. better-auth never sees it, because its adapter copies only declared fields (@better-auth/core dist/db/adapter/factory.mjs:146). It must not be declared as an `additionalFields` entry.
- Normalization, exported from src/users/profile.ts and shared by `validateProfile` and the lock (R6): `name` is trimmed. `phoneNumber`: `null` or `""` → `null`, otherwise remove `[\s-]`. `telegramUsername`: `null`, or empty after trim → `null`, otherwise trim and strip one leading `@`. A value that is neither string nor `null` never equals anything.
- Validation: `validateProfile` gains `telegramUsername?: string | null`. A non-null normalized value must match `^[A-Za-z0-9_]{5,32}$`. Error: 400 `{error: "텔레그램 사용자 이름은 @ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣으세요."}`.
- Chosen here: case is preserved and there is no uniqueness constraint, because the IdP cannot prove ownership of a handle.
- Old schema (R3): the profile GETs read `"telegramUsername"` in a statement of its own. `/^(?:D1_ERROR: )?no such column: telegramUsername(?: at offset \d+)?(?:: SQLITE_ERROR)?$/` yields `telegramUsername: null`; any other error propagates. D1 words the error `D1_ERROR: no such column: telegramUsername at offset 7: SQLITE_ERROR`, where the offset varies with the query, and bun:sqlite words it `no such column: telegramUsername`. The column is named unquoted in this read, because a double-quoted name that matches no column is read as a string literal when SQLite allows that. Until `/_internal/migrate` has run, only reads are tolerated: a profile write that includes `telegramUsername` and a mapping write answer 500.

## D2. Admin and self-service routes (complete shapes for the web commit)

All errors are `{error: string}` plus the extra keys shown. 401 `{error: "Unauthorized"}`/`"로그인이 필요합니다."` and 403 from the existing session and Origin checks are unchanged.

- `GET /api/admin/users/:id/profile` → `{login, name, email, phoneNumber: string|null, telegramUsername: string|null, fields: Record<string,string>, schema: ProfileField[]}`. Error: 404 `"사용자를 찾을 수 없습니다."`.
- `PUT /api/admin/users/:id/profile`: request `{name?, phoneNumber?: string|null, telegramUsername?: string|null, fields?}` → 200 `{saved: true}`. Errors: 400 (validation message), 404, 409 `"이 번호는 쓸 수 없습니다."`. `fields.telegramUsername` stays an unknown key (400).
  - Write order (R8): every submitted field is validated before any write. Then one `UPDATE "user"` sets whichever of `name`/`"telegramUsername"` were sent, with `"updatedAt"`. Then the phone, then `fields`. A phone 409 leaves `name`/`telegramUsername` written, as it does today for `name`. Audit: `identity.user.profile_update`.
  - R7: the phone statement (which also sets `"phoneNumberVerified" = 0`) runs only when the normalized number differs from the stored one. This is the comparison at src/users/me-routes.ts:164.
- `GET /api/me/profile` → `{name, email, login, phoneNumber, phoneVerified, smsAvailable, twoFactorEnabled, telegramUsername: string|null, editable: {name: boolean, phoneNumber: boolean, telegramUsername: boolean}, fields: {title, department, organization, manager}}`. Error: 404.
- `PUT /api/me/profile`: request `{name?, phoneNumber?, telegramUsername?}` → 200 `{saved: true}`. Errors: 400 (validation message); 403 `{error, reason: "field_locked", field: "name"|"phoneNumber"|"telegramUsername"}`; 409 `"이 번호는 쓸 수 없습니다."`; 500 `{error: "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.", reason: "settings_unavailable"}`.
  - Steps, all inside `identity.user.self_profile_update`: read the locks (D4), read the current row, apply `lockedChange`, validate what remains, then write in the admin order (name and Telegram in one statement, phone only when changed).
- `GET/PUT/DELETE /api/admin/settings[/:key]` are unchanged. The settings page renders the new group without code (request `{value: "on"|"off"}` → `{key, value}`; reset → `{key, reset: true}`).
- Closing `/api/auth/update-user`: add `"/update-user"` to `disabledPaths` (src/auth/config.ts:57). It returns 404 for everyone. Chosen here: closed outright, not made lock-aware, because the SPA never calls it and it bypasses `validateProfile` and the audit.

## D3. Per-application SAML attribute mapping

```sql
CREATE TABLE IF NOT EXISTS saml_attribute_mappings (
  provider_id TEXT NOT NULL REFERENCES saml_service_providers (id) ON DELETE CASCADE,
  position INTEGER NOT NULL, source TEXT NOT NULL, attribute_name TEXT NOT NULL,
  updated_by TEXT NOT NULL, updated_at TEXT NOT NULL,
  PRIMARY KEY (provider_id, attribute_name))
```

- **Scope (R1).** A mapping belongs to the SP registration and applies to every application bound to that entity id. Provider deletion (`removeProvider`, src/applications/integration-routes.ts:82, and `DELETE /api/admin/saml-service-providers/:id`) cascades. Foreign keys are enforced (D1 default; tests/test-d1.ts:17). On D1, rows removed by `ON DELETE CASCADE` are added to `meta.changes`, so a delete that can cascade into this table counts as done when `meta.changes >= 1`, never when it equals 1 (`DELETE /api/admin/saml-service-providers/:id`, src/saml/routes.ts).
  - `updateApplication` (src/applications/store.ts:264): when a SAML application's binding changes, the `UPDATE applications` runs in one `DB.batch` with `DELETE FROM saml_attribute_mappings WHERE provider_id IN (SELECT id FROM saml_service_providers WHERE entity_id = ?old) AND NOT EXISTS (SELECT 1 FROM applications WHERE protocol = 'saml' AND binding = ?old)`, placed after the update. Chosen here: if that batch fails with exactly the R3 missing-table error, the `UPDATE` runs alone, since no rows can exist yet.
- Chosen here: `source` has no CHECK constraint. The enum lives in new src/saml/attribute-mapping.ts (`MAPPING_SOURCES = ["name", "email", "phoneNumber", "telegramUsername"]`; `"picture"` was added by [profile-picture.md](profile-picture.md)), because SQLite cannot widen a CHECK without rebuilding the table.
- **Routes** in src/applications/integration-routes.ts: app via `getApplication`, provider via `samlByEntity` (:40).
  - `GET /api/admin/applications/:slug/saml-attributes` → `{sources: string[], mappings: Array<{source, name}>, sharedWith: Array<{slug, name}>}`. `mappings` is in `position` order. `sharedWith` lists the other applications bound to the entity id, by name.
  - `PUT` with `{mappings: Array<{source, name}>}` replaces the list (`[]` clears). In one `DB.batch` it deletes the provider's rows and inserts with `position` = index. 200 returns the GET shape.
  - Errors: 401/403 `requireAdministrator`; 404 `"앱을 찾을 수 없습니다."`; 409 `"SAML 앱이 아닙니다."`; 404 `"SAML 서비스 제공자를 찾을 수 없습니다."`.
  - 400 `{error, reason, index?}` (`index` = first offending entry): `invalid_body` `"요청 형식이 올바르지 않습니다."`, `too_many` `"속성은 32개까지 보낼 수 있습니다."`, `unknown_source` `"알 수 없는 원본 항목입니다."`, `invalid_name` `"속성 이름이 올바르지 않습니다."`, `duplicate_name` `"같은 속성 이름이 두 번 있습니다."`, `reserved_name` `"이 속성 이름은 시스템이 이미 씁니다."`.
- **Name rule** (R2): at most 32 entries; `source` in `MAPPING_SOURCES`; `name` is a string, trimmed, 1–256 characters, with no `[\u0000-\u001f\u007f]` and no unpaired surrogate, U+FFFE, U+FFFF or U+0085 (standard verifiers reject a Name containing it). It matches either the uri regex `^[A-Za-z][A-Za-z0-9+.-]*:\S+$` or `^[A-Za-z_][A-Za-z0-9_.-]*$`, and is unique within the list by exact comparison. A source may repeat under different names.
- **Collisions.** Chosen here: `entitlements` and any Name starting with `claimNamespace(env) + "/"` are refused (`reserved_name`). At release, a mapped Name equal to one `samlAttributeRelease` produced is dropped and the existing attribute is kept, so existing output never changes. Reserved Names are also skipped at release, whatever the claim flags say, so a row inserted by direct SQL cannot reach them.
- **Audit:** `saml.service_provider.attribute_mapping.update` (`auditStandaloneOperation`; actor admin, target provider id, `eventContext: {slug, mappings}`).
- **Release.** In src/saml/protocol-routes.ts, after `samlAttributeRelease` (:160), `mappedSamlAttributes(env, provider.id, userId, existing)` appends to `existing`. It ignores `ENABLE_ACCOUNT_CLAIMS`/`ENABLE_ATTRIBUTE_CLAIMS` and `claim_release_policies`.
  - It reads rows by `position`. Exactly `/^(?:D1_ERROR: )?no such table: (?:main\.)?saml_attribute_mappings(?:: SQLITE_ERROR)?$/` counts as no rows (R3). Only when rows exist does it run `SELECT name, email, "phoneNumber", "telegramUsername" FROM "user" WHERE id = ?`. Every other error propagates inside `saml.assertion.issue`, so no assertion is issued.
  - Chosen here: rows whose stored Name fails the Name rule are skipped, which covers direct SQL.
- **Values.** `name`, `email` and `telegramUsername` go out as stored; `phoneNumber` follows D5. A null or whitespace-only value yields no attribute (R2). So does a value containing U+000D, an unpaired surrogate, or any character outside XML 1.0 `Char` (test: `/^[\t\n\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]*$/u` fails). So does a value containing U+0085 or U+2028: both are XML characters, but standard verifiers normalize them as line ends, so an assertion carrying them in text would not verify.
- **NameFormat.** Each attribute carries an optional `nameFormat` (absent = `uri`) on `SamlReleasedAttribute` and `SamlResponseParams.attributes`, and `buildAttributeStatement` writes it into `NameFormat`. Mapped Names matching the uri regex get `urn:oasis:names:tc:SAML:2.0:attrname-format:uri`; others get `...:basic`. Existing attributes keep `uri`. The C14N serialization (per-value `xmlns:xsi`, `PrefixList="xs"`) is untouched.

## D4. Self-service field lock

- **Setting.** Chosen here: one settings group `profile` (`프로필 직접 수정`) with three enum keys in src/settings/registry.ts, because the registry stores scalars only. This reuses the settings page, the `admin.setting.updated`/`admin.setting.reset` audit and env fallback, and the page is the right home for a deployment-wide rule.
  - Keys `profile.self_edit_name`, `profile.self_edit_phone_number`, `profile.self_edit_telegram_username`, with envName `PROFILE_SELF_EDIT_NAME`, `PROFILE_SELF_EDIT_PHONE_NUMBER`, `PROFILE_SELF_EDIT_TELEGRAM_USERNAME` (added to `Env`, src/env.ts). Options `on` `사용자가 수정`, `off` `관리자만`; default `on`.
- **Value rule (R5).** A value that is present (stored row, else Env) and not exactly `on` closes the field. Absent everywhere means open. Chosen here: an Env value counts as present when it is non-empty after trim, as in `resolveSettings` (src/settings/store.ts:98).
- **Freshness (R4).** New src/users/profile-lock.ts `selfEditLocks(env)` runs `SELECT key, value FROM app_settings WHERE key IN (?, ?, ?)` uncached on every self-service PUT. A read error answers the 500 above and writes nothing.
  - Its Env fallback reads the deployment value through new `deploymentEnv(env)` in src/settings/store.ts. `applySettings` records the Env it was given in a WeakMap keyed by the object it returns, so a stale cached overlay cannot hide a reset. `editable` in GET may use the cached `context.env`, with the same rule.
- **Comparison (R6).** `lockedChange(locks, current, body)` processes `name`, `phoneNumber`, `telegramUsername` in that order. For each closed field present in the body, it normalizes the submitted value and the stored value with the D1 functions.
  - Equal: the field is removed from the update, without validation and without a write. Different: the result is `{field}`, answered with 403 and messages `이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.`, `휴대전화 번호는 …`, `텔레그램 사용자 이름은 …` (same tail). Nothing is written, even for open fields in the same request.
- Admin routes never consult the lock.
- **User page.** A closed field has no edit button and shows `관리자가 관리하는 항목입니다.`. When `phoneNumber` is closed, verification stays available.

## User-reachable write paths for `name`, `phoneNumber`, `telegramUsername`

Verified against better-auth 1.7.18 and the plugins configured in src/auth/config.ts.

1. `PUT /api/me/profile` writes all three. The lock is enforced there.
2. `POST /api/auth/update-user` (better-auth dist/api/routes/update-user.mjs:14) writes `name`, `image`, `username`/`displayUsername` and `phoneNumber: null`. The phone-number hook (dist/plugins/phone-number/index.mjs:47) rejects only non-null values. Closed by `disabledPaths` (D2).
3. `POST /api/auth/phone-number/verify` with `updatePhoneNumber: true` (dist/plugins/phone-number/routes.mjs:334) sets a new number. It is already 404 at src/audit/auth-middleware.ts:100, which must stay.
4. `POST /api/auth/admin/update-user` is admin-only (admin-plugin permission plus the `/api/auth/admin/*` gate in auth-middleware.ts), so it is an admin edit and not locked. An impersonation session reaches only paths 1–3, so it obeys the lock.
5. `/api/me/phone/send-code` and `/api/me/phone/verify` change only `phoneNumberVerified`, guarded by `"phoneNumber" = ?` (src/users/phone-verification.ts:108). They are allowed when the phone is closed.
6. No write path for these fields: `/sign-up/email` (`disableSignUp`), `/change-email` and `/delete-user` (disabled by default), `/update-session`, social sign-in and linking (no `socialProviders`), passkey, two-factor and oauth-provider routes. `telegramUsername` is invisible to better-auth.
7. Not self-service, unaffected: inbound SCIM (src/scim/server.ts:282) and admin user creation (src/auth/activation-routes.ts).

## D5. Phone release format

`phoneNumber` goes out as `"+82" + stored.slice(1)` when the stored value matches `^010\d{8}$`, whatever `phoneNumberVerified` says. Chosen here: any other stored value emits no attribute. Storage, input validation, OIDC `phone_number` and WS-Fed are unchanged.

## D6. Language

UI strings are Korean (quoted above). Code, comments, docs and commits are English.

## Acceptance checks

Checks 21–32 sign a real assertion and must pass `verifyAsServiceProvider`. Commit 3 moves `createIdp` and `verifyAsServiceProvider` (with their constants) from tests/saml/assertion-signature-interop.test.ts into an exported module, tests/saml/signature-verifier.ts (a sibling of tests/saml/saml-x509.ts), and the interop test imports them. Route-level tests pass the configured IdP certificate.

1. Admin `PUT` `{telegramUsername: "@Solix_dev"}` stores `Solix_dev`, and both GETs return it.
2. `abcd`, `@@abcde`, `ab cde`, `@` and a 33-character value each get 400 with nothing stored; `""` and `null` clear to `null`.
3. A self `PUT` of `telegramUsername` while the field is open stores it and records `identity.user.self_profile_update`.
4. An admin save that changes only `telegramUsername` (and resends the stored phone) leaves `phoneNumberVerified` unchanged.
5. An admin `PUT` with a new name and Telegram username and a phone held by another user gets 409; name and Telegram are written, the phone is unchanged.
6. An admin `PUT` with a valid name and an invalid Telegram username gets 400, and nothing is written.
7. `POST /api/auth/update-user` with `{name}` and with `{phoneNumber: null}` gets 404, and nothing changes.
8. `POST /api/auth/phone-number/verify` with `updatePhoneNumber: true` gets 404.
9. On a `user` table without the column, both profile GETs return `telegramUsername: null`.
10. Running `/_internal/migrate` twice succeeds, and pre-existing users have `"telegramUsername" IS NULL`.
11. For each field closed in turn, a self `PUT` that changes it gets 403 `field_locked` naming that field, and the stored value is unchanged.
12. A self `PUT` that resubmits a closed field's value gets 200, including when it differs from the stored value only by normalization (stored name ` Kim` vs `Kim`, `010-1234-5678`, `@handle1`).
13. A self `PUT` that changes an open field and a closed field together gets 403 and changes neither.
14. An admin `PUT` changes all three fields while all are closed.
15. An impersonation session changing a closed field gets 403 `field_locked`.
16. With `phoneNumber` closed, send-code then verify sets `phoneNumberVerified = 1` and keeps the number.
17. `editable` mirrors the settings; with nothing stored or set, all three are `true`.
18. Storing `off` (with the settings cache warm) closes the field on the next `PUT`, and a reset reopens it on the next `PUT`.
19. `PROFILE_SELF_EDIT_NAME=yes` in Env with no stored row closes `name`.
20. A failing `app_settings` read during a self `PUT` gives 500 `settings_unavailable`, and nothing is written.
21. A mapping `name→displayName`, `phoneNumber→mobile`, `telegramUsername→telegramUsername` yields exactly those Names with NameFormat `basic` and the stored values.
22. A mapping to `urn:oid:2.5.4.42` gets NameFormat `uri`.
23. No mapping rows and flags unset: the assertion has no AttributeStatement.
24. No mapping rows, flags set and a policy row: the same Names, NameFormats and values as before the change.
25. With `saml_attribute_mappings` absent, the AttributeStatement equals the pre-change output, and `user` is not read.
26. A stored `01012345678` goes out as `+821012345678`, also when the number is unverified.
27. Null `phoneNumber` and `telegramUsername` produce no `Attribute` and no empty `AttributeValue` for those entries.
28. Mapped attributes go out with both flags unset and with a deny-all policy row.
29. A `user.name` containing `\r` (set by direct SQL) and one containing an unpaired surrogate each omit `displayName`, and the assertion still verifies.
30. A mapping row inserted directly with an existing-path Name leaves only the existing attribute.
31. A mapping on SP A leaves the assertion to SP B unchanged. Rebinding A's only application removes A's rows; rebinding while another application binds A keeps them, and GET lists that application in `sharedWith`.
32. A mapping row with Name `a b` inserted directly is skipped.
33. Mapping `PUT` gets 400 with the matching `reason` for each of: duplicate Name, `entitlements`, `<origin>/claims/x`, a source outside `MAPPING_SOURCES`, a control character, U+FFFE, an unpaired surrogate, `display name`, 257 characters, 33 entries.
34. Mapping `PUT` records `saml.service_provider.attribute_mapping.update` with the provider id as target; a non-admin gets 401/403.
35. Deleting the application with its unshared provider, or the provider itself, removes its rows.

## Commits

Each commit passes `bun run typecheck` and `bun test tests/` on its own. Commit 1 lands first; commits 2, 3 and 4 are built in parallel on top of it and share no file.

1. `feat(users): Telegram username field and stricter profile writes`: src/db/schema.ts (column), src/users/profile.ts, src/users/admin-routes.ts, src/users/me-routes.ts, src/auth/config.ts, tests/users/profile-telegram.test.ts. Checks 1–10.
2. `feat(users): let administrators lock self-service profile fields`: src/settings/registry.ts, src/settings/store.ts, src/env.ts, src/users/profile-lock.ts (new), src/users/me-routes.ts, tests/users/profile-lock.test.ts. Checks 11–20.
3. `feat(saml): per-application attribute mapping`: src/db/schema.ts (table), src/saml/attribute-mapping.ts (new), src/applications/integration-routes.ts, src/applications/store.ts, src/saml/protocol-routes.ts, src/claims/protocol-claims.ts (type only), src/saml/assertion.ts, tests/saml/signature-verifier.ts (new), tests/saml/assertion-signature-interop.test.ts, tests/saml/saml-attribute-mapping.test.ts. Checks 21–35.
4. `feat(web): profile, lock and SAML attribute screens`: web/src/features/admin/user-detail/profile-tab.tsx (Telegram input), web/src/features/me/my-account-page.tsx (Telegram row and dialog, closed-field note), web/src/features/admin/integration/saml-attributes-panel.tsx (new; section `보내는 속성`, source labels `이름`, `이메일`, `휴대전화 번호 (+82 형식)`, `텔레그램 사용자 이름`, and a `sharedWith` note `같은 서비스 제공자를 쓰는 다른 앱에도 적용됩니다:`), web/src/features/admin/integration/sign-on-panel.tsx (renders the panel in `SamlPanel`), docs/api/backend-api-v1.md (routes above plus an index line for this note).

## Out of scope

- Profile picture upload and storage (see [profile-picture.md](profile-picture.md), which also adds the `picture` source).
- OIDC and WS-Fed phone format.
- AuthnRequest intake (signing requirement, parser strictness).
- SP metadata import.
- Renaming or mapping custom `object_attributes`.
- Any migration or backfill of existing data.
