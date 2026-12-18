# Profile fields and per-application SAML attribute release

**Status:** design contract; not implemented. Decisions D1–D6 are fixed; "Chosen here" marks choices the code forced.

## Purpose

A SAML application reads `displayName`, `mobile` and `telegramUsername` by exact attribute Name. Administrators set name, phone and Telegram username for any user and decide, per field, whether users may edit it themselves.
This note fixes storage, routes, enforcement points and release rules so the change lands in three self-contained commits.

## Corrections to the survey

- Existing SAML release (`samlAttributeRelease`, src/claims/protocol-claims.ts:266) also emits `entitlements` (bare Name, multi-valued) and `<origin>/claims/active-account-{id,name,role}`, `.../attributes-account/<key>`, `.../attributes-group/<groupId>/<key>`; every one gets NameFormat `uri` (src/saml/assertion.ts:99).
- Phone input has spaces and hyphens removed before `^010\d{8}$` is checked (src/users/profile.ts:71).
- `/api/auth/phone-number/*` and `/api/auth/sign-in/phone-number` already answer 404 (src/audit/auth-middleware.ts:100). `/api/auth/update-user` is live and skips `validateProfile` and the self-service audit.
- The admin profile tab sends back the whole `fields` object it received (web/src/features/admin/user-detail/profile-tab.tsx:46), and `user_profiles` rows are never deleted with the user.

## D1. Telegram username storage

- Column `"user"."telegramUsername" TEXT NULL` (no default, no index). In `ensureApplicationTables` (src/db/schema.ts), using the `PRAGMA table_info("user")` result already read at :8: when the table has `id` and lacks `telegramUsername`, run `ALTER TABLE "user" ADD COLUMN "telegramUsername" TEXT`. No backfill.
- Chosen here: a column, not a `user_profiles.data` key. It ties the value to the user row's lifecycle, sits next to `name`/`phoneNumber` so release reads one row, and does not leak into the `fields` object the admin tab round-trips. better-auth never sees it, because its adapter output only copies declared schema fields (`transformOutput`, @better-auth/core dist/db/adapter/factory.mjs:146). It must not be declared as a better-auth `additionalFields` entry.
- Validation, in `validateProfile` (src/users/profile.ts), new key `telegramUsername` on `ProfileUpdate` (`string | null`): `null`, or a string that is empty after trim, clears it (`null`). Otherwise trim, strip one leading `@`, require `^[A-Za-z0-9_]{5,32}$`, store the result. Failure: 400 `{error: "텔레그램 사용자 이름은 @ 없이 영문, 숫자, 밑줄로 5자에서 32자까지 넣으세요."}`.
- Chosen here: case is preserved and there is no uniqueness constraint, because the IdP cannot prove ownership of a Telegram handle.

## D2. Admin and self-service edits

- `GET /api/admin/users/:id/profile` adds `telegramUsername: string | null`. `PUT` accepts `telegramUsername` next to `name`/`phoneNumber`/`fields` and writes `UPDATE "user" SET "telegramUsername" = ?, "updatedAt" = ? WHERE id = ?` inside the existing `identity.user.profile_update` unit. `fields.telegramUsername` stays rejected as an unknown key.
- `GET /api/me/profile` adds `telegramUsername: string | null` and `editable: {name: boolean, phoneNumber: boolean, telegramUsername: boolean}`. `PUT /api/me/profile` passes `{name, phoneNumber, telegramUsername}` from the body to `validateProfile` and writes inside `identity.user.self_profile_update`. Response unchanged: `{saved: true}`.
- UI: a `텔레그램 사용자 이름` input on profile-tab.tsx (sent with the other fields), and a row with an edit dialog on web/src/features/me/my-account-page.tsx (shown as `@` + value).
- Existing behaviour kept: admin `PUT` resets `phoneNumberVerified` whenever `phoneNumber` is sent. That is not changed here.

## D3. Per-application SAML attribute mapping

Table (src/db/schema.ts, `CREATE TABLE IF NOT EXISTS`):

```sql
saml_attribute_mappings (
  provider_id TEXT NOT NULL REFERENCES saml_service_providers (id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  source TEXT NOT NULL,
  attribute_name TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (provider_id, attribute_name)
)
```

- Chosen here: keyed by the immutable `saml_service_providers.id` with `ON DELETE CASCADE`, because both delete paths (`removeProvider` in src/applications/integration-routes.ts and `DELETE /api/admin/saml-service-providers/:id`) delete the provider row and FKs are enforced (D1 by default, tests/test-d1.ts:17).
- Chosen here: `source` has no CHECK constraint. The enum lives in code (`MAPPING_SOURCES = ["name", "email", "phoneNumber", "telegramUsername"]` in new src/saml/attribute-mapping.ts) because SQLite cannot widen a CHECK without rebuilding the table.
- Routes in src/applications/integration-routes.ts (slug-addressed like the console's other SAML settings; app resolved with `getApplication`, provider with `samlByEntity`):
  - `GET /api/admin/applications/:slug/saml-attributes` → 200 `{sources: string[], mappings: Array<{source: string, name: string}>}` in `position` order; `[]` when none.
  - `PUT /api/admin/applications/:slug/saml-attributes` with body `{mappings: Array<{source, name}>}` replaces the whole list (`[]` clears). In one `DB.batch`: delete the provider's rows, then insert with `position` = array index. 200 returns the stored list.
  - Errors: 401/403 from `requireAdministrator`; 404 `{error: "앱을 찾을 수 없습니다."}`; 409 `{error: "SAML 앱이 아닙니다."}` for another protocol; 404 `{error: "SAML 서비스 제공자를 찾을 수 없습니다."}`; 400 `{error, reason, index?}` with `reason` one of `invalid_body`, `too_many`, `unknown_source`, `invalid_name`, `duplicate_name`, `reserved_name` (`index` = first offending entry).
- Validation: at most 32 entries; each entry is an object with string `source` in `MAPPING_SOURCES` and string `name`; `name` is trimmed, 1–256 characters, no `[\u0000-\u001f\u007f]`, unique within the list by exact (case-sensitive) comparison. The same source may appear under several names.
- Collisions. Chosen here: a Name equal to `entitlements` or starting with `claimNamespace(env) + "/"` is refused at write time (`reserved_name`). At release time, a mapped entry whose Name equals a Name already produced by `samlAttributeRelease` is dropped and the existing attribute is kept. Existing output therefore never changes, even after an origin change.
- Audit: `saml.service_provider.attribute_mapping.update` through `auditStandaloneOperation`, actor = admin, target = provider id, `eventContext: {slug, mappings}`.
- Release, in src/saml/protocol-routes.ts after `samlAttributeRelease`: `mappedSamlAttributes(env, provider.id, userId, existing)` from src/saml/attribute-mapping.ts reads the rows and `SELECT name, email, "phoneNumber", "telegramUsername" FROM "user" WHERE id = ?`. It is not gated by `ENABLE_ACCOUNT_CLAIMS`/`ENABLE_ATTRIBUTE_CLAIMS` or `claim_release_policies`. The result is concatenated to `existing` and passed as `attributes`.
- Values: `name`, `email` and `telegramUsername` are released as stored. `phoneNumber` follows D5. A null, empty or whitespace-only source value yields no attribute for that entry.
- NameFormat: each released attribute carries `nameFormat`. Mapped entries get `urn:oasis:names:tc:SAML:2.0:attrname-format:uri` when the Name matches `^[A-Za-z][A-Za-z0-9+.-]*:\S+$`, otherwise `...:attrname-format:basic`. Every existing-path attribute keeps `uri`. `SamlReleasedAttribute` and `SamlResponseParams.attributes` gain an optional `nameFormat` (absent = `uri`); `buildAttributeStatement` writes it as the `NameFormat` value. Serialization is otherwise left to the C14N change.
- Chosen here: a database error while reading mappings or sources propagates inside the `saml.assertion.issue` unit, so no assertion is issued. An assertion missing configured attributes would provision a wrong account downstream, and a failed sign-in can be retried.
- UI: new web/src/features/admin/integration/saml-attributes-panel.tsx, rendered by `SamlPanel` in sign-on-panel.tsx as section `보내는 속성` (rows of source select + Name input; labels `이름`, `이메일`, `휴대전화 번호 (+82 형식)`, `텔레그램 사용자 이름`).

## D4. Self-service field lock

- Setting. Chosen here: one settings group `profile` (`프로필 직접 수정`) holding three registry enum keys, because the registry stores scalars only. This reuses the settings page, validation, `admin.setting.updated`/`admin.setting.reset` audit, env fallback and cache without a new table or route. The keys are `profile.self_edit_name`, `profile.self_edit_phone_number` and `profile.self_edit_telegram_username`, with envName `PROFILE_SELF_EDIT_NAME`, `PROFILE_SELF_EDIT_PHONE_NUMBER` and `PROFILE_SELF_EDIT_TELEGRAM_USERNAME` (added to `Env` in src/env.ts). Options are `on` (`사용자가 수정`) and `off` (`관리자만`), default `on`. Only `off` closes a field.
- Chosen here: the toggle lives on the admin settings page (src/settings/registry.ts, rendered generically), because the lock applies to the whole deployment, not to one user or app. Changes reach other isolates within the 30-second settings cache.
- Enforcement: new src/users/profile-lock.ts exports `selfEditable(env)` and `lockedChange(env, current, update)`. The latter returns the first closed field, in the order `name`, `phoneNumber`, `telegramUsername`, whose normalized new value differs exactly from the stored value. The `PUT /api/me/profile` handler reads the current row and calls it inside the audited unit, before any write. On a hit it answers 403 `{error, reason: "field_locked", field}` and writes nothing, even for open fields in the same request. Messages: `이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.`, `휴대전화 번호는 …`, `텔레그램 사용자 이름은 …` (same tail).
- Admin routes never call `lockedChange`.
- User page: a closed field has no edit button and shows `관리자가 관리하는 항목입니다.`. When `phoneNumber` is closed, the verify button stays.

## User-reachable write paths for `name`, `phoneNumber`, `telegramUsername`

Verified against better-auth 1.7.18 (node_modules/better-auth/dist) and the plugins configured in src/auth/config.ts.

1. `PUT /api/me/profile` (src/users/me-routes.ts) writes all three. The lock is enforced there (D4).
2. `POST /api/auth/update-user` (api/routes/update-user.mjs:14) writes `name`, `image`, `username`/`displayUsername` and `phoneNumber: null`. The phone-number hook (plugins/phone-number/index.mjs) rejects only non-null `phoneNumber`; null passes `parseUserInput` because that field has no `input: false`. Closed by adding `"/update-user"` to `disabledPaths` in src/auth/config.ts (404 for everyone, whatever the lock says). Chosen here: closed outright, not made lock-aware, because the SPA never calls it and it bypasses `validateProfile` and the audit.
3. `POST /api/auth/phone-number/verify` with `updatePhoneNumber: true` (plugins/phone-number/routes.mjs:245) sets a new verified number for the session user. It is already 404 at src/audit/auth-middleware.ts:100; that block must stay.
4. `POST /api/auth/admin/update-user` is administrator-only (admin plugin permission and the `/api/auth/admin/*` gate in auth-middleware.ts), so it counts as an admin edit and is not locked. An impersonation session reaches only paths 1–3, so it obeys the lock.
5. `POST /api/me/phone/send-code` and `/api/me/phone/verify` change only `phoneNumberVerified`, guarded by `"phoneNumber" = ?` (src/users/phone-verification.ts:108). They stay allowed when `phoneNumber` is closed.
6. No write path for these fields: `/sign-up/email` (`disableSignUp`), `/change-email` (disabled by default), `/delete-user` (disabled by default), `/update-session` (session row only), social sign-in and linking (no `socialProviders`), passkey, two-factor and oauth-provider routes. `telegramUsername` is invisible to better-auth (D1).
7. Not self-service, therefore unaffected: inbound SCIM (`src/scim/server.ts:282`, bearer token) and admin user creation (src/auth/activation-routes.ts).

## D5. Phone release format

`mappedSamlAttributes` releases `phoneNumber` as `"+82" + stored.slice(1)` when the stored value matches `^010\d{8}$`, whatever `phoneNumberVerified` says. Chosen here: a stored value that does not match emits no attribute, so a non-E.164 value never goes out. Storage, input validation, OIDC `phone_number` and WS-Fed stay as they are.

## D6. Language

UI strings are Korean (quoted above). Code, comments, docs and commits are English.

## Acceptance checks

1. Admin `PUT` `{telegramUsername: "@Solix_dev"}` stores `Solix_dev`; both profile `GET`s return it.
2. `abcd`, `@@abcde`, `ab cde`, `@` and a 33-character value each get 400 with nothing stored; `""` and `null` clear the value to `null`.
3. Self `PUT` of `telegramUsername` while open stores it and records `identity.user.self_profile_update`.
4. A mapping `name→displayName`, `phoneNumber→mobile`, `telegramUsername→telegramUsername` yields exactly those three `Attribute` Names with NameFormat `basic` and the stored values.
5. A mapping to `urn:oid:2.5.4.42` gets NameFormat `uri`.
6. An app with no mapping rows, flags unset, issues an assertion with no AttributeStatement, as before.
7. An app with no mapping rows, flags set and a `claim_release_policies` row, releases the same Names, NameFormats and values as `samlAttributeRelease` did before the change.
8. A stored `01012345678` is released as `+821012345678`, also when `phoneNumberVerified = 0`.
9. A user with null `phoneNumber` and `telegramUsername` gets no `Attribute` for those entries and no empty `AttributeValue`.
10. Mapped attributes are released with both flags unset and with a policy row that denies every kind.
11. Mapping `PUT` gets 400 with the matching `reason` for each of: duplicate Name, `entitlements`, `<origin>/claims/x`, source `picture`, a control character, a 257-character Name, 33 entries.
12. A mapping row inserted directly with an existing-path Name leaves only the existing attribute and its value in the assertion.
13. Mapping `PUT` records `saml.service_provider.attribute_mapping.update` with the provider id as target; a non-admin gets 401/403.
14. Deleting the application (or the provider) removes its `saml_attribute_mappings` rows.
15. For each field closed in turn, a self `PUT` that changes it gets 403 `reason: "field_locked"` with that `field`, and the stored value is unchanged.
16. A self `PUT` that repeats the current value of a closed field gets 200.
17. A self `PUT` that changes an open field and a closed field together gets 403 and changes neither.
18. Admin `PUT` changes all three fields while all are closed.
19. `POST /api/auth/update-user` with `{name}` and with `{phoneNumber: null}` gets 404 and changes nothing.
20. `POST /api/auth/phone-number/verify` with `updatePhoneNumber: true` gets 404.
21. With `phoneNumber` closed, `/api/me/phone/send-code` then `/api/me/phone/verify` sets `phoneNumberVerified = 1` and leaves the number unchanged.
22. `GET /api/me/profile` `editable` mirrors the three settings; with nothing stored all three are `true`.

## Commits

1. `feat(users): Telegram username as an admin- and self-editable profile field`: src/db/schema.ts (column), src/users/profile.ts, src/users/admin-routes.ts, src/users/me-routes.ts, web/src/features/admin/user-detail/profile-tab.tsx, web/src/features/me/my-account-page.tsx, tests/users/profile-telegram.test.ts. Checks 1–3.
2. `feat(users): let administrators lock self-service profile fields`: src/settings/registry.ts, src/env.ts, src/users/profile-lock.ts (new), src/users/me-routes.ts, src/auth/config.ts, web/src/features/me/my-account-page.tsx, tests/users/profile-lock.test.ts. Checks 15–22.
3. `feat(saml): per-application attribute mapping`: src/db/schema.ts (table), src/saml/attribute-mapping.ts (new), src/applications/integration-routes.ts, src/saml/protocol-routes.ts, src/claims/protocol-claims.ts (type only), src/saml/assertion.ts, web/src/features/admin/integration/saml-attributes-panel.tsx (new), web/src/features/admin/integration/sign-on-panel.tsx, tests/saml/saml-attribute-mapping.test.ts. Checks 4–14.

Order: commit 1 first. Commit 3 reads the column, and commits 1 and 2 share `me-routes.ts` and `my-account-page.tsx`. After commit 1, commits 2 and 3 touch disjoint files and can proceed in parallel. Commit 3 rebases onto the C14N change to `assertion.ts`.

## Out of scope

- Profile picture (`picture` source, `user.image`).
- OIDC and WS-Fed phone format.
- AuthnRequest intake (signing requirement, parser strictness).
- SP metadata import.
- Renaming or mapping custom `object_attributes`.
- Any migration or backfill of existing data.
