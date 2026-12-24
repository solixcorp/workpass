# Internal Auth Backend API v1 (Draft)

**Status:** implementation contract draft. Browser/UI screens are out of scope. The OAuth authorize and consent paths are protocol endpoints required for relying parties, not a frontend deliverable.

## Design notes

- [Access requests](../design/access-requests.md) — time-limited application access approvals.
- [Account activation](../design/account-activation.md) — account activation flow.
- [Application MFA methods](../design/app-mfa-methods.md) — per-application second-factor restrictions.
- [Application provisioning](../design/app-provisioning.md) — per-application provisioning configuration and sync.
- [Applications](../design/applications.md) — application registry and launch surface.
- [Audit query](../design/audit-query.md) — event filtering and request metadata.
- [Authentik policies](../design/authentik-policies.md) — policy engine and bindings.
- [CIBA](../design/ciba.md) — client-initiated backchannel authentication.
- [Delivery settings](../design/delivery-settings.md) — administrator-configured message delivery.
- [Device flow](../design/device-flow.md) — OAuth device authorization.
- [Directory groups](../design/directory-groups.md) — first-party groups and membership.
- [Email providers](../design/email-providers.md) — email provider integration.
- [Entitlements](../design/entitlements.md) — application entitlements.
- [Integrations administration](../design/integrations-admin.md) — administrator integration views.
- [Location scopes](../design/location-scopes.md) — scoped sign-in location policies.
- [Logout approvals](../design/logout-approvals.md) — approved back-channel logout destinations.
- [Multi-accounts](../design/multi-accounts.md) — account membership and session context.
- [Notification center](../design/notification-center.md) — user-facing notifications.
- [Object attributes](../design/object-attributes.md) — custom attributes and claim release.
- [OIDC initiated login](../design/oidc-initiated-login.md) — application launch initiation.
- [Password link request](../design/password-link-request.md) — password setup link requests.
- [OPAQUE password change](../design/password-change.md) — session-bound password confirmation and credential replacement.
- [Profile attribute release](../design/profile-attribute-release.md) — profile fields, self-service field lock and per-application SAML attribute mapping.
- [Profile pictures](../design/profile-picture.md) — profile pictures cropped in the browser, stored in R2 and released as a SAML attribute.
- [SCIM leases](../design/scim-lease.md) — provisioning leases and reconciliation.
- [Security notifications](../design/security-notifications.md) — security-event notifications.
- [SWA workflow](../design/swa-workflow.md) — secure web authentication grants.
- [Universal logout](../design/universal-logout.md) — application session termination.
- [WS-Federation profile](../design/wsfed-profile.md) — WS-Federation protocol profile.

## Conventions

- Base URL: `https://<configured-idp-host>`.
- JSON request/response bodies unless noted. All routes are served by the Cloudflare Worker.
- Authentication sessions use `HttpOnly`, `Secure` (on HTTPS), `SameSite` cookies issued by Better Auth. Do not expose the session token in frontend storage.
- Rate limiting, trusted origins, HTTPS, and Cloudflare deployment secrets are required before production; current code uses a local configuration-first PoC.
- Better Auth rate limits are configured to persist in D1, with stricter limits for password and passkey verification endpoints. Review the thresholds and D1 write cost before rollout.
- Errors use a non-sensitive JSON message/code. Never return password hashes, secret material, or raw internal errors.
- Public self-service account creation is disabled. A short-lived bootstrap registration route is only available when the deployment explicitly enables it and supplies a separate bearer token.

## Health

### `GET /`

Returns service status and pointers to the external API contract and OIDC discovery document. Does not expose identity data or secrets.

### `GET /health`

Unauthenticated process/runtime liveness only; does not expose D1 state, credentials, or tenant data.

```json
{ "status": "ok", "runtime": "cloudflare-workers" }
```

## Local operator setup (no UI)

1. Copy `.dev.vars.example` to the ignored `.dev.vars` and replace the auth secret and migration token with independent random values.
2. Temporarily set `ENABLE_MIGRATIONS=true` in `.dev.vars`, start `bun run dev:local`, and call `POST /_internal/migrate` with `Authorization: Bearer <MIGRATION_TOKEN>`.
2a. Local verification smokes (disposable databases only): `bun run scripts/passkey-smoke.ts --migrate-token <t> --admin-token <t>` drives both passkey verification ceremonies headlessly, and `bun run scripts/directory-smoke.ts --migrate-token <t> --admin-token <t>` exercises the directory group API including authorization and audit checks.
3. Temporarily set `ENABLE_ADMIN_BOOTSTRAP=true` and a random `ADMIN_BOOTSTRAP_TOKEN` of at least 32 bytes; call `POST /api/admin/bootstrap` with that bearer token to create the first admin account. The endpoint works only while the user table is empty and assigns the admin role.
4. Turn both feature flags off, remove both temporary tokens from `.dev.vars`, restart the Worker, and sign in through the normal API before calling admin APIs.

Never commit `.dev.vars`, production secrets, migration tokens, or bootstrap tokens. This is an operator bootstrap procedure, not an employee self-registration flow.

## Password and username authentication (DISABLED by default)

Both routes below fail closed: they respond `404` unless the deployment
explicitly sets `ALLOW_PLAINTEXT_PASSWORD_LOGIN=true` (dev-only escape hatch
for smoke-test bootstrapping; never set it in production vars). OPAQUE
(`POST /api/opaque/auth/*`, RFC 9807) is the only credential login path —
see "OPAQUE login" below. The wire must carry zero password material.

### `POST /api/auth/sign-in/email`

Better Auth email/password login. JSON body: `email`, `password`, optional `rememberMe`, `callbackURL`. Success issues the session cookie. Use this for email login.

### `POST /api/auth/sign-in/username`

Username/password login. JSON body: `username`, `password`, optional `rememberMe`, `callbackURL`. Success issues the same session cookie.

### `POST /api/auth/sign-out`

Invalidates the current IdP session and clears the session cookies, including the `dont_remember` cookie.

### `POST /api/auth/sign-up/email`

Always returns `404` and writes a denied-registration audit event. It is not available for bootstrap; use the separately gated `POST /api/admin/bootstrap` route.

### `POST /api/admin/bootstrap` (bootstrap only)

Disabled by default. To create the first administrator in a controlled environment, operators must temporarily set `ENABLE_ADMIN_BOOTSTRAP=true` and a random `ADMIN_BOOTSTRAP_TOKEN` of at least 32 bytes, then send `Authorization: Bearer <token>`. Body: `email`, `name`, `username`, `password`. The endpoint refuses to run after the first user exists, creates the user with the admin role, and writes an audit event. Disable the flag and remove the token immediately afterward. Regular employee creation uses the authenticated Better Auth admin API.

## Passkeys

Passkey endpoints are implemented by Better Auth and require an authenticated session for registration. Browser clients must invoke WebAuthn APIs and pass their resulting ceremony responses; the Worker owns challenge generation, origin/RP-ID checks, challenge consumption, credential verification, and persistence.

- `GET /api/auth/passkey/generate-register-options` — create credential options; requires a fresh session.
- `POST /api/auth/passkey/verify-registration` — verify and store a credential; requires the same ceremony cookie/session.
- `GET /api/auth/passkey/generate-authenticate-options` — create assertion options.
- `POST /api/auth/passkey/verify-authentication` — verify an assertion and issue an IdP session. Include `rememberMe` as an optional JSON boolean next to `response`.
- `GET /api/auth/passkey/list-user-passkeys` — list current user's credentials.
- `POST /api/auth/passkey/delete-passkey` and `POST /api/auth/passkey/update-passkey` — manage current user's credentials.

Registration and authentication must use the exact HTTPS origin configured by `AUTH_BASE_URL` and its hostname as the WebAuthn RP ID. Production RP ID/origin changes require an intentional migration plan.

## OPAQUE login (RFC 9807) (implemented)

Password-free login over OPAQUE (RFC 9807) with the plaintext password never reaching the Worker. Server material and credential records are sealed with AEAD (`OPAQUE_MASTER_KEY`; cipher selected by `SEALED_STORAGE_CIPHER`, default xchacha20poly1305, FIPS-aligned aes256gcm optional).

- `POST /api/opaque/register/start` — session-authenticated; body `{registrationRequest}`. The credential identity derives from the acting session's own email (never from the request body); returns `registrationResponse`, `credentialIdentifier`, `serverIdentity`.
- `POST /api/opaque/register/finish` — session-authenticated; body `{record}` (sealed credential); returns `{registered: true}`.
- `POST /api/opaque/auth/start` — public, rate-limited; body `{username, ke1, authenticatorCode?}` where `username` is the account email (trimmed, lowercased). Opens a single-use login transcript with a strict expiry. The response is `{ke2, credentialIdentifier, serverIdentity, transcriptId}` and is shape- and value-identical for enrolled, unenrolled and unknown identifiers: `credentialIdentifier` echoes the normalized identifier the caller sent, and unknown or unenrolled identifiers get a fake record, so only the client-side proof can fail. Clients must bind the identifier they typed, never a server-supplied one.
- `POST /api/opaque/auth/finish` — verifies the transcript and creates the session. JSON body `{username, transcriptId, ke3, rememberMe?}`, with `rememberMe` an optional boolean. The login runs the shared gate (banned accounts, device risk); a `step_up` risk decision issues the session with `stepUpChallenge: { required: true, methods, expiresAt }` in the response body and SSO issuance stays withheld until a second factor is verified (accounts with no enrollable factor fail closed), matching the password/passkey pipeline.
- **Password with the authenticator app.** The answer to `auth/start` already tells a client whether a password is right, so the starts are counted, per typed address, in fixed 15-minute windows; a finished sign-in clears the count. After 10, `auth/start` answers 403 `{code: "authenticator_required"}` for every address, known or not, until the window ends or the request carries `authenticatorCode` (six digits from the account's authenticator app). A wrong code, or an account without an app, runs the exchange to its end and fails like a wrong password. One code opens three tries at most. With `mfa.allow_totp` off nothing is asked for and passwords fail until the window ends. `auth/finish` answers 403 with the same code when the device is refused (`FINGERPRINT_BLOCK_SIGN_IN`) and the account has an app; the client starts again with both. The sign-in page shows this as a separate one-time code step after the password (`ui.action: authenticator-code`), keeps the password in memory for it for at most three minutes, and goes back to the password when the server cannot say which of the two was wrong. A sign-in with both records a `totp` proof, so no further factor is asked for, and for 24 hours device verdicts at the authorize address no longer stop that session. Bans, login policies and location rules are unaffected.

### Keep me signed in

`rememberMe: true` gives the browser a persistent seven-day cookie and the IdP session a seven-day lifetime that extends with use. `false`, a missing field, or a non-boolean value gives the browser a session cookie without `Max-Age` or `Expires`. The IdP session then expires 24 hours after sign-in, even if the browser restores its cookies. Sign-in success audit events record the effective choice as `event_context.rememberMe`.

The administrator setting `login.allow_keep_signed_in` defaults to `on`. When it is `off`, all new interactive sign-ins get the fixed 24-hour session. Existing sessions keep their original lifetimes.

## OIDC / OAuth 2.0

- `GET /.well-known/openid-configuration` — OpenID Provider configuration.
- `GET /.well-known/oauth-authorization-server/api/auth` — RFC 8414 metadata.
- `GET /.well-known/webfinger?resource=acct%3A<user>%40<email-domain>` — optional issuer discovery. It is disabled unless `OIDC_EMAIL_DOMAIN` is configured and only returns an issuer link for `acct:` resources on that exact domain. The Worker must also be reachable on the email domain over HTTPS for Tailscale discovery; the route and live Tailscale login have not been validated in a deployed tenant.
- `GET /api/auth/jwks` — public signing keys; no private key material is returned.
- `GET /api/auth/oauth2/authorize` — authorization endpoint; authorization code with exact registered redirect URI and PKCE should be the relying-party default. Any other method answers 405 `invalid_request` (`Allow: GET`): the provider reads a POST's parameters from the body while the access, location and grant-record gates read the query string, so a POST could name one client to the provider and another to the gates. Consent and continuation use `/consent` and `/continue`.
- `POST /api/auth/oauth2/token` — token endpoint.
- `GET /api/auth/oauth2/userinfo` — claims for a valid access token.
- `POST /api/auth/oauth2/revoke` — revoke a token/refresh token where supported.
- `POST /api/auth/oauth2/introspect` — token state where supported.
- `POST /api/auth/oauth2/consent` — complete user consent after the user is authenticated.
- `POST /api/auth/oauth2/register` — disabled by default. When temporarily enabled, it requires the separate `CLIENT_REGISTRATION_TOKEN` as a bearer token (at least 32 bytes); it is rate-limited and clients are required to use PKCE. Keep this token out of relying-party/browser traffic and turn the feature flag off after provisioning.
- Back-channel logout targets are denied by default after the OIDC guard migration. An administrator must explicitly approve the exact HTTPS URI before client registration or update, using the approval API below. Check the endpoint owner and DNS and restrict database access; URI approval is not a network egress firewall and does not prevent DNS rebinding or an approved host changing ownership. Use network-level egress controls where available. If existing clients already have back-channel URIs, the migration intentionally fails until operators inventory them, create `oidc_logout_uri_approvals` and add explicitly reviewed URIs. The Better Auth built-in dispatcher rejects redirects but does not resolve DNS when validating a URI.
- Better Auth 1.7.18 back-channel delivery failures are emitted as structured Workers Logs events named `oidc.backchannel_logout.failure`, with client ID where available and a sanitized reason. Configure log retention and alerts separately. These logs are not a durable delivery journal, do not record success, and do not retry failed deliveries. The log parser depends on the pinned provider's message format and must be revalidated on upgrade.
- `POST /api/auth/token` — disabled to avoid exposing a second, unrelated JWT token-issuance path.
- `GET /api/admin/oidc-logout-approvals` — administrator-only, no-store; returns `{approvals: [{uri, inUseBy: [{clientId, applicationName}]}]}`. `POST` with `{uri}` adds an exact safe HTTPS URI and returns `{approval: {uri, inUseBy: []}}`; invalid URI returns 400, duplicate 409. `DELETE` with URL-encoded `?uri=` returns `{deleted: true}`; missing URI returns 400, unknown URI 404, and a URI in use 409. Writes require the configured origin and are audited. Approval alone does not enable logout or replace network egress controls. See [logout approvals](../design/logout-approvals.md).
- Extended grants (both fail closed; unset flags 404 every surface and omit the grant types from discovery):
  - Device flow (`ENABLE_DEVICE_FLOW=true`, RFC 8628; `docs/design/device-flow.md`): `POST /api/auth/oauth2/device/authorize` (public client_id + required scope), `GET /device` human approval page, and `POST /api/auth/oauth2/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`. The device code is stored only hashed; issued tokens bind to the approving session; polling follows RFC §3.5 (`authorization_pending`, `slow_down`).
  - CIBA poll mode (`ENABLE_CIBA=true`; `docs/design/ciba.md`): `POST /api/auth/oauth2/bc-authorize` (confidential clients, `client_secret_basic`/`_post`, `login_hint` resolves exactly one email or username), `GET /ciba` approval page, and `POST /api/auth/oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba`. The `auth_req_id` is stored only hashed and never surfaces on the user page; clients poll for `authorization_pending`/`slow_down`.

`/consent`, `/device` and `/ciba` are pages of the single-page app (the Worker no longer renders HTML for them). Their data comes from JSON endpoints, all requiring a session:

- `GET /api/consent/context?client_id=&scope=` returns `allowed` (the app's group gate), the application name/icon, the requested scopes and the signed-in account. The page posts the unchanged signed query to `POST /api/auth/oauth2/consent`.
- `POST /api/device/flow/verify|approve|deny` (`{ user_code }`, JSON or form) when `ENABLE_DEVICE_FLOW=true`.
- `GET /api/ciba/pending` and `POST /api/ciba/decide` (`{ request, decision: "approve"|"deny" }`; JSON gets JSON back, a form post still redirects to `/ciba`) when `ENABLE_CIBA=true`.

The authorize flow redirects unauthenticated users to `/sign-in` and users needing consent to `/consent`. These are relying-party/browser return locations, not routes implemented by this Worker; a separate client is required before interactive OIDC can complete. No frontend is included. Confirm the selected OIDC profile, PKCE behavior, logout semantics, claims mapping, and real test-RP interoperability before production.

## User lifecycle and session revocation

The Better Auth admin plugin supplies authenticated/authorized account-management operations under `/api/auth/admin/*`, including create/list/update users, ban/unban, and user/session revocation. The first administrator is created by the gated bootstrap route with the `admin` role; no administrator ID is hard-coded in Worker configuration. Create an employee with `POST /api/auth/admin/create-user` (`email`, `name`, `password`, and `data: { username }`); only the application retains the initial password, while the API stores its password hash. This plugin route returns HTTP 200 on successful creation.

- Disable an employee with `POST /api/auth/admin/ban-user` (`userId`, optional `banReason`): Better Auth blocks new sign-ins and deletes the user's IdP sessions as part of the ban operation. Verify the behavior and D1 failure semantics in the deployed environment.
- After the reviewed `/_internal/migrate` migration installs the OIDC offboarding database guards, setting `banned` revokes the user's stored OAuth access and refresh tokens, including `offline_access`, and clears cached refresh-rotation responses in the same database statement. Guards also reject persisted user-token inserts while the account is banned. Existing banned users' stored tokens are revoked when the migration runs. Unbanning does not restore revoked tokens. These guards do not revoke self-contained JWTs already issued or ensure downstream application logout; in-flight JWT issuance and deployed D1 concurrency still require verification. Do not claim this protection before the migration has succeeded on the target database.
- Re-enable only through `POST /api/auth/admin/unban-user` after authorization.
- Revoke all IdP sessions with `POST /api/auth/admin/revoke-user-sessions` (`userId`).
- Password changes and role changes use the Admin plugin's corresponding management endpoints; role changes are limited by Better Auth permissions.
- Removal is distinct from suspension and should require an approved retention/deprovisioning policy.

IdP session revocation does not guarantee immediate termination of an application-local session or already-issued self-contained access token. Each relying party must be checked for token/session lifetime, back-channel logout/introspection support, and its own revocation propagation. The five-minute offboarding objective is not yet verified.

## Security audit events

Every Worker response includes a server-generated `X-Trace-Id` header in the form `WP-XXXX-XXXX-XXXX`. Application JSON 5xx responses include the same value as `traceId`. OAuth/OIDC, SCIM, SAML, WS-Fed, and SSF protocol responses carry the code in the header only.

Paste the code into `GET /api/admin/audit-events?trace=WP-0123-4567-89AB` to find all recorded events for that request. The `system.request.failed` event shows the HTTP status, method, error class, short diagnostic reason, and Cloudflare Ray ID when present. Search for the same code in the Worker server console or in Cloudflare under Workers & Pages → the Worker → Observability → Logs. The `Worker request failed` console entry also lists the code positions of the error and is available when D1 cannot be reached or the recording budget is exhausted. Failure events are recorded in the background, up to five per client network and minute; server failures are capped at 100 per minute and refused requests, such as a broken sign-in address, at 300 per hour. Paths are stored as the route shape, without tokens.

### `GET /api/admin/audit-events`

Admin-only query endpoint. Supports optional `actorUserId`, `targetUserId`, `eventType`, `outcome=started|success|failure`, ISO-8601 `from`, `to`, `limit` (1–100; default 50), and an opaque `cursor` (the last event ID returned). Timestamps require a time and explicit timezone (for example `2026-11-09T00:00:00Z`); invalid timestamps, an invalid limit, or a `from` later than `to` return 400. Results contain event ID/time, actor/target IDs, event type, outcome, route path, `client_ip`, `event_context` and `client_geo` (null or `{country, region, city, asn}`, each nullable). Never include request body, password, token, cookie, assertion, or secret. Pagination is ordered by timestamp and event ID descending; `nextCursor` is null when there is no additional row.

Reading by page: `page` (1-based, within the first 100000 events) returns `page` and `total` next to `events`, and replaces the cursor. Further filters: `eventPrefix` (a family such as `authentication.`), `q` (text in the event type, path or address). Every event carries `actor` and `target` (`{ name, email }` or null) next to the ids.

`trace` filters by exact code and accepts lowercase letters and codes with dashes omitted or spaces inserted. An invalid code returns 400 with a Korean error message. List and detail responses include `traceId`, which is null for older events and events written outside a request.

`query` accepts AKQL applied before pagination and counting. It combines with the other filters, including exact `ip` and `country`. Use `trace = "WP-0123-4567-89AB"` to match a request in an expression. Invalid expressions return 400 `{error, position, detail}`. Legacy `search` filters only the fetched page, so it does not change `total`. List and detail responses include `client_geo`, which may be null for older events. See [audit query](../design/audit-query.md).

### `GET /api/admin/audit-events/fields`

Administrator-only, no-store. Returns `{fields: [{name, aliases, description, operators, examples}], examples: [{title, query}]}` for constructing `query`; unauthorized callers are rejected. See [audit query](../design/audit-query.md).

### `GET /api/admin/audit-events/verify`

Walks the positioned audit log and recomputes every entry hash, reporting contiguity and content-hash verification plus the count of legacy (pre-tamper-evidence) entries. Administrator session required. Detection only: D1 is not immutable, and retained entries are not deleted before one year.

### `GET /api/admin/audit-events/{eventId}`

Admin-only lookup for a single audit event, including an event ID returned after an audit finalization failure. Returns `{ "event": { ... } }` or 404; the list and detail responses use `Cache-Control: no-store`.

Audit events are written to D1. The Worker writes a `started` event before invoking each tracked operation, then updates that record to `success` or `failure` only if it is still present and unfinalized. If the initial audit insert fails, the operation returns `503`. If finalization fails or the started record is missing or already finalized, the auth response is withheld with `503` where the operation handler supports it; the returned event ID supports operational reconciliation. A failed update can leave an event `started`, but a missing event cannot be recovered from that row. This still cannot undo an operation already committed in D1, so reconciliation is required for incomplete events.

If account suspension, removal, or password change succeeds but trusted-device revocation fails, the response is `503` with the audit event ID and the event remains `started`; the account mutation may already have happened and operators must reconcile the trusted-device state before retrying.

## Fingerprint device-risk policy (implemented; disabled by default)

The integration now supports Fingerprint Server API event lookups for password/username and passkey sign-ins when explicitly enabled. It uses a risk input only; it never replaces password/passkey authentication or makes a device permanently trusted. Login bodies may include `fingerprint: { event_id }`. Sealed Client Results are not implemented and are rejected rather than silently ignored. The default mode is `disabled`; observe/enforce behavior is described below and in [Device risk and trusted-device policy](../security/device-risk-and-trust.md).

Configuration: set `FINGERPRINT_REGION=us|eu|ap` and the Worker secret `FINGERPRINT_SERVER_API_KEY`. Device assessment is always applied while the key exists; `FINGERPRINT_BREAK_GLASS=true` is the only off switch. Bot, tampering, Tor and blocklisted-IP findings deny; virtual machine, suspect-score threshold, rapid device-and-country change and most other findings require a second factor (step-up). An account with no second factor still signs in from a device that is only new. Optional controls are `FINGERPRINT_MIN_CONFIDENCE` (default `0.7`), `FINGERPRINT_SUSPECT_SCORE_THRESHOLD` (unset unless deliberately selected), `FINGERPRINT_MAX_EVENT_AGE_SECONDS` (default `120`), and `FINGERPRINT_ALLOWED_ORIGINS` (comma-separated additional event origins). Login-history GeoIP checks follow authentik's GeoIP policy semantics: `GEOIP_CHECK_HISTORY_DISTANCE` (default `false`), `GEOIP_HISTORY_MAX_DISTANCE_KM` (default `100`), `GEOIP_DISTANCE_TOLERANCE_KM` (default `50`), `GEOIP_HISTORY_LOGIN_COUNT` (default `5`), `GEOIP_CHECK_IMPOSSIBLE_TRAVEL` (default `true`; the built-in allowance is 1,000 km per elapsed hour), and `GEOIP_IMPOSSIBLE_TOLERANCE_KM` (default `100`). Session binding variables are `SESSION_BINDING_MODE` (default `disabled`), `SESSION_BINDING_NETWORK` (default `off`), and `SESSION_BINDING_GEOIP` (default `off`), and the step-up challenge window `STEP_UP_CHALLENGE_TTL_SECONDS` (default `900`). Review false positives before setting `FINGERPRINT_SUSPECT_SCORE_THRESHOLD`, because exceeding it requires a second factor.

- `GET /api/security/trusted-devices` — list the current user's trusted devices, including revoked/expired state.
- `POST /api/security/trusted-devices` — enroll a device. Requires `event_id`, current `password`, and optional `label`; the event must be fresh, verified, unused, and sufficiently confident. Device trust expires after 30 days.
- `DELETE /api/security/trusted-devices` — revoke all current user's devices; requires current password confirmation.
- `DELETE /api/security/trusted-devices/{deviceId}` — revoke one of the current user's devices; requires current password confirmation.
- `DELETE /api/security/trusted-devices/user/{userId}` — administrator-only bulk revocation for a user.

User enrollment and self-service revocation require a credential-password account; passkey-only users receive `409` because no passkey reauthentication ceremony has been added to these management routes. An administrator can revoke a user's devices without their password.

### Account lockdown (implemented)

Emergency account lockdown is implemented per [Account Lockdown](../security/account-lockdown.md), modeled on authentik's account lockdown feature.

- `POST /api/security/account-lockdown` — self-service `{reason}`; the acting session is destroyed as part of the action.
- `POST /api/security/account-lockdown/user/{userId}` — administrator `{reason}`; bans the account (which the D1 triggers use to revoke OAuth tokens), deletes all sessions, replaces the credential password with an unusable hash, removes OPAQUE credentials, and revokes trusted devices, atomically as one D1 batch.
- `POST /api/security/account-lockdown/user/{userId}/unlock` — administrator `{new_password?}`; clears the ban and marks the lockdown lifted. Sessions, tokens, and trusted devices remain revoked; without `new_password` the usable password must be set through `POST /api/auth/admin/set-user-password`. Advise the user to re-verify MFA enrollments.
- `GET /api/security/account-lockdown/user/{userId}` (admin) and `GET /api/security/account-lockdown/self` return the lockdown history with reasons.
- Events: `identity.user.lockdown`, `identity.user.lockdown_lifted` in the audit trail; lockdown reasons are stored in the `account_lockdowns` table.
- Recovery links: `POST /api/security/account-recovery` (admin; requires an active lockdown) issues a single-use, short-lived reset token delivered out of band; `POST /api/security/account-recovery/redeem` (public, rate-limited) consumes it, resetting the password and lifting the recorded lockdown. See [Account Lockdown](../security/account-lockdown.md).

### Session network/GeoIP binding (implemented; disabled by default)

Per [Session Network/GeoIP binding](../security/session-geo-binding.md): sessions are bound at creation to the edge-derived ASN/network/IP digest, country, and city digest (`SESSION_BINDING_MODE`, `SESSION_BINDING_NETWORK`, `SESSION_BINDING_GEOIP`). Observed drift (`observe`) writes `authentication.session.location_drift.observe`; enforcement deletes the session and writes `authentication.session.location_violation`. Evaluation runs on `/api/auth/get-session` and `/api/auth/oauth2/authorize` only. A session without a stored envelope (created before rollout or without edge data) is allowed.

For interactive OAuth authorization, a logged-in browser may provide `fingerprint_event_id` as an authorization query parameter. If OAuth redirects the user through sign-in and drops that query parameter, enforcement will require the authorization request to be resumed with a fresh event; this redirect continuation has not been end-to-end verified. Under `observe`, valid event data is recorded but does not deny authorization. Under `enforce`, missing/invalid/replayed events, untrusted or low-confidence devices, and strong configured risk signals do not result in a usable new authorization result. For password/passkey login, Better Auth creates the D1 session before the Worker makes the risk decision; a denied session is deleted before returning, but this post-creation ordering still needs real-flow verification before production enforcement. Existing sessions are not automatically revoked by these initial rules. A `step_up` decision is handled by the step-up challenge flow described in [Device risk and trusted-device policy](../security/device-risk-and-trust.md): the response carries `stepUpChallenge`, SSO issuance stays withheld until a second factor is verified, and accounts without any enrollable factor keep failing closed (the OPAQUE gate has the same step-up behavior — see [OPAQUE login](#opaque-login-rfc-9807-implemented)). A user blocked on a new device must use an existing authenticated device to enroll it, or go through the administrator-issued recovery link above.

- `GET /api/security/step-up/challenge` — session-authenticated challenge status for the acting session: `{required: false}` when nothing is open or the requirement is satisfied, otherwise `{required: true, state: pending|expired, reasons, expiresAt, methods}`. With `?subject=<encoded-policy-subject>`, an app-specific requirement returns `{required: false, state: none|satisfied}` or 403 with `error`, `requiredMethods` and, when usable methods exist, `required`, `methods` and `ui`. An absent session returns 401. See [application MFA methods](../design/app-mfa-methods.md).
- `POST /api/security/step-up/passkey/options` — same-origin, session-authenticated; body may be empty. Returns WebAuthn `PublicKeyCredentialRequestOptionsJSON` directly, suitable for `startAuthentication({ optionsJSON })`; its `allowCredentials` includes only the current user's passkeys and `userVerification` is `required`. No enrolled passkey: 409 `{ "error": "등록된 패스키가 없습니다." }`. Each call replaces the previous challenge, which expires after five minutes.
- `POST /api/security/step-up/passkey/verify` — same-origin, session-authenticated; send the `AuthenticationResponseJSON` returned by `startAuthentication` as the JSON body (not wrapped). Returns 200 `{ "verified": true }` or 401 `{ "error": "패스키를 확인하지 못했습니다." }` on assertion failure. The challenge is consumed even on failure. Both endpoints return `Cache-Control: no-store`; absent session returns 401, invalid origin 403. A passkey proof satisfies app policy, not risk step-up.
- Each passkey step-up endpoint has its own limit of 10 requests per user per fixed minute. Exceeding it returns 429 `{ "error": "잠시 뒤에 다시 시도하세요." }` and `Retry-After` in seconds; a rate-limited request does not replace or consume the challenge. If the rate-limit store is unavailable, the endpoint fails closed with 503.
- `POST /api/security/account-recovery/redeem` — unauthenticated one-time redemption of an administrator-issued recovery token for a locked account; resets the password and lifts the lockdown atomically. Rate-limited per IP; see [Account Lockdown](../security/account-lockdown.md).
- Session binding evaluation now also covers `/api/auth/oauth2/consent` alongside session validation and authorization.

Initial retention defaults: event replay claims 24 hours, device/network observations 30 days, and risk-decision records and inactive device records 90 days. A daily Worker Cron applies these windows regardless of Fingerprint mode and processes any existing tables even if schema initialization is incomplete. They still need approval by the privacy owner.

## Database initialization

### App integrations (administrator)

An app (`/api/admin/applications`) points at a protocol provider through `binding`. The console creates the provider first, then the app, and removes the provider again if the app cannot be created.

- `POST /api/admin/oidc-clients` creates an OAuth 2.0 / OIDC client with a random 24-character `clientId`. Body: `name`, `applicationType` (`web`, `spa`, `native`, `service`), `grants` (`authorization_code`, `refresh_token`, `client_credentials`, `device_code`, `ciba`), `redirectUris`, `postLogoutRedirectUris`, `scopes`, `requirePkce`, `dpop`. Web and service clients are confidential and get a secret in the response, once; it is stored as SHA-256 (base64url). SPA and native clients are public and always use PKCE. Redirect addresses must be https (http only for localhost; native apps may use their own scheme); wildcards and fragments are refused. `service` clients use `client_credentials` only, with `scopes` as the allowed scopes. New clients start disabled.
- `GET|PATCH|DELETE /api/admin/oidc-clients/:clientId`, `POST .../rotate-secret` (the old secret stops working at once). The dashboard client cannot be edited or deleted here; a client an app still points at cannot be deleted.
- `GET /api/admin/applications/:slug/integration` returns the provider behind the app (client settings without the secret, SAML entity ID / ACS / certificate, WS-Fed realm / reply URL, SWA origin) and this system's endpoints (`/saml/metadata`, `/saml/sso`, `/wsfed/metadata`, `/wsfed/signin`). `PUT` changes the ACS address and certificate (SAML) or the reply address (WS-Fed).
- `POST /api/admin/saml-service-providers` accepts `verifyCertificate: true` to prove the certificate imports as an RSA key before it is stored.
- Enabling or disabling an app now enables or disables its provider too (OIDC client, SAML SP, WS-Fed party, SWA origin). Enabling a SAML app with an unusable certificate answers 409 and leaves the app off. Deleting an app deletes its provider and its protocol access policy.
- `GET|PUT /api/admin/applications/:slug/saml-attributes` sets which user fields a SAML app receives as attributes. `GET` returns `{sources: string[], mappings: Array<{source, name}>, sharedWith: Array<{slug, name}>}`; `mappings` is in the stored order, while the assertion lists attributes sorted by Name, and `sharedWith` lists the other applications bound to the same entity ID, by name. `PUT` takes `{mappings: Array<{source, name}>}`, replaces the whole list (`[]` clears it) and returns the `GET` shape. Administrator only (401/403 otherwise). Audited as `saml.service_provider.attribute_mapping.update` (target: the provider ID).
  - A mapping belongs to the SP registration, so it applies to every application bound to that entity ID. It is removed with the registration, and when the last application bound to an entity ID is rebound to another one; rebinding while another application still uses it keeps it.
  - Sources: `name`, `email`, `phoneNumber`, `telegramUsername`, `picture`. Rules: at most 32 entries; `name` is trimmed, 1–256 characters, without control characters (`U+0000`–`U+001F`, `U+007F`), unpaired surrogates, `U+FFFE` or `U+FFFF`; it matches `^[A-Za-z][A-Za-z0-9+.-]*:\S+$` (a URI) or `^[A-Za-z_][A-Za-z0-9_.-]*$`; names are unique within the list, exact comparison. One source may appear under several names. `entitlements` and any name starting with `<origin>/claims/` are refused.
  - Errors: 404 `앱을 찾을 수 없습니다.`; 409 `SAML 앱이 아닙니다.`; 404 `SAML 서비스 제공자를 찾을 수 없습니다.`; 400 `{error, reason, index?}` where `index` is the first offending entry and `reason` is `invalid_body` (`요청 형식이 올바르지 않습니다.`), `too_many` (`속성은 32개까지 보낼 수 있습니다.`), `unknown_source` (`알 수 없는 원본 항목입니다.`), `invalid_name` (`속성 이름이 올바르지 않습니다.`), `duplicate_name` (`같은 속성 이름이 두 번 있습니다.`) or `reserved_name` (`이 속성 이름은 시스템이 이미 씁니다.`).
  - Release at `/saml/sso`: mapped attributes are appended after the existing release and do not depend on `ENABLE_ACCOUNT_CLAIMS`, `ENABLE_ATTRIBUTE_CLAIMS` or release policies. A mapped name equal to an attribute the existing release produced is dropped and the existing attribute is kept. A name that matches the URI pattern goes out with NameFormat `urn:oasis:names:tc:SAML:2.0:attrname-format:uri`, any other with `…:basic`; existing attributes keep `uri`. `name`, `email` and `telegramUsername` go out as stored. `picture` goes out as the recognized picture URL rebuilt on the current `AUTH_BASE_URL` origin (see Profile pictures), and a foreign or empty `image` yields no attribute. `phoneNumber` goes out as `+82` plus the stored number without its leading `0`, whether or not it is verified, and only when the stored value matches `^010\d{8}$`. A null or whitespace-only value, or one with a carriage return, an unpaired surrogate or a character outside XML 1.0, yields no attribute. Without a table or rows the assertion is unchanged. Storage, input validation, OIDC `phone_number` and WS-Federation are unchanged.
- `GET|PUT /api/admin/applications/:slug/assignment` sets who may open the app: `{ mode: "everyone" }` or `{ mode: "groups", groups: [id…] }`. The groups are written to the dashboard gate (`app:<slug>`) and to the protocol's own gate (`saml:`, `oidc:`, `wsfed:`, `swa:`) together.

### A user's connected apps (administrator)

`GET /api/admin/users/:id/app-activity` returns `apps` (per app: name, protocol, number of sign-ins, last sign-in, the permissions the user allowed with the time, and the latest device verdict) and `events` (newest first, up to 300: time, app, `consent` or `sign_in`, scopes, method, country, and the verdict).

Every code issued by `/api/auth/oauth2/authorize`, `/consent` or `/continue`, and every SAML, WS-Federation or SWA assertion, writes a row to `app_grant_events` with a copy of the device-risk verdict that was current: the decision taken for that app in the last 10 minutes (`scope: "app"`; authorization decisions now store the app in `fingerprint_risk_decisions.subject`), otherwise the user's latest decision of the last 12 hours (`scope: "session"`). With device assessment off (no server key, or break-glass) there is no verdict and the field is `null`. Sign-ins from before this was kept appear from `app_issuance_history` without a verdict. Rows are removed after one year.

### One user in detail (administrator)

All reads are `no-store` and administrator-only.

- `GET /api/admin/users/:id/detail`: name, email, roles, `active`, `lockedDown`, phone number and whether it is verified, `picture` (a recognized picture URL or `null`), `twoFactorEnabled`, `lastLoginAt` and the number of open suspicious-activity reports.
- `GET /api/admin/users/:id/groups`: the user's directory groups.
- `GET /api/admin/users/:id/applications`: every app with `access` (`everyone`, `group` or `none`), the groups it comes `via`, and the last sign-in. Assignment is group-based only; there is no per-user assignment.
- `GET /api/admin/users/:id/devices`: devices (grouped from the sign-in history), open sessions, trusted devices, the last 100 sign-ins with location and method, and the user's reports.
- `GET /api/admin/users/:id/authenticators`: password, passkeys, authenticator app, e-mail/SMS code and hardware tokens.
- `GET /api/admin/users/:id/profile` returns `{login, name, email, phoneNumber: string|null, telegramUsername: string|null, picture: string|null, fields: Record<string,string>, schema}`; `schema` lists the fixed set of administrator-kept `fields`. 404 `사용자를 찾을 수 없습니다.` for an unknown user. Where the `user` table has no `telegramUsername` column yet, the value is `null`.
- `PUT /api/admin/users/:id/profile` takes `{name?, phoneNumber?: string|null, telegramUsername?: string|null, fields?}` and answers 200 `{saved: true}`. Audited as `identity.user.profile_update`. It never consults the self-service lock (see below).
  - Stored formats: `name` is trimmed. `phoneNumber` has spaces and hyphens removed and must match `^010\d{8}$`, so it is stored as `010XXXXXXXX` (not E.164; only the SAML mapping releases `+82…`); `null` or `""` clears it. `telegramUsername` is trimmed and loses one leading `@`; `null` or blank clears it; otherwise it must match `^[A-Za-z0-9_]{5,32}$` (case is kept, no uniqueness). An empty string clears a `fields` entry; unknown `fields` keys, including `telegramUsername`, are rejected.
  - Order: every submitted field is validated first (400 `{error}` in Korean, nothing written). Then one statement writes `name` and `telegramUsername`, then the phone, then `fields`. The phone is written, and its verified flag cleared, only when the normalized number differs from the stored one. A phone held by another user answers 409 `이 번호는 쓸 수 없습니다.` after `name` and `telegramUsername` were written.
- `GET /api/admin/audit-events?userId=` returns events the user did or that were done to them.

Sign-ins are recorded in `login_history` (180 days) with IP, user agent and, when Cloudflare provides it, country, region and city.

### Self service (signed-in user)

All are `no-store`; writes need the configured origin.

- `GET /api/me/notifications` returns the newest 50 notifications and the unread count; `POST /api/me/notifications/read` marks `{ ids }` (or all) read. Notifications are made when an app the person can open is switched on or newly assigned to their group, when an access request is decided, and for reviewers when one is created. Read notifications are deleted after 90 days.
- `GET /api/me/profile` returns `{name, email, login, phoneNumber, phoneVerified, smsAvailable, twoFactorEnabled, telegramUsername: string|null, picture: string|null, editable: {name, phoneNumber, telegramUsername, picture}, fields: {title, department, organization, manager}}`. `phoneNumber` is stored as `010XXXXXXXX`; `smsAvailable` says whether SMS can be sent; `editable` says, per field, whether the person may change it (all `true` while no lock is set). 404 when the user is missing.
- `PUT /api/me/profile` takes `{name?, phoneNumber?, telegramUsername?}`, validated and stored as for the administrator route, and answers 200 `{saved: true}`. Changing the number clears its verified flag. Audited as `identity.user.self_profile_update`. Errors: 400 (validation message); 403 `{error, reason: "field_locked", field: "name"|"phoneNumber"|"telegramUsername"}`; 409 `이 번호는 쓸 수 없습니다.`; 500 `{error: "설정을 확인하지 못했습니다. 잠시 후 다시 시도하세요.", reason: "settings_unavailable"}`.
  - Self-service lock: an administrator can close each of the three fields, and the picture (settings group `profile`, `프로필 직접 수정`: `profile.self_edit_name`, `profile.self_edit_phone_number`, `profile.self_edit_telegram_username`, `profile.self_edit_picture`; values `on` = the person edits, `off` = administrators only; default `on`; Env fallbacks `PROFILE_SELF_EDIT_NAME`, `PROFILE_SELF_EDIT_PHONE_NUMBER`, `PROFILE_SELF_EDIT_TELEGRAM_USERNAME`, `PROFILE_SELF_EDIT_PICTURE`, the last one optional). The picture is not a `PUT /api/me/profile` field: a `picture` key there is ignored. A value that is present (stored row, else Env non-empty after trim) and not exactly `on` closes the field. The settings are managed with the existing `GET|PUT|DELETE /api/admin/settings[/:key]` (`PUT` `{value: "on"|"off"}` returns `{key, value}`, `DELETE` returns `{key, reset: true}`).
  - The locks are read from the database on every `PUT`, so a change applies to the next request. A closed field that is resubmitted with the stored value (compared after normalization) is ignored and the request goes on. A closed field with a different value answers 403 (`이름은 관리자가 관리하므로 직접 바꿀 수 없습니다.`, and the same with `휴대전화 번호는 …` and `텔레그램 사용자 이름은 …`), and nothing is written, including the open fields of the same request. A failing settings read answers 500 `settings_unavailable` and writes nothing. An impersonation session obeys the lock.
  - `POST /api/me/phone/send-code` and `/verify` stay available while the phone is closed. `POST /api/auth/update-user` answers 404 for everyone: it skipped profile validation and the audit, and the application does not call it.
- `POST /api/me/phone/send-code` texts a six-digit code (10 minutes) to the saved number: one per minute, five per hour, one open code per person. `POST /api/me/phone/verify` `{ code }` marks the number verified; five wrong tries use the code up, and a code only confirms the number it was sent to. Only a verified number receives second-factor codes. The better-auth phone-number routes (`/api/auth/phone-number/*`, `/api/auth/sign-in/phone-number`) answer 404: they would sign a caller in on a matching code, a way around the password and second factor. Administrator-kept fields (title, department, organization, manager) are returned read-only.
- `GET /api/me/activity`: session required (401 otherwise); returns `logins` grouped by device and place from the newest 200 records (up to 20 groups), and up to 50 completed security `events` from the last 30 days. Each event includes `id`, `at`, `type`, `outcome`, `byAdministrator`, `actor` (`self|administrator|system`), `actorName`, `ip`, `place`, `device`, and `detail`. `actorName` is only populated for administrator actors; their `ip`, `place`, and `device` are null. `detail` may be null, an MFA method (`totp`, `hotp`, `duo`, `passkey`, `email`, `sms`, `backup_code`, or `otp`), `hotp · <token label>` for HOTP events with a label (trimmed and capped at 64 characters), or `sessions:<n>` for a bulk session revocation (non-negative integer). Administrator events may include detail. Older events may lack these facts. See [audit query and metadata](../design/audit-query.md).
  Each login group includes `loginId`, `device`, `os`, `lastAt`, `location`, `ip`, `count`, `reported`, and `current` (boolean). `current` is true when any included record in that group matches the acting session; `loginId` remains the newest record. Records created before session hashes were stored cannot be matched, so an older session may have no current group. The 200-record and 20-group limits also apply.
- `POST /api/me/suspicious-reports` `{ loginId?, eventId?, summary? }` reports a sign-in, or another entry of `GET /api/me/activity`, that the person does not recognise; one open report for each. It notifies every administrator.
- `POST /api/me/app-requests` `{ message, slug? }` sends a message to the administrators asking for an app. It does not create an access request.

### Profile pictures

A person or an administrator picks an image, the web app crops it to a square in the browser, and the Worker stores the result in R2 and serves it publicly under an unguessable key. The web app sends one 512 by 512 JPEG (quality 0.9), drawn on a white background. See [profile pictures](../design/profile-picture.md).

- Storage: R2 binding `PROFILE_PICTURES` (bucket `internal-auth-profile-pictures`). The object key is 32 lowercase hex characters from 16 random bytes, new on every upload, with no prefix and no user identifier. Each object has the sniffed content type and private custom metadata (`owner`, `uploadedAt`) that is never served. `"user"."image"` holds `<origin of AUTH_BASE_URL>/profile-picture/<key>`, or `NULL`. No schema change, migration, secret or required variable.
- `GET /profile-picture/:key` is public and reads no session. 404 `{error: "Not found"}` with `Cache-Control: no-store` when the key does not match `^[0-9a-f]{32}$`, the binding or object is missing, or the stored type is not PNG, JPEG or WebP. Otherwise 200 streams the body with the stored `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cache-Control: public, max-age=31536000, immutable` and `Cross-Origin-Resource-Policy: cross-origin`. `HEAD` answers the same headers without a body. There is no listing route.
- `POST /api/admin/users/:id/picture` and `POST /api/me/picture` take `multipart/form-data` with one `file` field and answer 200 `{picture: string}` (the absolute URL). `DELETE /api/admin/users/:id/picture` and `DELETE /api/me/picture` answer 200 `{deleted: true}`, also when nothing was there. Errors are `{error, reason}`; 401/403 from the session, role, MFA and exact `Origin` checks are unchanged.
  - Accepted upload: PNG (`89 50 4E 47 0D 0A 1A 0A`), JPEG (`FF D8 FF`) or WebP (`RIFF` at 0, `WEBP` at 8, at least 12 bytes), identified by the leading bytes only. The declared part type and file name are never read, and the bytes are stored unchanged. SVG and GIF are refused. At most 1 MiB (`1,048,576` bytes). The body is read through a byte counter that stops with 413 once 1,114,112 bytes are exceeded, with or without `Content-Length`.
  - Errors, in the order checked: 400 `invalid_body` `사진 파일을 보내 주세요.` (not multipart, unparsable or no file); 400 `empty` `빈 파일입니다.`; 413 `too_large` `사진은 1MB 이하여야 합니다.`; 400 `unsupported_type` `JPEG, PNG, WebP 사진만 올릴 수 있습니다.`. Also 409 `conflict` `다른 변경과 겹쳤습니다. 다시 시도하세요.`; 500 `storage_failed` `사진을 저장하지 못했습니다. 잠시 후 다시 시도하세요.`; 503 `storage_unavailable` `사진 저장소가 설정되어 있지 않습니다.`. Administrator routes only: 404 `not_found` `사용자를 찾을 수 없습니다.`. Self-service routes only: 403 `field_locked` with `field: "picture"` (`프로필 사진은 관리자가 관리하므로 직접 바꿀 수 없습니다.`) and 500 `settings_unavailable`.
  - Lock: the administrator routes never read it. A self-service `POST` reads the locks first and answers 403 before the body is read when `profile.self_edit_picture` is closed. A self-service `DELETE` while closed answers 200 without a write when there is no recognized picture, otherwise 403. An impersonation session obeys the lock.
  - Replace and remove: a replace writes the new object first (a failed write answers 500 `storage_failed` and changes nothing). Then `"user"."image"` is set only if it still holds the value that was read, otherwise 409 and the new object is deleted; a remove sets it to `NULL` with the same check. Last, the previous object is deleted when its key has the picture shape and its `owner` metadata is this user. A failed or mismatched cleanup is logged without a user id and the request still succeeds. No code lists the bucket or deletes by prefix. A copied URL stops working when its owner replaces or removes the picture.
  - Audit: `identity.user.picture_update` and `identity.user.picture_remove` (administrator; target: the user), `identity.user.self_picture_update` and `identity.user.self_picture_remove` (actor and target: the user). Uploads record `{contentType, size}`; keys are never audited.
- Reads: `picture` is a recognized URL or `null`. It appears on both profile `GET`s (with `editable.picture` on the self-service one) and on `GET /api/admin/users/:id/detail` as `user.picture`. A value is recognized when it parses as an `http:` or `https:` URL with no credentials, query or fragment and a path of `/profile-picture/` plus 32 lowercase hex characters; the origin is ignored and the URL is rebuilt on the current `AUTH_BASE_URL` origin. Any other `image` value is foreign: it reads as `null`, is never deleted from R2, and is replaced or cleared by an upload or a remove. The user list still reads Better Auth's `list-users`, and the web app shows the picture only for a value of that shape.
- Release: the `picture` SAML mapping source (see the SAML attribute routes). OIDC releases the raw `"user"."image"` as the ID token and UserInfo `picture` under the `profile` scope, foreign values included; WS-Federation releases no user fields.

### Overview and reports (administrator)

- `GET /api/admin/overview`: counts (users, groups, apps), service status (database, mail, SMS, device risk), things to do (open reports, pending access requests, users without a password), the latest organization changes, and security signals for 30 days (failed sign-ins, device-risk step-ups and denials, location violations, lockdowns, and the share of active users with a second factor or passkey).
- `GET /api/admin/suspicious-reports?status=open|closed`, `POST /api/admin/suspicious-reports/:id/close` (tells the reporter).

### Sign-in places

Limits sign-in to people near named places; see [sign-in places](../security/login-locations.md). Administrator: `GET /api/admin/location`, `PUT /api/admin/location/policy` (`mode`, `signal`, `networkMarginKm`, `maxAccuracyM`, `exemptGroups`; refuses to enforce when the saving administrator would be locked out), `POST|PUT|DELETE /api/admin/location/places[/:id]` (name, latitude, longitude, `radiusM` 50 to 500000, `enabled`). Public: `GET /api/location/status`, `POST /api/location/proof`. A refused password or passkey sign-in answers `403 { code: "location_denied" }`; a refused app sign-in start redirects to `/location` or the access-denied page.

### E-mail and SMS providers (administrator)

`GET|PUT|DELETE /api/admin/delivery[/:kind]` and `POST /api/admin/delivery/:kind/test` configure and test e-mail and general SMS. `GET` includes the read-only `smsOtp` provider and availability. A Cloudflare deployment offers sender settings for the `EMAIL` binding only. Changing the mail provider or saving Cloudflare settings without the binding returns `409`. Secrets are sealed and never returned. See [delivery settings](../design/delivery-settings.md).

### First administrator

`POST /api/admin/bootstrap` also returns `activation: { url, expiresAt }`, a one-time link to `/activate` (valid for the activation TTL). Plaintext sign-in is disabled by default, so this link is the only way for the first administrator to set a password (OPAQUE registration). The `password` in the request body is a placeholder required by the account creation call.

### Serving the SPA (static assets)

`bun run deploy` builds `web/` and deploys the Worker with `web/dist` as static assets. Asset requests do not invoke the Worker; the paths in `run_worker_first` (`wrangler.jsonc`, kept in sync with `BACKEND_PATHS` in `web/vite.config.ts`) do. Any other path returns `index.html` so client-side routes such as `/security` work on reload.

`web/public/_headers` sets the response headers for the SPA files: a Content-Security-Policy (same-origin scripts, plus the Fingerprint loader and the workspace subdomain), `X-Frame-Options: DENY`, HSTS and a permissions policy, and one-year immutable caching for the hashed `/assets/*` and `/fonts/*`. `index.html` stays `must-revalidate`. If the Fingerprint subdomain changes, update `script-src` and `connect-src` there. Backend responses get their own security headers from the Worker.

Verify a build without a deploy: `bun run build:check` (dry run), or serve it locally with `bunx wrangler dev --local` and no Vite, which exercises the same asset routing as production.

### Sign-in handoff and the WorkPass client

All interactive sign-in happens in the SPA at `/login`. Protocol endpoints that find no session hand the browser over instead of rendering a login page of their own.

- `GET /sign-in?<signed oauth query>` is the `loginPage` of the OIDC provider. It verifies the signature and expiry of the query and answers `302 /login?oq=<signed query>`. A bare or tampered visit responds 400. After sign-in the SPA posts the query to `POST /api/auth/oauth2/continue` (`{postLogin: true, oauth_query}`), which re-verifies it.
- SAML `/saml/sso`, WS-Federation `/wsfed/signin` and OAuth 1.0a `/api/oauth1/authorize` answer an unauthenticated, otherwise verified request with `302 /auth/login?redirect=<same path and query>`. After sign-in the same URL is requested again and the full chain (signature, one-time claim, policy) runs again. The return target is a same-origin path only.
- **WorkPass** is the first-party OIDC client behind the portal and admin console. Its `client_id` is a random 24-character value created once by the first `POST /_internal/migrate` and kept in `app_settings` (`workpass.client_id`); it is the same for the life of the deployment and shown in `GET /api/config/login` (`app.id`). A database that still has the old fixed id `workpass` is renamed by the next migration, together with its tokens, consents, access policy (`oidc:<id>`) and history. The migration creates or refreshes the client: public client (no secret), PKCE required, consent skipped, one redirect URI `${AUTH_BASE_URL}/enduser/callback`. Its scopes (`workpass.users.read.self`, `workpass.users.manage.self`, `workpass.internal.enduser.read|manage`, `workpass.enduser.dashboard.read|manage`, `workpass.myAccount.sessions.manage`, `workpass.internal.navigation.enduser.read`) are not advertised in discovery.
- `GET /auth/login[?redirect=/path]` starts the WorkPass authorization-code + PKCE flow at the public authorization URL `/oauth2/v1/authorize` (alphabetical params, `%20`-separated scopes; the callback is `/enduser/callback`) (state and verifier in a short-lived HttpOnly cookie). `GET /enduser/callback` redeems the code server-side, requires the ID token subject to equal the signed-in session's user, audits `authentication.workpass.login`, clears the cookie and redirects to the (sanitized) return path. Tokens are discarded; the portal itself uses the HttpOnly session cookie.

### Device-risk enforcement safeguards

There is no `fingerprint.mode` setting: device assessment is always applied while the server key exists. If it locks everyone out, set the deployment variable `FINGERPRINT_BREAK_GLASS=true` to turn device-risk checks off.

### Second-factor policy and enrollment (implemented)

Admin settings (`GET/PUT/DELETE /api/admin/settings`) control it: `mfa.require` (`off`, `admins`, `everyone`), `mfa.allow_totp`, `mfa.allow_otp`, `mfa.allow_hotp`, `mfa.allow_duo` and `login.allow_passkey` (`on`/`off`). A method switched off cannot be enrolled or used: `/api/auth/two-factor/*` and `/api/auth/passkey/*` answer 403, and the IDX identify screen drops the passkey button. A user the policy requires cannot turn two-factor off.

- A required user who already has a factor is challenged at sign-in (OPAQUE finish returns `stepUpChallenge`). One with no factor yet signs in and the portal sends them to `/security` until they enroll. SSO issuance (OIDC, SAML, WS-Fed, SWA) refuses a required user's session until it carries a verification proof.
- `GET /api/mfa/enrollment` returns the enrollment screen definition including method states, actions, hardware tokens, backup-code and disable controls, `passwordRequired` and `labels.otpDestination`. Authenticator app enrollment uses Better Auth `/api/auth/two-factor/enable` and `verify-totp`. Accounts with a server-side password must supply it. OPAQUE-only accounts can omit it.
- `POST /api/mfa/gate/code/start` and `/confirm` perform the additional code check for accounts without an existing factor. `POST /api/mfa/otp/start` and `/confirm` use a separate code to enable OTP. Both send to the verified phone when present or to the account email otherwise. A `429` can include `Retry-After` in seconds. On OTP enrollment confirmation, `reason: "password"` allows correcting the password with the same code and `reason: "restart"` requires a fresh code. See [verification messages](../design/delivery-settings.md#verification-messages).
- `POST /api/mfa/hotp/enroll` + `/verify` add a hardware token; `DELETE /api/mfa/hotp/{id}` removes one (the last factor of a required user is kept).
- Adding an authenticator, hardware token, or email/SMS factor requires an existing session-bound factor proof when the account already has a factor. A first factor can be enrolled without such proof only when the session has no outstanding step-up challenge. Hardware token enrollment and verification also honor the HOTP method switch. Administrator APIs require a completed challenge and, where MFA is required, a session-bound proof.
- Administrator: `GET /api/admin/users/{id}/mfa`, `POST /api/admin/users/{id}/mfa/hotp` (`{label, secretBase32}`), `DELETE /api/admin/users/{id}/mfa/hotp/{tokenId}`, `POST /api/admin/users/{id}/mfa/reset` (clears every factor, proofs and open challenges). All audited.

### Code verification limits

Five consecutive failures block code verification and resends for 15 minutes from the fifth failure. Successful verification or 15 minutes without a failure clears the count. Blocked requests leave the deadline unchanged. Parallel checks reserve capacity before comparison. A full set of ongoing checks can briefly return 429 until one finishes or its 60-second reservation expires.

- Email and SMS sign-in share a count per normalized address, across new requests and browsers. Every unsuccessful six-digit submission counts, including for unknown addresses, expired codes and SMS service failures. This keeps account and delivery status private.
- Password plus authenticator sign-in has a separate count per normalized identifier. OPAQUE clients can stop before the finish request, so the server counts starts. It accepts up to five starts, blocks subsequent ones and resets the count when both proofs complete successfully. An existing MFA lock also prevents this sign-in. Before proof, the response looks like an invalid credential pair to keep account status private.
- After a first factor, TOTP, backup codes, email, SMS, hardware OTP, risk challenges and enrollment checks share the user's MFA count across sessions. Phone ownership verification has its own per-user count. Provider outages during these checks release the reservation. The existing per-code and send limits still apply.
- A lock returns HTTP 429 with `code: "code_locked"`, `reason: "too_many_attempts"`, `retryAfterSeconds` and `Retry-After` in seconds. If the fifth failure ends a pending login, the response has `code: "challenge_terminated"` instead. Return to sign-in and discard the previous challenge. Other sessions stay signed in.

### Application access policies (administrator)

- `GET /api/admin/app-access-policies` returns `{policies, availableMfaMethods}`; policies include `subject`, `allowedMethods`, `sessionTtlSeconds`, `bypassWindowSeconds`, `enforcementMode`, `requireMfa`, `mfaMethods`, `requiredAccount`, `groups`, and `updatedAt`. Available methods are `{id, label, enabledGlobally}`. Administrator authorization required. See [application MFA methods](../design/app-mfa-methods.md).
- `PUT /api/admin/app-access-policies` accepts a policy with those fields (except `updatedAt`), including optional `mfaMethods` array of `totp`, `hotp`, `duo`, `passkey`, `email`, or `sms`; returns `{policy}`. An empty list accepts any session-bound MFA proof; a nonempty list is inactive unless `requireMfa` is true. Enforced required policies reject globally unavailable methods; observe mode can retain them. Invalid JSON, policy or methods return 400; administrator authorization and configured origin are required. See [application MFA methods](../design/app-mfa-methods.md).

### Sign-in state machine (`/idp/idx/*`)

The sign-in screen is defined by the server. Every response carries `stateHandle` (sealed, stateless, 10 minutes), `expiresAt`, `cancel`, `app`, `authentication.request` and `remediation[0]`, whose `ui` object is the complete screen: `title`, `description`, `badge`, `fields[]`, `options[]`, `submit`, `action`, `alternatives[]`, `separator` and `messages`. The client renders it and implements only the protocols named by `action` (`identify`, `select-authenticator`, `opaque-password`, `passkey`, `send-code`, `verify-code`, `authenticator-code`).

- `POST /idp/idx/introspect` `{oauthQuery?}` starts a transaction (`remediation: identify`). A valid signed WorkPass query is echoed in `authentication.request`.
- `POST /idp/idx/identify` `{identifier, stateHandle}` returns `select-authenticator-authenticate` or, with a single method, `challenge-authenticator`, plus `authenticators`, `authenticatorEnrollments`, `currentAuthenticatorEnrollment` and `user.identifier`.
- `POST /idp/idx/challenge` `{stateHandle, authenticator?: {id}}` picks a method; omitting `authenticator` shows the choice again.
- `POST /idp/idx/code/send` `{stateHandle, channel: "email" | "sms", last4?}` asks for a sign-in code and returns the step that takes it. A text message needs the last four digits of the verified number. Without `channel` the last request is repeated. The answer is the same for unknown addresses and wrong digits; lookup and delivery happen after it, and a failed delivery is only logged. Limits: 10 per hour and 20 per day for an address, 100 per hour for a client address (429 with `Retry-After`).
- `POST /idp/idx/code/verify` `{stateHandle, code, rememberMe?, fingerprint?}` trades the code for a session, with `stepUpChallenge` when a second factor is owed. A code works once, for three minutes and up to five tries. A refused code returns 400 `code_invalid` until the [code verification limit](#code-verification-limits) returns 429 `code_locked`. After a correct code, 403 may carry `code_not_enough` (an administrator or a user who owes a second factor lacks an independent factor), `denied` or `location_denied`. In a session opened this way emailed and texted codes are no second factor. Both endpoints need the exact origin.
- Codes appear only with the administrator settings `login.allow_email_code` and `login.allow_sms_code` (default `off`), when delivery is set up, and while the WorkPass policy still accepts passwords.
- `POST /idp/idx/cancel` restarts. `POST /api/v1/internal/device/nonce` returns `{nonce, expiresAt}`.
- Offered methods are the admin policy `oidc:<WorkPass client id>` (`allowed_methods`) intersected with the account's enrolled passkeys and verified phone number. Unknown identifiers receive a deterministic, plausible answer (password always offered), so account existence is not observable. The password step is OPAQUE (`/api/opaque/*`) and never travels through these endpoints.
- `GET /api/config/login` returns public sign-in configuration with `app`, `organization`, `login` and `fingerprint`. The `organization` object contains `name` and `logo`. The default name is `Solix Corporation`. The logo is a versioned same-origin path such as `/api/config/organization/logo?v=<content hash>`, or `null` if absent or its state cannot be read. `login.passkey` and `login.keepSignedIn` are booleans indicating which options are allowed. The `fingerprint` object contains `publicKey`, `region` and `endpoint` when device assessment is available, or `null` otherwise.
- Second-factor challenges (`stepUpChallenge` on login responses, 403 challenge bodies, `GET /api/security/step-up/challenge`) include a `ui` object with the screen copy, offered methods and messages.
- In that `ui`, one-time codes are the methods `sms` and `email`, one for each channel the account can really be reached by. Both carry `send.confirm` (`kind: last4|email`, `label`): ask for it first, then `POST /api/auth/two-factor/send-otp` with `{channel: "sms"|"email", confirm}`. `confirm` is the last four digits of the verified phone number, or the account's email address. The response never contains either. Refusals: 400 `destination_required` (missing or malformed), 400 `destination_mismatch`, 409 `delivery_unavailable` (that sender is not set up), 429 with `Retry-After` after 10 tries per account and hour, right ones included. The code is checked with `POST /api/auth/two-factor/verify-otp` whichever way it came.

### Organization logo

- `GET /api/config/organization/logo` serves the current image without a session. The optional `v` query parameter identifies the version returned by the sign-in configuration. The response uses the type detected from the uploaded bytes, `X-Content-Type-Options: nosniff`, and a restrictive CSP for SVG. Returns `404` when that logo is absent.
- `PUT /api/admin/organization/logo` accepts the multipart form field `file` and returns `200` with `{logo}` containing the versioned path. Supported images are PNG, JPEG, WebP and SVG, up to 1 MiB. The server determines the format from the bytes and returns `400` with a Korean `error` message for invalid input.
- `DELETE /api/admin/organization/logo` removes the current logo and returns `200` with `{ "logo": null }`. It returns the same result when no logo is set.
- Both mutations use the same administrator session, exact `Origin`, and step-up checks as editing settings. They return `503` when the image bucket binding is missing. The audit events are `admin.organization.logo.updated` and `admin.organization.logo.deleted`.

### Usage snapshot

- `GET /api/admin/usage-snapshot` reports row counts per bounded surface (users, sessions, audit events, OAuth clients and tokens, SWA applications and grants, SAML providers, WS-Federation relying parties, directory groups, SCIM operations) captured at the call time. Administrator session required; read-only numbers only. This is the input for the plan's budget and service-minimization review.

### SWA applications

- `POST /api/admin/swa-applications` registers a Secure Web Authentication application with `{name, origin}`; the origin binds an exact HTTPS origin (no path, credentials, query or fragment) and registrations start disabled. Administrator session, exact `Origin`, audited.
- `GET /api/admin/swa-applications` lists applications; `GET /api/admin/swa-applications/{id}/grants` returns the visible activity view (masked nonces, consumed flags).
- `POST /api/swa/grants` issues a five-minute single-use grant for the acting user at an exact registered, enabled origin; `POST /api/swa/exchange` consumes the nonce atomically once (replays, foreign users, and expired or unknown nonces reject), returning the attestation. The IdP never accepts, stores or logs application credentials; capture stays with the user agent.

### Accounts and invitations (administrator)

Reads require an administrator session; writes also require the configured Origin and are audited. Account objects are `{id,name,description,createdBy,createdAt}`. `GET /api/admin/accounts?limit=50&cursor=<id>` returns `{accounts:[<account>],nextCursor:null,limit:50}`; `nextCursor` is the last returned ID when another page exists, otherwise null. Limit defaults to 50 and is 1–100. `PATCH /api/admin/accounts/{id}` accepts `{name?,description?}` and returns `{account:<account>}`; at least one is required, strings are trimmed, names are 1–128 `[A-Za-z0-9_.-]` characters, descriptions at most 512 characters and no disallowed controls; duplicate names return 409.

`GET /api/admin/accounts/{id}/invitations` returns `{invitations:[{id,tokenPrefix,accountId,role,createdBy,createdAt,expiresAt,status,deliverTo,deliveredAt}]}` (up to 200). Status is `pending`, `expired`, `accepted`, or `revoked`; delivery fields can be null. IDs cannot redeem invitations. `POST` on the same path accepts `{role?,ttlDays?,email?}`; role defaults to `member`, TTL defaults to 7 and must be an integer 1–30, and optional email requests immediate delivery. Returns 201 `{invitation:{id,token,accountId,role,createdAt,expiresAt},delivered?}`; `delivered` appears only when delivery was requested.

`DELETE .../invitations/by-id/{invitationId}` returns `{revoked:true}` (404 if not in account, 409 if accepted or revoked). `POST .../invitations/by-id/{invitationId}/reissue` accepts `{deliverTo?}` or an empty body, atomically revokes the old invitation and returns 201 `{invitation:{id,token,accountId,role,createdAt,expiresAt},delivered?}`. It preserves role, recipient metadata and the original TTL duration; accepted/revoked returns 409 and foreign/missing ID returns 404. Optional delivery needs a configured mailer (503 before issuance if unavailable); if sending fails after issuance, `delivered:false` accompanies the new token so it is not lost. No delivery-by-ID route exists. Legacy token-keyed revoke and delivery remain available. Tokens are currently stored plaintext in D1; legacy token-keyed paths can expose them to request and audit logs. See [multi-accounts](../design/multi-accounts.md).

### Directory groups

- `POST /api/admin/directory-groups` creates a first-party group with `{name, description?}`; names are 1-64 characters from `[A-Za-z0-9_.-]` and unique. 201 with the group, 409 on a duplicate name. Administrator session and exact `Origin` required; audited.
- `GET /api/admin/directory-groups` lists groups (cursor + `limit` 1-100) without members; `GET /api/admin/directory-groups/{id}` returns the group with up to 500 members and its `attributes`; both are read-only and session-gated.
- `POST /api/admin/directory-groups/{id}/members` grants `{userId}` membership to an existing user (rejects unknown users with 404 and duplicates with 409, both audited); `DELETE /api/admin/directory-groups/{id}/members/{userId}` revokes.
- `DELETE /api/admin/directory-groups/{id}` removes the group, its memberships, and its custom attributes in one atomic D1 batch.
- Groups are claim-release candidates only: protocol assertions do not carry groups until an application binding and release policy exist (see docs/design/directory-groups.md for the open list).

### Accounts (multi-account switching)

- Accounts are tenant-like workspaces one Better Auth user can belong to several of; the active account is a property of the session, not of the user (see docs/design/multi-accounts.md).
- `POST /api/admin/accounts` creates an account with `{name, description?}`; names are 1-64 characters from `[A-Za-z0-9_.-]` and unique; the creator becomes its first `admin` member. 201 with the account, 409 on a duplicate name. Administrator session and exact `Origin` required; audited.
- `GET /api/admin/accounts` lists accounts (cursor + `limit` 1-100); `GET /api/admin/accounts/{id}` returns the account with up to 500 members; both are read-only and session-gated.
- `POST /api/admin/accounts/{id}/members` grants `{userId, role?}` membership (`role` defaults to `member`, `admin` is the other value); rejects unknown users with 404 and duplicates with 409, both audited; `DELETE /api/admin/accounts/{id}/members/{userId}` revokes and drops that member's active-account context for the account in the same batch.
- `PATCH /api/admin/accounts/{id}` updates `{name?, description?}` (409 on a duplicate name) and `PATCH /api/admin/accounts/{id}/members/{userId}` changes `{role}`; both audited (`account.update`, `account.member.role.update`) and both refuse to demote or remove the last `admin` member of an account (409).
- `DELETE /api/admin/accounts/{id}` removes the account with its memberships, session contexts, and custom attributes in one atomic D1 batch.
- `POST /api/admin/accounts/{id}/invitations` mints a single-use opaque join token (`{role?, ttlDays?}`, default `member`/7 days, capped at 30) returned in full exactly once; `GET .../invitations` lists pending/consumed/expired with masked prefixes; `DELETE .../invitations/{token}` revokes a pending one. The daily Worker Cron prunes invitations 31 days after expiry.
- `POST /api/admin/accounts/{id}/invitations/{token}/deliver` emails the invitation to `{to}` through the configured mail provider (Cloudflare `EMAIL` by default) and tracks `deliverTo`/`deliveredAt` on the row. Returns 503 without a configured channel, 409 when expired and 502 on send failure. Audited (`account.invitation.email`).
- `POST /api/accounts/join` (session, same-origin, audited `account.joined`) redeems `{token}` and grants the invited role; single-use in one D1 batch, member users abort before the write so the token survives, and every rejection (invalid/expired/revoked/replayed/already-member) is one identical 403.
- `GET /api/accounts` (session-gated, no-store) lists the acting user's memberships with the account summaries, roles, and the session's `activeAccountId`.
- `POST /api/accounts/switch` binds `{accountId}` to the calling session: same-origin only, audited (`account.switched`), membership-verified; 403 for a nonexistent or non-membered account without distinguishing the two.
- Per-account authorization: `requiredAccount` on an app-access policy additionally requires the user to hold membership in that account; the account gate precedes the group gate, respects `enforcement_mode`, and is never bypassed by access-request grants.
- Issued tokens do not carry the account by default: with `ENABLE_ACCOUNT_CLAIMS=true` the session's active account is released as a namespaced claim on OIDC access/ID tokens (and UserInfo), on the JWT plugin payload, and as SAML 2.0/WS-Federation attribute URNs at `/saml/sso` and `/wsfed/signin`. The release is fail-closed (undocumented flags yield byte-identical tokens) and only binds accounts the token's own session actually switched into (see docs/design/multi-accounts.md).

### Custom object attributes

- Operators attach custom attributes (a flat JSON object of primitive values) to `user`, `group`, and `account` objects; one set per object in `object_attributes`. Bounds: keys 1-64 characters from `[A-Za-z0-9_.:-]`, string values ≤ 512 characters without control characters, finite safe-integer numbers, booleans, null; at most 32 entries serialized to ≤ 4096 bytes (see docs/design/object-attributes.md).
- `GET /api/admin/attributes/{objectType}/{objectId}` returns `{attributes, updatedAt}` (404 when the object does not exist; 400 on an unsupported type); `PUT` with `{attributes}` replaces the whole set and removes absent keys (empty set clears the row); `DELETE` is idempotent. Administrator session and exact `Origin` for writes; audited (`attributes.set`, `attributes.delete`).
- Attributes are supplementary operator data, never a second copy of Better Auth identity fields. With `ENABLE_ATTRIBUTE_CLAIMS=true` the acting user's attributes are released as a namespaced claim on OIDC access/ID tokens and the JWT payload, and as per-key SAML 2.0/WS-Federation attribute URNs at `/saml/sso` and `/wsfed/signin`; fail-closed.
- Group and account attribute sets release with the same shape (`<origin>/claims/group-attributes` keyed by group id, `<origin>/claims/account-attributes` for the session's active account), gated by their policy columns (`allowGroupAttributes`, `allowAccountAttributes`) and the same global flags, capped at 4 KiB per bundle; on SAML 2.0/WS-Federation they surface as per-key attribute URNs.
- Per-application claim release policy: `GET/PUT/DELETE /api/admin/claim-release-policies/{subject}` with `{allowAccountClaims?, allowUserAttributes?, allowAccountAttributes?, allowGroupAttributes?, attributeAllowlist?}` narrows which released claim kinds reach that application (an AND with the global flags; absent keys default to allowed, no row keeps flag-only behavior). The optional `attributeAllowlist` (array of attribute keys, ≤ 32) releases only those user-attribute keys to the subject; `null` (the default) releases the full flag-permitted set. Same subject namespace as app-access policies; audited (`claim.policy.update`, `claim.policy.delete`).
- Inbound SCIM carries user attributes as the `urn:solixcorp:scim:1.0:CustomAttributes` extension: supplied on User create/PUT (validated, 400 on violation, extension replaces the whole set) and replaced/removed through PATCH on the extension path, returned on GET (`/scim/v2/Users` and `/{id}`); the extension appears in `schemas` only when the user has attributes.
- Outbound SCIM release, `ENABLE_SCIM_ATTRIBUTE_RELEASE=true`: `create` and `update` operations on `/api/admin/scim-operations` deliver the user's custom attributes to the target as the same extension (`update` as a path-scoped PATCH operation; `deactivate` never carries profile data). Fail-closed default; a deliberate per-target operator decision.
- User attribute changes are queued automatically when the app has a configured target and attribute release is enabled; unmapped or locked changes are visible as `scim.operation.skipped` audit events and require operator reconciliation; the scheduled run drains up to 50 operations, oldest first.

### Applications (bookmarks and protocol-backed apps)

- A unified application registry (authentik-style): plain bookmark apps (launch URL only) and backed protocol apps referencing a registered provider (SAML SP entity id, WS-Fed realm, OIDC client id, SWA origin — binding integrity validated at write time).
- Applications carry display options: `name`, `description`, `categoryGroup` (dashboard grouping label), an external `iconUrl`, an **uploaded icon in R2** (`APPLICATION_ICONS` binding; `POST/DELETE /api/admin/applications/{slug}/icon`, ≤ 1 MiB png/jpeg/webp/gif/svg with magic-byte sniffing, stable public path `GET /application/{slug}/icon`, SVG under a restrictive CSP), `hideFromDashboard` (authentik parity), and the two-step enable lifecycle.
- `POST /api/admin/applications` (`{slug, name, protocol, binding?, launchUrl?, iconUrl?, categoryGroup?, hideFromDashboard?}`, created disabled; 409 on a duplicate slug), `GET` list/detail, `PATCH {slug}` (protocol immutable), `POST .../enable|disable`, `DELETE {slug}` (also removes its provider unless shared; the built-in WorkPass client is never removed). Administrator session + exact `Origin` for writes; audited (`app.create`, `app.update`, `app.enable`, `app.disable`, `app.delete`, `app.icon.upload`, `app.icon.delete`).
- `GET /api/applications` (session-gated, no-store; 401 without a session) returns `{applications}` ordered by name, each with `slug`, `name`, `description`, `protocol`, `launchUrl`, `launchInitiatesLogin`, `categoryGroup`, and `icon`. Enabled, not-hidden applications are filtered by the `app:<slug>` access policy. For OIDC apps with a launch URL other than `workpass-dashboard`, `launchInitiatesLogin` is true and `launchUrl` has `iss` set to the IdP issuer; no `login_hint` is added. Other apps retain their URL and have false. The app must initiate its own authorization flow. See [OIDC initiated login](../design/oidc-initiated-login.md).

### Access requests (just-in-time application access)

Requests let a user ask for time-limited access to an application instead of an administrator editing access-policy groups; approval grants expire automatically (see docs/design/access-requests.md). Policy subjects are the same protocol-qualified strings as app-access policies.

- `POST /api/admin/access-request-rules` creates a rule `{name, minReviewers?, notifyMode?, reviewerUsers?, reviewerGroups?}` (reviewers decide; an empty set leaves the request with nobody who can approve). Administrator session, audited.
- `GET /api/admin/access-request-rules` lists rules; `DELETE /api/admin/access-request-rules/{id}` removes an unbound rule (409 while still bound).
- `POST /api/admin/access-request-bindings` makes an application requestable: `{subject, ruleId, pendingExpirySeconds?, maxGrantedExpirySeconds?, requesterUsers?, requesterGroups?}` — an empty requester set is open to every user, the subject is unique, and granted access can never outlive `maxGrantedExpirySeconds`. Audited.
- `GET /api/admin/access-request-bindings` lists bindings; `DELETE /api/admin/access-request-bindings/{id}` removes one.
- `GET /api/admin/access-requests?status=` lists requests (filter pending/approved/denied/cancelled/lapsed/revoked); `POST /api/admin/access-requests/{id}/revoke` ends that request's active grant early.
- User surface (session, same-origin on mutation): `GET /api/access-requests/requestable` (Discover list), `POST /api/access-requests` `{subject, justification, requestedExpirySeconds?}` (one pending request per user and subject), `GET /api/access-requests/me`, `POST /api/access-requests/{id}/cancel`, `GET /api/access-requests/reviews` (reviewer queue), `POST /api/access-requests/{id}/review` `{decision: approved|denied, note?}`. The requester can never review their own request; denial is immediate, approval accumulates until the rule's minimum-approver count.
- Lifecycle events (`access_request.created/approved/denied/cancelled/revoked`) are tamper-evident audit rows; reviewer notification is a best-effort webhook (`ACCESS_REQUEST_WEBHOOK_URL`) and the review queue stays authoritative.

### Policy framework (authentik-benchmarked, implemented)

Typed policy objects with authentik binding semantics: ordered bindings with `all`/`any` engine mode, negate, failure-result, disabled skip, direct user/group binds, and pass-when-unbound. Expression policies run in a bounded JS-subset interpreter (authentik-style helpers: `ak_message`, `regex_match/replace`, `list_flatten`, `ak_call_policy`, `ak_is_group_member`, `ak_user_by`, `ak_user_has_authenticator`, `ak_create_event`, `ak_send_email`, `ip_in_subnet`, DoH-based `resolve_dns`/`reverse_dns`); every evaluation is host-isolated and step-budgeted.

- `GET /api/admin/policies` lists policies with their configs; `POST` creates one of `expression`, `password`, `password_expiry`, `password_uniqueness`, `reputation`, `geoip`, `event_matcher`; `PUT /{id}` updates config/flags; `DELETE /{id}` refuses while still bound.
- `GET /api/admin/policy-bindings?target=&targetRef=` lists bindings; `POST` binds a policy (or a user/group directly) to a target: `application` subjects (`saml:`/`oidc:`/`wsfed:`/`swa:`, must reference a registered app or existing policy), `login`, `password_entry`, `user_write`, `notification_rule`; `PATCH /{id}` updates order/mode/negate/failure-result/enabled; `DELETE` unbinds. All audited (`policy.*`).
- Application bindings gate after the account/group/temporal-grant gates in `evaluateAppAccess` and can never widen a denial; login bindings run at password sign-in; password-entry bindings run before better-auth accepts any password write.
- `password` policies enforce length/class minimums, a custom symbol set, an optional HIBP range check and an embedded strength estimator; `password_expiry` denies (and by default marks the password unusable, requiring a reset); `password_uniqueness` rejects candidates matching stored per-user PBKDF2 history digests.
- `reputation` policies deny when a client-IP/username score is at or below the threshold (failures −1, successes +1, entries expire after `REPUTATION_EXPIRY_HOURS`, default 36); `geoip` policies match country/ASN allowlists and evaluate distance/impossible-travel against the device-risk observation history.
- `event_matcher` policies match audit events on action/app/client-ip plus an AKQL query (documented operator subset: `= != == < <= > >= ~ !~ in "not in" startswith/endswith` with nesting); the event projection exposes `action`, `app`, `client_ip`, `user.*`, `context.*` and `created`; the events listing accepts the same AKQL as `?search=`.
- Audit events now carry `client_ip` and `event_context` covered by content-hash **v2** (legacy rows keep v1); the R2 restore verification re-walks the versioned chain.
- Notification rules: `GET/POST /api/admin/notification-rules` with transports (`webhook` or `email`), bound to event-matchers; matched audit events queue (best-effort, tamper-chain untouched) and the daily Cron drains deliveries with a five-attempt cap.

### SAML and SCIM preparation

- `POST /api/admin/saml-service-providers` registers an SP configuration in a disabled state; administrators supply `entityId`, `acsUrl` and `signingCertificate`. Requires an administrator session, exact configured `Origin`, and application schema migration. This does not enable SAML sign-in.
- `DELETE /api/admin/saml-service-providers/{id}` removes a disabled registration; an enabled one must be disabled first (409 otherwise). Administrator session, exact `Origin`, audited.
- `GET /api/admin/saml-service-providers/{id}` retrieves an SP registration for an administrator. Certificate syntax is checked but X.509 validity and interoperability are not yet verified.
- `GET /api/admin/saml-service-providers` lists registrations with optional `limit` (1–100) and `cursor`; the list omits certificates.
- `GET /api/admin/scim-operations/{id}` retrieves one outbound operation journal entry for an administrator.
- `POST /api/admin/scim-operations` manually executes `create`, `update`, or `deactivate` for an existing local `userId`. Requires an administrator session, exact configured `Origin`, application migration, and `ENABLE_SCIM_PROVISIONING=true` with a single `SCIM_TARGET_ID`, HTTPS `SCIM_BASE_URL`, and secret `SCIM_BEARER_TOKEN`. The request cannot select a URL or credential. A returned `operationId` supports reconciliation; unknown results block subsequent operations for that target/user and must not be blindly retried. See [SCIM leases](../design/scim-lease.md).
- `GET /api/admin/scim-operations` accepts `page`, `limit`, `status`, `userId`, and `applicationSlug`; returns `{operations, total, page, limit}`. Entries include nullable `resolved_at`, `resolved_by_name`, `resolution_note`, and boolean `abandoned` alongside operation, user, target, status and timestamps. Invalid filters or pagination return 400. Administrator-only, no-store. See [SCIM leases](../design/scim-lease.md).
- `POST /api/admin/scim-operations/:id/resolve` accepts JSON `{note?}` (at most 2000 characters), returns `{operation}`, and marks an `outcome_unknown` operation failed with operator and resolution metadata, releasing its slot. Verify the remote state first: this is not proof the remote operation failed. Invalid body returns 400, unknown ID 404, other statuses 409. Administrator authorization, configured origin and audit required. See [SCIM leases](../design/scim-lease.md).
- `GET /api/admin/applications/:slug/provisioning` returns `configured`, `enabled`, `baseUrlHost`, `tokenSet`, `lastTestAt`, `lastTestOk`, status `counts`, `lastSyncAt`, `syncRunning`, and `canStoreSecrets`; 404 for an unknown app. `syncRunning` is true only for a fresh five-minute sync lease. `POST /api/admin/applications/:slug/provisioning/sync` returns `{processed, succeeded, failed, remaining}`; 409 if no enabled target or a sync lease cannot be acquired. Both require administrator authorization; sync requires the configured origin and is audited. Migrate before deploying the lease changes. See [SCIM leases](../design/scim-lease.md).

- `POST /api/admin/saml-service-providers/{id}/enable` enables a verified registration: the stored certificate must import into a usable RSA verify key. Requires an administrator session, the exact configured `Origin`, and is audited. `POST /api/admin/saml-service-providers/{id}/disable` always disables.
- `GET /saml/metadata` publishes IdP metadata (entityID, signing certificate, SSO endpoints) from the configured signing material, or 503 when it is not configured.
- `GET /saml/sso` runs the gated chain: enabled registration → certificate-derived key → redirect binding signature over received bytes → full revalidation → user session (an unauthenticated visitor gets a same-origin sign-in page that reloads the original request after success) → one-time replay claim → signed Response delivered by an auto-submitting POST form to the registered ACS. It responds 503 without IdP signing material and 401 for issuers without an enabled registration.

See [SAML status](../feasibility/saml-backend-status.md) and [SCIM status](../feasibility/scim-connector-status.md). No SAML login is reachable in practice: `GET /saml/sso` exists but requires an enabled registration, configured IdP signing material, and a verifiable signed request; sign-in ends in an error response until those deliberate decisions are made. No automatic SCIM provisioning is enabled. Do not enable outbound provisioning against a production target before target-specific mapping, privacy and security review.

### `POST /_internal/migrate`

Not found unless `ENABLE_MIGRATIONS=true` and `MIGRATION_TOKEN` are configured. The run is audited as `admin.migration.executed` (no session actor, token-protected route); a first-run migration writes the audit after creating the schema, so a missing audit row only applies to the very first run. Requires `Authorization: Bearer <MIGRATION_TOKEN>`. Runs Better Auth D1 schema migrations and creates the application audit, Fingerprint event-claim, trusted-device, risk-decision, and lookup-budget tables/indexes. Prefer a one-time operator-controlled deployment window; disable and remove the token afterward. Do not expose the route publicly or place its token in a repository.

### `POST /_internal/saml/reissue-certificate`

Gated exactly like `POST /_internal/migrate`: not found unless `ENABLE_MIGRATIONS=true` and `MIGRATION_TOKEN` are configured, 401 without `Authorization: Bearer <MIGRATION_TOKEN>`. No request body and no options. Issues a self-signed RSA/SHA-256 X.509 certificate over the configured `SAML_IDP_SIGNING_PRIVATE_KEY`, for a deployment whose stored certificate was made by the malformed output of an older `saml:keygen`. The private key is not extractable, is never returned or logged, and the route changes no configuration and no data besides one audit event, `admin.saml_certificate.reissued` (no session actor; it records the certificate's SHA-256 and subject, never key material).

Response `200`: `{ "certificate": "<PEM>", "sha256": "<hex of the DER>", "subject": "<CN>", "notBefore": "<ISO>", "notAfter": "<ISO>" }`. The subject and issuer CN are the CN of the configured certificate's subject (not its issuer) when it can be read and is 1 to 64 characters without control or bidirectional-control characters, otherwise the host name of `AUTH_BASE_URL` under the same rule. The certificate is valid from five minutes ago for 1095 days. Every call returns a new certificate with a new random serial. The operator stores the PEM as `SAML_IDP_SIGNING_CERTIFICATE`; see the production checklist. `503 {"error":"SAML single sign-on is not available"}` when the SAML signing secrets are not configured or do not pair (the answer of the other SAML endpoints); `500 {"error":"SAML certificate reissue failed"}` when a self-check fails, no usable CN exists, the validity would reach 2050, or the audit event cannot be recorded (this route fails closed on the audit, unlike migrate), with no certificate in the body.

## Backend implementation notes

- Better Auth, the OAuth provider, passkey, username, and admin plugins are instantiated against the request's Worker bindings; no separate application service or runtime is introduced.
- New passwords use a version-tagged WebCrypto PBKDF2-SHA-256 hash configured in the Worker; legacy Better Auth scrypt hashes remain verifiable. Reassess the KDF and Worker CPU/latency with security review before production, and avoid switching algorithms without preserving existing verifiers.
- The admin create-user endpoint creates the user and password hash but does not create a session or send email. Employee invitation, first-login verification, password reset, and recovery delivery are not implemented yet.
- Use `bun run dev` for local Worker execution, `bun run typecheck` for a quick static check, and `bun run build:check` for Wrangler bundle validation. No test-code directory or test command is maintained by request.
- D1 has no interactive transactions. Do not describe related sign-in/reset/token operations as fully transactional until the adapter's `batch()` behavior and concurrent single-use-token handling are established. The SCIM plugin also requires interactive transactions and therefore is not a supported D1 integration path without another Workers-compatible implementation.
- D1 rate-limit persistence shares the database with auth and audit writes. Quota, contention, and cost need observation before setting production thresholds.

## Not implemented by this API draft

SAML IdP, SCIM 2.0 provisioning, WS-Federation, Secure Web Authentication, live Tailscale OIDC integration (the email domain is recorded; the disposable test tenant and live run are pending), email delivery/reset workflows, MFA policy, group/role claims, key backup/rotation operations, and external-app session termination remain open. Account/attribute claim release is implemented behind the operator flags (with per-application release policies). The optional WebFinger route is present but requires domain routing and live interoperability validation. Fingerprint event verification, login risk checks, D1 replay claims, short-lived trusted-device records, password-confirmed device management, independent recovery, the step-up challenge flow and the R2 independent audit backup (docs/security/audit-backup.md) are implemented behind explicit configuration, but still need real Fingerprint credentials, D1 concurrency verification, and measured false-positive/cost review before production enforcement. Do not claim protocol compatibility until a Workers-compatible implementation path and target-service interoperation have been demonstrated.
