# Device Authorization Grant (RFC 8628)

Device flow for input-constrained clients (CLIs, TVs, printers): the device
posts a client_id, the user approves on a browser page, and the device polls
for tokens. `ENABLE_DEVICE_FLOW=true` enables the device authorization and
approval APIs and makes the grant available in discovery and at the token
endpoint. When disabled, the device APIs return 404 and discovery omits the
grant and its endpoint.

## Flow

1. `POST /api/auth/oauth2/device/authorize` (form-encoded):
   `client_id` + `scope` (required). The client must be registered with the
   `urn:ietf:params:oauth:grant-type:device_code` grant and the requested
   scopes must be a subset of its registered scopes. A public client
   (`tokenEndpointAuthMethod: "none"`) sends `client_id` alone; any other
   client authenticates exactly as at the token endpoint
   (`client_secret_basic` or `client_secret_post`, on the registered channel;
   assertion methods are refused here), otherwise 401 `invalid_client`.
   Response (200, `Cache-Control: no-store`):
   `{ device_code, user_code, verification_uri, verification_uri_complete, expires_in: 600, interval: 5 }`.
   - Rate limits (10-minute fixed windows, D1 counters shared across
     isolates): 30 requests per client address and 120 per client; past
     either the endpoint answers 429 `slow_down` with `Retry-After`. Only the
     first refusal in a window writes an audit row
     (`authentication.device_flow.rate_limited`).
   - A client holds at most 20 pending grants; a new grant past the cap
     evicts that client's oldest pending grant. Refusing instead let anyone
     who knows a public `client_id` lock every device of the client out.
2. The user opens `GET /device`. The SPA sends users without a session through
   the regular WorkPass sign-in and returns them to this page. The user types
   the code or opens `verification_uri_complete`, then sees the app name,
   requested scopes, the code itself, and the requesting device and approximate
   location when known. A checkbox confirms that a code supplied in the link
   matches the device's screen. The page warns users against entering or
   approving a code shared by message or over the phone.
3. Decisions POST `user_code` to `/api/device/flow/approve` or
   `/api/device/flow/deny` (session cookie required). The lookup endpoint
   `/api/device/flow/verify` is **session-required too** — only a signed-in
   user learns what a code is for, so codes cannot be probed without a portal
   session. Lookups and decisions share a budget of 30 per user per 10
   minutes. Verification returns 404 for a missing or expired code and 409
   for a decided request. Decisions are single-shot: the conditional update
   makes double-decisions no-ops and returns 409 when the request is no longer pending.
4. The device polls `POST /api/auth/oauth2/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
   Lifecycle per RFC 8628 §3.5: pending → `authorization_pending`; polling
   faster than `interval` → `slow_down`; denied → `access_denied`; approved →
   tokens (issued exactly once, then the grant is `consumed`); expired →
   `invalid_grant`.

## Storage and fail-closed properties (`oauth_device_grants`)

- `device_code` is a 43-character random token stored **only as a SHA-256
  digest**; the token grant looks up by digest. `user_code` is the
  human surface: 8 characters from an unambiguous alphabet (no 0/O/1/I),
  stored verbatim, `XXXX-XXXX` shaped, normalization accepts lowercase,
  spaces, and missing dashes.
- Issued tokens bind `sessionId` from the **approving browser session**, so
  the device tokens die with the approval session (offboarding-safe, the same
  discipline the rest of the grant surface follows). The user's ban state is
  re-checked at the token moment; banned accounts get `invalid_grant`.
- Poll bookkeeping (`last_poll_at`) is written on every poll; a violating poll
  is answered `slow_down`, extends the required interval by five seconds and
  restarts the poll clock.
- The schema migration adds nullable `request_context`. It stores the coarse
  city and country from the authorization request's Cloudflare edge metadata
  and a short device label inferred from its User-Agent. It is shown only in
  session-authenticated code lookup, is informational, and expires with the
  grant. When unavailable, the page says so.
- Expired and decided rows are removed by the daily scheduled cleanup
  (`cleanupDeviceGrants`); cleanup runs regardless of the flag.

## Registration

In the admin console, choose **앱 추가 → 기기 코드 로그인**. The default is a
public client for an installed app or TV. Select server-held credentials if a
confidential server will initiate the request and poll for tokens. A redirect
URI is unnecessary. The default scopes are `openid profile email`. Enable
**로그인 유지** to allow `refresh_token` and request `offline_access` alongside
the other scopes. Assign the users and enable the app. The creation screen and
**연동 설정** show the deployment's addresses, scopes and a copyable polling
example. Confidential credentials are available once at creation or when
explicitly replaced. The app-add choice stays visible with a reason when the
deployment omits the device authorization endpoint from discovery.

For API registration, the admin API accepts `grants: ["device_code"]` and
`redirectUris: []`. A `native` client has `tokenEndpointAuthMethod: "none"`;
a `web` client authenticates at both the device authorization and token endpoints.

## App access checks

The initial request checks that the app is enabled and evaluates location on
the requesting connection. A location rule that requires browser proof can
refuse a CLI before it gets a code. The approval browser is checked for session and app
MFA, user assignment, location and the app-opening device/risk policy. Initial
token issuance rechecks the user's assignment, session and MFA proof. The CLI
poll does not perform browser risk or location checks. Refresh rechecks current
app access and provider session validity without repeating interactive MFA,
location, or device-risk checks.

## Auditing

`authentication.device_flow.authorize` (device), `.verify_failed`
(approval-page lookups of unknown codes), `.approved` / `.denied` (user
decisions), `.token_issued` (token grant). No issuance without a successful
audit write.

## Verification

`tests/oauth/device-flow.test.ts` (store state machine, tolerant user-code
entry, caps, cleanup) and `tests/oauth/extended-grants.test.ts` (grant
lifecycle: single-use issuance, `authorization_pending`/`slow_down`,
`access_denied`, client mismatch, unregistered grant, flag-off fail-closed,
unexpected request fields).

### Live HTTP verification (2026-11-10, local worker)

The full device flow was driven end-to-end over real HTTP (`wrangler dev` +
migrated local D1, DCR-registered confidential client):

- discovery advertises the grant and `device_authorization_endpoint` only
  while `ENABLE_DEVICE_FLOW=true`; `/device/*` routes 404 when the flag is off;
- authorize → `authorization_pending` → (session approval) → token
  (Bearer + ID token, scope narrowed to the requested `openid email`) →
  introspection reports `active`, the issuing client, the subject and the
  approving session's `sid` → a second redemption is `invalid_grant`
  (single-use); fast re-polls surface `slow_down`; unknown codes and other
  clients' grants are `invalid_grant`; a banned subject never receives tokens.

The smoke surfaced and fixed three integration bugs the unit tests could not
cover: the `/api/auth/*` audit middleware shadowing the mounted device/CIBA
routes (fixed by mount order), a form-field mismatch in the approval
endpoints, and backchannel credential-channel parity with the token endpoint.
