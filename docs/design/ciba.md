# OpenID CIBA poll mode

Client-Initiated Backchannel Authentication, **poll mode only**: the client
authenticates to the backchannel endpoint, the server notifies the user in the
app, the user approves on a registered approval device by tapping the number
the app shows, and the client polls the token endpoint. There is no browser redirect anywhere in
the flow. Fail-closed behind `ENABLE_CIBA=true` — the backchannel endpoint,
the approval page, the discovery advertisement, and the token grant all check
the flag; unset, every route 404s and the grant type is absent from the
provider.

## Flow

1. `POST /api/auth/oauth2/bc-authorize` (form-encoded). The client
   authenticates with `client_secret_basic` or `client_secret_post`
   over the provider's hashed-secret storage; **CIBA clients must be
   confidential** — clients registered with `tokenEndpointAuthMethod: "none"`
   are refused (`invalid_client`), and the client's registration must include
   the grant `urn:openid:params:grant-type:ciba`.
   - `scope` (required; subset of the client's registered scopes),
   - `login_hint` (required; exact case-sensitive email or username — exactly
     one account must match, it must not be banned, and the user must be
     allowed to use the client: an application is bound to it, the external
     organization gate and the client's access policy pass — and the user must
     have at least one approval device that is not revoked (`mfa_push_devices`,
     registered under 보안 → 승인 기기). Otherwise `unknown_user_id`, identical
     for every case, and nothing is created or sent; only the audit log says
     which: `.unknown_or_banned_user`, or `.no_approval_device` with the user
     as target),
   - `binding_message` (optional, ≤ 128 chars, control, bidirectional and
     line-separator characters stripped — shown to the user on the approval
     page as text the client wrote),
   - response: `{ auth_req_id, verification_number: "47", expires_in: 300,
     interval: 5 }` (`Cache-Control: no-store`). `verification_number` is ours,
     not part of the specification. **The app must show it on the screen the
     person is signing in on**, or nobody can approve: they tap the same one
     on the approval page. Never send it by mail, chat or phone.
2. The user is told by an in-app notice (`sign_in_request`, "승인 기기에서 앱 화면에
   보이는 숫자를 누르면 승인돼요."), linking to `/ciba?request=<digest>`, which
   opens that one request, and the approval devices are told as for a sign-in
   (`src/mfa/approval-delivery.ts`): by a Web Push notification ("<앱> 로그인 승인 요청",
   opening the same link), which every device is registered with; by a text to
   the person's verified number only when no phone has notifications or none
   could be handed to its push service.
   Nothing carries the number, nothing has an approve button, and the app's
   answer is the same whatever went out. Limits per person: texts 1 a minute,
   5 an hour, 10 a day; notifications 6 / 40 / 120. Best effort and after the
   response: a failure is logged without the number or endpoint, never fatal,
   and `/ciba` always shows the pending request. WorkPass itself opens on it on
   an approval device (`web/src/features/approvals/waiting.ts`). Where it went is stored with
   the request (`deliveries`) and shown only to the owner's session past its
   own second factor. Nothing is mailed.

   **Only a phone or tablet approves** (owner's rule, 2026-12). The kind is
   taken from the enrolling browser's User-Agent (an iPad that says it is a
   Mac shows by `navigator.maxTouchPoints`), and the approving request must
   come from a browser that says it is a phone or tablet as well. The account's
   holder can fake both: this is a rule of use. What keeps anyone else out is
   still the device key and the number seen on the app's screen. A computer
   enrolled earlier stays listed ("이 기기로는 더 이상 승인할 수 없어요"), counts for
   nothing (no request is started for someone whose only device it is:
   `unknown_user_id`, as before) and can be removed.
3. The user opens the page signed in to WorkPass: application, time of the
   request, binding message, scopes, and three two-digit numbers
   (`numbers` in `GET /api/ciba/pending`): the app's and two random decoys,
   all different, shuffled, chosen once when the request is made and stored
   with it (`number_options`). Nothing marks which is the app's.
   - **On a registered approval device** (this browser holds the
     non-extractable P-256 key of one of the user's non-revoked
     `mfa_push_devices`, see `web/src/lib/push-device.ts`), tapping a number
     signs `workpass:ciba:v1:<request digest>:approve:<number>` with that key
     and posts `{ request, decision: "approve", number, deviceId, signature }`
     (raw r‖s, base64url). The prefix differs from the sign-in push answer's
     (`workpass:push:v1:…`), so neither signature stands for the other.
   - **On any other browser** the page shows no numbers and no approve
     button, and says where the request can be approved
     (`web/src/lib/approval-place.ts`, from what was stored at enrolment:
     kind, OS, browser, home-screen app):
     - the same phone, another browser that holds a key (an app's in-app
       browser too): "이 요청은 <이름>의 <브라우저>에서 승인할 수 있어요" and
       "<브라우저>에서 열기", a link to the same page in that browser
       (`web/src/lib/open-in-browser.ts`, below), one row per candidate;
     - the same browser whose key is gone (site data cleared, private window,
       other profile): no link into itself, "다시 등록하기";
     - a key in WorkPass on an iPhone's home screen: "홈 화면의 WorkPass를 열어
       승인하세요" (no link reaches it: its storage is its own);
     - a computer: the devices by name and browser, what was sent to each,
       "다시 보내기" (the same limits) and a QR code of the plain page address;
     - not signed in: sign-in first, back to the same page.
     Every link opens only this origin and one of `/a`, `/ciba`,
     `/security?view=push`; nothing from the address bar goes in. iOS:
     Safari `x-safari-https://` (iOS 17+, no Apple documentation; reported not
     to work on 16), Chrome `googlechromes://`, Firefox
     `firefox://open-url?url=`, Edge `microsoft-edge-https://`; Whale and
     Opera have no address scheme there and are left out. Android:
     `intent://…#Intent;scheme=https;package=<pkg>;S.browser_fallback_url=…;end`
     for Chrome, Samsung Internet, Firefox, Edge, Whale and Opera. A scheme
     the phone does not know does nothing; after two seconds the page offers
     the address to copy, and that is always reachable. None of these links
     was tried on a real phone yet.
   - `/a` (where the text leads) lists the sign-in requests and the app
     requests together in the same layout, under the same rules.
   - Denying (`{ request, decision: "deny" }`) needs no device and no
     signature: any signed-in session of the user may turn a request down.
4. `POST /api/ciba/decide` for an approval checks, in this order, and leaves
   the request open (nothing written) on every refusal:
   - the portal origin, the session, the session's geo binding;
   - `number` is 10–99 (else 400) and one of the request's three (else 400);
   - the signature: `deviceId` must be a non-revoked approval device of this
     user (else 403 `reason: "approval_device_required"`) and `signature` its
     signature of exactly this request, decision and number (else 403
     `reason: "invalid_device_signature"`). A signature for another request,
     another number or a deny, a replay after the decision (409), or another
     user's device all fail here;
   - the device is a phone or tablet and the request comes from a browser that
     says it is one (a Mac User-Agent counts only for a device enrolled as a
     tablet); else 403 `reason: "phone_only"`. A device enrolled before kinds
     were kept takes its kind from the first phone or tablet browser that
     answers with its key; until then its name decides;
   - the app-opening device check (`gateAppOpening`). When it answers 428 /
     303 to `/verify-device`, the body is held sealed **with the signature**
     and replayed on resume, where every check here runs again;
   - the client's access policy (`checkOidcAccess`) and the location rules. A signed device answer can meet an app rule that accepts `push`. A rule that requires `totp` still needs a TOTP proof with the requested freshness;
   - the session owes no second factor (`owesSecondFactor`, as for push
     answers: no pending step-up, and a password-only session of an account
     whose sign-in asks for a factor does not count) — 403
     `reason: "mfa_required"` or `"step_up_required"`.

   Then one SQL statement compares and decides: it sets `approved` when the
   number is the app's, `denied` otherwise (`{ status: "denied", reason:
   "wrong_number" }`, no second try), and requires in its own `WHERE` that the
   number is one of the stored three, that the device is still an approval
   device of this user (`revoked_at IS NULL`), a phone or tablet answering from
   a phone or tablet browser (`mayApproveSql`), and that the session has no
   unanswered step-up. A device revoked between the signature check and the
   decision therefore approves (or ends) nothing: 403
   `approval_device_required`, the request stays open. Simultaneous answers
   get one decision between them. The approving device is stored
   (`approved_device_id`) and its `last_used_at` moves. Each correct device approval records `push` as `approval_mfa_method` and its decision time as `approval_verified_at`. A separate factor verified for the same opening is saved as `opening_mfa_method` and can satisfy an every-opening rule. The device proof belongs to the CIBA grant and does not add a factor to the signing browser session. A request stored
   without the number or the choices (written by an older release) can only be
   denied.
5. The client polls `POST /api/auth/oauth2/token` with
   `grant_type=urn:openid:params:grant-type:ciba`, authenticating
   confidentially through the provider (basic/post/assertion — all methods
   supported, but the client must be registered for the grant). Lifecycle:
   pending → `authorization_pending`; polling faster than `interval` →
   `slow_down`; denied → `access_denied`; approved → tokens issued exactly
   once; expired → `invalid_grant`.

## Storage and fail-closed properties (`oauth_ciba_requests`)

- `auth_req_id` is a 43-character random token stored **only as a SHA-256
  digest**. The approval surface only ever sees the digest (`request.id`), so
  the bearer value never crosses from the client to the user page.
- `verification_number` is stored as it is (90 values: a digest would hide
  nothing). `number_options` holds the three offered, as a JSON array in the
  order shown; `GET /api/ciba/pending` returns them unmarked, and neither the
  notice nor the audit log says which is the app's.
- `number_options` and `approved_device_id` are nullable additions: the
  previous release (14f74b3) keeps inserting, listing, deciding and redeeming
  on the new schema, and the new release only lets its rows be denied
  (`tests/oauth/ciba-rollback.test.ts`).
- One request at a time per person, sign-ins and apps together (owner's rule,
  2026-12, `src/mfa/one-request.ts`): a new one ends whatever still waited, and
  the client that asked for the older one gets `invalid_grant` as after its
  time. So whoever may start requests can end a pending one, within the rate
  limits below; it approves nothing. At most 20 pending per client; past that
  the endpoint answers 429, not another request.
- Rate limits (10-minute fixed windows): 120 requests per client address
  (before client authentication), 120 per client, 20 per user and 10 per
  (client, user); past one the endpoint answers 429 `slow_down` with
  `Retry-After`, and only the first refusal in a window is audited.
- A `Basic` header that does not decode is `invalid_client` (401).
- Approved tokens bind `sessionId` from the approving browser session
  (offboarding-safe), and the user's ban state is re-checked at the token
  moment (`invalid_grant` when banned).
- Expired and decided rows are removed by the daily scheduled cleanup
  (`cleanupCibaRequests`); cleanup runs regardless of the flag.

## What the number and the device do and do not stop

The device requirement means a stolen or borrowed WorkPass session alone
approves nothing: only a browser holding the key of one of the person's
approval devices can, and only for the request and number it signed.

The number stops approving out of habit: whoever does not see the app's screen
picks the right one of three by chance once in three tries per request, and a
wrong pick ends the request; at most 10 requests per (client, user) can be made
in 10 minutes. It does not stop somebody who talks the user into tapping a
number they read out. A dishonest client can also learn the number from its
first request and use the `binding_message` on a second request to ask the user
to tap that first number (it is offered on the second request only by chance).
The page warns to tap only the number seen on the screen one is signing in on.
The address of the person at the app is unknown here (only the app's server
calls), so the page shows no IP address or place.

## Deliberate limits

- Poll mode only: the person is told by an in-app notice, and push delivery
  modes (ping) add a reverse-channel requirement nobody needs yet.
- Client authentication at the backchannel endpoint honors
  `client_secret_basic` and `client_secret_post` **on exactly the registered
  channel** — a client registered with `client_secret_post` cannot present
  its credentials through Basic and vice versa (live-verified; the provider's
  token endpoint enforces the same). Assertion methods (`private_key_jwt`…) do
  authenticate at the token endpoint through the provider, but the backchannel
  endpoint does not verify client JWT assertions yet — treat that as future
  work if FAPI-grade assertions are actually needed.
- `unknown_user_id` is answered for unknown, ambiguous, banned, unassigned
  and device-less identities alike — the endpoint does not disclose which.

## Auditing

`authentication.ciba.client_auth_failed` (bad client), `.unknown_or_banned_user`,
`.no_approval_device` (target: the user; 승인 기기가 없는 사용자 in the audit
screen), `.request_created`, `.approved` / `.denied` / `.wrong_number`,
`.token_issued`. An approval refused for its device or signature writes no
event and changes nothing. No issuance without a successful audit
write.

## Verification

`tests/oauth/ciba.test.ts` (store: roundtrip, single-use, one request
at a time, client cap, cleanup, binding-message sanitization, wrong number, the deciding
statement's device and step-up conditions, decoy/correct distribution),
`tests/oauth/approval-routes.test.ts` (decide route: no, foreign or revoked
device, bad or replayed signature, signature for another request or number,
second factor owed, device revoked between check and decision, deny without a
device), `tests/security/app-opening.test.ts` (resume after the device check
carries the signature; a device revoked before resume approves nothing),
`tests/oauth/ciba-hardening.test.ts` (no device answers like an unknown user;
notice only, no mail), `tests/oauth/ciba-rollback.test.ts` (previous release on
the new schema and back), `tests/web/ciba.test.ts` (what the browser signs) and
`tests/oauth/extended-grants.test.ts` (grant lifecycle: single-use issuance,
pending/slow_down, wrong client, public client refusal, flag-off fail-closed,
malformed bodies).

### Live HTTP verification (2026-11-10, local worker)

The full poll-mode CIBA flow was driven end-to-end over real HTTP against a
DCR-registered confidential client:

- discovery advertises `backchannel_authentication_endpoint` and
  `backchannel_token_delivery_modes_supported: ["poll"]` only while
  `ENABLE_CIBA=true`;
- `bc-authorize` (by email and by username `login_hint`) → pending poll →
  `authorization_pending` → approval through the signed-in `/ciba` page form →
  confidential token request → tokens (Bearer + ID token, requested scope) →
  introspection reports `active` with the approving session's `sid` → a second
  poll is `invalid_grant` (single-use); channel mismatch (Basic credentials
  for a `client_secret_post` client) is rejected `invalid_client` at the
  backchannel endpoint exactly like the token endpoint.

That run predates the approval device and the three numbers (then the page
approved with a plain form post).
