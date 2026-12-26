# Fingerprint Device Risk and Trusted-Device Policy

**Status:** initial backend implementation is present but disabled by default. This document describes implemented behavior and remaining deployment/security-validation gaps. It does not claim production enforcement is ready.

## Goals and security boundaries

- Keep the existing password, username, passkey, or OIDC authentication as the primary proof of identity. Fingerprint is a risk input, never an authenticator.
- Use server-verified event data for decisions. A browser-supplied `visitor_id`, confidence score, bot result, IP, or device label is untrusted input.
- Treat a trusted device as a revocable, time-limited convenience signal for an already authenticated account—not a permanent allowlist and not a way to skip primary authentication.
- Evaluate changes over time and combine signals. A new device or IP alone is not sufficient evidence to permanently block a person.
- Preserve recovery and administrator review paths, avoid account enumeration, and minimize retained device/network data.

## Fingerprint data ingestion

The browser agent must send the `event_id` alongside password/username sign-in, passkey verification, or trusted-device enrollment. The Worker does not accept a client-provided `visitor_id` as proof of identity. Sealed Client Results are currently unsupported and are explicitly rejected.

Implemented integration: receive `event_id` and retrieve the event from the Fingerprint Server API using a server-only API key and configured region. Never send a Server API key or sealing key to a browser. Sealed Client Result verification is not implemented.

Before using a result, the backend must:

1. The backend validates the event's shape, provider response, and configured region; it rejects mismatched, missing, or malformed values.
2. It enforces freshness (default maximum age: 120 seconds), checks the event origin against `AUTH_BASE_URL` and configured allowed origins, and checks the browser request origin when present.
3. Enforce one-time use of the event ID. A unique D1 claim is created and consumed before primary authentication is processed, preventing the same event from being reused across credential attempts; simultaneous-claim behavior still needs verification on the deployed D1 path.
4. The implementation uses the verified server result for visitor identifier, confidence, bot, suspect score (when configured), tampering, MITM, location spoofing, and coarse country. It ignores client copies of those fields.
5. Provider timeouts and invalid responses are treated as unavailable signals. `observe` continues baseline authentication; `enforce` denies the affected flow. Raw payloads, credentials, API keys, sealed results, and IP addresses are not logged or persisted.

An event ID is not a secret or proof by itself. Sealed results are encrypted against client modification but do not inherently prevent replay; freshness and one-time-use checks remain necessary. The provider documents both the Server API and Sealed Client Results as server-side verification paths and explicitly calls out replay protection.

## Events covered

Risk evaluation should be attached to interactive identity boundaries, not every ordinary application API request in the first release:

- Email/password and username/password sign-in.
- Passkey authentication.
- The interactive OIDC authorization/login flow, before issuing an authorization result.
- Session refresh when a browser context and fresh signal are available; missing browser signals on a server-to-server token call must not be mistaken for a new trusted device.
- Sensitive account actions such as passkey enrollment/removal, password change/recovery, trusted-device enrollment/revocation, and administrator session revocation.

OAuth refresh and client-credentials requests need separate handling. Do not require a browser fingerprint for machine-to-machine clients. Bind interactive OIDC risk decisions to the authenticated session/authorization attempt rather than trusting an unrelated token request.

## Signals and interpretation

Combine the following as evidence, subject to actual Fingerprint plan/field availability:

- Verified visitor identifier and provider confidence. Confidence describes the estimated accuracy of the identification, not whether the user is authorized.
- Bot/automation and other enabled Smart Signals, including any provider risk/suspect score.
- New or changed visitor identifier for the account.
- Time since the previous successful authentication, recent failed attempts, and frequency of distinct devices or locations.
- Coarse network/region change and travel-time plausibility, where reliable server-side event data is available. Implemented as the authentik-semantics history distance and impossible-travel checks below.
- Recent password reset, passkey changes, account recovery, trusted-device changes, or administrator action.
- Current session age and whether the request is an interactive login, refresh, or sensitive action.

Do not treat an IP address, VPN/proxy indication, country, ASN, device fingerprint, low confidence, or provider score as a standalone definitive verdict. Mobile networks, corporate VPNs, browser upgrades, privacy settings, travel, and provider model changes can all cause legitimate variation. Fingerprint identification is probabilistic and can produce false matches and false splits.

## Decision policy

Use three rollout modes:

| Mode | Behavior |
|---|---|
| `disabled` | Fingerprint is not called and has no effect. This is the default state. Normal authentication policy still applies. No device is trusted based on absent signals. |
| `observe` | Verify and record risk outcomes on a best-effort basis for measurement, but do not weaken or silently replace existing authentication. A risk-storage or observation-write failure does not block baseline authentication. Use this mode to measure false positives, provider availability, latency, and cost before enforcement. |
| `enforce` | Apply the actions below. Interactive flows require a fresh, verified event. Missing credentials or provider errors deny the affected flow; the Worker does not silently downgrade. |

Current initial risk behavior is:

| Risk case | Current action |
|---|---|
| Active trusted device with adequate confidence and no strong signal | Allow normal primary authentication and session issuance. The device never replaces the password/passkey. |
| New/untrusted device or low confidence | `step_up`; in `enforce`, the session is issued but a step-up challenge is opened and SSO issuance stays withheld until a second factor is verified (`stepUpChallenge` is added to the sign-in/authorize response). An account without a second factor answers with an emailed or texted code (see "Accounts without a second factor" below); when none can be sent it fails closed and the session is withheld. |
| Different device plus different country within 30 minutes | `deny`; `enforce` withholds the new session. Existing sessions are not revoked automatically. |
| Bot=`bad`, tampering, MITM, location spoofing, or configured suspect-score threshold | `deny`; `enforce` withholds the new session. A `good` bot is not enrolled as a trusted device. Existing sessions are not revoked automatically. |
| Provider/API outage, missing/stale event, replay, invalid event, or rate limit | `observe` records unavailability and permits baseline authentication; `enforce` denies before session issuance. |

Suggested evaluation windows (starting points for shadow-mode measurement, not final thresholds): compare device/network changes over 15 minutes, 24 hours, and 30 days; treat a verified, materially different country within 30 minutes as a strong review signal, not an automatic conclusion of fraud. Do not use a universal numeric Fingerprint confidence or suspect-score cutoff until the selected product plan, signal semantics, baseline data, and false-positive rate have been reviewed.

## Trusted-device lifecycle

A trusted-device record is scoped to one account and a keyed digest of the verified Fingerprint visitor ID. It also records timestamps, a label, eligibility for MFA exemption, and, when available, a digest of the signed browser cookie. The server uses the browser cookie to choose a session lifetime after primary authentication. MFA exemption still requires the verified provider match, the original risk and network checks, and a trust record backed by a second factor. Administrators still have to complete their required second factor.

- The apps page asks for consent for up to ten minutes after a sign-in that owes no second factor. The offer needs that session's own verified Fingerprint check, the same address and browser, and a verdict without device risk. Impersonation and the open-source fallback cannot offer trust. Acceptance persists only the current session and sends the existing trusted-device notification.
- An ordinary sign-in defaults to 3 days idle and at most 14 days. Trusted browsers and installed apps default to 30 days idle and at most 90 days. Active use moves the idle deadline, up to the maximum from the original sign-in. Rotation preserves the original sign-in and last recorded use. Desktop and mobile cookies persist up to the applicable maximum. See the [session settings and activity endpoint](../api/backend-api-v1.md).
- Trust granted without a verified second factor can extend the session only. Existing trust records and trust granted through the security page's password and second-verification flow retain their adaptive MFA eligibility. Trust never bypasses primary authentication, account checks or adverse device-risk rules.
- A trust record has its own last-use time and a maximum measured from enrollment. A successful sign-in using the trust or activity from its associated signed browser advances the trust's idle expiry, at most once per hour. A session that owes a factor cannot advance it. The lifetime it contributes to a session is capped by the trust's current expiry. Revocation or expiry falls back to the ordinary or installed-app deadline using the session's original sign-in and last recorded use. If that deadline has passed, the session ends. Revocation and expiry also remove the device's adaptive MFA exemption.
- A self-service password change over OPAQUE ends the account's other sessions and keeps its trust records and the acting session's deadline. Password resets, administrator password changes and the development plaintext change revoke all device trust for the account.

The migration adds lifetime fields alongside the earlier session and trusted-device columns. Existing sessions retain their fixed deadlines. Existing trust records keep their earlier expiry as their absolute cap and receive a trusted idle window.

Network bindings, MFA proofs, and account context remain available while the backing session is active. A lapsed unanswered challenge keeps blocking the session until it ends. OIDC credentials keep their protocol and application lifetimes. Issuance and introspection paths that require a live IdP session use its current D1 expiry. SAML assertion conditions and `SessionNotOnOrAfter` keep their short assertion lifetime. Transient SAML logout identifiers and token-bound gateway openings can survive an idle extension, up to the original cap. Gateway access checks the live IdP session on every request. An in-progress app verification still has its own short deadline.

## IP/device velocity and session response

Maintain a compact account security history to compare successful authentication events. Prefer country/region and a keyed digest of a normalized network value over retaining raw IP addresses; retain raw IP only if a documented incident/legal need justifies it, with a short explicit retention period and restricted access.

The initial implementation records a deny decision when a different verified device and country appear within 30 minutes. In `enforce`, it deletes only the newly created D1 session and withholds its response/cookie. It does not revoke existing sessions or trusted devices, and does not send user notifications. A user blocked on a new device needs an existing authenticated device to enroll it or an independently verified recovery path; recovery is not implemented here.

Implemented beyond that initial rule: login-time GeoIP history checks that mirror authentik's GeoIP Policy distance settings (authentik 2025.2+). The current login is compared with the configured number of the user's most recent successful-login observations (`GEOIP_HISTORY_LOGIN_COUNT`, default 5). If `GEOIP_CHECK_HISTORY_DISTANCE` is enabled (default off), any compared observation farther than `GEOIP_HISTORY_MAX_DISTANCE_KM` (default 100) plus `GEOIP_DISTANCE_TOLERANCE_KM` (default 50) yields the reason `history_distance_exceeded`. If `GEOIP_CHECK_IMPOSSIBLE_TRAVEL` is enabled (default on while the pipeline is enabled), any compared observation whose distance is at least the built-in allowance — 1,000 km per elapsed hour, rounded down to whole hours and clamped to one hour, plus `GEOIP_IMPOSSIBLE_TOLERANCE_KM` (default 100) — yields `impossible_travel`. Positions come from Fingerprint event geolocation coordinates when available, otherwise from a country centroid; both are coarse lower bounds. These findings are review-grade evidence, never standalone verdicts: they escalate to `step_up` (in `enforce`, the session is withheld; existing sessions stay alive) and never to `deny`. Distance/VPN false positives from VPNs, carrier NAT, and GeoIP database error are expected; calibrate in observe mode first. The session-side complement — binding an issued session to the network/location that created it — is a separate feature in [Session Network/GeoIP binding](session-geo-binding.md).

Implemented since: the login-time GeoIP history checks and the step-up challenge. A `step_up` decision in `enforce` mode with an enrollable second factor no longer fails closed silently: the session is issued, a challenge row (`session_step_up_requirements`) is opened for it, and the sign-in/authorize response carries `stepUpChallenge: { required, methods, expiresAt }`. OAuth authorization (SSO issuance) stays withheld for that session until a session-bound MFA proof is recorded (TOTP/phone-email OTP/backup-code verify, Duo push, or hardware OTP — the same proof records that `requireMfa` policies honor). A proof satisfies all open challenges of the user; the acting session also passes once it carries a proof. Challenges expire after `STEP_UP_CHALLENGE_TTL_SECONDS` (default 900, range 300–3600); a satisfied requirement keeps authorizing the session for 24 hours, then a new risky decision challenges again. Status endpoint: `GET /api/security/step-up/challenge`. Accounts with no enrolled factor answer with a one-time code instead, described below. The OPAQUE login gate participates in the challenge flow for accounts with an enrollable second factor (its session annotation lives in `src/auth/opaque-routes.ts`) and keeps failing closed otherwise. The interim Two-Factor-Plugin sessions for accounts with 2FA enabled are covered by the plugin's own factor before the session becomes usable.

The initial risk rules do not revoke existing IdP sessions. Downstream application sessions may not be revocable by the IdP; any future revocation feature must not be described as terminating already-issued downstream sessions.

## Data, audit, and operations

- Keep Fingerprint server keys in Worker secrets, separated by environment and least privilege. Do not commit keys or include them in diagnostics.
- Record a correlation ID, user ID when known, event type, risk band/reason codes, provider status, action, and timestamps in the security audit trail. Do not store passwords, cookies, access/refresh tokens, sealed payloads, raw IP by default, or the full provider response.
- Provider event IDs remain in the replay-claim table for 24 hours. Risk-decision history stores no provider event ID. A daily Worker Cron removes observations older than 30 days, risk decisions and inactive device records older than 90 days, expired replay claims, and old rate-limit counters, even while risk evaluation is disabled. The cleanup processes existing tables even if the application schema is only partially initialized. The 90-day retention of reasons/user IDs needs privacy-owner approval.
- The one-year D1 audit-event retention is a separate product requirement and is not enforced by this Fingerprint cleanup job.
- Store trust/revocation state and replay claims in D1. Verify uniqueness under concurrent requests and measure read/write volume, latency, quotas, and provider cost before enforcement.
- Alert operators on sustained provider failures, unexpected missing-signal rates, sudden risk-action spikes, replay attempts, and audit-write failures. Review false-positive and false-negative samples under approved access controls.
- Define retention, deletion, consent/notice, data-processing, and jurisdiction requirements with the company privacy owner. Fingerprint's own compliance claims do not decide the company's controller obligations or legal basis.

## Implemented API contract and limitations

For interactive sign-in and passkey verification, the browser-to-Worker request may include:

```json
{
  "fingerprint": {
    "event_id": "<provider-event-id>"
  }
}
```

A password sign-in refused because of its device is offered a second way when the account has an authenticator app: the password and a code from the app, checked together (see "Password with the authenticator app" in [the API document](../api/backend-api-v1.md)).

Login endpoints accept `fingerprint: { event_id }`, and in the fallback `fingerprint: { browser_id }` (see "When the month's allowance is used up"); `sealed_result` is explicitly rejected. This includes the OPAQUE two-phase login: the page sends the event with `/api/opaque/auth/finish`, once the password has proved right in the browser, and the finish verifies, claims and evaluates it through the shared gate before issuing a session. An event sent with `/api/opaque/auth/start` (pages from before) is still kept on the transcript and used when the finish carries none. Interactive OAuth authorization accepts a `fingerprint_event_id` query parameter only when an authenticated session is already present. A request without a session proceeds to the normal login flow; after login, the authorization request must be continued with a current event in enforce mode. Responses do not reveal provider details or risk rules. A missing event never grants trust or bypasses primary authentication.

Event claims are retained for 24 hours for replay prevention, device/network observations for 30 days, and risk-decision records for 90 days. These are initial technical defaults and still require privacy-owner approval and a deletion policy.

## Browser agent placement (sign-in page)

The Fingerprint JavaScript agent is third-party code, and it runs in the same origin as the sign-in form. Whatever it executes can read the page, so it is kept away from the password as far as the server contract allows:

- **Pinned host.** The agent starts only when `FINGERPRINT_ENDPOINT` (the custom subdomain, `https://risksecurity.workpass.solixllc.com`) is configured, and with `withoutDefault(...)`, so it never falls back to Fingerprint's public CDN (`fpnpmcdn.net`) or API (`*.fpjs.io`). `web/public/_headers` allows exactly that one host in `script-src` and `connect-src`; no sibling subdomain and no Fingerprint-owned host. A different subdomain needs the same edit in `_headers` (checked by `tests/security/csp-headers.test.ts` and `bun run verify:web`). Without an endpoint the browser sends no event id and the Worker decides as for a missing event.
- **Late start.** The agent is not loaded when the sign-in screen opens. It loads on the first sensitive request: after the password form has been submitted and emptied (React clears the controlled field before the agent's script can run), or when a passkey ceremony starts. This is the latest feasible point, because `/api/opaque/auth/start` and passkey verification must already carry `fingerprint.event_id`. The cost is the agent's warm-up (about a second) on that first request, shown as "기기를 확인하는 중이에요…".

Residual risk, tracked as a follow-up:

1. Once loaded, the agent stays in the page. After a failed attempt the person types the password again while it is present, and a compromised or malicious agent build served from the custom subdomain could read the form. The session cookie is `HttpOnly`, but same-origin API calls made with it are still within the script's reach. The CSP pin narrows who can serve that script; it does not limit what the script can do.
2. The full fix is isolation: run the agent in a sandboxed cross-origin iframe (a small static page on its own subdomain, framed with `sandbox="allow-scripts allow-same-origin"`, which is safe only because that origin differs from the sign-in origin) and hand only the event id back to the sign-in page with `postMessage`, checking the message origin. The event origin check (`AUTH_BASE_URL` plus `FINGERPRINT_ALLOWED_ORIGINS`) then has to admit the iframe origin, and the sign-in page CSP would allow `frame-src` for that origin instead of `script-src`.
3. Subresource integrity is not available for this loader: the script URL is versioned by Fingerprint and its content changes without notice.

## Free plan

The Free plan returns identification, IP geolocation, VPN, proxy, tampering, developer tools, velocity, suspect score, high-activity device and the IP blocklist, and leaves out bot detection, AI agents, incognito, virtual machine, rare device, privacy-focused browser and raw device attributes (fingerprint.com/pricing). In API v4 a signal that is not available is omitted from the event (Smart Signals reference). `parseEvent` (src/security/fingerprint.ts) reads an event like that:

- A left-out signal (`bot`, `incognito`, `virtual_machine`, `rare_device`, `privacy_settings`, `simulator`) that is absent, `null` or in a shape we do not know reads as **not provided** and never refuses the event.
- An included signal that is absent or `null` is also not provided. One with the wrong type (for example `tampering: "false"`) still refuses the event as `invalid_event`, as before: reading a broken answer as "no" would let a device through.
- Not provided is `undefined` in the event, `null` in the signal snapshot and in our record, and "무료 요금제에서 제공하지 않아요" or "받지 못했어요" on the administrator's screen; it is never stored or shown as "no".
- The confidence score is optional in the v4 schema. Without it the event parses, but the device is not taken as one the account trusts (`untrusted_device`, no trusted-device id, nothing renewed): a missing score neither blocks nor lets a device pass as known.

Rules that never fire on the Free plan, because their signal is not delivered: `bot_detected`, `incognito_detected` (informational anyway), `virtual_machine_detected`, `rare_device_detected`, `privacy_settings_detected` and `simulator_detected` (iOS only, so never on the web either). `suspect_score_threshold` fires only when `FINGERPRINT_SUSPECT_SCORE_THRESHOLD` is set, which production does not do. `datacenter_ip_detected` depends on `ip_info.*.datacenter_result`; whether the Free plan fills it is not documented.

## Identifications per sign-in

Each `get()` of the agent that returns an event id is one billed identification; `start()` and the Server API are free (docs.fingerprint.com/docs/billing). Event ids stay single use (`fingerprint_event_claims`), replay protection is unchanged, and the page never caches an event or sends one twice.

| Step | Before | Now |
| - | - | - |
| Opening the sign-in page | 0 | 0 |
| Password, each wrong one | 1 | 0: identified only after the OPAQUE client proved the password locally, sent with `auth/finish` |
| Password, right | 1 | 1 |
| Passkey dialog given up | 1 | 0: the agent only loads while the dialog is open; `get()` follows the assertion |
| Passkey, verified | 1 | 1 |
| Email or text code | 1 per try | 1 per try (a wrong code still costs one; the code and the event are one request) |
| Location step before the password | 1 | 1 (there is no session yet to keep a result for) |
| "Trust this browser" after the second factor | 1 | 0 within 10 minutes: the server uses this session's own sign-in check |
| Opening an app within 10 minutes of the sign-in | 1 | 0: the same kept check (state `device_required` with `fingerprint: false`) |
| Opening an app later | 1 | 1 |
| Location page after sign-in, within 10 minutes | 1 | 0: `/api/location/challenge` answers `deviceCheck: "kept"` |
| Authorize page after an owed second factor (`/verify-device?next=`) | 1 | 0: nothing on the server ever read that event |

A typical sign-in into an app (password, new device with second factor, trust chosen, the app opened right after) cost 3, and 4 with a location rule; it now costs 1 (2 with the location rule). Every wrong password or given-up passkey dialog used to add one.

The kept result is the verified result of this very session's sign-in, in our record (`device_check_signals`): the same session token, account, client address and User-Agent (as a keyed digest), at most 10 minutes old (one more minute for an app opening the page was already told needs nothing). It is never another session's, account's or browser's, never an open-source id, and no event id is accepted twice. The residual: a stolen session cookie used from the same address with the same User-Agent within those 10 minutes is judged by the victim's sign-in check instead of its own. The session-network binding and the step-up state still apply to it.

## Our own record and usage

Fingerprint keeps a Free plan's events for 7 days. For every verified identification tied to a proven credential (password, passkey, code, app opening) the Worker keeps the normalised signals in `device_check_signals`: confidence, VPN with its confidence, methods, origin time zone and country, proxy with type and provider, tampering with confidence and anomaly score, developer tools, suspect score, velocity counts, high activity, blocklist flags, datacenter and network, IP geolocation, browser and OS, first and last seen, the action, verdict and reasons; not provided is `NULL`. No provider JSON, the visitor only as the existing keyed digest, no IP address (the sign-in history has it). The row is linked to the sign-in-history row (`login_id`) when the session is issued, kept 180 days like the sign-in history (daily cleanup), and removed with the account (trigger on `"user"`). There is no self-service data export to include it in.

`device_check_months` counts the verified identifications per usage month, once per event id (`device_check_seen_events`, two days), plus what browsers reported as refused for quota or rate reasons. A self-serve plan's month starts on its billing date, not on the first (Fingerprint billing docs; only Enterprise uses calendar months), so the start day is the setting `fingerprint.billing_day` (UTC, default 1) and the allowance `fingerprint.monthly_limit` (default 1,000). Administrators are told once at 80% and once at 100% (in-app notification, kind `device_check_quota`). The count is ours: identifications a browser made but never sent here are missing from it, so the dashboard's figure is the exact one, and the screens say so.

## When the month's allowance is used up

The owner's decision. Before, a sign-in without a usable result (`missing_event`, `invalid_event`, `provider_unavailable`, `replayed_event`, `lookup_rate_limited`) with `FINGERPRINT_BLOCK_SIGN_IN=true` went like this, and it still does in a month with allowance left:

- **Password, with an authenticator app:** refused with `authenticator_required`; the password together with a code from the app signs in (recorded as `device_unchecked`).
- **Password, with another second factor only (codes by mail or text, a hardware token, push, a passkey as second factor):** refused. No way in by password.
- **Password, without any second factor:** refused.
- **Passkey:** refused (403), whatever factors the account has.
- **Email or text code sign-in:** refused.
- **App opening:** refused (`device_risk_denied`), unless the session proved a code from the authenticator app in the last 24 hours.

Once the month's allowance is used up every identification fails, so that would lock out everyone without an authenticator app, and anyone who spends the allowance with our public key (it is in the page) could cause it.

Now the server switches to the fallback when its own count reaches `fingerprint.monthly_limit`, or when a full administrator switches it on for the rest of the month (`PUT /api/admin/usage/device-checks/fallback`, audited as `admin.setting.device_check_fallback`). Both end with the new usage month. The login configuration then carries `fingerprint.fallback: true`, the page stops calling Fingerprint and sends the id of the open-source FingerprintJS library (5.3.0, MIT, bundled, no CDN, statistics off) as `fingerprint.browser_id`. The browser cannot switch it on: an id sent while the server says no is ignored. A browser's report that Fingerprint refused (`POST /api/config/login/device-check-refused`) is only counted and told to the administrators once.

The open-source id is computed in the browser and can be forged. It is stored and shown as "브라우저가 알려준 값", under its own digest namespace (`open-source:`), never mixed with Fingerprint's visitor digests. It never marks or renews a trusted device, never satisfies a rule that demands a verified device or location proof, and never removes a reason found elsewhere. It answers one question: has this account completed a sign-in from this browser before (complete means the session owed no second factor, or the factor was answered)?

| Case | Month with allowance left (unchanged) | Allowance used up (new) |
| - | - | - |
| Verified event | Fingerprint verdict | Fingerprint verdict: an event the page still sends is verified as before |
| No event, no id | no-result rule above | no-result rule above (`open_id_missing`) |
| Malformed id | no-result rule (no event) | no-result rule (`open_id_invalid`) |
| Id sent, server not in fallback | no-result rule (`missing_event`); the id is ignored | — |
| Id new for this account (also: account A's id used for account B) | — | like a device not seen before (`untrusted_device`): a second factor where the account has one, otherwise signed in |
| Id known to this account | — | an ordinary device: no device reason; the account's own MFA rule still applies, the adaptive exemption still needs a trusted device |
| Tor (Cloudflare `T1`), blocked countries, IP reputation | pre-authentication gate | the same, plus `tor_network_detected` (deny) |
| Travel between sign-ins, network change in 15 minutes | from the event's geolocation | from Cloudflare's position and address of the request (`impossible_travel` denies, others ask for a second factor) |
| Device change in 15 minutes, VPN, proxy, tampering, blocklist, datacenter | from the event | not known until the next month |
| Company network exemption | event address and request | request (Cloudflare) |
| Unidentified-client block, location rules, account lockout, login policies | in force | in force |
| Passkey | Fingerprint verdict, or refused without a result | the id's verdict, or refused without an id |
| Email or text code | Fingerprint verdict | the id's verdict |
| "Trust this browser" | kept sign-in check or a new event | not offered; the server has no verified device to trust (409 `device_check_needed`) |
| App opening | kept check, or a new event | kept check, otherwise the id's verdict; without an id the no-result rule |
| Location proof | event signals or the sign-in's recent verdict | no event: the recent sign-in verdict and Cloudflare's data only |
| New usage month | — | fallback off by itself; the administrator's switch too |

Rules that demand a real verified result keep refusing or asking for a second factor as before: trusting a browser (and the adaptive MFA exemption that rests on a trusted device), `prompt=none` and SAML `IsPassive` app requests when device checks block (they never had an event either), and the location proof's own disqualifying Fingerprint signals.

## Rollout and open prerequisites

1. Provide Fingerprint credentials and select region; complete privacy/notice review and set a budget.
2. Add browser event correlation; no frontend was included in this backend change.
3. Add an independent recovery route before enforcing step-up outcomes; do not enable `enforce` without a tested recovery route. A step-up challenge flow now exists (see below); a standalone recovery flow for accounts locked out on a new device does not.
4. Run observe mode and calibrate thresholds against false positives, provider outages, and expected D1/provider cost.
5. Verify D1 concurrency and real login/new-session-revocation flows before production enforcement.

## Sources

- [Fingerprint Quick Start](https://docs.fingerprint.com/docs/quick-start-guide.md)
- [Account Takeover tutorial](https://docs.fingerprint.com/docs/account-takeover-use-case-tutorial.md)
- [Identification accuracy and confidence](https://docs.fingerprint.com/docs/identification-accuracy-and-confidence.md)
- [Server-side intelligence](https://docs.fingerprint.com/docs/get-server-side-intelligence.md)
- [Sealed Client Results](https://docs.fingerprint.com/docs/sealed-client-results.md)
- [Protecting from client-side tampering and replay](https://docs.fingerprint.com/docs/protecting-from-client-side-tampering.md)
- [Get event Server API](https://docs.fingerprint.com/reference/server-api-get-event.md)
- [Privacy and compliance](https://docs.fingerprint.com/docs/privacy-and-compliance.md)

## Accounts without a second factor

A risky password, passkey or federated sign-in of an account with no enrolled factor is answered with a one-time code to its verified phone or its email address (`src/security/risk-code.ts`), after the person names the destination. The code lifts this session's risk challenge only: it enrolls nothing and is no MFA proof, so an app or the administrator console that requires a second factor still does. A session that was itself opened by an emailed or texted code gets no second code, and with no channel to send by, or with `mfa.allow_otp` off, the sign-in is refused. A new device alone still asks nothing of such an account. None of this happens while `FINGERPRINT_BLOCK_SIGN_IN` is off.
