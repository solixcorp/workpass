# A person's own activity and devices

The security page (`/security`) lists; each row opens a page: `/security?view=<name>` and `/activity?id=<id>`
(`web/src/features/security/views.ts`). The pages share the address of the security page because it is the one
address a person who still has to set up a second factor may open.

| Endpoint | Returns |
|---|---|
| `GET /api/me/activity` | the lists: sign-ins grouped by device and place, security events of 30 days |
| `GET /api/me/activity/:id` | `{ method, network: { asn, organization } \| null, risk: { level, score, reasons } \| null }` of one of them; `method` is what a sign-in started with (`password`, `passkey`, `email`, `sms`) |
| `POST /api/me/activity/:id/confirm` | keeps "that was me"; same origin, and refused while the session owes a second factor |
| `GET /api/me/security-state` | `{ confirmedActivity, passwordChangedAt }` |
| `GET /api/security/sessions/overview` | `sessions` (signed in, at most 1000; `more` and `others` say what is past that) and `signedOut` (the last 30 days), each with network, risk reasons, first sign-in, the browser it came from (`device`, see [Browsers and devices](../api/backend-api-v1.md#browsers-and-devices)), and for a session the apps opened with it |

- **Network.** `login_history` keeps `asn` and `as_organization` from Cloudflare's `request.cf`; audited requests keep
  the same in `event_context.geo`. A record from before that finds the network of its address in the person's own
  audited requests of the last 90 days, or has none.
- **Device risk** is the Fingerprint judgement recorded for the browser (`auth_device_observations`, kept 30 days).
  Without Fingerprint there is none, and the page says so. An event does not name its browser: the last sign-in from the
  same address with the same kind of browser stands for it.
- What an administrator did to the account shows no address, network or device, and cannot be confirmed.
- The columns and `confirmed_activity` are added by the migration (`ensureLoginDetails`). Until it has run, sign-ins are
  recorded without their network and these pages cannot load: migrate right after deploying.
