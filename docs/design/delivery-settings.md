# E-mail and SMS provider settings

Administrators edit sender settings and general SMS in the console ("메시지 발송"). Saved values are
cached for 30 seconds per isolate. Removing a setting restores the deployment defaults.

When the deployment selects Cloudflare Email Sending, the console offers only Cloudflare and allows
edits to `from`, `fromName` and `replyTo`. A different selection returns `409`. Old settings for
other providers stay dormant until replaced or removed. Legacy Cloudflare account IDs and API tokens
are ignored. Saving the sender again replaces that row without credentials. Availability checks the
`EMAIL` binding and sender address. Domain onboarding and recipient acceptance require a live test.

## Storage

`delivery_settings` holds one row per kind (`email`, `sms`): the provider, the non-secret values as JSON,
and the secrets as one sealed string (`sealString`, AAD `delivery:<kind>`). Secrets need
`AEAD_SEALING_KEY`; without it the console refuses to save them (`409`) instead of storing them in the
clear. A row that cannot be opened (the key was changed) is ignored and the deployment's variables apply.

Secrets are write-only: the API returns only whether each one is set. Omitting a secret on save keeps the
stored one; switching provider drops the previous provider's secrets.

## Providers

E-mail: Resend, SMTP, Cloudflare Email Sending, Maileroo, Amazon SES (the providers in `src/mail`). A saved
e-mail configuration also replaces the development mailbox webhooks
(`INVITATION_EMAIL_WEBHOOK_URL`, `MFA_OTP_EMAIL_WEBHOOK_URL`) and the per-purpose sender addresses.

SMS (`src/sms/provider.ts`): KoreaAI Tel ([messages](https://platform.koreaaitel.com/docs/api/messages/sendMessage);
API key, account ID and an approved sender number), Solapi (domestic +82 numbers only; HMAC-SHA256 request signing), Twilio, and a
generic webhook (`{ to, code, text, sentAt }`, optional bearer token). `SMS_PROVIDER`, `SMS_FROM` and the
`SMS_*` credentials are the deployment-variable equivalents; a deployment with only
`MFA_SMS_WEBHOOK_URL` keeps working as a webhook. Other gateways (for example NHN Cloud or Naver Cloud SENS)
are added as one function in `sendSms` and one entry in `src/delivery/catalog.ts`.

## Verification messages

The deployment selects `SMS_OTP_PROVIDER=koreaaitel` for phone ownership, MFA enrollment checks,
sign-in and step-up. The console shows this selection read-only. Changing the general SMS provider to
another service or sending a test message leaves Verify untouched. Choosing KoreaAI Tel in the console also
gives Verify that API key, in place of `KAT_API_KEY`; `SMS_OTP_PROVIDER=delivery` keeps codes on the general provider. See [deployment settings](../operations/bootstrap.md#sms-verification).

WorkPass requests a six-digit SMS from [KoreaAI Tel Verify v2](https://platform.koreaaitel.com/docs/api/verifications/createVerification).
It sends the saved mobile number and the organization name as `서비스명`. The provider generates the
code. WorkPass stores the verification ID and expiry server-side and submits the user's entry to
[check](https://platform.koreaaitel.com/docs/api/verifications/checkVerification). An HTTP 200 response
can indicate a wrong code. Success requires the same ID, `valid: true` and `status: "verified"`.

Phone verification applies only to the signed-in user's saved number. MFA uses the verified phone
when present and the account email otherwise. A missing key or provider failure stops SMS verification.
MFA challenges bind the account, destination and purpose to the session or pending sign-in. A successful
resend replaces the active challenge for that flow. A rejected send leaves the previous one in place.
Codes last up to three minutes for sign-in and step-up, ten minutes for phone verification and enrollment.
Better Auth consumes its challenge before checking it, so a provider outage during that check can require
a new code. The existing verification tables hold these references without a schema change.

## API (administrator)

- `GET /api/admin/delivery` also returns `smsOtp` with `provider` (`koreaaitel`, `delivery`, or `null`
  for an invalid selection) and `available`. This records configuration only. It never returns Verify
  credentials or contacts the provider.
- `GET /api/admin/delivery`: for each kind the source (`console`, `deployment`, `none`), provider, values,
  `secretsSet`, whether it can send; the provider catalog with field definitions; `canStoreSecrets`.
- `PUT /api/admin/delivery/:kind` `{ provider, values, secrets }`; `DELETE /api/admin/delivery/:kind`.
- `POST /api/admin/delivery/:kind/test` `{ to }` sends one message with what is saved (simulated for local Cloudflare mail) and returns
  `{ ok }` or `{ ok: false, error }`. The error is a fixed sentence with at most the provider's status
  (HTTP or SMTP reply) code; the provider's own text only goes to the Worker log, with stored secrets
  masked.

## Outbound destinations

`src/delivery/outbound.ts` decides where delivery may connect. The SMTP host, the SES endpoint, the SMS
webhook and notification-rule webhooks must be public: HTTP endpoints are `https` only, and literal
loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7), link-local (169.254/16, fe80::/10), CGNAT
(100.64/10), unspecified, multicast/reserved and IPv4-mapped addresses are refused, as are `localhost`,
single-label names and the `.localhost`, `.local`, `.internal`, `.lan`, `.home.arpa`, `.intranet`, `.corp`
suffixes. SMTP ports are limited to 25, 465, 587 and 2525. The console checks on save, and the senders
check again on every send because deployment variables never pass the console; webhook fetches use
`redirect: "manual"`, so a redirect is a failed attempt. There is no loopback exception: a local SES or
SMTP mock is reached through a public test name, not `localhost`. The development mailbox webhooks
(`INVITATION_EMAIL_WEBHOOK_URL`, `MFA_OTP_EMAIL_WEBHOOK_URL`) are deployment-only and are not checked.
