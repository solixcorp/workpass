# Security notifications

Security notices are in-app messages for the affected account, including when the actor and target are the same person. A plain sign-in is not itself a security notice; a previously unseen device and country combination is the exception. Notices are best effort and never make the operation fail. They contain no credentials, tokens, IP addresses or administrator-supplied reasons.

| Kind | Title | Link | Triggers |
| --- | --- | --- | --- |
| `security_password` | 비밀번호가 변경되었습니다 | `/security` | Activation, OPAQUE registration, password change or administrator reset, account recovery |
| `security_mfa` | 2차 인증 수단이 등록되었습니다 | `/security` | Confirmed TOTP, one-time codes turned on, HOTP enrollment or administrator attachment, passkey registration, approval device enrolled, new backup codes |
| `security_mfa` | 2차 인증 수단이 삭제되었습니다 | `/security` | TOTP and one-time codes turned off, passkey removal, HOTP removal, approval device removed, administrator MFA reset, a verified phone number removed or replaced |
| `security_account` | 계정이 비활성화되었습니다 | `/security` | Administrator disables an account |
| `security_account` | 계정이 활성화되었습니다 | `/security` | Administrator enables an account |
| `security_account` | 계정 역할이 변경되었습니다 | `/security` | Administrator changes a role |
| `security_account` | 모든 세션이 해제되었습니다 | `/security` | Administrator revokes all sessions |
| `security_account` | 신뢰 기기가 해제되었습니다 | `/security` | Administrator revokes trusted devices |
| `security_account` | 신뢰 기기가 등록되었습니다 | `/security` | The person trusts this or another signed-in device, which can then stand in for the second factor |
| `security_account` | 계정이 잠겼습니다 | `/security` | Self-service or administrator lockdown |
| `security_account` | 계정 잠금이 해제되었습니다 | `/security` | Administrator lifts lockdown |
| `security_location` | 허용되지 않은 위치에서 로그인이 시도되었습니다 | `/activity` | Enforced place-policy denial after a password or passkey proof |
| `sign_in_request` | `<app>` 로그인 승인 요청 | `/ciba?request=<digest>` | An app asks for an approval ([CIBA](ciba.md)), given on an approval device; not mailed |
| `approval_device_computer` | 컴퓨터로는 더 이상 로그인을 승인할 수 없어요 | `/security?view=push` | Once, from the daily job, to someone whose approval devices are all computers (only phones and tablets approve) |
| `security_new_device` | 새 기기에서 로그인했습니다 | `/activity` | A device label and country combination not seen in the previous 90 days, except the first recorded login |

`security_password`, `security_mfa`, `security_new_device`, a verified phone number (`phone_verified`) and an added trusted device are also mailed to the account's address. The subject names what was added or removed, for example `2차 인증 수단이 추가됐어요: 패스키`. A phone number that was never verified receives no codes, so adding or removing one is not told. The mail lists, in this order:

| Fact | Value |
| --- | --- |
| 인증 수단 | Which factor, for a factor change: `인증 앱`, `일회용 코드`, `백업 코드`, `패스키`, `보안 토큰`, `승인 기기 · <its label>`, `휴대전화 번호 010-****-5678 (문자 코드)`. An administrator's reset leaves passkeys alone and says so: `패스키를 뺀 전부`. |
| 추가한 기기 | The label of an added trusted device, which need not be the one in use |
| 시각 | Korean time |
| IP | With its network: `203.0.113.24 (AS4766, Korea Telecom)`, or as much of that as is known |
| 위치 | City and country |
| 기기 | `등록된 기기 · <label>` for the person's own trusted device, `등록되지 않은 기기 · macOS Chrome` for any other browser, and only `macOS Chrome` when the browser cannot be told |

For an administrator's change the mail says so and leaves out the address, the place and the device.

The browser comes from the visitor digest of the request's own session: its network binding, else the sign-in that opened it (`src/users/where.ts`). The session token is an unchecked cookie at that point, so it is only ever looked up together with the affected user. A trusted device still counts for a minute after it was revoked, because a password change revokes it in the same request, just before the mail is written. A session that Better Auth replaced (turning codes on or off, enrolling an app) has neither record, so later changes in it show the rough description only.

Mails of notification rules name the network of the address in the same way.

A single atomic insert suppresses another notice with the same user, kind and title within 60 seconds, regardless of whether it has been read. Different titles are independent. The same insert holds back a repeated mail, for example when one password change raises two events. A mail that names a factor or a trusted device is not held back: each such notice is one change, and a second factor added within the minute must not pass unseen. The new-device comparison uses the existing user-agent description and country, including unknown values; it checks prior history before recording the current login. Nothing is raised when the owner was just alerted to the same sign-in as a risky one. History and notification failures are ignored. Place-policy observation and authorization checks do not produce location notices. The passkey denial path deletes the newly issued session before returning the existing 403 response.

Most mutation notices are emitted when their successful audit event is finalized; activation, post-proof location denials, approval devices and the Better Auth factor endpoints have explicit hooks. Authentication failures and intermediate MFA verification attempts do not trigger mutation notices.

## Risky sign-ins

`src/security/risky-login-alert.ts` tells the owner how a sign-in ended that a bot, tampering, Tor, a blocklisted or server address, or impossible travel was seen on. Only a proven credential raises one.

| Outcome | Kind | When | Sent by |
| --- | --- | --- | --- |
| Blocked | `risky_login_blocked` | The device check, the place policy or a missing second factor refused it | App, mail, text message |
| Waiting | `risky_login_blocked` | The first proof was right and a second factor is owed | App, mail |
| Signed in | `risky_login_succeeded` | The session exists and nothing is owed any more | App, mail, text message |

Blocked and waiting are told at most once an hour and five times a day. Every success is told; from the eleventh in a day on, once an hour. A sign-in the authenticator app let through although the device could not be checked at all counts as a success to tell, once per address in 90 days. Pressing a sign-out link starts all of these counts anew. Text messages go to a verified phone only.

Mail and text messages are sent after the response, so a slow provider does not hold up a sign-in.

Each alert carries a link that signs the account out everywhere without signing in (`src/security/sign-out-link.ts`). Both links of one alert share one row of `sign_out_links`, valid for seven days and used once: whichever is pressed second answers that it was done already.

- The mail has `/sign-out#<token>`: 128 random bits in the fragment, stored as a SHA-256 digest. The page signs out as soon as it opens. A mail scanner that runs the page's scripts can therefore press it, which costs the owner a sign-in and gives nobody access.
- The text message has `/t/<code>`, made only when the text is sent: 8 characters from `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (no 0/O, 1/I/l, capitals only; small letters are read as capitals), drawn with `crypto.getRandomValues` and redrawing any byte that would bias the choice. The last character's place in the alphabet, even or odd, is the kind of page: `sign_out` or `password`. The page reads it from the code, so it never asks the server and tells nothing of whether the code exists. Only an HMAC of the code under `AUTH_SECRET` is stored (`short_digest`, unique; a taken code is drawn again), so a copy of the table cannot be tried against all codes. Rotating `AUTH_SECRET` voids open codes. When the short link cannot be stored the mail keeps its own and the text goes out without one.

### The text message's page

Opening `/t/<code>` changes nothing: it is a static page, and message apps and scanners fetch links by themselves. The code leaves the address bar and the history (`history.replaceState` to `/t`) as the app's modules are first evaluated, before the router, the page or any other script reads the address. The page then asks for one press (`web/src/features/auth/short-sign-out-page.tsx`):

| Kind | Before the press | Buttons |
| --- | --- | --- |
| `sign_out`: the sign-in got in, or began with something other than the password | 모든 기기에서 로그아웃할까요? | 모두 로그아웃 |
| `password`: kept out after the right password | 비밀번호를 바꿀까요? | 비밀번호 바꾸기 (`/security?view=password`, as in the mail), 모든 기기에서 로그아웃 |

After the press it shows the same results as the mail's page, each leading to the password change. The page names no account. `/t` and `/t/*` are served with `Cache-Control: no-store` and `X-Robots-Tag: noindex, nofollow` (`web/public/_headers`), like every page with `Referrer-Policy: no-referrer`. The code travels to the server only in the POST body; the request path, the audit event and the rate-limit keys never hold it. A request for `/t/*` is answered by the static assets without running the Worker, so no Worker log has it. Cloudflare's own edge logs, and a Web Analytics beacon if the zone injects one, are outside the code's reach.

### Guessing a short code

A code is one of 32^8 = 2^40 (1.1 × 10^12); with its kind known, one of 2^39 (5.5 × 10^11). Codes tried from one address are limited to 20 in 10 minutes, apart from the mail's 20. Every well-formed code also counts against one budget for all addresses together, 100 in 10 minutes, until it proves right; a right code gives its place back. A malformed code counts for nothing. So whatever the number of addresses, at most 100 wrong codes are checked in 10 minutes: 100,800 in the seven days a code lives. The chance that guessing hits one particular code in its lifetime is at most 100,800 / 2^39 ≈ 1.8 × 10^-7; with A codes open at the same time, the chance of hitting any of them is at most A × 1.8 × 10^-7 (1,000 open codes: 1 in 5,500). A hit signs that account out and marks its alert done; it gives no access and shows nothing about the account.

When the shared budget is spent, every code waits until the window ends (at most 10 minutes) with 429 `rate_limited`, a right one too: it cannot be told apart from a guess without being checked. The page then points to the mail's link, which no wrong code ever holds up, and the code keeps working afterwards. Wrong codes lock no code and no account.

### Text messages

Every text WorkPass writes fits one SMS: 90 bytes as carriers count them in EUC-KR, Hangul 2 bytes, ASCII and a line break 1 (`src/sms/texts.ts`, `smsBytes`). `[Web발신]` is put in front by the carrier and is never written by WorkPass; both providers' limits apply to the body WorkPass sends. The name in brackets is the organization name an administrator set, otherwise `WorkPass`. A name that would make a text longer is cut, a whole character at a time; a code or link is never cut. `tests/sms/texts.test.ts` checks every text for many names.

| Text | Example (production origin) | Bytes |
| --- | --- | --- |
| Risky sign-in that got in | `[WorkPass] 위험 로그인 있었어요` / `본인 아니면 로그아웃` / `https://auth.solixllc.com/t/XXXXXXXX` | 89 |
| Risky sign-in kept out after the right password | `[WorkPass] 위험 로그인 막았어요` / `본인 아니면 비번 변경` / `https://auth.solixllc.com/t/XXXXXXXX` | 90 |
| Kept out, begun with a passkey or a code | `[WorkPass] 위험 로그인 막았어요` / `본인 아니면 로그아웃` / link | 89 |
| No link could be stored | second line `본인 아니면 비번 변경` (password) or `본인 아니면 보안 확인`, then `https://auth.solixllc.com/security` | 88 |
| Code (second factor, sign-in, phone check) | `[WorkPass] 인증 코드 482913` / `다른 사람에게 알려주지 마세요.` | 58 |
| Administrator's test | `[WorkPass] 테스트 문자예요` / `이 문자가 보이면 설정이 끝났어요.` | 60 |

The code follows the word 코드 alone on its line, which phones read to offer it in a field marked `autocomplete="one-time-code"`. Codes sent through KoreaAI Tel Verify use the provider's template with the organization name as `서비스명`.
