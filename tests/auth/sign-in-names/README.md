# Sign-in name records: correctness review tests

Real OPAQUE clients against the worker (`tests/security/opaque-client.ts`).
They run with the rest: `bun test tests/`.

- `common.ts`: shared harness and helpers.
- `rule1-old-password.test.ts`: change, reset, lockdown, ban; names/confirm racing them; a sign-in or a password proof held across a change.
- `rule2-3-who-adds.test.ts`: ticket binding, passkey sessions, pending names, a record made with another password, names that move between accounts.
- `rule4-limits.test.ts`: second factor, MFA lock, try budgets (per typed name, by the owner's decision), rate limits on the new paths.
- `rule5-start-answer.test.ts`: auth/start shape and OPRF evaluation for known and unknown names, and the documented administrator-change window.
- `rule1-finish-window.test.ts` (second review): a change, an older client's change, a lockdown or an administrator's address change committing between the record check in auth/finish and the session insert; the same window on the session password proof; the offer's check of the proved record.
- `rule2-other-password.test.ts` (second review): records for a password the session never proved are not stored; the last test pins what is left (a client with its own OPAQUE code, documented in `docs/api/backend-api-v1.md`).
- `rule3-offer.test.ts` (second review): names/offer expiry, passkey session, origin; a login name with only the main record.
- `rule6-rollback.test.ts`: the previous release (commit `14f74b3`, extracted with `git archive` into the system temp directory next to this checkout's `node_modules`) on the new schema and back. It needs that commit in the checkout.

Adapted from the review where the fix changed an interface: name records are
made from the proof's blind and counted only after an exchange against them
(`prepareNames` / `finishNames`); a session that owes a second factor adds no
names, so accounts with an authenticator app get their login name's record
from a sign-in with password and code; the password row follows a self-service
address change; stale name rows are dead rather than deleted by a trigger.
