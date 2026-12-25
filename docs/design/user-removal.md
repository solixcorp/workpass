# Removing a user

An administrator removes a user from the user's "..." menu (`유저 삭제`). The server side is
`src/users/removal.ts` and `src/users/removal-routes.ts`.

Better Auth's own `POST /api/auth/admin/remove-user` stays unavailable (503): it deletes the user in a
statement of its own, so nothing around it can be atomic.

## Proof

`POST /api/admin/users/:id/removal` checks that the user may be removed and records the asking
(`user_removal_intents`). `DELETE /api/admin/users/:id` accepts only a second factor proven after that
asking, by the same session, for that user, within ten minutes, and only once. An administrator with no
second factor proves with a one-time code (`/api/mfa/gate/code/*`). Only the `admin` role may do either,
and not while impersonating.

## Refused

* oneself;
* the last active platform administrator (also enforced by a trigger);
* the only administrator of an account (organisation);
* a user whose account is still on in a connected SCIM target. The removal first tries to deactivate it;
  if that does not succeed the user stays, because nothing could switch it off afterwards. A target that
  has been switched off is not counted.

## What goes, what stays

The user row and every row in `OWNED` go in one D1 batch: all or nothing. Applications the user registered
(`oauthClient`) pass to the administrator removing them. Connected apps are told to sign the user out
(back-channel logout) and the profile picture is deleted after the batch.

Kept: the audit trail (the removal event records the removed name and email), certificates already issued,
review decisions already made, and rules that name the user (policy bindings, request requesters and
reviewers). Dropping a rule's only subject could open what it closed; the id is never reused.

A table that gains a column naming a user must be added to `OWNED` or to the kept list in
`tests/users/user-removal.test.ts`, which fails otherwise.

A user who came from a directory connector or an inbound identity provider may be created again at the next
sync or sign-in; remove them at the source as well.

After the application migration, SQLite triggers refuse to remove, ban or demote the last active platform
administrator.
