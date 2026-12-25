/**
 * A new key pair for approval notifications (Web Push, RFC 8292): `bun run webpush:keygen`.
 *
 * Prints the two lines for .env.prod (or .dev.vars) to stdout and writes nothing anywhere. Paste them, then
 * `bun run env:push`. Keep the pair: every browser that turned notifications on is tied to the public key, so a new
 * pair turns them all off until each turns them on again (env:push keeps a live pair for that reason).
 */

import { generateVapidKeys, vapidKeys } from "../src/mfa/web-push";

const pair = await generateVapidKeys();
// The same check the Worker makes before it uses them.
if (!await vapidKeys({ WEB_PUSH_VAPID_PUBLIC_KEY: pair.publicKey, WEB_PUSH_VAPID_PRIVATE_KEY: pair.privateKey })) {
  console.error("the generated pair did not pass the Worker's check");
  process.exit(1);
}
console.log(`WEB_PUSH_VAPID_PUBLIC_KEY=${pair.publicKey}`);
console.log(`WEB_PUSH_VAPID_PRIVATE_KEY=${pair.privateKey}`);
