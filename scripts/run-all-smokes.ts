/**
 * Operator tooling: run every verification smoke in order against a running
 * worker. Each smoke is self-contained (its own cookies, credentials, and
 * optional bootstrap stages) and exits non-zero on the first failure, so this
 * runner also serves as the verification wave for a fresh local or staging
 * deployment.
 *
 *   bun run smoke --migrate-token <t> --admin-token <t>
 *
 * Every argument, --base and --allow-remote included, is forwarded to each
 * smoke, and SMOKE_* variables reach them through the environment. The wave
 * signs in through the plaintext password channel, so it belongs on a local
 * or staging worker; scripts/smoke-guard.ts refuses a non-loopback --base
 * unless --allow-remote is given, and each smoke then also insists on
 * explicit credentials.
 */

import { guardSmoke } from "./smoke-guard";

const sharedArgs = Bun.argv.slice(2);
// Refuse before the first smoke runs rather than in the middle of the wave:
// the union of what the smokes below need from a remote run.
guardSmoke(sharedArgs, { credentials: ["username", "password", "dcr-token", "opaque-password", "token"] });
const smokes = [
  "scripts/oidc-smoke.ts",
  "scripts/mfa-proof-smoke.ts",
  "scripts/passkey-smoke.ts",
  "scripts/session-revocation-smoke.ts",
  "scripts/swa-smoke.ts",
  "scripts/wsfed-smoke.ts",
  "scripts/scim-inbound-smoke.ts",
  // OPAQUE login is gated by account state and the shared device-risk
  // pipeline (src/auth/opaque-login.ts), re-enabled for the smoke wave.
  "scripts/opaque-smoke.ts",
  // Token exchange (RFC 8693) only validates on a worker started with
  // ENABLE_TOKEN_EXCHANGE=true and a seeded allowlist (see token-exchange-smoke.ts).
  "scripts/token-exchange-smoke.ts",
];

for (const smoke of smokes) {
  console.log(`=== ${smoke}`);
  const child = Bun.spawnSync(["bun", "run", smoke, ...sharedArgs], {
    stdout: "inherit",
    stderr: "inherit",
  });
  if (child.exitCode !== 0) {
    console.error(`${smoke} failed with exit code ${child.exitCode}`);
    process.exit(child.exitCode ?? 1);
  }
}
console.log("all smokes passed");
